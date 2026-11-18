//! ahe CLI — one invocation = one lifecycle event.
//!
//!   ahe run --program P.json --harness devin --event stop \
//!       --state-dir DIR [--timeout-ms N] [--verdict PATH] [--scopes S.json]
//!
//! stdin: the host's event payload JSON. stdout: the harness's hook contract
//! JSON. State (checkpoints/counters/once-fences) persists per session under
//! `--state-dir` keyed by `session_id`, written atomically so a crashed
//! invocation never half-writes a checkpoint.
//!
//! `--timeout-ms` bounds evaluation: every `run` child is capped by the
//! remaining budget and the fold stops once the budget expires. A timed-out
//! invocation is fail-open (`{}`), commits no state and performs no returned
//! effects.
//!
//! `--verdict PATH` writes one host-independent JSON conclusion atomically.
//! Callers such as A4AA read `blocked`/`decision`/`reasons`/`violations` from
//! that document instead of inferring a block from the process status.
//!
//! `--scopes FILE` mounts caller-declared scope constraints (tool/path/arg
//! predicates plus a ruling and optional degradation rule per rule). Their
//! rulings join the program's response before emission — a scope deny still
//! blocks even when the program approved.

use ahe::check::check_program;
use ahe::emit::emit;
use ahe::eval::{run_program_with_deadline, State};
use ahe::model::Program;
use ahe::scope::Scope;
use ahe::verdict::Verdict;
use ahe::HookEvent;
use serde_json::{Map, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: ahe run --program P --harness H --event E --state-dir D \
                     [--timeout-ms N] [--verdict PATH] [--scopes S]";

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn state_path(dir: &str, session: &str) -> PathBuf {
    // The session key comes from a semi-trusted payload field — whitelist
    // filename characters so `../` can't escape --state-dir.
    let safe: String = session
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe = if safe.is_empty() { "default" } else { &safe };
    let mut p = PathBuf::from(dir);
    p.push(format!("{safe}.json"));
    p
}

fn load_state(dir: &str, session: &str) -> State {
    let path = state_path(dir, session);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return State::default();
    };
    serde_json::from_str::<State>(&text).unwrap_or_else(|e| {
        eprintln!(
            "state file {} is corrupt ({e}); starting fresh",
            path.display()
        );
        State::default()
    })
}

fn save_state(dir: &str, session: &str, s: &State) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let v = serde_json::to_value(s).map_err(std::io::Error::other)?;
    // Atomic: write-tmp-then-rename (Assumption A1's durability side).
    let tmp = state_path(dir, &format!(".{session}.tmp"));
    std::fs::write(&tmp, v.to_string())?;
    std::fs::rename(tmp, state_path(dir, session))
}

/// `--timeout-ms` is optional; zero and non-numbers are invocation errors
/// (an explicit zero would silently disable a requested safety bound).
fn parse_timeout(args: &[String]) -> Result<Option<u64>, String> {
    match arg(args, "--timeout-ms") {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|ms| *ms > 0)
            .map(Some)
            .ok_or_else(|| {
                format!("invalid --timeout-ms {raw:?}: expected a positive integer of milliseconds")
            }),
    }
}

/// `--verdict` is a file path; `-` is rejected because stdout is the host
/// contract and stderr is diagnostics — merging either would be ambiguous.
fn parse_verdict(args: &[String]) -> Result<Option<String>, String> {
    match arg(args, "--verdict") {
        None => Ok(None),
        Some(path) if !path.is_empty() && path != "-" => Ok(Some(path)),
        Some(path) => Err(format!(
            "invalid --verdict {path:?}: expected a file path (stdout is the host contract)"
        )),
    }
}

/// Write the verdict atomically so a caller never observes a torn document.
fn write_verdict(path: &str, verdict: &Verdict) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(verdict).map_err(std::io::Error::other)?;
    let path = Path::new(path);
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_name);
    if let Err(e) = std::fs::write(&tmp, text) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn write_verdict_or_exit(path: Option<&str>, verdict: &Verdict) {
    if let Some(path) = path {
        if let Err(e) = write_verdict(path, verdict) {
            eprintln!("cannot write verdict {path}: {e}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("run") {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let (Some(prog_path), Some(harness), Some(event_s), Some(dir)) = (
        arg(&args, "--program"),
        arg(&args, "--harness"),
        arg(&args, "--event"),
        arg(&args, "--state-dir"),
    ) else {
        eprintln!("missing required flags");
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let timeout_ms = match parse_timeout(&args) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let verdict_path = match parse_verdict(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let event: HookEvent = match serde_json::from_str(&format!("\"{event_s}\"")) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("unknown event {event_s:?}: {e}");
            std::process::exit(2);
        }
    };

    let mut stdin = String::new();
    std::io::stdin().read_to_string(&mut stdin).unwrap_or(0);
    let payload: Value = serde_json::from_str(&stdin).unwrap_or_else(|_| {
        let mut o = Map::new();
        o.insert("_unparsed".into(), stdin.into());
        Value::Object(o)
    });
    // Session key: hosts spell it differently — coalesce the known key
    // spellings plus their nested-object fallbacks.
    let session = [
        "session_id",
        "sessionId",
        "conversation_id",
        "conversationId",
        "thread_id",
        "threadId",
        "chat_id",
        "chatId",
        "id",
    ]
    .iter()
    .find_map(|k| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    })
    .map(str::to_string)
    .or_else(|| {
        ["session", "conversation", "thread", "chat"]
            .iter()
            .find_map(|k| {
                payload.get(k).and_then(|sub| {
                    sub.get("id")
                        .or_else(|| sub.get("session_id"))
                        .and_then(Value::as_str)
                })
            })
            .map(str::to_string)
    })
    .unwrap_or_else(|| "default".into());

    let prog = match Program::from_json(&std::fs::read_to_string(&prog_path).unwrap_or_else(|e| {
        eprintln!("cannot read {prog_path}: {e}");
        std::process::exit(2)
    })) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("program {prog_path} does not parse: {e}");
            std::process::exit(2);
        }
    };
    // Caller-mounted scope constraints — a file that does not read or parse
    // is an invocation error, like the program itself.
    let scopes = arg(&args, "--scopes").map(|path| {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(2)
        });
        Scope::from_json(&text).unwrap_or_else(|e| {
            eprintln!("scopes {path} does not parse: {e}");
            std::process::exit(2)
        })
    });
    for err in check_program(&prog) {
        eprintln!("check: {err}"); // ill-formed program: report, still run —
    } // hook semantics prefer degrade-over-deny at invocation time.

    let mut state = load_state(&dir, &session);
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let rsp = run_program_with_deadline(&prog, event, &payload, &mut state, deadline);

    // Timeout: fail-open, and commit nothing — a partial fold is not a
    // decision. The verdict carries the budget and the timeout violation.
    if rsp.timed_out {
        for v in &rsp.violations {
            eprintln!("violation: {v}");
        }
        eprintln!("invocation timeout: fail-open; no state or effects committed");
        println!("{{}}");
        let mut verdict = Verdict::from_response(
            &harness,
            event,
            Some(&prog_path),
            &session,
            &rsp,
            false,
            None,
        );
        verdict.timeout_ms = timeout_ms;
        write_verdict_or_exit(verdict_path.as_deref(), &verdict);
        return;
    }

    // Mounted scope rulings join the program's response — same monoid, so a
    // scope deny still outranks a program approve. A timed-out fold already
    // returned above: fail-open never reaches the scope gate.
    let rsp = match &scopes {
        Some(scope) => rsp.merge(scope.evaluate(&payload, &state)),
        None => rsp,
    };

    // Emit first: if the host cannot express the response, nothing commits —
    // no checkpoints consumed, no journal lines, no spawns. Refusal is
    // reported on stderr, a fail-open `{}` reaches the host, and the verdict
    // keeps the structured refusal reasons.
    let contract = match emit(&harness, event, &rsp) {
        Ok(c) => c,
        Err(refused) => {
            let mut rsp = rsp;
            for r in &refused {
                eprintln!("emit refused: {r}");
                rsp.violations.push(format!("emit refused: {r}"));
            }
            for v in &rsp.violations {
                eprintln!("violation: {v}");
            }
            println!("{{}}");
            let mut verdict = Verdict::from_response(
                &harness,
                event,
                Some(&prog_path),
                &session,
                &rsp,
                false,
                None,
            );
            verdict.timeout_ms = timeout_ms;
            write_verdict_or_exit(verdict_path.as_deref(), &verdict);
            return;
        }
    };
    if let Err(e) = save_state(&dir, &session, &state) {
        eprintln!("state save failed: {e}");
    }
    // Perform the returned intents: journal lines append, spawns detach.
    for (sink, fields) in &rsp.journal {
        let mut rec = fields.clone();
        rec.insert(
            "ts".into(),
            Value::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            ),
        );
        if let Some(parent) = std::path::Path::new(sink).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(sink)
        {
            use std::io::Write as _;
            let _ = writeln!(f, "{}", Value::Object(rec));
        }
    }
    for argv in &rsp.spawns {
        if let Some((head, args)) = argv.split_first() {
            let _ = std::process::Command::new(head)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }
    for v in &rsp.violations {
        eprintln!("violation: {v}");
    }
    let mut verdict = Verdict::from_response(
        &harness,
        event,
        Some(&prog_path),
        &session,
        &rsp,
        true,
        Some(contract.clone()),
    );
    verdict.timeout_ms = timeout_ms;
    println!("{contract}");
    write_verdict_or_exit(verdict_path.as_deref(), &verdict);
}
