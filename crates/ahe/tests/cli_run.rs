//! CLI-facing behavior: a host invokes `ahe run` once per lifecycle event —
//! program JSON on disk, event payload on stdin, harness contract JSON on
//! stdout, session state durable under --state-dir.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

fn ahe(args: &[&str], stdin_payload: &str) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ahe"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ahe");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn missing_invocation_reports_usage_and_exits_two() {
    // given no `run` subcommand, the CLI fails fast with its contract
    let (code, _stdout, stderr) = ahe(&[], "");
    assert_eq!(code, 2);
    assert!(stderr.contains("usage: ahe run"), "stderr: {stderr}");
}

#[test]
fn run_lowers_a_stop_hook_onto_the_devin_surface() {
    // given a program that injects reminder text on stop, when the host
    // forwards a stop event, then stdout carries the harness contract and
    // session state lands under --state-dir
    let dir = std::env::temp_dir().join(format!("ahe-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"inject","text":"remember this"}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let (code, stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ],
        r#"{"session_id":"s1"}"#,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout is JSON contract");
    assert!(contract.is_object());
    assert!(
        state_dir.join(".ahe-state/s-s1.json").exists(),
        "session state not persisted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn once_fence_fires_only_on_the_first_event_of_a_session() {
    // given a program that injects a reminder at most once per session,
    // the first stop event carries the text into the contract and the
    // second does not — the persisted state machine in action
    let dir = std::env::temp_dir().join(format!("ahe-it-once-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"once","key":"remind","then":[{"op":"inject","text":"remember this"}]}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let run = |session: &str| {
        ahe(
            &[
                "run",
                "--program",
                program.to_str().unwrap(),
                "--harness",
                "devin",
                "--event",
                "stop",
                "--state-dir",
                state_dir.to_str().unwrap(),
            ],
            &format!(r#"{{"session_id":"{session}"}}"#),
        )
    };
    let (code1, first, stderr1) = run("s2");
    assert_eq!(code1, 0, "stderr: {stderr1}");
    assert!(first.contains("remember this"), "first run: {first}");
    let (code2, second, stderr2) = run("s2");
    assert_eq!(code2, 0, "stderr: {stderr2}");
    assert!(
        !second.contains("remember this"),
        "once step re-fired: {second}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_timeout_budget_is_an_invocation_error() {
    // `--timeout-ms` is an explicit safety bound: zero or non-numeric input
    // must not silently disable it or degrade into an unbounded invocation.
    for raw in ["0", "soon", "-5"] {
        let (code, _stdout, stderr) = ahe(
            &[
                "run",
                "--program",
                "unused.json",
                "--harness",
                "devin",
                "--event",
                "stop",
                "--state-dir",
                "unused-state",
                "--timeout-ms",
                raw,
            ],
            "",
        );
        assert_eq!(code, 2, "raw={raw} stderr: {stderr}");
        assert!(
            stderr.contains("invalid --timeout-ms"),
            "raw={raw} stderr: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn timeout_budget_bounds_the_stdout_drain_of_an_exited_child() {
    // A shell that exits while a background descendant keeps the inherited
    // stdout pipe open must not outlive --timeout-ms. The CLI fail-opens `{}`
    // when the budget expires, not when the descendant finally closes EOF.
    let dir = std::env::temp_dir().join(format!("ahe-it-drain-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"run","argv":["/bin/sh","-c","sleep 30 & exit 0"],"timeout_ms":60000}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let started = Instant::now();
    // The budget needs headroom over process setup — spawn latency eats
    // into the same countdown, and a budget sized to the drain alone
    // can expire inside the event fold before the drain even begins.
    let (code, stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--timeout-ms",
            "900",
        ],
        r#"{"session_id":"drain"}"#,
    );
    let elapsed = started.elapsed();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout.trim(), "{}", "timeout must fail open");
    // The wall-clock bound guards a teardown that ignored the budget:
    // 900 ms of evaluation plus the bounded drain and helper joins finish
    // in seconds, while an unbounded drain outlives the descendant's
    // thirty-second hold — the margin between them absorbs spawn,
    // scheduling and teardown variance.
    assert!(
        elapsed < std::time::Duration::from_secs(15),
        "stdout drain outlived the budget: {elapsed:?}"
    );
    assert!(
        stderr.contains("draining stdout"),
        "missing drain diagnostic: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verdict_stdout_is_rejected_because_stdout_is_the_contract() {
    let (code, _stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            "unused.json",
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            "unused-state",
            "--verdict",
            "-",
        ],
        "",
    );
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stderr.contains("invalid --verdict"), "stderr: {stderr}");
}

#[test]
fn fail_closed_delivers_a_denial_when_the_program_is_missing() {
    // The documented veto posture: a guard that cannot even load its
    // program must not hand the host a pass-through `{}` — it emits the
    // host's own denial contract instead.
    let dir = std::env::temp_dir().join(format!("ahe-it-fc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (code, stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            dir.join("absent.json").to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            dir.join("state").to_str().unwrap(),
            "--fail-closed",
        ],
        r#"{"session_id":"s1"}"#,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout is a contract");
    assert_eq!(contract["decision"], "block", "stdout: {stdout}");
    assert!(
        stderr.contains("unreadable") || stderr.contains("violation"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fail_closed_denies_a_program_that_fails_static_checks() {
    // An invalid program cannot produce a trustworthy decision; in
    // fail-closed mode the check report becomes a denial, not a degraded
    // run.
    let dir = std::env::temp_dir().join(format!("ahe-it-fcc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    // A matcher on a non-tool event is a static check error.
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","matcher":".*","steps":[{"op":"inject","text":"hi"}]}]}"#,
    )
    .unwrap();
    let (code, stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            dir.join("state").to_str().unwrap(),
            "--fail-closed",
        ],
        r#"{"session_id":"s1"}"#,
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout is a contract");
    assert_eq!(contract["decision"], "block", "stdout: {stdout}");
    assert!(stderr.contains("check:"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn fail_closed_denies_a_timed_out_guard() {
    // A guard that cannot finish inside the caller's budget must deny —
    // the same invocation without --fail-closed fails open with `{}`.
    let dir = std::env::temp_dir().join(format!("ahe-it-fct-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"run","argv":["/bin/sh","-c","sleep 2; printf '{\"decision\":\"approve\"}'"],"timeout_ms":60000}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let run = |extra: &[&str]| {
        let mut args = vec![
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--timeout-ms",
            "150",
        ];
        args.extend_from_slice(extra);
        ahe(&args, r#"{"session_id":"s1"}"#)
    };
    let verdict_path = dir.join("verdict.json");
    let (code, stdout, _stderr) =
        run(&["--fail-closed", "--verdict", verdict_path.to_str().unwrap()]);
    assert_eq!(code, 0);
    let contract: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout is a contract");
    assert_eq!(contract["decision"], "block", "stdout: {stdout}");
    // The denial is a timeout denial — the structured verdict keeps the
    // flag the wire contract cannot carry.
    let verdict: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&verdict_path).unwrap())
            .expect("verdict file parses");
    assert_eq!(verdict["timed_out"], true, "verdict: {verdict}");
    assert_eq!(verdict["timeout_ms"], 150, "verdict: {verdict}");
    let (code, stdout, _stderr) = run(&[]);
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), "{}", "observational mode stays fail-open");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_id_encoding_never_collides_two_sessions() {
    // `a/b` and `a%2Fb` are different sessions and must hold different
    // checkpoint files — and neither may escape --state-dir.
    let dir = std::env::temp_dir().join(format!("ahe-it-sess-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"once","key":"k","then":[{"op":"inject","text":"hi"}]}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let run = |session: &str| {
        ahe(
            &[
                "run",
                "--program",
                program.to_str().unwrap(),
                "--harness",
                "devin",
                "--event",
                "stop",
                "--state-dir",
                state_dir.to_str().unwrap(),
            ],
            &format!(r#"{{"session_id":"{session}"}}"#),
        )
    };
    let (c1, _o1, e1) = run("a/b");
    assert_eq!(c1, 0, "stderr: {e1}");
    let (c2, _o2, e2) = run("a%2Fb");
    assert_eq!(c2, 0, "stderr: {e2}");
    let files: Vec<_> = std::fs::read_dir(state_dir.join(".ahe-state"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    assert_eq!(
        files.len(),
        2,
        "distinct sessions must not collide: {files:?}"
    );
    // `a/b` must not have created anything outside the state dir.
    assert!(!dir.join("a").exists(), "session escaped the state dir");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_only_events_do_not_rewrite_session_state() {
    // Committing state is proportional to real change: a second identical
    // event leaves the checkpoint file's bytes (and mtime) untouched.
    let dir = std::env::temp_dir().join(format!("ahe-it-save-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(
        &program,
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"once","key":"k","then":[{"op":"inject","text":"hi"}]}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let run = || {
        ahe(
            &[
                "run",
                "--program",
                program.to_str().unwrap(),
                "--harness",
                "devin",
                "--event",
                "stop",
                "--state-dir",
                state_dir.to_str().unwrap(),
            ],
            r#"{"session_id":"s1"}"#,
        )
    };
    let (c1, _o1, e1) = run();
    assert_eq!(c1, 0, "stderr: {e1}");
    let state_file = state_dir.join(".ahe-state/s-s1.json");
    let first = std::fs::metadata(&state_file).unwrap();
    let (c2, _o2, e2) = run();
    assert_eq!(c2, 0, "stderr: {e2}");
    let second = std::fs::metadata(&state_file).unwrap();
    assert_eq!(
        first.modified().unwrap(),
        second.modified().unwrap(),
        "a read-only event rewrote the checkpoint file"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_value_option_without_its_argument_is_an_invocation_error() {
    // A trailing --scopes must not degrade to "flag absent" and run the
    // guard without the rules it was asked to enforce.
    // Argument rejection can close stdin before a payload could be written.
    let dir = std::env::temp_dir().join(format!("ahe-it-missarg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("program.json");
    std::fs::write(&program, r#"{"name":"t","handlers":[]}"#).unwrap();
    for flag in ["--scopes", "--timeout-ms", "--verdict", "--session"] {
        let (code, _stdout, stderr) = ahe(
            &[
                "run",
                "--program",
                program.to_str().unwrap(),
                "--harness",
                "devin",
                "--event",
                "stop",
                "--state-dir",
                dir.join("state").to_str().unwrap(),
                flag,
            ],
            "",
        );
        assert_eq!(code, 2, "{flag} silently accepted");
        assert!(stderr.contains("requires a value"), "{flag}: {stderr}");
    }
    // The same boundary holds when another flag follows — the option is
    // missing its argument, not taking the next flag as one.
    let (code, _stdout, stderr) = ahe(
        &[
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "stop",
            "--state-dir",
            dir.join("state").to_str().unwrap(),
            "--session",
            "--fail-closed",
        ],
        "",
    );
    assert_eq!(code, 2, "--session followed by a flag");
    assert!(stderr.contains("requires a value"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
