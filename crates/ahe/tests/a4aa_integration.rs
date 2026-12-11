//! A4AA handoff contract: the adapter installs a hook command and invokes
//! `ahe run` once per event. It must learn *what the hook decided and why*
//! from the host contract / `--verdict` document, never from the process
//! exit status. A blocked hook is a successful evaluation, not a crash.
//!
//! These tests exercise the two AHE contracts together where useful: the
//! installation plan A4AA consumes names the same `ahe run` invocation the
//! runtime tests execute.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Case {
    dir: PathBuf,
}

impl Case {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ahe-a4aa-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn program(&self, text: &str) -> PathBuf {
        let path = self.dir.join("program.json");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn verdict_path(&self) -> PathBuf {
        self.dir.join("verdict.json")
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        &self,
        program: &Path,
        harness: &str,
        event: &str,
        payload: &str,
        timeout_ms: Option<u64>,
        verdict: Option<&Path>,
    ) -> (i32, String, String, Duration) {
        let state_dir = self.state_dir();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ahe"));
        cmd.args([
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            harness,
            "--event",
            event,
            "--state-dir",
            state_dir.to_str().unwrap(),
        ]);
        if let Some(ms) = timeout_ms {
            cmd.args(["--timeout-ms", &ms.to_string()]);
        }
        if let Some(path) = verdict {
            cmd.args(["--verdict", path.to_str().unwrap()]);
        }
        let started = Instant::now();
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ahe");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            started.elapsed(),
        )
    }

    fn verdict(&self) -> Value {
        let text = std::fs::read_to_string(self.verdict_path()).expect("verdict written");
        serde_json::from_str(&text).expect("verdict is JSON")
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A child that outlives the invocation budget by an order of magnitude on
/// every platform this crate already tests, so the bound below separates a
/// deadline kill from the child's natural completion even where process
/// spawn, the bounded reaping joins and a loaded scheduler spend seconds.
fn slow_argv() -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()]
    }
    #[cfg(windows)]
    {
        vec![
            "cmd".into(),
            "/C".into(),
            "ping -n 31 127.0.0.1 >NUL".into(),
        ]
    }
}

#[test]
fn a4aa_reads_a_blocked_decision_and_reason_not_the_process_status() {
    let case = Case::new("block");
    let program = case.program(
        r#"{"name":"guard","handlers":[{"on":"pre_tool_use","steps":[{"op":"block","reason":"destructive shell command denied by guard.json"}]}]}"#,
    );
    let (code, stdout, stderr, _) = case.run(
        &program,
        "devin",
        "pre_tool_use",
        r#"{"session_id":"a4aa-block","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#,
        Some(5_000),
        Some(&case.verdict_path()),
    );

    // A block is a successful evaluation: the host contract carries the
    // structured reason, and the exit status is not the verdict channel.
    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: Value = serde_json::from_str(stdout.trim()).expect("stdout contract");
    assert_eq!(contract["decision"], "block");
    assert!(contract["reason"]
        .as_str()
        .unwrap()
        .contains("destructive shell command"));

    let verdict = case.verdict();
    assert_eq!(verdict["schema"], "ahe.verdict.v1");
    assert_eq!(verdict["decision"], "block");
    assert_eq!(verdict["blocked"], true);
    assert_eq!(verdict["emitted"], true);
    assert_eq!(verdict["timed_out"], false);
    assert_eq!(verdict["harness"], "devin");
    assert_eq!(verdict["event"], "pre_tool_use");
    assert_eq!(verdict["session"], "a4aa-block");
    assert!(verdict["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("destructive shell command")));
    assert_eq!(verdict["contract"]["decision"], "block");
    assert_eq!(verdict["contract"]["reason"], contract["reason"]);
}

#[test]
fn a4aa_reads_an_explicit_allow_decision() {
    let case = Case::new("allow");
    let program = case.program(
        r#"{"name":"allow","handlers":[{"on":"pre_tool_use","steps":[{"op":"approve"}]}]}"#,
    );
    let (code, stdout, stderr, _) = case.run(
        &program,
        "devin",
        "pre_tool_use",
        r#"{"session_id":"a4aa-allow","tool_name":"Read"}"#,
        Some(5_000),
        Some(&case.verdict_path()),
    );

    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: Value = serde_json::from_str(stdout.trim()).expect("stdout contract");
    assert_eq!(contract["decision"], "approve");
    let verdict = case.verdict();
    assert_eq!(verdict["decision"], "approve");
    assert_eq!(verdict["blocked"], false);
    assert_eq!(verdict["emitted"], true);
    // Explicit allow is distinct from "no opinion".
    assert_ne!(verdict["decision"], "none");
}

#[test]
fn a4aa_timeout_is_bounded_fail_open_and_structured() {
    let case = Case::new("timeout");
    let program = serde_json::json!({
        "name": "slow-guard",
        "handlers": [{
            "on": "pre_tool_use",
            "steps": [
                {"op": "checkpoint_set", "key": "phase", "value": {"op": "lit", "v": "before-slow"}},
                {"op": "run", "argv": slow_argv(), "timeout_ms": 60_000},
                {"op": "block", "reason": "must never be reached after a timeout"}
            ]
        }]
    })
    .to_string();
    let program = case.program(&program);
    let verdict_path = case.verdict_path();
    let (code, stdout, stderr, elapsed) = case.run(
        &program,
        "devin",
        "pre_tool_use",
        r#"{"session_id":"a4aa-timeout","tool_name":"Bash"}"#,
        Some(300),
        Some(&verdict_path),
    );

    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout.trim(), "{}", "timeout must be fail-open");
    assert!(
        elapsed < Duration::from_secs(15),
        "invocation was not bounded: {elapsed:?}"
    );
    // Nothing commits on timeout: the checkpoint step queued a state op the
    // commit path would replay, so an invocation that failed to stop early
    // would leave the session file behind — the canonical checkpoint path,
    // derived by the engine itself, must stay absent.
    assert!(!ahe::eval::State::path_in(&case.state_dir(), "a4aa-timeout").exists());

    let verdict = case.verdict();
    assert_eq!(verdict["timed_out"], true);
    assert_eq!(verdict["emitted"], false);
    assert_eq!(verdict["decision"], "none");
    assert_eq!(verdict["blocked"], false);
    assert_eq!(verdict["timeout_ms"], 300);
    assert!(verdict["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("invocation deadline")));
    // The program's later block step never ran, so its reason is absent.
    assert!(verdict["reasons"].as_array().unwrap().is_empty());
}

#[test]
fn a4aa_refused_emission_keeps_structured_refusal_reasons() {
    let case = Case::new("refused");
    // Cursor's RewriteInput is declared Unknown: emit must refuse rather
    // than silently drop the patch.
    let program = case.program(
        r#"{"name":"rewrite","handlers":[{"on":"pre_tool_use","steps":[{"op":"rewrite","patch":{"command":"ls"}}]}]}"#,
    );
    let (code, stdout, stderr, _) = case.run(
        &program,
        "cursor",
        "pre_tool_use",
        r#"{"session_id":"a4aa-refused","tool_name":"Shell"}"#,
        Some(5_000),
        Some(&case.verdict_path()),
    );

    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout.trim(), "{}");
    assert!(stderr.contains("emit refused"), "stderr: {stderr}");
    let verdict = case.verdict();
    assert_eq!(verdict["emitted"], false);
    assert_eq!(verdict["decision"], "none");
    assert!(verdict["contract"].is_null()); // skipped field
    assert!(verdict["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("unprobed")));
}

#[test]
fn a4aa_planned_claude_hook_executes_as_a_structured_block() {
    use ahe::install::{harnesses, HookDecl, HookIntent, Support};

    let case = Case::new("handoff");
    let program = case.program(
        r#"{"name":"guard","handlers":[{"on":"pre_tool_use","steps":[{"op":"block","reason":"planned hook denied the command"}]}]}"#,
    );
    let verdict_path = case.verdict_path();
    // The exact command A4AA would install for Claude. It is never executed
    // through a shell here; the runtime invocation below is its argv twin.
    let hook = HookDecl {
        event: ahe::install::HookEvent::PreToolUse,
        command: format!(
            "{} run --program {} --harness claude --event pre_tool_use --state-dir {} --timeout-ms 5000 --verdict {}",
            env!("CARGO_BIN_EXE_ahe"),
            program.display(),
            case.state_dir().display(),
            verdict_path.display(),
        ),
        intent: HookIntent::Enforce,
        matcher: Some("Bash".into()),
        timeout: Some(10),
    };
    let plan = ahe::install::adapt(&harnesses::CLAUDE.surface, std::slice::from_ref(&hook));
    assert!(plan
        .report
        .iter()
        .any(|entry| { entry.item == "hooks.pre-tool-use" && entry.support == Support::Native }));
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == Path::new(".claude/settings.json"))
        .expect("Claude hook artifact");
    assert!(artifact.content.contains("--verdict"));
    assert!(artifact.content.contains("--timeout-ms"));
    assert!(artifact.content.contains("\"timeout\": 10"));

    let (code, stdout, stderr, _) = case.run(
        &program,
        "claude",
        "pre_tool_use",
        r#"{"session_id":"a4aa-handoff","tool_name":"Bash"}"#,
        Some(5_000),
        Some(&verdict_path),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let contract: Value = serde_json::from_str(stdout.trim()).expect("stdout contract");
    assert_eq!(contract["decision"], "block");
    assert_eq!(contract["reason"], "planned hook denied the command");
    let verdict = case.verdict();
    assert_eq!(verdict["blocked"], true);
    assert_eq!(verdict["reasons"][0], "planned hook denied the command");
}
