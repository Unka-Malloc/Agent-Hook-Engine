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
        state_dir.join("s1.json").exists(),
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
        r#"{"name":"t","handlers":[{"on":"stop","steps":[{"op":"run","argv":["/bin/sh","-c","sleep 2 & exit 0"],"timeout_ms":60000}]}]}"#,
    )
    .unwrap();
    let state_dir = dir.join("state");
    let started = Instant::now();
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
            "100",
        ],
        r#"{"session_id":"drain"}"#,
    );
    let elapsed = started.elapsed();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(stdout.trim(), "{}", "timeout must fail open");
    assert!(
        elapsed < std::time::Duration::from_millis(1_500),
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
