//! Caller-mounted scope constraints through the CLI: `--scopes FILE` joins
//! declarative tool/path/argument rulings into the program's response
//! before emission. The verdict document carries the four families —
//! including payloads a refused wire contract could not.

use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Case {
    dir: PathBuf,
}

impl Case {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ahe-scope-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn run(
        &self,
        program: &str,
        scopes: Option<&str>,
        harness: &str,
        event: &str,
        payload: &str,
    ) -> (i32, Value, String, Value) {
        let program = self.write("program.json", program);
        let verdict_path = self.dir.join("verdict.json");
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
            self.dir.join("state").to_str().unwrap(),
            "--verdict",
            verdict_path.to_str().unwrap(),
        ]);
        if let Some(scopes) = scopes {
            let scopes = self.write("scopes.json", scopes);
            cmd.args(["--scopes", scopes.to_str().unwrap()]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let contract =
            serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap_or(Value::Null);
        let verdict = std::fs::read_to_string(&verdict_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null);
        (
            out.status.code().unwrap_or(-1),
            contract,
            String::from_utf8_lossy(&out.stderr).into_owned(),
            verdict,
        )
    }
}

const NOOP_PROGRAM: &str = r#"{"name":"noop","handlers":[{"on":"pre_tool_use","steps":[]}]}"#;

#[test]
fn a_mounted_scope_deny_blocks_even_an_approving_program() {
    let case = Case::new("deny");
    let program = r#"{"name":"p","handlers":[{"on":"pre_tool_use","steps":[{"op":"approve"}]}]}"#;
    let scopes = r#"{"rules":[{"name":"no-deploy","tool":"deploy",
        "verdict":{"op":"deny","reason":"deploys need a ticket"}}]}"#;
    let (code, contract, _stderr, verdict) = case.run(
        program,
        Some(scopes),
        "devin",
        "pre_tool_use",
        r#"{"tool_name":"deploy","tool_input":{},"session_id":"s1"}"#,
    );
    assert_eq!(code, 0);
    assert_eq!(contract["decision"], "block");
    assert_eq!(verdict["decision"], "block");
    assert_eq!(verdict["blocked"], true);
    assert!(verdict["reasons"][0].as_str().unwrap().contains("ticket"));
}

#[test]
fn a_scope_forward_emits_claude_ask_and_names_the_validator() {
    let case = Case::new("forward");
    let scopes = r#"{"rules":[{"name":"review",
        "args":{"op":"matches","re":"prod","on":{"op":"payload","path":"tool_input.command"}},
        "verdict":{"op":"forward","validator":{"op":"lit","v":"policy-svc"},
                   "context":{"op":"payload","path":"tool_input"}}}]}"#;
    let (code, contract, _stderr, verdict) = case.run(
        NOOP_PROGRAM,
        Some(scopes),
        "claude",
        "pre_tool_use",
        r#"{"tool_name":"bash","tool_input":{"command":"ship prod"},"session_id":"s1"}"#,
    );
    assert_eq!(code, 0);
    assert_eq!(contract["decision"], "ask");
    assert_eq!(verdict["decision"], "forward");
    assert_eq!(verdict["forwards"][0]["validator"], "policy-svc");
    assert_eq!(verdict["forwards"][0]["context"]["command"], "ship prod");
}

#[test]
fn a_scope_defer_is_refused_then_denied_because_review_is_mandatory() {
    let case = Case::new("defer");
    // Devin's defer cell is unprobed: the wire refuses a mandatory review,
    // and a review the host cannot deliver is a denial — never a silent
    // proceed. The refusal stays in the verdict's violations.
    let scopes = r#"{"rules":[{"name":"hold","tool":".*",
        "verdict":{"op":"defer","resume":{"op":"obj","fields":{"tool":{"op":"payload","path":"tool_name"}}}}}]}"#;
    let (code, contract, stderr, verdict) = case.run(
        NOOP_PROGRAM,
        Some(scopes),
        "devin",
        "pre_tool_use",
        r#"{"tool_name":"exec","session_id":"s1"}"#,
    );
    assert_eq!(code, 0);
    assert_eq!(contract["decision"], "block");
    assert!(stderr.contains("Defer"));
    assert_eq!(verdict["decision"], "block");
    assert_eq!(verdict["blocked"], true);
    assert!(verdict["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("emit refused")));
}

#[test]
fn the_degradation_rule_fires_when_a_predicate_cannot_evaluate() {
    let case = Case::new("degrade");
    // No tool_name in the payload: the tool predicate is unevaluable, so
    // the caller's own degradation rule escalates instead of guessing.
    let scopes = r#"{"rules":[{"name":"needs-review","tool":"write",
        "verdict":{"op":"deny","reason":"writes denied"},
        "on_unevaluable":{"op":"forward","validator":{"op":"lit","v":"manual-desk"}}}]}"#;
    let (_code, contract, _stderr, verdict) = case.run(
        NOOP_PROGRAM,
        Some(scopes),
        "claude",
        "pre_tool_use",
        r#"{"session_id":"s1"}"#,
    );
    assert_eq!(contract["decision"], "ask");
    assert_eq!(verdict["decision"], "forward");
    assert_eq!(verdict["forwards"][0]["validator"], "manual-desk");
    assert!(verdict["violations"][0]
        .as_str()
        .unwrap()
        .contains("needs-review"));
}

#[test]
fn an_unparseable_scope_file_is_an_invocation_error() {
    let case = Case::new("badfile");
    let dir = case.dir.clone();
    let program = case.write("program.json", NOOP_PROGRAM);
    let scopes = case.write("scopes.json", "{not json");
    let out = Command::new(env!("CARGO_BIN_EXE_ahe"))
        .args([
            "run",
            "--program",
            program.to_str().unwrap(),
            "--harness",
            "devin",
            "--event",
            "pre_tool_use",
            "--state-dir",
            dir.join("state").to_str().unwrap(),
            "--scopes",
            scopes.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not parse"));
}
