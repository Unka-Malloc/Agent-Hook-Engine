//! Lifecycle pushdown end-to-end: plan → apply/bundle install → `ahe fire`
//! shim → idempotent guard tokens → residue-free uninstall.

use ahe::install::{apply_plan, install_bundle, uninstall_bundle, HookEvent};
use ahe::lifecycle::{self, Binding, Guard, Reaction, Spec};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct TempHome {
    path: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ahe-lifecycle-{}-{tag}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp home");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.path.join(relative)).expect("read")
    }

    fn exists(&self, relative: &str) -> bool {
        self.path.join(relative).exists()
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn binding(name: &str, event: HookEvent, reaction: Reaction) -> Binding {
    Binding {
        name: name.to_owned(),
        event,
        reaction,
        guard: Guard::default(),
        condition: None,
        matcher: None,
        timeout: None,
        intent: None,
    }
}

#[test]
fn full_lifecycle_pushdown_binds_arbitrary_reactions() {
    // A set spanning session end, turn end, idle and the pre/post family —
    // each reaction kind the task names, bound by the caller, not baked in.
    let bindings = vec![
        binding(
            "on-end",
            HookEvent::SessionEnd,
            Reaction::Command {
                command: "echo bye".to_owned(),
            },
        ),
        binding(
            "on-turn",
            HookEvent::Stop,
            Reaction::Prompt {
                text: "turn ended".to_owned(),
            },
        ),
        binding(
            "on-pre",
            HookEvent::PreToolUse,
            Reaction::Rpc {
                endpoint: "https://localhost:9/rpc".to_owned(),
                method: "audit.tool".to_owned(),
                params: Some(json!({"level": "info"})),
            },
        ),
        binding(
            "on-post",
            HookEvent::PostToolUse,
            Reaction::Http {
                url: "https://localhost:9/hook".to_owned(),
                method: None,
                body: Some(json!({"ping": true})),
            },
        ),
        binding(
            "on-failure",
            HookEvent::PostToolUseFailure,
            Reaction::Command {
                command: "echo failed".to_owned(),
            },
        ),
    ];
    let plan =
        lifecycle::plan("kit", "claude", &bindings, "$HOME/.local/state/ahe").expect("plan lowers");

    // Every binding is supported on claude: one merged store fragment plus
    // one spec artifact each, and a Native report entry per binding.
    let fragments: Vec<_> = plan
        .artifacts
        .iter()
        .filter(|a| a.path == Path::new(".claude/settings.json"))
        .collect();
    assert_eq!(fragments.len(), 1);
    let spec_paths: Vec<_> = plan
        .artifacts
        .iter()
        .filter(|a| a.path.starts_with(".ahe/lifecycle"))
        .map(|a| a.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(spec_paths.len(), 5, "{spec_paths:?}");
    assert!(plan
        .report
        .iter()
        .all(|e| e.support == ahe::install::Support::Native));

    // Applying twice is byte-idempotent; the store doc keeps foreign keys.
    let home = TempHome::new("pushdown");
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    fs::write(
        home.path().join(".claude/settings.json"),
        "{\n  // host comment survives\n  \"model\": \"opus\",\n  \"hooks\": {}\n}\n",
    )
    .unwrap();
    apply_plan(home.path(), &plan).expect("first apply");
    let once = home.read(".claude/settings.json");
    apply_plan(home.path(), &plan).expect("second apply");
    assert_eq!(home.read(".claude/settings.json"), once, "idempotent push");
    assert!(once.contains("host comment survives"));
    assert!(once.contains("\"model\": \"opus\""));
    for event in [
        "SessionEnd",
        "Stop",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
    ] {
        assert!(once.contains(event), "missing {event}: {once}");
    }
    // The installed command is the fire shim over the spec file.
    assert!(once.contains("ahe fire --binding"));

    // The written spec is exactly what `ahe fire` consumes.
    let spec: Spec =
        serde_json::from_str(&home.read(".ahe/lifecycle/s-kit%00claude%00on-end.json"))
            .expect("installed spec parses");
    assert_eq!(spec.schema, lifecycle::SPEC_SCHEMA);
    assert!(matches!(spec.binding.reaction, Reaction::Command { .. }));
}

#[test]
fn unsupported_points_report_fallback_instead_of_installing() {
    let bindings = vec![binding(
        "idle-nudge",
        HookEvent::Idle,
        Reaction::Command {
            command: "echo idle".to_owned(),
        },
    )];
    let plan = lifecycle::plan("kit", "claude", &bindings, "/tmp/state").expect("plan");
    assert!(plan.artifacts.is_empty(), "nothing to write");
    assert_eq!(plan.report.len(), 1);
    assert_eq!(plan.report[0].support, ahe::install::Support::Unsupported);
    let note = plan.report[0].note.as_deref().unwrap_or_default();
    assert!(note.contains("degrade onto stop"), "{note}");

    // And the same query is available pre-install, per event.
    let caps = lifecycle::capabilities("cursor").expect("cursor caps");
    let idle = caps.iter().find(|c| c.event == "idle").expect("idle row");
    assert_eq!(idle.support, ahe::install::Support::Unsupported);
    assert!(idle
        .fallback
        .as_deref()
        .unwrap_or_default()
        .contains("post-agent-response"));
    let mcp = caps
        .iter()
        .find(|c| c.event == "pre-mcp-exec")
        .expect("pre-mcp-exec row");
    assert_eq!(mcp.native, Some("beforeMCPExecution"));
}

#[test]
fn ahe_fire_cli_honors_the_once_per_session_token() {
    let home = TempHome::new("cli-fire");
    let marker = home.path().join("fired.log");
    let spec = Spec {
        schema: lifecycle::SPEC_SCHEMA.to_owned(),
        set: "kit".to_owned(),
        harness: "claude".to_owned(),
        state_dir: home.path().join("state").to_string_lossy().into_owned(),
        binding: Binding {
            guard: Guard::OncePerSession,
            ..binding(
                "on-end",
                HookEvent::SessionEnd,
                Reaction::Command {
                    command: format!("echo fired >> {}", marker.display()),
                },
            )
        },
    };
    let spec_path = home.path().join("binding.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let invoke = |session: &str| {
        Command::new(env!("CARGO_BIN_EXE_ahe"))
            .args(["fire", "--binding"])
            .arg(&spec_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(json!({"session_id": session}).to_string().as_bytes())
                    .unwrap();
                child.wait_with_output()
            })
            .expect("ahe fire runs")
    };

    let first = invoke("s1");
    let second = invoke("s1");
    let other = invoke("s2");
    assert!(first.status.success());
    assert!(second.status.success());
    assert!(other.status.success());
    // Second delivery in the same session: fail-open `{}`, token respected.
    assert_eq!(String::from_utf8_lossy(&second.stdout).trim(), "{}");
    let fires = fs::read_to_string(&marker).expect("marker");
    assert_eq!(fires.lines().count(), 2, "s1 once + s2 once");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("Guarded"), "{stderr}");
}

#[test]
fn ahe_fire_passes_command_stdout_through_as_the_contract() {
    let home = TempHome::new("cli-contract");
    let mut gate = binding(
        "gate",
        HookEvent::SessionEnd,
        Reaction::Command {
            command: "cat".to_owned(), // echoes the payload back — a valid JSON contract
        },
    );
    // The decision channel is reserved for enforcement bindings: without
    // the override a Notify contract would have its decision stripped.
    gate.intent = Some(ahe::install::HookIntent::Enforce);
    let spec = Spec {
        schema: lifecycle::SPEC_SCHEMA.to_owned(),
        set: "kit".to_owned(),
        harness: "claude".to_owned(),
        state_dir: home.path().join("state").to_string_lossy().into_owned(),
        binding: gate,
    };
    let spec_path = home.path().join("binding.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ahe"))
        .args(["fire", "--binding"])
        .arg(&spec_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    use std::io::Write as _;
    let payload = json!({"session_id": "s1", "decision": "approve"});
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());
    let contract: Value = serde_json::from_slice(&out.stdout).expect("contract json");
    assert_eq!(contract["decision"], "approve");
}

#[test]
fn bundle_install_and_uninstall_cover_spec_artifacts() {
    let home = TempHome::new("bundle");
    let bindings = vec![binding(
        "on-turn",
        HookEvent::SessionStart,
        Reaction::Prompt {
            text: "turn ended".to_owned(),
        },
    )];
    let bundle = lifecycle::bundle("kit", "cursor", &bindings, "$HOME/.local/state/ahe")
        .expect("validated bindings lower into a bundle");
    let report = install_bundle(home.path(), &bundle).expect("installs");
    assert!(!report.reinstalled);
    assert!(home.exists(".ahe/lifecycle/s-kit%00cursor%00on-turn.json"));
    assert!(home.read(".cursor/hooks.json").contains("\"sessionStart\""));
    assert!(home.exists(".ahe/bundles/kit.json"));

    // Reinstall is idempotent; uninstall removes hooks AND the spec files.
    let again = install_bundle(home.path(), &bundle).expect("reinstall");
    assert!(again.reinstalled);
    uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert!(!home.exists(".ahe/lifecycle/s-kit%00cursor%00on-turn.json"));
    // The store file was created by the install — it is removed outright.
    assert!(!home.exists(".cursor/hooks.json"));
    assert!(!home.exists(".ahe/bundles/kit.json"));
    // A second uninstall is a no-op.
    uninstall_bundle(home.path(), "kit").expect("uninstall again");
}

#[test]
#[cfg(unix)]
fn state_save_beneath_a_search_only_ancestor_initializes() {
    // Directory confirmation covers entries the engine could have
    // created — a state directory beneath an ancestor granting
    // traversal without directory listing must still initialize.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("state-search-only");
    let gate = home.path().join("gate");
    let dir = gate.join("state");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o111)).unwrap();

    let result = ahe::eval::State::default().save(&dir, "s1");
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o700)).unwrap();
    result.expect("state save beneath a search-only ancestor");
    assert!(ahe::eval::State::path_in(&dir, "s1").exists());
}

#[test]
#[cfg(unix)]
fn a_state_dir_entry_under_a_writable_search_only_parent_must_be_confirmed() {
    // Mode 0300 grants write and search without read: the engine can
    // create the state directory's entry but can never open the parent
    // to confirm it. Accepting the directory would let a crash lose the
    // entry — and the state beneath it — so the save refuses rather
    // than reporting a durability it cannot prove. A retry sees the
    // same refusal: the entry still needs confirming.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("state-write-only-gate");
    let gate = home.path().join("gate");
    let dir = gate.join("state");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o300)).unwrap();

    let result = ahe::eval::State::default().save(&dir, "s1");
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        result.is_err(),
        "an entry the engine can create but cannot confirm must refuse"
    );
    // The retry is refused the same way — the unconfirmed entry is not
    // read as established just because the directory is visible.
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o300)).unwrap();
    let result = ahe::eval::State::default().save(&dir, "s1");
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err(), "a retry still cannot confirm the entry");
}

#[test]
#[cfg(unix)]
fn an_owner_only_chain_reaches_the_unopenable_ancestor_and_stops() {
    // A directory left visible by a failed earlier sync must be
    // confirmed on the retry — private_dir walks the contiguous
    // owner-only chain it could have created instead of reading a
    // visible directory as established. The chain ends where the
    // engine's reach does: an ancestor it cannot open bounds the
    // confirmation, it does not refuse it.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("dir-chain-confirm");
    let gate = home.path().join("gate");
    let dir = gate.join("state");
    fs::create_dir_all(&dir).unwrap();
    // Already engine-shaped — owner-only, as private_dir leaves it —
    // so the confirmation walk ascends to the unopenable gate.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o111)).unwrap();

    let result = ahe::eval::State::default().save(&dir, "s1");
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o700)).unwrap();
    result.expect("an owner-only chain stops at the unopenable ancestor");
    assert!(ahe::eval::State::path_in(&dir, "s1").exists());
}
