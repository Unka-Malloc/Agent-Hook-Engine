use ahe::install::{
    adapt, apply_plan, harnesses, ApplyError, Artifact, HookDecl, HookEvent, HookIntent,
    HookSurface, InstallationPlan, Support, WriteMode,
};
use std::fs;
use std::path::{Path, PathBuf};

fn hook(event: HookEvent, command: &str) -> HookDecl {
    HookDecl {
        event,
        command: command.to_owned(),
        intent: HookIntent::default(),
        matcher: None,
        timeout: None,
    }
}

fn support(plan: &InstallationPlan, item: &str) -> Option<Support> {
    plan.report
        .iter()
        .find(|entry| entry.item == item)
        .map(|entry| entry.support)
}

// --------------------------- declaration serde ----------------------------

#[test]
fn hook_decl_round_trips_the_installation_wire_form() {
    let json = serde_json::json!({
        "event": "session-start",
        "command": "echo hi",
        "intent": "inject",
        "matcher": "Write|Edit",
        "timeout": 10
    });
    let decl: HookDecl = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(decl.event, HookEvent::SessionStart);
    assert_eq!(decl.intent, HookIntent::Inject);
    assert_eq!(decl.matcher.as_deref(), Some("Write|Edit"));
    assert_eq!(decl.timeout, Some(10));
    assert_eq!(serde_json::to_value(&decl).unwrap(), json);
    let minimal: HookDecl =
        serde_json::from_value(serde_json::json!({"event": "stop", "command": "x.sh"})).unwrap();
    assert_eq!(minimal.intent, HookIntent::Enforce);
    assert_eq!(HookEvent::PostCompaction.kebab_name(), "post-compaction");
}

#[test]
fn merge_dedupes_hooks_by_event_command_matcher() {
    let mut base = vec![hook(HookEvent::Stop, "a")];
    ahe::install::merge(
        &mut base,
        vec![
            hook(HookEvent::Stop, "a"),
            hook(HookEvent::Stop, "b"),
            HookDecl {
                matcher: Some("Write".into()),
                ..hook(HookEvent::Stop, "a")
            },
        ],
    );
    assert_eq!(base.len(), 3);
    assert_eq!(base[1].command, "b");
    assert_eq!(base[2].matcher.as_deref(), Some("Write"));
}

#[test]
fn validate_rejects_a_blank_hook_command() {
    assert_eq!(
        ahe::install::validate(&[hook(HookEvent::Stop, "  ")]),
        Err("hook requires a non-empty command")
    );
    assert!(ahe::install::validate(&[hook(HookEvent::Stop, "x.sh")]).is_ok());
    assert!(ahe::install::validate(&[]).is_ok());
}

// ------------------------------ claude -------------------------------------

#[test]
fn claude_deep_merges_hooks_with_matcher_and_timeout() {
    let plan = adapt(
        &harnesses::CLAUDE.surface,
        &[
            HookDecl {
                matcher: Some("Write|Edit".into()),
                timeout: Some(30),
                ..hook(HookEvent::PreToolUse, "guard.sh")
            },
            hook(HookEvent::Notification, "note.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".claude/settings.json"))
        .expect("claude settings artifact");
    assert!(
        matches!(&artifact.mode, WriteMode::JsonMerge { at } if at == "hooks"),
        "{:?}",
        artifact.mode
    );
    let fragment: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    let entry = &fragment["PreToolUse"][0];
    assert_eq!(entry["matcher"], "Write|Edit");
    assert_eq!(entry["hooks"][0]["type"], "command");
    assert_eq!(entry["hooks"][0]["command"], "guard.sh");
    assert_eq!(entry["hooks"][0]["timeout"], 30);
    assert_eq!(
        fragment["Notification"][0]["hooks"][0]["command"],
        "note.sh"
    );
    assert_eq!(support(&plan, "hooks.pre-tool-use"), Some(Support::Native));
    assert_eq!(support(&plan, "hooks.notification"), Some(Support::Native));
}

// ------------------------------- codex -------------------------------------

#[test]
fn codex_merges_hooks_at_the_document_root() {
    let plan = adapt(
        &harnesses::CODEX.surface,
        &[
            hook(HookEvent::SessionStart, "session-start.sh"),
            hook(HookEvent::SessionEnd, "unsupported.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".codex/hooks.json"))
        .expect("codex hooks artifact");
    assert!(
        matches!(&artifact.mode, WriteMode::JsonMerge { at } if at.is_empty()),
        "{:?}",
        artifact.mode
    );
    let fragment: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(
        fragment["SessionStart"][0]["hooks"][0]["command"],
        "session-start.sh"
    );
    assert!(fragment.get("SessionEnd").is_none());
    assert_eq!(support(&plan, "hooks.session-start"), Some(Support::Native));
    assert_eq!(
        support(&plan, "hooks.session-end"),
        Some(Support::Unsupported)
    );
}

// ------------------------------- devin -------------------------------------

#[test]
fn devin_carries_post_compaction_in_the_claude_store() {
    let plan = adapt(
        &harnesses::DEVIN.surface,
        &[
            hook(HookEvent::PostCompaction, "compact.sh"),
            hook(HookEvent::Notification, "notify.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".config/devin/config.json"))
        .expect("devin config artifact");
    let fragment: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(
        fragment["PostCompaction"][0]["hooks"][0]["command"],
        "compact.sh"
    );
    assert_eq!(
        support(&plan, "hooks.post-compaction"),
        Some(Support::Native)
    );
    assert_eq!(
        support(&plan, "hooks.notification"),
        Some(Support::Unsupported)
    );
}

// ------------------------------- cursor ------------------------------------

#[test]
fn cursor_flat_store_maps_the_prompt_event() {
    let plan = adapt(
        &harnesses::CURSOR.surface,
        &[
            hook(HookEvent::UserPromptSubmit, "route.sh"),
            hook(HookEvent::PreToolUse, "guard.sh"),
            hook(HookEvent::SessionEnd, "end.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".cursor/hooks.json"))
        .expect("cursor hooks artifact");
    let doc: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["hooks"]["beforeSubmitPrompt"][0]["command"], "route.sh");
    assert_eq!(doc["hooks"]["preToolUse"][0]["command"], "guard.sh");
    assert_eq!(
        support(&plan, "hooks.user-prompt-submit"),
        Some(Support::Adapted)
    );
    assert_eq!(support(&plan, "hooks.pre-tool-use"), Some(Support::Adapted));
    assert_eq!(
        support(&plan, "hooks.session-end"),
        Some(Support::Unsupported)
    );
}

// ------------------------------- copilot -----------------------------------

#[test]
fn copilot_bundle_writes_typed_bash_entries_with_timeout_sec() {
    let plan = adapt(
        &harnesses::COPILOT.surface,
        &[
            HookDecl {
                matcher: Some("shell".into()),
                timeout: Some(15),
                ..hook(HookEvent::PreToolUse, "guard.sh")
            },
            hook(HookEvent::SessionStart, "start.sh"),
            hook(HookEvent::Stop, "receipt.sh"),
            hook(HookEvent::PostCompaction, "compact.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".copilot/hooks/a4aa.json"))
        .expect("copilot bundle artifact");
    assert!(matches!(artifact.mode, WriteMode::Create));
    let doc: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(doc["version"], 1);
    let pre_tool = &doc["hooks"]["preToolUse"][0];
    assert_eq!(pre_tool["type"], "command");
    assert_eq!(pre_tool["bash"], "guard.sh");
    assert_eq!(pre_tool["matcher"], "shell");
    assert_eq!(pre_tool["timeoutSec"], 15);
    assert_eq!(doc["hooks"]["sessionStart"][0]["bash"], "start.sh");
    let stop = &doc["hooks"]["agentStop"][0];
    assert_eq!(stop["bash"], "receipt.sh");
    // An undeclared bound stays absent — Copilot's own 30s default applies.
    assert!(stop.get("timeoutSec").is_none());
    for item in ["hooks.pre-tool-use", "hooks.session-start", "hooks.stop"] {
        assert_eq!(support(&plan, item), Some(Support::Adapted), "{item}");
    }
    // Copilot fires preCompact only; post-compaction reports unsupported.
    assert_eq!(
        support(&plan, "hooks.post-compaction"),
        Some(Support::Unsupported)
    );
}

// ---------------------------- antigravity ----------------------------------

#[test]
fn antigravity_named_bundle_reports_adapted_and_unsupported() {
    let plan = adapt(
        &harnesses::ANTIGRAVITY.surface,
        &[
            hook(HookEvent::SessionStart, "start.sh"),
            hook(HookEvent::PreToolUse, "guard.sh"),
            hook(HookEvent::PostToolUse, "after.sh"),
            hook(HookEvent::Stop, "receipt.sh"),
            hook(HookEvent::Notification, "note.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".gemini/config/hooks.json"))
        .expect("antigravity bundle artifact");
    let doc: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(doc["a4aa"]["SessionStart"][0]["command"], "start.sh");
    assert_eq!(doc["a4aa"]["PreToolUse"][0]["command"], "guard.sh");
    assert_eq!(doc["a4aa"]["PostToolUse"][0]["command"], "after.sh");
    assert_eq!(doc["a4aa"]["Stop"][0]["command"], "receipt.sh");
    assert_eq!(doc["a4aa"]["enabled"], true);
    for item in [
        "hooks.session-start",
        "hooks.pre-tool-use",
        "hooks.post-tool-use",
        "hooks.stop",
    ] {
        assert_eq!(support(&plan, item), Some(Support::Adapted), "{item}");
    }
    assert_eq!(
        support(&plan, "hooks.notification"),
        Some(Support::Unsupported)
    );
}

// -------------------------------- grok --------------------------------------

#[test]
fn grok_bundle_writes_one_owner_file() {
    let plan = adapt(
        &harnesses::GROK.surface,
        &[
            hook(HookEvent::SessionStart, "start.sh"),
            hook(HookEvent::Notification, "note.sh"),
        ],
    );
    let artifact = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".grok/hooks/a4aa.json"))
        .expect("grok bundle artifact");
    assert!(matches!(artifact.mode, WriteMode::Create));
    let doc: serde_json::Value = serde_json::from_str(&artifact.content).unwrap();
    assert_eq!(
        doc["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "start.sh"
    );
    assert_eq!(
        doc["hooks"]["Notification"][0]["hooks"][0]["command"],
        "note.sh"
    );
    assert_eq!(support(&plan, "hooks.session-start"), Some(Support::Native));
}

// ------------------------------ extensions ---------------------------------

#[test]
fn pi_extension_stub_admits_notify_hooks_only() {
    let plan = adapt(
        &harnesses::PI.surface,
        &[
            HookDecl {
                intent: HookIntent::Notify,
                ..hook(HookEvent::SessionStart, "start.sh")
            },
            hook(HookEvent::PreToolUse, "guard.sh"),
        ],
    );
    let ext = plan
        .artifacts
        .iter()
        .find(|a| a.path == std::path::Path::new(".pi/agent/extensions/a4aa.ts"))
        .expect("pi extension stub");
    assert!(matches!(ext.mode, WriteMode::Create));
    assert!(ext.content.contains("// @a4aa-managed"));
    assert!(ext.content.contains("pi.on('session_start'"));
    assert!(ext.content.contains("start.sh"));
    assert!(!ext.content.contains("guard.sh"));
    assert_eq!(
        support(&plan, "hooks.session-start"),
        Some(Support::Adapted)
    );
    assert_eq!(
        support(&plan, "hooks.pre-tool-use"),
        Some(Support::Unsupported)
    );
}

#[test]
fn opencode_and_kilo_plugins_render_the_opencode_shape() {
    for (harness, file) in [
        (&harnesses::OPENCODE, ".config/opencode/plugins/a4aa.js"),
        (&harnesses::KILO_CODE, ".config/kilo/plugin/a4aa.js"),
    ] {
        let plan = adapt(
            &harness.surface,
            &[HookDecl {
                intent: HookIntent::Notify,
                ..hook(HookEvent::SessionStart, "start.sh")
            }],
        );
        let ext = plan
            .artifacts
            .iter()
            .find(|a| a.path == std::path::Path::new(file))
            .unwrap_or_else(|| panic!("{file} artifact"));
        assert!(ext.content.contains("// @a4aa-managed"));
        assert!(
            ext.content.contains("event.type === 'session.created'"),
            "{file}"
        );
        assert!(ext.content.contains("start.sh"));
        assert_eq!(
            support(&plan, "hooks.session-start"),
            Some(Support::Adapted)
        );
    }
}

#[test]
fn generated_observers_never_claim_enforcement_or_injection() {
    for harness in [&harnesses::KILO_CODE, &harnesses::OPENCODE, &harnesses::PI] {
        for intent in [HookIntent::Enforce, HookIntent::Inject, HookIntent::Rewrite] {
            let plan = adapt(
                &harness.surface,
                &[
                    HookDecl {
                        intent,
                        ..hook(HookEvent::SessionStart, "guard.sh")
                    },
                    HookDecl {
                        intent,
                        ..hook(HookEvent::PreToolUse, "guard.sh")
                    },
                ],
            );
            assert!(plan.artifacts.is_empty());
            assert!(plan
                .report
                .iter()
                .all(|entry| entry.support == Support::Unsupported));
        }
    }
}

#[test]
fn generated_observers_report_failures_to_the_host_log_without_vetoing() {
    for (harness, native_event) in [
        (&harnesses::PI, "session_start"),
        (&harnesses::OPENCODE, "session.created"),
        (&harnesses::KILO_CODE, "session.created"),
    ] {
        let plan = adapt(
            &harness.surface,
            &[HookDecl {
                intent: HookIntent::Notify,
                ..hook(HookEvent::SessionStart, "exit-7.sh")
            }],
        );
        // Observer admission stays non-veto: the hook is emitted, not refused.
        assert_eq!(
            support(&plan, "hooks.session-start"),
            Some(Support::Adapted)
        );
        let artifact = plan
            .artifacts
            .iter()
            .find(|a| a.content.contains("exit-7.sh"))
            .expect("observer artifact");
        let line = artifact
            .content
            .lines()
            .find(|line| line.contains("exit-7.sh"))
            .unwrap();
        // The observer awaits the shared runner with its command, bound,
        // event and the serialized host event — a failed run is reported,
        // never rethrown, never an impersonated Enforce.
        assert!(
            line.contains(&format!(
                r#"a4aaObserve("exit-7.sh", null, '{native_event}', "#,
            )),
            "{line}"
        );
        // The runner reports the event, command, reason and a bounded
        // stderr excerpt on the host's diagnostic channel.
        assert!(
            artifact
                .content
                .contains("console.error('[a4aa] observer hook failed'"),
            "{}",
            artifact.content
        );
        assert!(
            artifact
                .content
                .contains("{ event, command, reason, stderr }"),
            "{}",
            artifact.content
        );
    }
}

#[test]
fn generated_observers_carry_the_declared_timeout_into_exec() {
    for harness in [&harnesses::PI, &harnesses::OPENCODE, &harnesses::KILO_CODE] {
        let plan = adapt(
            &harness.surface,
            &[
                HookDecl {
                    intent: HookIntent::Notify,
                    timeout: Some(30),
                    ..hook(HookEvent::SessionStart, "bounded.sh")
                },
                HookDecl {
                    intent: HookIntent::Notify,
                    ..hook(HookEvent::SessionStart, "unbounded.sh")
                },
            ],
        );
        let artifact = plan
            .artifacts
            .iter()
            .find(|a| a.content.contains("bounded.sh"))
            .expect("observer artifact");
        // The declared bound reaches the spawned process in milliseconds —
        // a hung observer is killed and reported instead of stalling the
        // host's event loop.
        assert!(
            artifact
                .content
                .contains(r#"a4aaObserve("bounded.sh", 30000,"#),
            "{}",
            artifact.content
        );
        // No declared bound: `null` — the declaration carries no limit, so
        // the generated code imposes none.
        assert!(
            artifact
                .content
                .contains(r#"a4aaObserve("unbounded.sh", null,"#),
            "{}",
            artifact.content
        );
        // Async wait: stdout is discarded rather than buffered, so a
        // verbose observer cannot be killed for output volume alone.
        assert!(
            artifact.content.contains("spawn(command"),
            "{}",
            artifact.content
        );
    }
}

#[test]
fn extension_admission_reports_identical_outcomes_across_rendering_paths() {
    // Mixed intents and events: admission outcomes and their order are one
    // dialect-neutral policy; only the rendering format branches.
    let hooks = vec![
        HookDecl {
            intent: HookIntent::Notify,
            ..hook(HookEvent::SessionStart, "start.sh")
        },
        HookDecl {
            intent: HookIntent::Enforce,
            ..hook(HookEvent::SessionEnd, "guard.sh")
        },
        HookDecl {
            intent: HookIntent::Notify,
            ..hook(HookEvent::SubagentStart, "sub.sh")
        },
    ];
    let pi = adapt(&harnesses::PI.surface, &hooks);
    let opencode = adapt(&harnesses::OPENCODE.surface, &hooks);
    let outcomes = |plan: &InstallationPlan| {
        plan.report
            .iter()
            .map(|entry| (entry.item.clone(), entry.support))
            .collect::<Vec<_>>()
    };
    // Same admission verdicts in declaration order on both renderers.
    assert_eq!(outcomes(&pi), outcomes(&opencode));
    assert_eq!(
        outcomes(&pi),
        vec![
            ("hooks.session-start".to_owned(), Support::Adapted),
            ("hooks.session-end".to_owned(), Support::Unsupported),
            ("hooks.subagent-start".to_owned(), Support::Unsupported),
        ]
    );
    // Reporting detail stays per-dialect, byte-identical to before the
    // unification.
    assert_eq!(
        pi.report[0].note.as_deref(),
        Some("emitted as a generated pi extension")
    );
    assert_eq!(
        opencode.report[0].note.as_deref(),
        Some("emitted inside a generated opencode plugin")
    );
    assert_eq!(
        pi.report[2].note.as_deref(),
        Some("no pi extension event equivalent")
    );
    assert_eq!(
        opencode.report[2].note.as_deref(),
        Some("no opencode plugin event equivalent")
    );
    // The intent refusal is the shared policy message on both paths.
    for plan in [&pi, &opencode] {
        assert_eq!(
            plan.report[1].note.as_deref(),
            Some("generated event observers support Notify only; no veto or output injection")
        );
    }
}

// ------------------------------ boundaries ---------------------------------

#[test]
fn a_missing_surface_reports_every_hook_unsupported() {
    for harness in [&harnesses::DSH, &harnesses::GENERIC] {
        let plan = adapt(&harness.surface, &[hook(HookEvent::Stop, "x.sh")]);
        assert!(plan.artifacts.is_empty());
        assert_eq!(support(&plan, "hooks.stop"), Some(Support::Unsupported));
    }
}

#[test]
fn a_traversing_descriptor_path_is_refused_not_written() {
    let surface = HookSurface::Claude {
        file: "../hooks.json",
        at: "",
        events: &[HookEvent::Stop],
    };
    let plan = adapt(&surface, &[hook(HookEvent::Stop, "x.sh")]);
    assert!(plan.artifacts.is_empty());
    let entry = plan
        .report
        .iter()
        .find(|e| e.item == "../hooks.json")
        .expect("escape report");
    assert_eq!(entry.support, Support::Unsupported);
    assert_eq!(
        entry.note.as_deref(),
        Some("artifact path escapes its declared scope")
    );
    for file in ["/abs/hooks.json", ".x\\hooks.json"] {
        let plan = adapt(
            &HookSurface::Claude {
                file,
                at: "",
                events: &[HookEvent::Stop],
            },
            &[hook(HookEvent::Stop, "x.sh")],
        );
        assert!(plan.artifacts.is_empty(), "{file}");
    }
}

#[test]
fn a_deserialized_artifact_rejects_paths_escaping_the_scope() {
    // A host loading a plan from an untrusted file or IPC gets the same
    // line `push` holds at build time: `..`, absolute, backslash and empty
    // paths fail deserialization instead of being written outside the
    // home-relative scope.
    for path in [
        "../outside.json",
        "nested/../../outside.json",
        "/abs/hooks.json",
        ".x\\hooks.json",
        "",
    ] {
        let json = serde_json::json!({
            "path": path,
            "content": "x",
            "mode": {"kind": "create"},
        });
        assert!(serde_json::from_value::<Artifact>(json).is_err(), "{path}");
    }
    // Nested paths inside the scope still load.
    let artifact: Artifact = serde_json::from_value(serde_json::json!({
        "path": ".claude/nested/settings.json",
        "content": "x",
        "mode": {"kind": "create"},
    }))
    .unwrap();
    assert_eq!(
        artifact.path,
        std::path::Path::new(".claude/nested/settings.json")
    );
    // And a plan carrying an escaping artifact is refused as a whole.
    let plan = serde_json::json!({
        "artifacts": [{"path": "../evil.json", "content": "x", "mode": {"kind": "create"}}],
        "report": [],
    });
    assert!(serde_json::from_value::<InstallationPlan>(plan).is_err());
}

#[test]
fn installation_plan_serializes_for_foreign_hosts() {
    let plan = adapt(
        &harnesses::CODEX.surface,
        &[hook(HookEvent::SessionStart, "x.sh")],
    );
    let value = serde_json::to_value(&plan).unwrap();
    assert!(value["artifacts"].is_array());
    assert_eq!(value["report"][0]["support"], "native");
    assert_eq!(value["report"][0]["item"], "hooks.session-start");
    let round: InstallationPlan = serde_json::from_value(value).unwrap();
    assert_eq!(round.artifacts.len(), plan.artifacts.len());
    assert_eq!(
        round.artifacts[0],
        Artifact {
            path: std::path::PathBuf::from(".codex/hooks.json"),
            content: plan.artifacts[0].content.clone(),
            mode: WriteMode::JsonMerge { at: String::new() },
        }
    );
}

// ------------------------- transactional apply ----------------------------

struct TempHome {
    path: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ahe-install-{}-{tag}-{}",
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
        fs::read_to_string(self.path.join(relative)).expect("read applied file")
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn plan_of(artifacts: Vec<Artifact>) -> InstallationPlan {
    InstallationPlan {
        artifacts,
        report: Vec::new(),
    }
}

fn artifact(plan: &InstallationPlan, path: &str) -> Artifact {
    plan.artifacts
        .iter()
        .find(|artifact| artifact.path == Path::new(path))
        .unwrap_or_else(|| panic!("{path} artifact"))
        .clone()
}

#[test]
fn apply_plan_is_idempotent_and_preserves_host_hooks_and_comments() {
    let home = TempHome::new("idempotent");
    let settings = home.path().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original = "{\n  // host comment outside the hook store\n  \"theme\": \"dark\",\n  \"hooks\": {\n    // keep the existing guard\n    \"PreToolUse\": [\n      {\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"host-guard.sh\"}]}\n    ]\n  }\n}\n";
    fs::write(&settings, original).unwrap();

    let plan = adapt(
        &harnesses::CLAUDE.surface,
        &[
            hook(HookEvent::PreToolUse, "guard.sh"),
            hook(HookEvent::Stop, "receipt.sh"),
        ],
    );
    let first = apply_plan(home.path(), &plan).expect("first apply");
    assert_eq!(
        first.changed,
        vec![home.path().join(".claude/settings.json")]
    );
    assert!(first.unchanged.is_empty());

    let after_first = home.read(".claude/settings.json");
    assert!(after_first.contains("// host comment outside the hook store"));
    assert!(after_first.contains("// keep the existing guard"));
    assert!(after_first.contains("host-guard.sh"));
    assert!(after_first.contains("guard.sh"));
    assert!(after_first.contains("receipt.sh"));
    assert_eq!(after_first.matches("\"host-guard.sh\"").count(), 1);
    assert_eq!(after_first.matches("\"guard.sh\"").count(), 1);

    let second = apply_plan(home.path(), &plan).expect("second apply");
    assert!(second.changed.is_empty());
    assert_eq!(
        second.unchanged,
        vec![home.path().join(".claude/settings.json")]
    );
    assert_eq!(home.read(".claude/settings.json"), after_first);
}

#[test]
fn apply_plan_restores_an_existing_file_when_a_later_artifact_fails() {
    let home = TempHome::new("rollback-existing");
    let settings = home.path().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original =
        "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"host.sh\"}]}]}}\n";
    fs::write(&settings, original).unwrap();
    // A regular file where the second artifact needs a directory makes its
    // read fail after the first artifact has already been written.
    fs::write(home.path().join(".blocked"), "not a directory").unwrap();

    let mut artifacts = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    )
    .artifacts;
    artifacts.push(Artifact {
        path: PathBuf::from(".blocked/settings.json"),
        content: "{}\n".to_owned(),
        mode: WriteMode::Create,
    });

    let error = apply_plan(home.path(), &plan_of(artifacts)).expect_err("apply must fail");
    assert!(matches!(error, ApplyError::Read { .. }), "{error}");
    assert_eq!(home.read(".claude/settings.json"), original);
}

#[test]
fn apply_plan_removes_a_new_file_when_a_later_artifact_fails() {
    let home = TempHome::new("rollback-new");
    fs::write(home.path().join(".blocked"), "not a directory").unwrap();

    let mut artifacts = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    )
    .artifacts;
    artifacts.push(Artifact {
        path: PathBuf::from(".blocked/settings.json"),
        content: "{}\n".to_owned(),
        mode: WriteMode::Create,
    });

    assert!(apply_plan(home.path(), &plan_of(artifacts)).is_err());
    assert!(!home.path().join(".claude/settings.json").exists());
}

#[test]
fn apply_plan_rolls_back_an_earlier_write_when_a_later_document_does_not_parse() {
    let home = TempHome::new("rollback-parse");
    let codex = home.path().join(".codex/hooks.json");
    fs::create_dir_all(codex.parent().unwrap()).unwrap();
    fs::write(&codex, "{ this is not json").unwrap();

    let mut artifacts = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    )
    .artifacts;
    artifacts.extend(
        adapt(
            &harnesses::CODEX.surface,
            &[hook(HookEvent::SessionStart, "start.sh")],
        )
        .artifacts,
    );

    let error = apply_plan(home.path(), &plan_of(artifacts)).expect_err("apply must fail");
    assert!(matches!(error, ApplyError::Parse { .. }), "{error}");
    assert!(!home.path().join(".claude/settings.json").exists());
    assert_eq!(home.read(".codex/hooks.json"), "{ this is not json");
}

#[test]
fn apply_plan_refuses_invalid_json_without_touching_the_document() {
    let home = TempHome::new("invalid-json");
    let settings = home.path().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original = "{\"hooks\": {\"Stop\": [}\n";
    fs::write(&settings, original).unwrap();

    let plan = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    );
    let error = apply_plan(home.path(), &plan).expect_err("invalid JSON must be refused");
    assert!(matches!(error, ApplyError::Parse { .. }), "{error}");
    assert_eq!(home.read(".claude/settings.json"), original);
}

#[test]
fn apply_plan_writes_owner_scoped_artifacts_idempotently() {
    let home = TempHome::new("create-idempotent");
    let plan = adapt(
        &harnesses::PI.surface,
        &[HookDecl {
            intent: HookIntent::Notify,
            ..hook(HookEvent::SessionStart, "start.sh")
        }],
    );
    let first = apply_plan(home.path(), &plan).expect("first apply");
    assert_eq!(
        first.changed,
        vec![home.path().join(".pi/agent/extensions/a4aa.ts")]
    );
    let written = home.read(".pi/agent/extensions/a4aa.ts");
    assert!(written.contains("// @a4aa-managed"));
    assert!(written.contains("start.sh"));

    let second = apply_plan(home.path(), &plan).expect("second apply");
    assert!(second.changed.is_empty());
    assert_eq!(home.read(".pi/agent/extensions/a4aa.ts"), written);
}

#[test]
fn apply_plan_preserves_unrelated_flat_store_keys_and_hooks() {
    let home = TempHome::new("flat");
    let store = home.path().join(".cursor/hooks.json");
    fs::create_dir_all(store.parent().unwrap()).unwrap();
    fs::write(
        &store,
        "{\n  \"version\": 1,\n  \"theme\": \"dark\",\n  \"hooks\": {\n    \"beforeSubmitPrompt\": [{\"command\": \"host.sh\"}]\n  }\n}\n",
    )
    .unwrap();

    let plan = adapt(
        &harnesses::CURSOR.surface,
        &[hook(HookEvent::UserPromptSubmit, "route.sh")],
    );
    let report = apply_plan(home.path(), &plan).expect("apply flat store");
    assert_eq!(report.changed, vec![home.path().join(".cursor/hooks.json")]);
    let text = home.read(".cursor/hooks.json");
    assert!(text.contains("\"version\": 1"));
    assert!(text.contains("\"theme\": \"dark\""));
    assert!(text.contains("host.sh"));
    assert!(text.contains("route.sh"));
    assert_eq!(text.matches("\"host.sh\"").count(), 1);
    assert_eq!(text.matches("\"route.sh\"").count(), 1);
}

#[test]
fn apply_plan_rejects_escaping_and_duplicate_targets() {
    let home = TempHome::new("scope");
    let escaping = plan_of(vec![Artifact {
        path: PathBuf::from("../outside.json"),
        content: "{}\n".to_owned(),
        mode: WriteMode::Create,
    }]);
    let error = apply_plan(home.path(), &escaping).expect_err("escape must be refused");
    assert!(matches!(error, ApplyError::Scope { .. }), "{error}");
    assert!(!home.path().parent().unwrap().join("outside.json").exists());

    let plan = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    );
    let duplicate = plan_of(vec![artifact(&plan, ".claude/settings.json"); 2]);
    let error = apply_plan(home.path(), &duplicate).expect_err("duplicate must be refused");
    assert!(
        matches!(error, ApplyError::DuplicateArtifact { .. }),
        "{error}"
    );
    assert!(!home.path().join(".claude/settings.json").exists());
}

#[test]
fn apply_plan_refuses_the_engine_namespace_as_an_artifact_target() {
    // Artifact targets are authorized against the harness's stores only —
    // a plan that aims a fragment at the ledger namespace is refused, so a
    // deserialized plan can never forge the record of its own install.
    let home = TempHome::new("engine-ns");
    let plan = plan_of(vec![Artifact {
        path: PathBuf::from(".ahe/bundles/forged.json"),
        content: "{}\n".to_owned(),
        mode: WriteMode::Create,
    }]);
    let error = apply_plan(home.path(), &plan).expect_err("engine namespace must be refused");
    assert!(matches!(error, ApplyError::Scope { .. }), "{error}");
    assert!(!home.path().join(".ahe").exists());
}

#[cfg(unix)]
#[test]
fn apply_plan_refuses_a_symlinked_parent_component() {
    // `.claude` is a link outside the declared root: resolving the artifact
    // path must refuse the crossing rather than writing the store file
    // through it.
    let home = TempHome::new("symlink-parent");
    let outside = TempHome::new("symlink-outside");
    std::os::unix::fs::symlink(outside.path(), home.path().join(".claude")).unwrap();

    let plan = plan_of(vec![Artifact {
        path: PathBuf::from(".claude/settings.json"),
        content: "{\"hooks\":{}}\n".to_owned(),
        mode: WriteMode::Create,
    }]);
    let error = apply_plan(home.path(), &plan).expect_err("symlinked parent must be refused");
    assert!(matches!(error, ApplyError::Scope { .. }), "{error}");
    assert!(!outside.path().join("settings.json").exists());
}

#[cfg(unix)]
#[test]
fn apply_plan_refuses_a_symlinked_target_file() {
    // A store path that is itself a link is not read or replaced through:
    // the merge never sees outside bytes and the link is left alone.
    let home = TempHome::new("symlink-target");
    let outside = TempHome::new("symlink-target-out");
    let foreign = outside.path().join("settings.json");
    fs::write(&foreign, "{\"foreign\":true}\n").unwrap();
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    std::os::unix::fs::symlink(&foreign, home.path().join(".claude/settings.json")).unwrap();

    let plan = adapt(
        &harnesses::CLAUDE.surface,
        &[hook(HookEvent::Stop, "guard.sh")],
    );
    let error = apply_plan(home.path(), &plan).expect_err("symlinked target must be refused");
    assert!(matches!(error, ApplyError::Scope { .. }), "{error}");
    assert_eq!(
        fs::read_to_string(&foreign).unwrap(),
        "{\"foreign\":true}\n"
    );
}

#[cfg(unix)]
#[test]
fn apply_plan_never_writes_through_a_planted_temp_symlink() {
    // Temp names derive from the pid; planting a link at the first
    // candidate must not let the write follow it out of the root — the
    // exclusively-created temp just moves to the next name.
    let home = TempHome::new("temp-symlink");
    let outside = TempHome::new("temp-symlink-out");
    let planted = outside.path().join("loot.json");
    fs::write(&planted, "untouched").unwrap();
    let tmp = home
        .path()
        .join(format!(".loot.json.ahe-tmp-{}-0", std::process::id()));
    std::os::unix::fs::symlink(&planted, &tmp).unwrap();

    let plan = plan_of(vec![Artifact {
        path: PathBuf::from("loot.json"),
        content: "{\"hooks\":{}}\n".to_owned(),
        mode: WriteMode::Create,
    }]);
    apply_plan(home.path(), &plan).expect("planted temp link must not break the write");
    assert_eq!(fs::read_to_string(&planted).unwrap(), "untouched");
    assert!(tmp.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(home.read("loot.json"), "{\"hooks\":{}}\n");
}

#[test]
fn opencode_tool_hooks_are_native_top_level_callbacks() {
    // OpenCode V1 does not route tool.execute.* through the generic
    // `event` callback — the generated plugin must expose them as their
    // own top-level callbacks with the native (input, output) signature.
    for (harness, file) in [
        (&harnesses::OPENCODE, ".config/opencode/plugins/a4aa.js"),
        (&harnesses::KILO_CODE, ".config/kilo/plugin/a4aa.js"),
    ] {
        let plan = adapt(
            &harness.surface,
            &[
                HookDecl {
                    intent: HookIntent::Notify,
                    ..hook(HookEvent::PreToolUse, "before.sh")
                },
                HookDecl {
                    intent: HookIntent::Notify,
                    ..hook(HookEvent::PostToolUse, "after.sh")
                },
            ],
        );
        let ext = plan
            .artifacts
            .iter()
            .find(|a| a.path == std::path::Path::new(file))
            .unwrap_or_else(|| panic!("{file} artifact"));
        for event in ["tool.execute.before", "tool.execute.after"] {
            assert!(
                ext.content
                    .contains(&format!("'{event}': async (input, output)")),
                "{file} lacks a top-level {event} callback"
            );
            assert!(
                !ext.content.contains(&format!("event.type === '{event}'")),
                "{file} still routes {event} through the generic callback"
            );
        }
        assert!(ext.content.contains("before.sh"), "{file}");
        assert!(ext.content.contains("after.sh"), "{file}");
    }
}
