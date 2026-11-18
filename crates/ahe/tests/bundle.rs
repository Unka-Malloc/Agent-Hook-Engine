use ahe::install::{
    bundle_conflicts, install_bundle, uninstall_bundle, Bundle, BundleConflict, HookDecl,
    HookEvent, HookIntent, InstallError, Support, UninstallError,
};
use std::collections::BTreeMap;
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

fn bundle(name: &str, targets: &[&str], hooks: Vec<HookDecl>) -> Bundle {
    Bundle {
        name: name.to_owned(),
        targets: targets.iter().map(|target| target.to_string()).collect(),
        hooks,
        artifacts: Vec::new(),
    }
}

// ------------------------------- temp home ---------------------------------

struct TempHome {
    path: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ahe-bundle-{}-{tag}-{}",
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

    fn write(&self, relative: &str, content: &str) {
        let path = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.path.join(relative)).expect("read file")
    }

    fn exists(&self, relative: &str) -> bool {
        self.path.join(relative).exists()
    }

    /// Every regular file under the home as (relative path, content) — the
    /// residue contract is stated over this map.
    fn tree(&self) -> BTreeMap<String, String> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
            for entry in fs::read_dir(dir).expect("walk dir") {
                let entry = entry.expect("dir entry");
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else {
                    let relative = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.insert(relative, fs::read_to_string(&path).expect("read file"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.path, &self.path, &mut out);
        out
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ------------------------------ manifest -----------------------------------

#[test]
fn bundle_manifest_round_trips_the_wire_form() {
    let json = serde_json::json!({
        "name": "a4aa-core",
        "targets": ["claude", "codex"],
        "hooks": [{"event": "session-start", "command": "ahe run", "intent": "enforce", "matcher": null, "timeout": 10}]
    });
    let bundle: Bundle = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(bundle.name, "a4aa-core");
    assert_eq!(bundle.targets, vec!["claude", "codex"]);
    assert_eq!(bundle.hooks[0].timeout, Some(10));
    assert_eq!(serde_json::to_value(&bundle).unwrap(), json);
    // Unknown manifest keys are refused, not silently dropped.
    let mut bogus = json.clone();
    bogus["surprise"] = serde_json::json!(true);
    assert!(serde_json::from_value::<Bundle>(bogus).is_err());
}

#[test]
fn bundle_validation_reports_every_manifest_issue() {
    let valid = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    assert!(valid.validate().is_empty());

    let invalid = Bundle {
        name: "../escape".to_owned(),
        targets: vec!["claude".to_owned(), "claude".to_owned(), "nope".to_owned()],
        hooks: vec![
            hook(HookEvent::Stop, "  "),
            hook(HookEvent::Stop, "a.sh"),
            hook(HookEvent::Stop, "a.sh"),
        ],
        artifacts: Vec::new(),
    };
    let issues = invalid.validate();
    assert!(issues.iter().any(|i| i.contains("unsafe")), "{issues:?}");
    assert!(
        issues.iter().any(|i| i.contains("duplicate harness")),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|i| i.contains("unknown harness")),
        "{issues:?}"
    );
    assert!(issues.iter().any(|i| i.contains("command")), "{issues:?}");
    assert!(
        issues.iter().any(|i| i.contains("duplicate hook")),
        "{issues:?}"
    );

    for broken in [
        Bundle {
            name: "x".to_owned(),
            targets: vec![],
            hooks: vec![hook(HookEvent::Stop, "a.sh")],
            artifacts: Vec::new(),
        },
        Bundle {
            name: "x".to_owned(),
            targets: vec!["claude".to_owned()],
            hooks: vec![],
            artifacts: Vec::new(),
        },
    ] {
        assert!(!broken.validate().is_empty());
        assert!(matches!(
            install_bundle(Path::new("/nonexistent"), &broken),
            Err(InstallError::Invalid(_))
        ));
    }
}

#[test]
fn bundle_plan_adapts_every_target_with_attributed_support() {
    let plan = bundle(
        "a4aa-core",
        &["claude", "dsh"],
        vec![hook(HookEvent::Stop, "a.sh")],
    )
    .plan()
    .expect("plan");
    // One artifact for the harness with a store, none for the None surface.
    assert_eq!(plan.artifacts.len(), 1);
    assert_eq!(plan.artifacts[0].path, Path::new(".claude/settings.json"));
    // Support entries carry the target prefix so the cross-harness
    // capability report stays attributable.
    let support = |item: &str| {
        plan.report
            .iter()
            .find(|entry| entry.item == item)
            .map(|entry| entry.support)
    };
    assert_eq!(support("claude.hooks.stop"), Some(Support::Native));
    assert_eq!(support("dsh.hooks.stop"), Some(Support::Unsupported));
}

// ------------------------------ conflicts ----------------------------------

#[test]
fn install_refuses_a_foreign_file_on_an_owner_scoped_path() {
    let home = TempHome::new("foreign");
    let foreign = "{\"custom\": true}\n";
    home.write(".grok/hooks/a4aa.json", foreign);

    let bundle = bundle("a4aa-core", &["grok"], vec![hook(HookEvent::Stop, "a.sh")]);
    let conflicts = bundle_conflicts(home.path(), &bundle).expect("conflict check");
    assert_eq!(
        conflicts,
        vec![BundleConflict::ForeignFile {
            path: home.path().join(".grok/hooks/a4aa.json")
        }]
    );
    let error = install_bundle(home.path(), &bundle).expect_err("install must refuse");
    assert!(matches!(error, InstallError::Conflicts(_)), "{error}");
    // Nothing was written: the foreign file is intact and no ledger exists.
    assert_eq!(home.read(".grok/hooks/a4aa.json"), foreign);
    assert!(!home.exists(".ahe/bundles/a4aa-core.json"));
}

#[test]
fn install_refuses_a_path_owned_by_another_installed_bundle() {
    let home = TempHome::new("owned");
    let first = bundle("first", &["grok"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &first).expect("first install");

    let second = bundle("second", &["grok"], vec![hook(HookEvent::Stop, "b.sh")]);
    let error = install_bundle(home.path(), &second).expect_err("second must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(
        conflicts.contains(&BundleConflict::OwnedByBundle {
            path: home.path().join(".grok/hooks/a4aa.json"),
            owner: "first".to_owned(),
        }),
        "{conflicts:?}"
    );
    // The first bundle's file is untouched and no second ledger appeared.
    assert!(home.read(".grok/hooks/a4aa.json").contains("a.sh"));
    assert!(!home.exists(".ahe/bundles/second.json"));
}

#[test]
fn install_refuses_shared_merge_entries_claimed_by_another_bundle() {
    let home = TempHome::new("shared");
    let first = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &first).expect("first install");

    // Same document, same hook entry — removing either bundle later would
    // strip hooks both claim, so the overlap is a conflict.
    let overlapping = bundle("second", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    let error = install_bundle(home.path(), &overlapping).expect_err("overlap must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(
        conflicts.contains(&BundleConflict::SharedEntries {
            path: home.path().join(".claude/settings.json"),
            owner: "first".to_owned(),
        }),
        "{conflicts:?}"
    );

    // Disjoint entries on the same document are not a conflict — the two
    // bundles coexist and each uninstall removes only its own.
    let disjoint = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "b.sh")],
    );
    install_bundle(home.path(), &disjoint).expect("disjoint installs");
    let doc = home.read(".claude/settings.json");
    assert!(doc.contains("a.sh"));
    assert!(doc.contains("b.sh"));

    let report = uninstall_bundle(home.path(), "first").expect("uninstall first");
    assert_eq!(
        report.removed.len() + report.restored.len() + report.rewritten.len(),
        1
    );
    let doc = home.read(".claude/settings.json");
    assert!(!doc.contains("a.sh"), "{doc}");
    assert!(doc.contains("b.sh"), "{doc}");
}

#[test]
fn install_refuses_an_unreadable_host_document() {
    let home = TempHome::new("unreadable");
    home.write(".claude/settings.json", "{ not json");

    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    let error = install_bundle(home.path(), &bundle).expect_err("must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(
        matches!(
            conflicts.as_slice(),
            [BundleConflict::UnreadableHostDocument { .. }]
        ),
        "{conflicts:?}"
    );
    assert_eq!(home.read(".claude/settings.json"), "{ not json");
    assert!(!home.exists(".ahe/bundles/a4aa-core.json"));
}

#[test]
fn install_refuses_a_different_bundle_under_an_installed_name() {
    let home = TempHome::new("rename");
    let first = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &first).expect("first install");

    let changed = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "b.sh")],
    );
    let error = install_bundle(home.path(), &changed).expect_err("must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(
        conflicts.contains(&BundleConflict::AlreadyInstalled {
            name: "a4aa-core".to_owned()
        }),
        "{conflicts:?}"
    );
}

// ------------------------------ install ------------------------------------

#[test]
fn install_writes_artifacts_the_support_report_and_a_ledger() {
    let home = TempHome::new("install");
    let bundle = bundle(
        "a4aa-core",
        &["claude", "grok"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    let report = install_bundle(home.path(), &bundle).expect("install");
    assert!(!report.reinstalled);
    assert_eq!(report.apply.changed.len(), 2);
    assert!(home.exists(".claude/settings.json"));
    assert!(home.exists(".grok/hooks/a4aa.json"));
    assert_eq!(
        report.ledger,
        home.path().join(".ahe/bundles/a4aa-core.json")
    );
    // The ledger records every artifact with its pre-install state.
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    assert_eq!(ledger["schema"], "ahe.bundle.v1");
    assert_eq!(ledger["name"], "a4aa-core");
    assert_eq!(ledger["artifacts"].as_array().unwrap().len(), 2);
}

#[test]
fn reinstalling_the_same_bundle_is_byte_idempotent() {
    let home = TempHome::new("reinstall");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("first install");
    let installed = home.tree();

    let again = install_bundle(home.path(), &bundle).expect("reinstall");
    assert!(again.reinstalled);
    assert!(again.apply.changed.is_empty());
    assert_eq!(home.tree(), installed, "reinstall changed bytes");
}

// ------------------------------ uninstall ----------------------------------

#[test]
fn uninstall_restores_a_host_document_byte_for_byte() {
    let home = TempHome::new("restore-doc");
    let original = "{\n  // host comment outside the hook store\n  \"theme\": \"dark\",\n  \"hooks\": {\n    // keep the existing guard\n    \"PreToolUse\": [\n      {\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"host-guard.sh\"}]}\n    ]\n  }\n}\n";
    home.write(".claude/settings.json", original);

    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![
            hook(HookEvent::PreToolUse, "guard.sh"),
            hook(HookEvent::Stop, "receipt.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let installed = home.read(".claude/settings.json");
    assert!(installed.contains("guard.sh"));
    assert!(installed.contains("receipt.sh"));

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(
        report.restored,
        vec![home.path().join(".claude/settings.json")]
    );
    assert!(report.ledger_removed);
    assert_eq!(home.read(".claude/settings.json"), original);
    // The state directories leave no residue either.
    assert!(!home.exists(".ahe/bundles/a4aa-core.json"));
    assert!(!home.exists(".ahe"));
}

#[test]
fn uninstall_removes_every_file_the_bundle_created() {
    let home = TempHome::new("restore-new");
    let bundle = bundle(
        "a4aa-core",
        &["codex", "grok"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(report.removed.len(), 2, "{report:?}");
    assert!(!home.exists(".codex/hooks.json"));
    assert!(!home.exists(".grok/hooks/a4aa.json"));
    assert!(!home.exists(".ahe"));
    assert!(home.tree().is_empty(), "{:?}", home.tree());
}

#[test]
fn uninstall_is_idempotent_and_an_unknown_bundle_is_a_noop() {
    let home = TempHome::new("idempotent");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");

    uninstall_bundle(home.path(), "a4aa-core").expect("first uninstall");
    let second = uninstall_bundle(home.path(), "a4aa-core").expect("second uninstall");
    assert!(second.restored.is_empty() && second.removed.is_empty());
    assert!(second.rewritten.is_empty() && second.unchanged.is_empty());
    assert!(!second.ledger_removed);
    assert!(!home.exists(".claude/settings.json"));

    let unknown = uninstall_bundle(home.path(), "never-installed").expect("noop");
    assert!(!unknown.ledger_removed);
    assert!(matches!(
        uninstall_bundle(home.path(), "../escape"),
        Err(UninstallError::InvalidName { .. })
    ));
}

#[test]
fn install_then_uninstall_leaves_the_whole_tree_identical() {
    let home = TempHome::new("no-residue");
    home.write(
        ".claude/settings.json",
        "{\n  // keep me\n  \"theme\": \"dark\",\n  \"hooks\": {}\n}\n",
    );
    home.write(".other/notes.txt", "unrelated\n");
    let before = home.tree();

    let bundle = bundle(
        "a4aa-core",
        &["claude", "codex", "grok", "pi"],
        vec![
            hook(HookEvent::PreToolUse, "guard.sh"),
            HookDecl {
                intent: HookIntent::Notify,
                ..hook(HookEvent::SessionStart, "start.sh")
            },
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    assert_ne!(home.tree(), before, "install changed nothing?");
    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(home.tree(), before, "uninstall left residue");
}

#[test]
fn uninstall_preserves_foreign_edits_made_after_install() {
    let home = TempHome::new("drift");
    home.write(
        ".claude/settings.json",
        "{\n  \"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]}]}\n}\n",
    );
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");

    // The host adds its own entry after the install.
    let mut doc: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    doc["hooks"]["SessionStart"] = serde_json::json!([{
        "hooks": [{"type": "command", "command": "foreign.sh"}]
    }]);
    home.write(
        ".claude/settings.json",
        &serde_json::to_string_pretty(&doc).unwrap(),
    );

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    // The original bytes no longer apply — the file was rewritten without
    // the bundle's entries and the foreign edit survives.
    assert_eq!(
        report.rewritten,
        vec![home.path().join(".claude/settings.json")]
    );
    let after: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    let stop = after["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(stop.len(), 1);
    assert_eq!(stop[0]["hooks"][0]["command"], "host.sh");
    assert_eq!(
        after["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "foreign.sh"
    );
}

#[test]
fn lifo_uninstall_of_stacked_bundles_restores_bytes_exactly() {
    let home = TempHome::new("lifo");
    let original = "{\n  // host hooks below\n  \"hooks\": {\n    \"Stop\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]}\n    ]\n  }\n}\n";
    home.write(".claude/settings.json", original);

    let first = bundle(
        "first",
        &["claude"],
        vec![hook(HookEvent::PreToolUse, "a.sh")],
    );
    let second = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "b.sh")],
    );
    install_bundle(home.path(), &first).expect("install first");
    install_bundle(home.path(), &second).expect("install second");

    let report = uninstall_bundle(home.path(), "second").expect("uninstall second");
    assert_eq!(report.restored.len(), 1);
    let doc = home.read(".claude/settings.json");
    assert!(doc.contains("a.sh"), "{doc}");
    assert!(!doc.contains("b.sh"), "{doc}");

    uninstall_bundle(home.path(), "first").expect("uninstall first");
    assert_eq!(home.read(".claude/settings.json"), original);
    assert!(!home.exists(".ahe"));
}
