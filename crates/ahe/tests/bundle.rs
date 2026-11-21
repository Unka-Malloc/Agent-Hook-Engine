use ahe::install::{
    bundle_conflicts, install_bundle, uninstall_bundle, Artifact, Bundle, BundleConflict, HookDecl,
    HookEvent, HookIntent, InstallError, Support, UninstallError, WriteMode,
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

    /// A fixture the engine itself could have produced: ledger and pending
    /// records are owner-only files, so a hand-written record must match
    /// that custody for the provenance gate to reach its content checks.
    fn write_engine(&self, relative: &str, content: &str) {
        self.write(relative, content);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(self.path.join(relative), fs::Permissions::from_mode(0o600))
                .unwrap();
        }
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
    // The persistent `.ahe-lock` anchor stays by design — deleting the
    // lockfile would reopen the stale-inode handoff race it exists to
    // close.
    let residue: Vec<_> = home
        .tree()
        .into_keys()
        .filter(|path| !path.starts_with(".ahe-lock/"))
        .collect();
    assert!(residue.is_empty(), "{residue:?}");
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
    // `.ahe-lock/install` is a persistent serialization anchor, not
    // install residue — the tree is identical apart from the lock
    // namespace the install path now owns.
    let after: BTreeMap<_, _> = home
        .tree()
        .into_iter()
        .filter(|(path, _)| !path.starts_with(".ahe-lock/"))
        .collect();
    assert_eq!(after, before, "uninstall left residue");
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

#[cfg(unix)]
#[test]
fn install_bundle_reports_a_symlinked_store_path_as_a_conflict() {
    // A harness store path crossed by a symlink is not a writable target:
    // conflict reporting sees it as an unreadable host document, nothing
    // is written through the link, and install refuses on the conflict.
    let home = TempHome::new("confined");
    let outside = TempHome::new("confined-out");
    std::os::unix::fs::symlink(outside.path(), home.path().join(".claude")).unwrap();

    let bundle = bundle(
        "confined-test",
        &["claude"],
        vec![hook(HookEvent::Stop, "guard.sh")],
    );
    let error = install_bundle(home.path(), &bundle).expect_err("confined install must refuse");
    assert!(matches!(error, InstallError::Conflicts(_)), "{error}");
    assert!(!outside.path().join("settings.json").exists());
}

// ------------------------------ ledger trust -------------------------------

#[test]
fn uninstall_refuses_a_ledger_filed_under_another_bundles_name() {
    let home = TempHome::new("identity");
    home.write("victim.txt", "host owned\n");
    // A record filed as `planted.json` claiming to be `victim`'s ledger:
    // identity mismatch means it is not this bundle's record — nothing
    // it describes is touched.
    home.write_engine(
        ".ahe/bundles/planted.json",
        &serde_json::json!({
            "schema": "ahe.bundle.v1",
            "name": "victim",
            "artifacts": [{
                "path": "victim.txt",
                "mode": {"kind": "create"},
                "fragment": "host owned\n"
            }]
        })
        .to_string(),
    );
    let error = uninstall_bundle(home.path(), "planted").expect_err("untrusted");
    assert!(
        matches!(error, UninstallError::UntrustedLedger { .. }),
        "{error}"
    );
    assert_eq!(home.read("victim.txt"), "host owned\n");
    assert!(home.exists(".ahe/bundles/planted.json"));
}

#[test]
fn uninstall_refuses_a_ledger_aiming_outside_legitimate_destinations() {
    let home = TempHome::new("destinations");
    home.write_engine(
        ".ahe/bundles/neighbor.json",
        "{\"schema\":\"ahe.bundle.v1\",\"name\":\"neighbor\"}\n",
    );
    // A record aiming a delete at another bundle's ledger, a write mode a
    // store does not carry, or an engine file outside the spec dir can
    // never have come from an install — refuse before any mutation.
    for artifacts in [
        serde_json::json!([{
            "path": ".ahe/bundles/neighbor.json", "mode": {"kind": "create"}, "fragment": "x\n"
        }]),
        serde_json::json!([{
            "path": "../escape.txt", "mode": {"kind": "create"}, "fragment": "x\n"
        }]),
        serde_json::json!([{
            "path": ".claude/settings.json", "mode": {"kind": "create"}, "fragment": "x\n"
        }]),
        serde_json::json!([{
            "path": ".claude/settings.json", "mode": {"kind": "json-merge", "at": "elsewhere"}, "fragment": "{}\n"
        }]),
        serde_json::json!([{
            "path": ".ahe/state.json", "mode": {"kind": "create"}, "fragment": "x\n"
        }]),
    ] {
        home.write_engine(
            ".ahe/bundles/planted.json",
            &serde_json::json!({
                "schema": "ahe.bundle.v1",
                "name": "planted",
                "artifacts": artifacts
            })
            .to_string(),
        );
        let error = uninstall_bundle(home.path(), "planted").expect_err("untrusted");
        assert!(
            matches!(error, UninstallError::UntrustedLedger { .. }),
            "{artifacts} -> {error}"
        );
        assert!(
            home.exists(".ahe/bundles/neighbor.json"),
            "neighbor ledger touched"
        );
        assert!(!home.exists("../escape.txt"));
    }
}

#[test]
fn uninstall_refuses_an_extra_record_the_manifest_never_declared() {
    let home = TempHome::new("extras-allowlist");
    // A real bundle declaring one extra: the ledger records the manifest's
    // own provenance, and the declared extra installs and uninstalls.
    let mut manifest = bundle("extras", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extra.txt"),
        content: "declared\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    assert!(home.exists("extra.txt"));
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/extras.json")).unwrap();
    assert_eq!(
        ledger["extras"],
        serde_json::json!([{"path": "extra.txt", "mode": {"kind": "create"}}]),
        "ledger carries the manifest-declared extras"
    );

    // A record planted into that ledger naming an undeclared scope-relative
    // path was never produced by this install — uninstall refuses before
    // touching either file, even though the planted bytes match.
    home.write("victim.txt", "host owned\n");
    let mut tampered = ledger.clone();
    tampered["artifacts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "path": "victim.txt",
            "mode": {"kind": "create"},
            "fragment": "host owned\n"
        }));
    home.write_engine(".ahe/bundles/extras.json", &tampered.to_string());
    let error = uninstall_bundle(home.path(), "extras").expect_err("untrusted");
    assert!(
        matches!(error, UninstallError::UntrustedLedger { .. }),
        "{error}"
    );
    assert_eq!(home.read("victim.txt"), "host owned\n");
    assert!(home.exists("extra.txt"));

    // A declared path under the wrong write mode is equally unproduced.
    let mut tampered = ledger.clone();
    tampered["artifacts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "path": "extra.txt",
            "mode": {"kind": "json-merge", "at": "hooks"},
            "fragment": "{}"
        }));
    home.write_engine(".ahe/bundles/extras.json", &tampered.to_string());
    let error = uninstall_bundle(home.path(), "extras").expect_err("untrusted");
    assert!(
        matches!(error, UninstallError::UntrustedLedger { .. }),
        "{error}"
    );

    // The untampered ledger still uninstalls its own contributions
    // end-to-end — the declared extra and the hook merge both come out.
    home.write_engine(".ahe/bundles/extras.json", &ledger.to_string());
    let report = uninstall_bundle(home.path(), "extras").expect("uninstall");
    assert!(!home.exists("extra.txt"), "{report:?}");
    assert!(report.ledger_removed);
}

#[test]
fn a_legacy_ledger_without_recorded_extras_keeps_the_old_boundary() {
    let home = TempHome::new("legacy-extras");
    // A ledger written before install-time provenance existed has no
    // `extras` field: its extra records keep the old scope-relative
    // allowance, still bounded by the recorded-bytes checks.
    home.write("scratch.txt", "installed bytes\n");
    home.write_engine(
        ".ahe/bundles/legacy.json",
        &serde_json::json!({
            "schema": "ahe.bundle.v1",
            "name": "legacy",
            "artifacts": [{
                "path": "scratch.txt",
                "mode": {"kind": "create"},
                "fragment": "installed bytes\n"
            }]
        })
        .to_string(),
    );
    let report = uninstall_bundle(home.path(), "legacy").expect("uninstall");
    assert!(!home.exists("scratch.txt"), "{report:?}");
    assert!(report.ledger_removed);
}

#[test]
fn uninstall_preserves_a_drifted_owner_file_and_reports_the_conflict() {
    let home = TempHome::new("drifted-create");
    let bundle = bundle("a4aa-core", &["grok"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &bundle).expect("install");

    // A replacement hook file written after install is foreign content —
    // deleting it would destroy a file the bundle no longer owns.
    home.write(".grok/hooks/a4aa.json", "{\"hooks\":{\"replaced\":true}}\n");
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(
        report.conflicts,
        vec![home.path().join(".grok/hooks/a4aa.json")]
    );
    assert_eq!(
        home.read(".grok/hooks/a4aa.json"),
        "{\"hooks\":{\"replaced\":true}}\n"
    );
    assert!(report.ledger_removed);
}

#[test]
fn uninstall_keeps_host_entries_the_fragment_matched_but_never_added() {
    let home = TempHome::new("pre-existing");
    // The host already runs an equivalent guard — the install merges the
    // same entry, contributes nothing there, and uninstall must leave it.
    let original = "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"host-guard.sh\"}]}\n    ]\n  }\n}\n";
    home.write(".claude/settings.json", original);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![
            hook(HookEvent::PreToolUse, "host-guard.sh"),
            hook(HookEvent::Stop, "receipt.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    // The merge reproduced an entry the host already carried — the ledger
    // records a contribution only for what it actually added.
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    let contributions = &ledger["artifacts"][0]["contributions"];
    assert!(contributions["Stop"].is_array(), "{contributions}");
    assert!(contributions["PreToolUse"].is_null(), "{contributions}");
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(
        report.restored,
        vec![home.path().join(".claude/settings.json")]
    );
    assert_eq!(home.read(".claude/settings.json"), original);
}

#[test]
fn a_legacy_ledger_without_contributions_rebuilds_them_from_the_original() {
    let home = TempHome::new("legacy-contributions");
    // Ledgers written before `contributions` existed record only the
    // original and the fragment — and a fragment that re-declares a host
    // entry must still leave that entry in place on uninstall.
    let original = "{\n  \"hooks\": {\n    \"Stop\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]}\n    ]\n  }\n}\n";
    home.write(".claude/settings.json", original);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![
            hook(HookEvent::Stop, "host.sh"),
            hook(HookEvent::Stop, "a.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");

    // Rewrite the record the way a pre-`contributions` install left it:
    // original plus fragment, nothing more.
    let mut ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    for artifact in ledger["artifacts"].as_array_mut().unwrap() {
        artifact.as_object_mut().unwrap().remove("contributions");
    }
    home.write_engine(".ahe/bundles/a4aa-core.json", &ledger.to_string());

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(
        report.restored,
        vec![home.path().join(".claude/settings.json")]
    );
    assert_eq!(home.read(".claude/settings.json"), original);
}

#[test]
fn uninstall_preserves_comments_while_cutting_drifted_contributions() {
    let home = TempHome::new("comments");
    let original = "{\n  // host comment — must survive\n  \"hooks\": {\n    \"Stop\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]}\n    ]\n  }\n}\n";
    home.write(".claude/settings.json", original);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");

    // A foreign edit after install: the restore must cut only the
    // bundle's contribution from the document's own layout — the comment
    // and the foreign entry stay byte-for-byte.
    let drifted = format!(
        "// foreign top comment\n{}",
        home.read(".claude/settings.json")
            .replacen('{', "{\n  \"extra\": \"foreign\",", 1)
    );
    home.write(".claude/settings.json", &drifted);

    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    let after = home.read(".claude/settings.json");
    assert!(after.contains("foreign top comment"), "{after}");
    assert!(after.contains("host comment — must survive"), "{after}");
    assert!(after.contains("\"extra\": \"foreign\""), "{after}");
    assert!(after.contains("host.sh"), "{after}");
    assert!(!after.contains("a.sh"), "{after}");
}

#[test]
fn an_interrupted_install_resumes_from_the_pending_record() {
    let home = TempHome::new("resume");
    home.write(".claude/settings.json", "{\n  \"hooks\": {}\n}\n");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    // Simulate a crash after apply but before commit: the committed
    // ledger moves back to pending, the applied file stays.
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(
        home.path().join(".ahe/bundles/a4aa-core.json"),
        home.path().join(".ahe/pending/a4aa-core.json"),
    )
    .unwrap();

    let report = install_bundle(home.path(), &bundle).expect("resume");
    assert!(!report.reinstalled);
    assert!(home.exists(".ahe/bundles/a4aa-core.json"));
    assert!(!home.exists(".ahe/pending/a4aa-core.json"));
    // And the resume kept the pre-install original — uninstall restores it.
    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(
        home.read(".claude/settings.json"),
        "{\n  \"hooks\": {}\n}\n"
    );
}

#[test]
fn a_resumed_install_restores_the_baseline_the_retry_observed() {
    let home = TempHome::new("resume-baseline");
    home.write(".claude/settings.json", "{\n  \"hooks\": {}\n}\n");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");

    // Simulate the crash the ledger is parked for: the first attempt
    // recorded its pre-install original but never applied. `applied:
    // null` reads as unprovable — exactly what a parked-before-write
    // record carries.
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    record["artifacts"][0]["applied"] = serde_json::Value::Null;
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let pending = home.path().join(".ahe/pending/a4aa-core.json");
    // Rename keeps the engine-owned mode; overwriting in place then
    // preserves the custody check pending records answer to.
    fs::rename(&committed, &pending).unwrap();
    fs::write(&pending, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    // Between the park and the retry the user edits the document — the
    // attempt that recorded `original` never wrote it, so these bytes
    // are the real pre-write baseline.
    let user_doc = "{\n  \"theme\": \"dark\",\n  \"hooks\": {}\n}\n";
    home.write(".claude/settings.json", user_doc);

    install_bundle(home.path(), &bundle).expect("resume");
    assert!(home.read(".claude/settings.json").contains("a.sh"));
    // Uninstall restores the baseline the retry observed — the user's
    // intervening edit survives, the stale parked original does not
    // erase it.
    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(home.read(".claude/settings.json"), user_doc);
}

#[test]
fn a_pending_record_uninstalls_the_partial_install_it_records() {
    let home = TempHome::new("pending-undo");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(
        home.path().join(".ahe/bundles/a4aa-core.json"),
        home.path().join(".ahe/pending/a4aa-core.json"),
    )
    .unwrap();

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(report.removed.len(), 1);
    assert!(report.ledger_removed);
    assert!(!home.exists(".ahe"));
}

#[test]
fn an_interrupted_install_still_conflicts_on_its_recorded_claims() {
    // A parked pending record is evidence a second bundle must respect:
    // the interrupted install owns what its record proves, so a new
    // bundle merging onto the same slot refuses instead of joining a
    // write the parked record will later restore.
    let home = TempHome::new("pending-conflict");
    let mut first = bundle(
        "first",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "s.sh")],
    );
    first.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":true}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    install_bundle(home.path(), &first).expect("first install");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(
        home.path().join(".ahe/bundles/first.json"),
        home.path().join(".ahe/pending/first.json"),
    )
    .unwrap();

    let mut second = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "t.sh")],
    );
    second.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":false}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    let error = install_bundle(home.path(), &second).expect_err("pending claims must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(conflicts.contains(&BundleConflict::SharedEntries {
        path: home.path().join("conflict.json"),
        owner: "first".to_owned(),
    }));
}

#[test]
fn an_intent_marked_write_reconciles_against_the_live_file() {
    // `applied: "intent"` proves the engine was about to write, not that
    // it did. Uninstall reads the live file against the recorded
    // baseline: untouched bytes mean the write never ran and the file
    // is preserved; the installed content means the write landed and
    // the baseline is restored.
    let home = TempHome::new("intent-reconcile");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write(".claude/settings.json", before);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    let real_original = record["artifacts"][0]["original"].clone();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/a4aa-core.json")).unwrap();

    // Case one: the intent was recorded but the pre-write baseline is
    // still live — the crash landed before the write. Restoring would
    // revert bytes the engine never changed.
    let baseline = fs::read_to_string(home.path().join(".claude/settings.json")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["original"] = serde_json::json!(baseline);
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert!(report.restored.is_empty() && report.removed.is_empty());
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        baseline
    );

    // Case two: the recorded intent reached disk — the live file carries
    // the engine's merge, so the restore runs and the baseline returns.
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["original"] = real_original;
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(report.restored.len(), 1);
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        before
    );
}

#[test]
fn an_intent_marked_write_never_claims_foreign_bytes() {
    // Crash order: intent persisted, write never ran, the user then
    // edited the target. Live bytes match neither the recorded baseline
    // nor the recorded intent — the mark must not be promoted to
    // `Written`, or uninstall would strip a user's own edit.
    let home = TempHome::new("intent-foreign");
    let before = r#"{
  "hooks": {"Stop": []}
}
"#;
    home.write(".claude/settings.json", before);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/a4aa-core.json")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["original"] = serde_json::json!(before);
    record["artifacts"][0]["written"] = serde_json::json!("{\"hooks\":{\"Stop\":[\"a.sh\"]}}");
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    // The foreign edit lands after the intent — neither baseline nor
    // recorded write.
    let foreign = r#"{
  "hooks": {"Stop": [], "User": true}
}
"#;
    home.write(".claude/settings.json", foreign);

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert!(report.restored.is_empty() && report.removed.is_empty());
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        foreign
    );
}

#[test]
fn an_interrupted_reinstall_journal_reconciles_into_the_committed_ledger() {
    // Reinstalls journal writes to pending like first installs do: a
    // committed ledger that says `Unwritten` — the first install found
    // the file already matching — plus a journal proving the reinstall
    // rewrote it must still uninstall the engine's own write.
    let home = TempHome::new("reinstall-journal");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    // Simulate an interrupted reinstall: the journal parked mid-apply
    // carries `applied` marks the committed record lacks.
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let journal = fs::read_to_string(home.path().join(".ahe/bundles/a4aa-core.json")).unwrap();
    home.write_engine(".ahe/pending/a4aa-core.json", &journal);

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(report.restored.len() + report.removed.len(), 1);
    assert!(!home.exists(".claude/settings.json"));
}

#[test]
fn a_conflicts_preview_reports_a_different_pending_plan() {
    // `bundle_conflicts` must see what `install_bundle` sees: a parked
    // pending record under this name with a different fingerprint is
    // `AlreadyInstalled`, not an invisible gap between preview and
    // refusal.
    let home = TempHome::new("preview-pending");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(
        home.path().join(".ahe/bundles/a4aa-core.json"),
        home.path().join(".ahe/pending/a4aa-core.json"),
    )
    .unwrap();
    // A different plan under the same name: preview and install agree.
    let other = crate::bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "b.sh")],
    );
    let conflicts = ahe::install::bundle_conflicts(home.path(), &other).expect("conflicts preview");
    assert!(
        conflicts.contains(&ahe::install::BundleConflict::AlreadyInstalled {
            name: "a4aa-core".to_owned(),
        })
    );
}

#[test]
fn a_reinstall_unions_the_delta_onto_established_ownership() {
    // Install contributes two entries to one document; a user removes
    // one; a reinstall re-adds it. The ledger must keep the first
    // install's proven contributions and union the retry's delta —
    // replacing the set with the delta would uninstall half the engine's
    // own entries.
    let home = TempHome::new("reinstall-union");
    let bundle = bundle(
        "kit",
        &["claude"],
        vec![
            hook(HookEvent::Stop, "a.sh"),
            hook(HookEvent::SessionStart, "b.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let mut doc: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    doc["hooks"].as_object_mut().unwrap().remove("SessionStart");
    home.write(
        ".claude/settings.json",
        &serde_json::to_string_pretty(&doc).unwrap(),
    );

    install_bundle(home.path(), &bundle).expect("reinstall");
    uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert!(
        !home.exists(".claude/settings.json"),
        "every proven contribution is removed: {}",
        home.read(".claude/settings.json")
    );
}

#[test]
fn an_unproven_journal_claim_never_strips_user_entries() {
    // A journal mark that reconciles `Unknown` proves nothing — the
    // contributions it claims may be a user's own entries, and unioning
    // them into the committed record would uninstall those entries.
    let home = TempHome::new("unproven-journal");
    let bundle = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &bundle).expect("install");
    let committed = home.path().join(".ahe/bundles/kit.json");
    let mut journal: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    // The interrupted attempt parked intent for a write that never
    // landed — the live file carries the user's later edit instead.
    journal["artifacts"][0]["applied"] = serde_json::json!("intent");
    journal["artifacts"][0]["original"] = serde_json::json!(home.read(".claude/settings.json"));
    journal["artifacts"][0]["written"] = serde_json::json!("{never landed}");
    // ...and its claimed contribution list names the user's own entry.
    journal["artifacts"][0]["contributions"]["hooks"]["UserPromptSubmit"] =
        serde_json::json!([{"command": "user.sh"}]);
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    home.write_engine(".ahe/pending/kit.json", &journal.to_string());
    // The user's edit lands after the intent — neither baseline nor
    // recorded write, so the mark reconciles `Unknown`.
    let mut doc: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    doc["hooks"].as_object_mut().unwrap().insert(
        "UserPromptSubmit".to_owned(),
        serde_json::json!([{"command": "user.sh"}]),
    );
    home.write(
        ".claude/settings.json",
        &serde_json::to_string_pretty(&doc).unwrap(),
    );

    uninstall_bundle(home.path(), "kit").expect("uninstall");
    let after: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    assert!(
        after["hooks"]["UserPromptSubmit"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "the user's entry survives: {after}"
    );
    assert!(
        after["hooks"].get("Stop").is_none()
            || after["hooks"]["Stop"]
                .as_array()
                .is_some_and(|a| a.is_empty()),
        "the engine's contribution is removed: {after}"
    );
}

#[test]
fn a_first_proven_reinstall_write_restores_to_its_own_baseline() {
    // First install found a host-supplied artifact already matching —
    // Unwritten, baseline = the host bytes. The host deletes it; a
    // reinstall recreates it and crashes before commit. The journal's
    // write is the first proven ownership, so its own baseline — an
    // absent file — is the restore anchor, not the stale host bytes.
    let home = TempHome::new("journal-baseline");
    home.write("extra.txt", "declared\n");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extra.txt"),
        content: "declared\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/kit.json")).unwrap();
    let extra = ledger["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .position(|a| a["path"] == "extra.txt")
        .expect("extra artifact");
    assert_eq!(
        ledger["artifacts"][extra]["applied"],
        serde_json::json!("unwritten"),
        "the matching host file was never claimed"
    );

    // The interrupted reinstall: host deleted the file, the attempt
    // recreated it, the journal proves the write — crash before commit.
    fs::remove_file(home.path().join("extra.txt")).unwrap();
    let mut journal = ledger.clone();
    journal["artifacts"][extra]["applied"] = serde_json::json!("written");
    journal["artifacts"][extra]["original"] = serde_json::Value::Null;
    journal["artifacts"][extra]["written"] = serde_json::json!("declared\n");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    home.write_engine(".ahe/pending/kit.json", &journal.to_string());
    home.write("extra.txt", "declared\n");

    uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert!(
        !home.exists("extra.txt"),
        "the engine-created file is removed, not restored to foreign bytes"
    );
}

#[test]
fn a_second_interruption_keeps_the_recovered_proofs() {
    // A retry merges the previous journal and re-parks the *layered*
    // record — a second interruption before any write cannot strand the
    // first journal's proven ownership.
    let home = TempHome::new("second-interruption");
    home.write("extra.txt", "declared\n");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extra.txt"),
        content: "declared\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    let committed: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/kit.json")).unwrap();
    let extra = committed["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .position(|a| a["path"] == "extra.txt")
        .expect("extra artifact");
    assert_eq!(
        committed["artifacts"][extra]["applied"],
        serde_json::json!("unwritten")
    );

    // First interruption: a reinstall recreated the deleted file, its
    // journal proving the write (baseline absent), then crashed.
    fs::remove_file(home.path().join("extra.txt")).unwrap();
    let mut journal = committed.clone();
    journal["artifacts"][extra]["applied"] = serde_json::json!("written");
    journal["artifacts"][extra]["original"] = serde_json::Value::Null;
    journal["artifacts"][extra]["written"] = serde_json::json!("declared\n");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    home.write_engine(".ahe/pending/kit.json", &journal.to_string());
    home.write("extra.txt", "declared\n");

    // The retry runs to completion — its layered park carried the
    // recovered proof through, so the committed record knows the file
    // is engine-owned even though this apply wrote nothing.
    install_bundle(home.path(), &manifest).expect("retry");
    uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert!(
        !home.exists("extra.txt"),
        "the recovered write's proof survives the re-park"
    );
}

#[test]
fn a_reinstall_retry_keeps_the_committed_baseline() {
    // A matching journal must not make a reinstall take the resume
    // baseline path: the committed record's `original` — absent file —
    // is the restore anchor, not the file's mid-install contents.
    let home = TempHome::new("reinstall-baseline");
    let bundle = bundle(
        "kit",
        &["claude"],
        vec![
            hook(HookEvent::Stop, "a.sh"),
            hook(HookEvent::SessionStart, "b.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    // User removes one entry; a reinstall parks its journal, writes the
    // entry back, then crashes before committing.
    let mut doc: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    doc["hooks"].as_object_mut().unwrap().remove("SessionStart");
    home.write(
        ".claude/settings.json",
        &serde_json::to_string_pretty(&doc).unwrap(),
    );
    let journal = fs::read_to_string(home.path().join(".ahe/bundles/kit.json")).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    home.write_engine(".ahe/pending/kit.json", &journal);

    install_bundle(home.path(), &bundle).expect("retry reinstall");
    uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert!(
        !home.exists(".claude/settings.json"),
        "the engine-created file is removed, not restored to mid-install bytes"
    );
}

#[test]
fn a_first_proven_write_replaces_projected_contributions() {
    // An unproven mark's contribution list is a *projection* of the plan,
    // not evidence: the first proven write replaces it with the delta it
    // demonstrably added, or uninstall would strip user-owned entries the
    // projection happened to name.
    let home = TempHome::new("projected-contribs");
    let bundle = bundle(
        "kit",
        &["claude"],
        vec![
            hook(HookEvent::Stop, "a.sh"),
            hook(HookEvent::SessionStart, "b.sh"),
        ],
    );
    install_bundle(home.path(), &bundle).expect("install");
    // Committed state as an interrupted first install's resume left it:
    // unprovable `Unknown` with the plan's projected contributions.
    let committed = home.path().join(".ahe/bundles/kit.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    for artifact in record["artifacts"].as_array_mut().unwrap() {
        artifact["applied"] = serde_json::json!("unknown");
    }
    home.write_engine(".ahe/bundles/kit.json", &record.to_string());
    // The user — the file's de-facto owner — removes one entry; the
    // reinstall writes it back. That write is the first *proven*
    // ownership and may claim only its own delta.
    let mut doc: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    doc["hooks"].as_object_mut().unwrap().remove("SessionStart");
    home.write(
        ".claude/settings.json",
        &serde_json::to_string_pretty(&doc).unwrap(),
    );
    install_bundle(home.path(), &bundle).expect("reinstall");

    uninstall_bundle(home.path(), "kit").expect("uninstall");
    let after: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    assert!(
        after["hooks"]["Stop"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "the user-owned hook survives: {after}"
    );
    assert!(
        after["hooks"]
            .get("SessionStart")
            .is_none_or(|v| v.as_array().is_some_and(|a| a.is_empty())),
        "only the proven delta is removed: {after}"
    );
}

#[test]
fn a_rolled_back_write_never_confers_ownership() {
    // A write the rollback reverted leaves no proof: the journal marks
    // it Unwritten, so a user's later file carrying the same bytes is
    // never claimed as engine work.
    let home = TempHome::new("reverted-mark");
    // The second artifact cannot merge — `x` is a scalar — so the apply
    // writes extra.txt, fails, and rolls the write back.
    home.write("doc.json", r#"{"x": 5}"#);
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![
        Artifact {
            path: PathBuf::from("extra.txt"),
            content: "engine\n".to_owned(),
            mode: WriteMode::Create,
        },
        Artifact {
            path: PathBuf::from("doc.json"),
            content: r#"{"y": 1}"#.to_owned(),
            mode: WriteMode::JsonMerge { at: "x".to_owned() },
        },
    ];
    let _ = install_bundle(home.path(), &manifest);
    assert!(!home.exists("extra.txt"), "rollback reverted the write");

    // The pending record — if any survived — must not carry a stale
    // Written mark; then the user's own matching file is safe.
    home.write("extra.txt", "engine\n");
    let report = uninstall_bundle(home.path(), "kit").unwrap_or_default();
    assert!(
        home.exists("extra.txt"),
        "the user's matching file is preserved: {report:?}"
    );
    assert_eq!(home.read("extra.txt"), "engine\n");
}

#[test]
fn a_failed_commit_journals_the_revert() {
    // A ledger write that fails after the apply must journal its
    // restore like an apply-time rollback — otherwise a reverted
    // artifact keeps a `Written` mark and a user's later identical
    // file is deleted as engine work.
    let home = TempHome::new("commit-revert-journal");
    // The ledger destination can never be made private — the commit
    // fails after the apply and the journaled restore must run.
    home.write(".ahe/bundles", "not a directory\n");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extra.txt"),
        content: "engine\n".to_owned(),
        mode: WriteMode::Create,
    }];
    assert!(matches!(
        install_bundle(home.path(), &manifest),
        Err(InstallError::Ledger { .. })
    ));
    assert!(!home.exists("extra.txt"), "the restore reverted the write");

    // The user later creates the identical file — the journal no
    // longer claims it.
    home.write("extra.txt", "engine\n");
    let report = uninstall_bundle(home.path(), "kit").unwrap_or_default();
    assert!(
        home.exists("extra.txt"),
        "the user's matching file survives: {report:?}"
    );
    assert_eq!(home.read("extra.txt"), "engine\n");
}

#[test]
fn a_reverted_retry_hands_back_the_established_proof() {
    // A retry's Intent shadows the only ownership mark; when that retry
    // is rolled back the journal must restore the shadowed proof —
    // not leave the record Unwritten while the engine's entries are
    // still on disk.
    let home = TempHome::new("revert-restores-proof");
    // An earlier interrupted install proved a two-entry merge into
    // conf.json; the user removed one entry, and the retry fails
    // mid-apply at the scalar merge.
    home.write("conf.json", "{\"mine\":{\"a\":1}}\n");
    home.write("doc.json", "{\"x\":5}\n");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![
        Artifact {
            path: PathBuf::from("conf.json"),
            content: "{\"a\":1,\"b\":2}".to_owned(),
            mode: WriteMode::JsonMerge {
                at: "mine".to_owned(),
            },
        },
        Artifact {
            path: PathBuf::from("doc.json"),
            content: "{\"y\":1}".to_owned(),
            mode: WriteMode::JsonMerge { at: "x".to_owned() },
        },
    ];
    // The first interrupted attempt leaves its journal; it now records
    // the earlier *proven* write of both merge entries.
    assert!(install_bundle(home.path(), &manifest).is_err());
    let mut journal: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/pending/kit.json")).unwrap();
    let conf = journal["artifacts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["path"] == "conf.json")
        .expect("conf artifact");
    conf["applied"] = serde_json::json!("written");
    conf["original"] = serde_json::json!("{\"mine\":{}}");
    conf["written"] = serde_json::json!("{\"mine\":{\"a\":1,\"b\":2}}");
    conf["contributions"] = serde_json::json!({"a": 1, "b": 2});
    home.write_engine(".ahe/pending/kit.json", &journal.to_string());

    // The retry fails the same way — but its rollback now hands the
    // record back to the proven mark instead of clearing it.
    assert!(install_bundle(home.path(), &manifest).is_err());
    uninstall_bundle(home.path(), "kit").expect("uninstall");
    let doc: serde_json::Value = serde_json::from_str(&home.read("conf.json")).unwrap();
    assert!(
        doc["mine"].as_object().is_some_and(|m| m.is_empty()),
        "the established proof still owns the entry it wrote: {doc}"
    );
}

#[test]
fn a_parked_revert_intent_reconciles_against_the_live_file() {
    // A crash inside the restore window leaves `applied: "reverting"`:
    // the file still carrying the write proves the revert never ran
    // (the claim stands and uninstall restores the baseline); the file
    // back at its baseline proves the revert completed (the claim
    // drops and nothing is undone).
    let home = TempHome::new("reverting-reconcile");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write(".claude/settings.json", before);
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    let written = record["artifacts"][0]["written"].clone();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/a4aa-core.json")).unwrap();

    // Case one: the crash landed before the target changed — live
    // bytes still equal the recorded write, so the ownership stands
    // and uninstall restores the recorded baseline.
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert_eq!(report.restored.len(), 1, "{report:?}");
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        before
    );

    // Case two: the revert completed before the crash — the file is
    // already at its baseline, so the dropped claim leaves it alone.
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    record["artifacts"][0]["written"] = written;
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert!(
        report.restored.is_empty() && report.removed.is_empty(),
        "{report:?}"
    );
    assert_eq!(
        fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        before
    );
}

#[test]
fn a_drift_retry_keeps_the_journal_proven_marks() {
    // Attempt 1 merges a.sh into settings, then a drifted merge target
    // stops the apply. The rollback skips settings because a host edit
    // preserving the entry landed in the window — the journal keeps the
    // proven `Written` mark. The drift retry re-registers baselines
    // from scratch; carrying the journal's proven evidence forward is
    // what keeps ownership of entries still on disk.
    let home = TempHome::new("drift-proof-carry");
    home.write(".claude/settings.json", "{\"hooks\":{}}\n");
    home.write("doc.json", "{\"mine\":{}}\n");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    let mut artifacts: Vec<Artifact> = (0..8)
        .map(|i| Artifact {
            path: PathBuf::from(format!("pad{i}.txt")),
            content: format!("pad {i}\n"),
            mode: WriteMode::Create,
        })
        .collect();
    artifacts.push(Artifact {
        path: PathBuf::from("doc.json"),
        content: "{\"c\":3}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "mine".to_owned(),
        },
    });
    manifest.artifacts = artifacts;

    let settings = home.path().join(".claude/settings.json");
    let doc = home.path().join("doc.json");
    let pending = home.path().join(".ahe/pending/kit.json");
    let drifter = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !pending.exists() && std::time::Instant::now() < deadline {
            std::hint::spin_loop();
        }
        // Drift the last merge target after registration — the apply
        // stops at its baseline check.
        fs::write(&doc, "{\"mine\":{\"x\":1}}\n").unwrap();
        // Then edit settings — preserving the bundle's entry — before
        // the rollback's restore reads it.
        while std::time::Instant::now() < deadline {
            if let Ok(text) = fs::read_to_string(&settings) {
                if text.contains("a.sh") {
                    let mut edited: serde_json::Value = serde_json::from_str(&text).unwrap();
                    edited["theme"] = serde_json::json!("dark");
                    fs::write(&settings, serde_json::to_string_pretty(&edited).unwrap()).unwrap();
                    return;
                }
            }
            std::hint::spin_loop();
        }
    });
    install_bundle(home.path(), &manifest).expect("install");
    drifter.join().unwrap();

    uninstall_bundle(home.path(), "kit").expect("uninstall");
    let after: serde_json::Value =
        serde_json::from_str(&home.read(".claude/settings.json")).unwrap();
    assert_eq!(after["theme"], serde_json::json!("dark"), "{after}");
    assert!(
        !after.to_string().contains("a.sh"),
        "the proven entry is removed: {after}"
    );
}

#[test]
fn a_baseline_drift_before_apply_reregisters_the_pending_record() {
    let home = TempHome::new("drift-reregister");
    home.write(
        ".claude/settings.json",
        "{\n  \"hooks\": {\"Stop\": []}\n}\n",
    );
    // The bundle and the host both want the host.sh guard; the bundle also
    // carries a.sh. Four whole-file targets ahead of the settings merge
    // widen the register→apply window the drifter must hit.
    let bundle = bundle(
        "a4aa-core",
        &["grok", "antigravity", "copilot", "cursor", "claude"],
        vec![
            hook(HookEvent::Stop, "host.sh"),
            hook(HookEvent::Stop, "a.sh"),
        ],
    );
    // The host edits the merge target in the window between the pending
    // record's registration and the apply reaching it — the baseline the
    // ledger just recorded is stale before a byte was written.
    let settings = home.path().join(".claude/settings.json");
    let pending = home.path().join(".ahe/pending/a4aa-core.json");
    let drifter = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !pending.exists() && std::time::Instant::now() < deadline {
            std::hint::spin_loop();
        }
        fs::write(
            settings,
            "{\n  \"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]}]}\n}\n",
        )
        .unwrap();
    });
    install_bundle(home.path(), &bundle).expect("install");
    drifter.join().unwrap();

    // The drift must have forced a re-registration: the committed ledger's
    // recorded original is the post-drift document, and the contribution
    // claims only what the bundle actually added — not the host's guard.
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    let artifact = ledger["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["path"] == ".claude/settings.json")
        .expect("settings artifact");
    assert!(
        artifact["original"].as_str().unwrap().contains("host.sh"),
        "ledger original predates the drift: {}",
        artifact["original"]
    );
    assert!(
        !serde_json::to_string(&artifact["contributions"])
            .unwrap()
            .contains("host.sh"),
        "ledger claims the host's own guard: {}",
        artifact["contributions"]
    );

    // Uninstall restores the re-registered baseline — the host edit that
    // raced the install survives, only the bundle's own entry is cut.
    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    let after = home.read(".claude/settings.json");
    assert!(after.contains("host.sh"), "{after}");
    assert!(!after.contains("a.sh"), "{after}");
}

#[cfg(unix)]
#[test]
fn a_redirected_ledger_directory_reads_and_writes_nothing() {
    let home = TempHome::new("ledger-link");
    let outside = TempHome::new("ledger-link-out");
    fs::create_dir_all(home.path().join(".ahe")).unwrap();
    std::os::unix::fs::symlink(outside.path(), home.path().join(".ahe/bundles")).unwrap();
    // A record planted behind the link claims nothing: no install sees it
    // as a committed bundle.
    outside.write(
        "planted.json",
        "{\"schema\":\"ahe.bundle.v1\",\"name\":\"planted\",\"artifacts\":[]}\n",
    );
    let bundle = bundle("planted", &["grok"], vec![hook(HookEvent::Stop, "a.sh")]);
    // Installing under the planted name is not an "already installed"
    // conflict — the ledger write itself is confined and must fail
    // rather than follow the link outside the root.
    let error = install_bundle(home.path(), &bundle).expect_err("confined write");
    assert!(matches!(error, InstallError::Ledger { .. }), "{error}");
    assert!(!outside.path().join("planted.json.new").exists());
    assert_eq!(
        fs::read_to_string(outside.path().join("planted.json")).unwrap(),
        "{\"schema\":\"ahe.bundle.v1\",\"name\":\"planted\",\"artifacts\":[]}\n"
    );
    // Uninstall reads through the same confinement — the planted record
    // stays untouched behind the link.
    let error = uninstall_bundle(home.path(), "planted").expect_err("confined read");
    assert!(
        matches!(error, UninstallError::LedgerRead { .. }),
        "{error}"
    );
}

#[test]
fn a_reinstalled_bundle_records_the_hooks_it_wrote_back() {
    // The host already carried the hook at first install — the merge
    // contributed nothing, so the record proves no ownership. The user
    // then removes the entry; the reinstall writes it back and must
    // record that newly owned contribution, or uninstall preserves a
    // hook the bundle demonstrably added.
    let home = TempHome::new("reinstall-owned");
    home.write(
        ".claude/settings.json",
        "{\n  \"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"a.sh\"}]}]}\n}\n",
    );
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("first install");
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    assert_eq!(
        ledger["artifacts"][0]["contributions"],
        serde_json::json!({}),
        "already-carried entries contribute nothing"
    );

    home.write(".claude/settings.json", "{\n  \"hooks\": {}\n}\n");
    install_bundle(home.path(), &bundle).expect("reinstall");
    assert!(home.read(".claude/settings.json").contains("a.sh"));
    let ledger: serde_json::Value =
        serde_json::from_str(&home.read(".ahe/bundles/a4aa-core.json")).unwrap();
    assert!(
        ledger["artifacts"][0]["contributions"]
            .to_string()
            .contains("a.sh"),
        "reinstall records the contribution it wrote back: {ledger}"
    );

    uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert!(
        !home.read(".claude/settings.json").contains("a.sh"),
        "uninstall removes the hook the reinstall owned: {}",
        home.read(".claude/settings.json")
    );
}

#[test]
fn a_crashed_install_keeps_the_evidence_it_recorded() {
    // A genuine pending record mid-apply: the first artifact's write
    // landed and was persisted (`applied: "written"` with its baseline)
    // before the crash — uninstall restores it rather than preserving a
    // hook it can prove the engine wrote.
    let home = TempHome::new("crash-evidence");
    let bundle = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &bundle).expect("install");
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    // The pending record as the per-write persist leaves it: the write
    // is proven, the merge contribution recorded, the baseline observed.
    record["artifacts"][0]["applied"] = serde_json::json!("written");
    record["artifacts"][0]["original"] = serde_json::Value::Null;
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/a4aa-core.json")).unwrap();
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );

    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    // The recorded baseline said the file did not exist — restore
    // removes the engine's write outright.
    assert_eq!(report.removed.len(), 1);
    assert!(report.ledger_removed);
    assert!(!home.exists(".claude/settings.json"));
    assert!(!home.exists(".ahe"));
}

#[test]
fn a_merge_rewriting_the_same_slot_conflicts() {
    // Two bundles writing different values into one scalar slot cannot
    // coexist — uninstalling either would restore the other's removed
    // write. The conflict is about the effective slot, not the values.
    let home = TempHome::new("slot-rewrite");
    let mut first = bundle(
        "first",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "s.sh")],
    );
    first.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":true}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    install_bundle(home.path(), &first).expect("first install");

    let mut second = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "t.sh")],
    );
    second.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":false}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    let error = install_bundle(home.path(), &second).expect_err("same slot must refuse");
    let InstallError::Conflicts(conflicts) = error else {
        panic!("expected conflicts, got {error}");
    };
    assert!(
        conflicts.contains(&BundleConflict::SharedEntries {
            path: home.path().join("conflict.json"),
            owner: "first".to_owned(),
        }),
        "{conflicts:?}"
    );

    // An ancestor merge that carries the subtree the first bundle owns
    // collides the same way.
    let mut ancestor = bundle(
        "third",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "u.sh")],
    );
    ancestor.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"hooks\":{\"enabled\":null}}".to_owned(),
        mode: WriteMode::JsonMerge { at: String::new() },
    }];
    let error = install_bundle(home.path(), &ancestor).expect_err("ancestor must refuse");
    assert!(matches!(error, InstallError::Conflicts(_)), "{error}");
}

#[test]
fn a_parked_revert_intent_resolves_against_the_retrys_restore_target() {
    // A retry's rollback restores the bytes *it* observed before
    // writing — which a host edit may have moved past the baseline the
    // first install recorded. A crash after that restore but before the
    // journal settles leaves `reverting` holding the retry's own
    // `revertBaseline`: live bytes equal to it prove the revert
    // completed, and the claim drops instead of "restoring" the stale
    // first baseline over the host's newer content.
    let home = TempHome::new("reverting-retry-baseline");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write(".claude/settings.json", before);
    let manifest = bundle(
        "a4aa-core",
        &["claude"],
        vec![hook(HookEvent::Stop, "a.sh")],
    );
    install_bundle(home.path(), &manifest).expect("install");
    let committed = home.path().join(".ahe/bundles/a4aa-core.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/a4aa-core.json")).unwrap();

    // The retry's pre-write view already carried a host SessionStart
    // hook — its restore target is not the first install's baseline —
    // and the crash lands after the restore put those bytes back.
    let retry_baseline = "{\n  \"hooks\": {\"Stop\": [], \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"user.sh\"}]}]}\n}\n";
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    record["artifacts"][0]["revertBaseline"] = serde_json::json!(retry_baseline);
    home.write_engine(
        ".ahe/pending/a4aa-core.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    home.write(".claude/settings.json", retry_baseline);
    let report = uninstall_bundle(home.path(), "a4aa-core").expect("uninstall");
    assert!(
        report.restored.is_empty() && report.removed.is_empty(),
        "the retry's own baseline proves the revert completed: {report:?}"
    );
    assert_eq!(home.read(".claude/settings.json"), retry_baseline);
}

#[test]
fn a_parked_revert_intent_on_foreign_bytes_follows_the_write_mode() {
    // A completed rollback drops a whole-file claim once a newer writer
    // replaced its bytes — a parked `reverting` mark resolves the same
    // way: foreign live bytes prove the Create content is gone, so the
    // claim drops rather than surviving on a readable replacement.
    let home = TempHome::new("reverting-foreign-create");
    let mut manifest = bundle("kit", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extra.txt"),
        content: "engine\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    let committed = home.path().join(".ahe/bundles/kit.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/kit.json")).unwrap();
    for artifact in record["artifacts"].as_array_mut().unwrap() {
        if artifact["path"] == "extra.txt" {
            artifact["applied"] = serde_json::json!("reverting");
        }
    }
    home.write_engine(
        ".ahe/pending/kit.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    home.write("extra.txt", "user\n");
    let report = uninstall_bundle(home.path(), "kit").expect("uninstall");
    assert_eq!(
        home.read("extra.txt"),
        "user\n",
        "the replacement a reverted whole-file write never owned survives: {report:?}"
    );
}

#[test]
fn a_reverted_pending_record_does_not_block_a_peer_bundle() {
    // A pending journal whose mark resolved `Unwritten` — a reverted
    // write — owns nothing on disk. Conflict checks read the resolved
    // state: the peer's merge onto the same path installs unimpeded.
    let home = TempHome::new("unwritten-pending-peer");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write(".claude/settings.json", before);
    let first = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &first).expect("install first");
    // Park the ledger as a pending journal whose revert already
    // resolved — the file is back at baseline, the mark is Unwritten.
    let mut record: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.path().join(".ahe/bundles/first.json")).unwrap(),
    )
    .unwrap();
    fs::remove_file(home.path().join(".ahe/bundles/first.json")).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("unwritten");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    home.write(".claude/settings.json", before);

    let second = bundle("second", &["claude"], vec![hook(HookEvent::Stop, "b.sh")]);
    install_bundle(home.path(), &second)
        .expect("a resolved-empty pending journal owns nothing to conflict over");
    assert!(
        home.exists(".ahe/bundles/second.json"),
        "second committed its ledger"
    );
}

#[test]
fn a_resolved_pending_mark_stays_resolved_through_a_peers_install() {
    // A crash left bundle "first" with a parked `reverting` mark whose
    // restore already completed — the file is back at the revert's own
    // baseline. A peer's install resolves that mark *durably* before it
    // writes: otherwise the peer's bytes re-creating the recorded write
    // would let a later uninstall of "first" resolve the stale mark as
    // `Written` and strip the peer's entries.
    let home = TempHome::new("persisted-resolution");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write(".claude/settings.json", before);
    let first = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &first).expect("install first");

    // Simulate the crash after the revert restored the baseline: the
    // pending journal holds `reverting` with the attempt's own target.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/first.json")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    record["artifacts"][0]["revertBaseline"] = serde_json::json!(before);
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    home.write(".claude/settings.json", before);

    // The peer installs the identical hook — its write reproduces the
    // bytes the first bundle's `written` recorded.
    let second = bundle("second", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &second).expect("peer installs over a journal that resolved empty");

    // The parked journal was rewritten durably to its resolved mark —
    // a stale `reverting` cannot resurrect once the peer has written.
    let parked: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.path().join(".ahe/pending/first.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(parked["artifacts"][0]["applied"], "unwritten", "{parked:?}");

    // Uninstalling the first bundle must not reclaim the peer's hook.
    let report = uninstall_bundle(home.path(), "first").expect("uninstall first");
    assert!(
        report.restored.is_empty() && report.removed.is_empty(),
        "{report:?}"
    );
    let live = home.read(".claude/settings.json");
    assert!(live.contains("a.sh"), "the peer's hook survives: {live}");
}

#[test]
fn a_journal_scan_error_fails_the_peer_check_closed() {
    // A pending directory that cannot be listed is not an empty journal
    // set — treating the scan error as "no claims" would let a peer
    // install write past evidence it could not see. The install fails
    // closed instead.
    let home = TempHome::new("journal-scan-error");
    home.write(".ahe/pending", "not a directory\n");
    let manifest = bundle(
        "peer",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "s.sh")],
    );
    let error = install_bundle(home.path(), &manifest)
        .expect_err("an unlistable pending dir must refuse the install");
    assert!(matches!(error, InstallError::Ledger { .. }), "{error}");
    assert!(!home.exists(".claude/settings.json"));
    assert!(
        bundle_conflicts(home.path(), &manifest).is_err(),
        "the read-only conflict preview fails closed the same way"
    );
}

#[test]
#[cfg(unix)]
fn an_unreadable_journal_fails_the_peer_check_closed() {
    // An unreadable pending journal cannot speak for its claims, but
    // silently skipping it would let a peer write paths an unresolved
    // mark may still own. The read error fails the install closed; a
    // readable journal then blocks the peer on its real claim.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("journal-read-error");
    let mut first = bundle(
        "first",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "s.sh")],
    );
    first.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":true}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    install_bundle(home.path(), &first).expect("first install");
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(
        home.path().join(".ahe/bundles/first.json"),
        home.path().join(".ahe/pending/first.json"),
    )
    .unwrap();
    fs::set_permissions(
        home.path().join(".ahe/pending/first.json"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    let mut second = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "t.sh")],
    );
    second.artifacts = vec![Artifact {
        path: PathBuf::from("other.json"),
        content: "{}".to_owned(),
        mode: WriteMode::Create,
    }];
    let error = install_bundle(home.path(), &second)
        .expect_err("an unreadable journal must not read as empty");
    assert!(matches!(error, InstallError::Ledger { .. }), "{error}");
    assert!(!home.exists("other.json"));

    // Readable again, the journal's proven claim holds the path.
    fs::set_permissions(
        home.path().join(".ahe/pending/first.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    second.artifacts = vec![Artifact {
        path: PathBuf::from("conflict.json"),
        content: "{\"enabled\":false}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    let error = install_bundle(home.path(), &second).expect_err("the journal's claim must refuse");
    assert!(matches!(error, InstallError::Conflicts(_)), "{error}");
}

#[test]
#[cfg(unix)]
fn an_unreadable_parked_journal_fails_uninstall_closed() {
    // A committed ledger beside a pending journal of the same name — an
    // interrupted reinstall — merges the journal's evidence. A journal
    // that cannot be read must fail closed rather than uninstall from
    // the committed record alone and drop what the journal proves.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("journal-uninstall-closed");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    let committed = home.read(".ahe/bundles/first.json");
    home.write_engine(".ahe/pending/first.json", &committed);
    fs::set_permissions(
        home.path().join(".ahe/pending/first.json"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    let error =
        uninstall_bundle(home.path(), "first").expect_err("an unreadable journal must fail closed");
    assert!(
        matches!(error, UninstallError::LedgerRead { .. }),
        "{error}"
    );
    // The evidence survived — the install is still described.
    assert!(home.exists(".ahe/bundles/first.json"));
    assert!(home.exists(".claude/settings.json"));
}

#[test]
#[cfg(unix)]
fn an_unreadable_target_keeps_the_revert_mark_parked() {
    // A transient read error must not settle a parked `reverting` mark
    // as `Written`: while the target cannot be read the mark keeps
    // claiming the path against overlapping writes — and nothing
    // persists the half-answer — then the readable file resolves the
    // revert for real and the peer's install goes through.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("reverting-unreadable");
    let before = "{\n  \"hooks\": {\"Stop\": []}\n}\n";
    home.write("doc.json", before);
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("doc.json"),
        content: "{\"hooks\":{\"Stop\":[{\"command\":\"a.sh\"}]}}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];
    install_bundle(home.path(), &manifest).expect("install");

    // Simulate the crash after the revert restored the baseline but
    // before the journal settled: parked `reverting` with its target,
    // live file already at that baseline.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/first.json")).unwrap();
    {
        let artifact = record["artifacts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|a| a["path"] == "doc.json")
            .expect("doc.json artifact");
        artifact["applied"] = serde_json::json!("reverting");
        artifact["revertBaseline"] = serde_json::json!(before);
    }
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    home.write("doc.json", before);

    // The peer's hook lands on a different key so only `doc.json` can
    // conflict.
    let mut peer = bundle(
        "second",
        &["claude"],
        vec![hook(HookEvent::SessionStart, "b.sh")],
    );
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("doc.json"),
        content: "{\"hooks\":{\"Stop\":[{\"command\":\"b.sh\"}]}}".to_owned(),
        mode: WriteMode::JsonMerge {
            at: "hooks".to_owned(),
        },
    }];

    // While the target cannot be read the unresolved mark claims the
    // path — the peer's overlapping write is refused.
    fs::set_permissions(
        home.path().join("doc.json"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    assert!(
        install_bundle(home.path(), &peer).is_err(),
        "an unresolved mark must block the peer's overlapping write"
    );
    // Nothing cemented the half-answer — the journal still says
    // `reverting`, not a settled `written`.
    let parked: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.path().join(".ahe/pending/first.json")).unwrap(),
    )
    .unwrap();
    let artifact = parked["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"] == "doc.json")
        .expect("doc.json artifact");
    assert_eq!(artifact["applied"], "reverting", "{parked:?}");

    // Readable again, the mark resolves to its real outcome — the
    // completed revert owns nothing, and the peer installs.
    fs::set_permissions(
        home.path().join("doc.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    install_bundle(home.path(), &peer).expect("a completed revert claims nothing");
}

#[test]
#[cfg(unix)]
fn an_unresolved_journal_mark_refuses_uninstall_until_it_reads() {
    // A pending journal whose mark cannot reconcile — the target will
    // not read — is evidence the merge cannot prove or disprove. The
    // uninstall must refuse rather than restore on the committed record
    // alone and delete the journal: a retry resolves the mark once the
    // target reads again.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("unresolved-journal");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    // An interrupted reinstall parked a journal holding an `intent`
    // mark — the write intent was persisted, its outcome never was.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let artifact_path = record["artifacts"][0]["path"].as_str().unwrap().to_owned();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["written"] = serde_json::json!("intent-write");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );

    // While the mark's target cannot be read the journal cannot be
    // resolved — uninstall refuses and keeps every record.
    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let error = uninstall_bundle(home.path(), "first")
        .expect_err("an unresolved journal mark must refuse the uninstall");
    assert!(matches!(error, UninstallError::Restore { .. }), "{error}");
    assert!(home.exists(".ahe/bundles/first.json"));
    assert!(home.exists(".ahe/pending/first.json"));

    // Readable again, the mark resolves — the intent never landed —
    // and the uninstall finishes against all the evidence.
    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    uninstall_bundle(home.path(), "first").expect("retry uninstalls once the mark resolves");
    assert!(!home.exists(".ahe/bundles/first.json"));
    assert!(!home.exists(".ahe/pending/first.json"));
}

#[test]
#[cfg(unix)]
fn an_unresolved_pending_record_refuses_uninstall_until_it_reads() {
    // The same rule when the pending record is the only record: a
    // parked mark is proof the restore cannot evaluate, so the
    // uninstall refuses rather than acting on a partial picture and
    // clearing the record.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("unresolved-pending");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    // Move the committed ledger into the pending slot with a parked
    // `intent` mark — an install that never committed.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::remove_file(&committed).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let artifact_path = record["artifacts"][0]["path"].as_str().unwrap().to_owned();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["written"] = serde_json::json!("intent-write");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );

    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let error = uninstall_bundle(home.path(), "first")
        .expect_err("an unresolved pending mark must refuse the uninstall");
    assert!(matches!(error, UninstallError::Restore { .. }), "{error}");
    assert!(home.exists(".ahe/pending/first.json"));

    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    uninstall_bundle(home.path(), "first").expect("retry uninstalls once the mark resolves");
    assert!(!home.exists(".ahe/pending/first.json"));
}

#[test]
fn a_revert_mark_on_a_gone_target_resolves() {
    // A parked `reverting` mark whose target is gone — directory and
    // all — still resolves: absence is the completed revert's outcome,
    // and there is no directory entry left to confirm. The claim must
    // not wedge the path against a peer.
    let home = TempHome::new("reverting-gone-dir");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    // Park the ledger as a pending journal mid-revert, then drop the
    // whole target directory.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::remove_file(&committed).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    fs::remove_dir_all(home.path().join(".claude")).unwrap();

    let peer = bundle("second", &["claude"], vec![hook(HookEvent::Stop, "b.sh")]);
    install_bundle(home.path(), &peer)
        .expect("a gone target resolves the mark — nothing to confirm");
    assert!(home.exists(".ahe/bundles/second.json"));
}

#[test]
#[cfg(unix)]
fn an_untrusted_pending_journal_refuses_uninstall() {
    // A pending journal beside the committed ledger that fails the
    // owner-only custody check is evidence, not absence: restoring on
    // the committed record alone and deleting the journal would leave
    // hooks an interrupted reinstall wrote with no recovery record.
    // The uninstall refuses before either record or any artifact is
    // touched.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("untrusted-journal");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    let committed = home.read(".ahe/bundles/first.json");
    home.write_engine(".ahe/pending/first.json", &committed);
    fs::set_permissions(
        home.path().join(".ahe/pending/first.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let error = uninstall_bundle(home.path(), "first")
        .expect_err("an untrusted journal must refuse the uninstall");
    assert!(
        matches!(error, UninstallError::UntrustedLedger { .. }),
        "{error}"
    );
    assert!(home.exists(".ahe/bundles/first.json"));
    assert!(home.exists(".ahe/pending/first.json"));
    assert!(home.exists(".claude/settings.json"));

    // Custody restored, the uninstall settles both records.
    fs::set_permissions(
        home.path().join(".ahe/pending/first.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    uninstall_bundle(home.path(), "first").expect("a trusted journal uninstalls with the ledger");
    assert!(!home.exists(".ahe/bundles/first.json"));
    assert!(!home.exists(".ahe/pending/first.json"));
}

#[test]
#[cfg(unix)]
fn a_reinstall_refuses_while_its_journal_holds_an_unresolved_mark() {
    // A parked `reverting` mark whose target still will not read is
    // evidence the merge cannot safely fold: merging and rewriting the
    // journal over it would discard the mark's shadowed proof and its
    // rollback baseline. The same-bundle install refuses before the
    // journal or any artifact is touched — a retry resolves the mark
    // once the target reads again.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("reinstall-unresolved");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let artifact_path = record["artifacts"][0]["path"].as_str().unwrap().to_owned();
    record["artifacts"][0]["applied"] = serde_json::json!("reverting");
    record["artifacts"][0]["revertBaseline"] = serde_json::json!("baseline");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );

    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let before = fs::read_to_string(home.path().join(".ahe/pending/first.json")).unwrap();
    let error = install_bundle(home.path(), &manifest)
        .expect_err("an unresolved mark must refuse the reinstall");
    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(error, InstallError::Pending { .. }), "{error}");
    // The journal was neither merged nor rewritten — the mark's
    // evidence survived untouched.
    assert_eq!(
        fs::read_to_string(home.path().join(".ahe/pending/first.json")).unwrap(),
        before
    );

    // Readable again, the mark resolves and the reinstall proceeds.
    let report =
        install_bundle(home.path(), &manifest).expect("a retry installs once the mark resolves");
    assert!(report.reinstalled);
    assert!(!home.exists(".ahe/pending/first.json"));
}

#[test]
fn a_revert_mark_resolves_when_the_targets_parent_chain_is_gone() {
    // The target's whole subtree vanished — possibly an unsynced
    // rename. Before the claim may clear, reconcile syncs the nearest
    // existing confined ancestor holding the missing entry; the mark
    // then resolves and stops claiming the path for the peer.
    let home = TempHome::new("reverting-gone-chain");
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("deep/nested/extra.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");

    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    fs::rename(&committed, home.path().join(".ahe/pending/first.json")).unwrap();
    {
        let artifact = record["artifacts"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|a| a["path"] == "deep/nested/extra.json")
            .expect("extra artifact");
        artifact["applied"] = serde_json::json!("reverting");
    }
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );
    fs::remove_dir_all(home.path().join("deep")).unwrap();

    let mut peer = bundle("second", &["claude"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("deep/nested/extra.json"),
        content: "peer\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &peer)
        .expect("the missing chain resolves through its nearest ancestor");
    assert_eq!(home.read("deep/nested/extra.json"), "peer\n");
}

#[test]
#[cfg(unix)]
fn a_reinstall_refuses_to_replace_an_untrusted_ledger() {
    // A committed ledger that fails custody is not "absent": the ledger
    // scan drops it, and a fresh install would overwrite the only
    // rollback baseline an uninstall could use with bytes the bundle
    // itself wrote — a later uninstall would then leave the hooks in
    // place. The install refuses before the journal or any artifact is
    // touched.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("untrusted-ledger-reinstall");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    let ledger = home.path().join(".ahe/bundles/first.json");
    let before = fs::read_to_string(&ledger).unwrap();
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o644)).unwrap();

    // The preview reports the same refusal the install enforces.
    let conflicts = bundle_conflicts(home.path(), &manifest).expect("conflicts preview");
    assert!(
        conflicts
            .iter()
            .any(|c| matches!(c, BundleConflict::UntrustedLedger { .. })),
        "{conflicts:?}"
    );

    let error = install_bundle(home.path(), &manifest)
        .expect_err("an unprovable committed ledger must refuse the reinstall");
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        matches!(error, InstallError::Conflicts(ref conflicts)
            if conflicts.iter().any(|c| matches!(c, BundleConflict::UntrustedLedger { .. }))),
        "{error}"
    );
    // The baseline record survived untouched and no journal was parked.
    assert_eq!(fs::read_to_string(&ledger).unwrap(), before);
    assert!(!home.exists(".ahe/pending/first.json"));

    // Custody restored, the same reinstall is idempotent.
    let report = install_bundle(home.path(), &manifest).expect("trusted ledger reinstalls");
    assert!(report.reinstalled);
}

#[test]
#[cfg(unix)]
fn a_non_regular_pending_record_fails_instead_of_hanging() {
    // A pending record that is not a regular file — a FIFO with no
    // writer — must fail the custody check on the opened handle. A
    // blocking open plus a blind read would park the whole bundle store
    // on a pipe that never delivers a byte.
    let home = TempHome::new("fifo-journal");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    let pending = home.path().join(".ahe/pending/first.json");
    fs::create_dir_all(pending.parent().unwrap()).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&pending)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    let error = uninstall_bundle(home.path(), "first")
        .expect_err("a FIFO journal refuses instead of hanging");
    assert!(
        matches!(error, UninstallError::UntrustedLedger { .. }),
        "{error}"
    );
}

#[test]
fn a_reinstall_drops_the_journal_only_after_the_record_is_confirmed() {
    // A stray journal beside an equal committed ledger is the previous
    // commit's crash window: the reinstall confirms the ledger's entry
    // before the journal may go, then reports idempotent success with
    // the record intact.
    let home = TempHome::new("reinstall-journal-confirm");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    let committed = home.path().join(".ahe/bundles/first.json");
    let record = fs::read_to_string(&committed).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    home.write_engine(".ahe/pending/first.json", &record);

    let report = install_bundle(home.path(), &manifest).expect("idempotent reinstall");
    assert!(report.reinstalled);
    assert!(home.exists(".ahe/bundles/first.json"));
    assert!(
        !home.exists(".ahe/pending/first.json"),
        "the journal goes only once the ledger entry is confirmed"
    );
}

#[test]
#[cfg(unix)]
fn an_install_beneath_a_search_only_ancestor_initializes() {
    // Directory confirmation covers entries the engine could have
    // created — an ancestor granting traversal without directory
    // listing is outside that reach and must not refuse the install.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("search-only-ancestor");
    let gate = home.path().join("gate");
    let root = gate.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o111)).unwrap();

    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    let result = install_bundle(&root, &manifest);
    fs::set_permissions(&gate, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        result.is_ok(),
        "install beneath a search-only ancestor: {result:?}"
    );
    assert!(root.join(".ahe/bundles/first.json").exists());
}

/// Whether this home's filesystem resolves paths case-insensitively —
/// the case-rename gate only diverges from the directory scan there.
#[cfg(unix)]
fn case_insensitive(home: &TempHome) -> bool {
    let upper = home.path().join("case-probe.TMP");
    fs::write(&upper, "x").unwrap();
    let insensitive = home.path().join("case-probe.tmp").exists();
    let _ = fs::remove_file(upper);
    insensitive
}

#[test]
#[cfg(unix)]
fn a_case_renamed_ledger_still_governs_the_reinstall() {
    // A case-only rename hides a proven ledger from the `.json` scan
    // filter on a case-insensitive filesystem while the direct path
    // still resolves to it. Discarding that validated record lets a
    // "fresh" install record the bundle's own applied bytes as the
    // pre-install baseline — an uninstall would then keep the hooks it
    // should remove. The proven record must govern reinstall detection.
    let home = TempHome::new("case-renamed-ledger");
    if !case_insensitive(&home) {
        return;
    }
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    let ledger = home.path().join(".ahe/bundles/first.json");
    let baseline = fs::read_to_string(&ledger).unwrap();
    fs::rename(&ledger, home.path().join(".ahe/bundles/first.JSON")).unwrap();

    let report = install_bundle(home.path(), &manifest)
        .expect("the proven record still governs the reinstall");
    assert!(report.reinstalled);
    assert_eq!(
        fs::read_to_string(&ledger).unwrap(),
        baseline,
        "the first install's baselines survive the case-renamed record"
    );

    // The recorded absent baseline still lets uninstall remove the file.
    uninstall_bundle(home.path(), "first").expect("uninstall");
    assert!(!home.exists("extras/owned.json"));
}

#[test]
#[cfg(unix)]
fn a_case_renamed_ledger_still_conflicts_with_a_different_plan() {
    // The same proven record the scan misses must also speak for
    // conflict checking: a different plan under this name is the
    // "installed with different content" refusal, not a clean slate.
    let home = TempHome::new("case-renamed-conflict");
    if !case_insensitive(&home) {
        return;
    }
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    fs::rename(
        home.path().join(".ahe/bundles/first.json"),
        home.path().join(".ahe/bundles/first.JSON"),
    )
    .unwrap();

    let changed = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "b.sh")]);
    let conflicts = bundle_conflicts(home.path(), &changed).expect("conflicts preview");
    assert!(
        conflicts
            .iter()
            .any(|c| matches!(c, BundleConflict::AlreadyInstalled { .. })),
        "{conflicts:?}"
    );
    let error = install_bundle(home.path(), &changed)
        .expect_err("a different plan under the renamed record refuses");
    assert!(
        matches!(error, InstallError::Conflicts(ref conflicts)
            if conflicts.iter().any(|c| matches!(c, BundleConflict::AlreadyInstalled { .. }))),
        "{error}"
    );
}

#[test]
#[cfg(unix)]
fn a_conflicts_preview_reports_an_unprovable_pending_journal() {
    // A same-name journal the pending scan drops — a non-regular file,
    // or bytes custody or provenance cannot clear — still blocks the
    // install, which reads the path directly. The preview must report
    // that blocker instead of a clean bill.
    let home = TempHome::new("preview-journal-blocker");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    let pending = home.path().join(".ahe/pending/first.json");
    fs::create_dir_all(pending.parent().unwrap()).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&pending)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    let conflicts = bundle_conflicts(home.path(), &manifest).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::UntrustedLedger { path, .. } if *path == pending
        )),
        "{conflicts:?}"
    );

    // A readable journal that fails provenance blocks the same way.
    fs::remove_file(&pending).unwrap();
    home.write_engine(".ahe/pending/first.json", "not a ledger");
    let conflicts = bundle_conflicts(home.path(), &manifest).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::UntrustedLedger { path, .. } if *path == pending
        )),
        "{conflicts:?}"
    );
}

#[test]
#[cfg(unix)]
fn a_case_renamed_ledger_still_blocks_a_peers_overlapping_claim() {
    // The case-renamed record the `.json` scan misses must claim its
    // paths against *every* bundle, not just recover on the same-name
    // direct read: a peer installing over `first`'s recorded ownership
    // would pass preview, write the path, then lose it when `first`
    // later uninstalls.
    let home = TempHome::new("case-renamed-peer");
    if !case_insensitive(&home) {
        return;
    }
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    fs::rename(
        home.path().join(".ahe/bundles/first.json"),
        home.path().join(".ahe/bundles/first.JSON"),
    )
    .unwrap();

    // A peer claiming one of `first`'s recorded paths must see the
    // owner in the preview and refuse the install the same way.
    let mut peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "peer\n".to_owned(),
        mode: WriteMode::Create,
    }];
    let owned = home.path().join("extras/owned.json");
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { path, owner }
                if *path == owned && owner == "first"
        )),
        "{conflicts:?}"
    );
    let error = install_bundle(home.path(), &peer)
        .expect_err("a peer claiming the renamed record's paths refuses");
    assert!(
        matches!(error, InstallError::Conflicts(ref conflicts)
        if conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { owner, .. } if owner == "first"
        ))),
        "{error}"
    );
    // The refused peer wrote nothing over `first`'s file.
    assert_eq!(home.read("extras/owned.json"), "owned\n");
}

#[test]
#[cfg(unix)]
fn a_case_renamed_pending_record_still_claims_its_paths_for_peers() {
    // The pending scan shares the case-alias rule: an interrupted
    // install's journal renamed `first.json` -> `first.JSON` still
    // proves `first`'s marks, so a peer claiming the same path sees
    // the owner instead of racing a rollback record it could not see.
    let home = TempHome::new("case-renamed-pending-peer");
    if !case_insensitive(&home) {
        return;
    }
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");

    // An interrupted attempt's journal — proven `written` marks —
    // parked under a case-renamed name, with no committed record left
    // to speak for the path.
    let committed = home.read(".ahe/bundles/first.json");
    fs::remove_file(home.path().join(".ahe/bundles/first.json")).unwrap();
    home.write_engine(".ahe/pending/first.json", &committed);
    fs::rename(
        home.path().join(".ahe/pending/first.json"),
        home.path().join(".ahe/pending/first.JSON"),
    )
    .unwrap();

    let mut peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "peer\n".to_owned(),
        mode: WriteMode::Create,
    }];
    let owned = home.path().join("extras/owned.json");
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { path, owner }
                if *path == owned && owner == "first"
        )),
        "{conflicts:?}"
    );
}

#[test]
#[cfg(unix)]
fn a_conflicts_preview_reports_an_unresolved_journal_mark() {
    // A same-name journal whose parked mark cannot settle — here the
    // mark's target will not read — refuses the install with
    // `InstallError::Pending`. The preview must report that blocker:
    // a matching plan previewing clean against evidence the install
    // refuses on is how interrupted writes get silently overwritten.
    use std::os::unix::fs::PermissionsExt;
    let home = TempHome::new("preview-unresolved-mark");
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");

    // The committed record parked as the pending journal carrying an
    // `intent` mark — an interrupted attempt the reconcile must settle
    // against the live file before it may be merged or rewritten.
    let committed = home.path().join(".ahe/bundles/first.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&committed).unwrap()).unwrap();
    fs::remove_file(&committed).unwrap();
    fs::create_dir_all(home.path().join(".ahe/pending")).unwrap();
    let artifact_path = record["artifacts"][0]["path"].as_str().unwrap().to_owned();
    record["artifacts"][0]["applied"] = serde_json::json!("intent");
    record["artifacts"][0]["written"] = serde_json::json!("intent-write");
    let journal = home.path().join(".ahe/pending/first.json");
    home.write_engine(
        ".ahe/pending/first.json",
        &serde_json::to_string_pretty(&record).unwrap(),
    );

    // While the mark's target cannot be read the journal cannot be
    // resolved: the install refuses and the preview reports the same
    // journal and target.
    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let conflicts = bundle_conflicts(home.path(), &manifest).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::PendingJournal { path, target }
                if *path == journal && *target == PathBuf::from(&artifact_path)
        )),
        "{conflicts:?}"
    );
    let error = install_bundle(home.path(), &manifest)
        .expect_err("the same unresolved evidence refuses the install");
    assert!(matches!(error, InstallError::Pending { .. }), "{error}");

    // Readable again, the mark resolves against the live file and the
    // matching plan no longer previews a journal blocker.
    fs::set_permissions(
        home.path().join(&artifact_path),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let conflicts = bundle_conflicts(home.path(), &manifest).expect("conflicts preview");
    assert!(
        !conflicts
            .iter()
            .any(|c| matches!(c, BundleConflict::PendingJournal { .. })),
        "{conflicts:?}"
    );
}

/// Whether this home's filesystem resolves a Unicode name fold — the
/// KELVIN SIGN in `s\u{212a}ills` standing for `skills` — to the same
/// entry. The alias gate only diverges from the exact-name read where
/// the filesystem equates the spellings.
#[cfg(unix)]
fn folds_unicode_names(home: &TempHome) -> bool {
    let kelvin = home.path().join("fold-probe-s\u{212a}ills.tmp");
    fs::write(&kelvin, "x").unwrap();
    let folds = home.path().join("fold-probe-skills.tmp").exists();
    let _ = fs::remove_file(kelvin);
    folds
}

#[test]
#[cfg(unix)]
fn a_unicode_aliased_ledger_still_claims_its_paths_for_peers() {
    // The alias proof is filesystem entry identity, not ASCII case: a
    // ledger renamed `skills.json` -> `s\u{212a}ills.json` (KELVIN
    // SIGN) escapes ASCII-only case matching while the canonical path
    // still resolves to the same entry. Its claims must reach every
    // peer or an install passes over ownership it cannot see.
    let home = TempHome::new("unicode-aliased-ledger");
    if !folds_unicode_names(&home) {
        return;
    }
    let mut manifest = bundle("skills", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");
    fs::rename(
        home.path().join(".ahe/bundles/skills.json"),
        home.path().join(".ahe/bundles/s\u{212a}ills.json"),
    )
    .unwrap();

    let mut peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "peer\n".to_owned(),
        mode: WriteMode::Create,
    }];
    let owned = home.path().join("extras/owned.json");
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { path, owner }
                if *path == owned && owner == "skills"
        )),
        "{conflicts:?}"
    );
    let error = install_bundle(home.path(), &peer)
        .expect_err("a peer claiming the aliased record's paths refuses");
    assert!(
        matches!(error, InstallError::Conflicts(ref conflicts)
        if conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { owner, .. } if owner == "skills"
        ))),
        "{error}"
    );
    // The refused peer wrote nothing over `skills`' file.
    assert_eq!(home.read("extras/owned.json"), "owned\n");
}

#[test]
#[cfg(unix)]
fn a_unicode_aliased_pending_record_still_claims_its_paths_for_peers() {
    // The pending scan shares the entry-identity alias proof: an
    // interrupted install's journal renamed `skills.json` ->
    // `s\u{212a}ills.json` still proves `skills`' marks, so a peer
    // claiming the same path sees the owner instead of racing a
    // rollback record it could not see.
    let home = TempHome::new("unicode-aliased-pending-peer");
    if !folds_unicode_names(&home) {
        return;
    }
    let mut manifest = bundle("skills", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "owned\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");

    // An interrupted attempt's journal — proven `written` marks —
    // parked under a Unicode-aliased name, with no committed record
    // left to speak for the path.
    let committed = home.read(".ahe/bundles/skills.json");
    fs::remove_file(home.path().join(".ahe/bundles/skills.json")).unwrap();
    home.write_engine(".ahe/pending/skills.json", &committed);
    fs::rename(
        home.path().join(".ahe/pending/skills.json"),
        home.path().join(".ahe/pending/s\u{212a}ills.json"),
    )
    .unwrap();

    let mut peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "peer\n".to_owned(),
        mode: WriteMode::Create,
    }];
    let owned = home.path().join("extras/owned.json");
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { path, owner }
                if *path == owned && owner == "skills"
        )),
        "{conflicts:?}"
    );
}

#[test]
#[cfg(unix)]
fn an_aliased_artifact_path_still_conflicts_with_the_owner() {
    // Ownership attaches to the destination a path resolves to, not
    // its spelling: on a case-insensitive filesystem a peer's
    // `extras/Owned.json` is the owner's `extras/owned.json`. A
    // string-equal check would let the peer install identical bytes
    // over the claim — preview clean, install accepted — then the
    // owner's uninstall removes the file the peer depends on.
    let home = TempHome::new("aliased-artifact-path");
    if !case_insensitive(&home) {
        return;
    }
    let mut manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    manifest.artifacts = vec![Artifact {
        path: PathBuf::from("extras/owned.json"),
        content: "shared\n".to_owned(),
        mode: WriteMode::Create,
    }];
    install_bundle(home.path(), &manifest).expect("install");

    // Identical Create bytes are the bypass: the peer's plan matches
    // the file it would overwrite, so only the destination's identity
    // can still prove the collision.
    let mut peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    peer.artifacts = vec![Artifact {
        path: PathBuf::from("extras/Owned.json"),
        content: "shared\n".to_owned(),
        mode: WriteMode::Create,
    }];
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { owner, .. } if owner == "first"
        )),
        "{conflicts:?}"
    );
    let error = install_bundle(home.path(), &peer)
        .expect_err("a peer claiming the owner's destination refuses");
    assert!(
        matches!(error, InstallError::Conflicts(ref conflicts)
        if conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { owner, .. } if owner == "first"
        ))),
        "{error}"
    );

    // The claim survives the owner's file disappearing: the record
    // still names the destination its uninstall will remove, which on
    // this filesystem is the peer's file.
    fs::remove_file(home.path().join("extras/owned.json")).unwrap();
    let conflicts = bundle_conflicts(home.path(), &peer).expect("conflicts preview");
    assert!(
        conflicts.iter().any(|c| matches!(
            c,
            BundleConflict::OwnedByBundle { owner, .. } if owner == "first"
        )),
        "{conflicts:?}"
    );

    // The refused peer wrote nothing, and the owner's uninstall removes
    // exactly its own destination — under either spelling the
    // filesystem equates.
    uninstall_bundle(home.path(), "first").expect("uninstall");
    assert!(!home.exists("extras/owned.json"));
    assert!(!home.exists("extras/Owned.json"));
}

#[test]
#[cfg(unix)]
fn a_resolvable_case_variant_still_fails_the_scan_closed() {
    // The variant gate proves *whether* an entry can stand for a
    // canonical record before its bytes may abort the scan — it never
    // excuses a read failure at a path a canonical name still resolves
    // to. On a case-insensitive filesystem `backup.json` reaches
    // `backup.JSON`, so an unreadable entry there may be hiding the
    // record and the scan fails closed.
    let home = TempHome::new("resolvable-variant-fails-closed");
    if !case_insensitive(&home) {
        return;
    }
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    let variant = home.path().join(".ahe/bundles/backup.JSON");
    fs::write(&variant, [0xffu8, 0xfe, 0x00]).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&variant, fs::Permissions::from_mode(0o600)).unwrap();

    let peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    assert!(
        bundle_conflicts(home.path(), &peer).is_err(),
        "an unreadable record at a resolvable canonical path must not preview clean"
    );
    assert!(
        install_bundle(home.path(), &peer).is_err(),
        "an unreadable record at a resolvable canonical path must not install"
    );
}

#[test]
#[cfg(unix)]
fn an_unrelated_case_variant_never_blocks_the_scan() {
    // On a case-sensitive filesystem `backup.JSON` is nobody's
    // canonical record — it cannot resolve from `backup.json` — so its
    // unreadable bytes must not abort preview or install over records
    // it does not alias: absent, or filed as a separate entry.
    let home = TempHome::new("unrelated-case-variant");
    if case_insensitive(&home) {
        return;
    }
    let manifest = bundle("first", &["claude"], vec![hook(HookEvent::Stop, "a.sh")]);
    install_bundle(home.path(), &manifest).expect("install");
    let variant = home.path().join(".ahe/bundles/backup.JSON");
    fs::write(&variant, [0xffu8, 0xfe, 0x00]).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&variant, fs::Permissions::from_mode(0o600)).unwrap();

    let peer = bundle("second", &["codex"], vec![hook(HookEvent::Stop, "b.sh")]);
    bundle_conflicts(home.path(), &peer)
        .expect("an absent canonical name makes the variant nobody's record");
    install_bundle(home.path(), &peer)
        .expect("an absent canonical name makes the variant nobody's record");

    // `backup.json` existing as a *separate* file keeps the variant
    // unrelated the same way — the canonical name belongs to its own
    // entry, not to `backup.JSON`.
    fs::remove_file(home.path().join(".ahe/bundles/backup.JSON")).unwrap();
    home.write(".ahe/bundles/backup.json", "not a ledger");
    fs::write(&variant, [0xffu8, 0xfe, 0x00]).unwrap();
    fs::set_permissions(&variant, fs::Permissions::from_mode(0o600)).unwrap();
    bundle_conflicts(home.path(), &peer)
        .expect("a distinct canonical entry keeps the variant unclaimable");
    install_bundle(home.path(), &peer)
        .expect("a distinct canonical entry keeps the variant unclaimable");
}
