//! Cross-harness capability bundles.
//!
//! A [`Bundle`] is one named manifest — a set of [`HookDecl`]s plus the
//! harness targets to install them on — validated once, lowered through
//! [`super::adapt`] per target and written by [`super::apply::apply_plan`].
//! The layer adds three guarantees on top of plan application:
//!
//! - **manifest validation** — [`Bundle::validate`] reports every issue in
//!   one pass: an unsafe bundle name, empty/duplicate/unknown targets, and
//!   empty or duplicate hook declarations;
//! - **conflict reporting** — [`bundle_conflicts`] describes what installing
//!   would collide with *before* a byte is written: an already-installed
//!   bundle with different content, a foreign file on an owner-scoped path,
//!   another installed bundle claiming the same artifact, shared merge
//!   entries across two bundles, or a host document that cannot be merged;
//! - **residue-free uninstall** — [`install_bundle`] records a ledger under
//!   `.ahe/bundles/` with every artifact's pre-install bytes, and
//!   [`uninstall_bundle`] removes exactly the bundle's own contributions:
//!   host hooks, config keys and JSONC comments are restored byte-for-byte,
//!   foreign edits made after the install are preserved, and a second
//!   uninstall is a no-op.

use super::apply::{
    apply_plan, parse_document, read_existing, with_trailing_newline, write_atomic,
};
use super::{adapt, harnesses, Artifact, HookDecl, InstallationPlan, SupportEntry, WriteMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Installed-bundle records live under `<home>/.ahe/bundles/<name>.json`.
const LEDGER_DIR: &str = ".ahe/bundles";
const LEDGER_SCHEMA: &str = "ahe.bundle.v1";

// ------------------------------ manifest ----------------------------------

/// One cross-harness capability package: an identity, the harness targets
/// to install on and the hook declarations applied to each of them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bundle {
    /// Bundle identity — the ledger name and the conflict-report key.
    pub name: String,
    /// Harness catalog names ([`harnesses::named`]); the same hooks are
    /// adapted onto every target's surface.
    pub targets: Vec<String>,
    /// Capability declarations shared by every target.
    pub hooks: Vec<HookDecl>,
    /// Extra target-independent artifacts the bundle owns outright —
    /// binding specs, generated scripts or other files the lowered hooks
    /// reference. They ride the same conflict report, ledger and
    /// residue-free uninstall as adapted hook artifacts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
}

/// A bundle name becomes a ledger file name, so it must be filename-safe:
/// ASCII alphanumeric lead, then alphanumerics plus `.`, `-` and `_`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

impl Bundle {
    /// Every manifest issue, in one pass — an empty list is a valid bundle.
    pub fn validate(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if !valid_name(&self.name) {
            issues.push(format!(
                "bundle name {:?} is empty or unsafe for a ledger file name",
                self.name
            ));
        }
        if self.targets.is_empty() {
            issues.push("bundle declares no harness targets".to_owned());
        }
        let mut targets = BTreeSet::new();
        for target in &self.targets {
            if !targets.insert(target.as_str()) {
                issues.push(format!("duplicate harness target {target:?}"));
            } else if harnesses::named(target).is_none() {
                issues.push(format!("unknown harness target {target:?}"));
            }
        }
        if self.hooks.is_empty() {
            issues.push("bundle carries no hooks".to_owned());
        }
        if let Err(message) = super::validate(&self.hooks) {
            issues.push(message.to_owned());
        }
        let mut artifact_paths = BTreeSet::new();
        for artifact in &self.artifacts {
            if !artifact_paths.insert(artifact.path.clone()) {
                issues.push(format!(
                    "duplicate bundle artifact {}",
                    artifact.path.display()
                ));
            }
        }
        let mut hooks = BTreeSet::new();
        for hook in &self.hooks {
            if !hooks.insert((
                hook.event.kebab_name(),
                hook.command.clone(),
                hook.matcher.clone(),
            )) {
                issues.push(format!(
                    "duplicate hook {} for command {:?}",
                    hook.event.kebab_name(),
                    hook.command
                ));
            }
        }
        issues
    }

    /// Lower the bundle onto every resolved target: artifacts concatenate
    /// and support entries are prefixed with the harness name so the
    /// cross-harness capability report stays attributable.
    pub fn plan(&self) -> Result<InstallationPlan, Vec<String>> {
        let issues = self.validate();
        if !issues.is_empty() {
            return Err(issues);
        }
        let mut plan = InstallationPlan::default();
        for target in &self.targets {
            let harness = harnesses::named(target).expect("validated target");
            let sub = adapt(&harness.surface, &self.hooks);
            plan.artifacts.extend(sub.artifacts);
            plan.report
                .extend(sub.report.into_iter().map(|entry| SupportEntry {
                    item: format!("{target}.{}", entry.item),
                    support: entry.support,
                    note: entry.note,
                }));
        }
        plan.artifacts.extend(self.artifacts.iter().cloned());
        Ok(plan)
    }
}

// ------------------------------ conflicts ---------------------------------

/// What installing a bundle would collide with. Every variant is reported
/// before any byte is written; [`install_bundle`] refuses on a non-empty
/// conflict list so the host can surface the prompt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BundleConflict {
    /// This bundle name is already installed with different content —
    /// uninstall it first or pick another name.
    AlreadyInstalled { name: String },
    /// An owner-scoped artifact file exists with content neither the
    /// bundle nor any ledger explains; installing would overwrite it.
    ForeignFile { path: PathBuf },
    /// Another installed bundle's ledger already claims this artifact
    /// path — uninstalling either would break the other.
    OwnedByBundle { path: PathBuf, owner: String },
    /// Another installed bundle merged the same entries into this shared
    /// document; removing either bundle's contributions would strip
    /// hooks both bundles claim.
    SharedEntries { path: PathBuf, owner: String },
    /// The existing host document cannot be read or parsed, so the merge
    /// could not be verified.
    UnreadableHostDocument { path: PathBuf, message: String },
}

impl fmt::Display for BundleConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleConflict::AlreadyInstalled { name } => write!(
                f,
                "bundle {name:?} is already installed with different content"
            ),
            BundleConflict::ForeignFile { path } => write!(
                f,
                "{} exists with foreign content an install would overwrite",
                path.display()
            ),
            BundleConflict::OwnedByBundle { path, owner } => write!(
                f,
                "{} is owned by installed bundle {owner:?}",
                path.display()
            ),
            BundleConflict::SharedEntries { path, owner } => write!(
                f,
                "{} already carries entries claimed by installed bundle {owner:?}",
                path.display()
            ),
            BundleConflict::UnreadableHostDocument { path, message } => {
                write!(f, "cannot merge {}: {message}", path.display())
            }
        }
    }
}

/// Conflicts installing `bundle` under `root` would hit — computed against
/// the current files and every installed bundle's ledger, without writing.
pub fn bundle_conflicts(root: &Path, bundle: &Bundle) -> Result<Vec<BundleConflict>, Vec<String>> {
    let plan = bundle.plan()?;
    Ok(conflicts_for(root, bundle, &plan))
}

fn conflicts_for(root: &Path, bundle: &Bundle, plan: &InstallationPlan) -> Vec<BundleConflict> {
    let mut conflicts = Vec::new();
    let ledgers = load_ledgers(root);
    if let Some(own) = ledgers.iter().find(|ledger| ledger.name == bundle.name) {
        if own.fingerprint() != fingerprint(plan) {
            conflicts.push(BundleConflict::AlreadyInstalled {
                name: bundle.name.clone(),
            });
        }
    }
    for artifact in &plan.artifacts {
        let path = root.join(&artifact.path);
        let mut claimed = false;
        for ledger in ledgers.iter().filter(|ledger| ledger.name != bundle.name) {
            let Some(recorded) = ledger
                .artifacts
                .iter()
                .find(|recorded| recorded.path == artifact.path.to_string_lossy())
            else {
                continue;
            };
            claimed = true;
            match (&artifact.mode, &recorded.mode) {
                (WriteMode::JsonMerge { .. }, WriteMode::JsonMerge { .. }) => {
                    if fragments_overlap(&artifact.content, &recorded.fragment) {
                        conflicts.push(BundleConflict::SharedEntries {
                            path: path.clone(),
                            owner: ledger.name.clone(),
                        });
                    }
                }
                _ => conflicts.push(BundleConflict::OwnedByBundle {
                    path: path.clone(),
                    owner: ledger.name.clone(),
                }),
            }
        }
        match &artifact.mode {
            WriteMode::Create => match read_existing(&path) {
                Ok(Some(text)) if text != with_trailing_newline(&artifact.content) && !claimed => {
                    conflicts.push(BundleConflict::ForeignFile { path });
                }
                Ok(_) => {}
                Err(source) => conflicts.push(BundleConflict::UnreadableHostDocument {
                    path,
                    message: source.to_string(),
                }),
            },
            WriteMode::JsonMerge { .. } => match read_existing(&path) {
                Ok(Some(text)) => {
                    if let Err(message) = parse_document(&text) {
                        conflicts.push(BundleConflict::UnreadableHostDocument { path, message });
                    }
                }
                Ok(None) => {}
                Err(source) => conflicts.push(BundleConflict::UnreadableHostDocument {
                    path,
                    message: source.to_string(),
                }),
            },
        }
    }
    conflicts
}

/// Whether two merge fragments claim any of the same entries — recursive
/// for objects, membership for arrays, equality for scalars.
fn fragments_overlap(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        serde_json::from_str::<Value>(a),
        serde_json::from_str::<Value>(b),
    ) else {
        return false;
    };
    values_overlap(&a, &b)
}

fn values_overlap(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => ma.iter().any(|(key, value)| {
            mb.get(key)
                .is_some_and(|other| values_overlap(value, other))
        }),
        (Value::Array(la), Value::Array(lb)) => la.iter().any(|item| lb.contains(item)),
        _ => a == b,
    }
}

// ------------------------------- ledger -----------------------------------

/// What an installed bundle left on disk, per artifact — enough to remove
/// exactly its own contributions later.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerArtifact {
    path: String,
    mode: WriteMode,
    /// The artifact content as installed (the merge fragment or file body).
    fragment: String,
    /// The host bytes before this bundle installed, `None` when absent.
    #[serde(default)]
    original: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ledger {
    schema: String,
    name: String,
    #[serde(default)]
    artifacts: Vec<LedgerArtifact>,
}

impl Ledger {
    /// The (path, mode, fragment) identity of an install — a reinstall of
    /// the same plan is idempotent, a different plan under the same name
    /// is a conflict.
    fn fingerprint(&self) -> Vec<(String, WriteMode, String)> {
        let mut fingerprint: Vec<_> = self
            .artifacts
            .iter()
            .map(|artifact| {
                (
                    artifact.path.clone(),
                    artifact.mode.clone(),
                    artifact.fragment.clone(),
                )
            })
            .collect();
        fingerprint.sort();
        fingerprint
    }
}

fn fingerprint(plan: &InstallationPlan) -> Vec<(String, WriteMode, String)> {
    let mut fingerprint: Vec<_> = plan
        .artifacts
        .iter()
        .map(|artifact: &Artifact| {
            (
                artifact.path.to_string_lossy().into_owned(),
                artifact.mode.clone(),
                artifact.content.clone(),
            )
        })
        .collect();
    fingerprint.sort();
    fingerprint
}

fn ledger_path(root: &Path, name: &str) -> PathBuf {
    root.join(LEDGER_DIR).join(format!("{name}.json"))
}

/// Every installed bundle's ledger — records that fail to load are not
/// installed bundles this layer can reason about, so they claim nothing.
fn load_ledgers(root: &Path) -> Vec<Ledger> {
    let Ok(entries) = fs::read_dir(root.join(LEDGER_DIR)) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .filter_map(|text| serde_json::from_str::<Ledger>(&text).ok())
        .filter(|ledger| ledger.schema == LEDGER_SCHEMA)
        .collect()
}

// ------------------------------- install ----------------------------------

#[derive(Debug)]
pub struct InstallReport {
    pub name: String,
    /// `true` when the same bundle was already installed — applying the
    /// plan again is byte-idempotent and the original ledger (holding the
    /// pre-first-install bytes) is kept.
    pub reinstalled: bool,
    pub apply: super::apply::ApplyReport,
    /// The resolved plan: artifacts plus per-target support entries.
    pub plan: InstallationPlan,
    pub ledger: PathBuf,
}

#[derive(Debug)]
pub enum InstallError {
    /// The manifest is invalid — the issue list from [`Bundle::validate`].
    Invalid(Vec<String>),
    /// Non-empty conflict list from [`bundle_conflicts`]; nothing was
    /// written.
    Conflicts(Vec<BundleConflict>),
    /// A target file could not be read while capturing pre-install state.
    Read { path: PathBuf, source: io::Error },
    /// The transactional apply failed and rolled back its own writes.
    Apply(super::apply::ApplyError),
    /// The plan applied but the ledger could not be written; the restore
    /// of captured originals was attempted and `unrestored` lists the
    /// files that could not be put back.
    Ledger {
        path: PathBuf,
        source: io::Error,
        unrestored: Vec<String>,
    },
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallError::Invalid(issues) => write!(f, "invalid bundle: {}", issues.join("; ")),
            InstallError::Conflicts(conflicts) => {
                write!(f, "bundle conflicts: ")?;
                for (index, conflict) in conflicts.iter().enumerate() {
                    if index > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{conflict}")?;
                }
                Ok(())
            }
            InstallError::Read { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            InstallError::Apply(error) => write!(f, "{error}"),
            InstallError::Ledger {
                path,
                source,
                unrestored,
            } if unrestored.is_empty() => {
                write!(f, "cannot write bundle ledger {}: {source}", path.display())
            }
            InstallError::Ledger {
                path,
                source,
                unrestored,
            } => write!(
                f,
                "cannot write bundle ledger {}: {source}; restore failed: {}",
                path.display(),
                unrestored.join("; ")
            ),
        }
    }
}

impl std::error::Error for InstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            InstallError::Read { source, .. } | InstallError::Ledger { source, .. } => Some(source),
            InstallError::Apply(error) => error.source(),
            _ => None,
        }
    }
}

/// Validate, conflict-check and install `bundle` under `root`.
///
/// A fresh install captures every artifact's pre-install bytes, applies
/// the plan transactionally and records the ledger. Reinstalling the
/// identical plan is byte-idempotent and keeps the first ledger — its
/// recorded originals are the pre-first-install state uninstall needs.
pub fn install_bundle(root: &Path, bundle: &Bundle) -> Result<InstallReport, InstallError> {
    let plan = bundle.plan().map_err(InstallError::Invalid)?;
    let conflicts = conflicts_for(root, bundle, &plan);
    if !conflicts.is_empty() {
        return Err(InstallError::Conflicts(conflicts));
    }
    let ledger_file = ledger_path(root, &bundle.name);
    let reinstalled = load_ledgers(root)
        .iter()
        .any(|ledger| ledger.name == bundle.name && ledger.fingerprint() == fingerprint(&plan));

    let mut artifacts = Vec::with_capacity(plan.artifacts.len());
    for artifact in &plan.artifacts {
        let path = root.join(&artifact.path);
        let original = read_existing(&path).map_err(|source| InstallError::Read {
            path: path.clone(),
            source,
        })?;
        artifacts.push(LedgerArtifact {
            path: artifact.path.to_string_lossy().into_owned(),
            mode: artifact.mode.clone(),
            fragment: artifact.content.clone(),
            original,
        });
    }

    let apply = apply_plan(root, &plan).map_err(InstallError::Apply)?;
    if reinstalled {
        return Ok(InstallReport {
            name: bundle.name.clone(),
            reinstalled: true,
            apply,
            plan,
            ledger: ledger_file,
        });
    }

    let ledger = Ledger {
        schema: LEDGER_SCHEMA.to_owned(),
        name: bundle.name.clone(),
        artifacts,
    };
    let text = serde_json::to_string_pretty(&ledger).unwrap_or_else(|_| "{}".to_owned()) + "\n";
    if let Err(source) = write_atomic(&ledger_file, &text) {
        // The plan applied but cannot be uninstalled — put the captured
        // originals back rather than leave residue without a record.
        let mut unrestored = Vec::new();
        for artifact in ledger.artifacts.iter().rev() {
            let path = root.join(&artifact.path);
            let outcome = match artifact.original.as_deref() {
                Some(original) => write_atomic(&path, original),
                None => match fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error),
                },
            };
            if let Err(error) = outcome {
                unrestored.push(format!("{}: {error}", path.display()));
            }
        }
        return Err(InstallError::Ledger {
            path: ledger_file,
            source,
            unrestored,
        });
    }
    Ok(InstallReport {
        name: bundle.name.clone(),
        reinstalled: false,
        apply,
        plan,
        ledger: ledger_file,
    })
}

// ------------------------------- uninstall ---------------------------------

#[derive(Debug, Default)]
pub struct UninstallReport {
    /// Files restored to their recorded pre-install bytes.
    pub restored: Vec<PathBuf>,
    /// Files removed because the bundle created them.
    pub removed: Vec<PathBuf>,
    /// Drifted files rewritten without the bundle's entries — foreign
    /// post-install edits are preserved, so the original bytes do not
    /// apply.
    pub rewritten: Vec<PathBuf>,
    /// Files already carrying none of the bundle's content.
    pub unchanged: Vec<PathBuf>,
    /// Whether the bundle ledger itself was removed.
    pub ledger_removed: bool,
}

#[derive(Debug)]
pub enum UninstallError {
    /// The name is not a safe ledger file name.
    InvalidName { name: String },
    /// A ledger exists but cannot be read — uninstalling blind would lose
    /// the recorded originals.
    LedgerRead { path: PathBuf, source: io::Error },
    /// A ledger exists but is not a recognized bundle record.
    LedgerParse { path: PathBuf, message: String },
    /// At least one artifact could not be restored; the ledger is kept so
    /// a retry can finish the job. Already-restored files are unaffected.
    Restore { failures: Vec<String> },
}

impl fmt::Display for UninstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UninstallError::InvalidName { name } => {
                write!(f, "bundle name {name:?} is not a safe ledger file name")
            }
            UninstallError::LedgerRead { path, source } => {
                write!(f, "cannot read bundle ledger {}: {source}", path.display())
            }
            UninstallError::LedgerParse { path, message } => {
                write!(
                    f,
                    "cannot parse bundle ledger {}: {message}",
                    path.display()
                )
            }
            UninstallError::Restore { failures } => {
                write!(f, "uninstall restore failed: {}", failures.join("; "))
            }
        }
    }
}

impl std::error::Error for UninstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UninstallError::LedgerRead { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Remove `name`'s contributions under `root`. Idempotent: a bundle that
/// is not installed uninstalls to an empty report. Files the bundle
/// created are removed; host documents lose exactly the bundle's entries —
/// originals are restored byte-for-byte when nothing else changed, and
/// foreign post-install edits are preserved otherwise. The ledger is kept
/// only when a restore fails, so a retry can finish.
pub fn uninstall_bundle(root: &Path, name: &str) -> Result<UninstallReport, UninstallError> {
    if !valid_name(name) {
        return Err(UninstallError::InvalidName {
            name: name.to_owned(),
        });
    }
    let ledger_file = ledger_path(root, name);
    let Some(text) = read_existing(&ledger_file).map_err(|source| UninstallError::LedgerRead {
        path: ledger_file.clone(),
        source,
    })?
    else {
        return Ok(UninstallReport::default());
    };
    let ledger: Ledger =
        serde_json::from_str(&text).map_err(|error| UninstallError::LedgerParse {
            path: ledger_file.clone(),
            message: error.to_string(),
        })?;
    if ledger.schema != LEDGER_SCHEMA {
        return Err(UninstallError::LedgerParse {
            path: ledger_file,
            message: format!("unrecognized ledger schema {:?}", ledger.schema),
        });
    }

    let mut report = UninstallReport::default();
    let mut failures = Vec::new();
    for artifact in ledger.artifacts.iter().rev() {
        let path = root.join(&artifact.path);
        match restore_artifact(&path, artifact) {
            Ok(Outcome::Restored) => report.restored.push(path),
            Ok(Outcome::Removed) => report.removed.push(path),
            Ok(Outcome::Rewritten) => report.rewritten.push(path),
            Ok(Outcome::Unchanged) => report.unchanged.push(path),
            Err(message) => failures.push(format!("{}: {message}", path.display())),
        }
    }
    if !failures.is_empty() {
        return Err(UninstallError::Restore { failures });
    }

    match fs::remove_file(&ledger_file) {
        Ok(()) => report.ledger_removed = true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(UninstallError::Restore {
                failures: vec![format!(
                    "cannot remove ledger {}: {source}",
                    ledger_file.display()
                )],
            });
        }
    }
    // Leave no empty state directories behind — `remove_dir` succeeds only
    // when the directory is already empty.
    let bundles_dir = root.join(LEDGER_DIR);
    if fs::remove_dir(&bundles_dir).is_ok() {
        let _ = fs::remove_dir(root.join(".ahe"));
    }
    Ok(report)
}

enum Outcome {
    Restored,
    Removed,
    Rewritten,
    Unchanged,
}

fn restore_artifact(path: &Path, artifact: &LedgerArtifact) -> Result<Outcome, String> {
    let current = read_existing(path).map_err(|error| format!("cannot read: {error}"))?;
    match &artifact.mode {
        WriteMode::Create => match (current, artifact.original.as_deref()) {
            (None, _) => Ok(Outcome::Unchanged),
            (Some(current), Some(original)) if current == original => Ok(Outcome::Unchanged),
            (Some(_), Some(original)) => write_atomic(path, original)
                .map(|()| Outcome::Restored)
                .map_err(|error| error.to_string()),
            (Some(_), None) => fs::remove_file(path)
                .map(|()| Outcome::Removed)
                .map_err(|error| error.to_string()),
        },
        WriteMode::JsonMerge { at } => {
            let Some(current_text) = current else {
                // The whole document is already gone — foreign cleanup;
                // none of the bundle's entries remain.
                return Ok(Outcome::Unchanged);
            };
            let current_value = parse_document(&current_text)
                .map_err(|message| format!("cannot parse document: {message}"))?;
            let fragment: Value = serde_json::from_str(&artifact.fragment)
                .map_err(|error| format!("recorded fragment is invalid: {error}"))?;
            let original_value = artifact
                .original
                .as_deref()
                .map(parse_document)
                .transpose()
                .map_err(|message| format!("recorded original is invalid: {message}"))?;
            let restored = restore_document(&current_value, at, &fragment, original_value.as_ref());
            if restored == current_value {
                return Ok(Outcome::Unchanged);
            }
            match (artifact.original.as_deref(), original_value.as_ref()) {
                (Some(original_text), Some(original_value)) if restored == *original_value => {
                    // Nothing foreign drifted — restore the host bytes
                    // exactly, comments and layout included.
                    write_atomic(path, original_text)
                        .map(|()| Outcome::Restored)
                        .map_err(|error| error.to_string())
                }
                _ => {
                    if artifact.original.is_none() && restored == Value::Object(Map::new()) {
                        // The bundle created this document and nothing
                        // foreign remains.
                        return fs::remove_file(path)
                            .map(|()| Outcome::Removed)
                            .map_err(|error| error.to_string());
                    }
                    let mut rendered = serde_json::to_string_pretty(&restored)
                        .map_err(|error| error.to_string())?;
                    rendered.push('\n');
                    write_atomic(path, &rendered)
                        .map(|()| Outcome::Rewritten)
                        .map_err(|error| error.to_string())
                }
            }
        }
    }
}

/// Remove `fragment`'s contributions under `at` in `current`, restoring
/// `original` values for slots the fragment owned. Entries not claimed by
/// the fragment — including anything added after the install — are kept.
fn restore_document(
    current: &Value,
    at: &str,
    fragment: &Value,
    original: Option<&Value>,
) -> Value {
    let segments: Vec<&str> = at
        .split('.')
        .filter(|segment| !segment.is_empty())
        .collect();
    restore_path(current, &segments, fragment, original)
        .unwrap_or_else(|| Value::Object(Map::new()))
}

fn restore_path(
    current: &Value,
    segments: &[&str],
    fragment: &Value,
    original: Option<&Value>,
) -> Option<Value> {
    if segments.is_empty() {
        return restore_node(current, fragment, original);
    }
    let Some(map) = current.as_object() else {
        return Some(current.clone());
    };
    let original_map = original.and_then(Value::as_object);
    let mut out = Map::new();
    for (key, value) in map {
        if key == segments[0] {
            let child_original = original_map.and_then(|m| m.get(key));
            if let Some(child) = restore_path(value, &segments[1..], fragment, child_original) {
                out.insert(key.clone(), child);
            }
        } else {
            out.insert(key.clone(), value.clone());
        }
    }
    if out.is_empty() && original_map.is_none() {
        None
    } else {
        Some(Value::Object(out))
    }
}

/// The value a node should hold after the fragment's contribution is
/// removed — `None` drops the key entirely. `original` is what the slot
/// held before install (`None` = the merge created it).
fn restore_node(current: &Value, fragment: &Value, original: Option<&Value>) -> Option<Value> {
    match (current, fragment) {
        (Value::Object(current_map), Value::Object(fragment_map)) => {
            let original_map = original.and_then(Value::as_object);
            let mut out = Map::new();
            for (key, value) in current_map {
                match fragment_map.get(key) {
                    Some(fragment_value) => {
                        if let Some(restored) = restore_node(
                            value,
                            fragment_value,
                            original_map.and_then(|m| m.get(key)),
                        ) {
                            out.insert(key.clone(), restored);
                        }
                    }
                    // Not claimed by the fragment — host content, kept.
                    None => {
                        out.insert(key.clone(), value.clone());
                    }
                }
            }
            if out.is_empty() && original_map.is_none() {
                None
            } else {
                Some(Value::Object(out))
            }
        }
        (Value::Array(current_items), Value::Array(fragment_items)) => {
            let kept: Vec<Value> = current_items
                .iter()
                .filter(|item| !fragment_items.contains(item))
                .cloned()
                .collect();
            if kept.is_empty() && original.is_none() {
                None
            } else {
                Some(Value::Array(kept))
            }
        }
        _ => {
            if current == fragment {
                // The fragment's value is still in place — revert to
                // whatever the original had (or drop the key).
                original.cloned()
            } else {
                // Changed after install — foreign content, kept.
                Some(current.clone())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn restore(current: Value, fragment: Value, original: Option<Value>) -> Value {
        restore_document(&current, "hooks", &fragment, original.as_ref())
    }

    #[test]
    fn restore_removes_only_the_fragments_own_entries() {
        let original = serde_json::json!({
            "theme": "dark",
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"command": "host.sh"}]}]}
        });
        let current = serde_json::json!({
            "theme": "dark",
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"command": "host.sh"}]},
                    {"hooks": [{"type": "command", "command": "a.sh"}]}
                ],
                "Stop": [{"hooks": [{"type": "command", "command": "b.sh"}]}]
            }
        });
        let fragment = serde_json::json!({
            "PreToolUse": [{"hooks": [{"type": "command", "command": "a.sh"}]}],
            "Stop": [{"hooks": [{"type": "command", "command": "b.sh"}]}]
        });
        assert_eq!(restore(current, fragment, Some(original.clone())), original);
    }

    #[test]
    fn restore_preserves_foreign_entries_added_after_install() {
        let original = serde_json::json!({"hooks": {}});
        let current = serde_json::json!({
            "hooks": {
                "Stop": [
                    {"hooks": [{"command": "a.sh"}]},
                    {"hooks": [{"command": "foreign.sh"}]}
                ]
            },
            "extra": true
        });
        let fragment = serde_json::json!({"Stop": [{"hooks": [{"command": "a.sh"}]}]});
        assert_eq!(
            restore(current, fragment, Some(original)),
            serde_json::json!({
                "hooks": {"Stop": [{"hooks": [{"command": "foreign.sh"}]}]},
                "extra": true
            })
        );
    }

    #[test]
    fn restore_reverts_a_scalar_the_merge_overwrote() {
        let original = serde_json::json!({"hooks": {"enabled": false}});
        let current = serde_json::json!({"hooks": {"enabled": true}});
        let fragment = serde_json::json!({"enabled": true});
        assert_eq!(
            restore(current, fragment.clone(), Some(original.clone())),
            original
        );
        // A scalar changed after install is foreign — kept, not reverted.
        let drifted = serde_json::json!({"hooks": {"enabled": "custom"}});
        assert_eq!(restore(drifted.clone(), fragment, Some(original)), drifted);
    }

    #[test]
    fn restore_drops_subtrees_the_merge_created() {
        let current = serde_json::json!({"keep": 1, "a": {"b": {"x": 1}}});
        let fragment = serde_json::json!({"x": 1});
        assert_eq!(
            restore_document(&current, "a.b", &fragment, None),
            serde_json::json!({"keep": 1})
        );
    }

    #[test]
    fn bundle_names_stay_filename_safe() {
        for name in ["core", "a4aa-hooks_v2.1", "X"] {
            assert!(valid_name(name), "{name}");
        }
        for name in ["", "../x", "a/b", "a\\b", ".hidden", "-x", "a b"] {
            assert!(!valid_name(name), "{name:?}");
        }
    }
}
