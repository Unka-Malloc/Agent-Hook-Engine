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
    apply_plan_prepared, list_confined, mutated_but_unconfirmed, parse_document, prepare_targets,
    read_confined, read_stat_confined, remove_confined, remove_dir_confined, render_document,
    same_entry, stat_confined, sync_parent_confined, with_trailing_newline, write_confined,
    Applied, PreparedTarget, WriteStage,
};
use super::{
    adapt, harnesses, scope_relative, Artifact, HookDecl, HookSurface, InstallationPlan,
    SupportEntry, WriteMode, LEDGER_DIR, PENDING_DIR,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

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
    /// A ledger record is filed under this bundle's name but fails
    /// custody or provenance — the ledger scan drops it, so installing
    /// over it would replace the only rollback baseline with bytes the
    /// bundle itself wrote. The install refuses.
    UntrustedLedger { path: PathBuf, message: String },
    /// This bundle's own pending journal still carries a mid-attempt
    /// mark no reconcile could settle — a target that will not read, or
    /// a revert whose directory entry could not be confirmed. The
    /// install refuses on the same evidence, so the preview reports the
    /// journal and the blocked target instead of clearing the plan.
    PendingJournal { path: PathBuf, target: PathBuf },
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
            BundleConflict::UntrustedLedger { path, message } => {
                write!(
                    f,
                    "cannot replace untrusted bundle ledger {}: {message}",
                    path.display()
                )
            }
            BundleConflict::PendingJournal { path, target } => write!(
                f,
                "pending bundle journal {} holds unresolved evidence for {} — retry once the target reads",
                path.display(),
                target.display()
            ),
        }
    }
}

/// Conflicts installing `bundle` under `root` would hit — computed against
/// the current files and every installed bundle's ledger, without writing.
pub fn bundle_conflicts(root: &Path, bundle: &Bundle) -> Result<Vec<BundleConflict>, Vec<String>> {
    let plan = bundle.plan()?;
    let mut ledgers =
        load_ledgers(root).map_err(|error| vec![format!("cannot read bundle ledgers: {error}")])?;
    let mut pending = load_pending_records(root)
        .map_err(|error| vec![format!("cannot read pending bundle records: {error}")])?;
    // The same-name records the install reads directly must show in the
    // preview too. The scans drop a record custody or provenance cannot
    // clear — which the install refuses on — and can skip a proven
    // record whose entry the `.json` filter misses even though the
    // direct path still resolves to it (a case-only rename on a
    // case-insensitive filesystem). An unprovable record reports the
    // same blocker the install enforces; a proven one speaks for
    // reinstall detection and conflicts like a scanned record does.
    let mut committed_refusal = None;
    match committed_record(root, &bundle.name)
        .map_err(|error| vec![format!("cannot read bundle ledgers: {error}")])?
    {
        CommittedRecord::Refused(message) => committed_refusal = Some(message),
        CommittedRecord::Proven(mut ledger) => {
            reconcile_intents(root, &mut ledger);
            if !ledgers.iter().any(|record| record.name == bundle.name) {
                ledgers.push(ledger);
            }
        }
        CommittedRecord::Missing => {}
    }
    let mut pending_refusal = None;
    match pending_record_gate(root, &bundle.name)
        .map_err(|error| vec![format!("cannot read pending bundle records: {error}")])?
    {
        PendingRecord::Refused(_, message) => pending_refusal = Some(message),
        PendingRecord::Proven(mut journal) => {
            reconcile_intents(root, &mut journal);
            if !pending.iter().any(|record| record.name == bundle.name) {
                pending.push(journal);
            }
        }
        PendingRecord::Missing => {}
    }
    let states = prepare_targets(root, &plan);
    let mut conflicts = conflicts_for(root, bundle, &plan, &ledgers, &pending, &states);
    // A mark the same-name journal still cannot settle refuses the
    // install with `InstallError::Pending` — a preview that stayed
    // silent would clear a matching plan against evidence the install
    // refuses on. Report the journal and the blocked target the same
    // check names there.
    if let Some(blocked) = pending
        .iter()
        .find(|record| record.name == bundle.name)
        .and_then(unresolved_mark)
    {
        conflicts.insert(
            0,
            BundleConflict::PendingJournal {
                path: root.join(pending_relative(&bundle.name)),
                target: PathBuf::from(&blocked.path),
            },
        );
    }
    if let Some(message) = committed_refusal {
        conflicts.insert(
            0,
            BundleConflict::UntrustedLedger {
                path: ledger_path(root, &bundle.name),
                message,
            },
        );
    }
    if let Some(message) = pending_refusal {
        conflicts.insert(
            0,
            BundleConflict::UntrustedLedger {
                path: root.join(pending_relative(&bundle.name)),
                message,
            },
        );
    }
    Ok(conflicts)
}

/// The conflict pass [`install_bundle`] and [`bundle_conflicts`] share —
/// it draws on one ledger index and one read-and-parse pass over the
/// targets instead of re-reading every host document it inspects.
fn conflicts_for(
    root: &Path,
    bundle: &Bundle,
    plan: &InstallationPlan,
    ledgers: &[Ledger],
    pending: &[Ledger],
    states: &[PreparedTarget],
) -> Vec<BundleConflict> {
    let mut conflicts = Vec::new();
    if let Some(own) = ledgers.iter().find(|ledger| ledger.name == bundle.name) {
        if own.fingerprint() != fingerprint(plan) {
            conflicts.push(BundleConflict::AlreadyInstalled {
                name: bundle.name.clone(),
            });
        }
    }
    // A pending record under this name is the same "installed with
    // different content" fact a committed ledger is — the install would
    // refuse on it, so the preview must say so too.
    if let Some(own) = pending.iter().find(|ledger| ledger.name == bundle.name) {
        if own.fingerprint() != fingerprint(plan) {
            conflicts.push(BundleConflict::AlreadyInstalled {
                name: bundle.name.clone(),
            });
        }
    }
    // Ownership attaches to the destination a path resolves to, not its
    // spelling: on a filesystem that equates names the peer's
    // `extras/Owned.json` *is* the owner's `extras/owned.json`, and a
    // string-equal check would let it claim bytes the owner's uninstall
    // removes. The probe answers whether the filesystem folds names at
    // all — needed only when both spellings are absent and entry
    // identity cannot speak.
    let folds = (!ledgers.is_empty() || !pending.is_empty()) && filesystem_folds_case(root);
    for (index, artifact) in plan.artifacts.iter().enumerate() {
        let path = root.join(&artifact.path);
        let mut claimed = false;
        for (ledger, settled) in ledgers
            .iter()
            .map(|ledger| (ledger, true))
            .chain(pending.iter().map(|ledger| (ledger, false)))
            .filter(|(ledger, _)| ledger.name != bundle.name)
        {
            let Some(recorded) = ledger.artifacts.iter().find(|recorded| {
                destinations_collide(root, Path::new(&recorded.path), &artifact.path, folds)
            }) else {
                continue;
            };
            // A pending journal claims what reconcile proved it wrote —
            // or has not yet disproved: a parked `Intent`/`Reverting`
            // mark may still own bytes or be mid-revert, so it holds
            // the path against overlapping writes until it resolves.
            // Marks that settled unproven or undone — `Unwritten`,
            // `Unknown`, or an absent field — own nothing on disk and
            // must not block another bundle's install.
            if !settled
                && matches!(
                    recorded.applied,
                    None | Some(AppliedOwnership::Unwritten) | Some(AppliedOwnership::Unknown)
                )
            {
                continue;
            }
            claimed = true;
            match (&artifact.mode, &recorded.mode) {
                (WriteMode::JsonMerge { at: at_new }, WriteMode::JsonMerge { at: at_recorded }) => {
                    if merge_writes_overlap(
                        at_new,
                        &artifact.content,
                        at_recorded,
                        &recorded.fragment,
                    ) {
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
        let state = states.get(index);
        let read = state.map(|state| &state.read);
        match (&artifact.mode, read) {
            (WriteMode::Create, Some(Ok(Some(text))))
                if *text != with_trailing_newline(&artifact.content) && !claimed =>
            {
                conflicts.push(BundleConflict::ForeignFile { path });
            }
            (WriteMode::Create, Some(Ok(_))) | (WriteMode::JsonMerge { .. }, Some(Ok(None))) => {}
            (WriteMode::JsonMerge { .. }, Some(Ok(Some(_)))) => {
                if state.and_then(|state| state.doc.as_ref()).is_none() {
                    conflicts.push(BundleConflict::UnreadableHostDocument {
                        path,
                        message: "document is not parseable JSON(C)".to_owned(),
                    });
                }
            }
            (_, Some(Err(source))) => conflicts.push(BundleConflict::UnreadableHostDocument {
                path,
                message: source.to_string(),
            }),
            (_, None) => {}
        }
    }
    conflicts
}

/// Whether `recorded` and `planned` name the same filesystem destination
/// beneath `root` — ownership compares the entry each path reaches, not
/// its spelling: on a filesystem that equates names a peer's
/// `extras/Owned.json` is the owner's `extras/owned.json`, and a
/// string-equal check lets it claim bytes the owner's uninstall removes.
/// A path that resolves answers by entry identity; when only one
/// resolves the names are different destinations on this filesystem —
/// an alias would have resolved both. When both are absent — an owner
/// whose file is gone still claims the destination its record names —
/// the filesystem's name equivalence decides. An unanswered stat cannot
/// prove the paths distinct, so it holds the claim.
fn destinations_collide(root: &Path, recorded: &Path, planned: &Path, folds: bool) -> bool {
    if recorded == planned {
        return true;
    }
    match (stat_confined(root, recorded), stat_confined(root, planned)) {
        (Ok(Some(a)), Ok(Some(b))) => same_entry(&a, &b),
        (Ok(None), Ok(None)) => folds && folded_equal(recorded, planned),
        (Ok(Some(_)), Ok(None)) | (Ok(None), Ok(Some(_))) => false,
        _ => true,
    }
}

/// Name equivalence under the filesystem's fold — the answer when
/// neither spelling resolves to an entry yet. The probe decides
/// *whether* the filesystem folds; Unicode lowercase is the fold its
/// case-insensitive comparison applies.
fn folded_equal(a: &Path, b: &Path) -> bool {
    let fold = |path: &Path| -> Vec<String> {
        path.components()
            .map(|component| component.as_os_str().to_string_lossy().to_lowercase())
            .collect()
    };
    fold(a) == fold(b)
}

/// Whether the filesystem beneath `root` equates case spellings of one
/// name — the probe the destination check needs when both paths are
/// absent and identity cannot answer. `.ahe` exists whenever a record
/// can speak, and its folded spelling resolving to the same entry
/// proves the filesystem folds names. A probe that cannot answer is
/// answered for the folding side: distinct names on a truly sensitive
/// filesystem only lose a report, while folded spellings of one
/// destination must never slip a conflict.
fn filesystem_folds_case(root: &Path) -> bool {
    let engine = Path::new(super::ENGINE_NAMESPACE);
    let folded = PathBuf::from(engine.to_string_lossy().to_uppercase());
    match (stat_confined(root, engine), stat_confined(root, &folded)) {
        (Ok(Some(real)), Ok(Some(alias))) => same_entry(&real, &alias),
        // The folded spelling resolved to nothing — the filesystem
        // keeps case-variant names distinct.
        (Ok(Some(_)), Ok(None)) => false,
        _ => true,
    }
}

/// Whether two JsonMerge writes claim the same effective slot. The merge
/// paths are part of the write: equal paths compare fragments directly,
/// a path that extends the other lands inside the ancestor fragment's
/// subtree, and divergent paths never touch.
fn merge_writes_overlap(at_a: &str, frag_a: &str, at_b: &str, frag_b: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        serde_json::from_str::<Value>(frag_a),
        serde_json::from_str::<Value>(frag_b),
    ) else {
        return false;
    };
    let path_a: Vec<&str> = at_a.split('.').filter(|s| !s.is_empty()).collect();
    let path_b: Vec<&str> = at_b.split('.').filter(|s| !s.is_empty()).collect();
    let common = path_a
        .iter()
        .zip(&path_b)
        .take_while(|(x, y)| x == y)
        .count();
    if common < path_a.len() && common < path_b.len() {
        return false;
    }
    // One path extends the other. Descend the ancestor fragment by the
    // extra segments: a missing key means the ancestor write never
    // reaches this subtree, a non-object midway means it replaces the
    // whole subtree — and landing on a value compares it against the
    // descendant fragment.
    let (ancestor, extra, descendant) = if path_a.len() <= path_b.len() {
        (&a, &path_b[common..], &b)
    } else {
        (&b, &path_a[common..], &a)
    };
    let mut slot = ancestor;
    for segment in extra {
        match slot {
            Value::Object(map) => match map.get(*segment) {
                Some(next) => slot = next,
                None => return false,
            },
            _ => return true,
        }
    }
    values_overlap(slot, descendant)
}

fn values_overlap(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => ma.iter().any(|(key, value)| {
            mb.get(key)
                .is_some_and(|other| values_overlap(value, other))
        }),
        (Value::Array(la), Value::Array(lb)) => la.iter().any(|item| lb.contains(item)),
        // Two writes landing on the same scalar (or differently-typed)
        // slot both replace it — they conflict regardless of the values.
        _ => true,
    }
}

// ------------------------------- ledger -----------------------------------

/// What an installed bundle left on disk, per artifact — enough to remove
/// exactly its own contributions later.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerArtifact {
    path: String,
    mode: WriteMode,
    /// The artifact content as installed (the merge fragment or file body).
    fragment: String,
    /// The host bytes before this bundle installed, `None` when absent.
    #[serde(default)]
    original: Option<String>,
    /// The bytes this install intended to write — recorded with the
    /// write intent so an `Intent` mark parked before a crash can be
    /// reconciled: live bytes equal to `original` prove the write never
    /// ran, equal to `written` prove it landed, and anything else is
    /// foreign content whose ownership stays uncertain (`Unknown`)
    /// rather than claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    written: Option<String>,
    /// The entries the merge actually contributed — the fragment minus
    /// entries the host document already carried at install time. Entries
    /// a host supplied itself stay host-owned: uninstall removes this,
    /// never a matching entry that predates the install. `None` for whole
    /// files and for ledgers written before the field existed — the
    /// recorded `original` and `fragment` rebuild it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contributions: Option<Value>,
    /// Durable applied ownership — whether this install's apply provably
    /// wrote the file. The record spells the state explicitly:
    /// `Written` the recorded apply wrote it — affirmative ownership;
    /// `Unwritten` it was already in the requested state at a first
    /// install, provably never ours; `Unknown` a resumed install found
    /// the file already in state and an earlier interrupted attempt is
    /// indistinguishable from an independent matching write. `None` —
    /// the field absent — is only a *legacy* record predating the field:
    /// on a committed ledger it implies ownership (the old record could
    /// only land after a complete apply), on a pending record it is
    /// unprovable. Restore preserves and reports unprovable files rather
    /// than claiming them.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_applied",
        deserialize_with = "de_applied"
    )]
    applied: Option<AppliedOwnership>,
    /// The evidence this attempt shadowed — a snapshot of the record as
    /// it stood before the current attempt's `Intent` overwrote its
    /// mark. Only ever present on a pending journal mid-attempt: a
    /// revert restores it (an interrupted retry must not discard proof
    /// an earlier attempt established), and an `Intent` mark that never
    /// landed resolves back to it when the write cannot be proven. The
    /// committed ledger never carries one — evidence there is settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior: Option<Box<LedgerArtifact>>,
    /// The bytes a parked `Reverting` mark was restoring *to*: the
    /// observed pre-write state of the attempt being undone — which a
    /// retry may have watched drift past the baseline the first install
    /// recorded. Only ever present alongside the `Reverting` mark;
    /// reconcile needs it to prove that revert completed when the file
    /// holds bytes the attempt observed rather than bytes the first
    /// install did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revert_baseline: Option<String>,
}

/// The recorded applied-ownership state — serialized explicitly as a
/// string so `Unknown` is provably distinct from the field's historical
/// absence (`None`). Reads stay compatible with records the previous
/// development head wrote (`true`/`false`); an explicit `null` is a
/// recorded state, not an absent field — it maps to `Unknown`, the
/// conservative reading, rather than letting a crafted record erase its
/// own ownership marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppliedOwnership {
    Written,
    /// The write intent was persisted but the write's completion never
    /// was — a crash between the two markers. Reconciled against the
    /// live file when the record is read: still-matching baseline means
    /// the write never ran.
    Intent,
    /// A rollback revert was persisted but its outcome never was — a
    /// crash inside the restore window. Reconciled against the live
    /// file when the record is read: bytes still matching the write
    /// mean the revert never ran, baseline-or-absent means it did.
    Reverting,
    Unwritten,
    Unknown,
}

fn ser_applied<S: serde::Serializer>(
    applied: &Option<AppliedOwnership>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match applied {
        Some(AppliedOwnership::Written) => serializer.serialize_str("written"),
        Some(AppliedOwnership::Intent) => serializer.serialize_str("intent"),
        Some(AppliedOwnership::Reverting) => serializer.serialize_str("reverting"),
        Some(AppliedOwnership::Unwritten) => serializer.serialize_str("unwritten"),
        Some(AppliedOwnership::Unknown) => serializer.serialize_str("unknown"),
        None => serializer.serialize_none(),
    }
}

fn de_applied<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AppliedOwnership>, D::Error> {
    let ownership = match Option::<serde_json::Value>::deserialize(deserializer)? {
        // Field absent → `default` gives `None` upstream; an explicit
        // `null` lands here and is a recorded state — `Unknown`, the
        // conservative reading.
        None | Some(serde_json::Value::Null) => Some(AppliedOwnership::Unknown),
        // Records the previous development head wrote (`true`/`false`)
        // keep their meaning.
        Some(serde_json::Value::Bool(true)) => Some(AppliedOwnership::Written),
        Some(serde_json::Value::Bool(false)) => Some(AppliedOwnership::Unwritten),
        Some(serde_json::Value::String(text)) => match text.as_str() {
            "written" => Some(AppliedOwnership::Written),
            "intent" => Some(AppliedOwnership::Intent),
            "reverting" => Some(AppliedOwnership::Reverting),
            "unwritten" => Some(AppliedOwnership::Unwritten),
            "unknown" => Some(AppliedOwnership::Unknown),
            _ => return Err(serde::de::Error::custom("invalid applied ownership record")),
        },
        Some(_) => return Err(serde::de::Error::custom("invalid applied ownership record")),
    };
    Ok(ownership)
}

/// One manifest-declared extra artifact, recorded at install time — the
/// provenance that lets uninstall re-authorize extra-artifact records the
/// way the install did, without ever seeing the manifest again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerExtra {
    path: String,
    mode: WriteMode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ledger {
    schema: String,
    name: String,
    #[serde(default)]
    artifacts: Vec<LedgerArtifact>,
    /// The bundle manifest's declared `artifacts` as the install saw
    /// them. `Some` — written by every install since this field existed,
    /// empty or not — authorizes exactly the recorded extra destinations;
    /// `None` marks a ledger predating recorded provenance, which keeps
    /// the old scope-relative allowance for its extras.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extras: Option<Vec<LedgerExtra>>,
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

impl Ledger {
    /// Whether this record can plausibly be `name`'s own ledger: the
    /// identity inside the file matches the file name, and every recorded
    /// artifact is a destination and write mode the install layer could
    /// actually have produced. A ledger record is untrusted input —
    /// uninstall verifies this before a single mutation so a modified or
    /// substituted record cannot aim a restore, rewrite or delete at a
    /// file the bundle system never touches.
    fn verify(&self, name: &str) -> Result<(), String> {
        if self.name != name {
            return Err(format!(
                "ledger claims bundle {:?}, not {name:?}",
                self.name
            ));
        }
        for artifact in &self.artifacts {
            let relative = Path::new(&artifact.path);
            if system_destination(relative, &artifact.mode) {
                continue;
            }
            let authorized = match &self.extras {
                // Install-time provenance: only the extra artifacts the
                // manifest declared can be recorded — a record naming an
                // undeclared scope-relative path never came from this
                // bundle's install.
                Some(extras) => extras
                    .iter()
                    .any(|extra| extra.path == artifact.path && extra.mode == artifact.mode),
                // A ledger predating recorded provenance keeps the old
                // boundary: a scope-relative extra outside the engine
                // namespace that is no catalog store destination, still
                // bounded by confinement and by the recorded-bytes
                // checks at restore.
                None => {
                    relative.to_str().is_some_and(scope_relative)
                        && !relative.starts_with(LEDGER_DIR)
                        && !relative.starts_with(PENDING_DIR)
                        && !relative.starts_with(super::ENGINE_NAMESPACE)
                        && !catalog_destination(relative)
                }
            };
            if !authorized {
                return Err(format!(
                    "ledger record {} ({:?}) was not produced by this bundle's install",
                    artifact.path, artifact.mode
                ));
            }
        }
        Ok(())
    }
}

/// Whether `relative` with `mode` is a destination the install layer can
/// write on its own authority: an exact (file, mode) match against the
/// harness catalog's stores, or a whole-file Create inside the engine's
/// lifecycle-spec directory — the same boundary the apply layer enforces
/// on plans, re-applied to the untrusted record. Caller-declared extras
/// are not authorized here; [`Ledger::verify`] re-authorizes them against
/// the recorded manifest extras instead.
fn system_destination(relative: &Path, mode: &WriteMode) -> bool {
    let Some(raw) = relative.to_str() else {
        return false;
    };
    if !scope_relative(raw) || relative.starts_with(LEDGER_DIR) || relative.starts_with(PENDING_DIR)
    {
        return false;
    }
    if relative.starts_with(super::ENGINE_NAMESPACE) {
        return matches!(mode, WriteMode::Create)
            && relative.starts_with(crate::lifecycle::SPEC_DIR);
    }
    for harness_name in harnesses::NAMES {
        let Some(harness) = harnesses::named(harness_name) else {
            continue;
        };
        match &harness.surface {
            HookSurface::Claude { file, at, .. } if relative == Path::new(file) => {
                return matches!(mode, WriteMode::JsonMerge { at: recorded } if recorded == at);
            }
            HookSurface::NamedBundle { file, .. } | HookSurface::Flat { file, .. }
                if relative == Path::new(file) =>
            {
                return matches!(mode, WriteMode::JsonMerge { at } if at.is_empty());
            }
            HookSurface::Extension { file, .. } if relative == Path::new(file) => {
                return matches!(mode, WriteMode::Create);
            }
            HookSurface::ClaudeBundle { dir, .. } | HookSurface::FlatBundle { dir, .. }
                if relative.parent() == Some(Path::new(dir))
                    && relative.extension().is_some_and(|ext| ext == "json") =>
            {
                return matches!(mode, WriteMode::Create);
            }
            _ => {}
        }
    }
    false
}

/// Whether `relative` names a harness catalog store destination at all —
/// a settings file or a bundle-store `.json` — regardless of write mode.
/// The legacy extras boundary uses it to keep a store path from
/// masquerading as an extra under a mode its store never accepts.
fn catalog_destination(relative: &Path) -> bool {
    for harness_name in harnesses::NAMES {
        let Some(harness) = harnesses::named(harness_name) else {
            continue;
        };
        match &harness.surface {
            HookSurface::Claude { file, .. }
            | HookSurface::NamedBundle { file, .. }
            | HookSurface::Flat { file, .. }
            | HookSurface::Extension { file, .. }
                if relative == Path::new(file) =>
            {
                return true;
            }
            HookSurface::ClaudeBundle { dir, .. } | HookSurface::FlatBundle { dir, .. }
                if relative.parent() == Some(Path::new(dir))
                    && relative.extension().is_some_and(|ext| ext == "json") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn ledger_relative(name: &str) -> PathBuf {
    Path::new(LEDGER_DIR).join(format!("{name}.json"))
}

/// The in-flight record for an install that has not committed — same
/// ledger shape, parked under `.ahe/pending/` so it never reads as an
/// installed bundle's committed ledger.
fn pending_relative(name: &str) -> PathBuf {
    Path::new(PENDING_DIR).join(format!("{name}.json"))
}

fn ledger_path(root: &Path, name: &str) -> PathBuf {
    root.join(ledger_relative(name))
}

/// What a ledger record read proved about its own custody.
enum LedgerRead {
    /// No record at this path.
    Missing,
    /// The record is an engine-owned file and these are its bytes — the
    /// provenance check and the read ran on the same open handle, so a
    /// name swapped between a check and a use cannot let a different file
    /// authorize restores or deletes.
    Trusted(String),
    /// A record exists but fails the custody check: a wider audience
    /// could have written or replaced it, so its content is never parsed.
    Untrusted,
}

/// Read a ledger record and prove its custody on the same open handle: a
/// regular file the current owner owns, readable and writable by nobody
/// else. A record a wider audience could have written or replaced cannot
/// authorize restores or deletes — its content is checked, but its
/// *custody* must also be the engine's before it may speak at all.
fn read_ledger_record(root: &Path, relative: &Path) -> io::Result<LedgerRead> {
    let Some((meta, text)) = read_stat_confined(root, relative)? else {
        return Ok(LedgerRead::Missing);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid has no failure mode.
        let owned = meta.is_file()
            && meta.permissions().mode() & 0o077 == 0
            && meta.uid() == unsafe { geteuid() };
        return Ok(if owned {
            LedgerRead::Trusted(text)
        } else {
            LedgerRead::Untrusted
        });
    }
    #[allow(unreachable_code)]
    Ok(if meta.is_file() {
        LedgerRead::Trusted(text)
    } else {
        LedgerRead::Untrusted
    })
}

/// Every installed bundle's ledger, loaded once per operation so the
/// conflict pass and the install that follows it share one index. Records
/// that fail to load, fail provenance, carry a different schema, or name
/// a bundle other than their file name claim nothing — a substituted
/// ledger cannot speak for a bundle it is not filed under.
/// The ledger directory is listed through the anchored fd and each record
/// is read through the same no-follow chain as artifact writes: a
/// symlinked `.ahe` component or ledger file claims nothing.
fn load_ledgers(root: &Path) -> io::Result<Vec<Ledger>> {
    load_records(root, LEDGER_DIR)
}

/// The direct read of the committed record filed under `name`.
/// `load_ledgers` drops records custody or provenance cannot clear —
/// the right call for a foreign bundle's file — but a record parked
/// under *this* name is not "absent": a fresh install would overwrite
/// it, trading the only rollback baseline an uninstall could use for
/// bytes the bundle itself wrote. The scan can also skip a proven
/// record whose entry the `.json` filter misses while the direct path
/// still resolves to it — a case-only rename on a case-insensitive
/// filesystem — so what the gate proves must speak for reinstall
/// detection and conflicts, not just for refusal.
enum CommittedRecord {
    /// No record at this bundle's ledger path.
    Missing,
    /// The record passed custody and provenance — the same standing a
    /// scanned ledger has, including scans its entry was dropped from.
    Proven(Ledger),
    /// A record exists but cannot be proven — the install refuses
    /// before the journal or any artifact is touched.
    Refused(String),
}

fn committed_record(root: &Path, name: &str) -> io::Result<CommittedRecord> {
    match read_ledger_record(root, &ledger_relative(name))? {
        LedgerRead::Missing => Ok(CommittedRecord::Missing),
        LedgerRead::Untrusted => Ok(CommittedRecord::Refused(
            "ledger record is not an owner-only engine file".to_owned(),
        )),
        LedgerRead::Trusted(text) => match parse_ledger(&text, name) {
            Ok(ledger) => Ok(CommittedRecord::Proven(ledger)),
            Err(message) => Ok(CommittedRecord::Refused(message)),
        },
    }
}

/// Every trusted pending record parked under `.ahe/pending/` — evidence
/// an interrupted install left behind. Its claims conflict the same way
/// a committed ledger's do: the files it proves ownership of stay
/// spoken for until resume or uninstall settles them.
fn load_pending_records(root: &Path) -> io::Result<Vec<Ledger>> {
    load_records(root, PENDING_DIR)
}

/// The resolved pending view [`load_pending_records`] computes, with
/// every settled mark persisted back to its journal before returning.
/// Callers holding the install lock use this so a completed revert's
/// dropped claim is durable before a peer bundle may write the path:
/// otherwise the peer recreating the recorded bytes would let a later
/// uninstall re-resolve the stale `Reverting` mark as `Written` and
/// strip entries the peer just wrote.
fn load_pending_records_persisting(root: &Path) -> io::Result<Vec<Ledger>> {
    let mut records = Vec::new();
    for (ledger, changed) in load_records_resolved(root, PENDING_DIR)? {
        if changed {
            write_confined(root, &pending_relative(&ledger.name), &ledger_text(&ledger))?;
        }
        records.push(ledger);
    }
    Ok(records)
}

fn load_records(root: &Path, dir: &str) -> io::Result<Vec<Ledger>> {
    Ok(load_records_resolved(root, dir)?
        .into_iter()
        .map(|(ledger, _)| ledger)
        .collect())
}

/// Like [`load_records`] but each record reports whether reconcile
/// settled a parked mid-attempt mark — the persisting loader writes
/// only the journals whose resolution moved the record forward. An
/// absent directory still counts as empty, but a scan error, or an I/O
/// error reading an individual journal, must not pass for "no claims"
/// and let peer writes proceed past ownership evidence they could not
/// see — those errors fail closed.
fn load_records_resolved(root: &Path, dir: &str) -> io::Result<Vec<(Ledger, bool)>> {
    let names = match list_confined(root, Path::new(dir)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut records = Vec::new();
    for entry in &names {
        let relative = Path::new(dir).join(entry);
        let Some(extension) = relative.extension().and_then(|ext| ext.to_str()) else {
            continue;
        };
        if !extension.eq_ignore_ascii_case("json") {
            continue;
        }
        // A case-variant extension is never itself the canonical name —
        // the entry only speaks when a canonical record path can still
        // resolve to it. Establish that *before* the read: an unrelated
        // `backup.JSON` on a case-sensitive filesystem resolves from no
        // canonical name, so its unreadable bytes must not abort the
        // scan; on a filesystem that equates the names the canonical
        // path reaches the entry, and a read failure there fails closed.
        if extension != "json" {
            let Some(stem) = relative.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            if !entry_resolves_at(root, dir, entry, &format!("{stem}.json"))? {
                continue;
            }
        }
        let LedgerRead::Trusted(text) = read_ledger_record(root, &relative)? else {
            continue;
        };
        // The canonical interpretation first: an exact `.json` entry
        // filed under the record's own name.
        let mut ledger = None;
        if extension == "json" {
            if let Some(stem) = relative.file_stem().and_then(|stem| stem.to_str()) {
                ledger = parse_ledger(&text, stem).ok();
            }
        }
        // A rename the exact interpretation misses can still hide a
        // proven record while the canonical path resolves to this
        // entry — the alias then speaks for every bundle, the same
        // standing the same-name direct read already has.
        if ledger.is_none() {
            ledger = case_alias_record(root, dir, entry, &names, &text)?;
        }
        let Some(mut ledger) = ledger else {
            continue;
        };
        let changed = reconcile_intents(root, &mut ledger);
        records.push((ledger, changed));
    }
    Ok(records)
}

/// Just enough of a record to learn the name it declares — the strict
/// parse and provenance check run only after the alias is proven.
#[derive(Deserialize)]
struct NameProbe {
    name: String,
}

/// Whether the canonical record path `<dir>/<canonical>` resolves to the
/// same filesystem entry as the scan entry `<dir>/<entry>` — the
/// confined alias proof. Whatever spelling the listing keeps, the
/// filesystem decides which names reach it: ASCII case (`first.JSON`
/// for `first.json`) or Unicode folds (`s\u{212a}ills.json` for
/// `skills.json`). `false` when either side does not resolve or they
/// resolve to different entries; stat failures fail closed rather than
/// dropping a claimant the scan could not rule out.
fn entry_resolves_at(root: &Path, dir: &str, entry: &str, canonical: &str) -> io::Result<bool> {
    let Some(alias) = stat_confined(root, &Path::new(dir).join(canonical))? else {
        return Ok(false);
    };
    let Some(meta) = stat_confined(root, &Path::new(dir).join(entry))? else {
        return Ok(false);
    };
    Ok(same_entry(&meta, &alias))
}

/// Whether a scan entry the exact interpretation could not place is a
/// filesystem alias of `<name>.json` — the canonical record path
/// resolving to this same entry. A rename the `.json` filter misses can
/// still hide a proven record: a case-only rename on a case-insensitive
/// filesystem (`first.json` → `first.JSON`), or a Unicode fold like
/// `s\u{212a}ills.json` standing for `skills.json`. The same-name
/// direct read recovers it only for `name` itself; every other bundle
/// needs the alias in this scan or a peer can pass preview and install
/// over ownership it records, then lose its files when `name`
/// uninstalls. Entry identity, not name spelling, is the proof: on a
/// filesystem that keeps the names distinct, the canonical path is
/// missing or a different file and the entry claims nothing for `name`.
fn case_alias_record(
    root: &Path,
    dir: &str,
    entry: &str,
    names: &[String],
    text: &str,
) -> io::Result<Option<Ledger>> {
    // The declared identity decides which canonical name the alias
    // stands for — a record that cannot name itself, or names what no
    // bundle could be called, proves nothing.
    let probe: NameProbe = match serde_json::from_str::<NameProbe>(text) {
        Ok(probe) if valid_name(&probe.name) => probe,
        _ => return Ok(None),
    };
    let canonical = format!("{}.json", probe.name);
    // An exact canonical entry in the same listing owns the record —
    // a filesystem that keeps both spellings gives the name to the
    // exact file, and only it is `name`'s record there.
    if names.iter().any(|listed| listed == &canonical) {
        return Ok(None);
    }
    // The canonical path must resolve to this same entry. The bytes
    // were already read through the entry's own name and passed
    // custody, so an identity match means the canonical path reaches
    // that same proven content — no second read could weaken it.
    if !entry_resolves_at(root, dir, entry, &canonical)? {
        return Ok(None);
    }
    Ok(parse_ledger(text, &probe.name).ok())
}

/// Resolve parked `Intent` marks against the live tree: an artifact whose
/// file still carries the recorded pre-write baseline proves the write
/// never ran (`Unwritten`); anything else keeps the conservative
/// `Written` so restore paths still try to undo the change.
fn reconcile_intents(root: &Path, ledger: &mut Ledger) -> bool {
    let mut changed = false;
    for artifact in &mut ledger.artifacts {
        if artifact.applied == Some(AppliedOwnership::Reverting) {
            // A parked revert intent resolves like the restore it was
            // about to run. Bytes still matching the recorded write
            // prove the revert never ran; bytes at the baseline *this*
            // revert targeted — the observed pre-write state of the
            // attempt it undoes — or the earlier committed baseline, or
            // a now-absent file, prove it completed. Foreign bytes are
            // judged like a restore that found the file moved on: a
            // whole-file write leaves nothing of ours once its bytes
            // are gone, while a merge's contributions may survive.
            let Ok(live) = read_confined(root, Path::new(&artifact.path)) else {
                // The mark cannot be settled while the target is
                // unreadable — a transient read failure is not proof
                // the revert did or did not complete. It stays parked,
                // still claiming the path against overlapping writes,
                // until a readable target resolves it.
                continue;
            };
            let still_written = artifact
                .written
                .as_deref()
                .is_some_and(|w| matches!(&live, Some(live) if live == w));
            let reverted = if still_written {
                false
            } else {
                live == artifact.revert_baseline
                    || live == artifact.original
                    || live.is_none()
                    || matches!(artifact.mode, WriteMode::Create)
            };
            if reverted {
                // Baseline-or-absent bytes are only *visible*: the
                // revert's rename or unlink may have landed without its
                // directory entry confirmed, and a crash can still
                // bring the recorded write back. The claim clears only
                // after the target's directory syncs — while it cannot,
                // the mark stays parked, still claiming the path
                // against overlapping writes.
                if sync_parent_confined(root, Path::new(&artifact.path)).is_err() {
                    continue;
                }
                revert_record(artifact);
            } else {
                artifact.applied = Some(AppliedOwnership::Written);
                artifact.revert_baseline = None;
            }
            changed = true;
            continue;
        }
        if artifact.applied != Some(AppliedOwnership::Intent) {
            continue;
        }
        let Ok(live) = read_confined(root, Path::new(&artifact.path)) else {
            // Same rule as a parked revert: an unreadable target proves
            // nothing about whether the write ran, so the mark stays
            // parked — claiming the path — until it can be read.
            continue;
        };
        changed = true;
        // Live bytes still at the recorded baseline prove the write
        // never ran — even a degenerate intent whose recorded bytes
        // happen to match (a no-op write) owns nothing.
        if live == artifact.original {
            artifact.applied = Some(AppliedOwnership::Unwritten);
            artifact.prior = None;
            continue;
        }
        // Live bytes equal to the recorded intent prove this write
        // landed — the unioned fields the intent stage built stand.
        let landed = artifact
            .written
            .as_deref()
            .is_some_and(|w| live.as_deref() == Some(w));
        if landed {
            artifact.applied = Some(AppliedOwnership::Written);
            artifact.prior = None;
            continue;
        }
        if let Some(prior) = artifact.prior.take() {
            // The write cannot be proven to have landed — restore the
            // evidence it shadowed rather than discarding earlier
            // proof under a mark that proves nothing.
            *artifact = *prior;
            continue;
        }
        artifact.applied = Some(match &artifact.written {
            // Anything else is a foreign edit the intent mark must not
            // claim — ownership stays uncertain and restore preserves
            // the file rather than removing proven-nothing.
            Some(_) => AppliedOwnership::Unknown,
            // Legacy pending records carry no `written` — the old
            // conservative reading stands.
            None => AppliedOwnership::Written,
        });
    }
    changed
}

/// The first mid-attempt mark a record still cannot settle — a target
/// that will not read, or a revert whose directory entry could not be
/// confirmed. Install, uninstall and the conflicts preview share this
/// check so a plan never previews clean against journal evidence the
/// install refuses on.
fn unresolved_mark(ledger: &Ledger) -> Option<&LedgerArtifact> {
    ledger.artifacts.iter().find(|artifact| {
        matches!(
            artifact.applied,
            Some(AppliedOwnership::Intent) | Some(AppliedOwnership::Reverting)
        )
    })
}

/// Drop a reverted write's claim while keeping the evidence the attempt
/// shadowed: a retry restoring to an earlier baseline must hand the
/// mark back to what prior writes proved, not clear it to nothing.
/// When no shadow exists — a first attempt — the write's proof drops
/// outright so a later file carrying the same bytes is never claimed.
fn revert_record(record: &mut LedgerArtifact) {
    if let Some(prior) = record.prior.take() {
        *record = *prior;
    } else {
        record.applied = Some(AppliedOwnership::Unwritten);
        record.written = None;
        record.revert_baseline = None;
    }
}

/// Durability ordering for a ledger commit. `Confirmed` means the
/// record is on disk and its directory entry is durable — the recovery
/// journal may be dropped. `Unconfirmed` means the rename landed but
/// its directory entry could not be confirmed: the ledger is already
/// visible on disk, so the caller must not roll the applied files back
/// and must keep the journal as the recovery record until the entry
/// is confirmed. `Refused` means the write never mutated — the caller
/// restores what it applied.
enum LedgerCommit {
    Confirmed,
    Unconfirmed(io::Error),
    Refused(io::Error),
}

/// Commit `ledger` under `.ahe/bundles/` beneath `root`, confirming the
/// ledger's directory entry before the caller may drop the recovery
/// journal. A rename that landed but could not sync its parent is
/// confirmed once that parent syncs — a second `fsync` on the same
/// directory flushes the pending entry — and stays unconfirmed only
/// while that sync cannot complete.
fn commit_ledger(root: &Path, name: &str, ledger: &Ledger) -> LedgerCommit {
    let relative = ledger_relative(name);
    match crate::eval::private_dir(&root.join(LEDGER_DIR))
        .and_then(|()| write_confined(root, &relative, &ledger_text(ledger)))
    {
        Ok(()) => LedgerCommit::Confirmed,
        Err(source) if mutated_but_unconfirmed(&source) => {
            match sync_parent_confined(root, &relative) {
                Ok(()) => LedgerCommit::Confirmed,
                Err(confirm) => LedgerCommit::Unconfirmed(confirm),
            }
        }
        Err(source) => LedgerCommit::Refused(source),
    }
}

/// Drop a committed install's recovery journal — the removal must be
/// durable before success may be reported: a journal that survives, or
/// an unlink whose parent sync failed, leaves stale recovery evidence a
/// crash can re-expose over the committed ledger. `NotFound` still
/// confirms the visible absence is durable; anything else fails so the
/// committed record — not a claimed success — is what a retry starts
/// from.
fn drop_pending_journal(root: &Path, name: &str) -> io::Result<()> {
    let relative = pending_relative(name);
    match remove_confined(root, &relative) {
        Ok(()) => Ok(()),
        // The unlink landed; only its directory entry went unconfirmed.
        // Confirm it — a crash can resurrect the journal behind a
        // reported success.
        Err(error) if mutated_but_unconfirmed(&error) => sync_parent_confined(root, &relative),
        // Already gone — possibly by an unlink whose entry was never
        // confirmed; the visible absence must be durable the same way.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sync_parent_confined(root, &relative)
        }
        Err(source) => Err(source),
    }
}

/// Restore what a committed-write failure leaves applied, journaling
/// each revert like the apply-time rollback: a reverted path drops its
/// proof — or hands it back to the evidence the attempt shadowed —
/// durably before the next restore runs, so a crash mid-restore never
/// leaves a reverted file still marked `Written`. Skipped paths keep
/// their marks: a moved-on file may still carry the attempt's
/// contributions.
fn restore_applied_journaled(
    root: &Path,
    apply: &super::apply::ApplyReport,
    ledger: &mut Ledger,
    name: &str,
) -> Vec<String> {
    super::apply::restore_applied(root, apply, &mut |relative, status| {
        if let Some(record) = ledger
            .artifacts
            .iter_mut()
            .find(|a| a.path == relative.to_string_lossy())
        {
            match status {
                super::apply::RevertStatus::Reverting => {
                    record.applied = Some(AppliedOwnership::Reverting);
                    // The baseline *this* revert restores to — the bytes
                    // the attempt observed before writing, which a retry
                    // may have found drifted past the first baseline.
                    record.revert_baseline = apply
                        .originals
                        .iter()
                        .find(|(path, _, _)| path == relative)
                        .and_then(|(_, original, _)| original.clone());
                }
                super::apply::RevertStatus::Reverted => revert_record(record),
                super::apply::RevertStatus::Skipped => match record.mode {
                    // A moved-on whole-file write owns nothing that
                    // remains; a merge may still carry contributions.
                    WriteMode::Create => revert_record(record),
                    WriteMode::JsonMerge { .. } => {
                        record.applied = Some(AppliedOwnership::Written);
                        record.revert_baseline = None;
                    }
                },
            }
        }
        write_confined(root, &pending_relative(name), &ledger_text(ledger))
    })
}

/// Fold a pending journal's evidence into the committed ledger the
/// retry or uninstall starts from. A reinstall's writes prove ownership
/// the first ledger lacks: the more-proven `applied` mark wins
/// (`Written` over `Unwritten`/`Unknown`) — but *evidence* moves only
/// with proof. Contributions and recorded write bytes union solely from
/// a journal write that reconciles `Written`: a mark that stayed
/// `Unknown`/`Unwritten` proves nothing, so its claimed additions —
/// which may be a user's own entries — are never promoted. When the
/// journal establishes ownership for the first time, the baseline
/// belongs to that write (`original` from its observed pre-write state,
/// including an absent file): the committed record's older baseline
/// describes a file this write never touched. And a pending artifact
/// the committed record never had joins only when its own mark is
/// proven — an unproven claim has nothing to undo.
fn merge_pending_evidence(ledger: &mut Ledger, pending: &Ledger) {
    for park in &pending.artifacts {
        let rank = |applied: &Option<AppliedOwnership>| match applied {
            // A committed ledger's absent field implies ownership the
            // same way `Written` does.
            Some(AppliedOwnership::Written) | None => 3,
            Some(AppliedOwnership::Intent) | Some(AppliedOwnership::Reverting) => 2,
            Some(AppliedOwnership::Unwritten) => 1,
            Some(AppliedOwnership::Unknown) => 0,
        };
        let proven = park.applied.is_none() || park.applied == Some(AppliedOwnership::Written);
        let Some(record) = ledger
            .artifacts
            .iter_mut()
            .find(|record| record.path == park.path)
        else {
            if proven {
                let mut park = park.clone();
                // Shadow evidence is mid-attempt state — once the mark it
                // guarded is resolved into the ledger, it settles.
                park.prior = None;
                park.revert_baseline = None;
                ledger.artifacts.push(park);
            }
            continue;
        };
        let record_proven = rank(&record.applied) == 3;
        if rank(&park.applied) > rank(&record.applied) {
            record.applied = park.applied;
        }
        if proven {
            // Established ownership unions the journal's delta. An
            // unproven record's contributions are only a projection of
            // the plan — the first proven write replaces them with the
            // delta it demonstrably added, so a user's own entries are
            // never promoted into ownership.
            if record_proven {
                record.contributions =
                    union_contributions(&record.contributions, park.contributions.as_ref());
            } else {
                record.contributions = park.contributions.clone();
                // First-time ownership takes this write's baseline — an
                // earlier `original` belongs to bytes the engine never
                // wrote.
                record.original = park.original.clone();
            }
            if park.written.is_some() {
                record.written = park.written.clone();
            }
        }
        record.prior = None;
        record.revert_baseline = None;
    }
}

/// Parse and identity-check a ledger record — the file's own `name` must
/// be the bundle it is filed under.
fn parse_ledger(text: &str, name: &str) -> Result<Ledger, String> {
    let ledger: Ledger = serde_json::from_str(text).map_err(|error| error.to_string())?;
    if ledger.schema != LEDGER_SCHEMA {
        return Err(format!("unrecognized ledger schema {:?}", ledger.schema));
    }
    ledger.verify(name)?;
    Ok(ledger)
}

/// The direct read of the pending journal filed under `name` — the
/// read-only validation the install refuses on and the preview reports.
/// The pending scan drops records custody or provenance cannot clear,
/// but a journal parked under *this* name is not absent: the install
/// reads it directly and refuses, so both consumers share this gate —
/// `Proven` journals reconcile and speak like scanned records,
/// `Refused` carries the error kind the install surfaces and the
/// message the preview reports.
enum PendingRecord {
    /// No journal at this bundle's pending path.
    Missing,
    /// The journal passed custody and provenance — its marks still need
    /// reconcile before it can speak for an attempt.
    Proven(Ledger),
    /// A journal exists but cannot be proven — a record a wider
    /// audience could have written or replaced, or bytes that fail
    /// provenance. The error kind preserves the install's refusal
    /// surface; the message describes the blocker.
    Refused(io::ErrorKind, String),
}

fn pending_record_gate(root: &Path, name: &str) -> io::Result<PendingRecord> {
    let relative = pending_relative(name);
    match read_ledger_record(root, &relative)? {
        LedgerRead::Missing => Ok(PendingRecord::Missing),
        LedgerRead::Untrusted => Ok(PendingRecord::Refused(
            io::ErrorKind::PermissionDenied,
            format!(
                "pending bundle record {} is not an owner-only engine file",
                relative.display()
            ),
        )),
        LedgerRead::Trusted(text) => match parse_ledger(&text, name) {
            Ok(ledger) => Ok(PendingRecord::Proven(ledger)),
            Err(message) => Ok(PendingRecord::Refused(
                io::ErrorKind::InvalidData,
                format!("pending bundle record {}: {message}", relative.display()),
            )),
        },
    }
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
    /// This bundle's own pending journal still carries a mid-attempt
    /// mark no reconcile could settle — a target that will not read, or
    /// a revert whose directory entry could not be confirmed. Merging
    /// or rewriting the journal over it would discard the mark's
    /// shadowed proof and its rollback baseline, so the install refuses
    /// before the journal or any artifact is touched. Nothing was
    /// mutated; a retry resolves the mark once the target reads or its
    /// entry confirms.
    Pending { path: PathBuf, message: String },
    /// The ledger committed but its recovery journal could not be
    /// dropped — the unlink refused, or it landed while the parent
    /// directory entry stayed unconfirmed. The committed record is
    /// preserved and describes the applied tree; a retry of the same
    /// install removes the leftover journal idempotently. Reporting
    /// success here would let stale recovery evidence survive, or a
    /// crash re-expose it over the committed ledger.
    Cleanup { path: PathBuf, source: io::Error },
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
            InstallError::Pending { path, message } => {
                write!(f, "pending bundle journal {}: {message}", path.display())
            }
            InstallError::Cleanup { path, source } => {
                write!(
                    f,
                    "cannot remove pending bundle journal {}: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for InstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            InstallError::Read { source, .. }
            | InstallError::Ledger { source, .. }
            | InstallError::Cleanup { source, .. } => Some(source),
            InstallError::Apply(error) => error.source(),
            _ => None,
        }
    }
}

/// Validate, conflict-check and install `bundle` under `root`.
///
/// A fresh install captures every artifact's pre-install bytes into a
/// pending record *before* the first host file changes — an interrupted
/// install leaves a crash baseline the retry reuses instead of accepting
/// partially-applied files as originals — then applies the plan
/// transactionally and commits the ledger. Reinstalling the identical
/// plan is byte-idempotent and keeps the first ledger — its recorded
/// originals are the pre-first-install state uninstall needs.
pub fn install_bundle(root: &Path, bundle: &Bundle) -> Result<InstallReport, InstallError> {
    let plan = bundle.plan().map_err(InstallError::Invalid)?;
    let fingerprint = fingerprint(&plan);
    // Bundle mutations under one install root serialize on the install
    // lock: the conflict check, the apply and the ledger commit must not
    // interleave with another install or an uninstall rewriting the same
    // targets — an unsynchronized window is how a rollback restores over
    // a file a concurrent mutation already moved on from. A lock that
    // cannot be held refuses the mutation entirely.
    let install_lock =
        crate::eval::lock_named(root, "install").ok_or_else(|| InstallError::Ledger {
            path: root.join(".ahe-lock").join("install"),
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "install root lock unavailable — bundle mutations cannot be serialized",
            ),
            unrestored: Vec::new(),
        })?;
    // A target can change between the registered baseline and the apply:
    // `apply_plan_prepared` refuses on `BaselineDrift`, which rolls back
    // what it wrote — the whole check+register+apply then retries so
    // ledger and apply always run against the same snapshot.
    let mut drift_retries = 0u32;
    // `true` once this call has parked a pending record: that record's
    // baseline is the last prepared snapshot, which a baseline drift
    // supersedes — the retry must re-register it, not resume it. A
    // pending left by an interrupted earlier install is the pre-install
    // baseline itself and stays resumable across retries.
    let mut parked_here = false;
    loop {
        let mut ledgers = load_ledgers(root).map_err(|source| InstallError::Ledger {
            path: root.join(LEDGER_DIR),
            source,
            unrestored: Vec::new(),
        })?;
        // A record filed under this bundle's name that custody or
        // provenance cannot clear is not absent — the ledger scan drops
        // it, and installing a fresh ledger over it would trade the only
        // rollback baseline an uninstall could use for bytes the bundle
        // itself wrote. Refuse the replacement before preparing the
        // journal or touching any artifact. A proven record the scan
        // skipped still speaks: the `.json` filter misses a case-only
        // rename on a case-insensitive filesystem while the direct path
        // resolves to it, and its baselines must govern reinstall
        // detection and conflicts instead of a fresh record claiming
        // the bundle's own applied bytes as originals.
        match committed_record(root, &bundle.name).map_err(|source| InstallError::Ledger {
            path: ledger_path(root, &bundle.name),
            source,
            unrestored: Vec::new(),
        })? {
            CommittedRecord::Refused(message) => {
                return Err(InstallError::Conflicts(vec![
                    BundleConflict::UntrustedLedger {
                        path: ledger_path(root, &bundle.name),
                        message,
                    },
                ]));
            }
            CommittedRecord::Proven(mut ledger) => {
                reconcile_intents(root, &mut ledger);
                if !ledgers.iter().any(|record| record.name == bundle.name) {
                    ledgers.push(ledger);
                }
            }
            CommittedRecord::Missing => {}
        }
        // Under the install lock the resolution is persisted: a pending
        // mark reconciled `Unwritten` cannot resurrect later as
        // `Written` when a peer's install re-creates the recorded bytes.
        let mut pending_records =
            load_pending_records_persisting(root).map_err(|source| InstallError::Ledger {
                path: root.join(PENDING_DIR),
                source,
                unrestored: Vec::new(),
            })?;

        // A pending record survives an interrupted install. Same fingerprint
        // means a retry of the same plan — its recorded originals are the
        // rollback baseline — unless this call parked it, in which case a
        // drift has since superseded its snapshot and it is re-registered
        // below rather than resumed. A different pending plan under this
        // name is the same "installed with different content" conflict a
        // committed ledger is. The same-name journal is the direct read
        // the preview shares: a journal the pending scan dropped still
        // reaches the conflict pass here, and one custody or provenance
        // cannot clear refuses the install it would block.
        let pending =
            match pending_record_gate(root, &bundle.name).map_err(|source| InstallError::Read {
                path: root.join(pending_relative(&bundle.name)),
                source,
            })? {
                PendingRecord::Refused(kind, message) => {
                    return Err(InstallError::Read {
                        path: root.join(pending_relative(&bundle.name)),
                        source: io::Error::new(kind, message),
                    });
                }
                PendingRecord::Proven(mut journal) => {
                    reconcile_intents(root, &mut journal);
                    if !pending_records
                        .iter()
                        .any(|record| record.name == bundle.name)
                    {
                        pending_records.push(journal.clone());
                    }
                    Some(journal)
                }
                PendingRecord::Missing => None,
            };
        let states = prepare_targets(root, &plan);
        let conflicts = conflicts_for(root, bundle, &plan, &ledgers, &pending_records, &states);
        let resume = match &pending {
            Some(pending) if pending.fingerprint() == fingerprint => !parked_here,
            // A different pending plan already surfaced as
            // `AlreadyInstalled` in the shared conflict pass.
            Some(_) => false,
            None => false,
        };
        // A mark the journal still cannot settle — a target that will
        // not read, or a revert whose directory entry could not be
        // confirmed — is evidence this install must not merge or
        // rewrite: the merged record and the rewritten journal would
        // discard the mark's shadowed proof and its rollback baseline.
        // Refuse before the journal or any artifact is touched; a retry
        // resolves the mark once the target reads or its entry confirms.
        if let Some(blocked) = pending.as_ref().and_then(unresolved_mark) {
            return Err(InstallError::Pending {
                path: root.join(pending_relative(&bundle.name)),
                message: format!(
                    "journal evidence for {} is unresolved — retry once the target reads",
                    blocked.path
                ),
            });
        }
        if !conflicts.is_empty() {
            return Err(InstallError::Conflicts(conflicts));
        }

        let ledger_file = ledger_path(root, &bundle.name);
        let pending_file = root.join(pending_relative(&bundle.name));
        let committed = ledgers.iter().find(|ledger| ledger.name == bundle.name);
        let reinstalled = committed.is_some_and(|ledger| ledger.fingerprint() == fingerprint);

        // A committed record carries the first install's evidence — the
        // pending journal parked by an interrupted reinstall may prove
        // writes the committed record never saw, so reconcile it in:
        // established ownership survives and only the journal's newer
        // marks augment it.
        let mut ledger = if reinstalled {
            let mut ledger = committed.expect("checked").clone();
            if let Some(journal) = &pending {
                merge_pending_evidence(&mut ledger, journal);
            }
            ledger
        } else if let Some(journal) = pending.as_ref().filter(|_| resume) {
            journal.clone()
        } else {
            let mut ledger = Ledger {
                schema: LEDGER_SCHEMA.to_owned(),
                name: bundle.name.clone(),
                artifacts: attempt_artifacts(root, &plan, &states)?,
                // Install-time provenance — the manifest's declared extras —
                // so uninstall can refuse an extra-artifact record this
                // install could never have produced.
                extras: Some(
                    bundle
                        .artifacts
                        .iter()
                        .map(|artifact| LedgerExtra {
                            path: artifact.path.to_string_lossy().into_owned(),
                            mode: artifact.mode.clone(),
                        })
                        .collect(),
                ),
            };
            // A drift retry re-registers baselines from scratch — but the
            // journal this call's earlier attempt parked still holds
            // proven evidence (a rollback skip leaves `Written` on a
            // moved-on target whose merge entries remain on disk).
            // Fold its proven marks in so surviving ownership is not
            // discarded with the superseded snapshot.
            if let Some(journal) = pending.as_ref().filter(|_| parked_here) {
                merge_pending_evidence(&mut ledger, journal);
            }
            // Park the record before the first host file changes — the crash
            // window keeps a rollback baseline instead of trusting
            // already-rewritten files as "originals" on retry. Provenance
            // is sensitive: refuse a foreign-owned or traversable pending
            // directory rather than staging evidence other users can read.
            crate::eval::private_dir(&root.join(PENDING_DIR)).map_err(|source| {
                InstallError::Ledger {
                    path: root.join(PENDING_DIR),
                    source,
                    unrestored: Vec::new(),
                }
            })?;
            let text = ledger_text(&ledger);
            write_confined(root, &pending_relative(&bundle.name), &text).map_err(|source| {
                InstallError::Ledger {
                    path: pending_file.clone(),
                    source,
                    unrestored: Vec::new(),
                }
            })?;
            parked_here = true;
            ledger
        };

        // The reinstall journal parks before the first write for the
        // same crash-window reason the first install's record does — and
        // it parks the *layered* record: established evidence merged in
        // above, per-attempt marks layered on by the callback below. A
        // parked fresh-attempt record would strand an earlier
        // interrupted attempt's proven writes — evidence recovered in
        // memory but never persisted again.
        if reinstalled {
            crate::eval::private_dir(&root.join(PENDING_DIR)).map_err(|source| {
                InstallError::Ledger {
                    path: root.join(PENDING_DIR),
                    source,
                    unrestored: Vec::new(),
                }
            })?;
            write_confined(root, &pending_relative(&bundle.name), &ledger_text(&ledger)).map_err(
                |source| InstallError::Ledger {
                    path: pending_file.clone(),
                    source,
                    unrestored: Vec::new(),
                },
            )?;
        }

        // Durable per-write evidence: each artifact the apply lands is
        // recorded into the pending record before the next write, so a
        // crash mid-apply leaves ownership marks an uninstall (or the
        // resuming install) can act on instead of an all-`Unknown`
        // record that preserves a hook it cannot prove it wrote. A
        // reinstall journals the same way — its committed ledger cannot
        // see writes it never made, so an interrupted reinstall needs a
        // parked shadow the commit reconciles. A persist failure rolls
        // the apply back like a write failure — unrecorded writes are
        // exactly what this closes.
        let mut on_applied = |applied: &Applied, stage: WriteStage| -> io::Result<()> {
            let Some(record) = ledger
                .artifacts
                .iter_mut()
                .find(|a| a.path == applied.relative.to_string_lossy())
            else {
                return Ok(());
            };
            match stage {
                // The revert intent persists before the target changes —
                // a crash mid-rollback leaves this mark for the next
                // reader to resolve against the live file. Its baseline
                // is what *this* attempt observed before writing: a
                // retry may have watched the file drift past the first
                // install's baseline, and only the retry's own restore
                // target proves its revert completed.
                WriteStage::Reverting => {
                    record.applied = Some(AppliedOwnership::Reverting);
                    record.revert_baseline = applied.original.clone();
                }
                // A rolled-back write restores whatever evidence it
                // shadowed — an earlier attempt's proven mark stands —
                // or drops the proof entirely when there was none, so a
                // later file carrying the same bytes is never claimed.
                // Evidence stays for writes the rollback could not
                // revert (they never reach this arm).
                WriteStage::Reverted => revert_record(record),
                // The restore found the file moved on under newer bytes.
                // A whole-file write leaves nothing of ours behind when
                // its bytes are gone — drop the claim like a revert —
                // while a merge's proven contributions may still be
                // inside and keep their mark.
                WriteStage::Skipped => match record.mode {
                    WriteMode::Create => revert_record(record),
                    WriteMode::JsonMerge { .. } => {
                        record.applied = Some(AppliedOwnership::Written);
                        record.revert_baseline = None;
                    }
                },
                // Landed after this attempt's own Intent: the per-attempt
                // fields were set at the intent stage — only the mark
                // upgrades.
                WriteStage::Landed if record.applied == Some(AppliedOwnership::Intent) => {
                    record.applied = Some(AppliedOwnership::Written);
                }
                _ => {
                    // Prior evidence decides how this write's proof lands:
                    // established ownership unions the new delta onto what
                    // earlier writes proved and keeps the earliest restore
                    // baseline; an unproven record's contributions are a
                    // *projection*, not proof — the first proven write
                    // replaces them with the delta it demonstrably added
                    // and adopts the baseline it actually observed.
                    if record.prior.is_none() {
                        // Park the evidence this attempt is about to
                        // overwrite: a revert — or a later reader finding
                        // the `Intent` never landed — restores exactly
                        // what earlier writes proved.
                        record.prior = Some(Box::new(LedgerArtifact {
                            prior: None,
                            revert_baseline: None,
                            ..record.clone()
                        }));
                    }
                    let proven = matches!(record.applied, None | Some(AppliedOwnership::Written));
                    record.applied = Some(match stage {
                        WriteStage::Intent => AppliedOwnership::Intent,
                        WriteStage::Landed => AppliedOwnership::Written,
                        WriteStage::Reverting | WriteStage::Reverted | WriteStage::Skipped => {
                            unreachable!("handled")
                        }
                    });
                    // The intent record carries the bytes about to be
                    // written: a resume reconciling `Intent` can prove the
                    // write landed instead of claiming whatever foreign
                    // bytes it finds.
                    record.written = Some(applied.written.clone());
                    let doc = applied
                        .original
                        .as_deref()
                        .and_then(|text| parse_document(text).ok());
                    let delta = contributions(
                        &record.mode,
                        &record.fragment,
                        applied.original.as_deref(),
                        doc.as_ref(),
                    );
                    if proven {
                        record.contributions =
                            union_contributions(&record.contributions, delta.as_ref());
                    } else {
                        record.contributions = delta;
                        record.original = applied.original.clone();
                    }
                }
            }
            write_confined(root, &pending_relative(&bundle.name), &ledger_text(&ledger))
        };
        let apply = match apply_plan_prepared(root, &plan, &states, &mut on_applied) {
            // The registered baseline drifted between read and apply —
            // drift itself rolls back what this attempt wrote, so a
            // bounded re-check and re-register can retry cleanly.
            Err(super::apply::ApplyError::BaselineDrift { .. }) if drift_retries < 3 => {
                drift_retries += 1;
                continue;
            }
            result => result.map_err(InstallError::Apply)?,
        };
        // Durable applied ownership: which files this install's apply
        // actually wrote. A first install leaves `Unwritten` on files it
        // never had to touch; a resumed install that found a file already
        // in state cannot prove ownership — an earlier interrupted
        // attempt and an independent matching write are indistinguishable
        // — so the record stays `Unknown` and restore preserves + reports
        // rather than claiming a file it cannot prove it wrote. A
        // committed record's established evidence stands untouched.
        for artifact in &mut ledger.artifacts {
            let target = root.join(&artifact.path);
            artifact.applied = if apply.changed.contains(&target) {
                // The apply callback already layered this attempt's
                // proven delta onto established evidence — the final
                // mark is all that remains to record.
                Some(AppliedOwnership::Written)
            } else if resume && !reinstalled {
                // Unprovable only where the record carries no evidence —
                // a committed ledger a crash returned to pending still
                // knows its apply wrote the file.
                artifact.applied.or(Some(AppliedOwnership::Unknown))
            } else {
                match artifact.applied {
                    // The record this call parked said unproven; the
                    // apply provably did not write this file, so it was
                    // never ours.
                    Some(AppliedOwnership::Unknown) if parked_here => {
                        Some(AppliedOwnership::Unwritten)
                    }
                    // Committed or legacy evidence already recorded —
                    // including a prior install's `Unknown`, whose doubt
                    // this unchanged apply cannot resolve.
                    existing => existing,
                }
            };
        }
        // The committed record carries only settled evidence — `prior`
        // shadows are mid-attempt state, kept on `ledger` itself because
        // a failed commit's restore still needs them to hand ownership
        // back to what earlier writes proved.
        let mut settled = ledger.clone();
        for artifact in &mut settled.artifacts {
            artifact.prior = None;
            artifact.revert_baseline = None;
        }
        if reinstalled {
            // A repeat install that actually rewrote targets commits the
            // upgraded ownership evidence — uninstall must not preserve a
            // file this run demonstrably wrote.
            if &settled != committed.expect("checked") {
                match commit_ledger(root, &bundle.name, &settled) {
                    LedgerCommit::Confirmed => {}
                    // The ledger is already visible on disk — keep the
                    // journal as the recovery record until its entry is
                    // confirmed durable, and never roll the applied
                    // files back over the record that describes them.
                    LedgerCommit::Unconfirmed(source) => {
                        release_install_lock(root, install_lock);
                        return Err(InstallError::Ledger {
                            path: ledger_file,
                            source,
                            unrestored: Vec::new(),
                        });
                    }
                    // The committed record stays the old one — restore
                    // only what this attempt wrote, to the bytes each
                    // target held immediately before the apply, so the
                    // tree matches the ledger that describes it. The
                    // journal records each revert as it lands.
                    LedgerCommit::Refused(source) => {
                        return Err(InstallError::Ledger {
                            path: ledger_file,
                            source,
                            unrestored: restore_applied_journaled(
                                root,
                                &apply,
                                &mut ledger,
                                &bundle.name,
                            ),
                        });
                    }
                }
            } else if pending.is_some() {
                // The visible record already matches the settled one, so
                // the commit is skipped — but a parked journal means an
                // earlier commit's rename may have landed while its
                // directory entry never confirmed, and the journal is
                // the only durable recovery record until it does. Confirm
                // the ledger's entry before the journal may go: a crash
                // between them must not take the only record.
                sync_parent_confined(root, &ledger_relative(&bundle.name)).map_err(|source| {
                    InstallError::Ledger {
                        path: ledger_file.clone(),
                        source,
                        unrestored: Vec::new(),
                    }
                })?;
            }
            // A stray pending record means a previous commit crashed after
            // writing the ledger — clean it up and report idempotent
            // success only once the removal is confirmed durable.
            drop_pending_journal(root, &bundle.name).map_err(|source| InstallError::Cleanup {
                path: pending_file.clone(),
                source,
            })?;
            release_install_lock(root, install_lock);
            return Ok(InstallReport {
                name: bundle.name.clone(),
                reinstalled: true,
                apply,
                plan,
                ledger: ledger_file,
            });
        }

        match commit_ledger(root, &bundle.name, &settled) {
            LedgerCommit::Confirmed => {}
            // The ledger is already visible on disk — keep the journal
            // as the recovery record until its entry is confirmed
            // durable, and never roll the applied files back over the
            // record that describes them.
            LedgerCommit::Unconfirmed(source) => {
                release_install_lock(root, install_lock);
                return Err(InstallError::Ledger {
                    path: ledger_file,
                    source,
                    unrestored: Vec::new(),
                });
            }
            // The plan applied but cannot be uninstalled — restore only
            // what this attempt wrote, to the bytes each target held
            // immediately before the apply. A file the apply left
            // untouched keeps whatever content and ownership it has —
            // restoring a recorded original onto it would roll back a
            // file this run never changed. The pending record stays: it
            // is the crash baseline a retry needs.
            LedgerCommit::Refused(source) => {
                return Err(InstallError::Ledger {
                    path: ledger_file,
                    source,
                    unrestored: restore_applied_journaled(root, &apply, &mut ledger, &bundle.name),
                });
            }
        }
        // Committed — the pending record's job is done. Its removal must
        // be durable before success is reported: a journal that survives,
        // or an unlink whose entry went unconfirmed, is stale recovery
        // evidence a crash can re-expose over the committed ledger. The
        // committed record stays for a retry to finish the cleanup.
        drop_pending_journal(root, &bundle.name).map_err(|source| InstallError::Cleanup {
            path: pending_file.clone(),
            source,
        })?;
        let _ = remove_dir_confined(root, Path::new(PENDING_DIR));
        release_install_lock(root, install_lock);
        return Ok(InstallReport {
            name: bundle.name.clone(),
            reinstalled: false,
            apply,
            plan,
            ledger: ledger_file,
        });
    }
}

/// Release the install-root lock — by closing the descriptor, never by
/// unlinking the lockfile. A contender that opened the file while we
/// held it waits on our inode's flock; deleting the file would let that
/// waiter acquire the stale inode while a new opener locks a fresh one,
/// and two processes would serialize on different inodes at once. The
/// persistent `.ahe-lock/install` file is the handoff anchor: it stays
/// put so every contender's open resolves to the same lock.
fn release_install_lock(_root: &Path, lock: crate::eval::StateLock) {
    drop(lock);
}

fn ledger_text(ledger: &Ledger) -> String {
    serde_json::to_string_pretty(ledger).unwrap_or_else(|_| "{}".to_owned()) + "\n"
}

/// The entries a merge artifact actually contributes — the fragment minus
/// whatever the pre-install document already carried under `at` — so
/// uninstall removes the bundle's additions, not matching entries the
/// host supplied itself. `None` for whole-file artifacts (the file's own
/// bytes decide drift at restore) and when the contribution cannot be
/// computed, in which case the fragment stands in.
fn contributions(
    mode: &WriteMode,
    fragment_text: &str,
    original: Option<&str>,
    original_doc: Option<&Value>,
) -> Option<Value> {
    let WriteMode::JsonMerge { at } = mode else {
        return None;
    };
    let fragment: Value = serde_json::from_str(fragment_text).ok()?;
    let parsed = original.and_then(|text| parse_document(text).ok());
    let original = original_doc.or(parsed.as_ref());
    let subtree = original.and_then(|doc| lookup_at(doc, at));
    // An empty object records "the merge contributed nothing" — distinct
    // from a missing field, which leaves legacy ledgers on the fragment
    // fallback.
    Some(contribution(&fragment, subtree).unwrap_or_else(|| Value::Object(Map::new())))
}

/// Navigate `at`'s dotted segments inside `doc` — the subtree a merge
/// targets, or `None` when the document lacks it.
fn lookup_at<'v>(doc: &'v Value, at: &str) -> Option<&'v Value> {
    let mut node = doc;
    for segment in at.split('.').filter(|segment| !segment.is_empty()) {
        node = node.as_object()?.get(segment)?;
    }
    Some(node)
}

/// Merge two recorded contribution sets — the ownership an earlier write
/// proved plus the additions a later attempt demonstrably made. Objects
/// union key-wise, arrays union by membership; where the sets disagree
/// on a slot's shape the newer evidence stands.
fn union_contributions(established: &Option<Value>, added: Option<&Value>) -> Option<Value> {
    fn union(a: &Value, b: &Value) -> Value {
        match (a, b) {
            (Value::Object(ma), Value::Object(mb)) => {
                let mut merged = ma.clone();
                for (key, value) in mb {
                    merged
                        .entry(key.clone())
                        .and_modify(|existing| *existing = union(existing, value))
                        .or_insert_with(|| value.clone());
                }
                Value::Object(merged)
            }
            (Value::Array(la), Value::Array(lb)) => {
                let mut merged = la.clone();
                for item in lb {
                    if !merged.contains(item) {
                        merged.push(item.clone());
                    }
                }
                Value::Array(merged)
            }
            (_, b) => b.clone(),
        }
    }
    match (established, added) {
        (Some(a), Some(b)) => Some(union(a, b)),
        (a, None) => a.clone(),
        (None, b) => b.cloned(),
    }
}

/// The unproven record of one apply attempt: every planned artifact with
/// the baseline this attempt observed and the delta it alone would add,
/// marked `Unknown` until a journal write proves the file landed.
fn attempt_artifacts(
    root: &Path,
    plan: &InstallationPlan,
    states: &[PreparedTarget],
) -> Result<Vec<LedgerArtifact>, InstallError> {
    let mut artifacts = Vec::with_capacity(plan.artifacts.len());
    for (index, artifact) in plan.artifacts.iter().enumerate() {
        let state = &states[index];
        let original = match &state.read {
            Ok(original) => original.clone(),
            Err(source) => {
                return Err(InstallError::Read {
                    path: root.join(&artifact.path),
                    source: io::Error::new(source.kind(), source.to_string()),
                })
            }
        };
        artifacts.push(LedgerArtifact {
            path: artifact.path.to_string_lossy().into_owned(),
            mode: artifact.mode.clone(),
            fragment: artifact.content.clone(),
            original: original.clone(),
            written: None,
            contributions: contributions(
                &artifact.mode,
                &artifact.content,
                original.as_deref(),
                state.doc.as_ref(),
            ),
            // Explicitly unproven at park time — distinct from a legacy
            // record's absent field, which a committed ledger reads as
            // implicit ownership.
            applied: Some(AppliedOwnership::Unknown),
            prior: None,
            revert_baseline: None,
        });
    }
    Ok(artifacts)
}

/// What of `fragment` the merge added on top of `original` — `None` when
/// the fragment added nothing the document did not already carry.
fn contribution(fragment: &Value, original: Option<&Value>) -> Option<Value> {
    match (fragment, original) {
        (Value::Object(fragment_map), Some(Value::Object(original_map))) => {
            let added: Map<String, Value> = fragment_map
                .iter()
                .filter_map(|(key, value)| {
                    contribution(value, original_map.get(key)).map(|c| (key.clone(), c))
                })
                .collect();
            (!added.is_empty()).then_some(Value::Object(added))
        }
        (Value::Array(fragment_items), Some(Value::Array(original_items))) => {
            let added: Vec<Value> = fragment_items
                .iter()
                .filter(|item| !original_items.contains(item))
                .cloned()
                .collect();
            (!added.is_empty()).then_some(Value::Array(added))
        }
        (_, Some(original)) if fragment == original => None,
        _ => Some(fragment.clone()),
    }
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
    /// Owner-scoped files foreign content replaced after the install —
    /// preserved in place because the bundle's contribution could not be
    /// confirmed, and listed so the host can finish the job by hand.
    pub conflicts: Vec<PathBuf>,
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
    /// The record is parseable but is not this bundle's ledger — wrong
    /// identity, or destinations and write modes no install produces.
    /// Nothing is mutated: a substituted or modified ledger cannot aim
    /// a restore, rewrite or delete at files outside the bundle system.
    UntrustedLedger { path: PathBuf, message: String },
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
            UninstallError::UntrustedLedger { path, message } => {
                write!(f, "untrusted bundle ledger {}: {message}", path.display())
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
/// created are removed only while they still carry the installed bytes;
/// a file foreign content replaced is preserved and reported as a
/// conflict. Host documents lose exactly the bundle's recorded
/// contributions — originals are restored byte-for-byte when nothing
/// else changed, and foreign post-install edits are preserved otherwise.
/// A pending record left by an interrupted install uninstalls the same
/// way. The ledger is kept only when a restore fails, so a retry can
/// finish.
///
/// The ledger itself is untrusted input: its recorded name must match
/// the file it was loaded from and every recorded destination must be
/// one the install layer can legitimately write — verified before any
/// mutation, so a substituted or modified record cannot aim a restore,
/// rewrite or delete outside the bundle's own stores.
pub fn uninstall_bundle(root: &Path, name: &str) -> Result<UninstallReport, UninstallError> {
    if !valid_name(name) {
        return Err(UninstallError::InvalidName {
            name: name.to_owned(),
        });
    }
    // Restores, rewrites and the ledger removal share the install lock
    // with `install_bundle` — mutations under one root must not
    // interleave.
    let install_lock =
        crate::eval::lock_named(root, "install").ok_or_else(|| UninstallError::Restore {
            failures: vec![
                "install root lock unavailable — bundle mutations cannot be serialized".to_owned(),
            ],
        })?;
    let ledger_file = ledger_path(root, name);
    let pending_file = root.join(pending_relative(name));
    // A committed ledger, or the pending record an interrupted install
    // left — either records enough to undo what was written. The
    // provenance check and the read run on the same open handle, so the
    // bytes that authorize restores are provably the inode that passed
    // the custody check.
    let (record_relative, record_file, text) = {
        let committed = read_ledger_record(root, &ledger_relative(name)).map_err(|source| {
            UninstallError::LedgerRead {
                path: ledger_file.clone(),
                source,
            }
        })?;
        match committed {
            LedgerRead::Trusted(text) => (ledger_relative(name), ledger_file.clone(), text),
            LedgerRead::Untrusted => {
                return Err(UninstallError::UntrustedLedger {
                    path: ledger_file.clone(),
                    message: "ledger record is not an owner-only engine file".to_owned(),
                })
            }
            LedgerRead::Missing => {
                // The committed record reads as absent — possibly a
                // landed unlink whose directory sync never confirmed.
                // Confirm the ledger directory before the pending
                // record uninstalls in its place.
                sync_parent_confined(root, &ledger_relative(name)).map_err(|source| {
                    UninstallError::Restore {
                        failures: vec![format!(
                            "cannot confirm absence of ledger {}: {source}",
                            ledger_file.display()
                        )],
                    }
                })?;
                let pending =
                    read_ledger_record(root, &pending_relative(name)).map_err(|source| {
                        UninstallError::LedgerRead {
                            path: pending_file.clone(),
                            source,
                        }
                    })?;
                match pending {
                    LedgerRead::Trusted(text) => {
                        (pending_relative(name), pending_file.clone(), text)
                    }
                    LedgerRead::Untrusted => {
                        return Err(UninstallError::UntrustedLedger {
                            path: pending_file.clone(),
                            message: "pending record is not an owner-only engine file".to_owned(),
                        })
                    }
                    LedgerRead::Missing => {
                        // Both records read as absent — the same picture
                        // a landed unlink whose directory sync never
                        // confirmed leaves, and a crash can still
                        // resurrect the record behind a successful
                        // report. Confirm each record directory before
                        // the empty report may stand.
                        for relative in [ledger_relative(name), pending_relative(name)] {
                            sync_parent_confined(root, &relative).map_err(|source| {
                                UninstallError::Restore {
                                    failures: vec![format!(
                                        "cannot confirm record removal {}: {source}",
                                        root.join(&relative).display()
                                    )],
                                }
                            })?;
                        }
                        release_install_lock(root, install_lock);
                        return Ok(UninstallReport::default());
                    }
                }
            }
        }
    };
    let ledger: Ledger =
        serde_json::from_str(&text).map_err(|error| UninstallError::LedgerParse {
            path: record_file.clone(),
            message: error.to_string(),
        })?;
    if ledger.schema != LEDGER_SCHEMA {
        return Err(UninstallError::LedgerParse {
            path: record_file,
            message: format!("unrecognized ledger schema {:?}", ledger.schema),
        });
    }
    let mut ledger = ledger;
    reconcile_intents(root, &mut ledger);
    // A mark reconcile could not settle — a target that still will not
    // read leaves `intent`/`reverting` parked — proves nothing either
    // way. Restoring on the partial answer could drop evidence the
    // record still holds, so refuse while any mark stays unresolved; a
    // retry settles it once the target reads.
    if let Some(blocked) = unresolved_mark(&ledger) {
        return Err(UninstallError::Restore {
            failures: vec![format!(
                "{}: evidence for {} is unresolved — retry once the target reads",
                record_file.display(),
                blocked.path
            )],
        });
    }
    // The committed record won the lookup, but an interrupted reinstall
    // may have parked a journal proving writes the committed record
    // never recorded — its marks reconcile the same way a resume does.
    // A journal that cannot be read, parsed or proven must fail closed:
    // merging on the committed record alone would drop evidence the
    // journal may still hold, and the restore loop could still succeed
    // and delete it.
    if record_relative == ledger_relative(name) {
        match read_ledger_record(root, &pending_relative(name)).map_err(|source| {
            UninstallError::LedgerRead {
                path: pending_file.clone(),
                source,
            }
        })? {
            LedgerRead::Trusted(text) => {
                let mut journal: Ledger =
                    serde_json::from_str(&text).map_err(|error| UninstallError::LedgerParse {
                        path: pending_file.clone(),
                        message: error.to_string(),
                    })?;
                if journal.schema != LEDGER_SCHEMA {
                    return Err(UninstallError::LedgerParse {
                        path: pending_file.clone(),
                        message: format!("unrecognized ledger schema {:?}", journal.schema),
                    });
                }
                // A journal filed under this name must speak for it —
                // the same provenance gate the committed record passes.
                journal
                    .verify(name)
                    .map_err(|message| UninstallError::UntrustedLedger {
                        path: pending_file.clone(),
                        message,
                    })?;
                reconcile_intents(root, &mut journal);
                if let Some(blocked) = unresolved_mark(&journal) {
                    return Err(UninstallError::Restore {
                        failures: vec![format!(
                            "{}: journal evidence for {} is unresolved — retry once the target reads",
                            pending_file.display(),
                            blocked.path
                        )],
                    });
                }
                merge_pending_evidence(&mut ledger, &journal);
            }
            // A journal a wider audience could have replaced is not
            // "no journal": restoring from the committed record alone
            // and deleting it would leave hooks an interrupted reinstall
            // wrote with no recovery record. Refuse before any artifact
            // is restored or either record is removed.
            LedgerRead::Untrusted => {
                return Err(UninstallError::UntrustedLedger {
                    path: pending_file.clone(),
                    message: "pending record is not an owner-only engine file".to_owned(),
                })
            }
            LedgerRead::Missing => {}
        }
    }
    ledger
        .verify(name)
        .map_err(|message| UninstallError::UntrustedLedger {
            path: record_file.clone(),
            message,
        })?;
    // A committed record predating the `applied` field implicitly proves
    // every artifact was written — the older install committed its
    // ledger only after a complete apply. A *pending* record without the
    // field stays unprovable: its apply may never have run.
    let committed_record = record_relative == ledger_relative(name);
    for artifact in &mut ledger.artifacts {
        if committed_record {
            artifact.applied = artifact.applied.or(Some(AppliedOwnership::Written));
        }
    }

    let mut report = UninstallReport::default();
    let mut failures = Vec::new();
    for artifact in ledger.artifacts.iter().rev() {
        let relative = Path::new(&artifact.path);
        let path = root.join(relative);
        match restore_artifact(root, relative, artifact).and_then(|outcome| {
            // An outcome that clears this artifact's claim may rely on
            // a directory entry a crash can still reverse — a landed
            // rename or unlink whose parent sync failed, on this pass
            // or an earlier one that left the expected bytes already
            // visible. Confirm the entry before the evidence is
            // dropped; until the sync succeeds the restore has not
            // happened and the record survives for a retry.
            sync_parent_confined(root, relative)
                .map(|()| outcome)
                .map_err(|error| error.to_string())
        }) {
            Ok(Outcome::Restored) => report.restored.push(path),
            Ok(Outcome::Removed) => report.removed.push(path),
            Ok(Outcome::Rewritten) => report.rewritten.push(path),
            Ok(Outcome::Unchanged) => report.unchanged.push(path),
            Ok(Outcome::Conflict) => report.conflicts.push(path),
            Err(message) => failures.push(format!("{}: {message}", path.display())),
        }
    }
    if !failures.is_empty() {
        return Err(UninstallError::Restore { failures });
    }

    match remove_confined(root, &record_relative) {
        Ok(()) => report.ledger_removed = true,
        // The unlink landed; only its directory entry went unconfirmed.
        // Confirm it before the report may stand — a crash can
        // resurrect the ledger after a successful uninstall.
        Err(error) if mutated_but_unconfirmed(&error) => {
            sync_parent_confined(root, &record_relative).map_err(|source| {
                UninstallError::Restore {
                    failures: vec![format!(
                        "cannot confirm removal of ledger {}: {source}",
                        record_file.display()
                    )],
                }
            })?;
            report.ledger_removed = true;
        }
        // Already gone — possibly by an unlink whose entry was never
        // confirmed; the visible absence must be durable the same way.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sync_parent_confined(root, &record_relative).map_err(|source| {
                UninstallError::Restore {
                    failures: vec![format!(
                        "cannot confirm absence of ledger {}: {source}",
                        record_file.display()
                    )],
                }
            })?;
        }
        Err(source) => {
            return Err(UninstallError::Restore {
                failures: vec![format!(
                    "cannot remove ledger {}: {source}",
                    record_file.display()
                )],
            });
        }
    }
    // A crash between commit and pending removal can leave both — clean
    // up. The pending record claims paths the same way the ledger did:
    // a landed unlink needs its entry confirmed, and a record that
    // survives for any other reason fails the report rather than being
    // dropped while a success is claimed.
    match remove_confined(root, &pending_relative(name)) {
        Ok(()) => {}
        Err(error) if mutated_but_unconfirmed(&error) => {
            sync_parent_confined(root, &pending_relative(name)).map_err(|source| {
                UninstallError::Restore {
                    failures: vec![format!(
                        "cannot confirm removal of pending record {}: {source}",
                        pending_file.display()
                    )],
                }
            })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sync_parent_confined(root, &pending_relative(name)).map_err(|source| {
                UninstallError::Restore {
                    failures: vec![format!(
                        "cannot confirm absence of pending record {}: {source}",
                        pending_file.display()
                    )],
                }
            })?;
        }
        Err(source) => {
            return Err(UninstallError::Restore {
                failures: vec![format!(
                    "cannot remove pending record {}: {source}",
                    pending_file.display()
                )],
            });
        }
    }
    // Leave no empty state directories behind — anchored `remove_dir`
    // succeeds only when the directory is already empty.
    let _ = remove_dir_confined(root, Path::new(LEDGER_DIR));
    let _ = remove_dir_confined(root, Path::new(PENDING_DIR));
    let _ = remove_dir_confined(root, Path::new(super::ENGINE_NAMESPACE));
    release_install_lock(root, install_lock);
    Ok(report)
}

enum Outcome {
    Restored,
    Removed,
    Rewritten,
    Unchanged,
    /// Foreign content replaced the installed bytes — the file stays and
    /// is reported rather than overwritten or deleted blindly.
    Conflict,
}

/// The outcome a restore mutation reached. A post-mutation durability
/// failure — the rename replaced the bytes, or the unlink removed the
/// entry, and only the directory entry went unconfirmed — counts as the
/// outcome it aimed at: the change is already on disk and reporting it
/// as unrestored would misdescribe the tree.
fn restore_outcome(result: io::Result<()>, outcome: Outcome) -> Result<Outcome, String> {
    match result {
        Ok(()) => Ok(outcome),
        Err(error) if mutated_but_unconfirmed(&error) => Ok(outcome),
        Err(error) => Err(error.to_string()),
    }
}

fn restore_artifact(
    root: &Path,
    relative: &Path,
    artifact: &LedgerArtifact,
) -> Result<Outcome, String> {
    let current = read_confined(root, relative).map_err(|error| format!("cannot read: {error}"))?;
    match &artifact.mode {
        WriteMode::Create => {
            let applied = with_trailing_newline(&artifact.fragment);
            match (current, artifact.original.as_deref()) {
                // The install never wrote this file — nothing to undo.
                _ if artifact.applied == Some(AppliedOwnership::Unwritten) => {
                    Ok(Outcome::Unchanged)
                }
                (None, _) => Ok(Outcome::Unchanged),
                // Still exactly what install wrote — safe to revert, but
                // only on affirmative ownership: an unprovable record
                // (a resumed install that found these bytes already in
                // place, or a legacy record carrying no evidence)
                // preserves and reports instead of removing a file that
                // may be an independent matching write.
                (Some(current), _) if current == applied => match artifact.applied {
                    Some(AppliedOwnership::Written) => match artifact.original.as_deref() {
                        Some(original) => restore_outcome(
                            write_confined(root, relative, original),
                            Outcome::Restored,
                        ),
                        None => restore_outcome(remove_confined(root, relative), Outcome::Removed),
                    },
                    _ => Ok(Outcome::Conflict),
                },
                // Back at the pre-install bytes already.
                (Some(current), Some(original)) if current == original => Ok(Outcome::Unchanged),
                // Neither the installed bytes nor the original — foreign
                // content. Replacing or deleting it would destroy data
                // the bundle system never wrote; keep it and report.
                (Some(_), _) => Ok(Outcome::Conflict),
            }
        }
        WriteMode::JsonMerge { at } => {
            let Some(current_text) = current else {
                // The whole document is already gone — foreign cleanup;
                // none of the bundle's entries remain.
                return Ok(Outcome::Unchanged);
            };
            let current_value = parse_document(&current_text)
                .map_err(|message| format!("cannot parse document: {message}"))?;
            let original_value = artifact
                .original
                .as_deref()
                .map(parse_document)
                .transpose()
                .map_err(|message| format!("recorded original is invalid: {message}"))?;
            // What the install actually added — the recorded
            // contributions, or for ledgers written before the field
            // existed, rebuilt the same way install computes them: the
            // fragment minus what the recorded original already carried
            // under `at`. Entries the host supplied itself stay.
            let contributions: Value = match &artifact.contributions {
                Some(contributions) => contributions.clone(),
                None => {
                    let fragment: Value = serde_json::from_str(&artifact.fragment)
                        .map_err(|error| format!("recorded fragment is invalid: {error}"))?;
                    contribution(
                        &fragment,
                        original_value.as_ref().and_then(|doc| lookup_at(doc, at)),
                    )
                    .unwrap_or_else(|| Value::Object(Map::new()))
                }
            };
            let restored =
                restore_document(&current_value, at, &contributions, original_value.as_ref());
            if restored == current_value {
                return Ok(Outcome::Unchanged);
            }
            // The install never wrote this document, or cannot prove it
            // did — removing recorded contributions now could take
            // host-supplied entries with them, so the document is
            // preserved and reported.
            if artifact.applied != Some(AppliedOwnership::Written) {
                return Ok(if artifact.applied == Some(AppliedOwnership::Unwritten) {
                    Outcome::Unchanged
                } else {
                    Outcome::Conflict
                });
            }
            match (artifact.original.as_deref(), original_value.as_ref()) {
                (Some(original_text), Some(original_value)) if restored == *original_value => {
                    // Nothing foreign drifted — restore the host bytes
                    // exactly, comments and layout included.
                    restore_outcome(
                        write_confined(root, relative, original_text),
                        Outcome::Restored,
                    )
                }
                _ => {
                    if artifact.original.is_none() && restored == Value::Object(Map::new()) {
                        // The bundle created this document and nothing
                        // foreign remains.
                        return restore_outcome(remove_confined(root, relative), Outcome::Removed);
                    }
                    // Foreign edits drifted — remove only the recorded
                    // contributions from the *current* document's own
                    // layout so comments and unrelated edits survive.
                    let rendered = render_document(&current_text, &current_value, &restored)
                        .map_err(|message| format!("cannot preserve document layout: {message}"))?;
                    restore_outcome(
                        write_confined(root, relative, &rendered),
                        Outcome::Rewritten,
                    )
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
            // Multiset subtraction: each contributed item claims one
            // occurrence, so an equal entry the host added after the
            // install survives — the restore removes no more occurrences
            // than the installation contributed.
            let mut remaining = fragment_items.to_vec();
            let kept: Vec<Value> = current_items
                .iter()
                .filter(|item| match remaining.iter().position(|f| f == *item) {
                    Some(index) => {
                        remaining.remove(index);
                        false
                    }
                    None => true,
                })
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
