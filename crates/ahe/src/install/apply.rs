//! Transactional application of installation plans.
//!
//! [`super::adapt`] is pure: it returns the fragment AHE wants to place in a
//! host's hook store. This module is the optional host-side writer. It is:
//!
//! - **selective** — only AHE's hook entries are added. Unrelated hooks,
//!   unrelated config keys and JSONC comments outside an edited value survive
//!   byte-for-byte;
//! - **idempotent** — applying the same plan twice changes no bytes and
//!   reports the files as unchanged;
//! - **transactional** — a failure while applying a later artifact restores
//!   every file already touched by this call.
//!
//! `WriteMode::Create` targets are owner-scoped files (generated extensions,
//! one-file-per-owner bundles) and are written whole. `WriteMode::JsonMerge`
//! targets are host-owned documents: the fragment is merged into the existing
//! JSON(C) value at `at`, appending only entries the document does not
//! already contain.

use super::{scope_relative, Artifact, InstallationPlan, WriteMode, ENGINE_NAMESPACE, LEDGER_DIR};
use serde_json::{Map, Value};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Files written and files already in the requested state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub changed: Vec<PathBuf>,
    pub unchanged: Vec<PathBuf>,
}

/// Why an installation plan could not be applied.
#[derive(Debug)]
pub enum ApplyError {
    /// The artifact path is absolute, empty, uses backslashes, or contains
    /// `..` — the same scope line [`Artifact`] holds at its wire boundary.
    Scope {
        path: PathBuf,
    },
    /// Two artifacts in one plan target the same file.
    DuplicateArtifact {
        path: PathBuf,
    },
    Read {
        path: PathBuf,
        source: io::Error,
    },
    /// The existing document is not JSON/JSONC, the fragment is malformed,
    /// or the merge target is not an object.
    Parse {
        path: PathBuf,
        message: String,
    },
    Write {
        path: PathBuf,
        source: io::Error,
    },
    /// A write failed and at least one already-applied file could not be
    /// restored. `failure` is the original error; `restores` lists the
    /// failed rollback attempts.
    Rollback {
        failure: Box<ApplyError>,
        restores: Vec<String>,
    },
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::Scope { path } => {
                write!(
                    f,
                    "artifact path escapes its declared scope: {}",
                    path.display()
                )
            }
            ApplyError::DuplicateArtifact { path } => {
                write!(f, "duplicate artifact target: {}", path.display())
            }
            ApplyError::Read { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            ApplyError::Parse { path, message } => {
                write!(f, "cannot merge {}: {message}", path.display())
            }
            ApplyError::Write { path, source } => {
                write!(f, "cannot write {}: {source}", path.display())
            }
            ApplyError::Rollback { failure, restores } => {
                write!(
                    f,
                    "{failure}; rollback also failed: {}",
                    restores.join("; ")
                )
            }
        }
    }
}

impl std::error::Error for ApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ApplyError::Read { source, .. } | ApplyError::Write { source, .. } => Some(source),
            ApplyError::Rollback { failure, .. } => failure.source(),
            _ => None,
        }
    }
}

/// A file this call wrote, with the content it had before the write.
/// `relative` is kept (not the resolved absolute path) so rollback
/// re-resolves under the same confinement — a component swapped for a
/// symlink mid-apply cannot steer the restore outside `root`.
struct Applied {
    relative: PathBuf,
    original: Option<String>,
}

/// The pre-captured state of one artifact's target — the bytes plus the
/// parsed document for merge targets — read once for a conflict pass and
/// reused by [`apply_plan_prepared`] while the file is untouched.
#[derive(Debug)]
pub(crate) struct PreparedTarget {
    /// The target's bytes (`None` when absent) or the read error.
    pub(crate) read: io::Result<Option<String>>,
    /// `read` parsed when the artifact is a merge — `None` on absent,
    /// unreadable or unparseable documents; the parse error surfaces in
    /// the conflict report or at apply, never twice.
    pub(crate) doc: Option<Value>,
}

/// Read and parse every artifact target once — the shared pass a
/// conflict check and the apply that follows it both draw on.
pub(crate) fn prepare_targets(root: &Path, plan: &InstallationPlan) -> Vec<PreparedTarget> {
    plan.artifacts
        .iter()
        .map(|artifact| {
            let read = read_confined(root, &artifact.path);
            let doc = match (&artifact.mode, &read) {
                (WriteMode::JsonMerge { .. }, Ok(Some(text))) => parse_document(text).ok(),
                _ => None,
            };
            PreparedTarget { read, doc }
        })
        .collect()
}

/// Apply every artifact under `root`, restoring already-written files if a
/// later artifact fails.
pub fn apply_plan(root: &Path, plan: &InstallationPlan) -> Result<ApplyReport, ApplyError> {
    apply_plan_prepared(root, plan, &[])
}

/// [`apply_plan`] over targets [`prepare_targets`] already read: while a
/// target still matches the prepared bytes the parsed document is reused
/// instead of parsing the whole host configuration a second time; a
/// target that changed since is re-read and re-parsed, so concurrent
/// edits keep the same protection they always had.
pub(crate) fn apply_plan_prepared(
    root: &Path,
    plan: &InstallationPlan,
    prepared: &[PreparedTarget],
) -> Result<ApplyReport, ApplyError> {
    let mut report = ApplyReport::default();
    let mut applied: Vec<Applied> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();

    for (index, artifact) in plan.artifacts.iter().enumerate() {
        let path = target_path(root, artifact).map_err(|e| rollback(root, e, &applied))?;
        if !seen.insert(path.clone()) {
            return Err(rollback(
                root,
                ApplyError::DuplicateArtifact { path },
                &applied,
            ));
        }

        let existing = read_existing(&path).map_err(|source| {
            rollback(
                root,
                ApplyError::Read {
                    path: path.clone(),
                    source,
                },
                &applied,
            )
        })?;
        let prepared_doc = prepared
            .get(index)
            .filter(|target| {
                target.read.as_ref().ok().and_then(|t| t.as_deref()) == existing.as_deref()
            })
            .and_then(|target| target.doc.clone());
        let desired = desired_content(existing.as_deref(), prepared_doc, artifact, &path)
            .map_err(|e| rollback(root, e, &applied))?;

        if existing.as_deref() == Some(desired.as_str()) {
            report.unchanged.push(path);
            continue;
        }
        if existing.is_none() && desired.is_empty() {
            report.unchanged.push(path);
            continue;
        }

        if let Err(source) = write_confined(root, &artifact.path, &desired) {
            return Err(rollback(
                root,
                ApplyError::Write {
                    path: path.clone(),
                    source,
                },
                &applied,
            ));
        }
        applied.push(Applied {
            relative: artifact.path.clone(),
            original: existing,
        });
        report.changed.push(path);
    }
    Ok(report)
}

/// Artifact targets are authorized against the install's own catalog:
/// harness stores and engine-owned lifecycle specs. A plan deserialized
/// from an untrusted file can never aim a hook fragment at the ledger
/// that records the installation itself, nor at any other engine file —
/// under the engine namespace only whole-file Creates inside the spec
/// directory are legitimate.
fn target_path(root: &Path, artifact: &Artifact) -> Result<PathBuf, ApplyError> {
    let Some(raw) = artifact.path.to_str() else {
        return Err(ApplyError::Scope {
            path: artifact.path.clone(),
        });
    };
    let in_scope = scope_relative(raw)
        && (!artifact.path.starts_with(ENGINE_NAMESPACE)
            || (artifact.path.starts_with(crate::lifecycle::SPEC_DIR)
                && artifact.mode == WriteMode::Create
                && !artifact.path.starts_with(LEDGER_DIR)));
    if !in_scope {
        return Err(ApplyError::Scope {
            path: artifact.path.clone(),
        });
    }
    confined_path(root, &artifact.path).map_err(|source| {
        if source.kind() == io::ErrorKind::InvalidInput {
            ApplyError::Scope {
                path: artifact.path.clone(),
            }
        } else {
            ApplyError::Read {
                path: artifact.path.clone(),
                source,
            }
        }
    })
}

// ----------------------- root-confined file ops ---------------------------
//
// Artifact paths are textual and scope-checked, but `root.join(path)` alone
// does not confine: a symlinked parent component lets a target cross the
// declared root, and `fs::write` on a predictable temp name follows a
// planted symlink. Every touch below resolves each path component with
// no-follow handling, creates missing directories itself, and writes
// exclusively-created temp files. Rollback and uninstall use the same
// primitives, so a component swapped for a symlink mid-transaction refuses
// rather than restoring outside the root.

/// Resolve `relative` beneath `root`, refusing any existing component that
/// is a symlink — parent directories and the target alike. Missing
/// components resolve plainly for the caller to create.
pub(crate) fn confined_path(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut resolved = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("confined path {} is not root-relative", relative.display()),
            ));
        };
        resolved.push(name);
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} crosses a symlink", resolved.display()),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(resolved)
}

/// Create every missing directory component of `relative` under `root`
/// with no-follow handling, returning the resolved directory.
fn ensure_dir_confined(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut resolved = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("confined path {} is not root-relative", relative.display()),
            ));
        };
        resolved.push(name);
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} crosses a symlink", resolved.display()),
                ));
            }
            Ok(meta) if meta.is_dir() => continue,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} exists and is not a directory", resolved.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Owner-only by default: directories the engine creates —
                // the ledger store above all — must not expose host
                // configuration or rollback data to other local users.
                #[cfg(unix)]
                let created = {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&resolved)
                };
                #[cfg(not(unix))]
                let created = fs::create_dir(&resolved);
                match created {
                    Ok(()) => {}
                    // Lost the race to a real directory — fine; to a
                    // planted symlink — refuse.
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&resolved)?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "confined path {} crosses a non-directory",
                                    resolved.display()
                                ),
                            ));
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(resolved)
}

/// `read_existing` under confinement — same `NotFound` → `None` contract.
pub(crate) fn read_confined(root: &Path, relative: &Path) -> io::Result<Option<String>> {
    read_existing(&confined_path(root, relative)?)
}

pub(crate) fn read_existing(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Atomic write under confinement: missing parent directories are created
/// component-wise without following links, the temp file is exclusively
/// created (a planted file or symlink at the temp name is never written
/// through), and the rename replaces `relative` atomically.
pub(crate) fn write_confined(root: &Path, relative: &Path, content: &str) -> io::Result<()> {
    let name = relative.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "artifact path has no file name",
        )
    })?;
    let parent = ensure_dir_confined(root, relative.parent().unwrap_or(Path::new("")))?;
    // A symlinked target is refused rather than atomically replaced: the
    // engine only ever writes files it can reason about under the root.
    let target = confined_path(root, relative)?;
    // A replacement keeps the file's own mode — a restrictive host
    // settings file is never widened; a fresh file (ledger records, new
    // hooks) is owner-only rather than umask-default.
    #[cfg(unix)]
    let mode = fs::metadata(&target)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o777
        })
        .unwrap_or(0o600);
    for n in 0..64u32 {
        let tmp = parent.join(format!(
            ".{}.ahe-tmp-{}-{n}",
            name.to_string_lossy(),
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(mode));
                }
                use std::io::Write as _;
                let result = file
                    .write_all(content.as_bytes())
                    .and_then(|()| fs::rename(&tmp, &target));
                if result.is_err() {
                    let _ = fs::remove_file(&tmp);
                }
                return result;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free confined temp name",
    ))
}

/// `fs::remove_file` under the same confinement — a component swapped for
/// a symlink between apply and rollback refuses instead of deleting a file
/// outside `root`.
pub(crate) fn remove_confined(root: &Path, relative: &Path) -> io::Result<()> {
    fs::remove_file(confined_path(root, relative)?)
}

fn desired_content(
    existing: Option<&str>,
    existing_doc: Option<Value>,
    artifact: &Artifact,
    path: &Path,
) -> Result<String, ApplyError> {
    match &artifact.mode {
        WriteMode::Create => Ok(with_trailing_newline(&artifact.content)),
        WriteMode::JsonMerge { at } => {
            merge_document(existing, existing_doc, at, &artifact.content, path)
        }
    }
}

pub(crate) fn with_trailing_newline(content: &str) -> String {
    let mut owned = content.to_owned();
    if !owned.is_empty() && !owned.ends_with('\n') {
        owned.push('\n');
    }
    owned
}

fn rollback(root: &Path, failure: ApplyError, applied: &[Applied]) -> ApplyError {
    let mut failures = Vec::new();
    for entry in applied.iter().rev() {
        let outcome = match entry.original.as_deref() {
            Some(text) => write_confined(root, &entry.relative, text),
            None => match remove_confined(root, &entry.relative) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            },
        };
        if let Err(error) = outcome {
            failures.push(format!("{}: {error}", entry.relative.display()));
        }
    }
    if failures.is_empty() {
        failure
    } else {
        ApplyError::Rollback {
            failure: Box::new(failure),
            restores: failures,
        }
    }
}

// ----------------------------- JSON(C) merge ------------------------------

fn merge_document(
    existing: Option<&str>,
    existing_doc: Option<Value>,
    at: &str,
    fragment_text: &str,
    path: &Path,
) -> Result<String, ApplyError> {
    let fragment: Value =
        serde_json::from_str(fragment_text).map_err(|error| ApplyError::Parse {
            path: path.to_owned(),
            message: format!("invalid artifact fragment: {error}"),
        })?;
    if !fragment.is_object() {
        return Err(ApplyError::Parse {
            path: path.to_owned(),
            message: "artifact fragment is not a JSON object".to_owned(),
        });
    }

    let Some(text) = existing.filter(|text| !text.trim().is_empty()) else {
        let mut root = Value::Object(Map::new());
        merge_at(&mut root, at, &fragment).map_err(|message| ApplyError::Parse {
            path: path.to_owned(),
            message,
        })?;
        let mut rendered =
            serde_json::to_string_pretty(&root).map_err(|error| ApplyError::Parse {
                path: path.to_owned(),
                message: error.to_string(),
            })?;
        rendered.push('\n');
        return Ok(rendered);
    };

    // The prepared pass may already have parsed these exact bytes — reuse
    // that document instead of paying the whole-document parse again.
    let mut root = match existing_doc {
        Some(doc) => doc,
        None => parse_document(text).map_err(|message| ApplyError::Parse {
            path: path.to_owned(),
            message,
        })?,
    };
    let before = root.clone();
    merge_at(&mut root, at, &fragment).map_err(|message| ApplyError::Parse {
        path: path.to_owned(),
        message,
    })?;
    if root == before {
        return Ok(text.to_owned());
    }
    let mut scanner = Scanner::at(text, 0);
    let root_span = scanner.scan_value().map_err(|message| ApplyError::Parse {
        path: path.to_owned(),
        message: format!("cannot locate document value: {message}"),
    })?;
    let rendered = render_preserving(text, &before, &root, root_span).map_err(|message| {
        ApplyError::Parse {
            path: path.to_owned(),
            message: format!("cannot preserve document layout: {message}"),
        }
    })?;
    let mut output = String::with_capacity(text.len() + rendered.len());
    output.push_str(&text[..root_span.0]);
    output.push_str(&rendered);
    output.push_str(&text[root_span.1..]);
    Ok(output)
}

pub(crate) fn parse_document(text: &str) -> Result<Value, String> {
    let normalized = normalize_jsonc(text)?;
    serde_json::from_str(&normalized).map_err(|error| error.to_string())
}

fn merge_at(root: &mut Value, at: &str, fragment: &Value) -> Result<(), String> {
    if !root.is_object() {
        return Err("hook store root is not a JSON object".to_owned());
    }
    if at.is_empty() {
        merge_values(root, fragment);
        return Ok(());
    }
    let mut target = root;
    for segment in at.split('.') {
        if segment.is_empty() {
            return Err(format!("invalid merge path {at:?}"));
        }
        if !target.is_object() {
            return Err(format!("{segment} parent is not a JSON object"));
        }
        target = target
            .as_object_mut()
            .expect("checked object")
            .entry(segment.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !target.is_object() {
            return Err(format!("{segment} is not a JSON object"));
        }
    }
    merge_values(target, fragment);
    Ok(())
}

/// Merge `incoming` into `base`: objects merge by key, arrays append entries
/// that are not already present (structural equality), scalars overwrite only
/// when they differ. Existing keys absent from `incoming` are never removed.
fn merge_values(base: &mut Value, incoming: &Value) {
    match incoming {
        Value::Object(incoming_map) => {
            if !base.is_object() {
                *base = Value::Object(Map::new());
            }
            let base_map = base.as_object_mut().expect("object");
            for (key, value) in incoming_map {
                match base_map.get_mut(key) {
                    Some(existing) => merge_values(existing, value),
                    None => {
                        base_map.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        Value::Array(incoming_items) => {
            if !base.is_array() {
                *base = Value::Array(Vec::new());
            }
            let base_items = base.as_array_mut().expect("array");
            for item in incoming_items {
                if !base_items.contains(item) {
                    base_items.push(item.clone());
                }
            }
        }
        _ => {
            if base != incoming {
                *base = incoming.clone();
            }
        }
    }
}

/// Render `new` by editing only the changed spans of `old`'s original text.
/// Comments, key order and unrelated members outside those spans are kept.
/// Members and elements `new` no longer carries — an uninstall's removed
/// contributions — are cut with one separator comma, so surrounding
/// comments and foreign edits survive byte-for-byte.
fn render_preserving(
    text: &str,
    old: &Value,
    new: &Value,
    span: (usize, usize),
) -> Result<String, String> {
    let segment = text
        .get(span.0..span.1)
        .ok_or_else(|| "value span out of bounds".to_owned())?;
    if old == new {
        return Ok(segment.to_owned());
    }
    match (old, new) {
        (Value::Object(old_map), Value::Object(new_map)) => {
            let members = Scanner::at(segment, 0).scan_object()?;
            let mut edits = Vec::new();
            let mut added: Vec<(&String, &Value)> = Vec::new();
            for (key, value) in new_map {
                match old_map.get(key) {
                    Some(before) => {
                        if before != value {
                            let member = members
                                .iter()
                                .find(|member| &member.key == key)
                                .ok_or_else(|| format!("member {key:?} disappeared"))?;
                            let replacement = render_preserving(
                                segment,
                                before,
                                value,
                                (member.start, member.end),
                            )?;
                            edits.push((member.start, member.end, replacement));
                        }
                    }
                    None => added.push((key, value)),
                }
            }
            // Members `new` dropped — delete each with the comma that
            // separates it, keeping comments and every other member.
            for (index, member) in members.iter().enumerate() {
                if !old_map.contains_key(&member.key) || new_map.contains_key(&member.key) {
                    continue;
                }
                let mut after = Scanner::at(segment, member.end);
                after.skip()?;
                let edit = if after.byte() == Some(b',') {
                    (member.key_start, after.i + 1, String::new())
                } else if index > 0 {
                    // Last member, no trailing comma: cut the comma that
                    // separated it from the previous member.
                    let mut before = Scanner::at(segment, members[index - 1].end);
                    before.skip()?;
                    let start = if before.byte() == Some(b',') {
                        before.i
                    } else {
                        member.key_start
                    };
                    (start, member.end, String::new())
                } else {
                    (member.key_start, member.end, String::new())
                };
                edits.push(edit);
            }
            if !added.is_empty() {
                let span = (0, segment.len());
                let (position, insertion) = object_insertion(segment, &members, span, &added)?;
                edits.push((position, position, insertion));
            }
            apply_edits(segment, edits)
        }
        (Value::Array(old_items), Value::Array(new_items)) => {
            let elements = Scanner::at(segment, 0).scan_array()?;
            // Pair old elements with the new sequence in order — a kept
            // item matches the next unmatched new item; anything else is
            // a removal, cut with one separator comma.
            let mut edits = Vec::new();
            let mut cursor = 0usize;
            for (index, ((start, end), item)) in elements.iter().zip(old_items.iter()).enumerate() {
                let kept = new_items[cursor.min(new_items.len())..]
                    .iter()
                    .position(|kept| kept == item)
                    .map(|offset| cursor + offset);
                match kept {
                    Some(at) => cursor = at + 1,
                    None => {
                        let mut after = Scanner::at(segment, *end);
                        after.skip()?;
                        let edit = if after.byte() == Some(b',') {
                            // Element plus its trailing separator comma.
                            (*start, after.i + 1, String::new())
                        } else if index > 0 {
                            // Last element without a trailing comma: cut
                            // the comma that separated it from the
                            // previous element.
                            let mut before = Scanner::at(segment, elements[index - 1].1);
                            before.skip()?;
                            (
                                if before.byte() == Some(b',') {
                                    before.i
                                } else {
                                    *start
                                },
                                *end,
                                String::new(),
                            )
                        } else {
                            (*start, *end, String::new())
                        };
                        edits.push(edit);
                    }
                }
            }
            let added: Vec<&Value> = new_items[cursor.min(new_items.len())..].iter().collect();
            if !added.is_empty() {
                let span = (0, segment.len());
                let (position, insertion) = array_insertion(segment, &elements, span, &added)?;
                edits.push((position, position, insertion));
            }
            apply_edits(segment, edits)
        }
        _ => Ok(pretty_indented(new, "")),
    }
}

/// Re-render `new` over `text`'s original layout — the same span-preserving
/// edit the merge path performs, shared with the uninstall path so removed
/// contributions leave the surrounding document (comments included)
/// byte-for-byte.
pub(crate) fn render_document(text: &str, old: &Value, new: &Value) -> Result<String, String> {
    let mut scanner = Scanner::at(text, 0);
    let span = scanner.scan_value()?;
    let rendered = render_preserving(text, old, new, span)?;
    let mut output = String::with_capacity(text.len() + rendered.len());
    output.push_str(&text[..span.0]);
    output.push_str(&rendered);
    output.push_str(&text[span.1..]);
    Ok(output)
}

fn object_insertion(
    text: &str,
    members: &[Member],
    span: (usize, usize),
    added: &[(&String, &Value)],
) -> Result<(usize, String), String> {
    let close = span
        .1
        .checked_sub(1)
        .ok_or_else(|| "empty object span".to_owned())?;
    let close_indent = closing_indent(text, span);
    let member_indent = format!("{close_indent}  ");
    let rendered: Vec<String> = added
        .iter()
        .map(|(key, value)| {
            format!(
                "{}: {}",
                serde_json::to_string(key).unwrap_or_default(),
                pretty_indented(value, &member_indent)
            )
        })
        .collect();
    let joined = rendered.join(&format!(",\n{member_indent}"));
    match members.last() {
        None => Ok((close, format!("\n{member_indent}{joined}\n{close_indent}"))),
        Some(last) => {
            let mut scanner = Scanner::at(text, last.end);
            scanner.skip()?;
            let (position, lead) = if scanner.byte() == Some(b',') {
                (scanner.i + 1, "\n")
            } else {
                (last.end, ",\n")
            };
            Ok((position, format!("{lead}{member_indent}{joined}")))
        }
    }
}

fn array_insertion(
    text: &str,
    elements: &[(usize, usize)],
    span: (usize, usize),
    added: &[&Value],
) -> Result<(usize, String), String> {
    let close = span
        .1
        .checked_sub(1)
        .ok_or_else(|| "empty array span".to_owned())?;
    let close_indent = closing_indent(text, span);
    let element_indent = format!("{close_indent}  ");
    let rendered: Vec<String> = added
        .iter()
        .map(|value| pretty_indented(value, &element_indent))
        .collect();
    let joined = rendered.join(&format!(",\n{element_indent}"));
    match elements.last() {
        None => Ok((close, format!("\n{element_indent}{joined}\n{close_indent}"))),
        Some((_, last_end)) => {
            let mut scanner = Scanner::at(text, *last_end);
            scanner.skip()?;
            let (position, lead) = if scanner.byte() == Some(b',') {
                (scanner.i + 1, "\n")
            } else {
                (*last_end, ",\n")
            };
            Ok((position, format!("{lead}{element_indent}{joined}")))
        }
    }
}

fn apply_edits(text: &str, mut edits: Vec<(usize, usize, String)>) -> Result<String, String> {
    edits.sort_by_key(|edit| std::cmp::Reverse(edit.0));
    let mut output = text.to_owned();
    for (start, end, replacement) in edits {
        if start > end || end > output.len() {
            return Err("edit span out of bounds".to_owned());
        }
        output.replace_range(start..end, &replacement);
    }
    Ok(output)
}

fn line_leading_indent(text: &str, position: usize) -> String {
    let position = position.min(text.len());
    let line_start = text[..position].rfind('\n').map_or(0, |line| line + 1);
    text[line_start..position]
        .chars()
        .take_while(|character| matches!(character, ' ' | '\t'))
        .collect()
}

fn closing_indent(text: &str, span: (usize, usize)) -> String {
    let close = span.1.saturating_sub(1);
    let line_start = text[..close].rfind('\n').map_or(0, |line| line + 1);
    let prefix = &text[line_start..close];
    if prefix
        .chars()
        .all(|character| matches!(character, ' ' | '\t'))
    {
        prefix.to_owned()
    } else {
        line_leading_indent(text, span.0)
    }
}

fn pretty_indented(value: &Value, indent: &str) -> String {
    let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_owned());
    let mut output = String::new();
    for (index, line) in pretty.lines().enumerate() {
        if index > 0 {
            output.push('\n');
            output.push_str(indent);
        }
        output.push_str(line);
    }
    output
}

// ------------------------- position-aware scanner -------------------------

struct Member {
    key: String,
    /// Where the member's key starts — a removal cuts from here.
    key_start: usize,
    start: usize,
    end: usize,
}

/// Minimal JSONC span scanner. It runs only over a document serde_json has
/// already accepted (after comment/trailing-comma normalization), so it can
/// stay positional: its job is to find the exact byte ranges to splice.
struct Scanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Scanner<'a> {
    fn at(text: &'a str, i: usize) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            i,
        }
    }

    fn byte(&self) -> Option<u8> {
        self.bytes.get(self.i).copied()
    }

    fn skip(&mut self) -> Result<(), String> {
        loop {
            while matches!(self.byte(), Some(byte) if byte.is_ascii_whitespace()) {
                self.i += 1;
            }
            match (self.byte(), self.bytes.get(self.i + 1).copied()) {
                (Some(b'/'), Some(b'/')) => {
                    self.i += 2;
                    while matches!(self.byte(), Some(byte) if byte != b'\n') {
                        self.i += 1;
                    }
                }
                (Some(b'/'), Some(b'*')) => {
                    self.i += 2;
                    while self.i + 1 < self.bytes.len()
                        && !(self.bytes[self.i] == b'*' && self.bytes[self.i + 1] == b'/')
                    {
                        self.i += 1;
                    }
                    if self.i + 1 >= self.bytes.len() {
                        return Err("unterminated block comment".to_owned());
                    }
                    self.i += 2;
                }
                _ => return Ok(()),
            }
        }
    }

    fn scan_value(&mut self) -> Result<(usize, usize), String> {
        self.skip()?;
        let start = self.i;
        match self.byte() {
            Some(b'{') => {
                self.scan_object()?;
            }
            Some(b'[') => {
                self.scan_array()?;
            }
            Some(b'"') => {
                self.scan_string()?;
            }
            Some(b't') => self.literal("true")?,
            Some(b'f') => self.literal("false")?,
            Some(b'n') => self.literal("null")?,
            Some(b'-') | Some(b'0'..=b'9') => {
                while let Some(byte) = self.byte() {
                    if byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']' | b'/') {
                        break;
                    }
                    self.i += 1;
                }
            }
            _ => return Err(format!("expected JSON value at byte {start}")),
        }
        if self.i == start {
            return Err(format!("empty JSON value at byte {start}"));
        }
        Ok((start, self.i))
    }

    fn literal(&mut self, literal: &str) -> Result<(), String> {
        if self.text[self.i..].starts_with(literal) {
            self.i += literal.len();
            Ok(())
        } else {
            Err(format!("expected {literal} at byte {}", self.i))
        }
    }

    fn scan_string(&mut self) -> Result<(usize, usize), String> {
        let start = self.i;
        if self.byte() != Some(b'"') {
            return Err(format!("expected string at byte {start}"));
        }
        self.i += 1;
        loop {
            match self.byte() {
                Some(b'\\') => self.i += 2,
                Some(b'"') => {
                    self.i += 1;
                    return Ok((start, self.i));
                }
                Some(_) => self.i += 1,
                None => return Err("unterminated string".to_owned()),
            }
        }
    }

    fn scan_object(&mut self) -> Result<Vec<Member>, String> {
        if self.byte() != Some(b'{') {
            return Err(format!("expected object at byte {}", self.i));
        }
        self.i += 1;
        let mut members = Vec::new();
        loop {
            self.skip()?;
            match self.byte() {
                Some(b'}') => {
                    self.i += 1;
                    return Ok(members);
                }
                Some(b'"') => {}
                _ => return Err("expected object key".to_owned()),
            }
            let (key_start, key_end) = self.scan_string()?;
            let key = serde_json::from_str::<String>(&self.text[key_start..key_end])
                .map_err(|error| format!("invalid object key: {error}"))?;
            self.skip()?;
            if self.byte() != Some(b':') {
                return Err("expected ':' after object key".to_owned());
            }
            self.i += 1;
            let (start, end) = self.scan_value()?;
            members.push(Member {
                key,
                key_start,
                start,
                end,
            });
            self.skip()?;
            match self.byte() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(members);
                }
                _ => return Err("expected ',' or '}' in object".to_owned()),
            }
        }
    }

    fn scan_array(&mut self) -> Result<Vec<(usize, usize)>, String> {
        if self.byte() != Some(b'[') {
            return Err(format!("expected array at byte {}", self.i));
        }
        self.i += 1;
        let mut elements = Vec::new();
        loop {
            self.skip()?;
            if self.byte() == Some(b']') {
                self.i += 1;
                return Ok(elements);
            }
            elements.push(self.scan_value()?);
            self.skip()?;
            match self.byte() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(elements);
                }
                _ => return Err("expected ',' or ']' in array".to_owned()),
            }
        }
    }
}

// ------------------------- JSONC normalization ----------------------------

fn normalize_jsonc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                if i > bytes.len() || bytes.get(i.wrapping_sub(1)) != Some(&b'"') {
                    return Err("unterminated string".to_owned());
                }
                output.push_str(&text[start..i]);
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 >= bytes.len() {
                    return Err("unterminated block comment".to_owned());
                }
                i += 2;
                output.push(' ');
            }
            b',' => {
                let mut lookahead = i + 1;
                loop {
                    while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                        lookahead += 1;
                    }
                    match (bytes.get(lookahead), bytes.get(lookahead + 1)) {
                        (Some(b'/'), Some(b'/')) => {
                            while lookahead < bytes.len() && bytes[lookahead] != b'\n' {
                                lookahead += 1;
                            }
                        }
                        (Some(b'/'), Some(b'*')) => {
                            lookahead += 2;
                            while lookahead + 1 < bytes.len()
                                && !(bytes[lookahead] == b'*' && bytes[lookahead + 1] == b'/')
                            {
                                lookahead += 1;
                            }
                            if lookahead + 1 >= bytes.len() {
                                return Err("unterminated block comment".to_owned());
                            }
                            lookahead += 2;
                        }
                        _ => break,
                    }
                }
                // JSONC permits a trailing comma; serde_json does not.
                if matches!(bytes.get(lookahead), Some(b'}') | Some(b']')) {
                    i += 1;
                } else {
                    output.push(',');
                    i += 1;
                }
            }
            _ => {
                let start = i;
                i += 1;
                while i < bytes.len() && !matches!(bytes[i], b'"' | b'/' | b',') {
                    i += 1;
                }
                output.push_str(&text[start..i]);
            }
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{adapt, harnesses, HookDecl, HookEvent, HookIntent};

    fn hook(event: HookEvent, command: &str) -> HookDecl {
        HookDecl {
            event,
            command: command.to_owned(),
            intent: HookIntent::default(),
            matcher: None,
            timeout: None,
        }
    }

    #[test]
    fn jsonc_comments_and_trailing_commas_parse() {
        let text = "{\n  // host note\n  \"hooks\": {\n    \"Stop\": [\n      {\"command\": \"x\"},\n    ],\n  },\n}\n";
        let value = parse_document(text).expect("JSONC parses");
        assert_eq!(value["hooks"]["Stop"][0]["command"], "x");
    }

    #[test]
    fn merge_appends_without_duplicating_existing_entries() {
        let mut base = serde_json::json!({
            "hooks": {"Stop": [{"command": "existing"}]}
        });
        let fragment = serde_json::json!({
            "Stop": [{"command": "existing"}, {"command": "new"}]
        });
        merge_at(&mut base, "hooks", &fragment).expect("merge");
        assert_eq!(base["hooks"]["Stop"][0]["command"], "existing");
        assert_eq!(base["hooks"]["Stop"][1]["command"], "new");
        let before = base.clone();
        merge_at(&mut base, "hooks", &fragment).expect("merge again");
        assert_eq!(base, before);
    }

    #[test]
    fn splicing_keeps_comments_and_host_members() {
        let text = "{\n  // keep this comment\n  \"theme\": \"dark\",\n  \"hooks\": {\n    // host hook below\n    \"PreToolUse\": [\n      {\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"host.sh\"}]},\n    ],\n  },\n}\n";
        let plan = adapt(
            &harnesses::CLAUDE.surface,
            &[hook(HookEvent::PreToolUse, "guard.sh")],
        );
        let artifact = &plan.artifacts[0];
        let merged = merge_document(Some(text), None, "hooks", &artifact.content, Path::new("x"))
            .expect("merge document");
        assert!(merged.contains("// keep this comment"), "{merged}");
        assert!(merged.contains("// host hook below"), "{merged}");
        assert!(merged.contains("host.sh"), "{merged}");
        assert!(merged.contains("guard.sh"), "{merged}");
        parse_document(&merged).expect("merged output is valid JSONC");
    }

    #[test]
    fn top_level_comments_survive_a_root_merge() {
        let text = "// header\n{\n  // inside\n  \"Stop\": []\n}\n// footer\n";
        let fragment = serde_json::json!({
            "Stop": [{"hooks": [{"command": "a.sh"}]}]
        })
        .to_string();
        let rendered =
            merge_document(Some(text), None, "", &fragment, Path::new("x")).expect("merge");
        assert!(rendered.starts_with("// header\n"), "{rendered}");
        assert!(rendered.ends_with("// footer\n"), "{rendered}");
        assert!(rendered.contains("// inside"), "{rendered}");
        parse_document(&rendered).expect("valid");
    }

    #[test]
    fn object_and_array_insertion_after_trailing_commas_stays_valid() {
        let text = "{\n  \"a\": 1,\n}\n";
        let mut root = parse_document(text).expect("JSONC parses");
        let before = root.clone();
        merge_at(&mut root, "", &serde_json::json!({"b": {"list": [1]}})).expect("merge");
        let mut scanner = Scanner::at(text, 0);
        let span = scanner.scan_value().expect("root span");
        let rendered = render_preserving(text, &before, &root, span).expect("render");
        assert!(rendered.contains("\"b\""), "{rendered}");
        assert!(rendered.contains("\"a\": 1"), "{rendered}");
        parse_document(&rendered).expect("valid after object insertion");

        let text = "{\n  \"list\": [1,],\n}\n";
        let mut root = parse_document(text).expect("JSONC parses");
        let before = root.clone();
        merge_at(&mut root, "", &serde_json::json!({"list": [2]})).expect("merge");
        let mut scanner = Scanner::at(text, 0);
        let span = scanner.scan_value().expect("root span");
        let rendered = render_preserving(text, &before, &root, span).expect("render");
        assert_eq!(rendered.matches("\"list\"").count(), 1, "{rendered}");
        parse_document(&rendered).expect("valid after array insertion");
    }

    #[test]
    fn a_second_merge_returns_the_document_byte_for_byte() {
        let text = "{\n  \"hooks\": {\n    \"Stop\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"a.sh\"}]},\n    ],\n  },\n}\n";
        let plan = adapt(&harnesses::CLAUDE.surface, &[hook(HookEvent::Stop, "b.sh")]);
        let first = merge_document(
            Some(text),
            None,
            "hooks",
            &plan.artifacts[0].content,
            Path::new("x"),
        )
        .expect("first merge");
        let second = merge_document(
            Some(&first),
            None,
            "hooks",
            &plan.artifacts[0].content,
            Path::new("x"),
        )
        .expect("second merge");
        assert_eq!(first, second);
    }
}
