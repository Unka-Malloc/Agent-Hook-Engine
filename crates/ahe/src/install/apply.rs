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
    /// The rollback baseline for this call's writes: each changed
    /// artifact's scope-relative target, the bytes the file held
    /// immediately before this apply wrote it, and the bytes the apply
    /// wrote. A later transaction stage that fails (the ledger commit)
    /// restores a target only while it still holds the recorded write —
    /// a file that moved on belongs to a newer writer and is left alone.
    pub(crate) originals: Vec<(PathBuf, Option<String>, String)>,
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
    /// The bytes a prepared read recorded no longer match the file — the
    /// registered baseline drifted between the check and the apply, so the
    /// caller must stop, re-check and re-ledger rather than merge onto a
    /// baseline the uninstall cannot reproduce.
    BaselineDrift {
        path: PathBuf,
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
            ApplyError::BaselineDrift { path } => {
                write!(
                    f,
                    "registered baseline for {} changed between check and apply; re-check required",
                    path.display()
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
pub(crate) struct Applied {
    pub(crate) relative: PathBuf,
    pub(crate) original: Option<String>,
    /// The bytes this attempt wrote — a restore may only replace a file
    /// that still holds exactly them.
    pub(crate) written: String,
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

/// When in the write sequence `on_applied` fires — `Intent` *before* the
/// replacement bytes touch the target, `Landed` after they do. The
/// intent record is the durable evidence that a crash mid-write leaves
/// an explainable artifact: on resume the pending entry reconciles
/// `Intent` against the live file — bytes still matching the recorded
/// baseline mean the write never ran (`Unwritten`), anything else means
/// the write (or a concurrent edit) reached disk and the artifact stays
/// `Written` for restore purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStage {
    Intent,
    Landed,
    /// A revert is about to run on this path: the journal records the
    /// intent before the target changes, so a crash mid-rollback leaves
    /// a mark the next reader resolves against the live file instead of
    /// trusting a `Written` that may no longer hold.
    Reverting,
    /// A landed write rollback just reverted: the journal must drop the
    /// proof so a stale `Written` cannot later claim a file that now
    /// belongs to whoever wrote the matching bytes next.
    Reverted,
    /// The restore left the file alone — it moved on under newer bytes
    /// but may still carry this attempt's merge contributions, so the
    /// journal proof stands.
    Skipped,
}

/// Apply every artifact under `root`, restoring already-written files if a
/// later artifact fails.
pub fn apply_plan(root: &Path, plan: &InstallationPlan) -> Result<ApplyReport, ApplyError> {
    apply_plan_prepared(root, plan, &[], &mut |_, _| Ok(()))
}

/// [`apply_plan`] over targets [`prepare_targets`] already read: while a
/// target still matches the prepared bytes the parsed document is reused
/// instead of parsing the whole host configuration a second time; a
/// target that changed since is re-read and re-parsed, so concurrent
/// edits keep the same protection they always had. `on_applied` runs
/// after each successful write, before the next one — the caller's
/// durable per-artifact evidence — and a refusal rolls the apply back
/// like a failed write.
pub(crate) fn apply_plan_prepared(
    root: &Path,
    plan: &InstallationPlan,
    prepared: &[PreparedTarget],
    on_applied: &mut dyn FnMut(&Applied, WriteStage) -> io::Result<()>,
) -> Result<ApplyReport, ApplyError> {
    // Authorization precedes every mutation: all targets must resolve
    // inside the install's own catalog before a directory is created or
    // permissions change — a refused plan leaves the tree untouched.
    let mut targets = Vec::with_capacity(plan.artifacts.len());
    let mut seen = std::collections::BTreeSet::new();
    for artifact in &plan.artifacts {
        let path = target_path(root, artifact)?;
        if !seen.insert(path.clone()) {
            return Err(ApplyError::DuplicateArtifact { path });
        }
        targets.push(path);
    }
    // The engine namespace holds lifecycle specs — sensitive stores under
    // the owner-only policy: verified private (created owner-only, proven
    // caller-owned, tightened) before a write touches it; a store that
    // cannot be verified refuses the plan rather than staging sensitive
    // files in a traversable or foreign directory. Where the platform
    // offers no anchored I/O every confined operation below refuses —
    // the namespace must not be created for a plan that can never apply.
    if plan
        .artifacts
        .iter()
        .any(|a| a.path.starts_with(crate::lifecycle::SPEC_DIR) && a.mode == WriteMode::Create)
    {
        #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
        crate::eval::private_dir(&root.join(ENGINE_NAMESPACE)).map_err(|source| {
            ApplyError::Write {
                path: root.join(ENGINE_NAMESPACE),
                source,
            }
        })?;
        #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
        return Err(ApplyError::Write {
            path: root.join(ENGINE_NAMESPACE),
            source: confinement_unavailable(Path::new(ENGINE_NAMESPACE)),
        });
    }
    let mut report = ApplyReport::default();
    let mut applied: Vec<Applied> = Vec::new();

    for (index, artifact) in plan.artifacts.iter().enumerate() {
        let path = targets[index].clone();

        let existing = read_confined(root, &artifact.path).map_err(|source| {
            rollback(
                root,
                ApplyError::Read {
                    path: path.clone(),
                    source,
                },
                &applied,
                on_applied,
            )
        })?;
        let prepared_doc = match prepared.get(index) {
            // The registered baseline still matches — reuse its parse.
            Some(target) => match &target.read {
                Ok(text) if text.as_deref() == existing.as_deref() => target.doc.clone(),
                // It drifted: merging now would build on a snapshot the
                // ledger does not describe — stop and make the caller
                // re-check and re-register.
                Ok(_) => {
                    return Err(rollback(
                        root,
                        ApplyError::BaselineDrift { path: path.clone() },
                        &applied,
                        on_applied,
                    ));
                }
                // A failed prepared read was already reported by the
                // conflict pass; the live read decides.
                Err(_) => None,
            },
            None => None,
        };
        let desired = desired_content(existing.as_deref(), prepared_doc, artifact, &path)
            .map_err(|e| rollback(root, e, &applied, on_applied))?;

        if existing.as_deref() == Some(desired.as_str()) {
            report.unchanged.push(path);
            continue;
        }
        if existing.is_none() && desired.is_empty() {
            report.unchanged.push(path);
            continue;
        }

        // The intent record lands before the replacement bytes do: a
        // crash between the two leaves `Intent` parked beside the
        // baseline the write was about to replace, and resume can read
        // the live file to decide whether the write ran.
        let record = Applied {
            relative: artifact.path.clone(),
            original: existing,
            written: desired.clone(),
        };
        if let Err(source) = on_applied(&record, WriteStage::Intent) {
            return Err(rollback(
                root,
                ApplyError::Write {
                    path: path.clone(),
                    source,
                },
                &applied,
                on_applied,
            ));
        }
        if let Err(source) = write_confined(root, &artifact.path, &desired) {
            // A rename that landed but could not confirm its directory
            // entry is a visible mutation: the artifact joins the
            // rollback set so the restore covers the file it changed.
            if mutated_but_unconfirmed(&source) {
                applied.push(record);
            }
            return Err(rollback(
                root,
                ApplyError::Write {
                    path: path.clone(),
                    source,
                },
                &applied,
                on_applied,
            ));
        }
        applied.push(record);
        if let Err(source) = on_applied(applied.last().expect("pushed"), WriteStage::Landed) {
            return Err(rollback(
                root,
                ApplyError::Write {
                    path: path.clone(),
                    source,
                },
                &applied,
                on_applied,
            ));
        }
        report.changed.push(path);
    }
    report.originals = applied
        .into_iter()
        .map(|a| (a.relative, a.original, a.written))
        .collect();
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
// planted symlink. Where the platform allows it (unix), every touch below
// is *anchored*: the trusted root is opened once as a directory handle and
// every component is resolved relative to an open fd with `O_NOFOLLOW`, so
// a concurrently replaced ancestor cannot redirect a read, write, rename
// or unlink — the fd pins the directory itself, not its name. Missing
// directories are created owner-only through `mkdirat`, temp files are
// exclusively created inside the anchored directory, and the rename is
// directory-relative. Rollback and uninstall use the same primitives, so a
// component swapped for a symlink mid-transaction refuses rather than
// restoring outside the root.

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

#[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
mod anchored {
    //! Root-anchored, no-follow file operations. Every component resolves
    //! relative to an open directory handle: a concurrently swapped
    //! ancestor can no longer redirect the operation, because the fd pins
    //! the directory itself rather than its path. std lacks `openat`, so
    //! the four syscalls this needs are declared directly.

    use std::ffi::{CStr, CString};
    use std::fs;
    use std::io::{self, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
    use std::path::{Component, Path, PathBuf};

    extern "C" {
        // `openat` is C-variadic (the mode lives behind `...`); on the
        // Darwin arm64 ABI variadic arguments come off the stack, so a
        // fixed-arity declaration would hand the kernel garbage.
        fn openat(dirfd: RawFd, path: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: RawFd, path: *const std::ffi::c_char, mode: u32) -> i32;
        fn renameat(
            olddirfd: RawFd,
            old: *const std::ffi::c_char,
            newdirfd: RawFd,
            new: *const std::ffi::c_char,
        ) -> i32;
        fn unlinkat(dirfd: RawFd, path: *const std::ffi::c_char, flags: i32) -> i32;
        fn fsync(fd: RawFd) -> i32;
    }

    /// The mutation an operation aimed at already landed — the rename
    /// replaced the target, or the unlink removed the entry — and only
    /// the parent directory's durability went unconfirmed. Wrapped
    /// inside `io::Error` so callers can tell a refused write apart from
    /// one whose bytes are already visible: rolling back over the
    /// latter would destroy content that "failed" only to sync.
    #[derive(Debug)]
    pub(super) struct MutatedButUnconfirmed(io::Error);

    impl std::fmt::Display for MutatedButUnconfirmed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.0)
        }
    }

    impl std::error::Error for MutatedButUnconfirmed {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// Process-relative `openat` base — identical on both targets.
    const AT_FDCWD: RawFd = -100;

    #[cfg(target_os = "macos")]
    mod oflags {
        pub const RDONLY: i32 = 0x0000;
        pub const WRONLY: i32 = 0x0001;
        pub const CREAT: i32 = 0x0200;
        pub const EXCL: i32 = 0x0800;
        pub const NOFOLLOW: i32 = 0x0100;
        pub const NONBLOCK: i32 = 0x0004;
        pub const DIRECTORY: i32 = 0x0010_0000;
        pub const CLOEXEC: i32 = 0x0100_0000;
    }

    #[cfg(target_os = "linux")]
    mod oflags {
        pub const RDONLY: i32 = 0;
        pub const WRONLY: i32 = 0o1;
        pub const CREAT: i32 = 0o100;
        pub const EXCL: i32 = 0o200;
        pub const NOFOLLOW: i32 = 0o400000;
        pub const NONBLOCK: i32 = 0o4000;
        pub const DIRECTORY: i32 = 0o200000;
        pub const CLOEXEC: i32 = 0o2000000;
    }

    fn last() -> io::Error {
        io::Error::last_os_error()
    }

    fn c_name(name: &std::ffi::OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))
    }

    fn from_fd(fd: i32) -> io::Result<fs::File> {
        if fd < 0 {
            return Err(last());
        }
        // The descriptor is exclusively owned from this point.
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }

    /// Open `name` as a directory relative to `dirfd`, never through a
    /// symlink; optionally create it owner-only first. A race-lost
    /// `mkdirat` simply re-opens — the winner's mode is kept only when it
    /// is a real directory. A create-mode open always confirms the entry
    /// inside `dirfd` before the directory is handed out: a directory
    /// left visible by an earlier attempt whose parent sync failed is
    /// indistinguishable from a long-existing one, and a crash can lose
    /// it — with everything written into it — after a caller relied on
    /// it. The same sync covers the fresh `mkdirat` and the lost-race
    /// re-open.
    fn open_dir_at(dirfd: RawFd, name: &CStr, create: bool) -> io::Result<fs::File> {
        use oflags::*;
        let flags = RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC;
        let fd = unsafe { openat(dirfd, name.as_ptr(), flags, 0) };
        if fd < 0 {
            let error = last();
            if !(create && error.kind() == io::ErrorKind::NotFound) {
                return Err(error);
            }
            if unsafe { mkdirat(dirfd, name.as_ptr(), 0o700) } != 0 {
                let error = last();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            let fd = unsafe { openat(dirfd, name.as_ptr(), flags, 0) };
            let file = from_fd(fd)?;
            if unsafe { fsync(dirfd) } != 0 {
                return Err(last());
            }
            return Ok(file);
        }
        let file = from_fd(fd)?;
        if create && unsafe { fsync(dirfd) } != 0 {
            return Err(last());
        }
        Ok(file)
    }

    /// The fd of the caller-trusted root — opened once so a rename of the
    /// root's own name cannot move the anchor.
    fn anchor(root: &Path) -> io::Result<fs::File> {
        let path = c_name(root.as_os_str())?;
        let fd = unsafe {
            openat(
                AT_FDCWD,
                path.as_ptr(),
                oflags::RDONLY | oflags::DIRECTORY | oflags::CLOEXEC,
                0,
            )
        };
        from_fd(fd)
    }

    /// The directory fd at `relative` beneath `root`: each component opens
    /// relative to the previous fd with no-follow semantics, so a swapped
    /// ancestor fails `ENOTDIR`/`ELOOP` at the level it was replaced
    /// rather than redirecting anything that follows.
    pub(super) fn open_beneath(root: &Path, relative: &Path, create: bool) -> io::Result<fs::File> {
        let mut dir = anchor(root)?;
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} is not root-relative", relative.display()),
                ));
            };
            let name = c_name(name)?;
            dir = open_dir_at(dir.as_raw_fd(), &name, create)?;
        }
        Ok(dir)
    }

    /// `readdir` needs the raw `dirent` — layout differs per platform, but
    /// `d_name` is nul-terminated inside the record either way.
    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct Dirent {
        d_ino: u64,
        d_seekoff: u64,
        d_reclen: u16,
        d_namlen: u16,
        d_type: u8,
        d_name: [u8; 256],
    }
    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct Dirent {
        d_ino: u64,
        d_off: i64,
        d_reclen: u16,
        d_type: u8,
        d_name: [u8; 256],
    }

    extern "C" {
        fn fdopendir(fd: RawFd) -> *mut std::ffi::c_void;
        fn readdir(dirp: *mut std::ffi::c_void) -> *mut Dirent;
        fn closedir(dirp: *mut std::ffi::c_void) -> i32;
        // `fcntl` is C-variadic — see the `openat` declaration.
        fn fcntl(fd: RawFd, cmd: i32, ...) -> i32;
        #[cfg(target_os = "macos")]
        fn __error() -> *mut i32;
        #[cfg(target_os = "linux")]
        fn __errno_location() -> *mut i32;
    }

    fn errno() -> *mut i32 {
        #[cfg(target_os = "macos")]
        unsafe {
            __error()
        }
        #[cfg(target_os = "linux")]
        unsafe {
            __errno_location()
        }
    }

    /// Entry names of the directory at `relative` beneath `root`, listed
    /// through the pinned fd itself: `fdopendir` consumes a dup of the
    /// descriptor, so the listing can never drift onto a replacement
    /// directory the way a path lookup could.
    pub(super) fn list_beneath(root: &Path, relative: &Path) -> io::Result<Vec<String>> {
        const F_DUPFD_CLOEXEC: i32 = if cfg!(target_os = "linux") { 1030 } else { 67 };
        let dir = open_beneath(root, relative, false)?;
        let dup = unsafe { fcntl(dir.as_raw_fd(), F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(last());
        }
        let dirp = unsafe { fdopendir(dup) };
        if dirp.is_null() {
            let error = last();
            unsafe { libc_close(dup) };
            return Err(error);
        }
        struct DirGuard(*mut std::ffi::c_void);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                unsafe { closedir(self.0) };
            }
        }
        let _guard = DirGuard(dirp);
        let mut names = Vec::new();
        loop {
            unsafe { *errno() = 0 };
            let entry = unsafe { readdir(dirp) };
            if entry.is_null() {
                if unsafe { *errno() } != 0 {
                    return Err(last());
                }
                return Ok(names);
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr().cast()) }
                .to_string_lossy()
                .into_owned();
            if name != "." && name != ".." {
                names.push(name);
            }
        }
    }

    extern "C" {
        fn close(fd: RawFd) -> i32;
    }
    unsafe fn libc_close(fd: RawFd) {
        close(fd);
    }

    /// (parent directory, leaf name) split for a confined relative path.
    fn split(relative: &Path) -> io::Result<(PathBuf, CString)> {
        let leaf = relative.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "confined path has no file name",
            )
        })?;
        Ok((
            relative.parent().unwrap_or(Path::new("")).to_path_buf(),
            c_name(leaf)?,
        ))
    }

    /// `read_to_string` beneath `root` — `NotFound` (of the file or any
    /// parent directory) maps to `None`, matching `read_existing`.
    pub(super) fn read_beneath(root: &Path, relative: &Path) -> io::Result<Option<String>> {
        let (parent, name) = split(relative)?;
        let dir = match open_beneath(root, &parent, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                oflags::RDONLY | oflags::NOFOLLOW | oflags::NONBLOCK | oflags::CLOEXEC,
                0,
            )
        };
        let mut file = match from_fd(fd) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // A blocking open would already have waited on a writer-less
        // FIFO; the non-blocking open plus this type gate keeps any
        // non-regular target from ever being read — a device or pipe's
        // bytes are not a host document.
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("confined path {} is not a regular file", relative.display()),
            ));
        }
        let mut text = String::new();
        use io::Read;
        file.read_to_string(&mut text)?;
        Ok(Some(text))
    }

    /// `fstat` + `read_to_string` on one anchored open: the returned bytes
    /// provably belong to the inode the metadata describes — a name swapped
    /// between a check and a use cannot make a different file pass the
    /// custody test one descriptor answered. The open is non-blocking and
    /// the file type is proven on the handle before a byte is read: a
    /// record that is not a regular file — a FIFO a blocking open would
    /// park on — answers its metadata with empty content and never
    /// reaches a read at all.
    pub(super) fn read_stat_beneath(
        root: &Path,
        relative: &Path,
    ) -> io::Result<Option<(fs::Metadata, String)>> {
        let (parent, name) = split(relative)?;
        let dir = match open_beneath(root, &parent, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                oflags::RDONLY | oflags::NOFOLLOW | oflags::NONBLOCK | oflags::CLOEXEC,
                0,
            )
        };
        let mut file = match from_fd(fd) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Ok(Some((meta, String::new())));
        }
        let mut text = String::new();
        use io::Read;
        file.read_to_string(&mut text)?;
        Ok(Some((meta, text)))
    }

    /// `fstat` beneath `root` on a no-follow open — the filesystem entry
    /// a name resolves to, without reading a byte of it. Alias checks ask
    /// whether two spellings reach the same entry, which the metadata
    /// answers directly whether the file reads or not.
    pub(super) fn stat_beneath(root: &Path, relative: &Path) -> io::Result<Option<fs::Metadata>> {
        let (parent, name) = split(relative)?;
        let dir = match open_beneath(root, &parent, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                oflags::RDONLY | oflags::NOFOLLOW | oflags::NONBLOCK | oflags::CLOEXEC,
                0,
            )
        };
        let file = match from_fd(fd) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(file.metadata()?))
    }

    /// Atomic anchored write: the exclusively-created temp file and the
    /// `renameat` target live in the same pinned directory — a planted
    /// symlink at either name is never followed, and a replaced ancestor
    /// cannot move the write outside `root`. A replacement keeps the
    /// file's own mode and never widens it; a fresh file is owner-only.
    /// The mode is fixed before any bytes are written and a restriction
    /// failure propagates rather than writing a permissive file.
    pub(super) fn write_beneath(root: &Path, relative: &Path, content: &str) -> io::Result<()> {
        let (parent, name) = split(relative)?;
        let dir = open_beneath(root, &parent, true)?;
        let dirfd = dir.as_raw_fd();
        // The target's own current mode — read through the same no-follow
        // fd so a swapped-in symlink cannot widen what we preserve. The
        // probe is non-blocking: a non-regular target (a writer-less FIFO)
        // must fail the metadata read, not park the write.
        #[cfg(unix)]
        let mode = {
            let fd = unsafe {
                openat(
                    dirfd,
                    name.as_ptr(),
                    oflags::RDONLY | oflags::NOFOLLOW | oflags::NONBLOCK | oflags::CLOEXEC,
                    0,
                )
            };
            match from_fd(fd) {
                Ok(file) => file
                    .metadata()
                    .map(|meta| {
                        use std::os::unix::fs::PermissionsExt;
                        meta.permissions().mode() & 0o777
                    })
                    .unwrap_or(0o600)
                    .min(0o600),
                Err(_) => 0o600,
            }
        };
        let leaf = name.to_string_lossy();
        for n in 0..64u32 {
            let tmp_name = c_name(std::ffi::OsStr::new(&format!(
                ".{leaf}.ahe-tmp-{}-{n}",
                std::process::id()
            )))?;
            let fd = unsafe {
                openat(
                    dirfd,
                    tmp_name.as_ptr(),
                    oflags::WRONLY | oflags::CREAT | oflags::EXCL | oflags::CLOEXEC,
                    0o600,
                )
            };
            match from_fd(fd) {
                Ok(mut file) => {
                    let outcome = (|| -> io::Result<()> {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            file.set_permissions(fs::Permissions::from_mode(mode))?;
                        }
                        file.write_all(content.as_bytes())?;
                        // The bytes must reach disk before the rename
                        // can claim to have landed — and the directory
                        // entry must be durable after it — or a crash
                        // can leave the file's contents and its name
                        // disagreeing about what the write was.
                        file.sync_all()?;
                        let renamed =
                            unsafe { renameat(dirfd, tmp_name.as_ptr(), dirfd, name.as_ptr()) };
                        if renamed != 0 {
                            return Err(last());
                        }
                        // The rename landed — the new bytes are visible
                        // whether or not the entry proves durable, so a
                        // sync failure is reported as a landed mutation,
                        // never as a write that did not happen.
                        dir.sync_all().map_err(|source| {
                            io::Error::new(source.kind(), MutatedButUnconfirmed(source))
                        })?;
                        Ok(())
                    })();
                    if outcome.is_err() {
                        unsafe {
                            unlinkat(dirfd, tmp_name.as_ptr(), 0);
                        }
                    }
                    return outcome;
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

    /// `unlinkat` beneath `root` — a rollback remove anchored to the same
    /// pinned directory the write used.
    pub(super) fn remove_beneath(root: &Path, relative: &Path) -> io::Result<()> {
        let (parent, name) = split(relative)?;
        let dir = open_beneath(root, &parent, false)?;
        if unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(last());
        }
        // The unlink must be durable before a caller records that the
        // removal happened — the directory entry syncs with it. The
        // entry is already gone either way, so a sync failure reports a
        // landed mutation, not a failed removal.
        dir.sync_all()
            .map_err(|source| io::Error::new(source.kind(), MutatedButUnconfirmed(source)))?;
        Ok(())
    }

    /// `unlinkat(…, AT_REMOVEDIR)` beneath `root` — pruning an empty
    /// engine-owned directory anchored to the pinned parent, so a swapped
    /// ancestor cannot aim the removal outside the root.
    pub(super) fn remove_dir_beneath(root: &Path, relative: &Path) -> io::Result<()> {
        // AT_REMOVEDIR: 0x200 on Linux, 0x80 on Darwin.
        #[cfg(target_os = "macos")]
        const AT_REMOVEDIR: i32 = 0x80;
        #[cfg(target_os = "linux")]
        const AT_REMOVEDIR: i32 = 0x200;
        let (parent, name) = split(relative)?;
        let dir = open_beneath(root, &parent, false)?;
        if unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), AT_REMOVEDIR) } != 0 {
            return Err(last());
        }
        dir.sync_all()
            .map_err(|source| io::Error::new(source.kind(), MutatedButUnconfirmed(source)))?;
        Ok(())
    }

    /// `fsync` on `relative`'s parent directory beneath `root` — the
    /// durability boundary a landed `renameat` or `unlinkat` must cross
    /// before a caller may drop the evidence describing it. It confirms
    /// an entry without redoing the mutation that created it. When a
    /// parent component is itself missing, the nearest existing
    /// ancestor is synced instead: the first absent entry lives in that
    /// ancestor, and confirming the absence is what keeps an unsynced
    /// rename or unlink from resurrecting the target a crash could
    /// still bring back.
    pub(super) fn sync_parent_beneath(root: &Path, relative: &Path) -> io::Result<()> {
        let (parent, _) = split(relative)?;
        let mut dir = anchor(root)?;
        for component in parent.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} is not root-relative", relative.display()),
                ));
            };
            let name = c_name(name)?;
            dir = match open_dir_at(dir.as_raw_fd(), &name, false) {
                Ok(next) => next,
                // The first missing component's entry lives in `dir` —
                // the nearest existing confined ancestor. Syncing it
                // confirms the absence the same way syncing an existing
                // parent confirms a present one.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return dir.sync_all();
                }
                Err(error) => return Err(error),
            };
        }
        dir.sync_all()
    }
}

/// Entry names of the directory at `relative` beneath `root`. On unix the
/// listing runs on the anchored directory handle itself (`fdopendir`);
/// elsewhere it falls back to the confined path — the best the platform
/// offers for enumeration, and every caller still resolves each name
/// through the anchored operations below.
/// Confinement is unavailable on platforms without descriptor-relative
/// no-follow operations: a check-then-use walk can be raced by a
/// concurrently writable install tree, so the operation refuses rather
/// than pretending a checked path is still the one being used.
#[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
fn confinement_unavailable(relative: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "confined installation I/O is unavailable on this platform — refusing {}",
            relative.display()
        ),
    )
}

pub(crate) fn list_confined(root: &Path, relative: &Path) -> io::Result<Vec<String>> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::list_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// `read_existing` under confinement — same `NotFound` → `None` contract.
pub(crate) fn read_confined(root: &Path, relative: &Path) -> io::Result<Option<String>> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::read_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// `fstat` + `read` under confinement on one open handle where the
/// platform offers it: the returned bytes provably belong to the inode
/// the metadata describes.
pub(crate) fn read_stat_confined(
    root: &Path,
    relative: &Path,
) -> io::Result<Option<(fs::Metadata, String)>> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::read_stat_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// `fstat` under confinement — `NotFound` (of the file or any parent
/// directory) maps to `None`. An alias gate asks which filesystem entry
/// a name reaches; the answer must not depend on the file being
/// readable, so this stats where `read_stat_confined` would read.
pub(crate) fn stat_confined(root: &Path, relative: &Path) -> io::Result<Option<fs::Metadata>> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::stat_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// Whether two confined stat answers describe the same filesystem entry —
/// the identity two spellings share when the filesystem equates their
/// names: ASCII case, Unicode folds, normalization forms.
#[cfg(unix)]
pub(crate) fn same_entry(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Confined stats exist only on unix — a comparison never runs elsewhere.
#[cfg(not(unix))]
pub(crate) fn same_entry(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    false
}

/// `remove_dir` under confinement — the anchored `unlinkat(AT_REMOVEDIR)`
/// where the platform offers it; a refusal elsewhere.
pub(crate) fn remove_dir_confined(root: &Path, relative: &Path) -> io::Result<()> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::remove_dir_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// Atomic write under confinement. On unix the whole operation is
/// fd-anchored (see [`anchored`]); elsewhere confinement cannot be
/// guaranteed against a concurrently writable tree, so the write is
/// refused rather than racing a checked path to its use.
pub(crate) fn write_confined(root: &Path, relative: &Path, content: &str) -> io::Result<()> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::write_beneath(root, relative, content)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// Whether a confined mutation failed *after* it became visible — the
/// rename replaced the target or the unlink removed the entry — and only
/// the parent directory's durability is unconfirmed. Callers must not
/// treat it as a refused operation: the new bytes, or the removal, are
/// already on disk and a rollback over them would destroy real content.
#[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn mutated_but_unconfirmed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<anchored::MutatedButUnconfirmed>())
}

/// On platforms without anchored operations the confined calls refuse
/// before mutating — the distinction cannot arise.
#[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn mutated_but_unconfirmed(_error: &io::Error) -> bool {
    false
}

/// `fsync` on `relative`'s parent directory under confinement — the
/// durability boundary a landed rename or unlink must cross before the
/// evidence describing it may be dropped. `NotFound` counts as
/// confirmed: the only component that can still be missing is `root`
/// itself, and an absent root has no confined entries left to lose.
pub(crate) fn sync_parent_confined(root: &Path, relative: &Path) -> io::Result<()> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        match anchored::sync_parent_beneath(root, relative) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
}

/// `fs::remove_file` under the same confinement — a component swapped for
/// a symlink between apply and rollback refuses instead of deleting a
/// file outside `root`; on platforms without anchored operations the
/// removal itself refuses.
pub(crate) fn remove_confined(root: &Path, relative: &Path) -> io::Result<()> {
    #[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
    {
        anchored::remove_beneath(root, relative)
    }
    #[cfg(not(all(unix, any(target_os = "macos", target_os = "linux"))))]
    {
        Err(confinement_unavailable(relative))
    }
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

fn rollback(
    root: &Path,
    failure: ApplyError,
    applied: &[Applied],
    on_applied: &mut dyn FnMut(&Applied, WriteStage) -> io::Result<()>,
) -> ApplyError {
    let originals: Vec<(PathBuf, Option<String>, String)> = applied
        .iter()
        .map(|a| (a.relative.clone(), a.original.clone(), a.written.clone()))
        .collect();
    let failures = restore_originals(root, &originals, &mut |relative, status| {
        let stage = match status {
            RevertStatus::Reverting => WriteStage::Reverting,
            RevertStatus::Reverted => WriteStage::Reverted,
            RevertStatus::Skipped => WriteStage::Skipped,
        };
        if let Some(record) = applied.iter().find(|a| a.relative == relative) {
            on_applied(record, stage)?;
        }
        Ok(())
    });
    if failures.is_empty() {
        failure
    } else {
        ApplyError::Rollback {
            failure: Box::new(failure),
            restores: failures
                .into_iter()
                .map(|(path, message)| format!("{}: {message}", path.display()))
                .collect(),
        }
    }
}

/// Restore the files one apply attempt wrote, newest first — each to the
/// bytes it held immediately before the write, or removed when it did
/// not exist. A target is reverted only while it still holds the bytes
/// the attempt wrote: a file that changed since belongs to a newer
/// writer and is left alone. Only entries the attempt recorded are
/// touched, and a missing restore baseline reports `unrestored` rather
/// than guessing.
/// Per-path transition of a restore pass. `Reverting` fires before the
/// target changes so a journal can record the intent. `Reverted` means
/// the file was put back to its pre-attempt bytes (or removed when it
/// had none), was already there, or was already gone — nothing the
/// attempt wrote remains. `Skipped` means the file moved on under
/// newer bytes: the revert left it alone by design, and the attempt's
/// contributions may still be inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevertStatus {
    Reverting,
    Reverted,
    Skipped,
}

pub(crate) fn restore_applied(
    root: &Path,
    report: &ApplyReport,
    notify: &mut dyn FnMut(&Path, RevertStatus) -> io::Result<()>,
) -> Vec<String> {
    restore_originals(root, &report.originals, notify)
        .into_iter()
        .map(|(path, message)| format!("{}: {message}", path.display()))
        .collect()
}

fn restore_originals(
    root: &Path,
    originals: &[(PathBuf, Option<String>, String)],
    notify: &mut dyn FnMut(&Path, RevertStatus) -> io::Result<()>,
) -> Vec<(PathBuf, String)> {
    let mut failures = Vec::new();
    for (relative, original, written) in originals.iter().rev() {
        // The revert intent is durable before the target changes: a
        // crash between the two leaves the journal's `Reverting` mark
        // for the next reader to resolve against the live file rather
        // than a `Written` mark that may no longer hold. If the intent
        // cannot be recorded the restore does not run — the file and
        // its mark stay consistent.
        if let Err(error) = notify(relative, RevertStatus::Reverting) {
            failures.push((relative.clone(), format!("journal: {error}")));
            continue;
        }
        // Restore only a file still holding exactly this attempt's
        // bytes: a target that changed since belongs to a newer writer —
        // reverting it would roll back work the attempt never saw, and a
        // `None` baseline deleting it would destroy the new content.
        let status = match read_confined(root, relative) {
            Ok(current) if current.as_deref() == Some(written.as_str()) => {
                let reverted = match original.as_deref() {
                    Some(text) => write_confined(root, relative, text),
                    None => match remove_confined(root, relative) {
                        Ok(()) => Ok(()),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(error),
                    },
                };
                match reverted {
                    Ok(()) => Some(RevertStatus::Reverted),
                    // The mutation landed — the baseline bytes replaced
                    // the target or the entry is gone; only the parent
                    // directory's durability went unconfirmed, so the
                    // revert itself is done.
                    Err(error) if mutated_but_unconfirmed(&error) => Some(RevertStatus::Reverted),
                    Err(error) => {
                        failures.push((relative.clone(), error.to_string()));
                        None
                    }
                }
            }
            // Already at its recorded baseline — another writer
            // completed the revert (or it was a no-op write): the
            // attempt's claim resolves without touching the target.
            Ok(current) if current == *original => Some(RevertStatus::Reverted),
            // Moved on under newer bytes — left alone by design, but
            // the attempt's merge contributions may still be inside, so
            // the caller must not treat this as a successful revert.
            Ok(Some(_)) => Some(RevertStatus::Skipped),
            // Already gone — nothing this attempt owns remains.
            Ok(None) => Some(RevertStatus::Reverted),
            Err(error) => {
                failures.push((relative.clone(), error.to_string()));
                None
            }
        };
        // A `Reverted` claim is durable evidence: it drops the attempt's
        // ownership mark. It may only be recorded once the target's
        // directory entry is itself durable — a landed rename or unlink
        // whose parent sync failed, or a retry that found the expected
        // bytes already in place, can still be reversed by a crash and
        // the reverted claim must not outlive the change it describes.
        // Until the sync succeeds the mark stays `Reverting`.
        if status == Some(RevertStatus::Reverted) {
            if let Err(error) = sync_parent_confined(root, relative) {
                failures.push((relative.clone(), error.to_string()));
                continue;
            }
        }
        // Notify before the next restore: each journal transition is
        // durable before the batch continues, and a listener failure
        // is reported rather than leaving a stale mark unremarked.
        if let Some(status) = status {
            if let Err(error) = notify(relative, status) {
                failures.push((relative.clone(), format!("journal: {error}")));
            }
        }
    }
    failures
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

    fn restore_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ahe-restore-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("restore root");
        root
    }

    #[test]
    fn a_target_back_at_its_baseline_reports_reverted() {
        // Another writer already restored the file to its exact
        // pre-attempt bytes: the attempt's changes are gone, so the
        // outcome is a revert — not a skip that would keep the claim.
        let root = restore_root("baseline");
        std::fs::write(root.join("doc.json"), "baseline\n").unwrap();
        let originals = vec![(
            PathBuf::from("doc.json"),
            Some("baseline\n".to_owned()),
            "engine\n".to_owned(),
        )];
        let mut seen = Vec::new();
        let failures = restore_originals(&root, &originals, &mut |relative, status| {
            seen.push((relative.to_owned(), status));
            Ok(())
        });
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            seen,
            vec![
                (PathBuf::from("doc.json"), RevertStatus::Reverting),
                (PathBuf::from("doc.json"), RevertStatus::Reverted),
            ]
        );
        assert_eq!(
            std::fs::read_to_string(root.join("doc.json")).unwrap(),
            "baseline\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_moved_on_target_is_skipped_not_reverted() {
        // A file that changed since the write is left alone by design —
        // but the attempt's merge contributions may still be inside, so
        // the outcome must not read as a successful revert.
        let root = restore_root("skip");
        std::fs::write(root.join("doc.json"), "moved-on\n").unwrap();
        let originals = vec![(
            PathBuf::from("doc.json"),
            Some("baseline\n".to_owned()),
            "engine\n".to_owned(),
        )];
        let mut seen = Vec::new();
        let failures = restore_originals(&root, &originals, &mut |relative, status| {
            seen.push((relative.to_owned(), status));
            Ok(())
        });
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            seen,
            vec![
                (PathBuf::from("doc.json"), RevertStatus::Reverting),
                (PathBuf::from("doc.json"), RevertStatus::Skipped),
            ]
        );
        assert_eq!(
            std::fs::read_to_string(root.join("doc.json")).unwrap(),
            "moved-on\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_revert_reports_each_path_before_the_next_restore() {
        // Notify fires per path in restore order — a journal update can
        // be durable before the batch continues — and a listener error
        // surfaces as a failure rather than leaving a stale mark
        // unremarked.
        let root = restore_root("order");
        std::fs::write(root.join("a.txt"), "engine\n").unwrap();
        std::fs::write(root.join("b.txt"), "engine\n").unwrap();
        let originals = vec![
            (PathBuf::from("a.txt"), None, "engine\n".to_owned()),
            (PathBuf::from("b.txt"), None, "engine\n".to_owned()),
        ];
        let mut order = Vec::new();
        let failures = restore_originals(&root, &originals, &mut |relative, status| {
            order.push((relative.to_owned(), status));
            Ok(())
        });
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            order,
            vec![
                (PathBuf::from("b.txt"), RevertStatus::Reverting),
                (PathBuf::from("b.txt"), RevertStatus::Reverted),
                (PathBuf::from("a.txt"), RevertStatus::Reverting),
                (PathBuf::from("a.txt"), RevertStatus::Reverted),
            ]
        );
        assert!(!root.join("a.txt").exists() && !root.join("b.txt").exists());

        std::fs::write(root.join("c.txt"), "engine\n").unwrap();
        let originals = vec![(PathBuf::from("c.txt"), None, "engine\n".to_owned())];
        let failures = restore_originals(&root, &originals, &mut |_, _| {
            Err(io::Error::other("disk full"))
        });
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].1.contains("journal"), "{failures:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
