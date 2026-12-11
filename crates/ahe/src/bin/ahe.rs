//! ahe CLI — one invocation = one lifecycle event.
//!
//!   ahe run --program P.json --harness devin --event stop \
//!       --state-dir DIR [--session ID] [--timeout-ms N] [--verdict PATH]
//!       [--scopes S.json] [--fail-closed]
//!   ahe fire --binding B.json [--session ID] [--state-dir DIR]
//!
//! stdin: the host's event payload JSON. stdout: the harness's hook contract
//! JSON. State (checkpoints/counters/once-fences) persists per session under
//! `--state-dir` keyed by the session id, written atomically so a crashed
//! invocation never half-writes a checkpoint.
//!
//! `--session` supplies a trusted session id. Without it the id is coalesced
//! from well-known payload fields, which are host-controlled. Either way the
//! id is encoded into a collision-safe filename so two distinct sessions can
//! never share, overwrite or lose one checkpoint file.
//!
//! `--timeout-ms` bounds evaluation: every `run` child is capped by the
//! remaining budget and the fold stops once the budget expires. Without it a
//! `run` child is bounded only by its own declared `timeout_ms`. A timed-out
//! invocation is fail-open (`{}`), commits no state and performs no returned
//! effects.
//!
//! `--fail-closed` turns the invocation into the guard itself: any failure
//! to produce a contract — an unreadable or invalid program, a timeout, an
//! emission refusal — is delivered as the harness's own denial instead of
//! a pass-through `{}`. If the host surface cannot express a denial the CLI
//! exits nonzero after printing `{}`, and the documented guard treats a
//! failed invocation as deny. Keep the default fail-open mode for
//! observational hooks.
//!
//! `--verdict PATH` writes one host-independent JSON conclusion atomically
//! and owner-only. Callers such as A4AA read `blocked`/`decision`/`reasons`/
//! `violations` from that document instead of inferring a block from the
//! process status.
//!
//! `--scopes FILE` mounts caller-declared scope constraints (tool/path/arg
//! predicates plus a ruling and optional degradation rule per rule). Their
//! rulings join the program's response before emission — a scope deny still
//! blocks even when the program approved. A rewrite the program returns is
//! re-checked against the mounted scopes so the effective input cannot
//! escape the permitted region.

use ahe::check::check_program;
use ahe::emit::{emit, rewrite_target};
use ahe::eval::{run_program_with_deadline, session_key, Decision, Response, State};
use ahe::lifecycle::Spec;
use ahe::model::Program;
use ahe::scope::Scope;
use ahe::verdict::Verdict;
use ahe::HookEvent;
use serde_json::{Map, Value};
use std::io::Read;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::time::{Duration, Instant};

const USAGE: &str = "usage: ahe run --program P --harness H --event E --state-dir D \
                     [--session ID] [--timeout-ms N] [--verdict PATH] [--scopes S] \
                     [--fail-closed]\n       \
                     ahe fire --binding B.json [--session ID] [--state-dir D]";

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// A value-taking option without its argument must not degrade to
/// "flag absent" or consume the next flag as its value — a trailing
/// `--scopes` would otherwise run the guard without the rules it was
/// asked to enforce, and `--state-dir --session s` would take
/// `--session` as the directory. Every flag the subcommand takes a
/// value for is checked before any input is read or effect performed.
fn reject_missing_option_values(args: &[String], value_flags: &[&str]) {
    for (i, a) in args.iter().enumerate() {
        if value_flags.contains(&a.as_str())
            && (i + 1 == args.len() || args[i + 1].starts_with("--"))
        {
            eprintln!("{a} requires a value");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

/// `run` takes a value for every option it understands.
const RUN_VALUE_FLAGS: &[&str] = &[
    "--program",
    "--harness",
    "--event",
    "--state-dir",
    "--session",
    "--timeout-ms",
    "--verdict",
    "--scopes",
];

/// `fire` takes a value for every option it understands.
const FIRE_VALUE_FLAGS: &[&str] = &["--binding", "--session", "--state-dir"];

fn stdin_payload() -> Value {
    let mut stdin = String::new();
    std::io::stdin().read_to_string(&mut stdin).unwrap_or(0);
    serde_json::from_str(&stdin).unwrap_or_else(|_| {
        let mut o = Map::new();
        o.insert("_unparsed".into(), stdin.into());
        Value::Object(o)
    })
}

/// `ahe fire` — the shim installed lifecycle bindings invoke: load the
/// spec, gate on condition + guard, perform the bound reaction and print
/// the resulting contract. Invocation errors exit 2; a guarded or failed
/// delivery is a fail-open `{}` with diagnostics on stderr.
fn fire(args: &[String]) -> ! {
    reject_missing_option_values(args, FIRE_VALUE_FLAGS);
    let Some(binding_path) = arg(args, "--binding") else {
        eprintln!("missing required --binding");
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&binding_path).unwrap_or_else(|e| {
        eprintln!("cannot read {binding_path}: {e}");
        std::process::exit(2)
    });
    let spec = Spec::from_json(&text).unwrap_or_else(|e| {
        eprintln!("binding {binding_path} does not parse: {e}");
        std::process::exit(2)
    });
    if spec.schema != ahe::lifecycle::SPEC_SCHEMA {
        eprintln!(
            "binding {binding_path} has schema {:?}, expected {:?}",
            spec.schema,
            ahe::lifecycle::SPEC_SCHEMA
        );
        std::process::exit(2);
    }
    let payload = stdin_payload();
    let session = arg(args, "--session").unwrap_or_else(|| session_key(&payload));
    let outcome = ahe::lifecycle::fire(
        &spec,
        &payload,
        &session,
        arg(args, "--state-dir").as_deref(),
    );
    for d in &outcome.diagnostics {
        eprintln!("{d}");
    }
    if let Some(skip) = outcome.skipped {
        eprintln!("binding {} skipped: {skip:?}", spec.binding.name);
    }
    println!("{}", outcome.contract);
    std::process::exit(0);
}

/// `--timeout-ms` is optional; zero and non-numbers are invocation errors
/// (an explicit zero would silently disable a requested safety bound).
fn parse_timeout(args: &[String]) -> Result<Option<u64>, String> {
    match arg(args, "--timeout-ms") {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|ms| *ms > 0)
            .map(Some)
            .ok_or_else(|| {
                format!("invalid --timeout-ms {raw:?}: expected a positive integer of milliseconds")
            }),
    }
}

/// `--verdict` is a file path; `-` is rejected because stdout is the host
/// contract and stderr is diagnostics — merging either would be ambiguous.
fn parse_verdict(args: &[String]) -> Result<Option<String>, String> {
    match arg(args, "--verdict") {
        None => Ok(None),
        Some(path) if !path.is_empty() && path != "-" => Ok(Some(path)),
        Some(path) => Err(format!(
            "invalid --verdict {path:?}: expected a file path (stdout is the host contract)"
        )),
    }
}

/// The verdict can carry payload fields a local user should not read, so
/// the tempfile is exclusively created owner-only and a restrictive
/// destination keeps its mode across the rename. Non-unix fallback —
/// the unix path stages through the validated directory handle instead.
#[cfg(not(unix))]
fn private_temp(path: &Path, text: &str) -> std::io::Result<PathBuf> {
    for n in 0..64u32 {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".ahe-tmp.{}.{}", std::process::id(), n));
        let tmp = PathBuf::from(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Owner-only from creation — the staged verdict never has a
            // permissive window under a permissive umask.
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(mut f) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    // Owner-only by default; retain an even more
                    // restrictive mode the destination already has. The
                    // restriction is part of the write — a verdict the
                    // engine could not make private is never written.
                    let mode = std::fs::metadata(path)
                        .map(|m| m.permissions().mode() & 0o777)
                        .unwrap_or(0o600)
                        .min(0o600);
                    if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(mode)) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
                use std::io::Write as _;
                if let Err(e) = f.write_all(text.as_bytes()) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free verdict temp name",
    ))
}

/// The staged verdict's directory entry must not be controllable by
/// another local user: the parent is either a sticky shared directory
/// like `/tmp` (only the entry owner can remove or rename it) *owned by
/// a trusted principal* — the bit protects the entry from other users,
/// never from the directory's own owner — or a caller-owned directory no
/// group or other can write. Validation runs on the directory's open
/// handle, and the temp create and the rename below are issued relative
/// to that same fd: the parent path is never re-resolved after the
/// check, so a swapped directory cannot redirect either operation.
#[cfg(unix)]
fn staging_dir(path: &Path) -> std::io::Result<(std::fs::File, std::ffi::OsString)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    extern "C" {
        fn geteuid() -> u32;
    }
    let dir_path = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("verdict path {} has no file name", path.display()),
            )
        })?
        .to_os_string();
    // Opening follows links on purpose: macOS resolves `/var` through
    // `/private/var`, and a deliberately symlinked parent is the
    // caller's choice — what matters is the resolved directory's
    // ownership, and the fd pins that directory for everything below.
    let dir = std::fs::File::open(dir_path)?;
    // `File::metadata` is fstat — custody is proven on the very handle
    // the create and rename are issued against.
    let meta = dir.metadata()?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("verdict parent {} is not a directory", dir_path.display()),
        ));
    }
    let mode = meta.permissions().mode();
    let sticky = mode & 0o1000 != 0;
    // SAFETY: geteuid has no failure mode.
    let me = unsafe { geteuid() };
    // The staged entry stays the caller's to replace only when every
    // untrusted principal is locked out of the directory entry: a
    // sticky dir owned by self or root (other users cannot rename our
    // entries; the owner is trusted), or a caller-owned dir no
    // group/other can write. A sticky dir owned by an untrusted user
    // fails — its owner can still remove or rename the staged entry.
    let custodial = (sticky && (meta.uid() == me || meta.uid() == 0))
        || (!sticky && meta.uid() == me && mode & 0o022 == 0);
    if !custodial {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "verdict staging directory {} is neither a trusted sticky shared directory nor a caller-owned private directory",
                dir_path.display()
            ),
        ));
    }
    Ok((dir, name))
}

#[cfg(unix)]
mod staged {
    //! Verdict staging relative to the validated directory handle —
    //! `openat`/`renameat`/`unlinkat` under the checked fd, so neither
    //! the create nor the rename re-resolves the parent path.

    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs;
    use std::io::{self, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    extern "C" {
        // `openat` is C-variadic (the mode lives behind `...`).
        fn openat(dirfd: i32, path: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn renameat(
            olddirfd: i32,
            old: *const std::ffi::c_char,
            newdirfd: i32,
            new: *const std::ffi::c_char,
        ) -> i32;
        fn unlinkat(dirfd: i32, path: *const std::ffi::c_char, flags: i32) -> i32;
    }

    #[cfg(target_os = "macos")]
    mod oflags {
        pub const RDONLY: i32 = 0x0000;
        pub const WRONLY: i32 = 0x0001;
        pub const CREAT: i32 = 0x0200;
        pub const EXCL: i32 = 0x0800;
        pub const NOFOLLOW: i32 = 0x0100;
        pub const NONBLOCK: i32 = 0x0004;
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
        pub const CLOEXEC: i32 = 0o2000000;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    mod oflags {
        pub const RDONLY: i32 = 0;
        pub const WRONLY: i32 = 1;
        pub const CREAT: i32 = 0x0200;
        pub const EXCL: i32 = 0x0800;
        pub const NOFOLLOW: i32 = 0x0100;
        pub const NONBLOCK: i32 = 0x0004;
        pub const CLOEXEC: i32 = 0x0100_0000;
    }

    pub fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))
    }

    /// The destination's existing mode, read through the same dirfd —
    /// a restrictive file keeps its owner bits across the rename. The
    /// open is nonblocking on purpose: a FIFO or device destination
    /// must not make verdict publication wait on a peer that may never
    /// come — O_RDONLY|O_NONBLOCK answers immediately and the metadata
    /// is all this lookup needs. Missing or unreadable targets stage
    /// at the default owner-only mode.
    fn dest_mode(dir: &fs::File, name: &OsStr) -> u32 {
        let Ok(name) = c_name(name) else {
            return 0o600;
        };
        let fd = unsafe {
            openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                oflags::RDONLY | oflags::NOFOLLOW | oflags::NONBLOCK | oflags::CLOEXEC,
            )
        };
        if fd < 0 {
            return 0o600;
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        use std::os::unix::fs::PermissionsExt;
        file.metadata()
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600)
    }

    /// Exclusively create `<name>.ahe-tmp.<pid>.<n>` inside the validated
    /// directory — owner-only from creation, never through a symlink —
    /// write the verdict and return the staged name.
    pub fn create(dir: &fs::File, name: &OsStr, text: &str) -> io::Result<OsString> {
        use std::os::unix::fs::PermissionsExt;
        // Owner read/write at most — the destination's group and other
        // bits are never inherited: a published verdict keeps only the
        // owner's own r/w, whatever a permissive predecessor carried.
        let mode = dest_mode(dir, name) & 0o600;
        for n in 0..64u32 {
            let tmp = format!(
                "{}.ahe-tmp.{}.{}",
                name.to_string_lossy(),
                std::process::id(),
                n
            );
            let c = c_name(OsStr::new(&tmp))?;
            let fd = unsafe {
                openat(
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    oflags::WRONLY
                        | oflags::CREAT
                        | oflags::EXCL
                        | oflags::NOFOLLOW
                        | oflags::CLOEXEC,
                    mode,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error);
            }
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            // The restriction is part of the write — a verdict the
            // engine could not make private is never left staged.
            if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                let _ = remove(dir, OsStr::new(&tmp));
                return Err(e);
            }
            if let Err(e) = file.write_all(text.as_bytes()) {
                let _ = remove(dir, OsStr::new(&tmp));
                return Err(e);
            }
            return Ok(OsString::from(tmp));
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free verdict temp name",
        ))
    }

    /// Atomically publish the staged temp over the destination — both
    /// names resolved relative to the validated directory handle.
    pub fn rename(dir: &fs::File, tmp: &CStr, name: &CStr) -> io::Result<()> {
        let rc = unsafe {
            renameat(
                dir.as_raw_fd(),
                tmp.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Drop a staged temp on the error path — same directory handle.
    pub fn remove(dir: &fs::File, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        let rc = unsafe { unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// The staged verdict's directory entry must not be controllable by
/// another local user — the non-unix fallback checks the resolved
/// parent's ownership; platforms without anchored descriptors cannot
/// pin the validated directory for the rename.
#[cfg(not(unix))]
fn private_staging_dir(path: &Path) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("verdict parent {} is not a directory", dir.display()),
        ));
    }
    Ok(())
}

/// Write the verdict atomically so a caller never observes a torn document.
fn write_verdict(path: &str, verdict: &Verdict) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(verdict).map_err(std::io::Error::other)?;
    let path = Path::new(path);
    #[cfg(unix)]
    {
        let (dir, name) = staging_dir(path)?;
        let tmp = staged::create(&dir, &name, &text)?;
        let tmp_name = staged::c_name(&tmp)?;
        let name_c = staged::c_name(&name)?;
        if let Err(e) = staged::rename(&dir, &tmp_name, &name_c) {
            let _ = staged::remove(&dir, &tmp);
            return Err(e);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        private_staging_dir(path)?;
        let tmp = private_temp(path, &text)?;
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

fn write_verdict_or_exit(path: Option<&str>, verdict: &Verdict) {
    if let Some(path) = path {
        if let Err(e) = write_verdict(path, verdict) {
            eprintln!("cannot write verdict {path}: {e}");
            std::process::exit(2);
        }
    }
}

struct Deny<'a> {
    harness: &'a str,
    event: HookEvent,
    prog_path: &'a str,
    session: &'a str,
    timeout_ms: Option<u64>,
    verdict_path: Option<&'a str>,
}

/// Emit the harness's own denial for a guard that could not finish, plus
/// the matching verdict, and exit. The failure is carried as a structured
/// violation. A host surface that cannot express a denial falls back to
/// `{}` + exit 2; the documented fail-closed guard treats a nonzero exit
/// as deny.
fn deny(d: &Deny<'_>, reason: &str, mut violations: Vec<String>, timed_out: bool) -> ! {
    violations.push(format!("fail-closed: {reason}"));
    for v in &violations {
        eprintln!("violation: {v}");
    }
    let rsp = Response {
        decision: Decision::Block,
        reasons: vec![reason.to_string()],
        violations,
        timed_out,
        ..Default::default()
    };
    match emit(d.harness, d.event, &rsp) {
        Ok(contract) => {
            println!("{contract}");
            let mut verdict = Verdict::from_response(
                d.harness,
                d.event,
                Some(d.prog_path),
                d.session,
                &rsp,
                true,
                Some(contract),
            );
            verdict.timeout_ms = d.timeout_ms;
            write_verdict_or_exit(d.verdict_path, &verdict);
            std::process::exit(0);
        }
        Err(refused) => {
            for r in &refused {
                eprintln!("emit refused: {r}");
            }
            let mut verdict = Verdict::from_response(
                d.harness,
                d.event,
                Some(d.prog_path),
                d.session,
                &rsp,
                false,
                None,
            );
            verdict.timeout_ms = d.timeout_ms;
            verdict.violations.extend(refused);
            println!("{{}}");
            write_verdict_or_exit(d.verdict_path, &verdict);
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("fire") => fire(&args),
        Some("run") => {}
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
    reject_missing_option_values(&args, RUN_VALUE_FLAGS);
    let (Some(prog_path), Some(harness), Some(event_s), Some(dir)) = (
        arg(&args, "--program"),
        arg(&args, "--harness"),
        arg(&args, "--event"),
        arg(&args, "--state-dir"),
    ) else {
        eprintln!("missing required flags");
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let timeout_ms = match parse_timeout(&args) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let verdict_path = match parse_verdict(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let event: HookEvent = match serde_json::from_str(&format!("\"{event_s}\"")) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("unknown event {event_s:?}: {e}");
            std::process::exit(2);
        }
    };
    let fail_closed = args.iter().any(|a| a == "--fail-closed");

    let payload = stdin_payload();
    // Session key: a trusted caller pins it with --session; otherwise the
    // known payload spellings plus their nested-object fallbacks are
    // coalesced. Either way the id is only trusted as far as its source.
    let session = arg(&args, "--session").unwrap_or_else(|| session_key(&payload));
    let deny_ctx = Deny {
        harness: &harness,
        event,
        prog_path: &prog_path,
        session: &session,
        timeout_ms,
        verdict_path: verdict_path.as_deref(),
    };

    let prog = match Program::from_json(&std::fs::read_to_string(&prog_path).unwrap_or_else(|e| {
        if fail_closed {
            deny(
                &deny_ctx,
                "guard program is unreadable",
                vec![format!("{e}")],
                false,
            );
        }
        eprintln!("cannot read {prog_path}: {e}");
        std::process::exit(2)
    })) {
        Ok(p) => p,
        Err(e) => {
            if fail_closed {
                deny(
                    &deny_ctx,
                    "guard program does not parse",
                    vec![format!("{e}")],
                    false,
                );
            }
            eprintln!("program {prog_path} does not parse: {e}");
            std::process::exit(2);
        }
    };
    // Caller-mounted scope constraints — a file that does not read or parse
    // is an invocation error, like the program itself.
    let scope = arg(&args, "--scopes").map(|path| {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(2)
        });
        Scope::from_json(&text).unwrap_or_else(|e| {
            eprintln!("scopes {path} does not parse: {e}");
            std::process::exit(2)
        })
    });
    let scopes = scope.as_ref().map(Scope::compile);
    let prog = prog.compile();
    // Ill-formed program: report and, in observational mode, still run —
    // hook semantics prefer degrade-over-deny at invocation time. In
    // fail-closed mode a program that cannot pass its own static checks
    // cannot produce a trustworthy decision, so the guard denies instead.
    let check_errors: Vec<String> = check_program(&prog)
        .into_iter()
        .map(|err| {
            eprintln!("check: {err}");
            format!("check: {err}")
        })
        .collect();
    if fail_closed && !check_errors.is_empty() {
        deny(
            &deny_ctx,
            "guard program failed static checks",
            check_errors,
            false,
        );
    }

    let mut state = State::load(Path::new(&dir), &session);
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let rsp = run_program_with_deadline(&prog, event, &payload, &mut state, deadline);

    // Timeout: fail-open, and commit nothing — a partial fold is not a
    // decision. The verdict carries the budget and the timeout violation.
    // In fail-closed mode an unfinished guard cannot grant anything either;
    // the denial goes out through the host's own contract.
    if rsp.timed_out {
        for v in &rsp.violations {
            eprintln!("violation: {v}");
        }
        if fail_closed {
            deny(
                &deny_ctx,
                "guard evaluation timed out",
                rsp.violations,
                true,
            );
        }
        eprintln!("invocation timeout: fail-open; no state or effects committed");
        println!("{{}}");
        let mut verdict = Verdict::from_response(
            &harness,
            event,
            Some(&prog_path),
            &session,
            &rsp,
            false,
            None,
        );
        verdict.timeout_ms = timeout_ms;
        write_verdict_or_exit(verdict_path.as_deref(), &verdict);
        return;
    }

    // Mounted scope rulings join the program's response — same monoid, so a
    // scope deny still outranks a program approve. A timed-out fold already
    // returned above: fail-open never reaches the scope gate.
    //
    // A program rewrite changes the input the host will actually run, so
    // the mounted scopes are re-evaluated against the effective payload —
    // otherwise a rewrite could carry the invocation outside the mounted
    // restrictions after the original request passed them. The effective
    // input comes from the selected host contract ([`emit::rewrite_target`]),
    // not from an assumed field: where the contract establishes no rewrite
    // channel, or the input it patches is not a mergeable object, the
    // rewrite is refused rather than authorized against the wrong payload.
    let rsp = match &scopes {
        Some(scope) => {
            let rsp = rsp.merge(scope.evaluate(&payload, &state));
            if rsp.patch.is_empty() {
                rsp
            } else {
                let effective = rewrite_target(&harness, event).and_then(|field| {
                    let mut effective = payload.clone();
                    let input = match effective.as_object_mut()?.get_mut(field) {
                        Some(value) => value.as_object_mut()?,
                        // The call carried no input yet — the host's merge
                        // turns the patch itself into it.
                        None => {
                            effective
                                .as_object_mut()?
                                .insert(field.to_owned(), Value::Object(Map::new()));
                            effective.as_object_mut()?.get_mut(field)?.as_object_mut()?
                        }
                    };
                    for (k, v) in &rsp.patch {
                        input.insert(k.clone(), v.clone());
                    }
                    Some(effective)
                });
                match effective {
                    Some(effective) => rsp.merge(scope.evaluate(&effective, &state)),
                    None => {
                        let mut rsp = rsp;
                        rsp.violations.push(format!(
                            "rewrite has no established effective input on {harness} {event:?} — refusing to deliver it"
                        ));
                        rsp.patch.clear();
                        rsp
                    }
                }
            }
        }
        None => rsp,
    };

    // An evaluation that reported a violation did not run as configured —
    // a helper failed, a matcher could not decide, a step faulted, a scope
    // dimension could not be established, a rewrite could not be checked
    // against its effective input. Under --fail-closed the host denies
    // nonzero invocations, so a veto that silently vanished is a denial,
    // and it lands before any state commit, journal write, spawn or
    // contract reaches the wire.
    if fail_closed && !rsp.violations.is_empty() {
        deny(
            &deny_ctx,
            "guard evaluation failed",
            rsp.violations.clone(),
            false,
        );
    }

    // Emit first: if the host cannot express the response, nothing commits —
    // no checkpoints consumed, no journal lines, no spawns. Refusal is
    // reported on stderr, a fail-open `{}` reaches the host, and the verdict
    // keeps the structured refusal reasons. Fail-closed delivers the same
    // refusal as a denial instead of letting the action continue.
    let contract = match emit(&harness, event, &rsp) {
        Ok(c) => c,
        Err(refused) => {
            let mut rsp = rsp;
            for r in &refused {
                eprintln!("emit refused: {r}");
                rsp.violations.push(format!("emit refused: {r}"));
            }
            for v in &rsp.violations {
                eprintln!("violation: {v}");
            }
            // A mandatory review that cannot reach the host's native
            // channel is a denial, in either failure mode: the response
            // required a decision the host could not deliver, so letting
            // the action proceed unreviewed was never an option the
            // program granted. This is not a hook fault — it is an
            // unmeetable requirement.
            if matches!(rsp.decision, Decision::Defer | Decision::Forward) {
                deny(
                    &deny_ctx,
                    "required review could not reach the host's decision channel",
                    rsp.violations,
                    false,
                );
            }
            if fail_closed {
                deny(
                    &deny_ctx,
                    "guard response could not be emitted by the host",
                    rsp.violations,
                    false,
                );
            }
            println!("{{}}");
            let mut verdict = Verdict::from_response(
                &harness,
                event,
                Some(&prog_path),
                &session,
                &rsp,
                false,
                None,
            );
            verdict.timeout_ms = timeout_ms;
            write_verdict_or_exit(verdict_path.as_deref(), &verdict);
            return;
        }
    };
    // Commit only on a real change or a first-ever checkpoint: read-only
    // events skip the lock+reload entirely. The commit replays the
    // recorded state operations onto a fresh snapshot under the session
    // lock, so a concurrent `ahe fire` keeps its own counters and
    // checkpoints instead of being overwritten; a lock that cannot be
    // held reports the commit rather than writing unserialized.
    if !state.ops.is_empty() || !State::path_in(Path::new(&dir), &session).exists() {
        if let Err(e) = State::commit_ops(Path::new(&dir), &session, &state.ops) {
            eprintln!("state save failed: {e}");
        }
    }
    // Perform the returned intents: journal lines append, spawns detach.
    for (sink, fields) in &rsp.journal {
        let mut rec = fields.clone();
        rec.insert(
            "ts".into(),
            Value::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            ),
        );
        if let Some(parent) = std::path::Path::new(sink).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut f) = options.open(sink) {
            use std::io::Write as _;
            let _ = writeln!(f, "{}", Value::Object(rec));
        }
    }
    for argv in &rsp.spawns {
        if let Some((head, args)) = argv.split_first() {
            let _ = std::process::Command::new(head)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }
    for v in &rsp.violations {
        eprintln!("violation: {v}");
    }
    let mut verdict = Verdict::from_response(
        &harness,
        event,
        Some(&prog_path),
        &session,
        &rsp,
        true,
        Some(contract.clone()),
    );
    verdict.timeout_ms = timeout_ms;
    println!("{contract}");
    write_verdict_or_exit(verdict_path.as_deref(), &verdict);
}
