//! Runtime: the dynamic semantics of `docs/dsl-design.md` §4.
//!
//! `eval` is a total function — an ill-typed operand yields `false` plus a
//! recorded violation, never a stuck evaluator. `run_program` is an ordered
//! fold of matching handlers into the [`Response`] merge monoid. `spawn` and
//! `journal` are returned as *intents* (the host shim performs the side
//! effect); `run` actually executes because its stdout must merge.

use crate::model::{Compiled, Expr, Patterns, Step};
use crate::HookEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// Per-session mutable state — the `Σ` of the spec. Serializes directly;
/// adding a field keeps persistence in sync automatically, and
/// `serde(default)` keeps files written by older versions loadable.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct State {
    pub checkpoints: BTreeMap<String, Value>,
    pub counters: BTreeMap<String, i64>,
    /// Bounded session lists (recent command signatures, audit history).
    pub lists: BTreeMap<String, Vec<Value>>,
    pub fired: BTreeSet<String>,
}

/// The session key a payload carries — hosts spell it differently, so the
/// known spellings and their nested-object fallbacks coalesce here. Shared
/// by `ahe run` and `ahe fire`: both persist state under the same key.
pub fn session_key(p: &Value) -> String {
    [
        "session_id",
        "sessionId",
        "conversation_id",
        "conversationId",
        "thread_id",
        "threadId",
        "chat_id",
        "chatId",
        "id",
    ]
    .iter()
    .find_map(|k| p.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()))
    .map(str::to_string)
    .or_else(|| {
        ["session", "conversation", "thread", "chat"]
            .iter()
            .find_map(|k| {
                p.get(k).and_then(|sub| {
                    sub.get("id")
                        .or_else(|| sub.get("session_id"))
                        .and_then(Value::as_str)
                })
            })
            .map(str::to_string)
    })
    .unwrap_or_else(|| "default".into())
}

/// FNV-1a over 128 bits — the digest that keeps a bounded encoded name
/// unique for an identifier too long to carry in one filename component.
/// The full encoded form rides along, so the digest only narrows the
/// lookup rather than deciding identity on its own.
pub(crate) fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for &b in bytes {
        h ^= u128::from(b);
        h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    h
}

/// Encode an untrusted identifier (session id, guard key) into a filename
/// component. Every byte outside `[A-Za-z0-9._-]` becomes `%XX`; the mapping
/// is injective, so two distinct ids can never collide on one state file and
/// no id can spell `../`, a path separator, or an empty name. An encoded id
/// that would overflow one filename component takes a bounded spelling —
/// head plus a digest of the whole encoded id — so a session id of any
/// length still lands inside the state directory on one file.
pub(crate) fn encode_component(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for &b in id.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() {
        return "default".to_owned();
    }
    const MAX_COMPONENT: usize = 200;
    if out.len() <= MAX_COMPONENT {
        return out;
    }
    // Bound the component while keeping it distinguishable: the length
    // and a 128-bit digest of the complete encoded form stand behind a
    // readable head. Splitting mid-`%XX` is harmless — the head is
    // commentary; uniqueness comes from the recorded digest.
    let head = &out[..MAX_COMPONENT - 48];
    format!("{head}-k{}-{:032x}", out.len(), fnv1a_128(out.as_bytes()))
}

impl State {
    /// `<dir>/<encoded-session>.json` — the session key comes from a
    /// semi-trusted payload field or a CLI flag, so it is percent-encoded
    /// into one filename component: distinct sessions never share a file and
    /// no session escapes the state directory.
    pub fn path_in(dir: &std::path::Path, session: &str) -> std::path::PathBuf {
        dir.join(format!("{}.json", encode_component(session)))
    }

    /// Load the persisted session state; a missing or corrupt file starts
    /// fresh — a torn read never aborts an event invocation.
    pub fn load(dir: &std::path::Path, session: &str) -> State {
        let path = State::path_in(dir, session);
        let Ok(text) = std::fs::read_to_string(&path) else {
            return State::default();
        };
        serde_json::from_str::<State>(&text).unwrap_or_else(|e| {
            eprintln!(
                "state file {} is corrupt ({e}); starting fresh",
                path.display()
            );
            State::default()
        })
    }

    /// Persist atomically: an exclusively-created temp in the separate
    /// `.ahe-tmp` namespace (so a session id can never name the tempfile or
    /// collide with another writer) renamed over the session file — a
    /// crashed invocation never half-writes a checkpoint. Directories the
    /// save creates and the staged file are owner-only: checkpoint data
    /// stays private in a traversable state directory under a permissive
    /// umask, and a replacement keeps the destination's restrictive mode.
    pub fn save(&self, dir: &std::path::Path, session: &str) -> std::io::Result<()> {
        use std::io::Write;
        private_dir(dir)?;
        let tmpdir = dir.join(".ahe-tmp");
        private_dir(&tmpdir)?;
        let v = serde_json::to_value(self).map_err(std::io::Error::other)?;
        let body = v.to_string();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(State::path_in(dir, session))
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o600)
                .min(0o600)
        };
        for attempt in 0..64u32 {
            let tmp = tmpdir.join(format!("{}-{attempt}.json", std::process::id()));
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp);
            match written {
                Ok(mut f) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        // The restriction is part of the write: a checkpoint
                        // that could not be made private is never payload
                        // for the rename below.
                        if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(mode)) {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(e);
                        }
                    }
                    let result = f
                        .write_all(body.as_bytes())
                        .and_then(|()| std::fs::rename(&tmp, State::path_in(dir, session)));
                    if let Err(e) = result {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not claim an exclusive state tempfile",
        ))
    }

    /// Rebase another writer's committed work into `self`: apply the delta
    /// `base` → `changed` so two writers that loaded the same snapshot no
    /// longer last-writer-wins. Counters sum their deltas, appended list
    /// items extend the current list, checkpoints overwrite only the keys
    /// that moved, and `fired` unions.
    pub fn merge_delta(&mut self, base: &State, changed: &State) {
        for (key, &value) in &changed.counters {
            let delta = value - base.counters.get(key).copied().unwrap_or(0);
            if delta != 0 {
                *self.counters.entry(key.clone()).or_insert(0) += delta;
            }
        }
        for (key, list) in &changed.lists {
            let entry = self.lists.entry(key.clone()).or_default();
            match base.lists.get(key) {
                // `changed` extends `base` — append only the new suffix.
                Some(base_list)
                    if list.len() >= base_list.len()
                        && list.iter().zip(base_list).all(|(a, b)| a == b) =>
                {
                    entry.extend(list[base_list.len()..].iter().cloned());
                }
                // A list `base` never had — everything in it is new.
                None => entry.extend(list.iter().cloned()),
                // A bounded push drained the head — the list was rewritten,
                // not appended; the writer's whole view applies.
                Some(_) => *entry = list.clone(),
            }
        }
        for (key, value) in &changed.checkpoints {
            if base.checkpoints.get(key) != Some(value) {
                self.checkpoints.insert(key.clone(), value.clone());
            }
        }
        self.fired.extend(changed.fired.iter().cloned());
    }

    /// Commit `changed` — a [`State`] loaded from `base` then mutated — as a
    /// delta over whatever is persisted now, inside the session's short
    /// state lock. Two writers that both loaded `base` no longer overwrite
    /// each other: each applies only its own increment. Returns `true`
    /// when the commit rewrote the file. A lock that cannot be claimed
    /// degrades to the same merge, unlocked — the hook must not stall and
    /// the merge still preserves anything committed between the loads.
    pub fn commit_delta(
        dir: &std::path::Path,
        session: &str,
        base: &State,
        changed: &State,
    ) -> std::io::Result<bool> {
        let _lock = lock_state(dir, session);
        let mut fresh = State::load(dir, session);
        let before = fresh.clone();
        fresh.merge_delta(base, changed);
        if fresh == before && State::path_in(dir, session).exists() {
            return Ok(false);
        }
        fresh.save(dir, session).map(|()| true)
    }
}

/// `create_dir_all` that gives the directories it creates owner-only
/// access — state, temp and lock directories hold checkpoint data a
/// permissive umask must not expose.
fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// A claimed session-state lock — removes its lockfile on drop.
#[derive(Debug)]
pub(crate) struct StateLock(std::path::PathBuf);

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Claim the session's state lock under `<dir>/.ahe-lock/`: `create_new`
/// makes the take atomic across processes. A lockfile older than 30s is
/// broken — its holder crashed before releasing; a bounded retry keeps a
/// wedged lock from stalling the host's hook pipeline (the caller then
/// proceeds unlocked and notes the degraded write).
pub(crate) fn lock_state(dir: &std::path::Path, session: &str) -> Option<StateLock> {
    let lock_dir = dir.join(".ahe-lock");
    private_dir(&lock_dir).ok()?;
    let path = lock_dir.join(encode_component(session));
    const STALE: Duration = Duration::from_secs(30);
    let budget = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Some(StateLock(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .map(|t| t.elapsed().map(|e| e > STALE).unwrap_or(false))
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if Instant::now() >= budget {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

/// Join order is significant: `Block` outranks `Forward`, which outranks
/// `Defer`, which outranks `Approve`. Deny stays absorbing; an external
/// escalation outranks a local suspension because the validator can still
/// deny, and either non-final verdict outranks an explicit permit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    #[default]
    None,
    Approve,
    /// Suspend the pending action; resume payloads ride [`Response::defers`].
    Defer,
    /// Escalate to an external validator; targets ride [`Response::forwards`].
    Forward,
    Block,
}

/// One external-validator escalation — a `forward` ruling's target. The
/// validator string is opaque to AHE (a command, URI or service name);
/// `context` is the caller's payload handed to that validator verbatim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForwardTarget {
    pub validator: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
}

/// The response monoid `(Rsp, ⊕, ∅)` — merge is associative, `∅` the
/// identity, and `Block` absorbing in `decision` (spec Lemma 1–2).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Response {
    pub decision: Decision,
    pub reasons: Vec<String>,
    pub contexts: Vec<String>,
    /// `rewrite` patches, shallow-merged in step order.
    pub patch: Map<String, Value>,
    pub spawns: Vec<Vec<String>>,
    pub followups: Vec<String>,
    /// (sink, record) intents — the host shim appends the JSONL lines.
    pub journal: Vec<(String, Map<String, Value>)>,
    /// Ill-typed evaluations and failed `run` children — observable, never
    /// silently swallowed. A well-typed program produces none (Theorem 2).
    pub violations: Vec<String>,
    /// Host-facing user messages (`systemMessage` family).
    pub system: Vec<String>,
    /// Opaque host-resume payloads contributed by `defer` rulings, in step
    /// order. The engine carries them verbatim; the host interprets them on
    /// resumption. A payload stays recorded even when a stronger verdict
    /// outranks the defer that produced it.
    pub defers: Vec<Value>,
    /// External-validator escalations contributed by `forward` rulings, in
    /// step order — returned intents, like spawns: the host dispatches them.
    pub forwards: Vec<ForwardTarget>,
    /// Raw stdout JSON of a `run` child — transient carrier for `capture`
    /// mode; not part of the monoid (merge ignores it).
    pub captured: Option<Value>,
    /// The invocation's wall-clock budget expired before the fold completed.
    /// A timed-out response is not authoritative: the CLI emits fail-open
    /// `{}`, commits no state and performs no returned effects. Merge keeps
    /// the flag once any branch has set it.
    pub timed_out: bool,
}

impl Response {
    /// `⊕` — append in order; `decision` joins by `max` (Block > Approve).
    pub fn merge(mut self, o: Response) -> Response {
        self.decision = self.decision.max(o.decision);
        self.reasons.extend(o.reasons);
        self.contexts.extend(o.contexts);
        self.patch.extend(o.patch);
        self.spawns.extend(o.spawns);
        self.followups.extend(o.followups);
        self.journal.extend(o.journal);
        self.violations.extend(o.violations);
        self.system.extend(o.system);
        self.defers.extend(o.defers);
        self.forwards.extend(o.forwards);
        self.timed_out |= o.timed_out;
        self
    }
}

impl Decision {
    /// The host-neutral spelling used by the verdict document. The DSL's
    /// explicit allow is `approve` (matching the wire field), not `allow`.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::None => "none",
            Decision::Approve => "approve",
            Decision::Defer => "defer",
            Decision::Forward => "forward",
            Decision::Block => "block",
        }
    }
}

/// JSON truthiness: `null` and `false` are false; everything else true.
pub(crate) fn truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false))
}

/// Borrowed structural-equality key for `serde_json::Value` — `Value` has
/// no `Hash`, so high-cardinality list statistics would otherwise pay an
/// O(n·u) structural-compare per element. The hash mirrors `==` one way:
/// equal values must hash equal (numbers hash by f64 value, which is
/// consistent under either representation- or numeric-equality semantics;
/// `-0.0` normalizes to `0.0` since `f64 ==` equates them).
struct VKey<'a>(&'a Value);

impl Hash for VKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.0 {
            Value::Null => state.write_u8(0),
            Value::Bool(b) => {
                state.write_u8(1);
                b.hash(state);
            }
            Value::Number(n) => {
                state.write_u8(2);
                let f = n.as_f64().unwrap_or(f64::NAN);
                let bits = if f == 0.0 || f.is_nan() {
                    0
                } else {
                    f.to_bits()
                };
                state.write_u64(bits);
            }
            Value::String(t) => {
                state.write_u8(3);
                t.hash(state);
            }
            Value::Array(items) => {
                state.write_u8(4);
                items.len().hash(state);
                for item in items {
                    VKey(item).hash(state);
                }
            }
            Value::Object(fields) => {
                state.write_u8(5);
                fields.len().hash(state);
                // Canonical key order so equal objects hash equal whatever
                // the map's internal ordering is.
                let mut pairs: Vec<_> = fields.iter().collect();
                pairs.sort_by_key(|(a, _)| *a);
                for (k, v) in pairs {
                    k.hash(state);
                    VKey(v).hash(state);
                }
            }
        }
    }
}

impl PartialEq for VKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for VKey<'_> {}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn camel(s: &str) -> String {
    let mut out = String::new();
    let mut up = false;
    for c in s.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Dotted-path lookup; `camelCase`/`snake_case` name variants coalesce.
pub(crate) fn lookup<'a>(mut v: &'a Value, path: &str) -> Option<&'a Value> {
    for seg in path.split('.') {
        let obj = v.as_object()?;
        v = obj
            .get(seg)
            .or_else(|| obj.get(&snake(seg)))
            .or_else(|| obj.get(&camel(seg)))?;
    }
    Some(v)
}

fn ord(l: &Value, r: &Value, v: &mut Vec<String>, what: &str) -> Option<std::cmp::Ordering> {
    match (l, r) {
        (Value::Number(a), Value::Number(b)) => a
            .as_f64()
            .zip(b.as_f64())
            .and_then(|(x, y)| x.partial_cmp(&y)),
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        _ => {
            v.push(format!("{what}: operands {l} and {r} are not ordered"));
            None
        }
    }
}

/// `⟦expr⟧_{p,Σ}` — total; ill-typed forms yield `false` + a violation.
/// `cx` is the borrowed pattern table the caller compiled up front: a
/// program's [`Compiled`] table, a mounted scope's, or a binding's.
pub fn eval(e: &Expr, p: &Value, s: &State, cx: &Patterns<'_>, v: &mut Vec<String>) -> Value {
    use Expr::*;
    match e {
        Lit { v } => v.clone(),
        Payload { path } => lookup(p, path).cloned().unwrap_or(Value::Null),
        Checkpoint { key } => s.checkpoints.get(key).cloned().unwrap_or(Value::Null),
        Counter { name } => Value::from(*s.counters.get(name).unwrap_or(&0)),
        Env { name } => std::env::var(name).map(Value::from).unwrap_or(Value::Null),
        Eq { a, b } => Value::from(eval(a, p, s, cx, v) == eval(b, p, s, cx, v)),
        Ne { a, b } => Value::from(eval(a, p, s, cx, v) != eval(b, p, s, cx, v)),
        Lt { a, b } | Le { a, b } | Gt { a, b } | Ge { a, b } => {
            let (l, r) = (eval(a, p, s, cx, v), eval(b, p, s, cx, v));
            Value::from(match ord(&l, &r, v, "ordering comparison") {
                None => false,
                Some(o) => match e {
                    Lt { .. } => o.is_lt(),
                    Le { .. } => o.is_le(),
                    Gt { .. } => o.is_gt(),
                    _ => o.is_ge(),
                },
            })
        }
        Contains { a, b } => {
            let (h, n) = (eval(a, p, s, cx, v), eval(b, p, s, cx, v));
            Value::from(match (h, n) {
                (Value::String(h), Value::String(n)) => h.contains(&n),
                (Value::Array(h), n) => h.contains(&n),
                (h, n) => {
                    v.push(format!("contains: {h} has no membership over {n}"));
                    false
                }
            })
        }
        Matches { re, on } => {
            let target = eval(on, p, s, cx, v);
            // Non-strings match against their compact JSON form — a regex over
            // a tool_response object means "does the response look like X".
            let text = match target.as_str() {
                Some(t) => t.to_string(),
                None if target.is_null() => {
                    v.push("matches: target is null".into());
                    return Value::from(false);
                }
                None => target.to_string(),
            };
            let hit = match cx.expr_regex(re) {
                Some(Ok(r)) => r.is_match(&text),
                Some(Err(e)) => {
                    v.push(format!("matches: invalid regex {re:?}: {e}"));
                    false
                }
                None => {
                    v.push(format!("matches: regex {re:?} was not pre-compiled"));
                    false
                }
            };
            Value::from(hit)
        }
        And { args } => Value::from(args.iter().all(|a| truthy(&eval(a, p, s, cx, v)))),
        Or { args } => Value::from(args.iter().any(|a| truthy(&eval(a, p, s, cx, v)))),
        Not { arg } => Value::from(!truthy(&eval(arg, p, s, cx, v))),
        Add { a, b } | Sub { a, b } | Mul { a, b } | Min { a, b } | Max { a, b } => {
            let (x, y) = (eval(a, p, s, cx, v), eval(b, p, s, cx, v));
            match (x.as_f64(), y.as_f64()) {
                (Some(x), Some(y)) => Value::from(match e {
                    Add { .. } => x + y,
                    Sub { .. } => x - y,
                    Mul { .. } => x * y,
                    Min { .. } => x.min(y),
                    _ => x.max(y),
                }),
                _ => {
                    v.push(format!("arithmetic on non-numbers {x} and {y}"));
                    Value::Null
                }
            }
        }
        Now => Value::from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as f64)
                .unwrap_or(0.0),
        ),
        Len { on } => match eval(on, p, s, cx, v) {
            Value::String(t) => Value::from(t.chars().count()),
            Value::Array(a) => Value::from(a.len()),
            Value::Object(o) => Value::from(o.len()),
            other => {
                v.push(format!("len: {other} has no length"));
                Value::Null
            }
        },
        Take { n, on } => match eval(on, p, s, cx, v) {
            Value::String(t) => Value::from(t.chars().take(*n as usize).collect::<String>()),
            other => {
                v.push(format!("take: {other} is not a string"));
                Value::Null
            }
        },
        Replace { re, with, on } => {
            let t = eval(on, p, s, cx, v);
            match (cx.expr_regex(re), t.as_str()) {
                (Some(Ok(r)), Some(t)) => Value::from(r.replace_all(t, with.as_str()).to_string()),
                (Some(Err(e)), _) => {
                    v.push(format!("replace: invalid regex {re:?}: {e}"));
                    Value::Null
                }
                (None, _) => {
                    v.push(format!("replace: regex {re:?} was not pre-compiled"));
                    Value::Null
                }
                (_, None) => {
                    v.push(format!("replace: {t} is not a string"));
                    Value::Null
                }
            }
        }
        FileTail { path, bytes } => {
            let (path, bytes) = (eval(path, p, s, cx, v), eval(bytes, p, s, cx, v));
            let read = || -> Option<String> {
                let mut f = std::fs::File::open(path.as_str()?).ok()?;
                let size = f.metadata().ok()?.len();
                f.seek(std::io::SeekFrom::End(-(size.min(bytes.as_u64()?) as i64)))
                    .ok()?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf).ok()?;
                Some(String::from_utf8_lossy(&buf).into_owned())
            };
            Value::from(read().unwrap_or_default())
        }
        Format { template, vars } => {
            let mut out = template.clone();
            for (k, e) in vars {
                let val = match eval(e, p, s, cx, v) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                out = out.replace(&format!("{{{k}}}"), &val);
            }
            Value::from(out)
        }
        Obj { fields } => Value::Object(
            fields
                .iter()
                .map(|(k, e)| (k.clone(), eval(e, p, s, cx, v)))
                .collect(),
        ),
        Arr { args } => Value::Array(args.iter().map(|a| eval(a, p, s, cx, v)).collect()),
        Field { on, path } => {
            let base = eval(on, p, s, cx, v);
            lookup(&base, path).cloned().unwrap_or(Value::Null)
        }
        ListLen { key } => Value::from(s.lists.get(key).map(Vec::len).unwrap_or(0)),
        ListCount { key, eq } => {
            let needle = eval(eq, p, s, cx, v);
            Value::from(
                s.lists
                    .get(key)
                    .map(|l| l.iter().filter(|x| **x == needle).count())
                    .unwrap_or(0),
            )
        }
        ListCountMax { key } => Value::from(
            s.lists
                .get(key)
                .map(|l| {
                    // One pass, one count per structural value — the maximum
                    // multiplicity falls out without re-scanning the list.
                    let mut counts: HashMap<VKey, usize> = HashMap::new();
                    let mut max = 0;
                    for x in l {
                        let c = counts.entry(VKey(x)).or_default();
                        *c += 1;
                        max = max.max(*c);
                    }
                    max
                })
                .unwrap_or(0),
        ),
        ListLast { key } => s
            .lists
            .get(key)
            .and_then(|l| l.last())
            .cloned()
            .unwrap_or(Value::Null),
        CounterSum { prefix, ge, offset } => {
            let prefix = eval(prefix, p, s, cx, v);
            let prefix = prefix.as_str().unwrap_or_default().to_string();
            let threshold = ge
                .as_ref()
                .map(|g| eval(g, p, s, cx, v).as_f64().unwrap_or(0.0));
            let off = offset.unwrap_or(0);
            Value::from(
                s.counters
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix.as_str()))
                    .map(|(_, n)| *n)
                    .filter(|n| threshold.is_none_or(|g| (*n as f64) >= g))
                    .map(|n| n + off)
                    .sum::<i64>(),
            )
        }
        CounterCount { prefix } => {
            let prefix = eval(prefix, p, s, cx, v);
            let prefix = prefix.as_str().unwrap_or_default().to_string();
            Value::from(
                s.counters
                    .keys()
                    .filter(|k| k.starts_with(prefix.as_str()))
                    .count(),
            )
        }
        FiredCount => Value::from(s.fired.len()),
        ListUnique { key } => Value::from(
            s.lists
                .get(key)
                .map(|l| {
                    let mut seen: HashSet<VKey> = HashSet::new();
                    for x in l {
                        seen.insert(VKey(x));
                    }
                    seen.len()
                })
                .unwrap_or(0),
        ),
        First { args } => args
            .iter()
            .map(|a| eval(a, p, s, cx, v))
            .find(|x| !x.is_null())
            .unwrap_or(Value::Null),
        FileSize { path } => eval(path, p, s, cx, v)
            .as_str()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| Value::from(m.len()))
            .unwrap_or(Value::from(0)),
        JsonExtract { on } => {
            static JSON_OBJECT: LazyLock<regex::Regex> =
                LazyLock::new(|| regex::Regex::new(r"(?s)\{.*\}").expect("static pattern"));
            let t = eval(on, p, s, cx, v);
            let s = t.as_str().unwrap_or_default();
            let found = JSON_OBJECT
                .find(s)
                .and_then(|m| serde_json::from_str::<Value>(m.as_str()).ok());
            match found {
                Some(j) => j,
                None => {
                    v.push("json_extract: no JSON object found".into());
                    Value::Null
                }
            }
        }
    }
}

/// Parse a child's stdout against the shared hook contract into a `Response`.
/// Covers the claude/codex/kimi/devin family, cursor's flat contract, and
/// the antigravity family this engine itself emits — every family that can
/// reach the wire must also read back. Known values that cannot merge are
/// violations, never silent drops.
fn from_contract(v: &Value, violations: &mut Vec<String>) -> Response {
    let mut r = Response::default();
    match v.get("decision").and_then(Value::as_str) {
        Some("block") | Some("deny") => r.decision = Decision::Block,
        // Only an explicit grant promotes — a bare `continue: true` is a
        // neutral "keep going", not an approval (cursor-family field).
        Some("approve") | Some("allow") => r.decision = Decision::Approve,
        Some("defer") => r.decision = Decision::Defer,
        // `ask` is the claude-family spelling of escalation; emit writes
        // `escalate`/`forward` spellings for contracts that carry them.
        Some("forward") | Some("escalate") | Some("ask") => r.decision = Decision::Forward,
        // antigravity Stop: "continue" blocks the stop; "stop" is the host
        // default and contributes nothing.
        Some("continue") => r.decision = Decision::Block,
        Some("stop") | None => {}
        Some(other) => violations.push(format!("run: unmapped decision {other:?}")),
    }
    if v.get("continue") == Some(&Value::Bool(false)) {
        r.decision = Decision::Block;
    }
    for k in ["reason", "blockReason"] {
        if let Some(t) = v.get(k).and_then(Value::as_str) {
            r.reasons.push(t.into());
        }
    }
    for k in ["additionalContext", "additional_context", "systemMessage"] {
        if let Some(t) = v.get(k).and_then(Value::as_str) {
            if k == "systemMessage" {
                r.system.push(t.into());
            } else {
                r.contexts.push(t.into());
            }
        }
    }
    for k in ["followup_message", "agent_message"] {
        if let Some(t) = v.get(k).and_then(Value::as_str) {
            r.followups.push(t.into());
        }
    }
    if let Some(h) = v.get("hookSpecificOutput") {
        if let Some(t) = h.get("additionalContext").and_then(Value::as_str) {
            r.contexts.push(t.into());
        }
        if let Some(Value::Object(p)) = h.get("updatedInput") {
            r.patch.extend(p.clone());
        }
        if let Some(resume) = h.get("resume") {
            r.defers.push(resume.clone());
        }
        if let Some(validator) = h.get("validator").and_then(Value::as_str) {
            r.forwards.push(ForwardTarget {
                validator: validator.into(),
                context: h.get("context").cloned(),
            });
        }
    }
    // Defer/forward payloads at the top level — the flat contract families.
    if let Some(resume) = v.get("resume") {
        r.defers.push(resume.clone());
    }
    if let Some(validator) = v.get("validator").and_then(Value::as_str) {
        r.forwards.push(ForwardTarget {
            validator: validator.into(),
            context: v.get("context").cloned(),
        });
    }
    // antigravity family — the keys emit() produces for that host.
    if let Some(Value::Object(o)) = v.get("overwrite") {
        r.patch.extend(o.clone());
    }
    if let Some(steps) = v.get("injectSteps").and_then(Value::as_array) {
        for s in steps {
            if let Some(t) = s.get("ephemeralMessage").and_then(Value::as_str) {
                r.contexts.push(t.into());
            }
        }
    }
    match v.get("terminationBehavior").and_then(Value::as_str) {
        Some("force_continue") => r.decision = Decision::Block,
        Some(other) => violations.push(format!("run: unmapped terminationBehavior {other:?}")),
        None => {}
    }
    r
}

/// Kill a `run` child and, where the platform gives one, its whole tree.
/// On unix the child spawns in its own process group (pgid = pid), so
/// signalling the group takes background descendants down with it: an
/// exited shell can no longer leave a pipe-holding grandchild that keeps
/// the drain thread accumulating output nobody consumes.
#[cfg(unix)]
pub(crate) fn kill_tree(child: &mut Child) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    unsafe {
        kill(-(child.id() as i32), SIGKILL);
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
pub(crate) fn kill_tree(child: &mut Child) {
    // std exposes no job-object equivalent; the direct child is killed and
    // the bounded drain abandonment keeps the deadline honest.
    let _ = child.kill();
}

type Helper = Option<std::thread::JoinHandle<()>>;

/// Reap the read/write helpers after the child is gone: the pipes are
/// closed by then (or killed with the tree), so the joins return promptly
/// instead of leaving threads and fds behind in an embedded host.
fn join_helpers(reader: std::thread::JoinHandle<()>, writer: Helper) {
    let _ = reader.join();
    if let Some(writer) = writer {
        let _ = writer.join();
    }
}

/// `run` child: stdin gets the event payload, stdout parses through
/// `from_contract` and merges. A failed child (nonzero exit, spawn or wait
/// failure, broken or stalled drain) contributes ∅ + a violation — partial
/// output is never accepted as a contract or a capture.
///
/// The effective bound is the tighter of the step's declared `timeout_ms`
/// and the remaining invocation `deadline` budget; with neither declared
/// the child runs to completion — an absent bound must not discard a
/// legitimately long result, only the caller's explicit limits do. A child
/// killed for the invocation budget reports `timed_out` so the caller can
/// fail the whole fold.
fn run_child(
    argv: &[String],
    timeout_ms: Option<u64>,
    deadline: Option<Instant>,
    payload: &Value,
    capture: bool,
    v: &mut Vec<String>,
) -> Response {
    let Some((head, args)) = argv.split_first() else {
        v.push("run: empty argv".into());
        return Response::default();
    };
    let (bound_ms, capped) = match deadline {
        Some(deadline) if Instant::now() >= deadline => {
            v.push(format!(
                "run {head}: invocation deadline exhausted before spawn"
            ));
            return Response {
                timed_out: true,
                ..Default::default()
            };
        }
        Some(deadline) => {
            let remaining = deadline
                .duration_since(Instant::now())
                .as_millis()
                .min(u128::from(u64::MAX))
                .max(1) as u64;
            let declared = timeout_ms.unwrap_or(u64::MAX);
            // `capped` — the kill, if any, comes from the invocation budget
            // only when the deadline is the tighter of the two bounds; a
            // child's own declared timeout firing first is not an
            // invocation timeout.
            (Some(declared.min(remaining)), remaining < declared)
        }
        None => (timeout_ms, false),
    };
    let bound = bound_ms.map(Duration::from_millis);
    let mut command = Command::new(head);
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Own process group: cancelling this child cancels its tree.
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            v.push(format!("run {head}: spawn failed: {e}"));
            return Response::default();
        }
    };
    // The stdin write can block if the child never reads it and the payload
    // exceeds the pipe buffer — so it runs on its own thread and the bound
    // still bounds the whole exchange (a kill closes the pipe, the writer
    // exits on the resulting EPIPE).
    let writer = child.stdin.take().map(|mut stdin| {
        let bytes = payload.to_string().into_bytes();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        })
    });
    let mut out = child.stdout.take().expect("piped stdout");
    // The reader owns the pipe and reports the *complete* read result over a
    // channel: a read error or a truncated buffer is a violation, never
    // accepted output. Channelling EOF also lets a bound cover the drain —
    // a shell can exit while a descendant keeps the inherited stdout pipe
    // open, and joining the reader directly would let that descendant hold
    // the invocation past its deadline.
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        let r = out.read_to_end(&mut b).map(|_| b);
        let _ = tx.send(r);
    });
    let t0 = Instant::now();
    enum Exit {
        Exited(std::process::ExitStatus),
        TimedOut,
        Failed(std::io::Error),
    }
    let exit = match bound {
        // No bound declared anywhere: wait for completion. The caller's own
        // cancellation (closing the pipe, killing this process) still ends
        // the wait — it is not an engine-imposed cutoff.
        None => match child.wait() {
            Ok(status) => Exit::Exited(status),
            Err(e) => Exit::Failed(e),
        },
        Some(budget) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break Exit::Exited(status),
                Ok(None) if t0.elapsed() < budget => std::thread::sleep(Duration::from_millis(5)),
                Ok(None) => break Exit::TimedOut,
                Err(e) => break Exit::Failed(e),
            }
        },
    };
    let bound_ms = bound_ms.unwrap_or_default();
    match exit {
        Exit::TimedOut => {
            kill_tree(&mut child);
            // Reap the child so a timeout does not leave a zombie when the
            // engine is embedded rather than exiting immediately; the dead
            // tree's pipe then reaches EOF and the helpers finish instead of
            // accumulating unread output.
            let _ = child.wait();
            let _ = rx.recv_timeout(Duration::from_secs(1));
            join_helpers(reader, writer);
            if capped {
                v.push(format!(
                    "run {head}: invocation deadline reached after {bound_ms}ms"
                ));
            } else {
                v.push(format!("run {head}: timed out after {bound_ms}ms"));
            }
            // A capped kill consumed the invocation budget, not just the
            // child's own declared bound: propagate the flag even if the
            // caller's clock has not crossed the exact deadline yet.
            Response {
                timed_out: capped,
                ..Default::default()
            }
        }
        Exit::Failed(e) => {
            kill_tree(&mut child);
            let _ = child.wait();
            join_helpers(reader, writer);
            v.push(format!("run {head}: wait failed: {e}"));
            Response::default()
        }
        Exit::Exited(status) => {
            // EOF is part of the child exchange: under a bound it must
            // arrive inside the same budget (`try_recv` first so a result
            // already queued at the deadline is not lost to a zero-length
            // timeout); unbounded, it is awaited like the child itself.
            enum Drain {
                Done(std::io::Result<Vec<u8>>),
                Stalled,
                Lost,
            }
            let drain = match bound {
                Some(budget) => {
                    let drain_budget = budget.saturating_sub(t0.elapsed());
                    match rx.try_recv() {
                        Ok(r) => Drain::Done(r),
                        Err(TryRecvError::Disconnected) => Drain::Lost,
                        Err(TryRecvError::Empty) => match rx.recv_timeout(drain_budget) {
                            Ok(r) => Drain::Done(r),
                            Err(RecvTimeoutError::Timeout) => Drain::Stalled,
                            Err(RecvTimeoutError::Disconnected) => Drain::Lost,
                        },
                    }
                }
                None => rx.recv().map(Drain::Done).unwrap_or(Drain::Lost),
            };
            let bytes = match drain {
                Drain::Done(Err(e)) => {
                    join_helpers(reader, writer);
                    v.push(format!("run {head}: stdout read failed: {e}"));
                    return Response::default();
                }
                Drain::Done(Ok(bytes)) => bytes,
                Drain::Stalled => {
                    // A descendant still owns the write end: kill the tree
                    // so the pipe reaches EOF and the reader is reaped —
                    // abandoning the drain would leave a thread buffering
                    // unconsumed output.
                    kill_tree(&mut child);
                    let _ = child.wait();
                    let _ = rx.recv_timeout(Duration::from_secs(1));
                    join_helpers(reader, writer);
                    if capped {
                        v.push(format!(
                            "run {head}: invocation deadline reached while draining stdout after {bound_ms}ms"
                        ));
                    } else {
                        v.push(format!(
                            "run {head}: stdout still open after {bound_ms}ms; output discarded"
                        ));
                    }
                    return Response {
                        timed_out: capped,
                        ..Default::default()
                    };
                }
                Drain::Lost => {
                    join_helpers(reader, writer);
                    v.push(format!("run {head}: stdout reader was lost"));
                    return Response::default();
                }
            };
            join_helpers(reader, writer);
            // A helper that failed after producing output is not a verdict:
            // only a successful exit with a complete read may merge.
            if !status.success() {
                v.push(format!(
                    "run {head}: exited with {status}; output not accepted"
                ));
                return Response::default();
            }
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(j) => {
                    let mut r = from_contract(&j, v);
                    r.captured = Some(j);
                    r
                }
                Err(_) if capture => {
                    // Data-returning child: prose output is still the
                    // datum — the program extracts with `json_extract` et al.
                    Response {
                        captured: Some(Value::from(String::from_utf8_lossy(&bytes).into_owned())),
                        ..Default::default()
                    }
                }
                Err(e) => {
                    v.push(format!("run {head}: stdout is not a response: {e}"));
                    Response::default()
                }
            }
        }
    }
}

/// Evaluate an argv element; non-strings serialize compact (JSON).
fn argv_of(
    item: &crate::model::ArgvItem,
    p: &Value,
    s: &State,
    cx: &Patterns<'_>,
    v: &mut Vec<String>,
) -> String {
    match item {
        crate::model::ArgvItem::Lit(t) => t.clone(),
        crate::model::ArgvItem::Expr(e) => match eval(e, p, s, cx, v) {
            Value::String(t) => t,
            other => other.to_string(),
        },
    }
}

pub(crate) fn eval_text(
    t: &crate::model::Text,
    p: &Value,
    s: &State,
    cx: &Patterns<'_>,
    v: &mut Vec<String>,
) -> String {
    match t {
        crate::model::Text::Lit(t) => t.clone(),
        crate::model::Text::Expr(e) => match eval(e, p, s, cx, v) {
            Value::String(s) => s,
            other => other.to_string(),
        },
    }
}

fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// Record one stable timeout violation per response. The exact budget is
/// carried by the invocation/verdict, not repeated per aborted step.
fn mark_timed_out(rsp: &mut Response) {
    if !rsp.timed_out {
        rsp.timed_out = true;
        rsp.violations
            .push("invocation deadline exceeded before the event fold completed".into());
    }
}

fn exec_steps(
    steps: &[Step],
    p: &Value,
    s: &mut State,
    cx: &Patterns<'_>,
    rsp: &mut Response,
    deadline: Option<Instant>,
) {
    for step in steps {
        if expired(deadline) {
            mark_timed_out(rsp);
            return;
        }
        match step {
            Step::Inject { text } => {
                let t = eval_text(text, p, s, cx, &mut rsp.violations);
                rsp.contexts.push(t);
            }
            Step::SystemMessage { text } => {
                let t = eval_text(text, p, s, cx, &mut rsp.violations);
                rsp.system.push(t);
            }
            Step::Block { reason } => {
                rsp.decision = Decision::Block;
                rsp.reasons
                    .push(eval_text(reason, p, s, cx, &mut rsp.violations));
            }
            Step::Approve => rsp.decision = rsp.decision.max(Decision::Approve),
            Step::Defer { resume } => {
                rsp.decision = rsp.decision.max(Decision::Defer);
                let payload = eval(resume, p, s, cx, &mut rsp.violations);
                rsp.defers.push(payload);
            }
            Step::Forward { validator, context } => {
                rsp.decision = rsp.decision.max(Decision::Forward);
                let target = match eval(validator, p, s, cx, &mut rsp.violations) {
                    Value::String(t) => t,
                    other => other.to_string(),
                };
                let context = context
                    .as_ref()
                    .map(|c| eval(c, p, s, cx, &mut rsp.violations));
                rsp.forwards.push(ForwardTarget {
                    validator: target,
                    context,
                });
            }
            Step::Rewrite { patch } => rsp.patch.extend(patch.clone()),
            Step::Followup { text } => {
                let t = eval_text(text, p, s, cx, &mut rsp.violations);
                rsp.followups.push(t);
            }
            Step::Spawn { argv } => rsp.spawns.push(
                argv.iter()
                    .map(|a| argv_of(a, p, s, cx, &mut rsp.violations))
                    .collect(),
            ),
            Step::Run {
                argv,
                timeout_ms,
                capture,
            } => {
                let argv: Vec<String> = argv
                    .iter()
                    .map(|a| argv_of(a, p, s, cx, &mut rsp.violations))
                    .collect();
                let child = run_child(
                    &argv,
                    *timeout_ms,
                    deadline,
                    p,
                    capture.is_some(),
                    &mut rsp.violations,
                );
                // A capped child reports the invocation timeout itself; in
                // capture mode its response is not merged, so propagate the
                // flag before the capture/contract split.
                if child.timed_out {
                    mark_timed_out(rsp);
                }
                match capture {
                    // Data-returning child: raw stdout JSON into state. A
                    // failed child captures nothing — the checkpoint keeps
                    // its previous value rather than gaining a fabricated
                    // null downstream steps could mistake for data.
                    Some(key) => {
                        if let Some(captured) = child.captured {
                            s.checkpoints.insert(key.clone(), captured);
                        }
                    }
                    // Contract-returning child: merge its response.
                    None => *rsp = std::mem::take(rsp).merge(child),
                }
                // The child may have consumed the remaining budget while its
                // own declared bound was still open: stop the fold before the
                // next step commits anything.
                if rsp.timed_out || expired(deadline) {
                    mark_timed_out(rsp);
                    return;
                }
            }
            Step::Journal { sink, fields } => {
                let path = eval(sink, p, s, cx, &mut rsp.violations);
                let rec = eval(fields, p, s, cx, &mut rsp.violations);
                let rec = match rec {
                    Value::Object(o) => o,
                    other => {
                        let mut o = Map::new();
                        o.insert("value".into(), other);
                        o
                    }
                };
                match path.as_str() {
                    Some(path) => rsp.journal.push((path.to_string(), rec)),
                    None => rsp.violations.push("journal: sink is not a string".into()),
                }
            }
            Step::CheckpointSet { key, value } => {
                let val = eval(value, p, s, cx, &mut rsp.violations);
                s.checkpoints.insert(key.clone(), val);
            }
            Step::CounterAdd { name, delta } => {
                let key = match eval(name, p, s, cx, &mut rsp.violations) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                let d = eval(delta, p, s, cx, &mut rsp.violations)
                    .as_i64()
                    .unwrap_or(0);
                *s.counters.entry(key).or_insert(0) += d;
            }
            Step::CounterSet { name, value } => {
                let key = match eval(name, p, s, cx, &mut rsp.violations) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                let val = eval(value, p, s, cx, &mut rsp.violations)
                    .as_i64()
                    .unwrap_or(0);
                s.counters.insert(key, val);
            }
            Step::ListPush { key, value, max } => {
                let val = eval(value, p, s, cx, &mut rsp.violations);
                let l = s.lists.entry(key.clone()).or_default();
                l.push(val);
                if let Some(max) = max {
                    let excess = l.len().saturating_sub(*max as usize);
                    l.drain(..excess);
                }
            }
            Step::When { cond, then } => {
                if truthy(&eval(cond, p, s, cx, &mut rsp.violations)) {
                    exec_steps(then, p, s, cx, rsp, deadline);
                }
            }
            Step::Once { key, then } => {
                if s.fired.insert(key.clone()) {
                    exec_steps(then, p, s, cx, rsp, deadline);
                }
            }
        }
    }
}

fn matcher_matches(cx: &Compiled<'_>, index: usize, p: &Value, v: &mut Vec<String>) -> bool {
    let Some(tool) = lookup(p, "tool_name").and_then(Value::as_str) else {
        return false;
    };
    match cx.matcher(index) {
        Some(Ok(re)) => re.is_match(tool),
        Some(Err(e)) => {
            v.push(format!("matcher: invalid regex: {e}"));
            false
        }
        // Reachable only if the handler declared a matcher the compile pass
        // did not collect — unreachable through `run_program_with_deadline`.
        None => false,
    }
}

/// `⟦program⟧_e` — ordered fold of matching handlers; Theorem 3
/// (determinism) holds for fixed payload and child outputs.
pub fn run_program(prog: &Compiled<'_>, ev: HookEvent, p: &Value, s: &mut State) -> Response {
    run_program_with_deadline(prog, ev, p, s, None)
}

/// [`run_program`] with an invocation wall-clock budget.
///
/// The deadline bounds every `run` child by the remaining budget (a child
/// declared to run longer is killed at the deadline) and is checked between
/// steps and handlers. On expiry the fold stops at the current step, marks
/// [`Response::timed_out`], records a stable timeout violation, and returns
/// the partial response — callers must treat it as fail-open and commit
/// nothing.
pub fn run_program_with_deadline(
    prog: &Compiled<'_>,
    ev: HookEvent,
    p: &Value,
    s: &mut State,
    deadline: Option<Instant>,
) -> Response {
    let mut rsp = Response::default();
    for (index, h) in prog
        .program()
        .handlers
        .iter()
        .enumerate()
        .filter(|(_, h)| h.on == ev)
    {
        if expired(deadline) {
            mark_timed_out(&mut rsp);
            break;
        }
        if h.matcher.is_some() && !matcher_matches(prog, index, p, &mut rsp.violations) {
            continue;
        }
        exec_steps(&h.steps, p, s, &prog.patterns, &mut rsp, deadline);
        if rsp.timed_out {
            break;
        }
    }
    if expired(deadline) {
        mark_timed_out(&mut rsp);
    }
    rsp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Handler;
    use crate::model::Program;
    use serde_json::json;

    fn prog(steps: Vec<Step>) -> Program {
        Program {
            name: "t".into(),
            handlers: vec![Handler {
                on: HookEvent::Stop,
                matcher: None,
                steps,
            }],
        }
    }

    #[test]
    fn from_contract_reads_the_antigravity_family() {
        // Parity: emit() lowers these keys; a child returning them must not
        // lose the whole intent set (the dispatcher merged injectSteps).
        let mut v = Vec::new();
        let r = from_contract(
            &json!({
                "decision": "deny",
                "reason": "no",
                "overwrite": {"CommandLine": "ls"},
                "injectSteps": [{"ephemeralMessage": "note"}]
            }),
            &mut v,
        );
        assert_eq!(r.decision, Decision::Block);
        assert!(r.reasons.contains(&"no".to_string()));
        assert_eq!(r.patch["CommandLine"], "ls");
        assert!(r.contexts.contains(&"note".to_string()));
        assert!(v.is_empty());
        // Stop-event vocabulary maps back the same way emit() wrote it.
        let r = from_contract(
            &json!({"decision": "continue", "terminationBehavior": "force_continue"}),
            &mut v,
        );
        assert_eq!(r.decision, Decision::Block);
        // The four verdict families read back: ask is the claude-dialect
        // escalation, defer carries its opaque resume payload.
        let r = from_contract(
            &json!({"decision": "ask", "hookSpecificOutput": {"validator": "policy-svc"}}),
            &mut v,
        );
        assert_eq!(r.decision, Decision::Forward);
        assert_eq!(r.forwards[0].validator, "policy-svc");
        let r = from_contract(
            &json!({"decision": "defer", "resume": {"token": 7}}),
            &mut v,
        );
        assert_eq!(r.decision, Decision::Defer);
        assert_eq!(r.defers, [json!({"token": 7})]);
        // Genuinely unmapped values still surface on the violations channel.
        let r = from_contract(&json!({"decision": "pause"}), &mut v);
        assert_eq!(r.decision, Decision::None);
        assert!(v.iter().any(|s| s.contains("pause")));
    }

    #[test]
    fn defer_and_forward_carry_their_opaque_payloads() {
        let p = prog(vec![
            Step::Defer {
                resume: Expr::Obj {
                    fields: std::collections::BTreeMap::from_iter([(
                        "tool".into(),
                        Expr::Payload {
                            path: "tool_name".into(),
                        },
                    )]),
                },
            },
            Step::Forward {
                validator: Expr::Lit {
                    v: json!("policy-svc"),
                },
                context: Some(Expr::Payload {
                    path: "tool_input".into(),
                }),
            },
        ]);
        let mut s = State::default();
        let r = run_program(
            &p.compile(),
            HookEvent::Stop,
            &json!({"tool_name": "deploy", "tool_input": {"env": "prod"}}),
            &mut s,
        );
        // forward outranks defer on the join chain; both payloads survive.
        assert_eq!(r.decision, Decision::Forward);
        assert_eq!(r.defers, [json!({"tool": "deploy"})]);
        assert_eq!(
            r.forwards,
            [ForwardTarget {
                validator: "policy-svc".into(),
                context: Some(json!({"env": "prod"})),
            }]
        );
    }

    #[test]
    fn the_decision_join_chain_orders_the_four_families() {
        // none < approve < defer < forward < block — deny stays absorbing,
        // escalation outranks suspension, either beats a bare permit.
        let defer = || Response {
            decision: Decision::Defer,
            ..Default::default()
        };
        let forward = || Response {
            decision: Decision::Forward,
            ..Default::default()
        };
        let block = || Response {
            decision: Decision::Block,
            ..Default::default()
        };
        let approve = || Response {
            decision: Decision::Approve,
            ..Default::default()
        };
        assert_eq!(approve().merge(defer()).decision, Decision::Defer);
        assert_eq!(defer().merge(forward()).decision, Decision::Forward);
        assert_eq!(forward().merge(block()).decision, Decision::Block);
        assert_eq!(block().merge(defer()).decision, Decision::Block);
        // Recorded payloads concatenate under the join regardless of who
        // won the decision — an outranked defer still keeps its resume data.
        let merged = Response {
            decision: Decision::Defer,
            defers: vec![json!("r1")],
            ..Default::default()
        }
        .merge(Response {
            decision: Decision::Forward,
            forwards: vec![ForwardTarget {
                validator: "v".into(),
                context: None,
            }],
            ..Default::default()
        });
        assert_eq!(merged.decision, Decision::Forward);
        assert_eq!(merged.defers, [json!("r1")]);
        assert_eq!(merged.forwards.len(), 1);
    }

    #[test]
    fn merge_is_a_monoid() {
        let a = || Response {
            decision: Decision::Approve,
            reasons: vec!["r".into()],
            ..Default::default()
        };
        let b = || Response {
            contexts: vec!["c".into()],
            ..Default::default()
        };
        let c = || Response {
            decision: Decision::Block,
            ..Default::default()
        };
        // Lemma 1: associativity and ∅ identity.
        assert_eq!(a().merge(b()).merge(c()), a().merge(b().merge(c())));
        assert_eq!(a().merge(Response::default()), a());
        // Lemma 2: block absorbing.
        assert_eq!(a().merge(c()).decision, Decision::Block);
        // The invocation timeout flag is a boolean OR in the merge monoid.
        let timed = Response {
            timed_out: true,
            ..Default::default()
        };
        assert!(a().merge(timed.clone()).timed_out);
        assert_eq!(timed.clone().merge(Response::default()), timed);
    }

    #[test]
    fn determinism_fixed_inputs_fixed_response() {
        let p = prog(vec![
            Step::CounterAdd {
                name: Expr::Lit { v: json!("n") },
                delta: Expr::Lit { v: json!(1) },
            },
            Step::When {
                cond: Expr::Ge {
                    a: Expr::Counter { name: "n".into() }.into(),
                    b: Expr::Lit { v: json!(1) }.into(),
                },
                then: vec![Step::Inject { text: "x".into() }],
            },
        ]);
        let run = || {
            let mut s = State::default();
            run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s)
        };
        assert_eq!(run(), run()); // Theorem 3
    }

    #[test]
    fn long_identifiers_still_encode_to_one_bounded_component() {
        // A session id or guard key longer than a filename component must
        // still land inside the state directory — bounded, distinct, and
        // free of separators either way.
        let long = "s".repeat(5000);
        let enc = encode_component(&long);
        assert!(enc.len() <= 200);
        assert!(!enc.contains(['/', '\\']));
        assert_ne!(enc, encode_component(&format!("{long}x")));
        // Short ids keep their plain injective spelling.
        assert_eq!(encode_component("plain-id_1"), "plain-id_1");
    }

    #[test]
    fn once_fires_at_most_once() {
        let p = prog(vec![Step::Once {
            key: "k".into(),
            then: vec![Step::Inject { text: "hi".into() }],
        }]);
        let mut s = State::default();
        let r1 = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        let r2 = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert_eq!(r1.contexts, ["hi"]);
        assert!(r2.contexts.is_empty()); // Theorem 5
    }

    #[test]
    fn ill_typed_operands_are_false_plus_violation() {
        let mut v = Vec::new();
        let e = Expr::Lt {
            a: Expr::Lit { v: json!("x") }.into(),
            b: Expr::Lit { v: json!(3) }.into(),
        };
        assert_eq!(
            eval(
                &e,
                &json!({}),
                &State::default(),
                &prog(vec![]).compile().patterns,
                &mut v
            ),
            json!(false)
        );
        assert_eq!(v.len(), 1); // observable, not stuck
    }

    #[test]
    fn run_child_merges_contract() {
        #[cfg(unix)]
        let argv = vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '{\"decision\":\"block\",\"reason\":\"no\"}'".into(),
        ];
        #[cfg(windows)]
        let argv = {
            // cmd /c cannot carry quoted JSON through Rust's argv quoting —
            // the contract text lives in a script file instead, which cmd
            // executes verbatim.
            let script =
                std::env::temp_dir().join(format!("ahe-contract-{}.cmd", std::process::id()));
            std::fs::write(
                &script,
                "@echo off\r\necho {\"decision\":\"block\",\"reason\":\"no\"}\r\n",
            )
            .unwrap();
            vec![
                "cmd".into(),
                "/c".into(),
                script.to_string_lossy().into_owned().into(),
            ]
        };
        let p = prog(vec![Step::Run {
            argv,
            timeout_ms: Some(5_000),
            capture: None,
        }]);
        let mut s = State::default();
        let r = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert_eq!(
            r.decision,
            Decision::Block,
            "violations: {:?}",
            r.violations
        );
        assert_eq!(r.reasons, ["no"]);
    }

    #[test]
    fn run_child_failure_is_isolated() {
        #[cfg(unix)]
        let argv = vec!["/bin/sh".into(), "-c".into(), "exit 3".into()];
        #[cfg(windows)]
        let argv = vec!["cmd".into(), "/c".into(), "exit 3".into()];
        let p = prog(vec![Step::Run {
            argv,
            timeout_ms: Some(5_000),
            capture: None,
        }]);
        let mut s = State::default();
        let r = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert_eq!(r.decision, Decision::None); // dead child → ∅
        assert!(!r.violations.is_empty());
    }

    /// A child that outlives every test's budget. The platform branches are
    /// the same ones the other `run` tests carry.
    fn slow_argv() -> Vec<crate::model::ArgvItem> {
        #[cfg(unix)]
        {
            vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()]
        }
        #[cfg(windows)]
        {
            vec!["cmd".into(), "/C".into(), "ping -n 6 127.0.0.1 >NUL".into()]
        }
    }

    #[test]
    fn invocation_deadline_caps_a_long_child_and_aborts_the_fold() {
        let p = prog(vec![
            Step::Run {
                argv: slow_argv(),
                timeout_ms: Some(60_000),
                capture: None,
            },
            // A partial fold must not reach this state mutation.
            Step::CheckpointSet {
                key: "after".into(),
                value: Expr::Lit { v: json!(1) },
            },
        ]);
        let mut s = State::default();
        let started = Instant::now();
        let r = run_program_with_deadline(
            &p.compile(),
            HookEvent::Stop,
            &json!({}),
            &mut s,
            Some(Instant::now() + Duration::from_millis(250)),
        );
        assert!(r.timed_out, "violations: {:?}", r.violations);
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "deadline did not bound the child: {:?}",
            started.elapsed()
        );
        assert!(!s.checkpoints.contains_key("after"));
        assert!(
            r.violations
                .iter()
                .any(|v| v.contains("invocation deadline")),
            "violations: {:?}",
            r.violations
        );
    }

    /// A child that exits immediately while a descendant keeps the inherited
    /// stdout pipe open — the shell `... &` shape a real hook can hit.
    fn background_pipe_argv() -> Vec<crate::model::ArgvItem> {
        #[cfg(unix)]
        {
            vec!["/bin/sh".into(), "-c".into(), "sleep 2 & exit 0".into()]
        }
        #[cfg(windows)]
        {
            vec![
                "cmd".into(),
                "/C".into(),
                "start /b ping -n 3 127.0.0.1 >NUL & exit 0".into(),
            ]
        }
    }

    #[test]
    fn the_invocation_budget_bounds_the_stdout_drain_after_a_child_exits() {
        let p = prog(vec![Step::Run {
            argv: background_pipe_argv(),
            timeout_ms: Some(60_000),
            capture: None,
        }]);
        let mut s = State::default();
        let started = Instant::now();
        let r = run_program_with_deadline(
            &p.compile(),
            HookEvent::Stop,
            &json!({}),
            &mut s,
            Some(Instant::now() + Duration::from_millis(200)),
        );
        assert!(r.timed_out, "violations: {:?}", r.violations);
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "the stdout drain outlived the budget: {:?}",
            started.elapsed()
        );
        assert!(
            r.violations.iter().any(|v| v.contains("draining stdout")),
            "violations: {:?}",
            r.violations
        );
    }

    #[test]
    fn a_child_timeout_inside_the_budget_is_not_an_invocation_timeout() {
        let p = prog(vec![Step::Run {
            argv: slow_argv(),
            timeout_ms: Some(150),
            capture: None,
        }]);
        let mut s = State::default();
        let r = run_program_with_deadline(
            &p.compile(),
            HookEvent::Stop,
            &json!({}),
            &mut s,
            Some(Instant::now() + Duration::from_secs(10)),
        );
        assert!(!r.timed_out);
        assert!(
            r.violations.iter().any(|v| v.contains("timed out after")),
            "violations: {:?}",
            r.violations
        );
    }

    #[test]
    fn an_expired_deadline_stops_before_the_first_step() {
        let p = prog(vec![Step::CounterAdd {
            name: Expr::Lit { v: json!("n") },
            delta: Expr::Lit { v: json!(1) },
        }]);
        let mut s = State::default();
        let deadline = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let r = run_program_with_deadline(
            &p.compile(),
            HookEvent::Stop,
            &json!({}),
            &mut s,
            Some(deadline),
        );
        assert!(r.timed_out);
        assert!(s.counters.is_empty());
        assert_eq!(r.violations.len(), 1); // one stable diagnostic, not one per step
    }

    /// A child that sleeps past the old implicit 15s default before
    /// emitting a valid contract — the regression this timeout change
    /// repairs.
    fn sixteen_second_contract_argv() -> Vec<crate::model::ArgvItem> {
        #[cfg(unix)]
        {
            vec![
                "/bin/sh".into(),
                "-c".into(),
                r#"sleep 16; printf '{"decision":"block","reason":"late"}'"#.into(),
            ]
        }
        #[cfg(windows)]
        {
            vec![
                "cmd".into(),
                "/C".into(),
                r#"ping -n 17 127.0.0.1 >NUL & echo {"decision":"block","reason":"late"}"#.into(),
            ]
        }
    }

    /// A child declaring no `timeout_ms` and no invocation deadline is
    /// bound by nothing: a legitimate run longer than the engine's former
    /// implicit default completes and its contract merges.
    #[test]
    fn an_unbounded_child_waits_for_completion_past_the_old_implicit_cutoff() {
        let p = prog(vec![Step::Run {
            argv: sixteen_second_contract_argv(),
            timeout_ms: None,
            capture: None,
        }]);
        let mut s = State::default();
        let started = Instant::now();
        let r = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert!(
            started.elapsed() >= Duration::from_secs(15),
            "the child was cut off early: {:?}",
            started.elapsed()
        );
        assert!(!r.timed_out);
        assert_eq!(
            r.decision,
            Decision::Block,
            "violations: {:?}",
            r.violations
        );
        assert_eq!(r.reasons, ["late"]);
    }

    /// Valid-looking stdout from a child that then fails is not a contract:
    /// no decision merges, no capture is stored, the failure is diagnosed.
    #[test]
    fn a_failed_childs_output_is_never_a_contract_or_a_capture() {
        #[cfg(unix)]
        let argv = vec![
            "/bin/sh".into(),
            "-c".into(),
            r#"printf '{"decision":"block","reason":"forged"}'; exit 3"#.into(),
        ];
        #[cfg(windows)]
        let argv = {
            let script =
                std::env::temp_dir().join(format!("ahe-forged-{}.cmd", std::process::id()));
            std::fs::write(
                &script,
                "@echo off\r\necho {\"decision\":\"block\",\"reason\":\"forged\"}\r\nexit /b 3\r\n",
            )
            .unwrap();
            vec![
                "cmd".into(),
                "/c".into(),
                script.to_string_lossy().into_owned(),
            ]
        };
        let p = prog(vec![Step::Run {
            argv,
            timeout_ms: Some(5_000),
            capture: Some("data".into()),
        }]);
        let mut s = State::default();
        let r = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert_eq!(r.decision, Decision::None); // failed child → ∅, never a verdict
        assert!(!s.checkpoints.contains_key("data"));
        assert!(
            r.violations.iter().any(|v| v.contains("exited with")),
            "violations: {:?}",
            r.violations
        );
    }

    /// A timed-out `run` child carries its process group down with it — a
    /// detached descendant cannot outlive the kill and keep holding pipes
    /// or burning the user's CPU.
    #[cfg(unix)]
    #[test]
    fn a_timed_out_child_takes_its_process_group_down() {
        let marker = std::env::temp_dir().join(format!("ahe-pgrp-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let argv: Vec<crate::model::ArgvItem> = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("sleep 60 & echo $! > {}; wait", marker.display()).into(),
        ];
        let p = prog(vec![Step::Run {
            argv,
            timeout_ms: Some(300),
            capture: None,
        }]);
        let mut s = State::default();
        let r = run_program(&p.compile(), HookEvent::Stop, &json!({}), &mut s);
        assert!(!r.violations.is_empty());
        let pid = std::fs::read_to_string(&marker).expect("descendant pid");
        // kill(pid, 0) probes existence without signalling: the descendant
        // must be gone, not just unreachable through the dead child's pipe.
        let alive = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("kill -0 {} 2>/dev/null", pid.trim())])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        let _ = std::fs::remove_file(&marker);
        assert!(!alive, "descendant {pid} outlived the timed-out child");
    }

    /// Checker and evaluator read from one compiled table: a bad pattern
    /// surfaces the static `BadRegex` and the runtime violation — neither
    /// path recompiles, and the diagnostics cannot disagree.
    #[test]
    fn the_checker_and_evaluator_share_one_compile_and_its_diagnostics() {
        let expr = Expr::Matches {
            re: "(".into(),
            on: Box::new(Expr::Lit { v: json!("x") }),
        };
        let p = Program {
            name: "t".into(),
            handlers: vec![crate::model::Handler {
                on: HookEvent::PreToolUse,
                matcher: Some("(".into()),
                steps: vec![Step::Inject {
                    text: crate::model::Text::Expr(expr.clone()),
                }],
            }],
        };
        let compiled = p.compile();
        let errors = crate::check::check_program(&compiled);
        assert!(
            errors
                .iter()
                .any(|e| format!("{e}").contains("invalid regex")),
            "check errors: {errors:?}"
        );
        let mut s = State::default();
        let r = run_program(
            &compiled,
            HookEvent::PreToolUse,
            &json!({"tool_name":"x"}),
            &mut s,
        );
        assert!(
            r.violations
                .iter()
                .any(|v| v.contains("matcher: invalid regex")),
            "violations: {:?}",
            r.violations
        );
    }

    /// Borrowed-key dedup counts each structural value once: serde_json's
    /// structural equality keeps `1` and `1.0` distinct (they may share a
    /// hash bucket — equality stays authoritative), repeated objects and
    /// arrays collapse, and an empty or absent list still answers zero.
    #[test]
    fn list_ops_dedup_by_borrowed_structural_keys() {
        let mut s = State::default();
        s.lists.insert(
            "seen".into(),
            vec![
                json!({"a": 1}),
                json!({"a": 1}),
                json!(1),
                json!(1.0),
                json!("x"),
                json!(null),
                json!([1, 2]),
                json!([1, 2]),
                json!(true),
            ],
        );
        s.lists.insert("empty".into(), vec![]);
        let mut v = Vec::new();
        let p = prog(vec![]);
        let cx = p.compile();
        for (key, unique, max) in [("seen", 7, 2), ("empty", 0, 0), ("absent", 0, 0)] {
            let uniq = eval(
                &Expr::ListUnique { key: key.into() },
                &json!({}),
                &s,
                &cx.patterns,
                &mut v,
            );
            assert_eq!(uniq, json!(unique), "ListUnique {key}");
            let top = eval(
                &Expr::ListCountMax { key: key.into() },
                &json!({}),
                &s,
                &cx.patterns,
                &mut v,
            );
            assert_eq!(top, json!(max), "ListCountMax {key}");
        }
    }

    /// Two writers that loaded the same snapshot commit disjoint deltas:
    /// neither counter is lost to last-writer-wins, and a commit that
    /// changed nothing does not rewrite the file.
    #[test]
    fn commit_delta_merges_concurrent_writers() {
        let dir = std::env::temp_dir().join(format!("ahe-delta-{}", std::process::id()));
        let session = "s1";
        let base = State::load(&dir, session);
        let mut a = base.clone();
        *a.counters.entry("seen".into()).or_insert(0) += 1;
        a.lists.entry("items".into()).or_default().push(json!("a"));
        let mut b = base.clone();
        *b.counters.entry("fired".into()).or_insert(0) += 1;
        b.lists.entry("items".into()).or_default().push(json!("b"));

        assert!(State::commit_delta(&dir, session, &base, &a).unwrap());
        assert!(State::commit_delta(&dir, session, &base, &b).unwrap());
        let merged = State::load(&dir, session);
        assert_eq!(merged.counters.get("seen"), Some(&1));
        assert_eq!(merged.counters.get("fired"), Some(&1));
        assert_eq!(
            merged.lists.get("items"),
            Some(&vec![json!("a"), json!("b")]),
            "appended items from both writers survive"
        );

        // A no-change commit reports false and rewrites nothing.
        let again = State::load(&dir, session);
        assert!(!State::commit_delta(&dir, session, &again, &again).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
