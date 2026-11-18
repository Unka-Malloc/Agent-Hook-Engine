//! Runtime: the dynamic semantics of `docs/dsl-design.md` §4.
//!
//! `eval` is a total function — an ill-typed operand yields `false` plus a
//! recorded violation, never a stuck evaluator. `run_program` is an ordered
//! fold of matching handlers into the [`Response`] merge monoid. `spawn` and
//! `journal` are returned as *intents* (the host shim performs the side
//! effect); `run` actually executes because its stdout must merge.

use crate::model::{Expr, Program, Step};
use crate::HookEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

/// Per-session mutable state — the `Σ` of the spec. Serializes directly;
/// adding a field keeps persistence in sync automatically, and
/// `serde(default)` keeps files written by older versions loadable.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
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

impl State {
    /// `<dir>/<session>.json` — the session key comes from a semi-trusted
    /// payload field, so filename-hostile characters are whitelisted to
    /// `_` and `../` can never escape the state directory.
    pub fn path_in(dir: &std::path::Path, session: &str) -> std::path::PathBuf {
        let safe: String = session
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = if safe.is_empty() { "default" } else { &safe };
        dir.join(format!("{safe}.json"))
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

    /// Persist atomically (temp + rename): a crashed invocation never
    /// half-writes a checkpoint.
    pub fn save(&self, dir: &std::path::Path, session: &str) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let v = serde_json::to_value(self).map_err(std::io::Error::other)?;
        let tmp = dir.join(format!(".{}.tmp", std::process::id()));
        std::fs::write(&tmp, v.to_string())?;
        std::fs::rename(tmp, State::path_in(dir, session))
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
pub fn eval(e: &Expr, p: &Value, s: &State, v: &mut Vec<String>) -> Value {
    use Expr::*;
    match e {
        Lit { v } => v.clone(),
        Payload { path } => lookup(p, path).cloned().unwrap_or(Value::Null),
        Checkpoint { key } => s.checkpoints.get(key).cloned().unwrap_or(Value::Null),
        Counter { name } => Value::from(*s.counters.get(name).unwrap_or(&0)),
        Env { name } => std::env::var(name).map(Value::from).unwrap_or(Value::Null),
        Eq { a, b } => Value::from(eval(a, p, s, v) == eval(b, p, s, v)),
        Ne { a, b } => Value::from(eval(a, p, s, v) != eval(b, p, s, v)),
        Lt { a, b } | Le { a, b } | Gt { a, b } | Ge { a, b } => {
            let (l, r) = (eval(a, p, s, v), eval(b, p, s, v));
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
            let (h, n) = (eval(a, p, s, v), eval(b, p, s, v));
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
            let target = eval(on, p, s, v);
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
            let hit = match regex::Regex::new(re) {
                Ok(r) => r.is_match(&text),
                Err(e) => {
                    v.push(format!("matches: invalid regex {re:?}: {e}"));
                    false
                }
            };
            Value::from(hit)
        }
        And { args } => Value::from(args.iter().all(|a| truthy(&eval(a, p, s, v)))),
        Or { args } => Value::from(args.iter().any(|a| truthy(&eval(a, p, s, v)))),
        Not { arg } => Value::from(!truthy(&eval(arg, p, s, v))),
        Add { a, b } | Sub { a, b } | Mul { a, b } | Min { a, b } | Max { a, b } => {
            let (x, y) = (eval(a, p, s, v), eval(b, p, s, v));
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
        Len { on } => match eval(on, p, s, v) {
            Value::String(t) => Value::from(t.chars().count()),
            Value::Array(a) => Value::from(a.len()),
            Value::Object(o) => Value::from(o.len()),
            other => {
                v.push(format!("len: {other} has no length"));
                Value::Null
            }
        },
        Take { n, on } => match eval(on, p, s, v) {
            Value::String(t) => Value::from(t.chars().take(*n as usize).collect::<String>()),
            other => {
                v.push(format!("take: {other} is not a string"));
                Value::Null
            }
        },
        Replace { re, with, on } => {
            let t = eval(on, p, s, v);
            match (regex::Regex::new(re), t.as_str()) {
                (Ok(r), Some(t)) => Value::from(r.replace_all(t, with.as_str()).to_string()),
                (Err(e), _) => {
                    v.push(format!("replace: invalid regex {re:?}: {e}"));
                    Value::Null
                }
                (_, None) => {
                    v.push(format!("replace: {t} is not a string"));
                    Value::Null
                }
            }
        }
        FileTail { path, bytes } => {
            let (path, bytes) = (eval(path, p, s, v), eval(bytes, p, s, v));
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
                let val = match eval(e, p, s, v) {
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
                .map(|(k, e)| (k.clone(), eval(e, p, s, v)))
                .collect(),
        ),
        Arr { args } => Value::Array(args.iter().map(|a| eval(a, p, s, v)).collect()),
        Field { on, path } => {
            let base = eval(on, p, s, v);
            lookup(&base, path).cloned().unwrap_or(Value::Null)
        }
        ListLen { key } => Value::from(s.lists.get(key).map(Vec::len).unwrap_or(0)),
        ListCount { key, eq } => {
            let needle = eval(eq, p, s, v);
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
                    let mut seen: Vec<&Value> = Vec::new();
                    l.iter()
                        .filter(|x| {
                            let new = !seen.contains(x);
                            seen.push(x);
                            new
                        })
                        .map(|x| l.iter().filter(|y| *y == x).count())
                        .max()
                        .unwrap_or(0)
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
            let prefix = eval(prefix, p, s, v);
            let prefix = prefix.as_str().unwrap_or_default().to_string();
            let threshold = ge
                .as_ref()
                .map(|g| eval(g, p, s, v).as_f64().unwrap_or(0.0));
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
            let prefix = eval(prefix, p, s, v);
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
                    let mut seen: Vec<&Value> = Vec::new();
                    for x in l {
                        if !seen.contains(&x) {
                            seen.push(x);
                        }
                    }
                    seen.len()
                })
                .unwrap_or(0),
        ),
        First { args } => args
            .iter()
            .map(|a| eval(a, p, s, v))
            .find(|x| !x.is_null())
            .unwrap_or(Value::Null),
        FileSize { path } => eval(path, p, s, v)
            .as_str()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| Value::from(m.len()))
            .unwrap_or(Value::from(0)),
        JsonExtract { on } => {
            let t = eval(on, p, s, v);
            let s = t.as_str().unwrap_or_default();
            let found = regex::Regex::new(r"(?s)\{.*\}")
                .ok()
                .and_then(|r| r.find(s))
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

/// Bounded `run` child: stdin gets the event payload, stdout parses through
/// `from_contract` and merges. Timeout/crash contributes ∅ + a violation.
///
/// `deadline` is the invocation budget: the child's declared bound is capped
/// by the remaining budget, so a global timeout also kills a child that was
/// declared to run longer. A child killed for the invocation budget is
/// reported as such rather than as its own `timeout_ms`. The same effective
/// bound covers the stdout drain: an exited child whose descendant keeps the
/// inherited pipe open cannot extend the invocation past its budget.
fn run_child(
    argv: &[String],
    timeout_ms: u64,
    deadline: Option<Instant>,
    payload: &Value,
    capture: bool,
    v: &mut Vec<String>,
) -> Response {
    let Some((head, args)) = argv.split_first() else {
        v.push("run: empty argv".into());
        return Response::default();
    };
    let bound_ms = match deadline {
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
                .min(u128::from(timeout_ms))
                .max(1) as u64;
            timeout_ms.min(remaining)
        }
        None => timeout_ms,
    };
    let capped = bound_ms < timeout_ms;
    let deadline_budget = Duration::from_millis(bound_ms);
    let mut child = match Command::new(head)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            v.push(format!("run {head}: spawn failed: {e}"));
            return Response::default();
        }
    };
    // The stdin write can block if the child never reads it and the payload
    // exceeds the pipe buffer — so it runs on its own thread and the deadline
    // still bounds the whole exchange (kill closes the pipe, the writer
    // thread exits on the resulting EPIPE).
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = payload.to_string().into_bytes();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
    }
    let mut out = child.stdout.take().expect("piped stdout");
    // The reader reports EOF over a channel so the *drain* is budgeted too:
    // a shell can exit while a descendant keeps the inherited stdout pipe
    // open, and joining the reader directly would let that descendant hold
    // the invocation past its deadline.
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        let _ = tx.send(b);
    });
    let t0 = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if t0.elapsed() < deadline_budget => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Ok(None) => {
                let _ = child.kill();
                // Reap the child so a timeout does not leave a zombie when
                // the engine is embedded rather than exiting immediately.
                let _ = child.wait();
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
                return Response {
                    timed_out: capped,
                    ..Default::default()
                };
            }
            Err(e) => {
                v.push(format!("run {head}: wait failed: {e}"));
                return Response::default();
            }
        }
    }
    // EOF is part of the child exchange: it must arrive inside the same
    // bound as the child itself. `try_recv` first so a result already
    // queued at the deadline is not lost to a zero-length timeout.
    let drain_budget = deadline_budget.saturating_sub(t0.elapsed());
    let recv = match rx.try_recv() {
        Ok(bytes) => Ok(bytes),
        Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
        Err(TryRecvError::Empty) => rx.recv_timeout(drain_budget),
    };
    let bytes = match recv {
        Ok(bytes) => {
            let _ = reader.join();
            bytes
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = reader.join();
            Vec::new()
        }
        Err(RecvTimeoutError::Timeout) => {
            // A descendant still owns the write end. Abandon the drain
            // instead of blocking on it; the partial output is not a
            // trustworthy contract, so the child contributes ∅.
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
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(j) => {
            let mut r = from_contract(&j, v);
            r.captured = Some(j);
            r
        }
        Err(_) if capture => {
            // Data-returning child: prose output is still the datum — the
            // program extracts with `json_extract` et al.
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

/// Evaluate an argv element; non-strings serialize compact (JSON).
fn argv_of(item: &crate::model::ArgvItem, p: &Value, s: &State, v: &mut Vec<String>) -> String {
    match item {
        crate::model::ArgvItem::Lit(t) => t.clone(),
        crate::model::ArgvItem::Expr(e) => match eval(e, p, s, v) {
            Value::String(t) => t,
            other => other.to_string(),
        },
    }
}

pub(crate) fn eval_text(
    t: &crate::model::Text,
    p: &Value,
    s: &State,
    v: &mut Vec<String>,
) -> String {
    match t {
        crate::model::Text::Lit(t) => t.clone(),
        crate::model::Text::Expr(e) => match eval(e, p, s, v) {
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
                let t = eval_text(text, p, s, &mut rsp.violations);
                rsp.contexts.push(t);
            }
            Step::SystemMessage { text } => {
                let t = eval_text(text, p, s, &mut rsp.violations);
                rsp.system.push(t);
            }
            Step::Block { reason } => {
                rsp.decision = Decision::Block;
                rsp.reasons
                    .push(eval_text(reason, p, s, &mut rsp.violations));
            }
            Step::Approve => rsp.decision = rsp.decision.max(Decision::Approve),
            Step::Defer { resume } => {
                rsp.decision = rsp.decision.max(Decision::Defer);
                let payload = eval(resume, p, s, &mut rsp.violations);
                rsp.defers.push(payload);
            }
            Step::Forward { validator, context } => {
                rsp.decision = rsp.decision.max(Decision::Forward);
                let target = match eval(validator, p, s, &mut rsp.violations) {
                    Value::String(t) => t,
                    other => other.to_string(),
                };
                let context = context.as_ref().map(|c| eval(c, p, s, &mut rsp.violations));
                rsp.forwards.push(ForwardTarget {
                    validator: target,
                    context,
                });
            }
            Step::Rewrite { patch } => rsp.patch.extend(patch.clone()),
            Step::Followup { text } => {
                let t = eval_text(text, p, s, &mut rsp.violations);
                rsp.followups.push(t);
            }
            Step::Spawn { argv } => rsp.spawns.push(
                argv.iter()
                    .map(|a| argv_of(a, p, s, &mut rsp.violations))
                    .collect(),
            ),
            Step::Run {
                argv,
                timeout_ms,
                capture,
            } => {
                let argv: Vec<String> = argv
                    .iter()
                    .map(|a| argv_of(a, p, s, &mut rsp.violations))
                    .collect();
                let child = run_child(
                    &argv,
                    timeout_ms.unwrap_or(15_000),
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
                    // Data-returning child: raw stdout JSON into state.
                    Some(key) => {
                        s.checkpoints
                            .insert(key.clone(), child.captured.unwrap_or(Value::Null));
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
                let path = eval(sink, p, s, &mut rsp.violations);
                let rec = eval(fields, p, s, &mut rsp.violations);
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
                let val = eval(value, p, s, &mut rsp.violations);
                s.checkpoints.insert(key.clone(), val);
            }
            Step::CounterAdd { name, delta } => {
                let key = match eval(name, p, s, &mut rsp.violations) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                let d = eval(delta, p, s, &mut rsp.violations).as_i64().unwrap_or(0);
                *s.counters.entry(key).or_insert(0) += d;
            }
            Step::CounterSet { name, value } => {
                let key = match eval(name, p, s, &mut rsp.violations) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                let val = eval(value, p, s, &mut rsp.violations).as_i64().unwrap_or(0);
                s.counters.insert(key, val);
            }
            Step::ListPush { key, value, max } => {
                let val = eval(value, p, s, &mut rsp.violations);
                let l = s.lists.entry(key.clone()).or_default();
                l.push(val);
                if let Some(max) = max {
                    let excess = l.len().saturating_sub(*max as usize);
                    l.drain(..excess);
                }
            }
            Step::When { cond, then } => {
                if truthy(&eval(cond, p, s, &mut rsp.violations)) {
                    exec_steps(then, p, s, rsp, deadline);
                }
            }
            Step::Once { key, then } => {
                if s.fired.insert(key.clone()) {
                    exec_steps(then, p, s, rsp, deadline);
                }
            }
        }
    }
}

fn matcher_matches(m: &str, p: &Value, v: &mut Vec<String>) -> bool {
    let Some(tool) = lookup(p, "tool_name").and_then(Value::as_str) else {
        return false;
    };
    match regex::Regex::new(m) {
        Ok(re) => re.is_match(tool),
        Err(e) => {
            v.push(format!("matcher {m:?}: invalid regex: {e}"));
            false
        }
    }
}

/// `⟦program⟧_e` — ordered fold of matching handlers; Theorem 3
/// (determinism) holds for fixed payload and child outputs.
pub fn run_program(prog: &Program, ev: HookEvent, p: &Value, s: &mut State) -> Response {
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
    prog: &Program,
    ev: HookEvent,
    p: &Value,
    s: &mut State,
    deadline: Option<Instant>,
) -> Response {
    let mut rsp = Response::default();
    for h in prog.handlers.iter().filter(|h| h.on == ev) {
        if expired(deadline) {
            mark_timed_out(&mut rsp);
            break;
        }
        if let Some(m) = &h.matcher {
            if !matcher_matches(m, p, &mut rsp.violations) {
                continue;
            }
        }
        exec_steps(&h.steps, p, s, &mut rsp, deadline);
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
            &p,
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
            run_program(&p, HookEvent::Stop, &json!({}), &mut s)
        };
        assert_eq!(run(), run()); // Theorem 3
    }

    #[test]
    fn once_fires_at_most_once() {
        let p = prog(vec![Step::Once {
            key: "k".into(),
            then: vec![Step::Inject { text: "hi".into() }],
        }]);
        let mut s = State::default();
        let r1 = run_program(&p, HookEvent::Stop, &json!({}), &mut s);
        let r2 = run_program(&p, HookEvent::Stop, &json!({}), &mut s);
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
            eval(&e, &json!({}), &State::default(), &mut v),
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
        let r = run_program(&p, HookEvent::Stop, &json!({}), &mut s);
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
        let r = run_program(&p, HookEvent::Stop, &json!({}), &mut s);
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
            &p,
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
            &p,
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
            &p,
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
        let r = run_program_with_deadline(&p, HookEvent::Stop, &json!({}), &mut s, Some(deadline));
        assert!(r.timed_out);
        assert!(s.counters.is_empty());
        assert_eq!(r.violations.len(), 1); // one stable diagnostic, not one per step
    }
}
