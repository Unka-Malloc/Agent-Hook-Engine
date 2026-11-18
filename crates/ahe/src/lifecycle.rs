//! Full-lifecycle hook pushdown — business-neutral binding infrastructure.
//!
//! A [`Binding`] couples any [`install::HookEvent`] in the lifecycle union —
//! session end, idle, turn end, the pre/post family — with an arbitrary
//! caller-supplied [`Reaction`] (command, prompt injection, JSON-RPC call or
//! HTTP request), an idempotent [`Guard`] (once-per-session token, per-key
//! fence or re-entry counter bound) and an optional incremental `condition`
//! evaluated against the event payload plus the session's accumulated
//! counters/checkpoints. Nothing here carries a built-in prompt template or
//! a baked-in policy: the runtime that installs the set owns what the
//! reaction does.
//!
//! `plan` lowers a binding set onto one harness's hook store through
//! [`install::adapt`]: each supported binding lands as a spec file under
//! `.ahe/lifecycle/` plus a store entry invoking `ahe fire`, and each
//! unsupported one lands as a report item carrying the [`capabilities`]
//! fallback instead of being silently dropped. `bundle` wraps the same
//! lowering into an [`install::Bundle`] so multi-artifact installs get the
//! ledgered, residue-free uninstall the bundle layer already provides;
//! `apply_plan` remains the idempotent transactional writer for direct
//! plans.
//!
//! `ahe fire` — implemented by [`fire`] — is the shim the installed entry
//! invokes: it claims the guard token atomically, evaluates the condition
//! and performs the reaction, emitting a hook contract on stdout.

use crate::eval::{self, State};
use crate::install::{self, harnesses, Artifact, HookDecl, HookIntent, HookSurface, WriteMode};
use crate::install::{HookEvent, InstallationPlan, Support};
use crate::model::{collect_expr, Expr, Patterns};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Version discriminator recorded in every generated spec file.
pub const SPEC_SCHEMA: &str = "ahe.lifecycle.v1";
/// Home-relative directory the spec artifacts live under.
pub const SPEC_DIR: &str = ".ahe/lifecycle";

// ------------------------------ declaration -------------------------------

/// What a binding does when its event fires — pure mechanism, supplied by
/// the installing runtime.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reaction {
    /// A shell command run by the shim with the event payload on stdin; its
    /// stdout is passed through as the hook contract, so the bound command
    /// may itself emit a decision.
    Command { command: String },
    /// Text injected into the agent's context, lowered through `emit` onto
    /// the target harness's contract family at fire time.
    Prompt { text: String },
    /// A JSON-RPC 2.0 call POSTed to `endpoint` — the runtime's callback
    /// channel. `params` is the caller's verbatim request payload.
    Rpc {
        endpoint: String,
        method: String,
        #[serde(default)]
        params: Option<Value>,
    },
    /// An HTTP request to `url` (default `POST`). `body` is sent verbatim
    /// as the request payload when present.
    Http {
        url: String,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        body: Option<Value>,
    },
}

/// The idempotent trigger guardrail — how often a binding may fire. Claimed
/// atomically through the filesystem so a re-entrant or concurrent host can
/// never run the reaction twice past its bound.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Guard {
    /// Fire on every matching event.
    #[default]
    Every,
    /// At most once per session — the once-per-session token.
    OncePerSession,
    /// At most once per evaluated key (e.g. `{"op":"payload","path":
    /// "prompt_id"}` for once-per-turn) — the caller supplies the
    /// idempotency dimension.
    OncePer { key: Expr },
    /// At most `n` fires per session — the re-entry counter bound.
    AtMost { n: u64 },
}

/// One lifecycle binding: event × reaction × guardrail × condition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    /// Binding identity — the spec file name and the token namespace;
    /// filename-safe like a bundle name.
    pub name: String,
    pub event: HookEvent,
    pub reaction: Reaction,
    #[serde(default)]
    pub guard: Guard,
    /// Incremental condition: a DSL expression evaluated against the event
    /// payload and the session's accumulated state — the binding's `seen`
    /// counter grows on every delivery, `fired` on every performed
    /// reaction, so conditions like "after the third observation" or "every
    /// Nth turn" need no new mechanism.
    #[serde(default)]
    pub condition: Option<Expr>,
    /// Tool-name filter where the store dialect supports matchers.
    #[serde(default)]
    pub matcher: Option<String>,
    /// Seconds the host should allow the hook to run, where the dialect
    /// carries one.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Declaration intent override — defaults per reaction (`prompt` →
    /// `Inject`, everything else → `Notify`). A command that enforces must
    /// opt in so extension surfaces can honestly report it unsupported.
    #[serde(default)]
    pub intent: Option<HookIntent>,
}

/// What `ahe fire` loads at event time: the binding plus the install-time
/// context the shim needs — the harness (prompt lowering reads the
/// contract family) and the state directory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Spec {
    pub schema: String,
    /// Owning set name — namespaces counters and report items.
    pub set: String,
    pub harness: String,
    /// State directory as the installer resolved it; `$HOME`/`~` prefixes
    /// expand against the firing user's home.
    pub state_dir: String,
    pub binding: Binding,
}

impl Spec {
    pub fn from_json(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }

    /// `lifecycle.<set>.<binding>.seen` — events delivered to this binding.
    pub fn seen_key(&self) -> String {
        format!("lifecycle.{}.{}.seen", self.set, self.binding.name)
    }
    /// `lifecycle.<set>.<binding>.fired` — reactions actually performed.
    pub fn fired_key(&self) -> String {
        format!("lifecycle.{}.{}.fired", self.set, self.binding.name)
    }
    /// `lifecycle.<set>.<binding>.last` — epoch seconds of the last fire.
    pub fn last_key(&self) -> String {
        format!("lifecycle.{}.{}.last", self.set, self.binding.name)
    }
}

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

/// Every declaration issue across a set, in one pass — reported before any
/// artifact exists, like [`install::Bundle::validate`].
pub fn validate(set: &str, bindings: &[Binding]) -> Vec<String> {
    let mut issues = Vec::new();
    if !valid_name(set) {
        issues.push(format!(
            "set name {set:?} is empty or unsafe for a file name"
        ));
    }
    if bindings.is_empty() {
        issues.push("binding set carries no bindings".to_owned());
    }
    let mut names = std::collections::BTreeSet::new();
    for binding in bindings {
        if !valid_name(&binding.name) {
            issues.push(format!(
                "binding name {:?} is empty or unsafe for a file name",
                binding.name
            ));
        } else if !names.insert(binding.name.as_str()) {
            issues.push(format!("duplicate binding name {:?}", binding.name));
        }
        match &binding.reaction {
            Reaction::Command { command } if command.trim().is_empty() => {
                issues.push(format!("binding {:?} has an empty command", binding.name));
            }
            Reaction::Prompt { text } if text.is_empty() => {
                issues.push(format!("binding {:?} has an empty prompt", binding.name));
            }
            Reaction::Rpc {
                endpoint, method, ..
            } if endpoint.trim().is_empty() || method.trim().is_empty() => {
                issues.push(format!(
                    "binding {:?} has an empty rpc endpoint or method",
                    binding.name
                ));
            }
            Reaction::Http { url, .. } if url.trim().is_empty() => {
                issues.push(format!("binding {:?} has an empty url", binding.name));
            }
            _ => {}
        }
        if matches!(binding.guard, Guard::AtMost { n: 0 }) {
            issues.push(format!(
                "binding {:?} bounds re-entry at 0 — it could never fire",
                binding.name
            ));
        }
    }
    issues
}

fn intent_of(binding: &Binding) -> HookIntent {
    binding.intent.unwrap_or(match binding.reaction {
        Reaction::Prompt { .. } => HookIntent::Inject,
        _ => HookIntent::Notify,
    })
}

/// The native store key for `event` on `surface`, mirroring the dialect
/// selection [`install::adapt`] performs — the query half of the
/// pushdown, kept beside the emission half so unsupported points and the
/// fallback report agree with what `adapt` would write.
fn native_key(surface: &HookSurface, event: HookEvent) -> Option<&'static str> {
    match surface {
        HookSurface::None => None,
        HookSurface::Claude { events, .. } | HookSurface::ClaudeBundle { events, .. } => {
            events.contains(&event).then(|| event.claude_name())
        }
        HookSurface::NamedBundle { map, .. }
        | HookSurface::Flat { map, .. }
        | HookSurface::FlatBundle { map, .. }
        | HookSurface::Extension { map, .. } => map
            .iter()
            .find(|(mapped, _)| *mapped == event)
            .map(|(_, native)| *native),
    }
}

/// Whether a binding's reaction is admissible on this surface: generated
/// extension observers can only observe — an `Enforce`/`Inject`/`Rewrite`
/// intent honestly reports unsupported there.
fn surface_support(surface: &HookSurface, binding: &Binding) -> Support {
    let Some(_) = native_key(surface, binding.event) else {
        return Support::Unsupported;
    };
    if matches!(surface, HookSurface::Extension { .. }) && intent_of(binding) != HookIntent::Notify
    {
        return Support::Unsupported;
    }
    match surface {
        HookSurface::Claude { .. } | HookSurface::ClaudeBundle { .. } => Support::Native,
        _ => Support::Adapted,
    }
}

// ------------------------------ fallback ----------------------------------

/// Candidate degradation events when a lifecycle point is not carried —
/// the nearest coarser observation, checked in order against what the
/// harness actually supports.
const FALLBACKS: &[(HookEvent, &[HookEvent])] = &[
    (
        HookEvent::SessionEnd,
        &[HookEvent::Stop, HookEvent::PostAgentResponse],
    ),
    (
        HookEvent::Idle,
        &[HookEvent::PostAgentResponse, HookEvent::Stop],
    ),
    (HookEvent::TeammateIdle, &[HookEvent::Idle, HookEvent::Stop]),
    (HookEvent::StopFailure, &[HookEvent::Stop]),
    (HookEvent::PostToolUseFailure, &[HookEvent::PostToolUse]),
    (HookEvent::PostAgentResponse, &[HookEvent::Stop]),
    (HookEvent::PreShellExec, &[HookEvent::PreToolUse]),
    (HookEvent::PreMcpExec, &[HookEvent::PreToolUse]),
    (HookEvent::PostCompaction, &[HookEvent::Stop]),
    (HookEvent::PreCompaction, &[HookEvent::Stop]),
];

/// The fallback note for an unsupported event: the first supported
/// degradation candidate, or the honest "poll externally" when the store
/// offers nothing the event could degrade onto.
fn fallback_note(surface: &HookSurface, event: HookEvent) -> String {
    if matches!(surface, HookSurface::None) {
        return "no hook store — poll the runtime externally".to_owned();
    }
    if let Some((_, candidates)) = FALLBACKS.iter().find(|(e, _)| *e == event) {
        for candidate in *candidates {
            if native_key(surface, *candidate).is_some() {
                return format!(
                    "no native {} event; degrade onto {}",
                    event.kebab_name(),
                    candidate.kebab_name()
                );
            }
        }
    }
    "no lifecycle fallback on this store".to_owned()
}

/// One event's pushdown capability on a harness.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventCaps {
    /// Kebab-case event name — the binding vocabulary.
    pub event: String,
    pub support: Support,
    /// The native store key when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<&'static str>,
    /// The degradation suggestion when unsupported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// Per-harness lifecycle capability query — every event in the union,
/// supported or not. Bindings ask this before choosing install targets;
/// an `Unsupported` row always carries the fallback a caller can degrade
/// onto instead of discovering the gap after install.
pub fn capabilities(harness: &str) -> Option<Vec<EventCaps>> {
    let harness = harnesses::named(harness)?;
    Some(
        HookEvent::ALL
            .iter()
            .map(|&event| {
                let native = native_key(&harness.surface, event);
                EventCaps {
                    event: event.kebab_name(),
                    support: if native.is_some() {
                        match &harness.surface {
                            HookSurface::Claude { .. } | HookSurface::ClaudeBundle { .. } => {
                                Support::Native
                            }
                            _ => Support::Adapted,
                        }
                    } else {
                        Support::Unsupported
                    },
                    native,
                    fallback: native
                        .is_none()
                        .then(|| fallback_note(&harness.surface, event)),
                }
            })
            .collect(),
    )
}

// ------------------------------ lowering ----------------------------------

fn spec_path(set: &str, harness: &str, binding: &Binding) -> String {
    format!("{SPEC_DIR}/{set}-{harness}-{}.json", binding.name)
}

/// The store entry one supported binding lowers to: `ahe fire` pointed at
/// the spec artifact. `$HOME` expands in the host's hook shell; the spec
/// itself records the state directory.
fn hook_decl(harness: &str, set: &str, binding: &Binding) -> HookDecl {
    HookDecl {
        event: binding.event,
        command: format!(
            "ahe fire --binding \"$HOME/{}\"",
            spec_path(set, harness, binding)
        ),
        intent: intent_of(binding),
        matcher: binding.matcher.clone(),
        timeout: binding.timeout,
    }
}

fn spec_artifact(set: &str, harness: &str, binding: &Binding, state_dir: &str) -> Artifact {
    let spec = Spec {
        schema: SPEC_SCHEMA.to_owned(),
        set: set.to_owned(),
        harness: harness.to_owned(),
        state_dir: state_dir.to_owned(),
        binding: binding.clone(),
    };
    Artifact {
        path: PathBuf::from(spec_path(set, harness, binding)),
        content: serde_json::to_string_pretty(&spec).unwrap_or_default(),
        mode: WriteMode::Create,
    }
}

/// One target's lowered form: store decls, spec artifacts and per-binding
/// report entries.
#[derive(Default)]
struct Lowered {
    decls: Vec<HookDecl>,
    artifacts: Vec<Artifact>,
    report: Vec<install::SupportEntry>,
}

/// One target's lowering: hook decls for the store plus spec artifacts and
/// per-binding report entries (`lifecycle.<name>`). Unsupported bindings
/// still appear in the report — with the [`capabilities`] fallback — so a
/// pushdown never silently drops a lifecycle point.
fn lower(
    set: &str,
    harness: &str,
    bindings: &[Binding],
    state_dir: &str,
) -> Result<Lowered, Vec<String>> {
    let Some(descriptor) = harnesses::named(harness) else {
        return Err(vec![format!("unknown harness target {harness:?}")]);
    };
    let mut lowered = Lowered::default();
    for binding in bindings {
        let support = surface_support(&descriptor.surface, binding);
        let item = format!("lifecycle.{}", binding.name);
        match support {
            Support::Unsupported => lowered.report.push(install::SupportEntry {
                item,
                support,
                note: Some(fallback_note(&descriptor.surface, binding.event)),
            }),
            _ => {
                lowered.decls.push(hook_decl(harness, set, binding));
                lowered
                    .artifacts
                    .push(spec_artifact(set, harness, binding, state_dir));
                lowered.report.push(install::SupportEntry {
                    item,
                    support,
                    note: native_key(&descriptor.surface, binding.event)
                        .map(|native| format!("native event {native}")),
                });
            }
        }
    }
    Ok(lowered)
}

/// Lower a binding set onto one harness: spec artifacts under
/// `.ahe/lifecycle/` plus the store fragment `adapt` produces, and a
/// per-binding support report. Apply the plan with
/// [`install::apply_plan`] for the idempotent transactional write —
/// re-pushing the same set changes no bytes and a mid-plan failure rolls
/// back what it wrote.
pub fn plan(
    set: &str,
    harness: &str,
    bindings: &[Binding],
    state_dir: &str,
) -> Result<InstallationPlan, Vec<String>> {
    let issues = validate(set, bindings);
    if !issues.is_empty() {
        return Err(issues);
    }
    let lowered = lower(set, harness, bindings, state_dir)?;
    let Some(descriptor) = harnesses::named(harness) else {
        return Err(vec![format!("unknown harness target {harness:?}")]);
    };
    let mut plan = install::adapt(&descriptor.surface, &lowered.decls);
    // The per-binding report replaces adapt's per-event rows — item names
    // stay attributable when several bindings share one event.
    plan.report = lowered.report;
    plan.artifacts.extend(lowered.artifacts);
    Ok(plan)
}

/// Wrap a set's lowering into an [`install::Bundle`] targeting one
/// harness: the hook entries plus the spec files ride `install_bundle`'s
/// ledger, so `uninstall_bundle` removes the hook contributions and the
/// spec artifacts byte-exactly. `bundle_conflicts` reports a foreign or
/// claimed spec path before any write.
pub fn bundle(set: &str, harness: &str, bindings: &[Binding], state_dir: &str) -> install::Bundle {
    let lowered = lower(set, harness, bindings, state_dir).unwrap_or_default();
    install::Bundle {
        name: set.to_owned(),
        targets: vec![harness.to_owned()],
        hooks: lowered.decls,
        artifacts: lowered.artifacts,
    }
}

// -------------------------------- fire ------------------------------------

/// Why a delivered event did not run its reaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Skip {
    /// The guard token was already claimed (once-per-session/per-key) or
    /// the re-entry counter is exhausted.
    Guarded,
    /// The incremental condition did not hold.
    ConditionFalse,
    /// The token could not be claimed (filesystem error) — the binding
    /// refuses to re-enter rather than risking a double fire.
    Unclaimable,
}

/// What one `ahe fire` invocation did.
#[derive(Debug)]
pub struct FireOutcome {
    /// `true` when the reaction was performed.
    pub fired: bool,
    /// Why a non-fired delivery stopped, when it did.
    pub skipped: Option<Skip>,
    /// The JSON contract the shim prints on stdout — the reaction's own
    /// output for `command`, the lowered inject contract for `prompt`,
    /// `{}` for the side-effect reactions and for every skip.
    pub contract: Value,
    /// Diagnostics for stderr — condition violations, reaction failures.
    pub diagnostics: Vec<String>,
}

/// `~`/`$HOME` prefix expansion for installer-recorded paths; other
/// variables stay literal.
fn expand_home(path: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    for prefix in ["~/", "$HOME/", "$HOME\\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if let Some(home) = &home {
                return home.join(rest);
            }
        }
    }
    if path == "~" || path == "$HOME" {
        if let Some(home) = home {
            return home;
        }
    }
    PathBuf::from(path)
}

fn token_dir(state_dir: &Path, session: &str) -> PathBuf {
    state_dir
        .join("lifecycle-tokens")
        .join(eval::encode_component(session))
}

fn token_base(spec: &Spec) -> String {
    format!("{}-{}", spec.set, spec.binding.name)
}

/// Atomically claim one token file — `create_new` makes the check-and-set
/// a single filesystem operation, so concurrent host invocations cannot
/// both pass. `Ok(true)` claims the slot.
fn claim_token(dir: &Path, name: &str) -> std::io::Result<bool> {
    std::fs::create_dir_all(dir)?;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))
    {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Claim the guard for this delivery. `false` means the delivery is
/// guarded — the token already exists or the counter is exhausted.
fn claim_guard(
    spec: &Spec,
    payload: &Value,
    state: &State,
    dir: &Path,
    cx: &Patterns<'_>,
    diagnostics: &mut Vec<String>,
) -> Result<bool, std::io::Error> {
    let base = token_base(spec);
    match &spec.binding.guard {
        Guard::Every => Ok(true),
        Guard::OncePerSession => claim_token(dir, &format!("{base}.once")),
        Guard::OncePer { key } => {
            let mut violations = Vec::new();
            let key = eval::eval(key, payload, state, cx, &mut violations);
            diagnostics.extend(violations);
            let key = match key {
                Value::String(s) => s,
                other => other.to_string(),
            };
            let safe = eval::encode_component(&key);
            claim_token(dir, &format!("{base}-{}.once", &safe[..safe.len().min(64)]))
        }
        Guard::AtMost { n } => {
            for slot in 1..=*n {
                if claim_token(dir, &format!("{base}.{slot}"))? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn eval_condition(
    spec: &Spec,
    payload: &Value,
    state: &State,
    cx: &Patterns<'_>,
    diagnostics: &mut Vec<String>,
) -> bool {
    match &spec.binding.condition {
        None => true,
        Some(cond) => {
            let mut violations = Vec::new();
            let value = eval::eval(cond, payload, state, cx, &mut violations);
            diagnostics.extend(violations);
            eval::truthy(&value)
        }
    }
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run `command` through the platform shell with `payload` on stdin,
/// returning whatever the command printed — it may itself emit a hook
/// contract. Failures and a non-JSON body become a diagnostic plus `{}`.
fn run_command(command: &str, payload: &Value, diagnostics: &mut Vec<String>) -> Value {
    #[cfg(unix)]
    let (shell, flag) = ("sh", "-c");
    #[cfg(windows)]
    let (shell, flag) = ("cmd", "/C");
    let mut child = match Command::new(shell)
        .arg(flag)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            diagnostics.push(format!("reaction command failed to spawn: {e}"));
            return json!({});
        }
    };
    let body = payload.to_string();
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.as_bytes());
    }
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    let status = child.wait();
    if let Ok(status) = status {
        if !status.success() {
            diagnostics.push(format!("reaction command exited {status}"));
        }
    }
    match serde_json::from_str::<Value>(stdout.trim()) {
        Ok(contract) if !stdout.trim().is_empty() => contract,
        _ => {
            if !stdout.trim().is_empty() {
                diagnostics.push("reaction command stdout is not a JSON contract".to_owned());
            }
            json!({})
        }
    }
}

/// `curl` performs the remote reactions — POSTing the JSON-RPC envelope or
/// the HTTP body. `curl` ships with the host OSes the engine targets; a
/// missing binary is a diagnostic, not a crash.
fn run_curl(args: &[String], diagnostics: &mut Vec<String>) {
    let status = Command::new("curl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => diagnostics.push(format!("reaction curl exited {status}")),
        Err(e) => diagnostics.push(format!("reaction curl failed to run: {e}")),
    }
}

fn perform_reaction(spec: &Spec, payload: &Value, diagnostics: &mut Vec<String>) -> Value {
    match &spec.binding.reaction {
        Reaction::Command { command } => run_command(command, payload, diagnostics),
        Reaction::Prompt { text } => {
            let mut rsp = crate::eval::Response::default();
            rsp.contexts.push(text.clone());
            match crate::emit::emit(&spec.harness, spec.binding.event.into(), &rsp) {
                Ok(contract) => contract,
                Err(refused) => {
                    for r in refused {
                        diagnostics.push(format!("prompt reaction refused: {r}"));
                    }
                    json!({})
                }
            }
        }
        Reaction::Rpc {
            endpoint,
            method,
            params,
        } => {
            let body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params.clone().unwrap_or(Value::Null),
            });
            run_curl(
                &[
                    "-sS".to_owned(),
                    "-X".to_owned(),
                    "POST".to_owned(),
                    "-H".to_owned(),
                    "content-type: application/json".to_owned(),
                    "--data".to_owned(),
                    body.to_string(),
                    endpoint.clone(),
                ],
                diagnostics,
            );
            json!({})
        }
        Reaction::Http { url, method, body } => {
            let mut args = vec![
                "-sS".to_owned(),
                "-X".to_owned(),
                method.clone().unwrap_or_else(|| "POST".to_owned()),
            ];
            if let Some(body) = body {
                args.push("-H".to_owned());
                args.push("content-type: application/json".to_owned());
                args.push("--data".to_owned());
                args.push(body.to_string());
            }
            args.push(url.clone());
            run_curl(&args, diagnostics);
            json!({})
        }
    }
}

/// One `ahe fire` invocation, end to end: count the delivery, gate on the
/// incremental condition, claim the guard token, perform the reaction and
/// persist the session state that lets the next delivery see it. The
/// outcome is fail-open — a guarded or failed delivery never breaks the
/// host's hook chain.
///
/// `state_dir` overrides the directory recorded in the spec; either way a
/// leading `~`/`$HOME` expands against the firing user's home.
pub fn fire(spec: &Spec, payload: &Value, session: &str, state_dir: Option<&str>) -> FireOutcome {
    let state_dir = expand_home(state_dir.unwrap_or(&spec.state_dir));
    let state_dir = state_dir.as_path();
    let mut diagnostics = Vec::new();
    let mut state = State::load(state_dir, session);
    *state.counters.entry(spec.seen_key()).or_insert(0) += 1;

    // The condition and guard-key expressions are binding-fixed: compile
    // their patterns once for this invocation rather than per evaluation.
    let mut pattern_set = std::collections::HashSet::new();
    if let Some(cond) = &spec.binding.condition {
        collect_expr(cond, &mut pattern_set);
    }
    if let Guard::OncePer { key } = &spec.binding.guard {
        collect_expr(key, &mut pattern_set);
    }
    let patterns = Patterns::compile(pattern_set);

    let skip = |state: &State, skipped: Skip, diagnostics: Vec<String>| FireOutcome {
        fired: false,
        skipped: Some(skipped),
        contract: json!({}),
        diagnostics: {
            let mut d = diagnostics;
            if let Err(e) = state.save(state_dir, session) {
                d.push(format!("state save failed: {e}"));
            }
            d
        },
    };

    if !eval_condition(spec, payload, &state, &patterns, &mut diagnostics) {
        return skip(&state, Skip::ConditionFalse, diagnostics);
    }

    let dir = token_dir(state_dir, session);
    match claim_guard(spec, payload, &state, &dir, &patterns, &mut diagnostics) {
        Ok(true) => {}
        Ok(false) => return skip(&state, Skip::Guarded, diagnostics),
        Err(e) => {
            diagnostics.push(format!("guard token could not be claimed: {e}"));
            return skip(&state, Skip::Unclaimable, diagnostics);
        }
    }

    let contract = perform_reaction(spec, payload, &mut diagnostics);
    *state.counters.entry(spec.fired_key()).or_insert(0) += 1;
    state
        .checkpoints
        .insert(spec.last_key(), Value::from(epoch_secs()));
    if let Err(e) = state.save(state_dir, session) {
        diagnostics.push(format!("state save failed: {e}"));
    }
    FireOutcome {
        fired: true,
        skipped: None,
        contract,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::harnesses;

    fn binding(name: &str, event: HookEvent, reaction: Reaction) -> Binding {
        Binding {
            name: name.to_owned(),
            event,
            reaction,
            guard: Guard::default(),
            condition: None,
            matcher: None,
            timeout: None,
            intent: None,
        }
    }

    #[test]
    fn install_events_mirror_the_dsl_union() {
        // Every lifecycle point the DSL knows is installable vocabulary —
        // the kebab and snake spellings name one event.
        assert_eq!(HookEvent::ALL.len(), crate::HookEvent::ALL.len());
        for &event in HookEvent::ALL {
            let dsl: crate::HookEvent = event.into();
            assert_eq!(dsl.dsl_name().replace('_', "-"), event.kebab_name());
        }
    }

    #[test]
    fn the_lifecycle_union_covers_the_named_points() {
        // SessionEnd, idle, turn end and the pre/post family all resolve.
        for (event, kebab) in [
            (HookEvent::SessionEnd, "session-end"),
            (HookEvent::Idle, "idle"),
            (HookEvent::Stop, "stop"),
            (HookEvent::PostAgentResponse, "post-agent-response"),
            (HookEvent::PreToolUse, "pre-tool-use"),
            (HookEvent::PostToolUse, "post-tool-use"),
        ] {
            assert_eq!(event.kebab_name(), kebab);
        }
    }

    #[test]
    fn capability_query_reports_every_event_with_fallbacks() {
        let caps = capabilities("claude").expect("claude caps");
        assert_eq!(caps.len(), HookEvent::ALL.len());
        let idle = caps.iter().find(|c| c.event == "idle").expect("idle row");
        assert_eq!(idle.support, Support::Unsupported);
        assert_eq!(
            idle.fallback.as_deref(),
            Some("no native idle event; degrade onto stop")
        );
        let end = caps
            .iter()
            .find(|c| c.event == "session-end")
            .expect("session-end row");
        assert_eq!(end.support, Support::Native);
        assert_eq!(end.native, Some("SessionEnd"));

        // A harness with no store says so on every event, with the
        // external-poll fallback.
        for row in capabilities("dsh").expect("dsh caps") {
            assert_eq!(row.support, Support::Unsupported);
            assert_eq!(
                row.fallback.as_deref(),
                Some("no hook store — poll the runtime externally")
            );
        }

        // opencode carries idle natively through its plugin map.
        let opencode = capabilities("opencode").expect("opencode caps");
        let idle = opencode.iter().find(|c| c.event == "idle").expect("idle");
        assert_eq!(idle.support, Support::Adapted);
        assert_eq!(idle.native, Some("session.idle"));
    }

    #[test]
    fn plan_lowers_supported_bindings_and_reports_the_rest() {
        let bindings = vec![
            binding(
                "receipt",
                HookEvent::SessionEnd,
                Reaction::Command {
                    command: "echo done".to_owned(),
                },
            ),
            binding(
                "idle-nudge",
                HookEvent::Idle,
                Reaction::Prompt {
                    text: "session went idle".to_owned(),
                },
            ),
        ];
        let plan = plan("ops", "claude", &bindings, "$HOME/.local/state/ahe").expect("plan builds");

        // The supported binding produced a store fragment plus a spec file;
        // the idle binding reports unsupported with the stop fallback.
        let report = |name: &str| {
            plan.report
                .iter()
                .find(|e| e.item == format!("lifecycle.{name}"))
                .expect("report entry")
        };
        assert_eq!(report("receipt").support, Support::Native);
        assert_eq!(report("idle-nudge").support, Support::Unsupported);
        assert!(report("idle-nudge")
            .note
            .as_deref()
            .unwrap()
            .contains("degrade onto stop"));

        let fragment = plan
            .artifacts
            .iter()
            .find(|a| a.path == Path::new(".claude/settings.json"))
            .expect("settings fragment");
        assert!(fragment.content.contains("SessionEnd"));
        assert!(fragment.content.contains("ahe fire"));

        let spec = plan
            .artifacts
            .iter()
            .find(|a| a.path == Path::new(".ahe/lifecycle/ops-claude-receipt.json"))
            .expect("spec artifact");
        assert!(matches!(spec.mode, WriteMode::Create));
        assert!(!plan
            .artifacts
            .iter()
            .any(|a| a.path == Path::new(".ahe/lifecycle/ops-claude-idle-nudge.json")));

        // The spec round-trips into what `ahe fire` reads.
        let parsed = Spec::from_json(&spec.content).expect("spec parses");
        assert_eq!(parsed.schema, SPEC_SCHEMA);
        assert_eq!(parsed.harness, "claude");
        assert_eq!(parsed.binding.event, HookEvent::SessionEnd);
    }

    #[test]
    fn once_per_session_token_guards_reentry() {
        let dir = std::env::temp_dir().join(format!("ahe-lifecycle-{}", std::process::id()));
        let marker = dir.join("marker");
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard: Guard::OncePerSession,
                ..binding(
                    "receipt",
                    HookEvent::SessionEnd,
                    Reaction::Command {
                        command: format!("echo fired >> {}", marker.display()),
                    },
                )
            },
        };
        let payload = json!({"session_id": "s1"});
        let first = fire(&spec, &payload, "s1", None);
        let second = fire(&spec, &payload, "s1", None);
        let other = fire(&spec, &payload, "s2", None);

        assert!(first.fired);
        assert_eq!(second.skipped, Some(Skip::Guarded));
        assert!(!second.fired);
        assert!(other.fired);
        let body = std::fs::read_to_string(&marker).expect("marker file");
        assert_eq!(body.lines().count(), 2, "one fire per session");

        // The persisted state records seen/fired for incremental conditions.
        let state = State::load(&dir, "s1");
        assert_eq!(state.counters.get("lifecycle.ops.receipt.seen"), Some(&2));
        assert_eq!(state.counters.get("lifecycle.ops.receipt.fired"), Some(&1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reentry_bound_and_per_key_fences_count_independently() {
        let dir = std::env::temp_dir().join(format!("ahe-lifecycle-cnt-{}", std::process::id()));
        let marker = dir.join("marker");
        let command = Reaction::Command {
            command: format!("echo x >> {}", marker.display()),
        };
        let spec_for = |guard: Guard, name: &str| Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard,
                ..binding(name, HookEvent::Stop, command.clone())
            },
        };
        let payload = json!({"session_id": "s1", "prompt_id": "p1"});

        // AtMost{2}: three deliveries, two fires.
        let spec = spec_for(Guard::AtMost { n: 2 }, "capped");
        for _ in 0..3 {
            fire(&spec, &payload, "s1", None);
        }
        // OncePer{prompt_id}: same turn guards, a new turn fires again.
        let spec = spec_for(
            Guard::OncePer {
                key: Expr::Payload {
                    path: "prompt_id".to_owned(),
                },
            },
            "per-turn",
        );
        let p2 = json!({"session_id": "s1", "prompt_id": "p2"});
        assert!(fire(&spec, &payload, "s1", None).fired);
        assert_eq!(
            fire(&spec, &payload, "s1", None).skipped,
            Some(Skip::Guarded)
        );
        assert!(fire(&spec, &p2, "s1", None).fired);

        let body = std::fs::read_to_string(&marker).expect("marker");
        assert_eq!(body.lines().count(), 4, "2 capped + 2 per-turn fires");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incremental_conditions_gate_on_session_state() {
        let dir = std::env::temp_dir().join(format!("ahe-lifecycle-cond-{}", std::process::id()));
        let marker = dir.join("marker");
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                // Fire only on the second-and-later delivery of the event —
                // the `seen` counter the shim maintains is the increment.
                condition: Some(Expr::Ge {
                    a: Box::new(Expr::Counter {
                        name: "lifecycle.ops.warm.seen".to_owned(),
                    }),
                    b: Box::new(Expr::Lit { v: json!(2) }),
                }),
                ..binding(
                    "warm",
                    HookEvent::Stop,
                    Reaction::Command {
                        command: format!("echo x >> {}", marker.display()),
                    },
                )
            },
        };
        let payload = json!({"session_id": "s1"});
        let first = fire(&spec, &payload, "s1", None);
        let second = fire(&spec, &payload, "s1", None);
        assert_eq!(first.skipped, Some(Skip::ConditionFalse));
        assert!(second.fired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prompt_reaction_lowers_through_the_emit_matrix() {
        let dir = std::env::temp_dir().join(format!("ahe-lifecycle-prompt-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: binding(
                "nudge",
                HookEvent::Stop,
                Reaction::Prompt {
                    text: "remember to checkpoint".to_owned(),
                },
            ),
        };
        let outcome = fire(&spec, &json!({"session_id": "s1"}), "s1", None);
        assert!(outcome.fired);
        let hso = outcome
            .contract
            .get("hookSpecificOutput")
            .expect("generic inject contract");
        assert_eq!(
            hso.get("additionalContext").and_then(Value::as_str),
            Some("remember to checkpoint")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extension_surfaces_reject_non_notify_intents_honestly() {
        // A prompt binding on opencode: the generated plugin can only
        // observe, so the binding reports unsupported rather than writing
        // an observer that could never inject.
        let bindings = vec![binding(
            "nudge",
            HookEvent::SessionStart,
            Reaction::Prompt {
                text: "hi".to_owned(),
            },
        )];
        let plan = plan("ops", "opencode", &bindings, "/tmp/state").expect("plan");
        assert!(plan.artifacts.is_empty());
        assert_eq!(plan.report[0].support, Support::Unsupported);
    }

    #[test]
    fn validation_catches_bad_sets_in_one_pass() {
        let issues = validate(
            "../bad",
            &[Binding {
                name: "".to_owned(),
                ..binding(
                    "x",
                    HookEvent::Stop,
                    Reaction::Command {
                        command: " ".to_owned(),
                    },
                )
            }],
        );
        assert!(issues.iter().any(|i| i.contains("set name")));
        assert!(issues.iter().any(|i| i.contains("binding name")));
        assert!(issues.iter().any(|i| i.contains("empty command")));
    }

    #[test]
    fn bundle_carries_specs_through_the_ledger() {
        let bindings = vec![binding(
            "receipt",
            HookEvent::SessionEnd,
            Reaction::Command {
                command: "echo done".to_owned(),
            },
        )];
        let bundle = bundle("ops", "claude", &bindings, "$HOME/.local/state/ahe");
        assert!(bundle.validate().is_empty());
        let plan = bundle.plan().expect("bundle plan");
        assert!(plan
            .artifacts
            .iter()
            .any(|a| a.path == Path::new(".ahe/lifecycle/ops-claude-receipt.json")));
    }

    #[test]
    fn new_event_declarations_reach_their_surfaces() {
        // The lifecycle extension is real coverage, not vocabulary: each
        // declared event resolves to a native store key.
        assert_eq!(
            native_key(&harnesses::CLAUDE.surface, HookEvent::PostToolUseFailure),
            Some("PostToolUseFailure")
        );
        assert_eq!(
            native_key(&harnesses::CLAUDE.surface, HookEvent::PreCompaction),
            Some("PreCompact")
        );
        assert_eq!(
            native_key(&harnesses::CURSOR.surface, HookEvent::PreMcpExec),
            Some("beforeMCPExecution")
        );
        assert_eq!(
            native_key(
                &harnesses::ANTIGRAVITY.surface,
                HookEvent::PostAgentResponse
            ),
            Some("PostInvocation")
        );
        assert_eq!(
            native_key(&harnesses::OPENCODE.surface, HookEvent::Idle),
            Some("session.idle")
        );
    }
}
