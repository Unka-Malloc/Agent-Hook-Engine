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
use std::time::Duration;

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
            Reaction::Rpc { endpoint, .. } if !is_https(endpoint) => {
                issues.push(format!(
                    "binding {:?} rpc endpoint {endpoint:?} is not an https URL",
                    binding.name
                ));
            }
            Reaction::Http { url, .. } if url.trim().is_empty() => {
                issues.push(format!("binding {:?} has an empty url", binding.name));
            }
            Reaction::Http { url, .. } if !is_https(url) => {
                issues.push(format!(
                    "binding {:?} http url {url:?} is not an https URL",
                    binding.name
                ));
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

/// The one transport a remote reaction may use — HTTPS only. Declaration
/// validation and the curl pin enforce the same boundary, so a binding
/// fails closed rather than silently downgrading to plaintext.
fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        && url.len() > "https://".len()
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
/// claimed spec path before any write. The same validated pass `plan`
/// runs gates this entry point — a malformed set or binding name can
/// never reach a generated store command or a spec file's name.
pub fn bundle(
    set: &str,
    harness: &str,
    bindings: &[Binding],
    state_dir: &str,
) -> Result<install::Bundle, Vec<String>> {
    let issues = validate(set, bindings);
    if !issues.is_empty() {
        return Err(issues);
    }
    let lowered = lower(set, harness, bindings, state_dir)?;
    Ok(install::Bundle {
        name: set.to_owned(),
        targets: vec![harness.to_owned()],
        hooks: lowered.decls,
        artifacts: lowered.artifacts,
    })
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

/// The outcome of one atomic `create_new` token claim.
enum Claim {
    /// This delivery took the slot; the path is the release handle a
    /// never-dispatched reaction uses to hand the claim back.
    Claimed(PathBuf),
    /// The slot already stands for this key — the event is guarded.
    Held,
    /// The slot is held by a *different* key — the caller chains onto the
    /// next indexed slot instead of letting two dimensions share a quota.
    Foreign,
}

/// Atomically claim one token file — `create_new` makes the check-and-set
/// a single filesystem operation, so concurrent host invocations cannot
/// both pass. `proof` is the claimant's full identity recorded inside the
/// file: when a slot already exists, matching proof means the same key
/// holds it (`Held`), anything else means a different key got there first
/// (`Foreign`). Slots without proof are positional — any existing file
/// holds them.
fn claim_token(dir: &Path, name: &str, proof: Option<&str>) -> std::io::Result<Claim> {
    // The token directory is an engine-owned namespace: private and
    // verified — both `lifecycle-tokens` and the session directory —
    // so token custody never crosses a symlinked or foreign-owned
    // directory.
    if let Some(parent) = dir.parent() {
        eval::private_dir(parent)?;
    }
    eval::private_dir(dir)?;
    let path = dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            if let Some(proof) = proof {
                let _ = file.write_all(proof.as_bytes());
            }
            Ok(Claim::Claimed(path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let claim = match proof {
                Some(proof) => match std::fs::read_to_string(&path) {
                    // A confirmed token appends a `confirmed` line after the
                    // proof — ownership is the first line either way.
                    Ok(held) if held.lines().next() == Some(proof) => Claim::Held,
                    Ok(_) => Claim::Foreign,
                    // An unreadable token cannot prove it is ours — stay
                    // conservative and treat the dimension as claimed.
                    Err(_) => Claim::Held,
                },
                None => Claim::Held,
            };
            Ok(claim)
        }
        Err(e) => Err(e),
    }
}

/// Whether the held token's dispatch was confirmed: a confirmed token
/// carries a `confirmed` trailer line the fire transaction appends after
/// a successful dispatch, so a later guarded delivery can distinguish a
/// settled claim from an uncertain or in-flight one.
fn token_confirmed(dir: &Path, name: &str) -> bool {
    std::fs::read_to_string(dir.join(name))
        .map(|t| t.lines().any(|l| l == "confirmed"))
        .unwrap_or(false)
}

/// What the guard decided for this delivery.
enum GuardClaim {
    /// No quota — a `Every` guard.
    Unbounded,
    /// A slot was claimed; the path releases it if nothing is dispatched.
    Claimed(PathBuf),
    /// Already claimed or exhausted — the reaction must not run.
    /// `settled` means every held claim was confirmed; an unsettled hold
    /// (an uncertain dispatch, or a delivery still in flight) leaves an
    /// enforcement binding's outcome unresolved — it must deny, not
    /// abstain on the strength of a token it cannot read a decision from.
    Guarded { settled: bool },
}

/// The slot digest for a guard key too long to carry in a filename —
/// FNV-1a over 128 bits, shared with the session-name encoder in
/// [`eval`]. The token still records the complete typed key, so the
/// digest only ever narrows the lookup; a collision chains onto an
/// indexed sibling instead of merging two caller-chosen dimensions.
use eval::fnv1a_128;

/// Claim the guard for this delivery. `Guarded` means the delivery is
/// fenced — the token already stands for this key or the bound is spent.
fn claim_guard(
    spec: &Spec,
    payload: &Value,
    state: &State,
    dir: &Path,
    cx: &Patterns<'_>,
    diagnostics: &mut Vec<String>,
) -> Result<GuardClaim, std::io::Error> {
    let base = token_base(spec);
    match &spec.binding.guard {
        Guard::Every => Ok(GuardClaim::Unbounded),
        Guard::OncePerSession => {
            let name = format!("{base}.once");
            match claim_token(dir, &name, None)? {
                Claim::Claimed(path) => Ok(GuardClaim::Claimed(path)),
                _ => Ok(GuardClaim::Guarded {
                    settled: token_confirmed(dir, &name),
                }),
            }
        }
        Guard::OncePer { key } => {
            let mut violations = Vec::new();
            let key = eval::eval(key, payload, state, cx, &mut violations);
            diagnostics.extend(violations);
            // The identity is the key's complete typed JSON — `"1"` and
            // `1` differ, so two distinct idempotency dimensions can
            // never share a quota. Short keys ride the filename
            // injectively; a longer key takes a digest slot that records
            // the full key and chains on a foreign occupant.
            let typed = key.to_string();
            let encoded = eval::encode_component(&typed);
            if encoded.len() <= 200 {
                let name = format!("{base}-{encoded}.once");
                return match claim_token(dir, &name, None)? {
                    Claim::Claimed(path) => Ok(GuardClaim::Claimed(path)),
                    _ => Ok(GuardClaim::Guarded {
                        settled: token_confirmed(dir, &name),
                    }),
                };
            }
            for chain in 0..64u32 {
                let suffix = if chain == 0 {
                    String::new()
                } else {
                    format!("-{chain}")
                };
                let name = format!(
                    "{base}-k{}-{:032x}{suffix}.once",
                    typed.len(),
                    fnv1a_128(typed.as_bytes())
                );
                match claim_token(dir, &name, Some(&typed))? {
                    Claim::Claimed(path) => return Ok(GuardClaim::Claimed(path)),
                    Claim::Held => {
                        return Ok(GuardClaim::Guarded {
                            settled: token_confirmed(dir, &name),
                        })
                    }
                    Claim::Foreign => continue,
                }
            }
            Ok(GuardClaim::Guarded { settled: false })
        }
        Guard::AtMost { n } => {
            // One atomic create per claim under the caller's lock:
            // `.next` carries the persistent high-water hint so a
            // delivery probes only the first free slot. There is no
            // permanent exhaustion marker — the quota is spent only by
            // claims still held, so a slot a never-dispatched delivery
            // released is reclaimable on the next pass instead of
            // sealing the guard forever on an external failure.
            let hint = std::fs::read_to_string(dir.join(format!("{base}.next")))
                .ok()
                .and_then(|t| t.trim().parse::<u64>().ok())
                .unwrap_or(1)
                .max(1);
            let mut settled = true;
            for slot in (hint..=*n).chain(1..hint.min(n.saturating_add(1))) {
                let name = format!("{base}.{slot}");
                match claim_token(dir, &name, None)? {
                    Claim::Claimed(path) => {
                        // Advisory only — a stale hint costs a probe,
                        // never a lost or double claim.
                        let _ = std::fs::write(
                            dir.join(format!("{base}.next")),
                            (slot + 1).to_string(),
                        );
                        return Ok(GuardClaim::Claimed(path));
                    }
                    Claim::Held if !token_confirmed(dir, &name) => settled = false,
                    _ => {}
                }
            }
            Ok(GuardClaim::Guarded { settled })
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

/// How far a reaction got — the guard spends its claim only on a delivery
/// the engine can stand behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dispatch {
    /// The reaction completed: the child exited cleanly and produced a
    /// usable contract, the emission lowered, or the endpoint answered.
    Confirmed,
    /// Nothing was sent — the child never spawned, the emission was
    /// refused, or the request never reached the transport. The claimed
    /// token is released so a later delivery can fire instead.
    NotDispatched,
    /// Reachability or the result is unknowable — the request may have
    /// landed. The claim stays held (a second fire could repeat the side
    /// effect) but `fired`/`last` are not incremented on a maybe.
    Uncertain,
}

/// Run `command` through the platform shell with `payload` on stdin,
/// returning whatever the command printed — it may itself emit a hook
/// contract. stdin is fed on a helper thread while the main thread drains
/// stdout: a child that answers before consuming its input can never
/// deadlock the exchange on a full pipe, and once the child exits a bound
/// drain keeps a pipe-holding descendant from parking the shim. A spawn,
/// I/O or exit failure classifies the dispatch. `budget` is the binding's
/// declared host deadline: declared, the child and its tree are
/// reclaimable past it; undeclared, the run waits for the contract the
/// way the host would — only an external failure ends the wait.
fn run_command(
    command: &str,
    payload: &Value,
    budget: Option<Duration>,
    diagnostics: &mut Vec<String>,
) -> (Value, Dispatch) {
    #[cfg(unix)]
    let (shell, flag) = ("sh", "-c");
    #[cfg(windows)]
    let (shell, flag) = ("cmd", "/C");
    let mut invocation = Command::new(shell);
    invocation
        .arg(flag)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Own process group: an exited shell can no longer leave a
        // pipe-holding descendant behind when the drain is cut.
        invocation.process_group(0);
    }
    let mut child = match invocation.spawn() {
        Ok(child) => child,
        Err(e) => {
            diagnostics.push(format!("reaction command failed to spawn: {e}"));
            return (json!({}), Dispatch::NotDispatched);
        }
    };
    let writer = child.stdin.take().map(|mut stdin| {
        let body = payload.to_string();
        eval::Helper::spawn(move || stdin.write_all(body.as_bytes()))
    });
    let mut out = child.stdout.take().expect("piped stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = eval::Helper::spawn(move || {
        let mut buffer = Vec::new();
        let read = out.read_to_end(&mut buffer).map(|_| buffer);
        let _ = tx.send(read);
        Ok(())
    });
    let t0 = std::time::Instant::now();
    let status = match budget {
        // No declared budget: wait for the child the way the host would —
        // the caller's own cancellation (closing our pipes, killing this
        // shim) still ends the wait; nothing local imposes a cutoff.
        None => child.wait(),
        Some(budget) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if t0.elapsed() < budget => std::thread::sleep(Duration::from_millis(5)),
                Ok(None) => break Err(std::io::Error::other("declared budget expired")),
                Err(e) => break Err(e),
            }
        },
    };
    let status = match status {
        Ok(status) if status.success() => status,
        Ok(status) => {
            diagnostics.push(format!("reaction command exited {status}"));
            finish_command(&mut child, rx, reader, writer, diagnostics);
            return (json!({}), Dispatch::Uncertain);
        }
        Err(e) => {
            diagnostics.push(format!("reaction command did not complete: {e}"));
            finish_command(&mut child, rx, reader, writer, diagnostics);
            return (json!({}), Dispatch::Uncertain);
        }
    };
    let _ = status;
    // Once the child is gone its own output is complete — a descendant
    // still holding the pipe must not park the shim, so the post-exit
    // drain is bounded and the dead tree is taken down on a stall.
    let (stdout, reader_done) = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(read) => (Some(read), true),
        Err(_) => {
            eval::kill_tree(&mut child);
            diagnostics
                .push("reaction command left stdout open after exit; drain abandoned".to_owned());
            let drained = rx.recv_timeout(Duration::from_secs(1)).ok();
            let done = drained.is_some();
            (drained, done)
        }
    };
    // Helpers join only when the pipe state already proved they finished;
    // a helper still parked on a descendant-held pipe is detached, never
    // joined — a blocked helper outlives the invocation but must never
    // stall it.
    if reader_done {
        reader.join();
    } else {
        let _ = reader.join_bounded(Duration::from_secs(1));
    }
    if let Some(writer) = writer {
        match writer.join_bounded(Duration::from_secs(5)) {
            Some(Err(e)) => diagnostics.push(format!("reaction command stdin failed: {e}")),
            None => diagnostics.push("reaction command stdin writer did not finish".to_owned()),
            _ => {}
        }
    }
    let stdout = match stdout {
        Some(Ok(bytes)) => bytes,
        Some(Err(e)) => {
            diagnostics.push(format!("reaction command stdout read failed: {e}"));
            return (json!({}), Dispatch::Uncertain);
        }
        None => {
            diagnostics.push("reaction command stdout was abandoned".to_owned());
            return (json!({}), Dispatch::Uncertain);
        }
    };
    let text = String::from_utf8_lossy(&stdout);
    if text.trim().is_empty() {
        return (json!({}), Dispatch::Confirmed);
    }
    match serde_json::from_str::<Value>(text.trim()) {
        Ok(contract) => (contract, Dispatch::Confirmed),
        Err(_) => {
            diagnostics.push("reaction command stdout is not a JSON contract".to_owned());
            (json!({}), Dispatch::Uncertain)
        }
    }
}

/// Reclaim the exchange on an early return: the child is dead, its wait
/// failed, or its declared budget ran out — take the tree down, give the
/// pipe a bounded moment to reach EOF, then detach any helper still
/// parked on a descendant-held pipe instead of joining forever.
fn finish_command(
    child: &mut std::process::Child,
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    reader: eval::Helper,
    writer: Option<eval::Helper>,
    diagnostics: &mut Vec<String>,
) {
    eval::kill_tree(child);
    let _ = child.wait();
    let done = rx.recv_timeout(Duration::from_secs(1)).is_ok();
    if done {
        reader.join();
    } else {
        let _ = reader.join_bounded(Duration::from_secs(1));
    }
    if let Some(writer) = writer {
        match writer.join_bounded(Duration::from_secs(5)) {
            Some(Err(e)) => diagnostics.push(format!("reaction command stdin failed: {e}")),
            None => diagnostics.push("reaction command stdin writer did not finish".to_owned()),
            _ => {}
        }
    }
}

/// `curl` performs the remote reactions — POSTing the JSON-RPC envelope or
/// the HTTP body. `curl` ships with the host OSes the engine targets; a
/// missing binary is a diagnostic, not a crash.
///
/// The transport is pinned: `-q` ignores the ambient curlrc, `--globoff`
/// keeps one logical dispatch on one URL — curl's `{a,b}`/`[n-m]` globbing
/// would turn a single argument into several sends — `--proto` and
/// `--proto-redir` refuse anything but HTTPS (a redirect cannot downgrade
/// or change scheme), `--data-raw @-` reads the body literally from the
/// private stdin pipe so neither the request body nor a credential-bearing
/// argument ever appears in the child process's argument list, and the
/// destination passes after `--` so an endpoint value is always one
/// literal URL, never parsed as an option. Diagnostics carry status codes
/// and exit codes only — never the URL (which could hold userinfo) and
/// never reflected response content. Peer verification stays on the
/// platform trust store.
#[cfg(windows)]
const DEV_NULL: &str = "NUL";
#[cfg(not(windows))]
const DEV_NULL: &str = "/dev/null";

fn curl_args(
    url: &str,
    method: &str,
    has_body: bool,
    discard_body: bool,
) -> Result<Vec<String>, String> {
    if !is_https(url) {
        return Err("reaction destination is not an https URL — refusing transport".to_owned());
    }
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "reaction method {method:?} is not an HTTP method token"
        ));
    }
    let mut args = vec![
        "-q".to_owned(),
        "-sS".to_owned(),
        "--globoff".to_owned(),
        "--proto".to_owned(),
        "=https".to_owned(),
        "--proto-redir".to_owned(),
        "=https".to_owned(),
        "-X".to_owned(),
        method.to_owned(),
    ];
    if discard_body {
        // The reply body is irrelevant to a plain HTTP reaction — the
        // null device receives it, so a large response never allocates
        // or pipes back through the host; `-w` still reports the status.
        args.push("-o".to_owned());
        args.push(DEV_NULL.to_owned());
    }
    if has_body {
        args.push("-H".to_owned());
        args.push("content-type: application/json".to_owned());
        args.push("--data-raw".to_owned());
        args.push("@-".to_owned());
    }
    args.push("-w".to_owned());
    args.push("\n%{http_code}".to_owned());
    args.push("--".to_owned());
    args.push(url.to_owned());
    Ok(args)
}

/// One curl invocation; on exit 0 returns `(body, http_status)`. The
/// request body (when any) crosses on the private stdin pipe. `budget`
/// is the binding's declared host deadline — declared, the child and its
/// tree are reclaimed past it (the request may already have left, so an
/// expiry is `Uncertain`, not `NotDispatched`); undeclared, the transfer
/// runs to completion. Failures classify the dispatch: resolve/connect/
/// TLS-setup errors mean nothing was sent, anything after the request
/// could have left means the side effect is unknowable.
fn run_curl(
    args: &[String],
    body: Option<String>,
    budget: Option<Duration>,
    diagnostics: &mut Vec<String>,
) -> Result<(String, u16), Dispatch> {
    let mut invocation = Command::new("curl");
    invocation
        .args(args)
        .stdin(if body.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Own process group: a cut drain or an expired budget takes the
        // whole tree, not just the curl binary.
        invocation.process_group(0);
    }
    let mut child = match invocation.spawn() {
        Ok(child) => child,
        Err(e) => {
            diagnostics.push(format!("reaction curl failed to run: {e}"));
            return Err(Dispatch::NotDispatched);
        }
    };
    let writer = child
        .stdin
        .take()
        .zip(body)
        .map(|(mut stdin, body)| eval::Helper::spawn(move || stdin.write_all(body.as_bytes())));
    let mut out = child.stdout.take().expect("piped stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = eval::Helper::spawn(move || {
        let mut buffer = Vec::new();
        let read = out.read_to_end(&mut buffer).map(|_| buffer);
        let _ = tx.send(read);
        Ok(())
    });
    let t0 = std::time::Instant::now();
    let status = match budget {
        None => child.wait(),
        Some(budget) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if t0.elapsed() < budget => std::thread::sleep(Duration::from_millis(5)),
                Ok(None) => break Err(std::io::Error::other("declared budget expired")),
                Err(e) => break Err(e),
            }
        },
    };
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            diagnostics.push(format!("reaction curl did not complete: {e}"));
            finish_command(&mut child, rx, reader, writer, diagnostics);
            // A wait failure or a budget expiry is not proof nothing was
            // sent — the side effect stays unknowable.
            return Err(Dispatch::Uncertain);
        }
    };
    // Same post-exit bound as the command transport — a pipe still held
    // open past the child's exit is cut, never awaited forever.
    let (stdout, reader_done) = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(read) => (Some(read), true),
        Err(_) => {
            eval::kill_tree(&mut child);
            diagnostics
                .push("reaction curl left stdout open after exit; drain abandoned".to_owned());
            let drained = rx.recv_timeout(Duration::from_secs(1)).ok();
            let done = drained.is_some();
            (drained, done)
        }
    };
    if reader_done {
        reader.join();
    } else {
        let _ = reader.join_bounded(Duration::from_secs(1));
    }
    if let Some(writer) = writer {
        if let Some(Err(e)) = writer.join_bounded(Duration::from_secs(5)) {
            diagnostics.push(format!("reaction curl stdin write failed: {e}"));
        }
    }
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        diagnostics.push(format!("reaction curl exited {code}"));
        return Err(match code {
            // Setup and pre-transfer failures — the request never left.
            1..=7 | 35 | 51 | 58..=60 | 77 | 83 | 90 | 96 | 97 => Dispatch::NotDispatched,
            _ => Dispatch::Uncertain,
        });
    }
    let text = match stdout {
        Some(Ok(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Some(Err(e)) => {
            diagnostics.push(format!("reaction curl stdout read failed: {e}"));
            return Err(Dispatch::Uncertain);
        }
        None => {
            diagnostics.push("reaction curl stdout was abandoned".to_owned());
            return Err(Dispatch::Uncertain);
        }
    };
    match text.rsplit_once('\n') {
        Some((body, status)) => Ok((body.to_owned(), status.trim().parse::<u16>().unwrap_or(0))),
        None => Ok((text, 0)),
    }
}

/// POST a JSON-RPC 2.0 call. `params` is omitted rather than `null` when
/// the caller did not declare any. The request id is the claimed guard
/// token's name — a stable identity a retried claim re-presents, so the
/// endpoint can deduplicate an uncertain redelivery. Only a 2xx reply
/// that echoes our id and carries `result` is a confirmed dispatch; an
/// `error` reply means the call was processed and rejected.
fn rpc_reaction(
    endpoint: &str,
    method: &str,
    params: Option<&Value>,
    idempotency: &str,
    budget: Option<Duration>,
    diagnostics: &mut Vec<String>,
) -> (Value, Dispatch) {
    let mut envelope = json!({
        "jsonrpc": "2.0",
        "id": idempotency,
        "method": method,
    });
    if let Some(params) = params {
        envelope["params"] = params.clone();
    }
    let args = match curl_args(endpoint, "POST", true, false) {
        Ok(args) => args,
        Err(e) => {
            diagnostics.push(e);
            return (json!({}), Dispatch::NotDispatched);
        }
    };
    let (body, status) = match run_curl(&args, Some(envelope.to_string()), budget, diagnostics) {
        Ok(received) => received,
        Err(dispatch) => return (json!({}), dispatch),
    };
    if !(200..300).contains(&status) {
        diagnostics.push(format!("reaction rpc returned HTTP {status}"));
        return (json!({}), Dispatch::Uncertain);
    }
    match serde_json::from_str::<Value>(body.trim()) {
        Ok(reply) if reply.get("id") == Some(&Value::from(idempotency)) => {
            if let Some(error) = reply.get("error") {
                // Reflected error content stays out of host logs — the
                // numeric code is the only field a diagnostic may carry.
                let code = error.get("code").and_then(Value::as_i64);
                diagnostics.push(format!("reaction rpc was rejected (code {code:?})"));
                (json!({}), Dispatch::Uncertain)
            } else if reply.get("result").is_some() {
                (json!({}), Dispatch::Confirmed)
            } else {
                diagnostics.push("reaction rpc reply carries neither result nor error".to_owned());
                (json!({}), Dispatch::Uncertain)
            }
        }
        _ => {
            diagnostics.push("reaction rpc reply does not answer our request id".to_owned());
            (json!({}), Dispatch::Uncertain)
        }
    }
}

/// One HTTP request; a 2xx status confirms the dispatch, anything else —
/// including an unreachable or unverifiable answer — leaves the side
/// effect unknowable.
fn http_reaction(
    url: &str,
    method: Option<&str>,
    body: Option<&Value>,
    budget: Option<Duration>,
    diagnostics: &mut Vec<String>,
) -> (Value, Dispatch) {
    let args = match curl_args(url, method.unwrap_or("POST"), body.is_some(), true) {
        Ok(args) => args,
        Err(e) => {
            diagnostics.push(e);
            return (json!({}), Dispatch::NotDispatched);
        }
    };
    match run_curl(&args, body.map(Value::to_string), budget, diagnostics) {
        Err(dispatch) => (json!({}), dispatch),
        Ok((_, status)) if (200..300).contains(&status) => (json!({}), Dispatch::Confirmed),
        Ok((_, status)) => {
            diagnostics.push(format!("reaction http returned HTTP {status}"));
            (json!({}), Dispatch::Uncertain)
        }
    }
}

fn perform_reaction(
    spec: &Spec,
    payload: &Value,
    idempotency: &str,
    diagnostics: &mut Vec<String>,
) -> (Value, Dispatch) {
    match &spec.binding.reaction {
        Reaction::Command { command } => run_command(
            command,
            payload,
            spec.binding.timeout.map(Duration::from_secs),
            diagnostics,
        ),
        Reaction::Prompt { text } => {
            let mut rsp = crate::eval::Response::default();
            rsp.contexts.push(text.clone());
            match crate::emit::emit(&spec.harness, spec.binding.event.into(), &rsp) {
                Ok(contract) => (contract, Dispatch::Confirmed),
                Err(refused) => {
                    for r in refused {
                        diagnostics.push(format!("prompt reaction refused: {r}"));
                    }
                    (json!({}), Dispatch::NotDispatched)
                }
            }
        }
        Reaction::Rpc {
            endpoint,
            method,
            params,
        } => rpc_reaction(
            endpoint,
            method,
            params.as_ref(),
            idempotency,
            spec.binding.timeout.map(Duration::from_secs),
            diagnostics,
        ),
        Reaction::Http { url, method, body } => http_reaction(
            url,
            method.as_deref(),
            body.as_ref(),
            spec.binding.timeout.map(Duration::from_secs),
            diagnostics,
        ),
    }
}

/// What a produced contract may carry, bounded by the binding's declared
/// intent. An enforcement binding gets the full contract; a rewrite keeps
/// the patch channel; an observation strips every decision, suspension
/// and rewrite slot so a Notify/Inject binding can never deliver a
/// permission verdict or an input rewrite the host never asked it for.
fn bound_contract(intent: HookIntent, contract: &mut Value) {
    if intent == HookIntent::Enforce {
        return;
    }
    let Some(map) = contract.as_object_mut() else {
        return;
    };
    // Decision and suspension vocabulary — observation may not speak it.
    for key in [
        "decision",
        "continue",
        "terminationBehavior",
        "resume",
        "validator",
        "forwards",
        "systemMessage",
    ] {
        map.remove(key);
    }
    if intent != HookIntent::Rewrite {
        for key in ["overwrite", "updatedInput"] {
            map.remove(key);
        }
    }
    if let Some(hso) = map
        .get_mut("hookSpecificOutput")
        .and_then(Value::as_object_mut)
    {
        for key in [
            "permissionDecision",
            "permissionDecisionReason",
            "resume",
            "validator",
            "forwards",
        ] {
            hso.remove(key);
        }
        if intent != HookIntent::Rewrite {
            hso.remove("updatedInput");
        }
    }
}

/// Whether a produced contract actually establishes a decision for the
/// host — the enforcement vocabulary every surface the engine lowers
/// speaks: a top-level `decision` or `continue`, antigravity's
/// `terminationBehavior`, or the claude dialect's
/// `hookSpecificOutput.permissionDecision`. A helper that exited
/// successfully but answered `{}`, a bare context block, or a decision
/// member with a non-scalar value cannot establish one — an applicable
/// enforcement binding then owes the host a denial, not an abstention.
fn establishes_decision(contract: &Value) -> bool {
    let Some(map) = contract.as_object() else {
        return false;
    };
    for key in ["decision", "terminationBehavior"] {
        if map.get(key).is_some_and(Value::is_string) {
            return true;
        }
    }
    if map.get("continue").is_some_and(Value::is_boolean) {
        return true;
    }
    map.get("hookSpecificOutput")
        .and_then(Value::as_object)
        .is_some_and(|hso| hso.get("permissionDecision").is_some_and(Value::is_string))
}

/// The harness-native denial for an enforcement binding that could not
/// produce a valid decision — an applicable Enforce hook can no longer
/// abstain by default. Where the surface cannot spell a denial the
/// contract stays `{}` and the diagnostics say why.
fn deny_contract(spec: &Spec, diagnostics: &mut Vec<String>) -> Value {
    let rsp = crate::eval::Response {
        decision: crate::eval::Decision::Block,
        reasons: vec![format!(
            "enforcement binding {:?} could not produce a decision",
            spec.binding.name
        )],
        ..Default::default()
    };
    match crate::emit::emit(&spec.harness, spec.binding.event.into(), &rsp) {
        Ok(contract) => contract,
        Err(refused) => {
            for r in refused {
                diagnostics.push(format!("enforcement denial could not emit: {r}"));
            }
            json!({})
        }
    }
}

/// One `ahe fire` invocation, end to end. Two short state transactions
/// bracket the work — the first registers the delivery and snapshots the
/// session state the condition and guard-key expressions read, the second
/// commits `fired`/`last` after a confirmed dispatch — so concurrent
/// `run`/`fire` writers that loaded the same snapshot no longer lose each
/// other's counters. In between, the incremental condition gates, the
/// guard token is claimed atomically, and the reaction runs. A reaction
/// that never dispatched releases its claim; one whose reach is
/// unknowable keeps it (a second fire could repeat the side effect).
/// The outcome is fail-open — a guarded or failed delivery never breaks
/// the host's hook chain.
///
/// `state_dir` overrides the directory recorded in the spec; either way a
/// leading `~`/`$HOME` expands against the firing user's home.
pub fn fire(spec: &Spec, payload: &Value, session: &str, state_dir: Option<&str>) -> FireOutcome {
    let state_dir = expand_home(state_dir.unwrap_or(&spec.state_dir));
    let state_dir = state_dir.as_path();
    let mut diagnostics = Vec::new();

    // Transaction 1 — under the session lock: the seen counter commits
    // immediately, so a crash after this point still counts the delivery.
    // A lock that cannot be held writes nothing — an unserialized commit
    // could erase a concurrent writer's counters.
    let state = {
        let lock = eval::lock_state(state_dir, session);
        let mut state = State::load(state_dir, session);
        *state.counters.entry(spec.seen_key()).or_insert(0) += 1;
        match lock {
            Some(_) => {
                if let Err(e) = state.save(state_dir, session) {
                    diagnostics.push(format!("state save failed: {e}"));
                }
            }
            None => {
                diagnostics.push("state lock unavailable — seen counter was not committed".into())
            }
        }
        state
    };
    sweep_state_dir(state_dir, session);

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

    let skip = |skipped: Skip, diagnostics: Vec<String>| FireOutcome {
        fired: false,
        skipped: Some(skipped),
        contract: json!({}),
        diagnostics,
    };

    if !eval_condition(spec, payload, &state, &patterns, &mut diagnostics) {
        return skip(Skip::ConditionFalse, diagnostics);
    }

    let dir = token_dir(state_dir, session);
    // Claims, releases and the sweeper's reclamation share one boundary —
    // the session lock — so a quota scan and a concurrent release (or a
    // housekeeping pass) can never disagree about which slots stand.
    let guard_lock = match &spec.binding.guard {
        Guard::Every => None,
        _ => eval::lock_state(state_dir, session),
    };
    let claim = match claim_guard(spec, payload, &state, &dir, &patterns, &mut diagnostics) {
        Ok(claim) => claim,
        Err(e) => {
            diagnostics.push(format!("guard token could not be claimed: {e}"));
            drop(guard_lock);
            // An enforcement binding whose guard cannot even be read has
            // an unresolved outcome — fail closed rather than abstain.
            if intent_of(&spec.binding) == HookIntent::Enforce {
                return FireOutcome {
                    fired: false,
                    skipped: Some(Skip::Unclaimable),
                    contract: deny_contract(spec, &mut diagnostics),
                    diagnostics,
                };
            }
            return skip(Skip::Unclaimable, diagnostics);
        }
    };
    let claimed = match claim {
        GuardClaim::Guarded { settled } => {
            drop(guard_lock);
            // A held token is not a decision. Only a settled guard —
            // every held claim confirmed — is a valid abstention for an
            // enforcement binding; an uncertain or in-flight hold leaves
            // the outcome unresolved and the host must see a denial.
            if intent_of(&spec.binding) == HookIntent::Enforce && !settled {
                diagnostics
                    .push("enforcement guard holds an unconfirmed claim — denying".to_owned());
                return FireOutcome {
                    fired: false,
                    skipped: Some(Skip::Guarded),
                    contract: deny_contract(spec, &mut diagnostics),
                    diagnostics,
                };
            }
            return skip(Skip::Guarded, diagnostics);
        }
        GuardClaim::Unbounded => None,
        GuardClaim::Claimed(path) => Some(path),
    };
    drop(guard_lock);

    // A stable idempotency handle: the claimed token names this delivery,
    // so an endpoint can deduplicate a retried dispatch.
    let idempotency = claimed
        .as_ref()
        .and_then(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| format!("{}-{}", token_base(spec), epoch_secs()));

    let (mut contract, dispatch) = perform_reaction(spec, payload, &idempotency, &mut diagnostics);
    match (intent_of(&spec.binding), dispatch) {
        // An enforcement binding that could not produce a valid decision
        // delivers the host's denial — abstaining would let the action
        // proceed unguarded. A confirmed dispatch still has to establish
        // a decision: an empty or decisionless contract abstains too.
        (HookIntent::Enforce, Dispatch::Confirmed) if establishes_decision(&contract) => {}
        (HookIntent::Enforce, _) => contract = deny_contract(spec, &mut diagnostics),
        // An observation or rewrite binding speaks only its own channel,
        // whatever the helper printed.
        (intent, _) => bound_contract(intent, &mut contract),
    }

    match dispatch {
        Dispatch::NotDispatched => {
            // Nothing was sent — hand the claim back so a later delivery
            // can fire. The token is ours alone, so removing it is safe;
            // the release runs under the session lock the quota scan
            // holds, so no concurrent claim can miss the freed slot.
            if let Some(path) = &claimed {
                let _release_lock = eval::lock_state(state_dir, session);
                if let Err(e) = std::fs::remove_file(path) {
                    diagnostics.push(format!("guard token release failed: {e}"));
                }
            }
            diagnostics.push("reaction was never dispatched — the claim is released".into());
            FireOutcome {
                fired: false,
                skipped: None,
                contract,
                diagnostics,
            }
        }
        Dispatch::Confirmed => {
            // Transaction 2 — under the session lock again: mark the held
            // token confirmed (a later guarded delivery reads a settled
            // claim, not an uncertain one) and commit `fired`/`last` over
            // whatever the file holds now. A lock that cannot be held
            // skips the commit rather than writing unserialized — but the
            // confirmation is still appended: a confirmed dispatch left
            // unmarked reads as an eternally uncertain claim.
            let confirm = |diagnostics: &mut Vec<String>| {
                if let Some(path) = &claimed {
                    if let Err(e) = std::fs::OpenOptions::new()
                        .append(true)
                        .open(path)
                        .and_then(|mut f| f.write_all(b"\nconfirmed"))
                    {
                        diagnostics.push(format!("guard token confirmation failed: {e}"));
                    }
                }
            };
            match eval::lock_state(state_dir, session) {
                Some(_lock) => {
                    confirm(&mut diagnostics);
                    let mut fresh = State::load(state_dir, session);
                    *fresh.counters.entry(spec.fired_key()).or_insert(0) += 1;
                    fresh
                        .checkpoints
                        .insert(spec.last_key(), Value::from(epoch_secs()));
                    if let Err(e) = fresh.save(state_dir, session) {
                        diagnostics.push(format!("state save failed: {e}"));
                    }
                }
                None => {
                    confirm(&mut diagnostics);
                    diagnostics
                        .push("state lock unavailable — fired commit was not written".into());
                }
            }
            FireOutcome {
                fired: true,
                skipped: None,
                contract,
                diagnostics,
            }
        }
        Dispatch::Uncertain => {
            diagnostics.push("reaction dispatch was not confirmed — the claim stays held".into());
            FireOutcome {
                fired: false,
                skipped: None,
                contract,
                diagnostics,
            }
        }
    }
}

/// Default retention for session state: a session quiet for a month is
/// stale. `AHE_SESSION_TTL_SECS` overrides; `0` disables reclamation.
const DEFAULT_SESSION_TTL_SECS: u64 = 30 * 24 * 3600;
/// Housekeeping runs at most once an hour per state directory.
const SWEEP_INTERVAL_SECS: u64 = 3600;

fn file_age_secs(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| epoch_secs().saturating_sub(d.as_secs()))
}

/// Reclaim session state that outlived its horizon: engine-owned session
/// files under `.ahe-state/` and lifecycle-token directories whose newest
/// write predates the TTL are removed, so a long-lived host does not
/// carry one file per dead session forever. Only recognized engine
/// records are touched — canonical session names inside the engine's own
/// namespaces, never a symlink, never an unrelated JSON file in the state
/// directory. Every candidate is reclaimed only inside that session's own
/// lock — the same boundary saves, commits, claims and releases hold —
/// with its activity evidence re-read inside the lock: a session that
/// cannot be proven idle (a live lock holder, a fresh file, an unreadable
/// entry) is left for the next round. The invoking session's own file and
/// tokens are never touched. Sweep failures stay silent: housekeeping
/// must never break a delivery.
fn sweep_state_dir(dir: &Path, session: &str) {
    let ttl = std::env::var("AHE_SESSION_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SESSION_TTL_SECS);
    if ttl == 0 {
        return;
    }
    let stale = |path: &Path| file_age_secs(path).is_some_and(|age| age > ttl);
    let canonical = |name: &str| name.starts_with("s-") || name.starts_with("%k");

    // One pass per interval, claimed by the marker's mtime — even a failed
    // sweep does not retry every event.
    let marker = dir.join(".ahe-sweep");
    if std::fs::metadata(&marker)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .is_some_and(|d| d.as_secs() > epoch_secs().saturating_sub(SWEEP_INTERVAL_SECS))
    {
        return;
    }
    let _ = std::fs::write(&marker, epoch_secs().to_string());

    let current_state = State::path_in(dir, session);
    let current_tokens = eval::encode_component(session);

    // Session state files past the horizon — only canonical records in
    // the engine's `.ahe-state` namespace, never through a symlink.
    let statedir = dir.join(".ahe-state");
    if let Ok(entries) = std::fs::read_dir(&statedir) {
        for entry in entries.flatten() {
            let path = entry.path();
            // DirEntry::metadata does not follow symlinks.
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(enc) = name.strip_suffix(".json") else {
                continue;
            };
            if !canonical(enc) || path == current_state {
                continue;
            }
            // Reclaim only inside this session's lock — a live holder
            // keeps its state; evidence is re-read inside the lock.
            let Some(_lock) = eval::lock_named(dir, enc) else {
                continue;
            };
            if stale(&path) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    // Token directories: reclaim only under the session's lock, when
    // every token inside is stale and the session's own state file is
    // stale or already gone — a live session keeps its claimed guards
    // and its idempotency.
    let tokens = dir.join("lifecycle-tokens");
    if let Ok(sessions) = std::fs::read_dir(&tokens) {
        for session_dir in sessions.flatten() {
            let path = session_dir.path();
            let Ok(meta) = session_dir.metadata() else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let Some(enc) = path.file_name().and_then(|n| n.to_str().map(str::to_owned)) else {
                continue;
            };
            if !canonical(&enc) || enc == current_tokens {
                continue;
            }
            let Some(_lock) = eval::lock_named(dir, &enc) else {
                continue;
            };
            let state_file = dir.join(".ahe-state").join(format!("{enc}.json"));
            if state_file.exists() && file_age_secs(&state_file).is_none_or(|age| age <= ttl) {
                continue;
            }
            let all_stale = std::fs::read_dir(&path)
                .map(|entries| entries.flatten().all(|e| stale(&e.path())))
                .unwrap_or(false);
            if all_stale {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
    // Staged temps a crashed save abandoned.
    let tmp = dir.join(".ahe-tmp");
    if let Ok(entries) = std::fs::read_dir(&tmp) {
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() && file_age_secs(&entry.path()).is_some_and(|age| age > ttl) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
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
        let bundle = bundle("ops", "claude", &bindings, "$HOME/.local/state/ahe")
            .expect("validated bindings lower into a bundle");
        assert!(bundle.validate().is_empty());
        let plan = bundle.plan().expect("bundle plan");
        assert!(plan
            .artifacts
            .iter()
            .any(|a| a.path == Path::new(".ahe/lifecycle/ops-claude-receipt.json")));
    }

    #[test]
    fn once_per_guard_uses_the_full_typed_key() {
        // `"1"` and `1` are two caller-chosen idempotency dimensions: the
        // typed key keeps them apart so neither shares the other's quota.
        let dir = std::env::temp_dir().join(format!("ahe-typed-key-{}", std::process::id()));
        let marker = dir.join("marker");
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard: Guard::OncePer {
                    key: Expr::Payload {
                        path: "k".to_owned(),
                    },
                },
                ..binding(
                    "once",
                    HookEvent::Stop,
                    Reaction::Command {
                        command: format!("echo x >> {}", marker.display()),
                    },
                )
            },
        };
        let string_key = json!({"k": "1"});
        let number_key = json!({"k": 1});
        assert!(fire(&spec, &string_key, "s1", None).fired);
        assert_eq!(
            fire(&spec, &string_key, "s1", None).skipped,
            Some(Skip::Guarded)
        );
        assert!(
            fire(&spec, &number_key, "s1", None).fired,
            "a differently-typed key is a different dimension"
        );
        let body = std::fs::read_to_string(&marker).expect("marker");
        assert_eq!(body.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn at_most_counts_only_still_held_claims() {
        let dir = std::env::temp_dir().join(format!("ahe-atmost-{}", std::process::id()));
        let marker = dir.join("marker");
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard: Guard::AtMost { n: 1 },
                ..binding(
                    "capped",
                    HookEvent::Stop,
                    Reaction::Command {
                        command: format!("echo x >> {}", marker.display()),
                    },
                )
            },
        };
        let payload = json!({});
        assert!(fire(&spec, &payload, "s1", None).fired);
        assert_eq!(
            fire(&spec, &payload, "s1", None).skipped,
            Some(Skip::Guarded)
        );
        // The confirmed claim holds its slot — and only that: no
        // permanent exhaustion marker seals the quota, so a released
        // slot is reclaimable instead of the guard wedging forever.
        let tokens = token_dir(&dir, "s1");
        assert!(tokens.join("ops-capped.1").exists());
        assert!(!tokens.join("ops-capped.exhausted").exists());
        assert_eq!(
            fire(&spec, &payload, "s1", None).skipped,
            Some(Skip::Guarded)
        );
        // A claim released without dispatch frees the slot: the next
        // delivery takes it instead of inheriting a stale exhaustion.
        std::fs::remove_file(tokens.join("ops-capped.1")).unwrap();
        assert!(fire(&spec, &payload, "s1", None).fired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_undispatched_reaction_releases_its_claim() {
        // A reaction that never left — here a non-https destination the
        // transport refuses — hands the claimed token back: the next
        // delivery fires again instead of being guarded forever.
        let dir = std::env::temp_dir().join(format!("ahe-release-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard: Guard::OncePerSession,
                ..binding(
                    "call",
                    HookEvent::Stop,
                    Reaction::Rpc {
                        endpoint: "http://insecure/rpc".to_owned(),
                        method: "ping".to_owned(),
                        params: None,
                    },
                )
            },
        };
        let payload = json!({});
        let first = fire(&spec, &payload, "s1", None);
        assert!(!first.fired);
        assert_eq!(first.skipped, None, "attempted, not guarded");
        assert!(first.diagnostics.iter().any(|d| d.contains("https")));
        let second = fire(&spec, &payload, "s1", None);
        assert_eq!(
            second.skipped, None,
            "a released claim lets the next delivery fire again"
        );
        // The claimed slot was released — no token remains held.
        let tokens = token_dir(&dir, "s1");
        assert!(!tokens.join("ops-call.once").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_enforcement_binding_denies_when_its_helper_cannot_decide() {
        // An Enforce binding whose helper fails must not abstain — the
        // contract carries the host's own denial.
        let dir = std::env::temp_dir().join(format!("ahe-enforce-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                intent: Some(HookIntent::Enforce),
                ..binding(
                    "gate",
                    HookEvent::PreToolUse,
                    Reaction::Command {
                        command: "exit 1".to_owned(),
                    },
                )
            },
        };
        let outcome = fire(&spec, &json!({}), "s1", None);
        assert_eq!(outcome.contract["decision"], "block");
        assert!(!outcome.fired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_enforcement_binding_denies_an_abstaining_contract() {
        // The helper ran cleanly and answered `{}` — a valid dispatch that
        // still establishes no decision. An applicable enforcement hook
        // must not abstain: the contract is the host's own denial.
        let dir = std::env::temp_dir().join(format!("ahe-enforce-abst-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                intent: Some(HookIntent::Enforce),
                ..binding(
                    "gate",
                    HookEvent::PreToolUse,
                    Reaction::Command {
                        command: "printf '%s' '{}'".to_owned(),
                    },
                )
            },
        };
        let outcome = fire(&spec, &json!({}), "s1", None);
        assert_eq!(outcome.contract["decision"], "block");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn observation_never_delivers_a_permission_decision() {
        // A Notify binding that prints a decision contract anyway: the
        // produced contract is bounded by the declared intent — decision
        // and permission slots are stripped, context channels keep.
        let dir = std::env::temp_dir().join(format!("ahe-bound-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: binding(
                "watch",
                HookEvent::Stop,
                Reaction::Command {
                    command: "printf '%s' '{\"decision\":\"block\",\"continue\":false,\"hookSpecificOutput\":{\"permissionDecision\":\"deny\",\"additionalContext\":\"note\"}}'"
                        .to_owned(),
                },
            ),
        };
        let outcome = fire(&spec, &json!({}), "s1", None);
        assert!(outcome.contract.get("decision").is_none());
        assert!(outcome.contract.get("continue").is_none());
        let hso = outcome.contract["hookSpecificOutput"]
            .as_object()
            .expect("hso");
        assert!(hso.get("permissionDecision").is_none());
        assert_eq!(
            hso.get("additionalContext").and_then(Value::as_str),
            Some("note")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn declaration_validation_flags_a_non_https_destination() {
        let issues = validate(
            "ops",
            &[binding(
                "call",
                HookEvent::Stop,
                Reaction::Http {
                    url: "http://insecure/hook".to_owned(),
                    method: None,
                    body: None,
                },
            )],
        );
        assert!(
            issues.iter().any(|i| i.contains("not an https URL")),
            "{issues:?}"
        );
    }

    #[test]
    fn sweep_reclaims_stale_sessions_and_preserves_live_idempotency() {
        let dir = std::env::temp_dir().join(format!("ahe-sweep-{}", std::process::id()));
        let spec = Spec {
            schema: SPEC_SCHEMA.to_owned(),
            set: "ops".to_owned(),
            harness: "claude".to_owned(),
            state_dir: dir.to_string_lossy().into_owned(),
            binding: Binding {
                guard: Guard::OncePerSession,
                ..binding(
                    "receipt",
                    HookEvent::Stop,
                    Reaction::Command {
                        command: "true".to_owned(),
                    },
                )
            },
        };
        // Seed a stale session: its state file and token dir both aged
        // past the TTL, while this delivery's own session stays live.
        // State lives in the engine's `.ahe-state` namespace — a stray
        // root-level JSON is not an engine record and must never be
        // reclaimed, so the seed goes where the sweeper looks.
        let old = std::time::SystemTime::now() - Duration::from_secs(48 * 3600);
        let stale_state = dir
            .join(".ahe-state")
            .join(format!("{}.json", eval::encode_component("old")));
        std::fs::create_dir_all(stale_state.parent().unwrap()).unwrap();
        std::fs::write(&stale_state, "{}").unwrap();
        let stale_tokens = token_dir(&dir, "old");
        std::fs::create_dir_all(&stale_tokens).unwrap();
        let stale_token = stale_tokens.join("ops-receipt.once");
        std::fs::write(&stale_token, "").unwrap();
        for path in [&stale_state, &stale_token] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }

        std::env::set_var("AHE_SESSION_TTL_SECS", "3600");
        let first = fire(&spec, &json!({}), "live", None);
        let second = fire(&spec, &json!({}), "live", None);
        std::env::remove_var("AHE_SESSION_TTL_SECS");

        assert!(first.fired);
        assert_eq!(
            second.skipped,
            Some(Skip::Guarded),
            "a live session keeps its claimed guard"
        );
        assert!(!stale_state.exists(), "stale state file reclaimed");
        assert!(!stale_tokens.exists(), "stale token dir reclaimed");
        assert!(token_dir(&dir, "live").exists());
        let _ = std::fs::remove_dir_all(&dir);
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
