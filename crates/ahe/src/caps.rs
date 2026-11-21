//! Per-harness capability tables — the factual record of who can express
//! what. Entries marked `Supported` are either wired in a real host config or
//! documented in the host's official spec; `Unknown` means unprobed — never
//! assumed deficient.

use crate::{ActionKind, HookEvent, Support};
use Support::{Partial, Supported as S, Unknown as U, Unsupported as X};

pub struct HarnessCaps {
    /// The wire-contract family emit lowers onto: `generic`
    /// (`hookSpecificOutput`+`decision`), `cursor` (flat `continue`), or
    /// `antigravity` (per-event contracts — PreToolUse
    /// `decision`/`reason`/`overwrite`, PostToolUse `{}` only,
    /// PreInvocation/PostInvocation `injectSteps[].ephemeralMessage` +
    /// `terminationBehavior`, Stop `decision`). The only authority for the
    /// mapping — emit reads it instead of holding a second dispatch table.
    pub family: &'static str,
    pub events: &'static [(HookEvent, Support)],
    pub actions: &'static [(ActionKind, Support)],
    /// Events whose native contract reads a returned allow/deny verdict
    /// through their own decision object — outside the family's generic
    /// `decision` slot, so the harness-wide action table cannot express
    /// them. `Supported` records a documented verdict channel;
    /// `Unsupported` records an event that exists but is observation-only
    /// — a verdict emitted for it would claim a ruling the host never
    /// applies. An absent event means unprobed: refuse, never guess.
    pub verdict_events: &'static [(HookEvent, Support)],
    /// Events whose contract reads injected context through an
    /// event-specific channel — `Supported` records a documented channel
    /// (claude's `hookSpecificOutput.additionalContext`), `Unsupported`
    /// records an event whose contract drops or ignores context output
    /// (SessionEnd discards all JSON fields). An absent event defers to
    /// [`HarnessCaps::context_support`]'s family default.
    pub context_events: &'static [(HookEvent, Support)],
    /// Wire-name overrides where a host's event spelling diverges from the
    /// family's default (e.g. Devin's `PostCompaction` vs Claude's
    /// `PostCompact`).
    pub event_names: &'static [(HookEvent, &'static str)],
    /// Payload fields beyond the common envelope this harness is known to
    /// send (e.g. Devin's per-turn `prompt_id`, Claude's `transcript_path`).
    pub payload_fields: &'static [&'static str],
    /// The fine-grained interception declaration — which scope dimensions a
    /// caller-mounted rule engine can evaluate on this harness. A harness
    /// that cannot gate tool calls at all declares `tool: Unsupported`
    /// explicitly rather than leaving the caller to discover it.
    pub scope: ScopeCaps,
}

/// Which predicate dimensions a scope-check engine can evaluate on this
/// harness. `tool` asks whether a tool-gating event fires with an
/// identifiable `tool_name`; `args` asks whether the payload carries tool
/// arguments deep enough for path/argument predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeCaps {
    pub tool: Support,
    pub args: Support,
}

impl HarnessCaps {
    /// The host-facing event key: a recorded override wins over the generic
    /// family's Pascal spelling. emit lowers through this single authority so
    /// the wire key and the freshness sheet can never disagree silently.
    pub fn event_name(&self, ev: HookEvent) -> &'static str {
        self.event_names
            .iter()
            .find(|(e, _)| *e == ev)
            .map(|(_, name)| *name)
            .unwrap_or_else(|| ev.pascal_name())
    }

    /// The event-specific verdict channel's support — `Supported` when a
    /// documented decision object exists for this event,
    /// `Unsupported` when the event is observation-only, `Unknown` when
    /// no entry was probed and the generic `decision` slot applies.
    pub fn verdict_support(&self, ev: HookEvent) -> Support {
        self.verdict_events
            .iter()
            .find(|(e, _)| *e == ev)
            .map(|(_, s)| *s)
            .unwrap_or(Support::Unknown)
    }

    /// Whether this event's contract reads injected context — the
    /// event-specific table wins when it records the event; otherwise
    /// the harness's family decides: `generic` hosts carry context only
    /// where the table says so, envelope-level families (devin folds
    /// context into `additional_context`, cursor into `systemMessage`)
    /// apply it regardless, and `antigravity` applies it on the
    /// injectSteps contracts only.
    pub fn context_support(&self, ev: HookEvent) -> Support {
        if let Some((_, s)) = self.context_events.iter().find(|(e, _)| *e == ev) {
            return *s;
        }
        match self.family {
            // Antigravity delivers context on the contracts that carry
            // it: injectSteps on SessionStart/UserPromptSubmit/
            // PostAgentResponse. PreToolUse's `reason` is the decision's
            // reason — a context-only response has no documented slot,
            // and its remaining events accept nothing but a decision
            // (or nothing at all).
            "antigravity" => {
                if matches!(
                    ev,
                    HookEvent::SessionStart
                        | HookEvent::UserPromptSubmit
                        | HookEvent::PostAgentResponse
                ) {
                    Support::Supported
                } else {
                    Support::Unsupported
                }
            }
            // The generic dialect has no envelope-level context channel —
            // `hookSpecificOutput.additionalContext` is an event-specific
            // contract, so only an explicit table entry may claim it.
            _ => Support::Unsupported,
        }
    }
}

/// Every harness name [`capabilities`] answers for. Freshness checks use this
/// registry to notice a new harness whose events are not yet reviewed
/// upstream; a name here without a match arm would be a bug.
pub const HARNESSES: &[&str] = &[
    "devin",
    "claude",
    "codex",
    "cursor",
    "kimi",
    "opencode",
    "antigravity",
    "dsh",
    "copilot",
    "commandcode",
];

// Copilot: documented flat-bundle events — the eleven natives the
// `.copilot/hooks` adapter writes (GitHub Copilot hooks reference,
// reviewed 2026-11-18). The response contract is unprobed.
const COPILOT_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::SessionEnd, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::Stop, S),
    (HookEvent::SubagentStart, S),
    (HookEvent::SubagentStop, S),
    (HookEvent::PermissionRequest, S),
    (HookEvent::Notification, S),
    (HookEvent::PreCompaction, S),
];

/// The documented PermissionRequest verdict channel —
/// `hookSpecificOutput.decision.behavior` {allow, deny} — on the hosts
/// whose hook spec spells it out (claude's settings contract, codex's
/// schema). A harness absent from this table lowers PermissionRequest
/// through its generic `decision` slot.
const PERMISSION_REQUEST_VERDICT: &[(HookEvent, Support)] = &[(HookEvent::PermissionRequest, S)];

/// Claude's documented `hookSpecificOutput.additionalContext` events
/// (hooks reference: SessionStart, UserPromptSubmit, PostToolUse,
/// PostToolUseFailure, Stop, SubagentStart, SubagentStop). Events absent
/// here — SessionEnd discards every output field, PreCompact keeps only
/// `decision` — carry no context channel.
const CLAUDE_CONTEXT: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PostToolUseFailure, S),
    (HookEvent::Stop, S),
    (HookEvent::SubagentStart, S),
    (HookEvent::SubagentStop, S),
];

/// Cursor's documented `additional_context` output events — the field
/// sits in the per-event output contract of postToolUse,
/// postToolUseFailure and sessionStart only; beforeSubmitPrompt, stop
/// and friends have no context slot.
const CURSOR_CONTEXT: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PostToolUseFailure, S),
];

/// Codex's documented `hookSpecificOutput.additionalContext` events —
/// the prompt/session seams and the tool/subagent lifecycle points all
/// consume it (codex hooks reference).
const CODEX_CONTEXT: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::SubagentStart, S),
];

/// Copilot's documented `additionalContext` events — sessionStart,
/// subagentStart and postToolUse accept it at the top level of the
/// response; every other event's output contract is unprobed or absent.
const COPILOT_CONTEXT: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::SubagentStart, S),
    (HookEvent::PostToolUse, S),
];

// Devin: official lifecycle docs list eight events.
const DEVIN_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::SessionEnd, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PermissionRequest, S),
    (HookEvent::Stop, S),
    (HookEvent::PostCompaction, S),
];

const DEVIN_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, S),  // additionalContext
    (ActionKind::Block, S),          // decision:block + reason
    (ActionKind::Approve, S),        // decision:approve
    (ActionKind::Defer, U),          // no observed suspend contract
    (ActionKind::Forward, U),        // no observed escalation contract
    (ActionKind::RewriteInput, S),   // updatedInput merge
    (ActionKind::SystemMessage, S),  // systemMessage channel
    (ActionKind::Followup, Partial), // block+reason is the only channel
];

// Claude: probed — events wired in ~/.claude/settings.json; PreCompact and
// Notification are documented hook events that this config simply doesn't use.
const CLAUDE_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::SessionEnd, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PostToolUseFailure, S), // wired
    (HookEvent::PermissionRequest, S),
    (HookEvent::Stop, S),
    (HookEvent::StopFailure, S), // wired
    (HookEvent::SubagentStart, S),
    (HookEvent::SubagentStop, S),
    (HookEvent::PreCompaction, S),  // documented (PreCompact)
    (HookEvent::PostCompaction, S), // wired (PostCompact)
    (HookEvent::Notification, S),   // documented
    (HookEvent::TeammateIdle, S),   // wired
];

const CLAUDE_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, S),
    (ActionKind::Block, S),
    (ActionKind::Approve, S),
    (ActionKind::Defer, U), // no observed suspend contract
    // decision:ask is the documented third permission verdict — the native
    // escalation primitive forward lowers onto.
    (ActionKind::Forward, S),
    (ActionKind::RewriteInput, U),
    (ActionKind::SystemMessage, S), // documented systemMessage field
    (ActionKind::Followup, Partial),
];

// Codex: probed — eight events wired in ~/.codex/hooks.json. SessionStart
// matchers discriminate on `source` (startup|resume|clear|compact).
const CODEX_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PermissionRequest, S),
    (HookEvent::SubagentStart, S),
    (HookEvent::SubagentStop, S),
    (HookEvent::Stop, S),
];

const CODEX_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, S), // additionalContextLimit field exists
    (ActionKind::Block, S),         // decision:block contract
    (ActionKind::Approve, U),
    (ActionKind::Defer, U),
    (ActionKind::Forward, U),
    (ActionKind::RewriteInput, U),
    (ActionKind::SystemMessage, S),
    (ActionKind::Followup, Partial),
];

// Cursor: probed — nine events wired in ~/.cursor/hooks.json (flat array,
// camelCase names). Response contract: {"continue": true} /
// additional_context / followup_message.
const CURSOR_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),       // sessionStart
    (HookEvent::UserPromptSubmit, S),   // beforeSubmitPrompt
    (HookEvent::PreToolUse, S),         // preToolUse
    (HookEvent::PostToolUse, S),        // postToolUse
    (HookEvent::PostToolUseFailure, S), // postToolUseFailure
    (HookEvent::PreShellExec, S),       // beforeShellExecution
    (HookEvent::PreMcpExec, S),         // beforeMCPExecution
    (HookEvent::PostAgentResponse, S),  // afterAgentResponse
    (HookEvent::Stop, S),               // stop
];

const CURSOR_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, S), // additional_context
    (ActionKind::Followup, S),      // followup_message / agent_message
    (ActionKind::Block, S),         // continue:false halts the loop
    (ActionKind::Defer, U),
    (ActionKind::Forward, U),
    (ActionKind::RewriteInput, U),
    (ActionKind::SystemMessage, Partial), // no user channel — folds into contexts
];

// Kimi: probed — seven events wired in ~/.kimi-code/config.toml [[hooks]].
const KIMI_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::UserPromptSubmit, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::PostToolUseFailure, S),
    (HookEvent::PermissionRequest, S),
    (HookEvent::Stop, S),
    (HookEvent::StopFailure, S),
];

const KIMI_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, U),
    (ActionKind::Block, Partial), // same family as Codex/Claude per contract
    (ActionKind::Defer, U),
    (ActionKind::Forward, U),
    (ActionKind::SystemMessage, S),
    (ActionKind::Followup, Partial),
];

// opencode: probed — plugin surface; session.idle wired via a session
// plugin. Installation also writes observers on session.created /
// tool.execute.before / tool.execute.after; their runtime contract is
// unprobed, so they are `Unknown`, not `Unsupported` and not `Supported`.
const OPENCODE_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, U),
    (HookEvent::PreToolUse, U),
    (HookEvent::PostToolUse, U),
    (HookEvent::Idle, S),
];

const OPENCODE_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::Followup, S), // session.prompt API → followup_message field
    (ActionKind::InjectContext, S),
    (ActionKind::Defer, U),
    (ActionKind::Forward, U),
];

// Antigravity: probed — hooks.json at ~/.gemini/config/hooks.json wires all
// five events (PreToolUse/PostToolUse grouped under matcher, PreInvocation/
// PostInvocation/Stop flat). Official spec documents per-event stdin/stdout
// JSON contracts: PreToolUse→decision+reason+overwrite, PostToolUse→{} only,
// PreInvocation→injectSteps[].ephemeralMessage,
// PostInvocation→injectSteps[].ephemeralMessage+terminationBehavior,
// Stop→decision:continue. The installation bundle also carries SessionStart;
// its runtime contract is unprobed, hence Unknown.
const ANTIGRAVITY_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, U),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::UserPromptSubmit, S),  // PreInvocation
    (HookEvent::PostAgentResponse, S), // PostInvocation
    (HookEvent::Stop, S),
];

const ANTIGRAVITY_ACTIONS: &[(ActionKind, Support)] = &[
    (ActionKind::InjectContext, S), // injectSteps.ephemeralMessage
    (ActionKind::Block, S),         // PreToolUse decision:deny; Stop decision:continue
    // PreToolUse decision:allow — the ONLY event where an affirmative
    // approval reaches the wire. On Stop it folds into "stop" (approving the
    // pending transition; indistinguishable from abstention by contract),
    // elsewhere it refuses. Authors who need approval to be *visible* must
    // not rely on this event carrying it.
    (ActionKind::Approve, S),
    // The documented decision domain is closed ({allow, deny, continue,
    // stop}): suspend/escalate have no wire slot — Unsupported, not unprobed.
    (ActionKind::Defer, X),
    (ActionKind::Forward, X),
    (ActionKind::RewriteInput, S), // PreToolUse overwrite shallow merge
    (ActionKind::Followup, Partial),
];

// Command Code: probed — ~/.commandcode/settings.json carries a Claude-shape
// `hooks` object with four wired keys (SessionStart, PreToolUse, PostToolUse,
// Stop). Those four are Supported. Every other event is left out of this table
// and therefore reports Unknown: the host's acceptance of them has not been
// probed, and unprobed is not deficient. The installation descriptor accepts
// exactly the same four keys, so the two layers cannot tell different stories.
const COMMAND_CODE_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, S),
    (HookEvent::PreToolUse, S),
    (HookEvent::PostToolUse, S),
    (HookEvent::Stop, S),
];

// dsh: no hook configuration surface found on this machine — every event
// degrades to `poll`.
const NO_SURFACE_EVENTS: &[(HookEvent, Support)] = &[
    (HookEvent::SessionStart, X),
    (HookEvent::SessionEnd, X),
    (HookEvent::UserPromptSubmit, X),
    (HookEvent::PreToolUse, X),
    (HookEvent::PostToolUse, X),
    (HookEvent::PostToolUseFailure, X),
    (HookEvent::PermissionRequest, X),
    (HookEvent::Stop, X),
    (HookEvent::StopFailure, X),
    (HookEvent::SubagentStart, X),
    (HookEvent::SubagentStop, X),
    (HookEvent::PreCompaction, X),
    (HookEvent::PostCompaction, X),
    (HookEvent::Notification, X),
    (HookEvent::Idle, X),
    (HookEvent::TeammateIdle, X),
    (HookEvent::PreShellExec, X),
    (HookEvent::PreMcpExec, X),
    (HookEvent::PostAgentResponse, X),
];

pub fn capabilities(harness: &str) -> Option<HarnessCaps> {
    Some(match harness {
        "devin" => HarnessCaps {
            family: "generic",
            events: DEVIN_EVENTS,
            actions: DEVIN_ACTIONS,
            verdict_events: &[],
            // Devin's dialect is the claude-compatible generic contract —
            // `hookSpecificOutput.additionalContext` applies on the same
            // documented events.
            context_events: CLAUDE_CONTEXT,
            // Devin's wire name for post_compaction is PostCompaction, not
            // the family default PostCompact.
            event_names: &[(HookEvent::PostCompaction, "PostCompaction")],
            payload_fields: &["prompt_id"],
            scope: ScopeCaps { tool: S, args: S },
        },
        "claude" => HarnessCaps {
            family: "generic",
            events: CLAUDE_EVENTS,
            actions: CLAUDE_ACTIONS,
            verdict_events: PERMISSION_REQUEST_VERDICT,
            context_events: CLAUDE_CONTEXT,
            event_names: &[],
            payload_fields: &["transcript_path", "stop_hook_active"],
            scope: ScopeCaps { tool: S, args: S },
        },
        "codex" => HarnessCaps {
            family: "generic",
            events: CODEX_EVENTS,
            actions: CODEX_ACTIONS,
            verdict_events: PERMISSION_REQUEST_VERDICT,
            context_events: CODEX_CONTEXT,
            event_names: &[],
            payload_fields: &["source"],
            scope: ScopeCaps { tool: S, args: S },
        },
        "cursor" => HarnessCaps {
            family: "cursor",
            events: CURSOR_EVENTS,
            actions: CURSOR_ACTIONS,
            verdict_events: &[],
            context_events: CURSOR_CONTEXT,
            event_names: &[],
            payload_fields: &[],
            scope: ScopeCaps { tool: S, args: S },
        },
        "kimi" => HarnessCaps {
            family: "generic",
            events: KIMI_EVENTS,
            actions: KIMI_ACTIONS,
            // Kimi's PermissionRequest is observation-only — it documents
            // no decision object, so a verdict emitted for it claims a
            // ruling the host never applies.
            verdict_events: &[(HookEvent::PermissionRequest, X)],
            context_events: &[],
            event_names: &[],
            payload_fields: &[],
            scope: ScopeCaps { tool: S, args: S },
        },
        "opencode" => HarnessCaps {
            family: "generic",
            events: OPENCODE_EVENTS,
            actions: OPENCODE_ACTIONS,
            verdict_events: &[],
            context_events: &[],
            event_names: &[],
            // Plugin tool-event payloads are unprobed, so both scope
            // dimensions stay Unknown rather than guessed.
            payload_fields: &[],
            scope: ScopeCaps { tool: U, args: U },
        },
        "antigravity" => HarnessCaps {
            family: "antigravity",
            events: ANTIGRAVITY_EVENTS,
            actions: ANTIGRAVITY_ACTIONS,
            verdict_events: &[],
            // injectSteps rides the PreToolUse/PostAgentResponse
            // contracts only — the family default in context_support
            // records that boundary.
            context_events: &[],
            event_names: &[],
            payload_fields: &["invocationNum", "artifactDirectoryPath"],
            scope: ScopeCaps { tool: S, args: S },
        },
        "dsh" => HarnessCaps {
            family: "generic",
            events: NO_SURFACE_EVENTS,
            actions: &[],
            verdict_events: &[],
            context_events: &[],
            event_names: &[],
            payload_fields: &[],
            // No hook surface at all: the capability declaration says so
            // explicitly instead of implying deficiency by absence.
            scope: ScopeCaps { tool: X, args: X },
        },
        "copilot" => HarnessCaps {
            // The flat bundle's response reads `additionalContext` at
            // the top level — its own contract family, not the generic
            // hookSpecificOutput dialect.
            family: "copilot",
            events: COPILOT_EVENTS,
            // The flat bundle's response contract is unprobed — every
            // action kind refuses rather than guessing a verdict shape.
            actions: &[],
            verdict_events: &[],
            context_events: COPILOT_CONTEXT,
            event_names: &[],
            payload_fields: &[],
            scope: ScopeCaps { tool: U, args: U },
        },
        "commandcode" => HarnessCaps {
            family: "generic",
            events: COMMAND_CODE_EVENTS,
            actions: &[],
            verdict_events: &[],
            context_events: &[],
            event_names: &[],
            payload_fields: &[],
            // PreToolUse fires but the payload's tool_name/argument shape
            // has not been probed on this host.
            scope: ScopeCaps { tool: U, args: U },
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(h: &str, e: HookEvent) -> Support {
        capabilities(h)
            .and_then(|c| c.events.iter().find(|(ev, _)| *ev == e).map(|(_, s)| *s))
            .unwrap_or(U)
    }

    #[test]
    fn devin_carries_the_per_turn_prompt_id() {
        assert!(capabilities("devin")
            .expect("devin caps")
            .payload_fields
            .contains(&"prompt_id"));
        assert_eq!(event("devin", HookEvent::PostCompaction), S);
    }

    #[test]
    fn probed_surfaces_are_richer_than_the_old_guess() {
        // Probing replaced the "codex/kimi wire Stop only" guess: both turn
        // out to have real tool-event surfaces.
        for h in ["codex", "kimi"] {
            assert_eq!(event(h, HookEvent::PreToolUse), S, "{h} pre_tool_use");
            assert_eq!(event(h, HookEvent::PostToolUse), S, "{h} post_tool_use");
        }
        assert_eq!(event("cursor", HookEvent::PreShellExec), S);
        assert_eq!(event("claude", HookEvent::TeammateIdle), S);
    }

    #[test]
    fn unprobed_is_not_unsupported() {
        assert_eq!(event("cursor", HookEvent::SubagentStop), U);
        assert_eq!(event("dsh", HookEvent::Stop), X);
    }

    #[test]
    fn the_registry_matches_the_capability_dispatch() {
        // A harness in the registry without a match arm would let the
        // freshness audit skip it silently; keep the two in lockstep.
        let mut names = std::collections::BTreeSet::new();
        for name in HARNESSES {
            assert!(names.insert(*name), "duplicate harness {name}");
            assert!(capabilities(name).is_some(), "missing caps for {name}");
        }
    }

    #[test]
    fn commandcode_declares_its_probed_four_key_surface() {
        let caps = capabilities("commandcode").expect("commandcode caps");
        assert_eq!(caps.family, "generic");
        let mut supported = caps
            .events
            .iter()
            .filter(|(_, support)| matches!(support, Support::Supported | Support::Partial))
            .map(|(event, _)| *event)
            .collect::<Vec<_>>();
        supported.sort_by_key(|event| event.dsl_name());
        let mut expected = vec![
            HookEvent::SessionStart,
            HookEvent::PreToolUse,
            HookEvent::PostToolUse,
            HookEvent::Stop,
        ];
        expected.sort_by_key(|event| event.dsl_name());
        assert_eq!(supported, expected);
        // The events outside the probed four remain unprobed (Unknown), not
        // silently Unsupported.
        assert_eq!(event("commandcode", HookEvent::UserPromptSubmit), U);
        // dsh, unlike commandcode, still has no observed surface.
        assert_eq!(event("dsh", HookEvent::Stop), X);
    }

    #[test]
    fn scope_capability_is_declared_not_implied() {
        // The fine-grained-interception declaration is an explicit record
        // per harness — a host with no tool surface says so, not merely
        // fails to appear.
        for (harness, tool, args) in [
            ("devin", S, S),
            ("claude", S, S),
            ("codex", S, S),
            ("cursor", S, S),
            ("kimi", S, S),
            ("opencode", U, U),
            ("antigravity", S, S),
            ("dsh", X, X),
            ("commandcode", U, U),
        ] {
            let caps = capabilities(harness).expect(harness);
            assert_eq!(
                caps.scope,
                ScopeCaps { tool, args },
                "{harness} scope declaration"
            );
        }
    }

    #[test]
    fn verdict_family_support_is_per_harness_truth() {
        // Claude's documented `ask` is the one observed escalation channel;
        // every unprobed host stays Unknown, and antigravity's closed
        // decision domain records Unsupported rather than pretending.
        fn action(h: &str, k: ActionKind) -> Support {
            capabilities(h)
                .and_then(|c| c.actions.iter().find(|(a, _)| *a == k).map(|(_, s)| *s))
                .unwrap_or(U)
        }
        assert_eq!(action("claude", ActionKind::Forward), S);
        assert_eq!(action("claude", ActionKind::Defer), U);
        for h in ["devin", "codex", "cursor", "kimi", "opencode"] {
            assert_eq!(action(h, ActionKind::Forward), U, "{h} forward");
            assert_eq!(action(h, ActionKind::Defer), U, "{h} defer");
        }
        assert_eq!(action("antigravity", ActionKind::Defer), X);
        assert_eq!(action("antigravity", ActionKind::Forward), X);
    }

    #[test]
    fn recorded_overrides_win_over_the_generic_spelling() {
        // Devin and Claude both carry compaction events but spell them
        // differently — the override is the only authority emit may read.
        assert_eq!(
            capabilities("devin")
                .expect("devin")
                .event_name(HookEvent::PostCompaction),
            "PostCompaction"
        );
        assert_eq!(
            capabilities("claude")
                .expect("claude")
                .event_name(HookEvent::PostCompaction),
            "PostCompact"
        );
        assert_eq!(
            capabilities("codex")
                .expect("codex")
                .event_name(HookEvent::Stop),
            "Stop"
        );
    }
}
