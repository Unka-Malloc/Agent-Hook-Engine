//! ahe — Agent Hook Engine: agent lifecycle-hook engine.
//!
//! One hook program, written once in the DSL ([`model`]), is evaluated by the
//! engine and lowered onto each agent harness's native hook surface — the
//! per-harness reality lives in [`caps`].
//!
//! Core principle: extract universal primitives that cover every agent
//! harness. A harness-specific capability is not rejected — it is converted
//! into a primitive that other harnesses may record as unsupported. The
//! capability matrix that falls out of this is itself the scoreboard for how
//! well each harness exposes hooks.

pub mod caps;
pub mod check;
pub mod emit;
pub mod eval;
pub mod freshness;
pub mod install;
pub mod lifecycle;
pub mod model;
pub mod scope;
pub mod verdict;

use serde::{Deserialize, Serialize};

/// Lifecycle events the engine knows about — the union of what observed
/// harnesses fire. A harness declares the subset it supports and records the
/// rest as [`Support::Unsupported`] or [`Support::Unknown`], never silently
/// dropping them. Harness-unique events become vocabulary too (the universal-
/// primitive rule), e.g. [`HookEvent::Idle`] from opencode's `session.idle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    SessionStart,
    SessionEnd,
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    /// Tool call finished with a failure (Kimi/Claude `PostToolUseFailure`,
    /// Cursor `postToolUseFailure`). On harnesses without the dedicated event,
    /// programs express it as `on post_tool_use` + a payload-failure guard —
    /// that is the program-level idiom, not an engine lowering.
    PostToolUseFailure,
    PermissionRequest,
    /// Fires when the agent wants to finish a turn. On every observed harness
    /// this is once per turn, not once per session — consumers needing
    /// end-of-session state must checkpoint per turn (e.g. by `prompt_id`).
    Stop,
    /// Turn ended abnormally (Kimi/Claude `StopFailure`).
    StopFailure,
    SubagentStart,
    SubagentStop,
    /// Before context compaction (Claude's `PreCompact`).
    PreCompaction,
    /// After context compaction (Devin `PostCompaction`, Claude `PostCompact`).
    PostCompaction,
    /// Host-side notification event (Claude's `Notification`).
    Notification,
    /// Host reports the session went idle (opencode `session.idle`).
    Idle,
    /// A teammate/subagent went idle (Claude `TeammateIdle`).
    TeammateIdle,
    /// Cursor's pre-gate for shell commands (`beforeShellExecution`).
    PreShellExec,
    /// Cursor's pre-gate for MCP calls (`beforeMCPExecution`).
    PreMcpExec,
    /// Cursor fires after each agent response (`afterAgentResponse`).
    PostAgentResponse,
}

impl HookEvent {
    /// Every DSL lifecycle event, in declaration order. Freshness checks
    /// iterate this to prove each event has an upstream observation.
    pub const ALL: &'static [HookEvent] = &[
        HookEvent::SessionStart,
        HookEvent::SessionEnd,
        HookEvent::UserPromptSubmit,
        HookEvent::PreToolUse,
        HookEvent::PostToolUse,
        HookEvent::PostToolUseFailure,
        HookEvent::PermissionRequest,
        HookEvent::Stop,
        HookEvent::StopFailure,
        HookEvent::SubagentStart,
        HookEvent::SubagentStop,
        HookEvent::PreCompaction,
        HookEvent::PostCompaction,
        HookEvent::Notification,
        HookEvent::Idle,
        HookEvent::TeammateIdle,
        HookEvent::PreShellExec,
        HookEvent::PreMcpExec,
        HookEvent::PostAgentResponse,
    ];

    /// The DSL spelling — the same snake_case string serde uses for the
    /// `on` key. Kept explicit rather than allocating through serde on every
    /// program step; a test pins the two spellings together.
    pub fn dsl_name(self) -> &'static str {
        use HookEvent as E;
        match self {
            E::SessionStart => "session_start",
            E::SessionEnd => "session_end",
            E::UserPromptSubmit => "user_prompt_submit",
            E::PreToolUse => "pre_tool_use",
            E::PostToolUse => "post_tool_use",
            E::PostToolUseFailure => "post_tool_use_failure",
            E::PermissionRequest => "permission_request",
            E::Stop => "stop",
            E::StopFailure => "stop_failure",
            E::SubagentStart => "subagent_start",
            E::SubagentStop => "subagent_stop",
            E::PreCompaction => "pre_compaction",
            E::PostCompaction => "post_compaction",
            E::Notification => "notification",
            E::Idle => "idle",
            E::TeammateIdle => "teammate_idle",
            E::PreShellExec => "pre_shell_exec",
            E::PreMcpExec => "pre_mcp_exec",
            E::PostAgentResponse => "post_agent_response",
        }
    }

    /// The default host spelling on the generic (Claude-dialect) family.
    /// Harnesses whose wire key diverges record an override in
    /// [`caps::HarnessCaps::event_names`]; the freshness sheet is the
    /// cross-check that neither side drifts from upstream.
    pub fn pascal_name(self) -> &'static str {
        use HookEvent as E;
        match self {
            E::SessionStart => "SessionStart",
            E::SessionEnd => "SessionEnd",
            E::UserPromptSubmit => "UserPromptSubmit",
            E::PreToolUse => "PreToolUse",
            E::PostToolUse => "PostToolUse",
            E::PostToolUseFailure => "PostToolUseFailure",
            E::PermissionRequest => "PermissionRequest",
            E::Stop => "Stop",
            E::StopFailure => "StopFailure",
            E::SubagentStart => "SubagentStart",
            E::SubagentStop => "SubagentStop",
            E::PreCompaction => "PreCompact",
            E::PostCompaction => "PostCompact",
            E::Notification => "Notification",
            E::Idle => "Idle",
            E::TeammateIdle => "TeammateIdle",
            E::PreShellExec => "PreShellExec",
            E::PreMcpExec => "PreMcpExec",
            E::PostAgentResponse => "PostAgentResponse",
        }
    }
}

/// The kind of an action step — the capability-matrix key, since the
/// action payload differs per program but support is declared per kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    InjectContext,
    Block,
    Approve,
    /// Suspend-with-resume verdict (`defer` step / scope ruling).
    Defer,
    /// External-validator escalation verdict (`forward` step / scope ruling).
    Forward,
    RewriteInput,
    Spawn,
    Journal,
    Followup,
    /// Host-facing user message (`systemMessage` family).
    SystemMessage,
    // Engine-internal kinds (run/checkpoint/counter/list/when/once) have no
    // matrix cells: they execute inside the engine or the shim identically
    // on every harness, so a per-host capability would be dead data.
}

/// Whether a harness can express an event or action. `Unsupported` and
/// `Unknown` are different recorded facts — an unprobed harness is not a
/// deficient one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Supported,
    /// Expressible only through an indirection (e.g. a block-reason used as
    /// the instruction channel where no first-class inject exists).
    Partial,
    Unsupported,
    /// Not yet probed — never conflate with Unsupported.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_level_and_lifecycle_events_stay_distinct() {
        // Conflating them once produced first-turn-only distills — pin the
        // wire names, not just enum identity.
        assert_eq!(
            serde_json::from_str::<HookEvent>("\"stop\"").unwrap(),
            HookEvent::Stop
        );
        assert_eq!(
            serde_json::from_str::<HookEvent>("\"session_end\"").unwrap(),
            HookEvent::SessionEnd
        );
    }

    #[test]
    fn explicit_spellings_match_serde_and_stay_unique() {
        // `dsl_name` is the non-allocating twin of serde's snake_case rename;
        // a divergence would make checks and programs disagree about an event.
        let mut dsl = std::collections::BTreeSet::new();
        let mut pascal = std::collections::BTreeSet::new();
        for &event in HookEvent::ALL {
            let serde_name = serde_json::to_value(event).unwrap();
            assert_eq!(serde_name, event.dsl_name(), "{event:?}");
            assert!(dsl.insert(event.dsl_name()), "{event:?}");
            assert!(pascal.insert(event.pascal_name()), "{event:?}");
        }
        // The union vocabulary is exhaustive over the enum.
        assert_eq!(dsl.len(), HookEvent::ALL.len());
    }
}
