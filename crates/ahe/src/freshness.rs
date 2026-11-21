//! Upstream hook-key freshness self-check.
//!
//! [`sheets`] is the checked-in record of what each target harness currently
//! documents for its lifecycle hook surface: the native event key, the payload
//! fields that event carries, and the keys upstream has renamed or retired.
//! The engine's claims live elsewhere — [`crate::caps`] for runtime lowering,
//! [`crate::install::harnesses`] for the installation store — so this module
//! exists to compare the layers *before* a host rename turns into a silent
//! wire mismatch.
//!
//! Refreshing the sheet is the review step: when a host ships a hook change,
//! edit the row and its `reviewed` date in the same change. [`audit`] then
//! checks every layer against the sheet; a retired key reappearing as a live
//! declaration is a test failure, not a warning.
//!
//! The comparison is deliberately offline. Nothing here calls a host: the
//! sheet is the human-reviewed snapshot, and the tests prove the engine still
//! agrees with it.

use crate::caps::{self, HarnessCaps};
use crate::install::{self, harnesses, HookSurface};
use crate::{HookEvent, Support};
use std::collections::BTreeSet;
use std::fmt;

/// One event declaration as the upstream host currently documents it.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamEvent {
    /// The DSL event this native key carries.
    pub event: HookEvent,
    /// The current host-native event key (config key / plugin event name).
    pub native: &'static str,
    /// Payload keys the host documents for this event. The sheet's
    /// [`HarnessSheet::envelope`] fields must all appear here.
    pub fields: &'static [&'static str],
}

/// A key spelling the host used before. `from` must never be a live host
/// key again; `to` must be live in the sheet. Applies to event keys and
/// payload fields alike.
#[derive(Debug, Clone, Copy)]
pub struct RenamedKey {
    /// Event whose key surface the rename applies to; `None` = any event.
    pub event: Option<HookEvent>,
    /// Retired (or generic-dialect) spelling. Must not appear live.
    pub from: &'static str,
    /// Current upstream spelling. Must appear live.
    pub to: &'static str,
}

/// Which layer owns the host-native event key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOwner {
    /// The generic Claude-dialect contract: emit's
    /// `hookSpecificOutput.hookEventName` is the host key.
    Emit,
    /// The host key lives only in the installation store / plugin event
    /// vocabulary; emit's generic field is not that key.
    Installation,
}

/// One target harness's reviewed hook surface.
#[derive(Debug, Clone, Copy)]
pub struct HarnessSheet {
    /// Runtime harness name — the key [`crate::caps::capabilities`] answers.
    pub harness: &'static str,
    /// Where the current declaration was read (host doc / config path).
    pub source: &'static str,
    /// ISO date (`YYYY-MM-DD`) of the last comparison with upstream.
    pub reviewed: &'static str,
    /// Which layer `native` names — see [`KeyOwner`].
    pub key_owner: KeyOwner,
    /// Payload keys every event on this host carries.
    pub envelope: &'static [&'static str],
    pub events: &'static [UpstreamEvent],
    /// Host-specific fields beyond the common envelope. Must equal
    /// [`HarnessCaps::payload_fields`] — the matrix is the engine's claim,
    /// this list is the reviewed upstream fact.
    pub caps_fields: &'static [&'static str],
    pub renamed: &'static [RenamedKey],
}

macro_rules! ev {
    ($event:ident, $native:literal, [$($field:literal),* $(,)?]) => {
        UpstreamEvent {
            event: HookEvent::$event,
            native: $native,
            fields: &[$($field),*],
        }
    };
}

// Devin — Claude-dialect config store; eight lifecycle events. `prompt_id` is
// the per-turn identifier every payload carries.
const DEVIN_SHEET: HarnessSheet = HarnessSheet {
    harness: "devin",
    source: "Devin lifecycle hooks — ~/.config/devin/config.json `hooks`",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Emit,
    envelope: &["session_id", "cwd", "hook_event_name", "prompt_id"],
    events: &[
        ev!(
            SessionStart,
            "SessionStart",
            ["session_id", "cwd", "hook_event_name", "prompt_id"]
        ),
        ev!(
            SessionEnd,
            "SessionEnd",
            ["session_id", "cwd", "hook_event_name", "prompt_id"]
        ),
        ev!(
            UserPromptSubmit,
            "UserPromptSubmit",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "prompt_id",
                "prompt"
            ]
        ),
        ev!(
            PreToolUse,
            "PreToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "prompt_id",
                "tool_name",
                "tool_input",
                "tool_use_id"
            ]
        ),
        ev!(
            PostToolUse,
            "PostToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "prompt_id",
                "tool_name",
                "tool_input",
                "tool_response",
                "tool_use_id"
            ]
        ),
        ev!(
            PermissionRequest,
            "PermissionRequest",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "prompt_id",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            Stop,
            "Stop",
            ["session_id", "cwd", "hook_event_name", "prompt_id"]
        ),
        ev!(
            PostCompaction,
            "PostCompaction",
            ["session_id", "cwd", "hook_event_name", "prompt_id"]
        ),
    ],
    caps_fields: &["prompt_id"],
    renamed: &[RenamedKey {
        event: Some(HookEvent::PostCompaction),
        // The generic dialect's default. Devin's store uses the full name.
        from: "PostCompact",
        to: "PostCompaction",
    }],
};

// Claude Code — the reference surface. Compaction events are renamed on the
// wire (`PreCompact`/`PostCompact`), and `stop_hook_active` only exists on the
// two turn-end events.
const CLAUDE_SHEET: HarnessSheet = HarnessSheet {
    harness: "claude",
    source: "Claude Code hooks — ~/.claude/settings.json + hooks reference",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Emit,
    envelope: &["session_id", "cwd", "hook_event_name", "transcript_path"],
    events: &[
        ev!(
            SessionStart,
            "SessionStart",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "source"
            ]
        ),
        ev!(
            SessionEnd,
            "SessionEnd",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "reason"
            ]
        ),
        ev!(
            UserPromptSubmit,
            "UserPromptSubmit",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "prompt"
            ]
        ),
        ev!(
            PreToolUse,
            "PreToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "tool_name",
                "tool_input",
                "tool_use_id"
            ]
        ),
        ev!(
            PostToolUse,
            "PostToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "tool_name",
                "tool_input",
                "tool_response",
                "tool_use_id"
            ]
        ),
        ev!(
            PostToolUseFailure,
            "PostToolUseFailure",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "tool_name",
                "tool_input",
                "error"
            ]
        ),
        ev!(
            PermissionRequest,
            "PermissionRequest",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            Stop,
            "Stop",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "stop_hook_active"
            ]
        ),
        ev!(
            StopFailure,
            "StopFailure",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "stop_hook_active",
                "error"
            ]
        ),
        ev!(
            SubagentStart,
            "SubagentStart",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "agent_id",
                "agent_type"
            ]
        ),
        ev!(
            SubagentStop,
            "SubagentStop",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "agent_id",
                "agent_type",
                "stop_hook_active"
            ]
        ),
        ev!(
            PreCompaction,
            "PreCompact",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "trigger"
            ]
        ),
        ev!(
            PostCompaction,
            "PostCompact",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "trigger"
            ]
        ),
        ev!(
            Notification,
            "Notification",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "message"
            ]
        ),
        ev!(
            TeammateIdle,
            "TeammateIdle",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "transcript_path",
                "teammate_name"
            ]
        ),
    ],
    caps_fields: &["transcript_path", "stop_hook_active"],
    renamed: &[
        RenamedKey {
            event: Some(HookEvent::PreCompaction),
            from: "PreCompaction",
            to: "PreCompact",
        },
        RenamedKey {
            event: Some(HookEvent::PostCompaction),
            from: "PostCompaction",
            to: "PostCompact",
        },
    ],
};

// Codex — Claude-shape hooks.json at the document root. `source` discriminates
// SessionStart modes (startup|resume|clear|compact).
const CODEX_SHEET: HarnessSheet = HarnessSheet {
    harness: "codex",
    source: "Codex hooks — ~/.codex/hooks.json",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Emit,
    envelope: &["session_id", "cwd", "hook_event_name"],
    events: &[
        ev!(
            SessionStart,
            "SessionStart",
            ["session_id", "cwd", "hook_event_name", "source"]
        ),
        ev!(
            UserPromptSubmit,
            "UserPromptSubmit",
            ["session_id", "cwd", "hook_event_name", "prompt"]
        ),
        ev!(
            PreToolUse,
            "PreToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            PostToolUse,
            "PostToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input",
                "tool_response"
            ]
        ),
        ev!(
            PermissionRequest,
            "PermissionRequest",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            SubagentStart,
            "SubagentStart",
            ["session_id", "cwd", "hook_event_name", "agent_id"]
        ),
        ev!(
            SubagentStop,
            "SubagentStop",
            ["session_id", "cwd", "hook_event_name", "agent_id"]
        ),
        ev!(Stop, "Stop", ["session_id", "cwd", "hook_event_name"]),
    ],
    caps_fields: &["source"],
    renamed: &[],
};

// Cursor — flat store, camelCase keys. Every key diverges from the generic
// Pascal spelling; the renames below make a regression to the generic name a
// test failure instead of a config file that silently never fires.
const CURSOR_SHEET: HarnessSheet = HarnessSheet {
    harness: "cursor",
    source: "Cursor hooks — ~/.cursor/hooks.json (flat camelCase keys)",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Installation,
    envelope: &[
        "conversation_id",
        "generation_id",
        "hook_event_name",
        "workspace_roots",
    ],
    events: &[
        ev!(
            SessionStart,
            "sessionStart",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots"
            ]
        ),
        ev!(
            UserPromptSubmit,
            "beforeSubmitPrompt",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "prompt"
            ]
        ),
        ev!(
            PreToolUse,
            "preToolUse",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            PostToolUse,
            "postToolUse",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "tool_name",
                "tool_input",
                "tool_output"
            ]
        ),
        ev!(
            PostToolUseFailure,
            "postToolUseFailure",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "tool_name",
                "tool_input",
                "error"
            ]
        ),
        ev!(
            PreShellExec,
            "beforeShellExecution",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "command",
                "cwd"
            ]
        ),
        ev!(
            PreMcpExec,
            "beforeMCPExecution",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "server_name",
                "tool_name",
                "arguments"
            ]
        ),
        ev!(
            PostAgentResponse,
            "afterAgentResponse",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "text"
            ]
        ),
        ev!(
            Stop,
            "stop",
            [
                "conversation_id",
                "generation_id",
                "hook_event_name",
                "workspace_roots",
                "status"
            ]
        ),
    ],
    caps_fields: &[],
    renamed: &[
        RenamedKey {
            event: Some(HookEvent::SessionStart),
            from: "SessionStart",
            to: "sessionStart",
        },
        RenamedKey {
            event: Some(HookEvent::UserPromptSubmit),
            from: "UserPromptSubmit",
            to: "beforeSubmitPrompt",
        },
        RenamedKey {
            event: Some(HookEvent::PreToolUse),
            from: "PreToolUse",
            to: "preToolUse",
        },
        RenamedKey {
            event: Some(HookEvent::PostToolUse),
            from: "PostToolUse",
            to: "postToolUse",
        },
        RenamedKey {
            event: Some(HookEvent::PostToolUseFailure),
            from: "PostToolUseFailure",
            to: "postToolUseFailure",
        },
        RenamedKey {
            event: Some(HookEvent::PreShellExec),
            from: "PreShellExec",
            to: "beforeShellExecution",
        },
        RenamedKey {
            event: Some(HookEvent::PreMcpExec),
            from: "PreMcpExec",
            to: "beforeMCPExecution",
        },
        RenamedKey {
            event: Some(HookEvent::PostAgentResponse),
            from: "PostAgentResponse",
            to: "afterAgentResponse",
        },
        RenamedKey {
            event: Some(HookEvent::Stop),
            from: "Stop",
            to: "stop",
        },
    ],
};

// Kimi Code — TOML `[[hooks]]` table, Claude event vocabulary.
const KIMI_SHEET: HarnessSheet = HarnessSheet {
    harness: "kimi",
    source: "Kimi Code hooks — ~/.kimi-code/config.toml [[hooks]]",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Emit,
    envelope: &["session_id", "cwd", "hook_event_name"],
    events: &[
        ev!(
            UserPromptSubmit,
            "UserPromptSubmit",
            ["session_id", "cwd", "hook_event_name", "prompt"]
        ),
        ev!(
            PreToolUse,
            "PreToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            PostToolUse,
            "PostToolUse",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input",
                "tool_response"
            ]
        ),
        ev!(
            PostToolUseFailure,
            "PostToolUseFailure",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input",
                "error"
            ]
        ),
        ev!(
            PermissionRequest,
            "PermissionRequest",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "tool_name",
                "tool_input"
            ]
        ),
        ev!(
            Stop,
            "Stop",
            ["session_id", "cwd", "hook_event_name", "stop_hook_active"]
        ),
        ev!(
            StopFailure,
            "StopFailure",
            [
                "session_id",
                "cwd",
                "hook_event_name",
                "stop_hook_active",
                "error"
            ]
        ),
    ],
    caps_fields: &[],
    renamed: &[],
};

// opencode — plugin event names (dot-separated), not config keys. The
// installation surface emits observers on session.created / tool.execute.*;
// runtime support for those is unprobed (`Unknown`), so they are recorded
// here without claiming a capability.
const OPENCODE_SHEET: HarnessSheet = HarnessSheet {
    harness: "opencode",
    source: "opencode plugin events — ~/.config/opencode/plugins",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Installation,
    envelope: &["session_id", "cwd", "event"],
    events: &[
        ev!(
            SessionStart,
            "session.created",
            ["session_id", "cwd", "event", "info"]
        ),
        ev!(
            PreToolUse,
            "tool.execute.before",
            ["session_id", "cwd", "event", "tool", "args"]
        ),
        ev!(
            PostToolUse,
            "tool.execute.after",
            ["session_id", "cwd", "event", "tool", "result"]
        ),
        ev!(Idle, "session.idle", ["session_id", "cwd", "event"]),
    ],
    caps_fields: &[],
    renamed: &[
        RenamedKey {
            event: Some(HookEvent::SessionStart),
            from: "SessionStart",
            to: "session.created",
        },
        RenamedKey {
            event: Some(HookEvent::PreToolUse),
            from: "PreToolUse",
            to: "tool.execute.before",
        },
        RenamedKey {
            event: Some(HookEvent::PostToolUse),
            from: "PostToolUse",
            to: "tool.execute.after",
        },
        RenamedKey {
            event: Some(HookEvent::Idle),
            from: "Idle",
            to: "session.idle",
        },
    ],
};

// Antigravity — per-event hook contracts in ~/.gemini/config/hooks.json.
// PreInvocation/PostInvocation are the host's names for the DSL's
// user_prompt_submit/post_agent_response; the installation bundle also
// carries SessionStart.
const ANTIGRAVITY_SHEET: HarnessSheet = HarnessSheet {
    harness: "antigravity",
    source: "Antigravity hooks — ~/.gemini/config/hooks.json (per-event contracts)",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Installation,
    envelope: &["hook_event_name"],
    events: &[
        ev!(SessionStart, "SessionStart", ["hook_event_name"]),
        ev!(
            PreToolUse,
            "PreToolUse",
            [
                "hook_event_name",
                "tool_name",
                "tool_input",
                "invocationNum",
                "artifactDirectoryPath"
            ]
        ),
        ev!(
            PostToolUse,
            "PostToolUse",
            ["hook_event_name", "tool_name", "tool_input", "tool_output"]
        ),
        ev!(
            UserPromptSubmit,
            "PreInvocation",
            ["hook_event_name", "invocationNum", "artifactDirectoryPath"]
        ),
        ev!(
            PostAgentResponse,
            "PostInvocation",
            ["hook_event_name", "invocationNum", "artifactDirectoryPath"]
        ),
        ev!(Stop, "Stop", ["hook_event_name"]),
    ],
    caps_fields: &["invocationNum", "artifactDirectoryPath"],
    renamed: &[
        RenamedKey {
            event: Some(HookEvent::UserPromptSubmit),
            from: "UserPromptSubmit",
            to: "PreInvocation",
        },
        RenamedKey {
            event: Some(HookEvent::PostAgentResponse),
            from: "PostAgentResponse",
            to: "PostInvocation",
        },
    ],
};

// Command Code — the Claude-shape `hooks` object in
// ~/.commandcode/settings.json. The four live keys were read from the local
// file; payload fields beyond the event name have not been probed, so the
// sheet does not claim any.
const COMMAND_CODE_SHEET: HarnessSheet = HarnessSheet {
    harness: "commandcode",
    source:
        "Command Code settings — ~/.commandcode/settings.json `hooks` (keys verified 2026-11-16)",
    reviewed: "2026-11-16",
    key_owner: KeyOwner::Emit,
    envelope: &["hook_event_name"],
    events: &[
        ev!(SessionStart, "SessionStart", ["hook_event_name"]),
        ev!(PreToolUse, "PreToolUse", ["hook_event_name"]),
        ev!(PostToolUse, "PostToolUse", ["hook_event_name"]),
        ev!(Stop, "Stop", ["hook_event_name"]),
    ],
    caps_fields: &[],
    renamed: &[],
};

// GitHub Copilot — versioned flat bundles under `~/.copilot/hooks`, one
// command entry per event (GitHub Copilot hooks reference, reviewed
// 2026-11-18). camelCase event keys select the camelCase payload format,
// whose documented envelope is `sessionId`, `timestamp` and `cwd`
// (`hook_event_name` exists only in the PascalCase variant). Event rows
// record the fields the reference documents for that event.
const COPILOT_SHEET: HarnessSheet = HarnessSheet {
    harness: "copilot",
    source: "GitHub Copilot hooks reference — ~/.copilot/hooks/*.json flat bundles",
    reviewed: "2026-11-18",
    key_owner: KeyOwner::Installation,
    envelope: &["sessionId", "timestamp", "cwd"],
    events: &[
        ev!(
            SessionStart,
            "sessionStart",
            ["sessionId", "timestamp", "cwd", "source", "initialPrompt"]
        ),
        ev!(
            SessionEnd,
            "sessionEnd",
            ["sessionId", "timestamp", "cwd", "reason"]
        ),
        ev!(
            UserPromptSubmit,
            "userPromptSubmitted",
            ["sessionId", "timestamp", "cwd", "prompt"]
        ),
        ev!(
            PreToolUse,
            "preToolUse",
            ["sessionId", "timestamp", "cwd", "toolName", "toolArgs"]
        ),
        ev!(
            PostToolUse,
            "postToolUse",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "toolName",
                "toolArgs",
                "toolResult"
            ]
        ),
        ev!(
            Stop,
            "agentStop",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "transcriptPath",
                "stopReason"
            ]
        ),
        ev!(
            SubagentStart,
            "subagentStart",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "transcriptPath",
                "agentName",
                "agentDisplayName",
                "agentDescription"
            ]
        ),
        ev!(
            SubagentStop,
            "subagentStop",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "transcriptPath",
                "agentId",
                "agentType",
                "agentName",
                "response",
                "stopReason"
            ]
        ),
        ev!(
            PermissionRequest,
            "permissionRequest",
            ["sessionId", "timestamp", "cwd", "toolName", "toolArgs"]
        ),
        ev!(
            Notification,
            "notification",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "message",
                "title",
                "notification_type"
            ]
        ),
        ev!(
            PreCompaction,
            "preCompact",
            [
                "sessionId",
                "timestamp",
                "cwd",
                "transcriptPath",
                "trigger",
                "customInstructions"
            ]
        ),
    ],
    caps_fields: &[],
    renamed: &[],
};

static SHEETS: &[HarnessSheet] = &[
    DEVIN_SHEET,
    CLAUDE_SHEET,
    CODEX_SHEET,
    CURSOR_SHEET,
    KIMI_SHEET,
    OPENCODE_SHEET,
    ANTIGRAVITY_SHEET,
    COPILOT_SHEET,
    COMMAND_CODE_SHEET,
];

/// The reviewed upstream table. This is the authority the drift audit reads;
/// [`crate::caps`] and [`crate::install::harnesses`] are what it checks.
pub fn sheets() -> &'static [HarnessSheet] {
    SHEETS
}

// ------------------------------- drift ------------------------------------

/// One contradiction between the reviewed upstream sheet and an engine layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    DuplicateSheet {
        harness: &'static str,
    },
    UnknownHarness {
        harness: &'static str,
    },
    UnknownInstallHarness {
        harness: &'static str,
    },
    DuplicateNative {
        harness: &'static str,
        native: &'static str,
    },
    DuplicateEvent {
        harness: &'static str,
        event: HookEvent,
    },
    EnvelopeFieldMissing {
        harness: &'static str,
        event: HookEvent,
        field: &'static str,
    },
    DuplicateField {
        harness: &'static str,
        event: HookEvent,
        field: &'static str,
    },
    /// The sheet declares an event the capability matrix does not.
    CapsEventMissing {
        harness: &'static str,
        event: HookEvent,
    },
    /// The matrix claims an event the sheet has not reviewed.
    CapsSupportUnreviewed {
        harness: &'static str,
        event: HookEvent,
    },
    /// The matrix's wire name disagrees with the sheet's native key.
    CapsWireNameDrift {
        harness: &'static str,
        event: HookEvent,
        expected: &'static str,
        actual: &'static str,
    },
    /// The sheet records a host-specific field the matrix does not.
    SheetFieldNotInCaps {
        harness: &'static str,
        field: &'static str,
    },
    /// The matrix advertises a host-specific field the sheet does not record.
    CapsFieldNotInSheet {
        harness: &'static str,
        field: &'static str,
    },
    /// A reviewed field is not documented on any event row.
    SheetFieldUndocumented {
        harness: &'static str,
        field: &'static str,
    },
    /// The installation descriptor carries an event the sheet has not reviewed.
    InstallEventUnreviewed {
        harness: &'static str,
        event: HookEvent,
    },
    /// An installation event has no DSL counterpart at all.
    InstallEventUnmapped {
        harness: &'static str,
        event: install::HookEvent,
    },
    /// The installation descriptor's native key disagrees with the sheet.
    InstallNameDrift {
        harness: &'static str,
        event: HookEvent,
        expected: &'static str,
        actual: &'static str,
    },
    /// A renamed/retired key is still a live host-facing declaration.
    RetiredKeyLive {
        harness: &'static str,
        key: &'static str,
        replaced_by: &'static str,
    },
    /// The replacement of a rename is itself missing from the sheet.
    RetiredReplacementMissing {
        harness: &'static str,
        key: &'static str,
    },
    /// A harness the matrix reports hook support for has no reviewed sheet.
    MissingSheet {
        harness: &'static str,
    },
    /// A DSL event no target harness is reviewed as firing.
    DslEventUnreviewed {
        event: HookEvent,
    },
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drift::DuplicateSheet { harness } => {
                write!(f, "{harness}: duplicate freshness sheet")
            }
            Drift::UnknownHarness { harness } => {
                write!(f, "{harness}: freshness sheet has no capability row")
            }
            Drift::UnknownInstallHarness { harness } => {
                write!(f, "{harness}: freshness sheet has no install descriptor")
            }
            Drift::DuplicateNative { harness, native } => {
                write!(f, "{harness}: native key {native:?} declared twice")
            }
            Drift::DuplicateEvent { harness, event } => {
                write!(f, "{harness}: event {} declared twice", event.dsl_name())
            }
            Drift::EnvelopeFieldMissing {
                harness,
                event,
                field,
            } => write!(
                f,
                "{harness}: envelope field {field:?} missing from {}",
                event.dsl_name()
            ),
            Drift::DuplicateField {
                harness,
                event,
                field,
            } => write!(
                f,
                "{harness}: field {field:?} duplicated on {}",
                event.dsl_name()
            ),
            Drift::CapsEventMissing { harness, event } => write!(
                f,
                "{harness}: sheet declares {} but the capability matrix does not",
                event.dsl_name()
            ),
            Drift::CapsSupportUnreviewed { harness, event } => write!(
                f,
                "{harness}: capability matrix claims {} without an upstream row",
                event.dsl_name()
            ),
            Drift::CapsWireNameDrift {
                harness,
                event,
                expected,
                actual,
            } => write!(
                f,
                "{harness}: {} lowers to {actual:?} but upstream uses {expected:?}",
                event.dsl_name()
            ),
            Drift::SheetFieldNotInCaps { harness, field } => write!(
                f,
                "{harness}: sheet field {field:?} is absent from caps.payload_fields"
            ),
            Drift::CapsFieldNotInSheet { harness, field } => write!(
                f,
                "{harness}: caps.payload_fields has {field:?} without a sheet row"
            ),
            Drift::SheetFieldUndocumented { harness, field } => {
                write!(f, "{harness}: field {field:?} has no event declaration")
            }
            Drift::InstallEventUnreviewed { harness, event } => write!(
                f,
                "{harness}: install writes {} without an upstream row",
                event.dsl_name()
            ),
            Drift::InstallEventUnmapped { harness, event } => write!(
                f,
                "{harness}: install event {:?} has no DSL counterpart",
                event.kebab_name()
            ),
            Drift::InstallNameDrift {
                harness,
                event,
                expected,
                actual,
            } => write!(
                f,
                "{harness}: install writes {actual:?} for {} but upstream uses {expected:?}",
                event.dsl_name()
            ),
            Drift::RetiredKeyLive {
                harness,
                key,
                replaced_by,
            } => write!(
                f,
                "{harness}: retired key {key:?} is still live (use {replaced_by:?})"
            ),
            Drift::RetiredReplacementMissing { harness, key } => {
                write!(f, "{harness}: rename target {key:?} is not a live key")
            }
            Drift::MissingSheet { harness } => {
                write!(f, "{harness}: hook support claimed with no freshness sheet")
            }
            Drift::DslEventUnreviewed { event } => write!(
                f,
                "DSL event {} is not observed on any target harness",
                event.dsl_name()
            ),
        }
    }
}

/// Rendering helper for test failures / CI logs.
pub fn describe(findings: &[Drift]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Full audit: the checked-in table against the engine layers, plus coverage
/// in both directions (no unclaimed matrix support, no invented DSL event).
pub fn audit() -> Vec<Drift> {
    let mut findings = audit_sheets(sheets());
    findings.extend(audit_coverage(sheets()));
    findings
}

/// Per-sheet audit. Exposed so tests can feed a deliberately drifted table
/// and prove the detector fires.
pub fn audit_sheets(sheets: &[HarnessSheet]) -> Vec<Drift> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for sheet in sheets {
        if !seen.insert(sheet.harness) {
            findings.push(Drift::DuplicateSheet {
                harness: sheet.harness,
            });
            continue;
        }
        let Some(caps) = caps::capabilities(sheet.harness) else {
            findings.push(Drift::UnknownHarness {
                harness: sheet.harness,
            });
            continue;
        };
        audit_sheet(sheet, &caps, &mut findings);
    }
    findings
}

/// Table-level coverage: every harness whose matrix claims hook support has a
/// sheet, and every DSL event is observed upstream.
pub fn audit_coverage(sheets: &[HarnessSheet]) -> Vec<Drift> {
    let mut findings = Vec::new();
    for harness in caps::HARNESSES {
        let Some(caps) = caps::capabilities(harness) else {
            continue;
        };
        let claims = caps
            .events
            .iter()
            .any(|(_, support)| matches!(support, Support::Supported | Support::Partial));
        if claims && !sheets.iter().any(|sheet| sheet.harness == *harness) {
            findings.push(Drift::MissingSheet { harness });
        }
    }
    for &event in HookEvent::ALL {
        if !sheets
            .iter()
            .any(|sheet| sheet.events.iter().any(|decl| decl.event == event))
        {
            findings.push(Drift::DslEventUnreviewed { event });
        }
    }
    findings
}

fn audit_sheet(sheet: &HarnessSheet, caps: &HarnessCaps, out: &mut Vec<Drift>) {
    let harness = sheet.harness;
    let mut natives = BTreeSet::new();
    let mut semantic = BTreeSet::new();
    let mut documented = BTreeSet::new();

    for decl in sheet.events {
        if !semantic.insert(decl.event.dsl_name()) {
            out.push(Drift::DuplicateEvent {
                harness,
                event: decl.event,
            });
        }
        if !natives.insert(decl.native) {
            out.push(Drift::DuplicateNative {
                harness,
                native: decl.native,
            });
        }
        for &field in sheet.envelope {
            if !decl.fields.contains(&field) {
                out.push(Drift::EnvelopeFieldMissing {
                    harness,
                    event: decl.event,
                    field,
                });
            }
        }
        let mut fields = BTreeSet::new();
        for &field in decl.fields {
            if !fields.insert(field) {
                out.push(Drift::DuplicateField {
                    harness,
                    event: decl.event,
                    field,
                });
            }
            documented.insert(field);
        }
    }

    // Matrix ⇄ sheet: every row is in the matrix, every claimed support is in
    // the sheet, and the generic family's wire key is the sheet's native key.
    for decl in sheet.events {
        match caps
            .events
            .iter()
            .find(|(event, _)| *event == decl.event)
            .map(|(_, support)| *support)
        {
            None => out.push(Drift::CapsEventMissing {
                harness,
                event: decl.event,
            }),
            Some(Support::Supported) | Some(Support::Partial)
                if caps.family == "generic" && sheet.key_owner == KeyOwner::Emit =>
            {
                let actual = caps.event_name(decl.event);
                if actual != decl.native {
                    out.push(Drift::CapsWireNameDrift {
                        harness,
                        event: decl.event,
                        expected: decl.native,
                        actual,
                    });
                }
            }
            Some(_) => {}
        }
    }
    for &(event, support) in caps.events {
        if matches!(support, Support::Supported | Support::Partial)
            && !sheet.events.iter().any(|decl| decl.event == event)
        {
            out.push(Drift::CapsSupportUnreviewed { harness, event });
        }
    }

    for &field in sheet.caps_fields {
        if !caps.payload_fields.contains(&field) {
            out.push(Drift::SheetFieldNotInCaps { harness, field });
        }
        if !documented.contains(field) {
            out.push(Drift::SheetFieldUndocumented { harness, field });
        }
    }
    for &field in caps.payload_fields {
        if !sheet.caps_fields.contains(&field) {
            out.push(Drift::CapsFieldNotInSheet { harness, field });
        }
    }

    for rename in sheet.renamed {
        if key_is_live(sheet, rename.event, rename.from) {
            out.push(Drift::RetiredKeyLive {
                harness,
                key: rename.from,
                replaced_by: rename.to,
            });
        }
        if !key_is_live(sheet, rename.event, rename.to) {
            out.push(Drift::RetiredReplacementMissing {
                harness,
                key: rename.to,
            });
        }
    }

    audit_install(sheet, out);
}

fn key_is_live(sheet: &HarnessSheet, event: Option<HookEvent>, key: &str) -> bool {
    sheet.events.iter().any(|decl| {
        event.is_none_or(|event| decl.event == event)
            && (decl.native == key || decl.fields.contains(&key))
    })
}

fn audit_install(sheet: &HarnessSheet, out: &mut Vec<Drift>) {
    let harness = sheet.harness;
    let Some(install_harness) = install_harness(harness) else {
        out.push(Drift::UnknownInstallHarness { harness });
        return;
    };
    match surface_keys(&install_harness.surface) {
        SurfaceKeys::None => {}
        SurfaceKeys::Listed(events) => {
            for &event in events {
                audit_install_event(sheet, event, event.claude_name(), out);
            }
        }
        SurfaceKeys::Mapped(map) => {
            for &(event, native) in map {
                audit_install_event(sheet, event, native, out);
            }
        }
    }
}

fn audit_install_event(
    sheet: &HarnessSheet,
    event: install::HookEvent,
    declared: &'static str,
    out: &mut Vec<Drift>,
) {
    let harness = sheet.harness;
    let Some(dsl) = dsl_event(event) else {
        out.push(Drift::InstallEventUnmapped { harness, event });
        return;
    };
    match sheet.events.iter().find(|decl| decl.event == dsl) {
        None => out.push(Drift::InstallEventUnreviewed {
            harness,
            event: dsl,
        }),
        Some(decl) if decl.native != declared => out.push(Drift::InstallNameDrift {
            harness,
            event: dsl,
            expected: decl.native,
            actual: declared,
        }),
        Some(_) => {}
    }
}

enum SurfaceKeys<'a> {
    None,
    Listed(&'a [install::HookEvent]),
    Mapped(&'a [(install::HookEvent, &'static str)]),
}

fn surface_keys(surface: &HookSurface) -> SurfaceKeys<'_> {
    match surface {
        HookSurface::None => SurfaceKeys::None,
        HookSurface::Claude { events, .. } | HookSurface::ClaudeBundle { events, .. } => {
            SurfaceKeys::Listed(events)
        }
        HookSurface::NamedBundle { map, .. }
        | HookSurface::Flat { map, .. }
        | HookSurface::FlatBundle { map, .. }
        | HookSurface::Extension { map, .. } => SurfaceKeys::Mapped(map),
    }
}

fn dsl_event(event: install::HookEvent) -> Option<HookEvent> {
    let kebab = event.kebab_name();
    HookEvent::ALL
        .iter()
        .copied()
        .find(|candidate| candidate.dsl_name().replace('_', "-") == kebab)
}

fn install_harness(harness: &str) -> Option<harnesses::Harness> {
    Some(match harness {
        "devin" => harnesses::DEVIN,
        "claude" => harnesses::CLAUDE,
        "codex" => harnesses::CODEX,
        "cursor" => harnesses::CURSOR,
        "kimi" => harnesses::KIMI_CODE,
        "opencode" => harnesses::OPENCODE,
        "antigravity" => harnesses::ANTIGRAVITY,
        "copilot" => harnesses::COPILOT,
        "commandcode" => harnesses::COMMAND_CODE,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sheet(
        harness: &'static str,
        key_owner: KeyOwner,
        events: &'static [UpstreamEvent],
        caps_fields: &'static [&'static str],
        renamed: &'static [RenamedKey],
    ) -> HarnessSheet {
        HarnessSheet {
            harness,
            source: "test",
            reviewed: "2026-11-16",
            key_owner,
            envelope: &["hook_event_name"],
            events,
            caps_fields,
            renamed,
        }
    }

    fn findings(sheet: HarnessSheet) -> Vec<Drift> {
        audit_sheets(std::slice::from_ref(&sheet))
    }

    #[test]
    fn detects_a_key_declared_twice() {
        static EVENTS: &[UpstreamEvent] = &[
            UpstreamEvent {
                event: HookEvent::PreToolUse,
                native: "preToolUse",
                fields: &["hook_event_name"],
            },
            UpstreamEvent {
                event: HookEvent::PostToolUse,
                native: "preToolUse",
                fields: &["hook_event_name"],
            },
        ];
        let drift = findings(sheet("cursor", KeyOwner::Installation, EVENTS, &[], &[]));
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::DuplicateNative { .. })),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_an_event_row_declared_twice() {
        static EVENTS: &[UpstreamEvent] = &[
            UpstreamEvent {
                event: HookEvent::PreToolUse,
                native: "preToolUse",
                fields: &["hook_event_name"],
            },
            UpstreamEvent {
                event: HookEvent::PreToolUse,
                native: "beforeToolUse",
                fields: &["hook_event_name"],
            },
        ];
        let drift = findings(sheet("cursor", KeyOwner::Installation, EVENTS, &[], &[]));
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::DuplicateEvent { .. })),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_a_retired_key_used_live() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::PreToolUse,
            native: "preToolUse",
            // A renamed event key must not survive as a payload field.
            fields: &["hook_event_name", "PreToolUse"],
        }];
        static RENAMED: &[RenamedKey] = &[RenamedKey {
            event: Some(HookEvent::PreToolUse),
            from: "PreToolUse",
            to: "preToolUse",
        }];
        let drift = findings(sheet(
            "cursor",
            KeyOwner::Installation,
            EVENTS,
            &[],
            RENAMED,
        ));
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::RetiredKeyLive {
                    key: "PreToolUse",
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_an_envelope_field_missing_from_an_event() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::Stop,
            native: "Stop",
            fields: &[],
        }];
        let drift = findings(sheet("claude", KeyOwner::Emit, EVENTS, &[], &[]));
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::EnvelopeFieldMissing {
                    field: "hook_event_name",
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_matrix_support_without_an_upstream_row() {
        let drift = findings(sheet("cursor", KeyOwner::Installation, &[], &[], &[]));
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::CapsSupportUnreviewed { .. })),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_a_sheet_event_the_matrix_does_not_know() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::Notification,
            native: "notification",
            fields: &["hook_event_name"],
        }];
        let drift = findings(sheet("cursor", KeyOwner::Installation, EVENTS, &[], &[]));
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::CapsEventMissing {
                    event: HookEvent::Notification,
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_a_generic_wire_name_that_follows_the_wrong_dialect() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::PostCompaction,
            native: "PostCompact",
            fields: &["hook_event_name"],
        }];
        let drift = findings(sheet("devin", KeyOwner::Emit, EVENTS, &["prompt_id"], &[]));
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::CapsWireNameDrift {
                    expected: "PostCompact",
                    actual: "PostCompaction",
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_payload_field_drift_in_both_directions() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::SessionStart,
            native: "SessionStart",
            fields: &["hook_event_name", "source"],
        }];
        let drift = findings(sheet("codex", KeyOwner::Emit, EVENTS, &["bogus"], &[]));
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::SheetFieldNotInCaps { field: "bogus", .. })),
            "{}",
            describe(&drift)
        );
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::CapsFieldNotInSheet {
                    field: "source",
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::SheetFieldUndocumented { field: "bogus", .. })),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn detects_an_install_key_that_contradicts_upstream() {
        static EVENTS: &[UpstreamEvent] = &[UpstreamEvent {
            event: HookEvent::PreToolUse,
            native: "PreToolUseV2",
            fields: &["hook_event_name"],
        }];
        let drift = findings(sheet(
            "antigravity",
            KeyOwner::Installation,
            EVENTS,
            &[],
            &[],
        ));
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::InstallNameDrift {
                    expected: "PreToolUseV2",
                    actual: "PreToolUse",
                    ..
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn coverage_requires_a_sheet_and_an_upstream_event_observation() {
        let drift = audit_coverage(&[]);
        assert!(
            drift
                .iter()
                .any(|d| matches!(d, Drift::MissingSheet { harness: "devin" })),
            "{}",
            describe(&drift)
        );
        assert!(
            drift.iter().any(|d| matches!(
                d,
                Drift::DslEventUnreviewed {
                    event: HookEvent::SessionStart
                }
            )),
            "{}",
            describe(&drift)
        );
    }

    #[test]
    fn the_checked_in_table_has_no_drift() {
        let drift = audit();
        assert!(drift.is_empty(), "{}", describe(&drift));
    }
}
