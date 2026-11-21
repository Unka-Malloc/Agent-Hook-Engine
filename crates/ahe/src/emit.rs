//! Lowering `↓_a` (spec §0): translate a merged [`Response`] into a concrete
//! host contract. Fails closed — any action kind the capability matrix marks
//! `Unsupported` or `Unknown` refuses emission rather than being dropped
//! silently (Theorem 4). `Partial` kinds carry an explicit lowering rule.

use crate::caps;
use crate::eval::{Decision, Response};
use crate::{ActionKind, HookEvent, Support};
use serde_json::{Map, Value};

/// Which action kinds did this response actually exercise?
fn used_kinds(r: &Response) -> Vec<ActionKind> {
    let mut kinds = Vec::new();
    if r.decision == Decision::Block {
        kinds.push(ActionKind::Block);
    }
    if r.decision == Decision::Approve {
        kinds.push(ActionKind::Approve);
    }
    // The delivered decision gates the wire slot for its family; outranked
    // defer/forward payloads are recorded data on the response and verdict,
    // not a wire claim.
    if r.decision == Decision::Defer {
        kinds.push(ActionKind::Defer);
    }
    if r.decision == Decision::Forward {
        kinds.push(ActionKind::Forward);
    }
    if !r.contexts.is_empty() {
        kinds.push(ActionKind::InjectContext);
    }
    if !r.patch.is_empty() {
        kinds.push(ActionKind::RewriteInput);
    }
    if !r.followups.is_empty() {
        kinds.push(ActionKind::Followup);
    }
    // Spawn and Journal are shim-performed intents: the ahe shim executes
    // them identically on every harness, so they need no wire slot and no
    // matrix gate — like the engine-internal kinds, a per-host cell would
    // be dead data.
    if !r.system.is_empty() {
        kinds.push(ActionKind::SystemMessage);
    }
    kinds
}

/// Where a `rewrite` patch lands in the tool call the host will actually
/// run, for the surfaces whose contract establishes one: the payload field
/// the emitted patch shallow-merges into. Every supported rewrite channel
/// today (`updatedInput`, `overwrite`) is documented as a merge into the
/// call's `tool_input`; this function is the single place that contract is
/// recorded, so a caller re-checking the effective input reads the host
/// contract instead of guessing a field. `None` means no established
/// rewrite channel for this surface and event — `emit` would refuse the
/// patch anyway, and a caller must not pretend an effective input exists.
pub fn rewrite_target(harness: &str, ev: HookEvent) -> Option<&'static str> {
    let caps = caps::capabilities(harness)?;
    // Only a Supported channel has contract-defined semantics; Partial
    // folds the patch to context and Unknown/Unsupported refuse to emit.
    match caps
        .actions
        .iter()
        .find(|(kind, _)| kind == &ActionKind::RewriteInput)
        .map(|(_, s)| *s)
    {
        Some(Support::Supported) => {}
        _ => return None,
    }
    match caps.family {
        // antigravity wires `overwrite` on PreToolUse only — a documented
        // shallow merge into the call's input.
        "antigravity" => (ev == HookEvent::PreToolUse).then_some("tool_input"),
        // The generic dialect emits `hookSpecificOutput.updatedInput`,
        // the host's documented tool-input merge on tool-shaped events.
        _ => matches!(ev, HookEvent::PreToolUse | HookEvent::PermissionRequest)
            .then_some("tool_input"),
    }
}

/// `↓_a(rsp)` — Err on unsupported *or* unknown kinds (Theorem 4: nothing
/// reaches the wire that the matrix can't stand behind). `Partial` kinds get
/// their recorded indirection applied.
pub fn emit(harness: &str, ev: HookEvent, rsp: &Response) -> Result<Value, Vec<String>> {
    let caps =
        caps::capabilities(harness).ok_or_else(|| vec![format!("unknown harness {harness}")])?;
    let action_support = |k: ActionKind| {
        caps.actions
            .iter()
            .find(|(kind, _)| kind == &k)
            .map(|(_, s)| *s)
            .unwrap_or(Support::Unknown)
    };
    // Context reaches the wire where the event's contract documents a
    // channel — or, on antigravity's PreToolUse and Stop, folded into
    // the decision's `reason`, a slot that exists only alongside a
    // ruling (Stop's Block maps to the host's continue decision; its
    // Approve/"stop" form carries no reason slot).
    let context_reachable = caps.context_support(ev) == Support::Supported
        || (caps.family == "antigravity"
            && ((ev == HookEvent::PreToolUse && rsp.decision != Decision::None)
                || (ev == HookEvent::Stop && rsp.decision == Decision::Block)));
    let mut refused = Vec::new();
    for k in used_kinds(rsp) {
        // A delivered allow/deny rides the event's own decision object
        // where one is documented (PermissionRequest's
        // `hookSpecificOutput.decision.behavior` on claude and codex) —
        // the harness-wide action table cannot express that channel:
        // codex marks Approve unprobed there although the event's schema
        // spells it, and kimi's PermissionRequest is observation-only so
        // a verdict emitted for it would claim a ruling the host never
        // applies. An explicit verdict_events verdict overrides the
        // action table; an absent entry falls back to the generic
        // `decision` slot the action table describes.
        let base = action_support(k);
        let support = if k == ActionKind::InjectContext {
            // Context is an event-specific contract on this dialect — a
            // harness that records no channel for the event (SessionEnd
            // discards every output field) must refuse the text rather
            // than emit a field the host never reads. Antigravity's
            // PreToolUse folds context into the decision's `reason` —
            // a channel that exists only alongside a decision, so a
            // context-only response on it refuses too.
            if context_reachable {
                Support::Supported
            } else {
                caps.context_support(ev)
            }
        } else if matches!(k, ActionKind::Block | ActionKind::Approve) {
            match caps.verdict_support(ev) {
                Support::Unknown => base,
                specific => specific,
            }
        } else if base == Support::Partial
            && matches!(k, ActionKind::Followup | ActionKind::SystemMessage)
            && !context_reachable
        {
            // A Partial kind lowers onto the context channel — when this
            // event carries none, the fold would drop the intent silently.
            Support::Unsupported
        } else {
            base
        };
        match support {
            Support::Supported | Support::Partial => {}
            Support::Unsupported => refused.push(format!("{k:?} unsupported on {harness}")),
            Support::Unknown => {
                refused.push(format!("{k:?} unprobed on {harness} — refusing to emit"))
            }
        }
    }
    if !refused.is_empty() {
        return Err(refused);
    }

    // Partial lowering: a host without a first-class channel carries the
    // kind on its context channel (recorded per harness in the matrix).
    let partial = |kind: ActionKind| {
        caps.actions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, s)| *s == Support::Partial)
            .unwrap_or(false)
    };
    let followup_as_context = partial(ActionKind::Followup);
    let system_as_context = partial(ActionKind::SystemMessage);
    // A forward reaches the wire only through the native review channel —
    // on the generic dialect that is the permissionDecision slot, which
    // exists only on events with a pending action the host can hold for
    // review. Set by the decision arm below; `None` when emission refused.
    let mut forward_review: Option<String> = None;
    let mut contexts = rsp.contexts.clone();
    if followup_as_context {
        contexts.extend(rsp.followups.iter().map(|f| format!("[followup] {f}")));
    }
    if system_as_context {
        contexts.extend(rsp.system.iter().map(|s| format!("[system] {s}")));
    }

    Ok(match caps.family {
        "cursor" => {
            let mut o = Map::new();
            // Any non-final or refusing verdict halts the loop — not just
            // Block. Defer/Forward reach here only if a future probe marks
            // them Partial; the gate refuses them while Unknown.
            o.insert(
                "continue".into(),
                Value::from(!matches!(
                    rsp.decision,
                    Decision::Block | Decision::Defer | Decision::Forward
                )),
            );
            if !contexts.is_empty() {
                o.insert("additional_context".into(), contexts.join("\n\n").into());
            }
            if !rsp.followups.is_empty() {
                o.insert("followup_message".into(), rsp.followups.join("\n").into());
            }
            if !rsp.reasons.is_empty() {
                o.insert("reason".into(), rsp.reasons.join("\n").into());
            }
            Value::Object(o)
        }
        "antigravity" => match ev {
            // Per-event wire contracts from the host's hook spec.
            HookEvent::PreToolUse => {
                let mut o = Map::new();
                // Only real decisions reach the wire: None abstains (no key)
                // — emitting "allow" for a no-opinion program would
                // auto-approve what the host would have asked the user.
                match rsp.decision {
                    Decision::Block => {
                        o.insert("decision".into(), "deny".into());
                    }
                    Decision::Approve => {
                        o.insert("decision".into(), "allow".into());
                    }
                    Decision::None => {}
                    Decision::Defer | Decision::Forward => {
                        return Err(vec![
                            "antigravity PreToolUse carries no suspend/escalate decision".into(),
                        ]);
                    }
                }
                // Followups ride `contexts` (Partial → folded above); system
                // is unprobed and refused upstream. Reasons + folded intents.
                let mut reason = rsp.reasons.clone();
                reason.extend(contexts.iter().cloned());
                if !reason.is_empty() {
                    o.insert("reason".into(), reason.join("\n").into());
                }
                if !rsp.patch.is_empty() {
                    o.insert("overwrite".into(), Value::Object(rsp.patch.clone()));
                }
                Value::Object(o)
            }
            HookEvent::PostToolUse => {
                // The spec accepts only `{}` here — expressive intents have
                // no channel; refuse rather than silently drop them. Every
                // un-carriable field must refuse, or a Block decision would
                // collapse to {} while emit still reports Ok.
                if rsp.decision != Decision::None
                    || !rsp.reasons.is_empty()
                    || !rsp.patch.is_empty()
                    || !contexts.is_empty()
                    || !rsp.followups.is_empty()
                    || !rsp.system.is_empty()
                {
                    return Err(vec![
                        "antigravity PostToolUse carries no context channel".into()
                    ]);
                }
                Value::Object(Map::new())
            }
            HookEvent::Stop => {
                // "stop" carries nothing but the decision itself — a context
                // or overwrite intent has no channel and must refuse, not
                // collapse into a clean-looking contract.
                if !rsp.patch.is_empty() {
                    return Err(vec!["antigravity Stop carries no overwrite channel".into()]);
                }
                let mut o = Map::new();
                match rsp.decision {
                    Decision::Defer | Decision::Forward => {
                        return Err(vec![
                            "antigravity Stop carries no suspend/escalate decision".into(),
                        ]);
                    }
                    Decision::Block => {
                        o.insert("decision".into(), "continue".into());
                        let mut reason = rsp.reasons.clone();
                        reason.extend(contexts.iter().cloned());
                        if !reason.is_empty() {
                            o.insert("reason".into(), reason.join("\n").into());
                        }
                    }
                    // Approve approves the pending transition, and on Stop the
                    // pending action *is* stopping — "stop" is the faithful
                    // translation of that approval, not a collapse. None is
                    // abstention, yet the contract offers no abstain slot, so
                    // the same default is the only honest wire form left.
                    Decision::Approve | Decision::None => {
                        if !contexts.is_empty() || !rsp.reasons.is_empty() {
                            return Err(vec![
                                "antigravity Stop carries no context channel without a block decision".into()
                            ]);
                        }
                        o.insert("decision".into(), "stop".into());
                    }
                }
                Value::Object(o)
            }
            // PreInvocation, PostInvocation and SessionStart share the
            // injectSteps shape — the only context channel on those
            // events. Decisions and overwrite have no channel; unwired
            // events refuse outright.
            HookEvent::SessionStart
            | HookEvent::UserPromptSubmit
            | HookEvent::PostAgentResponse => {
                if matches!(
                    rsp.decision,
                    Decision::Approve | Decision::Defer | Decision::Forward
                ) || !rsp.patch.is_empty()
                    || (matches!(ev, HookEvent::UserPromptSubmit | HookEvent::SessionStart)
                        && rsp.decision == Decision::Block)
                {
                    return Err(vec![format!(
                        "antigravity {ev:?} carries no channel for that intent"
                    )]);
                }
                let mut o = Map::new();
                let mut steps = Vec::new();
                for t in contexts.iter().chain(rsp.reasons.iter()) {
                    steps.push(Value::Object(Map::from_iter([(
                        "ephemeralMessage".into(),
                        Value::from(t.clone()),
                    )])));
                }
                if !steps.is_empty() {
                    o.insert("injectSteps".into(), Value::Array(steps));
                }
                if ev == HookEvent::PostAgentResponse && rsp.decision == Decision::Block {
                    o.insert("terminationBehavior".into(), "force_continue".into());
                }
                Value::Object(o)
            }
            _ => {
                return Err(vec![format!("antigravity does not wire {ev:?}")]);
            }
        },
        "copilot" => {
            // The flat bundle's response contract reads `additionalContext`
            // at the top level — nesting it under `hookSpecificOutput`
            // would produce a field the host never reads. The gate
            // already confined this to the documented context events.
            let mut o = Map::new();
            if !contexts.is_empty() {
                o.insert("additionalContext".into(), contexts.join("\n\n").into());
            }
            if rsp.decision != Decision::None
                || !rsp.reasons.is_empty()
                || !rsp.patch.is_empty()
                || !rsp.followups.is_empty()
                || !rsp.system.is_empty()
            {
                return Err(vec![format!(
                    "copilot {ev:?} carries no channel for that intent"
                )]);
            }
            Value::Object(o)
        }
        _ => {
            let mut o = Map::new();
            // PermissionRequest reads its own channel —
            // `hookSpecificOutput.decision.behavior` {allow, deny} — only
            // where the matrix records that channel: the event ignores
            // both the top-level `decision` member and the
            // `permissionDecision` slot other permission-shaped events
            // consult. A host without the channel lowers the verdict
            // onto its generic `decision` slot like any other event, and
            // a ruling an observation-only event cannot spell was
            // already refused by the gate above.
            let verdict_channel = caps.verdict_support(ev) == Support::Supported;
            let mut behavior: Option<&'static str> = None;
            match rsp.decision {
                Decision::Block => {
                    if ev == HookEvent::PermissionRequest && verdict_channel {
                        behavior = Some("deny");
                    } else {
                        o.insert("decision".into(), "block".into());
                    }
                    if !rsp.reasons.is_empty() {
                        o.insert("reason".into(), rsp.reasons.join("\n").into());
                    }
                }
                Decision::Approve => {
                    if ev == HookEvent::PermissionRequest && verdict_channel {
                        behavior = Some("allow");
                    } else {
                        o.insert("decision".into(), "approve".into());
                    }
                }
                Decision::Defer => {
                    if ev == HookEvent::PermissionRequest {
                        return Err(vec![format!(
                            "{harness} PermissionRequest answers allow/deny only — refusing to emit defer"
                        )]);
                    }
                    o.insert("decision".into(), "defer".into());
                    if !rsp.reasons.is_empty() {
                        o.insert("reason".into(), rsp.reasons.join("\n").into());
                    }
                }
                // Escalation lowers onto the native review channel: the
                // dialect's `permissionDecision: "ask"` inside
                // hookSpecificOutput — the documented field the host's
                // permission machinery actually consults. That channel
                // exists only on events with a pending action; anywhere
                // else a forward would be recorded as delivered while the
                // host simply proceeds, so emission refuses instead. The
                // validator identity and context ride the reason and the
                // structured hso slots so the caller can tell "ask the
                // user" apart from "hand off to an external validator" and
                // take over the escalation itself.
                Decision::Forward => {
                    // PermissionRequest has no external-review channel —
                    // the pending question itself is the host's ask, and
                    // abstaining collapses to asking the user, not the
                    // declared validator.
                    if !matches!(
                        ev,
                        HookEvent::PreToolUse | HookEvent::PreShellExec | HookEvent::PreMcpExec
                    ) {
                        return Err(vec![format!(
                            "forward has no native review channel on {harness} {ev:?} — refusing to emit"
                        )]);
                    }
                    let mut reason = rsp.reasons.clone();
                    reason.extend(
                        rsp.forwards
                            .iter()
                            .map(|f| format!("[forward] {}", f.validator)),
                    );
                    // The dialect's review verdict the host permission
                    // machinery consults, plus the structured hso slots
                    // a caller reading the contract back can take over.
                    o.insert("decision".into(), "ask".into());
                    let joined = reason.join("\n");
                    if !joined.is_empty() {
                        o.insert("reason".into(), joined.clone().into());
                    }
                    forward_review = Some(joined);
                }
                Decision::None => {}
            }
            if !rsp.system.is_empty() && !system_as_context {
                o.insert("systemMessage".into(), rsp.system.join("\n").into());
            }
            if !rsp.followups.is_empty() && !followup_as_context {
                o.insert("followup_message".into(), rsp.followups.join("\n").into());
            }
            // hookSpecificOutput always carries the event name, even on a
            // pass-through — hosts expect it populated unconditionally.
            let mut hso = Map::new();
            hso.insert("hookEventName".into(), caps.event_name(ev).into());
            if let Some(behavior) = behavior {
                // PermissionRequest's native verdict object — `behavior`
                // the host acts on, `message` the documented reason slot.
                let mut decision = Map::new();
                decision.insert("behavior".into(), behavior.into());
                if !rsp.reasons.is_empty() {
                    decision.insert("message".into(), rsp.reasons.join("\n").into());
                }
                hso.insert("decision".into(), Value::Object(decision));
            }
            if let Some(reason) = &forward_review {
                // The native review verdict plus every validator the
                // response escalated to — structured, so a caller that
                // takes over the handoff keeps the validators and their
                // contexts, not just the rendered reason text.
                hso.insert("permissionDecision".into(), "ask".into());
                if !reason.is_empty() {
                    hso.insert("permissionDecisionReason".into(), reason.clone().into());
                }
                hso.insert(
                    "forwards".into(),
                    Value::Array(
                        rsp.forwards
                            .iter()
                            .map(|f| {
                                let mut t = Map::new();
                                t.insert("validator".into(), f.validator.clone().into());
                                if let Some(context) = &f.context {
                                    t.insert("context".into(), context.clone());
                                }
                                Value::Object(t)
                            })
                            .collect(),
                    ),
                );
            }
            if !contexts.is_empty() {
                hso.insert("additionalContext".into(), contexts.join("\n\n").into());
            }
            if !rsp.patch.is_empty() {
                hso.insert("updatedInput".into(), Value::Object(rsp.patch.clone()));
            }
            if !rsp.defers.is_empty() {
                let resume = if rsp.defers.len() == 1 {
                    rsp.defers[0].clone()
                } else {
                    Value::Array(rsp.defers.clone())
                };
                hso.insert("resume".into(), resume);
            }
            if let Some(first) = rsp.forwards.first() {
                hso.insert("validator".into(), first.validator.clone().into());
            }
            o.insert("hookSpecificOutput".into(), Value::Object(hso));
            Value::Object(o)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    // `json` is test-only.

    fn rsp(f: impl FnOnce(&mut Response)) -> Response {
        let mut r = Response::default();
        f(&mut r);
        r
    }

    #[test]
    fn devin_block_plus_context_emits_the_real_contract() {
        let r = rsp(|r| {
            r.decision = Decision::Block;
            r.reasons.push("no".into());
            r.contexts.push("ctx".into());
        });
        let out = emit("devin", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["decision"], "block");
        assert_eq!(out["reason"], "no");
        assert_eq!(out["hookSpecificOutput"]["additionalContext"], "ctx");
    }

    #[test]
    fn unsupported_and_unknown_kinds_refuse_the_wire() {
        // Cursor's RewriteInput is Unknown — emission must refuse, not drop.
        let r = rsp(|r| {
            r.patch.insert("k".into(), json!(1));
        });
        let err = emit("cursor", HookEvent::PreToolUse, &r).unwrap_err();
        assert!(err[0].contains("unprobed")); // Theorem 4
    }

    #[test]
    fn partial_followup_lowers_onto_the_context_channel() {
        let r = rsp(|r| r.followups.push("fix the lint".into()));
        let out = emit("devin", HookEvent::Stop, &r).unwrap();
        assert_eq!(
            out["hookSpecificOutput"]["additionalContext"],
            "[followup] fix the lint"
        );
    }

    #[test]
    fn cursor_uses_the_flat_continue_contract() {
        let r = rsp(|r| {
            r.followups.push("keep going".into());
        });
        let out = emit("cursor", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["continue"], true);
        assert_eq!(out["followup_message"], "keep going");
    }

    #[test]
    fn cursor_system_message_folds_into_contexts() {
        // SystemMessage is Partial on cursor — carried on the context
        // channel instead of being dropped (Theorem 4's recorded lowering).
        let r = rsp(|r| r.system.push("heads up".into()));
        let out = emit("cursor", HookEvent::SessionStart, &r).unwrap();
        assert_eq!(out["additional_context"], "[system] heads up");
    }

    #[test]
    fn opencode_followup_reaches_the_wire() {
        // Followup=S on opencode — the generic arm must emit it, not drop.
        let r = rsp(|r| r.followups.push("continue please".into()));
        let out = emit("opencode", HookEvent::Idle, &r).unwrap();
        assert_eq!(out["followup_message"], "continue please");
    }

    #[test]
    fn antigravity_uses_the_injectsteps_contract() {
        // The harness's own shape — contexts become ephemeralMessage steps.
        let r = rsp(|r| r.contexts.push("remember this".into()));
        let out = emit("antigravity", HookEvent::UserPromptSubmit, &r).unwrap();
        assert_eq!(out["injectSteps"][0]["ephemeralMessage"], "remember this");
    }

    #[test]
    fn antigravity_pretool_uses_the_decision_contract() {
        let r = rsp(|r| {
            r.decision = Decision::Block;
            r.reasons.push("no".into());
            r.contexts.push("ctx".into());
            r.patch.insert("CommandLine".into(), json!("ls"));
        });
        let out = emit("antigravity", HookEvent::PreToolUse, &r).unwrap();
        assert_eq!(out["decision"], "deny");
        assert!(out["reason"].as_str().unwrap().contains("ctx"));
        assert_eq!(out["overwrite"]["CommandLine"], "ls");
        // Contexts carry on reason — never silently dropped.
        let r = rsp(|r| r.decision = Decision::Approve);
        let out = emit("antigravity", HookEvent::PreToolUse, &r).unwrap();
        assert_eq!(out["decision"], "allow");
        // None abstains — never an affirmative allow the program didn't state.
        let abstain = emit("antigravity", HookEvent::PreToolUse, &Response::default()).unwrap();
        assert!(abstain.get("decision").is_none());
    }

    #[test]
    fn antigravity_pretool_reason_lists_each_intent_once() {
        // Followup is Partial → folded into contexts upstream; the wire arm
        // must not extend reason with raw followups a second time.
        let r = rsp(|r| {
            r.decision = Decision::Block;
            r.followups.push("try again".into());
        });
        let out = emit("antigravity", HookEvent::PreToolUse, &r).unwrap();
        let reason = out["reason"].as_str().unwrap();
        assert_eq!(reason.matches("[followup] try again").count(), 1);
    }

    #[test]
    fn antigravity_posttool_refuses_expressive_intents() {
        // Spec accepts only `{}` — a context request must not reach the wire.
        let r = rsp(|r| r.contexts.push("note".into()));
        assert!(emit("antigravity", HookEvent::PostToolUse, &r).is_err());
        // Every un-carriable field refuses — a Block decision must not
        // silently collapse to {} while intents commit.
        for r in [
            rsp(|r| r.decision = Decision::Block),
            rsp(|r| r.decision = Decision::Approve),
            rsp(|r| r.reasons.push("why".into())),
            rsp(|r| {
                r.patch.insert("CommandLine".into(), json!("ls"));
            }),
            rsp(|r| r.followups.push("again".into())),
            rsp(|r| r.system.push("sys".into())),
        ] {
            assert!(emit("antigravity", HookEvent::PostToolUse, &r).is_err());
        }
        assert_eq!(
            emit("antigravity", HookEvent::PostToolUse, &Response::default()).unwrap(),
            json!({})
        );
    }

    #[test]
    fn antigravity_stop_continue_maps_block() {
        let r = rsp(|r| {
            r.decision = Decision::Block;
            r.reasons.push("tests running".into());
        });
        let out = emit("antigravity", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["decision"], "continue");
        assert_eq!(out["reason"], "tests running");
        assert_eq!(
            emit("antigravity", HookEvent::Stop, &Response::default()).unwrap()["decision"],
            "stop"
        );
    }

    #[test]
    fn antigravity_stop_approve_is_translation_not_collapse() {
        // Approving on Stop permits the pending transition — and the pending
        // action is stopping, so "stop" is its faithful wire form. Refusing
        // here would reject the program's legitimate approval, not protect a
        // semantic the contract could never carry.
        let r = rsp(|r| r.decision = Decision::Approve);
        let out = emit("antigravity", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["decision"], "stop");
        // An approve that also asks for context still refuses: the context
        // is a real intent and Stop has no channel for it — the approve arm
        // is no back door around un-carriable fields.
        let r = rsp(|r| {
            r.decision = Decision::Approve;
            r.contexts.push("note".into());
        });
        assert!(emit("antigravity", HookEvent::Stop, &r).is_err());
    }

    #[test]
    fn antigravity_stop_shim_side_intents_are_not_wire_gated() {
        // Journal/Spawn are performed by the ahe shim itself, not the wire
        // contract — a host with no journal channel can still record them.
        // Before the gate fix this response was refused wholesale: the
        // approval was neither emitted nor recorded.
        let r = rsp(|r| {
            r.decision = Decision::Approve;
            r.journal.push((
                "approvals.jsonl".into(),
                Map::from_iter([("event".into(), Value::from("stop"))]),
            ));
            r.spawns.push(vec!["/usr/bin/true".into()]);
        });
        let out = emit("antigravity", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["decision"], "stop");
    }

    #[test]
    fn antigravity_stop_refuses_un_carriable_intents() {
        // "stop" carries the decision alone — an inject or overwrite without
        // a block decision has no channel and must not collapse to {}.
        for r in [
            rsp(|r| r.contexts.push("note".into())),
            rsp(|r| r.reasons.push("why".into())),
            rsp(|r| {
                r.patch.insert("CommandLine".into(), json!("ls"));
            }),
        ] {
            assert!(emit("antigravity", HookEvent::Stop, &r).is_err());
        }
    }

    #[test]
    fn forward_lowers_onto_claude_ask_with_the_validator_named() {
        // Claude's documented escalation verdict is `ask` — the validator
        // identity rides the reason channel and the structured hso slot so
        // a child contract reading it back keeps the target.
        let r = rsp(|r| {
            r.decision = Decision::Forward;
            r.reasons.push("needs review".into());
            r.forwards.push(crate::eval::ForwardTarget {
                validator: "policy-svc".into(),
                context: None,
            });
        });
        // PreToolUse is the permissionDecision surface — PermissionRequest
        // reads `hso.decision.behavior` and has no review channel, so a
        // forward there refuses (covered by the refusal test below).
        let out = emit("claude", HookEvent::PreToolUse, &r).unwrap();
        assert_eq!(out["decision"], "ask");
        let reason = out["reason"].as_str().unwrap();
        assert!(reason.contains("needs review"));
        assert!(reason.contains("[forward] policy-svc"));
        assert_eq!(out["hookSpecificOutput"]["validator"], "policy-svc");
    }

    #[test]
    fn defer_and_forward_refuse_where_the_matrix_cannot_vouch() {
        // Unprobed (cursor/devin) and closed-domain (antigravity/dsh)
        // harnesses must refuse — never emit a made-up verdict spelling.
        for r in [
            rsp(|r| {
                r.decision = Decision::Defer;
                r.defers.push(json!({"t": 1}));
            }),
            rsp(|r| {
                r.decision = Decision::Forward;
                r.forwards.push(crate::eval::ForwardTarget {
                    validator: "v".into(),
                    context: None,
                });
            }),
        ] {
            for (harness, ev) in [
                ("devin", HookEvent::PreToolUse),
                ("cursor", HookEvent::PreToolUse),
                ("antigravity", HookEvent::PreToolUse),
                // The native verdict channel is allow/deny only — no
                // defer, no external review handoff.
                ("claude", HookEvent::PermissionRequest),
                ("dsh", HookEvent::PreToolUse),
            ] {
                assert!(
                    emit(harness, ev, &r).is_err(),
                    "{harness} must refuse {:?}",
                    r.decision
                );
            }
        }
    }

    #[test]
    fn context_rides_only_events_with_a_context_channel() {
        // `hookSpecificOutput.additionalContext` is an event-specific
        // contract: SessionStart documents it, SessionEnd discards every
        // output field — the same text must deliver on one and refuse on
        // the other rather than claim a channel that does not exist.
        let r = rsp(|r| r.contexts.push("remember this".into()));
        let out = emit("claude", HookEvent::SessionStart, &r).unwrap();
        assert_eq!(
            out["hookSpecificOutput"]["additionalContext"],
            "remember this"
        );
        let err = emit("claude", HookEvent::SessionEnd, &r).unwrap_err();
        assert!(err[0].contains("unsupported"));
        // Copilot documents the channel on sessionStart/subagentStart —
        // at the top level of the response, not nested under
        // `hookSpecificOutput`.
        let out = emit("copilot", HookEvent::SessionStart, &r).unwrap();
        assert_eq!(out["additionalContext"], "remember this");
        assert!(out.get("hookSpecificOutput").is_none());
        let out = emit("copilot", HookEvent::SubagentStart, &r).unwrap();
        assert_eq!(out["additionalContext"], "remember this");
        emit("copilot", HookEvent::SessionEnd, &r).unwrap_err();
    }

    #[test]
    fn permission_request_verdicts_follow_the_events_own_channel() {
        // Codex's PermissionRequest schema documents
        // `hookSpecificOutput.decision.behavior` {allow, deny} — the
        // harness-wide Approve cell is unprobed only because that
        // channel is per-event, and verdict_events carries it.
        let allow = emit(
            "codex",
            HookEvent::PermissionRequest,
            &rsp(|r| r.decision = Decision::Approve),
        )
        .unwrap();
        assert_eq!(allow["hookSpecificOutput"]["decision"]["behavior"], "allow");
        let deny = emit(
            "codex",
            HookEvent::PermissionRequest,
            &rsp(|r| r.decision = Decision::Block),
        )
        .unwrap();
        assert_eq!(deny["hookSpecificOutput"]["decision"]["behavior"], "deny");

        // Kimi's PermissionRequest is observation-only — a verdict
        // emitted for it would report a ruling the host never applies.
        for r in [
            rsp(|r| r.decision = Decision::Block),
            rsp(|r| r.decision = Decision::Approve),
        ] {
            assert!(
                emit("kimi", HookEvent::PermissionRequest, &r).is_err(),
                "kimi must refuse {:?} on PermissionRequest",
                r.decision
            );
        }
        // Observation itself is unaffected — an abstention emits.
        assert!(emit("kimi", HookEvent::PermissionRequest, &Response::default()).is_ok());

        // A host without the channel lowers onto its generic decision
        // slot — devin's documented `decision: block/approve` contract,
        // not a copied claude spelling.
        let out = emit(
            "devin",
            HookEvent::PermissionRequest,
            &rsp(|r| r.decision = Decision::Block),
        )
        .unwrap();
        assert_eq!(out["decision"], "block");
        assert!(out["hookSpecificOutput"].get("decision").is_none());
    }

    #[test]
    fn outranked_defer_payloads_do_not_gate_a_block() {
        // A recorded defer loses the join to block; the delivered verdict is
        // block — carriable on devin — so emission succeeds and the recorded
        // resume payload rides hso for the caller that reads it.
        let r = rsp(|r| {
            r.decision = Decision::Block;
            r.reasons.push("denied".into());
            r.defers.push(json!({"resume": "later"}));
        });
        let out = emit("devin", HookEvent::PreToolUse, &r).unwrap();
        assert_eq!(out["decision"], "block");
        assert_eq!(
            out["hookSpecificOutput"]["resume"],
            json!({"resume": "later"})
        );
    }

    #[test]
    fn antigravity_invocation_refuses_un_carriable_intents() {
        // injectSteps is the only channel: decisions (except PostInvocation's
        // terminationBehavior) and overwrite refuse; unwired events refuse.
        for (ev, r) in [
            (
                HookEvent::UserPromptSubmit,
                rsp(|r| r.decision = Decision::Block),
            ),
            (
                HookEvent::UserPromptSubmit,
                rsp(|r| r.decision = Decision::Approve),
            ),
            (
                HookEvent::PostAgentResponse,
                rsp(|r| r.decision = Decision::Approve),
            ),
            (
                HookEvent::UserPromptSubmit,
                rsp(|r| {
                    r.patch.insert("CommandLine".into(), json!("ls"));
                }),
            ),
            // SessionStart carries injectSteps but nothing else — a
            // prompt-only PreToolUse folds context into `reason`, which
            // the contract only accepts alongside a decision.
            (
                HookEvent::PreToolUse,
                rsp(|r| r.contexts.push("note".into())),
            ),
            (
                HookEvent::SessionStart,
                rsp(|r| r.decision = Decision::Block),
            ),
        ] {
            assert!(emit("antigravity", ev, &r).is_err());
        }
    }

    #[test]
    fn antigravity_postinvocation_carries_termination() {
        let r = rsp(|r| r.decision = Decision::Block);
        let out = emit("antigravity", HookEvent::PostAgentResponse, &r).unwrap();
        assert_eq!(out["terminationBehavior"], "force_continue");
    }

    #[test]
    fn system_message_is_gated_and_emitted() {
        let r = rsp(|r| r.system.push("note".into()));
        let out = emit("devin", HookEvent::Stop, &r).unwrap();
        assert_eq!(out["systemMessage"], "note");
    }
}
