//! Host-independent structured conclusion for one `ahe run` invocation.
//!
//! The harness contract on stdout is host-shaped: a generic family says
//! `decision: block`, cursor says `continue: false`, antigravity says
//! `decision: deny`. A caller that delegates hook evaluation (A4AA) should
//! not have to infer those shapes — or the process exit status — to learn
//! whether the hook blocked and why. [`Verdict`] is the same conclusion in
//! one versioned document, written atomically when `--verdict PATH` is given.
//!
//! `decision` describes what AHE actually delivered. A refused emission or a
//! timed-out invocation delivers nothing, so its verdict decision is `none`
//! even when the program intended to block; `emitted`, `timed_out` and
//! `violations` preserve that distinction. The program's reasons remain in
//! `reasons` either way, so a caller never loses the structured explanation.

use crate::eval::{Decision, ForwardTarget, Response};
use crate::HookEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Schema marker for consumers that need to version the document.
pub const SCHEMA: &str = "ahe.verdict.v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// [`SCHEMA`] — a stable discriminator, not a free-form version field.
    pub schema: String,
    pub harness: String,
    pub event: HookEvent,
    /// The program path the host supplied; absent when the caller embeds the
    /// library and has no path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub session: String,
    /// What reached the host: `block`, `approve`, or `none`.
    pub decision: Decision,
    /// `decision == block` — the convenience boolean callers gate on.
    pub blocked: bool,
    /// The program's structured reasons, in response order.
    pub reasons: Vec<String>,
    /// Evaluation violations, emitter refusals and timeout diagnostics.
    pub violations: Vec<String>,
    /// Opaque host-resume payloads carried by `defer` rulings, in response
    /// order. Present even when a stronger verdict outranked the defer —
    /// the caller may still need the recorded payload.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defers: Vec<Value>,
    /// External-validator escalations carried by `forward` rulings — the
    /// targets the host should dispatch, in response order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<ForwardTarget>,
    /// Whether a host contract was emitted on stdout.
    pub emitted: bool,
    /// Whether the invocation's wall-clock budget expired.
    pub timed_out: bool,
    /// The requested invocation budget, when one was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// The exact host contract on stdout, for callers that forward it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<Value>,
}

impl Verdict {
    /// Build the conclusion for one evaluated invocation.
    ///
    /// `emitted` is the caller's decision: a refused emission or timeout
    /// passes `false`, which forces `decision = none` because nothing was
    /// delivered. The program's intended decision stays recoverable from
    /// `reasons`/`violations` and the recorded contract is only present when
    /// it was actually emitted.
    pub fn from_response(
        harness: &str,
        event: HookEvent,
        program: Option<&str>,
        session: &str,
        rsp: &Response,
        emitted: bool,
        contract: Option<Value>,
    ) -> Self {
        let decision = if emitted {
            rsp.decision
        } else {
            Decision::None
        };
        Self {
            schema: SCHEMA.into(),
            harness: harness.into(),
            event,
            program: program.map(str::to_owned),
            session: session.into(),
            decision,
            blocked: decision == Decision::Block,
            reasons: rsp.reasons.clone(),
            violations: rsp.violations.clone(),
            defers: rsp.defers.clone(),
            forwards: rsp.forwards.clone(),
            emitted,
            timed_out: rsp.timed_out,
            timeout_ms: None,
            contract,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepted_block_keeps_the_structured_reason_and_contract() {
        let rsp = Response {
            decision: Decision::Block,
            reasons: vec!["rm -rf is denied".into()],
            ..Default::default()
        };
        let verdict = Verdict::from_response(
            "devin",
            HookEvent::PreToolUse,
            Some("guard.json"),
            "s1",
            &rsp,
            true,
            Some(json!({"decision": "block"})),
        );
        assert_eq!(verdict.schema, SCHEMA);
        assert_eq!(verdict.decision, Decision::Block);
        assert!(verdict.blocked);
        assert!(verdict.emitted);
        assert!(!verdict.timed_out);
        assert_eq!(verdict.reasons, ["rm -rf is denied"]);
        assert_eq!(verdict.contract.unwrap()["decision"], "block");
    }

    #[test]
    fn defer_and_forward_payloads_reach_the_document() {
        let rsp = Response {
            decision: Decision::Forward,
            defers: vec![json!({"resume": "token-9"})],
            forwards: vec![ForwardTarget {
                validator: "policy-svc".into(),
                context: Some(json!({"arg": 1})),
            }],
            ..Default::default()
        };
        let verdict =
            Verdict::from_response("devin", HookEvent::PreToolUse, None, "s1", &rsp, true, None);
        let wire = serde_json::to_value(&verdict).unwrap();
        assert_eq!(wire["decision"], "forward");
        assert_eq!(wire["defers"], json!([{"resume": "token-9"}]));
        assert_eq!(
            wire["forwards"],
            json!([{"validator": "policy-svc", "context": {"arg": 1}}])
        );
        // Empty payload channels stay absent — the document does not grow
        // noise for the common approve/block case.
        let quiet = Verdict::from_response(
            "devin",
            HookEvent::PreToolUse,
            None,
            "s1",
            &Response::default(),
            true,
            None,
        );
        let wire = serde_json::to_value(&quiet).unwrap();
        assert!(wire.get("defers").is_none());
        assert!(wire.get("forwards").is_none());
    }

    #[test]
    fn refused_emission_delivers_nothing_but_keeps_the_intent() {
        let rsp = Response {
            decision: Decision::Block,
            reasons: vec!["would have blocked".into()],
            violations: vec!["Block unprobed on dsh — refusing to emit".into()],
            ..Default::default()
        };
        let verdict =
            Verdict::from_response("dsh", HookEvent::PreToolUse, None, "s1", &rsp, false, None);
        assert_eq!(verdict.decision, Decision::None);
        assert!(!verdict.blocked);
        assert!(!verdict.emitted);
        assert_eq!(verdict.reasons, ["would have blocked"]);
        assert!(verdict.violations[0].contains("refusing to emit"));
        // The document is machine-readable with the versioned discriminator.
        let wire = serde_json::to_value(&verdict).unwrap();
        assert_eq!(wire["schema"], SCHEMA);
        assert_eq!(wire["decision"], "none");
        assert!(wire.get("program").is_none());
        assert!(wire.get("contract").is_none());
    }

    #[test]
    fn timeout_is_fail_open_with_the_budget_recorded() {
        let rsp = Response {
            timed_out: true,
            violations: vec!["invocation deadline exceeded".into()],
            ..Default::default()
        };
        let mut verdict =
            Verdict::from_response("claude", HookEvent::Stop, None, "s1", &rsp, false, None);
        verdict.timeout_ms = Some(250);
        assert!(verdict.timed_out);
        assert!(!verdict.emitted);
        assert_eq!(verdict.decision, Decision::None);
        assert_eq!(serde_json::to_value(&verdict).unwrap()["timeout_ms"], 250);
    }

    #[test]
    fn decision_wire_names_match_the_dsl_vocabulary() {
        for (decision, name) in [
            (Decision::None, "none"),
            (Decision::Approve, "approve"),
            (Decision::Defer, "defer"),
            (Decision::Forward, "forward"),
            (Decision::Block, "block"),
        ] {
            assert_eq!(serde_json::to_value(decision).unwrap(), name);
            assert_eq!(decision.as_str(), name);
        }
    }
}
