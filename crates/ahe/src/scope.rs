//! Programmable scope checks — caller-mounted declarative constraints.
//!
//! The scope engine is an orthogonal mechanism: it carries no business
//! policy. A caller mounts rules that declare predicates over the three
//! interception dimensions — tool name, a payload path field, and an
//! arbitrary argument expression — plus the [`ScopeVerdict`] that applies
//! when every declared predicate holds. `on_unevaluable` is the caller's
//! own degradation rule for predicates that cannot be evaluated (a missing
//! `tool_name`, an absent path field, an ill-typed argument expression);
//! without it the rule abstains.
//!
//! Rules contribute to one [`Response`], so scope rulings join the same
//! merge monoid as program handlers — a mounted deny still outranks a
//! program's approve, and `emit` refuses whatever the harness cannot
//! carry. Whether a harness can evaluate a dimension at all is declared
//! per host in [`crate::caps::ScopeCaps`].

use crate::eval::{self, Decision, ForwardTarget, Response, State};
use crate::model::{Expr, Text};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The ruling one matched scope rule contributes — the same four verdict
/// families as the DSL decision primitives. Payloads are expressions so a
/// defer's resume token or a forward's context can be computed from the
/// event; the engine still never interprets them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScopeVerdict {
    /// Explicitly permit the pending action.
    Allow,
    /// Refuse it; `reason` is shown to the agent.
    Deny { reason: Text },
    /// Suspend it; `resume` is the opaque host-resume payload.
    Defer { resume: Expr },
    /// Escalate the decision to an external validator.
    Forward {
        validator: Expr,
        #[serde(default)]
        context: Option<Expr>,
    },
}

/// The path predicate: `re` applied to the dotted payload field `field`
/// (e.g. `tool_input.file_path`). A missing or non-string field makes the
/// predicate unevaluable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathPredicate {
    pub field: String,
    pub re: String,
}

/// One mounted constraint. Every declared predicate must hold for
/// `verdict` to apply — the dimensions conjoin, never disjoin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeRule {
    pub name: String,
    /// Regex over `payload.tool_name` — the tool dimension.
    #[serde(default)]
    pub tool: Option<String>,
    /// Path dimension — a regex over an arbitrary payload field.
    #[serde(default)]
    pub path: Option<PathPredicate>,
    /// Argument dimension — any DSL expression over the payload and session
    /// state; callers mount arbitrary argument predicates with no new syntax.
    #[serde(default)]
    pub args: Option<Expr>,
    /// The ruling contributed when every declared predicate holds.
    pub verdict: ScopeVerdict,
    /// The caller-declared degradation rule: the ruling contributed when a
    /// declared predicate cannot be evaluated. Absent → the rule abstains.
    #[serde(default)]
    pub on_unevaluable: Option<ScopeVerdict>,
}

/// A mounted rule set — the JSON form is `{"rules": […]}`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default)]
    pub rules: Vec<ScopeRule>,
}

impl Scope {
    pub fn from_json(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }

    /// Mount one caller-supplied rule; rules evaluate in mount order.
    pub fn mount(&mut self, rule: ScopeRule) {
        self.rules.push(rule);
    }

    /// Fold every mounted rule into one response — the caller merges it
    /// into the program's response or emits it directly.
    pub fn evaluate(&self, p: &Value, s: &State) -> Response {
        let mut rsp = Response::default();
        for rule in &self.rules {
            if let Some(verdict) = rule_outcome(rule, p, s, &mut rsp.violations) {
                apply(verdict, p, s, &mut rsp);
            }
        }
        rsp
    }
}

/// A predicate's three-valued result. `Unevaluable` is distinct from a
/// miss: the rule cannot tell whether the dimension matches, which is what
/// `on_unevaluable` exists to answer.
enum Predicate {
    Holds,
    Misses,
    Unevaluable(String),
}

fn re_match(re: &str, on: &str, dim: &str) -> Predicate {
    match regex::Regex::new(re) {
        Ok(re) if re.is_match(on) => Predicate::Holds,
        Ok(_) => Predicate::Misses,
        Err(e) => Predicate::Unevaluable(format!("{dim}: invalid regex {re:?}: {e}")),
    }
}

fn tool_predicate(re: &str, p: &Value) -> Predicate {
    let Some(tool) = eval::lookup(p, "tool_name").and_then(Value::as_str) else {
        return Predicate::Unevaluable("tool: payload carries no tool_name".into());
    };
    re_match(re, tool, "tool")
}

fn path_predicate(pred: &PathPredicate, p: &Value) -> Predicate {
    let Some(value) = eval::lookup(p, &pred.field).and_then(Value::as_str) else {
        return Predicate::Unevaluable(format!("path: field {:?} is absent", pred.field));
    };
    re_match(&pred.re, value, "path")
}

fn args_predicate(e: &Expr, p: &Value, s: &State) -> Predicate {
    let mut violations = Vec::new();
    let v = eval::eval(e, p, s, &mut violations);
    if !violations.is_empty() {
        return Predicate::Unevaluable(format!("args: {}", violations.join("; ")));
    }
    if eval::truthy(&v) {
        Predicate::Holds
    } else {
        Predicate::Misses
    }
}

/// The ruling a rule contributes: its `verdict` when every declared
/// predicate holds, its `on_unevaluable` when one could not be evaluated,
/// or abstention. A definite miss on any dimension settles the
/// conjunction — degradation answers *unknown*, not *false*.
fn rule_outcome<'a>(
    rule: &'a ScopeRule,
    p: &Value,
    s: &State,
    violations: &mut Vec<String>,
) -> Option<&'a ScopeVerdict> {
    let mut unevaluable = Vec::new();
    let declared = [
        rule.tool.as_ref().map(|re| tool_predicate(re, p)),
        rule.path.as_ref().map(|pred| path_predicate(pred, p)),
        rule.args.as_ref().map(|e| args_predicate(e, p, s)),
    ];
    for pred in declared.into_iter().flatten() {
        match pred {
            Predicate::Misses => return None,
            Predicate::Unevaluable(why) => unevaluable.push(why),
            Predicate::Holds => {}
        }
    }
    if unevaluable.is_empty() {
        return Some(&rule.verdict);
    }
    violations.push(format!(
        "scope rule {:?}: unevaluable predicate(s): {}",
        rule.name,
        unevaluable.join("; ")
    ));
    rule.on_unevaluable.as_ref()
}

fn apply(verdict: &ScopeVerdict, p: &Value, s: &State, rsp: &mut Response) {
    match verdict {
        ScopeVerdict::Allow => rsp.decision = rsp.decision.max(Decision::Approve),
        ScopeVerdict::Deny { reason } => {
            rsp.decision = Decision::Block;
            rsp.reasons
                .push(eval::eval_text(reason, p, s, &mut rsp.violations));
        }
        ScopeVerdict::Defer { resume } => {
            rsp.decision = rsp.decision.max(Decision::Defer);
            let payload = eval::eval(resume, p, s, &mut rsp.violations);
            rsp.defers.push(payload);
        }
        ScopeVerdict::Forward { validator, context } => {
            rsp.decision = rsp.decision.max(Decision::Forward);
            let validator = match eval::eval(validator, p, s, &mut rsp.violations) {
                Value::String(t) => t,
                other => other.to_string(),
            };
            let context = context
                .as_ref()
                .map(|c| eval::eval(c, p, s, &mut rsp.violations));
            rsp.forwards.push(ForwardTarget { validator, context });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eval_scope(rules: &str, payload: Value) -> Response {
        let scope = Scope::from_json(&format!("{{\"rules\":{rules}}}")).expect("scope parses");
        scope.evaluate(&payload, &State::default())
    }

    #[test]
    fn all_four_verdict_families_are_mountable() {
        let rules = r#"[
            {"name":"allow","tool":"read","verdict":{"op":"allow"}},
            {"name":"deny","tool":"write","verdict":{"op":"deny","reason":"no writes"}},
            {"name":"hold","tool":"exec","verdict":{"op":"defer","resume":{"op":"lit","v":{"until":"review"}}}},
            {"name":"esc","tool":"deploy","verdict":{"op":"forward","validator":{"op":"lit","v":"policy-svc"},"context":{"op":"payload","path":"tool_input"}}}
        ]"#;
        let p = |tool: &str| json!({"tool_name": tool, "tool_input": {"cmd": "x"}});
        assert_eq!(eval_scope(rules, p("read")).decision, Decision::Approve);
        let deny = eval_scope(rules, p("write"));
        assert_eq!(deny.decision, Decision::Block);
        assert_eq!(deny.reasons, ["no writes"]);
        let hold = eval_scope(rules, p("exec"));
        assert_eq!(hold.decision, Decision::Defer);
        assert_eq!(hold.defers, [json!({"until": "review"})]);
        let esc = eval_scope(rules, p("deploy"));
        assert_eq!(esc.decision, Decision::Forward);
        assert_eq!(esc.forwards[0].validator, "policy-svc");
        assert_eq!(esc.forwards[0].context, Some(json!({"cmd": "x"})));
    }

    #[test]
    fn the_three_dimensions_conjoin() {
        // Tool + path + args must all hold; a miss on one skips the rule.
        let rules = r#"[
            {"name":"g","tool":"write","path":{"field":"tool_input.path","re":"^/etc/"},
             "args":{"op":"contains","a":{"op":"payload","path":"tool_input.mode"},"b":{"op":"lit","v":"w"}},
             "verdict":{"op":"deny","reason":"system path"}}
        ]"#;
        let p = |path: &str, mode: &str| json!({"tool_name":"write","tool_input":{"path":path,"mode":mode}});
        assert_eq!(
            eval_scope(rules, p("/etc/passwd", "w")).decision,
            Decision::Block
        );
        assert_eq!(eval_scope(rules, p("/tmp/x", "w")).decision, Decision::None);
        assert_eq!(eval_scope(rules, p("/etc/x", "r")).decision, Decision::None);
        assert_eq!(
            eval_scope(
                rules,
                json!({"tool_name":"read","tool_input":{"path":"/etc/x","mode":"w"}})
            )
            .decision,
            Decision::None
        );
    }

    #[test]
    fn caller_declared_degradation_fires_on_unevaluable_predicates() {
        // No tool_name in the payload: the escalate-on-unknown rule degrades
        // to its declared forward, the silent one abstains.
        let rules = r#"[
            {"name":"quiet","tool":"write","verdict":{"op":"deny","reason":"never"}},
            {"name":"loud","tool":"write","verdict":{"op":"deny","reason":"never"},
             "on_unevaluable":{"op":"forward","validator":{"op":"lit","v":"manual-desk"}}}
        ]"#;
        let rsp = eval_scope(rules, json!({"session_id": "s1"}));
        assert_eq!(rsp.decision, Decision::Forward);
        assert_eq!(rsp.forwards[0].validator, "manual-desk");
        assert!(rsp.violations.iter().any(|v| v.contains("\"quiet\"")));
        assert!(rsp.violations.iter().any(|v| v.contains("\"loud\"")));
    }

    #[test]
    fn a_miss_beats_an_unevaluable_dimension() {
        // The conjunction is settled by the tool miss — the absent path
        // field must not trigger the degradation rule.
        let rules = r#"[
            {"name":"g","tool":"write","path":{"field":"tool_input.path","re":"."},
             "verdict":{"op":"deny","reason":"no"},
             "on_unevaluable":{"op":"forward","validator":{"op":"lit","v":"desk"}}}
        ]"#;
        let rsp = eval_scope(rules, json!({"tool_name": "read"}));
        assert_eq!(rsp.decision, Decision::None);
        assert!(rsp.violations.is_empty());
    }

    #[test]
    fn scope_rulings_join_the_response_monoid() {
        // A mounted deny outranks a program's approve through the same join.
        let rules = r#"[{"name":"g","tool":".*","verdict":{"op":"deny","reason":"scoped out"}}]"#;
        let scope = Scope::from_json(&format!("{{\"rules\":{rules}}}")).unwrap();
        let program_rsp = Response {
            decision: Decision::Approve,
            ..Default::default()
        };
        let merged =
            program_rsp.merge(scope.evaluate(&json!({"tool_name":"x"}), &State::default()));
        assert_eq!(merged.decision, Decision::Block);
        assert_eq!(merged.reasons, ["scoped out"]);
    }

    #[test]
    fn mount_order_and_json_round_trip() {
        let mut scope = Scope::default();
        scope.mount(ScopeRule {
            name: "first".into(),
            tool: Some("a".into()),
            path: None,
            args: None,
            verdict: ScopeVerdict::Defer {
                resume: Expr::Lit { v: json!(1) },
            },
            on_unevaluable: None,
        });
        let text = serde_json::to_string(&scope).unwrap();
        let back = Scope::from_json(&text).unwrap();
        assert_eq!(scope, back);
        let rsp = back.evaluate(&json!({"tool_name":"a"}), &State::default());
        assert_eq!(rsp.decision, Decision::Defer);
        assert_eq!(rsp.defers, [json!(1)]);
    }
}
