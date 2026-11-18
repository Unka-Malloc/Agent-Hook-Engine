//! The DSL program model — the typed form every hook program lowers to.
//!
//! Programs serialize as JSON: `{"name": ..., "handlers": [{"on": <event>,
//! "matcher": <tool-name regex>, "steps": [<step>...]}]}`. Steps and
//! conditions are `{"op": <name>, ...}` objects — one uniform tag style.

use crate::HookEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    pub name: String,
    #[serde(default)]
    pub handlers: Vec<Handler>,
}

impl Program {
    pub fn from_json(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Handler {
    pub on: HookEvent,
    /// Tool-name regex restricting tool events; absent matches all.
    #[serde(default)]
    pub matcher: Option<String>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

/// One primitive step. Action steps map to [`crate::ActionKind`] kinds;
/// state and control steps are engine-internal primitives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Step {
    /// Add text to the agent's context.
    Inject { text: Text },
    /// Refuse the pending action; `reason` is shown to the agent.
    Block { reason: Text },
    /// Explicitly allow (permission decisions).
    Approve,
    /// Suspend the pending action. `resume` is an opaque payload the host
    /// uses to resume it later — the engine evaluates and carries it but
    /// never interprets it.
    Defer { resume: Expr },
    /// Escalate the pending decision to an external validator. `validator`
    /// evaluates to the validator's target (a command, URI or service name);
    /// `context` is an optional caller payload handed over verbatim.
    Forward {
        validator: Expr,
        #[serde(default)]
        context: Option<Expr>,
    },
    /// Merge a patch into the tool call's input before it runs.
    Rewrite { patch: Map<String, Value> },
    /// Ask the running agent to perform a follow-up instruction.
    Followup { text: Text },
    /// Detached side-effect process (scan, ingest); never awaited.
    Spawn { argv: Vec<ArgvItem> },
    /// Bounded child process. Default: stdout parses as the hook contract and
    /// merges into this response. With `capture`, stdout parses as plain JSON
    /// stored under that checkpoint key instead (data-returning child).
    Run {
        argv: Vec<ArgvItem>,
        timeout_ms: Option<u64>,
        #[serde(default)]
        capture: Option<String>,
    },
    /// Append one JSON record to a named sink (telemetry). Both sides are
    /// expressions — sink paths and record fields are commonly computed.
    Journal { sink: Expr, fields: Expr },
    /// Write a durable checkpoint value under `key` for this session.
    CheckpointSet { key: String, value: Expr },
    /// Per-session counter mutation. `name` evaluates to the key — dynamic
    /// keys (per command-signature, per file path) are the normal case.
    CounterAdd { name: Expr, delta: Expr },
    /// Set a counter to an explicit value (e.g. reset on success).
    CounterSet { name: Expr, value: Expr },
    /// Push onto a bounded per-session list (recent-signatures deque etc.).
    ListPush {
        key: String,
        value: Expr,
        /// Keep at most this many newest items.
        max: Option<u64>,
    },
    /// Emit a host-facing `systemMessage` (user-visible, not agent context).
    SystemMessage { text: Text },
    /// Run `then` only when `cond` holds.
    When { cond: Expr, then: Vec<Step> },
    /// Run `then` at most once per `key` per session (reminders, dedup).
    Once { key: String, then: Vec<Step> },
}

/// One argv element: a literal string or an expression evaluated to a value
/// (non-strings serialize as compact JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ArgvItem {
    Lit(String),
    Expr(Expr),
}

impl From<&str> for ArgvItem {
    fn from(s: &str) -> Self {
        Self::Lit(s.to_string())
    }
}
impl From<String> for ArgvItem {
    fn from(s: String) -> Self {
        Self::Lit(s)
    }
}

/// Human-facing text: a literal string or an evaluated expression — reminder
/// texts embed computed counts, so a literal-only field can't express them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Text {
    Lit(String),
    Expr(Expr),
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        Self::Lit(s.to_string())
    }
}
impl From<String> for Text {
    fn from(s: String) -> Self {
        Self::Lit(s)
    }
}
impl From<Expr> for Text {
    fn from(e: Expr) -> Self {
        Self::Expr(e)
    }
}

/// A condition or value expression evaluated against the event context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    /// Constant JSON value.
    Lit {
        v: Value,
    },
    /// Field on the event payload; name variants (`camelCase`/`snake_case`)
    /// coalesce at read time. Absent → null.
    Payload {
        path: String,
    },
    /// Durable checkpoint value for this session; null when unset.
    Checkpoint {
        key: String,
    },
    /// Per-session counter value; 0 when unset.
    Counter {
        name: String,
    },
    Env {
        name: String,
    },
    Eq {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Ne {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Lt {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Le {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Gt {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Ge {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Contains {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Matches {
        re: String,
        on: Box<Expr>,
    },
    And {
        args: Vec<Expr>,
    },
    Or {
        args: Vec<Expr>,
    },
    Not {
        arg: Box<Expr>,
    },
    /// Numeric arithmetic on two operands.
    Add {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Sub {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Mul {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Min {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    Max {
        a: Box<Expr>,
        b: Box<Expr>,
    },
    /// Unix epoch seconds (f64).
    Now,
    /// Length of a string (chars), array, or object.
    Len {
        on: Box<Expr>,
    },
    /// First `n` chars of a string.
    Take {
        n: u64,
        on: Box<Expr>,
    },
    /// `re.replace_all(on, with)` — `$1` captures supported.
    Replace {
        re: String,
        with: String,
        on: Box<Expr>,
    },
    /// Last `bytes` of a file, lossy-decoded; "" if unreadable.
    FileTail {
        path: Box<Expr>,
        bytes: Box<Expr>,
    },
    /// String interpolation: `{name}` placeholders filled from `vars`.
    Format {
        template: String,
        vars: std::collections::BTreeMap<String, Expr>,
    },
    /// Build an object from evaluated fields.
    Obj {
        fields: std::collections::BTreeMap<String, Expr>,
    },
    /// Build an array from evaluated items.
    Arr {
        args: Vec<Expr>,
    },
    /// Dotted-path field access on an evaluated value.
    Field {
        on: Box<Expr>,
        path: String,
    },
    /// Number of items in a session list.
    ListLen {
        key: String,
    },
    /// Occurrences of `eq` in a session list.
    ListCount {
        key: String,
        eq: Box<Expr>,
    },
    /// Maximum multiplicity in a session list (repeat-degree).
    ListCountMax {
        key: String,
    },
    /// Last item of a session list, or null.
    ListLast {
        key: String,
    },
    /// Distinct-item count of a session list.
    ListUnique {
        key: String,
    },
    /// First non-null of the args (coalesce across payload spellings).
    First {
        args: Vec<Expr>,
    },
    /// File size in bytes; 0 if unreadable.
    FileSize {
        path: Box<Expr>,
    },
    /// Extract the outermost `{…}` span from a string and parse it
    /// (greedy — intended for a single JSON object embedded in prose).
    JsonExtract {
        on: Box<Expr>,
    },
    /// Sum of counters whose names start with `prefix` (an evaluated
    /// string); when `ge` is given only counters ≥ it contribute, each as
    /// (value + `offset`).
    CounterSum {
        prefix: Box<Expr>,
        ge: Option<Box<Expr>>,
        offset: Option<i64>,
    },
    /// Count of counters whose names start with `prefix`.
    CounterCount {
        prefix: Box<Expr>,
    },
    /// Number of `once` keys fired this session.
    FiredCount,
}

// --------------------------- compiled patterns -----------------------------

/// A borrowed table of pre-compiled `matches`/`replace` patterns, keyed by
/// pattern text. A [`Compiled`] program builds one from the program text;
/// scope rules and lifecycle bindings build their own so an evaluated
/// expression never recompiles at event time and a bad pattern reports the
/// same diagnostic at every use site.
pub struct Patterns<'a> {
    regexes: std::collections::HashMap<&'a str, Result<regex::Regex, String>>,
}

impl<'a> Patterns<'a> {
    /// Compile each distinct pattern once; `Err` entries keep the
    /// diagnostic so the checker and the evaluator report the same string.
    pub fn compile(patterns: impl IntoIterator<Item = &'a str>) -> Self {
        Patterns {
            regexes: patterns
                .into_iter()
                .map(|p| (p, compile_regex(p)))
                .collect(),
        }
    }

    /// No known patterns — a `matches`/`replace` reports "not pre-compiled",
    /// the same refusal a compiled program gives an absent pattern.
    pub fn empty() -> Patterns<'static> {
        Patterns {
            regexes: std::collections::HashMap::new(),
        }
    }

    /// The compiled pattern — `Err` carries the shared diagnostic; `None`
    /// means no compile pass collected this pattern.
    pub(crate) fn expr_regex(&self, re: &str) -> Option<&Result<regex::Regex, String>> {
        self.regexes.get(re)
    }
}

fn compile_regex(pattern: &str) -> Result<regex::Regex, String> {
    regex::Regex::new(pattern).map_err(|e| e.to_string())
}

/// Every `matches`/`replace` pattern text inside one expression.
pub(crate) fn collect_expr<'a>(e: &'a Expr, patterns: &mut std::collections::HashSet<&'a str>) {
    use Expr::*;
    match e {
        Matches { re, on } => {
            patterns.insert(re.as_str());
            collect_expr(on, patterns);
        }
        Replace { re, on, .. } => {
            patterns.insert(re.as_str());
            collect_expr(on, patterns);
        }
        Eq { a, b }
        | Ne { a, b }
        | Lt { a, b }
        | Le { a, b }
        | Gt { a, b }
        | Ge { a, b }
        | Contains { a, b }
        | Add { a, b }
        | Sub { a, b }
        | Mul { a, b }
        | Min { a, b }
        | Max { a, b }
        | FileTail { path: a, bytes: b } => {
            collect_expr(a, patterns);
            collect_expr(b, patterns);
        }
        Not { arg }
        | Len { on: arg }
        | Take { on: arg, .. }
        | JsonExtract { on: arg }
        | FileSize { path: arg }
        | Field { on: arg, .. }
        | ListCount { eq: arg, .. }
        | CounterCount { prefix: arg } => collect_expr(arg, patterns),
        CounterSum { prefix, ge, .. } => {
            collect_expr(prefix, patterns);
            if let Some(ge) = ge {
                collect_expr(ge, patterns);
            }
        }
        And { args } | Or { args } | Arr { args } | First { args } => {
            for a in args {
                collect_expr(a, patterns);
            }
        }
        Format { vars, .. } => {
            for e in vars.values() {
                collect_expr(e, patterns);
            }
        }
        Obj { fields } => {
            for e in fields.values() {
                collect_expr(e, patterns);
            }
        }
        Lit { .. }
        | Payload { .. }
        | Checkpoint { .. }
        | Counter { .. }
        | Env { .. }
        | Now
        | ListLen { .. }
        | ListCountMax { .. }
        | ListLast { .. }
        | ListUnique { .. }
        | FiredCount => {}
    }
}

/// Every `matches`/`replace` pattern text inside one text field.
pub(crate) fn collect_text<'a>(t: &'a Text, patterns: &mut std::collections::HashSet<&'a str>) {
    if let Text::Expr(e) = t {
        collect_expr(e, patterns);
    }
}

fn collect_steps<'a>(steps: &'a [Step], patterns: &mut std::collections::HashSet<&'a str>) {
    for step in steps {
        match step {
            Step::Inject { text }
            | Step::SystemMessage { text }
            | Step::Block { reason: text }
            | Step::Followup { text } => collect_text(text, patterns),
            Step::Spawn { argv } | Step::Run { argv, .. } => {
                for item in argv {
                    if let ArgvItem::Expr(e) = item {
                        collect_expr(e, patterns);
                    }
                }
            }
            Step::Journal { sink, fields } => {
                collect_expr(sink, patterns);
                collect_expr(fields, patterns);
            }
            Step::CheckpointSet { value, .. } | Step::ListPush { value, .. } => {
                collect_expr(value, patterns);
            }
            Step::CounterAdd { name, delta } => {
                collect_expr(name, patterns);
                collect_expr(delta, patterns);
            }
            Step::CounterSet { name, value } => {
                collect_expr(name, patterns);
                collect_expr(value, patterns);
            }
            Step::Defer { resume } => collect_expr(resume, patterns),
            Step::Forward { validator, context } => {
                collect_expr(validator, patterns);
                if let Some(context) = context {
                    collect_expr(context, patterns);
                }
            }
            Step::When { cond, then } => {
                collect_expr(cond, patterns);
                collect_steps(then, patterns);
            }
            Step::Once { then, .. } => collect_steps(then, patterns),
            Step::Rewrite { .. } | Step::Approve => {}
        }
    }
}

// --------------------------- compiled program ------------------------------

/// A program with every static regex already compiled — the checker and
/// the evaluator share these results (and their error strings) instead of
/// each paying the compile cost, so handlers that never run cost nothing
/// extra and a pattern executed repeatedly reuses one `Regex` with its
/// internal allocation reuse intact.
pub struct Compiled<'p> {
    program: &'p Program,
    /// Handler matchers compiled in declaration order, parallel to
    /// `program.handlers`.
    matchers: Vec<Option<Result<regex::Regex, String>>>,
    /// Every `matches`/`replace` pattern in the program, deduplicated by
    /// pattern text — one compile serves every use site.
    pub(crate) patterns: Patterns<'p>,
}

impl Program {
    /// Compile every static pattern the program declares — handler matchers
    /// plus `matches`/`replace` expressions — once, up front. Pass the result
    /// to [`crate::check::check_program`] and [`crate::eval::run_program`].
    pub fn compile(&self) -> Compiled<'_> {
        let mut patterns = std::collections::HashSet::new();
        for handler in &self.handlers {
            collect_steps(&handler.steps, &mut patterns);
        }
        Compiled {
            program: self,
            matchers: self
                .handlers
                .iter()
                .map(|h| h.matcher.as_deref().map(compile_regex))
                .collect(),
            patterns: Patterns::compile(patterns),
        }
    }
}

impl<'p> Compiled<'p> {
    /// The program this view was compiled from.
    pub fn program(&self) -> &'p Program {
        self.program
    }

    /// The compiled expression pattern — `Err` carries the same diagnostic
    /// the checker reports, so a bad pattern cannot fail twice differently.
    pub(crate) fn expr_regex(&self, re: &str) -> Option<&Result<regex::Regex, String>> {
        self.patterns.expr_regex(re)
    }

    /// The compiled matcher for `program.handlers[index]`, if it has one.
    pub(crate) fn matcher(&self, index: usize) -> Option<&Result<regex::Regex, String>> {
        self.matchers.get(index)?.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_distill_example_program() {
        // A real incremental-distillation hook, expressed in the DSL —
        // proves the model carries a real program, not a toy.
        let text = include_str!("../../../examples/memory-distill.json");
        let p = Program::from_json(text).expect("example program parses");
        assert_eq!(p.name, "memory-distill");
        assert_eq!(p.handlers.len(), 1);
        assert_eq!(p.handlers[0].on, HookEvent::Stop);
        assert!(matches!(p.handlers[0].steps[0], Step::When { .. }));
    }
}
