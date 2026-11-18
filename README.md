# AHE — Agent Hook Engine

A Rust runtime that turns agent lifecycle hooks into a domain-specific
language. One hook definition is written once in the DSL; the engine maps it
onto each agent harness's native hook surface (Devin, Claude Code, Codex,
Cursor, Kimi, opencode, and hosts with no hook surface at all).

The primitive set is a **superset** of every harness's native mechanism —
adaptation selects the subset each host can carry, and the capability matrix
that falls out of that is the scoreboard for how well each harness exposes
hooks. The design axioms and the complete formal specification (EBNF grammar,
typing rules, big-step semantics, and proofs) live in
[`docs/dsl-design.md`](docs/dsl-design.md).

AHE owns hook declarations, installation planning, optional transactional
installation writes and hook DSL lowering. A4AA consumes that installation
contract and harness catalog while retaining Agent session driving and
callbacks. The host writes returned installation artifacts (or delegates to
`install::apply_plan`), executes Agent sessions and applies the capabilities
its harness supports.

Consume AHE through the Rust SDK or the per-event `ahe run` CLI; both share
the runtime pipeline. The CLI persists session state but is not a resident
NDJSON service. See [integration modes](docs/integration-modes.md) for the
installation boundary, the CLI's diagnostic and fail-open behavior, and the
structured `--verdict` document A4AA reads instead of guessing from exit
codes.

## Crate layout

One `ahe` crate contains the shared library modules and the CLI:

- `model` — the DSL AST (JSON program → handlers → steps/conditions)
- `check` — static semantics: expression typing + event×action legality
- `eval` — dynamic semantics: total expression eval, ordered step fold, the
  `Response` merge monoid (four verdict families — allow, deny, suspend
  `defer` with an opaque host-resume payload, and `forward` escalation to
  an external validator — joined `∅ < approve < defer < forward < block`),
  bounded `run` children, per-session state, and optional invocation
  deadlines (`run_program_with_deadline`)
- `emit` — lowering `↓_a`: `Response` → a concrete host contract
  (generic `hookSpecificOutput` family, cursor's flat `continue` shape,
  antigravity's per-event contract family: PreToolUse →
  `decision`/`reason`/`overwrite`, PostToolUse → `{}` only,
  PreInvocation/PostInvocation → `injectSteps[].ephemeralMessage` +
  `terminationBehavior`, Stop → `decision`), failing closed on
  Unsupported/Unknown action kinds
- `caps` — the probed per-harness capability matrix, including the
  `ScopeCaps` fine-grained-interception declaration (which scope
  dimensions — tool name, argument payloads — each harness can evaluate)
- `scope` — caller-mounted declarative scope constraints: rules conjoin
  tool/path/argument predicates to a four-family verdict
  (`allow`/`deny`/`defer`/`forward`), each with an optional
  caller-declared degradation rule (`on_unevaluable`) for predicates that
  cannot be evaluated. Rules fold into the same `Response` monoid — pure
  mechanism, no built-in policy
- `freshness` — the reviewed upstream hook-key sheet (native event keys,
  payload fields, renames) plus the drift audit that pins `caps` and
  `install` to it
- `install` — hook *installation*, a contract separate from the runtime
  DSL: kebab-case `install::HookDecl`/`install::HookSurface` declarations
  lowered by `install::adapt` into user-home-relative artifacts and a
  support report; per-harness store descriptors live in
  `install::harnesses`. `install::apply_plan` optionally writes a plan
  transactionally: it is idempotent, adds only AHE's hook entries (keeping
  unrelated hooks and JSONC comments), and rolls back already-written files
  if a later artifact fails. `install::Bundle` packages one named hook set
  for several harness targets at once: `install::bundle_conflicts` reports
  collisions before any write, `install::install_bundle` records a ledger
  under `.ahe/bundles/`, and `install::uninstall_bundle` removes exactly
  the bundle's contributions — host documents are restored byte-for-byte,
  foreign edits survive, and repeated uninstall is a no-op. Installation
  coverage is not runtime action support — `caps` stays authoritative for
  DSL actions
- `lifecycle` — business-neutral lifecycle pushdown: a `Binding` couples
  any install event (session end, idle, turn end, the pre/post family)
  with an arbitrary caller `Reaction` (command / prompt / JSON-RPC / HTTP),
  an idempotent `Guard` (once-per-session token, per-key fence, re-entry
  counter bound) and an optional incremental `condition` over session
  state. `lifecycle::plan` lowers a set to spec artifacts under
  `.ahe/lifecycle/` plus an `ahe fire` store entry; `lifecycle::bundle`
  rides the bundle ledger for residue-free uninstall; and
  `lifecycle::capabilities` answers per-event support with a degradation
  fallback when a point is not carried
- `verdict` — the versioned host-independent conclusion (`ahe.verdict.v1`):
  delivered decision, block reasons, violations, emission/timeout state
- `bin/ahe` — the invocation entrypoints: `ahe run` (stdin payload → run →
  contract JSON on stdout; state persists per session under `--state-dir`;
  optional `--timeout-ms` bounds evaluation and `--verdict` writes the
  structured conclusion atomically) and `ahe fire` (the installed-shim
  subcommand lifecycle bindings invoke)

## Install

```
cargo install ahe
```

## Usage

```
ahe run --program program.json --harness devin --event post_tool_use \
    --state-dir ~/.local/state/ahe [--session ID] [--timeout-ms 5000] \
    [--verdict verdict.json] [--scopes scopes.json] [--fail-closed] < payload.json
```

`--scopes` mounts caller-declared scope rules (`{"rules": [...]}` — tool /
path / argument predicates plus a verdict and optional `on_unevaluable`
degradation) whose rulings join the program's response before emission.

`--timeout-ms` bounds the step fold (checked between steps and handlers),
caps every `run` child by the remaining budget, and bounds the child's stdout
drain so an inherited pipe held by a background descendant cannot extend the
invocation. Timeout is a fail-open safety bound; without it a `run` step's
own declared `timeout_ms` governs, and a step declaring none runs to
completion. `--session` pins a trusted session id for the state file;
`--fail-closed` emits the harness's denial whenever the guard cannot finish
(unreadable or invalid program, timeout, emission refusal) instead of a
pass-through `{}`.
`--verdict` writes the structured conclusion A4AA reads:

```json
{
  "schema": "ahe.verdict.v1",
  "decision": "block",
  "blocked": true,
  "reasons": ["destructive command denied"],
  "violations": [],
  "emitted": true,
  "timed_out": false
}
```

`decision` is one of `approve` (allow), `block` (deny), `defer` (suspend —
the opaque host-resume payload travels in `defers`), `forward` (escalate —
the external validator targets travel in `forwards`), or `none`.

A blocked hook is a successful evaluation (`exit 0`); the decision and its
reason travel in the contract/verdict, not in the process status.

`examples/memory-distill.json` is a complete real-world hook program
(incremental memory distillation) expressed in the DSL.

### Lifecycle pushdown — `ahe fire`

`lifecycle::plan` installs caller-bound reactions onto a harness's hook
store as `ahe fire` invocations pointing at spec files under
`.ahe/lifecycle/`:

```
ahe fire --binding "$HOME/.ahe/lifecycle/<set>-<harness>-<name>.json" \
    [--session ID] [--state-dir DIR] < event.json
```

The shim counts the delivery, evaluates the binding's incremental
condition against payload + session state, claims its guard token
(once-per-session / per-key / re-entry bound) atomically, then performs
the bound reaction — a command whose stdout passes through as the
contract, a prompt lowered through the emit matrix, or a JSON-RPC/HTTP
call. Guarded or failed deliveries are a fail-open `{}` with diagnostics
on stderr, never a broken hook chain. `lifecycle::capabilities(harness)`
reports per-event pushdown support plus a degradation fallback for points
a store does not carry.

## Run and verify

```
scripts/verify.sh    # fmt + clippy + tests
```

## Documentation

Entry point: [docs/README.md](docs/README.md).
