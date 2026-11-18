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
  `Response` merge monoid, bounded `run` children, per-session state, and
  optional invocation deadlines (`run_program_with_deadline`)
- `emit` — lowering `↓_a`: `Response` → a concrete host contract
  (generic `hookSpecificOutput` family, cursor's flat `continue` shape,
  antigravity's per-event contract family: PreToolUse →
  `decision`/`reason`/`overwrite`, PostToolUse → `{}` only,
  PreInvocation/PostInvocation → `injectSteps[].ephemeralMessage` +
  `terminationBehavior`, Stop → `decision`), failing closed on
  Unsupported/Unknown action kinds
- `caps` — the probed per-harness capability matrix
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
- `verdict` — the versioned host-independent conclusion (`ahe.verdict.v1`):
  delivered decision, block reasons, violations, emission/timeout state
- `bin/ahe` — the invocation entrypoint: stdin payload → run → contract
  JSON on stdout; state persists per session under `--state-dir`; optional
  `--timeout-ms` bounds evaluation and `--verdict` writes the structured
  conclusion atomically

## Install

```
cargo install ahe
```

## Usage

```
ahe run --program program.json --harness devin --event post_tool_use \
    --state-dir ~/.local/state/ahe [--timeout-ms 5000] [--verdict verdict.json] \
    < payload.json
```

`--timeout-ms` bounds the step fold (checked between steps and handlers),
caps every `run` child by the remaining budget, and bounds the child's stdout
drain so an inherited pipe held by a background descendant cannot extend the
invocation. Timeout is a fail-open safety bound.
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

A blocked hook is a successful evaluation (`exit 0`); the decision and its
reason travel in the contract/verdict, not in the process status.

`examples/memory-distill.json` is a complete real-world hook program
(incremental memory distillation) expressed in the DSL.

## Run and verify

```
scripts/verify.sh    # fmt + clippy + tests
```

## Documentation

Entry point: [docs/README.md](docs/README.md).
