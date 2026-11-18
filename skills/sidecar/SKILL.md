---
name: ahe-sidecar
description: Drive the ahe hook engine per lifecycle event — program file, stdin event payload, persistent session state and stdout harness contract.
---

# ahe Per-event CLI mode

Invoke `ahe run` once per lifecycle event. The program is read from the
explicit program file; the event payload arrives on stdin and the harness
hook contract leaves on stdout. The binary uses the same checker,
evaluator and emitter as the SDK. This is a per-event CLI, not a resident
NDJSON service.

## When to use

- The host is not Rust or wants per-event execution in a separate process.
- The host can supply an explicit harness, event and session state directory.

## Invocation shape

```sh
ahe run --program program.json --harness devin --event stop \
    --state-dir state [--session ID] [--timeout-ms 5000] \
    [--verdict verdict.json] [--scopes scopes.json] [--fail-closed] \
    < event.json > contract.json
```

- Each invocation handles one lifecycle event, not a program-to-artifact compilation.
- Session checkpoints, counters and once-fences persist under `--state-dir`,
  keyed by `--session` or the payload's session id; the id is encoded into a
  collision-safe file name so two sessions can never share one checkpoint.
- Diagnostics go to stderr. Invalid invocation or missing required flags,
  an unreadable or unparseable JSON program, an unknown event, an invalid
  `--timeout-ms`/`--verdict`, and a verdict write failure exit 2.
- Static checker diagnostics are printed but evaluation continues.
- `--timeout-ms N` (N > 0) bounds evaluation and every `run` child by the
  remaining budget, including the child's stdout drain when a background
  descendant keeps the inherited pipe open. Expiry is fail-open: `{}`, no
  State save, no returned journal/spawn effects, verdict `timed_out: true`.
  Without it a `run` step's own declared `timeout_ms` governs; a step
  declaring none runs to completion — there is no undocumented default.
- `--verdict PATH` atomically writes the `ahe.verdict.v1` conclusion
  (`decision`, `blocked`, `reasons`, `violations`, `emitted`, `timed_out`,
  optional `contract`, plus `defers`/`forwards` when those rulings fired).
  `decision` is `approve`, `block`, `defer`, `forward` or `none`. Read this
  — not the exit status — to learn whether a hook blocked and why. Never
  pass `-`: stdout is the contract.
- `--scopes FILE` mounts caller-declared scope rules (tool/path/args
  predicates → `allow`/`deny`/`defer`/`forward`, optional `on_unevaluable`
  degradation); rulings join the program's response before emission and an
  unparseable file exits 2.
- `ahe fire --binding spec.json [--session ID] [--state-dir DIR]` is the
  installed-shim subcommand `ahe::lifecycle` bindings point at: it applies
  the spec's condition + idempotent guard (once-per-session/per-key/at-most
  token files under `<state>/lifecycle-tokens/<session>/`), then performs
  the bound command/prompt/rpc/http reaction. Guarded or failed deliveries
  print `{}` with exit 0; a spec that does not read, parse or match
  `ahe.lifecycle.v1` exits 2.
- Refused emission prints `{}` and returns successful process status
  (fail-open), without saving State or executing returned journal/spawn
  effects. Run children may already have executed during evaluation;
  refusal does not roll them back.
- Accepted emission saves State and executes returned effects. State-save
  failures and evaluation violations are diagnostics, not necessarily a
  nonzero exit. SDK hosts can explicitly reject checker and emitter errors.
- `--fail-closed` is the enforcement posture: an unreadable or invalid
  program, a timeout or an emission refusal delivers the harness's own
  denial contract (or `{}` + exit 2 when the surface cannot express one —
  treat nonzero exit as deny). Keep default fail-open for observational
  hooks only.
- Use the explicit `--timeout-ms` bound when the host needs one; do not add
  undocumented host-side elapsed-time cutoffs that discard the verdict.

## Rules that keep the contract

- Parse stdout as the machine-readable harness contract, not diagnostics.
- A block is a successful evaluation: the decision and reason are structured
  in the contract/verdict, not encoded in the process status.
- Keep the host-owned state directory stable for the intended session lifetime.
- Use `ahe::install` for hook installation plans; `ahe run` evaluates an event.
