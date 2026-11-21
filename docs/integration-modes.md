# Integration modes

The Rust SDK and per-event `ahe run` CLI share the model, checker,
evaluator and emitter pipeline. A Rust host embeds the crate; other hosts
can invoke the CLI once per lifecycle event with persistent session state.
Installation planning is a separate contract, not runtime evaluation.

The crate carries two distinct contracts — do not conflate them:

- **Runtime DSL** — a hook *program* written in the DSL
  ([`dsl-design.md`](dsl-design.md)) is checked, evaluated per event and
  lowered onto a harness's hook-output contract. Events are snake_case
  (`ahe::HookEvent`); per-harness DSL support lives in `caps`.
- **Installation** — a hook *command* is declared once
  (`ahe::install::HookDecl`, kebab-case `install::HookEvent` — the same
  19-point lifecycle union the DSL carries) and `install::adapt` lowers it
  onto a harness's hook *store* (`install::HookSurface`, catalogued in
  `install::harnesses`) as user-home-relative config/extension artifacts
  plus a support report.
- **Lifecycle bindings** — `ahe::lifecycle` sits on the installation
  contract: a `Binding` pairs any union event with a caller `Reaction`
  (`command`, `prompt`, `rpc`, `http`), an idempotent `Guard` and an
  optional incremental `condition`. `lifecycle::plan` lowers a set into
  spec artifacts (`ahe.lifecycle.v1` under `.ahe/lifecycle/`) plus `ahe
  fire` store entries through `adapt`; `lifecycle::bundle` carries the
  same lowering through `install::Bundle` so spec files ride the
  install/uninstall ledger.

Installing a command is coverage of a store, not a claim that the harness
enforces DSL actions — `caps` stays the only authority for runtime action
support. `lifecycle::capabilities(harness)` is the analogous query for
pushdown: one row per lifecycle event with the native store key or a
degradation fallback when the point is not carried.

## SDK — embed the crate

```toml
[dependencies]
ahe = "0.1"
```

The [SDK example](../crates/ahe/examples/sdk.rs) is a complete runnable
fixture covering both contracts. It explicitly rejects checker errors
before evaluation, checks response violations and handles emitter errors.
It runs only a deterministic in-process fixture, never the emitted command:

```sh
cargo run -p ahe --example sdk
```

Installation planning returns data without writing a harness configuration;
`install::apply_plan` is the optional writer for hosts that want AHE to place
the artifacts. It is selective (unrelated host hooks, config keys and JSONC
comments survive), idempotent (a second apply changes no bytes), and
transactional (a later artifact failure restores every file already written
by that call). AHE owns the declarations and installation catalog consumed by
A4AA; A4AA retains session driving and callbacks. The host either writes the
returned artifacts itself or delegates to `apply_plan`, then applies the
harness's capabilities.

For a capability *package* spanning several harnesses, `install::Bundle`
declares one named hook set plus its target catalog names
(`install::harnesses::named`). `Bundle::validate` reports every manifest
issue in one pass; `install::bundle_conflicts` describes collisions before
any byte is written (a differently-shaped bundle already installed under
the name, a foreign file on an owner-scoped path, another installed bundle
claiming the path or the same merge entries, an unmergeable host document);
`install::install_bundle` applies the plan transactionally and records a
`.ahe/bundles/<name>.json` ledger with each artifact's pre-install bytes;
`install::uninstall_bundle` removes exactly the bundle's contributions —
host documents are restored byte-for-byte when nothing else changed,
foreign post-install edits and stacked bundles are preserved otherwise —
and is a no-op when the bundle is absent. Uninstall stacked bundles in
reverse install order for byte-exact restoration of every step.

Evaluation preserves program ordering, but environment, time, file and Run
expressions depend on their declared inputs; it is not a pure function of
the event. Run expressions may execute child processes during evaluation.
The SDK host owns event delivery, durable `State` storage and execution of
returned effects. AHE does not provide an Agent-session driver or credential
custody; the host must authorize the program and its declared commands.

## Per-event CLI — ahe run

```sh
ahe run --program program.json --harness devin --event stop \
    --state-dir state [--session ID] [--timeout-ms 5000] \
    [--verdict verdict.json] [--scopes scopes.json] [--fail-closed] < event.json
```

`--scopes FILE` mounts caller-declared scope rules (`{"rules": [...]}` —
see `dsl-design.md` §8): each rule conjoins a `tool` regex, a `path` field
regex, and an arbitrary `args` expression into one of the four verdict
families (`allow`/`deny`/`defer`/`forward`), with an optional
`on_unevaluable` degradation verdict for predicates that cannot be
evaluated. Scope rulings join the program's response before emission, so a
mounted deny still blocks an approving program; an unparseable scopes file
is an invocation error (exit 2). Whether a harness can evaluate a
dimension at all is declared per host in `caps::HarnessCaps::scope`.

One process handles one lifecycle event: the program JSON on disk, the
event payload on stdin, the harness's hook contract on stdout. It is not a
resident NDJSON service or a stateless filter. Session
state (checkpoints, counters, once-fences) persists under `--state-dir`
keyed by `session_id`. Diagnostics go to stderr; the document on stdout is
the contract.

`--timeout-ms N` (N > 0) is an optional evaluation wall-clock budget. It
caps every `run` child by the remaining budget even when the step declared a
longer `timeout_ms`, is checked between steps and handlers, and stops the
fold once it expires. The same bound covers the child's stdout EOF, so a
background descendant holding the inherited pipe cannot stall the
invocation. A timed-out invocation is fail-open: stdout is `{}`,
no `State` is saved, no returned journal/spawn effect is performed, and the
partial fold is discarded. `run` children may already have executed during
evaluation; timeout does not roll them back. Without the flag there is no
invocation-wide bound — each `run` child keeps its own declared
`timeout_ms` (which also bounds that child's stdout drain), and a step that
declares none runs to completion: no undocumented default bound discards a
legitimate long-running result.

`--session ID` binds state to a trusted session identifier instead of
the host-supplied payload field. Either way the id is encoded into a
collision-safe file name — two distinct sessions can never share, overwrite
or lose one checkpoint file.

`--fail-closed` turns the invocation into the guard itself: any failure to
produce a contract — an unreadable or unparseable program, static check
errors, an evaluation timeout, an emitter refusal — is delivered as the
harness's own denial contract instead of a pass-through `{}`. If the host
surface cannot express a denial at all, the CLI exits 2 after printing
`{}`, and the documented guard treats a nonzero exit as deny. Keep the
default fail-open mode for observational hooks; enforcement hooks should
pass `--fail-closed` and treat a nonzero exit as deny.

`--verdict PATH` writes one host-independent JSON conclusion atomically
(temp file + rename) after evaluation. It is the A4AA-facing result channel
and is written for an accepted emission, an emitter refusal and a timeout:

| field | meaning |
| --- | --- |
| `schema` | `ahe.verdict.v1` discriminator |
| `harness`, `event`, `session`, `program` | the invocation identity |
| `decision` | what reached the host: `block`, `approve`, `defer`, `forward` or `none` |
| `blocked` | `decision == block` |
| `reasons` | the program's structured reasons, in order |
| `violations` | evaluation violations, emitter refusals, timeout diagnostics |
| `defers` | opaque host-resume payloads from `defer` rulings (omitted when empty) |
| `forwards` | external validator targets from `forward` rulings (omitted when empty) |
| `emitted` | whether a host contract was written to stdout |
| `timed_out` | whether the invocation budget expired |
| `timeout_ms` | the requested budget, when one was given |
| `contract` | the exact stdout contract, only when emitted |

A refused emission or timeout delivers nothing, so its verdict reports
`decision: none`, `blocked: false`, `emitted: false` while keeping the
program's intended `reasons` and the refusal/timeout diagnostics in
`violations`. Callers must read that distinction rather than treating the
process exit status as the verdict. `--verdict -` is rejected: stdout is the
host contract and stderr is diagnostics.

The CLI's diagnostic policy differs from an SDK host that rejects errors:

- Invalid invocation or missing required flags, an unreadable or unparseable
  JSON program, an unknown event, an invalid `--timeout-ms`/`--verdict`, and
  a requested verdict that cannot be written exit **2**.
- Static checker diagnostics are printed, but evaluation continues.
- Refused emission prints diagnostics and **`{}`** with successful process
  status (fail-open). That invocation does not save `State` or execute
  returned journal/spawn effects. Run children may already have executed
  during evaluation; refusal does not roll them back.
- A timeout prints its diagnostics and **`{}`** with successful process
  status (fail-open), and commits no state or returned effects. With
  `--fail-closed` the same diagnostics accompany the harness's denial
  contract instead.
- A block or allow is a successful evaluation (`exit 0`); its decision and
  reason are structured in the contract and, when requested, the verdict.
- On accepted emission, the CLI saves session state and executes returned
  effects. State-save failures and evaluation violations are diagnostics,
  not a guarantee of a nonzero exit.

Do not infer semantic acceptance or a block from process success alone. A
host needing explicit checker/emitter rejection can enforce that policy
through the SDK; a host delegating runtime decisions should read the
contract or `--verdict`.

### A4AA handoff

A4AA installs the hook command returned by `ahe::install` and invokes
`ahe run` per event. It should forward the harness contract to the host and
read the verdict for its own accounting:

```sh
ahe run --program guard.json --harness claude --event pre_tool_use \
    --state-dir "$STATE" --session "$SESSION" --timeout-ms 5000 \
    --verdict "$VERDICT" --fail-closed < event.json

jq -r 'if .blocked then "block: \(.reasons | join("; "))"
       elif .timed_out then "timeout: fail-open"
       elif .emitted then "allow/observe: \(.decision)"
       else "refused: \(.violations | join("; "))" end' "$VERDICT"
```

A guard used as a veto hook passes `--fail-closed`: a timeout, an invalid
program or an emission refusal reaches the host as its own denial contract
rather than a `{}` that releases the veto. If the invocation itself exits
nonzero — or the surface cannot express a denial and the CLI falls back to
exit 2 — the caller treats the failed invocation as deny. `run` children
may already have executed during evaluation; denial does not roll them
back.

`crates/ahe/tests/a4aa_integration.rs` pins this handoff: install-plan
command shape, structured block/allow reasons, bounded fail-open timeout,
and structured emitter refusal — all with `exit 0` and without inferring the
decision from the process status.

## Lifecycle shim — ahe fire

The store entries `lifecycle::plan`/`lifecycle::bundle` install invoke one
shim subcommand per delivered event:

```sh
ahe fire --binding "$HOME/.ahe/lifecycle/<encoded>.json" \
    [--session ID] [--state-dir DIR] < event.json
```

Spec filenames, token names and counter keys are encoded components:
`ahe::eval::encode_component` joins `set`, `harness` and `name` with a
NUL separator and percent-encodes the result (`s-<pct-encoded>`), so
`ops/claude/receipt` lands as `s-ops%00claude%00receipt.json` and no two
distinct triples can collide or exceed a filesystem component limit —
overlong or ambiguous inputs take a digest-tagged form instead of a
raw-name join. The state counters encode the set and binding name as separate
components — `lifecycle.<enc-set>.<enc-binding>.seen`,
`.fired` and `.last` (e.g. `lifecycle.s-ops.s-receipt.seen`).



The spec (`ahe.lifecycle.v1`) records the binding and the install-time
context — harness (prompt reactions lower through `emit` at fire time)
and state directory (`~`/`$HOME` prefixes expand). One invocation:

1. loads the session `State` shared with `ahe run` and increments the
   binding's `lifecycle.<encoded>.seen` counter;
2. evaluates the optional `condition` — a DSL `Expr` over payload + state,
   so conditions gate on increments (seen/fired counters, checkpoints)
   without a new mechanism;
3. claims the guard atomically (`create_new` token files under
   `<state>/lifecycle-tokens/<session>/`): `once-per-session`, `once-per
   {key}` (caller-defined idempotency dimension, e.g. per `prompt_id`
   turn), `at-most {n}` (re-entry counter bound), or `every`;
4. performs the reaction — `command` runs through the platform shell with
   the payload on stdin and its stdout passes through as the contract,
   `prompt` emits the inject contract, `rpc`/`http` POST the declared
   payload via `curl`;
5. increments `lifecycle.<encoded>.fired`, stamps the `last` checkpoint
   and saves state.

An unreadable/unparseable spec or a foreign schema exits **2**; a guarded,
condition-false or failed delivery prints diagnostics and **`{}`** with
`exit 0` — the same fail-open contract as `ahe run`. The reaction's own
contract output (command stdout, prompt inject) reaches the host; pure
side-effect reactions emit `{}`.

## Skills

- [SDK skill](../skills/sdk/SKILL.md) — embedding guidance (program model, checks, evaluation,
  emission, capability matrix).
- [Per-event CLI skill](../skills/sidecar/SKILL.md) — stdin/stdout discipline,
  session persistence and error handling.
