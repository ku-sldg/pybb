# Plan: a tests class for the Rocq example (theorems ↔ tests)

Phased plan for adding executable tests to `targets/temp-control-rocq`, in
both directions, as attested artifacts. Background and the experiment that
motivated it: [experiment_rocq_tests_roundtrip.md](experiment_rocq_tests_roundtrip.md).
Status column: **landed** / planned.

## Principle

The Rocq example already treats `Assumptions.v` as a *rendering* of AM
config: byte-anchored to a blessed golden, measured before it is used,
regenerated from config when tampered. A test file is the same kind of
object: a rendering of the blessed `Props.v`, byte-anchored, measured then
run, with a `tests` list for the appraiser the way the audit has a `goals`
list. Whatever produced a rendering, it is untrusted until local senses
pass, and standing comes only from fresh measurement.

## Generation strategies (both directions)

One axis, `deterministic | llm | pause`, `deterministic` the default:

| strategy | specs → tests (`--render-strategy`) | tests → specs (`--derive-strategy`, stage 4) |
|---|---|---|
| `deterministic` | template renderer over the `bless_lint`-restricted Props.v grammar; re-derivable from the blessed bytes | template inverse: parses a rendering in template form back to statements, refuses anything else |
| `llm` | `RocqLlmTestEngine` behind `--llm`, same backends as the proof engines | the derivation the experiment ran, as an engine |
| `pause` | work order + block (the `OutOfBandRepairKS` shape): operator or an external agent session writes the file in another terminal | same shape, other direction |

Senses, identical for every strategy: compiles and runs; coverage by name
(every blessed goal has its named test, count matched exactly); passes on
the blessed implementation; **mutation adequacy** (fails on a kill set of
mutants derived from `Impl.v` by negating each branch); optionally
round-trip fidelity (stage 4). A deterministic rendering stays
re-derivable; an `llm`/`pause` rendering is not, so for those the
derivability check is replaced by the senses above and the provisioning
bundle records strategy, engine identity, prompt/work-order hash and sense
results.

## Stage 1 — deterministic `tests` class over the Rust transliteration (landed 2026-12-03)

- **Protocol class `temp_control_rocq_tests`**, entry `:tests`, always-run.
  Term: hash the rendering (`src/spec.rs`) and the fixed harness files
  (`Cargo.toml`, `build.rs`, `src/lib.rs`), hash the cargo toolchain
  (woven, measure-then-use), run `cargo test --offline --lib`, appraise.
- **Harness crate `targets/temp-control-rocq-tests`**, no dependencies.
  `build.rs` transliterates the *live* `Impl.v` at test time (the
  implementation is mutable; the tests must see the current one); the
  Python renderer transliterates the *blessed* `Props.v` at bless time
  (the tests must judge against the blessing, not the live spec). Tests
  are exhaustive grid sweeps, no randomness: evidence must be reproducible.
- **ASP pair `run_command_cargo` / `run_command_cargo_appr`** in asp-libs.
  The appraiser takes `tests: [names]`, requires each to appear `ok`, one
  result line per name, count matched (fails closed like the assumptions
  appraiser's section count), and names failing tests.
- **Renderer** `pybb/attestation/rocq_tests.py`: `render_spec_tests`
  (Props.v → Rust), with a refusal on any construct outside the grammar
  (so blessing a spec the renderer cannot express is refused, like
  `bless_lint`).
- **`TestsRegenerateKS`**: on a `:tests` failure, re-render from the
  *blessed bytes* (the model class's signed readfile golden) and request
  its own in-session restart (one, budgeted) so fresh measurement judges
  the regenerated rendering; it declines — spending no restart — when the
  rendering is already canonical, so a behavioral failure escalates with
  the failing tests named. It is the only rung on the `:tests` chain.
- **Provisioning**: the rendering follows the blessing, so the tests
  class is re-provisioned at bootstrap, on `--bless-model` and on
  `--bless-tools`, with a **hashes-only term** (no cargo run), so a
  spec-first blessing whose implementation does not yet pass cannot
  poison the baseline. The episode term runs cargo.
- **Strategy axis**: `render_strategy` on `RocqExampleConfig`,
  `--render-strategy` on the CLI; `llm` and `pause` refuse with a
  pointer here until stage 3.
- Scenes: tests-rendering tamper refuted by the byte anchor and
  regenerated; implementation tamper caught by the tests with the goal
  named, before any proof work.

## Stage 2 — point the suite at the HAMR component (planned)

A `Step` adapter over `tcproc_tempControl::timeTriggered` through its test
API, so the blessed Rocq spec appraises the deployed Rust. Cross-artifact
consistency between Props.v, GUMBO, Verus and GumboX; the branch-order
disagreement on malformed set points becomes a scene. Own phase because
of the microkit crate's seL4/Verus build.

## Stage 3 — `llm` and `pause` rendering (planned)

`RocqLlmTestEngine`; the pause work order (blessed statements, template
skeleton with required names, the sense checklist with exact commands,
the kill set); mutation-adequacy sense; provenance fields in the bundle.
Scene: an LLM rendering refused by mutation adequacy, refuting mutant named.

## Stage 4 — reverse direction at promote time (planned)

`--derive-strategy`. When a changed Props.v is blessed, derive statements
from the rendered tests; senses: `rocq compile`, Print Assumptions closed,
and the equivalence obligation `forall f, Spec f <-> derived f`
discharged by the portfolio. Failure is the useful outcome: the rendering
under-determines the blessed spec.

## Stage 5 — extraction (planned, the old Phase 3)

Extract `computeFanCmd` to OCaml and run the same vectors under dune:
the `_executable` class, closing the gap between `Impl.v` and something
that runs.
