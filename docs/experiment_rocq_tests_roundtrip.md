# Experiment: Rocq theorems ↔ Rust tests, both directions

A round trip on the Rocq example (`targets/temp-control-rocq`): first
derive executable Rust tests from the blessed theorem statements, then,
with the originals hidden, derive theorem statements back from the tests
and prove them. The question was how much of a blessed `Spec` a test suite
actually pins down. Date: 2026-12-02. Artifacts:
`targets/temp-control-rocq-rust/` (forward) and its `reverse/` subdirectory
(scrubbed inputs, derived proofs, derivation notes).

## Starting point

Props.v (blessed) states four goal properties over any step
`f : Z -> SetPoint -> FanCmd -> FanCmd`, and `Spec f` as their conjunction;
Proofs.v proves each of `computeFanCmd` (hot → On, cold → Off, else hold).

| Goal | Statement |
|---|---|
| fanOn_when_hot | `high sp < temp -> f temp sp latest = On` |
| fanOff_when_cold | `SetPoint_valid sp -> temp < low sp -> f temp sp latest = Off` |
| fanHold_in_band | `low sp <= temp -> temp <= high sp -> f temp sp latest = latest` |
| fanOn_only_if_hot_or_held | `f temp sp latest = On -> high sp < temp \/ latest = On` |

`SetPoint_valid sp` is `50 <= low <= high <= 110`. Note the asymmetry: only
the cold goal carries the validity hypothesis.

## Step 1 — theorems → tests (forward)

A standalone crate, `targets/temp-control-rocq-rust`, transliterates the
types and `computeFanCmd` (`Z` as `i64`) and encodes each goal as a
predicate at one point `(temp, sp, latest)`, with `H -> C` as `!H || C` so
hypothesis-failing points pass vacuously, as in Rocq.

26 tests in `tests/theorems.rs`, per theorem:

- `*_sampled`: proptest over sampled `i64` temps and set points, well-formed
  or not (the unconditioned `forall`); `valid_set_point()` where the goal
  has the validity hypothesis.
- `*_direct`: generate only hypothesis-satisfying points
  (e.g. `temp = high + delta`, `delta >= 1`) and assert the conclusion.
- `*_grid`: exhaustive sweep of temps 30..=130 × set points on a 40..=120
  step-5 grid × both `latest` values.
- boundary cases at `low` and `high`; the Proofs.v `Example` vectors
  (`hot_vec`, `cold_vec`, `hold_vec`) by name.

Two foils check the suite discriminates: the Scene 2 tamper of
`demo_rocq.sh` (inverted hot response) fails exactly fanOn_when_hot and
nothing else; the HAMR microkit `tcproc_tempControl` step (cold branch
first) satisfies the full `Spec` on valid set points but violates
fanOn_when_hot when `low > high`. That last point is the asymmetry above
made concrete: the blessed statements implicitly fix Impl.v's hot-first
branch order on malformed set points.

Result: 26 passed.

## Step 2 — scrub

To make the reverse direction honest, a copy of the crate with every
Rocq trace removed (`reverse/scrubbed-tests/`): comments stripped, the
predicate module inlined into the test bodies as anonymous checks
`c1..c4`, theorem names replaced by `prop_1..prop_4`, `aux_a`,
`all_props`, foils renamed `alt_step_a` / `alt_step_b`. Verified: same 26
tests pass, and no identifier or string in the crate names a theorem,
Rocq, HAMR or the demo.

## Step 3 — tests → theorems (reverse)

A fresh agent, given only the scrubbed crate and barred from reading
anything else on the machine, was asked to model the Rust in Rocq, derive
the universally quantified statements the tests are finite instances of,
prove them, and record every derivation decision.

Output (`reverse/derived/`): `Derived.v`, 46 statements, no `Admitted`,
no `Axiom`; `Check.v` runs `Print Assumptions` on each, all
"Closed under the global context" (re-verified independently with Rocq
9.0.1); `notes.md`, the test → theorem map and decisions.

Key decisions it made, all from the tests alone:

- Generators mixing a band with `any::<i64>()` became unrestricted
  `forall` over `Z` and arbitrary `SetPoint`, justified because the step
  functions do only comparisons, so `Z` and `i64` agree.
- `valid_set_point()` became the hypothesis `set_point_valid sp = true`,
  with a lemma showing that is exactly `50 <= low <= high <= 110`.
- `prop_assume!` guards that only prevent `i64` saturation vanish over `Z`;
  the others became hypotheses. The `f64` interpolation in one generator
  was judged to say nothing about the step function and dropped.
- Strict hot/cold, closed hold band, pinned from the boundary tests.
- "Exactly one check fails on the grid" was made precise as an existential
  counterexample for c1 plus a universal for c2–c4 over the grid.

## Comparison

The four derived checks match Props.v one for one, including boundaries
and the validity-hypothesis asymmetry:

| Derived | Props.v | Difference |
|---|---|---|
| `c1` | fanOn_when_hot_prop | none |
| `c2` | fanOff_when_cold_prop | `bool` validity vs `Prop`; proved equivalent |
| `c3` | fanHold_in_band_prop | none |
| `c4` | fanOn_only_if_hot_or_held_prop | none |
| `all_checks`, `compute_all_checks` | `Spec`, `spec_holds` | none |
| `aux_a` | `hot_means_not_cold` | none |

Beyond the originals, the derivation sharpened several statements and
labelled each as a sharpening:

- `compute_cold_general`, `aux_a_general`: need only `low <= high`, not
  full validity. The tests (and Props.v) over-ask here.
- `alt_a_differs_iff`: the Scene 2 tamper disagrees with the real step
  exactly when hot, so c1 fails at every hot input.
- `alt_b_differs_iff`: the HAMR-order step disagrees exactly when
  `high < temp < low`.
- `checks_determine_on_valid`: any step satisfying all four checks
  everywhere equals `compute_fan_cmd` on valid set points. The blessed
  `Spec` fully determines the implementation on its intended domain and
  leaves it free only on malformed set points.
- A false first generalisation, caught by `lia`: "`high < low` implies some
  temp is both hot and cold" fails when `low = high + 1`. Corrected to an
  iff on `high + 1 < low`. The tests, with one malformed vector `(100, 60)`,
  cannot distinguish these cases.

## What the tests left open

The grid encoding; `i64` saturation and `f64` arithmetic inside generators
(correctly judged irrelevant to the step); the exact shape of the
"exactly one check" claim. Nothing about the step functions themselves was
underdetermined: on this example a test suite with pointwise predicates,
hypothesis-satisfying generators and boundary cases recovers the blessed
statements verbatim.

## Reproduce

```bash
cd targets/temp-control-rocq-rust && cargo test
cd reverse/scrubbed-tests && cargo test
cd ../derived && rocq compile Derived.v && rocq compile -Q . "" Check.v
```
