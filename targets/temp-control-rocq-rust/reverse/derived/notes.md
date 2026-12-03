# Derived.v — derivation notes

Source: only `scrubbed-tests/src/lib.rs` and `scrubbed-tests/tests/tests.rs`.
Target: `Derived.v` (46 named statements, all `Closed under the global context`;
no `Admitted`, no `Axiom`). Compiled with Rocq 9.0.1 via
`rocq compile Derived.v`, then `rocq compile -Q . "" Check.v`
(`Check.v` = `Require Import Derived.` + one `Print Assumptions` per name;
output in `check_output.txt`: 46 x "Closed under the global context").

## 1. Model

| Rust | Rocq |
|---|---|
| `enum FanCmd { On, Off }` | `Inductive FanCmd := On \| Off` (+ `fan_eqb` for `==`/`!=`) |
| `struct SetPoint { low: i64, high: i64 }`, `SetPoint::new` | `Record SetPoint := SetPoint_new { low : Z; high : Z }` |
| `set_point_valid` (bool) | `set_point_valid : SetPoint -> bool`, literal `<=?`/`&&`; `set_point_valid_iff` gives the Prop form |
| `type Step` | `Definition Step := Z -> SetPoint -> FanCmd -> FanCmd` |
| `compute_fan_cmd`, `alt_step_a`, `alt_step_b` | literal `if _ <? _ then … else if …` (`>` kept as `>?` in `alt_step_b`) |
| `c1..c4`, `all_checks` (bool closures over a `Step`) | `c1b..c4b`, `all_checks_b` (literal booleans) **and** `c1..c4`, `all_checks` (Props); `cNb_spec : cNb … = true <-> cN …` link them |
| `grid()` | `coord x := exists k, 0 <= k <= 16 /\ x = 40 + 5*k`; `on_grid temp sp latest := 30 <= temp <= 130 /\ coord (low sp) /\ coord (high sp)` |

i64 -> Z: the three step functions and the four checks do **no arithmetic**,
only comparisons, so their behaviour on Z restricted to [-2^63, 2^63) is
identical to the Rust. Every unbounded theorem therefore specialises to the
i64 statement. The only arithmetic in the tests lives in generators
(`saturating_add`, `low - delta`, the f64 `frac`); see §3.

## 2. Test -> theorem map

| Rust test | Theorem(s) instantiated | Kind of instance |
|---|---|---|
| `aux_a_sampled` | `aux_a` (and the sharper `aux_a_general`) | 256 samples; generator already yields valid sp, so the `set_point_valid` guard in the assertion is redundant there |
| `aux_a_grid` | `aux_a` | exhaustive on grid (guard is live: grid has malformed sps) |
| `aux_a_needs_validity` | `Example aux_a_needs_validity`; generalised by `aux_a_needs_validity_general` | concrete (100,60), temp 80 |
| `prop_1_sampled` | `compute_c1` | 256 samples |
| `prop_1_direct` | `compute_hot_direct` (corollary of `compute_c1`) | temp = high + delta, delta in 1..=1000 |
| `prop_1_grid` | `compute_c1` (via `compute_all_checks_grid`) | exhaustive grid |
| `prop_1_boundary` | `Example prop_1_boundary` (instance of `compute_c1` at 91 and `compute_c3` at 90) | concrete |
| `prop_2_sampled` | `compute_c2` (sharper: `compute_cold_general`) | 256 samples |
| `prop_2_direct` | `compute_cold_direct` (corollary of `compute_c2`) | valid sp, temp = low - delta |
| `prop_2_grid` | `compute_c2` | exhaustive grid |
| `prop_2_boundary` | `Example prop_2_boundary` (instance of `compute_c3` at 70, `compute_c2` at 69) | concrete |
| `prop_3_sampled` | `compute_c3` | 256 samples |
| `prop_3_direct` | `compute_c3` + `band_nonempty` | the f64 construction is not modelled (§3) |
| `prop_3_grid` | `compute_c3` | exhaustive grid |
| `prop_3_endpoints_inclusive` | `Example prop_3_endpoints_inclusive` | concrete, both `latest` |
| `prop_4_sampled` | `compute_c4` | 256 samples |
| `prop_4_contra` | `compute_c4_contra` (corollary of `compute_c4`) | `prop_assume!(!(high < temp))` -> hypothesis |
| `prop_4_grid` | `compute_c4` | exhaustive grid |
| `all_props_sampled` | `compute_all_checks` / `compute_all_checks_b` | 256 samples of the literal boolean |
| `all_props_grid` | `compute_all_checks_grid` | exhaustive grid, all four names |
| `hot_vec`, `cold_vec`, `hold_vec` | `Example hot_vec`, `cold_vec`, `hold_vec` | concrete |
| `alt_step_a_fails_exactly_one_check` | `alt_a_fails_exactly_one_check` (grid-precise), built from `alt_a_violates_c1` (c1 fails at *every* hot input), `alt_a_c2`, `alt_a_c3`, `alt_a_c4` (hold everywhere). Second `assert!` = `alt_a_c4`. | exhaustive grid |
| `alt_step_b_passes_all_checks_on_valid_set_points` | `alt_b_all_checks_valid` (corollary of the sharper `alt_b_all_checks_wellformed`) | grid filtered by validity |
| `alt_step_b_differs_only_on_malformed_set_points` | `Example alt_b_malformed_vec` (the three concrete asserts) + `alt_b_agrees_wellformed` (the grid `all`); sharpened to `alt_b_differs_iff` | concrete + grid |
| (not a test; implied by the design) | `checks_determine_on_valid` | any `f` satisfying all four checks everywhere equals `compute_fan_cmd` on valid set points |

Sharpenings I added beyond what any single test literally asserts (all
proved): `aux_a_general`, `compute_cold_general`, `alt_a_differs_iff`,
`alt_b_differs_iff`, `alt_b_c1_wellformed`, `alt_b_all_checks_wellformed`,
`checks_determine_on_valid`, and the "every hot input" form `alt_a_violates_c1`.

## 3. Derivation decisions

**Quantifier domains.** All `proptest` generators (`any_temp`, `any_set_point`,
mixing `-200..=400` with `any::<i64>()`) become unrestricted `forall temp : Z`,
`forall sp : SetPoint` (arbitrary `low`, `high`, including malformed `low > high`).
`valid_set_point()` (low in 50..=110, high in low..=110) becomes the hypothesis
`set_point_valid sp = true`, which `set_point_valid_iff` shows is exactly that
range. `any_fan_cmd()` becomes `forall latest : FanCmd`. The grid becomes the
`on_grid` predicate; grid tests are instances of the unbounded theorems, which
I record with explicit `_grid` corollaries only where the Rust test is *about*
the grid (the "exactly one check fails" test, `all_props_grid`).

**`prop_assume!` -> hypothesis.**
- `prop_1_direct`: `prop_assume!(sp.high < temp)` only excludes i64 saturation
  (`saturating_add` at `i64::MAX`). Over Z `high + delta > high` for `delta >= 1`,
  so the assumption is derivable and the theorem has only `1 <= delta`.
- `prop_3_direct`: `prop_assume!(sp.low <= sp.high)` -> hypothesis of
  `band_nonempty`; the f64 `frac`/`span` construction of `temp` is **not**
  transliterated. The test's own `prop_assert!(low <= temp <= high)` is exactly
  the antecedent of `c3`, so what the test checks about `compute_fan_cmd` is
  `compute_c3`; the generator detail only matters for proptest coverage.
- `prop_4_contra`: `prop_assume!(!(high < temp))` -> `~ high sp < temp`.
- `prop_2_direct`: `low - delta` cannot overflow because `low` is in 50..=110;
  over Z no issue; hypothesis `set_point_valid sp = true /\ 1 <= delta`.

**Strict vs non-strict at boundaries** (fully pinned by the tests):
- hot is `high < temp` (strict): `prop_1_boundary` (90 -> hold, 91 -> On).
- cold is `temp < low` (strict): `prop_2_boundary` (70 -> hold, 69 -> Off).
- hold band is closed `low <= temp <= high`: `prop_3_endpoints_inclusive`.
- `set_point_valid` is `50 <= low <= high <= 110`, all non-strict (lib.rs).

**Validity hypotheses — where they are needed and where the tests over-ask.**
- `c1` carries **no** validity hypothesis (Rust `c1`), `c2` carries one. This
  asymmetry is what pins the branch order of `compute_fan_cmd`: on a malformed
  sp with `high < temp < low` the function must return `On` (hot wins). The
  concrete test `compute_fan_cmd(80, (100,60), Off) == On` confirms this.
- `compute_c2` actually only needs `low <= high`, not full validity:
  `compute_cold_general`. Likewise `aux_a_general`.
- `alt_step_b` satisfies c2, c3, c4 for **all** inputs and c1 whenever
  `low <= high`; the test filters by `set_point_valid`, which is stronger than
  needed (`alt_b_all_checks_wellformed` vs `alt_b_all_checks_valid`).
- `alt_step_a` satisfies c2, c3, c4 for all inputs, with no validity needed at
  all (both its non-hold branches return `Off`), and violates c1 at every input
  with `high < temp` (`alt_a_violates_c1`), not merely at some grid point.
- `compute_fan_cmd` and `alt_step_b` agree iff NOT (`high < temp < low`)
  (`alt_b_differs_iff`); the test only shows one direction plus one witness.

**"Exactly one check fails on the grid."** Made precise as
`alt_a_fails_exactly_one_check`: (there is a grid point violating c1) AND
(every grid point satisfies c2, c3, c4). The Rust `violated == vec!["c1"]`
is exactly this (order of `CHECKS` is fixed, so the vector equality is the
conjunction of "c1 appears" and "c2, c3, c4 do not"). The witness I used is
temp 95, sp (70, 90), latest Off; coord witnesses k = 6 and k = 10. The
unbounded content is `alt_a_violates_c1` + `alt_a_c2/c3/c4`.

**Boolean vs Prop.** `set_point_valid` stays a `bool` (used as `= true`),
matching Rust; the checks are given both as literal booleans (`cNb`) and as
Props (`cN`), with `cNb_spec` proving they coincide, so `compute_all_checks_b`
is literally the Rust `all_checks(compute_fan_cmd, …) == true`.

## 4. Where the finite tests do and do not generalise

- Generalise fully (and are proved): every property of the three step
  functions, because they are comparison-only; i64 range, 256 samples and the
  30..=130 grid were all just sampling of the same unbounded Z statements.
- Does not generalise / was not modelled: i64 overflow behaviour of the
  generators (`saturating_add`), and the f64 arithmetic in `prop_3_direct`.
  Neither says anything about the step functions.
- Underdetermined by the tests (choices I made):
  - The tests never constrain `compute_fan_cmd` on malformed sps except via
    `c1` (hot -> On) and the one `(100,60)` vector; the transliteration fixes
    the rest, and `checks_determine_on_valid` records that the four checks
    pin the function down **only** on valid set points (on e.g. sp (20,30),
    temp 10, latest On, the checks allow either output).
  - The grid encoding (`exists k` form of `step_by(5)`) is my choice; a
    `mod 5` form would be equivalent.

## 5. A mistake lia caught

My first generalisation of `aux_a_needs_validity` was
`high < low -> exists temp, high < temp < low`, which is **false** for
`low = high + 1` (no integer strictly between). The correct statement is the
iff `(exists temp, high sp < temp /\ temp < low sp) <-> high sp + 1 < low sp`
(`aux_a_needs_validity_general`). So "malformed" (`low > high`) and "has a
hot-and-cold-at-once temperature" differ exactly on the gap-1 set points.
