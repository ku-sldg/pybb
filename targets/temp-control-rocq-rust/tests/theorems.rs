//! One test group per theorem in Proofs.v, in Assumptions.v checklist order:
//!
//!   hot_means_not_cold, fanOn_when_hot, fanOff_when_cold, fanHold_in_band,
//!   fanOn_only_if_hot_or_held, spec_holds (and acceptance, which only
//!   re-exports spec_holds).
//!
//! Each theorem gets (a) a proptest over sampled `i64` temperatures and set
//! points and (b) an exhaustive sweep of a grid around the valid band. The
//! `Example` vectors at the bottom of Proofs.v are pinned as concrete tests.

use proptest::prelude::*;
use temp_control_rocq_rust::candidates::*;
use temp_control_rocq_rust::props;
use temp_control_rocq_rust::*;

// ── generators ──────────────────────────────────────────────────────────────

/// Any `Z`, approximated: full i64 range, weighted toward the physical band
/// so the branches are actually exercised.
fn any_temp() -> impl Strategy<Value = i64> {
    prop_oneof![
        4 => -200i64..=400i64,
        1 => any::<i64>(),
    ]
}

/// Any `SetPoint`, well-formed or not (the unconditioned `forall sp`).
fn any_set_point() -> impl Strategy<Value = SetPoint> {
    let coord = prop_oneof![4 => -200i64..=400i64, 1 => any::<i64>()];
    (coord.clone(), coord).prop_map(|(low, high)| SetPoint::new(low, high))
}

/// A `SetPoint` satisfying `SetPoint_valid`: 50 <= low <= high <= 110.
fn valid_set_point() -> impl Strategy<Value = SetPoint> {
    (50i64..=110).prop_flat_map(|low| (Just(low), low..=110)).prop_map(|(low, high)| SetPoint::new(low, high))
}

fn any_fan_cmd() -> impl Strategy<Value = FanCmd> {
    prop_oneof![Just(FanCmd::On), Just(FanCmd::Off)]
}

/// Exhaustive grid: temps 30..=130 (straddles the valid band on both sides),
/// set points with low, high in 40..=120 step 5 (valid and invalid), both
/// latest commands.
fn grid() -> impl Iterator<Item = (i64, SetPoint, FanCmd)> {
    let coords: Vec<i64> = (40..=120).step_by(5).map(|x| x as i64).collect();
    let sps: Vec<SetPoint> = coords
        .iter()
        .flat_map(|&low| coords.iter().map(move |&high| SetPoint::new(low, high)))
        .collect();
    (30i64..=130).flat_map(move |temp| {
        let sps = sps.clone();
        sps.into_iter()
            .flat_map(move |sp| [FanCmd::On, FanCmd::Off].into_iter().map(move |latest| (temp, sp, latest)))
    })
}

fn sweep(name: &str, check: impl Fn(i64, SetPoint, FanCmd) -> bool) {
    let failures: Vec<_> = grid().filter(|&(t, sp, l)| !check(t, sp, l)).take(5).collect();
    assert!(failures.is_empty(), "{name} fails on grid, first counterexamples: {failures:?}");
}

// ── hot_means_not_cold (Proofs.v intermediate lemma) ────────────────────────

proptest! {
    #[test]
    fn hot_means_not_cold_sampled(temp in any_temp(), sp in valid_set_point()) {
        prop_assert!(props::hot_means_not_cold(temp, sp));
    }
}

#[test]
fn hot_means_not_cold_grid() {
    sweep("hot_means_not_cold", |t, sp, _| props::hot_means_not_cold(t, sp));
}

#[test]
fn hot_means_not_cold_needs_validity() {
    // Without SetPoint_valid the lemma is false: low > high lets a temp be
    // both above high and below low. Mirrors why the lemma states Hv.
    let sp = SetPoint::new(100, 60);
    assert!(!set_point_valid(sp));
    let unconditioned = |temp: i64| !(sp.high < temp) || !(temp < sp.low);
    assert!(!unconditioned(80), "hot and cold at once when low > high");
    // The lemma as stated (with Hv) still holds, vacuously.
    assert!(props::hot_means_not_cold(80, sp));
}

// ── fanOn_when_hot : fanOn_when_hot_prop computeFanCmd ──────────────────────

proptest! {
    #[test]
    fn fan_on_when_hot_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(props::fan_on_when_hot(compute_fan_cmd, temp, sp, latest));
    }

    /// Direct form: generate only points where the hypothesis holds.
    #[test]
    fn fan_on_when_hot_direct(sp in any_set_point(), delta in 1i64..=1000, latest in any_fan_cmd()) {
        let temp = sp.high.saturating_add(delta);
        prop_assume!(sp.high < temp);
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), FanCmd::On);
    }
}

#[test]
fn fan_on_when_hot_grid() {
    sweep("fanOn_when_hot", |t, sp, l| props::fan_on_when_hot(compute_fan_cmd, t, sp, l));
}

#[test]
fn fan_on_when_hot_boundary() {
    // high < temp is strict: temp == high is in band, temp == high + 1 is hot.
    let sp = SetPoint::new(70, 90);
    assert_eq!(compute_fan_cmd(90, sp, FanCmd::Off), FanCmd::Off);
    assert_eq!(compute_fan_cmd(91, sp, FanCmd::Off), FanCmd::On);
}

// ── fanOff_when_cold : fanOff_when_cold_prop computeFanCmd ──────────────────

proptest! {
    #[test]
    fn fan_off_when_cold_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(props::fan_off_when_cold(compute_fan_cmd, temp, sp, latest));
    }

    #[test]
    fn fan_off_when_cold_direct(sp in valid_set_point(), delta in 1i64..=1000, latest in any_fan_cmd()) {
        let temp = sp.low - delta;
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), FanCmd::Off);
    }
}

#[test]
fn fan_off_when_cold_grid() {
    sweep("fanOff_when_cold", |t, sp, l| props::fan_off_when_cold(compute_fan_cmd, t, sp, l));
}

#[test]
fn fan_off_when_cold_boundary() {
    let sp = SetPoint::new(70, 90);
    assert_eq!(compute_fan_cmd(70, sp, FanCmd::On), FanCmd::On); // in band, held
    assert_eq!(compute_fan_cmd(69, sp, FanCmd::On), FanCmd::Off); // cold
}

// ── fanHold_in_band : fanHold_in_band_prop computeFanCmd ────────────────────

proptest! {
    #[test]
    fn fan_hold_in_band_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(props::fan_hold_in_band(compute_fan_cmd, temp, sp, latest));
    }

    #[test]
    fn fan_hold_in_band_direct(sp in any_set_point(), latest in any_fan_cmd(), frac in 0.0f64..=1.0) {
        prop_assume!(sp.low <= sp.high);
        let span = (sp.high as i128 - sp.low as i128) as f64;
        let temp = sp.low.saturating_add((span * frac) as i64).min(sp.high);
        prop_assert!(sp.low <= temp && temp <= sp.high);
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), latest);
    }
}

#[test]
fn fan_hold_in_band_grid() {
    sweep("fanHold_in_band", |t, sp, l| props::fan_hold_in_band(compute_fan_cmd, t, sp, l));
}

#[test]
fn fan_hold_in_band_endpoints_inclusive() {
    let sp = SetPoint::new(70, 90);
    for latest in [FanCmd::On, FanCmd::Off] {
        assert_eq!(compute_fan_cmd(70, sp, latest), latest);
        assert_eq!(compute_fan_cmd(90, sp, latest), latest);
    }
}

// ── fanOn_only_if_hot_or_held : safety ──────────────────────────────────────

proptest! {
    #[test]
    fn fan_on_only_if_hot_or_held_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(props::fan_on_only_if_hot_or_held(compute_fan_cmd, temp, sp, latest));
    }

    /// Contrapositive form: not hot and latest = Off implies output is Off.
    #[test]
    fn never_spontaneously_on(temp in any_temp(), sp in any_set_point()) {
        prop_assume!(!(sp.high < temp));
        prop_assert_eq!(compute_fan_cmd(temp, sp, FanCmd::Off), FanCmd::Off);
    }
}

#[test]
fn fan_on_only_if_hot_or_held_grid() {
    sweep("fanOn_only_if_hot_or_held", |t, sp, l| {
        props::fan_on_only_if_hot_or_held(compute_fan_cmd, t, sp, l)
    });
}

// ── spec_holds : Spec computeFanCmd (and acceptance := spec_holds) ──────────

proptest! {
    #[test]
    fn spec_holds_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(props::spec(compute_fan_cmd, temp, sp, latest));
    }
}

#[test]
fn spec_holds_grid_per_goal_checklist() {
    // Mirrors the demo's per-goal checklist: every goal green over the grid.
    for (name, goal) in props::GOALS {
        sweep(name, |t, sp, l| goal(compute_fan_cmd, t, sp, l));
    }
}

// ── Proofs.v `Example` vectors (kernel-evaluated sanity checks) ─────────────

#[test]
fn hot_vec() {
    assert_eq!(compute_fan_cmd(101, SetPoint::new(70, 90), FanCmd::Off), FanCmd::On);
}

#[test]
fn cold_vec() {
    assert_eq!(compute_fan_cmd(60, SetPoint::new(70, 90), FanCmd::On), FanCmd::Off);
}

#[test]
fn hold_vec() {
    assert_eq!(compute_fan_cmd(80, SetPoint::new(70, 90), FanCmd::On), FanCmd::On);
}

// ── Discrimination: the tests must reject what the proofs reject ────────────

#[test]
fn scene2_tamper_is_caught_by_fan_on_when_hot() {
    // Scene 2 of demo_rocq.sh: inverted hot response. Proof repair exhausts
    // because the goal is false; here the test fails for the same reason.
    let violated: Vec<&str> = props::GOALS
        .iter()
        .filter(|(_, goal)| grid().any(|(t, sp, l)| !goal(tampered_inverted_hot, t, sp, l)))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(violated, vec!["fanOn_when_hot"]);
    // The safety goal still holds of the tamper: never On without cause.
    assert!(grid().all(|(t, sp, l)| props::fan_on_only_if_hot_or_held(tampered_inverted_hot, t, sp, l)));
}

#[test]
fn hamr_step_satisfies_spec_on_valid_set_points() {
    // The microkit component's cold-first step meets every blessed goal
    // wherever SetPoint_valid holds.
    let failures: Vec<_> = grid()
        .filter(|&(_, sp, _)| set_point_valid(sp))
        .filter(|&(t, sp, l)| !props::spec(hamr_compute_fan_cmd, t, sp, l))
        .take(3)
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn hamr_step_differs_from_rocq_impl_only_on_malformed_set_points() {
    // fanOn_when_hot_prop has no SetPoint_valid hypothesis, so it pins
    // Impl.v's hot-first order: with low > high and low > temp > high the
    // Rocq impl says On, the HAMR step says Off.
    let sp = SetPoint::new(100, 60);
    assert_eq!(compute_fan_cmd(80, sp, FanCmd::Off), FanCmd::On);
    assert_eq!(hamr_compute_fan_cmd(80, sp, FanCmd::Off), FanCmd::Off);
    assert!(!props::fan_on_when_hot(hamr_compute_fan_cmd, 80, sp, FanCmd::Off));
    // And nowhere on the grid do they disagree for a well-formed set point.
    assert!(grid()
        .filter(|&(_, sp, _)| sp.low <= sp.high)
        .all(|(t, sp, l)| compute_fan_cmd(t, sp, l) == hamr_compute_fan_cmd(t, sp, l)));
}
