
use proptest::prelude::*;
use fan_step::*;
type Step = fn(i64, SetPoint, FanCmd) -> FanCmd;
type Check = fn(Step, i64, SetPoint, FanCmd) -> bool;

fn c1(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool { !(sp.high < temp) || f(temp, sp, latest) == FanCmd::On }
fn c2(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool { !(set_point_valid(sp) && temp < sp.low) || f(temp, sp, latest) == FanCmd::Off }
fn c3(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool { !(sp.low <= temp && temp <= sp.high) || f(temp, sp, latest) == latest }
fn c4(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool { f(temp, sp, latest) != FanCmd::On || sp.high < temp || latest == FanCmd::On }
fn all_checks(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool { c1(f, temp, sp, latest) && c2(f, temp, sp, latest) && c3(f, temp, sp, latest) && c4(f, temp, sp, latest) }
const CHECKS: [(&str, Check); 4] = [("c1", c1), ("c2", c2), ("c3", c3), ("c4", c4)];



fn any_temp() -> impl Strategy<Value = i64> {
    prop_oneof![
        4 => -200i64..=400i64,
        1 => any::<i64>(),
    ]
}

fn any_set_point() -> impl Strategy<Value = SetPoint> {
    let coord = prop_oneof![4 => -200i64..=400i64, 1 => any::<i64>()];
    (coord.clone(), coord).prop_map(|(low, high)| SetPoint::new(low, high))
}

fn valid_set_point() -> impl Strategy<Value = SetPoint> {
    (50i64..=110).prop_flat_map(|low| (Just(low), low..=110)).prop_map(|(low, high)| SetPoint::new(low, high))
}

fn any_fan_cmd() -> impl Strategy<Value = FanCmd> {
    prop_oneof![Just(FanCmd::On), Just(FanCmd::Off)]
}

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


proptest! {
    #[test]
    fn aux_a_sampled(temp in any_temp(), sp in valid_set_point()) {
        prop_assert!((!(set_point_valid(sp) && sp.high < temp) || !(temp < sp.low)));
    }
}

#[test]
fn aux_a_grid() {
    sweep("aux_a", |t, sp, _| (!(set_point_valid(sp) && sp.high < t) || !(t < sp.low)));
}

#[test]
fn aux_a_needs_validity() {
    let sp = SetPoint::new(100, 60);
    assert!(!set_point_valid(sp));
    let unconditioned = |temp: i64| !(sp.high < temp) || !(temp < sp.low);
    assert!(!unconditioned(80), "hot and cold at once when low > high");
    assert!((!(set_point_valid(sp) && sp.high < 80) || !(80 < sp.low)));
}


proptest! {
    #[test]
    fn prop_1_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!((!(sp.high < temp) || compute_fan_cmd(temp, sp, latest) == FanCmd::On));
    }

    #[test]
    fn prop_1_direct(sp in any_set_point(), delta in 1i64..=1000, latest in any_fan_cmd()) {
        let temp = sp.high.saturating_add(delta);
        prop_assume!(sp.high < temp);
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), FanCmd::On);
    }
}

#[test]
fn prop_1_grid() {
    sweep("c1", |t, sp, l| (!(sp.high < t) || compute_fan_cmd(t, sp, l) == FanCmd::On));
}

#[test]
fn prop_1_boundary() {
    let sp = SetPoint::new(70, 90);
    assert_eq!(compute_fan_cmd(90, sp, FanCmd::Off), FanCmd::Off);
    assert_eq!(compute_fan_cmd(91, sp, FanCmd::Off), FanCmd::On);
}


proptest! {
    #[test]
    fn prop_2_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!((!(set_point_valid(sp) && temp < sp.low) || compute_fan_cmd(temp, sp, latest) == FanCmd::Off));
    }

    #[test]
    fn prop_2_direct(sp in valid_set_point(), delta in 1i64..=1000, latest in any_fan_cmd()) {
        let temp = sp.low - delta;
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), FanCmd::Off);
    }
}

#[test]
fn prop_2_grid() {
    sweep("c2", |t, sp, l| (!(set_point_valid(sp) && t < sp.low) || compute_fan_cmd(t, sp, l) == FanCmd::Off));
}

#[test]
fn prop_2_boundary() {
    let sp = SetPoint::new(70, 90);
    assert_eq!(compute_fan_cmd(70, sp, FanCmd::On), FanCmd::On);
    assert_eq!(compute_fan_cmd(69, sp, FanCmd::On), FanCmd::Off);
}


proptest! {
    #[test]
    fn prop_3_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!((!(sp.low <= temp && temp <= sp.high) || compute_fan_cmd(temp, sp, latest) == latest));
    }

    #[test]
    fn prop_3_direct(sp in any_set_point(), latest in any_fan_cmd(), frac in 0.0f64..=1.0) {
        prop_assume!(sp.low <= sp.high);
        let span = (sp.high as i128 - sp.low as i128) as f64;
        let temp = sp.low.saturating_add((span * frac) as i64).min(sp.high);
        prop_assert!(sp.low <= temp && temp <= sp.high);
        prop_assert_eq!(compute_fan_cmd(temp, sp, latest), latest);
    }
}

#[test]
fn prop_3_grid() {
    sweep("c3", |t, sp, l| (!(sp.low <= t && t <= sp.high) || compute_fan_cmd(t, sp, l) == l));
}

#[test]
fn prop_3_endpoints_inclusive() {
    let sp = SetPoint::new(70, 90);
    for latest in [FanCmd::On, FanCmd::Off] {
        assert_eq!(compute_fan_cmd(70, sp, latest), latest);
        assert_eq!(compute_fan_cmd(90, sp, latest), latest);
    }
}


proptest! {
    #[test]
    fn prop_4_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!((compute_fan_cmd(temp, sp, latest) != FanCmd::On || sp.high < temp || latest == FanCmd::On));
    }

    #[test]
    fn prop_4_contra(temp in any_temp(), sp in any_set_point()) {
        prop_assume!(!(sp.high < temp));
        prop_assert_eq!(compute_fan_cmd(temp, sp, FanCmd::Off), FanCmd::Off);
    }
}

#[test]
fn prop_4_grid() {
    sweep("c4", |t, sp, l| {
        (compute_fan_cmd(t, sp, l) != FanCmd::On || sp.high < t || l == FanCmd::On)
    });
}


proptest! {
    #[test]
    fn all_props_sampled(temp in any_temp(), sp in any_set_point(), latest in any_fan_cmd()) {
        prop_assert!(all_checks(compute_fan_cmd, temp, sp, latest));
    }
}

#[test]
fn all_props_grid() {
    for (name, goal) in CHECKS {
        sweep(name, |t, sp, l| goal(compute_fan_cmd, t, sp, l));
    }
}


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


#[test]
fn alt_step_a_fails_exactly_one_check() {
    let violated: Vec<&str> = CHECKS
        .iter()
        .filter(|(_, goal)| grid().any(|(t, sp, l)| !goal(alt_step_a, t, sp, l)))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(violated, vec!["c1"]);
    assert!(grid().all(|(t, sp, l)| (alt_step_a(t, sp, l) != FanCmd::On || sp.high < t || l == FanCmd::On)));
}

#[test]
fn alt_step_b_passes_all_checks_on_valid_set_points() {
    let failures: Vec<_> = grid()
        .filter(|&(_, sp, _)| set_point_valid(sp))
        .filter(|&(t, sp, l)| !all_checks(alt_step_b, t, sp, l))
        .take(3)
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn alt_step_b_differs_only_on_malformed_set_points() {
    let sp = SetPoint::new(100, 60);
    assert_eq!(compute_fan_cmd(80, sp, FanCmd::Off), FanCmd::On);
    assert_eq!(alt_step_b(80, sp, FanCmd::Off), FanCmd::Off);
    assert!(!c1(alt_step_b, 80, sp, FanCmd::Off));
    assert!(grid()
        .filter(|&(_, sp, _)| sp.low <= sp.high)
        .all(|(t, sp, l)| compute_fan_cmd(t, sp, l) == alt_step_b(t, sp, l)));
}
