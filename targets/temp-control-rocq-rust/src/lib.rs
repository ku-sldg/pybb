//! Rust mirror of `targets/temp-control-rocq`.
//!
//! `types`      <-> Props.v  (FanCmd, SetPoint, SetPoint_valid, Step)
//! `props`      <-> Props.v  (the four goal properties and `Spec`, as
//!                            executable predicates over one sample point)
//! `candidates` <-> Impl.v   (`compute_fan_cmd` is the transliteration) plus
//!                            two foils the tests use to show they discriminate.
//!
//! The Rocq theorems are universally quantified over `Z`; the tests in
//! `tests/theorems.rs` approximate each `forall` with proptest sampling over
//! `i64` plus an exhaustive sweep of a small grid, and pin the kernel-evaluated
//! `Example` vectors from Proofs.v as concrete cases.

pub mod types {
    /// Props.v: `Inductive FanCmd : Set := On | Off.`
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FanCmd {
        On,
        Off,
    }

    /// Props.v: `Record SetPoint := mkSetPoint { low : Z; high : Z }.`
    /// `Z` is unbounded; `i64` stands in for it here.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct SetPoint {
        pub low: i64,
        pub high: i64,
    }

    impl SetPoint {
        pub const fn new(low: i64, high: i64) -> Self {
            SetPoint { low, high }
        }
    }

    /// Props.v: `SetPoint_valid sp := 50 <= low sp /\ low sp <= high sp /\ high sp <= 110.`
    pub fn set_point_valid(sp: SetPoint) -> bool {
        50 <= sp.low && sp.low <= sp.high && sp.high <= 110
    }

    /// Props.v: `Definition Step : Type := Z -> SetPoint -> FanCmd -> FanCmd.`
    pub type Step = fn(i64, SetPoint, FanCmd) -> FanCmd;
}

pub mod props {
    //! Each function is the body of the corresponding `forall` in Props.v,
    //! evaluated at one point `(temp, sp, latest)`. An implication
    //! `H -> C` becomes `!H || C`, so a point where the hypothesis fails
    //! passes vacuously, exactly as in the Rocq statement.
    use super::types::*;

    /// `fanOn_when_hot_prop f`: `high sp < temp -> f temp sp latest = On`.
    pub fn fan_on_when_hot(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
        !(sp.high < temp) || f(temp, sp, latest) == FanCmd::On
    }

    /// `fanOff_when_cold_prop f`:
    /// `SetPoint_valid sp -> temp < low sp -> f temp sp latest = Off`.
    pub fn fan_off_when_cold(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
        !(set_point_valid(sp) && temp < sp.low) || f(temp, sp, latest) == FanCmd::Off
    }

    /// `fanHold_in_band_prop f`:
    /// `low sp <= temp -> temp <= high sp -> f temp sp latest = latest`.
    pub fn fan_hold_in_band(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
        !(sp.low <= temp && temp <= sp.high) || f(temp, sp, latest) == latest
    }

    /// `fanOn_only_if_hot_or_held_prop f`:
    /// `f temp sp latest = On -> high sp < temp \/ latest = On`.
    pub fn fan_on_only_if_hot_or_held(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
        f(temp, sp, latest) != FanCmd::On || sp.high < temp || latest == FanCmd::On
    }

    /// `Spec f`: the conjunction of the four goal properties at one point.
    pub fn spec(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
        fan_on_when_hot(f, temp, sp, latest)
            && fan_off_when_cold(f, temp, sp, latest)
            && fan_hold_in_band(f, temp, sp, latest)
            && fan_on_only_if_hot_or_held(f, temp, sp, latest)
    }

    /// Proofs.v intermediate lemma `hot_means_not_cold`:
    /// `SetPoint_valid sp -> high sp < temp -> ~ (temp < low sp)`.
    pub fn hot_means_not_cold(temp: i64, sp: SetPoint) -> bool {
        !(set_point_valid(sp) && sp.high < temp) || !(temp < sp.low)
    }

    /// Every goal property, named as in the Rocq checklist, for per-goal
    /// reporting.
    pub const GOALS: [(&str, fn(Step, i64, SetPoint, FanCmd) -> bool); 4] = [
        ("fanOn_when_hot", fan_on_when_hot),
        ("fanOff_when_cold", fan_off_when_cold),
        ("fanHold_in_band", fan_hold_in_band),
        ("fanOn_only_if_hot_or_held", fan_on_only_if_hot_or_held),
    ];
}

pub mod candidates {
    use super::types::*;

    /// Impl.v, transliterated:
    /// ```text
    /// if high sp <? temp then On
    /// else if temp <? low sp then Off
    /// else latest
    /// ```
    pub fn compute_fan_cmd(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if sp.high < temp {
            FanCmd::On
        } else if temp < sp.low {
            FanCmd::Off
        } else {
            latest
        }
    }

    /// The HAMR `tcproc_tempControl::timeTriggered` step
    /// (targets/temp-control-microkit), which tests the COLD branch first.
    /// Equivalent to `compute_fan_cmd` whenever `low <= high`; differs on
    /// malformed set points, which is why Props.v's `fanOff_when_cold_prop`
    /// carries a `SetPoint_valid` hypothesis but `fanOn_when_hot_prop` does
    /// not: the blessed statements were written against Impl.v's order.
    pub fn hamr_compute_fan_cmd(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if temp < sp.low {
            FanCmd::Off
        } else if temp > sp.high {
            FanCmd::On
        } else {
            latest
        }
    }

    /// demo_rocq.sh Scene 2: the implementation tamper that inverts the hot
    /// response. Elaborates fine; the blessed goals are false of it.
    pub fn tampered_inverted_hot(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if sp.high < temp {
            FanCmd::Off
        } else if temp < sp.low {
            FanCmd::Off
        } else {
            latest
        }
    }
}

pub use candidates::compute_fan_cmd;
pub use types::*;
