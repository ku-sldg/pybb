
pub mod types {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FanCmd {
        On,
        Off,
    }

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

    pub fn set_point_valid(sp: SetPoint) -> bool {
        50 <= sp.low && sp.low <= sp.high && sp.high <= 110
    }

    pub type Step = fn(i64, SetPoint, FanCmd) -> FanCmd;
}

pub mod candidates {
    use super::types::*;

    pub fn compute_fan_cmd(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if sp.high < temp {
            FanCmd::On
        } else if temp < sp.low {
            FanCmd::Off
        } else {
            latest
        }
    }

    pub fn alt_step_b(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if temp < sp.low {
            FanCmd::Off
        } else if temp > sp.high {
            FanCmd::On
        } else {
            latest
        }
    }

    pub fn alt_step_a(temp: i64, sp: SetPoint, latest: FanCmd) -> FanCmd {
        if sp.high < temp {
            FanCmd::Off
        } else if temp < sp.low {
            FanCmd::Off
        } else {
            latest
        }
    }
}

pub use candidates::*;
pub use types::*;
