// RENDERED from the blessed Props.v by pybb.attestation.rocq_tests — do not edit.
// Byte-anchored to its golden: the hash is measured before `cargo test` runs,
// and a drifted rendering is regenerated from the BLESSED bytes (TestsRegenerateKS).
// Rocq identifiers are kept verbatim; record projections are functions so that
// application (`low sp` -> `low(sp)`) renders uniformly here and in build.rs.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FanCmd { On, Off }
pub use FanCmd::*;
pub const FanCmd_ALL: [FanCmd; 2] = [FanCmd::On, FanCmd::Off];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetPoint { pub low: i64, pub high: i64 }
pub const fn mkSetPoint(low: i64, high: i64) -> SetPoint { SetPoint { low, high } }
pub fn low(x: SetPoint) -> i64 { x.low }
pub fn high(x: SetPoint) -> i64 { x.high }

pub fn SetPoint_valid(sp: SetPoint) -> bool {
    ((50 <= low(sp)) && ((low(sp) <= high(sp)) && (high(sp) <= 110)))
}

pub type Step = fn(i64, SetPoint, FanCmd) -> FanCmd;

pub fn fanOn_when_hot_prop(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
    (!((high(sp) < temp)) || (f(temp, sp, latest) == On))
}

pub fn fanOff_when_cold_prop(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
    (!(SetPoint_valid(sp)) || (!((temp < low(sp))) || (f(temp, sp, latest) == Off)))
}

pub fn fanHold_in_band_prop(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
    (!((low(sp) <= temp)) || (!((temp <= high(sp))) || (f(temp, sp, latest) == latest)))
}

pub fn fanOn_only_if_hot_or_held_prop(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
    (!((f(temp, sp, latest) == On)) || ((high(sp) < temp) || (latest == On)))
}

pub fn Spec(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool {
    (fanOn_when_hot_prop(f, temp, sp, latest) && (fanOff_when_cold_prop(f, temp, sp, latest) && (fanHold_in_band_prop(f, temp, sp, latest) && fanOn_only_if_hot_or_held_prop(f, temp, sp, latest))))
}

// ── test domains ──
/// Temperatures: the blessed validity literals ± 20, plus the i64 extremes.
pub fn i64_grid() -> Vec<i64> {
    let mut v: Vec<i64> = (30..=130).collect();
    v.extend([i64::MIN, -1, 0, i64::MAX]);
    v
}
/// Every SetPoint: each Z field on a step-5 lattice straddling the valid band (malformed ones included).
pub fn SetPoint_grid() -> Vec<SetPoint> {
    let mut v = Vec::new();
    for low in (40..=120).step_by(5) { for high in (40..=120).step_by(5) { v.push(mkSetPoint(low, high)); }}
    v
}

// ── one grid test per blessed goal, and the Spec ──
#[cfg(test)]
#[test]
fn test_fanOn_when_hot_prop() {
    let mut refuted: Vec<String> = Vec::new();
    for temp in i64_grid() { for sp in SetPoint_grid() { for latest in FanCmd_ALL.to_vec() { if !fanOn_when_hot_prop(computeFanCmd, temp, sp, latest) && refuted.len() < 3 { refuted.push(format!("temp={temp:?}, sp={sp:?}, latest={latest:?}")); } }}}
    assert!(refuted.is_empty(), "fanOn_when_hot_prop refuted of computeFanCmd at {}", refuted.join(" | "));
}
#[cfg(test)]
#[test]
fn test_fanOff_when_cold_prop() {
    let mut refuted: Vec<String> = Vec::new();
    for temp in i64_grid() { for sp in SetPoint_grid() { for latest in FanCmd_ALL.to_vec() { if !fanOff_when_cold_prop(computeFanCmd, temp, sp, latest) && refuted.len() < 3 { refuted.push(format!("temp={temp:?}, sp={sp:?}, latest={latest:?}")); } }}}
    assert!(refuted.is_empty(), "fanOff_when_cold_prop refuted of computeFanCmd at {}", refuted.join(" | "));
}
#[cfg(test)]
#[test]
fn test_fanHold_in_band_prop() {
    let mut refuted: Vec<String> = Vec::new();
    for temp in i64_grid() { for sp in SetPoint_grid() { for latest in FanCmd_ALL.to_vec() { if !fanHold_in_band_prop(computeFanCmd, temp, sp, latest) && refuted.len() < 3 { refuted.push(format!("temp={temp:?}, sp={sp:?}, latest={latest:?}")); } }}}
    assert!(refuted.is_empty(), "fanHold_in_band_prop refuted of computeFanCmd at {}", refuted.join(" | "));
}
#[cfg(test)]
#[test]
fn test_fanOn_only_if_hot_or_held_prop() {
    let mut refuted: Vec<String> = Vec::new();
    for temp in i64_grid() { for sp in SetPoint_grid() { for latest in FanCmd_ALL.to_vec() { if !fanOn_only_if_hot_or_held_prop(computeFanCmd, temp, sp, latest) && refuted.len() < 3 { refuted.push(format!("temp={temp:?}, sp={sp:?}, latest={latest:?}")); } }}}
    assert!(refuted.is_empty(), "fanOn_only_if_hot_or_held_prop refuted of computeFanCmd at {}", refuted.join(" | "));
}
#[cfg(test)]
#[test]
fn test_Spec() {
    let mut refuted: Vec<String> = Vec::new();
    for temp in i64_grid() { for sp in SetPoint_grid() { for latest in FanCmd_ALL.to_vec() { if !Spec(computeFanCmd, temp, sp, latest) && refuted.len() < 3 { refuted.push(format!("temp={temp:?}, sp={sp:?}, latest={latest:?}")); } }}}
    assert!(refuted.is_empty(), "Spec refuted of computeFanCmd at {}", refuted.join(" | "));
}
