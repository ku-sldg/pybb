# temp-control-rocq-rust

Rust test cases that exercise the blessed Rocq theorem statements of
`../temp-control-rocq` (Props.v / Proofs.v). Not an attestation target;
an experiment in mirroring the proof obligations as executable tests.

| Rocq (Proofs.v)              | Rust                                              |
|------------------------------|---------------------------------------------------|
| `hot_means_not_cold`         | `hot_means_not_cold_*` tests                      |
| `fanOn_when_hot`             | `fan_on_when_hot_*`                               |
| `fanOff_when_cold`           | `fan_off_when_cold_*`                             |
| `fanHold_in_band`            | `fan_hold_in_band_*`                              |
| `fanOn_only_if_hot_or_held`  | `fan_on_only_if_hot_or_held_*`, `never_spontaneously_on` |
| `spec_holds` / `acceptance`  | `spec_holds_*`                                    |
| `hot_vec`, `cold_vec`, `hold_vec` | same names                                   |

Each theorem gets a proptest over sampled inputs (`*_sampled`, `*_direct`)
and an exhaustive sweep of a grid around the valid band (`*_grid`). Two
foils check that the tests discriminate: the Scene 2 tamper from
`examples/demo_rocq.sh` and the HAMR microkit component's cold-first step.

```bash
cargo test
```
