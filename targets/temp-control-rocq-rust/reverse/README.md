# Reverse experiment: tests -> theorems

`scrubbed-tests/` is `../` with every Rocq reference removed: comments
stripped, the `props` module inlined into the test bodies as `c1..c4`,
theorem names replaced by `prop_1..prop_4`, `aux_a`, `all_props`, and the
two foils renamed `alt_step_a` / `alt_step_b`. It still passes the same 26
tests (`cargo test`).

`derived/` is what a fresh agent, given only `scrubbed-tests/` and barred
from reading `../../temp-control-rocq`, derived and proved from it:
`Derived.v` (46 statements, no Admitted/Axiom), `Check.v` (Print
Assumptions for each; all closed), `notes.md` (test -> theorem map and the
derivation decisions). Compile with `rocq compile Derived.v` then
`rocq compile -Q . "" Check.v` from inside `derived/`.
