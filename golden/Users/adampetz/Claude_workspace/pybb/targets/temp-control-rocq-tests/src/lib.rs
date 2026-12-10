// The harness root (fixed; hashed as a harness anchor). Two renderings
// meet here, with different sources of authority:
//   spec.rs  — rendered from the BLESSED Props.v at blessing time by
//              pybb.attestation.rocq_tests (byte-anchored to its golden):
//              types, the goal properties as predicates, and one grid
//              test per blessed goal. The tests judge against the
//              blessing, never the live spec.
//   impl.rs  — transliterated from the LIVE Impl.v by build.rs every time
//              cargo builds: the implementation is mutable, and the tests
//              must see the one that exists now.
// `include!` (not `mod`) so every item sits at the crate root: test names
// in libtest's output are then exactly the rendered function names the
// appraiser's `tests` list carries.
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals,
         unused_parens, dead_code)]

include!("spec.rs");
include!(concat!(env!("OUT_DIR"), "/impl.rs"));
