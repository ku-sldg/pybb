"""
The Rocq example's tests class (docs/rocq_tests_plan.md), ungated: the
deterministic renderer over the committed blessed statements, its
refusals, the appraiser's coverage contract, the committed rendering's
consistency with the committed Props.v, and the regeneration rung's two
outcomes (regenerate + request a restart / decline). Everything that runs
cargo or the CVM lives in test_integration_rocq.py.
"""
import json
import re
from pathlib import Path

import pytest

from pybb.blackboard import Blackboard
# imported as a module: pytest would otherwise collect `test_names` and
# `TestsRegenerateKS` from this namespace as tests
import pybb.attestation.rocq_tests as rt
from pybb.attestation.rocq_tests import RenderRefusal, render_spec_tests, spec_conjuncts

REPO = Path(__file__).parent.parent
PROPS = REPO / "targets" / "temp-control-rocq" / "TempControl" / "Props.v"
CRATE = REPO / "targets" / "temp-control-rocq-tests"
FIXTURE = REPO / "tests" / "fixtures" / "temp_control_rocq_tests"
CONJUNCTS = ["fanOn_when_hot_prop", "fanOff_when_cold_prop",
             "fanHold_in_band_prop", "fanOn_only_if_hot_or_held_prop"]


def test_renders_every_blessed_declaration_verbatim_named():
    out = render_spec_tests(PROPS.read_text(), "computeFanCmd")
    assert "pub enum FanCmd { On, Off }" in out
    assert "pub struct SetPoint { pub low: i64, pub high: i64 }" in out
    assert "pub fn low(x: SetPoint) -> i64" in out  # projections are functions
    assert "pub type Step = fn(i64, SetPoint, FanCmd) -> FanCmd;" in out
    assert "pub fn SetPoint_valid(sp: SetPoint) -> bool" in out
    for prop in CONJUNCTS:
        assert f"pub fn {prop}(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool" in out
        assert f"fn test_{prop}()" in out
    # the Spec conjunction is completed with the quantified binders
    assert "pub fn Spec(f: Step, temp: i64, sp: SetPoint, latest: FanCmd) -> bool" in out
    assert "fanOn_when_hot_prop(f, temp, sp, latest) && " in out
    assert "fn test_Spec()" in out


def test_implication_and_disjunction_render_as_boolean_connectives():
    out = render_spec_tests(PROPS.read_text(), "computeFanCmd")
    hot = out[out.index("pub fn fanOn_when_hot_prop"):]
    hot = hot[:hot.index("}\n")]
    assert "(!((high(sp) < temp)) || (f(temp, sp, latest) == On))" in hot
    safety = out[out.index("pub fn fanOn_only_if_hot_or_held_prop"):]
    safety = safety[:safety.index("}\n")]
    assert "((high(sp) < temp) || (latest == On))" in safety


def test_grid_is_derived_from_the_validity_literals():
    out = render_spec_tests(PROPS.read_text(), "computeFanCmd")
    assert "(30..=130).collect()" in out          # 50 - 20 .. 110 + 20
    assert "(40..=120).step_by(5)" in out         # 50 - 10 .. 110 + 10
    assert "i64::MIN, -1, 0, i64::MAX" in out


def test_rendering_is_deterministic():
    text = PROPS.read_text()
    assert render_spec_tests(text, "computeFanCmd") == render_spec_tests(text, "computeFanCmd")


def test_coverage_contract_is_conjuncts_then_spec():
    assert spec_conjuncts(PROPS.read_text()) == CONJUNCTS
    assert rt.test_names(PROPS.read_text()) == [f"test_{p}" for p in CONJUNCTS] + ["test_Spec"]


def test_committed_rendering_and_fixture_match_the_committed_statements():
    """The committed src/spec.rs IS the rendering of the committed Props.v,
    and the committed protocol dir carries the matching coverage list and
    anchors (the consistency test of the derived artifacts)."""
    text = PROPS.read_text()
    assert (CRATE / "src" / "spec.rs").read_text() == render_spec_tests(text, "computeFanCmd")
    args = json.loads((FIXTURE / "asp_args.json").read_text())
    run = args["run_command_cargo"]["temp_control_rocq_cargo_tests_targ"]
    assert run["tests"] == rt.test_names(text)
    assert run["exe_args"] == ["test", "--offline", "--lib"]
    anchored = {Path(a["filepath"]).name for a in args["hashfile"].values()
                if not a.get("measure_in_place")}
    assert anchored == {"spec.rs", "Cargo.toml", "build.rs", "lib.rs"}
    tools = {Path(a["filepath"]).name for a in args["hashfile"].values()
             if a.get("measure_in_place")}
    assert {"cargo", "rustc"} <= tools


def test_restatement_through_a_blessed_helper_relation_renders():
    """The demo's sanctioned restatement: a `commands` relation wrapping a
    conclusion is a Prop definition like any other, applied saturated."""
    text = PROPS.read_text()
    helper = ("Definition commands (f : Step) (t : Z) (sp : SetPoint)\n"
              "                    (l c : FanCmd) : Prop :=\n  f t sp l = c.\n\n")
    marker = "(* Goal: currentTemp above the band commands the fan On. *)"
    text = text.replace(marker, helper + marker).replace(
        "    high sp < temp -> f temp sp latest = On.",
        "    high sp < temp -> commands f temp sp latest On.")
    out = render_spec_tests(text, "computeFanCmd")
    assert "pub fn commands(f: Step, t: i64, sp: SetPoint, l: FanCmd, c: FanCmd) -> bool" in out
    assert "commands(f, temp, sp, latest, On)" in out


@pytest.mark.parametrize("edit, reason", [
    (lambda t: t.replace("| Off.", "| Off\n  | Hold (n : Z)."), "non-nullary constructor"),
    (lambda t: t.replace("high : Z", "high : nat"), "only Z fields"),
    (lambda t: t + "\nTheorem t : True. Proof. exact I. Qed.\n", "not a statement declaration"),
    (lambda t: t.replace("high sp < temp -> f temp sp latest = On.",
                         "exists k, high sp < k -> f temp sp latest = On."), "unsupported construct"),
    (lambda t: t.replace("Definition Spec", "Definition Spek"), "no `Spec` conjunction"),
])
def test_renderer_refuses_constructs_outside_the_grammar(edit, reason):
    with pytest.raises(RenderRefusal, match=re.escape(reason)):
        render_spec_tests(edit(PROPS.read_text()), "computeFanCmd")


def _board_with_failed_entry(key: str) -> Blackboard:
    bb = Blackboard()
    bb.write_entry(key=key, predicate="attestation", measurement={"protocol": "p"},
                   result={"ok": False})
    entry = bb.get_entry(key)
    bb.set_entry(key, entry.model_copy(update={"good_standing": False}))
    return bb


def test_regenerate_ks_rerenders_drifted_rendering_and_requests_restart(tmp_path, capsys):
    crate = tmp_path / "crate"
    (crate / "src").mkdir(parents=True)
    text = PROPS.read_text()
    canonical = render_spec_tests(text, "computeFanCmd")
    drifted = canonical.replace("fn test_fanHold_in_band_prop()", "fn test_fanHold_in_band_prop_renamed()")
    (crate / "src" / "spec.rs").write_text(drifted)
    ks = rt.TestsRegenerateKS(crate_root=str(crate), impl_name="computeFanCmd", blessed_text=text)
    bb = _board_with_failed_entry("p:tests")
    ks.execute(bb, ["p:tests"])
    assert (crate / "src" / "spec.rs").read_text() == canonical
    assert "p:tests" in bb.restart_requests
    assert "regenerated src/spec.rs from the blessed statements" in capsys.readouterr().out


def test_regenerate_ks_declines_when_canonical_and_spends_no_restart(tmp_path, capsys):
    crate = tmp_path / "crate"
    (crate / "src").mkdir(parents=True)
    text = PROPS.read_text()
    (crate / "src" / "spec.rs").write_text(render_spec_tests(text, "computeFanCmd"))
    ks = rt.TestsRegenerateKS(crate_root=str(crate), impl_name="computeFanCmd", blessed_text=text)
    bb = _board_with_failed_entry("p:tests")
    ks.execute(bb, ["p:tests"])
    assert not bb.restart_requests
    assert "behavioral failure, nothing to regenerate" in capsys.readouterr().out
