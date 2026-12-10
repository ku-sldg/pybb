"""
Shared driver for the Rocq attestation examples (phase 1): protocol-dir
generation, provisioning, attestation episodes, and the tamper demos,
parameterized by a per-package RocqExampleConfig. A focused mirror of
examples/lean_workflow.py — same artifact-class organization, adapted to
what the Rocq toolchain gives us.

The protocols are organized by ARTIFACT CLASS, one protocol family per
class:

    <p>_model         the blessed full model: per blessed file, readfile
                      (whole-file content, signed at provisioning — the
                      administrator's blessing) AND hashfile (the cheap
                      episode check), one SIG. Promote-owned: ordinary
                      re-provisioning never refreshes it.
    <p>_contracts     every attributable contract region of the BLESSED
                      files: one readfile_range per top-level declaration,
                      named by declaration. Always-run — contract-region
                      tamper must not hide behind a passing hash tier.
                      (Mutable files — Impl.v, Proofs.v — carry no
                      structural goldens: their attested property is
                      provability, not bytes.)
    <p>_verification  TWO targets in one term, sequenced: `dune build`
                      (every file must elaborate — but `Admitted.` and
                      `Axiom` elaborate cleanly, so this alone proves
                      nothing) then the assumptions audit, `rocq compile`
                      of the package-root Print Assumptions file. The
                      appraiser (run_command_rocq_appr, assumptions mode)
                      requires every audited goal to be "Closed under the
                      global context"; an Admitted proof or a smuggled
                      Axiom anywhere beneath a goal is refuted BY NAME.
                      The rocq/dune toolchain is hashed in the same term,
                      before the invocations (measure-then-use).

    <p>_tests         the behavioral class (docs/rocq_tests_plan.md):
                      the spec test module is a RENDERING of the blessed
                      Props.v (byte-anchored, measured then used), the
                      harness's build.rs transliterates the LIVE Impl.v,
                      and `cargo test` judges one grid test per blessed
                      goal; the appraiser (run_command_cargo_appr, tests
                      mode) requires every named test to pass, count
                      matched. Fail -> regenerate the rendering from the
                      blessed bytes (declines when canonical) -> escalate.

Three entries mirror the pipeline: <p>:model (fail -> <p>_contracts
refines the attribution -> [--repair] restore), <p>:contracts always-run
(fail -> [--repair] restore), and <p>:verification ALWAYS-RUN (fail ->
escalate). Unlike the Lean tiers there is no --validate gate: the audit
is cheap, and it is the point of this example — elaboration success is
NOT provability, only the audit separates them.

Scenarios are PURE CONFIGURATION: examples/temp_control_rocq.py is a
thin config module over this driver; nothing here knows the scenario.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from pybb import BlackboardController
from pybb.attestation import (
    carry_goldens,
    CvmSubprocessClient,
    OutOfBandRepairKS,
    ProtocolDir,
    RestartEpisodeKS,
    RocqImplSynthesisKS,
    RocqOutOfBandRepairKS,
    RocqPackageSynthesisKS,
    RocqProofSynthesisKS,
    AuditRegenerateKS,
    RocqSpecGuidedImplEngine,
    RocqSliceRestoreKS,
    StartAttestationKS,
    TargetSnapshot,
    TierKS,
    WholeFileRestoreKS,
    attestation_request,
    make_provision_predicate,
    make_attestation_predicate,
    make_readiness_predicate,
    readiness_request,
    request_provision,
    splice_proof_rocq,
    stub_impl_axiom,
    trust_summary,
)
from pybb.attestation.copland import with_asp_targids
from pybb.attestation.proof_status import render_checklist, stale_files
from pybb.attestation.props import write_model_protocol_dir
from pybb.attestation.rocq_status import rocq_goal_checklist
from pybb.attestation.rocq_tests import (
    RENDER_STRATEGIES,
    RenderRefusal,
    TestsRegenerateKS,
    render_spec_tests,
    test_names,
)
from pybb.attestation.rocq_synthesis import make_isolation_status
from pybb.attestation.targetmap import (
    build_term,
    derive_targets_from_rocq,
    rocq_decl_spans,
)
from pybb.attestation.tools import (
    ASP_USES,
    register_tool,
    weave_tool_measurements,
)

REPO = Path(__file__).parent.parent
FIXTURES = REPO / "tests" / "fixtures"
GOLDEN_ROOT = REPO / "golden"
EVIDENCE_DIR = REPO / "evidence"  # per-episode archived responses (gzipped)

# ── attestation ledger (docs/ledger.md), opt-in via --ledger ─────────────────
# With a ledger every protocol runs as the nonce'd two-run flow and its records
# land in immudb (or a FileLedger); readiness additionally reports ledger
# assurance and the stack/blessing state. Off by default: nothing else changes.
_LEDGER: dict = {"ledger": None, "config": None}


def configure_ledger(spec: str | None, shape: str | None = None) -> None:
    """`immudb` (connection from the environment / ~/.pybb) or a FileLedger
    path; `shape` is the bundle shape for every protocol (docs/ledger.md:
    `split`, the default, or `combined`)."""
    if not spec:
        return
    from pybb.attestation.ledger import LedgerConfig
    cfg = LedgerConfig(golden_root=str(GOLDEN_ROOT), **({"default_shape": shape} if shape else {}))
    if spec == "immudb":
        from pybb.attestation import ImmudbLedger
        ledger = ImmudbLedger(cfg)
        where = f"immudb {cfg.host}:{cfg.port}/{cfg.db}"
    else:
        from pybb.attestation import FileLedger
        ledger = FileLedger(spec)
        where = f"file {spec}"
    _LEDGER.update(ledger=ledger, config=cfg)
    print(f"ledger: {where} (appraiser {cfg.appraiser_id or 'from ~/.pybb'}, shape {cfg.default_shape})")


def _attestation(client, protocols: dict, archive_dir=None):
    return make_attestation_predicate(client, protocols, archive_dir=archive_dir,
                                      ledger=_LEDGER["ledger"], ledger_config=_LEDGER["config"])


def _readiness(protocols: dict, client=None):
    return make_readiness_predicate(protocols, baseline_root=GOLDEN_ROOT, client=client,
                                    ledger_config=_LEDGER["config"], ledger=_LEDGER["ledger"])
CONTRACTS_TEMPLATE = "temp_control_aadl_slang_l2"  # session/manifest shape
WORKSPACE_BIN = Path.home() / "Claude_workspace" / "bin"
OPAM_BIN = Path.home() / ".opam" / "5.2" / "bin"

# Just-in-time tool measurement: the rocq toolchain (workspace wrappers ->
# pinned opam-switch binaries) is hashed IN THE SAME TERM as the
# verification tier's tool invocations, sequenced before the uses. Same
# cadence knob as the Lean driver; phase 1 uses the default.
TOOL_CADENCE = "per_use"

_APPR = {"TERM_CONSTRUCTOR": "asp", "TERM_BODY": {"ASP_CONSTRUCTOR": "APPR"}}
TIER_SESSION = {
    "Session_Plc": "P0", "Plc_Mapping": {}, "PubKey_Mapping": {},
    "Session_Context": {
        "ASP_Types": {
            "run_command_dune": {
                "FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"},
                "ATTRS": []},
            "run_command_rocq": {
                "FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"},
                "ATTRS": []},
            "run_command_rocq_appr": {
                # EXTEND: the appraiser retains the evidence it judged, so
                # the tool's output survives into the episode response and
                # the verified appraisal summary lifts it per entry
                # (ComponentResult.measured_b64) — the per-target join
                # material
                "FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"},
                "ATTRS": []},
            # the tests class (docs/rocq_tests_plan.md): `cargo test` over
            # the rendered harness, appraised in tests mode (a `tests`
            # coverage list, the analogue of the audit's `goals`)
            "run_command_cargo": {
                "FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"},
                "ATTRS": []},
            "run_command_cargo_appr": {
                "FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"},
                "ATTRS": []},
        },
        # one companion appraises both command ASPs: build mode (no
        # `goals` in the target's args) for dune, assumptions mode
        # (`goals` present) for the audit
        "ASP_Comps": {"run_command_dune": "run_command_rocq_appr",
                      "run_command_rocq": "run_command_rocq_appr",
                      "run_command_cargo": "run_command_cargo_appr"},
    },
}
TIER_MANIFEST = {"ASPS": ["run_command_dune", "run_command_rocq",
                          "run_command_rocq_appr", "run_command_cargo",
                          "run_command_cargo_appr"],
                 "ASP_FS_MAP": {}, "POLICY": []}


def rocq_artifacts() -> list:
    """The rocq/dune invocation chain: workspace wrappers (the names the
    CVM's forked ASPs resolve via path_prepend) -> the pinned opam-switch
    binaries the wrappers exec."""
    return [str(p) for p in (
        WORKSPACE_BIN / "rocq",
        WORKSPACE_BIN / "dune",
        OPAM_BIN / "rocq",
        OPAM_BIN / "dune",
    )]


RUSTUP_TOOLCHAIN_BIN = (Path.home() / ".rustup" / "toolchains"
                        / "stable-aarch64-apple-darwin" / "bin")


def cargo_artifacts() -> list:
    """The cargo invocation chain of the tests class: the workspace
    wrapper (the name the CVM's forked run_command_cargo resolves) -> the
    rustup proxy it execs -> the pinned stable toolchain's cargo and rustc
    (what actually compiles and runs the harness)."""
    return [str(p) for p in (
        WORKSPACE_BIN / "cargo",
        Path.home() / ".cargo" / "bin" / "cargo",
        RUSTUP_TOOLCHAIN_BIN / "cargo",
        RUSTUP_TOOLCHAIN_BIN / "rustc",
    )]


@dataclass
class RocqExampleConfig:
    """One Rocq scenario: everything the driver needs, nothing else."""

    prefix: str            # protocol-id prefix and entry namespace
    package_root: Path     # the vendored dune project
    theory_name: str       # dune coq.theory name (the audit's -R mapping)
    blessed_rels: list     # blessed files, relative (statements + binding)
    audit_rel: str         # Print Assumptions file at the PACKAGE ROOT,
                           # outside the theory (dune is silent on warm
                           # builds; the audit must recompile every run)
    audit_goals: list      # goal names in audit order — the appraiser's
                           # assumptions-mode args: one Print Assumptions
                           # section per goal, every one must be closed
    tamper_targ: str       # contracts slice whose last line --tamper corrupts
    proofs_rel: str        # mutable proofs file the semantic tampers edit
    tamper_admitted_decl: str  # theorem --tamper-admitted admits
    tamper_axiom_decl: str     # theorem --tamper-axiom discharges by postulate
    tamper_axiom_name: str     # the smuggled axiom's name (the audit names it)
    tamper_axiom_stmt: str     # the smuggled Axiom declaration, verbatim
    restart_budget: int = None  # when set, --repair chains end in a
                                # RestartEpisodeKS: the repair is judged by
                                # fresh measurement IN-SESSION (one run)

    # ── goal-directed workflow knobs (default None/"" = unavailable) ──────
    bless_lint: object = None     # callable(cfg), invoked before the model
                                  # class is (re)blessed; raises to refuse
    binding_goal: str = "acceptance"    # the audit goal whose section is
                                        # the "Spec bound (acceptance)" row
    binding_witness: str = "spec_holds" # the proofs-file obligation witness
    impl_rel: str = ""            # the implementation source file (mutable)
    impl_name: str = ""           # the implementation the goals quantify over
    synthesis_engines: list = None  # --synthesize's engine ladder (callables,
                                  # GoalContext -> candidate inner scripts);
                                  # None = --synthesize unavailable
    break_proof_decl: str = ""    # --break-proof's target: the seed theorem
                                  # whose proof body gets corrupted
    isolation_keep: list = None   # audited HELPER goals whose real proof
                                  # bodies stay in every isolation variant
                                  # (--status build-failure refinement);
                                  # admitting these too is the documented
                                  # follow-up

    # ── the tests class (docs/rocq_tests_plan.md; None = unavailable) ─────
    tests_crate: Path = None      # the attested Rust test HARNESS crate:
                                  # fixed files hashed as anchors, the
                                  # spec module RENDERED from the blessed
                                  # Props.v, the impl transliterated from
                                  # the live Impl.v by its build.rs
    spec_rs_rel: str = "src/spec.rs"   # the rendering, inside the crate
    harness_rels: tuple = ("Cargo.toml", "build.rs", "src/lib.rs")
    spec_name: str = "Spec"       # the blessed conjunction the tests cover
    render_strategy: str = "deterministic"  # specs -> tests generation:
                                  # deterministic | llm | pause (only the
                                  # deterministic renderer has landed)

    def __post_init__(self) -> None:
        self.package_root = Path(self.package_root)
        if self.tests_crate is not None:
            self.tests_crate = Path(self.tests_crate)
            register_tool("cargo", cargo_artifacts, used_by=[
                asp for asp in ("run_command_cargo",)
                if "cargo" not in ASP_USES.get(asp, [])])
        if self.render_strategy not in RENDER_STRATEGIES:
            raise ValueError(f"unknown render_strategy {self.render_strategy!r} "
                             f"(expected one of {RENDER_STRATEGIES})")
        # idempotent registration: ASP_USES is module state, so guard the
        # used_by append against repeated config construction
        register_tool("rocq", rocq_artifacts, used_by=[
            asp for asp in ("run_command_dune", "run_command_rocq")
            if "rocq" not in ASP_USES.get(asp, [])])

    # ── derived identity: one protocol per artifact class ─────────────────
    @property
    def model_id(self) -> str: return f"{self.prefix}_model"

    @property
    def contracts_id(self) -> str: return f"{self.prefix}_contracts"

    @property
    def verification_id(self) -> str: return f"{self.prefix}_verification"

    @property
    def tests_id(self) -> str: return f"{self.prefix}_tests"

    @property
    def protocol_ids(self) -> tuple:
        return (self.model_id, self.contracts_id)

    @property
    def all_ids(self) -> tuple:
        return (*self.protocol_ids, self.verification_id,
                *((self.tests_id,) if self.tests_crate else ()))

    @property
    def model_files(self) -> list:
        return [str(self.package_root / r) for r in self.blessed_rels]

    @property
    def proofs_file(self) -> Path:
        return self.package_root / self.proofs_rel

    @property
    def props_rel(self) -> str:
        """The blessed statements file (checklist rows, engine context)."""
        return self.blessed_rels[0]

    @property
    def props_file(self) -> Path:
        return self.package_root / self.props_rel

    def entry(self, question: str) -> str:
        return f"{self.prefix}:{question}"

    # ── tier config (the AM-owned protocol definitions) ───────────────────
    @property
    def build_targ(self) -> str:
        return f"{self.prefix}_build_verification_targ"

    @property
    def assumptions_targ(self) -> str:
        return f"{self.prefix}_assumptions_verification_targ"

    @property
    def audit_file_targ(self) -> str:
        return f"{self.prefix}_audit_file_targ"

    @property
    def verification_targets(self) -> dict:
        """{asp_id: {targ: args}} in EXECUTION ORDER: the build first (the
        audit reads the theory's compiled .vo files from _build), then the
        assumptions audit, with the audit FILE's hash first
        (measure-then-use: the rendering is anchored to its blessed bytes
        before its output is trusted). The audit target's `goals` list IS
        the appraiser's assumptions-mode configuration — build mode
        carries no goals key, so a clean exit judges the build."""
        return {
            # the audit file's byte anchor: Assumptions.v is a RENDERING of
            # audit_goals, and the sections it prints bind to goals only
            # positionally — so the rendering itself is hashed against the
            # blessed canonical bytes, measure-then-use, before the audit
            # runs. (The appraiser's section count stays as depth: it still
            # catches config-vs-blessing drift.)
            "hashfile": {self.audit_file_targ: {
                "filepath": str(self.package_root / self.audit_rel),
                "env_var": "",
                "metadata": f"audit-file::{self.audit_rel}"}},
            "run_command_dune": {self.build_targ: {
                "exe_args": ["build"],
                "cwd": str(self.package_root)}},
            "run_command_rocq": {self.assumptions_targ: {
                "exe_args": ["compile",
                             "-R", f"_build/default/{self.theory_name}",
                             self.theory_name, self.audit_rel],
                "cwd": str(self.package_root),
                "goals": list(self.audit_goals)}},
        }

    # ── tests class config ────────────────────────────────────────────────
    @property
    def spec_rs_file(self) -> Path:
        return self.tests_crate / self.spec_rs_rel

    @property
    def tests_run_targ(self) -> str:
        return f"{self.prefix}_cargo_tests_targ"

    @property
    def spec_rs_targ(self) -> str:
        return f"{self.prefix}_spec_rs_targ"

    def harness_targ(self, rel: str) -> str:
        slug = re.sub(r"[^a-z0-9]+", "_", rel.lower()).strip("_")
        return f"{self.prefix}_harness_{slug}_targ"

    def tests_targets(self, props_text: str) -> dict:
        """{asp_id: {targ: args}} in EXECUTION ORDER: the rendering's byte
        anchor and the fixed harness files first (measure-then-use: a
        drifted rendering is never run), then `cargo test` with the
        appraiser's `tests` coverage contract — derived from the same
        blessed statements the rendering was made from, so a rendering
        that dropped or added a test fails the count closed."""
        hashes = {self.spec_rs_targ: {
            "filepath": str(self.spec_rs_file), "env_var": "",
            "metadata": f"tests-file::{self.spec_rs_rel}"}}
        for rel in self.harness_rels:
            hashes[self.harness_targ(rel)] = {
                "filepath": str(self.tests_crate / rel), "env_var": "",
                "metadata": f"harness::{rel}"}
        return {
            "hashfile": hashes,
            "run_command_cargo": {self.tests_run_targ: {
                "exe_args": ["test", "--offline", "--lib"],
                "cwd": str(self.tests_crate),
                "tests": test_names(props_text, self.spec_name)}},
        }

    @property
    def tier_meta(self) -> dict:
        # display name carries no prefix — the protocol id disambiguates
        return {
            self.tests_id: {
                "name": "Rust Tests over the Blessed Spec (tests class)",
                "description":
                    f"Hashes the rendered spec module ({self.spec_rs_rel}, a "
                    "deterministic rendering of the blessed Props.v, "
                    "byte-anchored to its golden) and the fixed harness "
                    "files, then runs `cargo test --offline --lib`: the "
                    "harness's build.rs transliterates the LIVE Impl.v, and "
                    "one exhaustive grid test per blessed goal (plus the "
                    f"{self.spec_name} conjunction) judges it against the "
                    "BLESSED statements. The appraiser requires every named "
                    "test to pass and the count to match; a refusal names "
                    "the goal. The cargo toolchain is hashed in the same "
                    "term, before the run (measure-then-use).",
            },
            self.verification_id: {
                "name": "Rocq Proof Verification (verification class)",
                "description":
                    "Runs `dune build` (every file must elaborate) then the "
                    f"assumptions audit (`rocq compile {self.audit_rel}`, one "
                    "Print Assumptions per blessed goal). Elaboration alone "
                    "proves nothing — `Admitted.` and `Axiom` compile with "
                    "exit 0 — so the appraiser requires every goal to be "
                    "closed under the global context, and a refusal names "
                    "the goal and the axioms it leans on. The rocq/dune "
                    "toolchain is hashed in the same term, before the "
                    "invocations (measure-then-use).",
            },
        }


# ── protocol-dir generation ───────────────────────────────────────────────────

def _tier_term(targets_by_asp: dict) -> dict:
    """lseq( bseq_chain(ASPC...), APPR ) over {asp_id: {targ: args}},
    preserving asp/target order — the build must precede the audit."""
    nodes = [
        {"TERM_CONSTRUCTOR": "asp", "TERM_BODY": {
            "ASP_CONSTRUCTOR": "ASPC",
            "ASP_BODY": {"ASP_ID": asp_id, "ASP_TARG_ID": targ,
                         "ASP_ARGS": args}}}
        for asp_id, targets in targets_by_asp.items()
        for targ, args in targets.items()
    ]
    acc = nodes[0]
    for node in nodes[1:]:
        acc = {"TERM_CONSTRUCTOR": "bseq", "TERM_BODY": ["both_paths", acc, node]}
    return {"TERM_CONSTRUCTOR": "lseq", "TERM_BODY": [acc, _APPR]}


def build_tier_protocol_dir(cfg: RocqExampleConfig) -> None:
    """(Re)generate the verification dir from the config, with tool
    measurements woven in per TOOL_CADENCE. Installed goldens (the tool
    hashes) are provisioning-owned and carried forward through
    regeneration: the tier re-provisions only at bootstrap or on an
    explicit --bless-tools, so an ordinary regeneration (e.g. a model
    blessing) must not orphan them."""
    _build_tier_dir(cfg, cfg.verification_id, cfg.verification_targets)


def render_tests(cfg: RocqExampleConfig, props_text: str) -> bool:
    """Render the spec test module from `props_text` (the statements being
    blessed, or the blessed bytes) per cfg.render_strategy. Returns True
    when the file changed. A RenderRefusal is a blessing refusal: a spec
    the renderer cannot express would be blessed under-tested."""
    if cfg.render_strategy != "deterministic":
        raise SystemExit(
            f"--render-strategy {cfg.render_strategy}: not landed yet "
            "(stage 3 of docs/rocq_tests_plan.md); the deterministic "
            "renderer is the default")
    try:
        text = render_spec_tests(props_text, cfg.impl_name, cfg.spec_name)
    except RenderRefusal as e:
        raise SystemExit(f"blessing refused: {cfg.props_rel} cannot be "
                         f"rendered as tests — {e}")
    path = cfg.spec_rs_file
    if path.is_file() and path.read_text() == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return True


def build_tests_protocol_dir(cfg: RocqExampleConfig, props_text: str) -> None:
    """(Re)generate the tests dir: the rendering + harness anchors, the
    cargo run with its coverage contract, cargo hashed and woven in."""
    _build_tier_dir(cfg, cfg.tests_id, cfg.tests_targets(props_text))


def _build_tier_dir(cfg: RocqExampleConfig, pid: str, targets: dict) -> None:
    targets_by_asp = {asp_id: with_asp_targids(t)
                      for asp_id, t in targets.items()}
    asp_args = {asp_id: dict(t) for asp_id, t in targets_by_asp.items()}
    term = _tier_term(targets_by_asp)
    session, manifest = TIER_SESSION, TIER_MANIFEST
    if TOOL_CADENCE == "per_use":
        asp_args, term, session, manifest = weave_tool_measurements(
            asp_args, term, session, manifest)
    d = FIXTURES / pid
    d.mkdir(exist_ok=True)
    # goldens live in asp_args.json ONLY: provisioning rewrites that file,
    # never the term's inline node args, and node args take precedence at
    # run time — so a golden carried into a term node by shared reference
    # would outlive every re-provisioning (the rendering anchor of a
    # re-blessed tests class then refutes against the stale golden).
    # carry_goldens is non-mutating for exactly this reason.
    if (d / "asp_args.json").is_file():
        installed = json.loads((d / "asp_args.json").read_text())
        asp_args = carry_goldens(installed, asp_args)
    (d / "session.json").write_text(json.dumps(session, indent=2) + "\n")
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (d / "asp_args.json").write_text(json.dumps(asp_args, indent=2) + "\n")
    (d / "term.json").write_text(json.dumps(term, indent=2) + "\n")
    (d / "meta.json").write_text(
        json.dumps(cfg.tier_meta[pid], indent=2) + "\n")
    n_cmds = sum(len(t) for a, t in asp_args.items() if a != "hashfile")
    n_hashes = len(asp_args.get("hashfile", {}))
    print(f"  {pid}: {n_cmds} targets"
          + (f" + {n_hashes} hash anchors (tools, renderings)" if n_hashes else ""))


def build_protocol_dirs(cfg: RocqExampleConfig,
                        bless_model: bool = False) -> dict:
    """(Re)generate the artifact-class protocol dirs. The model class is
    AM-owned: rewritten only when blessing is requested or when missing
    entirely (bootstrap) — an ordinary --provision keeps the existing
    blessing untouched."""
    derived = derive_targets_from_rocq(cfg.package_root, prefix=cfg.prefix,
                                       files=cfg.model_files)
    protocols = {}
    d = FIXTURES / cfg.contracts_id
    d.mkdir(exist_ok=True)
    for f in ("session.json", "manifest.json"):
        shutil.copy2(FIXTURES / CONTRACTS_TEMPLATE / f, d / f)
    asp_args = derived[cfg.contracts_id]
    (d / "asp_args.json").write_text(json.dumps(asp_args, indent=2) + "\n")
    (d / "term.json").write_text(json.dumps(build_term(asp_args)) + "\n")
    protocols[cfg.contracts_id] = ProtocolDir.load(str(d))
    print(f"  {cfg.contracts_id}: "
          f"{sum(len(t) for t in asp_args.values())} declaration slices from scan")
    model_dir = FIXTURES / cfg.model_id
    if bless_model or not (model_dir / "asp_args.json").is_file():
        blessed = ", ".join(Path(f).name for f in cfg.model_files)
        write_model_protocol_dir(
            model_dir, cfg.prefix, cfg.model_files,
            "The MODEL class: whole-file signed content (the "
            f"administrator's blessing) and hash of {blessed}. Episodes "
            "check the live model against the blessed content and hash; "
            "baseline verification checks that every declaration-slice "
            "golden is derivable from the blessed bytes.")
        print(f"  {cfg.model_id}: {len(cfg.model_files)} blessed model file(s)")
    else:
        print(f"  {cfg.model_id}: existing blessing kept")
    protocols[cfg.model_id] = ProtocolDir.load(str(model_dir))
    build_tier_protocol_dir(cfg)
    protocols[cfg.verification_id] = ProtocolDir.load(
        str(FIXTURES / cfg.verification_id))
    if cfg.tests_crate:
        # the tests are a rendering of the BLESSING: re-rendered when the
        # model is (re)blessed (from the statements being blessed), or when
        # the rendering is missing (from the installed blessed bytes)
        blessing = bless_model or not (model_dir / "asp_args.json").is_file() \
            or not any(a.get("golden_b64") for a in
                       protocols[cfg.model_id].asp_args.get("readfile", {}).values())
        props_text = (cfg.props_file.read_text() if blessing
                      else _blessed_text(cfg, protocols))
        if blessing or not cfg.spec_rs_file.is_file():
            if render_tests(cfg, props_text):
                print(f"  {cfg.tests_id}: rendered {cfg.spec_rs_rel} from "
                      f"{'the statements being blessed' if blessing else 'the blessed bytes'}")
        build_tests_protocol_dir(cfg, props_text)
        protocols[cfg.tests_id] = ProtocolDir.load(str(FIXTURES / cfg.tests_id))
    return protocols


_SIG = {"TERM_CONSTRUCTOR": "asp", "TERM_BODY": {"ASP_CONSTRUCTOR": "SIG"}}


def tests_provision_variant(protocol):
    """The hashes-only provisioning term for the tests class:
    lseq( lseq( bseq_chain(hashfile...), SIG ), APPR ) over every hash
    anchor (tools, rendering, harness) and NOT the cargo run. The
    rendering follows the blessing, so the class is re-signed with every
    blessing — but a spec-first blessing may precede the implementation
    that passes its tests, and a signed bundle must never embed a tree's
    test outcome (it would poison every later readiness verify). The
    episode term runs cargo; readiness verifies only the hash anchors."""
    nodes = [
        {"TERM_CONSTRUCTOR": "asp", "TERM_BODY": {
            "ASP_CONSTRUCTOR": "ASPC",
            "ASP_BODY": {"ASP_ID": "hashfile", "ASP_TARG_ID": targ}}}
        for targ in protocol.asp_args.get("hashfile", {})
    ]
    acc = nodes[0]
    for node in nodes[1:]:
        acc = {"TERM_CONSTRUCTOR": "bseq", "TERM_BODY": ["both_paths", acc, node]}
    term = {"TERM_CONSTRUCTOR": "lseq", "TERM_BODY": [
        {"TERM_CONSTRUCTOR": "lseq", "TERM_BODY": [acc, _SIG]}, _APPR]}
    return protocol.model_copy(update={"term": term})


def load_protocols(cfg: RocqExampleConfig) -> dict:
    if not all((FIXTURES / pid / "asp_args.json").is_file()
               for pid in cfg.all_ids):
        print(f"{cfg.prefix} protocol dirs missing — generating from the "
              "syntax scan")
        return build_protocol_dirs(cfg)
    return {pid: ProtocolDir.load(str(FIXTURES / pid)) for pid in cfg.all_ids}


# ── provisioning ──────────────────────────────────────────────────────────────

def provision_flow(cfg: RocqExampleConfig, protocols: dict,
                   bless_model: bool = False,
                   bless_tools: bool = False) -> None:
    """Capture golden and provision on the blackboard: the contracts
    class and — with woven tool measurements — the verification tier,
    whose tool hash goldens land measure-in-place (live artifacts, no
    golden copies). The MODEL class is provisioned ONLY when blessing is
    requested or when it has never been blessed (bootstrap): re-signing
    the model is the administrator's sanctioning act, so ordinary
    re-provisioning — including a laundering pass — cannot refresh it.

    The VERIFICATION tier is provisioned only at bootstrap (no bundle
    yet) or on bless_tools=True: its goldens are TOOLCHAIN hashes,
    independent of the spec, and its woven term RUNS the tier — so
    re-provisioning it as a side effect of blessing would embed the
    current tree's build outcome in a signed bundle, and a spec blessed
    ahead of its proofs (the sanctioned spec-first order) would poison
    the baseline readiness verifies. Blessing sanctions the MODEL;
    whether the tree currently verifies is the episode measurement's
    question, not the blessing's."""
    model = protocols.get(cfg.model_id)
    model_unblessed = model is not None and not any(
        a.get("golden_b64")
        for a in model.asp_args.get("readfile", {}).values())
    pids = [cfg.contracts_id]
    if model is not None and (bless_model or model_unblessed):
        if cfg.bless_lint is not None:
            cfg.bless_lint(cfg)  # raises to refuse the blessing
        pids.append(cfg.model_id)
    measured = {pid: protocols[pid] for pid in pids}
    verification = protocols.get(cfg.verification_id)
    if verification is not None and "hashfile" in verification.asp_args:
        tools_unprovisioned = not (
            GOLDEN_ROOT / "_bundles" / cfg.verification_id
            / "provision_bundle.json").is_file()
        if bless_tools or tools_unprovisioned:
            measured[cfg.verification_id] = verification
    tests = protocols.get(cfg.tests_id) if cfg.tests_crate else None
    if tests is not None:
        tests_unprovisioned = not (
            GOLDEN_ROOT / "_bundles" / cfg.tests_id
            / "provision_bundle.json").is_file()
        if bless_model or model_unblessed or bless_tools or tests_unprovisioned:
            # re-signed with every blessing (the rendering follows it) and
            # on --bless-tools (cargo's hashes) — hashes only, never the run
            measured[cfg.tests_id] = tests_provision_variant(tests)
    snapshot = TargetSnapshot.capture(measured, dest=GOLDEN_ROOT)
    print(f"golden captured: {len(snapshot.files)} files")
    client = CvmSubprocessClient()
    ctl = BlackboardController()
    ctl.register_predicate("provision",
                           make_provision_predicate(client, measured, GOLDEN_ROOT))
    for pid in measured:
        request_provision(ctl.blackboard, pid)
    bb = ctl.run()
    for key, entry in bb.get_provision().items():
        print(f"  {key}: {len(entry.result.provisioned)} goldens provisioned")
    for key, entry in bb.get_escalate().items():
        raise SystemExit(f"  {key}: FAILED - {entry.result.error}")


# ── tamper demos ──────────────────────────────────────────────────────────────

def tamper(cfg: RocqExampleConfig, protocols: dict) -> None:
    """Corrupt the last line of a named blessed-declaration slice — the
    structural tamper: the contracts class attributes it BY NAME."""
    args = protocols[cfg.contracts_id].asp_args["readfile_range"][cfg.tamper_targ]
    spec = Path(args["filepath"])
    lines = spec.read_text().splitlines(keepends=True)
    lines[args["end_index"] - 1] = "  (* TAMPERED: blessed statement weakened *)\n"
    spec.write_text("".join(lines))
    print(f"Tampered blessed slice: {spec.name} line {args['end_index']} "
          f"({args['metadata']})")


def _splice_proof_body(cfg: RocqExampleConfig, decl: str,
                       replacement: str, prelude: str = "") -> bytes:
    """Snapshot the mutable proofs file, then rewrite the named theorem's
    proof block (`Proof.` through `Qed.`) to `replacement`, optionally
    inserting `prelude` (e.g. a smuggled Axiom) as its own block just
    above the theorem. Statement untouched. Returns the pristine bytes —
    every tamper flow restores them in a finally."""
    path = cfg.proofs_file
    original = path.read_bytes()
    lines = original.decode().splitlines(keepends=True)
    span = next((s for s in rocq_decl_spans(original.decode())
                 if s[1] == decl), None)
    if span is None:
        raise SystemExit(f"{cfg.proofs_rel}: declaration '{decl}' not found")
    _kind, _name, start, end = span  # 1-based inclusive
    block = lines[start - 1:end]
    proof_at = next((i for i, l in enumerate(block)
                     if l.strip().startswith("Proof.")), None)
    if proof_at is None:
        raise SystemExit(f"{cfg.proofs_rel}: '{decl}' has no Proof. block")
    new_block = [*block[:proof_at],
                 *[l + "\n" for l in replacement.splitlines()]]
    prelude_lines = [l + "\n" for l in prelude.splitlines()] + ["\n"] \
        if prelude else []
    lines[start - 1:end] = [*prelude_lines, *new_block]
    path.write_text("".join(lines))
    return original


def tamper_admitted(cfg: RocqExampleConfig) -> bytes:
    """Replace the target theorem's proof with `Admitted.` — the honest
    unfinished proof. The build stays green (Admitted elaborates with
    exit 0); only the assumptions audit refutes it, naming the goal."""
    original = _splice_proof_body(cfg, cfg.tamper_admitted_decl,
                                  "Proof.\nAdmitted.")
    print(f"Admitted the proof of '{cfg.tamper_admitted_decl}' in "
          f"{cfg.proofs_rel} (statement untouched — the build will PASS)")
    return original


def tamper_axiom(cfg: RocqExampleConfig) -> bytes:
    """The headline tamper: smuggle an Axiom asserting exactly the goal,
    then 'prove' the theorem by it. Every file elaborates cleanly — no
    Admitted, no sorry-analogue, nothing structural moved — and the
    assumptions audit still refutes the goal, naming the smuggled axiom."""
    original = _splice_proof_body(
        cfg, cfg.tamper_axiom_decl,
        f"Proof. exact {cfg.tamper_axiom_name}. Qed.",
        prelude=cfg.tamper_axiom_stmt)
    print(f"Smuggled '{cfg.tamper_axiom_stmt}' into {cfg.proofs_rel} and "
          f"discharged '{cfg.tamper_axiom_decl}' by it (elaborates CLEANLY)")
    return original


# ── measurement only (--ledger-mode measure; plan N) ──────────────────────────

def measure_flow(cfg: RocqExampleConfig, protocols: dict) -> None:
    """Record every protocol's signed measurement in the ledger without
    judging it; appraisal happens later, under any policy, with
    examples/appraise_from_ledger.py (which labels the first one `deferred`)."""
    from pybb.attestation import make_measurement_predicate
    predicate = make_measurement_predicate(CvmSubprocessClient(), protocols,
                                           archive_dir=EVIDENCE_DIR, ledger=_LEDGER["ledger"],
                                           ledger_config=_LEDGER["config"])
    print("measurement only: recording, not judging")
    for pid in cfg.all_ids:
        m = predicate({"protocol": pid})
        if m:
            print(f"  {pid:36s} recorded {m.ledger_ref}  assurance={m.assurance}")
        else:
            print(f"  {pid:36s} NOT recorded: {m.error}")


# ── the progress view (--status / --ready) ────────────────────────────────────

def _blessed_text(cfg: RocqExampleConfig, protocols: dict) -> str:
    import base64
    for args in protocols[cfg.model_id].asp_args.get("readfile", {}).values():
        if args.get("filepath") == str(cfg.props_file) and args.get("golden_b64"):
            return base64.b64decode(args["golden_b64"]).decode()
    raise SystemExit(f"{cfg.model_id}: {cfg.props_rel} is not blessed — "
                     "run --provision first")


def _isolation(cfg: RocqExampleConfig):
    """The checklist's build-failure refinement: per-goal verdicts from
    isolation variants (every non-helper goal proof except the target
    admitted; helpers keep their real bodies — see isolation_keep)."""
    admit = [g for g in cfg.audit_goals
             if g != cfg.binding_goal and g not in (cfg.isolation_keep or [])]
    return make_isolation_status(
        cfg.package_root, cfg.theory_name, cfg.audit_goals, admit,
        cfg.proofs_rel, cfg.audit_rel,
        rocq=str(WORKSPACE_BIN / "rocq"), dune=str(WORKSPACE_BIN / "dune"))


def _checklist(cfg: RocqExampleConfig, protocols: dict, verdict,
               isolate: bool = False):
    return rocq_goal_checklist(
        _blessed_text(cfg, protocols), verdict, cfg.build_targ,
        cfg.assumptions_targ, cfg.audit_goals, cfg.binding_goal,
        cfg.proofs_file, cfg.package_root / cfg.audit_rel,
        isolate=_isolation(cfg) if isolate else None)


def status_flow(cfg: RocqExampleConfig, protocols: dict, ready: bool,
                status: bool) -> None:
    """The goals progress view, same semantics as the Lean driver's:
    QUICK by default (one verification run — the checklist rows come
    from the blessed Spec's signed bytes, the cells from the audit's
    per-goal sections, downgrade-only). --ready additionally runs the
    readiness gate first — alone it just prints the report; combined
    with --status a failure poisons every cell to '?'."""
    report = None
    if ready:
        report = _readiness(protocols, client=CvmSubprocessClient())(
            readiness_request(list(protocols)))
        print(f"readiness: {'PASS' if report else 'FAIL'} "
              f"(checked: {', '.join(report.checked)})")
        if report.baseline_verified:
            print("  signed baselines verified: "
                  + ", ".join(report.baseline_verified))
        for p in (*report.problems, *report.baseline_problems):
            print(f"  problem: {p}")
    if not status:
        return
    verdict = _attestation(CvmSubprocessClient(), protocols, archive_dir=EVIDENCE_DIR)(
        attestation_request(cfg.verification_id))
    checklist = _checklist(cfg, protocols, verdict, isolate=True)
    if ready and not report:
        problems = "; ".join((*report.problems, *report.baseline_problems))
        checklist = checklist.poison(f"readiness failed: {problems[:200]}")
    elif ready:
        checklist = checklist.model_copy(update={"trusted": True})
    print(render_checklist(checklist))


# ── goal-directed synthesis (--synthesize) ────────────────────────────────────

def _stub_proofs(cfg: RocqExampleConfig,
                 kinds: tuple = ("Theorem", "Lemma")) -> bytes:
    """Snapshot the live proofs file, then stub every named proof body
    of the given declaration kinds to `Admitted.` (statements kept —
    the goal-directed starting state: goals blessed, nothing proved;
    every stub COMPILES, only the audit refutes it). The impl-first arc
    widens `kinds` to the Example vectors too: they are kernel-COMPUTED
    (`reflexivity` through the implementation), so they cannot elaborate
    over an admitted-axiom impl — and the arc's premise is that nothing
    exists beyond the blessed properties. Returns the snapshot."""
    path = cfg.proofs_file
    original = path.read_bytes()
    text = original.decode()
    names = [n for k, n, _s, _e in rocq_decl_spans(text)
             if k in kinds and n]
    for n in names:
        text = splice_proof_rocq(text, n, "Admitted.")
    path.write_text(text)
    print(f"Stubbed {len(names)} proofs to Admitted in {cfg.proofs_rel} "
          "(the build stays green — the audit is what refutes them)")
    return original


def _stub_impl(cfg: RocqExampleConfig) -> bytes:
    """Snapshot the implementation file, then stub the implementation to
    the impl-as-axiom form — `Definition <name> ... : T.` +
    `Proof. Admitted.` (signature kept; the body becomes an axiom:
    "unimplemented" and "unprovable" are the same kernel judgment).
    Returns the snapshot.

    Paired with _stub_proofs this is the impl-first starting state: the
    administrator has blessed WHAT MUST HOLD and nothing else exists."""
    path = cfg.package_root / cfg.impl_rel
    original = path.read_bytes()
    path.write_text(stub_impl_axiom(original.decode(), cfg.impl_name))
    print(f"Stubbed the implementation '{cfg.impl_name}' to an admitted "
          f"axiom in {cfg.impl_rel} (signature kept)")
    return original


def tamper_audit(cfg: RocqExampleConfig) -> bytes:
    """Audit COVERAGE tamper: delete one `Print Assumptions` line — every
    proof still proves and the file still compiles, but the appraiser's
    section count fails closed (fewer sections than audited goals).
    Returns the pristine bytes."""
    path = cfg.package_root / cfg.audit_rel
    original = path.read_bytes()
    goal = cfg.audit_goals[len(cfg.audit_goals) // 2]
    lines = [l for l in original.decode().splitlines()
             if l.strip() != f"Print Assumptions {goal}."]
    assert len(lines) < len(original.decode().splitlines()), goal
    path.write_text("\n".join(lines) + "\n")
    print(f"Deleted 'Print Assumptions {goal}.' from {cfg.audit_rel} — "
          "audit coverage silently shrank")
    return original


def tamper_tests(cfg: RocqExampleConfig) -> bytes:
    """Rendering COVERAGE tamper: delete one goal's test function from the
    rendered spec module. The remaining tests still pass — only the
    rendering's byte anchor (hash vs the blessed rendering's golden)
    refutes, before cargo ever runs; beneath it the appraiser's count
    check would catch it too. The regeneration rung re-renders from the
    BLESSED statements and re-attests. Returns the pristine bytes."""
    path = cfg.spec_rs_file
    original = path.read_bytes()
    text = original.decode()
    names = re.findall(r"^fn (test_\w+)\(\)", text, re.M)
    victim = names[len(names) // 2]
    start = text.index(f"#[cfg(test)]\n#[test]\nfn {victim}()")
    end = text.index("\n}\n", start) + 3
    path.write_text(text[:start] + text[end:])
    print(f"Deleted `{victim}` from {cfg.spec_rs_rel} — the rendering's "
          "coverage silently shrank")
    return original


def tamper_impl(cfg: RocqExampleConfig) -> bytes:
    """Behavior tamper: invert the implementation's hot response
    (`then On` -> `then Off`). The model elaborates fine — but the
    blessed goals are now genuinely FALSE of the implementation, so no
    proof repair can succeed: the proof rung's exhaustion is the
    diagnosis that the IMPLEMENTATION is the artifact at fault. Returns
    the pristine bytes."""
    path = cfg.package_root / cfg.impl_rel
    original = path.read_bytes()
    text = original.decode()
    assert "then On" in text, cfg.impl_rel
    path.write_text(text.replace("then On", "then Off", 1))
    print("Tampered implementation: hot response inverted "
          "(then On -> then Off) — elaborates fine; the blessed goals "
          "are now FALSE of it")
    return original


def tamper_audit_subst(cfg: RocqExampleConfig) -> bytes:
    """Audit SUBSTITUTION tamper — the attack the byte anchor exists
    for: replace one goal's `Print Assumptions` line with a query for a
    DIFFERENT (closed) constant. The section count stays right and every
    section still reads "Closed under the global context" — the output
    check alone is fooled; only the rendering's hash refutes. Returns
    the pristine bytes."""
    path = cfg.package_root / cfg.audit_rel
    original = path.read_bytes()
    victim = cfg.audit_goals[len(cfg.audit_goals) // 2]
    decoy = cfg.audit_goals[0]
    text = original.decode().replace(
        f"Print Assumptions {victim}.", f"Print Assumptions {decoy}.")
    assert text != original.decode(), victim
    path.write_text(text)
    print(f"Substituted 'Print Assumptions {victim}.' with a duplicate "
          f"query for '{decoy}' — section count unchanged, every section "
          "still Closed")
    return original


def _break_proof(cfg: RocqExampleConfig) -> bytes:
    """Snapshot the proofs file, then corrupt ONE seed proof body with a
    wrong-but-well-formed tactic script (statement untouched, no
    Admitted) — the repair starting state: the BUILD fails with real
    error positions. Returns the snapshot."""
    path = cfg.proofs_file
    original = path.read_bytes()
    path.write_text(splice_proof_rocq(original.decode(), cfg.break_proof_decl,
                                      "  intros. reflexivity."))
    print(f"Broke the proof of '{cfg.break_proof_decl}' in "
          f"{cfg.proofs_rel} (wrong tactic — statement untouched)")
    return original


def _closing_verdict(cfg: RocqExampleConfig, protocols: dict, verdict,
                     escalated: bool):
    """The verdict the closing report should be read from.

    A synthesis KS spends a restart only once the whole audit is
    locally clean, so a run that ends short — escalated with goals
    still open — leaves accepted candidates no attestation ever saw.
    The Rocq audit's args disclose only Assumptions.v (which never
    moves), so the Lean driver's digest-staleness test cannot see
    proofs-file motion here: an escalated entry re-measures instead
    (one warm run), buying a closing report that describes the tree
    the operator is actually left with."""
    audit = next((c for c in verdict.components
                  if c.targ_id == cfg.assumptions_targ), None)
    if not escalated and (audit is None or not stale_files(audit)):
        return verdict
    print("\nre-measuring for the closing report: the last attested verdict "
          "may predate accepted candidates")
    return _attestation(CvmSubprocessClient(), protocols, archive_dir=EVIDENCE_DIR)(
        attestation_request(cfg.verification_id))


def synthesize_flow(cfg: RocqExampleConfig, protocols: dict,
                    keep: bool, engines: list = None,
                    stub: str = "admits",
                    impl_engines: list = None,
                    package_engines: list = None,
                    pause: bool = False, gate=None) -> BlackboardController:
    """The step-4 loop, Rocq edition: stub the seeds, put
    :model/:contracts/:verification on the board, and let
    RocqProofSynthesisKS work the open goals — engines splice inner
    tactic scripts, bare dune + the assumptions audit judge locally
    (free), and each locally-clean state spends ONE restart to be
    judged by fresh measurement. Ends in good standing or escalates
    with the checklist of what remains.

    stub="impl" is the IMPL-FIRST arc: the implementation becomes an
    admitted axiom alongside the admitted proofs, and
    RocqImplSynthesisKS is chained ahead of the proof rung — the
    blessed properties alone must yield first an implementation, then
    proofs about it. stub="package" starts from the same stubs but
    routes ONE RocqPackageSynthesisKS instead of the two-rung chain:
    a single black box writes the implementation and the proofs
    together, judged by the same local senses and the same restart.
    stub="break" corrupts one seed proof instead (the repair arc).
    stub="none" stubs NOTHING: the episode measures the LIVE tree and
    the synthesis rung re-proves whatever fails — the repair mode for a
    proof broken by a sanctioned model change (re-blessed statements,
    seed script now stale)."""
    proofs_path = cfg.proofs_file
    impl_path = cfg.package_root / cfg.impl_rel if cfg.impl_rel else None
    impl_original = _stub_impl(cfg) if stub in ("impl", "package") else None
    if stub == "break":
        original = _break_proof(cfg)
    elif stub == "none":
        original = proofs_path.read_bytes()
    else:
        original = _stub_proofs(
            cfg, kinds=(("Theorem", "Lemma", "Example")
                        if stub in ("impl", "package")
                        else ("Theorem", "Lemma")))
    context_rels = [r for r in (cfg.props_rel, cfg.impl_rel) if r]
    # Engine guidance (conjuncts, helper names, statements). The stubbed
    # arcs prove the BLESSED statements, so guidance comes from the signed
    # bytes; stub="none" adapts proofs to a model change and reads the
    # LIVE spec — after a spec-first blessing the live file IS the blessed
    # text, and for a pre-bless repair it is the proposal. Guidance
    # provenance mints no trust either way: every candidate is judged by
    # the kernel and the assumptions audit.
    guidance = ((lambda: cfg.props_file.read_text()) if stub == "none"
                else (lambda: _blessed_text(cfg, protocols)))
    try:
        controller = BlackboardController()
        client = CvmSubprocessClient()
        controller.register_predicate(
            "attestation", _attestation(client, protocols, archive_dir=EVIDENCE_DIR))
        controller.register_predicate(
            "protocol_check", _readiness(protocols, client=client))
        if stub == "package":
            chain = [RocqPackageSynthesisKS(
                engines=package_engines or [],
                blessed=guidance,
                package_root=str(cfg.package_root),
                impl_rel=cfg.impl_rel, proofs_rel=cfg.proofs_rel,
                impl_name=cfg.impl_name,
                spec_rel=cfg.props_rel,
                theory_name=cfg.theory_name,
                audit_rel=cfg.audit_rel,
                audit_goals=list(cfg.audit_goals),
                rocq=str(WORKSPACE_BIN / "rocq"),
                dune=str(WORKSPACE_BIN / "dune"))]
        else:
            synth = RocqProofSynthesisKS(
                engines=(engines if engines is not None
                         else cfg.synthesis_engines),
                blessed=guidance,
                package_root=str(cfg.package_root),
                proofs_rel=cfg.proofs_rel,
                theory_name=cfg.theory_name,
                audit_rel=cfg.audit_rel,
                audit_goals=list(cfg.audit_goals),
                build_targ=cfg.build_targ,
                audit_targ=cfg.assumptions_targ,
                binding_witness=cfg.binding_witness,
                impl_name=cfg.impl_name,
                context_rels=context_rels,
                rocq=str(WORKSPACE_BIN / "rocq"),
                dune=str(WORKSPACE_BIN / "dune"))
            impl_synth = RocqImplSynthesisKS(
                engines=[RocqSpecGuidedImplEngine(), *(impl_engines or [])],
                blessed=guidance,
                package_root=str(cfg.package_root),
                impl_rel=cfg.impl_rel, impl_name=cfg.impl_name,
                spec_rel=cfg.props_rel,
                theory_name=cfg.theory_name,
                audit_rel=cfg.audit_rel,
                audit_goals=list(cfg.audit_goals),
                rocq=str(WORKSPACE_BIN / "rocq"),
                dune=str(WORKSPACE_BIN / "dune")) \
                if (cfg.impl_rel and cfg.impl_name
                    and stub in ("impl", "none")) else None
            # impl-first arc: derive the implementation BEFORE proving.
            # repair arc (stub "none"): proofs first — their exhaustion
            # against a real-but-wrong implementation is the DIAGNOSIS
            # that the impl is the artifact at fault, and the ladder
            # moves to it.
            chain = ([impl_synth, synth] if stub == "impl"
                     else [synth, impl_synth])
            chain = [ks for ks in chain if ks is not None]
        if pause:
            # the human rung before escalation: engines first, then the
            # operator (or an interactive agent session) on whatever
            # remains open — judged by the same restart
            chain = [*chain, _pause_rung(cfg, gate)]
        episodes = {cfg.entry("model"): cfg.model_id,
                    cfg.entry("contracts"): cfg.contracts_id,
                    cfg.entry("verification"): cfg.verification_id}
        starter = StartAttestationKS(episodes=episodes)
        for ks in (*chain, starter):
            controller.add_ks(ks)
        controller.route(cfg.entry("model"), on_pass=[], on_fail=[])
        controller.route(cfg.entry("contracts"), on_pass=[], on_fail=[])
        controller.route(cfg.entry("verification"), on_pass=[], on_fail=chain)
        controller.blackboard.write_entry(
            key=cfg.entry("ready"), predicate="protocol_check",
            measurement=readiness_request(list(protocols)))
        controller.route(cfg.entry("ready"), on_pass=[starter], on_fail=[])
        controller.run()
        print(trust_summary(controller.blackboard,
                            semantic=[cfg.verification_id]))
        key = cfg.entry("verification")
        entry = controller.blackboard.entries.get(key) \
            or controller.blackboard.escalate.get(key)
        if entry is not None and entry.result is not None:
            verdict = _closing_verdict(
                cfg, protocols, entry.result,
                escalated=key in controller.blackboard.escalate)
            print(render_checklist(_checklist(cfg, protocols, verdict)))
        return controller
    finally:
        if keep:
            print(f"\n--keep: synthesized proofs left in {cfg.proofs_rel}")
            if impl_original is not None:
                print(f"--keep: synthesized implementation left in "
                      f"{cfg.impl_rel}")
        else:
            proofs_path.write_bytes(original)
            print(f"\nRestored seed proofs in {cfg.proofs_rel}")
            if impl_original is not None:
                impl_path.write_bytes(impl_original)
                print(f"Restored the seed implementation in {cfg.impl_rel}")


# ── episodes ──────────────────────────────────────────────────────────────────

def _pause_rung(cfg: RocqExampleConfig, gate=None) -> RocqOutOfBandRepairKS:
    """The audit-aware pause rung for the :verification chain: blocks for
    out-of-band repair (editor, interactive agent session), lets the
    operator iterate for free against the live audit, and spends a
    restart only on a locally-clean tree."""
    return RocqOutOfBandRepairKS(
        gate=gate, package_root=str(cfg.package_root),
        theory_name=cfg.theory_name, audit_rel=cfg.audit_rel,
        audit_goals=list(cfg.audit_goals),
        rocq=str(WORKSPACE_BIN / "rocq"), dune=str(WORKSPACE_BIN / "dune"))


def _slice_disposition(comp) -> str:
    """moved-vs-modified annotation for a failing contract slice.

    Range slices are measured by POSITION (line ranges frozen at
    provisioning), so an insertion above a declaration fails every slice
    below it. This DISPLAY-LAYER refinement relocates the declaration by
    NAME in the live file (rocq_decl_spans) and compares its content —
    flattened with readfile_range's exact semantics (1-based inclusive,
    line terminators stripped, concatenated) — against the slice's
    signed golden: "moved (content unchanged)" vs "modified" vs
    "missing from the live file" (renamed or deleted). The measurement's
    position-based verdict stands — this annotates, never overrides;
    anything unexpected returns "" and the plain display remains."""
    import base64

    args = comp.args or {}
    meta = args.get("metadata") or ""
    if "::" not in meta or not all(
            args.get(k) for k in ("golden_b64", "filepath",
                                  "start_index", "end_index")):
        return ""
    try:
        text = Path(args["filepath"]).read_text()
        name = meta.rsplit("::", 1)[-1]
        span = next(((s, e) for _k, n, s, e in rocq_decl_spans(text)
                     if n == name), None)
        if span is None:
            return "missing from the live file"
        lines = text.splitlines()
        live = "".join(lines[span[0] - 1:span[1]])
        gold = base64.b64decode(args["golden_b64"]).decode()
        return "moved (content unchanged)" if live == gold else "modified"
    except Exception:
        return ""


def _escalation_detail(blackboard) -> str:
    """The failed attestation results behind the summary's one-liners:
    for every escalated entry's verdict, each failing component with its
    contract name (metadata), file:line slice, moved-vs-modified
    disposition, and the appraiser's reason — deduped across entries
    (the model entry's refined verdict and the always-run contracts
    entry share components)."""
    from pybb.attestation.knowledge_sources import Appraised

    seen = set()
    by_protocol = {}
    for _key, entry in blackboard.get_escalate().items():
        verdict = entry.result
        if not isinstance(verdict, Appraised):
            continue
        for comp in verdict.failing():
            if (verdict.protocol, comp.targ_id) in seen:
                continue
            seen.add((verdict.protocol, comp.targ_id))
            args = comp.args or {}
            where = ""
            if args.get("filepath"):
                where = Path(args["filepath"]).name
                start, end = args.get("start_index"), args.get("end_index")
                if start and end:
                    where += f":{start}-{end}"
            label = args.get("metadata") or comp.targ_id or comp.description
            disposition = _slice_disposition(comp)
            # the mark is the DISPOSITION's, not the appraisal's: a slice
            # whose declaration relocated to byte-identical content reads
            # ✓ (the range-based measurement still failed — that verdict
            # and the escalation stand; the mark keeps the operator from
            # misreading "moved" as a second violation)
            moved = disposition == "moved (content unchanged)"
            mark = "✓" if moved else "✗"
            line = f"  {mark} {label}" + (f"  ({where})" if where else "")
            if disposition:
                line += f" — {disposition}"
            reason = (comp.reason or "").strip().splitlines()
            if reason and not moved:
                # "moved" already explains the range mismatch; the raw
                # appraiser reason under a ✓ would only re-confuse
                line += f"\n      {reason[0][:160]}"
            by_protocol.setdefault(verdict.protocol, []).append(line)
    return "\n".join(
        line
        for protocol, lines in by_protocol.items()
        for line in (f"failed attestation results ({protocol}):", *lines))


def attest_episode(cfg: RocqExampleConfig, protocols: dict,
                   repair: bool, pause: bool = False,
                   gate=None,
                   model_drift_policy: str = "escalate",
                   audit_repair: bool = False,
                   repair_granularity: str = "whole-file") -> BlackboardController:
    """One attestation episode. The verification class is ALWAYS-RUN —
    the audit is cheap and it is the point of this example; its failures
    escalate directly (a refuted proof is not golden-restorable).

    pause=True inserts out-of-band repair rungs: on :model/:contracts a
    generic OutOfBandRepairKS ahead of the automatic golden restore (the
    operator gets first claim; skipping falls through to the restore),
    and on :verification the audit-aware rung — the one failure class
    with no automatic repair at all. Every out-of-band fix is judged
    by fresh measurement, never by the operator's word.

    model_drift_policy names the per-session ruling on model-file drift:
      "escalate" (default)  refine to the contracts tier for attribution,
                            then the ordinary chain (pause/restore rungs
                            if armed, escalation otherwise) — the
                            administrator examines the diff and re-blesses
                            or reverts.
      "restore"             the immutable-model ruling: a failed model
                            hash appraisal IS the repair order. Every
                            failing model file is restored from golden
                            immediately — no slice confirmation, since
                            every byte of a model file is blessed content
                            (whole-file blessing means whole-file restore
                            can never clobber unblessed work) — and the
                            episode restarts in-session so standing comes
                            from fresh measurement over the restored tree.
    """
    if model_drift_policy not in ("escalate", "restore"):
        raise ValueError(f"unknown model_drift_policy: {model_drift_policy!r}"
                         " (expected 'escalate' or 'restore')")
    controller = BlackboardController()
    client = CvmSubprocessClient()
    controller.register_predicate(
        "attestation", _attestation(client, protocols, archive_dir=EVIDENCE_DIR))
    controller.register_predicate("protocol_check",
                                  _readiness(protocols, client=client))
    # repair_granularity: "whole-file" restores every confirmed-violated
    # file; "slice" splices ONLY the violated declarations (located BY
    # NAME, insertion-robust) — repair unit = measurement unit, and
    # benign drift outside the violated declarations survives (the model
    # hash then ends "attested clean at finer granularity").
    restore_ks = (RocqSliceRestoreKS(golden_root=GOLDEN_ROOT)
                  if repair_granularity == "slice"
                  else WholeFileRestoreKS(golden_root=GOLDEN_ROOT,
                                          refined_by=cfg.contracts_id))
    restore = [restore_ks] if repair else []
    if repair and cfg.restart_budget:
        # judged-by-fresh-measurement repair: the chain ends by requesting a
        # fresh episode instead of escalating "pending next episode". The
        # verification entry rides along (`also`): it is ALWAYS-RUN, so a
        # blessed-file tamper fails it too — its verdict was measured over
        # the pre-repair tree, and without the sibling restart it would
        # stay escalated while model/contracts recover, leaving episode 2
        # only two-thirds good-standing.
        restore = [*restore, RestartEpisodeKS(
            budget=cfg.restart_budget, also=[cfg.entry("verification")])]
    oob = [OutOfBandRepairKS(gate=gate,
                             also=[cfg.entry("verification")])] if pause else []
    ver_chain = [_pause_rung(cfg, gate)] if pause else []
    if audit_repair:
        # the derived-artifact rung: regenerate the audit's Print block
        # from config, then re-attest in-session; declines (and the chain
        # hands off) when the file is already canonical
        ver_chain = [AuditRegenerateKS(
            package_root=str(cfg.package_root), audit_rel=cfg.audit_rel,
            audit_goals=list(cfg.audit_goals)),
            RestartEpisodeKS(budget=cfg.restart_budget or 1), *ver_chain]
    if model_drift_policy == "restore":
        # refined_by = the model protocol itself: _latest_verdict finds the
        # entry's own hash verdict, so the restore targets exactly the
        # hash-failed model files — drift OUTSIDE the contract slices is
        # restored too (under "escalate" the same drift ends tolerated:
        # "attested clean at finer granularity")
        model_fail = [
            WholeFileRestoreKS(golden_root=GOLDEN_ROOT,
                               refined_by=cfg.model_id),
            RestartEpisodeKS(budget=cfg.restart_budget or 1,
                             also=[cfg.entry("contracts"),
                                   cfg.entry("verification")]),
        ]
    else:
        model_fail = [TierKS(protocol_id=cfg.contracts_id), *oob, *restore]
    episodes = {cfg.entry("model"): cfg.model_id,
                cfg.entry("contracts"): cfg.contracts_id,
                cfg.entry("verification"): cfg.verification_id}
    tests_chain = []
    # gated on the protocol being LOADED, not just configured: callers that
    # attest a subset of the classes (tests, --status) get no tests entry
    has_tests = bool(cfg.tests_crate) and cfg.tests_id in protocols
    if has_tests:
        # the tests class is ALWAYS-RUN; its one automatic repair is
        # regeneration of the rendering from the BLESSED bytes, which
        # requests the in-session restart itself (declines, spending no
        # restart, when the rendering is canonical — a behavioral
        # refutation then escalates with the failing test named)
        episodes[cfg.entry("tests")] = cfg.tests_id
        tests_chain = [
            TestsRegenerateKS(crate_root=str(cfg.tests_crate),
                              spec_rel=cfg.spec_rs_rel,
                              impl_name=cfg.impl_name,
                              spec_name=cfg.spec_name,
                              blessed_text=_blessed_text(cfg, protocols),
                              restart_budget=cfg.restart_budget or 1)]
    starter = StartAttestationKS(episodes=episodes)
    for ks in (*model_fail, *ver_chain, *tests_chain, starter):
        controller.add_ks(ks)
    controller.route(cfg.entry("model"), on_pass=[], on_fail=model_fail)
    controller.route(cfg.entry("contracts"), on_pass=[],
                     on_fail=[*oob, *restore])
    controller.route(cfg.entry("verification"), on_pass=[], on_fail=ver_chain)
    if has_tests:
        controller.route(cfg.entry("tests"), on_pass=[], on_fail=tests_chain)
    controller.blackboard.write_entry(
        key=cfg.entry("ready"), predicate="protocol_check",
        measurement=readiness_request(list(protocols)))
    controller.route(cfg.entry("ready"), on_pass=[starter], on_fail=[])
    controller.run()
    print(trust_summary(controller.blackboard,
                        semantic=[cfg.verification_id,
                                  *([cfg.tests_id] if cfg.tests_crate else [])]))
    detail = _escalation_detail(controller.blackboard)
    if detail:
        print(f"\n{detail}")
    return controller


# ── CLI ───────────────────────────────────────────────────────────────────────

def run_cli(cfg: RocqExampleConfig, description: str) -> None:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--provision", action="store_true")
    parser.add_argument("--tamper", action="store_true",
                        help="corrupt one blessed statement slice live — "
                             "the contracts attribution names it")
    parser.add_argument("--tamper-admitted", action="store_true",
                        help="replace one proof with Admitted. — the build "
                             "passes, the assumptions audit refutes the goal")
    parser.add_argument("--tamper-impl", action="store_true",
                        help="behavior tamper: invert the implementation's "
                             "hot response — it elaborates fine, but the "
                             "blessed goals are FALSE of it, so proof "
                             "repair exhausts (the diagnosis) and the "
                             "ladder's impl rung re-derives the "
                             "implementation from the blessed statements "
                             "(deterministic spec-guided engine; --llm "
                             "adds the LLM behind it)")
    parser.add_argument("--tamper-audit", action="store_true",
                        help="audit coverage tamper: delete one Print "
                             "Assumptions line (everything still proves; "
                             "the section count fails closed) — the "
                             "regeneration rung re-renders the audit from "
                             "config and re-attests: the derived-artifact "
                             "repair, neither restore nor synthesis")
    parser.add_argument("--tamper-audit-subst", action="store_true",
                        help="audit substitution tamper: swap one Print "
                             "Assumptions query for a different closed "
                             "constant — count and sections look perfect; "
                             "only the audit file's byte anchor (hash vs "
                             "the blessed canonical rendering) refutes; "
                             "the regeneration rung repairs")
    parser.add_argument("--tamper-tests", action="store_true",
                        help="rendering tamper: delete one goal's test from "
                             "the rendered spec module (the remaining tests "
                             "still pass) — the rendering's byte anchor "
                             "refutes BEFORE cargo runs; the regeneration "
                             "rung re-renders from the BLESSED statements "
                             "and re-attests in-session")
    parser.add_argument("--tamper-behavior", action="store_true",
                        help="behavior tamper, measured: invert the "
                             "implementation's hot response and run the "
                             "ordinary episode — the tests class refutes the "
                             "goal BY NAME in milliseconds; the verification "
                             "class can only say the proofs no longer build "
                             "(the repair arc is --tamper-impl)")
    parser.add_argument("--render-strategy", choices=RENDER_STRATEGIES,
                        default=None,
                        help="specs -> tests generation for the tests class "
                             "(docs/rocq_tests_plan.md): deterministic "
                             "(default; the template renderer, re-derivable "
                             "from the blessed bytes) | llm | pause (the "
                             "out-of-band work order) — llm and pause land "
                             "in stage 3")
    parser.add_argument("--tamper-axiom", action="store_true",
                        help="smuggle an Axiom asserting the goal and prove "
                             "by it — elaborates cleanly, the audit names "
                             "the axiom")
    parser.add_argument("--repair", action="store_true")
    parser.add_argument("--repair-granularity",
                        choices=("whole-file", "slice"), default="whole-file",
                        help="--repair's restore unit: whole-file (every "
                             "confirmed-violated file) or slice (ONLY the "
                             "violated declarations, located by name — "
                             "benign drift outside them survives and the "
                             "hash tier ends attested clean at finer "
                             "granularity)")
    parser.add_argument("--immutable-model", action="store_true",
                        help="per-session model drift ruling: model files "
                             "must never drift from their golden contents "
                             "— a failed model hash appraisal restores the "
                             "failing files from golden immediately (no "
                             "slice confirmation, no user interaction) and "
                             "re-attests in-session; the default ruling "
                             "escalates for a manual bless-or-revert")
    parser.add_argument("--bless-model", action="store_true",
                        help="with --provision: the administrator's "
                             "sanctioning act — re-sign the MODEL class "
                             "over the live spec (bless_lint gated). "
                             "Ordinary provisioning refuses to refresh an "
                             "already-blessed model precisely so that a "
                             "laundering pass cannot; this flag is the "
                             "deliberate exception. Blessing sanctions the "
                             "SPEC only: a spec whose proofs do not yet "
                             "verify blesses fine (spec-first), and the "
                             "failing verification surfaces as episode "
                             "measurement, never as a poisoned baseline")
    parser.add_argument("--bless-tools", action="store_true",
                        help="with --provision: re-provision the "
                             "verification tier's TOOLCHAIN-hash goldens "
                             "(after a toolchain update). Runs the woven "
                             "tier and signs its outcome into the bundle, "
                             "so do this on a tree that verifies")
    parser.add_argument("--pause", action="store_true",
                        help="on failure, pause the episode for out-of-band "
                             "repair (hand edit, interactive agent session, "
                             "...) instead of / ahead of the automatic "
                             "rungs; the fix is judged by fresh measurement, "
                             "never by the operator's word")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--ready", action="store_true")
    parser.add_argument("--ledger", metavar="immudb|PATH",
                        help="record every run in the attestation ledger "
                             "(docs/ledger.md): 'immudb' uses the connection "
                             "from the environment / ~/.pybb, a PATH a FileLedger")
    parser.add_argument("--bundle-shape", choices=("split", "combined"), default=None,
                        help="ledger bundle shape for every protocol (default: split, or "
                             "PYBB_BUNDLE_SHAPE); combined does measurement and appraisal in one CVM run")
    parser.add_argument("--ledger-mode", choices=("attest", "measure"), default="attest",
                        help="with --ledger: 'attest' (default) records measurement and live appraisal; "
                             "'measure' records the protocols' measurements only (plan N) — appraise "
                             "them later with examples/appraise_from_ledger.py")
    parser.add_argument("--synthesize", action="store_true")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--llm", choices=("anthropic", "openai"),
                        help="explicit confirmation: arm the LLM engine "
                             "against this provider (keys from the "
                             "environment only)")
    parser.add_argument("--llm-only", action="store_true",
                        help="leave the tactic portfolio off the ladder so "
                             "the LLM genuinely does the proving")
    parser.add_argument("--llm-model", metavar="ID",
                        help="override the provider's default model "
                             "(e.g. gpt-5.1)")
    parser.add_argument("--llm-max-tokens", type=int, metavar="N",
                        help="per-call completion budget (reasoning models "
                             "spend most of it on reasoning tokens)")
    parser.add_argument("--llm-effort",
                        choices=("none", "low", "medium", "high"),
                        help="OpenAI reasoning_effort: gpt-5* models do NOT "
                             "reason on this endpoint unless it is set — "
                             "this is the knob that buys thinking, and the "
                             "one that drives cost")
    parser.add_argument("--llm-dry-run", action="store_true",
                        help="predict the spend: run the flow with a "
                             "no-network stand-in that records every prompt "
                             "and yields no candidate, so the reported call "
                             "count is the worst-case ceiling")
    parser.add_argument("--break-proof", action="store_true",
                        help="repair arc: corrupt one seed proof body "
                             "(implies a synthesis episode)")
    parser.add_argument("--repair-proofs", action="store_true",
                        help="repair the LIVE tree: a synthesis episode "
                             "with no stubbing — re-prove whatever the "
                             "measurement refutes (the arc for a proof "
                             "broken by a sanctioned, re-blessed model "
                             "change; use --keep to retain the adapted "
                             "proofs)")
    parser.add_argument("--synthesize-impl", action="store_true",
                        help="impl-first arc: stub the implementation to an "
                             "admitted axiom AND every proof to Admitted, "
                             "then derive the implementation from the "
                             "blessed properties alone before proving "
                             "anything about it")
    parser.add_argument("--synthesize-package", action="store_true",
                        help="whole-package arc: same starting stubs as "
                             "--synthesize-impl, but ONE black box writes "
                             "the implementation and all proofs together "
                             "(complete file contents), instead of the "
                             "impl-then-proofs rung chain; requires --llm")
    cli = parser.parse_args()
    configure_ledger(cli.ledger, cli.bundle_shape)

    if sum((cli.tamper, cli.tamper_admitted, cli.tamper_axiom,
            cli.tamper_audit, cli.tamper_audit_subst, cli.tamper_tests,
            cli.tamper_behavior)) > 1:
        parser.error("pick one tamper arc per run")
    if (cli.tamper_tests or cli.tamper_behavior) and not cfg.tests_crate:
        parser.error("this scenario has no tests class configured (tests_crate)")
    if cli.render_strategy:
        if not cfg.tests_crate:
            parser.error("--render-strategy configures the tests class; this "
                         "scenario has none (tests_crate)")
        cfg.render_strategy = cli.render_strategy
        if cli.render_strategy != "deterministic":
            parser.error(f"--render-strategy {cli.render_strategy}: not landed "
                         "yet (stage 3 of docs/rocq_tests_plan.md) — the "
                         "deterministic renderer is the default")
    if (cli.bless_model or cli.bless_tools) and not cli.provision:
        parser.error("--bless-model/--bless-tools are provisioning-time "
                     "acts; use them with --provision")
    if cli.immutable_model and (cli.synthesize or cli.synthesize_impl
                                or cli.synthesize_package or cli.break_proof):
        parser.error("--immutable-model governs the default attestation "
                     "episodes; it is not wired for the synthesis arcs")
    if cli.break_proof:
        cli.synthesize = True
    if cli.tamper_impl:
        cli.synthesize = True
        if (cli.break_proof or cli.synthesize_impl or cli.synthesize_package
                or cli.repair_proofs):
            parser.error("--tamper-impl is its own arc; pick one")
    if cli.repair_proofs:
        cli.synthesize = True
        if cli.break_proof or cli.synthesize_impl or cli.synthesize_package:
            parser.error("--repair-proofs runs over the live tree; the "
                         "stubbed arcs are different starting states — "
                         "pick one")
    if cli.synthesize_impl:
        cli.synthesize = True
        if cli.break_proof:
            parser.error("--synthesize-impl and --break-proof are different "
                         "starting states; pick one")
        if not (cfg.impl_rel and cfg.impl_name):
            parser.error("--synthesize-impl: this scenario has no "
                         "implementation file configured (impl_rel/impl_name)")
    if cli.synthesize_package:
        cli.synthesize = True
        if cli.synthesize_impl or cli.break_proof:
            parser.error("--synthesize-package, --synthesize-impl and "
                         "--break-proof are different arcs; pick one")
        if not (cfg.impl_rel and cfg.impl_name):
            parser.error("--synthesize-package: this scenario has no "
                         "implementation file configured (impl_rel/impl_name)")
    if cli.keep and not cli.synthesize:
        parser.error("--keep retains --synthesize's proofs; use them together")
    if cli.llm_only and not cli.llm:
        parser.error("--llm-only requires --llm (the explicit LLM opt-in)")
    for flag in ("llm_model", "llm_max_tokens", "llm_dry_run", "llm_effort"):
        if getattr(cli, flag) and not cli.llm:
            parser.error(f"--{flag.replace('_', '-')} tunes the armed LLM "
                         "engine; use it with --llm")
    if cli.llm and not cli.synthesize:
        parser.error("--llm arms the synthesis engines; use it with "
                     "--synthesize or --break-proof")
    if cli.synthesize:
        if cfg.synthesis_engines is None:
            parser.error("--synthesize: this scenario has no synthesis "
                         "engines configured")
        if cli.synthesize_package and not cli.llm:
            parser.error("--synthesize-package currently has only the LLM "
                         "package engine; use it with --llm")
        engines = None
        impl_engines = None
        package_engines = None
        backend = None
        if cli.llm:
            from pybb.attestation.llm_backends import arm_llm_engines
            from pybb.attestation.rocq_synthesis import (
                RocqLlmEngine, RocqLlmImplEngine, RocqLlmPackageEngine)
            engines, impl_engines, backend = arm_llm_engines(
                cli, cfg.synthesis_engines, RocqLlmEngine, RocqLlmImplEngine)
            if cli.synthesize_package:
                package_engines = [RocqLlmPackageEngine(complete=backend,
                                                        attempts=3)]
        pristine_impl = tamper_impl(cfg) if cli.tamper_impl else None
        stub = ("package" if cli.synthesize_package
                else "impl" if cli.synthesize_impl
                else "break" if cli.break_proof
                else "none" if (cli.repair_proofs or cli.tamper_impl)
                else "admits")
        try:
            synthesize_flow(cfg, load_protocols(cfg), keep=cli.keep,
                            engines=engines, stub=stub,
                            impl_engines=impl_engines,
                            package_engines=package_engines,
                            pause=cli.pause)
        finally:
            report = getattr(backend, "report", None) or getattr(
                getattr(backend, "usage", None), "report", None)
            if report is not None:
                print(f"\n{report()}")
            if pristine_impl is not None and not cli.keep:
                (cfg.package_root / cfg.impl_rel).write_bytes(pristine_impl)
                print(f"\nRestored pristine {cfg.impl_rel}")
        return
    if cli.ledger_mode == "measure":
        if _LEDGER["ledger"] is None:
            parser.error("--ledger-mode measure needs --ledger")
        measure_flow(cfg, load_protocols(cfg))
        return
    if cli.status or cli.ready:
        status_flow(cfg, load_protocols(cfg), ready=cli.ready,
                    status=cli.status)
        return

    if cli.provision:
        protocols = build_protocol_dirs(cfg, bless_model=cli.bless_model)
        provision_flow(cfg, protocols, bless_model=cli.bless_model,
                       bless_tools=cli.bless_tools)
        return

    protocols = load_protocols(cfg)
    golden = TargetSnapshot.load(
        {pid: protocols[pid] for pid in cfg.protocol_ids}, GOLDEN_ROOT)
    pristine_proofs = None
    if cli.tamper:
        tamper(cfg, protocols)
    elif cli.tamper_admitted:
        pristine_proofs = tamper_admitted(cfg)
    elif cli.tamper_axiom:
        pristine_proofs = tamper_axiom(cfg)
    pristine_audit = (tamper_audit(cfg) if cli.tamper_audit
                      else tamper_audit_subst(cfg)
                      if cli.tamper_audit_subst else None)
    pristine_spec_rs = tamper_tests(cfg) if cli.tamper_tests else None
    pristine_impl = tamper_impl(cfg) if cli.tamper_behavior else None
    policy = "restore" if cli.immutable_model else "escalate"
    try:
        attest_episode(cfg, protocols, repair=cli.repair, pause=cli.pause,
                       model_drift_policy=policy,
                       audit_repair=(cli.tamper_audit
                                     or cli.tamper_audit_subst),
                       repair_granularity=cli.repair_granularity)
        if cli.repair and not cfg.restart_budget:
            # without a restart budget, verification arrives in a fresh run
            print("\n=== episode 2: verification (fresh run, fresh caches) ===")
            attest_episode(cfg, protocols, repair=cli.repair,
                           model_drift_policy=policy)
    finally:
        if pristine_proofs is not None:
            cfg.proofs_file.write_bytes(pristine_proofs)
            print(f"\nRestored pristine {cfg.proofs_rel}")
        if pristine_audit is not None:
            (cfg.package_root / cfg.audit_rel).write_bytes(pristine_audit)
            print(f"Restored pristine {cfg.audit_rel}")
        if pristine_spec_rs is not None:
            cfg.spec_rs_file.write_bytes(pristine_spec_rs)
            print(f"Restored pristine {cfg.spec_rs_rel}")
        if pristine_impl is not None:
            (cfg.package_root / cfg.impl_rel).write_bytes(pristine_impl)
            print(f"Restored pristine {cfg.impl_rel}")
        restored = golden.restore()
        if restored:
            print(f"\nRestored {len(restored)} live target(s) from golden")
