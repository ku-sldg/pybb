"""End-to-end: the nonce'd two-run ledger flow against the real CVM, asp-libs
ASPs (including generate_nonce / nonce_appr / hashevidence) and the
temp-control-jvm tree, committing to a FileLedger.

Auto-skipped unless those binaries and the fixture's targets are present.
"""

import gzip
import json
import os
from pathlib import Path

import pytest

from pybb.attestation import CvmSubprocessClient, FileLedger, ProtocolDir, make_attestation_predicate
from pybb.attestation.client import DEFAULT_ASP_BIN, DEFAULT_CVM_BINARY
from pybb.attestation.ledger import APPRAISER_NONCE_TARGID, GoldenProvenance, LedgerConfig, describe_package
from pybb.attestation.ledger_runs import (
    appraisal_branch,
    attest,
    ledger_protocol,
    measurement_request,
)

FIXTURES = Path(__file__).parent / "fixtures"
L1A = FIXTURES / "temp_control_aadl_slang_l1a"
NEEDED_ASPS = ("hashfile", "sig", "sig_appr", "goldenbytes_appr",
               "generate_nonce", "nonce_appr", "hashevidence", "magic_appr")


def _targets_present() -> bool:
    args = json.loads((L1A / "asp_args.json").read_text())
    return all(os.path.isfile(a["filepath"]) for t in args.values() for a in t.values())


pytestmark = [
    pytest.mark.cvm,
    pytest.mark.skipif(
        not (os.path.isfile(DEFAULT_CVM_BINARY)
             and all(os.path.isfile(os.path.join(DEFAULT_ASP_BIN, a)) for a in NEEDED_ASPS)
             and _targets_present()),
        reason="CVM binary, ledger ASPs, or temp-control-jvm targets not present",
    ),
]


@pytest.fixture
def config(tmp_path) -> LedgerConfig:
    return LedgerConfig(state_dir=str(tmp_path / "state"), appraiser_id="ap-itest", evidence_repo="")


def test_two_runs_land_in_the_ledger_with_distinct_nonces(tmp_path, config):
    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = CvmSubprocessClient()
    predicate = make_attestation_predicate(client, {proto.protocol_id: proto},
                                           archive_dir=tmp_path / "evidence",
                                           ledger=ledger, ledger_config=config)
    v1 = predicate({"protocol": proto.protocol_id})
    assert v1.error == "", v1.error
    assert v1 and v1.bid and v1.ledger_ref.startswith("bundle/")
    assert {c.appr_asp for c in v1.components} == {"sig_appr", "nonce_appr", "goldenbytes_appr"}
    assert all(c.passed for c in v1.components) and len(v1.components) == 17  # 6 + 11 provenance slots

    # a second predicate instance = a fresh run with a fresh nonce
    predicate2 = make_attestation_predicate(client, {proto.protocol_id: proto},
                                            archive_dir=tmp_path / "evidence",
                                            ledger=ledger, ledger_config=config)
    v2 = predicate2({"protocol": proto.protocol_id})
    assert v2.error == "" and v2.bid != v1.bid
    # three transactions: the reference the first prov run established (plan U.3), then one batch per run
    assert len(ledger) == 3 and ledger.exists(f"bundle/{v1.bid}") and ledger.exists(f"bundle/{v2.bid}")

    # the archived raw package is re-describable and matches its record
    raw = json.loads(gzip.open(v1.evidence_ref).read())
    lp = ledger_protocol(proto)
    d = describe_package(raw["PAYLOAD"], lp.session)
    m = ledger.get(v1.bid)
    a = ledger.appraisals_of(v1.bid)[0]
    assert d.bid == v1.bid and d.rawev_sha256 == m.rawev_sha256
    assert m.assurance == "signed+nonce" and a.assurance == "signed+nonce"
    assert a.golden_provenance[0].source == "protocol"
    # the appraisal package binds exactly that raw package
    appr = json.loads(gzip.open(v1.appraisal_ref).read())
    da = describe_package(appr["PAYLOAD"], lp.session, nonce_targid=APPRAISER_NONCE_TARGID)
    assert da.bid == a.bid and v1.ledger_ref == f"bundle/{a.bid}"
    assert a.inputs[0].bid == m.bid and a.inputs[0].binding_hash == d.rawev_sha256
    branch = appraisal_branch(appr["PAYLOAD"], lp.session)
    assert len(branch["PAYLOAD"][0]["RawEv"]) == len(v1.components)


def test_replaying_an_archived_package_is_refused(tmp_path, config):
    """A client that returns a previously archived raw package instead of
    measuring: the ledger already holds its nonce and refuses the run."""
    from pybb.attestation.ledger_runs import archiver

    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    real = CvmSubprocessClient()
    archive = archiver(tmp_path / "evidence")  # the reference must be readable back (plan U.3)
    first = attest(real, proto, ledger, config, archive=archive)
    assert first.passed, first.error

    class Replayer:
        def __init__(self, raw):
            self.raw = raw

        def run_protocol(self, protocol):
            req = protocol.prebuilt_request
            if req["EVIDENCE"] == [{"RawEv": []}, {"EvidenceT_CONSTRUCTOR": "mt_evt"}]:
                return self.raw  # "measured": actually the old package
            return real.run_protocol(protocol)  # appraise honestly

        canonical = real.canonical

    # a genuinely fresh raw package, measured once by the real CVM
    lp = ledger_protocol(proto)
    raw_pkg = real.run_protocol(lp.model_copy(update={"prebuilt_request": measurement_request(lp, prov=True)}))
    r = attest(Replayer(raw_pkg), proto, ledger, config, archive=archive)
    assert r.passed and r.bid != first.bid  # a genuinely new package is fine
    again = attest(Replayer(raw_pkg), proto, ledger, config, archive=archive)
    assert not again.passed and "duplicate nonce" in again.error
    assert len(ledger) == 3  # the reference + two runs


def test_appraisal_paths_against_the_real_cvm(tmp_path, config):
    """B.5 re-appraisal of the measurement bundle and B.6 appraisal of the
    appraisal bundle, both judged inside the CVM; then a tampered appraisal blob."""
    from pybb.attestation.ledger_runs import appraise_bundle

    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = CvmSubprocessClient()

    from pybb.attestation.ledger_runs import archiver

    archive = archiver(tmp_path / "evidence")
    live = attest(client, proto, ledger, config, archive=archive)
    assert live.passed, live.error

    rep = appraise_bundle(client, proto, ledger, config, live.bid, archive=archive)
    assert rep.error == "", rep.error
    assert rep and rep.signature_ok and rep.nonce_wellformed
    assert rep.input_role == "measurement" and rep.assurance == "signed+nonce"
    chain = ledger.appraisals_of(live.bid)
    assert len(chain) == 2 and chain[0].verdict.passed == chain[1].verdict.passed  # the reader's agreement check

    audit = appraise_bundle(client, proto, ledger, config, live.appraisal_bid, archive=archive)
    assert audit.error == "", audit.error
    assert audit and audit.binding_ok and audit.signature_ok and audit.nonce_wellformed
    assert audit.input_role == "appraisal" and audit.assurance == "signed+nonce"
    of_live = ledger.appraisals_of(live.appraisal_bid)
    assert len(of_live) == 1 and of_live[0].inputs[0].bid == live.appraisal_bid
    assert of_live[0].verdict.interpreter == "legacy-walker"
    prov = of_live[0].golden_provenance
    assert prov[0] == GoldenProvenance(source="bundle", ref=f"bundle/{live.bid}", asp="hashevidence")
    # the appraisal package's own provenance block was judged (plan U.3): its stack against the
    # reference recorded before it (nothing is blessed in this test), its inputs against the digests
    # this CVM prints over the bundle's own archived request
    assert prov[1] == GoldenProvenance(source="bundle", ref=live.reference, targets=["asp:generate_nonce", "self", "version"])
    assert prov[2] == GoldenProvenance(source="request", targets=["input:evidence", "input:manifest", "input:session", "input:term"])
    block = [c for c in audit.components if c.appr_asp == "goldenbytes_appr" and c.target_asp.startswith("prov:")]
    # 7 goldenbytes_appr over the appraisal's own seven slots; the live verdicts over the measurement's
    # eleven slots ride along as magic_appr pass-throughs
    assert len(block) == 7 and all(c.passed for c in block)
    assert len([c for c in audit.components if c.appr_asp == "magic_appr"]) >= 11

    # tamper the archived live appraisal package: the fetch refuses it
    p = Path(next(l.path for l in ledger.get(live.appraisal_bid).blob.locations if l.store == "local"))
    data = json.loads(gzip.open(p).read())
    slots = data["PAYLOAD"][0]["RawEv"]
    b = bytearray(__import__("base64").b64decode(slots[2])); b[0] ^= 0xFF
    slots[2] = __import__("base64").b64encode(bytes(b)).decode()
    with gzip.open(p, "wb") as f:
        f.write(json.dumps(data).encode())
    tampered = appraise_bundle(client, proto, ledger, config, live.appraisal_bid)
    assert not tampered and "blob_sha256" in tampered.error


def test_prov_runs_with_the_real_cvm(tmp_path, config):
    """Plan U: every measurement is wrapped in `prov`; the first establishes
    its reference on its own; the live appraisal judges every provenance
    slot against it; a rebuilt ASP changes its `asp:<id>` digest and fails
    against the old blessing until a measurement made with it is blessed."""
    import shutil

    from pybb.attestation.client import CvmConfig
    from pybb.attestation.ledger_prov import bless, prov_view_of, reproduce, verify_prov
    from pybb.attestation.ledger_runs import appraise_bundle, archiver

    proto = ProtocolDir.load(str(L1A))
    cfg = config.model_copy(update={"golden_root": str(tmp_path / "golden")})
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    archive = archiver(tmp_path / "evidence")

    # a copy of the ASP directory stands in for an installation we may rebuild
    real = CvmConfig()
    asps = tmp_path / "asps"
    asps.mkdir()
    for name in NEEDED_ASPS:
        shutil.copy2(Path(real.asp_bin) / name, asps / name)
    client = CvmSubprocessClient(real.model_copy(update={"asp_bin": str(asps)}))
    keys = sorted(["self", "version", "asp:generate_nonce", "asp:hashfile",
                   "input:evidence", "input:manifest", "input:session", "input:term"])

    # 1. a prov live run: the reference measured first, then the run; every slot judged against it
    predicate = make_attestation_predicate(client, {proto.protocol_id: proto}, archive_dir=tmp_path / "evidence",
                                           ledger=ledger, ledger_config=cfg)
    v = predicate({"protocol": proto.protocol_id})
    assert v.error == "", v.error
    assert v.passed and v.prov and v.reference.startswith("bundle/")
    m, a = ledger.get(v.bid), ledger.appraisals_of(v.bid)[0]
    ref_bid = v.reference.split("/", 1)[1]
    ref = ledger.get(ref_bid)
    assert ref.role == "measurement" and ref.request is not None and not ledger.appraisals_of(ref_bid)
    assert ledger.tx_of(f"bundle/{ref_bid}") < ledger.tx_of(f"bundle/{m.bid}")  # the reference predates the run
    mv, rv = prov_view_of(ledger, m, cfg), prov_view_of(ledger, ref, cfg)
    assert mv is not None and rv is not None and mv.values == rv.values and mv.cvm_version == "0.6.0"
    assert set(mv.asps) == {"generate_nonce", "hashfile"} and mv.occurrences["asp:hashfile"] == 4
    assert a.golden_provenance == [GoldenProvenance(source="protocol"),
                                   GoldenProvenance(source="bundle", ref=v.reference, targets=keys)]
    block = [c for c in v.components if c.target_asp.startswith("prov:")]
    assert len(block) == 11 and all(c.passed for c in block) and len(v.components) == 6 + 11
    assert verify_prov(ledger, cfg, m) and not verify_prov(ledger, cfg, m).blessed
    rp = reproduce(client, ledger, cfg, m)
    assert rp and all(rp.lines_equal.values()), rp.error  # this CVM reprints the archived inputs to the same digests
    audit = appraise_bundle(client, proto, ledger, cfg, a.key_id, archive=archive)
    assert audit.error == "", audit.error
    assert audit and [g.source for g in audit.golden_provenance] == ["bundle", "bundle", "request"]
    assert verify_prov(ledger, cfg, a, client), verify_prov(ledger, cfg, a, client).differ

    # 2. bless the reference; a later appraisal of m takes its expectations from the blessing
    bless(ledger, cfg, ref_bid, note="first install")
    later = appraise_bundle(client, proto, ledger, cfg, m.bid, archive=archive)
    assert later.error == "", later.error
    assert later and later.golden_provenance[1] == GoldenProvenance(source="blessing", ref=f"blessing/{ref_bid}", targets=keys)

    # 3. "rebuild" one ASP: its digest changes; the run is judged against the old blessing and fails there only
    (asps / "generate_nonce").write_bytes((asps / "generate_nonce").read_bytes() + b"\n# rebuilt\n")
    predicate.forget({"protocol": proto.protocol_id})
    v2 = predicate({"protocol": proto.protocol_id})
    assert v2.error == "", v2.error
    assert not v2.passed
    failing = [(c.target_asp, (c.args or {}).get("asp")) for c in v2.components if not c.passed]
    assert failing == [("prov:asp", "generate_nonce")]
    m2 = ledger.get(v2.bid)
    vp = verify_prov(ledger, cfg, m2)
    assert vp.prov and vp.blessed and vp.differ == ["asp:generate_nonce"]
    drift = appraise_bundle(client, proto, ledger, cfg, ledger.appraisals_of(v2.bid)[0].key_id, archive=archive)
    assert drift.error == "", drift.error
    assert not drift.passed  # the appraisal package's own block ran the rebuilt nonce ASP too
    # bless a measurement made with the rebuilt binary: the next run passes again
    bless(ledger, cfg, m2.bid, note="rebuilt generate_nonce")
    predicate.forget({"protocol": proto.protocol_id})
    v3 = predicate({"protocol": proto.protocol_id})
    assert v3.error == "" and v3.passed, v3.error
    assert v3.reference == f"blessing/{m2.bid}" and verify_prov(ledger, cfg, ledger.get(v3.bid))

    # 4. policy: a manual installation runs plain and carries no provenance
    manual = cfg.model_copy(update={"prov": "manual"})
    r = attest(client, proto, ledger, manual, archive=archive)
    assert r.error == "" and r.passed and not r.prov and r.reference == ""
    assert prov_view_of(ledger, ledger.get(r.bid), manual) is None and len(r.components) == 6
    assert ledger.get(r.bid).request is not None  # unwrapped runs still archive their inputs


def test_nonced_provisioning_bundle_verifies_and_keys_by_nonce(tmp_path, config):
    """Plan point 4: re-provision l1a into a scratch golden root. The bundle
    carries generate_nonce + SIG, goldens extract unchanged, verify_bundle
    appraises it (nonce_ok), and the ledger keys it by nonce id."""
    import shutil
    from pybb.attestation import TargetSnapshot, verify_bundle
    from pybb.attestation.ledger import LedgerConfig
    from pybb.attestation.ledger_repo import record_provision_bundles
    from pybb.attestation.provision import make_provision_predicate, provision_request

    golden = tmp_path / "golden"
    proto_dir = tmp_path / "protos" / "temp_control_aadl_slang_l1a"
    shutil.copytree(L1A, proto_dir)
    proto = ProtocolDir.load(str(proto_dir))
    before = {t: a["golden_b64"] for t, a in proto.asp_args["hashfile"].items()}
    TargetSnapshot.capture({proto.protocol_id: proto}, dest=golden)
    client = CvmSubprocessClient()

    outcome = make_provision_predicate(client, {proto.protocol_id: proto}, golden)(
        provision_request(proto.protocol_id))
    assert outcome.error == "", outcome.error
    assert set(outcome.provisioned) == set(before)
    after = {t: a["golden_b64"] for t, a in proto.asp_args["hashfile"].items()}
    assert after == before, "unchanged targets must extract the same goldens through the nonce'd layout"

    payload, ctx = json.loads(Path(outcome.bundle_path).read_text())
    assert "generate_nonce" in ctx["ASP_Types"] and ctx["ASP_Comps"]["generate_nonce"] == "nonce_appr"
    from pybb.attestation.ledger import describe_package
    from pybb.attestation.ledger_runs import ledger_protocol
    d = describe_package(payload, ledger_protocol(proto).session)
    assert d.assurance == "signed+nonce" and d.nonce.slot == 1 and d.bid

    ledger = FileLedger(tmp_path / "ledger.jsonl")
    cfg = LedgerConfig(state_dir=str(tmp_path / "state"), appraiser_id="ap-prov", golden_root=str(golden),
                       evidence_repo="")
    report = verify_bundle(client, proto, golden, ledger=ledger)
    assert report.signature_ok and report.nonce_ok is True and len(report.anchored) == 4
    assert report.ledger_ok is False and not report  # not yet recorded
    keys = record_provision_bundles(ledger, golden, {proto.protocol_id: proto}, cfg)
    assert keys == [f"bundle/{d.bid}"]
    rec = ledger.get_record(keys[0])
    assert rec.role == "provision" and rec.assurance == "signed+nonce" and rec.nonce.asp == "generate_nonce" and rec.bid == d.bid
    report = verify_bundle(client, proto, golden, ledger=ledger)
    assert report and report.ledger_ok and report.ledger_key == keys[0]

    # a forced re-blessing is a distinct event: new nonce, new key, both verifiable
    outcome2 = make_provision_predicate(client, {proto.protocol_id: proto}, golden)(
        provision_request(proto.protocol_id, force_timestamp=True))
    assert outcome2.error == ""
    keys2 = record_provision_bundles(ledger, golden, {proto.protocol_id: proto}, cfg)
    assert len(keys2) == 1 and keys2[0] != keys[0]
    assert verify_bundle(client, proto, golden, ledger=ledger)


def test_combined_shape_against_the_real_cvm(tmp_path, config):
    """Plan M.2: one run yields the signed measurement P (lifted) and the live
    appraisal; P re-appraises under the ordinary term and binds to the same
    H; the B.6 audit of the whole package verifies the binding."""
    from pybb.attestation.ledger_runs import appraise_bundle, archiver, needs_keep

    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = CvmSubprocessClient()
    archive = archiver(tmp_path / "evidence")
    r = attest(client, proto, ledger, config, archive=archive, shape="combined")
    assert r.error == "", r.error
    assert r.passed and [c.appr_asp for c in r.components] == ["goldenbytes_appr"] * 4  # APPR judged M only
    m, a = ledger.get(r.bid), ledger.get(r.appraisal_bid)
    assert m.shape == "combined" and a.shape == "combined"
    assert a.inputs[0].binding_hash == m.rawev_sha256 and m.assurance == a.assurance == "signed+nonce"

    later = appraise_bundle(client, proto, ledger, config, m.bid, archive=archive)
    assert later.error == "", later.error
    assert later
    assert ledger.get(later.appraisal_bid).inputs[0].binding_hash == m.rawev_sha256
    assert {c.appr_asp for c in later.components} == {"sig_appr", "nonce_appr", "goldenbytes_appr"}

    audit = appraise_bundle(client, proto, ledger, config, a.bid, archive=archive)
    assert audit.error == "", audit.error
    assert audit and audit.binding_ok is True and audit.signature_ok is True and audit.nonce_wellformed is True
    block = [c for c in audit.components if c.appr_asp == "goldenbytes_appr" and c.target_asp.startswith("prov:")]
    assert len(block) == 7 and all(c.passed for c in block)  # the combined package's own block (on the appraiser nonce)
    assert needs_keep(ledger, ledger.get(audit.appraisal_bid))
    assert len(ledger.appraisals_of(m.bid)) == 2
