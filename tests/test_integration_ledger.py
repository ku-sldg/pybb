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
    assert all(c.passed for c in v1.components)

    # a second predicate instance = a fresh run with a fresh nonce
    predicate2 = make_attestation_predicate(client, {proto.protocol_id: proto},
                                            archive_dir=tmp_path / "evidence",
                                            ledger=ledger, ledger_config=config)
    v2 = predicate2({"protocol": proto.protocol_id})
    assert v2.error == "" and v2.bid != v1.bid
    # four transactions: the two cert bundles the first run's certified measurement and appraisal
    # registered (plan T.6), then one batch per run
    assert len(ledger) == 4 and ledger.exists(f"bundle/{v1.bid}") and ledger.exists(f"bundle/{v2.bid}")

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
    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    real = CvmSubprocessClient()
    first = attest(real, proto, ledger, config)
    assert first.passed, first.error

    class Replayer:
        def __init__(self, raw):
            self.raw = raw

        def run_protocol(self, protocol):
            req = protocol.prebuilt_request
            if req["EVIDENCE"] == [{"RawEv": []}, {"EvidenceT_CONSTRUCTOR": "mt_evt"}]:
                return self.raw  # "measured": actually the old package
            return real.run_protocol(protocol)  # appraise honestly

    # a genuinely fresh raw package, measured once by the real CVM
    lp = ledger_protocol(proto)
    raw_pkg = real.run_protocol(lp.model_copy(update={"prebuilt_request": measurement_request(lp)}))
    r = attest(Replayer(raw_pkg), proto, ledger, config)
    assert r.passed and r.bid != first.bid  # a genuinely new package is fine
    again = attest(Replayer(raw_pkg), proto, ledger, config)
    assert not again.passed and "duplicate nonce" in again.error
    assert len(ledger) == 4  # two cert bundles (measure, appraise constructors) + two runs


def test_appraisal_paths_against_the_real_cvm(tmp_path, config):
    """B.5 re-appraisal of the measurement bundle and B.6 appraisal of the
    appraisal bundle, both judged inside the CVM; then a tampered appraisal blob."""
    from pybb.attestation.ledger_runs import appraise_bundle

    proto = ProtocolDir.load(str(L1A))
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = CvmSubprocessClient()

    from pybb.attestation.ledger_runs import archiver

    archive = archiver(tmp_path / "evidence")  # unique names: two cert bundles must not share a file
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
    # the appraisal package's own certification branch was judged against the cert bundle that
    # registered the appraisal run's configuration (plan T.6/T.7); nothing is blessed in this test
    from pybb.attestation.ledger_cert import cert_bundles
    registered = {c.constructor: c for _tx, c in cert_bundles(ledger, config.appraiser_id)}
    assert set(registered) >= {"measure", "appraise"}
    assert prov[1] == GoldenProvenance(source="cert", ref=f"bundle/{registered['appraise'].bid}",
                                       targets=["stack", "self", "version"])  # the latest SELFCERT recorded before the appraisal
    assert prov[2] == GoldenProvenance(source="cert", ref=f"bundle/{registered['appraise'].bid}",
                                       targets=["in:term", "in:session", "in:manifest"])
    branch_verdicts = [c for c in audit.components if c.target_asp.startswith("cvm:")]
    # 6 goldenbytes_appr over the appraisal's own six slots; the live verdicts over the measurement's
    # six slots ride along as magic_appr pass-throughs
    assert len(branch_verdicts) == 6 and {c.appr_asp for c in branch_verdicts} == {"goldenbytes_appr"}
    assert all(c.passed for c in branch_verdicts)
    assert len([c for c in audit.components if c.appr_asp == "magic_appr"]) >= 6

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


def test_certified_runs_with_the_real_cvm(tmp_path, config):
    """Plan T: every run is RUN_CERTIFIED; the first writes a cert bundle
    (SELFCERT) on its own; the live appraisal judges the measurement's six
    slots against it; a rebuilt ASP changes the stack digest, gets its own
    cert bundle, and fails against the old blessing until re-blessed."""
    import shutil

    from pybb.attestation.client import CvmConfig
    from pybb.attestation.ledger import CERT_SLOTS, split_certified
    from pybb.attestation.ledger_cert import bless, cert_bundles, cert_view_of, certify, verify_cert
    from pybb.attestation.ledger_runs import appraise_bundle, archiver, fetch_bundle, ledger_protocol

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

    # 1. a certified live run: cert bundle written first, measurement + appraisal certified
    predicate = make_attestation_predicate(client, {proto.protocol_id: proto}, archive_dir=tmp_path / "evidence",
                                           ledger=ledger, ledger_config=cfg)
    v = predicate({"protocol": proto.protocol_id})
    assert v.error == "", v.error
    assert v.passed
    m, a = ledger.get(v.bid), ledger.appraisals_of(v.bid)[0]
    by = {c.constructor: c for _tx, c in cert_bundles(ledger, cfg.appraiser_id)}
    assert set(by) == {"measure", "appraise"}  # both certified runs registered their configuration (plan T.6)
    c1 = by["measure"]
    assert c1.role == "cert" and c1.nonce is None and c1.bid == c1.response_sha256
    mv = cert_view_of(ledger, m, cfg)
    cv = cert_view_of(ledger, c1, cfg)
    assert mv is not None and cv is not None and mv.six == cv.six and mv.cvm_version == "0.6.0"
    assert set(cv.detail) == {f"file:{asps / n}" for n in NEEDED_ASPS} | {f"file:{real.cvm_binary}"}
    assert a.golden_provenance == [GoldenProvenance(source="protocol"),
                                   GoldenProvenance(source="cert", ref=f"bundle/{c1.bid}", targets=["stack", "self", "version"]),
                                   GoldenProvenance(source="cert", ref=f"bundle/{c1.bid}", targets=["in:term", "in:session", "in:manifest"])]
    assert ledger.tx_of(f"bundle/{c1.bid}") < ledger.tx_of(f"bundle/{m.bid}")  # the reference predates the run
    # the CVM judged the six slots: six more goldenbytes_appr components, all passing
    six = [c for c in v.components if c.target_asp.startswith("cvm:")]
    assert len(six) == 6 and all(c.passed for c in six) and len(v.components) == 6 + 7  # + the outer signature's sig_appr
    # the measurement's record: request blobs, no pins; the PROTOCOL view is the plain package
    assert m.request is not None and m.to_dict().get("term_sha256") is None
    payload = fetch_bundle(ledger, m.bid, cfg).payload
    view = split_certified(payload, ledger_protocol(proto).session)
    assert view.protocol[1]["EvidenceT_CONSTRUCTOR"] == "asp_evt" and len(view.cert[0]["RawEv"]) == 6
    vc = verify_cert(ledger, cfg, m)
    assert vc and set(vc.stack_certs) == {c1.bid, by["appraise"].bid} and vc.input_certs == [c1.bid] and not vc.blessed
    # the appraisal of a certified bundle is itself certified; its audit judges its branch too
    audit = appraise_bundle(client, proto, ledger, cfg, a.key_id, archive=archive)
    assert audit.error == "", audit.error
    assert audit and audit.golden_provenance[1].source == "cert"

    # 2. bless; a later appraisal of m takes the stack trio from the blessing
    b1 = bless(ledger, cfg, c1.bid, note="first install")
    later = appraise_bundle(client, proto, ledger, cfg, m.bid, archive=archive)
    assert later.error == "", later.error
    assert later and later.golden_provenance[1] == GoldenProvenance(
        source="blessing", ref=f"blessing/{c1.bid}", targets=["stack", "self", "version"])
    # audit of the cert bundle itself against the blessing: every slot and binary passes
    ca = appraise_bundle(client, None, ledger, cfg, c1.bid, archive=archive)
    assert ca.error == "", ca.error
    assert ca.passed and ca.signature_ok and ca.golden_provenance[0].ref == f"blessing/{c1.bid}"
    assert len([c for c in ca.components if c.appr_asp == "goldenbytes_appr"]) == 6 + len(NEEDED_ASPS) + 1

    # 3. certify explicitly for the combined constructor: a distinct configuration, same stack
    from pybb.attestation.ledger_runs import combined_request, shaped_protocol
    cp = shaped_protocol(proto, "combined")
    c_comb = certify(client, cp, ledger, cfg, combined_request(cp), archive=archive, constructor="combined")
    assert c_comb and c_comb.created and c_comb.values["stack"] == cv.six["stack"] and c_comb.values["in:term"] != cv.six["in:term"]
    assert not certify(client, cp, ledger, cfg, combined_request(cp), archive=archive, constructor="combined").created  # idempotent
    stack_before = {c.bid for _tx, c in cert_bundles(ledger, cfg.appraiser_id)}

    # 4. "rebuild" one ASP: a new stack digest, a new cert bundle, judged against the old blessing
    (asps / "nonce_appr").write_bytes((asps / "nonce_appr").read_bytes() + b"\n# rebuilt\n")
    predicate.forget({"protocol": proto.protocol_id})
    v2 = predicate({"protocol": proto.protocol_id})
    assert v2.error == "", v2.error
    m2 = ledger.get(v2.bid)
    new = {c.constructor: c for _tx, c in cert_bundles(ledger, cfg.appraiser_id) if c.bid not in stack_before}
    assert set(new) == {"measure", "appraise"}  # the rebuilt stack: both constructors registered anew
    c2 = new["measure"]
    assert cert_view_of(ledger, c2, cfg).six["stack"] != cv.six["stack"]
    assert not v2.passed  # the CVM judged the stack slot against the blessed one: FAIL
    failing = {c.target_asp for c in v2.components if not c.passed}
    assert failing == {"cvm:stack"}
    a2 = ledger.appraisals_of(v2.bid)[0]
    assert a2.golden_provenance[1].ref == f"blessing/{c1.bid}" and a2.golden_provenance[2].ref == f"bundle/{c2.bid}"
    vc2 = verify_cert(ledger, cfg, m2)
    assert vc2.certified and set(vc2.stack_certs) == {c2.bid, new["appraise"].bid} and vc2.stack_blessed_latest is False
    drift = appraise_bundle(client, None, ledger, cfg, c2.bid, archive=archive)
    assert drift.error == "", drift.error
    assert not drift.passed
    assert {(c.args or {}).get("filepath", c.target_asp) for c in drift.components if not c.passed} == {
        str(asps / "nonce_appr"), "cvm:stack"}
    # bless the rebuilt stack: the next run passes again
    bless(ledger, cfg, c2.bid, note="rebuilt nonce_appr")
    predicate.forget({"protocol": proto.protocol_id})
    v3 = predicate({"protocol": proto.protocol_id})
    assert v3.error == "" and v3.passed, v3.error
    assert verify_cert(ledger, cfg, ledger.get(v3.bid)).stack_blessed_latest is True
    ok = appraise_bundle(client, None, ledger, cfg, c2.bid, archive=archive)
    assert ok.passed and ok.golden_provenance[0].ref == f"blessing/{c2.bid}", ok.error

    # 5. policy: a manual installation runs plain and reads as uncertified
    manual = cfg.model_copy(update={"certify": "manual"})
    r = attest(client, proto, ledger, manual, archive=archive)
    assert r.error == "" and r.passed and not r.certified
    assert cert_view_of(ledger, ledger.get(r.bid), manual) is None and len(r.components) == 6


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
    assert len(audit.components) == 13 + 7 and needs_keep(ledger, ledger.get(audit.appraisal_bid))  # + six certified slots + outer sig
    assert len(ledger.appraisals_of(m.bid)) == 2
