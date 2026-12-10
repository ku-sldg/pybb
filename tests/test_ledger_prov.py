"""Provenance on the ledger (plan U) over real CVM packages (tests/fixtures/
ledger/l1a_prov_*, recorded 2026-12-09 from the l1a protocol) served by a
canned client — no CVM. The real-CVM counterpart is test_integration_ledger."""

import base64
import json
from pathlib import Path

import pytest

from pybb.attestation import AttestationClient, FileLedger, ProtocolDir
from pybb.attestation.copland import Term, iter_aspc_bodies
from pybb.attestation.ledger import (
    PROV_INPUTS,
    GoldenProvenance,
    LedgerConfig,
    LedgerError,
    is_prov_asp,
    prov_slot_name,
    prov_values,
    prov_view_of_record,
)
from pybb.attestation.ledger_prov import (
    bless,
    inject_prov_goldens,
    latest_blessing,
    prov_view_of,
    prov_wrap,
    reference_for,
    reproduce,
    verify_prov,
)
from pybb.attestation.ledger_runs import (
    MISSING_GOLDEN_B64,
    appraisal_term,
    appraise_bundle,
    archiver,
    attest,
    combined_term,
    ledger_protocol,
    measure,
    measurement_request,
    measurement_term,
    term_has_prov,
)
from pydantic import TypeAdapter
from test_ledger_runs import RAW, _has_appr, canned_canonical

FIXTURES = Path(__file__).parent / "fixtures"
L1A = FIXTURES / "temp_control_aadl_slang_l1a"
P = FIXTURES / "ledger"
REFERENCE = json.loads((P / "l1a_prov_reference.response.json").read_text())
MEASUREMENT = json.loads((P / "l1a_prov_measurement.response.json").read_text())
APPRAISAL = json.loads((P / "l1a_prov_appraisal.response.json").read_text())
REAPPRAISAL = json.loads((P / "l1a_prov_reappraisal.response.json").read_text())
AUDIT = json.loads((P / "l1a_prov_audit.response.json").read_text())
CANONICAL = {k: tuple(v) for k, v in json.loads((P / "l1a_prov_measurement.canonical.json").read_text()).items()}


class ProvClient(AttestationClient):
    """Serves the recorded prov packages in the order the flow asks for them:
    prov measurements (reference, then the run), APPR runs over the 17-slot
    measurement (live appraisal, then reappraisal), the APPR run over the
    27-slot appraisal package (the audit)."""

    def __init__(self):
        self.measurements = [REFERENCE, MEASUREMENT]
        self.appraisals = [APPRAISAL, REAPPRAISAL]
        self.requests = []

    def run_protocol(self, protocol: ProtocolDir) -> dict:
        req = protocol.prebuilt_request
        self.requests.append(req)
        if not _has_appr(req["TERM"]):
            return self.measurements.pop(0)
        if len(req["EVIDENCE"][0]["RawEv"]) == 27:
            return AUDIT
        return self.appraisals.pop(0)

    def canonical(self, manifest, request):
        if not _has_appr(request["TERM"]):
            return dict(CANONICAL)  # the real printing of the (deterministic) measurement request
        return canned_canonical(manifest, request)


def _cfg(tmp_path, **kw) -> LedgerConfig:
    base = dict(state_dir=str(tmp_path / "state"), appraiser_id="ap-prov", evidence_repo="")
    base.update(kw)
    return LedgerConfig(**base)


# ── policy (U.1) ─────────────────────────────────────────────────────────────


def test_prov_policy(tmp_path):
    assert prov_wrap(_cfg(tmp_path)) is True  # always
    manual = _cfg(tmp_path, prov="manual")
    assert prov_wrap(manual) is False and prov_wrap(manual, demand=True) is True
    state = {}
    episode = _cfg(tmp_path, prov="episode")
    assert prov_wrap(episode, state) is True and prov_wrap(episode, state) is False
    interval = _cfg(tmp_path, prov="interval:3600", state_dir=str(tmp_path / "s2"))  # `demand` above stamped the first
    assert prov_wrap(interval) is True and prov_wrap(interval) is False  # stamped by the first
    with pytest.raises(LedgerError):
        prov_wrap(_cfg(tmp_path, prov="weekly"))


# ── terms (U.2) ──────────────────────────────────────────────────────────────


def _asps(t):
    return [b["ASP_ID"] for b in iter_aspc_bodies(t) if "ASP_ID" in b]


def test_prov_terms_wrap_only_what_the_cvm_may_measure():
    proto = ProtocolDir.load(str(L1A))
    lp = ledger_protocol(proto)
    m = measurement_term(lp, prov=True)
    assert m["TERM_CONSTRUCTOR"] == "lseq" and m["TERM_BODY"][0]["TERM_CONSTRUCTOR"] == "prov"
    assert m["TERM_BODY"][1]["TERM_BODY"]["ASP_CONSTRUCTOR"] == "SIG"  # the signature stays outside the block
    assert _asps(m) == _asps(measurement_term(lp)) and term_has_prov(m) and not term_has_prov(measurement_term(lp))
    a = appraisal_term(prov=True)
    # the block wraps the appraiser nonce only, after APPR: `prov (APPR)` would judge the block live
    assert not _has_appr(a["TERM_BODY"][1]) and a["TERM_BODY"][1]["TERM_BODY"][0]["TERM_CONSTRUCTOR"] == "prov"
    assert a["TERM_BODY"][1]["TERM_BODY"][0]["TERM_BODY"]["TERM_BODY"]["ASP_BODY"]["ASP_ID"] == "generate_nonce"
    c = combined_term(lp, prov=True)
    assert json.dumps(c).count('"prov"') == 1  # one block, on the appraiser nonce
    # the pydantic Term model knows the constructor and walks through it
    TypeAdapter(Term).validate_python(m)
    assert _asps(m) == _asps(TypeAdapter(Term).validate_python(m).model_dump(mode="json", exclude_none=True))


# ── reading the slots (U.0) ──────────────────────────────────────────────────


def test_prov_values_read_off_real_packages():
    lp = ledger_protocol(ProtocolDir.load(str(L1A)))
    v = prov_values(MEASUREMENT["PAYLOAD"], lp.session)
    assert set(v.values) == {"self", "version", "asp:generate_nonce", "asp:hashfile", *(f"input:{w}" for w in PROV_INPUTS)}
    assert v.cvm_version and not v.conflicts and set(v.stack) == {"self", "version", "asp:generate_nonce", "asp:hashfile"}
    assert v.inputs["input:term"] == CANONICAL["term"][1]  # what `cvm --canonical` prints is what the slot holds
    assert v.inputs["input:evidence"] == CANONICAL["evidence"][1]
    a = prov_values(APPRAISAL["PAYLOAD"], lp.session)
    assert set(a.asps) == {"generate_nonce"} and a.values["self"] == v.values["self"]
    assert prov_values(RAW["PAYLOAD"], lp.session) is None  # a plain package carries no provenance
    assert prov_slot_name("prov:asp", {"asp": "hashfile"}) == "asp:hashfile"
    assert prov_slot_name("prov:input", {"input": "term"}) == "input:term" and is_prov_asp("prov:self")


def test_inject_prov_goldens_by_slot_name_fails_closed():
    et = MEASUREMENT["PAYLOAD"][1]

    def prov_goldens(node, found=None):
        found = {} if found is None else found
        if isinstance(node, dict):
            c, b = node.get("EvidenceT_CONSTRUCTOR"), node.get("EvidenceT_BODY")
            if c == "asp_evt" and is_prov_asp(b[1]["ASP_ID"]):
                found[prov_slot_name(b[1]["ASP_ID"], b[1]["ASP_ARGS"])] = b[1]["ASP_ARGS"].get("golden_b64")
            for child in (b if isinstance(b, list) else [b]):
                prov_goldens(child, found)
        return found

    before = json.dumps(et)
    out = inject_prov_goldens(et, {"self": "AAA=", "asp:hashfile": "BBB="})
    found = prov_goldens(out)
    assert found["self"] == "AAA=" and found["asp:hashfile"] == "BBB="
    assert found["version"] == MISSING_GOLDEN_B64 and found["input:term"] == MISSING_GOLDEN_B64
    assert set(prov_goldens(et).values()) == {None} and json.dumps(et) == before  # the input was not touched


# ── the flow (U.2, U.3, U.4) ─────────────────────────────────────────────────


def test_prov_runs_reference_blessing_audits_and_readers(tmp_path):
    proto = ProtocolDir.load(str(L1A))
    cfg = _cfg(tmp_path)
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = ProvClient()
    archive = archiver(tmp_path / "evidence")

    # 1. the first prov run: no reference yet, so the CVM measures once first (tx 1), then the run (tx 2)
    r = attest(client, proto, ledger, cfg, archive=archive)
    assert r.error == "" and r.passed and r.prov, r.error
    assert len(ledger) == 2 and r.reference.startswith("bundle/") and r.reference != f"bundle/{r.bid}"
    ref_bid = r.reference.split("/", 1)[1]
    assert ledger.get(ref_bid).role == "measurement" and not ledger.appraisals_of(ref_bid)
    assert [term_has_prov(q["TERM"]) for q in client.requests] == [True, True, True]
    m, a = ledger.get(r.bid), ledger.get(r.appraisal_bid)
    assert m.request is not None and len(m.request.blobs()) == 4 and m.request.evidence.encoding == "json"
    assert a.golden_provenance == [GoldenProvenance(source="protocol"),
                                   GoldenProvenance(source="bundle", ref=r.reference,
                                                    targets=sorted({"self", "version", "asp:generate_nonce", "asp:hashfile",
                                                                    *(f"input:{w}" for w in PROV_INPUTS)}))]
    # the appraisal request carried the reference's values as goldens on every prov event
    req2 = client.requests[2]
    assert req2["EVIDENCE"][1] != MEASUREMENT["PAYLOAD"][1] and MISSING_GOLDEN_B64 not in json.dumps(req2)
    assert [c.target_asp for c in r.components].count("prov:asp") == 5  # the CVM judged the block: 4 hashfile runs + the nonce
    assert len(r.components) == 17

    # 2. readers: the view, the comparison, the reproduction
    mv = prov_view_of(ledger, m, cfg)
    assert mv is not None and mv.values == prov_view_of_record(m).values
    v = verify_prov(ledger, cfg, m)
    assert v and v.reference == r.reference and not v.blessed and set(v.equal) == set(mv.values)
    rp = reproduce(client, ledger, cfg, m)
    assert rp and all(rp.lines_equal.values()) and rp.mine == rp.theirs
    av = verify_prov(ledger, cfg, a, client)
    assert av.prov and set(av.values) >= {"self", "version", "asp:generate_nonce"}

    # 3. bless the reference: later judgments cite the blessing
    b = bless(ledger, cfg, ref_bid, note="first install")
    assert latest_blessing(ledger, cfg.appraiser_id, proto.protocol_id)[1].bundle_bid == ref_bid
    assert reference_for(ledger, cfg, cfg.appraiser_id, proto.protocol_id)[0] == f"blessing/{ref_bid}"
    assert verify_prov(ledger, cfg, m).blessed
    with pytest.raises(LedgerError):
        bless(ledger, cfg, a.bid)  # only measurement bundles are references

    # 4. a stored measurement appraised again: its block judged against the blessing
    rep = appraise_bundle(client, proto, ledger, cfg, m.bid, archive=archive)
    assert rep.error == "" and rep, rep.error
    assert rep.golden_provenance[1].source == "blessing" and rep.golden_provenance[1].ref == f"blessing/{ref_bid}"
    # 5. the audit of the appraisal: stack from the blessing, inputs from the bundle's own request
    audit = appraise_bundle(client, proto, ledger, cfg, a.bid, archive=archive)
    assert audit.error == "" and audit and audit.binding_ok, audit.error
    assert [g.source for g in audit.golden_provenance] == ["bundle", "blessing", "request"]
    assert audit.golden_provenance[2].targets == sorted(f"input:{w}" for w in PROV_INPUTS)
    assert audit.golden_provenance[1].targets == ["asp:generate_nonce", "self", "version"]  # hashfile never ran there
    assert len(ledger.appraisals_of(m.bid)) == 2 and len(ledger.appraisals_of(a.bid)) == 1

    # 6. fail closed: a package whose writer has no earlier reference cannot be judged, unless --against
    other = FileLedger(tmp_path / "other.jsonl")
    other.commit_bundles([m])
    client2 = ProvClient(); client2.appraisals = [REAPPRAISAL]
    bad = appraise_bundle(client2, proto, other, cfg, m.bid)
    assert not bad and "no provenance reference" in bad.error and len(other) == 1
    assert "no provenance reference" in verify_prov(other, cfg, m).problems[0]


def test_measure_only_establishes_the_reference_first(tmp_path):
    proto = ProtocolDir.load(str(L1A))
    cfg = _cfg(tmp_path)
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = ProvClient()
    r = measure(client, proto, ledger, cfg)
    assert r.error == "" and r.prov and r.reference.startswith("bundle/") and len(ledger) == 2
    assert ledger.get(r.bid).request is not None
    # policy manual: a plain run, no reference needed, nothing wrapped
    plain = ProvClient(); plain.measurements = [RAW]
    r2 = measure(plain, proto, ledger, _cfg(tmp_path, prov="manual"))
    assert r2.error == "" and not r2.prov and r2.reference == "" and len(ledger) == 3
    assert not term_has_prov(plain.requests[0]["TERM"])
    assert prov_view_of(ledger, ledger.get(r2.bid), cfg) is None


def test_request_blobs_are_the_canonical_lines(tmp_path):
    """U.2: what pybb archives is the CVM's canonical printing, so a verifier's
    `--canonical` over the blobs reprints them byte for byte."""
    proto = ProtocolDir.load(str(L1A))
    lp = ledger_protocol(proto)
    req = measurement_request(lp, prov=True)
    canon = ProvClient().canonical(lp.manifest, req)
    for w in PROV_INPUTS:
        line, digest = canon[w]
        assert json.loads(line) == (req["TERM"] if w == "term" else req["EVIDENCE"] if w == "evidence"
                                    else req["ATTESTATION_SESSION"] if w == "session" else lp.manifest)
        assert len(base64.b64decode(digest)) == 32
