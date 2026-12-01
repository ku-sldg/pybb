"""Certified runs and cert bundles (plan section T) over a fake CVM
(tests/cert_fakes.py wraps the canned l1a packages in the CVM's
RUN_CERTIFIED / SELFCERT envelopes). The real-CVM path lives in
test_integration_ledger.py."""

import base64
import json
from pathlib import Path

import pytest

from pybb.attestation import FileLedger, make_attestation_predicate
from pybb.attestation.ledger import (
    ACTION_RUN,
    ACTION_RUN_CERTIFIED,
    ACTION_SELFCERT,
    CERT_SLOTS,
    BundleRecord,
    GoldenProvenance,
    LedgerConfig,
    LedgerError,
    cert_view_of_record,
    parse_record,
    split_certified,
)
from pybb.attestation.ledger_cert import (
    bless,
    reproduce_cert,
    cert_bundles,
    cert_goldens_for_stored,
    cert_view_of,
    certify,
    certify_action,
    ensure_cert,
    find_cert,
    inject_cert_goldens,
    verify_cert,
)
from pybb.attestation.ledger_immudb import mirror_row
from pybb.attestation.ledger_runs import MISSING_GOLDEN_B64, archiver, attest, ledger_protocol, measure, measurement_request

from cert_fakes import CertClient, FAKE_VERSION
from test_ledger_runs import RAW, CannedClient, proto  # noqa: F401  (fixture)


def _archiver(tmp_path):
    """Unique file names per package (the runs module's archiver): a second
    run must never overwrite an earlier bundle's bytes."""
    return archiver(tmp_path / "evidence")


@pytest.fixture
def asps(tmp_path):
    d = tmp_path / "asps"
    d.mkdir()
    paths = []
    for name in ("hashfile", "sig", "goldenbytes_appr"):
        p = d / name
        p.write_bytes(b"binary " + name.encode())
        paths.append(str(p))
    return paths


@pytest.fixture
def config(tmp_path) -> LedgerConfig:
    return LedgerConfig(state_dir=str(tmp_path / "state"), appraiser_id="ap-cert", evidence_repo="",
                        verify_key_path=str(tmp_path / "no-such-key.pem"))


def _cert_client(asps, **kw):
    return CertClient(CannedClient(**kw), asps)


# ── the envelope and its views ────────────────────────────────────────────────


def test_split_certified_recovers_the_cvm_views_and_six_slots(proto, asps):
    client = _cert_client(asps)
    lp = ledger_protocol(proto)
    resp = client.run_protocol(lp.model_copy(update={"prebuilt_request": measurement_request(lp, ACTION_RUN_CERTIFIED)}))
    view = split_certified(resp["PAYLOAD"], lp.session)
    assert view is not None
    assert view.cert == resp["CERT"] and view.protocol == resp["PROTOCOL"] == RAW["PAYLOAD"]
    assert list(view.six) == list(CERT_SLOTS) and view.cvm_version == FAKE_VERSION and view.detail == {}
    assert split_certified(RAW["PAYLOAD"], lp.session) is None  # a plain package is not certified
    # no session needed: the branch is typed by the CVM's built-ins
    assert split_certified(resp["PAYLOAD"], {}).six == view.six
    self_resp = client.run_protocol(lp.model_copy(update={"prebuilt_request": {**measurement_request(lp), "ACTION": ACTION_SELFCERT}}))
    sv = split_certified(self_resp["PAYLOAD"], {})
    assert sv.six == view.six and set(sv.detail) == {f"file:{p}" for p in asps} and sv.protocol[0]["RawEv"] == []


# ── a certified live run ──────────────────────────────────────────────────────


def test_certified_attest_writes_the_cert_bundle_once_and_judges_the_six_slots(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = attest(client, proto, ledger, config, archive=_archiver(tmp_path))
    assert r.error == "", r.error
    assert r.certified and r.cert_bid
    # requests went out certified; the appraisal's evidence carried goldens for every cvm:* event
    actions = [q["ACTION"] for q in client.requests]
    # the SELFCERT the stack is judged against predates the run (T.10.10); the appraisal registers its own config
    assert actions == [ACTION_SELFCERT, ACTION_RUN_CERTIFIED, ACTION_RUN_CERTIFIED, ACTION_SELFCERT]
    appraisal_req = client.requests[2]
    assert ledger.tx_of(f"bundle/{r.cert_bid}") < ledger.tx_of(f"bundle/{r.bid}")  # the reference is earlier
    et = json.dumps(appraisal_req["EVIDENCE"][1])
    baseline = json.dumps(RAW["PAYLOAD"][1]).count("golden_b64")  # the protocol's own provisioned goldens
    assert et.count("golden_b64") == baseline + 6 and MISSING_GOLDEN_B64 not in et
    assert len(appraisal_req["EVIDENCE"][0]["RawEv"]) == 1 + 6 + len(RAW["PAYLOAD"][0]["RawEv"])  # the whole signed PAYLOAD is the input
    m, a = ledger.get(r.bid), ledger.get(r.appraisal_bid)
    # records: request blobs, no pins, no claim, no stack/config
    for rec in (m, a):
        d = rec.to_dict()
        assert set(d) & {"term_sha256", "session_sha256", "manifest_sha256", "claim", "stack", "config"} == set()
        assert rec.request is not None and Path(rec.request.term.locations[0].path).is_file()
        assert rec.request.term.encoding == "json"
    assert m.request.session == a.request.session and m.request.term != a.request.term
    # the cert bundle: no nonce, keyed by content, filed under the protocol, request archived
    by = {c.constructor: c for _tx, c in cert_bundles(ledger, "ap-cert")}
    assert set(by) == {"measure", "appraise"}
    c = by["measure"]
    assert c.role == "cert" and c.bid == c.response_sha256 and c.nonce is None
    assert c.protocol_id == proto.protocol_id and c.key_id == r.cert_bid and c.request is not None
    assert a.golden_provenance == [GoldenProvenance(source="protocol"),
                                   GoldenProvenance(source="cert", ref=f"bundle/{c.bid}", targets=["stack", "self", "version"]),
                                   GoldenProvenance(source="cert", ref=f"bundle/{c.bid}", targets=["in:term", "in:session", "in:manifest"])]
    # a second run on the same installation writes no second cert bundle
    r2 = attest(_cert_client(asps, raw=_fresh(1), appr=_fresh_appr(1)), proto, ledger, config, archive=_archiver(tmp_path))
    assert r2.error == "" and r2.cert_bid == r.cert_bid and len(cert_bundles(ledger)) == 2
    # the reader: six equalities; both cert bundles share the stack, only the measure one registers m's inputs
    v = verify_cert(ledger, config, m)
    assert v.certified and set(v.stack_certs) == {c.key_id, by["appraise"].key_id} and v.input_certs == [c.key_id]
    assert not v.blessed
    assert v and v.cvm_version == FAKE_VERSION
    # the mirror reads the same off the local package
    row = mirror_row(f"bundle/{m.bid}", m)
    assert row["certified"] == "true" and row["stack_fp"] == v.values["stack"] and row["cvm_version"] == FAKE_VERSION
    assert cert_view_of_record(c).detail and mirror_row(f"bundle/{c.bid}", c)["certified"] == "true"


def _fresh(tag: int) -> dict:
    """RAW with a different nonce slot (a distinct run)."""
    pkg = json.loads(json.dumps(RAW))
    pkg["PAYLOAD"][0]["RawEv"][1] = base64.b64encode(bytes([tag, 0xAA]) * 16).decode()  # unlike _distinct_appraisal's
    return pkg


def _fresh_appr(tag: int) -> dict:
    from test_ledger_runs import _distinct_appraisal

    return _distinct_appraisal(tag)


def test_blessing_moves_the_stack_goldens_and_a_rebuilt_asp_is_judged_against_it(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = attest(client, proto, ledger, config, archive=_archiver(tmp_path))
    assert r.error == ""
    b = bless(ledger, config, r.cert_bid, note="first install")
    assert b.cert_bid == r.cert_bid and ledger.blessing_of(r.cert_bid) == b
    with pytest.raises(LedgerError):
        bless(ledger, config, r.bid)  # a measurement is not a cert bundle
    # "rebuild" one ASP: the next run's stack slot differs, a new cert bundle is written,
    # and the appraisal's stack goldens still come from the blessing (so the CVM would fail them)
    Path(asps[1]).write_bytes(b"binary sig rebuilt")
    client2 = _cert_client(asps, raw=_fresh(2), appr=_fresh_appr(2))
    r2 = attest(client2, proto, ledger, config, archive=_archiver(tmp_path))
    assert r2.error == "" and r2.cert_bid != r.cert_bid and len(cert_bundles(ledger)) == 4  # measure + appraise, twice
    a2 = ledger.get(r2.appraisal_bid)
    assert a2.golden_provenance == [
        GoldenProvenance(source="protocol"),
        GoldenProvenance(source="blessing", ref=f"blessing/{r.cert_bid}", targets=["stack", "self", "version"]),
        GoldenProvenance(source="cert", ref=f"bundle/{r2.cert_bid}", targets=["in:term", "in:session", "in:manifest"])]
    old_stack = cert_view_of(ledger, r.cert_bid, config).values["stack"]
    injected = json.dumps(client2.requests[2]["EVIDENCE"][1])
    assert old_stack in injected  # the blessed stack is the expectation, not the run's own
    v2 = verify_cert(ledger, config, ledger.get(r2.bid))
    assert v2.certified and r2.cert_bid in v2.stack_certs and r.cert_bid not in v2.stack_certs
    assert v2.stack_blessed_latest is False and not v2
    assert "latest blessing for this protocol is of a different stack" in v2.problems[0]
    # bless the rebuilt stack: the next run is judged against it
    bless(ledger, config, r2.cert_bid)
    r3 = attest(_cert_client(asps, raw=_fresh(3), appr=_fresh_appr(3)), proto, ledger, config, archive=_archiver(tmp_path))
    assert ledger.get(r3.appraisal_bid).golden_provenance[1].ref == f"blessing/{r2.cert_bid}"
    assert verify_cert(ledger, config, ledger.get(r3.bid)).stack_blessed_latest is True


def test_stored_cert_goldens_prefer_blessing_then_earlier_selfcert_never_self(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = attest(client, proto, ledger, config, archive=_archiver(tmp_path))
    m = ledger.get(r.bid)
    view = cert_view_of(ledger, m, config)
    g, prov = cert_goldens_for_stored(ledger, config, m, view)
    assert g == view.six and [p.source for p in prov] == ["cert", "cert"]  # earlier SELFCERT (stack), registration (inputs)
    bless(ledger, config, r.cert_bid)
    g, prov = cert_goldens_for_stored(ledger, config, m, view)
    assert [p.source for p in prov] == ["blessing", "cert"] and g == view.six
    g, prov = cert_goldens_for_stored(ledger, config, m, view, against=r.cert_bid)
    assert prov == [GoldenProvenance(source="cert", ref=f"bundle/{r.cert_bid}", targets=list(CERT_SLOTS))]
    # a writer with no SELFCERT before the run: fail closed, never the package's own values
    foreign = m.model_copy(update={"appraiser_id": "ap-other"})
    with pytest.raises(LedgerError, match="no SELFCERT by ap-other"):
        cert_goldens_for_stored(ledger, config, foreign, view)


def test_inject_cert_goldens_by_slot_name_and_fail_closed_on_unknown(proto, asps):
    client = _cert_client(asps)
    lp = ledger_protocol(proto)
    resp = client.run_protocol(lp.model_copy(update={"prebuilt_request": {**measurement_request(lp), "ACTION": ACTION_SELFCERT}}))
    view = split_certified(resp["PAYLOAD"], {})
    partial = {k: view.values[k] for k in ("stack", "in:term")}
    et = inject_cert_goldens(resp["PAYLOAD"][1], partial)
    goldens = []

    def walk(n):
        if n.get("EvidenceT_CONSTRUCTOR") == "asp_evt":
            goldens.append((n["EvidenceT_BODY"][1]["ASP_ID"], n["EvidenceT_BODY"][1]["ASP_ARGS"].get("golden_b64")))
            walk(n["EvidenceT_BODY"][2])

    walk(et)
    by_id = dict(goldens)
    assert by_id["sig"] is None  # not a side-car event: untouched
    assert by_id["cvm:stack"] == view.values["stack"]
    assert by_id["cvm:self"] == MISSING_GOLDEN_B64 and by_id["cvm:hashfile"] == MISSING_GOLDEN_B64
    assert len([g for g in goldens if g[0] == "cvm:input"]) == 3


# ── policy ────────────────────────────────────────────────────────────────────


def test_certify_policy(config, tmp_path):
    assert certify_action(config) == ACTION_RUN_CERTIFIED  # always
    assert certify_action(config.model_copy(update={"certify": "manual"})) == ACTION_RUN
    assert certify_action(config.model_copy(update={"certify": "manual"}), demand=True) == ACTION_RUN_CERTIFIED
    ep = config.model_copy(update={"certify": "episode"})
    state = {}
    assert [certify_action(ep, state), certify_action(ep, state), certify_action(ep, {})] == [
        ACTION_RUN_CERTIFIED, ACTION_RUN, ACTION_RUN_CERTIFIED]
    iv = config.model_copy(update={"certify": "interval:3600", "state_dir": str(tmp_path / "iv")})  # no stamp yet
    assert certify_action(iv) == ACTION_RUN_CERTIFIED and certify_action(iv) == ACTION_RUN  # stamped on the first
    with pytest.raises(LedgerError):
        certify_action(config.model_copy(update={"certify": "weekly"}))


def test_uncertified_runs_still_archive_their_request_and_read_as_inferred(proto, config, tmp_path, asps):
    cfg = config.model_copy(update={"certify": "manual"})
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = attest(client, proto, ledger, cfg, archive=_archiver(tmp_path))
    assert r.error == "" and not r.certified and r.cert_bid == ""
    assert [q["ACTION"] for q in client.requests] == [ACTION_RUN, ACTION_RUN]
    m = ledger.get(r.bid)
    assert m.request is not None and cert_view_of(ledger, m, cfg) is None
    v = verify_cert(ledger, cfg, m)
    assert not v.certified and not v and v.inferred_cert == "" and "not certified" in v.problems[0]
    assert mirror_row(f"bundle/{m.bid}", m)["certified"] == "false"
    # on demand, the next run is certified under the same policy
    r2 = attest(_cert_client(asps, raw=_fresh(4), appr=_fresh_appr(4)), proto, ledger, cfg,
                archive=_archiver(tmp_path), demand=True)
    assert r2.error == "" and r2.certified and r2.cert_bid
    assert verify_cert(ledger, cfg, m).inferred_cert == ""  # the cert came after m: nothing inferred for it
    predicate = make_attestation_predicate(_cert_client(asps, raw=_fresh(5), appr=_fresh_appr(5)), {proto.protocol_id: proto},
                                           archive_dir=tmp_path / "ev", ledger=ledger, ledger_config=cfg)
    assert predicate({"protocol": proto.protocol_id, "certify": True}).passed


def test_measure_only_writes_the_cert_bundle_too(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = measure(client, proto, ledger, config, archive=_archiver(tmp_path))
    assert r.error == "" and r.certified and r.cert_bid
    assert [q["ACTION"] for q in client.requests] == [ACTION_SELFCERT, ACTION_RUN_CERTIFIED]
    assert len(cert_bundles(ledger)) == 1 and ledger.get(r.bid).request is not None


def test_ensure_cert_fails_closed_when_selfcert_disagrees_with_the_run(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    lp = ledger_protocol(proto)
    req = measurement_request(lp, ACTION_RUN_CERTIFIED)
    resp = client.run_protocol(lp.model_copy(update={"prebuilt_request": req}))
    view = split_certified(resp["PAYLOAD"], lp.session)
    Path(asps[0]).write_bytes(b"changed between the run and the certification")
    with pytest.raises(LedgerError, match="disagrees"):
        ensure_cert(client, lp, ledger, config, req, view, _archiver(tmp_path), "measure")


def test_certify_is_idempotent_and_records_parse(proto, config, tmp_path, asps):
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    lp = ledger_protocol(proto)
    c1 = certify(client, lp, ledger, config, measurement_request(lp), _archiver(tmp_path), "measure")
    c2 = certify(client, lp, ledger, config, measurement_request(lp), _archiver(tmp_path), "measure")
    assert c1 and c1.created and c2 and not c2.created and c1.bid == c2.bid and c1.detail == 3
    rec = parse_record(ledger.get(c1.bid).to_dict())
    assert isinstance(rec, BundleRecord) and rec.role == "cert" and rec.shape == "cert"
    assert find_cert(ledger, config, "ap-cert", c1.values) is not None
    assert find_cert(ledger, config, "ap-other", c1.values) is None


def test_blessings_are_per_protocol_because_the_stack_is_the_manifests_asps(proto, config, tmp_path, asps):
    """`stack` digests the ASPs the manifest names, and each protocol's ledger
    manifest differs, so a run is judged against its own protocol's blessing
    (plan T.10.7) — never against another protocol's."""
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    other = proto.model_copy(update={"protocol_id": "other_protocol"})
    # protocol `other` is certified and blessed on a different (fake) stack
    co = attest(CertClient(CannedClient(), asps[:2]), other, ledger, config, archive=_archiver(tmp_path))
    assert co.error == "" and co.cert_bid
    bless(ledger, config, co.cert_bid, note="other's stack")
    # a run of `proto`: no blessing of ITS protocol yet, so its stack trio comes from its own registration
    r = attest(_cert_client(asps, raw=_fresh(6), appr=_fresh_appr(6)), proto, ledger, config, archive=_archiver(tmp_path))
    assert r.error == "" and r.cert_bid != co.cert_bid
    a = ledger.get(r.appraisal_bid)
    assert [g.source for g in a.golden_provenance] == ["protocol", "cert", "cert"]
    assert all(g.ref != f"bundle/{co.cert_bid}" for g in a.golden_provenance)  # never the other protocol's
    v = verify_cert(ledger, config, ledger.get(r.bid))
    # (the fake's two "protocols" share one request, so `other`'s cert also matches the inputs; equality is honest)
    assert v.stack_blessed_latest is None and r.cert_bid in v.input_certs and not v.blessed
    with pytest.raises(LedgerError, match="no blessing of a temp_control_aadl_slang_l1a cert bundle"):
        from pybb.attestation.ledger_cert import cert_reference
        cert_reference(ledger, config, ledger.get(r.cert_bid), None)


def test_request_blobs_are_the_bytes_as_sent_and_reproduce_the_certification(proto, config, tmp_path, asps):
    """Plan T.2: the archived request is `json.dumps` of what the client wrote,
    not canonical JSON (the CVM's decoder is key-order sensitive), and a
    verifier's own SELFCERT over those blobs reproduces the six slots."""
    ledger = FileLedger(tmp_path / "ledger.jsonl")
    client = _cert_client(asps)
    r = attest(client, proto, ledger, config, archive=_archiver(tmp_path))
    assert r.error == ""
    m = ledger.get(r.bid)
    sent = client.requests[0]
    assert Path(m.request.term.locations[0].path).read_bytes() == json.dumps(sent["TERM"]).encode()
    assert Path(m.request.session.locations[0].path).read_bytes() == json.dumps(sent["ATTESTATION_SESSION"]).encode()
    rep = reproduce_cert(_cert_client(asps), ledger, config, m)
    assert rep and rep.certified and all(rep.equal.values()), rep
    # a different installation: inputs still reproduce, the stack does not
    Path(asps[0]).write_bytes(b"rebuilt elsewhere")
    rep2 = reproduce_cert(_cert_client(asps), ledger, config, m)
    assert rep2 and rep2.equal["in:term"] and not rep2.equal["stack"]
    assert not reproduce_cert(_cert_client(asps), ledger, config, m.model_copy(update={"request": None}))
