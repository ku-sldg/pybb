"""
CVM self-certification on the ledger (docs/ledger_plan.md, section T;
mechanism: cvm/docs/self_certification_plan.md).

The CVM certifies its own executable, its stack and the inputs it parsed
with six digests it computes itself — `stack`, `in:term`, `in:session`,
`in:manifest`, `self`, `version` — and signs them into every run it is asked
to certify (`RUN_CERTIFIED`). A `SELFCERT` request yields the same six slots
over a detailed stack measurement (one digest per manifest ASP binary) and
is recorded as a `cert` bundle. pybb computes none of this; it:

  - decides, by policy, which runs are certified (`certify_action`);
  - writes a `cert` bundle when a certified run's six slots match none this
    writer holds (`ensure_cert`, plan T.6), and on operator demand (`certify`);
  - hands the live appraisal its expectations: the stack trio from the
    blessed cert bundle, the input trio from the registered one
    (`cert_goldens_for_run`); the CVM's `goldenbytes_appr` judges;
  - records the operator's blessing of a cert bundle (`bless`);
  - reports, for any bundle, which cert bundles its six slots equal
    (`verify_cert`): six equalities, no ordering.

Cert bundles draw no nonce: a SELFCERT package is a pure function of the
installation and the inputs, so it is identified by the sha256 of its
canonical package and certifying an unchanged stack twice is one record.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel

from .ledger import (
    ACTION_RUN,
    ACTION_RUN_CERTIFIED,
    ACTION_SELFCERT,
    CERT_SLOTS,
    SIDECAR_PREFIX,
    BlessingRecord,
    BundleRecord,
    CertView,
    EvidenceLayoutError,
    GoldenProvenance,
    Ledger,
    LedgerConfig,
    LedgerError,
    cert_slot_name,
    describe_package,
    key_for,
    split_certified,
    utc_now,
)
from .ledger_runs import (
    MISSING_GOLDEN_B64,
    _run,
    blob_ref,
    build_bundle_record,
    certified_payload,
    fetch_bundle,
    key_for as _key_for,  # noqa: F401
    ledger_manifest,
    ledger_session,
    record_env,
    remote_stores,
    resolve_location,
)

STACK_SLOTS = ("stack", "self", "version")  # the installation: compare across writers
INPUT_SLOTS = ("in:term", "in:session", "in:manifest")  # the configuration: per installation (paths)


# ── policy (plan T.5) ────────────────────────────────────────────────────────


def _last_certified_path(config: LedgerConfig) -> Path:
    return Path(os.path.expanduser(config.state_dir)) / "last_certified"


def note_certified(config: LedgerConfig) -> None:
    p = _last_certified_path(config)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(utc_now() + "\n")


def _age_seconds(stamp: str) -> Optional[float]:
    try:
        t = dt.datetime.strptime(stamp.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return None
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds()


def certify_action(config: LedgerConfig, state: Optional[dict] = None, demand: bool = False) -> str:
    """`RUN_CERTIFIED` or `RUN` for the next run under `config.certify`:
    `always`; `episode` (once per `state`, the predicate's dict); `manual`
    (only on `demand`); `interval:<seconds>` (when this writer's last
    certified run is older). Certification is read off the package later,
    so this decision is recorded nowhere."""
    if demand:
        note_certified(config)
        return ACTION_RUN_CERTIFIED
    policy = config.certify
    if policy == "always":
        return ACTION_RUN_CERTIFIED
    if policy == "manual":
        return ACTION_RUN
    if policy == "episode":
        if state is None:
            return ACTION_RUN_CERTIFIED
        if state.get("certified"):
            return ACTION_RUN
        state["certified"] = True
        return ACTION_RUN_CERTIFIED
    if policy.startswith("interval:"):
        try:
            limit = float(policy.split(":", 1)[1])
        except ValueError:
            raise LedgerError(f"bad certification policy '{policy}' (interval:<seconds>)")
        p = _last_certified_path(config)
        age = _age_seconds(p.read_text()) if p.is_file() else None
        if age is None or age > limit:
            note_certified(config)
            return ACTION_RUN_CERTIFIED
        return ACTION_RUN
    raise LedgerError(f"unknown certification policy '{policy}' (always | episode | manual | interval:<seconds>)")


# ── reading cert values off stored packages ──────────────────────────────────


def cert_view_of(ledger: Ledger, bundle: Any, config: Optional[LedgerConfig] = None,
                 cache: Optional[Dict[str, Optional[CertView]]] = None) -> Optional[CertView]:
    """The certification view of a stored bundle (a record or a bid), fetched by
    stated location; None when the package was not certified or cannot be
    fetched here. The branch is typed by the CVM's built-ins, so no session
    is needed to lay it out."""
    bid = bundle.key_id if isinstance(bundle, BundleRecord) else str(bundle)
    if cache is not None and bid in cache:
        return cache[bid]
    try:
        fetched = fetch_bundle(ledger, bid, config)
        view = split_certified(fetched.payload, {})
    except (LedgerError, EvidenceLayoutError):
        view = None
    if cache is not None:
        cache[bid] = view
    return view


def cert_bundles(ledger: Ledger, writer: Optional[str] = None) -> List[Tuple[int, BundleRecord]]:
    """Every `cert` bundle (by `writer` when given) with its tx, in ledger order."""
    out: List[Tuple[int, BundleRecord]] = []
    for tx, _key, rec in ledger.history():
        if isinstance(rec, BundleRecord) and rec.role == "cert" and (writer is None or rec.appraiser_id == writer):
            out.append((tx, rec))
    return out


def find_cert(ledger: Ledger, config: LedgerConfig, writer: str, six: Dict[str, str],
              slots: Tuple[str, ...] = CERT_SLOTS) -> Optional[BundleRecord]:
    """The latest cert bundle by `writer` whose `slots` equal `six`'s."""
    cache: Dict[str, Optional[CertView]] = {}
    for _tx, rec in reversed(cert_bundles(ledger, writer)):
        v = cert_view_of(ledger, rec, config, cache)
        if v is not None and all(v.values.get(k, "") == six.get(k, "") for k in slots):
            return rec
    return None


# ── the operator's and the writer's commands ─────────────────────────────────


class CertResult(BaseModel):
    """Outcome of `certify` / `ensure_cert`."""

    bid: str = ""
    ledger_ref: str = ""
    evidence_ref: str = ""
    created: bool = False  # False: an equal cert bundle already existed
    values: Dict[str, str] = {}  # the six slots
    detail: int = 0  # per-file digests in the package
    cvm_version: str = ""
    error: str = ""

    def __bool__(self) -> bool:
        return not self.error and bool(self.ledger_ref)


def certify(client: Any, lp: Any, ledger: Ledger, config: LedgerConfig, request: dict,
            archive: Any = None, constructor: str = "") -> CertResult:
    """Ask the CVM to certify itself for `request` (a ProtocolRunRequest whose
    term is only digested, never run) and record the package as a `cert`
    bundle filed under `lp.protocol_id`. Idempotent: an unchanged
    installation and inputs give the same package, hence the same bid."""
    out = CertResult()
    req = dict(request)
    req["ACTION"] = ACTION_SELFCERT
    try:
        resp = _run(client, lp, req)
    except Exception as e:
        out.error = f"SELFCERT run failed: {e}"
        return out
    if not resp.get("SUCCESS"):
        out.error = f"SELFCERT run failed: {str(resp.get('PAYLOAD'))[:300]}"
        return out
    try:
        payload, view = certified_payload(resp, lp.session)
        desc = describe_package(payload, lp.session)
    except EvidenceLayoutError as e:
        out.error = f"SELFCERT package not describable: {e}"
        return out
    if view is None or view.protocol[0].get("RawEv"):
        out.error = "SELFCERT response is not a certification package"
        return out
    out.values, out.detail, out.cvm_version = view.six, len(view.detail), view.cvm_version
    out.bid = desc.response_sha256
    existing = ledger.get_record(f"bundle/{out.bid}")
    if isinstance(existing, BundleRecord):
        out.ledger_ref = key_for(existing)
        return out
    if archive is None:
        from .ledger_runs import archiver

        archive = archiver(Path(os.path.expanduser(config.state_dir)) / "cert_archive")
    out.evidence_ref = archive(resp, lp.protocol_id, "cert")
    try:
        rec = build_bundle_record("cert", lp, payload, desc,
                                  blob_ref(out.evidence_ref, remote_stores=remote_stores(config)), config,
                                  protocol_id=lp.protocol_id, shape="cert", request=req,
                                  constructor=constructor or None)
        ledger.commit_bundles([rec])
        out.ledger_ref, out.created = key_for(rec), True
    except (LedgerError, OSError) as e:
        out.error = f"ledger commit failed: {e}"
    return out


def ensure_cert(client: Any, lp: Any, ledger: Ledger, config: LedgerConfig, request: dict,
                view: CertView, archive: Any = None, constructor: str = "") -> CertResult:
    """Plan T.6: the cert bundle whose six slots equal a certified run's,
    written now by `SELFCERT` over the run's own request when none exists.
    Raises LedgerError when the CVM's SELFCERT disagrees with the run (the
    installation changed between the two)."""
    writer = config.appraiser_id or record_env(config)["appraiser_id"]
    hit = find_cert(ledger, config, writer, view.six)
    if hit is not None:
        return CertResult(bid=hit.key_id, ledger_ref=key_for(hit), values=view.six, created=False,
                          cvm_version=view.cvm_version)
    out = certify(client, lp, ledger, config, request, archive, constructor)
    if not out:
        raise LedgerError(out.error or "SELFCERT recorded nothing")
    if out.values != view.six:
        differ = sorted(k for k in CERT_SLOTS if out.values.get(k) != view.six.get(k))
        raise LedgerError(f"SELFCERT disagrees with the run's certification slots ({', '.join(differ)})")
    return out


def blessings(ledger: Ledger) -> List[Tuple[int, str, BlessingRecord]]:
    out = []
    for tx, key, rec in ledger.history():
        if isinstance(rec, BlessingRecord):
            out.append((tx, key, rec))
    return out


def latest_blessing(ledger: Ledger, writer: Optional[str] = None,
                    protocol_id: Optional[str] = None) -> Optional[Tuple[str, BlessingRecord]]:
    """The latest blessing (by `writer`; of a cert bundle filed under
    `protocol_id` when given). The `stack` slot is sha256 over the ASPs the
    MANIFEST names, and pybb's ledger manifest is the protocol's ASPs plus
    the ledger ASPs, so a stack digest is per protocol: a run is judged
    against a blessing of its own protocol's certification, never another's."""
    hits = []
    for tx, k, r in blessings(ledger):
        if writer is not None and r.appraiser_id != writer:
            continue
        if protocol_id is not None:
            rec = ledger.get_record(f"bundle/{r.cert_bid}")
            if not isinstance(rec, BundleRecord) or rec.protocol_id != protocol_id:
                continue
        hits.append((tx, k, r))
    return (hits[-1][1], hits[-1][2]) if hits else None


def bless(ledger: Ledger, config: LedgerConfig, cert_bid: str, note: str = "") -> BlessingRecord:
    """Operator command (plan O.5 / T.2): approve cert bundle `cert_bid`. The
    blessed values are read off its package whenever they are needed."""
    rec = ledger.get(cert_bid)
    if rec.role != "cert":
        raise LedgerError(f"{cert_bid} is a {rec.role} bundle, not a cert bundle")
    b = BlessingRecord(cert_bid=cert_bid, note=note, **record_env(config))
    ledger.commit_blessing(b)
    return b


# ── expectations for the CVM (plan T.3 / T.4 / T.7) ──────────────────────────


def inject_cert_goldens(et: Any, goldens: Dict[str, str]) -> Any:
    """Put each side-car event's expectation (`golden_b64`, by slot name) into
    a package's unsigned evidence type, so the CVM's `goldenbytes_appr`
    compares. A slot the reference does not know gets a value that cannot
    match: a new binary, an unknown input, fails closed."""
    et = copy.deepcopy(et)

    def walk(n: Any) -> None:
        if not isinstance(n, dict):
            return
        c, b = n.get("EvidenceT_CONSTRUCTOR"), n.get("EvidenceT_BODY")
        if c == "asp_evt":
            params = b[1]
            asp_id = str(params.get("ASP_ID", ""))
            if asp_id.startswith(SIDECAR_PREFIX):
                args = dict(params.get("ASP_ARGS") or {})
                args["golden_b64"] = goldens.get(cert_slot_name(asp_id, args), MISSING_GOLDEN_B64)
                params["ASP_ARGS"] = args
            walk(b[2])
        elif c == "split_evt":
            walk(b[0]); walk(b[1])
        elif c in ("left_evt", "right_evt"):
            walk(b if isinstance(b, dict) else b[0])

    walk(et)
    return et


def _blessed_view(ledger: Ledger, config: LedgerConfig, writer: Optional[str],
                  protocol_id: Optional[str]) -> Optional[Tuple[str, CertView]]:
    hit = latest_blessing(ledger, writer, protocol_id)
    if hit is None:
        return None
    key, b = hit
    v = cert_view_of(ledger, b.cert_bid, config)
    return (key, v) if v is not None else None


def stack_reference(ledger: Ledger, config: LedgerConfig, writer: str, protocol_id: str,
                    before_tx: Optional[int] = None) -> Optional[Tuple[str, CertView, str]]:
    """The SELFCERT a run's stack is judged against (plan T.3 / T.10.10):
    the writer's latest blessing of a cert bundle for this protocol, else the
    writer's latest cert bundle for this protocol — in both cases one recorded
    BEFORE `before_tx` when given. Returns (ledger key for provenance, its
    view, the cert bid), or None when no such SELFCERT exists."""
    def early(bid: str) -> bool:
        tx = ledger.tx_of(f"bundle/{bid}")
        return before_tx is None or tx is None or tx < before_tx

    for _tx, key, b in reversed(blessings(ledger)):
        if b.appraiser_id != writer or not early(b.cert_bid):
            continue
        rec = ledger.get_record(f"bundle/{b.cert_bid}")
        if isinstance(rec, BundleRecord) and rec.protocol_id == protocol_id:
            v = cert_view_of(ledger, rec, config)
            if v is not None:
                return key, v, b.cert_bid
    for tx, rec in reversed(cert_bundles(ledger, writer)):
        if rec.protocol_id == protocol_id and (before_tx is None or tx < before_tx):
            v = cert_view_of(ledger, rec, config)
            if v is not None:
                return f"bundle/{rec.key_id}", v, rec.key_id
    return None


def ensure_stack_reference(client: Any, lp: Any, ledger: Ledger, config: LedgerConfig, request: dict,
                           archive: Any, constructor: str) -> Tuple[str, CertView, str]:
    """BEFORE a certified run: the reference its stack will be judged against.
    When this writer has no cert bundle for the protocol yet, the CVM
    certifies itself now (`SELFCERT` over the run's own request), so that the
    reference always predates the run it judges. Raises LedgerError when it
    cannot be established."""
    writer = config.appraiser_id or record_env(config)["appraiser_id"]
    ref = stack_reference(ledger, config, writer, lp.protocol_id)
    if ref is not None:
        return ref
    c = certify(client, lp, ledger, config, request, archive, constructor)
    if not c:
        raise LedgerError(c.error or "SELFCERT recorded nothing")
    v = cert_view_of(ledger, c.bid, config)
    if v is None:
        raise LedgerError(f"cert bundle {c.bid} just written cannot be read back")
    return f"bundle/{c.bid}", v, c.bid


def _stack_prov(key: str) -> GoldenProvenance:
    return GoldenProvenance(source="blessing" if key.startswith("blessing/") else "cert", ref=key,
                            targets=list(STACK_SLOTS))


def cert_goldens_for_run(client: Any, lp: Any, ledger: Ledger, config: LedgerConfig, request: dict,
                         view: CertView, archive: Any, constructor: str,
                         reference: Tuple[str, CertView, str]
                         ) -> Tuple[Dict[str, str], List[GoldenProvenance], str]:
    """Expectations for a live appraisal of a certified measurement (plan T.3):
    the stack trio from `reference` (the SELFCERT established before the run
    by `ensure_stack_reference`: a blessing, else the writer's earlier cert
    bundle); the input trio from the cert bundle registering this request,
    written now if new (T.6). Returns (goldens, provenance, the registering
    cert bid). The run's own values are never the expectation."""
    key, rv, _bid = reference
    goldens = {k: rv.values.get(k, "") for k in STACK_SLOTS}
    prov = [_stack_prov(key)]
    reg = ensure_cert(client, lp, ledger, config, request, view, archive, constructor)
    goldens.update({k: reg.values.get(k, "") for k in INPUT_SLOTS})
    prov.append(GoldenProvenance(source="cert", ref=f"bundle/{reg.bid}", targets=list(INPUT_SLOTS)))
    return goldens, prov, reg.bid


def cert_goldens_for_stored(ledger: Ledger, config: LedgerConfig, target: BundleRecord, view: CertView,
                            against: Optional[str] = None) -> Tuple[Dict[str, str], List[GoldenProvenance]]:
    """Expectations for the six slots of a STORED certified package (plan T.7):
    all six from `against` (a `blessing/<bid>` key or a cert bid) when given;
    else the stack trio from the target writer's SELFCERT recorded BEFORE the
    target (blessed preferred) and the input trio from the cert bundle
    registering the target's inputs. Raises LedgerError when either is
    missing: a package's own values are never its expectation."""
    if against:
        key, rv = cert_reference(ledger, config, target, against)
        return {k: rv.values.get(k, "") for k in CERT_SLOTS}, [
            GoldenProvenance(source="blessing" if key.startswith("blessing/") else "cert", ref=key,
                             targets=list(CERT_SLOTS))]
    writer = target.appraiser_id
    ref = stack_reference(ledger, config, writer, target.protocol_id, before_tx=ledger.tx_of(key_for(target)))
    if ref is None:
        raise LedgerError(f"no SELFCERT by {writer} for {target.protocol_id} recorded before bundle "
                          f"{target.key_id[:16]}…: its stack cannot be judged (name --against to choose one)")
    key, rv, _bid = ref
    goldens = {k: rv.values.get(k, "") for k in STACK_SLOTS}
    prov = [_stack_prov(key)]
    reg = find_cert(ledger, config, writer, view.six, INPUT_SLOTS)
    if reg is None:
        raise LedgerError(f"no cert bundle by {writer} registers the inputs of bundle {target.key_id[:16]}…")
    rv2 = cert_view_of(ledger, reg, config)
    goldens.update({k: (rv2.values.get(k, "") if rv2 else "") for k in INPUT_SLOTS})
    prov.append(GoldenProvenance(source="cert", ref=f"bundle/{reg.key_id}", targets=list(INPUT_SLOTS)))
    return goldens, prov


def cert_reference(ledger: Ledger, config: LedgerConfig, target: BundleRecord, against: Optional[str]
                   ) -> Tuple[str, CertView]:
    """The reference for an audit of `target`'s certification: `against` as
    a `blessing/<bid>` key or a cert bid, else the target writer's latest
    blessing. Returns (the ledger key the values came from, its view)."""
    if against:
        if against.startswith("blessing/"):
            b = ledger.get_record(against)
            if not isinstance(b, BlessingRecord):
                raise LedgerError(f"no blessing at {against}")
            key, cert_bid = against, b.cert_bid
        else:
            rec = ledger.get_record(f"bundle/{against}")
            if not isinstance(rec, BundleRecord) or rec.role != "cert":
                raise LedgerError(f"{against} is not a cert bundle in the ledger")
            key, cert_bid = f"bundle/{against}", against
    else:
        hit = latest_blessing(ledger, target.appraiser_id, target.protocol_id)
        if hit is None:
            raise LedgerError(f"no blessing of a {target.protocol_id} cert bundle by this writer to judge against "
                              "(bless one first, or name --against)")
        key, cert_bid = hit[0], hit[1].cert_bid
    v = cert_view_of(ledger, cert_bid, config)
    if v is None:
        raise LedgerError(f"reference cert bundle {cert_bid} cannot be fetched here")
    return key, v


def cert_session_protocol(protocol_id: str, payload: list) -> Any:
    """A ProtocolDir under which a `cert` package lays out and is appraised:
    the ledger ASPs plus `sig`/`sig_appr`; side-car typing is built in."""
    from .client import ProtocolDir

    et = payload[1] if isinstance(payload, list) and len(payload) > 1 else {}
    plc = "P0"
    if isinstance(et, dict) and et.get("EvidenceT_CONSTRUCTOR") == "asp_evt":
        plc = str(et["EvidenceT_BODY"][0])
    session = ledger_session({
        "Session_Plc": plc, "Plc_Mapping": {}, "PubKey_Mapping": {},
        "Session_Context": {
            "ASP_Types": {"sig": {"FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "ALL"}, "ATTRS": []},
                          "sig_appr": {"FWD": {"FWD": "REPLACE", "_BODY": 1}, "ATTRS": []}},
            "ASP_Comps": {"sig": "sig_appr"}}})
    manifest = ledger_manifest({"ASPS": ["sig", "sig_appr"], "ASP_FS_MAP": {}, "POLICY": []})
    return ProtocolDir(protocol_id=protocol_id, path="", term={}, session=session, manifest=manifest)


# ── reproduce a certification from the archived request (plan T.2 / R.2) ────


class Reproduction(BaseModel):
    """A verifier's own SELFCERT over a bundle's archived request blobs,
    compared slot by slot with what the bundle carries. Equal input digests
    mean the verifier's CVM parsed the same term, session and manifest; equal
    stack/self/version mean it runs the same installation."""

    bid: str
    certified: bool = False
    equal: Dict[str, bool] = {}
    mine: Dict[str, str] = {}
    theirs: Dict[str, str] = {}
    error: str = ""

    def __bool__(self) -> bool:
        return self.certified and not self.error and all(self.equal.get(k) for k in INPUT_SLOTS)


def reproduce_cert(client: Any, ledger: Ledger, config: LedgerConfig, bundle: BundleRecord) -> Reproduction:
    """Fetch the bundle's `request` blobs (term, session, manifest as sent),
    ask the verifier's own CVM to `SELFCERT` over them, and compare the six
    slots with the bundle's. No digest is recomputed by pybb; the CVM's
    printer is reproduced by running the CVM."""
    import json

    from .client import ProtocolDir

    out = Reproduction(bid=bundle.key_id)
    view = cert_view_of(ledger, bundle, config)
    if view is None:
        out.error = "bundle is not certified"
        return out
    out.certified, out.theirs = True, view.six
    if bundle.request is None:
        out.error = "bundle states no request blobs"
        return out
    try:
        parts = {}
        for name, ref in (("term", bundle.request.term), ("session", bundle.request.session),
                          ("manifest", bundle.request.manifest)):
            data = next((b for b in (resolve_location(l, config) for l in ref.locations) if b is not None), None)
            if data is None:
                out.error = f"request {name} blob {ref.blob_sha256[:12]}… resolves nowhere"
                return out
            if hashlib.sha256(data).hexdigest() != ref.blob_sha256:
                out.error = f"request {name} blob does not hash to its stated sha256"
                return out
            parts[name] = json.loads(data)
    except (OSError, ValueError) as e:
        out.error = f"request blobs unreadable: {e}"
        return out
    plc = parts["session"].get("Session_Plc", "P0")
    req = {"TYPE": "REQUEST", "ACTION": ACTION_SELFCERT, "REQ_PLC": plc, "TO_PLC": plc, "TERM": parts["term"],
           "EVIDENCE": [{"RawEv": []}, {"EvidenceT_CONSTRUCTOR": "mt_evt"}], "ATTESTATION_SESSION": parts["session"]}
    proto = ProtocolDir(protocol_id=bundle.protocol_id, path="", term=parts["term"], session=parts["session"],
                        manifest=parts["manifest"], prebuilt_request=req)
    try:
        resp = client.run_protocol(proto)
        payload, mv = certified_payload(resp, parts["session"]) if resp.get("SUCCESS") else (None, None)
    except Exception as e:
        out.error = f"SELFCERT run failed: {e}"
        return out
    if mv is None:
        out.error = f"SELFCERT run failed: {str(resp.get('PAYLOAD'))[:200]}"
        return out
    out.mine = mv.six
    out.equal = {k: out.mine.get(k) == out.theirs.get(k) for k in CERT_SLOTS}
    return out


# ── what a reader checks (plan T.7) ──────────────────────────────────────────


class CertVerification(BaseModel):
    """A reader's report on one bundle's certification: six equalities against
    the cert bundles on the ledger. A report, not a verdict: the CVM's
    judgment is the appraisal that injected those values as goldens."""

    bid: str
    certified: bool = False
    values: Dict[str, str] = {}
    cvm_version: str = ""
    stack_certs: List[str] = []  # cert bundles (same writer) whose stack/self/version equal the run's
    input_certs: List[str] = []  # cert bundles (same writer) whose in:* equal the run's
    blessed: bool = False  # a stack match is blessed
    blessing_key: str = ""
    stack_blessed_latest: Optional[bool] = None  # the writer's latest blessing has this stack
    inferred_cert: str = ""  # uncertified runs only: the writer's latest cert bundle at a lower tx
    problems: List[str] = []

    def __bool__(self) -> bool:
        return self.certified and bool(self.stack_certs) and bool(self.input_certs) and not self.problems


def verify_cert(ledger: Ledger, config: LedgerConfig, bundle: BundleRecord) -> CertVerification:
    v = CertVerification(bid=bundle.key_id)
    view = cert_view_of(ledger, bundle, config)
    if view is None:
        certs = [(tx, c) for tx, c in cert_bundles(ledger, bundle.appraiser_id)
                 if (ledger.tx_of(key_for(bundle)) is None or tx < (ledger.tx_of(key_for(bundle)) or 0))]
        if certs:
            v.inferred_cert = certs[-1][1].key_id
        v.problems.append("bundle is not certified (its context is inferred from writer and order only)")
        return v
    v.certified, v.values, v.cvm_version = True, view.six, view.cvm_version
    cache: Dict[str, Optional[CertView]] = {}
    for _tx, c in cert_bundles(ledger, bundle.appraiser_id):
        if c.key_id == bundle.key_id:
            continue
        cv = cert_view_of(ledger, c, config, cache)
        if cv is None:
            continue
        if all(cv.values.get(k) == view.values.get(k) for k in STACK_SLOTS):
            v.stack_certs.append(c.key_id)
            if ledger.blessing_of(c.key_id) is not None:
                v.blessed, v.blessing_key = True, f"blessing/{c.key_id}"
        if all(cv.values.get(k) == view.values.get(k) for k in INPUT_SLOTS):
            v.input_certs.append(c.key_id)
    if not v.stack_certs:
        v.problems.append("no cert bundle by this writer describes the stack this run certified")
    if not v.input_certs:
        v.problems.append("no cert bundle by this writer registers this run's inputs")
    blessed = _blessed_view(ledger, config, bundle.appraiser_id, bundle.protocol_id)
    if blessed is not None:
        v.stack_blessed_latest = all(blessed[1].values.get(k) == view.values.get(k) for k in STACK_SLOTS)
        if not v.stack_blessed_latest:
            v.problems.append("the writer's latest blessing for this protocol is of a different stack")
    return v
