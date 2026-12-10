"""
Provenance on the ledger (docs/ledger_plan.md, section U; mechanism:
cvm/docs/prov_design.md).

A run whose term is wrapped in Copland `prov` carries, under its own
signature, the CVM's digests of its executable (`self`), its release
(`version`), the four inputs it parsed (`input:manifest`, `input:session`,
`input:term`, `input:evidence`) and of every ASP binary right before it ran
it (`asp:<id>`). pybb computes none of this; it:

  - decides, by policy, which runs are wrapped (`prov_wrap`);
  - establishes, BEFORE a run, the reference its slots will be judged
    against (`ensure_reference`): this writer's blessing of a measurement
    bundle of the protocol, else its latest earlier one, else one
    measurement made now so that the reference always predates the run;
  - hands appraisals their expectations by slot name (`inject_prov_goldens`,
    `prov_goldens_for_stored`); the CVM's `goldenbytes_appr` judges. A
    package's own values are never its expectation (plan T.10.10 stands);
  - records the operator's blessing of a measurement bundle (`bless`);
  - reports, for any bundle, how its slots compare with the reference
    (`verify_prov`), and lets a verifier run a bundle's archived inputs on
    its own CVM and compare the digests (`reproduce`).
"""

from __future__ import annotations

import copy
import datetime as dt
import os
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel

from .client import ProtocolDir
from .ledger import (
    INPUT_KEYS,
    PROV_INPUTS,
    STACK_KEYS,
    BlessingRecord,
    BundleRecord,
    EvidenceLayoutError,
    GoldenProvenance,
    Ledger,
    LedgerConfig,
    LedgerError,
    ProvView,
    is_prov_asp,
    key_for,
    prov_slot_name,
    prov_values,
    sha256_hex,
    slot_layout,
    utc_now,
)
from .ledger_runs import (
    MISSING_GOLDEN_B64,
    _assurance_exception,
    _measure_step,
    blob_ref,
    build_bundle_record,
    fetch_bundle,
    measurement_request,
    record_env,
    remote_stores,
    resolve_location,
)

# ── policy (plan U.1) ────────────────────────────────────────────────────────


def _last_prov_path(config: LedgerConfig) -> Path:
    return Path(os.path.expanduser(config.state_dir)) / "last_prov"


def note_prov(config: LedgerConfig) -> None:
    p = _last_prov_path(config)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(utc_now() + "\n")


def _age_seconds(stamp: str) -> Optional[float]:
    try:
        t = dt.datetime.strptime(stamp.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return None
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds()


def prov_wrap(config: LedgerConfig, state: Optional[dict] = None, demand: bool = False) -> bool:
    """Whether the next run's term is wrapped in `prov`, under `config.prov`:
    `always`; `episode` (once per `state`, the predicate's dict); `manual`
    (only on `demand`); `interval:<seconds>` (when this writer's last wrapped
    run is older). Read off the package later, so recorded nowhere."""
    if demand:
        note_prov(config)
        return True
    policy = config.prov
    if policy == "always":
        return True
    if policy == "manual":
        return False
    if policy == "episode":
        if state is None:
            return True
        if state.get("prov"):
            return False
        state["prov"] = True
        return True
    if policy.startswith("interval:"):
        try:
            limit = float(policy.split(":", 1)[1])
        except ValueError:
            raise LedgerError(f"bad provenance policy '{policy}' (interval:<seconds>)")
        p = _last_prov_path(config)
        age = _age_seconds(p.read_text()) if p.is_file() else None
        if age is None or age > limit:
            note_prov(config)
            return True
        return False
    raise LedgerError(f"unknown provenance policy '{policy}' (always | episode | manual | interval:<seconds>)")


# ── reading prov values off stored packages ──────────────────────────────────


def request_blob(bundle: BundleRecord, which: str, config: Optional[LedgerConfig] = None) -> Optional[bytes]:
    """The bytes of one archived request input, by its stated locations;
    None when the bundle states no request or nothing resolves here."""
    if bundle.request is None:
        return None
    ref = bundle.request[which]
    for loc in ref.locations:
        data = resolve_location(loc, config)
        if data is None:
            continue
        if sha256_hex(data) != ref.blob_sha256:
            raise LedgerError(f"request {which} blob of {bundle.key_id} does not hash to its stated sha256")
        return data
    return None


def prov_view_of(ledger: Ledger, bundle: Any, config: Optional[LedgerConfig] = None,
                 cache: Optional[Dict[str, Optional[ProvView]]] = None) -> Optional[ProvView]:
    """The provenance view of a stored bundle (a record or a bid), fetched by
    stated location and laid out under the session its run was sent (the
    archived `request.session`); None when the package carries no `prov:*`
    event or cannot be fetched here."""
    import json

    rec = bundle if isinstance(bundle, BundleRecord) else None
    bid = rec.key_id if rec is not None else str(bundle)
    if cache is not None and bid in cache:
        return cache[bid]
    view: Optional[ProvView] = None
    try:
        fetched = fetch_bundle(ledger, bid, config)
        sess = request_blob(fetched.record, "session", config)
        if sess is not None:
            payload = fetched.payload
            if fetched.record.role == "provision" and not (isinstance(payload[0], dict) and "RawEv" in payload[0]):
                payload = payload[0]
            view = prov_values(payload, json.loads(sess))
    except (LedgerError, EvidenceLayoutError, ValueError):
        view = None
    if cache is not None:
        cache[bid] = view
    return view


# ── the reference a run is judged against (plan U.3) ─────────────────────────


def blessings(ledger: Ledger) -> List[Tuple[int, str, BlessingRecord]]:
    out = []
    for tx, key, rec in ledger.history():
        if isinstance(rec, BlessingRecord):
            out.append((tx, key, rec))
    return out


def latest_blessing(ledger: Ledger, writer: Optional[str] = None,
                    protocol_id: Optional[str] = None) -> Optional[Tuple[str, BlessingRecord]]:
    """The latest blessing (by `writer`; of a bundle of `protocol_id` when
    given). References are per protocol: a run is judged against a blessing
    of its own protocol's measurement, never another's (its term, session
    and manifest differ)."""
    hits = []
    for tx, k, r in blessings(ledger):
        if writer is not None and r.appraiser_id != writer:
            continue
        if protocol_id is not None:
            rec = ledger.get_record(f"bundle/{r.bundle_bid}")
            if not isinstance(rec, BundleRecord) or rec.protocol_id != protocol_id:
                continue
        hits.append((tx, k, r))
    return (hits[-1][1], hits[-1][2]) if hits else None


def bless(ledger: Ledger, config: LedgerConfig, bid: str, note: str = "") -> BlessingRecord:
    """Operator command (plan U.3): approve measurement bundle `bid` as the
    reference for its protocol. The bundle must carry provenance; its values
    are read off its package whenever they are needed."""
    rec = ledger.get(bid)
    if rec.role != "measurement":
        raise LedgerError(f"{bid} is a {rec.role} bundle, not a measurement bundle")
    if prov_view_of(ledger, rec, config) is None:
        raise LedgerError(f"{bid} carries no provenance (its term was not wrapped in prov) or cannot be fetched here")
    b = BlessingRecord(bundle_bid=bid, note=note, **record_env(config))
    ledger.commit_blessing(b)
    return b


def reference_for(ledger: Ledger, config: LedgerConfig, writer: str, protocol_id: str,
                  before_tx: Optional[int] = None) -> Optional[Tuple[str, ProvView, str]]:
    """The reference a run of `protocol_id` by `writer` is judged against
    (plan U.3): the writer's latest blessing of a measurement bundle of this
    protocol, else the writer's latest measurement bundle of this protocol
    that carries provenance — in both cases one recorded BEFORE `before_tx`
    when given. Returns (ledger key for provenance, its view, the bid), or
    None when there is none."""
    def early(bid: str) -> bool:
        tx = ledger.tx_of(f"bundle/{bid}")
        return before_tx is None or tx is None or tx < before_tx

    cache: Dict[str, Optional[ProvView]] = {}
    for _tx, key, b in reversed(blessings(ledger)):
        if b.appraiser_id != writer or not early(b.bundle_bid):
            continue
        rec = ledger.get_record(f"bundle/{b.bundle_bid}")
        if isinstance(rec, BundleRecord) and rec.protocol_id == protocol_id:
            v = prov_view_of(ledger, rec, config, cache)
            if v is not None:
                return key, v, b.bundle_bid
    for tx, _key, rec in reversed(list(ledger.history())):
        if not (isinstance(rec, BundleRecord) and rec.role == "measurement" and rec.appraiser_id == writer
                and rec.protocol_id == protocol_id and rec.request is not None):
            continue
        if before_tx is not None and tx >= before_tx:
            continue
        v = prov_view_of(ledger, rec, config, cache)
        if v is not None:
            return f"bundle/{rec.key_id}", v, rec.key_id
    return None


def ensure_reference(client: Any, lp: Any, ledger: Ledger, config: LedgerConfig,
                     archive: Any = None) -> Tuple[str, ProvView, str]:
    """BEFORE a `prov` run: the reference its slots will be judged against.
    When this writer has none for the protocol yet, the CVM measures once
    now (a `prov` measurement bundle, nothing judges it), so that the
    reference always predates the run it judges. Raises LedgerError when it
    cannot be established."""
    writer = config.appraiser_id or record_env(config)["appraiser_id"]
    ref = reference_for(ledger, config, writer, lp.protocol_id)
    if ref is not None:
        return ref
    step = _measure_step(client, lp, lp.protocol_id, archive, request=measurement_request(lp, prov=True))
    if step.error:
        raise LedgerError(f"reference measurement: {step.error}")
    assert step.payload is not None and step.desc is not None
    exception_reason, err = _assurance_exception(step.desc, config, lp.protocol_id)
    if err:
        raise LedgerError(f"reference measurement: {err}")
    view = prov_values(step.payload, lp.session)
    if view is None:
        raise LedgerError("reference measurement: the CVM returned a package without provenance events")
    rec = build_bundle_record("measurement", lp, step.payload, step.desc,
                              blob_ref(step.ref, remote_stores=remote_stores(config)), config,
                              exception_reason=exception_reason, shape="measure", request=step.request)
    ledger.commit_bundles([rec])
    return f"bundle/{rec.key_id}", view, rec.key_id


def reference_provenance(key: str, targets: Any) -> GoldenProvenance:
    """`targets`: the slot names of the judged package the reference answered for."""
    return GoldenProvenance(source="blessing" if key.startswith("blessing/") else "bundle", ref=key,
                            targets=sorted(targets))


def named_reference(ledger: Ledger, config: LedgerConfig, against: str) -> Tuple[str, ProvView]:
    """`against` as a `blessing/<bid>` key or a measurement bid: (key, view)."""
    if against.startswith("blessing/"):
        b = ledger.get_record(against)
        if not isinstance(b, BlessingRecord):
            raise LedgerError(f"no blessing at {against}")
        key, bid = against, b.bundle_bid
    else:
        rec = ledger.get_record(f"bundle/{against}")
        if not isinstance(rec, BundleRecord) or rec.role != "measurement":
            raise LedgerError(f"{against} is not a measurement bundle in the ledger")
        key, bid = f"bundle/{against}", against
    v = prov_view_of(ledger, bid, config)
    if v is None:
        raise LedgerError(f"reference bundle {bid} carries no provenance or cannot be fetched here")
    return key, v


# ── expectations for the CVM (plan U.3) ──────────────────────────────────────


def inject_prov_goldens(et: Any, goldens: Dict[str, str]) -> Any:
    """Put each `prov:*` event's expectation (`golden_b64`, by slot name) into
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
            if is_prov_asp(asp_id):
                args = dict(params.get("ASP_ARGS") or {})
                args["golden_b64"] = goldens.get(prov_slot_name(asp_id, args), MISSING_GOLDEN_B64)
                params["ASP_ARGS"] = args
            walk(b[2])
        elif c == "split_evt":
            walk(b[0]); walk(b[1])
        elif c in ("left_evt", "right_evt"):
            walk(b if isinstance(b, dict) else b[0])

    walk(et)
    return et


def archived_request(bundle: BundleRecord, config: Optional[LedgerConfig] = None) -> Tuple[dict, dict]:
    """(manifest, request) rebuilt from a bundle's four archived input blobs.
    Raises LedgerError when a blob is missing or does not hash as stated."""
    import json

    parts: Dict[str, Any] = {}
    for which in PROV_INPUTS:
        data = request_blob(bundle, which, config)
        if data is None:
            raise LedgerError(f"request {which} blob of bundle {bundle.key_id[:16]}… resolves nowhere")
        try:
            parts[which] = json.loads(data)
        except ValueError as e:
            raise LedgerError(f"request {which} blob of bundle {bundle.key_id[:16]}… is not JSON: {e}")
    plc = parts["session"].get("Session_Plc", "P0")
    req = {"TYPE": "REQUEST", "ACTION": "RUN", "REQ_PLC": plc, "TO_PLC": plc, "TERM": parts["term"],
           "EVIDENCE": parts["evidence"], "ATTESTATION_SESSION": parts["session"]}
    return parts["manifest"], req


def rerun_prov(client: Any, bundle: BundleRecord, config: Optional[LedgerConfig] = None) -> ProvView:
    """The provenance this machine's CVM reports for a run of the bundle's
    archived request: the same `input:*` digests when it parses the same
    inputs, its own `self` and `version`. Raises LedgerError when the run
    fails or carries no provenance."""
    manifest, req = archived_request(bundle, config)
    proto = ProtocolDir(protocol_id=bundle.protocol_id, path="", term=req["TERM"], session=req["ATTESTATION_SESSION"],
                        manifest=manifest, prebuilt_request=req)
    resp = client.run_protocol(proto)
    if not isinstance(resp, dict) or not resp.get("SUCCESS"):
        raise LedgerError(f"run of bundle {bundle.key_id[:16]}…'s request failed: {(resp or {}).get('PAYLOAD')}")
    view = prov_values(resp["PAYLOAD"], req["ATTESTATION_SESSION"])
    if view is None:
        raise LedgerError(f"run of bundle {bundle.key_id[:16]}…'s request carries no provenance")
    return view


def request_digests(client: Any, bundle: BundleRecord, config: Optional[LedgerConfig] = None) -> Dict[str, str]:
    """The `input:*` values a run of the bundle's archived request reports:
    what its `prov:input` slots must equal."""
    return dict(rerun_prov(client, bundle, config).inputs)


def prov_goldens_for_stored(client: Any, ledger: Ledger, config: LedgerConfig, target: BundleRecord,
                            view: ProvView, against: Optional[str] = None
                            ) -> Tuple[Dict[str, str], List[GoldenProvenance]]:
    """Expectations for the `prov:*` slots of a STORED package (plan U.3): the
    stack (`self`, `version`, `asp:*`) and, for a measurement, the inputs,
    from the reference — `against` (a `blessing/<bid>` key or a measurement
    bid) when given, else the target writer's reference recorded BEFORE the
    target. An appraisal package's inputs are instead the digests the
    verifier's CVM reports for a run of the bundle's own archived request:
    no earlier run ever received the package it judged. Raises LedgerError when the
    reference is missing: a package's own values are never its expectation."""
    if against:
        key, rv = named_reference(ledger, config, against)
    else:
        ref = reference_for(ledger, config, target.appraiser_id, target.protocol_id,
                            before_tx=ledger.tx_of(key_for(target)))
        if ref is None:
            raise LedgerError(f"no provenance reference by {target.appraiser_id} for {target.protocol_id} recorded "
                              f"before bundle {target.key_id[:16]}…: its stack cannot be judged "
                              "(bless one, or name --against)")
        key, rv, _bid = ref
    goldens = dict(rv.stack)
    if target.role == "appraisal":
        inputs = request_digests(client, target, config)
        prov = [reference_provenance(key, view.stack),
                GoldenProvenance(source="request", targets=sorted(inputs))]
    else:
        inputs = dict(rv.inputs)
        prov = [reference_provenance(key, view.values)]
    goldens.update(inputs)
    return goldens, prov


# ── the goldens an appraisal used (plan U.4, added 2026-12-09) ───────────────


def goldens_used(evidence: list, session: dict) -> Dict[str, str]:
    """The `golden_b64` each `prov:*` event of the judged package carried into
    the appraisal run, by slot name: what the CVM compared against. Read off
    the evidence the run received (`[RawEv, EvidenceT]` as pybb sent it) laid
    out under its session, so events beneath a retained input package, an
    earlier appraisal's goldens, are not this run's."""
    used: Dict[str, str] = {}
    if not isinstance(evidence, list) or len(evidence) < 2:
        return used
    for sp in slot_layout(evidence[1], session):
        if sp.input or sp.companion or not is_prov_asp(sp.asp):
            continue
        g = (sp.args or {}).get("golden_b64")
        if g is not None:
            used.setdefault(prov_slot_name(sp.asp, sp.args), str(g))
    return used


class GoldenCheck(BaseModel):
    """Whether the goldens an appraisal package used are the values of the
    reference its record names. pybb injects those goldens before the run,
    so this is the reader's check on pybb itself; a forged injection shows as
    a slot whose golden differs from the signed reference package."""

    bid: str  # the appraisal bundle
    used: Dict[str, str] = {}
    expected: Dict[str, str] = {}
    equal: Dict[str, bool] = {}
    differ: List[str] = []
    unstated: List[str] = []  # goldens used for slots no golden_provenance entry accounts for
    unverified: List[str] = []  # stated goldens this reader cannot derive (request digests need a CVM)
    # `signed`: the appraisal run was wrapped, so its own input:evidence slot, under its signature, digests
    # the evidence (goldens included) it was given; `ledger`: unwrapped (policy manual), the archived
    # package's hash in the ledger record is the only thing fixing the goldens it used
    binding: Literal["signed", "ledger"] = "ledger"
    problems: List[str] = []

    def __bool__(self) -> bool:
        return not self.differ and not self.unstated and not self.problems


def goldens_check(ledger: Ledger, config: LedgerConfig, bundle: BundleRecord, client: Any = None,
                  evidence: Optional[list] = None, session: Optional[dict] = None) -> GoldenCheck:
    """Compare the goldens appraisal `bundle` handed the CVM (in the evidence
    it received: its archived `evidence` blob, or `evidence` under `session`)
    with the values of the reference its `golden_provenance` names
    (`blessing`/`bundle` refs), and its `request` goldens with the digests
    `client`'s CVM prints over the judged bundle's archived request when a
    client is given."""
    import json

    out = GoldenCheck(bid=bundle.key_id)
    if bundle.role != "appraisal":
        out.problems.append(f"{bundle.key_id[:16]}… is a {bundle.role} bundle, not an appraisal")
        return out
    try:
        if evidence is None:
            ev, sess = request_blob(bundle, "evidence", config), request_blob(bundle, "session", config)
            if ev is None or sess is None:
                out.problems.append("the evidence this appraisal received is not archived, goldens used are unknown")
                return out
            evidence, session = json.loads(ev), json.loads(sess)
    except (LedgerError, ValueError) as e:
        out.problems.append(f"archived request not readable: {e}")
        return out
    try:
        out.used = goldens_used(evidence, session)
    except EvidenceLayoutError as e:
        out.problems.append(f"received evidence does not lay out: {e}")
        return out
    if prov_view_of(ledger, bundle, config) is not None:
        out.binding = "signed"
    for g in bundle.golden_provenance or []:
        if g.source in ("blessing", "bundle") and g.ref and g.targets:
            bid = g.ref.split("/", 1)[1]
            if g.source == "blessing":
                b = ledger.get_record(g.ref)
                if not isinstance(b, BlessingRecord):
                    out.problems.append(f"no blessing at {g.ref}")
                    continue
                bid = b.bundle_bid
            view = prov_view_of(ledger, bid, config)
            if view is None:
                out.problems.append(f"reference {g.ref} carries no provenance or cannot be fetched here")
                continue
            for t in g.targets:
                if t in view.values:
                    out.expected[t] = view.values[t]
                else:
                    out.problems.append(f"reference {g.ref} has no slot {t} the record says it supplied")
        elif g.source == "request" and g.targets:
            if client is None or not bundle.inputs:
                out.unverified.extend(g.targets)
                continue
            try:
                digests = request_digests(client, ledger.get(bundle.inputs[0].bid), config)
            except LedgerError as e:
                out.problems.append(f"request digests not reproducible: {e}")
                continue
            out.expected.update({t: digests[t] for t in g.targets if t in digests})
    for k, v in out.used.items():
        if k in out.expected:
            out.equal[k] = out.expected[k] == v
        elif k not in out.unverified:
            out.unstated.append(k)
    out.differ = sorted(k for k, ok in out.equal.items() if not ok)
    out.unstated.sort()
    for k in out.expected:
        if k not in out.used:
            out.problems.append(f"the record says golden {k} was supplied but the evidence received carries none")
    return out


# ── what a reader derives (plan U.4) ─────────────────────────────────────────


class ProvVerification(BaseModel):
    """A reader's report on one bundle's provenance: equality, slot by slot,
    with the reference. A report, not a verdict: the CVM's judgment is the
    appraisal that injected those values as goldens."""

    bid: str
    prov: bool = False
    values: Dict[str, str] = {}
    cvm_version: str = ""
    reference: str = ""  # the ledger key compared against
    blessed: bool = False  # the reference is a blessing
    equal: Dict[str, bool] = {}  # per slot name
    differ: List[str] = []
    problems: List[str] = []
    goldens: Optional[GoldenCheck] = None  # appraisal bundles: were the goldens it used the reference's values?

    def __bool__(self) -> bool:
        return (self.prov and bool(self.reference) and not self.differ and not self.problems
                and (self.goldens is None or bool(self.goldens)))


def verify_prov(ledger: Ledger, config: LedgerConfig, bundle: BundleRecord, client: Any = None,
                against: Optional[str] = None) -> ProvVerification:
    """Compare a bundle's `prov:*` values with its reference (plan U.3 rule;
    `against` overrides). A measurement's inputs are compared with the
    reference's; an appraisal's with the digests `client`'s CVM prints over
    the bundle's archived request, when a client is given."""
    v = ProvVerification(bid=bundle.key_id)
    if bundle.role == "appraisal":
        v.goldens = goldens_check(ledger, config, bundle, client)
    view = prov_view_of(ledger, bundle, config)
    if view is None:
        v.problems.append("bundle carries no provenance (its term was not wrapped in prov), nothing is inferred")
        return v
    v.prov, v.values, v.cvm_version = True, dict(view.values), view.cvm_version
    if view.conflicts:
        v.problems.append(f"an ASP id was measured with differing digests within the run: {view.conflicts}")
    try:
        if against:
            key, rv = named_reference(ledger, config, against)
        else:
            ref = reference_for(ledger, config, bundle.appraiser_id, bundle.protocol_id,
                                before_tx=ledger.tx_of(key_for(bundle)))
            if ref is None:
                v.problems.append(f"no provenance reference by this writer for {bundle.protocol_id} recorded before the bundle")
                return v
            key, rv, _bid = ref
    except LedgerError as e:
        v.problems.append(str(e))
        return v
    v.reference, v.blessed = key, key.startswith("blessing/")
    expected = dict(rv.stack)
    if bundle.role == "appraisal":
        if client is not None:
            try:
                expected.update(request_digests(client, bundle, config))
            except LedgerError as e:
                v.problems.append(f"inputs not reproducible: {e}")
    else:
        expected.update(rv.inputs)
    for k, val in view.values.items():
        if k in expected:
            v.equal[k] = expected[k] == val
        elif k.startswith("asp:"):
            v.equal[k] = False  # a binary the reference never ran
    v.differ = sorted(k for k, ok in v.equal.items() if not ok)
    return v


class Reproduction(BaseModel):
    """A run of a bundle's archived request on THIS machine's CVM, compared
    with the package: every `input:*` digest must be reproduced; equal
    `self` and `version` mean the verifier runs the same release."""

    bid: str
    prov: bool = False
    equal: Dict[str, bool] = {}
    mine: Dict[str, str] = {}
    theirs: Dict[str, str] = {}
    error: str = ""

    @property
    def same_release(self) -> bool:
        return all(self.equal.get(k) for k in STACK_KEYS)

    def __bool__(self) -> bool:
        return self.prov and not self.error and all(self.equal.get(k) for k in INPUT_KEYS)


def reproduce(client: Any, ledger: Ledger, config: LedgerConfig, bundle: BundleRecord) -> Reproduction:
    """Fetch the bundle's four request blobs, run them on this machine's CVM,
    and compare its `input:*`, `self` and `version` with the package's. No
    digest is computed by pybb."""
    keys = (*INPUT_KEYS, *STACK_KEYS)
    out = Reproduction(bid=bundle.key_id)
    view = prov_view_of(ledger, bundle, config)
    if view is None:
        out.error = "bundle carries no provenance"
        return out
    out.prov, out.theirs = True, {k: view.values[k] for k in keys if k in view.values}
    try:
        mine = rerun_prov(client, bundle, config)
    except LedgerError as e:
        out.error = str(e)
        return out
    except Exception as e:
        out.error = f"run failed: {e}"
        return out
    out.mine = {k: mine.values[k] for k in keys if k in mine.values}
    out.equal = {k: out.mine.get(k) == out.theirs.get(k) for k in keys}
    return out
