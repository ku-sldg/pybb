"""
Append-only ledger of Copland bundles — schema v4 (design: docs/ledger_plan.md,
section K; provenance in section U; v1 history in sections A–I).

Every CVM run — a measurement, an appraisal, a provisioning run, a (future)
challenge — produces one signed, nonce'd package, and the ledger records it
as one `bundle` keyed by the sha256 of the nonce the CVM drew for that run.
What a bundle is evidence *of* is its `role` and its `inputs`: a
measurement is about the target system, an appraisal is about the bundle it
names as input (bound to it by a `hashevidence` value) and carries its own
`verdict`, so one measurement can be judged any number of times by any
policy. `judged_by/<input>/<appraisal>` pointers make those judgments one
prefix scan; a `mirror` record per push to a store witnesses what has been
mirrored; `restore` records a restore; a `blessing` is the operator's
approval of one measurement bundle as the reference other runs are judged
against. Five kinds, nothing written about a run after its batch.

Provenance (plan U; cvm/docs/prov_design.md): a run's term is wrapped in
the Copland `prov` constructor, and the CVM records, inside the signed
package, a digest of its own executable, its version, the four inputs it
parsed (manifest, session, term, evidence) and of every ASP binary right
before it runs it. pybb reads those `prov:*` events back (`ProvView`) and
hands later appraisals their expectations from a blessed or earlier bundle;
the CVM's `goldenbytes_appr` judges.

Division of labour (plan B.9): pybb IDENTIFIES and DESCRIBES evidence — it
hashes bytes to key and index them and reads evidence structure to label
it — and the CVM JUDGES. The one check pybb owns outright is refusing a
bundle id the ledger already holds.

This module holds the v4 records, the package inspection helpers, the
`Ledger` interface and `FileLedger` (a JSONL hash chain for tests and the
no-server fallback). immudb lives in `ledger_immudb.py`.
"""

from __future__ import annotations

import base64
import os
import secrets
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .ledger_common import (  # noqa: F401  (re-exported)
    APPRAISER_NONCE_TARGID,
    ASSURANCE_RANK,
    GENESIS,
    NONCE_ASP,
    NONCE_TARGID,
    SIG_ASPS,
    AssuranceLevel,
    DuplicateNonceError,
    EvidenceLayoutError,
    Freshness,
    LedgerError,
    LedgerIntegrityError,
    assurance_at_least,
    canonical_json,
    sha256_hex,
    utc_now,
)

import json  # noqa: E402

SCHEMA = "pybb-ledger/v4"
Role = Literal["measurement", "appraisal", "provision"]
ACTION_RUN = "RUN"

# ── the CVM's provenance events (plan U.0; copland-spec Built_In_Params.v) ──
# Served by the CVM's dispatcher before the manifest is consulted; typed by a
# built-in fragment a session may repeat verbatim but not retype. Repeated
# here so packages lay out and the summarizer types them.
PROV_PREFIX = "prov:"
PROV_SELF, PROV_VERSION, PROV_INPUT, PROV_ASP = "prov:self", "prov:version", "prov:input", "prov:asp"
PROV_INPUT_KEY, PROV_ASP_KEY = "input", "asp"
PROV_INPUTS = ("manifest", "session", "term", "evidence")  # in execution order
_PROV_EXT_NONE = {"FWD": {"FWD": "EXTEND", "_BODY": 1, "EvInSig": "NONE"}, "ATTRS": []}
PROV_ASP_TYPES: Dict[str, dict] = {a: _PROV_EXT_NONE for a in (PROV_SELF, PROV_VERSION, PROV_INPUT, PROV_ASP)}
PROV_APPR = "goldenbytes_appr"
PROV_ASP_COMPS: Dict[str, str] = {a: PROV_APPR for a in PROV_ASP_TYPES}
# the slot names pybb gives the events: the installation ...
STACK_KEYS = ("self", "version")  # ... plus one `asp:<id>` per measured ASP id
INPUT_KEYS = tuple(f"input:{w}" for w in PROV_INPUTS)  # ... and the configuration


def prov_slot_name(asp_id: str, args: Optional[dict]) -> str:
    """`self`, `version`, `input:<which>` or `asp:<id>`; "" for a non-prov event."""
    args = args or {}
    if asp_id == PROV_INPUT:
        return f"input:{args.get(PROV_INPUT_KEY, '')}"
    if asp_id == PROV_ASP:
        return f"asp:{args.get(PROV_ASP_KEY, '')}"
    if asp_id.startswith(PROV_PREFIX):
        return asp_id[len(PROV_PREFIX):]
    return ""


def is_prov_asp(asp_id: str) -> bool:
    return asp_id.startswith(PROV_PREFIX)


def assurance_of(signed: bool, nonced: bool) -> AssuranceLevel:
    """The assurance level a package reaches from what it carries."""
    if signed and nonced:
        return "signed+nonce"
    if signed:
        return "signed"
    if nonced:
        return "nonce"
    return "none"


# ── record schema (plan section K) ───────────────────────────────────────────


class LedgerRecord(BaseModel):
    """Common envelope. Unknown fields are preserved, never dropped; None
    fields are omitted from the stored form so a measurement bundle never
    shows appraisal-only keys."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    schema_version: str = Field(default=SCHEMA, alias="schema")
    kind: str
    bid: Optional[str] = None
    created_at: str = Field(default_factory=utc_now)
    committer_fp: str = ""
    pybb_version: str = ""
    appraiser_id: str = ""

    def to_dict(self) -> dict:
        return self.model_dump(by_alias=True, mode="json", exclude_none=True)

    def canonical(self) -> bytes:
        return canonical_json(self.to_dict())

    def content_sha256(self) -> str:
        return sha256_hex(self.canonical())


class SlotRef(BaseModel):
    """Where an event's output sits in the flat RawEv list. A reading tool
    (plan L): it appears in `PackageDescription`, never in a record."""

    slot: int
    asp: str
    asp_targid: Optional[str] = None


class NonceInfo(BaseModel):
    """The bundle's nonce: which ASP drew it and its value (stored in clear;
    a nonce's worth is unpredictability before use, not secrecy after).
    Position-free (plan L): where it sat is re-derived from the package."""

    asp: str
    b64: str


class SignatureInfo(BaseModel):
    """By which ASP the package is signed. Absent from a record when the
    package carries no signature; the verifying key is the envelope's
    `committer_fp`. Position-free (plan L)."""

    asp: str


class Location(BaseModel):
    """One place a blob is or will be. `store` is `local` or a configured
    store id such as `github:owner/name`; remote paths are content-addressed
    and therefore known at commit time (plan K decision 7)."""

    store: str
    path: str


class BlobRef(BaseModel):
    """Archived bytes: hash, size, encoding and every known location."""

    blob_sha256: str
    blob_bytes: int
    encoding: str = "gzip+json"
    locations: List[Location] = []


class InputRef(BaseModel):
    """A bundle this run took as initial evidence. For an appraisal
    `binding_hash` is the value of the `hashevidence` slot over the judged
    bundle's flattened RawEv bytes — compare with that bundle's
    `rawev_sha256` (plan L.1: a cross-check, never a source of truth)."""

    bid: str
    binding_hash: Optional[str] = None


class FailingComponent(BaseModel):
    targ_id: Optional[str] = None
    appr_asp: str = ""
    reason: str = ""


Interpreter = Literal["verified-summary", "legacy-walker"]


class Verdict(BaseModel):
    """An appraisal bundle's reading (plan K decision 2). The number of
    failures is `len(failing)`."""

    passed: bool
    components_total: int = 0
    failing: List[FailingComponent] = []
    components_blob: Optional[BlobRef] = None
    interpreter: Interpreter


class ProvisionInfo(BaseModel):
    golden_ts: str = ""
    targets: int = 0


class RequestFiles(BaseModel):
    """The four inputs of the run as the CVM parsed them (plan U.1, prov
    design §8a): the manifest, the session, the term and the initial
    evidence, each archived as a content-addressed `json` blob holding the
    CVM's canonical printing (`cvm --canonical`), so that sha256(blob) is
    the run's `prov:input` slot for that input and anyone can re-run the
    protocol or reprint the inputs."""

    manifest: BlobRef
    session: BlobRef
    term: BlobRef
    evidence: BlobRef

    def blobs(self) -> List[BlobRef]:
        return [self.manifest, self.session, self.term, self.evidence]

    def __getitem__(self, which: str) -> BlobRef:
        return getattr(self, which)


class GoldenProvenance(BaseModel):
    """Where the goldens an appraisal's CVM run compared against came from
    (plan P.11). Every golden reached the CVM either in the measured
    package's evidence type (provisioned into the term: `protocol`) or by
    pybb's injection into the evidence type before the run (`bundle`: values
    read off a ledger bundle's record or package; `blessing`: a `blessing/`
    record, the operator's chosen reference, plan U.3; `request`: digests
    the verifier's CVM printed over the bundle's own archived request blobs).
    pybb's statement, like `inputs`, and checkable the same way: fetch the
    source, inject again, run again."""

    source: Literal["protocol", "bundle", "blessing", "request"]
    ref: Optional[str] = None  # the ledger key the values were read from
    targets: List[str] = []  # target ids injected for (`*` patterns allowed)
    asp: Optional[str] = None  # a golden with no target id: the ASP whose event received it

    @model_validator(mode="after")
    def _ref_rule(self) -> "GoldenProvenance":
        if self.source not in ("protocol", "request") and not self.ref:
            raise ValueError(f"golden_provenance source '{self.source}' needs a ref")
        return self


class BundleRecord(LedgerRecord):
    """One record per CVM run output (plan K.1)."""

    kind: Literal["bundle"] = "bundle"
    role: Role
    protocol_id: str
    response_sha256: str
    blob: BlobRef
    rawev_count: int
    rawev_sha256: str
    nonce: Optional[NonceInfo] = None  # None only on legacy nonce-less provisioning bundles
    signature: Optional[SignatureInfo] = None  # None when the package is unsigned
    exception_reason: Optional[str] = None  # set when the run committed below `min_assurance` by exception
    error: str = ""  # plan N.4: a measurement whose live appraisal run failed, recorded alone: why
    # the term shape that produced this package (plan M.3a): `split`,
    # `combined`, `measure` (provisioning); None on foreign or legacy bundles
    shape: Optional[str] = None
    # role-gated members (serialized only when set)
    inputs: Optional[List[InputRef]] = None
    verdict: Optional[Verdict] = None
    golden_provenance: Optional[List[GoldenProvenance]] = None  # appraisal only (plan P.11)
    provision: Optional[ProvisionInfo] = None
    # plan U.1: the four canonical input blobs on every bundle pybb writes
    request: Optional[RequestFiles] = None

    @model_validator(mode="after")
    def _role_invariants(self) -> "BundleRecord":
        if self.nonce is not None:
            if sha256_hex(base64.b64decode(self.nonce.b64)) != self.bid:
                raise ValueError("bid is not sha256 of the nonce bytes")
        elif self.bid is not None:
            raise ValueError("a bundle without a nonce has no bid (legacy bundles key by blob hash)")
        if self.role == "appraisal":
            if not self.inputs or self.verdict is None:
                raise ValueError("an appraisal bundle needs inputs and a verdict")
            if not self.golden_provenance:
                raise ValueError("an appraisal bundle needs golden_provenance")
        else:
            if self.inputs:
                raise ValueError(f"a {self.role} bundle takes no inputs")
            if self.verdict is not None or self.golden_provenance:
                raise ValueError(f"a {self.role} bundle carries no verdict")
        return self

    @property
    def key_id(self) -> str:
        return self.bid if self.bid else f"sha256:{self.blob.blob_sha256}"

    @property
    def assurance(self) -> AssuranceLevel:
        """What the package carries, read off the record (plan S.1): a
        signature, a nonce, both or neither."""
        return assurance_of(self.signature is not None, self.nonce is not None)

    @property
    def freshness(self) -> Freshness:
        """What the nonce proves: `post-hoc` (binding, uniqueness, order; the
        appraiser first learned it from the package) or `none`. Section G's
        `pre-registered` challenge is the planned third value."""
        return "post-hoc" if self.nonce is not None else "none"


class JudgedByRecord(LedgerRecord):
    """Pointer: `bid` (the judged bundle) → `appraisal_bid` (plan K.2)."""

    kind: Literal["judged_by"] = "judged_by"
    bid: str
    appraisal_bid: str


class MirrorRecord(LedgerRecord):
    """One per push to a store (plan K decision 7)."""

    kind: Literal["mirror"] = "mirror"
    store: str
    repo: str = ""
    commit: str = ""
    state_tx: int
    state_hash: str = ""
    journal_from_tx: int = 0
    journal_to_tx: int = 0
    blobs: int = 0
    blob_hashes_sha256: str = ""
    skipped: List[Dict[str, str]] = []


class RestoreRecord(LedgerRecord):
    kind: Literal["restore"] = "restore"
    mode: Literal["exact", "replay"]
    source_repo: str
    source_commit: str
    source_last_state_tx: int
    tx_count: int


class BlessingRecord(LedgerRecord):
    """The operator's approval of a measurement bundle whose term carried
    `prov` (plan U.3): "the executor, the binaries and the configuration
    this run recorded are what I trust". Later runs of the protocol are
    judged against its `prov:*` values, read off the blessed package itself
    (never stored twice). One blessing per bundle; attributable through the
    envelope."""

    kind: Literal["blessing"] = "blessing"
    bundle_bid: str
    note: str = ""


RECORD_TYPES = {
    "bundle": BundleRecord,
    "judged_by": JudgedByRecord,
    "mirror": MirrorRecord,
    "restore": RestoreRecord,
    "blessing": BlessingRecord,
}


def parse_record(data: dict) -> Any:
    """Rebuild the typed record from its stored dict; unknown kinds stay generic."""
    cls = RECORD_TYPES.get(data.get("kind", ""), LedgerRecord)
    return cls.model_validate(data)


def store_slug(store: str) -> str:
    """A store id as a key/path segment: `github:owner/name` → `github-owner-name`."""
    return store.replace(":", "-").replace("/", "-")


def key_for(record: Any) -> str:
    """The ledger key of a record (plan K.2)."""
    k = record.kind
    if k == "bundle":
        return f"bundle/{record.key_id}"
    if k == "judged_by":
        return f"judged_by/{record.bid}/{record.appraisal_bid}"
    if k == "mirror":
        return f"mirror/{store_slug(record.store)}/{record.state_tx:012d}"
    if k == "restore":
        return f"restore/{record.created_at}"
    if k == "blessing":
        return f"blessing/{record.bundle_bid}"
    raise LedgerError(f"no key rule for record kind '{k}'")


# ── package inspection: identify and describe, never judge ───────────────────


class SlotSpan(BaseModel):
    """One event's output span in the flat RawEv list (DFS order, newest first).

    `companion` marks an appraiser event (a value of the session's
    ASP_Comps); `retained` marks the appraised evidence bytes an EXTEND
    companion keeps beneath its verdict (attributed to the measured ASP);
    `input` marks events beneath a `hashevidence` node — the package that
    ASP hashed, kept behind the hash when it is typed EXTEND (plan M.2).
    Input events belong to another package: `describe_package` never takes
    this package's nonce or signature from them."""

    asp: str
    plc: str = ""
    args: Dict[str, Any] = {}
    start: int
    count: int
    companion: bool = False
    retained: bool = False
    input: bool = False

    @property
    def asp_targid(self) -> Optional[str]:
        t = self.args.get("asp_targid")
        return str(t) if t else None


def _fwd_of(asp_types: dict, asp_id: str) -> Tuple[str, int]:
    t = asp_types.get(asp_id)
    if t is None and is_prov_asp(asp_id):
        t = PROV_ASP_TYPES.get(asp_id)  # the CVM's built-in typing (plan U.0)
    if not isinstance(t, dict):
        raise EvidenceLayoutError(f"ASP '{asp_id}' is not in the session's ASP_Types")
    fwd = t.get("FWD", t)
    kind = fwd.get("FWD") if isinstance(fwd, dict) else None
    size = fwd.get("_BODY") if isinstance(fwd, dict) else None
    if kind not in ("EXTEND", "REPLACE") or not isinstance(size, int):
        raise EvidenceLayoutError(
            f"ASP '{asp_id}': unsupported or incomplete FWD type {t!r}")
    return kind, size


def _appraised_node(sub: Any) -> Any:
    """The event a companion judged: the CVM records it as a path of
    left_evt/right_evt wrappers (outermost wrapper = innermost split
    choice) over the original evidence type."""
    dirs: List[str] = []
    node = sub
    while isinstance(node, dict) and node.get("EvidenceT_CONSTRUCTOR") in ("left_evt", "right_evt"):
        dirs.append(node["EvidenceT_CONSTRUCTOR"])
        b = node.get("EvidenceT_BODY")
        node = b if isinstance(b, dict) else (b[0] if b else None)
    for d in reversed(dirs):
        if not (isinstance(node, dict) and node.get("EvidenceT_CONSTRUCTOR") == "split_evt"):
            break
        node = node["EvidenceT_BODY"][0 if d == "left_evt" else 1]
    return node if isinstance(node, dict) and node.get("EvidenceT_CONSTRUCTOR") == "asp_evt" else None


def slot_layout(et: Any, session: dict) -> List[SlotSpan]:
    """
    Lay the evidence type out against the flat RawEv list.

    Mirrors the CVM's bundling. Measurement events: an EXTEND event's output
    precedes (is prepended to) the evidence it extended, a REPLACE event's
    output stands in for it, splits lay out left then right. Companion
    (appraiser) events — the values of the session's ASP_Comps — carry the
    original evidence type beneath them for attribution only: a REPLACE
    companion contributes just its verdict slots; an EXTEND companion
    contributes its verdict slots plus the bytes of the event it judged
    (that event's whole raw-package subtree), which the CVM retains. The
    judged event's own sub-evidence is appraised separately, as a sibling
    in the output tree. Spike-verified on hashfile/goldenbytes_appr
    (REPLACE) and run_command_rocq/run_command_rocq_appr (EXTEND).
    """
    ctx = session.get("Session_Context") or {}
    asp_types = ctx.get("ASP_Types") or {}
    companions = set((ctx.get("ASP_Comps") or {}).values())
    spans: List[SlotSpan] = []
    cursor = [0]
    depth_input = [0]  # > 0 while walking beneath a hashevidence node

    def measured_size(node: Any) -> int:
        """Bytes of a raw-package subtree (measurement semantics)."""
        if not isinstance(node, dict):
            raise EvidenceLayoutError(f"malformed evidence type node {node!r}")
        ctor = node.get("EvidenceT_CONSTRUCTOR")
        body = node.get("EvidenceT_BODY")
        if ctor == "mt_evt":
            return 0
        if ctor == "nonce_evt":
            return 1
        if ctor == "asp_evt":
            _plc, params, sub = body
            kind, size = _fwd_of(asp_types, params.get("ASP_ID", ""))
            return size + (measured_size(sub) if kind == "EXTEND" else 0)
        if ctor == "split_evt":
            return measured_size(body[0]) + measured_size(body[1])
        if ctor in ("left_evt", "right_evt"):
            return measured_size(body if isinstance(body, dict) else body[0])
        raise EvidenceLayoutError(f"unknown evidence constructor {ctor!r}")

    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            raise EvidenceLayoutError(f"malformed evidence type node {node!r}")
        ctor = node.get("EvidenceT_CONSTRUCTOR")
        body = node.get("EvidenceT_BODY")
        if ctor == "mt_evt":
            return
        if ctor == "nonce_evt":
            spans.append(SlotSpan(asp="<nonce_evt>", start=cursor[0], count=1))
            cursor[0] += 1
            return
        if ctor == "asp_evt":
            plc, params, sub = body
            asp_id = params.get("ASP_ID", "")
            kind, size = _fwd_of(asp_types, asp_id)
            is_companion = asp_id in companions
            spans.append(SlotSpan(asp=asp_id, plc=str(plc),
                                  args=dict(params.get("ASP_ARGS") or {}),
                                  start=cursor[0], count=size, companion=is_companion,
                                  input=depth_input[0] > 0))
            cursor[0] += size
            if is_companion:
                if kind == "EXTEND":
                    judged = _appraised_node(sub)
                    if judged is None:
                        raise EvidenceLayoutError(
                            f"EXTEND companion '{asp_id}': cannot locate the judged event")
                    kept = measured_size(judged)
                    jp = judged["EvidenceT_BODY"][1]
                    spans.append(SlotSpan(asp=jp.get("ASP_ID", ""), plc=str(judged["EvidenceT_BODY"][0]),
                                          args=dict(jp.get("ASP_ARGS") or {}), start=cursor[0],
                                          count=kept, retained=True))
                    cursor[0] += kept
                return  # the type beneath a companion is attribution only
            if kind == "EXTEND":
                if asp_id == "hashevidence":
                    depth_input[0] += 1
                    walk(sub)
                    depth_input[0] -= 1
                else:
                    walk(sub)
            return  # REPLACE measurement: the sub-evidence bytes are gone
        if ctor == "split_evt":
            walk(body[0])
            walk(body[1])
            return
        if ctor in ("left_evt", "right_evt"):
            walk(body if isinstance(body, dict) else body[0])
            return
        raise EvidenceLayoutError(f"unknown evidence constructor {ctor!r}")

    walk(et)
    return spans


def rawev_bytes(payload: list) -> List[bytes]:
    return [base64.b64decode(s) for s in payload[0].get("RawEv", [])]


class PackageDescription(BaseModel):
    """What pybb can say about a package by looking at it (no judgment)."""

    rawev_count: int
    response_sha256: str  # canonical JSON of the whole payload
    rawev_sha256: str  # sha256 over the flattened RawEv bytes (= hashevidence)
    spans: List[SlotSpan]
    nonce: Optional[SlotRef] = None  # where the nonce sits (reading only)
    bid: Optional[str] = None
    nonce_b64: Optional[str] = None
    signature_ref: Optional[SlotRef] = None  # where the signature sits (reading only)
    signature: Optional[SignatureInfo] = None  # position-free, as recorded; None when unsigned

    @property
    def assurance(self) -> AssuranceLevel:
        return assurance_of(self.signature is not None, self.nonce is not None)

    def span_for(self, asp: str, asp_targid: Optional[str] = None) -> Optional[SlotSpan]:
        for sp in self.spans:
            if sp.asp == asp and (asp_targid is None or sp.asp_targid == asp_targid):
                return sp
        return None


def describe_package(payload: list, session: dict,
                     nonce_targid: Optional[str] = NONCE_TARGID) -> PackageDescription:
    """
    Describe a raw package `[RawEv-dict, EvidenceT]` against its session.

    Identifies the nonce event (deriving `nid` as sha256 of its bytes) and
    the signature event, and labels the assurance level from what is
    present. Raises EvidenceLayoutError when the layout does not account
    for every RawEv slot, when there is not exactly one nonce event, or
    when the nonce event's output is not a single slot.
    """
    if not isinstance(payload, list) or len(payload) < 2:
        raise EvidenceLayoutError("payload is not [RawEv, EvidenceT]")
    raw = rawev_bytes(payload)
    spans = slot_layout(payload[1], session)
    accounted = sum(sp.count for sp in spans)
    if accounted != len(raw):
        raise EvidenceLayoutError(
            f"evidence type accounts for {accounted} slots, RawEv has {len(raw)}")

    nonces = [sp for sp in spans if sp.asp == NONCE_ASP and not sp.input
              and (nonce_targid is None or sp.asp_targid == nonce_targid)]
    nonce_ref: Optional[SlotRef] = None
    bid: Optional[str] = None
    nonce_b64: Optional[str] = None
    if len(nonces) > 1:
        raise EvidenceLayoutError(f"{len(nonces)} nonce events in one package")
    if nonces:
        sp = nonces[0]
        if sp.count != 1:
            raise EvidenceLayoutError("nonce event does not occupy exactly one slot")
        nonce_ref = SlotRef(slot=sp.start, asp=sp.asp, asp_targid=sp.asp_targid)
        bid = sha256_hex(raw[sp.start])
        nonce_b64 = payload[0]["RawEv"][sp.start]

    sigs = [sp for sp in spans if sp.asp in SIG_ASPS and not sp.input]
    signature_ref: Optional[SlotRef] = None
    if sigs:
        sp = sigs[0]
        signature_ref = SlotRef(slot=sp.start, asp=sp.asp, asp_targid=sp.asp_targid)
        signature = SignatureInfo(asp=sp.asp)
    else:
        signature = None

    return PackageDescription(
        rawev_count=len(raw),
        response_sha256=sha256_hex(canonical_json(payload)),
        rawev_sha256=sha256_hex(b"".join(raw)),
        spans=spans,
        nonce=nonce_ref,
        bid=bid,
        nonce_b64=nonce_b64,
        signature_ref=signature_ref,
        signature=signature,
    )


def derive_bid(payload: list, session: dict) -> str:
    """The bundle id, or EvidenceLayoutError when the package has no nonce."""
    desc = describe_package(payload, session)
    if desc.bid is None:
        raise EvidenceLayoutError("package carries no generate_nonce event")
    return desc.bid


derive_nid = derive_bid  # transitional alias


# ── the provenance view of a package (plan U.4) ──────────────────────────────


class ProvView(BaseModel):
    """The `prov:*` values a package carries, by slot name (`prov_slot_name`):
    `self`, `version`, `input:<which>`, `asp:<id>`. Re-cut from the archived
    PAYLOAD by slot layout; pybb never stores them. An ASP id measured more
    than once keeps its first value; `conflicts` lists ids whose occurrences
    differed (a binary that changed during the run)."""

    values: Dict[str, str]
    occurrences: Dict[str, int] = {}
    conflicts: List[str] = []

    @property
    def stack(self) -> Dict[str, str]:
        """The installation: `self`, `version` and every `asp:<id>`."""
        return {k: v for k, v in self.values.items() if k in STACK_KEYS or k.startswith("asp:")}

    @property
    def inputs(self) -> Dict[str, str]:
        return {k: v for k, v in self.values.items() if k.startswith("input:")}

    @property
    def asps(self) -> Dict[str, str]:
        return {k[4:]: v for k, v in self.values.items() if k.startswith("asp:")}

    @property
    def cvm_version(self) -> str:
        try:
            return base64.b64decode(self.values.get("version", "")).decode()
        except Exception:
            return ""


def has_prov_events(et: Any) -> bool:
    """Whether an evidence type carries any `prov:*` event (structural; no layout)."""
    if not isinstance(et, dict):
        return False
    c, b = et.get("EvidenceT_CONSTRUCTOR"), et.get("EvidenceT_BODY")
    if c == "asp_evt":
        return is_prov_asp(str(b[1].get("ASP_ID", ""))) or has_prov_events(b[2])
    if c == "split_evt":
        return has_prov_events(b[0]) or has_prov_events(b[1])
    if c in ("left_evt", "right_evt"):
        return has_prov_events(b if isinstance(b, dict) else b[0])
    return False


def prov_values(payload: list, session: dict) -> Optional[ProvView]:
    """The provenance view of a package laid out under `session`, or None when
    it carries no `prov:*` event of its own (events beneath a retained input
    package belong to that package and are skipped)."""
    if not isinstance(payload, list) or len(payload) < 2:
        return None
    raw = payload[0].get("RawEv", [])
    values: Dict[str, str] = {}
    occ: Dict[str, int] = {}
    conflicts: List[str] = []
    for sp in slot_layout(payload[1], session):
        if sp.input or sp.companion or not is_prov_asp(sp.asp) or sp.start >= len(raw):
            continue
        name = prov_slot_name(sp.asp, sp.args)
        occ[name] = occ.get(name, 0) + 1
        if name in values:
            if values[name] != raw[sp.start] and name not in conflicts:
                conflicts.append(name)
        else:
            values[name] = raw[sp.start]
    return ProvView(values=values, occurrences=occ, conflicts=conflicts) if values else None


def local_package(rec: "BundleRecord") -> Optional[list]:
    """A bundle's archived package from its `local` location, or None."""
    import gzip

    loc = next((l for l in rec.blob.locations if l.store == "local"), None)
    if loc is None:
        return None
    for cand in (Path(loc.path), Path.cwd() / loc.path):
        if cand.is_file():
            try:
                data = cand.read_bytes()
                if sha256_hex(data) != rec.blob.blob_sha256:
                    return None
                obj = json.loads(gzip.decompress(data) if rec.blob.encoding.startswith("gzip") else data)
                return obj["PAYLOAD"] if isinstance(obj, dict) and "PAYLOAD" in obj else obj
            except (OSError, ValueError, KeyError):
                return None
    return None


def local_request_blob(rec: "BundleRecord", which: str) -> Optional[Any]:
    """One of a bundle's archived request inputs (`manifest`, `session`,
    `term`, `evidence`) parsed from its `local` blob, or None."""
    if rec.request is None:
        return None
    ref = rec.request[which]
    loc = next((l for l in ref.locations if l.store == "local"), None)
    if loc is None:
        return None
    for cand in (Path(loc.path), Path.cwd() / loc.path):
        if cand.is_file():
            try:
                data = cand.read_bytes()
                if sha256_hex(data) != ref.blob_sha256:
                    return None
                return json.loads(data)
            except (OSError, ValueError):
                return None
    return None


def prov_view_of_record(rec: "BundleRecord") -> Optional[ProvView]:
    """The provenance view of a bundle whose package and session blob are
    local, else None. The package lays out under the session the run was
    sent (its archived `request.session`), which is also what types the
    protocol's own events."""
    payload = local_package(rec)
    session = local_request_blob(rec, "session")
    if payload is None or not isinstance(session, dict):
        return None
    try:
        return prov_values(payload, session)
    except EvidenceLayoutError:
        return None


# ── configuration ────────────────────────────────────────────────────────────


def _read_secret(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


PROV_POLICIES = ("always", "episode", "manual")  # plus `interval:<seconds>`


class LedgerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 3322
    db: str = Field(default_factory=lambda: os.environ.get("PYBB_IMMUDB_DB", "pybb2"))
    user: str = Field(default_factory=lambda: os.environ.get("PYBB_IMMUDB_USER", "pybb"))
    # PYBB_IMMUDB_PASSWORD, else the file <state_dir>/immudb_password written
    # by scripts/immudb_dev.sh bootstrap (never a value in code or chat)
    password: str = Field(default_factory=lambda: os.environ.get("PYBB_IMMUDB_PASSWORD")
                          or _read_secret(os.path.expanduser("~/.pybb/immudb_password")))
    state_dir: str = Field(default_factory=lambda: os.path.expanduser("~/.pybb"))
    # the verifying public key (the copy baked into sig_appr at build time);
    # its fingerprint is every record's committer_fp
    verify_key_path: str = Field(default_factory=lambda: os.environ.get(
        "PYBB_VERIFY_KEY",
        os.path.expanduser("~/Claude_workspace/asp-libs/common_files/unsecure_pub_key_dont_use.pem")))
    # PYBB_EVIDENCE_REPO, else the clone path written to <state_dir>/evidence_repo
    evidence_repo: Optional[str] = Field(default_factory=lambda: os.environ.get("PYBB_EVIDENCE_REPO")
                                         or _read_secret(os.path.expanduser("~/.pybb/evidence_repo")) or None)
    # where provisioning bundles live (<golden_root>/_bundles/<pid>/)
    golden_root: str = Field(default_factory=lambda: os.environ.get("PYBB_GOLDEN_ROOT", "golden"))
    fail_open: bool = False
    min_assurance: AssuranceLevel = "signed+nonce"
    assurance_exceptions: Dict[str, str] = {}  # protocol_id -> reason
    # plan U.1: which runs' terms are wrapped in `prov`: `always` (default),
    # `episode` (the first run of each predicate instance), `manual` (only
    # runs that demand it), `interval:<seconds>` (when this writer's last
    # wrapped run is older). Read off the package, never stored; unwrapped
    # runs still archive their request.
    prov: str = "always"
    blob_dir: str = "blobs"  # under state_dir: content-addressed canonical request files
    appraiser_id: Optional[str] = None  # None: load or create under state_dir
    # bundle shapes (plan M): `split` (two runs; appraisal now or later) or
    # `combined` (one run; same two artifacts); per protocol, else the default
    default_shape: str = Field(default_factory=lambda: os.environ.get("PYBB_BUNDLE_SHAPE", "split"))
    shapes: Dict[str, str] = {}  # protocol_id -> shape

    def shape_for(self, protocol_id: str) -> str:
        return self.shapes.get(protocol_id, self.default_shape)


def load_appraiser_id(state_dir: str) -> str:
    """
    The opaque, stable id of this pybb installation (plan I.1): random,
    created once under state_dir, never a hostname or username.
    """
    path = Path(state_dir) / "appraiser_id"
    if path.is_file():
        value = path.read_text().strip()
        if value:
            return value
    path.parent.mkdir(parents=True, exist_ok=True)
    value = "ap-" + secrets.token_hex(4)
    path.write_text(value + "\n")
    return value


def pybb_version() -> str:
    try:
        from importlib.metadata import version

        return version("pybb")
    except Exception:
        return "0.0.0"


# ── ledger interface ─────────────────────────────────────────────────────────


class Receipt(BaseModel):
    tx: int
    keys: List[str]
    verified: bool = False  # client-side proof checked (immudb); FileLedger: chain ok


class Ledger(ABC):
    """The ledger interface (plan K). Every write is append-only; the only key
    the appraiser ever writes twice is a `challenge` bundle's (section G)."""

    @abstractmethod
    def exists(self, key: str) -> bool: ...

    @abstractmethod
    def get_record(self, key: str) -> Optional[Any]: ...

    @abstractmethod
    def _write_batch(self, records: List[Any]) -> Receipt: ...

    @abstractmethod
    def history(self) -> Iterator[Tuple[int, str, Any]]:
        """Every (tx, key, record) in transaction order."""

    def scan_prefix(self, prefix: str) -> Dict[str, Any]:
        """Latest record per key under `prefix`; backends override with a
        real prefix scan."""
        out: Dict[str, Any] = {}
        for _tx, key, rec in self.history():
            if key.startswith(prefix):
                out[key] = rec
        return out

    def journal(self, since_tx: int = 0) -> Iterator[dict]:
        """Journal lines (plan H.1) for txs after `since_tx`, in order:
        `{tx, ts, db, keys: {key: content_sha256}}`."""
        current: Optional[dict] = None
        for tx, key, rec in self.history():
            if tx <= since_tx:
                continue
            if current is None or current["tx"] != tx:
                if current is not None:
                    yield current
                current = {"tx": tx, "ts": "", "db": self.db_name(), "keys": {}}
            current["keys"][key] = rec.content_sha256()
        if current is not None:
            yield current

    def db_name(self) -> str:
        return "ledger"

    def state(self) -> dict:
        """The backend's current head: `{kind, db, tx_id, tx_hash_hex}`."""
        raise NotImplementedError

    # -- writes ---------------------------------------------------------------

    def commit_bundles(self, bundles: List[BundleRecord]) -> Receipt:
        """
        One batch for one or more bundles (plan K.3): a live run passes its
        measurement and appraisal together; a later appraisal passes one.
        `judged_by` pointers are added for every appraisal input. Refused
        when any bundle key already exists (the uniqueness rule — each
        bundle's own nonce), when an appraisal's input is neither in the
        ledger nor in this batch, or when records disagree.
        """
        if not bundles:
            raise LedgerError("empty batch")
        keys = [key_for(b) for b in bundles]
        if len(set(keys)) != len(keys):
            raise LedgerError("commit_bundles: duplicate bundle in one batch")
        for b, k in zip(bundles, keys):
            if self.exists(k):
                if b.role == "challenge":
                    continue  # versions of a challenge are allowed (section G)
                raise DuplicateNonceError(f"duplicate bundle {b.key_id}")
        in_batch = set(k.split("/", 1)[1] for k in keys)
        pointers: List[JudgedByRecord] = []
        for b in bundles:
            for inp in b.inputs or []:
                if inp.bid not in in_batch and not self.exists(f"bundle/{inp.bid}"):
                    raise LedgerError(f"commit_bundles: input bundle {inp.bid} is not in the ledger")
                if b.role == "appraisal":
                    pointers.append(JudgedByRecord(bid=inp.bid, appraisal_bid=b.key_id,
                                                   committer_fp=b.committer_fp,
                                                   pybb_version=b.pybb_version,
                                                   appraiser_id=b.appraiser_id))
            for g in b.golden_provenance or []:  # plan P.11: a ref must be a key the ledger holds
                if g.ref and not (g.ref.startswith("bundle/") and g.ref[7:] in in_batch) and not self.exists(g.ref):
                    raise LedgerError(f"commit_bundles: golden_provenance ref {g.ref} is not in the ledger")
        return self._write_batch([*bundles, *pointers])

    def commit_mirror(self, mirror: MirrorRecord) -> Receipt:
        if self.exists(key_for(mirror)):
            raise LedgerError(f"mirror record for {mirror.store} at tx {mirror.state_tx} already exists")
        return self._write_batch([mirror])

    def commit_restore(self, restore: RestoreRecord) -> Receipt:
        return self._write_batch([restore])

    def commit_blessing(self, blessing: BlessingRecord) -> Receipt:
        """One blessing per bundle (plan U.3); the bundle must be a
        measurement bundle already in the ledger."""
        rec = self.get_record(f"bundle/{blessing.bundle_bid}")
        if not isinstance(rec, BundleRecord) or rec.role != "measurement":
            raise LedgerError(f"{blessing.bundle_bid} is not a measurement bundle in the ledger")
        if self.exists(key_for(blessing)):
            raise LedgerError(f"bundle {blessing.bundle_bid} is already blessed")
        return self._write_batch([blessing])

    def blessing_of(self, bundle_bid: str) -> Optional[BlessingRecord]:
        rec = self.get_record(f"blessing/{bundle_bid}")
        return rec if isinstance(rec, BlessingRecord) else None

    # -- reads ----------------------------------------------------------------

    def get(self, bid: str) -> BundleRecord:
        rec = self.get_record(f"bundle/{bid}")
        if not isinstance(rec, BundleRecord):
            raise LedgerError(f"bundle {bid} is not in the ledger")
        return rec

    def tx_of(self, key: str) -> Optional[int]:
        """The transaction that wrote `key`'s current value, when the backend
        exposes it."""
        return None

    def appraisals_of(self, bid: str) -> List[BundleRecord]:
        """Every appraisal bundle whose input is `bid`, in ledger order (a
        prefix scan returns key order, so the pointers' tx ids sort them)."""
        pointers = self.scan_prefix(f"judged_by/{bid}/")
        out: List[BundleRecord] = []
        for key in sorted(pointers, key=lambda k: (self.tx_of(k) or 0, getattr(pointers[k], "created_at", ""), k)):
            rec = self.get_record(f"bundle/{key.rsplit('/', 1)[1]}")
            if isinstance(rec, BundleRecord):
                out.append(rec)
        return out

    def latest_mirror(self, store: str) -> Optional[MirrorRecord]:
        hits = self.scan_prefix(f"mirror/{store_slug(store)}/")
        if not hits:
            return None
        rec = hits[max(hits)]
        return rec if isinstance(rec, MirrorRecord) else None

    def records(self, kind: Optional[str] = None, protocol_id: Optional[str] = None,
                role: Optional[str] = None) -> Iterator[Any]:
        for _tx, _key, rec in self.history():
            if kind and rec.kind != kind:
                continue
            if protocol_id and getattr(rec, "protocol_id", None) != protocol_id:
                continue
            if role and getattr(rec, "role", None) != role:
                continue
            yield rec

    def bundles(self, protocol_id: Optional[str] = None, role: Optional[str] = None) -> List[BundleRecord]:
        return [r for r in self.records(kind="bundle", protocol_id=protocol_id, role=role)
                if isinstance(r, BundleRecord)]


# ── FileLedger: JSONL hash chain ─────────────────────────────────────────────


class FileLedger(Ledger):
    """
    Append-only JSONL ledger with a hash chain: each line is one
    transaction `{tx, ts, prev, entries:[{key, value, content_sha256}], hash}`
    with `hash = sha256(prev || canonical({tx, ts, entries}))`. Values are
    the records' canonical JSON strings, so a reader can verify any value
    against its content hash exactly as with the immudb journal.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._txs: List[dict] = []
        self._latest: Dict[str, Tuple[int, dict]] = {}
        if self.path.exists():
            self._load()

    # -- chain ----------------------------------------------------------------

    @staticmethod
    def _tx_hash(prev: str, tx: int, ts: str, entries: List[dict]) -> str:
        body = canonical_json({"tx": tx, "ts": ts, "entries": entries})
        return sha256_hex(prev.encode("ascii") + body)

    def _load(self) -> None:
        prev = GENESIS
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    tx = json.loads(line)
                except json.JSONDecodeError as e:
                    raise LedgerIntegrityError(f"{self.path}:{lineno}: not JSON ({e})")
                expected = self._tx_hash(prev, tx["tx"], tx["ts"], tx["entries"])
                if tx.get("prev") != prev or tx.get("hash") != expected:
                    raise LedgerIntegrityError(
                        f"{self.path}:{lineno}: chain broken at tx {tx.get('tx')}")
                if tx["tx"] != len(self._txs) + 1:
                    raise LedgerIntegrityError(
                        f"{self.path}:{lineno}: tx numbering gap at {tx['tx']}")
                for e in tx["entries"]:
                    if sha256_hex(e["value"].encode("utf-8")) != e["content_sha256"]:
                        raise LedgerIntegrityError(
                            f"{self.path}:{lineno}: value of {e['key']} does not match its hash")
                self._index(tx)
                prev = tx["hash"]

    def _index(self, tx: dict) -> None:
        self._txs.append(tx)
        for e in tx["entries"]:
            self._latest[e["key"]] = (tx["tx"], json.loads(e["value"]))

    def verify_chain(self) -> int:
        """Re-read the file and verify every link; returns the tx count."""
        fresh = FileLedger.__new__(FileLedger)
        fresh.path, fresh._txs, fresh._latest = self.path, [], {}
        if self.path.exists():
            fresh._load()
        return len(fresh._txs)

    # -- Ledger ---------------------------------------------------------------

    def exists(self, key: str) -> bool:
        return key in self._latest

    def get_record(self, key: str) -> Optional[LedgerRecord]:
        hit = self._latest.get(key)
        return parse_record(hit[1]) if hit else None

    def tx_of(self, key: str) -> Optional[int]:
        hit = self._latest.get(key)
        return hit[0] if hit else None

    def _write_batch(self, records: List[LedgerRecord]) -> Receipt:
        if not records:
            raise LedgerError("empty batch")
        entries = []
        for rec in records:
            value = rec.canonical().decode("utf-8")
            entries.append({"key": key_for(rec), "value": value,
                            "content_sha256": sha256_hex(value.encode("utf-8"))})
        prev = self._txs[-1]["hash"] if self._txs else GENESIS
        tx_no = len(self._txs) + 1
        ts = utc_now()
        tx = {"tx": tx_no, "ts": ts, "prev": prev, "entries": entries,
              "hash": self._tx_hash(prev, tx_no, ts, entries)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(tx, separators=(",", ":"), ensure_ascii=False) + "\n")
        self._index(tx)
        return Receipt(tx=tx_no, keys=[e["key"] for e in entries], verified=True)

    def history(self) -> Iterator[Tuple[int, str, LedgerRecord]]:
        for tx in self._txs:
            for e in tx["entries"]:
                yield tx["tx"], e["key"], parse_record(json.loads(e["value"]))

    def journal(self, since_tx: int = 0) -> Iterator[dict]:
        for tx in self._txs:
            if tx["tx"] > since_tx:
                yield {"tx": tx["tx"], "ts": tx["ts"], "db": self.db_name(),
                       "keys": {e["key"]: e["content_sha256"] for e in tx["entries"]}}

    def db_name(self) -> str:
        return self.path.stem

    def state(self) -> dict:
        return {"kind": "file", "db": self.db_name(), "tx_id": len(self._txs),
                "tx_hash_hex": self._txs[-1]["hash"] if self._txs else GENESIS}

    def __len__(self) -> int:
        return len(self._txs)
