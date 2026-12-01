"""Fakes for the CVM's certification responses (docs/ledger_plan.md, section T).

The real shapes come from cvm/docs/self_certification_plan.md: a
`RUN_CERTIFIED` package is `asp_evt sig (split_evt BRANCH T)` with RawEv
`[sig, stack, in:term, in:session, in:manifest, self, version, ...T]`; a
`SELFCERT` package is `asp_evt sig BRANCH` with per-file `cvm:hashfile`
digests beneath the six slots. These fakes wrap canned real packages in
that envelope with deterministic stand-in digests, so the ledger flows can
be exercised without a CVM; the real-CVM path is tests/test_integration_ledger.py.
"""

import base64
import copy
import hashlib
import json
from typing import Dict, List, Optional

from pybb.attestation.client import AttestationClient, ProtocolDir
from pybb.attestation.ledger import ACTION_RUN_CERTIFIED, ACTION_SELFCERT, canonical_json

MT = {"EvidenceT_CONSTRUCTOR": "mt_evt"}
FAKE_VERSION = "0.6.0"


def b64sha(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _asp_evt(plc: str, asp_id: str, args: dict, sub: dict) -> dict:
    return {"EvidenceT_CONSTRUCTOR": "asp_evt", "EvidenceT_BODY": [plc, {"ASP_ID": asp_id, "ASP_ARGS": args}, sub]}


def fake_stack(asp_paths: List[str]) -> Dict[str, str]:
    """Per-file digests and the stack digest the CVM would compute for these
    binaries (sha256 over the per-file sha256s, ascending by path)."""
    files = {p: b64sha(open(p, "rb").read()) for p in sorted(asp_paths)}
    stack = b64sha(b"".join(base64.b64decode(files[p]) for p in sorted(files)))
    return {"stack": stack, **{f"file:{p}": d for p, d in files.items()}}


def six_for(request: dict, manifest: dict, stack: str, self_digest: str) -> Dict[str, str]:
    """The six slots a certified run of `request` would carry (stand-in
    digests: sha256 of canonical JSON, which is NOT the CVM's printer)."""
    return {"stack": stack,
            "in:term": b64sha(canonical_json(request["TERM"])),
            "in:session": b64sha(canonical_json(request["ATTESTATION_SESSION"])),
            "in:manifest": b64sha(canonical_json(manifest)),
            "self": self_digest,
            "version": base64.b64encode(FAKE_VERSION.encode()).decode()}


def branch_type(plc: str, six: Dict[str, str], detail: Optional[Dict[str, str]] = None) -> dict:
    """BRANCH's evidence type, outermost first: stack, in:term, in:session,
    in:manifest, self, version, then (SELFCERT) one cvm:hashfile per file."""
    et = MT
    for path in sorted(detail or {}, reverse=True):  # ascending in RawEv = deepest first
        et = _asp_evt(plc, "cvm:hashfile", {"filepath": path[5:]}, et)
    et = _asp_evt(plc, "cvm:version", {}, et)
    et = _asp_evt(plc, "cvm:self", {}, et)
    for name in ("manifest", "session", "term"):
        et = _asp_evt(plc, "cvm:input", {"input": name}, et)
    return _asp_evt(plc, "cvm:stack", {}, et)


def branch_raw(six: Dict[str, str], detail: Optional[Dict[str, str]] = None) -> List[str]:
    slots = [six[k] for k in ("stack", "in:term", "in:session", "in:manifest", "self", "version")]
    return slots + [detail[p] for p in sorted(detail or {})]


def certified_response(plain: dict, six: Dict[str, str], plc: str = "P0") -> dict:
    """Wrap a plain RUN response as the CVM's RUN_CERTIFIED response."""
    t_raw, t_et = plain["PAYLOAD"][0]["RawEv"], plain["PAYLOAD"][1]
    sig = base64.b64encode(hashlib.sha256(b"fake-outer-sig" + json.dumps(six, sort_keys=True).encode()).digest() * 8).decode()
    cert_raw, cert_et = branch_raw(six), branch_type(plc, six)
    whole = [{"RawEv": [sig] + cert_raw + t_raw},
             _asp_evt(plc, "sig", {}, {"EvidenceT_CONSTRUCTOR": "split_evt", "EvidenceT_BODY": [cert_et, t_et]})]
    return {"TYPE": "RESPONSE", "ACTION": ACTION_RUN_CERTIFIED, "SUCCESS": True, "PAYLOAD": whole,
            "CERT": [{"RawEv": cert_raw}, cert_et], "PROTOCOL": [{"RawEv": t_raw}, t_et]}


def selfcert_response(six: Dict[str, str], detail: Dict[str, str], plc: str = "P0") -> dict:
    sig = base64.b64encode(hashlib.sha256(b"fake-selfcert-sig" + json.dumps(six, sort_keys=True).encode()
                                         + json.dumps(detail, sort_keys=True).encode()).digest() * 8).decode()
    cert_raw, cert_et = branch_raw(six, detail), branch_type(plc, six, detail)
    return {"TYPE": "RESPONSE", "ACTION": ACTION_SELFCERT, "SUCCESS": True,
            "PAYLOAD": [{"RawEv": [sig] + cert_raw}, _asp_evt(plc, "sig", {}, cert_et)],
            "CERT": [{"RawEv": cert_raw}, cert_et], "PROTOCOL": [{"RawEv": []}, MT]}


class CertClient(AttestationClient):
    """A canned client (plain RUN packages from `inner`) that answers
    RUN_CERTIFIED with the certified envelope and SELFCERT with a cert
    package, over a fake installation of `asp_paths` binaries."""

    def __init__(self, inner: AttestationClient, asp_paths: List[str], self_digest: str = "c" * 43 + "="):
        self.inner, self.asp_paths, self.self_digest = inner, list(asp_paths), self_digest
        self.requests: List[dict] = []

    def stack_values(self) -> Dict[str, str]:
        return fake_stack(self.asp_paths)

    def six(self, request: dict, manifest: dict) -> Dict[str, str]:
        return six_for(request, manifest, self.stack_values()["stack"], self.self_digest)

    def run_protocol(self, protocol: ProtocolDir) -> dict:
        req = protocol.prebuilt_request
        assert req is not None
        self.requests.append(req)
        action = req.get("ACTION", "RUN")
        plc = req["ATTESTATION_SESSION"].get("Session_Plc", "P0")
        if action == ACTION_SELFCERT:
            sv = self.stack_values()
            return selfcert_response(self.six(req, protocol.manifest), {k: v for k, v in sv.items() if k != "stack"}, plc)
        plain_req = copy.deepcopy(req)
        plain_req["ACTION"] = "RUN"
        plain = self.inner.run_protocol(protocol.model_copy(update={"prebuilt_request": plain_req}))
        if action == ACTION_RUN_CERTIFIED and plain.get("SUCCESS"):
            return certified_response(plain, self.six(req, protocol.manifest), plc)
        return plain
