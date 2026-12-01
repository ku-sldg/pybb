"""
Operator commands for CVM self-certification (docs/ledger_plan.md, section T).

    python examples/ledger_cert.py certify <protocol_id>... | --all [--constructor measure|appraise|combined] [--bless] [--note "..."]
    python examples/ledger_cert.py bless <cert bid> [--note "..."]
    python examples/ledger_cert.py audit <cert bid> [--against <blessing key | cert bid>]
    python examples/ledger_cert.py show <bid> | --latest <protocol_id>
    python examples/ledger_cert.py reproduce <bid> | --latest <protocol_id>
    python examples/ledger_cert.py list
    python examples/ledger_cert.py catalog

`certify` sends the CVM a `SELFCERT` request over the protocol's request
(the term it would run under `--constructor`, default `measure`): the CVM
digests its own executable, every ASP binary the manifest names, and the
parsed term, session and manifest, signs, and the package lands as a `cert`
bundle. Nothing is run; nothing is hashed by pybb. The same stack and inputs
give the same bundle, so repeating it records nothing new. pybb also writes
one on its own whenever a certified run's six slots match no cert bundle it
holds (T.6), so `certify` is for registering a configuration ahead of time
or re-describing a rebuilt stack in detail; `bless` says which one you trust.

`show` prints, for a run bundle, the six slots the CVM certified and the
cert bundles they equal (T.7). `reproduce` is the verifier's own check: it
fetches the bundle's archived request (term, session, manifest as sent),
runs `SELFCERT` over it on THIS machine's CVM and compares the six slots —
equal inputs mean the same request was parsed, equal stack/self/version
mean the same installation. `catalog` prints what the CVM release can
certify (`cvm --sidecar_catalog`).

Backend: --ledger FILE for a FileLedger, otherwise immudb from the
environment (db PYBB_IMMUDB_DB, default pybb2). Protocol dirs are looked up
under tests/fixtures/<protocol_id>.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from pybb.attestation import CvmSubprocessClient, FileLedger, ProtocolDir
from pybb.attestation.ledger import LedgerConfig
from pybb.attestation.ledger_cert import bless, blessings, cert_bundles, cert_view_of, certify, reproduce_cert, verify_cert
from pybb.attestation.ledger_runs import (
    appraisal_request,
    appraise_bundle,
    archiver,
    combined_request,
    ledger_protocol,
    measurement_request,
    shaped_protocol,
)

REPO = Path(__file__).parent.parent
FIXTURES = REPO / "tests" / "fixtures"


def open_ledger(args, config):
    if args.ledger:
        return FileLedger(args.ledger)
    from pybb.attestation import ImmudbLedger

    return ImmudbLedger(config)


def all_protocol_ids() -> list:
    return sorted(p.name for p in FIXTURES.iterdir() if (p / "session.json").is_file())


def short(bid: str) -> str:
    return bid[:16] + "…" if bid else "-"


def request_for(protocol: ProtocolDir, constructor: str) -> tuple:
    """(ledger protocol, the request a run of `constructor` would send)."""
    if constructor == "combined":
        lp = shaped_protocol(protocol, "combined")
        return lp, combined_request(lp)
    lp = ledger_protocol(protocol)
    if constructor == "appraise":
        return lp, appraisal_request(lp, [{"RawEv": []}, {"EvidenceT_CONSTRUCTOR": "mt_evt"}])
    return lp, measurement_request(lp)


def cmd_certify(args, ledger, config) -> int:
    client = CvmSubprocessClient()
    archive = archiver(args.archive_dir)
    pids = all_protocol_ids() if args.all else args.protocol_ids
    if not pids:
        print("certify: give protocol ids or --all")
        return 2
    rc = 0
    for pid in pids:
        proto_dir = FIXTURES / pid
        if not (proto_dir / "session.json").is_file():
            print(f"{pid}: no protocol dir at {proto_dir}")
            rc = 1
            continue
        lp, req = request_for(ProtocolDir.load(str(proto_dir)), args.constructor)
        r = certify(client, lp, ledger, config, req, archive=archive, constructor=args.constructor)
        if not r:
            print(f"{pid}: ERROR {r.error}")
            rc = 1
            continue
        print(f"{pid}: cert bundle {r.ledger_ref} ({'new' if r.created else 'already recorded'}) "
              f"cvm={r.cvm_version} stack={r.values['stack']} binaries={r.detail}")
        if args.bless:
            if ledger.blessing_of(r.bid) is None:
                b = bless(ledger, config, r.bid, note=args.note or "")
                print(f"  blessed: blessing/{b.cert_bid}")
            else:
                print("  already blessed")
    return rc


def cmd_bless(args, ledger, config) -> int:
    rec = bless(ledger, config, args.bid, note=args.note or "")
    print(f"blessing/{rec.cert_bid}")
    return 0


def cmd_audit(args, ledger, config) -> int:
    rep = appraise_bundle(CvmSubprocessClient(), None, ledger, config, args.bid,
                          archive=archiver(args.archive_dir), against=args.against)
    if rep.error:
        print("ERROR:", rep.error)
        return 1
    print(f"recorded as {rep.ledger_ref}: passed={rep.passed} signature_ok={rep.signature_ok} "
          f"nonce_wellformed={rep.nonce_wellformed}")
    for g in rep.golden_provenance:
        print(f"  goldens from {g.source}{' ' + g.ref if g.ref else ''}")
    for c in rep.components:
        label = c.targ_id or (c.args or {}).get("filepath") or (c.args or {}).get("input") or c.target_asp
        print(f"  {c.appr_asp:18s} over {c.target_asp:14s} {str(label):60s} {'pass' if c.passed else 'FAIL ' + c.reason}")
    return 0 if rep.passed else 1


def describe(ledger, config, bid: str) -> None:
    b = ledger.get(bid)
    print(f"bundle/{b.key_id}  role={b.role} protocol={b.protocol_id} writer={b.appraiser_id} at {b.created_at}")
    view = cert_view_of(ledger, b, config)
    if view is None:
        print("  not certified")
    else:
        for k, v in view.six.items():
            print(f"  {k:12s} {v}")
        if view.detail:
            print(f"  cvm={view.cvm_version}  binaries measured={len(view.detail)}")
            for path, d in sorted(view.detail.items()):
                print(f"    {d}  {path[5:]}")
    if b.role == "cert":
        bl = ledger.blessing_of(b.key_id)
        print(f"  blessed: {bl.created_at + (' (' + bl.note + ')' if bl.note else '') if bl else 'no'}")
        return
    v = verify_cert(ledger, config, b)
    print(f"  cert check: {'ok' if v else 'PROBLEMS'}  stack certs={[short(x) for x in v.stack_certs]} "
          f"input certs={[short(x) for x in v.input_certs]} blessed={v.blessed}"
          f"{' latest blessing matches=' + str(v.stack_blessed_latest) if v.stack_blessed_latest is not None else ''}"
          f"{' inferred=' + short(v.inferred_cert) if v.inferred_cert else ''}")
    for p in v.problems:
        print(f"    - {p}")


def cmd_show(args, ledger, config) -> int:
    bid = args.bid
    if not bid and args.latest:
        latest = ""
        for rec in ledger.bundles(protocol_id=args.latest, role="measurement"):
            if rec.created_at >= latest:
                latest, bid = rec.created_at, rec.key_id
    if not bid:
        print("show: give a bid or --latest PROTOCOL_ID")
        return 2
    describe(ledger, config, bid)
    return 0


def _latest(ledger, args) -> str:
    bid = args.bid
    if not bid and args.latest:
        latest = ""
        for rec in ledger.bundles(protocol_id=args.latest, role="measurement"):
            if rec.created_at >= latest:
                latest, bid = rec.created_at, rec.key_id
    return bid or ""


def cmd_reproduce(args, ledger, config) -> int:
    bid = _latest(ledger, args)
    if not bid:
        print("reproduce: give a bid or --latest PROTOCOL_ID")
        return 2
    r = reproduce_cert(CvmSubprocessClient(), ledger, config, ledger.get(bid))
    if r.error:
        print("ERROR:", r.error)
        return 1
    for k in r.theirs:
        print(f"  {k:12s} theirs {r.theirs[k]}  mine {r.mine.get(k, '-')}  {'equal' if r.equal.get(k) else 'DIFFER'}")
    print("same request parsed:", all(r.equal[k] for k in ("in:term", "in:session", "in:manifest")),
          "| same installation:", all(r.equal[k] for k in ("stack", "self", "version")))
    return 0 if r else 1


def cmd_list(args, ledger, config) -> int:
    blessed = {b.cert_bid: key for _tx, key, b in blessings(ledger)}
    for tx, rec in cert_bundles(ledger):
        view = cert_view_of(ledger, rec, config)
        stack = view.values.get("stack", "?") if view else "?"
        ver = view.cvm_version if view else "?"
        print(f"tx {tx:>5}  cert {short(rec.key_id)}  {rec.protocol_id:40s} {rec.constructor or '-':10s} "
              f"cvm={ver} stack={stack} writer={rec.appraiser_id}{'  BLESSED' if rec.key_id in blessed else ''}")
    return 0


def cmd_catalog(args, ledger, config) -> int:
    from pybb.attestation.client import CvmConfig

    out = subprocess.run([CvmConfig().cvm_binary, "--sidecar_catalog"], capture_output=True, text=True, timeout=30)
    print(json.dumps(json.loads(out.stdout.strip().splitlines()[-1]), indent=2) if out.stdout.strip() else out.stderr)
    return out.returncode


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ledger", help="FileLedger path (default: immudb from the environment)")
    ap.add_argument("--archive-dir", default=str(REPO / "evidence"), help="where packages are archived")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("certify", help="have the CVM certify itself for a protocol's request")
    c.add_argument("protocol_ids", nargs="*")
    c.add_argument("--all", action="store_true")
    c.add_argument("--constructor", default="measure", choices=("measure", "appraise", "combined"))
    c.add_argument("--bless", action="store_true")
    c.add_argument("--note")
    b = sub.add_parser("bless", help="approve a cert bundle")
    b.add_argument("bid")
    b.add_argument("--note")
    a = sub.add_parser("audit", help="appraise a cert bundle inside the CVM against a blessing")
    a.add_argument("bid")
    a.add_argument("--against")
    s = sub.add_parser("show", help="a bundle's certified slots and the cert bundles they equal")
    s.add_argument("bid", nargs="?")
    s.add_argument("--latest", metavar="PROTOCOL_ID")
    rp = sub.add_parser("reproduce", help="SELFCERT over a bundle's archived request on this CVM; compare the six slots")
    rp.add_argument("bid", nargs="?")
    rp.add_argument("--latest", metavar="PROTOCOL_ID")
    sub.add_parser("list", help="cert bundles and blessings")
    sub.add_parser("catalog", help="what this CVM release can certify")
    args = ap.parse_args()
    config = LedgerConfig()
    ledger = None if args.cmd == "catalog" else open_ledger(args, config)
    return {"certify": cmd_certify, "bless": cmd_bless, "audit": cmd_audit, "show": cmd_show,
            "reproduce": cmd_reproduce, "list": cmd_list, "catalog": cmd_catalog}[args.cmd](args, ledger, config)


if __name__ == "__main__":
    sys.exit(main())
