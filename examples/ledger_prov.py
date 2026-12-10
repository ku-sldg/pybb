"""
Operator commands for provenance on the ledger (docs/ledger_plan.md, section U).

    python examples/ledger_prov.py show <bid> | --latest <protocol_id>
    python examples/ledger_prov.py bless <bid> [--note "..."]
    python examples/ledger_prov.py verify <bid> | --latest <protocol_id> [--against <blessing key | bid>]
    python examples/ledger_prov.py reproduce <bid> | --latest <protocol_id>
    python examples/ledger_prov.py list [<protocol_id>]

Every run pybb makes under the `prov` policy carries, under its signature,
the CVM's digests of its own executable, its version, the four inputs it
parsed and every ASP binary it ran. `show` prints them for one bundle.
`bless` names a measurement bundle as the reference later runs of its
protocol are judged against (by the CVM, inside the live appraisal).
`verify` is the reader's comparison, slot by slot, with the reference; for
an appraisal bundle it also checks that the goldens pybb handed the CVM were
the reference's values (bound by the appraisal's own signature when that run
was wrapped, by the ledger hash alone under policy `manual`).
`reproduce` is the verifier's own check: it fetches the bundle's four
archived input blobs, has THIS machine's CVM reprint them with their
digests, and compares with the blobs and the package's `input:*` slots.
`list` prints the measurement bundles that carry provenance, and which are
blessed.

Backend: --ledger FILE for a FileLedger, otherwise immudb from the
environment (db PYBB_IMMUDB_DB, default pybb2).
"""

import argparse
import sys
from pathlib import Path

from pybb.attestation import CvmSubprocessClient, FileLedger
from pybb.attestation.ledger import BundleRecord, LedgerConfig
from pybb.attestation.ledger_prov import bless, blessings, prov_view_of, reproduce, verify_prov

REPO = Path(__file__).parent.parent


def open_ledger(args, config):
    if args.ledger:
        return FileLedger(args.ledger)
    from pybb.attestation import ImmudbLedger

    return ImmudbLedger(config)


def short(bid: str) -> str:
    return bid[:16] + "…" if bid else "-"


def _latest(ledger, args) -> str:
    bid = args.bid
    if not bid and args.latest:
        latest = ""
        for rec in ledger.bundles(protocol_id=args.latest, role="measurement"):
            if rec.created_at >= latest:
                latest, bid = rec.created_at, rec.key_id
    return bid or ""


def describe(ledger, config, bid: str, client=None) -> None:
    b = ledger.get(bid)
    print(f"bundle/{b.key_id}  role={b.role} protocol={b.protocol_id} writer={b.appraiser_id} at {b.created_at}")
    view = prov_view_of(ledger, b, config)
    if view is None:
        print("  no provenance")
        return
    print(f"  cvm={view.cvm_version}")
    for k in ("self", "version"):
        print(f"  {k:22s} {view.values.get(k, '')}")
    for k, v in sorted(view.inputs.items()):
        print(f"  {k:22s} {v}")
    for k, v in sorted(view.asps.items()):
        n = view.occurrences.get(f"asp:{k}", 1)
        print(f"  asp:{k:18s} {v}{'  x' + str(n) if n > 1 else ''}")
    if view.conflicts:
        print(f"  CONFLICTS (differing digests within the run): {view.conflicts}")
    if b.role == "measurement":
        bl = ledger.blessing_of(b.key_id)
        print(f"  blessed: {bl.created_at + (' (' + bl.note + ')' if bl.note else '') if bl else 'no'}")
    v = verify_prov(ledger, config, b, client)
    print(f"  reference: {v.reference or '-'}{'  (blessing)' if v.blessed else ''}  "
          f"{'equal' if v else 'DIFFER ' + ', '.join(v.differ) if v.differ else 'PROBLEMS'}")
    for p in v.problems:
        print(f"    - {p}")
    print_goldens(v)


def print_goldens(v) -> None:
    """An appraisal's goldens: did pybb hand the CVM the reference's values?"""
    g = v.goldens
    if g is None:
        return
    state = "equal" if g else "DIFFER " + ", ".join(g.differ + g.unstated) if (g.differ or g.unstated) else "PROBLEMS"
    print(f"  goldens used ({len(g.used)}): {state}; bound by {'the appraisal signature (wrapped run)' if g.binding == 'signed' else 'the ledger hash only (unwrapped run)'}")
    for k in sorted(g.used):
        tag = "equal" if g.equal.get(k) else "DIFFER" if k in g.equal else "unverified" if k in g.unverified else "UNSTATED"
        print(f"    {k:22s} {tag:10s} {g.used[k]}")
    for p in g.problems:
        print(f"    - {p}")


def cmd_show(args, ledger, config) -> int:
    bid = _latest(ledger, args)
    if not bid:
        print("show: give a bid or --latest PROTOCOL_ID")
        return 2
    describe(ledger, config, bid, CvmSubprocessClient())
    return 0


def cmd_bless(args, ledger, config) -> int:
    rec = bless(ledger, config, args.bid, note=args.note or "")
    print(f"blessing/{rec.bundle_bid}")
    return 0


def cmd_verify(args, ledger, config) -> int:
    bid = _latest(ledger, args)
    if not bid:
        print("verify: give a bid or --latest PROTOCOL_ID")
        return 2
    v = verify_prov(ledger, config, ledger.get(bid), CvmSubprocessClient(), against=args.against)
    if not v.prov:
        print("no provenance:", "; ".join(v.problems))
        return 1
    print(f"reference {v.reference or '-'}{'  (blessing)' if v.blessed else ''}  cvm={v.cvm_version}")
    for k in sorted(v.equal):
        print(f"  {k:22s} {'equal' if v.equal[k] else 'DIFFER'}  {v.values.get(k, '')}")
    for p in v.problems:
        print(f"  - {p}")
    print_goldens(v)
    return 0 if v else 1


def cmd_reproduce(args, ledger, config) -> int:
    bid = _latest(ledger, args)
    if not bid:
        print("reproduce: give a bid or --latest PROTOCOL_ID")
        return 2
    r = reproduce(CvmSubprocessClient(), ledger, config, ledger.get(bid))
    if r.error:
        print("ERROR:", r.error)
        return 1
    for k in sorted(r.theirs):
        print(f"  {k:16s} theirs {r.theirs[k]}  mine {r.mine.get(k, '-')}  "
              f"{'equal' if r.equal.get(k) else 'DIFFER'}  line {'reprints' if r.lines_equal.get(k) else 'DIFFERS'}")
    print("same inputs parsed:", bool(r))
    return 0 if r else 1


def cmd_list(args, ledger, config) -> int:
    blessed = {b.bundle_bid: key for _tx, key, b in blessings(ledger)}
    for tx, _key, rec in ledger.history():
        if not (isinstance(rec, BundleRecord) and rec.role == "measurement"):
            continue
        if args.protocol_id and rec.protocol_id != args.protocol_id:
            continue
        view = prov_view_of(ledger, rec, config)
        if view is None:
            continue
        print(f"tx {tx:>5}  {short(rec.key_id)}  {rec.protocol_id:40s} cvm={view.cvm_version} "
              f"self={view.values.get('self', '')[:12]}… asps={len(view.asps)} writer={rec.appraiser_id}"
              f"{'  BLESSED' if rec.key_id in blessed else ''}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ledger", help="FileLedger path (default: immudb from the environment)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("show", help="a bundle's provenance slots and how they compare with the reference")
    s.add_argument("bid", nargs="?")
    s.add_argument("--latest", metavar="PROTOCOL_ID")
    b = sub.add_parser("bless", help="approve a measurement bundle as its protocol's reference")
    b.add_argument("bid")
    b.add_argument("--note")
    v = sub.add_parser("verify", help="compare a bundle's slots with the reference")
    v.add_argument("bid", nargs="?")
    v.add_argument("--latest", metavar="PROTOCOL_ID")
    v.add_argument("--against")
    rp = sub.add_parser("reproduce", help="reprint and re-digest a bundle's archived inputs on this CVM")
    rp.add_argument("bid", nargs="?")
    rp.add_argument("--latest", metavar="PROTOCOL_ID")
    ls = sub.add_parser("list", help="measurement bundles with provenance, and blessings")
    ls.add_argument("protocol_id", nargs="?")
    args = ap.parse_args()
    config = LedgerConfig()
    ledger = open_ledger(args, config)
    return {"show": cmd_show, "bless": cmd_bless, "verify": cmd_verify,
            "reproduce": cmd_reproduce, "list": cmd_list}[args.cmd](args, ledger, config)


if __name__ == "__main__":
    sys.exit(main())
