# Ledger records (schema v4)

The attestation ledger stores one JSON record per key. Records are pydantic
models in `pybb/attestation/ledger.py`, serialized in canonical form (sorted
keys, no whitespace, UTF-8, `null` members omitted); `content_sha256` in the
journal and the SQL mirror is the hash of exactly those bytes. Schema tag:
`pybb-ledger/v4`. Unknown fields are preserved on read, so additions within
v4 do not break older readers. There is no compatibility with earlier
schemas while the design iterates (plan P.9.8, T.10.6): the dev database is
recreated when the schema changes.

Five kinds, five key shapes:

| key | kind | one per |
|---|---|---|
| `bundle/<bid>` (legacy: `bundle/sha256:<blob hash>`) | `bundle` | CVM run output: a measurement, an appraisal, or a provisioning bundle |
| `judged_by/<bid>/<appraisal bid>` | `judged_by` | appraisal, pointing from the bundle it judged |
| `mirror/<store>/<state_tx>` | `mirror` | push to an evidence store |
| `restore/<created_at>` | `restore` | restore of the ledger from a mirror |
| `blessing/<bid>` | `blessing` | operator approval of one measurement bundle as its protocol's provenance reference (plan U.3) |

`bid` is the **bundle id**: the sha256 of the nonce the CVM's `generate_nonce`
ASP drew inside that run. A bundle and its nonce are one thing; a replayed
or duplicated package has a bid the ledger already holds and is refused
(pybb checks, and immudb enforces it with a `keyMustNotExist` precondition
on every `bundle/` key).

## Envelope (every record)

| field | type | description |
|---|---|---|
| `schema` | string | `"pybb-ledger/v4"` |
| `kind` | string | `bundle`, `judged_by`, `mirror`, `restore`, `blessing` |
| `bid` | hex | on bundles: the bundle id (absent on legacy nonce-less bundles); on `judged_by`: the judged bundle |
| `created_at` | RFC 3339 UTC | when pybb built the record (the ledger's own transaction order is authoritative) |
| `committer_fp` | `sha256:<hex>` | fingerprint of the verifying public key pybb trusts |
| `pybb_version` | string | package version that wrote the record |
| `appraiser_id` | string | opaque, stable id of the pybb installation; never a hostname or user name |

## `bundle/<bid>`

What every CVM run produces: a signed package that pybb archived, hashed
and laid out. What the bundle is evidence *of* is its `role` and its
`inputs`.

| field | type | description |
|---|---|---|
| `role` | `measurement`, `appraisal`, `provision` | a measurement of the target system; an appraisal of another bundle; a provisioning bundle (signed golden baseline). Section G's pre-registered challenge will add a role |
| `protocol_id` | string | the protocol configuration the run belongs to (for an appraisal: the protocol it appraises) |
| `response_sha256` | hex | hash of the package's canonical JSON; the stable identity of the evidence |
| `blob` | BlobRef | the archived bytes — the CVM's `PAYLOAD`, the signed whole — hash, size, encoding and every known location |
| `rawev_count` | int | number of RawEv slots |
| `rawev_sha256` | hex | sha256 over the flattened RawEv bytes, which is what the `hashevidence` ASP computes; an appraisal's binding compares to it |
| `nonce` | NonceInfo or absent | the run's nonce: the ASP that drew it and the bytes in clear; absent on legacy nonce-less provisioning bundles |
| `signature` | SignatureInfo or absent | by which ASP the package is signed; absent when it is unsigned. The verifying key is the envelope's `committer_fp` |
| `exception_reason` | string or absent | set only when the run committed below the configured minimum assurance through an explicit exception |
| `error` | string | non-empty on a measurement whose live appraisal run failed (plan N.4): the measurement is recorded alone, with why |
| `shape` | string or absent | the term constructor that produced the package (plan M, N.5): `measure`, `appraise`, `combined`; absent on legacy or foreign bundles. Readers use it to pick the session typing a package lays out under |
| `request` | RequestFiles or absent | the four inputs of the run as the CVM parsed them (plan U.2): the manifest, `ATTESTATION_SESSION`, `TERM` and initial `EVIDENCE`, each archived as a content-addressed `json` blob holding the CVM's canonical printing (`cvm --canonical`). sha256(blob) is the run's `input:*` provenance slot for that input, so anyone reprints the digests with their own CVM or re-runs the protocol. Present on every bundle pybb writes, wrapped in `prov` or not |
| `inputs` | list of InputRef, appraisal only | the bundles this run took as initial evidence: an appraisal names the one bundle it judged |
| `verdict` | Verdict, appraisal only | the reading of this appraisal package |
| `golden_provenance` | list of GoldenProvenance, appraisal only | where the goldens the CVM compared against came from (plan P.11); required and non-empty on every appraisal |
| `provision` | ProvisionInfo, provision only | goldens timestamp and target count |

**Provenance** (plan U; mechanism in cvm/docs/prov_design.md). Under the
configured policy (`LedgerConfig.prov`, default `always`) pybb wraps the
measurement term in Copland `prov`, and the CVM elaborates the wrapper at
intake into measurements of its own: six executor slots first, then the
term with every dispatched ASP `a` replaced by `(meas a) < a`:

```
PAYLOAD RawEv = [ sig, meas(generate_nonce), nonce, input:evidence, input:term, input:session, input:manifest, version, self, meas(hashfile), hashfile, ... ]
```

`self` is the sha256 of the running CVM executable, `version` its release
string, `input:*` the sha256 of the CVM's canonical printing of each input
it parsed, and each `asp:<id>` the sha256 of that ASP's binary taken right
before it ran. All computed and signed by the CVM, none by pybb. Whether a
package carries provenance is a fact of the package (its `prov:*` events),
recorded nowhere else. An appraisal run wraps its appraiser nonce only, after
`APPR` (U.2), so an appraisal package carries the executor slots and
`asp:generate_nonce`.

Validation: `bid == sha256(nonce bytes)`; an appraisal has `inputs` and a
`verdict` and a non-empty `golden_provenance`, no other role carries any of
them. A `golden_provenance` ref must be a key the ledger holds at commit,
like an input.

**Derived, not stored** (plan S.1, U.4). Readings of a bundle are
properties or views, never members: `assurance` (`signed+nonce`, `signed`,
`nonce`, `none`), `freshness` (`post-hoc` when the bundle has a nonce, else
`none`), and **the provenance view** — the `prov:*` values of the archived
package by slot name (`self`, `version`, `input:<which>`, `asp:<id>`), laid
out under the session the run was sent (`ledger.prov_values`,
`ledger_prov.prov_view_of`). The SQL mirror's `assurance`, `prov` and
`cvm_version` columns are computed the same way. Runs carry **no pointer**
to their reference.

### What a run writes

| event | batch |
|---|---|
| live run (two CVM invocations) | `bundle/<mid>` (measurement) + `bundle/<abid>` (appraisal, `inputs=[mid]`) + `judged_by/<mid>/<abid>`, one transaction; before the first `prov` run of a protocol by a writer with no reference for it, one `bundle/<rid>` (a `prov` measurement, nothing judges it) in a transaction of its own (plan U.3) |
| later appraisal of a measurement (`appraise_bundle`), same or different policy | `bundle/<abid2>` (`inputs=[mid]`, `request.session` pinning the policy) + `judged_by/<mid>/<abid2>` |
| appraisal of an appraisal bundle (plan B.6) | `bundle/<abid3>` with `inputs=[abid]` + `judged_by/<abid>/<abid3>` |
| provisioning | `bundle/<bid>` (`provision`; never wrapped) |
| `examples/ledger_prov.py bless <bid>` (operator command) | `blessing/<bid>` |

### What the live appraisal judges

The appraisal run takes the measurement's whole `PAYLOAD` as initial
evidence, so `APPR` judges the measurement's `prov:*` slots beside its
measurements, each by `goldenbytes_appr` against a `golden_b64` pybb puts
into the event's args by slot name. The expectations (plan U.3): every slot
from the **reference**, a `prov` measurement bundle of the same protocol
recorded **before** the run — this writer's latest blessing of one, else
its latest earlier one, else one the CVM measures immediately before the
run. "This run ran the binaries, on the inputs, an earlier run of this
protocol did" is therefore a CVM verdict on the ledger. A package's own
values are never its expectation: a stored package whose writer has no
earlier reference fails closed unless `--against` names one, and a slot the
reference does not know (a binary it never ran) gets a value that cannot
match. A rebuilt ASP binary or CVM fails the next run's `asp:<id>` or
`self` slot until a measurement made with it is blessed.

An appraisal package's own block is judged by its audit (plan B.6): its
stack slots against the same reference, its `input:*` slots against the
digests the verifier's CVM prints over the bundle's archived request
(`cvm --canonical`; recorded as `{source: request}`), since no earlier run
received the package it judged.

### What a reader derives (plan U.4)

`ledger_prov.verify_prov(ledger, config, bundle)` reads the `prov:*` values
off the archived package and reports, slot by slot, their equality with the
reference the run was judged against (or `--against`), and whether that
reference is a blessing. A report, not a verdict: the CVM's judgment is the
appraisal that injected those values. For an unwrapped run (policy `manual`,
or a run before the feature) it reports `prov: false` and infers nothing.
`ledger_prov.reproduce(client, ledger, config, bundle)` has this machine's
CVM reprint the bundle's four archived input blobs with their digests and
compares them with the blobs and the package's `input:*` slots.
`examples/appraise_from_ledger.py` prints the view beside every bundle;
`examples/ledger_prov.py show` prints it for one.

**The goldens an appraisal used** (`ledger_prov.goldens_check`). pybb, not
the CVM, puts the expectations into the `prov:*` events before an appraisal
run, so a reader checks pybb: the `golden_b64` values in the stored
appraisal package (read off its evidence type, where each `goldenbytes_appr`
dual inherited them) must equal the slots of the reference the record's
`golden_provenance` names, and its `request` goldens the digests the
reader's CVM prints over the judged bundle's archived request. `verify_prov`
reports it for appraisal bundles; the audit of an appraisal bundle performs
it and, on a difference, fails and records why in the new bundle's `error`.
How firmly the used goldens are fixed depends on the run: a wrapped
appraisal's own `input:evidence` slot, under its signature, digests the
evidence it was handed with the goldens in it (`binding: signed`); an
unwrapped one (policy `manual`) leaves them fixed only by the package hash in
the ledger record (`binding: ledger`).

## `judged_by/<bid>/<appraisal bid>`

A pointer written in the same batch as every appraisal bundle, so "every
appraisal of bundle X" is one prefix scan with no secondary index.

| field | type | description |
|---|---|---|
| `bid` | hex | the judged bundle |
| `appraisal_bid` | hex | the appraisal bundle |

## `mirror/<store>/<state_tx>`

One per push to an evidence store (`ledger_repo.push_archive`). Bundles
state at commit time where their bytes are and will be (`blob.locations`
and the `request` blobs' locations); a mirror record witnesses that a push
happened and what it carried. The key's `<store>` is the store id with `:`
and `/` replaced by `-`; `<state_tx>` is the ledger head the push captured,
zero-padded to 12 digits.

| field | type | description |
|---|---|---|
| `store` | string | store id: `github:owner/name`, or `git:<name>` for a non-hosted remote |
| `repo` | string | the remote's `owner/name` (or basename) |
| `commit` | hex | the git commit the push made |
| `state_tx`, `state_hash` | int, hex | the ledger head written to `ledger/state/<tx>.json` |
| `journal_from_tx`, `journal_to_tx` | int | the journal lines this push appended |
| `blobs` | int | blobs carried (packages, component lists, request files) |
| `blob_hashes_sha256` | hex | sha256 over the sorted, concatenated hashes of those blobs |
| `skipped` | list of `{blob_sha256, reason}` | stated blobs the push could not carry |

## `blessing/<bid>`

The operator's approval of one `prov` measurement bundle as the reference
later runs of its protocol are judged against (plan U.3), written by
`examples/ledger_prov.py bless`. The blessed values are read off the
bundle's signed package whenever an appraisal needs them; nothing is copied
into the record.

| field | type | description |
|---|---|---|
| `bundle_bid` | hex | the approved measurement bundle |
| `note` | string | operator note (`--note`) |

The reference in force for a writer and a protocol is its latest `blessing`
of a bundle of that protocol. A blessing made by one writer serves others
through `--against`: equal binaries yield equal digests.

## `restore/<created_at>`

One per restore of a ledger from the evidence repo.

| field | type | description |
|---|---|---|
| `mode` | `exact` or `replay` | hot-restore from backup segments, or journal replay |
| `source_repo` | string | evidence repository |
| `source_commit` | hex | commit restored from |
| `source_last_state_tx` | int | the last mirrored ledger transaction |
| `tx_count` | int | transactions restored |

## Nested models

**BlobRef** — archived bytes.

| field | type | description |
|---|---|---|
| `blob_sha256` | hex | hash of the archived bytes exactly as stored |
| `blob_bytes` | int | size |
| `encoding` | string | `gzip+json` (packages, component lists) or `json` (request files, provision bundles) |
| `locations` | list of Location | every place the bytes are or will be |

**Location**: `store` (`local`, or a store id such as `github:owner/name`),
`path` (file path, or `blobs/<sha256>.json[.gz]` inside the store).

**RequestFiles** (plan U.2): `manifest`, `session`, `term`, `evidence` —
four BlobRefs (`encoding: json`) holding the CVM's canonical printing of
each input as it parsed it (`cvm --canonical`), so that sha256(blob) is the
run's `input:*` slot. `ledger_prov.py reproduce <bid>` reprints them on the
verifier's own CVM and compares lines and digests. An appraisal's `evidence`
blob is the package it judged, which `inputs` also names.

**NonceInfo**: `asp` (`generate_nonce`), `b64` (the nonce bytes).

**SignatureInfo**: `asp` (`sig` or `sig_tpm`).

**InputRef**: `bid` (the input bundle), `binding_hash` (the value of this
appraisal package's `hashevidence` slot over the judged bundle's RawEv;
equals that bundle's `rawev_sha256`).

**Verdict**: `passed`, `components_total`, `failing` (list of
FailingComponent: `targ_id`, `appr_asp`, `reason`), `components_blob`
(BlobRef or absent), `interpreter` (`verified-summary` or `legacy-walker`).
A `prov` measurement's slots appear among the components as
`goldenbytes_appr` over `prov:*` events.

**GoldenProvenance** — where an appraisal's goldens came from (plan P.11).

| field | type | description |
|---|---|---|
| `source` | `protocol`, `bundle`, `blessing`, `request` | goldens provisioned into the measured term; values read off a ledger bundle's record or package; a `blessing/` record; digests the verifier's CVM printed over the bundle's own archived request |
| `ref` | ledger key or absent | the record the values were read from; required for `bundle` and `blessing` |
| `targets` | list of target ids or slot names | the targets injected for; for provenance the slot names `self`, `version`, `input:<which>`, `asp:<id>` |
| `asp` | string or absent | a golden with no target id: the ASP whose event received it (`hashevidence` for a binding) |

A measurement appraised under the protocol's own goldens has `{source:
protocol}`; a `prov` one adds `{blessing | bundle, ref, targets: [its slot
names]}` for the reference; a B.6 audit of an appraisal has `{bundle, ref:
bundle/<judged bid>, asp: hashevidence}` plus, for the appraisal's own block,
`{blessing | bundle, ref, targets: [self, version, asp:generate_nonce]}` and
`{request, targets: [input:evidence, input:manifest, input:session,
input:term]}`.

**ProvisionInfo**: `golden_ts`, `targets`.
