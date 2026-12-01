# Ledger records (schema v3)

The attestation ledger stores one JSON record per key. Records are pydantic
models in `pybb/attestation/ledger.py`, serialized in canonical form (sorted
keys, no whitespace, UTF-8, `null` members omitted); `content_sha256` in the
journal and the SQL mirror is the hash of exactly those bytes. Schema tag:
`pybb-ledger/v3`. Unknown fields are preserved on read, so additions within
v3 do not break older readers. There is no compatibility with earlier
schemas while the design iterates (plan P.9.8, T.10.6): the dev database is
recreated when the schema changes.

Five kinds, five key shapes:

| key | kind | one per |
|---|---|---|
| `bundle/<bid>` (legacy: `bundle/sha256:<blob hash>`) | `bundle` | CVM run output: a measurement, an appraisal, a provisioning bundle, or a `cert` bundle (the CVM's self-certification, plan T) |
| `judged_by/<bid>/<appraisal bid>` | `judged_by` | appraisal, pointing from the bundle it judged |
| `mirror/<store>/<state_tx>` | `mirror` | push to an evidence store |
| `restore/<created_at>` | `restore` | restore of the ledger from a mirror |
| `blessing/<cert bid>` | `blessing` | operator approval of one `cert` bundle (plan O.5 / T.2) |

`bid` is the **bundle id**: the sha256 of the nonce the CVM's `generate_nonce`
ASP drew inside that run. A bundle and its nonce are one thing; a replayed
or duplicated package has a bid the ledger already holds and is refused
(pybb checks, and immudb enforces it with a `keyMustNotExist` precondition
on every `bundle/` key). A `cert` bundle draws no nonce: a `SELFCERT`
package is a pure function of the installation and the inputs, so its bid
is the sha256 of its canonical package and certifying an unchanged stack
twice records nothing new.

## Envelope (every record)

| field | type | description |
|---|---|---|
| `schema` | string | `"pybb-ledger/v3"` |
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
| `role` | `measurement`, `appraisal`, `provision`, `cert` | a measurement of the target system; an appraisal of another bundle; a provisioning bundle (signed golden baseline); the CVM's self-certification over one request (plan T.4). Section G's pre-registered challenge will add a role |
| `protocol_id` | string | the protocol configuration the run belongs to (for an appraisal: the protocol it appraises; for a `cert` bundle: the protocol whose request was certified) |
| `response_sha256` | hex | hash of the package's canonical JSON; the stable identity of the evidence (and a `cert` bundle's bid) |
| `blob` | BlobRef | the archived bytes — the CVM's `PAYLOAD`, the signed whole — hash, size, encoding and every known location |
| `rawev_count` | int | number of RawEv slots |
| `rawev_sha256` | hex | sha256 over the flattened RawEv bytes, which is what the `hashevidence` ASP computes; an appraisal's binding compares to it |
| `nonce` | NonceInfo or absent | the run's nonce: the ASP that drew it and the bytes in clear; absent on `cert` bundles and legacy nonce-less provisioning bundles |
| `signature` | SignatureInfo or absent | by which ASP the package is signed; absent when it is unsigned. The verifying key is the envelope's `committer_fp` |
| `exception_reason` | string or absent | set only when the run committed below the configured minimum assurance through an explicit exception |
| `error` | string | non-empty on a measurement whose live appraisal run failed (plan N.4): the measurement is recorded alone, with why |
| `shape` | string or absent | the term constructor that produced the package (plan M, N.5): `measure`, `appraise`, `combined`, `cert`; absent on legacy or foreign bundles. Readers use it to pick the session typing a package lays out under |
| `request` | RequestFiles or absent | the request as sent to the CVM (plan T.2): its `TERM`, `ATTESTATION_SESSION` and the manifest, each archived as a content-addressed canonical `json` blob. These are what the CVM's `cvm:input` digested, so anyone reproduces the digests (`SELFCERT` over them) or re-runs the protocol. Present on every bundle pybb writes, certified or not |
| `constructor` | string, cert only | which session variant (plan M: `measure`, `appraise`, `combined`, `audit`, …) the certified request was |
| `inputs` | list of InputRef, appraisal only | the bundles this run took as initial evidence: an appraisal names the one bundle it judged |
| `verdict` | Verdict, appraisal only | the reading of this appraisal package |
| `golden_provenance` | list of GoldenProvenance, appraisal only | where the goldens the CVM compared against came from (plan P.11); required and non-empty on every appraisal |
| `provision` | ProvisionInfo, provision only | goldens timestamp and target count |

**Certification** (plan T). Under the configured policy (`LedgerConfig.certify`,
default `always`) every request goes out as `RUN_CERTIFIED` and the CVM
wraps pybb's term in its own six-slot branch under the run's signature:

```
PAYLOAD RawEv = [ sig, stack, in:term, in:session, in:manifest, self, version, ...the term's evidence ]
```

`stack` is sha256 over the sha256 of each manifest ASP binary (ascending id,
paths resolved as the CVM's dispatcher resolves them); `in:*` are sha256 of
the CVM's canonical printing of what it parsed; `self` is the running CVM
executable; `version` the release string. All computed and signed by the
CVM, none by pybb. A `SELFCERT` package (role `cert`) carries the same six
slots over one `cvm:hashfile` digest per manifest ASP binary (and the CVM
binary pybb names for `bpar` subprocesses).

Validation: `bid == sha256(nonce bytes)`, or `bid == response_sha256` for a
cert bundle; an appraisal has `inputs` and a `verdict` and a non-empty
`golden_provenance`, no other role carries any of them; only a `cert`
bundle names a `constructor`. A `golden_provenance` ref must be a key the
ledger holds at commit, like an input.

**Derived, not stored** (plan S.1, T.2). Readings of a bundle are
properties or views, never members: `assurance` (`signed+nonce`, `signed`,
`nonce`, `none`), `freshness` (`post-hoc` when the bundle has a nonce, else
`none`), and **the certification view** — whether the archived package has
the six-slot branch under its signature, and the six values themselves
(`ledger.split_certified`, `ledger_cert.cert_view_of`). The SQL mirror's
`assurance`, `certified`, `stack_fp` and `cvm_version` columns are computed
the same way. Runs carry **no pointer** to their context.

### What a run writes

| event | batch |
|---|---|
| live run (two CVM invocations, both certified) | `bundle/<mid>` (measurement) + `bundle/<abid>` (appraisal, `inputs=[mid]`) + `judged_by/<mid>/<abid>`, one transaction; before it, a `bundle/<cert bid>` (`cert`) per run whose six slots matched no cert bundle by this writer (plan T.6) |
| later appraisal of a measurement (`appraise_bundle`), same or different policy | `bundle/<abid2>` (`inputs=[mid]`, `request.session` pinning the policy) + `judged_by/<mid>/<abid2>` |
| appraisal of an appraisal bundle (plan B.6) | `bundle/<abid3>` with `inputs=[abid]` + `judged_by/<abid>/<abid3>` |
| provisioning | `bundle/<bid>` (`provision`; a plain `RUN`, not certified) |
| `examples/ledger_cert.py certify <pid>` (operator command) | `bundle/<cert bid>` (`cert`, `protocol_id = pid`); with `--bless` also `blessing/<cert bid>` |
| audit of a cert bundle (`appraise_bundle`, `ledger_cert.py audit`) | `bundle/<abid>` (`inputs=[cert bid]`, provenance `blessing`) + `judged_by/<cert bid>/<abid>` |

### What the live appraisal judges

The appraisal run takes the measurement's whole `PAYLOAD` as initial
evidence, so `APPR` judges the measurement's six certification slots beside
its measurements. The expectations (plan T.3, T.10.10): the stack trio
(`stack`, `self`, `version`) from a `SELFCERT` recorded **before** the run —
this writer's blessing for the protocol, else its earlier cert bundle, else
one the CVM makes immediately before the measurement run; the input trio
(`in:*`) from the cert bundle registering this request, written after the
run when new. "This run used the stack an earlier SELFCERT described, on
registered inputs" is therefore a CVM verdict on the ledger. A package's own
values are never its expectation: a stored package whose writer has no
earlier SELFCERT fails closed unless `--against` names one. A rebuilt ASP
binary fails the next run's `cvm:stack` slot until the new cert bundle is
blessed.

### What a reader derives (plan T.7)

`ledger_cert.verify_cert(ledger, config, bundle)` reads the six values off
the archived package and reports the cert bundles by the same writer whose
stack trio equals the run's (`stack_certs`), whose input trio equals the
run's (`input_certs`), whether a stack match is blessed, and whether the
writer's latest blessing has this stack. Six equalities, no ordering. For an
uncertified run (policy `manual`, or a run before the feature) it reports
`certified: false` and the writer's latest cert bundle at a lower
transaction as *inferred*. `examples/appraise_from_ledger.py` prints this
beside every bundle; `examples/ledger_cert.py show` prints it for one.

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

## `blessing/<cert bid>`

The operator's approval of one `cert` bundle (plan O.5 / T.2), written by
`examples/ledger_cert.py bless` (or `certify --bless`). The blessed values
are read off the bundle's signed package whenever an audit or a live
appraisal needs them; nothing is copied into the record.

| field | type | description |
|---|---|---|
| `cert_bid` | hex | the approved cert bundle |
| `note` | string | operator note (`--note`) |

The blessing in force for a writer is its latest `blessing` record. A
blessing made by one writer serves others through audits (`--against`):
equal binaries yield equal `stack` digests.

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

**RequestFiles** (plan T.2): `term`, `session`, `manifest` — three BlobRefs
(`encoding: json`) holding the bytes exactly as sent to the CVM
(`json.dumps` of what pybb built, NOT canonical JSON: the CVM's decoder is
sensitive to key order inside constructor objects, so a re-sorted term would
not parse). `ledger_cert.py reproduce <bid>` runs `SELFCERT` over them on
the verifier's own CVM and compares the six slots. The archived evidence is
named by `inputs`, never duplicated here.

**NonceInfo**: `asp` (`generate_nonce`), `b64` (the nonce bytes).

**SignatureInfo**: `asp` (`sig` or `sig_tpm`).

**InputRef**: `bid` (the input bundle), `binding_hash` (the value of this
appraisal package's `hashevidence` slot over the judged bundle's RawEv;
equals that bundle's `rawev_sha256`).

**Verdict**: `passed`, `components_total`, `failing` (list of
FailingComponent: `targ_id`, `appr_asp`, `reason`), `components_blob`
(BlobRef or absent), `interpreter` (`verified-summary` or `legacy-walker`).
A certified measurement's six slots appear among the components as
`goldenbytes_appr` over `cvm:*` events.

**GoldenProvenance** — where an appraisal's goldens came from (plan P.11).

| field | type | description |
|---|---|---|
| `source` | `protocol`, `bundle`, `blessing`, `cert` | goldens provisioned into the measured term; values read off a ledger bundle's record or package; a `blessing/` record; the six slots of a `cert` bundle |
| `ref` | ledger key or absent | the record the values were read from; required for every source but `protocol` |
| `targets` | list of target ids or slot names | the targets injected for; for certification the slot names `stack`, `in:term`, `in:session`, `in:manifest`, `self`, `version` (or `*` for a whole cert package) |
| `asp` | string or absent | a golden with no target id: the ASP whose event received it (`hashevidence` for a binding) |

A measurement appraised under the protocol's own goldens has `{source:
protocol}`; a certified one adds `{cert, ref: bundle/<cert bid>, targets:
[the six]}` or, when a blessing exists, `{blessing, ref, targets: [stack,
self, version]}` plus `{cert, ref, targets: [in:term, in:session,
in:manifest]}`; a B.6 audit of an appraisal has `{bundle, ref:
bundle/<judged bid>, asp: hashevidence}` plus the same for its own branch; an
audit of a cert bundle `{blessing, ref, targets: ["*"]}`.

**ProvisionInfo**: `golden_ts`, `targets`.
