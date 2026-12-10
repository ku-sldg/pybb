# Plan: immudb-backed attestation ledger (nonce ↔ evidence binding)

**STATUS: approved 2026-11-17. Step 1 (section A) implemented in
`pybb/attestation/ledger.py` + `tests/test_ledger.py`. Step 2 done: the
`generate_nonce` / `nonce_appr` ASPs exist in asp-libs (built, uncommitted)
and the spike ran against the real CVM — findings folded into B.1, B.2,
B.6 and C. Step 3 done: `pybb/attestation/ledger_runs.py` implements the
two-run flow, interpretation over the extracted APPR branch, assurance
policy and the one-batch commit; `make_attestation_predicate(...,
ledger=, ledger_config=)` selects it (legacy single-run flow unchanged
without a ledger); `Verdict` gained `appraisal_ref`, `components_ref`,
`nonce_id`, `ledger_ref`; archive directories carry a random suffix.
Tooling references (B.8) are wired in step 6 with bundle records.
Step 4 done: `pybb/attestation/ledger_immudb.py` (`ImmudbLedger`:
`execAll` batches, `verifiedGet` with a persistent client state, SQL
mirror, `bootstrap`), ephemeral-server fixture `immudb_server` and the
`ledger` marker, `scripts/immudb_dev.sh`, extra `pybb[ledger]`.
Step 5 done: `fetch_run`, `appraise_record` (B.5: fresh signed appraisal
of the raw package, appended as `appraisal/<nid>/<seq>`),
`audit_appraisal_package` (B.6: CVM-native audit of an appraisal package
with the same signed term, `audits_seq` set, verdicts read by slot
layout), `ledger_request(nid)` routing the predicate to an audit,
`examples/appraise_from_ledger.py`; real-CVM integration tests cover both
audit paths and a tampered appraisal blob.
Step 6 done: `pybb/attestation/ledger_repo.py` — `EvidenceRepo` (any git
clone named by `LedgerConfig.evidence_repo` / `PYBB_EVIDENCE_REPO`; the
locator `repo` slug is read from its remote), `push_archive` (blobs,
records, journal, state, manifest, one commit, push, verified `github`
locators), `resolve_github_locator` (clone at the recorded commit, else
`gh api`), `reconcile`, `verify_mirror`, `replay`, `record_restore`,
`exact_restore_command`, `commit_bundles` (legacy bundle backfill);
CLIs `examples/ledger_push.py`, `ledger_reconcile.py`,
`ledger_restore.py`; tests run the whole H.4 drill against a local bare
git remote. Hot-backup segments are operator-produced (`--backup-segment`),
not automated — `immuadmin` needs an interactive login.
Tooling identity (B.8) done: `pybb/attestation/ledger_tooling.py` registers
the attestation stack (CVM, summarizer, ASPs in use, verifying key) as a
`tools.py` tool, builds the `attestation_tools` protocol dir
(`examples/provision_tools.py`), `bless_tools` provisions it and records
the bundle, `tooling_ref_for` resolves `{kind: bundle, ref}` for every run
(default `at_provisioning`), and `ToolingResolver` implements the opt-in
`every_episode` / `every_run` cadences as ordinary ledger runs
(`{kind: run, ref: nid}`). Real-CVM test: blessing, idempotent re-bless,
runs referencing it, `verify_bundle` over the blessing.
Provisioning nonces (point 4) done: `provision._provision` wraps the
stripped term as `lseq (bseq left_path generate_nonce M) SIG` with the
ledger session/manifest (`PYBB_PROVISION_NONCE=0` restores legacy
bundles); bundles key as `bundle/<nid>` with `assurance: signed+nonce`;
`verify_bundle` appraises nonce'd bundles (`nonce_ok`) and, given a
ledger, reports `ledger_ok`/`ledger_key`. Real-CVM test: re-provisioning
l1a extracts identical goldens through the nonce'd layout, verifies, keys
by nonce, and a forced re-blessing is a distinct event.
Readiness reporting (B.7/B.8) done: `make_readiness_predicate(...,
ledger_config=)` reports missing ledger ASPs, each protocol's reachable
assurance (`signed+nonce` with a SIG step and companion, else `nonce`)
against `min_assurance` with exceptions honoured, and a missing
`attestation_tools` protocol or blessing bundle — all as configuration
failures before attestation starts. Docs (step 7) done: `docs/ledger.md`,
the ledger section of `docs/INSTALL.md`, README pointer. Steps 1–7 of
the order of work are complete; G (step 8) is the follow-up.
**Rocq scenario on immudb (2026-11-17):** service started and bootstrapped
(`~/.pybb/immudb_password`, admin rotated), stack blessed, Rocq driver
gained `--ledger immudb|PATH` (five predicate sites), `--ready --status`,
`--tamper-admitted` and `--repair` ran with every run recorded; contract
slices and verification output are recoverable from the ledger; fresh
re-appraisal and the CVM-native audit of the appraisal package both
recorded. Two defects found and fixed: (1) `slot_layout` double-counted
under EXTEND companions (`run_command_rocq_appr` keeps the judged event's
bytes; its sub-evidence is appraised as a sibling) — fixed, with the real
verification packages as fixtures; (2) rust-am-lib's
`handle_appraisal_body` returned negative-appraisal reasons as plain text
in RawEv, so any ASP after `APPR` (the B.6 `generate_nonce`/`SIG`) failed
to decode when a verdict failed — fixed on rust-am-lib branch
`ledger-verdict-b64` (reasons base64 like every RawEv value); asp-libs
`ledger-asps` carries a temporary `[patch]` to the local checkout until
the fix is upstream. Note: an audit of an appraisal package re-judges the
retained measurement outputs with their real companions, so its `passed`
follows the recorded verdict while `signature_ok`/`nonce_wellformed`/
`binding_ok` carry the authenticity result.
**Evidence repository created 2026-11-18:** private `ku-sldg/pybb-ledger`,
cloned to `~/Claude_workspace/pybb-ledger` (path in `~/.pybb/evidence_repo`,
read by `LedgerConfig.evidence_repo`). First push: 31 blobs, all records,
journal txs 1–97, state tx 99, 31 verified `github` locators; reconcile
clean. Findings: (1) branch protection is unavailable on a private repo in
a GitHub Free organization (403 "upgrade to Pro or make public"); on
2026-11-18 the repository was made **public** (pybb itself is public, so
the model bytes are not new exposure; the records do embed local archive
paths) and `main` is now protected against force-pushes and deletion,
enforced for admins — the mirror's integrity still rests on the ledger's
hashes and the mirrored state files first; (2) the first blessing's bundle bytes are gone —
provisioning overwrites `golden/_bundles/<pid>/provision_bundle.json`, and
the re-blessing happened before any push, so one `bundle` record stays
pending forever (follow-up: archive each bundle content-addressed at
blessing time, or push after every blessing); (3) journal tx ids are not
contiguous on immudb (SQL mirror/DDL transactions carry no records) —
`verify_mirror` now requires strictly increasing ids, not contiguity.**

Goal: bind a fresh nonce to a Copland evidence structure, push the
structure (or a pointer to it) to an append-only, cryptographically
verifiable ledger, and later retrieve it from the ledger and re-appraise
it under the CVM's own appraisal semantics. The ledger is immudb; pybb
talks to it through `immudb-py`. External tools (`immuclient`, immudb's
SQL, any gRPC/REST client) can read the same records without pybb.

## Where this attaches to pybb today

| existing seam | role in the ledger design |
|---|---|
| `ProtocolDir.build_request()` ([client.py](../pybb/attestation/client.py)) | the one place initial `EVIDENCE` is built — today always `empty_evidence()`; unchanged now, the seam for section G's two-run challenge |
| `make_attestation_predicate._archive` / `_attest` ([knowledge_sources.py](../pybb/attestation/knowledge_sources.py)) | responses are already archived gzipped under `evidence/<episode>/`; `_attest` becomes measure-then-appraise (B.0), the ledger push follows the archive, and `Verdict.evidence_ref` gains a ledger sibling |
| `provision.py` strip-APPR-keep-SIG transform | the term shape for the measurement run (B.0) already exists here |
| `baseline.verify_bundle` ([baseline.py](../pybb/attestation/baseline.py)) | the proven pattern for **appraisal-only re-runs of stored evidence** (`TERM = APPR`, `EVIDENCE = stored package`); ledger appraisal reuses it |
| `summarizer.summarize_response` | verified interpretation of the re-appraisal response; unchanged |
| `golden/_bundles/<pid>/provision_bundle.json` | provision bundles are evidence too and get ledger records the same way |

Nonce facts established from the sources (not from pybb, which has no
nonce code yet):

- Copland's own nonce is `nonce_evt(N_ID)`, created **outside** the
  protocol by the requester and appraised by a spec-fixed `check_nonce`
  ASP with empty args (`CoplandSpec/Built_In_Params.v`; the
  `nonce_creation` comment in `CoplandSpec/Appraisal.v`). This plan does
  **not** use it: a requester-supplied nonce needs an out-of-band channel
  (environment, file, or an inline ledger write) to reach the appraiser,
  and none is wanted here. Consequence, recorded deliberately: the nonce
  below is a *measurement of randomness* (an ordinary `asp_evt`), and
  copland-spec's formal results about `nonce_evt` do not apply to it.
- An ordinary EXTEND measurement ASP is fully supported end to end: `sig`
  (`EvInSig: ALL`) signs its slot, `ASP_Comps` names its companion, the
  CVM passes the event's `ASP_ARGS` to that companion (`Monad.v`
  `invoke_APPR'`), the verified summarizer attributes it by `asp_targid`,
  and no pybb special-casing is needed.
- Guarantee level of this design: **binding** (nonce and measurements
  under one signature), **uniqueness** (the ledger refuses a nonce it
  already holds), **ordering** (the ledger tx timestamps the record).
  **Not** challenge freshness: the appraiser first learns the nonce from
  the package itself, so a replayed or precomputed package cannot be
  distinguished by the nonce alone. In pybb's single-host model the
  package arrives on the CVM subprocess's stdout, so replay requires a
  compromised CVM/ASP, which defeats the measurements anyway. Every
  record is labelled `freshness: post-hoc`; section G is the upgrade.

## A. Ledger core — `pybb/attestation/ledger.py` (pybb only)

- Records (pydantic): `NonceRecord`, `EvidenceRecord`, `VerdictRecord`,
  `LocatorRecord`, `AppraisalRecord`, `BundleRecord`, `RestoreRecord` —
  bodies and the common envelope in section I. Every record carries the
  `nid` it belongs to (legacy bundles without a nonce key by content
  hash instead; `restore` has none).
- Canonicalization: `json.dumps(sort_keys=True, separators=(",", ":"))`
  is the stored value; `content_sha256` of that string is recorded in
  the SQL mirror so external readers can verify a KV value against a row.
- `Ledger` ABC: `commit_run(nonce, appraiser_nonce, evidence, appraisal,
  verdict) -> Receipt` (one batch, B.3), `get(nid) -> RunRecords`,
  `exists(nid)`, `append_appraisal` (audits), `append_locator`,
  `commit_bundle`, `commit_restore`, `history(filters)`. `Receipt` carries immudb's tx id
  and a client-verified flag.
- `ImmudbLedger`: `immudb-py`; keys `nonce/<nid>`, `evidence/<nid>`,
  `verdict/<nid>`, `appraisal/<nid>/<seq>`, `bundle/<nid>`, written with
  `execAll` and read with `verifiedGet` (client-side inclusion proof;
  client state under `~/.pybb/immudb_state`). SQL mirror table
  `attestation_records(nid, kind, protocol_id, evidence_sha256,
  content_sha256, created_at, passed, ...)` in the same batch, for
  `immuclient`/SQL queries by protocol, date, or verdict. Evidence bytes
  are **never stored in immudb** (decision 2, section H): records carry
  the sha256 and a list of locators.
- `FileLedger`: JSONL with a `prev_hash` chain, same interface. Used by
  unit tests and as the no-server fallback; never the default in demos.
- Config: `LedgerConfig(host="127.0.0.1", port=3322, db="pybb",
  user/password from env `PYBB_IMMUDB_USER/PASSWORD`, state_dir,
  evidence_repo, fail_open=False)`. New optional dependency group
  `ledger = ["immudb-py>=1.5"]` in `pyproject.toml`; core pybb stays
  pydantic-only.

## B. Nonce strategy: in-protocol generation, post-run commit

Decision 1 (resolved): a `generate_nonce` ASP runs first in every
protocol, its output is signed with the measurements, and pybb commits
the whole package — nonce embedded — to the ledger **after** the run.
Nothing touches the ledger, the environment, or the filesystem during
the run.

### B.0 Two CVM runs per protocol: measure+sign, then appraise (confirmed 2026-11-17)

Finding (2026-11-17, `evidence/20260922-141358/isolette_sysmlv2_rust_l1a`):
every fixture term ends with an in-run `APPR`, and the archived response
is the **post-appraisal** evidence — all 14 `RawEv` slots are appraiser
verdicts (`""` = pass). REPLACE appraisers (`goldenbytes_appr`,
`sig_appr`, and `nonce_appr` as planned) replace measurement, signature,
and nonce bytes with verdicts. Such a package carries no signature, no
measurements, and no nonce, so it cannot anchor a `nid`, cannot be
re-verified, and cannot be re-appraised (B.5/E).

Change: `_attest` performs two CVM invocations, the shape provisioning
and `verify_bundle` already use:

1. **Measurement run** — the protocol term with `APPR` stripped and `SIG`
   kept (`lseq (asp generate_nonce) (lseq <measurements> SIG)`). Its
   response is the **raw signed package**: nonce, measurements, signature
   all present. This is what `_archive` stores, what the ledger's
   evidence record describes, and what any later audit re-appraises.
2. **Appraisal run** — the signed, nonce-bound appraisal term of B.6
   over the raw package (`verify_bundle`'s request shape, extended). Its
   response is interpreted by the summarizer into the `Verdict`, archived
   alongside as `<pid>.appraisal.json.gz` (and the interpreted list as
   `<pid>.components.json.gz`), and described by an `appraisal` record
   (I.6).

Cost: one extra subprocess per protocol; the appraisal run reruns no
tools (REPLACE appraisers compare bytes). Benefit: the archived artifact
is re-verifiable and re-appraisable by construction, and provision
bundles and attestation packages now have the same shape.

### B.1 Protocol shape

- Term: `lseq (bseq left_path (asp generate_nonce) M) SIG`, where `M` is
  the existing measurement term with `APPR` stripped and `SIG` detached
  (`provision.py`'s strip-APPR-keep-SIG transform yields `lseq M SIG`).
  **Spike finding:** the first draft, `lseq (asp generate_nonce) (...)`,
  placed the nonce as initial evidence of the measurement splits, and
  `bseq both_paths` copies initial evidence into every branch — the l1a
  fixture produced **four** nonce events (one value) and four
  `nonce_appr` verdicts. `left_path` (`Impl.v`: left branch gets the
  evidence, right branch gets `mt_evc`) keeps exactly one nonce event;
  `M` receives empty initial evidence; `SIG` still covers the nonce
  slot. Ordering inside one run adds nothing (B.6 rationale), and under
  section G the challenge package `P1` sits beneath `generate_nonce` in
  the left branch, which is where `nonce_appr` reads `expected_b64`.
- `asp_args.json` gains `generate_nonce: {nonce_targ: {asp_targid:
  "nonce_targ", bytes: 32}}` — the args ride in the evidence type and
  reach the companion appraiser.
- Session: `ASP_Types.generate_nonce = {FWD: EXTEND, _BODY: 1, EvInSig:
  NONE}`, `ASP_Types.nonce_appr = {FWD: REPLACE, _BODY: 1}`,
  `ASP_Comps.generate_nonce = nonce_appr`.
- Appraisal run (B.0): `nonce_appr` checks **well-formedness only** —
  length equals `bytes`, not all-zero — because without a pre-registered
  expectation there is nothing else to check. When an `expected_b64`
  arg is present (section G) it additionally requires equality. Its
  verdict appears as a normal `ComponentResult` with `targ_id =
  "nonce_targ"`.
- Spike item: protocols using `bpar`/`bseq` splits — confirm the nonce
  evidence reaches the `sig` branch under the split spec the terms use
  (`ALL`/`NONE`), so the signature covers it in every protocol shape
  pybb generates.

### B.2 Identity derived from the signed slot

- `N` = the `generate_nonce` output, located by laying the evidence type
  out against `RawEv` (`ledger.slot_layout`: EXTEND prepends, REPLACE
  consumes, splits left then right). With the B.1 term it is **slot 1**,
  right after the signature (spike: `[sig, nonce, hash×4]`). pybb
  requires exactly one `generate_nonce/nonce_targ` event and that the
  layout accounts for every slot before trusting it.
- `nid` = hex(sha256(N)): the suffix of every ledger key for the run and
  the `nonce_id` carried by the `Verdict`. Anyone holding the package
  recomputes it.

### B.3 Ledger keys (immudb KV, `verifiedSet`/`verifiedGet`)

| key | body |
|---|---|
| `nonce/<nid>` | the measurement nonce record (I.2): bytes, `role: measurement`, state, freshness, protocol |
| `evidence/<nid>` | the raw package record (I.3): hashes, slots, assurance, tooling ref, initial `local` locator — `github` locators are appended as `locator/<nid>/<seq>` records by the push (H.2); durability is derived at read time, never stored |
| `appraisal/<nid>/1` | the live appraisal package (B.6, I.6) |
| `nonce/<anid>` | the appraiser's nonce, `role: appraisal`, `for_nid` |
| `verdict/<nid>` | `{passed, failing_targ_ids, components_sha256, appraisal_seq: 1, assurance levels}` |

All five are written in **one batch** (`execAll`) — together with the
`local` locator records for the appraisal and components blobs — so a
run is either fully in the ledger or absent. Later audits (B.5) append
`appraisal/<nid>/<seq>` records rather than rewriting. The SQL mirror
`attestation_records` (section A) is written in the same batch for
external queries. `nid` indexes the whole chain, and `immuclient get
nonce/<nid>` is the entry point for anyone outside pybb.

### B.4 Push after the run

In `_attest`, after the measurement run is archived (B.0) and the
appraisal run has produced the components: structural check (B.2),
derive `nid`, `verifiedGet nonce/<nid>` — **present means a replayed or
duplicated package**: the Verdict fails with `error = "duplicate nonce
<nid>"` and nothing is written. Otherwise write the batch. `Verdict`
gains `nonce_id` and `ledger_ref`. A ledger outage is a Verdict error
(fail closed) with a warn-only switch for demos.

Filesystem touchpoints: the archived raw package under `evidence/`,
which contains `N` as a signed slot and **is** the evidence artifact, and
the archived appraisal response beside it. The measurement request
carries no nonce (it is generated inside the run); the appraisal request
carries the raw package as `EVIDENCE`, as `verify_bundle`'s does today.

### B.5 Later verification: re-appraise from the ledger

`appraise_record(client, protocol, ledger, nid)` (or `--latest pid`)
is an **appraisal run in audit mode** (B.6) over a package fetched from
the ledger:

1. `verifiedGet` the run's keys; require they exist and agree on `nid`.
2. Fetch the raw package via the evidence record's locators in order
   (local path, then GitHub blob); require `sha256 == blob_sha256`.
3. Structural: innermost event is `generate_nonce/nonce_targ` and
   `sha256(b64decode(RawEv[nonce.slot])) == nid`.
4. Run the appraisal term of B.6 over the package (the same term the
   live appraisal used), interpret via the summarizer, archive the
   signed appraisal package.
5. Commit an `appraisal` record with `mode: audit` (I.6): the checks
   above as booleans, the appraiser nonce, the binding hash, whether the
   verdict agrees with `verdict/<nid>`, and the tooling reference (B.8).
   Disagreement with the recorded verdict is surfaced, never re-decided.

### B.6 Appraisal runs are themselves signed and nonce-bound

Every appraisal — the live one in B.0 and every later audit — produces
its own Copland package, so "who judged what, when" is evidence too, not
just a pybb log line. Term for the appraisal run (`EVIDENCE` = the raw
package):

```
lseq (bseq (ALL, ALL) (asp hashevidence) APPR)
     (lseq (asp generate_nonce) SIG)
```

- `bseq both_paths` hands the raw package to both branches. Left:
  `hashevidence` emits sha256 over the flattened package bytes — the
  **binding** of this appraisal to exactly that package. Right: `APPR`
  produces the verdict slots. **Spike-confirmed:** with `hashevidence`
  typed `REPLACE` in the appraisal session the left branch is one slot,
  and that slot equals the raw package's `rawev_sha256` exactly. The
  appraisal package of the l1a fixture lays out as `[sig, appraiser
  nonce, binding, sig_appr, nonce_appr, goldenbytes_appr×4]`.
- **Interpreting the appraisal package:** the verified summarizer
  type-checks only a pure appraisal structure and refuses the B.6
  package as a whole. pybb therefore hands it the `APPR` branch alone —
  the right child of the inner split with its RawEv slots, located by
  `slot_layout` (structural reading, B.9) — and the summary is identical
  to an APPR-only run's (spike-verified). Helper: `appraisal_branch()`
  in `ledger.py` (step 3).
- `generate_nonce` then adds the **appraiser's nonce** (`anid`, same
  derivation as `nid`), and `SIG` signs everything: `[sig | anid-nonce |
  hash | verdicts…]`. Signature binds appraiser nonce, binding hash, and
  verdicts together. (Today the appraiser and attester sign with the same
  demo RSA key; a distinct appraiser key is part of the key-custody
  follow-up and changes nothing structural here.)
- Why the appraiser nonce comes **after** `APPR`, unlike the measurement
  run: `APPR` replaces what it appraises, so a nonce generated first
  would be turned into a `nonce_appr` verdict (right branch) and folded
  into the `hashevidence` digest (left branch) — its bytes would survive
  nowhere, no `anid` could be derived, and the binding hash would become
  a salted digest no auditor can recompute. Generated after `APPR` it
  stays in clear under the signature. Its purpose is uniqueness: RSA
  PKCS#1 v1.5 signatures are deterministic, so without it two appraisals
  of the same package would be byte-identical. Ordering inside one run
  adds nothing — `lseq` fixes order and `SIG` binds atomically. A
  relying-party challenge *as initial evidence* of an appraisal run is
  the section G pattern, not this term.
- The appraisal package is archived beside the raw package as
  `<pid>.appraisal.json.gz`, pushed to the evidence repo like any blob
  (locator `target: appraisal`), and described by an `appraisal` record
  (I.6). The appraiser nonce gets a `nonce` record with `role:
  appraisal` and `for_nid`, so every nonce the appraiser ever produced is
  in the ledger and subject to the duplicate check.

Verifying an appraisal package later (an audit of the audit) is
**CVM-native only**: `TERM = APPR` over the appraisal package with an
audit session mapping `hashevidence → goldenbytes_appr` (golden = the
evidence record's `rawev_sha256`, injected into the event's args exactly
as `_inject_goldens` injects `golden_b64`), `generate_nonce →
nonce_appr`, `sig → sig_appr`, and each appraiser ASP → a pass-through
companion (`magic_appr`: an unconditional pass, spike-confirmed). pybb
then reads the per-event verdicts and compares them with the recorded
components (a structural comparison, not a judgment). pybb performs no
signature verification and no nonce comparison itself — see B.9.
**Spike-confirmed** on the l1a fixture: the audit passes untampered; a
flipped byte in the binding slot fails `sig_appr` and `goldenbytes_appr`;
a zeroed appraiser nonce fails `sig_appr` and `nonce_appr` — all judged
inside the CVM. **Caveat:** the verified summarizer refuses the audit
evidence shape (appraisal of appraisal nodes), so audit-of-audit verdicts
are read by `slot_layout` (one REPLACE slot per appraiser event) and the
`appraisal` record carries `interpreter: legacy-walker`; summarizer
support for that shape is a copland-evidence-tools follow-up.

### B.7 Assurance levels: label every package, refuse silently weak ones

pybb computes an `assurance` level from the **package as produced**,
never from configuration, and records it on every evidence and appraisal
record:

| level | meaning | typical source |
|---|---|---|
| `signed+nonce` | `sig` slot present and verified at appraisal; `generate_nonce` event present | default for live measurement and appraisal runs |
| `signed` | `sig` present, no nonce | legacy provision bundles; protocols run before `generate_nonce` was added |
| `nonce` | nonce present, no `sig` | protocols whose session has no `sig` companion |
| `none` | neither | readiness probes, tool-only validation runs |

`freshness` is orthogonal (`post-hoc` now, `pre-registered` under G,
`none` when there is no nonce). The verdict record carries both the
evidence package's and the live appraisal package's levels.

Policy, in `LedgerConfig`:

- `min_assurance` (default `signed+nonce`): a run below it is **refused
  at commit** — the Verdict fails with `error = "assurance <level> below
  minimum"` — unless the protocol is listed in `assurance_exceptions`
  with a reason. Excepted runs commit normally and carry
  `exception_reason` on the evidence record, so the lower assurance is
  explicit in the ledger rather than inferred.
- Readiness (the episode's first verdict) reports every protocol whose
  configuration cannot reach `min_assurance` (missing `sig` companion,
  missing `generate_nonce`) before any attestation runs, so a
  misconfiguration is a configuration failure, not a quietly weaker
  record.
- SQL mirror gains `assurance` and `freshness` columns; `immuclient` /
  SQL can list every record below a level.

### B.8 Tooling identity: measured only by the CVM, on a configurable cadence

*Superseded by section O (implemented 2026-11-20): the `stack` bundle and
`blessing` record replace `attestation_tools`, `tooling` and the cadence.
B.8 is kept as history; `tooling` values on older bundles stay readable.*

The binaries that produce a verdict — the CVM, the summarizer, the ASPs
(which embed the verifying public key) — are themselves measured only by
Copland, never by pybb. pybb never hashes or inspects a tool binary.

- **Blessing.** The protocol `attestation_tools` measures with `hashfile`
  the CVM binary, the summarizer binary, every ASP binary listed by any
  configured protocol's manifest, and the public key file. Provisioning
  it (APPR stripped, SIG kept, bundle stored, goldens extracted) is the
  deliberate act of trusting a build of the stack; it is repeated when
  asp-libs or the CVM is rebuilt. The bundle gets a `bundle` record.
- **Cadence.** `LedgerConfig.tooling.measure`:

  | value | behaviour |
  |---|---|
  | `at_provisioning` (default) | tools are measured only by the provisioning run; nothing measures them again until re-provisioning |
  | `every_episode` | at episode start the protocol runs through the normal two-run pipeline (B.0, B.6) as a `tooling` blackboard entry; its verdict is CVM-appraised against the blessing; routes on that entry decide what a failure means; measurement and appraisal entries proceed independently |
  | `every_run` | the same before each protocol run; available, expensive, not recommended |

  `LedgerConfig.tooling.protocol_id` names the protocol (`attestation_tools`;
  null disables tooling tracking). There are no other tooling fields.
- **What runs record.** Evidence and appraisal records carry
  `tooling: {kind: bundle, ref: <bundle sha256>}` under the default, or
  `{kind: run, ref: <nid of the episode's/run's tooling run>}` under the
  cadences. There is no pybb-side check field. The binaries' hashes are
  one hop away in signed Copland evidence.
- **Implementation note.** `ledger_tooling.py` reuses the tool registry
  and `build_tools_protocol_dir` of `tools.py` (the 2026-07-30 note there
  that kept the attestation stack out of scope is superseded by this
  decision). The blessing bundle is a nonce'd signed package keyed
  `bundle/<nid>` (point 4); the `tooling.ref` is the bundle file's
  sha256.
- **Meaning, stated plainly.** Under `at_provisioning` a record says
  "this blessing was in force when the run happened"; it does not say
  the binaries were unchanged at run time, since nothing measured them
  then. `every_episode` buys that statement for one extra pair of CVM
  runs per episode. The tools measuring the tools remain circular
  (drift detection and provenance, not a root of trust); a hardware
  root of trust (`sig_tpm`) is a separate follow-up.

### B.9 Division of labour: what pybb may and may not do with evidence

Two rules, stated once and applied everywhere in this plan:

1. **pybb identifies and describes; the CVM judges.** pybb may hash
   evidence bytes to identify and index them (`nid`, `anid`,
   `blob_sha256`, `response_sha256`, `rawev_sha256`, `content_sha256`)
   and may read evidence structure to describe it (slot indices, event
   names, the `assurance` label, agreement between two verdict lists).
   pybb makes **no cryptographic or appraisal judgment** about any
   package: no signature verification, no nonce comparison, no golden
   comparison, no hashing of tool binaries. Those happen only inside
   the CVM, through `sig_appr`, `nonce_appr`, `goldenbytes_appr` and
   their peers, and are read back through the verified summarizer.
2. **pybb supplies expectations; the CVM compares.** Every value the
   CVM checks against — a golden, an `expected_b64` nonce (section G),
   a binding hash for an audit (B.6) — is placed by pybb into the
   event's args in the (unsigned) evidence type, the `_inject_goldens`
   pattern, and the comparison is the companion ASP's verdict. pybb
   never short-circuits a comparison it could have asked the CVM to
   make.

Consequences already reflected above: nonces are generated only by
`generate_nonce` (never by pybb); tool identity comes only from
`attestation_tools` evidence (B.8); audits of appraisal packages are
CVM-native (B.6); the ledger's duplicate-nonce refusal (B.4) is ledger
policy over history, which the CVM cannot see, and is the one check
pybb owns outright.

## C. Cross-repo prerequisites and the spike

- **asp-libs** (done, uncommitted on the `hamr-asps` checkout): two small executables on existing patterns.
  `generate_nonce` (EXTEND): read `bytes` from args (default 32), draw
  from the OS CSPRNG (`openssl::rand` is already a dependency), emit the
  raw bytes as its single output slot. `nonce_appr` (REPLACE, on the
  `hashfile_appr` pattern): pass iff slot length equals `bytes` and the
  slot is not all-zero; if `expected_b64` is in args, also require byte
  equality. Both added to the manifests' `ASPS` lists pybb generates.
  No file, environment, or network access in either.
- **rust-am-lib**: no change (the nonce is an ordinary `asp_evt`; the
  `et_size` discrepancy for `nonce_evt` is irrelevant to this design).
- **Spike — done 2026-11-17** on `temp_control_aadl_slang_l1a` with the
  real CVM (`asp_bin` = asp-libs `target/release`). Results:
  1. `lseq generate_nonce (bseq both_paths …)` → 4 nonce copies; the
     B.1 term (`bseq left_path`) → exactly one, at slot 1. Layout
     (`slot_layout`) accounts for every slot in all packages seen.
  2. `sig` covers the nonce slot; `nonce_appr` and the four
     `goldenbytes_appr` verdicts attribute by `asp_targid` through the
     verified summarizer.
  3. B.6 appraisal term runs; `hashevidence` REPLACE → one slot equal to
     the raw package's `rawev_sha256`.
  4. The summarizer accepts the extracted `APPR` branch and its summary
     equals an APPR-only run's over the same package (verdict
     reproducibility).
  5. CVM-native audit of the appraisal package works with `magic_appr`
     pass-through; tampered binding and zeroed appraiser nonce are
     caught by the right appraisers. The summarizer refuses this shape;
     verdicts are read by slot layout.
  Scripts: scratchpad `spike_nonce{,2,3}.py` (not part of the repo).
  Manifests must list `generate_nonce`, `nonce_appr`, `hashevidence`
  (and `magic_appr` for audit sessions) — wired in step 3.

## D. Push: evidence and bundles to the ledger (pybb only)

- In `make_attestation_predicate`, after `_archive` returns a path and
  interpretation is done: the one-batch write of B.3/B.4 (measurement
  nonce, appraiser nonce, evidence, appraisal, verdict — all keyed by
  `nid`), preceded by the duplicate check. `Verdict` gains `nonce_id` and `ledger_ref`. Failure to reach
  the ledger is a Verdict `error` (fail closed), configurable to
  warn-only for demos.
- Provision bundles: `provision.py`'s bundle write gets a `kind=bundle`
  record; `verify_bundle` reports whether the bundle on disk matches its
  ledger record (`BaselineReport.ledger_ok`).
- GitHub locators: produced by the per-archive-directory push into the
  evidence repo (section H.2) — `{repo, commit, path, git_blob_sha}` from
  `git rev-parse HEAD` and `git hash-object` on the committed blob.
  `/evidence/` stays gitignored in pybb; the evidence repo is separate.
- `examples/ledger_push.py <archive_dir | bundle>`: the push (H.2).
  Backfill is limited to **legacy bundles** (signed, no nonce →
  `bundle/sha256:…` records): today's `evidence/2026*` archives are
  post-appraisal packages (B.0 finding) with no signed bytes and no
  nonce, so they cannot become evidence records and are left as they are.

## E. Retrieve and appraise from the ledger (pybb only)

- `ledger.fetch(nid) -> (records, evidence_package)`: `verifiedGet`
  the run's keys plus locator records, then resolve bytes via the
  locators in order: local path, GitHub blob (`gh api
  repos/{repo}/git/blobs/{sha}` or raw URL). Refuse if
  `sha256(bytes) != blob_sha256`.
- `appraise_record(client, protocol, ledger, nid) -> LedgerAppraisal`:
  the B.5 procedure — generalizes `verify_bundle`'s APPR-only run
  (`TERM = APPR`, `EVIDENCE = fetched package`, session carrying the two
  nonce ASPs); response interpreted by the summarizer. Report fields as
  in B.5; truthy iff all hold.
- `examples/appraise_from_ledger.py <nid | --latest pid>` prints
  the chain: nonce → evidence → live appraisal → verdict → fresh audit
  appraisal (signed, nonce-bound), with immudb tx ids so a reader can cross-check in
  `immuclient`.
- Blackboard: `ledger_request(nid)` = `{"ledger_nonce": nid}` routes the
  predicate to `appraise_record` instead of a live run, so a tier can be
  "re-appraise what the ledger holds" (audit rung). The Verdict is truthy
  iff the verified reads, byte and nonce-id checks, and the fresh signed
  appraisal all hold; an audit that disagrees with the recorded verdict
  is a failing Verdict whose `error` says so.

## F. Tests, docs, ops

- Unit (no server): record canonicalization and `nid` derivation from a
  package; structural check of the innermost `generate_nonce` event;
  `FileLedger` chain and tamper detection; duplicate-`nid` refusal;
  pointer parsing.
- Integration, marker `ledger` (skipped unless `PYBB_IMMUDB=1` and the
  server answers): one-batch commit and `verifiedGet` round trip,
  tampered-value detection via client state, SQL mirror query. Marker
  `cvm` + `ledger`: full run with `generate_nonce` → commit → fetch →
  `appraise_record` passes; re-pushing the same archive → duplicate
  nonce error; mutated archived bytes → `bytes_match` false; mutated
  nonce slot → `signature_ok` false.
- Ops: `scripts/immudb_dev.sh` installs/starts the Homebrew service
  (`brew install immudb && brew services start immudb`), rotates the
  default admin password, creates db `pybb` and a non-admin user, and
  (optionally) a server signing key. `tests/conftest.py` gains an
  `immudb_server` session fixture that launches an ephemeral binary
  (temp dir, free port) when `immudb` is on PATH and skips the `ledger`
  marker otherwise. Evidence repo: private, `main`
  protected against force-push. INSTALL.md gains a "ledger (optional)"
  section; `docs/ledger.md` documents the record schema, keys,
  `immuclient` recipes, the push cadence, and the restore procedure
  (H.4). A restore drill (H.4 steps 1–6 into a scratch instance) is part
  of the integration suite under the `ledger` marker.

## G. Two-run pre-registration: challenge freshness (planning, 2026-11-18)

**STATUS: plan only; nothing implemented.** Opt-in upgrade of a run's
guarantee from `freshness: post-hoc` (B) to `freshness: pre-registered`.
Valid whether the attester is remote or a separate process on the same
host. Sections A–F, H and I need no schema change; what changes is listed
in G.6.

### G.0 What it adds, and what it does not

Under B the appraiser first learns a run's nonce from the package itself,
so a replayed or precomputed package is indistinguishable by the nonce
(binding, uniqueness and ordering hold; freshness does not). Under G the
appraiser **generates and records the nonce before the attester runs**,
hands it over as initial evidence, and the CVM's `nonce_appr` judges that
the package carries exactly that nonce. The appraiser's knowledge of `N`
is now independent of the package, which is what freshness needs. Still
out of scope: a distinct appraiser signing key (today appraiser and
attester use the same demo RSA key, so the challenge signature proves
origin only by process separation) and multi-place terms (`@P1`), which
this design accommodates but does not exercise.

### G.1 Run 1 — the challenge

Executed by the appraiser (pybb) through the CVM, no measurements:

```
lseq (asp generate_nonce {asp_targid: nonce_targ, bytes: 32,
                          requested_protocol: <pid>, requester: <appraiser_id>,
                          issued_at: <RFC 3339>}) SIG
```

- `generate_nonce` draws `N`; its args carry the **request metadata**, which
  rides in the (unsigned) evidence type and is also recorded in the nonce
  record. `SIG` at the appraiser's place signs `N`: the challenge package
  `P1 = [sig_a, N]` is the appraiser's signed statement "I am challenging
  protocol `<pid>` with this nonce, now".
- `nid = sha256(N)` as everywhere. `P1` is archived as
  `<pid>.challenge.json.gz` and is a blob like any other (locator target
  `challenge`).
- Spike item: the CVM's `generate_nonce` ignores unknown args today; the
  CVM must accept the extra arg keys in the term (they are opaque JSON) —
  expected to pass, since `hashfile` args already carry arbitrary keys.

### G.2 Issue — the ledger write that makes it a challenge

Before run 2 pybb commits, in one batch:

| key | body |
|---|---|
| `nonce/<nid>` v1 | `{state: issued, freshness: pre-registered, role: measurement, nonce_b64, nonce_bytes, protocol_id: <pid>, requested_protocol: <pid>, requester: <appraiser_id>, issued_at, expires_at, challenge_sha256: sha256(canonical P1)}` |
| `locator/<nid>/1` | the challenge blob, `target: challenge`, local path |

The immudb transaction id and timestamp of this batch are the witness that
the nonce and the request existed before any measurement; the evidence
record written later carries `issued_tx` so an auditor can check the order
without the journal. `verifiedGet` after the write proves inclusion as for
every batch.

### G.3 Run 2 — the attestation, challenged

```
EVIDENCE = P1 (with expected_b64 injected, see below)
TERM     = lseq (bseq left_path (asp NULL) M) SIG
```

- `P1` is the request's initial evidence (the `build_request` seam). The
  measurement term no longer generates a nonce: `M` is the protocol's
  measurement term with APPR stripped and SIG detached, as in B.1.
- `bseq left_path (asp NULL) M`: the left branch keeps `P1` unchanged
  (`NULL` is Copland's identity ASP, already used by provisioning as
  `_NULL_ASP`), the right branch measures with empty initial evidence —
  the same device B.1 uses to avoid the spike's "nonce copied into every
  branch" finding. `SIG` at the attester then covers `P1` (its appraiser
  signature and `N`) together with every measurement.
- Before dispatch pybb injects `expected_b64 = base64(N)` into the
  `generate_nonce` event's args **in `P1`'s evidence type**. This is the
  `_inject_goldens` pattern (B.9 rule 2): pybb supplies the expectation,
  the CVM compares. `nonce_appr` already implements the check (section C).
- Spike items: `NULL` accepted as a `bseq` branch with evidence flowing
  through unchanged; the summarizer type-checks a package whose innermost
  events are `sig` (appraiser) over `generate_nonce`; `sig_appr` over the
  appraiser's signature passes with today's shared demo key.

### G.4 Appraise, commit, consume

The appraisal run is B.6 unchanged (`EVIDENCE` = the raw package of run 2,
whose `P1` subtree already carries `expected_b64`). The verified summary
then contains `nonce_appr` = equality with the registered nonce,
`sig_appr` for the **appraiser's** signature over the challenge and
`sig_appr` for the attester's signature over the run.

Commit (one batch, as B.3/B.4) with two differences:

- `nonce/<nid>` **v2** `{state: bound, evidence_tx}` replaces the B.3
  "committed" state; `commit_run` accepts a pre-registered nonce **only if
  its latest version is `issued`, unexpired, for this protocol, with
  `expected_b64` equal to the package's nonce slot**, and refuses otherwise
  (`bound`/`consumed` = replay; `expired` = stale challenge; mismatch =
  wrong challenge). The B duplicate rule (refuse any existing nonce) applies
  when the nonce record is absent or not `issued`.
- after the live appraisal pybb writes `nonce/<nid>` **v3** `{state:
  consumed}`; pybb never dispatches a consumed or bound nonce again.
  Versions are new values of the same key (immudb keeps history;
  `immuclient history nonce/<nid>` shows issued → bound → consumed; the
  FileLedger appends a line and `_latest` moves).

Expiry is pybb policy, like duplicate refusal: `expires_at = issued_at +
LedgerConfig.challenge_ttl` (default 1 h). A challenge found expired at
commit is marked `nonce/<nid>` `{state: expired}` and the run is refused
(fail closed). Audits (B.5) re-inject `expected_b64` from the nonce
record before their appraisal run; the audit's `nonce_wellformed` then
reads as nonce **equality**, not just well-formedness.

### G.5 Records (additions to section I, all additive within v1)

- `nonce`: `state` gains `issued | bound | consumed | expired` (B's
  `committed` stays for post-hoc runs); new optional fields
  `requested_protocol`, `requester`, `issued_at`, `expires_at`,
  `challenge_sha256`, `evidence_tx`.
- `evidence`: new optional `issued_tx` (the tx of nonce v1) and
  `challenge_sha256`; `freshness: pre-registered`.
- `locator.target` gains `challenge`.
- `appraisal`: unchanged; its `nonce_appr` component now means equality.
- Assurance is unchanged (`signed+nonce`); freshness is the orthogonal
  label that moves. SQL mirror: `freshness` column already exists.

### G.6 Code changes

| module | change |
|---|---|
| `ledger.py` | `NonceRecord` fields/states above; `commit_run` state-aware acceptance (G.4); `Ledger.set_nonce_state(nid, state, **fields)` writing a new version; `EvidenceRecord.issued_tx/challenge_sha256`; `Locator.target` `challenge` |
| `ledger_immudb.py` | nothing structural; `get_record` already returns the latest version; add `versions(key)` via `history()` for audits/CLI |
| `ledger_runs.py` | `challenge_term(pid, requester, issued_at)`, `issue_challenge(client, lp, ledger, config) -> Challenge(P1, nid, tx)`, `challenged_measurement_request(lp, P1_with_expected)`, `inject_expected_nonce(et, nonce_b64)` (mirrors `inject_binding_golden`); `attest_with_ledger` branches on `config.freshness`; audits re-inject from the record |
| `client.py` | `ProtocolDir.build_request(initial_evidence=None)` (the seam G has pointed at since the first draft) |
| `knowledge_sources.py` | none beyond passing `config` (already done) |
| `readiness.py` | report `freshness` per protocol: `pre-registered` requires the `NULL` ASP acceptance spike to have passed and `sig` present |
| `ledger_repo.py` | `challenge` blobs push like any blob; `verify_mirror` already hashes every blob a record names |
| `examples/appraise_from_ledger.py` | print the nonce lifecycle (versions) in the chain |
| asp-libs / rust-am-lib / CVM | **no changes**: `generate_nonce` and `nonce_appr` (with `expected_b64`) already exist; `NULL` and `SIG` are built in |

Configuration: `LedgerConfig.freshness: Literal["post-hoc", "pre-registered"]
= "post-hoc"` (per-protocol override via `freshness_overrides: {pid: level}`
for a gradual rollout) and `challenge_ttl: str = "1h"`.

### G.7 Cost

Three CVM invocations per protocol run instead of two; the challenge run
is milliseconds (one ASP and a signature). One extra ledger batch per run
(the issuance) plus one version write (consume). Archive gains one small
blob per run.

### G.8 Tests and spike

- Spike (half a day, before coding): G.1 extra args accepted; G.3 `NULL`
  branch with `P1` flowing through; summarizer accepts the challenged
  package shape; `nonce_appr` equality pass/fail with injected
  `expected_b64`; APPR-only re-run with re-injected expectation.
- Unit (canned packages from the spike): challenge term and record;
  `commit_run` acceptance matrix (issued/bound/consumed/expired/
  mismatch/absent); versions in FileLedger; audit re-injection.
- Integration (real CVM, l1a and the Rocq verification protocol):
  challenged run passes; re-dispatching the same challenge is refused as
  replay; a package from an old challenge presented against a new one
  fails `nonce_appr` (judged in the CVM); expired challenge refused;
  `immuclient history nonce/<nid>` shows the lifecycle.

### G.9 Decisions to make before coding

1. **Default freshness**: keep `post-hoc` as the default and make
   `pre-registered` opt-in per protocol (recommended for a gradual
   rollout), or flip the default once the spike passes?
2. **Challenge TTL**: 1 h default? Long tool runs (Rocq verification) need
   minutes, not hours; a tight TTL narrows the window a stolen challenge
   is usable.
3. **Appraiser signature on the challenge**: include `SIG` in run 1
   (recommended: the challenge is then provably the appraiser's), knowing
   it is the same demo key as the attester's until the key-custody
   follow-up lands.
4. **Appraiser nonce of the appraisal run**: leave it post-hoc (its job is
   uniqueness), or pre-register it too for symmetry?
5. **Request metadata in args**: `requested_protocol`, `requester`,
   `issued_at` as proposed; anything else the relying party should
   state up front (e.g. a `purpose` or episode label)? Note the args are
   unsigned type data, mirrored into the signed nonce record.
6. **Attester receipts (speculative; not for the first G change set).**
   Should the attester place be allowed to write to the ledger at all?
   - *Case for:* two-way non-repudiation. Today the ledger is the
     appraiser's account of what the attester produced; if the attester
     commits a receipt for its signed package *before* handing it over,
     the appraiser cannot later deny receipt, suppress a run, or alter
     what was judged, because the attester's statement exists
     independently and first. Relevant only once appraiser and attester
     are parties who do not fully trust each other.
   - *Case against:* every ledger guarantee assumes one writer applying
     one policy (duplicate refusal, assurance minimum, the G lifecycle).
     An attester with write access could write run-shaped records that
     were never appraised, flood nonces to force collisions, or race the
     appraiser's commit. Its genuine testimony — the signature over the
     measurements — is already in the package and cannot be forged or
     altered by the appraiser, so receipts add a witness and a timestamp,
     not evidence.
   - *If wanted, the shape:* keep run records single-writer and let the
     attester write exactly one kind, `receipt/<appraiser_id>/<nid>`:
     `{package_sha256 (= rawev_sha256 or blob hash), nid, attester_id,
     signature over those fields, created_at}`, written with immudb's
     key-must-not-exist precondition so it can never overwrite. The
     appraiser's `commit_run` treats receipts as untrusted input: it
     cites the receipt's tx id on the evidence record (`receipt_tx`) and
     `verify_mirror`/`reconcile` check that the receipt's hash matches the
     package the appraiser recorded. Order in the ledger then shows both
     parties' statements.
   - *immudb feasibility:* straightforward — one database user per place
     (permissions are per database, so the key-prefix discipline is
     pybb's), the shared TLS instance of decision 3 reachable from the
     attester, each client keeping its own verified state. Moderate work
     on the pybb side (receipt record kind, precondition writes,
     commit-time cross-check, reconcile rule).
   - *Recommendation:* defer. Not needed for a single organization; revisit
     when a second party's word should not depend on the appraiser's
     ledger alone.

## H. Evidence repo: durable blobs, ledger mirror, and restore

Decisions 2 and 5 (resolved): the ledger is **pointer-primary** — no
evidence bytes inside immudb — and a separate GitHub repository (private
by the original decision; made public on 2026-11-18, see the status note)
— **any repository the operator chooses**: `LedgerConfig.
evidence_repo` (env `PYBB_EVIDENCE_REPO`) names a local clone and the
locators' `repo` slug is read from its `origin` remote; nothing in the
code assumes a name — is the durable store
for the blobs *and* the offsite mirror of the ledger itself. immudb
holds the verifiable index; the repo holds everything needed to rebuild
it. Records are ~1–2 KB, so immudb needs no retention/truncation; the
repo grows by the gzipped evidence (~80 KB per archive directory today, 87.5 MB
for the whole history so far).

### H.1 Repository layout (content-addressed, append-only by convention)

```
blobs/<sha256>.json.gz              evidence packages and provision bundles
ledger/journal.jsonl                one line per immudb tx, in tx order:
                                    {tx, ts, keys:[...], content_sha256:{key: sha}}
ledger/records/<nid>/{nonce,evidence,verdict}.json
ledger/records/<nid>/locator-<n>.json, appraisal-<seq>.json
ledger/bundles/<nid>.json
ledger/state/<tx>.json              immudb state at each push:
                                    {db, tx_id, tx_hash, signature?, signing_pub_fp?}
ledger/backups/<from_tx>-<to_tx>.bkp   immuadmin hot-backup segments (H.3)
runs/<archive_dir>/manifest.json    human index: protocol → nid → blobs (push-time grouping, not a ledger concept)
```

Blob and record files are written with the exact canonical bytes the
ledger holds, so `content_sha256` in the journal verifies a file against
the ledger and vice versa. Nothing under `blobs/` or `ledger/records/` is
ever modified; a correction is a new record. Branch protection on `main`
(no force-push) is part of the ops setup.

### H.2 Push cadence (extends D)

1. Per run: ledger batch commit (B.4) with the `local` locator only.
2. Per archive directory, after its last run: `ledger_push.py <archive_dir>` copies
   new blobs and records into the clone, appends the journal lines for
   every tx since the last push, writes `ledger/state/<tx>.json` (the
   server's current state, signed if the server runs with
   `--signingKey`), appends a hot-backup segment (H.3), updates the
   `runs/<archive_dir>/manifest.json`, and makes **one git commit** — a consistent snapshot
   — then pushes. On success it appends a `github` locator record per run
   (commit SHA, path, git blob SHA), making those runs `durable`.
3. `ledger_reconcile.py`: lists runs without a `github` locator, retries
   the push, verifies remote blobs by hash on request, and compares the
   live server state against the latest mirrored state (a rolled-back or
   rewritten server is caught here).

### H.3 Two complementary backups of the ledger, both in the repo

| | JSON mirror (`ledger/records` + `journal.jsonl`) | hot-backup segments (`ledger/backups/`) |
|---|---|---|
| produced by | pybb, from its own records | the operator: `immuadmin hot-backup pybb -o seg.bkp` (after `immuadmin login`), handed to `ledger_push.py --backup-segment seg.bkp`; not automated because `immuadmin` holds an interactive login token |
| readable without immudb | yes | no |
| restore result | a **new** ledger with identical content; new tx ids and roots | the **same** ledger: identical tx ids, hashes, proofs |
| old client state still verifies | no (reseeded) | yes |
| guards against | loss of immudb, format or version change, "what was attested" questions with no server at all | loss of immudb, with exact proof continuity |

Each `state/<tx>.json` is an external witness: a GitHub commit pins the
server's root at that tx, so any later instance can be checked against
history by anyone with the repo.

### H.4 Restore procedure (from a chosen commit of the evidence repo)

Preconditions: a clone checked out at the commit to restore from
(normally `main`; any older commit is also a consistent snapshot since
each push is one commit), a fresh immudb server, pybb with the `ledger`
extra.

1. **Verify the mirror before trusting it** —
   `ledger_restore.py verify <clone>`: every `ledger/records` file
   re-hashes to its `content_sha256` in the journal; every blob a record
   points to exists and matches `blob_sha256`; the journal's tx
   numbers are contiguous; each `state/<tx>.json` signature checks
   against the archived signing public key when present; the git history
   is linear from the first push (and commit signatures verify when the
   pushing account signs).
2. **Exact restore (preferred when the backup segments are present)** —
   `immuadmin database create pybb` is *not* run; instead
   `immuadmin hot-restore pybb -i <segments concatenated in order>`
   creates the database with the original tx ids and hashes. Then
   `ledger_restore.py check <clone>`: `verifiedGet` every key in the
   journal using the **old client state** from the latest
   `state/<tx>.json` — every inclusion and consistency proof must pass.
   This is the proof that the restored instance *is* the mirrored one.
3. **Content restore (when no segments exist, or they fail)** —
   `immuadmin database create pybb`, then `ledger_restore.py replay
   <clone>`: one `execAll` batch per journal line, in order, writing the
   same keys with the same canonical values (so `content_sha256`
   matches) and the same SQL mirror rows; the original tx id is kept in
   a side key `restore/txmap/<new_tx>` → `orig_tx`, never inside a
   record value. The client state file is reset and reseeded from the
   new instance.
4. **Record the restore** — append `restore/<ts>` to the ledger:
   `{source_commit, source_last_state_tx, mode: exact|replay, tx_count}`,
   and push it to the repo on the next push. A restore is itself
   an event the ledger should remember.
5. **Reconcile locators** — `ledger_reconcile.py --verify-all`: for every
   evidence record, resolve at least one locator. On a machine without
   the original `evidence/` directory the `local` locators fail and the
   `github` locators serve; `ledger.fetch` already falls through.
   Optionally re-materialize `evidence/` from `blobs/` for local speed.
6. **Smoke test** — `appraise_from_ledger.py --latest <pid>` on one
   protocol per target family: fetch from the repo, hash-check,
   appraisal-only CVM run, agreement with the recorded verdict.

What restore cannot do: reproduce the *old* root hashes under a content
replay (step 3) — those remain witnessed only by the mirrored states and
git history; and recover anything that was never pushed (runs whose
only locator was `local` on a lost disk) — the reconciler's backlog
count exists so that window is visible, not silent.

## I. Record schema v1

Plain pybb JSON (decision 4: no in-toto envelope for now). Every record
is a JSON object; the stored immudb value is its **canonical form**:
`json.dumps(obj, sort_keys=True, separators=(",", ":"),
ensure_ascii=False)` encoded UTF-8. `content_sha256` (in the journal and
the SQL mirror) is the sha256 of exactly those bytes. Conventions:
hashes are lowercase hex; nonce and evidence bytes are standard base64
with padding; timestamps are RFC 3339 UTC with `Z`; sizes are bytes.

### I.1 Common envelope (every record)

| field | type | meaning |
|---|---|---|
| `schema` | string | `"pybb-ledger/v1"`; additive changes stay v1, breaking changes bump it and readers accept both |
| `kind` | enum | `nonce` `evidence` `verdict` `locator` `appraisal` `bundle` `restore` |
| `nid` | hex | the run's nonce id (null on legacy bundles, absent on `restore`) |
| `created_at` | timestamp | when pybb built the record (immudb's tx time is the authoritative order) |
| `committer_fp` | string | `sha256:<hex>` of the verifying public key pybb trusts (as `verify_baseline.key_identity`) |
| `pybb_version` | string | package version that wrote the record |
| `appraiser_id` | string | opaque, stable id of the pybb installation that wrote the record (random, kept in config; to become the appraiser signing-key fingerprint under the key-custody follow-up). Never a hostname or username; the id→machine mapping lives outside the ledger |

Pydantic models carry the envelope as a base class; `kind` is the
discriminator. Unknown fields are preserved on read (forward
compatibility), never dropped.

### I.2 `nonce/<nid>`

```json
{"schema":"pybb-ledger/v1","kind":"nonce","nid":"3f9a…",
 "nonce_b64":"q4Yd…==","nonce_bytes":32,
 "role":"measurement","for_nid":null,
 "state":"committed","freshness":"post-hoc",
 "protocol_id":"temp_control_aadl_slang_l1a",
 "created_at":"2026-11-17T15:02:11Z","committer_fp":"sha256:9c1e…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

`nid == sha256(base64decode(nonce_b64))` is checked on write and read.
`role` is `measurement` (the run's nonce) or `appraisal` (an appraiser
nonce, B.6; then `nid` is the `anid` and `for_nid` names the run it
judged). The nonce record describes the nonce, not its place in the evidence:
the event's `asp_targid` and RawEv slot live on the evidence record's
`nonce` object (I.3). `protocol_id` stays here because under section G
the record is written before any evidence exists.
`state` is `committed` in this plan; section G adds `issued`, `bound`,
`consumed` (as new versions of the same key) and `requested_protocol`,
`issued_at`.

### I.3 `evidence/<nid>`

```json
{"schema":"pybb-ledger/v1","kind":"evidence","nid":"3f9a…",
 "protocol_id":"temp_control_aadl_slang_l1a",
 "term_sha256":"…","session_sha256":"…","manifest_sha256":"…",
 "response_sha256":"…","blob_sha256":"…","blob_bytes":2058,"encoding":"gzip+json",
 "rawev_count":5,"rawev_sha256":"…",
 "signature":{"present":true,"slot":0,"asp":"sig","signer_fp":"sha256:9c1e…"},
 "nonce":{"slot":4,"asp":"generate_nonce","asp_targid":"nonce_targ"},
 "assurance":"signed+nonce","freshness":"post-hoc","exception_reason":null,
 "tooling":{"kind":"bundle","ref":"<sha256 of the attestation_tools bundle>"},
 "locators":[{"kind":"local","path":"evidence/20260731-123205/temp_control_aadl_slang_l1a.response.json.gz","appraiser_id":"ap-4f1c"}],
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

- The record describes the **raw signed package** from the measurement
  run (B.0), never the appraisal response. It carries no episode, run,
  or sequence fields (open point 5): orchestration lives on the
  blackboard, which links to the ledger via `Verdict.nonce_id`.
- Two content hashes on purpose: `response_sha256` is over the canonical
  JSON of that package — the stable identity of the evidence,
  independent of compression — and `blob_sha256` is over the archived
  bytes exactly as stored (gzip is not reproducible), which is what every
  fetch verifies and what names the blob in the evidence repo.
- `rawev_sha256` is sha256 over the flattened `RawEv` bytes — exactly
  what the `hashevidence` ASP computes — so an appraisal package's
  binding slot (B.6, I.6) is compared to it directly.
- `term_sha256`/`session_sha256`/`manifest_sha256` are over the canonical
  JSON of the ProtocolDir files used for the run, so "same protocol
  configuration" is a hash comparison.
- `signature.slot` / `nonce.slot` are `RawEv` indices recorded at
  commit time so readers need not re-derive evidence layout.
- `assurance` is computed from the package (B.7); `exception_reason` is
  non-null only when the run committed below `min_assurance` via an
  explicit exception.
- `tooling` references the Copland evidence that identifies the
  binaries in force (B.8): the blessing bundle by default, or that
  episode's tooling run under a cadence. Never a pybb-computed hash.
- `locators` holds only what is known at commit time (the local path);
  everything later is a `locator` record. There is **no `durable`
  field**: durability is derived at read time (≥2 locator kinds
  resolve), never stored in an append-only record.

### I.4 `verdict/<nid>`

```json
{"schema":"pybb-ledger/v1","kind":"verdict","nid":"3f9a…",
 "protocol_id":"temp_control_aadl_slang_l1a",
 "passed":false,"components_total":14,"components_failed":1,
 "failing":[{"targ_id":"tempsensor_targ","appr_asp":"goldenbytes_appr","reason":"File contents do not match"}],
 "components_sha256":"…","appraisal_seq":1,
 "evidence_assurance":"signed+nonce","appraisal_assurance":"signed+nonce",
 "interpreter":{"kind":"verified-summary","tool":"copland-evidence-tools"},
 "error":"",
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

The full `ComponentResult` list is **not** in the ledger (it can reach
tens of KB); it is a third run artifact — `<pid>.components.json.gz`
beside the packages, with locators like any blob — and hashed here. It is
re-derivable from the blob via the appraisal run plus the summarizer.
`appraisal_seq` names the `appraisal` record (I.6) the components came
from — always `1`, the live appraisal. `interpreter` names the tool
only; its identity is covered by the `tooling` reference (B.8), never a
pybb-computed hash. `interpreter.kind` is
`verified-summary` or `legacy-walker`; a failed run has `passed:false`,
empty `failing`, and a non-empty `error`.

### I.5 `locator/<nid>/<seq>`

```json
{"schema":"pybb-ledger/v1","kind":"locator","nid":"3f9a…","seq":1,
 "target":"evidence","blob_sha256":"…",
 "locator":{"kind":"github","repo":"ku-sldg/pybb-evidence","commit":"a1b2…","path":"blobs/<blob_sha256>.json.gz","git_blob_sha":"e5f6…"},
 "verified":true,
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

A `local` locator carries the writer's `appraiser_id` so a reader knows
whose filesystem the path refers to; the reconciler resolves only
local locators bearing its own id. `target` is `evidence`, `appraisal`, `components`, or `bundle`. `locator.kind` is `local` or
`github` now; future kinds (`oci`, a second git remote) add no schema
change. `verified` records that the pusher re-read the remote bytes and
matched `blob_sha256`.

### I.6 `appraisal/<nid>/<seq>` (replaces the earlier `audit` kind)

One per appraisal run over the run's raw package: `seq 1` is the live
appraisal (B.0), later `seq`s are audits (B.5). Keyed by the evidence
run's `nid`; the appraiser's own nonce is `anid`.

```json
{"schema":"pybb-ledger/v1","kind":"appraisal","nid":"3f9a…","seq":1,
 "mode":"live","anid":"7b2c…",
 "response_sha256":"…","blob_sha256":"…","blob_bytes":1180,"encoding":"gzip+json","rawev_sha256":"…",
 "binding":{"slot":2,"asp":"hashevidence","evidence_hash":"…","matches_evidence":true},
 "signature":{"present":true,"slot":0,"asp":"sig","signer_fp":"sha256:9c1e…","verified":true},
 "nonce":{"slot":1,"asp":"generate_nonce"},
 "assurance":"signed+nonce","freshness":"post-hoc",
 "passed":false,"components_sha256":"…",
 "interpreter":{"kind":"verified-summary","tool":"copland-evidence-tools"},
 "tooling":{"kind":"bundle","ref":"<sha256 of the attestation_tools bundle>"},
 "checks":{"ledger_verified":true,"bytes_match":true,"nid_ok":true},
 "locator_used":{"kind":"local"},
 "agrees_with_recorded_verdict":null,
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

- `response_sha256`/`blob_sha256`/`rawev_sha256` describe the appraisal
  package itself, with the same meanings as on the evidence record.
- `binding.evidence_hash` is the `hashevidence` slot (sha256 over the
  raw package's flattened `RawEv` bytes). On the live appraisal pybb
  only records it; `matches_evidence` is the `goldenbytes_appr` verdict
  from a CVM-native audit of the appraisal package (B.6) and is `null`
  until one has run. This is what ties an
  appraisal to the exact bytes it judged, independent of the ledger.
- `checks` and `locator_used` are meaningful for `mode: audit`;
  `agrees_with_recorded_verdict` is `null` on the live appraisal and a
  boolean on audits of the raw package.
- `audits_seq` (step 5): `null` when the raw package was judged; the
  audited appraisal's `seq` when this record is a CVM-native audit of an
  appraisal package (B.6). Such a record's `binding` hashes the
  *appraisal* package it judged, its `binding.matches_evidence` is the
  `goldenbytes_appr` verdict over that package's own binding slot, and
  its `interpreter` is `legacy-walker` (the summarizer refuses the
  shape). The live record's `matches_evidence` stays `null`: records are
  immutable, so the judgment lives on the audit record.
- `tooling` references the Copland evidence (B.8) identifying the
  binaries in force for this appraisal; a disagreement between
  appraisals is interpretable only with it.

### I.7 `bundle/<nid>` (legacy: `bundle/sha256:<bundle_sha256>`)

```json
{"schema":"pybb-ledger/v1","kind":"bundle","nid":"5d0e…",
 "protocol_id":"isolette_sysmlv2_rust_props",
 "response_sha256":"…","blob_sha256":"…","blob_bytes":106886,"encoding":"json",
 "golden_ts":"2026-08-19T10:07:00Z","targets":5,"rawev_count":7,
 "signature":{"present":true,"slot":0,"asp":"sig","signer_fp":"…"},
 "nonce":{"slot":6,"asp":"generate_nonce","asp_targid":"nonce_targ"},
 "assurance":"signed+nonce","freshness":"post-hoc",
 "tooling":{"kind":"bundle","ref":"<sha256 of the attestation_tools bundle>"},
 "locators":[{"kind":"local","path":"golden/_bundles/isolette_sysmlv2_rust_props/provision_bundle.json","appraiser_id":"ap-4f1c"}],
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

Provisioning runs carry `generate_nonce` (open point 4), so a bundle is
a signed package like any other and keys by `nid`; it keeps its own
`kind` because it has no verdict at creation. Legacy bundles (no nonce)
key by content hash with `nid: null`, `nonce: null`, `assurance:
signed`. A `verify_bundle` audit is recorded as an `appraisal` record
under the bundle's key. The `attestation_tools` bundle (B.8) is one of
these; its `tooling` field is null.

### I.8 `restore/<created_at>`

```json
{"schema":"pybb-ledger/v1","kind":"restore",
 "mode":"exact","source_repo":"ku-sldg/pybb-evidence","source_commit":"c3d4…",
 "source_last_state_tx":48211,"tx_count":48211,
 "created_at":"…","committer_fp":"…","pybb_version":"0.1.0","appraiser_id":"ap-4f1c"}
```

`mode` is `exact` (hot-restore) or `replay` (journal replay; then
`txmap` lives under `restore/txmap/<new_tx>`).

### I.9 Repo-side companions (not immudb values)

- `ledger/journal.jsonl` line (one per tx; a run's batch lists all five
  keys):
  `{"tx":48211,"ts":"…","db":"pybb","keys":{"nonce/3f9a…":"<content_sha256>","evidence/3f9a…":"…","appraisal/3f9a…/1":"…","nonce/7b2c…":"…","verdict/3f9a…":"…"}}`
- `ledger/state/<tx>.json`:
  `{"db":"pybb","tx_id":48211,"tx_hash_b64":"…","signature_b64":"…","signing_pub_fp":"sha256:…","captured_at":"…"}`
- `ledger/records/<nid>/` holds the records and a pointer (by hash) to
  the run's three blobs — raw package, appraisal package, components
  list — which live content-addressed under `blobs/` (open point 2).

### I.10 SQL mirror (`attestation_records`)

`key VARCHAR[128] PRIMARY KEY, kind VARCHAR[16], nid VARCHAR[64],
protocol_id VARCHAR[96], passed BOOLEAN (NULL except on verdict/appraisal
rows), assurance VARCHAR[16], freshness VARCHAR[16], blob_sha256
VARCHAR[64], created_at VARCHAR[32] (RFC 3339, sorts lexically),
content_sha256 VARCHAR[64]` — one row per record; `content_sha256` lets a
SQL reader verify a row against the KV value. Indexes on `(nid)` and
`(protocol_id, created_at)`.

Implementation notes (step 4): the KV batch is the ledger (`execAll`,
atomic); mirror rows are written **after** it and are a derived view — a
mirror failure is logged and never undoes the KV tx, and
`ImmudbLedger.rebuild_mirror()` regenerates every row from the KV history.
immudb-py 1.5 quirks met: it cannot bind a NULL parameter (hence two
UPSERT variants), indexed SQL keys are size-capped (hence VARCHAR[128]),
and `txById` returns the tx's keys as a list rather than the tx object.

### I.11 Schema open points (all resolved)

1. *Resolved*: opaque `appraiser_id` on the envelope and on `local`
   locators; no hostname or username anywhere in the ledger.
2. *Resolved*: repo-only, as a third run artifact with the same
   lifecycle as the two packages — written at run time to the archive
   directory as `<pid>.components.json.gz` (canonical JSON, gzipped),
   hashed into `verdict.components_sha256`, given a `local` locator on
   the evidence record (`target: components`), copied to
   `blobs/<sha256>.json.gz` by the push with a `github` locator
   appended, and counted in durability. The ledger never holds the
   list; it stays re-derivable from the raw package.
3. *Resolved*: tooling identity comes only from Copland evidence (B.8):
   an `attestation_tools` protocol measured by the CVM at provisioning
   (default) or on a configurable cadence; evidence and appraisal
   records carry a `tooling` reference to that bundle or run. pybb
   never hashes tool binaries.
4. *Resolved*: provisioning terms get `generate_nonce` first, so a
   bundle has the same shape as a measurement package (nonce,
   measurements, signature), keys as `bundle/<nid>`, carries
   `assurance: signed+nonce` and the `nonce` slot, and every re-blessing
   is a distinct event (deterministic RSA would otherwise make unchanged
   re-provisionings byte-identical — the problem `force_timestamp`
   works around today). Bundle verification ignores non-golden events
   and `extract_golden_slice` slices ordinary EXTEND nodes, so no
   extraction change is expected (spike confirms). The 40 existing
   bundles stay valid as legacy: keyed `bundle/sha256:<hash>`,
   `nid: null`, `assurance: signed`, until re-provisioned.
5. *Resolved*: the ledger carries **no blackboard or orchestration
   concepts** — no episode, run, or sequence fields on any record. It is
   a ledger of Copland runs, keyed and linked by nonce ids and content
   hashes, verifiable by a reader who knows nothing of pybb. The link
   runs the other way: `Verdict.nonce_id` on the blackboard history maps
   every key and episode to its ledger run. Grouping for the evidence
   repo is a push-time detail: the archive directory name (now
   timestamp plus a random suffix, generated when the predicate is
   built, fixing same-second collisions) becomes `runs/<name>/` in the
   repo manifest, which lists the nonce ids it holds; locator paths
   embed it. `protocol_id` stays: it names a Copland protocol
   configuration, with term/session/manifest hashes as its identity.

## J. Open decision: multi-member use of the ledger (deferred 2026-11-18)

Other ku-sldg members can already **read** the public mirror
(`ku-sldg/pybb-ledger`) with nothing more than a clone; `fetch_run`, the
audit scripts and `ledger_restore.py verify` work for anyone. Two things
need a decision before they can **write**:

1. **Repository permissions.** `ledger_push.py` needs write access on
   `ku-sldg/pybb-ledger`, granted to an org team (candidates seen in the
   org: `inspecta-team`, `caseteam`, `case`, `faa-a58`, `honeywell`) or to
   named collaborators. Branch protection on `main` (no force-push, no
   deletion, enforced for admins) does not block ordinary pushes. **No
   grants made yet.**
2. **A ledger they can reach.** The immudb behind the mirror is the
   Homebrew service on the appraiser's laptop, and the repository layout
   assumes **one ledger per repository**: `ledger/journal.jsonl` and
   `ledger/state/` record one transaction sequence, so two independent
   immudb instances pushing to the same repo would interleave tx ids and
   fail `verify_mirror`. Options:
   - **Shared immudb instance** (decision 3's deferred path): one server
     on a lab host, TLS, one database user per appraiser; clients change
     only `LedgerConfig` (host, port, credentials). Each member also needs
     `pip install -e '.[ledger]'`, the ledger ASPs built from asp-libs
     `ledger-asps` with rust-am-lib `ledger-verdict-b64`, and their own
     blessing of their stack (`provision_tools.py`; tooling refs are
     per host by design).
   - **Per-appraiser namespacing in the repo**: `ledger/<appraiser_id>/
     journal.jsonl` and `ledger/<appraiser_id>/state/`, blobs and records
     staying shared and content-addressed. A modest change to
     `ledger_repo.py` (`push_archive`, `last_journaled_tx`,
     `verify_mirror`, `replay`, `reconcile`) and the simpler path when
     members mostly work alone and share results.
   Until one of these lands, a member can run pybb with a ledger of their
   own (FileLedger or own immudb) and read the mirror, but must not push
   into it.

## K. Unified bundle records — schema v2 (planning, 2026-11-18; naming settled 2026-11-19)

**STATUS: implemented 2026-11-19** (`ledger.py`, `ledger_runs.py`, `ledger_immudb.py`, `ledger_repo.py`; v1 records readable via `ledger_v1.py`; schema reference in `docs/ledger_records.md`; database `pybb2`). Replaces the parallel `nonce` / `evidence` /
`verdict` / `appraisal` / `bundle` kinds with **one `bundle` record per CVM run
output**, keeping measurement evidence and appraisal evidence distinct by
*role* and *inputs* rather than by record shape, so that several different
appraisals can be recorded over one measurement, before or long after it.

### K.0 Why

Every CVM run — measurement, appraisal, provisioning, tooling blessing,
and (G) challenge — produces the same thing: a signed, nonce'd package
that pybb archives, hashes, lays out and labels. Section I gave each a
record kind with the same twenty fields and a few extras, plus a separate
`nonce` record carrying the identity those records already embed, plus a
`verdict` record that is a reading of one appraisal package. Writing and
reading five parallel kinds for one run is the onerous part. What must
stay distinct is only *what a package is evidence of*: a measurement is
about the target system, an appraisal is about another package, and one
measurement may be judged many times by different appraisal policies.

### K.1 The record: `bundle/<bid>`

`bid` is the bundle's own nonce id — sha256 of the nonce slot that
`generate_nonce` produced in that run (legacy nonce-less bundles:
`bundle/sha256:<blob hash>`). One record kind, one builder
(`describe_package` already computes most of it):

| field | meaning |
|---|---|
| envelope | as I.1 (`schema: pybb-ledger/v2`, `kind: package`, `created_at`, `committer_fp`, `pybb_version`, `appraiser_id`) |
| `role` | `measurement` · `appraisal` · `provision` · `challenge` (G) |
| `protocol_id` | the protocol configuration the run belongs to (for an appraisal: the protocol it appraises) |
| `term_sha256`, `session_sha256`, `manifest_sha256` | the exact term/session/manifest the CVM ran — for an appraisal these identify the **appraisal policy** (companion map, goldens) |
| `response_sha256`, `blob_sha256`, `blob_bytes`, `encoding`, `rawev_count`, `rawev_sha256` | the package's bytes, as today |
| `nonce` | `{slot, asp, asp_targid, b64, bytes}` — the nonce record folded in: the package *is* the nonce's existence |
| `signature` | `{slot, asp, signer_fp}` |
| `assurance`, `freshness`, `exception_reason` | as today |
| `tooling` | `{kind: bundle|run, ref}` as today |
| `inputs` | list of `{pid, binding_slot, binding_hash}`: the packages this run took as initial evidence — an appraisal names the package it judged (with its `hashevidence` binding), a G measurement names its challenge, a measurement or provision has none |
| `verdict` | **appraisal role only**: `{passed, components_total, components_failed, failing[], components_sha256, components_blob_sha256, interpreter}` — the `verdict` record folded in: a verdict is a reading of one appraisal package and lives with it |
| `appraisal_kind` | appraisal role only, caller-chosen label: `live`, `audit`, or a policy name such as `slices-only`, `tools-only`, `golden-set-2026-11` |
| `state` | `committed` today; G lifecycle (`issued`, `bound`, `consumed`, `expired`) lives on the **challenge** package, since that is the nonce that exists before anything else |
| `locations` | every place the blob is or will be, **stated once at commit**: `[{store: "local", path}, {store: "github:<owner/name>", path: "blobs/<blob_sha256>.json.gz"}, …]` — the local entry is where pybb archived the bytes; each remote entry is derived from configuration and the hash (content addressing fixes the path before any push); the components blob reference inside an appraisal bundle carries the same field |

Appraiser nonces no longer need a record of their own: an appraisal
package's `pid` *is* its appraiser nonce id, with the bytes in `nonce`.

### K.2 Links, keys, and the "many appraisals" query

- `judged_by/<input_bid>/<abid>` — a tiny pointer record written in the
  same batch as an appraisal package, so "every appraisal of measurement
  X" is one prefix scan with no secondary index (the role today's
  `appraisal/<nid>/<seq>` prefix plays). Audits and alternative appraisals
  of the same measurement simply add pointers; nothing is sequenced, the
  ledger's tx order is the sequence.
- `mirror/<state_tx>` — one record per push to a store (decision 7):
  `{store, repo, commit, state_tx, state_hash, journal_from_tx,
  journal_to_tx, blobs, blob_hashes_sha256, skipped[]}`. The ledger's
  witness that every bundle at or below `state_tx` had its records and
  blobs mirrored in that commit; the repo's `ledger/state/<tx>.json`
  holds the same `state_tx`/`state_hash` for cross-checking. The push
  verifies each copied blob against its hash before writing it; blobs it
  could not copy are listed in `skipped` with a reason — the one place
  "pending forever" is stated explicitly.
- No `locator` records: locations live on the bundle (K.1) and nothing
  about a run is written after its batch; the per-push `mirror` record is
  the ledger's only post-run write.
- `restore/<created_at>` — unchanged.
- Kinds drop from seven to four: `bundle`, `judged_by`, `mirror`,
  `restore`.

### K.3 What a run writes

| event | batch |
|---|---|
| live run (B.0) | `bundle/<mid>` (measurement) + `bundle/<abid>` (appraisal, `inputs=[mid]`, `appraisal_kind: live`, embedded verdict) + `judged_by/<mid>/<abid>` — locations are on the bundles |
| later appraisal of the same measurement (audit, or a *different policy*) | `bundle/<abid2>` (`inputs=[mid]`, `appraisal_kind` set, `session_sha256` identifying the policy) + `judged_by/<mid>/<abid2>` |
| audit of an appraisal package (B.6) | `bundle/<abid3>` with `inputs=[abid]` — the "audits_seq" field disappears: judging an appraisal is just an appraisal whose input is an appraisal |
| provisioning / blessing | `bundle/<bid>` (`provision`) |
| G challenge | `bundle/<cid>` (`challenge`, `state: issued`), later versions `bound`/`consumed`; the challenged measurement has `inputs=[cid]` |
| push to a store | `mirror/<state_tx>` |

Admission rule unchanged in spirit: a batch is refused if any `bundle/`
key it writes already exists (the nonce-uniqueness rule, now literally key
uniqueness), except the G challenge's own versions. immudb's
key-must-not-exist precondition can enforce it server-side for every
non-challenge package (the only writer that versions is the appraiser,
and only on `challenge` keys).

### K.4 Different appraisals over one measurement

The design's purpose. `appraise_bundle(client, ledger, mid, protocol,
session_override=None, appraisal_kind=...)` fetches the measurement
package by locator, runs the B.6 signed appraisal term with the chosen
session (companion map / goldens — e.g. a slices-only session omits the
hash companions, a historical-golden session injects an older golden set),
and writes one appraisal package plus pointer. Every such appraisal is
identified by its own nonce, bound to the measurement by hash, labelled
by `appraisal_kind` and pinned by `session_sha256`, so readers can compare
verdicts across policies for the same measured bytes. The blackboard's
`Verdict.ledger_ref` names the appraisal package it used (`bundle/<abid>`),
not a run.

### K.5 Readers

- `get(bid)` returns the bundle; `appraisals_of(mid)` scans `judged_by/<mid>/`;
  `inputs` walks the other way. The chain printed by
  `appraise_from_ledger.py` becomes a small graph: measurement → its
  appraisals → audits of those.
- `fetch(bid)` reads one bundle and tries its `locations` in order
  (local path, then each remote store's derived path in the configured
  clone — fetching if absent — then the hosting API), refusing bytes that
  do not hash to `blob_sha256`. One ledger read, no pointer scan.
- Durability: a bundle's remote location is live when the bundle's tx is
  at or below the latest `mirror` record for that store and its hash is
  not in that record's `skipped`. `reconcile` compares bundle txs with
  mirror records and spot-checks the clone; the backlog is "bundles above
  the latest mirrored tx" plus the skipped list.
- SQL mirror `attestation_records` v2 columns: `key, role, protocol_id,
  input_bid, appraisal_kind, passed, assurance, freshness, created_at,
  content_sha256`; "latest live verdict per protocol" is one query.
- Evidence repo layout: `ledger/bundles/<bid>.json`,
  `ledger/judged_by/<mid>/<abid>`, `ledger/mirror/<state_tx>.json`; blobs
  unchanged (content-addressed, so a bundle's remote `locations` entry is
  exactly where its blob lands).
- Other stores (a second git remote, an OCI registry) are configuration:
  new bundles carry one more `locations` entry and pushes to that store
  write their own `mirror` records; nothing per blob is written later.

### K.6 Migration

- `schema: pybb-ledger/v2`; `parse_record` keeps v1 classes so the 81 v1
  records in the current database remain readable, and `as_bundle(v1
  records of one run)` projects them into the v2 view for the chain and
  the mirror.
- Recommended: start v2 in a **new database** (`pybb2`, or re-bootstrap)
  rather than mixing kinds in one history; optionally backfill the Rocq
  runs by projection. The evidence repo gets a `ledger/v2/` prefix or a
  fresh repo branch — decision below.

### K.7 Code impact (estimate: comparable to steps 1+3 of the original plan)

| module | change |
|---|---|
| `ledger.py` | `BundleRecord` (v2, with `locations`), `JudgedByRecord`, `MirrorRecord`; `key_for`; `commit_batch(records)` generic with the uniqueness check over `bundle/` keys; `appraisals_of`; `latest_mirror(store)`; v1 projection |
| `ledger_runs.py` | one `build_bundle_record(role, payload, desc, inputs, ...)` replacing the five builders; `attest_with_ledger`, `appraise_record` and `audit_appraisal_package` collapse into `attest` (measurement + live appraisal) and `appraise_bundle` (any later appraisal, any policy) |
| `ledger_immudb.py` | prefix scan helper reused for `judged_by/`; precondition writes; mirror v2 columns |
| `ledger_repo.py` | layout under `ledger/bundles/` and `ledger/mirror/`; `push_archive` writes one `mirror` record instead of per-blob locators; `reconcile` and `fetch` work from `locations` + `mirror`; `verify_mirror` unchanged in principle |
| `ledger_tooling.py`, provisioning | the blessing is a `provision` bundle |
| `knowledge_sources.py` | `Verdict.ledger_ref` → appraisal bundle key |
| examples, docs, `ledger_records.md` | rewritten for v2 |
| asp-libs / rust-am-lib / CVM | none |

### K.8 Decisions (all seven resolved 2026-11-19; K is ready to schedule)

1. *Resolved 2026-11-19:* **fold the nonce record into the bundle.** A
   nonce has no existence apart from its bundle except for G's challenge,
   which becomes a `challenge` bundle; nonce uniqueness becomes `bundle/`
   key uniqueness (identical semantics, enforceable server-side). Id
   derivation, confirmed end to end: the term carries `generate_nonce`
   (first, in a `left_path` branch, for measurement/provision; after
   `APPR` for appraisal) → the CVM forks the ASP, which draws 32 CSPRNG
   bytes → `SIG` signs every slot, nonce included → pybb lays the type out
   with `slot_layout`, requires exactly one one-slot `generate_nonce`
   event and full slot accounting, base64-decodes that slot and takes its
   sha256 → `bid`; refused if `bundle/<bid>` exists; written with
   `execAll`, proof-checked with `verifiedGet`. Legacy nonce-less
   provisioning bundles key by blob hash.
2. *Resolved 2026-11-19:* **fold the verdict into the appraisal bundle.**
   A verdict is a reading of exactly one appraisal, so it lives on the
   appraisal bundle as a `verdict` object (`passed`, `components_total`,
   `components_failed`, `failing[]`, `components_sha256`,
   `components_blob_sha256`, `interpreter`); `evidence_assurance` is
   dropped (the input bundle carries its own assurance); the mirror keeps
   `passed` as a column on appraisal rows. A run whose appraisal never
   happened has no appraisal bundle; its measurement bundle's `error`
   field says why (that is the absence of a verdict, not a verdict).
   **Roles on the client side:** one `Bundle` class, not a hierarchy — a
   `role` enum with `inputs`, `verdict`, `appraisal_kind` and the
   challenge fields as optional members serialized only when set, and one
   validator enforcing the invariants (appraisal ⇒ `inputs` and
   `verdict`; measurement/provision ⇒ neither; challenge ⇒ `state`). The
   role is assigned by the producing flow (`attest` → measurement then
   appraisal; `appraise_bundle` → appraisal; provisioning/blessing →
   provision; G issuance → challenge) and asserted against the term
   actually sent (APPR present ⇒ appraisal; stripped+SIG ⇒
   measurement/provision; nonce+SIG only ⇒ challenge). Appraisal and
   challenge roles are structurally checkable from the package;
   measurement vs provision is the writer's claim, like `protocol_id`,
   and nothing security-relevant depends on it. New purposes map onto
   existing roles rather than adding roles.
3. *Resolved 2026-11-19:* **`judged_by/<measurement_bid>/<appraisal_bid>`
   pointer keys**, written in the same batch as the appraisal bundle with
   a minimal value, so "every appraisal of X" is one prefix scan that is
   verified, atomic with the appraisal, mirrored to the evidence repo and
   present after a replay restore; the SQL mirror additionally carries
   `input_bid` on appraisal rows for ad hoc queries. Rejected: mirror-only
   reverse lookup (unverified, written after the batch, absent from the
   git mirror until rebuilt).
4. *Resolved 2026-11-19:* **a new database** (`pybb2`, bootstrapped on the
   same server; `LedgerConfig.db` points at it) and a fresh prefix or
   branch of the evidence repo for the v2 mirror. The v1 database stays
   intact and readable as the record of the prototype runs; v2 starts at
   tx 1 with a single-schema journal. Optional backfill of the Rocq runs by
   projecting v1 records into v2 bundles (`as_bundle`), which also
   exercises the projection readers need. Rejected: in place (every
   reader, the journal, `verify_mirror` and the mirror table would carry
   two interleaved schemas forever, for prototype data of no production
   value).
5. *Resolved 2026-11-19:* **`bundle`** — Copland's own word for what `SIG`
   closes over and the project's existing usage; the provisioning case is
   folded in as `role: provision`. Rejected: `package` (unsatisfying),
   `evidence` (v1's narrower meaning), `attestation`, `capsule`,
   `envelope`.
6. *Resolved 2026-11-19:* **`session_sha256` + `appraisal_kind`**, no
   separate companion-map hash: `ASP_Comps` is part of the session, so
   `comps_sha256` would add nothing a reader cannot derive, and the policy
   *by name* is what a reader without the session file wants.
7. *Resolved 2026-11-19:* **no locator records.** Locations are stated once
   on the bundle at commit (`locations`, K.1): the local archive path and,
   for every configured store, the content-addressed path the blob will
   have there. Whether a push has happened is answered by one
   `mirror/<state_tx>` record per push (K.2). Rationale: the repo is
   content-addressed, so every remote location except "arrived yet" is a
   function of the hash and the configuration, and v1's per-blob `github`
   locators restated the repo's own index inside the ledger while being
   the only record kind that grew after a run was committed. Given up:
   per-blob "reached commit C" statements, replaced by the per-push
   statement at the granularity pushes actually happen. The `mirror`
   record is optional in principle (the repo's state snapshots and git
   history carry the same witness) and kept so `reconcile` can answer
   from the ledger alone.

## L. Position-free records (planning, 2026-11-19)

**STATUS: decided; implementation per L.5 (2026-11-20).** Removes every RawEv slot
position from the stored records. A bundle describes the evidence; where
pybb found things inside it is pybb's reading, done again at read time.

### L.0 Why the positions are there, and why they go

The CVM returns a flat `RawEv` list with no labels. pybb lays the evidence
type out against the session's ASP types (`slot_layout`) to learn which
slot holds the nonce, which the signature, which the `hashevidence`
binding, and to check that every slot is accounted for. v1 copied those
positions into the records (`nonce.slot`, `signature.slot`,
`binding.slot`) on the theory that a reader without the session could then
find the bytes in the archived package directly. In practice nothing reads
a position back from a record: the two-pass appraisal and the appraisal of
an appraisal both relocate the binding and the nonce live, from the fetched
package and the session (`span_for`), and the SQL mirror does not carry
them. The positions are redundant, and they leak pybb's layout conventions
(and its `asp_targid` labels) into a record that should describe evidence,
not pybb's handling of it. Slot accounting remains a check pybb performs
when it reads a package; it is not a fact about the package worth storing.

### L.1 What the ledger needs per package

Position-free, and each either not derivable from the package alone or the
value a reader without blobs compares:

| field | why |
|---|---|
| `bid` + `nonce.b64`/`bytes` | identity; a reader checks `bid == sha256(nonce)` without the session |
| `rawev_sha256` | what the `hashevidence` ASP computes over this package's flat RawEv; the value a binding is compared against (neither `response_sha256`, the whole response, nor `blob_sha256`, the stored bytes, equals it) |
| `inputs[].bid` | which bundle an appraisal judged (pybb's claim) |
| `inputs[].binding_hash` | the value of the appraisal package's `hashevidence` slot (the CVM's claim, under the appraiser's signature). **Kept** (decision L.4.2): it is a hash, not a position, and it lets a reader holding only records check `appraisal.inputs[0].binding_hash == measurement.rawev_sha256` without blobs or session. It is a cross-check, never a source of truth: the B.6 appraisal-of-appraisal takes its golden from the judged bundle's `rawev_sha256` and judges the binding slot inside the CVM |
| `signature.present`, `signature.asp`, `signer_fp` | that and by which ASP the package is signed, and whose key pybb trusts |
| `rawev_count` | a count, not a position; a cheap sanity check against the archived bytes. Kept |

Why `hashevidence` is load-bearing (restated from B.6 for this section):
REPLACE companions overwrite the slots they judge, so an appraisal package
holds verdicts, appraiser nonce and signature but none of the measured
bytes — nothing inside it says *which* bytes it judged. The `hashevidence`
slot, computed by the CVM over its input and signed with the rest, is the
only in-evidence link from appraisal to measurement; it is what makes the
pairing checkable from evidence and auditable by `goldenbytes_appr`.

### L.2 The change (schema stays `pybb-ledger/v2`; additive-compatible readers)

| model | now | after |
|---|---|---|
| `NonceInfo` | slot, asp, asp_targid, b64, bytes | asp, b64, bytes |
| `SignatureInfo` | present, slot, asp, signer_fp | present, asp, signer_fp |
| `InputRef` | bid, binding_slot, binding_hash | bid, binding_hash |

- `asp` stays on both: *which ASP produced* the nonce or signature is
  structural, matters for foreign packages, and is not a position.
- `asp_targid` goes: it is pybb's own target label (`nonce_targ` /
  `appraiser_nonce_targ`), used only to pick the right nonce event when
  reading; `describe_package` keeps taking it as a parameter.
- `SlotRef`, `SlotSpan`, `PackageDescription` remain as internal reading
  tools in `ledger.py` and never enter a record. `NonceInfo` stops
  inheriting from `SlotRef`.
- Readers: unknown fields are preserved, so bundles written before the
  change still parse; the position fields simply become unknown extras.
  No schema tag bump: nothing a v2 reader relied on is removed.

### L.3 Code impact (small)

| where | change |
|---|---|
| `ledger.py` | the three models; `BundleRecord` unchanged otherwise |
| `ledger_runs.py` | `build_bundle_record` stops copying `hs.start` / `desc.nonce.slot` / `asp_targid` |
| `examples/appraise_from_ledger.py` | drop the `sig_slot` / `nonce_slot` / `binding slot` prints |
| `docs/ledger_records.md` | NonceInfo, SignatureInfo, InputRef tables; `SlotRef` paragraph becomes "internal only" |
| tests | `test_ledger.py` / `test_ledger_runs.py` / `test_ledger_immudb.py` / `test_integration_ledger.py` assertions on `.slot` / `binding_slot` |
| `pybb2` | re-bootstrap (nothing pushed to the mirror yet), rerun the Rocq status run and the two post-hoc appraisals |
| asp-libs / rust-am-lib / CVM | none |

### L.4 Decisions

1. *Resolved 2026-11-19:* **remove every slot position from records**
   (`nonce.slot`, `signature.slot`, `inputs[].binding_slot`) and the
   `asp_targid` label; keep `asp`.
2. *Resolved 2026-11-19:* **keep `inputs[].binding_hash`** as the
   record-level cross-check against the judged bundle's `rawev_sha256`
   (rationale in L.1). Rejected: `inputs = [{bid}]` only, which would make
   checking the pairing require the appraisal blob and the session.
3. *Open (raised 2026-11-19, not decided):* **arbitrary Copland bundles
   from other writers**, including packages produced by terms with an
   inline `APPR`. Today the `role` enum is closed, only `role: appraisal`
   may carry a `verdict`, and an appraisal must name `inputs`, so a
   self-appraised package cannot record its verdicts and a foreign `role`
   fails to parse. Sketch, if wanted: `role` becomes an open string with a
   general `evidence` value; `verdict` allowed on any role with
   `verdict.scope ∈ {inputs, inline}` and `inputs` required only for
   scope `inputs`; an optional `context` BlobRef (session or
   `[payload, ctx]`) so pybb can lay a foreign package out later; a
   lenient `describe_package` (no nonce, no signature, unknown ASP types
   reported, not fatal); an optional `writer` field beside `appraiser_id`.
   Keys, uniqueness, `judged_by`, mirror records and the two-run flow are
   unaffected. Permissions for other writers stay in section J.

### L.5 Implementation plan (confirmed 2026-11-20)

Confirmed: `rawev_count` stays (a count, a cheap check against archived
bytes); `asp` stays on nonce and signature; `pybb2` is deleted and
recreated rather than migrated; the schema tag stays `pybb-ledger/v2`.

1. `ledger.py`: `NonceInfo` → `asp, b64, bytes` (no longer a `SlotRef`);
   `SignatureInfo` → `present, asp, signer_fp`; `InputRef` → `bid,
   binding_hash`. `PackageDescription` keeps `nonce: SlotRef` internally
   and gains `signature_ref: SlotRef` for the signature's position;
   `signature` becomes the position-free `SignatureInfo`. `describe_package`
   keeps `nonce_targid` as a reading parameter. Validators unchanged.
2. `ledger_runs.build_bundle_record` stops copying positions and
   `asp_targid`; it still locates the `hashevidence` span to read the
   binding value.
3. Archiving: lift the archive callback out of
   `knowledge_sources.make_attestation_predicate` into
   `ledger_runs.archiver(archive_dir)`, reuse it in the blackboard and give
   `examples/appraise_from_ledger.py` an `--archive-dir` (default
   `evidence/`) so post-hoc appraisal bundles have bytes behind them.
4. Tests: `test_ledger.py` helpers and the description assertions
   (`signature_ref.slot`), `test_ledger_runs.py` and
   `test_integration_ledger.py` slot assertions move to the description.
5. Docs: `ledger_records.md` nested-model tables (`SlotRef` becomes
   "internal to reading, never stored"), `ledger.md` key table, this status.
6. Schema compatibility note: readers at `36906fd` required `slot` and
   would reject L records; no such reader exists outside this checkout and
   nothing has been pushed to the mirror, so L is the one incompatible
   tweak made before the first v2 push. After that push, removals need a
   tag bump.
7. `pybb2`: `immuadmin database unload` + `delete`, then bootstrap; rerun
   the Rocq status run and the two post-hoc appraisals with archiving;
   refresh the `pybb2` summary; one commit on `ledger`.

## M. Configurable bundle shapes (planning, 2026-11-19)

**STATUS: implemented 2026-11-20** (`split` and `combined`; `LedgerConfig.default_shape` / `shapes`, `PYBB_BUNDLE_SHAPE`, Rocq `--bundle-shape`; `shape` on bundles, `blob.derived_from` on lifted measurements; context blob still open). The
ledger does not prescribe one way to build a bundle. A protocol chooses a
**shape**: a Copland term construction that answers, for every package it
produces, the four questions the ledger needs — where the nonce is, what
the signature covers, where the verdicts are (if any), and how an appraisal
is bound to what it judged. Two shapes are defined now; others can be added
without touching the record schema.

### M.0 Semantics the shapes rely on (from `cvm/theories/Monad.v`)

- `EXTEND n` ASP: bits become `out ++ incoming`; type `asp_evt(asp, incoming)`.
- `REPLACE n` ASP: bits become `out`; type `asp_evt(asp, incoming)`. The type
  beneath survives, the bytes do not.
- `NULL` returns empty evidence (`mt_evc`). There is no copy primitive; the
  only way to carry evidence through a branch is an EXTEND ASP in that
  branch.
- `bseq`: left runs on the incoming evidence; right runs on it too
  (`both_paths`) or on empty (`left_path`); join concatenates bits and
  builds `split_evt`.
- `APPR` over `asp_evt(a, below)` with `a` EXTEND: the companion runs over
  **all remaining bits**, then `below` is appraised as a sibling (a split).
  With `a` REPLACE: the companion only. Over `split_evt`: each half with
  `left_evt`/`right_evt` wrappers in the type (the attribution path).
- Consequence rejected for the shapes below: EXTEND-typed *companions*
  keep the judged bytes but duplicate them — the outermost companion
  (over `SIG`) retains the whole package and the inner ones retain their
  slots again (P twice plus verdicts). Verified on the Rocq
  `run_command_rocq_appr` packages: 30 slots where 17 were measured.
- `WRAP`/`UNWRAP` are for reversible transforms whose dual is an inverse;
  a verdict is not an inverse of a measurement, so they do not apply.

### M.1 Shape `split` (today's B.0/B.6 flow; default)

Two CVM runs.

```
run 1   lseq (bseq left_path (asp generate_nonce) M) SIG                → P
run 2   lseq (bseq both_paths (asp hashevidence) APPR)
             (lseq (asp generate_nonce) SIG)         over P              → A
```

`hashevidence` REPLACE: A holds `H = sha256(P's RawEv)` and verdicts, none
of P's bytes. Bits for a two-measurement `M`: P `[sig, nonce, h_a, h_b]`,
A `[sig2, nonce2, H, v_sig, v_nonce, v_a, v_b]`.

Ledger: measurement bundle P + appraisal bundle A (`inputs=[P]`,
`binding_hash = H`, `appraisal_kind: live`) + `judged_by/P/A`, one batch.
Run 2 may happen at any later time instead, under any session, from the
recorded P (`appraise_bundle`). P is a signed measurement artifact that
stands on its own and can be handed to a third party.

### M.2 Shape `combined` (one run; signed measurement and signed appraisal in one package; 2026-11-20)

Supersedes the earlier "term 2" (`inline`, one nonce, one SIG, verdicts
over sig and nonce too), which was spiked successfully and then set aside:
it gave up the standalone signed measurement and judged the measurer's own
signature and nonce in the same breath. The combined shape keeps the split
flow's two artifacts and produces them in one CVM run.

```
lseq M
     (lseq (bseq both_paths (lseq (lseq (asp generate_nonce) SIG) (asp hashevidence))   ← P, then H over P
                            APPR)                                                      ← verdicts over M only
           (lseq (asp generate_nonce) SIG))                                            ← nonce2, outer SIG
```

`M` runs first; its evidence goes to both branches. The signing branch draws the
measurement nonce, signs (that is P), then `hashevidence` — typed
**EXTEND**, `EvInSig: ALL` — prepends `H = sha256(P's RawEv)` and keeps P
behind it. The appraisal branch receives `M`'s evidence only, so no
companion for `sig` or `generate_nonce` runs: the live appraisal judges
what was measured and nothing else (every `asp_evt` in APPR's input must
have a companion, so sig/nonce can only be left unjudged by keeping them
out of the input — a term shape, not a setting). Then the appraiser nonce
and the outer SIG.

Bits (two-measurement `M`; l1a has four leaves → 13 slots):

```
[ sig2, nonce2, H, sig, nonce, h_a, h_b, v_a, v_b ]        9 slots
                   └──── P, byte for byte ────┘  └─────┘ verdicts over M
```

Type: `asp_evt SIG · asp_evt generate_nonce · split_evt(asp_evt hashevidence · asp_evt SIG · asp_evt generate_nonce · et_M, APPR-tree(et_M))`.

Why `H` is over P including the inner signature (decision M.6.4): the
binding names the *artifact* the ledger records and re-appraises; hashing
only the content would not distinguish signers (ECDSA signatures are
randomized), would break `binding_hash == P.rawev_sha256` (a later
appraiser's `hashevidence` over the lifted P covers the signature, Copland
cannot slice evidence), and would make the B.6 audit need a second recorded
hash. Placing `hashevidence` before `SIG` would put `H` under the signature
that already binds those bytes — redundant.

Note the measurement nonce is drawn after `M` here (it wraps `et_M` in the
type) rather than beside it in a `left_path` split as in `measure`. The
freshness claim is `post-hoc` either way; `describe_package` and
`appraise_bundle` are type-driven and read both. Uniformity option: let
`measure` adopt `lseq M (lseq (asp generate_nonce) SIG)` too.

Ledger: the split flow's two bundles and pointer, from one run — P
(`bid = sha256(nonce)`, `rawev_sha256 = H`, blob = the span beneath the
`hashevidence` node lifted out as `[RawEv_P, et_P]`, with an optional
`blob.derived_from: <A' bid>` saying pybb assembled it from A'), A'
(`bid = sha256(nonce2)`, `inputs=[P]`, `binding_hash = H` read from the
slot, `appraisal_kind: live`), `judged_by/P/A'`. Nothing about the binding
is computed outside the CVM. Readers cannot tell combined from split except
by `derived_from`.

Later appraisals: `appraise_bundle(P)` on the lifted P runs the ordinary
`appraise` term and binds to the same `H`; `appraise_bundle(A')` (B.6)
judges `sig2`/`nonce2`, passes the verdict nodes through, and at the EXTEND
`hashevidence` node runs `goldenbytes_appr` against P's `rawev_sha256` then
re-appraises P beneath it, signature and nonce included.

Reader changes: lift P from the span beneath `hashevidence`; start the APPR
branch after the whole left branch (`1 + size(et_P)` past `H`) —
`appraisal_branch` today assumes a REPLACE `hashevidence`.

Session typing caveat: a session has one FWD per ASP id. Typing
`hashevidence` EXTEND for combined runs also makes the `appraise` term's
`hashevidence` retain its input in any run under that session (an audit of
A' would carry all of A' again). Either accept the duplication for audits,
or give the retaining variant its own ASP id (same binary under a second
name, e.g. `hashevidence_keep`) so the two typings coexist. Decide in M.6.

### M.3 What other clients can do with a one-run package

With the session's `ASP_Types`/`ASP_Comps` and the signer's key: lay the
package out, lift `[RawEv_P', et_P']` out as evidence, verify `H`, and
either (a) extract-and-appraise P' under their own session in a CVM run of
the `split` run-2 term (binds to the same `H`), or (b) appraise the whole
package: `invoke_APPR'` judges the EXTEND `hashevidence` node with
`goldenbytes_appr` and then appraises `et_P'` beneath it as a sibling, so
their companions re-judge the measurements directly while pass-through
companions (`magic_appr`) carry the existing verdict nodes and `sig_appr`
judges the outer signature — the B.6 machinery without extraction. Both
yield an appraisal bundle with `inputs=[inline bid]` and a pointer.

### M.3a The collection: three constructors, two shapes (2026-11-20)

A shape is a named, code-defined recipe: a term constructor from the
protocol's `M` and session to one or more CVM requests, plus a reader that
turns the package(s) into bundles. Shapes are not user-written Copland — a
free-form term can break the contract below and leave pybb unable to read
what it recorded. The configuration surface is a shape *name*; the shapes
live in a small registry in `ledger_runs`.

Contract every package of every shape must meet: (1) exactly one
`generate_nonce` event with the expected target id, one slot (a `bid` is
derivable); (2) a signature whose coverage is known; (3) full slot
accounting under the session; (4) if it carries verdicts, an extractable
APPR branch the verified summarizer accepts and a stated `binding_hash`.
The reader asserts the contract on the actual package before recording.

| constructor | term | used by |
|---|---|---|
| `measure` | `lseq (bseq left_path (asp generate_nonce) M) SIG` | split run 1; provisioning (APPR stripped); tooling blessing |
| `appraise` | `lseq (bseq both_paths (asp hashevidence) APPR) (lseq (asp generate_nonce) SIG)` over a stored package | split run 2, live or later, under any session (`appraise_bundle`) |
| `combined` | `lseq M (lseq (bseq both_paths (lseq (lseq (asp generate_nonce) SIG) (asp hashevidence)) APPR) (lseq (asp generate_nonce) SIG))`, `hashevidence` EXTEND | one-run live appraisal yielding the same two artifacts as split |

`split` = `measure` then `appraise`; `combined` yields both artifacts in one run. Policy axes:
appraisal timing (split: now, later or both, by anyone with the package;
inline: now); a signed measurement artifact that can be handed on (split
only); identities (two nonces/signatures/bundles vs one); re-appraisal
(from P, or from the retained P' bytes); size (4 + 7 slots across two
packages vs 8 in one, two-measurement `M`). A fourth shape appears only
with a new policy axis; the one in sight is G's remote attester (who draws
the nonce, who signs). Whether the shape is also an explicit bundle field
(`shape: inline`) is open; leaning yes — it is what a reader wants first.

### M.4 Configuration and code

- Per-protocol setting `bundle_shape: split | inline` (in the protocol
  directory alongside `ledger`-relevant settings, or in `LedgerConfig` as a
  map protocol → shape); default `split`.
- `measurement_term` (left_path nonce fork + `M`) and the both_paths
  hash-and-APPR fork are shared; `inline` composes them with `lseq`, types
  `hashevidence` EXTEND in the session copy it sends, and omits the second
  `generate_nonce`. `attest` dispatches on the shape and records whichever
  bundles the shape yields. `describe_package`, `slot_layout` (EXTEND ASP
  span = 1 + size of subtree, as for `SIG`), `build_bundle_record`,
  `commit_bundles`, the summarizer path over the extracted APPR branch:
  unchanged.
- Schema (additive within v2): `verdict.scope ∈ {inputs, inline}`;
  `inputs` required for scope `inputs`, absent for `inline`; the inline
  binding hash lives on the verdict (`verdict.binding_hash`) since it binds
  to a span of the same package, not to another bundle. Validator rule
  follows.
- Provisioning keeps stripping APPR regardless of shape (no goldens yet).
- The Rocq driver gets the setting per protocol; the demonstration is one
  protocol run `inline` into `pybb2` beside the `split` ones.

### M.5 Gate: the spike (combined-term criteria fixed 2026-11-20)

One real-CVM run of the `combined` term on the l1a fixture (`M` = four
`hashfile` leaves). Pass criteria:

1. The CVM accepts `hashevidence` retyped `{EXTEND, 1, EvInSig: ALL}` and
   the run succeeds.
2. RawEv has 13 slots — `sig2, nonce2, H, sig, nonce, h1..h4, v1..v4` —
   and `slot_layout` accounts for all of them.
3. `H` equals sha256 of the six retained P slots and
   `describe_package(P).rawev_sha256` for the lifted `[RawEv_P, et_P]`;
   the lifted P is `signed+nonce` with `bid = sha256(nonce)`.
4. `describe_package` of the whole package with the appraiser target id
   finds exactly one nonce (`nonce2`), `signed+nonce`, a `bid` distinct
   from P's.
5. The APPR branch (after the whole left branch) type-checks in the verified
   summarizer: four `goldenbytes_appr`, all passing, no `sig_appr`, no
   `nonce_appr`.
6. Extract-and-appraise: the lifted P fed to the `appraise` term yields a
   binding equal to `H`.
7. Audit (B.6 path) of the whole package with `H` injected as the golden
   for the `hashevidence` node: `goldenbytes_appr` reports the binding ok,
   and P beneath it is re-judged (`sig_appr`, `nonce_appr`, goldens). This
   is the check the term-2 spike did not cover: the companion of an EXTEND
   `hashevidence` receives the hash *and* the retained P as input.

Not decided by the spike: the configuration surface, the `shape` field,
the context blob, the `hashevidence` typing caveat (M.4, M.6).

**Spike result, combined term (2026-11-20, real CVM, l1a): all seven
criteria pass.** 13 slots `[sig2, nonce2, H, sig, nonce, h1..h4, v1..v4]`,
all accounted; the lifted P (6 slots) is `signed+nonce`, its
`rawev_sha256` equals `H`; the whole package has one appraiser nonce and a
`bid` distinct from P's; the summarizer accepts the APPR branch: four
`goldenbytes_appr`, all passing, no `sig_appr`/`nonce_appr`; the lifted P
fed to `appraise` binds to the same `H` (its six components pass,
`sig_appr` and `nonce_appr` now among them, as a later appraiser wants);
the B.6 audit of the whole package reports the binding ok — so
`goldenbytes_appr` judges the leading slot of an EXTEND `hashevidence`
node — and re-judges P beneath it (2 × `sig_appr`, 2 × `nonce_appr`, 4
goldens, 4 `magic_appr` pass-throughs, 13 components, all passing). The
audit package is 29 slots: the audit run's own `hashevidence`, EXTEND under
the same session, retained all 13 slots of A' — the session typing caveat
of M.2 observed, not a defect. Fixtures:
`tests/fixtures/ledger/l1a_combined.response.json`,
`l1a_combined_audit.response.json`, `l1a_combined.term.json`.

**Earlier spike, term 2 (`inline`), kept for the record.**
**Spike result (2026-11-20, real CVM, l1a): all six criteria pass.**
12 slots `[sig, H, nonce, h1..h4, v_nonce, v1..v4]`; layout accounts for
all; `H` equals the sha256 of the five retained P' bytes and
`describe_package(P').rawev_sha256`; the whole package has one nonce,
`signed+nonce`, and the same `bid` as the lifted P' (which alone labels
`nonce`, as expected — its only signature is the outer one); the verified
summarizer accepts the APPR branch and returns `nonce_appr` + 4 ×
`goldenbytes_appr`, all passing, no `sig_appr`; feeding the lifted P' to
the `appraise` term yields a binding equal to `H`, and its five components
pass. One reader change surfaced: `appraisal_branch` computes the APPR
branch's offset as `hashevidence.start + count` (1 slot), which is right for
REPLACE but under EXTEND must skip the retained P' as well
(`start + 1 + size(et_P')`); the `inline` reader needs that generalisation
(size of the subtree beneath `hashevidence` from the layout). Nothing else
in `describe_package`, `slot_layout`, `interpret_appraisal` or the
summarizer needed changing. Response saved for a fixture
(`tests/fixtures/ledger/l1a_inline.response.json` when M is implemented).

### M.6 Decisions

1. *Resolved 2026-11-19:* **shapes are configurable per protocol**, not
   prescribed; the ledger needs only the four answers in the preamble.
2. *Resolved 2026-11-19, revised 2026-11-20:* **two shapes now**: `split`
   (default; appraisal now or later; signed measurement artifact) and
   `combined` (M.2: one run, both artifacts, verdicts over `M` only).
   Rejected: EXTEND companions (duplication, M.0); `NULL` branches (erase);
   `inline`/term 2 (spiked fine, but no standalone signed measurement and
   it judged the measurer's own sig/nonce inline); hashing only the
   measurement bits (M.6.4).
4. *Resolved 2026-11-20:* **`H` is over P including the inner signature**
   (rationale in M.2).
3. *Resolved 2026-11-20:* **the `hashevidence` typing caveat — accept the
   duplication on audits.** A session has one FWD per ASP id, so an audit
   (`appraise` term) over a combined package runs under the EXTEND typing
   and retains its input (29 slots for l1a). Chosen over a second ASP id
   (`hashevidence_keep`, a renamed binary in asp-libs) for now; readers pick
   the typing from the bundle's `shape` (`needs_keep`: combined packages,
   and appraisals whose input needed it). Because a retained input carries
   its own nonce and signature events, `slot_layout` marks spans beneath a
   `hashevidence` node as `input` and `describe_package` never takes this
   package's nonce or signature from them.
5. *Resolved 2026-11-20:* **`shape` is an explicit bundle field** (`split`,
   `combined`, `appraise`, `measure`; absent on legacy/foreign bundles) and
   a lifted measurement's blob carries `derived_from: <appraisal bid>`.
6. *Superseded by section O (2026-11-20), which records stack and
   configuration as separate Copland bundles.* Original sketch: **the context blob.** Sketch: optional
   `context: BlobRef` on a bundle pointing at an archived copy of the
   session (or the `[payload, ctx]` pair provision bundles already store),
   content-addressed and stated at commit like the package blob;
   `session_sha256` stays as its integrity check. Motivation: a client
   without pybb's protocol directory cannot derive slot spans
   (`ASP_Types`) or attribute verdicts (`ASP_Comps`) from the record alone,
   and inline packages are the first ones other clients would plausibly
   open (M.3). Not settled: whether it is the whole session or only
   `Session_Context`; whether it is per bundle or shared per
   `session_sha256` (one blob, many bundles); whether provision bundles'
   embedded `ctx` is reused or normalized to the same form; where it lives
   in the evidence repo layout; and whether `manifest`/`term` deserve the
   same treatment. Decide together with the rest of L.4.3 (open `role`,
   `writer`, lenient `describe_package`), since all of them serve clients
   that are not pybb.

## N. Measure now, appraise later: the two halves of `split` (planning 2026-11-20; decisions accepted 2026-11-20)

**STATUS: implemented 2026-11-20** (`measure`, `Measured`, `make_measurement_predicate`, `Appraised` + `Verdict` alias, `deferred` default, N.4 error branch, constructor names in `shape`, Rocq `--ledger-mode measure`). `split` is `measure` then `appraise`.
Appraisal-only already exists (`appraise_bundle`, reached from the
blackboard by `ledger_request(bid)`). Measurement-only does not: `attest`
always performs the live appraisal and the attestation predicate always
returns a judged outcome. N adds the missing half and names the two
outcomes as a pair.

### N.1 The measurement-only flow

`measure(client, protocol, ledger, config, archive, tooling)` runs the
`measure` term, archives the package, builds the measurement bundle through
`build_bundle_record`, applies the assurance policy, and commits **one
record in one transaction**. It returns a `Measured` report: `bid`,
`evidence_ref`, `assurance`, `ledger_ref = bundle/<bid>`, `error`; no
verdict, by construction. `_attest_split` is composed from it: `measure`,
then `appraise` over the result, committed together as before.

### N.2 Outcomes on the blackboard: `Measured` and `Appraised`

A measurement that has not been judged is not a verdict, and the
controller reads `good_standing = bool(result)`. So measurement-only does
not flow through the attestation predicate. `make_measurement_predicate`
returns a `Measured` outcome, truthy when the bundle is in the ledger, with
`bid`, `ledger_ref`, `evidence_ref`, `assurance`, `error`; the
trust-decision logic keeps consuming judged outcomes only; a later
`ledger_request(bid)` turns a recorded measurement into a judged outcome
when policy says so. Naming (2026-11-20): the judged outcome, Phase 1's
`Verdict`, is renamed **`Appraised`** with `Verdict = Appraised` kept as a
module-level alias so Phase 1 callers and external code keep working; the
nested model on an appraisal bundle stays `Verdict` in `ledger.py`,
exported as `BundleVerdict`. Recording and judging are different acts with
different consumers; the names say so.

### N.3 The first deferred appraisal

`appraisal_kind: live` means the appraisal run of the same `attest` call.
The first appraisal of a measurement-only bundle is not that: when no live
appraisal exists for the input, `appraise_bundle` defaults the label to
**`deferred`** (caller override allowed) and leaves `agrees_with_live`
absent. `live_appraisal_of` is unchanged.

### N.4 A live appraisal that fails after a good measurement

Plan K.8.2 says a run whose appraisal never happened has a measurement
bundle whose `error` says why; the code committed nothing in that case.
Adopted: in a split live run, if the measurement succeeded and passed the
assurance policy but the appraisal run or its interpretation fails, commit
the measurement bundle alone with `error` set, and return a failing
`Appraised` whose `bid` names it. The measurement is still good evidence
and can be appraised later. A duplicate-nonce refusal or a ledger outage
still commits nothing.

### N.5 `shape` names the constructor

Bundles from the split flow carried `shape: split` on both P and A. A
measurement-only P is the same artifact as a split P, so the field names
the term constructor that produced the package: `measure`, `appraise`,
`combined` (provisioning bundles: `measure`). `split` remains the name of
the *configured* shape, measure-then-appraise live. Readers that pick the
session typing (`needs_keep`) are unaffected: only `combined` and
appraisals over combined packages need the EXTEND typing.

### N.6 Scenario

Rocq driver `--ledger-mode measure`: the status run records the three
protocols' measurements without judging them (one transaction each).
Then `appraise_from_ledger.py --latest temp_control_rocq_verification`
judges one later under the protocol's own session (`deferred`), and the
same again with `--session` carrying a different policy to show a second
appraisal of the same bytes. `pybb2` summary gains the new groups.

### N.7 Code impact

| where | change |
|---|---|
| `knowledge_sources.py` | `Appraised` (+ `Verdict` alias), `Measured`, `make_measurement_predicate`; `_attest_ledger` maps `LedgerAttestation` as before |
| `ledger_runs.py` | `measure`, `Measured` report (`LedgerMeasurement`), `_attest_split` composed from it, N.4 error branch, N.3 default, N.5 shape names |
| `ledger.py` | none (schema already has `error`, `shape`) |
| `repair.py`, `summary.py`, `synthesis.py`, examples, tests | the rename (mechanical, aliased) |
| Rocq driver, `examples/appraise_from_ledger.py` | `--ledger-mode measure|attest`; `--kind` default follows N.3 |
| docs | `ledger.md` "measure now, appraise later"; `ledger_records.md` shape values; this section |

## O. Run context: stack and configuration evidence (planning 2026-11-20; design settled 2026-11-20)

**STATUS: implemented 2026-11-20** (`ledger_context.py`: `measure_stack`,
`measure_config`, `bless`, `derive_context`; roles `stack`/`config`,
`blessing/<bid>`, `baseline`; canonical pins; stack/config audits in
`appraise_bundle`; `examples/ledger_context.py`; `attestation_tools`,
`ledger_tooling.py`, `ToolingConfig` and the `tooling` field retired).
Implementation notes: target ids use colons only (`input:<constructor>:<name>`,
not a slash) so no tool ever sees a path separator in a target id; the
constructors are `measure`, `appraise`, `combined`, `audit`,
`appraise_combined`, `audit_combined` (the B.6 audit session became a
function of the protocol alone, `audit_appraisers`, so it is measurable);
context packages archive under `<state_dir>/context/archive` when no
archive callback is given, since blessings and audits read the bytes back;
blessings carry the measured `goldens` read off the stack package, so a
stack audit needs no local golden files. Supersedes the "context blob"
sketch of M.6.6 / L.4.3 and the tooling blessing of B.8.

A bundle today says which protocol ran and pins `term_sha256`,
`session_sha256`, `manifest_sha256`, and under B.8 points at a blessing of
the binaries. Three gaps: the exact inputs the CVM was handed are not
recoverable (the client writes request and manifest to temp files and
deletes them); `term_sha256` is the hash of the raw `term.json`, not of the
shaped term the CVM ran; and nothing records protocol configuration at all.
O records, as Copland evidence measured by the CVM, two things an auditor
needs to interpret any run: **the stack** (the CVM and asp-libs
installation) and **the configuration** (each protocol's inputs). Runs are
tied to both by hash equality and ledger order, never by a pointer pybb
asserts.

### O.0 Principles (what was tried and rejected on the way)

- pybb hashes no binary and judges no evidence (B.9). It may hash the JSON
  it writes itself, to identify it.
- pybb decides nothing about *when* to measure. Rejected: a session-only
  "context blob" (too little); one context bundle per episode (ledger
  growth for no decision); commit-on-change with pybb comparing measured
  values against the previous bundle (pybb deciding what is new);
  `on_change` detection over regenerated files (machinery for little gain).
  Remeasurement is an **operator policy decision pybb carries out**, like
  re-blessing goldens.
- Runs carry **no pointer** to stack or configuration. Rejected: a
  `context.bid` field filled by reading the latest context off the ledger
  at episode start. pybb runs the CVM in the state it is in; readers derive
  what was in force from writer identity and transaction order (O.7).
- Stack and configuration are **separate records** with separate lineages:
  shared binaries may serve different protocols and other configs, and only
  the stack is blessed. Rejected: one `context` bundle grouping both by
  target-id prefix.

### O.1 The `stack` bundle: the installation

Protocol `attestation_stack`, generated per installation by
`ledger_context.py` from the tool registry (`tools.build_tools_protocol_dir`
pattern), `measure` shape (`lseq (bseq left_path (asp generate_nonce) M)
SIG`), `M` = `hashfile` over:

| target id | path (in the ASP args, measured and signed) |
|---|---|
| `stack:cvm` | `CvmConfig.cvm_binary` |
| `stack:summarizer` | the verified summarizer binary |
| `stack:pubkey` | `LedgerConfig.verify_key_path` |
| `stack:asp:<name>` | **every executable in `CvmConfig.asp_bin`**, not only the ASPs some protocol uses — the stack is independent of the protocol set |
| `stack:invocation` | `cvm_config.json`: canonical JSON of `CvmConfig` (binary path, `asp_bin`, `log_level`, `path_prepend`) written by pybb at measure time |

Target ids are logical; absolute paths live only in the args, so two
installations' stack bundles compare target by target. Role `stack`,
`protocol_id = attestation_stack`, `shape = measure`, nonce'd and signed by
the installation's key; `StackInfo{plc, executables}` (O.8).

### O.2 The `config` bundle: one protocol's inputs

Protocol `attestation_config`, same constructor, one run **per protocol**;
the bundle's existing `protocol_id` names the protocol it describes. `M` =
`hashfile` over that protocol's materialized inputs, one target per file:

| target id | file |
|---|---|
| `input:<constructor>:term` | the term as handed to the CVM for that constructor, `asp_args` injected (so goldens are covered) |
| `input:<constructor>:session` | the shaped session (`ledger_session`, `combined_session`, `audit_session` as the constructor needs) |
| `input:<constructor>:manifest` | the ledger manifest |

for every constructor pybb can run for the protocol: `measure`, `appraise`,
`combined`, and `audit` (the B.6 appraisal-of-appraisal session); the exact
list is fixed at implementation from `ledger_runs` and recorded in
`ConfigInfo.constructors`. Role `config`, `shape = measure`;
`ConfigInfo{constructors, files}` where `files[{targ_id, blob}]` are the
materialized files archived as content-addressed blobs (small canonical
JSON, `encoding: json`), stated and pushed like any blob, so an auditor can
fetch the exact session a package laid out under (what the M.6.6 context
blob wanted, as a by-product).

### O.3 Inputs: pins and materialization

- **Run path, unchanged except the pins.** pybb hands the CVM its request
  and manifest as today. A run bundle's `term_sha256`, `session_sha256`,
  `manifest_sha256` become the hashes of the canonical term, session and
  manifest pybb actually placed in that request (today's term pin is of the
  raw `term.json`, a bug fixed here). No run reads the ledger or any
  materialized file.
- **Measure path.** `measure config <pid>` writes those same canonical
  bytes to `<state_dir>/context/<pid>/<constructor>/{term,session,manifest}.json`
  so `hashfile` can measure them. Same generator, same bytes: a run's pins
  equal the config bundle's `input:*` values iff nothing changed in between.
- Runs regenerate inputs live, so a protocol edit takes effect at once and
  the pins reveal the stale configuration. The stricter policy — runs read
  the last measured files, so configuration cannot change without a
  remeasurement — is a possible later flag, not built now.

### O.4 Operator commands (pybb has no cadence)

```
python examples/ledger_context.py measure stack [--bless] [--note "..."]
python examples/ledger_context.py measure config <protocol_id>... | --all
python examples/ledger_context.py bless <stack bid> [--note "..."]
python examples/ledger_context.py audit <bid> [--against <blessing key>]
```

`measure` runs the protocol once and **commits unconditionally**: the
operator asked for a fresh signed statement of the state at this moment,
and it is recorded even if nothing changed. `--bless` writes the blessing
record (O.5) for the new stack bundle in the same step — the
re-provisioning gesture. When to run these is the operator's process (after
a rebuild, after a protocol edit, from cron or CI). `ToolingConfig.measure`
is removed without replacement. Nothing runs at episode start.

### O.5 The blessing: an operator act over a stack bundle

`blessing/<stack bid>`: `{stack_bid, targets: [stack target ids], note}`
plus the envelope (`appraiser_id`, `committer_fp`, `created_at`). Writing
it extracts goldens for the `stack:*` targets from that bundle's signed
package into the local `attestation_stack` asp_args (the provisioning
extraction, pointed at a stack package). The key makes a blessing unique
per stack bundle; a blessing is attributable to the installation that made
it; the blessing in force when a bundle was written is the latest
`blessing` record at a lower tx from the same writer — derived by order,
never asserted. Configurations are **not blessed**; an "approved protocol"
record, if ever wanted, is a separate kind.

### O.6 Audits detect drift

`appraise_bundle` on a `stack` bundle runs the `appraise` term over its
package: `goldenbytes_appr` per target with goldens from a blessing — the
latest by default, or `--against <blessing key>`. The result is an ordinary
appraisal bundle (`inputs=[stack bid]`, `judged_by` pointer,
`appraisal_kind` audit/deferred) with a new field **`baseline`** naming the
blessing the goldens came from. A rebuilt ASP is a failing component named
by its target id.

On a `config` bundle the expectation per `input:*` target is the hash of
the archived file in `ConfigInfo.files` (pybb supplies its own record as
the expectation; the CVM compares — B.9 rule 2), confirming the file
measured is the file archived. No `baseline`.

A blessing made by one writer serves others through audits:
`audit <W2's stack bid> --against blessing/<W1's stack bid>` passes when the
binaries are the same build, so a shared CVM/asp-libs install can be blessed
once without any cross-writer pointer. Audits run by command or from
`appraise_from_ledger.py`; none runs automatically at measure.

### O.7 What a reader derives (no pointers)

For run bundle R written by W (`appraiser_id`, or `committer_fp`):

- **stack in force**: W's latest `stack` bundle at tx < R's tx; its blessing
  status is the latest `blessing` for it and the audits against that
  blessing;
- **configuration in force**: W's latest `config` bundle with
  `protocol_id == R.protocol_id` at tx < R's tx;
- **pins**: R's `term_sha256`/`session_sha256`/`manifest_sha256` against
  that config bundle's `input:<constructor>/*` values for R's constructor
  (`shape`).

Outcomes, all readable without pybb: pins match — R ran under a measured
configuration on a stack whose blessing status is known; pins differ — the
inputs changed after the last `measure config` and R belongs to no measured
configuration; no earlier bundle from W — no evidence of configuration
exists for R. `appraise_from_ledger.py`'s graph printer shows the derivation
beside each bundle. The SQL mirror needs no join column: writer and tx
order are already there.

### O.8 Records (schema stays `pybb-ledger/v2`; additive)

| change | detail |
|---|---|
| `Role` | gains `stack`, `config`; role gates as for `provision` (no inputs, no verdict) |
| `StackInfo` | on `stack` bundles: `plc` (the `Session_Plc` the CVM ran as), `executables` (count) |
| `ConfigInfo` | on `config` bundles: `constructors: [str]`, `files: [{targ_id, blob: BlobRef}]` |
| `blessing/<stack bid>` | new kind: `stack_bid`, `targets`, `note`, envelope; `record_relpath` → `ledger/blessing/<bid>.json` |
| `baseline` | on appraisal bundles that audited a stack bundle: the blessing key |
| `tooling`, `ToolingRef` | no longer written; readable on old records |
| SQL mirror | `attestation_records` gains `baseline`; `kind` already distinguishes blessings |

Pins: `term_sha256` redefined as in O.3 (same field, correct value;
v2 readers unaffected). `stated_blobs` gains part `config-file` for
`ConfigInfo.files`.

### O.9 Instances

Every record already carries `appraiser_id`, `committer_fp`, `pybb_version`
and the package signature. Each installation measures and signs its own
stack and its own configs, so two machines writing one ledger have separate
lineages, joined by W in O.7 and compared across writers by target-id
equality (O.1) or audits against one blessing (O.6). The stack bundle
covers the local CVM pybb invokes; a protocol dispatching to a remote place
(`@p`) gets evidence signed there, whose stack is that place's own
installation's business (section G). Cross-instance appraisal needs the
judged writer's session (O.2 supplies it) and key distribution to
`sig_appr` (asp-libs/session format, outside this plan); who may write is
section J, which O makes easier (an installation has a stack bundle to
register against) but does not require.

### O.10 What O retires

`attestation_tools` and its provisioning (`bless_tools`,
`tooling_ref_for`, `ToolingResolver`, the `tooling` blackboard entry and
`ToolingConfig.measure`); `attestation_stack` subsumes the artifact list.
`ToolingConfig.protocol_id` is dropped; `LedgerConfig.context` holds the two
protocol ids and `state_dir`-relative paths. Readiness replaces "a tooling
blessing exists" with "a stack bundle and a blessing exist for this writer"
and reports, informationally, whether the latest stack bundle has a passing
audit against the latest blessing (pybb reads verdicts off the ledger; it
computes none). Existing `tooling` values on `pybb2` bundles stay as they
are (no backfill; records are immutable).

### O.11 Scenario

1. Fresh install: `measure stack --bless`, `measure config --all` → one
   `stack` bundle S1 + `blessing/S1`, one `config` bundle per Rocq protocol.
2. Rocq episodes (split, combined, measure-only) run unchanged; the graph
   printer shows S1 and the matching config beside every bundle, pins equal.
3. Edit a protocol's goldens (re-provision a target); run an episode: its
   bundles' pins no longer match → "no measured configuration". `measure
   config <pid>` → C2; the next episode matches C2.
4. Rebuild asp-libs; episodes keep deriving S1 (nothing told the ledger).
   `measure stack` → S2; `audit S2` against `blessing/S1` fails on
   `stack:asp:<rebuilt>`; `bless S2`; `audit S2` passes. Runs between the
   rebuild and `measure stack` derive S1 — the honest record.
5. `pybb2` summary gains the `stack`, `config`, `blessing` groups.

### O.12 Code impact

| where | change |
|---|---|
| `ledger.py` | `Role` += `stack`, `config`; `StackInfo`, `ConfigInfo`, `BlessingRecord` (+ `RECORD_TYPES`, `key_for`, `parse_record`); `baseline` on `BundleRecord`; `LedgerConfig.context` replaces `ToolingConfig` |
| `ledger_context.py` (new; replaces `ledger_tooling.py`) | stack/config protocol builders, `materialize_inputs`, `measure_stack`, `measure_config`, `bless`, golden extraction from a stack package |
| `ledger_runs.py` | canonical pins (O.3); `appraise_bundle` branches for `stack` (goldens from a blessing, `baseline`) and `config` (expectations from `ConfigInfo.files`); `tooling` parameters removed |
| `ledger_repo.py` | `record_relpath` for `blessing`; `stated_blobs` part `config-file` |
| `ledger_immudb.py` | mirror column `baseline` |
| `knowledge_sources.py`, `readiness.py`, `baseline.py` | drop `ToolingResolver`/`tooling` entry; readiness per O.10 |
| `examples/ledger_context.py` (new), `appraise_from_ledger.py` | commands of O.4; derivation display of O.7 |
| tests | role gates; blessing record round trip; pins equal materialized hashes; stack/config/blessing in `FileLedger`; integration: scenario steps 1–4 against the real CVM |
| docs | `ledger_records.md` (roles, `StackInfo`, `ConfigInfo`, `blessing`, `baseline`, pin redefinition), `ledger.md` (operator commands, reader derivation), B.8 and M.6.6 pointers to O, this section |

### O.13 Decisions

1. *Resolved 2026-11-20:* two bundle roles, `stack` and `config`, not one
   `context`; only the stack is blessed.
2. *Resolved:* `config` is one bundle per protocol, keyed by `protocol_id`.
3. *Resolved:* the stack measures every executable in `asp_bin`;
   `cvm_config.json` is a stack target (`stack:invocation`).
4. *Resolved:* measurement only on operator command, always committed;
   `--bless` combines measure and bless. No cadence, no dedup.
5. *Resolved:* no pointer on run bundles and no ledger read at run time;
   readers derive stack and configuration in force (O.7).
6. *Resolved:* the blessing is a ledger record over a stack bundle;
   `attestation_tools` is retired.
7. *Resolved:* runs regenerate inputs live; pins reveal staleness.
8. *Resolved:* audits by command only; `baseline` names the blessing used.
9. *Open, deferred:* a `required` gate refusing runs without a measured
   stack/config; an "approved protocol" record; the frozen-inputs policy of
   O.3; informational readiness line only for now.

## P. Context claims: CVM-computed fingerprints, the measured claim branch, refresh policy (planning 2026-11-23; spike passed 2026-11-23)

**STATUS: implemented 2026-11-23** in three stages: P.11 (appraisal chains,
`golden_provenance`); P.1 (fingerprints as CVM slots, the settings branch,
slot copies on `StackInfo`/`ConfigInfo`/`BlessingRecord`, the cache file);
P.2–P.5 (the claim branch in every run term, `ContextClaim` on run bundles,
`ContextConfig.refresh` with `manual` default and on-demand refresh,
`verify_claim`, branch goldens in live and later appraisals). Implementation
notes: the branch's `hashfile`/`goldenbytes_appr` typing joined
`LEDGER_ASP_TYPES`, so every ledger session types them; a run whose writer
has measured nothing still measures its branch and records the five files
under an empty claim, so later appraisals can judge the branch; branch goldens
are injected `only_known`, never clobbering a measurement's provisioned
goldens; `--against claim:<bid>` for stack audits was dropped — a claim
carries fingerprints, not per-target goldens, so a stack audit against a
claim would be the fingerprint check `verify_claim` already reports;
`scripts/spike_context_branch.py` is the P.2 spike (right_path semantics and
the three shapes, real CVM). Builds on O. O linked a run to its
configuration by hash equality of pybb-computed pins and to its stack by
ledger order only (O.7). P makes both links CVM-made and lets a platform
*claim* its context on every run, re-measuring on a policy or on demand.

### P.0 Priority

**pybb never constructs or verifies the hashes that link evidence to its
context.** pybb generates canonical terms (which are themselves measured),
writes files, reads slots out of signed packages, copies them into records
and caches, and injects expectations into evidence types. The CVM hashes
(`hashfile`, `hashevidence`) and judges (`goldenbytes_appr`). A reader may
compare two recorded strings for display; the authoritative answer to
"does this match" is a companion verdict on the ledger. The pins of O.3
(`term_sha256` …) stay as pybb's index of its own request, like
`blob_sha256`; they are no longer the link.

### P.1 Fingerprints are CVM slots

The stack term becomes

```
lseq (bseq left_path (asp generate_nonce)
                     (bseq both_paths (lseq M_bin (asp hashevidence))    ; hashevidence typed EXTEND
                                      M_settings))
     SIG
```

`M_bin` = the `hashfile` chain over the binaries and the verifying key,
**sorted by target id** (codepoint order; `stack:asp:<basename>`,
`stack:cvm`, `stack:pubkey`, `stack:summarizer`). `M_settings` = `hashfile`
over the run's own `term.json`, `session.json`, `manifest.json` and
`cvm_config.json`. RawEv:

```
[ sig, nonce, H_bin, h_1 … h_n, h_term, h_session, h_manifest, h_invocation ]
```

`H_bin = sha256(h_1 ‖ … ‖ h_n)` is computed and signed by the CVM. It
depends on exactly two things — which file contents, in which order — and
on nothing else: not the nonce or signature (above it), not paths or target
ids (in the term and the unsigned type, never in RawEv), not the invocation
(beside it). Identical binaries anywhere give the same `H_bin`; a file
added, removed or renamed changes it. The config term is the same shape
with `M_inputs` (the `input:<constructor>:<name>` files of O.2) under its
own `hashevidence`, yielding `H_cfg`.

Canonicity is therefore: the CVM fixes byte encoding (raw 32-byte digests,
sha256 over the concatenation in DFS term order) and evaluation; pybb
owns **order** (the sorted chain) and **membership** (every executable
regular file in `asp_bin`, plus CVM, summarizer if present, key), both pure
functions, both testable, and the term that ran is measured into the
package (`h_term`) and pinned (`term_sha256 == h_term`). `measure config
attestation_stack` records the generator's output as a config bundle so
"the term was canonical" is itself on the ledger.

**Implementation note (spike trap):** the EXTEND typing for `hashevidence`
must be applied *after* `ledger_session`, which re-applies the ledger's
REPLACE default (`combined_session` already does it in that order). With
REPLACE the CVM silently erases the digests beneath `H`.

### P.2 The measured claim branch in every run term

Each run writes five files under `<state_dir>/context/runs/<run>/` just
before it runs — its canonical `term.json` (the fixed point: its bytes are
the request's TERM, including the branch's own targets), `session.json`,
`manifest.json`, `cvm_config.json`, and `claim.json` (P.3) — and the term
measures them in a branch the run's measurement never sees:

| constructor | term |
|---|---|
| `measure` | `lseq (bseq left_path (asp generate_nonce) (bseq right_path CLAIM M)) SIG` |
| `appraise` | `lseq (bseq right_path CLAIM (bseq both_paths (asp hashevidence) APPR)) (lseq (asp generate_nonce) SIG)` |
| `combined` | `lseq M (lseq (bseq right_path CLAIM (bseq both_paths SIGN_BRANCH APPR)) (lseq (asp generate_nonce) SIG))` |

`CLAIM` = `hashfile` chain over the five files, target ids `claim:term`,
`claim:session`, `claim:manifest`, `claim:invocation`, `claim:claim`.
`bseq right_path` hands the incoming evidence to the right branch and
`mt_evc` to the branch, so an appraisal run's branch does not retain a copy of
the package it appraises (an EXTEND `hashfile` prepends to its input). The
branch is always the **left-most branch at the top of the term body**, so
RawEv is `[sig, nonce, 5 claim slots, …as today]` for `measure` and
`appraise`; readers (`hash_branch`, `appraisal_branch`, `lift_measurement`,
`describe_package`) step over a fixed five-slot prefix located by layout
(`claim:` target ids), and `APPR` judges only its own branch, so live
verdicts are unchanged. *Confirm in the implementation spike:* `right_path`
split semantics (`cvm/theories`: `left_path` → `(e, mt)`, `right_path` →
`(mt, e)`, `both_paths` → `(e, e)`) and the combined shape.

What it buys: the run package carries, under the attester's signature, the
CVM's digests of exactly what it ran with and of the claim it made.
`claim:term` in a run and `input:<constructor>:term` in the config bundle
are `hashfile` outputs over the same bytes — the run→config link is CVM
digest to CVM digest. The claim cannot be edited after the fact without the
package contradicting it. The five files are archived as content-addressed
`json` blobs stated on the run record (`claim.files`, like `ConfigInfo`),
so a reader can fetch them and an audit can inject their digests as goldens.

### P.3 The cache and the claim

`measure stack` and `measure config <pid>` write
`<state_dir>/context/claim.json`, the writer's structured log of what its
CVM last measured about itself — slot copies, no pybb hashing:

```json
{"writer": "ap-…",
 "stack":   {"bid": "…", "fingerprint": "<H_bin b64>", "measured_at": "…", "invocation": "<h_invocation b64>"},
 "configs": {"<pid>": {"bid": "…", "fingerprint": "<H_cfg b64>", "measured_at": "…"}}}
```

Each run copies the cache (restricted to its protocol) into its branch's
`claim.json` and into the record as `claim: ContextClaim` — `stack_bid`,
`stack_fingerprint`, `stack_measured_at`, `config_bid`,
`config_fingerprint`, `config_measured_at`, `fresh` (`none` | `stack` |
`config` | `both`: what P.4 re-measured for this run), `policy`, and
`files[{targ_id, blob}]`. A bundle with no cache has no claim and reads as
in O.7. A platform claims only bundles it measured itself (same
`appraiser_id`); shared binaries across writers compare by `H_bin`
equality and by audits against one blessing, as in O.6.

### P.4 Refresh policy (operator-set; pybb carries it out)

`LedgerConfig.context.refresh`: `manual` (default; O.4 commands only),
`every_episode` (stack + the episode's configs, before the first run),
`every_run` (before each protocol run), `max_age:<seconds>` (re-measure
when the cache's own timestamp is older; pybb compares a clock, not
evidence). **On demand**: a blackboard measurement carrying `"context":
"fresh"` (and `ledger_request(bid, fresh_context=True)` for audits)
re-measures for that run; from the command line, `ledger_context.py
measure`. A remote appraiser's demand is section G's challenge. Every
refresh is an ordinary O.4 commit, so the ledger shows when the platform
re-measured and the claim's `fresh`/`policy` say why.

### P.5 Verification is the CVM's

- **Stack bundle vs a baseline:** `appraise_bundle(stack bid, baseline=…)`
  injects goldens per target *and* for the inner `hashevidence`
  (`inject_goldens(et, {"": H}, "hashevidence")`): one `goldenbytes_appr`
  verdict says whether the fingerprint matches. `--against` names a
  `blessing/<bid>`, or `claim:<run bid>` to judge a stack bundle against
  what a run claimed; the appraisal's `golden_provenance` (P.11) records
  which.
- **Run bundle's branch:** an audit of a measurement or appraisal bundle
  (B.6 machinery) judges the branch's five `hashfile` events against goldens
  taken from the record's `claim.files` digests — "the files measured are
  the files archived" — and, for `claim:term`, against the config bundle's
  `input:<constructor>:term` slot — "this run's inputs are the measured
  configuration", decided by the CVM.
- **Readers**: `verify_claim(ledger, bundle)` reports the equalities
  (claimed stack exists, same writer, lower tx, fingerprint equals its
  slot; likewise config; `measured_at` not after the run; whether the
  claimed stack is the writer's latest) and the blessing/audit status of
  the claimed stack. A report, not a verdict. `derive_context` remains for
  bundles without a claim.

### P.6 Spike results (2026-11-23, real CVM; `scripts/spike_context_fingerprint.py`)

- Layout as in P.1: 17 slots for a 10-target copy of the stack, 58 slots /
  51 digests for the real installation; the verified summarizer accepts it.
- `H_bin == sha256(h_1‖…‖h_n)` in term order (the spike's one Python
  hash, to confirm the CVM's `hashevidence` semantics; never done in pybb).
- Same stack twice → equal `H_bin`, fresh nonce and signature. Same
  binaries in another directory → equal `H_bin`, equal `h_invocation`,
  different `h_term` (paths in the term). One added executable → different
  `H_bin`. One renamed file → same digests, different `H_bin`.
- Fixed point holds: `h_term` equals the digest of the term file the run
  used, and equals the record's `term_sha256`.
- CVM audit (`appraise` term, goldens injected per target + `H`): 17
  components, all pass; a wrong target golden fails exactly that target; a
  wrong `H` golden fails only the `hashevidence` component.
- Trap found: EXTEND typing applied before `ledger_session` is lost → REPLACE
  → digests erased (P.1 note).

### P.7 Code impact

| where | change |
|---|---|
| `ledger_context.py` | stack/config terms per P.1 (sorted chains, settings branch, EXTEND after `ledger_session`); `claim.json` cache (`write_cache`/`load_cache`); `materialize_run_inputs` (five files, fixed point); `CLAIM` branch constructors; `verify_claim`; `refresh_if_due`; `stack_goldens` reads `input` spans beneath `H` |
| `ledger_runs.py` | constructors gain the branch (`measurement_term`, `appraisal_term`, `combined_term` take the branch targets); `hash_branch`, `appraisal_branch`, `lift_measurement` step over the `claim:` prefix; `build_bundle_record(claim=, golden_provenance=)`; `_appraise_context_bundle` injects the `hashevidence` golden; `_appraise_appraisal_bundle` and measurement audits inject branch goldens from `claim.files`; every injection site records its provenance entry; N.3's `deferred` default and `live_appraisal_of` go (P.11) |
| `ledger.py` | `ContextClaim`; `StackInfo.fingerprint`, `StackInfo.invocation`, `ConfigInfo.fingerprint` (slot copies); `BlessingRecord.fingerprint`; `ContextConfig.refresh`; P.11: remove `appraisal_kind`, `Verdict.agrees_with_live`, `Verdict.checks`, `baseline`; add `golden_provenance: List[GoldenProvenance]` (required on appraisals); `shape` keeps `measure`/`appraise`/`combined` |
| `knowledge_sources.py` | `"context": "fresh"`; episode/run refresh hooks per P.4 |
| `examples/ledger_context.py`, `appraise_from_ledger.py` | `--against claim:<bid>`; print claims and `verify_claim` |
| tests | the spike's six groups as integration tests; branch layout under the canned client; cache and claim round trip; each refresh policy; readers over branch-bearing packages |
| docs | `ledger_records.md` (`claim`, fingerprints, branch slots), `ledger.md` (claims, policies, on demand), this section |

### P.8 Limits (stated, not solved)

- `H_bin` binds digests in order, not target names: the evidence type is
  unsigned. Canonical term generation makes this moot in practice; binding
  names would need `hashfile` to emit its target id (an asp-libs change
  touching every protocol).
- Config fingerprints are per installation: inputs carry absolute paths.
- The stack measures itself: drift detection and provenance, not a root of
  trust (B.8). A TPM-backed `sig` is the layer for that.
- A claim says what the writer believed; `fresh: none` under `manual` means
  the binaries were last measured when the operator last asked.

### P.9 Decisions

1. *Resolved 2026-11-23:* fingerprints are CVM `hashevidence` slots
   (`H_bin`, `H_cfg`), never computed by pybb; the earlier canonical-JSON
   recipe is dropped.
2. *Resolved:* the invocation (`cvm_config.json`) is measured beside, not
   inside, `H_bin`.
3. *Resolved:* every run term carries the measured claim branch (five files,
   left-most branch, `bseq right_path`); the `appraise` and `combined`
   readers step over it.
4. *Resolved:* the claim is also a record member (`claim: ContextClaim`)
   with the five files archived as blobs; a platform claims only bundles it
   measured.
5. *Resolved:* refresh policies `manual` (default), `every_episode`,
   `every_run`, `max_age`, plus on demand via the blackboard measurement.
6. *Resolved:* verification by CVM audits with injected goldens (blessing
   or claim as the source); `verify_claim` is a reader's report.
7. *Resolved 2026-11-23 (stage 2):* the verifying key stays inside `H_bin`:
   the ASPs embed it, so a different key is a different stack.
8. *Resolved 2026-11-23:* **no backwards compatibility** with earlier
   ledger records or schemas while the design iterates: fields are removed
   outright, no legacy readers or aliases; `pybb2` is recreated after P.
   Compatibility becomes a concern only when the user declares the schemas
   stable.
9. *Resolved 2026-11-23:* `role` and `shape` both stay. `shape` keeps its
   three values (`measure`, `appraise`, `combined`: the term that ran); the
   six session variants of P.2 are pybb-internal names for a config
   bundle's input sets and appear on no record (P.11).
10. *Resolved 2026-11-23:* "audit" is not a record category. Appraisals
    chain as one record shape; `appraisal_kind`, `agrees_with_live` and
    `checks` are removed; `golden_provenance` replaces `baseline` (P.11).

### P.10 Future enhancements (recorded 2026-11-23; not part of P)

P measures the run's inputs by writing canonical copies to files and
pointing `hashfile` at them, because that needs nothing from the CVM. The
gap it leaves is that a reader trusts pybb to have handed the CVM the same
bytes it wrote to the branch's files (`term_sha256 == h_term` on the record is
pybb's own witness). Three ways the CVM could hash its own inputs, in
increasing order of principle and cost:

1. **Split input files (CVM command line).** The CVM takes `--term_file`,
   `--session_file`, `--manifest_file`, `--evidence_file` instead of one
   request file. pybb then passes the branch's files directly and `hashfile`
   measures the very files the CVM read: no copies, no witness needed, the
   branch and the fixed point unchanged. A `ku-sldg/cvm` CLI change with no
   new semantics; the natural next step after P.
2. **A built-in ASP over the request and manifest files** the CVM was
   started with (paths exported to ASPs). Rejected as a direction: the
   request file carries the initial evidence, so an appraisal run's digest
   changes with every input package and is not comparable with a config
   bundle; splitting it inside the ASP reopens the canonical-form question.
3. **A built-in input-digest event.** On entry the CVM emits evidence slots
   holding digests of the term, session and manifest it parsed, before any
   ASP runs — the attester attesting its own inputs. New Copland semantics
   in verified Rocq code, and a canonical-form decision: the digests are
   over the CVM's own serialization of what it parsed, so pybb (and config
   bundles) would have to serialize with the CVM's encoder rather than
   `canonical_json`. The long-term form; belongs on the CVM project's agenda
   with the canonical serializer as its first design item.

### P.11 Appraisal chains and `golden_provenance` (2026-11-23)

On the ledger every judgment is the same object: an appraisal bundle with
`inputs=[the bundle judged]` and a `verdict`. What we called live, deferred
and audit are positions in the chain, not kinds of record, and are
**derived**:

| former field | derived from |
|---|---|
| `appraisal_kind: live` | same transaction as its input, same writer |
| `appraisal_kind: deferred` | no earlier appraisal of that input |
| `appraisal_kind: audit` | a later transaction, or an input whose `role` is `appraisal`, `stack` or `config` |
| `appraisal_kind: <policy>` | `session_sha256`; under P the config bundle whose inputs it matches |
| `verdict.agrees_with_live` | compare verdicts of appraisals of one input under one `session_sha256` |
| `verdict.checks` (`ledger_verified`, `bytes_match`, `bid_ok`) | a reader refetching; `bid_ok` is implied by the record |

Removed: `appraisal_kind`, `Verdict.agrees_with_live`, `Verdict.checks`,
`baseline`, and the N.3 `deferred` default. "Audit" survives as a verb in
the CLI and docs — appraise something already on the ledger — and the chain
is `judged_by/<bid>/…` scans to any depth, one record shape throughout.

**`golden_provenance`** — the one thing a chain cannot derive: where the
goldens the CVM compared against came from. Every golden reached the CVM
either in the measured package's evidence type (provisioned into the term)
or by pybb's injection into the evidence type before the run. Required and
non-empty on every appraisal, absent on every other role; a list, since one
appraisal may draw on several sources:

```json
"golden_provenance": [
  {"source": "blessing", "ref": "blessing/<stack bid>", "targets": ["stack:*"]},
  {"source": "bundle",   "ref": "bundle/<stack bid>",   "asp": "hashevidence"}
]
```

| member | meaning |
|---|---|
| `source` | `protocol` (goldens provisioned into the term), `bundle` (values read off a ledger bundle's record or package), `blessing` (a `blessing/` record), `claim` (the claim carried by a run bundle) |
| `ref` | the ledger key the values were read from; for `protocol`, the config bundle that measured the term holding those goldens when a claim names one, else absent |
| `targets` | target ids the goldens were injected for (`*` patterns allowed) |
| `asp` | for a golden without a target id, the ASP whose event received it (`hashevidence`: a binding or a fingerprint) |

| appraisal of | entries |
|---|---|
| a measurement under the protocol's goldens (live or later) | `{protocol, ref: bundle/<config bid>}` when the claim names one |
| a measurement under another policy | `{protocol, ref: <that config bundle>}` or what the override injected |
| an appraisal bundle (B.6) | `{bundle, ref: bundle/<judged bid>, asp: hashevidence}` — its `rawev_sha256` as the binding golden |
| a stack bundle | `{blessing \| claim, ref, targets: [stack:*]}` + `{same ref, asp: hashevidence}` for `H_bin` |
| a config bundle | `{bundle, ref: bundle/<cbid>, targets: [input:*]}` — its own archived files |
| a run carrying a claim branch | the entry for its main judgment, plus `{bundle, ref: bundle/<config bid>, targets: [claim:term, claim:session, claim:manifest]}` and `{bundle, ref: bundle/<run bid>, targets: [claim:invocation, claim:claim]}` |

Rules: `ref`, when present, must be a key the ledger holds at commit
(enforced like `inputs`); a `claim` source refers to the run bundle carrying
the claim. `inputs` is the evidence the run took (what the CVM hashed, laid
out and judged); `golden_provenance` is the yardstick (what it compared
against). It is pybb's statement, like `inputs`, and checkable the same
way: fetch the source, inject again, run again. It is not a hash or a copy
of the goldens, and not a verification — the values live in the source and
in the appraisal package's (unsigned) evidence type; the comparison lives in
the CVM's verdict.

Readers: reproduce a judgment; list every stack appraisal held to
`blessing/<old>` after a re-blessing; flag an appraisal whose provenance
names a record written after it or a claim from another writer; explain a
failing component by the entry covering its target.

## Q. Where pybb is still trusted: hashing, preparation and reading gaps (recorded 2026-11-24)

**STATUS: analysis; mitigations are candidates, none scheduled.** Written
after walking a remote client through verifying that a run used a given
stack and configuration (P as implemented). The CVM hashes and judges;
pybb's own hashes are identifiers, expectations handed to the CVM, or
readings taken from a package. An identifier bug fails closed. An
expectation or reading bug can produce FALSE TRUST. This section lists
every such point so later work can retire them one by one.

### Q.1 Inventory

| step | pybb does | if wrong |
|---|---|---|
| enumerate the stack (`stack_files`) | chooses which files are measured, in which order | an omitted binary (symlink, hidden file, loader) is absent from `H_bin`; two stacks differing only there fingerprint alike — **false trust** |
| target paths in the term | `stack:cvm` names `cvm_config.cvm_binary` | the measured file need not be the binary pybb then executes; nothing binds the measuring process to the path it measured — **false trust** |
| materialize inputs and branch files, build the request | hands the CVM a request file beside the files it wrote | the request can differ from the files; `term_sha256 == h_term` is pybb's own witness — **false trust** (the P.10 gap) |
| `canonical_json` for pins and files | one function on both sides | a lossy serialization would make distinct inputs pin alike — theoretical |
| `branch_goldens`, `stored_branch_goldens`, `context_goldens`, provisioned `golden_b64` | computes or copies the expectations the CVM compares against | expectations derived from the measurement itself make every `goldenbytes_appr` pass; the CVM never checks a golden's origin, `golden_provenance` is pybb's word — **the central false-trust mechanism** |
| `inject_goldens` | puts expectations into the unsigned evidence type | a missing injection errors (closed); injecting measured values is the row above |
| `slot_layout` / `describe_package` | lays RawEv out from the unsigned type and the session | a slot misattributed consistently on both sides is a wrong "fingerprint" that still compares equal — **false trust**, held off only by the spike-derived tests |
| `read_context_package`, `bless`, cache, `claim.json` | slot copies into records, blessings, cache, claims | a wrong copy is caught by a reader who lays the package out; a consistent copy bug is the previous row |
| `assurance` label | finds a `sig` event by id in the unsigned type | a fake `sig` event over garbage bytes is labelled `signed+nonce`; only `sig_appr` catches it — **false trust** for a reader of labels |
| `blob_sha256`, `rawev_sha256`, bid | identifiers | wrong at commit → fetch refuses (closed); wrong on the client → the client's own tooling |
| `verify_claim`, `derive_context` | string comparisons for a report | a wrong report; labelled as such, but a reader who stops there trusted pybb |
| `_is_branch_type`, `hash_branch`, `needs_keep` | structural location | layout errors raise (closed) |

### Q.2 The cases that produce false trust in a stack or configuration

1. **Circular goldens.** An attester-side pybb that injects measured values
   as expectations passes every stack and config audit, and the record says
   the goldens came from a blessing. Audits run by the attester's own pybb
   therefore prove nothing to a remote client; only the client's own
   derivation and run do (section R).
2. **Enumeration and paths.** `H_bin` is a function of what pybb listed.
   An omitted file or a redirected path is invisible in the fingerprint;
   the target list is visible but unsigned.
3. **The request handoff.** The branch measures files pybb wrote, not the
   request the CVM parsed (P.10).
4. **Consistent misreading.** `slot_layout` is unverified Python used by
   writer and reader alike; the verified summarizer covers APPR output only.
5. **Labels read as verdicts.** `assurance`, `verify_claim`,
   `derive_context` are readings.

What already limits the damage: a false claim must be consistent with real
bundles (fingerprints are checked against `S` and `C` packages), so the lie
is confined to "an older genuine measurement", which `stack_is_latest`
flags; identifier bugs fail closed; the target list is visible; nothing asks
a reader to accept an attester-side verdict — the chain is re-runnable.

### Q.3 Mitigations (candidates, by value)

1. **Client-side derivation as the documented procedure** (R): a remote
   verifier recomputes expectations from `S`, `C` and the blessing with its
   own pybb and runs its own appraisals on its own CVM; attester audits are
   self-reports.
2. **A measured enumeration**: a `stack:listing` target — pybb writes the
   directory listing it enumerated and the CVM hashes it; still pybb's list,
   but a signed artifact comparable with the target ids and with an
   independent listing. A CVM-side directory digest (asp-libs) is the real
   fix.
3. **Self-identification by the CVM**: the CVM or an ASP measuring its own
   executable rather than a path pybb names. CVM-side.
4. **CVM-side input hashing** (P.10) for the handoff.
5. **A verified layout reader**: `slot_layout`/`describe_package` moved into
   copland-evidence-tools beside the summarizer's theorem, removing the one
   unverified reader everything depends on.
6. **Independent expectations for configs**: a config audit today checks
   `C`'s inputs against `C`'s own archived files (consistency); an expected
   `H_cfg` from a second writer or a published value makes it external.
7. **Signed evidence types or ids in RawEv**: would bind target names;
   asp-libs/CVM scope, noted in P.8.

## R. Clients: pull, reproduce, appraise, push (draft 2026-11-24; for iteration)

**STATUS: draft design, not implemented.** Goal: principled ways for a
client `B` — another installation with its own pybb, CVM, asp-libs, key and
`appraiser_id` — to pull measurements written by `A` off the ledger and
(1) reproduce the CVM runs with their tooling and configuration, (2) rely
on the CVM, not pybb, to appraise `A`'s claims about tooling and
configuration, and (3) push its own appraisals, either under `A`'s exact
configuration or with its own appraisal policy and ASP settings.

### R.0 What is and is not on the ledger

On it, fetchable by stated location: `R`'s package and its five branch
files (claim included); `C`'s eighteen input files — the exact term (goldens
injected), session and manifest for every constructor — and its package;
`S`'s package (digests of every binary, the key, the invocation); the
blessing. Not on it: the binaries (B has its own build), the measured target
files (A's tree), the signing key's private half. So B can **re-run any CVM
run whose inputs are evidence** — appraisals, audits — byte-for-byte, and
can re-measure A's target only where it has the same tree at the same
paths (R.2).

### R.1 Pull

`ledger_client.py pull <bid>`: fetch `R`, then everything it names
(`inputs`, `claim.stack_bid`, `claim.config_bid`, their blessings, every
appraisal in `judged_by/<bid>/`), every blob by stated location, into
`<state_dir>/pulled/<bid>/` with a `pull.json` listing what came, from which
store, and each blob's verified hash. A remote B reads the ledger from a
replica: a clone of the evidence repository replayed into a FileLedger
(`ledger_restore.py replay`), or a read-only immudb user (J). Pull fails
closed on any hash mismatch and reports what could not be resolved.

### R.2 Reproduce

- **Reproduce an appraisal** (the common case): run `C`'s exact
  `input:appraise:{term,session,manifest}` on B's CVM over `R`'s archived
  package as initial evidence. B's run bundle pins equal `C`'s inputs, so
  `derive_context`/`verify_claim` on B's bundle match the constructor
  `appraise` against `A`'s `C` — the same configuration, decided by digest
  equality of two CVM-measured input sets (B first runs `measure config`
  over the pulled files, producing `C_B` with `H_cfg == H_cfg(C)`: equal
  fingerprints across writers are the CVM saying "same configuration").
  Goldens come with the term (provisioned), so B injects nothing for the
  measurements; for `R`'s branch B derives goldens itself from `C` and
  `R`'s archived files (R.3).
- **Reproduce a measurement**: only meaningful where B holds A's target tree
  at A's absolute paths (a checkout of the same repository at the same
  location) — `C`'s term carries those paths. A relocatable configuration
  (paths as a prefix the session supplies) is a later design item; without
  it, re-measurement is a same-layout operation.
- **Reproduce a context measurement**: `measure stack` on B measures B's
  installation; equality of `H_bin` with `S` is the CVM's statement that B
  runs the same build. `measure config` over pulled inputs reproduces `C`.

### R.3 Appraise A's claims with the CVM, not pybb

B derives every expectation itself and lets its CVM compare:

1. **A's stack against a reference**: `appraise S_A --against <ref>` where
   `<ref>` is `blessing/<S_A>` (A's approval), B's own blessing of B's stack
   (same build ⇒ equal goldens), or a **published reference fingerprint**
   (R.5). Per-target `goldenbytes_appr` plus the `H_bin` verdict.
2. **A's run against A's configuration**: `appraise R` with branch goldens
   from `C`'s slots (term/session/manifest) and `R`'s archived files
   (invocation/claim), measurements against the provisioned goldens in the
   term. Passing means: this package was made under exactly `C`'s inputs and
   carries exactly this claim.
3. **A's configuration against itself and against B's**: `appraise C`
   (archived files vs measured digests) and `H_cfg(C) == H_cfg(C_B)`.
4. **A's appraisals**: the B.6 audit of `A`'s appraisal bundles — signature,
   appraiser nonce, binding to the judged bundle — under B's CVM.

Dependency: **key distribution**. `sig_appr` verifies with the key the
client's asp-libs carries. For B to verify A's signatures, A's public key
must reach B's ASPs: propose archiving the public key as a blob on the stack
bundle (`stack:pubkey` is already measured; its bytes are not stored) and
having the audit session's `PubKey_Mapping` (or the ASP's key argument)
point at the pulled, digest-verified key. Whether asp-libs' `sig_appr` can
take a per-session key is an asp-libs spike (O.9 noted the gap).

### R.4 Push B's appraisals

B's appraisal bundles are ordinary records with B's envelope and signature,
`inputs=[R]` across writers, `golden_provenance` naming the sources B used,
and B's claim branch naming **B's** stack and config. Two policies:

- **Identical**: B ran `C`'s exact inputs; its pins match `C`, its claim
  names `C_B` (equal `H_cfg`). Readers see "the same configuration, by B".
- **Changed policy**: B edits the session (companion map, ASP args, goldens)
  and measures that as its own `config` bundle `C_B'`; its appraisal's pins
  match `C_B'`; readers see what differed by comparing `C` and `C_B'` input
  by input, each a CVM digest.

Where it lands: the shared ledger (needs J: a writer identity and
permission per installation), or B's own ledger mirrored to B's repository,
with `inputs` referring to A's bids by value — cross-ledger references
resolve through the repositories' content-addressed blobs. Blessings by B of
A's stack need a per-writer key (`blessing/<stack bid>/<appraiser_id>`) or
stay B's-ledger-only; decision below.

### R.5 Reference fingerprints

`H_bin` is path-independent, so a build can publish its fingerprint. A
`fingerprints/` directory in the evidence repository (or a `reference`
record kind) holding `{fingerprint, targets, goldens, source, note}` signed
by whoever built the stack lets any client audit any writer's stack bundle
against a reference that is not the writer's own blessing. Closes Q.2.1 for
stacks when the reference comes from a party other than the attester.

### R.6 What R closes and leaves (against Q)

Closes: circular goldens (B derives), labels read as verdicts (B re-runs),
attester-side audits as proof (B's audits replace them). Leaves: enumeration
and paths (Q.3.2–3), the request handoff (Q.3.4), layout as unverified
Python (Q.3.5), measurement reproduction across machines (relocatable
configs), key distribution (R.3 dependency), write access (J).

### R.7 Commands (sketch)

```
ledger_client.py pull <bid>                        # R, inputs, claim targets, blessings, appraisals, blobs
ledger_client.py reproduce <bid>                   # re-appraise under C's exact inputs on this CVM
ledger_client.py appraise <bid> [--session S|--config <cbid>] [--against <ref>]
ledger_client.py compare-stack <sbid_a> <sbid_b>   # H_bin equality + per-target diff (slots, no hashing)
ledger_client.py push [--to shared|mine]
```

### R.8 Decisions to make

1. Blessing key per writer (`blessing/<stack bid>/<appraiser_id>`) so B can
   approve A's stack bundle, vs blessings stay single and B uses `--against`
   with its own blessing or a reference.
2. Public key as an archived blob on the stack bundle; `sig_appr` keyed per
   session — depends on an asp-libs spike.
3. Reference fingerprints: repository directory vs a ledger record kind.
4. Relocatable configurations (path prefix in the session) to allow
   re-measurement on another machine — or accept same-layout only.
5. Cross-ledger `inputs`: allowed by value (bid) with resolution through
   repositories, or require one shared ledger (J first).

## S. Bundle record field review (2026-11-30)

A field-by-field pass over `bundle/<bid>` (32 top-level members plus nested
models), asking of each: who writes it, who reads it, and whether another
field already says the same thing. Rule: a record states what cannot be
re-derived from the record itself; anything that is a function of other
members becomes a property, anything nothing writes or reads goes.

### S.1 Removed (pure functions of other members)

| member | why |
|---|---|
| `assurance` | exactly `(signature present, nonce present)`; now a `@property` of the same name, so readers and the SQL mirror column are unchanged |
| `freshness` | `post-hoc` iff the bundle has a nonce; section G's `pre-registered` will also be derivable (a measurement with an input). Property |
| `signature.present` | `signature` is now optional like `nonce`: absent when the package is unsigned |
| `signature.signer_fp` | always the envelope's `committer_fp` |
| `nonce.bytes` | `len(b64decode(b64))` |
| `verdict.components_failed` | `len(failing)` |
| `verdict.components_sha256` | never read; `components_blob.blob_sha256` names the archived list |
| `blob.derived_from` | `shape == combined` on a measurement says it; the appraisal is the `judged_by/` row. Only tests read it |

### S.2 Removed (dead or stale)

| member | why |
|---|---|
| `state`, `challenge`, role `challenge`, `ChallengeInfo` | section G, unimplemented; G adds them back in whatever shape it needs (no back-compat during design, P.9.8). With them goes the "challenged measurement takes one input" rule: `inputs` is appraisal-only |
| `verdict.interpreter.tool` | its identity reference (`tooling`, B.8) was retired by O; `interpreter` is now the bare kind literal |
| `tooling` | gone from the model since O; removed from `ledger_records.md` |

### S.3 Kept as decided earlier

`rawev_count`, `nonce.asp`, `signature.asp` (L.5); `exception_reason`
(write-only, but the only trace that the assurance policy was bypassed);
`pybb_version`; `error` (first listed for removal as unwritten — wrongly: the
N.4 branch sets it by `model_copy` on the measurement a failed appraisal run
leaves behind, and only `extra="allow"` kept the test green while the member
was gone); `response_sha256` (the one hash two writers can agree on
without trusting the nonce); `InputRef.binding_hash` (record-level
cross-check, L.1); `shape` (one bit beyond `role`: the `combined` layout).

### S.4 Open (design questions, not taken here)

1. The three pins `term_sha256`/`session_sha256`/`manifest_sha256` equal
   `claim.files[claim:term|session|manifest].blob.blob_sha256` on every
   run bundle (same canonical bytes, written by the branch writer). Keep
   flat, derive from the claim, or group under one `pins` member.
2. `ContextClaim`'s six flat `stack_*`/`config_*` members could nest as
   `claim.json` does (`{stack: {bid, fingerprint, measured_at}, config: {…}}`).

### S.5 Code impact

`ledger.py` (models, validator, `describe_package`), `ledger_runs.py`
(`build_bundle_record`, `verdict_from`, `interpreter_used`), `ledger_immudb.py`
(`mirror_row` reads the properties; the `freshness` column is dropped),
`examples/appraise_from_ledger.py`, `ledger_records.md`, tests. `pybb2`
recreated.

## T. CVM self-certification: certified runs and the records they make redundant (design 2026-12-01)

**STATUS: implemented 2026-12-01; to be superseded by section U** (`ledger.py` v3 models, `ledger_runs.py`, `ledger_cert.py`,
`examples/ledger_cert.py`; `ledger_context.py` deleted; `pybb2` recreated; 94 unit tests and
the real-CVM integration suite pass). The
mechanism is the CVM's and is specified in the cvm repo,
`docs/self_certification_plan.md` (phases 1–3 landed on
`feature/sidecar-self-cert`). This section records only the ledger
consequences: which record members the CVM's own evidence makes redundant,
what replaces them, and how runs, appraisals and readers change.

### T.0 What the CVM now does

Six *side-car ASPs* (`cvm:hashfile`, `cvm:hashbytes`, `cvm:input`,
`cvm:self`, `cvm:version`, `cvm:stack`) are served inline by the CVM's
dispatcher before the manifest is consulted; their typing is built in and a
session may not retype them. Two request actions beside `RUN`, each a plain
`ProtocolRunRequest` with one string changed:

- `RUN_CERTIFIED` runs `lseq (bseq right_path BRANCH T) SIG`: the caller's
  term T untouched, receiving the request's evidence; the six-slot
  certification branch receiving none; one signature over both.
- `SELFCERT` runs the branch over a detailed stack measurement (one
  `cvm:hashfile` per manifest ASP, ascending id, then `--cvm_binary`) and
  executes nothing of the caller's; its term is only digested.

Both return a `CertifiedRunResponse`: `PAYLOAD` (the signed whole),
`CERT` and `PROTOCOL` (views cut inside the CVM with `et_size` and
`peel_n_rawev`). A plain `RUN` is unchanged. The branch, outermost first:

```
CERT RawEv = [ stack, in:term, in:session, in:manifest, self, version ]
```

`stack` is sha256 over the sha256 of each manifest ASP binary, ascending id,
paths resolved as the dispatcher resolves them; `in:*` are sha256 of the
CVM's canonical printing of what it parsed; `self` is the running
executable; `version` the release string. All base64, all judged by
`goldenbytes_appr`, none computed by pybb. Measured cost (bpar protocol,
median of five): `RUN` 14 ms; `RUN_CERTIFIED` 34 ms with a 4-ASP manifest,
188 ms with all 49 asp-libs binaries (40 MB); +4 KB of response.

### T.1 The rule

Section S's rule, applied to section P: a record states what cannot be
re-derived from the archived package. Every member pybb wrote to
approximate one of the six `CERT` facts goes.

### T.2 Record changes (schema v3)

| member | fate |
|---|---|
| `term_sha256`, `session_sha256`, `manifest_sha256` | **removed**: pybb's canonical pins were its own witness (Q.1); the `in:term`, `in:session`, `in:manifest` slots are the link |
| `claim: ContextClaim` | **removed** with the model: `stack_bid`/`config_bid` are found by slot equality (T.7), the fingerprints are slots, `measured_at` is the cert bundle's transaction, `fresh`/`policy` have no object once `cvm:stack` is measured in every certified run, `files` becomes `request` |
| `stack: StackInfo` | **removed** with the model: `fingerprint` is the `stack` slot, `executables` the count of `cvm:hashfile` events in the type, `plc` is in the type, `invocation` has no successor (`cvm:self` identifies the binary; the ASP directory is what `stack` measured) |
| `config: ConfigInfo` | **removed** with the model: `fingerprint`/`settings` are slots, `files` becomes `request`, `constructors` becomes `constructor` |
| roles `stack`, `config` | **merged** into one role **`cert`**: a `SELFCERT` bundle, carrying stack detail and the three input digests at once |
| `constructor` | **added** on `cert` bundles: which of the six session variants (M) the digested request was; empty for a stack-only certification |
| `request: RequestFiles` | **added** on every bundle pybb writes: `term`, `session`, `manifest` as content-addressed `json` blobs, the bytes exactly as sent to the CVM (`json.dumps`, not `canonical_json`: the CVM's JSON decoder is sensitive to key order inside constructor objects — found 2026-12-01 when a re-sorted term failed with "Wrong number of arguments"). What `cvm:input` digested, so anyone reproduces the digests by `SELFCERT` over them (`ledger_cert.reproduce_cert`, `ledger_cert.py reproduce`) and can re-run the protocol. Evidence is not archived twice: an appraisal's input package is named by `inputs` |
| `blob` | unchanged in shape; its bytes are `PAYLOAD`. `CERT` and `PROTOCOL` are re-cut from it (`describe_package`) and never stored |
| `golden_provenance.source` | literal `claim` becomes **`cert`**, `ref` a `bundle/<cert bid>` |
| `blessing/<cert bid>` | reduced to `cert_bid`, `note`: `targets`, `goldens`, `fingerprint` were slot copies |
| everything else | unchanged: envelope, `role`, `protocol_id`, `blob`, `rawev_count`, `rawev_sha256`, `response_sha256`, `nonce`, `signature`, `exception_reason`, `error`, `shape`, `inputs`, `verdict`, `golden_provenance`, `provision`; `judged_by`, `mirror`, `restore` |

Derived, not stored (beside `assurance` and `freshness`): **`certified`**
(the package has the branch under its signature), and the six `CERT`
values, read off the archived package. The SQL mirror gains `certified`,
`stack_fp` and `cvm_version` columns computed the same way. The bundle
record goes from 32 top-level members to about 21.

### T.3 Runs

Every run pybb makes (`measurement_request`, `appraisal_request`,
`combined_request`, provisioning) goes out under the configured action
(T.5); the term pybb builds is unchanged except that the claim branch and
its five files, the fixed-point generation (`branch_term`,
`prepare_run`, `build_claim`, `_cvm_config_dump`) and `stack_files` are
deleted. `request` blobs are archived for every run, certified or not.

**Live appraisal** takes the measurement's `PAYLOAD` as initial evidence.
`APPR` therefore judges the measurement's six branch events beside its
measurements. The expectation for the stack trio (`stack`, `self`,
`version`) is a `SELFCERT` that **predates the run**: the writer's blessing
for this protocol, else the writer's earlier cert bundle for it, else — when
neither exists — the CVM certifies itself immediately before the
measurement run (`ensure_stack_reference`). The input trio comes from the
cert bundle registering this request (written after the run if new, T.6).
So "this run used the stack an earlier SELFCERT described" is a CVM verdict
on the ledger, and a package's own values are never its expectation: a
stored package with no earlier SELFCERT by its writer fails closed
(`--against` names a reference explicitly). An appraisal run certified
itself carries its own branch, judged in turn by a later B.6 audit. In the
`combined` shape the live `APPR` judges `M` only; the stack judgment of a
combined run is the later audit's.

**Registration covers every certified run** (T.6 as implemented): the
measurement, the live appraisal, later appraisals and audits each register
their own request's configuration when its six slots are new, so a later
audit of any certified package finds the cert bundle that registered it.
Provisioning runs stay plain `RUN` (decision 8).

### T.4 What `measure stack` / `measure config` become

One command, `certify`: a `SELFCERT` request over a protocol's
(constructor's) term, session and manifest, written as `bundle/<bid>` with
role `cert`, `protocol_id`, `constructor`, and `request`. The same package
describes the stack (per-ASP digests, `stack`, `self`, `version`) and the
configuration (`in:*`), so the stack/config distinction is a reading.
`ledger_context.py measure stack|config` and the context cache, run
directories and `claim.json` go. `bless` stays, operating on cert bundles.

### T.5 Certification policy

`LedgerConfig.certify`, replacing `context.refresh`:

- `always` (default): every run is `RUN_CERTIFIED`; every bundle carries
  its own proof; readers never fall back to ordering.
- `episode`: the first run of each episode is certified, the rest plain;
  plain runs are tied to the certified one by writer and order only.
- `manual`: only runs the blackboard measurement (`"certify": true`) or
  the command line request.
- `interval:<seconds>`: certify when the writer's last certified run is
  older.

The policy adds nothing to the record: `certified` is read off the package.
Uncertified runs still archive `request`, so they can be reproduced and
digested later.

### T.6 When cert bundles are written

On change, not on schedule: after a certified run, pybb looks for a `cert`
bundle by this writer whose six slots equal the run's; if none, it issues
`SELFCERT` with the run's request so the detail exists exactly when a
fingerprint is new. `certify` on demand remains for operators, as does
`bless`.

### T.7 Readers

- `verify_cert(ledger, bundle)`: for a certified bundle, the cert bundles
  by the same writer whose `stack`/`self`/`version` equal the run's
  (stack in force) and whose `in:*` equal the run's (configuration in
  force), each with its blessing status; six equalities, no ordering. For
  an uncertified bundle: `certified: false` and the O.7 derivation (latest
  cert bundle by writer at a lower transaction), labelled *inferred*.
  `verify_claim` and `derive_context` are deleted.
- `describe_package` cuts `CERT`/`PROTOCOL` from the archived `PAYLOAD`
  by the branch's `cvm:` ids and `et_size`; `hash_branch`,
  `appraisal_branch`, `lift_measurement` read the `PROTOCOL` view instead
  of stepping over a `claim:` prefix.
- `appraise_from_ledger.py` prints the six values and the matching cert
  bundle beside every bundle; `ledger_context.py show` becomes
  `ledger_cert.py show`.

### T.7a The stack is the manifest's, so a blessing is per protocol

`cvm:stack` digests the ASPs the MANIFEST names, and pybb's ledger manifest
is the protocol's ASPs plus the ledger ASPs: three Rocq protocols gave three
stack digests (11, 9 and 12 binaries). `self` and `version` are
installation-wide; `stack` is per protocol. So the blessing a run is judged
against is the writer's latest blessing *of a cert bundle filed under the
run's protocol* (`latest_blessing(ledger, writer, protocol_id)`), and
`certify --all --bless` blesses one cert bundle per protocol. A stack digest
compares across writers only for the same manifest. (An installation-wide
stack would need pybb to send a manifest naming every binary in `asp_bin`,
which decision T.10.9 rejected: the manifest is the AM's declared
capability.)

### T.7b The verifier's procedure (settled 2026-12-01)

A relying party that did not write the ledger checks a run in four steps,
three of them CVM runs on its own installation; everything else pybb can
print (`show`, `verify_cert`) is a report for a human, not a step:

1. **Fetch.** Verified read of the record; the package by stated location;
   refuse bytes that do not hash to `blob_sha256`. An integrity gate, not a
   judgment.
2. **Reproduce** (`ledger_cert.py reproduce <bid>`). The verifier's own CVM
   runs `SELFCERT` over the archived request blobs (term, session, manifest
   as sent). Equal `in:*` digests: the same request was parsed. Equal
   `stack`/`self`/`version`: the verifier runs the same installation; a
   difference is a finding, not a failure.
3. **Appraise** (`appraise_from_ledger.py <bid>`). The verifier's own CVM
   judges the signed package: `sig_appr` and `nonce_appr`, the protocol's
   companions against the provisioned goldens, and `goldenbytes_appr` over
   the six slots against the writer's earlier SELFCERT (stack trio, blessed
   preferred) and the registering cert bundle (input trio). The verdict
   lands on the ledger with its `golden_provenance`.
4. **Audit** (`ledger_cert.py audit <cert bid>`), when the per-binary detail
   should be judged: the referenced cert bundle against the blessing.

Run 2026-12-01 against `pybb2` for the newest verification measurement: all
four passed (24-slot package; 12 binaries; six digests reproduced exactly by
a second CVM over the archived request). The walk also found that the CVM's
JSON decoder is key-order sensitive, which fixed how request blobs are
archived (T.2). Only step 1 hashes anything outside the CVM. The appraiser
needs a CVM of the matching release, the appraisal duals the session names
(asp-libs), and the ledger — not the measured targets, not the writer's
installation; step 2 tells it whether it has the latter.

### T.8 Against Q

Closes Q.1 rows 1–3 and Q.2 cases 2–3: enumeration, paths and the request
handoff are the CVM's. Leaves: shared libraries an ASP loads are unmeasured
(libSystem, OpenSSL for `sig`); `in:session` and `in:term` carry absolute
paths, so configuration digests stay per installation while `stack` and
`self` compare across installations; Q.3 item 5 (a verified layout reader)
is now small, since the CVM already cuts the views. Section G untouched.

### T.9 Code impact and order of work

1. `ledger.py`: v3 models (`RequestFiles`, role `cert`, `constructor`;
   remove `ContextClaim`, `StackInfo`, `ConfigInfo`, the three pins);
   validator; `describe_package` with the views; `certified` property.
2. `ledger_runs.py`: actions per policy; `request` archiving; readers on
   `PROTOCOL`; live appraisal over `PAYLOAD` with cert goldens; delete the
   branch machinery.
3. `ledger_context.py` → `ledger_cert.py`: `certify`, `verify_cert`,
   `bless`, the on-change trigger; delete the rest.
4. `ledger_immudb.py`: columns. `examples/`: `appraise_from_ledger.py`,
   `ledger_cert.py`. `ledger_records.md` rewritten. Tests. `pybb2`
   recreated (P.9.8).
5. cvm-mcp: a Self-certify action and the catalog (separate, later).

### T.10 Decisions

1. *2026-12-01:* every run certified by default (`always`); policy may
   relax it; certification is a reading of the package, never a stored
   flag.
2. *2026-12-01:* live appraisals take `PAYLOAD`, so the CVM judges a
   measurement's branch against the blessed cert bundle.
3. *2026-12-01:* `stack` and `config` roles merge into `cert`; blessing
   keeps only `cert_bid` and `note`.
4. *2026-12-01:* `request` blobs (term, session, manifest) on every bundle
   replace the claim files and config files; the archived evidence is
   `PAYLOAD`, views are never stored.
5. *2026-12-01:* `shape` kept for now (one bit beyond `role`); revisit once
   `PROTOCOL` has carried the layout for a while.
6. *2026-12-01:* no back-compat (P.9.8): `pybb2` recreated; schema tag
   `pybb-ledger/v3`.
7. *2026-12-01:* blessings are per protocol (T.7a), because `stack` is the
   manifest's ASPs.
8. *2026-12-01:* provisioning runs are not certified: the provisioning
   bundle file is `[payload, context]` read by `extract_golden_slice`, and
   the golden baseline is the operator's act, not a run to link to a stack.
   Revisit if provisioning bundles are ever audited against a stack.
9. *2026-12-01:* `stack` measures the manifest's declared ASPs (as the CVM
   defines it); pybb does not widen the manifest to the whole ASP directory.
10. *2026-12-01:* the SELFCERT a run's stack is judged against must be
    recorded before the run (blessing preferred); pybb certifies first when
    none exists, and never uses a package's own values as its expectation.
    The verifier's procedure is: fetch (hash gate), `reproduce` (own CVM),
    `appraise` (own CVM, goldens from the earlier SELFCERT and the
    registration), optionally `audit` the referenced cert bundle.

## U. Provenance replaces self-certification: `prov t` and the `prov:*` events (design 2026-12-09)

**STATUS: approved 2026-12-09 (decisions U.6 taken as proposed; implementation under way).** The mechanism is the CVM's, specified in
`cvm/docs/prov_design.md` and landed on copland-spec `feature/prov`, cvm
`feature/copland-provenance`, manifest-tools `feature/prov`, rust-am-lib
`feature/prov` and cvm-mcp `feature/prov` (2026-12-09). The side-car ASPs,
`SELFCERT` and `RUN_CERTIFIED` of section T exist only on the cvm branch
`feature/sidecar-self-cert` and are not carried forward. This section records
what the ledger does with the new mechanism and what of T it retires.

### U.0 What the CVM now does

One term constructor, `prov t`. The CVM elaborates it at intake into the six
executor measurements followed by `t` with every dispatched ASP `a` replaced
by `(meas a) < a`: a right-path split whose left branch holds the digest of
the binary the dispatcher is about to run and whose right branch is `a`
over the evidence as before. No new request action, no new response shape:
a `RUN` whose term contains `prov` returns a plain `ProtocolRunResponse`.
Four reserved ids, served by the dispatcher before the manifest is
consulted and typed by a built-in fragment a session may repeat verbatim
but not retype:

```
prov:self                    sha256 of the running CVM executable
prov:version                 the release string, base64
prov:input {input: manifest|session|term|evidence}
                             sha256 of the CVM's canonical printing of the input as parsed
prov:asp   {asp: <id>}       sha256 of the binary resolved for <id>, taken right before its exec
```

Measured by `test/prov_term.py` (37 checks) and cvm-mcp's
`testing/prov_sweep.py`: `prov (hashfile)` is eight slots; two occurrences
of an ASP are two pairs; `@q[prov t]` and `bpar` are measured by the CVM
that runs each part; `cvm --canonical` prints the four inputs whose sha256
are the four `prov:input` slots.

### U.1 What T leaves behind

| T | fate |
|---|---|
| `SELFCERT`, `RUN_CERTIFIED`, `CertifiedRunResponse`, `CERT`/`PROTOCOL` views | **gone**: there is one action and one response; the provenance events sit inside the package at the positions the type gives them |
| `cvm:stack` (one digest over all manifest binaries) and the `SELFCERT` detail `file:<path>` | **replaced** by one `prov:asp` event per dispatched occurrence, named by ASP id; a changed binary fails at its own occurrence. Coverage changes from *the manifest's ASPs* to *the ASPs the term runs*, which is what the evidence depends on |
| `cvm:hashbytes` | **gone**; `hashevidence` (asp-libs) is the measured equivalent |
| `in:term`, `in:session`, `in:manifest` | **kept** as `prov:input`, plus **`evidence`**: the initial evidence as received, so an appraisal run's block binds the package it judged (prov design decision 4) |
| role `cert`, `certify`, `ensure_cert`, registration (T.6) | **gone**: the reference is an ordinary measurement bundle whose term carries `prov`, blessed by the operator (U.3) |
| `CertView`, `split_certified`, `_is_cert_type`, `cert_slot_name` | **replaced** by `ProvView`/`prov_values`: the `prov:*` events anywhere in a type, keyed `self`, `version`, `input:<which>`, `asp:<id>#<n>` (n-th occurrence) |
| `LedgerConfig.certify` policy | **renamed** `prov`, same values (`always`, `episode`, `manual`, `interval:<s>`): whether a run's term is wrapped |
| `request: RequestFiles` (`json.dumps` bytes) | **kept, changed**: the four canonical blobs exactly as `cvm --canonical` prints them (the decoder is order-insensitive since copland-spec PR #4), named by the digest the same command prints beside each, so `sha256(blob) == prov:input slot` (prov design §8a); pybb computes no hash |
| blessing per protocol (T.7a) | **kept**: a blessing names a measurement bundle of that protocol by this writer |

### U.2 Runs

- **Measurement**: `prov (M) -> !`, M the protocol's measurement term with
  its in-protocol nonce as today. Everything the block produced is under the
  signature; `sig`'s own binary is not measured (it runs outside the block)
  and is vouched for by the signature verifying under the registered key.
- **Appraisal** (live or later):
  `(hashevidence +<+> APPR) -> ((prov nonce) -> !)` over the measurement
  `PAYLOAD` as initial evidence: the block wraps the appraiser's nonce and
  sits *after* `APPR`, never beneath it. Beneath it (`prov (APPR)`) fails:
  `APPR` finds the run's own `prov:*` events under it and generates duals
  for them with no golden injected (checked against the CVM 2026-12-09). A
  `CPY` sibling is not an option either: the CVM's JSON decoder does not
  recognise it. The block's value is `self`, `version`, `asp:generate_nonce`
  and the four inputs, `input:evidence` being the digest of the package
  judged. `APPR` dispatches nothing and the duals it runs are not measured
  (prov design §6), so the appraisal's own binaries are vouched for by this
  block only through the executor slots. Verified on the real CVM: 27 slots
  `[sig, six stack slots (self, version, manifest, session, term, evidence),
  meas(nonce), nonce, hashevidence, APPR…]` (the stack is a branch beside
  the measured term since 2026-12-10; it was sequenced before it), and
  `cvm --canonical` over the appraisal request prints the digest the
  package's `input:evidence` slot holds.
- **Provisioning**: plain, as T.10.8.
- **Combined** (M.2): the block wraps the appraiser's nonce only, as in the
  appraisal; M cannot be wrapped, since the `APPR` beside it would judge
  the block live with no golden.

### U.3 Expectations

A package's own values are never its expectation (T.10.10 stands). For a
live appraisal of a measurement, and for a stored one:

- **stack** (`self`, `version`, every `asp:<id>`): from the writer's latest
  blessing of a `prov` measurement bundle *of this protocol*, else the
  writer's latest earlier `prov` measurement bundle of this protocol,
  recorded before the run. One
  value per ASP id serves every occurrence. When the writer has none, pybb
  runs the measurement once more first and records it, as
  `ensure_stack_reference` does today. An ASP the reference never ran
  (a changed term) gets `MISSING_GOLDEN_B64` and fails closed.
- **inputs** of a measurement (`manifest`, `session`, `term`, `evidence`):
  from the same reference bundle. They are constants of a protocol
  configuration, so a differing value is the finding "this run was
  configured differently", exactly what T's registration detected but
  without a second bundle.
- **inputs** of an appraisal package (judged later, by its audit): the
  digests the verifier's own CVM prints over the bundle's four archived
  request blobs (`cvm --canonical`, each canonical line followed by its
  base64 sha256, added 2026-12-09); `input:evidence` is thereby the digest
  of the package it judged. No earlier run received that package, so no
  reference holds these; pybb compares slot values and hashes nothing (Q.1
  stays at zero). Recorded as `GoldenProvenance(source="request")`.
- **archived request blobs** are the CVM's canonical lines themselves, so
  sha256(blob) is the slot value and a verifier's `--canonical` reprints
  them byte for byte.

`inject_prov_goldens(et, goldens)` puts `golden_b64` into each `prov:*`
event's args by key; `goldenbytes_appr` judges, as today.

### U.4 Readers and commands

- Added 2026-12-09, after review of the trust placed in golden injection:
  `goldens_check` — the goldens in a stored appraisal package (read off its
  `prov:*` events, which the `goldenbytes_appr` duals inherit) must equal the
  reference its `golden_provenance` names; `request` goldens are reproduced
  with `cvm --canonical` over the judged bundle's archived request. Reported
  by `verify_prov`, enforced by the audit of an appraisal bundle (fails,
  `error` on the record). Binding: `signed` when the appraisal run was
  wrapped (its `input:evidence` slot digests the evidence it received,
  goldens included), `ledger` under policy `manual` (package hash only).
  The structural fix — the reference package as a second evidence input,
  compared inside the CVM, so pybb only picks which reference — is deferred
  (cvm/docs/prov_design.md).

- `ProvView(bundle)`: the `prov:*` values of a package by key, from the
  archived `PAYLOAD` and its type; works on any package, measurement or
  appraisal.
- `verify_prov(ledger, bundle)`: the reference bundle the values are judged
  against (U.3) and, per key, equal or not; a mismatch names the ASP id and
  occurrence. Replaces `verify_cert`. For a bundle without `prov` in its
  term: `prov: false`, nothing inferred.
- `reproduce(bid)`: `cvm --canonical` over the four archived blobs must
  reprint them byte for byte, and their sha256 must equal the package's
  `input:*` slots. Equal `self`/`version`: the verifier runs the same
  release. Replaces `reproduce_cert`.
- `bless <bid>` unchanged in form, now over a measurement bundle; `certify`
  and `audit <cert bid>` go (the per-binary detail is in every measurement).
- `ledger_cert.py` → `ledger_prov.py` (`show`, `verify`, `reproduce`,
  `bless`); `appraise_from_ledger.py` prints the `ProvView` beside every
  bundle.
- Layout readers (`slot_layout`, `components_from_layout`, `hash_branch`,
  `lift_measurement`, `interpret_appraisal`) see the elaborated shape:
  each measured ASP is `split_evt (asp_evt prov:asp mt) (asp_evt a …)`.
  They fold a `(meas a) < a` split back to `a` when locating the protocol's
  components (prov design §8), and nothing else changes in them.

### U.5 Code impact (estimate: smaller than T, since the branch machinery goes)

1. `ledger.py`: schema `pybb-ledger/v4`; `PROV_*` constants from the spec
   (ids, keys, built-in fragment) replacing `SIDECAR_*`/`CERT_SLOTS`;
   `ProvView`, `prov_values`, `prov_slot_name`; delete `CertView`,
   `split_certified`, `_is_cert_type`, `_cert_values`, `protocol_view`,
   `cert_view_of_record`, role `cert`; `RequestFiles` gains `evidence`;
   `BlessingRecord.cert_bid` → `bundle_bid`; `certified` property →
   `prov` (the term contains `prov`).
2. `ledger_runs.py`: `measurement_term`/`appraisal_term`/`combined_term`
   wrap per policy; `request_files` from `cvm --canonical`; `_run` stays a
   `RUN`; delete `certified_payload`; readers fold pairs; `attest`/
   `measure`/`appraise_bundle` call `prov_goldens_for_run`/`_stored`.
3. `ledger_cert.py` → `ledger_prov.py`: `stack_reference`,
   `ensure_stack_reference`, `prov_goldens_for_run`, `prov_goldens_for_stored`,
   `inject_prov_goldens`, `bless`, `blessings`, `latest_blessing`,
   `verify_prov`, `reproduce`; delete `certify`, `ensure_cert`, `find_cert`,
   `cert_bundles`, `cert_reference`, `cert_session_protocol`.
4. `copland.py`: `Term_prov` model; `iter_aspc_bodies`, `inject_asp_args`,
   `normalize_term` recurse. `provision.py`: `_measurement_term` leaves
   `prov` (strips `APPR` beneath it).
5. `ledger_immudb.py`: `certified` → `prov`, `stack_fp` → dropped (no single
   digest), `cvm_version` kept. `examples/ledger_cert.py` →
   `examples/ledger_prov.py`. `ledger_records.md` rewritten for v4. Tests
   (`test_ledger_cert.py`, `cert_fakes.py`) rewritten around `ProvView`.
   `pybb2` recreated (P.9.8).
6. The CVM used by pybb becomes the opam-installed one from
   `feature/copland-provenance` (`~/.opam/5.2/bin/cvm`); cvm-mcp's
   `CVM_BINARY` likewise.

### U.6 Decisions (taken 2026-12-09; landed the same day)

1. Signature placement: `prov (M) -> !`, everything signed, the `sig`
   binary unmeasured and vouched for by the signature verifying.
2. The `evidence` input expectation for appraisal runs comes from
   `cvm --canonical`, which now prints each line's digest; pybb hashes
   nothing.
3. Reference selection: a blessing, else the writer's latest earlier
   `prov` bundle of the protocol; an ASP absent from the reference fails
   closed.
4. Readers fold `(meas a) < a` pairs rather than redefine component layout.
5. Schema v4, `pybb2` recreated, no back-compat, as every schema change so
   far.
6. Policy key renamed `certify` → `prov`; default `always`.
7. Appraisal runs carry the block beside `APPR`, `(prov !) < (APPR -> …)`
   (U.2).

## Order of work

1. A + `FileLedger` + unit tests (ledger shape settles independent of immudb).
2. C: `generate_nonce` / `nonce_appr` ASPs in asp-libs, then the spike.
3. B + D (nonce'd runs land in the ledger; backfill script).
4. `ImmudbLedger` + ops script + integration tests.
5. E (fetch + appraise + example + blackboard variant).
6. H (evidence repo, per-archive push, mirror, restore tooling + drill); bundle records.
7. F docs.
8. G (two-run pre-registration) — detailed plan in section G (2026-11-18), awaiting its decisions; separate change set.
9. K (unified bundle records, schema v2) — plan in section K, all decisions resolved 2026-11-19; precedes G, since G's challenge becomes a `challenge` bundle.
10. L (position-free records) — implemented 2026-11-20.
11. M (configurable bundle shapes: `split`, `combined`) — implemented 2026-11-20.
12. N (measure now, appraise later; `Measured`/`Appraised`) — implemented 2026-11-20.
13. O (stack and configuration evidence; operator-commanded; retires B.8's blessing) — implemented 2026-11-20; precedes G, whose remote attester needs its own stack lineage.
14. P (CVM-computed fingerprints, the measured claim branch, context claims and refresh policy) — implemented 2026-11-23 in three stages.
15. Q (trust gaps where pybb is still trusted) — analysis recorded 2026-11-24; mitigations unscheduled.
16. R (clients: pull, reproduce, appraise, push) — draft 2026-11-24, under iteration; depends on J for shared writes and on an asp-libs key-distribution spike.
17. S (bundle record field review: derived members become properties, dead ones go) — implemented 2026-11-30.
18. T (CVM self-certification: `RUN_CERTIFIED`/`SELFCERT`, `cert` bundles, schema v3; retires P's claim branch, pins, stack/config roles and the refresh policy; closes Q.1 rows 1–3 and Q.2 cases 2–3) — implemented 2026-12-01; the CVM side is phases 1–3 of cvm/docs/self_certification_plan.md.

## Decisions (all resolved 2026-11-17)

1. **Nonce handling** — *resolved*: in-protocol `generate_nonce` ASP,
   signed with the measurements, whole package committed to the ledger
   after the run (section B). Guarantee: binding, uniqueness, ordering;
   records labelled `freshness: post-hoc`. No environment, file, or
   in-run ledger access. Two-run pre-registration (challenge freshness,
   valid locally or remotely) is the follow-up in section G.
2. **Inline evidence or pointer-only** — *resolved*: pointer-only
   (section H). immudb has no size cap, only time-based truncation that
   drops payloads while keeping proofs, so inline would degrade to
   pointers anyway; records stay ~1–2 KB. Locators: local path, GitHub
   blob; `durable` once two resolve.
3. **Deployment** — *resolved*: local single-node immudb for dev/demo
   via Homebrew (`immudb` 1.11.x bottle ships `immudb`, `immuadmin`,
   `immuclient`; `brew services start immudb`; data under
   `$(brew --prefix)/var/immudb`), bound to localhost, default admin
   password changed, db `pybb` + non-admin user, optional server signing
   key, web console/metrics off. Integration tests start an **ephemeral**
   server per session (temp `--dir`, random port, `--web-server=false
   --metrics-server=false`) and never touch the demo ledger; the restore
   drill runs there too. A shared lab instance (TLS, one user per
   appraiser) is a `LedgerConfig` change when multi-host writers arrive
   with section G; immudb Vault (REST, vendor) is not pursued. Docker is
   not installed on the dev Mac and is not required.
4. **Record payload format** — *resolved*: plain pybb JSON, schema in
   section I; no in-toto Statement for now. Fields are chosen so a
   derived Statement (subjects = blob and target digests) can be added
   later as a pure envelope without touching the stored records.
5. **GitHub home for evidence** — *resolved*: a separate private repo
   (working name `ku-sldg/pybb-evidence`), content-addressed, which also
   mirrors the ledger records, states, and hot-backup segments
   (section H). Private because bundles contain raw model bytes.
