# `wire` slice — cold pre-rc1 review of SealLink `v1.0.0-draft.20` (`e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

The 8 PoCs and their shared helper `wirelib.py` are in this directory (`python3 -B poc_*.py [--repo PATH]`, offline and read-only). Everything below was re-run by the reviewer; `git status` showed no tracked file changed.

## 1. Verdict

**1 BLOCKER, 1 HIGH, 5 MEDIUM, 1 LOW.**

The owner's explicit question holds:
- A maximal schema-valid 32-of-32 BIP-340 signature set fits `seallink-end/1`, `-log-revocation/1` and `-log-reinstatement/1`: 13,118–13,200 B against the 16,384 B cap, about 3.2 KB to spare.
- Prose, registry and reference all apply the cap to the same canonical bytes.
- The ward 8 × 32-of-32 envelope fits: 75,589 B for `assent/1` and 83,155 B for `termination/1`, against 131,072 B.

What does not hold is `seallink-log-fraud/1` (WIRE-01):
- SPEC-05 says fraud proofs support a predecessor chain of up to 64 hops.
- Under the 262,144 B cap, 64 hops fit only if the log's signing policy has about 7 signers or fewer. At 32-of-32, which draft.20 explicitly sized these log roles for, only 18 hops fit.
- A log can hand over at any sequence number, so a dishonest operator can cheaply push its log deeper than a cold verifier can be proven fraud against.
- Every fix changes a wire cap, a schema bound or the proof format, so it has to land before the freeze.

The HIGH (WIRE-02): the canonical NDJSON rows for the two direct wire suites are hard-coded in `speclint.py`, in places against the vectors, so a Go or Rust runner written from `RUNNERS.md` cannot reproduce the rc1 digest.

## 2. Findings

| ID | Sev | Title | Key citations | PoC |
|---|---|---|---|---|
| WIRE-01 | **BLOCKER** | The 262,144 B `log-fraud/1` cap cannot carry the `predecessor_chain <= 64` the spec says it supports (18 hops at 32-of-32) | `SPEC-05:205,185,162,198`; `object-types.json:429,410`; `log.schema.json:455-458,495-498,577` | `poc_logfraud_predecessor_chain_cap.py` |
| WIRE-02 | HIGH | Direct-suite NDJSON rows are fixed by `speclint.py` literals that `RUNNERS.md` does not state and the vectors contradict | `RUNNERS.md:218-243,274,290`; `constraints-and-schemas.json:3,1892`; `speclint.py:1405,1205,1199,1192,782` | `poc_ndjson_direct_suites_contract.py` |
| WIRE-03 | MEDIUM | The first-refusal order is a MUST, but no vector pins 8 of the 10 adjacent step pairs from Step 7b to Step 10 | `CONFORMANCE.md:40`; `SPEC-01:196,212-251` | `poc_first_refusal_order_unpinned.py` |
| WIRE-04 | MEDIUM | Step 2c numeric tokens `.e5 +e5 +-1 -.e1 ..5 1..2`: prose gives `WIRE_NUMBER`, reference gives `WIRE_JSON`, no vector | `SPEC-01:202`; `seallink_ref.py:439-530` | `poc_numeric_token_partition.py` |
| WIRE-05 | MEDIUM | Step 6: a `payload` without `type` falls back to the root `type` (`WIRE_MEMBER`); prose mandates `WIRE_TYPE`; no vector | `SPEC-01:210`; `seallink_verifier.py:1983` | `poc_step6_payload_type_fallback.py` |
| WIRE-06 | MEDIUM | The 4 MiB Tier-2 ceiling is dead in the reference: pages over 1 MiB are refused `WIRE_SIZE`; no vector over 1 MiB | `SPEC-01:17,198,211`; `object-types.json:451`; `seallink_verifier.py:1973,2087` | `poc_tier2_4mib_ceiling_dead.py` |
| WIRE-07 | MEDIUM | `claim_obj` fix is incomplete: the only golden vector is not a `ClaimObject`; nothing uses the definition | `SPEC-01:148`; `common.schema.json:934`; `wire-jcs-and-hashes.json:915`; `speclint.py:844-851` | `poc_claim_obj_golden_not_claimobject.py` |
| WIRE-08 | LOW | `member-entry/1` maximum is 4,179 B against a 4,096 B cap; FIDO2 `session-open/1` with ≥25 signers exceeds 16 KB; the "~11.8 KB" figure is understated | `object-types.json:83-88,347`; `SPEC-03:92`; `SPEC-06:25`; `SPEC-01:122` | `poc_wire_limits.py` |

## 3. Details

### WIRE-01 (BLOCKER) — fraud proofs cannot carry the chain the spec promises

**What the spec says.**
- SPEC-05:205 says the fraud proof is "supporting `predecessor_chain <= 64` above `TrustedEpochAnchor`".
- Cold verifiers must authenticate each predecessor log "via cold `predecessor_chain` `maxItems: 64`" (`:185`, `:162`).
- Each chain item contains a full signed `LogCheckpoint` (`log.schema.json:455-458`, `:495-498`, `:577`).
- The cap is `262144` B (`object-types.json:429`).
- Draft.20 sized these log roles (notary, release, cred) for 32-of-32 policies (`object-types.json:410`, `SPEC-01:122`).
- A handover-terminal checkpoint is not tied to sequence 4096 (`SPEC-05:154,198`), so each extra hop costs the operator one transaction.

**PoC output.** The checkpoints are real, reference-signed and the smallest possible for each policy (network `main`, short issuer name, single-key owner). Each fraud proof is a Mode-4 object, validated against the closed schema and run through the reference wire pipeline.
```
   1-of-1  checkpoint   1669 B | 64-hop proof   117280 B (schema=ok, wire=OK) | max hops that fit 262144 B: 64
   7-of-7  checkpoint   3739 B | 64-hop proof   253900 B (schema=ok, wire=OK) | max hops that fit 262144 B: 64
   8-of-8  checkpoint   4084 B | 64-hop proof   276670 B (schema=ok, wire=WIRE_SIZE) | max hops that fit 262144 B: 60
  17-of-32 checkpoint   9201 B | 64-hop proof   614392 B (schema=ok, wire=WIRE_SIZE) | max hops that fit 262144 B: 26
  32-of-32 checkpoint  12366 B | 64-hop proof   823282 B (schema=ok, wire=WIRE_SIZE) | max hops that fit 262144 B: 18
32-of-32: 18 hops -> 249800 B wire=OK;  19 hops -> 262267 B wire=WIRE_SIZE
CONFIRMED: a schema-valid seallink-log-fraud/1 with the 64 predecessor hops SPEC-05 says it supports is 823282 B at 32-of-32 (> 262144 B cap) and is refused WIRE_SIZE; only 18 hops fit at 32-of-32, and 64 hops fit only for role policies of <= ~7 signers
```

**Worse at the schema maximum.** One hop can carry a 14.8 KB checkpoint plus optional catch-up proofs and a reorg checkpoint, about 38 KB in all. 64 such hops come to about 2.4 MB, more than the 1 MiB global pre-parse ceiling, so no cap ≤ 1 MiB can honour the bound as written.

**Same problem in `seallink-ticket/1`.** It is capped at 524,288 B and has three predecessor chains, each up to 64 hops. By arithmetic (not built), about 41 hops fit at 32-of-32.

**Impact.**
- For logs with large signer policies, revocation-omission or reversion fraud beyond about 18–26 hops cannot be proven to any verifier that lacks persisted terminal heads or a nearby `TrustedEpochAnchor`.
- The operator can create that depth cheaply.
- Raising the cap after the freeze splits old and new verifiers on `LOG_COMPROMISED`, which is a durable closure; changing `maxItems` changes the schema.

**Fix, before the freeze (pick one):**
- (a) Replace "≤ 64 hops" with a byte-budgeted bound, and forbid or rate-limit handovers before sequence 4096.
- (b) Carry a slimmed terminal checkpoint per hop, and size `log-fraud/1` and `ticket/1` for 64 × 16 KB, with an explicit exception to the 1 MiB pre-parse ceiling.
- (c) Add an incremental "handover proof" object that verifiers persist. In all cases, add a 32-of-32 boundary vector.

### WIRE-02 (HIGH) — NDJSON for the direct suites is not derivable from the contract

`RUNNERS.md` §7.1 (`:274`) says `refusal_code` is the "exact observed registered refusal code", and §7.2 (`:290`) says row ids are `<section>#<id>` over top-level sections. The reference emitter departs from both:

1. All 17 `negative_chainview_schema_fixtures` declare `expected_refusal: "WIRE_MEMBER"`; `speclint.py:1405` emits the literal `"CHAIN_UNHEALTHY"` with `ok=true`.
2. The `grant-terms-text-on-mechanical-mail` fixture expects `GRANT_TEXT_FORBIDDEN`, and §5.3 says it tests the SPEC-06 Step 11c check. `speclint` never runs that check and emits `PASS` with an empty code (`:1205`).
3. A false predicate-narrowing result gets a hard-coded `GRANT_CHILD_WIDER` (`:1199`); a false predicate-match result is emitted as `REFUSE` with an empty code (`:1192`).
4. Row ids are nested (`artifact_and_log_primitives.<sub>#…`), and `negative_signaturesets#…` is used although that key is not top-level (`:782`).
5. §5.1/§5.3 never describe four sections that emit rows: `claim_obj_golden`, `fido2_wire_checks`, `jcs_html_escaping_goldens`, `negative_chainview_schema_fixtures`.

A `speclint --vectors-only --emit-ndjson` run reproduces the published digest (2857 rows, `sha256=82ca338f…5c87`), and that digest contains these rows:
```
{"id":"negative_chainview_schema_fixtures#chainview-missing-txindex","ok":true,"refusal_code":"CHAIN_UNHEALTHY",...,"verdict":"REFUSE"}
{"id":"negative_semantic_fixtures#grant-terms-text-on-mechanical-mail","ok":true,"refusal_code":"",...,"verdict":"PASS"}
CONFIRMED: 5/5 checks show canonical NDJSON rows of the direct wire suites are fixed by tools/speclint.py literals that the vectors/RUNNERS.md contract does not state and partly contradicts
```
**Impact.** The rc1 Go+Rust gate compares this file byte for byte, so an implementation written from the documents fails it; correcting this after the freeze re-pins the conformance digest (BLOCKER-class if the digest is treated as frozen).

**Fix.** Make the vectors authoritative: emit the fixture's expected class, actually execute the Step 11c fixture, give the predicate rows a declared code, and document the id rule and the four missing sections. Then regenerate the digest once.

### WIRE-03 (MEDIUM) — first-refusal order is not pinned by vectors

**Method.** The PoC rebuilds the reference's `verify_wire_bytes` from its own check blocks, swaps one adjacent pair of steps at a time, then runs `speclint --vectors-only` over all 9 suites. The unmodified order passes with 0 errors, which confirms the harness is faithful.

**Result.**
- Two swaps are caught by vectors: Step 7 ↔ 7b (`d10-l1-wire-size-before-action-unsupported-refuse`) and Step 8 ↔ 9a (`d16-b02-rpid-bare-tld-refuse`).
- Eight swaps pass every published vector: 7b↔8, 9a↔9b.1, 9b.1↔9b.2, 9b.2↔9b.3, 9b.3↔9b.4 (`WIRE_KEY` vs `WIRE_SIGNATURE`), 9b.4↔9b.5, 9b.5↔9b.6 and 9b.6↔10 (logs in scratch `w2/mut/`).
- CONFORMANCE.md:40 makes this order a MUST.

PoC tail ("SURVIVES" next to `base` means the unmodified order passes all vectors):
```
  base       SURVIVES (no vector distinguishes the order)  [76s]   rc=0 errors=0
  9b3<->9b4  SURVIVES (no vector distinguishes the order)  [87s]   rc=0 errors=0
  7<->7b     KILLED (a vector pins this precedence)  [93s]   ERROR: ... 'd10-l1-wire-size-before-action-unsupported-refuse': expected ('REFUSE', 'WIRE_SIZE'), got ('REFUSE', 'ACTION_UNSUPPORTED')
CONFIRMED: base order passes all vectors and the adjacent-step swaps ['9b3<->9b4'] also pass every published vector, so the MUST first-refusal precedence between those steps is unpinned
```
`--pairs all` reproduces the full census in about 15 CPU-minutes. **Fix:** add one double-fault vector per adjacent pair.

### WIRE-04 (MEDIUM) — numeric-token partition still diverges

SPEC-01:202 treats any token with a leading `+`, a leading `.` or `-.`, or an extra dot as a malformed number (`WIRE_NUMBER`). The reference instead decides from where CPython's JSON parser reports the error (`seallink_ref.py:439-470`).
```
.e5 +e5 +-1 -.e1 ..5 1..2 : prose WIRE_NUMBER, reference WIRE_JSON, none pinned
CONFIRMED: tokens ['.e5', '+e5', '+-1', '-.e1', '..5', '1..2'] satisfy the Step 2c 'leading +/./-. or extra-dot' clauses ... but the reference returns WIRE_JSON, and no vector pins them
```
Vectors pin only `1.5 1. .5 -.5 +1 1e 01 -1` and two oversized integers. **Fix:** give the token grammar as a regex and add these six tokens plus `+.5` and `1e5.5` as vectors.

### WIRE-05 (MEDIUM) — typeless `payload` in Step 6

```
payload without type, root type registered   prose=WIRE_TYPE  reference=WIRE_MEMBER
payload without type, root type = card       prose=WIRE_TYPE  reference=WIRE_MEMBER
vectors with this shape: 0
CONFIRMED: reference Step 6 falls back to root `type` and refuses WIRE_MEMBER where SPEC-01 §7 Step 6 mandates WIRE_TYPE
```
The same fallback also selects the line-feed allowlist in Step 4d. **Fix:** remove the fallback and add one vector.

### WIRE-06 (MEDIUM) — 4 MiB Tier-2 ceiling never applies

`verify_wire_bytes` defaults to a 1 MiB ceiling (`:1973`), and no caller passes an override (0 occurrences, including the Tier-2 path at `:2087`).
```
~0.9 MB page:   900803 B schema=ok verify_wire_bytes=OK         verify_tier2_name_history_page=REFUSE/CHAIN_MISMATCH
~1.5 MB page:  1500803 B schema=ok verify_wire_bytes=WIRE_SIZE  verify_tier2_name_history_page=REFUSE/WIRE_SIZE
CONFIRMED: a schema-valid 1500803 B tier2 page (<= 4194304 B registry cap and SL-WIRE-001 4 MiB tier2 ceiling) is refused WIRE_SIZE by the reference
```
The largest vector page is 10.8 KB, so the 1–4 MiB range (including the bridging pages `PROFILE-artifact-v1:59` relies on) is untested. **Fix:** apply the 4 MiB ceiling when the caller expects this type, and add an over-1 MiB vector.

### WIRE-07 (MEDIUM) — `claim_obj` (draft.19 M-10) is only partly fixed

- SPEC-01:148 and `common.schema.json:934` define `ClaimObject` as `{"key","value"}`.
- No schema references it, and the reference code never mentions `claim_obj`.
- The only vector, `claim_obj_golden`, is `{"age_over_18":true,"country":"NL","tier":2}`; the `ClaimObject` schema refuses that shape, and the vector pins only a plain SHA-256 id, not the salted commitment.
```
golden claim_obj vs $defs/ClaimObject: WIRE_MEMBER;  schemas that $ref ClaimObject: [];  reference uses: 0
CONFIRMED: the only claim_obj golden vector is not a ClaimObject ... the draft.19 M-10 fix is incomplete and the vector contradicts SPEC-01 §5
```
`Credential.claim_commitments` also has no key-pattern constraint, so it can hold keys that no valid `ClaimObject` could open. **Fix:** replace the golden with a `{key,value}` object plus salt and commitment, and add the key pattern.

### WIRE-08 (LOW) — caps vs schema maxima

- **`member-entry/1`:** with every SPEC-03:92 maximum it is 4,179 B (4,119 B on `main`), over the 4,096 B cap. With a single-key seal it is 3,198 B, so the owner can work around it.
- **FIDO2 `session-open/1`:** a group recipient may have up to 32 FIDO2 keys (SPEC-06:25), but 25-of-25 is 16,556 B or more, over the 16 KB cap, even with the reference's minimal assertion; the 32-of-32 promise only covers BIP-340.
- **"~11.8 KB" figure:** the signature set alone is 8,932 B and the worst-case object is 13.2 KB; 11.8 KB is only the typical vector size.

## 4. Verified clean

- **D20-DEC-9 (owner's request)**, `poc_wire_limits.py`: built with a 64-character network, 255-character name, 15-key owner multisig, 32-key role policy and maximal integers.
  - Sizes: `end` 13,118 B, `log-revocation` 13,197 B, `log-reinstatement` 13,200 B; schema-valid and wire OK.
  - The cap is applied in Step 7 to the canonical bytes already confirmed in Step 5; the reference checks `len(raw)` against the registry; the schema has no competing limit.
  - Three ADMIT vectors cover it (`d20-dec9-32of32-16kb-*`).
- **Other 32-of-32 types:**
  - `guardian/1` is 16,099 B with the SPEC-04 policy shapes; the margin is only 285 B, and the 16,840 B maximum needs shapes SPEC-04 forbids.
  - `capacity/1` is 15,312 B, `log-checkpoint/1` 14,761 B, and `guardian-roster/1` 24,754 B against 32 KB.
- **Ward 8×32:** the figures in §1; each approval costs 9,259 B, and all signatures are real.
- **Registry:** every signed type has `max_bytes >= 16384`, and all 39 types have at least one schema-valid vector instance.
- **Hashes, recomputed without the reference** (`hashlib` plus an independent JCS): `object_id`, signing digest and `content_addr` of `envelope_2of3_subset_ab` match, and `clause_commit` equals `b030a8a8…d368` as in SPEC-01:147.
- **Baseline:** `speclint --require-jsonschema --vectors-only` passes with 0 errors (90/90 refusal codes, 2857 rows).
- **Hex `maxLength` (item B3):** `rec_b_raw_hex` and `cp_next_raw_hex` allow 64 KiB, at least twice the record caps; the FIDO2 hex fields fit one entry (6.4 KB) inside 16 KB. No off-by-factor-2 errors in this slice.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| M-3 (8 KB caps) | FIXED | Registry 16,384 (`:209,407,418`), prose `SPEC-01:122,211`, 3 ADMIT vectors, 13.2 KB maximum fits; no over-cap negative vector |
| M-6 (step 2/6 refusal codes) | PARTIALLY FIXED | Step 2c defined; `+.5` and `1e5.5` now agree but are still unpinned; WIRE-04 and WIRE-05 remain |
| M-7 (HTML-escaping serializer) | FIXED | `jcs_html_escaping_goldens` pins `& < > " \`, U+2028/9 and non-ASCII; the section is not listed in RUNNERS §5.1 |
| M-8 (FIDO2 CBOR / I-JSON) | FIXED per the seed's own re-run | 20 `fido2_wire_checks` vectors added; each rule not re-derived |
| M-9 (Ed25519 small-order R) | FIXED | SPEC-01:63; vectors `ed25519-small-order-R-identity` and `-R-order8`, plus a mixed-order R reject |
| M-10 (`claim_obj`) | PARTIALLY FIXED | WIRE-07 |
| M-11 (FIDO2 rp_id code) | FIXED | SPEC-01:74 and RUNNERS:123 now say `AUTH_CHALLENGE_INVALID` |
| L-7 (RUNNERS drift) | STILL OPEN, new instances | Four sections missing from RUNNERS §5 (WIRE-02 item 5) |
| M-16 (seed PoC crashed: renamed case) | FIXED (check ported) | 0 of 1,991 security cases have a chain violating `ChainViewSnapshot`; the runner contract references it 47 times; the opreturn precedence is stated in the schema |
| M-15 (seed PoC crashed: assertion) | NOT RE-VERIFIED | The case now carries an explicit `journal`, so sub-item (a) changed; sub-items (b)–(f) not ported |

## 6. Dropped hypotheses

- **32-of-32 doesn't fit end/revocation/reinstatement:** false, 3.2 KB of margin.
- **`guardian/1` or `guardian-roster/1` over cap:** false for lawful shapes.
- **Raw-hex fields off by a factor of 2:** false.
- **Tier-2 `tx_hex`/`coinbase_tx_hex` 800,000-hex (400 KB) limit below consensus:** not PoC'd in this slice. 400 KB is a standardness limit, not consensus, though the CHANGELOG calls it a "consensus cap"; a miner-built coinbase over 400 KB would make that block's name updates unprovable on Tier-2. Owned by the ledger/artifact slice (draft.19 H-3) — confirmed there as LEDGER-01.

## 7. Not covered

- Step 10 and guardian-roster refusal codes (the predecessor's disposer/challenger overlap note).
- FIDO2 `clientDataJSON` with integer-valued floats such as `1e300`.
- Schema validity of the sparse-set collision vectors.
- Independent re-derivation of `crypto-algorithms` and `key-roles` parity beyond `speclint`.
- Locator URI / SSRF table semantics.
- A full port of the M-15 seed.
- An actual `ticket/1` build for WIRE-01.
