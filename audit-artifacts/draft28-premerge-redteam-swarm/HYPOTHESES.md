# draft.28 Pre-Merge Red-Team Swarm — Round 1 Hypotheses (blind rulebook reading)

- **Target:** `origin/draft28/unit1-architectural-closure` @ `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (tree `2366c0bf68ed587b0c711a8f2399659be95eb848`, PR #14). `git rev-parse HEAD` verified before reading.
- **Round:** 1 of 2 (blind). This file is Commit #1 and is committed **before** `tools/`, `vectors/*.json` and `.github/workflows/` are unlocked.
- **Method:** six parallel blind readers, one per sector S1–S6, plus the coordinator (SPEC-00 only). Each reader was confined to the Round-1 OPEN set: `spec/SPEC-00..07`, `profiles/PROFILE-{mail,agent,artifact}-v1.md`, `schemas/*.schema.json`, `conformance/schemas/*.schema.json`, `registry/*.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`.
- **Lock compliance:** no reader opened `tools/`, `vectors/*.json`, `CHANGELOG.md`, `decisions/`, `archive/`, `guides/`, `.externalReports/`, `main`, any `audit/*` branch, or `git log`/`git diff`.
  - Disclosed deviations from the stricter "no Python" reader brief: S1 ran four `python3 -I` read-only JSON dumps of allowed registry/schema files, and S3/S5 each ran a no-op `python3 -c "print()"`.
  - S6 recomputed the §4.1 golden digests with `sha256sum` and verified the §4.1 OpenSSH golden with `ssh-keygen -Y verify`, both on text quoted inside `CONFORMANCE.md`.
  - No locked path was touched.
  - The coordinator installed the hash-pinned `tools/requirements-ci.txt` into a scratch venv via `pip` without reading the file.
- **Confidence scale:** `high` / `med` / `low`. **Kind:** `R` = rulebook-internal (prose vs prose / schema / registry); `I` = needs the reference implementation to judge which reading is live.
- **Line numbers** refer to files at the target commit.

The Round-2 plan is at the end: every hypothesis is tested, the mechanically checkable `R` items first, and each is scored Badge I / II / III.

---

## S1 — Wire, Crypto, Typed Constraint Algebra, `statement-head`, SSRF/FIDO2

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S1-01 | `https://localhost` FIDO2 origin allowed by three rules, forbidden by one | SPEC-01:93, RUNNERS:85, SPEC-03:193 (flag gates only `http://localhost`) vs SPEC-01:203 ("require the explicit development flag **even over HTTPS**") | `rp_id="localhost"`, `origin="https://localhost:8443"`, flag false → accept vs `WIRE_SIGNATURE` | high / R |
| H-S1-02 | Invalid configured FIDO2 origin list: init failure vs per-call `WIRE_SIGNATURE` vs `ORIGIN_UNVERIFIED` | SPEC-01:92, SPEC-01:203, RUNNERS:218, RUNNERS:227/233/235/276 | `owner_command` with BIP-340 device key + bad `allowed_fido2_origins` → `ORIGIN_UNVERIFIED` / `WIRE_SIGNATURE` / admit | med-high / R |
| H-S1-03 | `allow_untyped` on a typed object: typed validation kept (SPEC-01) vs Steps 6–7 bypassed (RUNNERS/SPEC-05) | SPEC-01:201 vs RUNNERS:210, SPEC-05:30 | `raw_wire{allow_untyped:true}` on valid `seallink-card/1` → pass vs `WIRE_MEMBER`; `{"type":"seallink-bogus/1","text":"x"}` → `WIRE_TYPE` vs `WIRE_MEMBER` | med-high / R+I |
| H-S1-04 | ClauseObject 65,536-byte cap: position (before Step 4d strings vs after Step 5) and measure (raw vs canonical) | SPEC-01:201 vs SPEC-05:30, RUNNERS:210; Step 9b.1 lacks the `MachineClauseTerms` window rule (SPEC-01:232-238) | 70 KB clause with TAB → `WIRE_SIZE` vs `WIRE_STRING`; 66 KB raw / 60 KB canonical → `WIRE_SIZE` vs `WIRE_NOT_CANONICAL` | med / R+I |
| H-S1-05 | Registry match rules coerce any JSON int; prose coerces only **schema-typed** uint53 | `registry/constraints.json:12,20,28,52` vs SPEC-01:177-182,185, RUNNERS:101 | Untyped arg `n`; `where {"n":{"eq":"5"}}`; invoke `{"n":5}` → prose `INVOKE_CONSTRAINT_FAILED` vs registry match | med-high / R |
| H-S1-06 | Local `ActionProfileOverride` of a registered action's `arg_types` / `allowed_where_predicates`: ignored vs replaces | SPEC-01:185 ("exclusively") vs RUNNERS:122; `runner-contract.schema.json:9333-9375` | Override `mail/list` `page` → `range` → `WIRE_CONSTRAINT` vs pass | med / R+I |
| H-S1-07 | Opaque-scheme "private host restrictions" have no host extraction; bracketed uncompressed IPv6 passes | SPEC-01:203 vs SPEC-01:241 form (4), :247; `common.schema.json:223-229` | `custom:127.0.0.1/admin`, `custom:localhost/admin`, `custom:[fe80:0:0:0:0:0:0:1]/x` accepted while `custom:[fe80::1]/x` refused | med / R+I |
| H-S1-08 | `%2f` / `%5c` / `%00` ban "for authority paths" absent from the registry SSOT; scope (query? transport? opaque?) undefined | SPEC-01:203 vs SPEC-01:240-241, `registry/locator-schemes.json` | `https://example.org/search?q=a%2Fb` → `WIRE_STRING` vs accept | med / R+I |
| H-S1-09 | Legacy `devices_set_head_seq` default 0 + missing `not_before` permanently blocks the device path; `not_before` rule scope unclear | SPEC-03:102; RUNNERS:101; `runner-contract.schema.json:8159-8209` | Seed `(set 1, seq 3, nb 100)` then `(set 2, seq 4, nb 100)` → `MANIFEST_ROLLBACK` vs accept | med / R+I |
| H-S1-10 | Transport-binding scope key hashes `endpoint`, which for `age` / `nostr` encodes the key, contradicting "NEVER hashing mutable `key_hex`" | SPEC-03:93 vs SPEC-03:95, SPEC-01:241(2b), :203 | Two `age` bindings encoding K1 / K2 at seq 1 / 2 → both remain valid (no supersession) | med / R |
| H-S1-11 | SL-IDEN-003 subset search sets omit disclosed BIP-340 auth/device keys that the single-key check includes | SPEC-03:43 | `link.grant = H(1-of-[a,o])` with `a` a disclosed auth key → pass vs `NAME_VALUE_INVALID` | med-low / R+I |
| H-S1-12 | Step 9b.4 embedded-container recursion: `MigrationExportBundle` untyped/unreachable; stage mode never verifies embedded signatures; ticket schema has no provisional-revocations field | SPEC-01:252; SPEC-07:36,39; PROFILE-artifact:33 | Stage migration with tampered `holder_assent` signature → admit vs `WIRE_SIGNATURE` | med / R+I |
| H-S1-13 | FIDO2 wire self-consistency vs domain-bound origin checks not partitioned | SPEC-01:91-93, :252 | `raw_wire` FIDO2 statement, `origin=https://evil.example`, `rp_id=example.com` → pass vs `WIRE_SIGNATURE` | med-low / I |
| H-S1-14 | Empty port `https://example.org:/` outside the ABNF but library-accepted; splits scope canonicalisation | SPEC-01:242; SPEC-03:95 | LocatorUri `https://example.org:/` → accept vs `WIRE_STRING` | low / I |

**Considered, appears consistent (S1):**
- Step 6 `expected_type` precedes Step 7 / 7b / 8 / 9a.
- Four `x-seallink-allow-lf` paths.
- `arg_types` agree with `args_schema` for all 7 registered actions.
- D27-FORK-2 `prefix` / `suffix` narrowing.
- `Uint64Str` range; 103-byte SSHSIG preimage; x25519 low-order set; 87 name-value aliases.
- `object-types.json` `max_bytes`; statement `oneOf` disjointness; opaque-map skip lists.
- SL-IDEN-003 cost bound.
- IPv6 trailing slash in bare / compressed forms (except H-S1-07).
- FIDO2 construct list equal to CONFORMANCE §1.1.

---

## S2 — Namecoin Ledger, `OP_RETURN` Merge, Custody, Cold Observer, Tier-2 SPV

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S2-01 | Malformed ChainView: prose codes (`CHAIN_CLOCK_ERROR` / `CHAIN_OBSERVATION_VOID`) vs RUNNERS schema-invalid → `CHAIN_UNHEALTHY`; `require_observation_bracket=false` vs schema-required bracket | SPEC-02:64,66,68; `chainview.schema.json:241-249,266-270`; RUNNERS:332 | Omit `now`; `confirmed_height`+`in_mempool:true`; bracket omitted with flag false → three different codes | high / R+I |
| H-S2-02 | `opreturn_hex` has no `vout` / `value_sat`, so it cannot join the exact `(vout, spk, value_sat)` dedup; "eligible legacy `opreturn_hex`" undefined | SPEC-02:68,274; RUNNERS:137; `chainview.schema.json:112,227` | `outputs{"1":{spk:F,value_sat:0}}` + `opreturn_hex:F` → 1 frame vs duplicate `CHAIN_FRAME_INVALID` | med / R+I |
| H-S2-03 | Witness Profile W name-prefix stripping: "ONLY for spent name inputs" (incl. explicit prevout spk) vs "only for a materialized parent with `version == 0x7100`" | SPEC-02:208 vs :217; `chainview.schema.json:220` | `0x13` input with unmaterialized parent + prefixed `prevout_script_pubkey_hex` → W pass vs `CHAIN_TX_CONSTRUCTION` | med-high / R+I |
| H-S2-04 | Tier-2 "immediate successor" rule vs mandatory per-page `trusted_checkpoint` / `next_header_checkpoint` / mode-2 bridge | PROFILE-artifact:55-56,58,61,68; schema :252 | Page 2 starting at checkpoint 501000 with cursor at 500020 → `TICKET_PROOF_INVALID` vs accept | med-high / R+I |
| H-S2-05 | Page-1 `entries_seen = 1` vs historical count (registration after `at_height` ⇒ 0) | PROFILE-artifact:53,67,68,70,71(i) | `at_height=50`, FIRSTUPDATE at 100, `has_more` → `next_cursor.entries_seen` 1 vs 0 | med / R+I |
| H-S2-06 | `at_height_snapshot` not required when `cursor.height > at_height`; no binding `snapshot.at_height == at_height` | PROFILE-artifact:68,71(i); schema :177-190 | Live cursor (h=1000, no snapshot) reused at `at_height=900`; snapshot `at_height=800` with call at 900 | med / R+I |
| H-S2-07 | Tier-2 `custody_broken` / `h_seg` latch only on SIGHASH_ALL failure vs Tier-1 break on any legacy / P2PKH / non-template P2WSH entry | PROFILE-artifact:68 vs SPEC-02:158; PROFILE-artifact:71(iv),84 | SIGHASH_ALL transfer to P2PKH at 200, query `at_height=150` → admit `stopped_at_h_seg` vs refuse | med-high / R+I |
| H-S2-08 | Check-7 accepts only single-item non-template witnesses as a break; Tier-1 breaks on any non-template P2WSH | PROFILE-artifact:50,84 vs SPEC-02:158 | 2-item witness `[01, OP_DROP OP_1]` post-`at_height` → `TICKET_PROOF_INVALID` vs Tier-1 historical admit | med / R+I |
| H-S2-09 | §5.3 batch anchors for `0x04` / `0x09` vs registry commitments (`content_addr(...)`) and SPEC-05 (`SHA256(signed_bytes)`); no schema carries a MerkleProof for them | SPEC-02:292 vs `opreturn-actions.json:100,150`, SPEC-05:105 | `0x09` committing a 2-leaf root → accept vs `CRED_ANCHOR_MISSING` | med / R+I |
| H-S2-10 | Optional ChainView ABI fields feed mandatory checks (`ChainViewTipRef.now`, `initial_snapshot`, `rebracket_tip.*`, `clock_source`, `tip_median_time_past`) | `chainview.schema.json:15,300-305,315-317`; SPEC-02:66,186; SPEC-03:188 | `start.now != end.now` with same hash/height → pass vs VOID; mainnet snapshot with no `clock_source` | med-low / R+I |
| H-S2-11 | Lagging "healthy" peer (`height = tip-1`) | SPEC-02:67 vs :185 | Only peer `{healthy, height:tip-1}` → admit vs `CHAIN_UNHEALTHY` | med-low / I |
| H-S2-12 | SLNK frame recognition for pushes of other lengths beginning `SLNK` undefined | SPEC-02:274 | Owner OP_RETURN `6a 2a 534c4e4b0b…` → malformed `CHAIN_FRAME_INVALID` vs ignored | med-low / I |
| H-S2-13 | `ChainViewOwnerPolicy` admits non-owner templates (`single_use_1_of_2`, `guardian_slot_pending`) | `chainview.schema.json:56` vs SPEC-02:87,137,148 | Transfer into `single_use_1_of_2` → continuous custody vs `unsupported_script` break | low-med / R+I |
| H-S2-14 | Snapshot `expired` / `expires_at_height` undefined in prose; RUNNERS `h_anchor <= expiry_height` vs SPEC-05 `h_cp < last_update_height + D` | schema :162-163; RUNNERS:140; SPEC-05:178; SPEC-02:38 | `expired:false` while `tip >= h+D`; anchor exactly at `h+D` | low-med / R+I |
| H-S2-15 | Unseeded-regtest header-count check vacuous | PROFILE-artifact:56 | `len(headers) >= min(h+1, 11)` always true given contiguity from 0 | low / R |

**Considered, appears consistent (S2):**
- `NAME_ROLE_CHANGED` 1-block reorg and evicted-mempool non-resurrection (SPEC-03:44, registry `creates_closure`, SPEC-02:305).
- `history_truncated` / `at_height` cap counting.
- Fork-A / Fork-B same-height splice checks.
- `minimum_chainwork` = `2^256 // (target + 1)` over `headers[1:]`.
- Single-use unwitnessed absence (`SEAL_UNAVAILABLE`) vs 256-block window (`CHAIN_UNHEALTHY`) layered by CONFORMANCE.md:53. Residual wording: the `CHAIN_UNHEALTHY` registry description omits scan-window misses.
- Expiry `H < h + D`; retarget arithmetic; frame sizes 42 / 74 / 50 / 78 / 82.

---

## S3 — Origin Automaton (`0x13` / `0x0c`), Ward Emancipation, Guardianship

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S3-01 | Status-seal spend failing Witness Profile W gets three outcomes | SPEC-04:49 (`CHAIN_TX_CONSTRUCTION`) vs :96 (`ORIGIN_STATUS_INCOMPLETE`) vs :56/:277 (terminal `incomplete`) | Confirmed `0x09` + valid `end/1` with sighash `0x81` input → three codes | high / R+I |
| H-S3-02 | Late duplicate origin anchor: `SUBJECT_ENDED` "even if … later duplicate" vs binding validation (`h_origin < h_firstupdate`) running first | SPEC-04:49 vs SPEC-04:63,198, SPEC-06:159 | Origin at 100, duplicate `0x09` at 300 presented, FIRSTUPDATE 150, `end/1` at 400 → `SUBJECT_ENDED` + closure vs `ORIGIN_BINDING_INVALID` | med-high / R+I |
| H-S3-03 | `binding_seal` spend with malformed / legacy `0x0c` frame: three codes | SPEC-04:63 (`ORIGIN_BINDING_INVALID`) vs :96 (`CHAIN_TX_CONSTRUCTION`) vs SPEC-02:245 (`CHAIN_FRAME_INVALID`) | W-valid spend carrying a 42-byte `0x0c` | med / R+I |
| H-S3-04 | `capacity/1` on a guardian-less non-organization origin | SPEC-04:172 vs :54, :195 | `agent` origin without `guardian_policy` + valid `capacity/1` → autonomous vs `ORIGIN_STATUS_INCOMPLETE` | med / R+I |
| H-S3-05 | `0x13` `B_2` liveness off-by-one: `last_update_height + D - 1 > H` vs `H < h + D` | SPEC-04:250 vs SPEC-02:51, RUNNERS:140, SPEC-04:240 | D=30, `b2_reg` updated at 1000, maturity H=1029 → promote vs `aborted_b2_invalid` | high / R+I |
| H-S3-06 | "Immediate" `aborted_b2_invalid` vs `[h_13, h_13+D)` window that "ALWAYS" refuses `RECOVERY_FORBIDDEN` | SPEC-04:250 vs :258; RUNNERS:241; :244 cap | `B_1` action at h_13+20 after an immediately-aborted `0x13` → admit vs `RECOVERY_FORBIDDEN` | med / R+I |
| H-S3-07 | `0x13` proposed while a `0x0c` `pending_rec` is open is not made inert | SPEC-04:245(ii), :260, :265 vs :210 | `0x0c` at 1000 (D_rec 144), `0x13` at 1050 → survival / promotion undefined | med / R+I |
| H-S3-08 | Phase 2b covers aborted but not `0x10`-cancelled recovery; `awaiting_activation_since` undefined | SPEC-04:261-264 | `0x13` matures 2000, `0x0c` 2010, `link.origin` update 2020, `0x10` cancel 2030, evaluate 2100 | med / R+I |
| H-S3-09 | `0x0c` target invariant omits the malformed-SLNK / `0x15..0x1f` frame test that `0x13` applies | SPEC-04:211-212 vs :250; SPEC-02:276; SPEC-04:215 | Target with owner `0x16` frame before `h_rec` → promote then brick vs `aborted_rec_invalid` | med / R+I |
| H-S3-10 | `guardian_id` never defined (`id` vs `content_addr`) | SPEC-04:159; `guardian.schema.json:236,241`; SPEC-01:47; `opreturn-actions.json` (`0x0d`/`0x12` content_addr, `0x0e` id) | rev-2 `retain_active` with `guardian_id = id(record)` vs `content_addr(record)` | high / R+I |
| H-S3-11 | Faulty `0x0f` roster bricks the whole roster spine; slots in `pending_delay` have no retain action | SPEC-04:132,159-163; `guardian.schema.json:236-260` | R+1 `retain_vacant` on an outpoint spent one block earlier; R+1 while slot in `pending_delay` | med / R+I |
| H-S3-12 | Delay-floor shortfall code: `GUARDIAN_INACTIVE` / `ORIGIN_STATUS_INCOMPLETE` vs `CHAIN_SCRIPT_UNSUPPORTED`; ratcheting floor; duplicate vout codes | SPEC-04:96 vs :162,163; SPEC-04:95 vs SPEC-01:262 | Origin `appointment_delay_blocks=144`, rev-2 roster `effective_delay_blocks=100` | med-high / R+I |
| H-S3-13 | `guardian_seal_pk` "MUST strictly be a single `CompressedPubkey66`" but schema types branch keys as `BranchKeySpec` and key-roles allows multisig | SPEC-04:92 vs `guardian.schema.json:133,179`, `key-roles.json:198` | `0x12` record with `either_of_2(disposer, {"m":2,"pks":[g1,g2]})` → schema-valid; outcome unspecified | med / R+I |
| H-S3-14 | Emancipation disjointness checks only `02` / `03` / `04` HASH160 encodings; hybrid `06` / `07` and bare P2PK not covered | SPEC-04:195; SPEC-02:127 | Superseded binding rotated to P2PKH(hybrid x) → admit vs `GUARDIAN_TRANSFER_PENDING` | low-med / I |
| H-S3-15 | Path 1 with unknown P2WSH created by post-trigger rotation: "including rotations after the trigger" vs rule (3) "pre-trigger P2WSH" | SPEC-04:195 | `capacity/1` 5000, rotation to unknown P2WSH 5100, `u_xfer` 5200 → admit vs incomplete | low-med / R+I |

**Minor (S3):**
- `tip_median_time_past` scope (SPEC-02:62 vs SPEC-04:176).
- Absence flag vs durable `halted` (SPEC-02:68 vs SPEC-04:130,148).
- `RECOVERY_FORBIDDEN` `retryable:false` (`refusal-codes.json:58`).
- Missing `block_times[h_rec]` (SPEC-04:195 vs :261).
- `majority_commitment` schema stricter than prose.

**Considered, appears consistent (S3):**
- Frame sizes `0x0c` 78 / `0x13` 82 / `0x0b` 50.
- `content_addr` vs `id` per anchor.
- Path-2 MTP timing.
- Matured `b2_reg` `0x10` veto.
- Option B initial vs rotated P2WSH scoping.
- Sticky privacy / State-3 `0x10`.
- 16-proposal / `u_idx < 16384` caps.
- `guardian_slot:<origin_id>:<txid>:<vout>` closure key.
- `appointment_delay_blocks` 1..65535.
- `BranchKeySpec` canonical uniqueness; `end_authority` fallback.

---

## S4 — Contracts (`h_formation`), `0x14` Logs, TEA, Revocable `0x0b`, Gatekeeper

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S4-01 | `0x07` `contract_anchor_txid` failure codes contradict | SPEC-05:43 step (4) (`CHAIN_TX_CONSTRUCTION` / `CHAIN_DEPTH_INSUFFICIENT`) vs SPEC-05:58 item 2 (`CHAIN_FRAME_INVALID` "without fallback", party-authored input) | Depth-1 `0x07`, min depth 6 → `CHAIN_DEPTH_INSUFFICIENT` vs `CHAIN_FRAME_INVALID`; unrelated-signer `0x07` → admit vs refuse | high / R+I |
| H-S4-02 | Rotated role + `0x0b` cutoff ordering (preamble `CRED_ISSUER_CLOSED` first vs numbered order 6e `NAME_ROLE_CHANGED` before 6g); "first active height" undefined, no code | SPEC-05:124, RUNNERS:187 vs SPEC-05:131 | Cred pinned K1 anchored 100, rotate K1→K2 at 150, `0x0b(cred,K1,h_c=90)` → `NAME_ROLE_CHANGED` vs `CRED_ISSUER_CLOSED` | high / R+I |
| H-S4-03 | Mode 3 `prev_record_id` checked only at `delta == 1` even when `rec_b.state_seq == rec_a.state_seq + 1` | SPEC-05:218 vs :237(3c) | Mode 3, delta=2, adjacent records with wrong `prev_record_id` → `LOG_COMPROMISED` vs `CHAIN_FRAME_INVALID` | high / R+I |
| H-S4-04 | Strict `0x0b` comparison comparand undefined without `rec_b_inclusion` (segment start vs end) | SPEC-05:239; RUNNERS:256 | cp_a 100, cp_b 200, `0x0b` at 150 → `CHAIN_FRAME_INVALID` vs `LOG_COMPROMISED` | med-high / R+I |
| H-S4-05 | RUNNERS requires explicit `arbiter_signing_policy`; spec / registry allow `{"m":1,"pks":[moderator_key]}` fallback | RUNNERS:244 vs SPEC-05:78, `object-types.json` (`seallink-termination/1`) | Arbiter-branch termination signed by moderator, no `arbiter_signing_policy` → admit vs `WIRE_SIGNATURE` | med-high / R+I |
| H-S4-06 | `verify_verdict` neutrality list narrower than formation neutrality (omits `keys.arbiter`, `link.notary`; subset enumeration conflict) | SPEC-05:92 vs :76 | Moderator x == `seal.keys.arbiter` x → admit vs `WIRE_SIGNATURE` | med-high / R+I |
| H-S4-07 | `verify_contract_assents` neutrality only at `h_formation` when arbiter policy / moderation present; `arbiter_or_both` without them and `not_before_height: 0` | SPEC-05:43(iii), RUNNERS:243 vs SPEC-05:71,74,76; `contract.schema.json:38-39` | `arbiter_or_both`, `keys.arbiter` == party A key, no moderation → admit vs `WIRE_SIGNATURE` | med / R+I |
| H-S4-08 | `h_formation` depends on presenter-optional `contract_anchor_txid` | SPEC-05:72-74; RUNNERS:244,245 | Verdict with vs without anchor → admit vs `WIRE_SIGNATURE` | med / R+I |
| H-S4-09 | `verify_verdict` never binds `contract_id` / `rules_sha256` / signing policy to the presented contract | SPEC-05:92 | Ordinal-1 verdict with foreign `rules_sha256` → admit vs `CONTRACT_TERMS_MISMATCH` | med / I |
| H-S4-10 | Mode 4 authorship text self-contradictory; "six-code Mode-4 conclusive allowlist" parenthetical lists 13+ codes | SPEC-05:239-240, :248 | Mode 4 raw `cp_next` whose signature check returns `ORIGIN_BINDING_INVALID` → `LOG_COMPROMISED` vs refuse | med / R+I |
| H-S4-11 | Gossip veto (`ARTIFACT_POLICY_DENIED`) ordered before the scan that would surface `LOG_COMPROMISED` | PROFILE-artifact:30,36,42 vs RUNNERS:192 | Valid gossip revocation for notary A + notary B act in compromised log → `ARTIFACT_POLICY_DENIED` vs `LOG_COMPROMISED` | med / R+I |
| H-S4-12 | Gossip lineage scope / input format not normative | PROFILE-artifact:30 vs RUNNERS:192,257; `runner-contract.schema.json:2025` | Gossip from trusted notary's unpinned shadow log → veto vs discard | med / I |
| H-S4-13 | Warm handover walk ending at persisted `journal.log_heads` vs mandatory TEA encounter and `tea_verified_at` | SPEC-05:162,172,174,201 | Non-terminal TEA at L1 seq 5, journal holds L0 / L1 without `tea_verified_at`, present L2 seq 3 → admit vs `CHAIN_FRAME_INVALID` | med / I |
| H-S4-14 | Freeze ratchet onto a terminal checkpoint vs terminal-contradiction closure | SPEC-05:117(c), :214 vs :160, :250 | Orphaned non-terminal seq 4→5 ≥ `h_c`, active terminal seq 4 < `h_c` | med-low / I |
| H-S4-15 | `0x13` voluntary-rebind continuity vs exact `(name, registration, compiled spk)` binding; no code | SPEC-05:27 vs :29 | Grant from B₂ after `0x13` from B₁ with contract pinning B₁ → admit vs `CONTRACT_TERMS_MISMATCH` | med / I |
| H-S4-16 | Cold `predecessor_chain` path omits successor `genesis_seal_outpoint == (T_L1, 1)` check | SPEC-05:177,201 vs :189 | Fork L2′ naming L1 with unrelated seal → warm refuse vs cold admit | low-med / I |
| H-S4-17 | `verify_termination` outcome after seal spend (`SEAL_SPENT` vs success path); closure on bad signature | SPEC-05:63(ii) vs :80 | Deep valid `0x08` spend → `SEAL_SPENT` vs admit | low-med / I |

**Minor (S4):**
- `contract.seal.vout` uses `Vout` (allows `0xFFFFFFFF`), not `SealVout` (`contract.schema.json:108`).
- The `0x04` registry description lists 4 of 6 act kinds.
- `CONTRACT_SEAL_MISSING` is `retryable:false`.

**Considered, appears consistent (S4):**
- `not_before_height >= 1` schema `if/then`.
- `handover_next_outpoint.vout` `const 1`.
- L2 `seq == 1` predecessor pairing.
- Strict `inclusion_height < h_intro`.
- TEA 6-field match; RFC 9162 arithmetic.
- `CredentialBreak` schema.
- `log_seal` `:mrh=` closure key.
- Release / notary `DenialKeyStr` symmetry.

---

## S5 — `FencedJournal`, Universal `ReadOnlyJournalOverlay`, R8.5, Sessions, Migration, Federation

The rulebook names **26** verifier entrypoints. The overlay rule at SPEC-06:210 enumerates 18 of them, and SPEC-07:70 enumerates 15. The other eight are named elsewhere:
- `verify_cert_entry_proof` (SPEC-03:87)
- `verify_member_entry_proof` (RUNNERS:226)
- `verify_origin_and_status` (SPEC-04:198)
- `verify_issuer_role_at_height` (SPEC-05:131)
- `verify_verdict` (SPEC-05:43)
- `verify_bearer_session` (SPEC-06:162)
- `commit_result` (SPEC-06:74)
- `verify_tier2_name_history_page` (SPEC-02)

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S5-01 | "ALL entrypoints" overlay list is incomplete (18 / 15 of 26); auth trigger undefined for bearer / origin / member entrypoints | SPEC-06:210; SPEC-07:70 | Bearer use with `opener_auth_seal` spent in mempool → closure persisted vs zero writes | high (count) / R+I |
| H-S5-02 | One-entry `Pending` tail completion advances the witness at Step 5, before Step 5.5 authentication | SPEC-06:147,221(4)(4) vs :210; SPEC-07:70 | Valid one-entry Pending tail + forged-signature invocation → `WIRE_SIGNATURE` with zero witness writes vs witness advanced | med / R+I |
| H-S5-03 | CAS read-back: `(pos, commitment)` match but newer `write_token` matches none of the three outcomes | SPEC-06:219-220 | Replica fences right after our advance → success vs self-fence vs permanent `JOURNAL_FENCED` | med / I |
| H-S5-04 | Recovery vs boundary watermark advancement contradictory; retroactive quota exhaustion | SPEC-06:225,227 | Recovery h=100 (non-clearing), boundary 150, `0x11` spend at 120 → `SEAL_SPENT` vs consumed | med-high / R+I |
| H-S5-05 | Non-clearing recovery `(height, block_hash, time)` not chain-checked; explicit `prior_store_lost:false` schema-admitted vs automatic set | SPEC-06:225; `invocation.schema.json:892` | Recovery at position 1, `prev_write_token=3`, `prior_store_lost:false` → overwrite / refuse / keep | med / R+I |
| H-S5-06 | Post-recovery settlement: only refused+released>0 blocked vs any post-recovery settlement `INVOKE_REPLAY` | SPEC-06:224 vs :228 | `commit_result(executed, settled=reserved)` after burn → append vs `INVOKE_REPLAY` | med / R+I |
| H-S5-07 | Pass 1 `int(settled) > int(reserved)` — receipt's `reserved` vs journal reservation amount | SPEC-06:78 vs :79 | Reservation 1; receipt reserved 5, settled 3, released 2 → `WIRE_MEMBER` vs `QUOTA_EXCEEDED` | high / R+I |
| H-S5-08 | Halt cap counts entries with `op == "halt"` but `op` is optional and not in the reservation binding tuple | SPEC-06:69,199; `invocation.schema.json:608,622` | Two `agent/session` halts on a starts-ceiling-1 grant, `op` omitted → admit vs `QUOTA_EXCEEDED` | med-high / R+I |
| H-S5-09 | Bearer `op="close"` "MUST return ADMIT after authentication" vs full backing-grant verification vs "existing live" session | SPEC-06:190,193,218; schema :771 | Close at T+10 for session exp T, grant `not_after_unix` T → `ADMIT` vs `GRANT_WINDOW_CLOSED` | med-high / R+I |
| H-S5-10 | `session-terminate` close entry underspecified (`request_id` / `nonce` / `expires_at`; unknown session result) | SPEC-03:210; SPEC-06:187; schema :771,779 | Terminate unknown `session_id` → idempotent admit vs `SESSION_INVALID` | med-high / R+I |
| H-S5-11 | Outer commit-set write order: manifest-head first vs session-state first | SPEC-03:209(14) vs SPEC-06:190,208; SPEC-07:79 | `session-terminate` with manifest head → different c(n) | med / R+I |
| H-S5-12 | RUNNERS fixes `verify_session_open` risk class 2 (5400 s); specs make it dynamic (min class; contracts force Class 1) | RUNNERS:54 vs SPEC-02:191-192, SPEC-06:188 | Class-1 backing grant, `tip_age=4000s` → admit vs `CHAIN_TIP_STALE` | med / R+I |
| H-S5-13 | `verify_migration(stage)`: "zero journal writes" vs `SUBJECT_ENDED` closure / manifest-head persistence; journal required?; `CHAIN_MISMATCH` vs `local_executor_pin` order | SPEC-07:36,39; SPEC-06:208; SPEC-03:153; RUNNERS:103,191 | Stage with ended `dest_executor`; stage with wrong network + pin mismatch; stage with `journal=None` | med / R+I |
| H-S5-14 | Mail `self_hosted` bypass vs `mailbox_bindings` target requirement; `owner_policy` mismatch has no code | PROFILE-mail:63 vs SPEC-06:30,173,208 | `self_hosted=true`, bindings configured without own mailbox → `GRANT_TARGET_UNAUTHORIZED` vs admit | med-high / R+I |
| H-S5-15 | Federation Phase 2 "one dedicated capability" (exactly vs at least one); nonce index `i` line offset vs batch index | SPEC-07:70,77,81 | Phase-2 grant `[mail/read, mail/list]` → `FEDERATION_POLICY_DENIED` vs admit | med / R+I |
| H-S5-16 | R8.5 placement (before Step 9 vs after Step 10); `quota_consuming` missing from `executor_ref` forbidden lists; schema makes 3 / 5 Step-10d conditions unreachable | SPEC-06:30,31,105,162,169; `grant.schema.json:424-436`; RUNNERS:183 | Depth-2 child with orphan pool + bad child anchor → `GRANT_CHILD_WIDER` vs `CHAIN_FRAME_INVALID`; override `quota_consuming:true, allows_executor_ref:true` | med / R+I |

**Considered, appears consistent (S5):**
- `MAX_R85_DP_STATES = 4096` (single source; root counted).
- 1-to-1 settlement Pass 0 duplicate 6-tuples.
- Reservation / settlement / receipt `maxItems` 64, `session-use` 96.
- One-entry `Pending` preconditions (apart from H-S5-02).
- `verify_cert_entry_proof` nested-head buffering.
- `verify_migration(activate)` 256 hints and depth formula; bare `absent_from_utxo` / mempool → `SERVICE_MIGRATION_INVALID`.
- `station_slot_bindings: []` explicit revocation.
- `session-terminate` Step 7b (L1, level ∈ {1,2}).
- 3600 s session cap < 7200 s boundary wait.
- Federation Phase-1 cap; 8 closure-creating codes.

---

## S6 — Supply-Chain, Promotion Gate, Conformance Tooling (as specified by the rulebook)

| ID | Hypothesis | Citations | Suspected divergence → counterexample sketch | Conf / Kind |
| --- | --- | --- | --- | --- |
| H-S6-01 | Gate maturity labels: "11/11 `dual-impl`" vs "`dual-impl` or `chain-tested`"; trailing evidence text after the label | CONFORMANCE.md:70 vs :76; SPEC-02:5 | RC tag with SPEC-02 `chain-tested` → reject vs accept; `` `dual-impl` (`vectors/…`) `` → exact vs prefix match | high / R+I |
| H-S6-02 | `chain-tested` accepted by the gate but unreachable / uncheckable (traces 05–09 undefined in corpus; OQ-006 open "Blocks: chain-tested") | SPEC-00:120; CONFORMANCE:68,69,76,82; OPEN-QUESTIONS:16,21 | RC with all headers `chain-tested` while OQ-006 open → accept (should reject) | high / R+I |
| H-S6-03 | Reverse `<RELEASE_TAG>` normalization not byte-restoring for CONFORMANCE.md (5 `- **Version:**` lines after normalization); "version line" undefined | CONFORMANCE.md:3,90,91,92,98,101,103 | Normalize then reverse → `count==1` reverse fails; global replace corrupts prose | med-high / R+I |
| H-S6-04 | Role table vs suite contents (Core Wire must pass suites with ledger / guardian / journal / FIDO2 rows); no SKIP verdict | CONFORMANCE:15,16,23; RUNNERS:295-335,393-398,426 | Core-only implementation: `ok:false` rows vs undefined filtered NDJSON | med-high / R |
| H-S6-05 | `floor.json` "closed" but no grammar / schema / attested digest; suite order source vs hard-coded enum | CONFORMANCE:63,82; RUNNERS:396,399,400-410 | `floor.json` with extra key / 10 suites → fail closed vs accept | med-high / R+I |
| H-S6-06 | `vector_suite_sha256` undefined (raw vs framed); `live_traces_sha256` under tree-digest heading but raw; `SHA256SUMS` grammar unstated | CONFORMANCE:67,85-89 | Duplicate `observed-traces.json` line in `SHA256SUMS` → first-match vs fail-closed | med / R+I |
| H-S6-07 | Vector-suite `version` never relabeled while vectors frozen; pattern admits `draft.01` | `runner-contract.schema.json:7364,7409`; CONFORMANCE:70,103 | Promote rc1 → `v1.0.0` with vectors labelled `1.0.0-rc1` → gate mismatch vs ignore | med / R+I |
| H-S6-08 | SSH key identity canonicalisation (same-type `sk-ssh-ed25519` alias, non-canonical base64 pad bits, compressed vs uncompressed ECDSA, TAB separators) | CONFORMANCE:68,113 | Go attestation key = `sk-ssh-ed25519` alias of an `ALLOWED_SIGNERS` key → accept (should reject) | med / R+I |
| H-S6-09 | Trust root and gate scripts pinned from mutable `main` vs `--promoted-from` re-verification; `--strict` flag differences | CONFORMANCE:67,68,70; RUNNERS:382,419 | Key rotated on `main` after rc1 → promotion rejects vs accepts | med / I |
| H-S6-10 | Corpus / allowlist scope (extra decided vs open profiles; `profiles/README.md`; "17 schemas/registries" vs 27; unnamed "4 Python scripts") | CONFORMANCE:66,70; SPEC-00:114 | Add `profiles/PROFILE-xmpp-v1.md` (Status `open`) → extra-file failure vs excluded | med / R+I |
| H-S6-11 | `repo_commit` "uniform repeated digits" not in `GitCommitSha40`; hex-letter ambiguity (`"a"*40`) | CONFORMANCE:74; `independent-verification.schema.json:15-21` | `repo_commit = "a"*40` → schema-valid; gate reject vs accept | med / R+I |
| H-S6-12 | `RefusalCodeStr` is pattern-only; `total_registered_codes` / `total_covered_codes >= 1`; `code` uniqueness not schema-enforced | `runner-contract.schema.json:30,7371`; CONFORMANCE:63; RUNNERS:413 | Matrix case `code:"WIRE_FOO"` schema-valid → speclint reject? | med / I |
| H-S6-13 | Vector JSON harness decoding (ints > 2^53, `1.0`, `1e2`, duplicate keys) undefined | `runner-contract.schema.json:6172`; RUNNERS:210 | Vector `object` with `9007199254740993` → Python / Go / Rust different JCS | med-low / I |
| H-S6-14 | Attestation `toolchain` `SingleLineText` admits U+2028 / U+2029 / CR / NEL | `independent-verification.schema.json:22-27`; CONFORMANCE:107 | `toolchain:"go1.24 x"` → Go escapes, gate does not → signature mismatch | low-med / R+I |

**Considered, appears consistent (S6):**
- `rc0` / `rc01` / `rc.0` / `rc.01` rejected by `SemverTagStr`.
- Forward normalization is injective (one match per file; `$ref` counts 56 / 17).
- The five §4.1 golden digests recompute; the OpenSSH golden verifies.
- 17 `$id` and 374 `$ref` all resolve.
- 90 refusal codes match prose, the NDJSON enum and `ClosureCause`.
- 39 object types; `SecurityCase` 43 / `MatrixCase` 15.
- 41-file list sorted (13 + 1 + 10 + 15 + 2).
- **No rulebook source text** exists for the HTML OpenSSH signature digest or the RC / final archive policy. Round 2 must compare `build_site.py` against nothing normative, i.e. a tool-only rule.
- Shard `<= 55 MiB` is descriptive only.

---

## Round-2 test plan

1. Unlock `tools/`, `vectors/`, `.github/workflows/` only after this file is committed and pushed.
2. Build every counterexample against unmodified `59b1cd4` with strict Draft 2020-12 validation, public APIs only (`Tier1Verifier`, `FencedJournal`, `ChainView`, `ColdNamecoinObserver`, public `seallink_ref`, `verify_rc1_gate`, `speclint`, `build_site`). No private `_helper()`, monkey-patching or mocks.
3. Triage order, most mechanically checkable first:
   - **Direct text-vs-text code conflicts:** H-S1-01, H-S1-03, H-S1-05, H-S2-01, H-S3-05, H-S4-01, H-S4-02, H-S4-03, H-S4-05, H-S5-07, H-S5-12, H-S6-01, H-S6-03.
   - **Schema / registry vs prose:** H-S1-08, H-S2-09, H-S3-13, H-S5-05, H-S5-08, H-S6-05, H-S6-11, H-S6-12.
   - **Ordering and under-specification items needing the reference implementation:** the remainder.
4. **Scoring:**
   - **Badge I:** the reference implementation diverges from at least one normative reading in a way a vector can pin.
   - **Badge II:** the reference implementation defends, but the rulebook alone lets a clean-room Go/Rust implementation diverge.
   - **Badge III:** both rulebook and code are consistent, or the apparent conflict dissolves on a closer reading.
   - Tiers are assigned conservatively; `0 tier-1 / 0 tier-2` remains a valid outcome.
