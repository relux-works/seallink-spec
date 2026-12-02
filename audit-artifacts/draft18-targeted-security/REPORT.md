# SealLink `v1.0.0-draft.18` Targeted Security Re-Audit Report

- **Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Commit:** `4522c4baa63ca309034258e32f49db1fb4e2ef15` (tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee`)
- **Audit Branch:** `audit/draft18-targeted-security-agy`
- **Verification Runtime:** `Python 3.11.17`, `jsonschema 4.26.0` (Draft 2020-12 strict schema validation enabled on all PoCs)
- **Harness & Repro Log:** [`run_all.sh`](run_all.sh), [`repro.log`](repro.log) (`10/10` PoC suites passed, exit `0`, zero modifications to tracked repository files)

---

## Executive Summary & Release Verdict

### Release Verdict: **NO-GO for freezing `v1.0.0-rc1`**

While `draft.18` cleanly closed **18 of 35** `draft.17` findings (including `B-02` `0x0c` preimage poisoning, `H-04` forged `seq==1` predecessor denials root, `H-11` `removed_sets` monotonicity, `H-13` `D18-DEC-1` paired JCS journal init/step commitments, `H-14` depth-2 quota narrowing & bearer R8.5, `H-15`/`D18-DEC-6` mandatory migration `label` & `stage` `dest_executor` auth, `H-16` `verify_termination` confirmed `c_seal` + `arbiter_or_both` + pubkey-disjoint arbiter, `M-05..M-07` CBOR Tag 2/3 & URI syntax, and `M-09..M-10` Tier-2 SPV Page-1/0x0b hardening), **this re-audit reproduced 33 confirmed security and protocol-correctness defects** against unmodified `4522c4baa63ca309034258e32f49db1fb4e2ef15`:

| Severity | Count | PoC Coverage |
|---|---:|---|
| **BLOCKER** | **4** | `poc_01`, `poc_02`, `poc_03`, `poc_04` (100% reproduced) |
| **HIGH** | **15** | `poc_05`, `poc_06`, `poc_07`, `poc_08`, `poc_09` (100% reproduced) |
| **MEDIUM** | **10** | `poc_08`, `poc_09`, `poc_10` (100% reproduced) |
| **LOW** | **4** | `poc_09`, `poc_10` (100% reproduced) |
| **Total** | **33** | **10/10 runnable PoCs with positive & negative controls** |

**Why `v1.0.0-rc1` MUST NOT freeze on `4522c4ba`:**
1. **`B-01` (`D18-DEC-2` regression):** Chained `0x13` voluntary rebinds (`B_1 -> B_2_bad -> B_3`) introduce an off-chain consensus split-brain where withholding an invalid `B_2` JSON launders `B_3` into `active`, while `ColdNamecoinObserver` silently drops legitimate `0x13` `b2_reg` targets under mempool `0x13` spam (`max_hint_names=256`, `node_reachable=True`).
2. **`B-02` (Universal `0x14` revocation bypass):** Two consecutive dummy/withheld `0x14` checkpoints (`cp_2 -> cp_3_dummy -> cp_4`) allow a compromised or malicious log operator to silently erase any prior revocation across **both** cold and stateful verifiers while achieving **100% fraud-proof immunity** against Modes 2, 3, and 4.
3. **`B-03` (Residual `draft.17 B-04`):** Cross-handover `0x14` reorg equivocation still succeeds via `is_head=False` on `predecessor_chain` (`seq_term > max_seq`, `seq_term < max_seq` truncation, and unpersisted predecessor parallel forks), producing zero `LOG_COMPROMISED` closures.
4. **`B-04` (Residual `draft.17 H-02` & `H-03`):** Pre-acquisition seller impersonation of `trusted_origin_issuer_pins` and `state3_locked_tail` truncated-history adult identity hijack remain directly exploitable.
5. **15 HIGH defects** span newly ratified `draft.18` changes (`D18-B07` `halt_pending` zero-closure resurrection, `D18-DEC-2` same-block `T_offer` permanent origin brick, `D18-DEC-3` RBF `checkpoints_peaks[]` wipe allowing forged `checkpoints_root` & 65th+ handover deadlock, `D18-DEC-4` `0x02` `is_batch_sib_linkage` & `h_T < a_h` same-block funding bypasses, `D18-DEC-7B` inverted `verify_assent` negative lifetime, `ColdNamecoinObserver` permanent `CHAIN_UNHEALTHY` brick on any `0x14` log at `seq >= 259`, Witness Profile `W` P2WSH `OP_DROP OP_1` bypass, FIDO2 `allowed_origins` short-circuit, runtime `NameValue` `nostr.relays` SSRF, and `D18-B13` CI/deploy tag isolation bypass).

---

## `draft.17` 35-Finding Closure Verification Matrix

Every `draft.17` finding (`B-01..B-05`, `H-01..H-19`, `M-01..M-11`) was re-tested empirically against unmodified `4522c4ba`.

| `draft.17` ID | Original Vulnerability Summary | `draft.18` Status | Verification Evidence / Residual Finding |
|---|---|---|---|
| **B-01** | `0x13` withheld/corrupted `B_2` JSON & chained `B_2 -> B_3` | **PARTIALLY CLOSED** | Single-hop withheld `B_2` now enters `awaiting_activation`; chained `B_1 -> B_2_bad -> B_3` split-brain/laundering & `ColdNamecoinObserver` truncation remain -> **`B-01`**, **`H-03`** |
| **B-02** | Trailing-space `0x0c` preimage poisoning | **CLOSED** | Exact canonical matching & length-strict decode enforced (`VERIFIED — NO EXPLOIT FOUND`) |
| **B-03** | Revoked guardian shallow depth `0..operator_min_depth-1` (`active` vs `contested_burned`) | **PARTIALLY CLOSED** | Shallow spend now returns `halt_pending` (neither `active` nor `contested_burned`), but writes zero journal closure -> eviction resurrects to `active` + non-Profile-W gap -> **`H-01`** |
| **B-04** | Cross-handover `0x14` reorg equivocation when `is_head=False` | **PARTIALLY CLOSED** | Exact `seq == max_seq` check added, but `seq_term > max_seq`, `seq_term < max_seq`, and unpersisted predecessor parallel forks still bypass -> **`B-03`** |
| **B-05** | CI/deploy workflow supply-chain & untrusted tag execution (`D18-B13`) | **PARTIALLY CLOSED** | `build_site.py` staged from `origin/main`, but `deploy-site.yml:94` runs tag `tools/speclint.py` before it, `build_site.py:56-62` dynamically `exec_module`s tag `build_bundle.py`, `release.yml` lacks `--target`/`tag_commit`, and tag sort inverts `v1.0.0` -> **`H-15`** |
| **H-01** | Unconsented `0x13` without `T_offer` spend (`D18-DEC-2`) | **PARTIALLY CLOSED** | `T_offer` consent spend enforced, but strict `h_offer < h_13` & plain `K_2` UTXO rejection permanently brick autonomous origins under `mode="none"` -> **`H-03`** |
| **H-02** | Pre-acquisition seller impersonation of `trusted_origin_issuer_pins` | **STILL OPEN** | Unmodified `_same_actor_reg` + post-sale `K_auth` check still admits pre-sale forged origins -> **`B-04` Part A**, **`H-02` (2C)** |
| **H-03** | `state3_locked_tail` truncated-history adult identity hijack | **STILL OPEN** | `first_error_height=None` and `first_error_height <= h_start` still hijack emancipated adult identities -> **`B-04` Part B** |
| **H-04** | Forged `seq==1` `predecessor_terminal_denials_root` | **CLOSED** | Cryptographically bound to predecessor terminal checkpoint (`VERIFIED — NO EXPLOIT FOUND`) |
| **H-05** | Handover-terminal `heartbeat_max_blocks` bypass | **CLOSED** (code) | Enforced in `seallink_verifier.py` (minor stale prose in `PROFILE-artifact-v1.md:33` -> **`L-04`**) |
| **H-06** | `NAME_WRITER_UNVERIFIED` fraud immunization | **PARTIALLY CLOSED** | `NAME_WRITER_UNVERIFIED` fixed, but cousin codes `WIRE_DUPLICATE`, `CHAIN_SCRIPT_UNSUPPORTED`, `WARD_AUTONOMOUS_FORBIDDEN` still immunize Mode 2c/3 fraud -> **`H-06`** |
| **H-07** | `_step_budget` fraud asymmetry / shared-ancestry exhaustion | **PARTIALLY CLOSED** | `verify_log_fraud:8471` still hardcodes `ex_head=None` + decoy `0x14` inputs exhaust budget -> **`H-06`** |
| **H-08** | FIDO2 `allowed_fido2_origins` & `expected_hosts` enforcement across 6 entrypoints | **PARTIALLY CLOSED** | `allowed_origins` short-circuits before `rp_id`/`expected_hosts` in `seallink_ref.py:1540-1548`; `verify_auth_challenge`/`verify_auth_upgrade` skip `_rp_id_matches_service`; bare `localhost` HTTP downgrade & Step 1 native rejection -> **`H-12`**, **`M-08`** |
| **H-09** | `nostr:` NIP-19 TLV relay SSRF | **PARTIALLY CLOSED** | Type-1 relay URI SSRF blocked, but Type 0/2/3 lengths, UTF-8, mandatory author/kind omitted -> **`H-13` (13B)** |
| **H-10** | `LocatorUri` / `RelayUri` SSRF (IPv6 SIIT `::ffff:0:0:0/96`, etc.) | **PARTIALLY CLOSED** | SIIT `::ffff:0:0:0/96` closed, but runtime `NameValue` `nostr.relays` skips `validate_relay_uri` & RFC 6890 gaps (`5f00::/16`, `192.88.99.0/24`, `2001:20::/28`, `.local`/`.internal`) remain -> **`H-13` (13A)**, **`M-09`** |
| **H-11** | `removed_sets` monotonicity across multi-branch reorgs | **CLOSED** | Monotonically preserved across multi-branch reorgs (`VERIFIED — NO EXPLOIT FOUND`) |
| **H-12** | Pre-auth `manifest-head` / journal writes across 7 entrypoints | **PARTIALLY CLOSED** | `manifest-head` moved post-auth on most paths, but `admit_and_reserve`, `verify_session_open`, `verify_federation_disclosure`, `verify_migration(stage)`, `verify_cert/member_entry_proof` still mutate `FencedJournal`/external CAS pre-auth -> **`H-08`** |
| **H-13** | `FencedJournal` `chain_scope` in `c(0)` (`D18-DEC-1`) | **CLOSED** | Paired JCS `seallink-journal-init/1` + `seallink-journal-step/1` verified clean (`VERIFIED — NO EXPLOIT FOUND`) |
| **H-14** | Depth-2 `parent_row_caps` narrowing & bearer/session R8.5 | **CLOSED** | Strictly narrowed and verified (`VERIFIED — NO EXPLOIT FOUND`) |
| **H-15** | `verify_migration(stage)` `dest_executor`, `label` (`D18-DEC-6`), `verify_credential` `0x0c`, `forbid_ward` | **CLOSED** | All four sub-controls verified clean (`VERIFIED — NO EXPLOIT FOUND`; note 10-year `holder_assent` window gap -> **`M-04`**) |
| **H-16** | `verify_termination` confirmed `c_seal`, witness branch, pubkey-disjoint arbiter | **CLOSED** | All three sub-controls verified clean (`VERIFIED — NO EXPLOIT FOUND`) |
| **H-17** | Witness Profile `W` strict `wit[:-1]` allowlist & same-block funding (`D18-DEC-4`) | **PARTIALLY CLOSED** | `0x01` same-block funding fixed, but `0x02` `is_batch_sib_linkage` & `h_T < a_h` bypass `D18-DEC-4`, and P2WSH `witnessScript` accepts `OP_DROP OP_1` with zero `OP_CHECKSIG` -> **`H-10`**, **`H-11`** |
| **H-18** | `unknown_unspent_spk` hiding `0x0b` / `0x15` | **PARTIALLY CLOSED** | `0x0b` preserved, but `0x15..0x1f` dropped on `unknown_unspent_spk` & `updates[0]`, and `0x13` fails open -> **`H-02` (2D)** |
| **H-19** | `pre_effect_recheck` `blocks` & `_find_spender_cold` mempool eviction/RBF race | **PARTIALLY CLOSED** | Pure eviction race & `pre_effect_recheck` `blocks` fixed, but mempool RBF replacement still yields `absent_from_utxo=True` (false `SEAL_SPENT`) -> **`H-14` (14B)** |
| **M-01** | Raw `bytes` `origin_bundle` rejected or mishandled | **PARTIALLY CLOSED** | Top-level dict/bytes partially handled, but `guardian_records`/`guardian_assents`/`roster_records` & `_pick_origin_bundle_for_oid` fail on raw `bytes` -> **`M-01`** |
| **M-02** | Forward-only `0x15..0x1f` swallowed in origin automaton | **PARTIALLY CLOSED** | Still bypassed on `updates[0]` (`5459`) and with `unknown_unspent_spk` (`5480`) -> **`H-02` (2D)** |
| **M-03** | Cross-notary `provisional_revocations` scoping | **CLOSED** | `release` provisional revocations strictly bound to ticket release issuer (`D18-M03`, `VERIFIED — NO EXPLOIT FOUND`) |
| **M-04** | Mode 3 `seq_ib` absent-slot adjacency | **CLOSED** | Adjacency strictly validated (`VERIFIED — NO EXPLOIT FOUND`) |
| **M-05** | `https://evil.localhost` & bare `host:port` FIDO2 origin | **CLOSED** | Rejected (`VERIFIED — NO EXPLOIT FOUND`; bare `http://localhost` downgrade noted in **`M-08`**) |
| **M-06** | `magnet:` `xt.*`/`mt` & `sftp://` URI validation | **CLOSED** | Strictly enforced (`VERIFIED — NO EXPLOIT FOUND`) |
| **M-07** | CBOR Tag 2/3 bignums & int/float duplicate keys | **CLOSED** | Canonical Tag 2/3, depth 16, and numeric duplicate checks verified clean (`VERIFIED — NO EXPLOIT FOUND`) |
| **M-08** | Quota key `|` separator collision in `FencedJournal` | **PARTIALLY CLOSED** | Live `append` uses tuples, but `_normalize_qkey` in `FencedJournal.from_dict` still splits on `|` -> **`H-09`** |
| **M-09** | `root-cancel` `override_id` scope key | **CLOSED** | Scoped cleanly (`VERIFIED — NO EXPLOIT FOUND`) |
| **M-10** | Tier-2 SPV Page-1 pre-reg bridge (`updates=[]` + `has_more=False`) & `0x0b` `registration_height` lower bound | **CLOSED** | Both closed (`VERIFIED — NO EXPLOIT FOUND`; continuation page `name`/`registration` swap found as **`M-06`**) |
| **M-11** | `build_site.py` `--archive-tags`, XSS, CSP, & `mutation_audit.py` | **PARTIALLY CLOSED** | `--archive-tags`/XSS/CSP closed, but `build_site.py` dynamically executes tag `build_bundle.py`, allows `//evil.com`, and `mutation_audit.py` has AST blind spots & `AssertionError` misclassification -> **`H-15`**, **`M-10`**, **`L-03`** |

**`draft.17` Scorecard:** **18 CLOSED**, **15 PARTIALLY CLOSED** (residuals or regressions proven below), **2 STILL OPEN** (`H-02`, `H-03`).

---

## Ranked Findings (`v1.0.0-draft.18`)

### BLOCKER Findings (`B-01` – `B-04`)

#### `B-01` — `D18-DEC-2` Chained `0x13` Consensus Split-Brain / Invalid-`B_2` Laundering & `ColdNamecoinObserver` Mempool Spam Truncation
- **Locations:**
  - `tools/seallink_verifier.py:5844-5887, 5979-5989, 4527-4542, 5518-5521`
  - `tools/nc_rpc_adapter.py:1706, 1858-1903`
  - Spec: `SPEC-04 §6` (`D18-DEC-2`)
- **Root Cause & Exploit:**
  1. **Part A (Off-Chain Consensus Split-Brain & Invalid-`B_2` Laundering):** When a `0x13` transition `B_1 -> B_2_bad` has an on-chain confirmed `0x13` referencing a `B_2` JSON whose binding is semantically invalid (e.g., wrong `origin_id` or `seq`), `verify_origin_and_status` evaluates `B_2_bad` ONLY if the presenter supplies `B_2_bad` in `origin_bundle.name_bindings` (`seallink_verifier.py:5844-5887`). If a second `0x13` chains from `b2_reg` to a valid `B_3`:
     - **Verifier A** (given `[B_2_bad, B_3]`) validates `B_2_bad`, sets `active_binding_invalid = True`, and refuses `ORIGIN_BINDING_INVALID`.
     - **Verifier B** (given only `[B_3]`, withholding `B_2_bad`) skips validation of the withheld `B_2` and follows the on-chain `0x13` chain directly into `B_3`, admitting `active = id/alice-v3` (`err = None`)!
     Thus an attacker can permanently split verifier consensus or launder an invalid intermediate rebind simply by omitting `B_2_bad` from the presented bundle.
  2. **Part B (`ColdNamecoinObserver` Mempool `0x13` Spam Truncation):** `nc_rpc_adapter.py:1706, 1858-1903` harvests `0x13` hint names from both confirmed blocks and the unconfirmed mempool into a bounded set (`max_hint_names=256`, sorted lexicographically), silently truncating names sorting after the first 256 while still reporting `node_reachable=True`. An unauthenticated adversary broadcasting lexicographically low mempool `0x13` frames (`d/aa-spam-*`) evicts an honest victim's `id/zz-alice-new` `b2_reg` target from the `ChainView` without triggering `CHAIN_UNHEALTHY`.
- **PoC:** [`poc_01_0x13_splitbrain_and_adapter_truncation.py`](poc_01_0x13_splitbrain_and_adapter_truncation.py)
  - Negative control (`B_1 -> B_2` valid): `active=id/alice-v2, err=None`.
  - Part A: Verifier A (`[B_2_bad, B_3]`) -> `ORIGIN_BINDING_INVALID`; Verifier B (`[B_3]`) -> `active=id/alice-v3, err=None`.
  - Part B: Clean mempool -> `id/zz-alice-new present=True`; spammed mempool -> `node_reachable=True, id/zz-alice-new present=False`.
- **Minimal Surgical Fix:**
  - In `seallink_verifier.py`, forbid advancing a subsequent `0x13` out of an unverified/withheld `awaiting_activation` binding: require the predecessor `B_k` JSON to be present and valid before accepting any `0x13` rooted at `B_k`'s registration (if `B_k` is withheld, refuse `ORIGIN_STATUS_INCOMPLETE` deterministically, never jump over it to `B_{k+1}`).
  - In `nc_rpc_adapter.py`, isolate confirmed `0x13` discovery from mempool hints (never let mempool txs consume the confirmed hint budget), and fail closed (`node_reachable=False` / `CHAIN_UNHEALTHY`) whenever `max_hint_names` is exceeded rather than silently dropping names.

---

#### `B-02` — 2-Hop Dummy/Withheld `0x14` Checkpoint Silent Revocation Erasure with 100% Mode 2/3/4 Fraud Immunity
- **Locations:**
  - `tools/seallink_verifier.py:7870-7918, 8181-8271, 8414-8431, 8866-8893`
  - Spec: `SPEC-05 §6`
- **Root Cause & Exploit:**
  A malicious or compromised `0x14` log operator who revoked artifact/credential/notary act `X` at `cp_2` (committed in `cp_2.denials_root`) broadcasts two chained `0x14` transactions:
  - `cp_3` (a dummy/withheld `0x14` frame whose JSON preimage is never revealed), followed by
  - `cp_4` (`seq=4`, `prev_log_outpoint = cp_3:1`, `prev_checkpoint_id = dummy`, `denials_root = EMPTY_SMT_ROOT`, erasing `X`'s revocation, while keeping `cp_1`'s inclusion valid in `checkpoints_root`).
  Because `_walk_0x14_ancestor_chain` (`7870-7918`) only requires on-chain `0x14` OP_RETURN linkage (never verifying intermediate `denials_root` monotonicity across `cp_2 -> cp_3 -> cp_4` when `cp_3` is withheld), AND stateful `verify_log_checkpoint` (`8181-8271`) jumps directly from stored `seq=2` to `seq=4` once the ancestor walk reaches `cp_2` without checking `cp_3`'s payload:
  1. **Cold verifiers** admit `cp_4` and **ADMIT revoked act `X`** (`verdict=ADMIT`).
  2. **Stateful verifiers** that previously observed `cp_2` (where `X` was `REFUSE/LOG_ENTRY_REVOKED`) **advance their journal head to `seq=4` and ADMIT revoked act `X`!**
  3. **All three fraud proof modes fail (`REFUSE/CHAIN_FRAME_INVALID`):** Mode 2, Mode 3, and Mode 4 all require adjacent checkpoint pairs `(cp_k, cp_{k+1})` whose preimages are both known — because `cp_3`'s preimage is withheld, **no third party can construct ANY valid fraud proof to close the log!**
- **PoC:** [`poc_02_0x14_dummy_hop_revocation_erasure.py`](poc_02_0x14_dummy_hop_revocation_erasure.py)
  - Control (at `cp_2`): revoked act `X` -> `REFUSE/LOG_ENTRY_REVOKED`.
  - Cold `verify_log_checkpoint(cp_4)` -> `ADMIT`; Cold revoked act `X` at `cp_4` -> `ADMIT`.
  - Stateful verifier (previously at `cp_2`) -> advances `new_head_seq=4`, revoked act `X` -> `ADMIT`.
  - Mode 2, Mode 3, Mode 4 fraud proof attempts -> all `REFUSE/CHAIN_FRAME_INVALID`.
- **Minimal Surgical Fix:**
  - Add a **withheld/non-canonical `0x14` fraud mode** (or extend Mode 4): if an on-chain `0x14` spend `tx_bad` from a verified checkpoint `cp_prev:1` cannot be opened to a valid checkpoint JSON matching `prev_checkpoint_id == cp_prev.state_id` and preserving prior `denials_root` keys, OR commit `denials_root` / monotonic revocation accumulator proofs across hops; minimally, require `verify_log_checkpoint` to refuse advancing past any intermediate unverified hop whose payload was not validated unless Mode 4 allows proving **missing-preimage / non-adjacent jump fraud** (`cp_4.seq > cp_2.seq + 1` where `cp_4` drops a denial key present in `cp_2` via two SMT proofs + on-chain `0x14` chain linkage, without needing `cp_3`'s JSON preimage!).

---

#### `B-03` — Residual `draft.17 B-04`: Cross-Handover `0x14` Reorg Equivocation Bypasses (`is_head=False`)
- **Locations:**
  - `tools/seallink_verifier.py:7617-7628, 8167-8271`
  - Spec: `SPEC-05 §6`
- **Root Cause & Exploit:**
  When `verify_log_checkpoint` validates a predecessor log `L_0`'s terminal checkpoint inside a successor log `L_1`'s `predecessor_chain`, it passes `is_head=False` (`7617-7628`). Inside `verify_log_checkpoint` (`8167-8271`), the `is_head=False` path checks ONLY exact `seq == max_seq`, bypassing:
  - **Path A (`seq_term > max_seq`):** Journal recorded `L_0` at `seq=1` (`cp_1_A`); reorg produces a fork of `L_0` with a different `cp_1_B` -> terminal `cp_2_B` handing over to `L_1`. Because `is_head=False` skips the reorg-ancestry check (`8216-8271`), `L_1` is **ADMITTED** with `0` closures.
  - **Path B (`seq_term < max_seq` truncation):** Journal recorded `L_0` up to `seq=2`; reorg truncates `L_0` to terminal `seq=1_B` handing over to `L_1`. Because `8212` skips `seq < max_seq` when `is_head=False`, `L_1` is **ADMITTED** with `0` closures.
  - **Path C (Unpersisted `L_0` parallel fork):** Cold verifier sees `L_1_A` (from `L_0` fork A) and `L_1_B` (from `L_0` fork B); because `predecessor_chain` validation does not persist `L_0`'s `log-head` when verifying `L_1`, both conflicting successors `L_1_A` and `L_1_B` are **ADMITTED** sequentially on the same journal with `0` closures.
- **PoC:** [`poc_03_0x14_cross_handover_reorg_equivocation.py`](poc_03_0x14_cross_handover_reorg_equivocation.py)
  - Control (direct same-`seq` equivocation): `REFUSE/LOG_COMPROMISED`.
  - Path A (`seq_term=2 > max_seq=1`), Path B (`seq_term=1 < max_seq=2`), Path C (unpersisted `L_0` parallel fork): all `ADMIT` with `closures=0`.
- **Minimal Surgical Fix:**
  - Run the full reorg/ancestry and `seq < max_seq` equivocation checks UNCONDITIONALLY (regardless of `is_head`) whenever `ex_head` exists for `log_id`, AND persist verified `predecessor_chain` terminal `log-head` entries into `journal` (post-authentication) so conflicting parallel forks of any predecessor log immediately trigger `LOG_COMPROMISED`.

---

#### `B-04` — Residual `draft.17 H-02` & `H-03`: Pre-Acquisition Seller Impersonation of `trusted_origin_issuer_pins` & `state3_locked_tail` Truncated-History Adult Identity Hijack
- **Locations:**
  - Part A: `tools/seallink_verifier.py:4352-4354, 4730-4739, 3087-3107`
  - Part B: `tools/seallink_verifier.py:5687-5710, 4220-4227`
  - Spec: `SPEC-04 §3, §5, §6`
- **Root Cause & Exploit:**
  1. **Part A (Pre-Acquisition Seller Impersonation — `draft.17 H-02` STILL OPEN):** An authority buys an existing Namecoin name (`same registration`) at height `H_buy` and rotates `owner_policy` to `K_auth`, and verifiers pin `(name, registration, K_auth)` in `trusted_origin_issuer_pins`. Because `_same_actor_reg` matches only `(name, registration)` and historical origin issuance verifies the signer against the name's role key at the *historical* `0x09` anchor height `h_09 < H_buy` (when the *previous seller* controlled the name), the seller can backdate/present a `0x09` origin signed with their pre-sale `link.cred` key at `h_09 < H_buy`. Verifiers pinning the post-sale `K_auth` **ADMIT** the seller's forged origin as trusted (`capacity=autonomous, err=None`).
  2. **Part B (`state3_locked_tail` Truncated-History Adult Hijack — `draft.17 H-03` STILL OPEN):** In `verify_origin_and_status` (`5687-5710`), `_binding_history_ok_until` treats a name record with `history_truncated=True` as acceptable in `state3_locked_tail` whenever `first_error_height is None` OR `first_error_height <= h_start`. An attacker exploiting a truncated history feed (omitting prior invalid updates or recovery-forbidding events) redirects an emancipated adult's identity to `id/child-leo-rogue` (`active=id/child-leo-rogue, err=None`) while pre-majority truncation is refused `ORIGIN_STATUS_INCOMPLETE`.
- **PoC:** [`poc_04_origin_seller_impersonation_and_state3_hijack.py`](poc_04_origin_seller_impersonation_and_state3_hijack.py)
  - Part A Control (different registration): `ORIGIN_UNVERIFIED`. Exploit (post-sale `K_auth` pin vs pre-sale `0x09`): `capacity=autonomous, err=None`.
  - Part B Control (pre-majority truncated): `ORIGIN_STATUS_INCOMPLETE`. Exploit 1 (`first_error_height=None`) & Exploit 2 (`first_error_height=749100 <= h_start`): both return `active=id/child-leo-rogue, err=None`.
- **Minimal Surgical Fix:**
  - Part A: Require the trusted pin's `owner_policy` to have been active at `h_09` (or carry an explicit `valid_from_height` / verify `owner_policy` continuity at `h_09` unless an authenticated cold rotation chain from `h_09` to `pinned_owner_policy` is proven under the same authority).
  - Part B: Never waive `history_truncated` in `state3_locked_tail`; require complete verified history from `FIRSTUPDATE` (or `h_promo`/`h_act`) through `eval_h` with `first_error_height is None and not history_truncated`.

---

### HIGH Findings (`H-01` – `H-15`)

#### `H-01` — `D18-B07` Guardian `halt_pending` Writes Zero `FencedJournal` Closure (Eviction Resurrection + Non-Profile-W Gap)
- **Locations:** `tools/seallink_verifier.py:6456-6503`; Spec: `SPEC-04 §5` (`D18-B07`)
- **Root Cause & Exploit:** When a guardian slot's halt seal is spent at depth `< operator_min_depth` (e.g., mempool or depth `1`), `draft.18` returns `status="halt_pending"` without recording any closure in `FencedJournal`. If the spend is evicted from the mempool or dropped by a 1-block reorg, the **same verifier** resurrects the revoked guardian slot back to `status="active"`! Identical resurrection occurs on `absent_from_utxo=True` without a confirmed spender, and a **non-Profile-W** spend of the halt seal at shallow depth enters `halt_pending` instead of immediately burning the slot `contested_burned`.
- **PoC:** [`poc_05_guardian_halt_pending_and_origin_failopen.py`](poc_05_guardian_halt_pending_and_origin_failopen.py)
  - Step 1 (mempool halt): `slot1=halt_pending, journal_closures=0`.
  - Step 2 (after eviction): `slot1=active` (RESURRECTED!).
  - Step 3 (non-Profile-W halt): `slot1=halt_pending` (expected `contested_burned`), `closures=0`.
- **Minimal Surgical Fix:** Persist a durable `guardian_slot` closure (`SEAL_SPENT`) in `FencedJournal` immediately upon observing ANY valid halt spend (even at depth `0`, matching grant revocation seal monotonicity), and check `_tx_satisfies_witness_w` before returning `halt_pending` so non-Profile-W spends immediately resolve `contested_burned`.

---

#### `H-02` — Historical `at_height` Fail-Open, `seen_binding_regs` 257-Hop Cap, Origin-Certified Org Authority Failure, & `0x15` / `unknown_unspent_spk` Bypasses
- **Locations:** `tools/seallink_verifier.py:3065-3120, 4403, 4513, 4730, 4914, 4944, 4979, 5161, 5459, 5480, 5516, 5532, 5545, 5733, 6280, 6353, 6475, 6534, 6563`
- **Root Cause & Exploit:** Four distinct fail-open / state-machine defects across origin & historical verification:
  - **2A (Historical `at_height` fail-open):** When verifying at historical `at_height`, a missing `rtx` (`5161`) or missing `blocks[bh]` (`4914, 6475, 6534`) silently skips `SUBJECT_ENDED` and recovery/guardian spend checks (`at_height=750050 -> active=id/child-leo`; missing `blocks[end] -> capacity=ward`).
  - **2B (`seen_binding_regs` cap fail-open):** Hitting `max_rebind_steps` (`5516, 4513`) returns the superseded intermediate binding `id/alice-v2` instead of refusing `ORIGIN_STATUS_INCOMPLETE`.
  - **2C (Origin-certified org authority broken):** An organizational certifying authority whose own name pin carries an origin binding fails `ORIGIN_UNVERIFIED` (`3065-3120, 4730, 4944, 4979, 6280, 6353, 6563`) because `_verify_rebound_pin` lacks the authority's origin bundle lookup.
  - **2D (`0x15..0x1f` forward-only & `unknown_unspent_spk` bypasses):** Forward-only `0x15..0x1f` actions placed on `updates[0]` (`5459`) or with `unknown_unspent_spk` (`5480`) are silently dropped (`active=id/alice-v1, err=None` instead of `ORIGIN_STATUS_INCOMPLETE`), and `0x13` fails open on `unknown_unspent_spk` (`5532, 5545, 4403`).
- **PoC:** [`poc_05_guardian_halt_pending_and_origin_failopen.py`](poc_05_guardian_halt_pending_and_origin_failopen.py) (all 4 sub-attacks reproduced with controls).
- **Minimal Surgical Fix:** Fail closed (`ORIGIN_STATUS_INCOMPLETE` / `CHAIN_UNHEALTHY`) whenever `rtx` or `blocks[bh]` is missing on historical queries or when `seen_binding_regs` hits the hop limit; propagate `origin_bundles_by_oid` into authority verification; scan `updates[0]` and `unknown_unspent_spk` transactions for `0x13` and `0x15..0x1f` without skipping.

---

#### `H-03` — `D18-DEC-2` `T_offer` Same-Block Gap Permanently Bricks Autonomous Origin Under `name_recovery.mode = "none"`
- **Locations:** `tools/seallink_verifier.py:5526-5579`; Spec: `SPEC-04 §6` (`D18-DEC-2`)
- **Root Cause & Exploit:** `_validate_0x13_onchain` requires the `T_offer` consent UTXO to confirm strictly *before* the `0x13` transaction (`h_offer < h_13`) and rejects plain `K_2`-encumbered UTXOs. If an honest user (or a miner reordering mempool transactions) mines `T_offer` and the `0x13` transaction in the **same block** (`h_offer == h_13`), the `0x13` spends `B_1`'s binding seal (irreversibly killing `B_1`) while `_validate_0x13_onchain` rejects `B_2` as `ORIGIN_BINDING_INVALID`. Under `name_recovery.mode = "none"`, the autonomous origin is **permanently bricked** with zero recovery path.
- **PoC:** [`poc_05_guardian_halt_pending_and_origin_failopen.py`](poc_05_guardian_halt_pending_and_origin_failopen.py)
  - Control (`h_offer < h_13`): `active=id/alice-v2, err=None`.
  - Regression (`h_offer == h_13 = 749600`): `st=None, err=ORIGIN_BINDING_INVALID` (`B_1` killed, permanently bricked).
- **Minimal Surgical Fix:** Change the height check on `T_offer` from `h_offer < h_13` to `h_offer <= h_13` (consistent with Bitcoin/Namecoin topological same-block spend validity since `T_rebind` explicitly spends `T_offer`), and document exact `T_offer` script constraints in `SPEC-04 §6`.

---

#### `H-04` — `D18-DEC-3` RBF Wipes `checkpoints_peaks[]` (Admitting Forged `checkpoints_root`) & Reorg Jump-By-1 Skips All Incremental Checks
- **Locations:** `tools/seallink_verifier.py:8181, 8216-8271, 8284-8291`; Spec: `SPEC-05 §6` (`D18-DEC-3`)
- **Root Cause & Exploit:**
  1. **4A (RBF wipes `checkpoints_peaks[]`):** On an honest RBF or 1-block reorg at a non-power-of-2 `seq` (e.g., `seq=4` replaced by `cp_4'`), `seallink_verifier.py:8284-8291` wipes `checkpoints_peaks` to `[]` in the updated `log-head`! On the very next checkpoint `cp_5`, because `ex_peaks` is empty (`[]`), the verifier skips RFC 9162 incremental peak verification completely, **ADMITTING and persisting an arbitrarily forged `checkpoints_root`** (`verdict=ADMIT, closures=0`).
  2. **4B (Reorg jump-by-1 bypass):** When a 1-block reorg simultaneously advances `seq` from `k` to `k+1` (e.g., `cp_2` reorged to `cp_2'` and verifier next sees `cp_3'`), the reorg branch (`8181, 8216-8271`) skips `prev_checkpoint_id`, `cumulative_entries_count`, AND `checkpoints_peaks[]` checks, admitting forged `prev_checkpoint_id`, forged `checkpoints_root`, and forged `cumulative_entries_count` (`999999`)!
- **PoC:** [`poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py`](poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py)
  - Control (no RBF, forged `cp_5`): `REFUSE/LOG_COMPROMISED`.
  - Exploit 4A (post-RBF forged `cp_5`): `peaks 2 -> 0`, `cp_5=ADMIT, closures=0`.
  - Exploit 4B (reorg jump-by-1 `cp_2 -> cp_3'`): `cp_3'=ADMIT, persisted_cum=999999`.
- **Minimal Surgical Fix:** Never wipe `checkpoints_peaks[]` to `[]` on RBF — either preserve the pre-RBF peaks from `seq - 1` (already known before `cp_seq` was appended) or require `prev_checkpoints_peaks` / full proof re-anchoring; on reorg jumps, verify `prev_checkpoint_id`, `cumulative_entries_count`, and RFC 9162 `checkpoints_root` against the reorg fork's ancestor checkpoints before updating `log-head`.

---

#### `H-05` — `D18-DEC-3` Unlimited Stateful Handovers Deadlock on Missed Terminal Window & Hybrid `verify_log_fraud` Failures
- **Locations:** `tools/seallink_verifier.py:7544-7628, 8392, 8547`; `schemas/log.schema.json:463-466`; Spec: `SPEC-05 §6` (`D18-DEC-3`)
- **Root Cause & Exploit:**
  1. **5A (65th+ stateful handover deadlock):** `D18-DEC-3` claims unlimited O(1) stateful handovers (`L_0 -> ... -> L_65`). However, `7544-7628` only trusts a persisted `log-head` if `terminal == True` was recorded for `L_i`. If a stateful verifier observed `L_64` at `seq=1` (non-terminal) and missed `L_64`'s terminal window before observing `L_65` (with `predecessor_chain=[L_64_term]`), it rejects `L_65` with `LOG_HANDOVER_INVALID` (`7544-7628`) — deadlocking any verifier that missed a single handover boundary after hop 64!
  2. **5B (Hybrid `verify_log_fraud` `L8392` break & stateful `rec_b_inclusion` `L8547`):** In `verify_log_fraud`, line `8392` breaks out of the `predecessor_chain` loop prematurely on a hybrid `predecessor_chain + journal` handover, refusing a valid Mode 1 fraud proof with `CHAIN_FRAME_INVALID` (`closures=0`), while `8547` fails stateful `rec_b_inclusion` validation.
  3. **5C (Cross-handover Mode 3 schema trap):** `schemas/log.schema.json:463-466` forbids `predecessor_chain` / cross-handover fields needed for Mode 3 across a handover boundary, causing valid cross-handover Mode 3 fraud payloads to fail schema validation (`WIRE_MEMBER`).
- **PoC:** [`poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py`](poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py)
  - 5A: Control (`L_64` terminal in journal) -> `ADMIT`; Missed terminal (`L_64` non-terminal in journal + `pred_chain=[L_64_term]`) -> `REFUSE/LOG_HANDOVER_INVALID`.
  - 5B: Hybrid `verify_log_fraud` -> `REFUSE/CHAIN_FRAME_INVALID, closures=0`.
- **Minimal Surgical Fix:** Allow `verify_log_checkpoint` to advance a stored non-terminal `L_i` head to `L_i_term` supplied in `predecessor_chain` (verifying `L_i -> L_i_term` continuity against `ex_head`) before anchoring `L_{i+1}`; remove the premature break in `verify_log_fraud:8392`; extend `schemas/log.schema.json` to permit cross-handover Mode 3 proofs.

---

#### `H-06` — Residual `H-07` Asymmetric `_step_budget` Exhaustion (`ex_head=None`) & Residual `H-06` Cousin (`WIRE_DUPLICATE` Fraud Immunization)
- **Locations:** `tools/seallink_verifier.py:7897-7917, 8339-8347, 8471, 8511-8528`
- **Root Cause & Exploit:**
  1. **6A (`verify_log_fraud:8471` hardcodes `ex_head=None` + decoy `0x14` inputs):** Even when a stateful verifier already persisted `cp_k` in `journal`, `verify_log_fraud:8471` invokes `_walk_0x14_ancestor_chain` with `ex_head=None`, forcing a full walk back to `seq=1` (and burning `_step_budget` on decoy `0x14` inputs at `7897-7917`). A log operator with `> max_total_0x14_steps` checkpoints can keep serving normal `verify_log_checkpoint` calls (which short-circuit at `ex_head`) while **immunizing the log against `verify_log_fraud`** (`REFUSE/CHAIN_FRAME_INVALID`, `closures=0`).
  2. **6B (`WIRE_DUPLICATE` / `CHAIN_SCRIPT_UNSUPPORTED` / `WARD_AUTONOMOUS_FORBIDDEN` fraud immunization):** While `draft.18` fixed `NAME_WRITER_UNVERIFIED` (`draft.17 H-06`), an attacker who injects an intermediate name update containing a case-fold alias (`{"Link": {}, "link": {...}}` -> `WIRE_DUPLICATE`) before equivocating causes `verify_log_fraud` (`8339-8347, 8511-8528`) to abort with `WIRE_DUPLICATE` (`closures=0`), immunizing Mode 2c/3 fraud proofs while live verification still admits the log!
- **PoC:** [`poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py`](poc_06_0x14_peaks_rbf_handover_deadlock_and_fraud.py)
  - 6A: Normal `verify_log_checkpoint` with `budget=2` -> `ADMIT`; `verify_log_fraud` on SAME journal -> `REFUSE/CHAIN_FRAME_INVALID, closures=0`.
  - 6B: Intermediate `{"Link":{},"link":{...}}` update -> `verify_log_fraud` -> `REFUSE/WIRE_DUPLICATE, closures=0`.
- **Minimal Surgical Fix:** Pass the journal's `ex_head` (and memoize shared ancestry) inside `verify_log_fraud:8471`; use historical key lookup tolerant of non-key-bearing/malformed intermediate updates (matching `resolve_name` semantics) in `verify_log_fraud`.

---

#### `H-07` — `D18-DEC-7B` `verify_assent` Admits Inverted (`expires_at <= issued_at`) Negative-Lifetime Assents
- **Locations:** `tools/seallink_verifier.py:6894-6902`; Spec: `SPEC-05` (`D18-DEC-7B`)
- **Root Cause & Exploit:** `D18-DEC-7B` replaced `chain.now` with `MTP(11)` + `block_time_lag_slack_seconds` in `verify_assent`:
  ```python
  if ap["expires_at"] - ap["issued_at"] > max_lifetime: ...
  if ref_t < ap["issued_at"] - slack or ref_t >= ap["expires_at"] + slack: ...
  ```
  Because it omitted `ap["expires_at"] <= ap["issued_at"]`, an inverted assent with `issued_at = ref_t + 100` and `expires_at = ref_t - 100` has negative difference `-200 <= max_lifetime` AND satisfies both `ref_t >= issued_at - 7200` and `ref_t < expires_at + 7200` -> **`ADMIT`**!
- **PoC:** [`poc_07_journal_preauth_assent_qkey_and_migration.py`](poc_07_journal_preauth_assent_qkey_and_migration.py)
  - Control (too-long lifetime): `REFUSE/INVOKE_TIME_INVALID`.
  - Exploit (`issued_at > expires_at`, lifetime `-200s`): `verdict=ADMIT`!
- **Minimal Surgical Fix:** Add `if ap["expires_at"] <= ap["issued_at"]: return VerifierResult("REFUSE", "INVOKE_TIME_INVALID")` immediately before the `max_lifetime` check at `seallink_verifier.py:6894`.

---

#### `H-08` — Residual `draft.17 H-12`: Pre-Auth `FencedJournal` & External CAS Witness Mutations Across 4 Entrypoints
- **Locations:** `tools/seallink_verifier.py:10302, 10366, 10876, 11006, 12526, 13538, 13563, 13897`
- **Root Cause & Exploit:** Unauthenticated callers presenting forged envelopes can force durable `FencedJournal` writes AND advance the external CAS witness `pos` BEFORE signature authentication:
  - **8A (`admit_and_reserve:11006 -> 10876` & `verify_session_open:12526 -> 10876`):** A forged grant (invalid issuer signature) with a valid recipient manifest writes a `manifest-head` entry into `journal` and advances external CAS `pos` (`0 -> 1`) before refusing `WIRE_SIGNATURE`.
  - **8B (`verify_federation_disclosure:13897`):** A forged grant (invalid issuer signature) referencing ANY spent UTXO on-chain writes a `SEAL_SPENT` closure into `journal` and advances external CAS `pos` (`0 -> 1`) before refusing `SEAL_SPENT`.
  - **8C (`verify_migration(mode="stage"):13538`):** A forged migration (invalid `source_executor` signature) referencing a terminated origin writes a `SUBJECT_ENDED` closure into `journal` and advances external CAS `pos` (`0 -> 1`) before checking the migration signature.
  - **8D (`verify_member_entry_proof:10366` / `verify_cert_entry_proof:10302`):** A forged entry proof (invalid SMT root/proof) still writes a `manifest-head` entry into `journal` and advances external CAS `pos` (`0 -> 1`) before refusing `MANIFEST_MISMATCH`.
- **PoC:** [`poc_07_journal_preauth_assent_qkey_and_migration.py`](poc_07_journal_preauth_assent_qkey_and_migration.py) (all 4 sub-attacks verified: every unauthenticated forged call advances `ew["pos"]` `0 -> 1` and mutates `journal`).
- **Minimal Surgical Fix:** Pass `journal=None` (or buffer closures/manifest-head updates in a staging list) during pre-signature resolution on all 4 entrypoints, committing to `FencedJournal` and advancing the external CAS witness strictly AFTER cryptographic authentication of the presented object succeeds.

---

#### `H-09` — Residual `draft.17 M-08`: `_normalize_qkey` `|` Separator Collision in `FencedJournal.from_dict`
- **Locations:** `tools/seallink_verifier.py:683-691, 892-899`
- **Root Cause & Exploit:** `FencedJournal.from_dict` deserializes quota ledger keys via `_normalize_qkey`, which splits string keys on `"|"`. Because `resource` and `unit` strings are allowed to contain `"|"`, two completely distinct quota tuples — e.g., `(gid, "own", "rate", "a|b", "c", "term", "term")` and `(gid, "own", "rate", "a", "b|c", "term", "term")` — serialize to the **identical** string key and collide during `from_dict` restoration, collapsing/corrupting independent quota buckets (`2 distinct quotas -> 1 collided entry`)!
- **PoC:** [`poc_07_journal_preauth_assent_qkey_and_migration.py`](poc_07_journal_preauth_assent_qkey_and_migration.py)
  - Live `journal.quotas` holds 2 distinct entries (`res="a|b", unit="c"` = `50`; `res="a", unit="b|c"` = `70`); after `to_dict -> from_dict` round-trip, `restored_len=1`, collapsing both quotas into a single bucket!
- **Minimal Surgical Fix:** Serialize quota ledger keys as length-prefixed or JCS JSON arrays (e.g., `sl.jcs_encode(list(qkey)).decode("utf-8")`) instead of raw `"|".join(...)`, and parse via `json.loads` in `_normalize_qkey`.

---

#### `H-10` — `D18-DEC-4` `0x02` `is_batch_sib_linkage` Bypass, `h_T < a_h` Same-Block Funding Bypass, & Adapter False Refusal Regression
- **Locations:** `tools/seallink_verifier.py:12810-12833`; `tools/nc_rpc_adapter.py:1057-1078`; Spec: `SPEC-02`, `SPEC-03` (`D18-DEC-4`)
- **Root Cause & Exploit:**
  1. **10A (`0x02` `is_batch_sib_linkage` unchecked bypass):** For `0x02` issuance frames, `seallink_verifier.py:12810-12818` exempts ANY non-linkage input spending `F:v` (`v >= 1`, where `F:(v-1)` exists) from the `D18-DEC-4` strict `ph_i < a_h` prior-block funding requirement without checking that `F` is actually an authenticated batch sibling or checking `F`'s own parents! An attacker funding a `0x02` issuance in the **same block** via `F:1` (with `F`'s parent missing) bypasses `D18-DEC-4` completely (`ADMIT`, whereas `F:0` is refused `CHAIN_TX_CONSTRUCTION`).
  2. **10B (`h_T < a_h` bypass):** If the seal creation tx `T` confirms at `h_T < a_h`, `seallink_verifier.py` never checks that `T`'s own funding inputs confirmed strictly before `h_T`, allowing same-block unconfirmed-origin funding of `T` (`ADMIT`).
  3. **10C (`ColdNamecoinObserver` false refusal regression):** Because `nc_rpc_adapter.py:1057-1078` does not fetch `vout - 1` sibling outputs into stub `outputs` dicts for `0x02` batch prevouts, honest `0x02` batched issuances fail `chain.get_output(prev_txid, pv_i - 1) is not None` and are falsely refused `CHAIN_TX_CONSTRUCTION`!
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py)
  - Control (`0x02` spend `F:0` at `h == a_h`): `REFUSE/CHAIN_TX_CONSTRUCTION`.
  - Exploit 10A (`0x02` spend `F:1`, `F` parent missing): `ADMIT`.
  - Exploit 10B (seal `T` funded at `h_T < a_h`): `ADMIT`.
  - Regression 10C (honest `0x02` with adapter stub): `REFUSE/CHAIN_TX_CONSTRUCTION`.
- **Minimal Surgical Fix:** Require `is_batch_sib_linkage` to verify `F` is a `0x02` / SealLink batch linkage tx whose own funding inputs confirmed `< a_h` (or verify recursively up to a confirmed prior-block UTXO); enforce `ph < h_T` on `T`'s non-linkage funding inputs; ensure `nc_rpc_adapter.py` populates all outputs of fetched batch sibling transactions.

---

#### `H-11` — Witness Profile `W` P2WSH `witnessScript` Unvalidated (`OP_DROP OP_1` Anyone-Can-Spend Bypass)
- **Locations:** `tools/seallink_verifier.py:2228-2248`; Spec: `SPEC-02 §3` (Witness Profile `W`)
- **Root Cause & Exploit:** `_tx_satisfies_witness_w` validates only that `wit[:-1]` contains strict-DER-shaped signatures / small push items and that `SHA256(wit[-1])` matches the P2WSH prevout `scriptPubKey`, **without inspecting the `witnessScript` (`wit[-1]`) itself**! A standard-relayed P2WSH script `OP_DROP OP_1` (`0x7551`) paired with a dummy DER signature + `0x01` sighash byte passes `_tx_satisfies_witness_w` (`True`) with **ZERO `OP_CHECKSIG` opcodes**, allowing anyone-can-spend / unauthenticated transactions to satisfy Witness Profile `W`!
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py)
  - Control (empty sig item): `False`.
  - Exploit (`OP_DROP OP_1` + dummy DER+`0x01`): `True` (ZERO `OP_CHECKSIG`).
- **Minimal Surgical Fix:** Restrict `wit[-1]` in `_tx_satisfies_witness_w` to an explicit compiled SealLink script template allowlist (matching `compile_script_policy` — standard P2WSH `k-of-n OP_CHECKMULTISIG`, single-key `OP_CHECKSIG`, or exact `branch` / `csv` templates) and require every non-control stack item to be consumed by an `OP_CHECKSIG*` opcode.

---

#### `H-12` — FIDO2 `allowed_origins` Short-Circuit & `verify_auth_challenge` / `verify_auth_upgrade` Missing `_rp_id_matches_service`
- **Locations:** `tools/seallink_ref.py:1540-1548`; `tools/seallink_verifier.py:3638-3654, 3820-3835`; Spec: `SPEC-01 §5`
- **Root Cause & Exploit:**
  1. **12A (`allowed_origins` short-circuit):** In `seallink_ref.py:1540-1548`, if `origin in allowed_origins`, the function returns `True` IMMEDIATELY, bypassing **both** the `expected_hosts` check AND the `rp_id` registrable-domain suffix check! A multi-tenant verifier configuring `allowed_fido2_origins` for two apps (`app1.example.com`, `app2.example.com`) allows an assertion minted for `app2.example.com` (or even an unrelated RP `other-rp.org` in the allowlist) to authenticate against `app1.example.com` (`cross_svc=True, cross_rp=True`).
  2. **12B (`verify_auth_challenge` & `verify_auth_upgrade` skip `_rp_id_matches_service`):** Both functions fall back to `expected_hosts = frozenset({eff_exp_rp})` without verifying that `eff_exp_rp` matches `service_id`, allowing a challenge bound to `service_id="other.org"` to **ADMIT** a FIDO2 assertion minted for `example.com`!
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py)
  - Control (no allowlist, `app2` vs `app1`): `False`.
  - 12A Exploit: `cross_svc=True, cross_rp=True`.
  - 12B Exploit (`service_id=other.org` with `example.com`): `verdict=ADMIT`.
- **Minimal Surgical Fix:** Require `allowed_origins` to be an **intersection** (never a bypass!) with `expected_hosts` AND WebAuthn `rp_id` suffix matching (except explicit native-app non-HTTP schemes like `android:apk-key-hash:...` when explicitly opted in); enforce `_rp_id_matches_service(eff_exp_rp, service_id)` in both `verify_auth_challenge` and `verify_auth_upgrade`.

---

#### `H-13` — `NameValue` `nostr.relays` Runtime SSRF Bypass & `nostr:` NIP-19 Malformed TLV Acceptance
- **Locations:** `tools/seallink_verifier.py:2473-2494, 9815-9823`; `tools/seallink_ref.py:4496-4524`; Spec: `SPEC-01 §7`, `SPEC-02 §2.1`
- **Root Cause & Exploit:**
  1. **13A (`NameValue` `nostr.relays` runtime SSRF):** Although `sl.validate_relay_uri` correctly rejects `wss://127.0.0.1:8080`, `wss://169.254.169.254/latest`, and `wss://[::1]`, `Tier1Verifier._parse_update_value` (`2473-2494`) relies solely on JSON Schema's `RelayUri` regex (which only checks `^wss://...`) and NEVER calls `sl.validate_relay_uri` on `nostr.relays`! Malicious on-chain name updates inject loopback and cloud metadata relay URLs directly into parsed `NameValue` records (`err=None`).
  2. **13B (`nostr:` NIP-19 TLV validation gaps):** `_validate_nostr_nip19` (`4496-4524`) validates Type-1 relay URLs, but completely omits length checks on Type 0 (`nprofile`/`nevent` require 32B, `naddr` requires valid UTF-8 `d`-tag), Type 2 (32B author pubkey, mandatory for `naddr`), and Type 3 (4B uint32 kind, mandatory for `naddr`). Malformed `nostr:nprofile1...` (0B pubkey), `nostr:nevent1...` (1B id/author/kind), and `nostr:naddr1...` (invalid UTF-8 + missing author/kind) all pass `validate_locator_uri` (`True`).
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py)
  - 13A: Control `validate_relay_uri("wss://127.0.0.1:8080") == False`; `_parse_update_value` -> `err=None, relays=['wss://127.0.0.1:8080', 'wss://169.254.169.254/latest', 'wss://[::1]']`.
  - 13B: Control bad relay TLV -> `False`; `nprofile_0B=True, nevent_1B=True, naddr_nonutf8=True`.
- **Minimal Surgical Fix:** Call `sl.validate_relay_uri(u)` for every relay URL in `val_obj["nostr"]["relays"]` inside `_parse_update_value`; enforce exact NIP-19 TLV lengths, UTF-8 decoding for `naddr` Type 0, and mandatory Type 0/2/3 presence per HRP in `_validate_nostr_nip19`.

---

#### `H-14` — `ColdNamecoinObserver` Permanent `CHAIN_UNHEALTHY` Brick on Any `0x14` Log at `seq >= 259` & Mempool RBF False `SEAL_SPENT` Race
- **Locations:** `tools/nc_rpc_adapter.py:342, 941-968, 1004-1006, 1601-1602, 1788-1813`
- **Root Cause & Exploit:**
  1. **14A (Permanent `0x14` liveness brick at `seq >= 259`):** `ColdNamecoinObserver` defaults to `max_spend_hops=257` (`nc_rpc_adapter.py:342`), whereas `Tier1Verifier` allows `0x14` logs up to `4096` checkpoints per handover (`SPEC-05 §6`). Once ANY `0x14` log reaches `seq >= 259`, `_collect_spend_chain` hits `max_spend_hops` and sets `node_reachable=False` (`1788-1813`), **permanently bricking cold verification** of that log with `CHAIN_UNHEALTHY`!
  2. **14B (`_find_spender_cold` mempool RBF race -> false `SEAL_SPENT`):** In `_find_spender_cold` (`941-968, 1004-1006`), if a mempool tx spending a seal is replaced via RBF between `getrawmempool` and `getrawtransaction` (returning `-5`) while a concurrent `gettxout` snapshot transiently misses or before re-sync, the observer returns `(spender=None, absent_from_utxo=True)`, causing `Tier1Verifier` to permanently record a false **`SEAL_SPENT` closure**!
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py)
  - 14A Control (`seq=10`): `node_reachable=True`; Brick (`seq=260`): `node_reachable=False`.
  - 14B Exploit (mempool RBF race): `spender=None, absent_from_utxo=True`.
- **Minimal Surgical Fix:** Align `0x14` checkpoint spend-walk limit with `max_total_0x14_steps` (`4096`) or anchor walks at the verifier's persisted `ex_head` txid; on a `-5` error during mempool tx inspection in `_find_spender_cold`, re-check `gettxout(..., include_mempool=False)` and retry/fail closed (`CHAIN_UNHEALTHY`) rather than asserting `absent_from_utxo=True` without a confirmed UTXO absence proof.

---

#### `H-15` — `D18-B13` CI/Deploy Tag Isolation Bypass, Release Tag-Mutation TOCTOU, & Semver Sort Inversion
- **Locations:**
  - `.github/workflows/deploy-site.yml:8, 49, 63, 94, 100`
  - `.github/workflows/release.yml:148, 171-182`
  - `tools/build_site.py:56-62`
- **Root Cause & Exploit:**
  1. **15A (`deploy-site.yml` tag isolation bypass):** Although `deploy-site.yml:49` extracts `tools/build_site.py` from `origin/main` to isolate tag execution (`D18-B13`), line `94` executes `python3 tools/speclint.py --require-jsonschema` directly from the **checked-out tag** *before* line `100` runs `${RUNNER_TEMP}/build_site.py` — AND `${RUNNER_TEMP}/build_site.py:56-62` dynamically loads and executes `<root>/tools/build_bundle.py` via `spec.loader.exec_module(mod)` from the untrusted tag tree!
  2. **15B (`release.yml` tag-mutation TOCTOU):** `release.yml:148` invokes `gh release create "${TAG}"` without `--target "${{ needs.lint.outputs.tag_commit }}"`, and `release.yml:177-180` invokes `deploy-site.yml` passing only `version: ${{ github.ref_name }}` (omitting `tag_commit`). A tag force-push between `lint` and `publish`/`deploy_site` swaps the published release target and deployed site content.
  3. **15C (Git semver tag sort inversion):** `deploy-site.yml:63` runs `git tag --list 'v*' --sort=-v:refname` without `-c versionsort.suffix=-`. In Git, `v1.0.0-draft.18` sorts **strictly higher** than `v1.0.0`! When `v1.0.0` is released, automated deploys will silently select `v1.0.0-draft.18` as the latest live site version!
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py)
  - 15A: `speclint.py` at offset `3886` < staged `build_site.py` at offset `4099`; `exec_module` on `root / "tools" / "build_bundle.py"` confirmed.
  - 15B: `gh release create` lacks `--target`; `deploy_site` lacks `tag_commit`.
  - 15C: Empirical `git tag` test -> buggy sort returns `v1.0.0-draft.18`; with `-c versionsort.suffix=-` returns `v1.0.0`.
- **Minimal Surgical Fix:** Extract `speclint.py` and `build_bundle.py` from `origin/main` into `${RUNNER_TEMP}` alongside `build_site.py` (never `exec_module` from untrusted `--root`); pass `--target "${{ needs.lint.outputs.tag_commit }}"` to `gh release create` and pass + verify `tag_commit` in `deploy-site.yml`; add `-c versionsort.suffix=-` to `git tag --list`.

---

### MEDIUM Findings (`M-01` – `M-10`)

#### `M-01` — Raw `bytes` `origin_bundle` Mishandled in `guardian_records`, `guardian_assents`, `roster_records`, & `_pick_origin_bundle_for_oid`
- **Locations:** `tools/seallink_verifier.py:3025-3048, 6398-6435`; Spec: `SPEC-01 §4`
- **Root Cause & Exploit:** Passing raw canonical UTF-8 `bytes` for `guardian_records` (or `guardian_assents`/`roster_records`) causes `verify_origin_and_status` to classify an active guardian slot as `contested_burned` (vs `active` when passed as a `dict`), and `_pick_origin_bundle_for_oid` returns `None` whenever `origin_bundle` is raw `bytes`.
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (`guardian_records: dict->active, raw_bytes->contested_burned; _pick_origin_bundle_for_oid(bytes)->None`).
- **Minimal Surgical Fix:** Normalize raw `bytes` via `_verify_object_wire` / `jcs_validate` uniformly inside `_pick_origin_bundle_for_oid` and all sub-arrays (`guardian_records`, `guardian_assents`, `roster_records`).

#### `M-02` — `0x0e` CSV BIP-68 Validation Omits `version >= 2` & `uint32` `nSequence` Bounds
- **Locations:** `tools/seallink_verifier.py` (CSV `0x0e` check); Spec: `SPEC-04` / BIP-68
- **Root Cause & Exploit:** `0x0e` CSV enforcement checks the BIP-68 disable flag (bit 31) and relative delay value, but accepts `tx.version == 1` (where BIP-68 is NOT enforced by consensus!), negative `nSequence`, and `nSequence > 0xFFFFFFFF`.
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (`control(bit31)=False, version=1->True, neg_seq->True, >u32_seq->True`).
- **Minimal Surgical Fix:** Enforce `isinstance(tx.get("version"), int) and tx["version"] >= 2` and `0 <= nseq <= 0xFFFFFFFF` alongside bit-31/type/mask checks.

#### `M-03` — `0x14` `prev_hint_env` Downgrades `LOG_COMPROMISED`, Unvalidated `checkpoints_peaks[]` Bagging Causes False Closures, & Refusal Code Swallowing
- **Locations:** `tools/seallink_verifier.py:8090, 9353-9357, 11922`
- **Root Cause & Exploit:**
  - **3A (`prev_hint_env` downgrade):** Direct `verify_log_checkpoint(cp2_bad)` refuses `LOG_COMPROMISED` and writes `1` closure, whereas calling `verify_notary_act` with `log_ctx` hits line `8090` before `8181` and downgrades the same tampered checkpoint to non-closing `CHAIN_FRAME_INVALID` (`closures=0`).
  - **3B (Unvalidated `checkpoints_peaks[]` bagging):** `FencedJournal.append("log-head", ...)` accepts schema-valid `checkpoints_peaks[]` whose RFC 9162 bagging does not match `checkpoints_root`, causing the next **honest** checkpoint `cp_3` to falsely close the log as `LOG_COMPROMISED`!
  - **3C (Refusal code swallowing):** `verify_artifact_ticket:9357` swallows `CHAIN_MISMATCH` from `verify_release` into `TICKET_PROOF_INVALID` (and `verify_invocation:11922` swallows `JOURNAL_FENCED`/`CHAIN_MISMATCH` from `verify_notary_act` into `NOTARY_REQUIRED`).
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (3A, 3B, 3C all reproduced).
- **Minimal Surgical Fix:** Check journal equivocation before `prev_hint_env` validation; validate `rfc9162_bag_peaks(peaks) == checkpoints_root` inside `FencedJournal.append("log-head")` & `from_dict`; preserve `CHAIN_MISMATCH` and `JOURNAL_*` refusal codes in `verify_artifact_ticket:9353` and `verify_invocation:11922`.

#### `M-04` — Closing-Bracket `rebracket_tip.now` Clock Bypass & Missing 72h (`259200`s) `holder_assent` Window in `verify_migration`
- **Locations:** `tools/seallink_verifier.py:10422, 13697-13698` (and sibling `chain.now` checks across 7 entrypoints); Spec: `SPEC-07`
- **Root Cause & Exploit:**
  - **4A (`rebracket_tip.now` ignored):** `verify_statement:10422` (and 6 sibling entrypoints) checks only opening `chain.now`, ignoring `rebracket_tip.now`: a statement expired at `now + 50` (before closing bracket `rebracket_tip.now = now + 100`) is **ADMITTED**.
  - **4B (10-year `holder_assent`):** `verify_migration:13697-13698` never enforces the `SPEC-07` 72-hour (`259200`s) lifetime cap (nor `D18-DEC-7B` `MTP(11)` freshness), admitting a 10-year (`315,360,000`s) `holder_assent`!
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (`M-04A: ADMIT`, `M-04B: ADMIT`).
- **Minimal Surgical Fix:** Enforce expiry against `max(chain.now, rebracket_tip["now"])` when `rebracket_tip` is present; delegate `verify_migration` `holder_assent` freshness validation to `verify_assent` (enforcing `0 < expires_at - issued_at <= 259200` and `MTP(11)` slack).

#### `M-05` — `FencedJournal` Local Fencing Self-Heal, `extend` Stale Token Leak, `session_token_map` Reopen Hijack, & `settlement` Closure Overwrite
- **Locations:** `tools/seallink_verifier.py:1138-1230`
- **Root Cause & Exploit:**
  - **5A:** Calling `append()` without `external_witness` overwrites `witness_pos` (e.g., `999 -> 1`) and silently heals a `JOURNAL_LOST` / `write_token_active=False` journal.
  - **5B:** `session-state` `op="extend"` with a rotated `token_sha256` (`t2`) followed by `op="close"` closes `t2` while leaving original `t1` permanently open (`t1_closed=False, t2_closed=True`).
  - **5C:** `replay_persisted_entries` with attacker-controlled `session_token_map={sid_a: tv}` reopens a closed victim token `tv` (`victim_closed=False`) while passing `check_continuity() == None`.
  - **5D:** `append("settlement", single_use_consumed=True)` overwrites a prior `GRANT_CLOSED` closure cause with `SINGLE_USE_CONSUMED`.
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (5A–5D all reproduced).
- **Minimal Surgical Fix:** Run `check_continuity()` at the top of `append()` even when `external_witness is None`; close ALL tokens associated with `session_id` on `op="close"`; forbid `session_token_map` from remapping an already-seen/closed `token_sha256` to a different `session_id`; use `setdefault` (never overwrite an existing closure) on settlement single-use closures.

#### `M-06` — Tier-2 SPV Continuation Page Never Binds `name` or `registration`
- **Locations:** `tools/seallink_verifier.py` (`verify_tier2_name_history_page` continuation branch); Spec: `SPEC-02` (`D18-DEC-5`)
- **Root Cause & Exploit:** On continuation pages (`expected_cursor is not None`), `verify_tier2_name_history_page` verifies the cursor chain against `owner_policy`/`txid`/`vout` but never verifies that `page.name` or `page.registration` matches the cursor/previous page, allowing a presenter to swap `name="id/victim-bob"` with a forged `registration` and receive `verdict=ADMIT, returned_name="id/victim-bob"` bound to Alice's `final_owner_policy`!
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py) (`verdict=ADMIT, returned_name=id/victim-bob, pol_matches_alice=True`).
- **Minimal Surgical Fix:** Include `name` and `registration` in `expected_cursor` and verify exact equality on every continuation page (`TICKET_PROOF_INVALID` on mismatch).

#### `M-07` — `ColdNamecoinObserver` Silently Swallows `getblockhash` Timeout & Misclassifies HTTP 404 as RPC `-5`
- **Locations:** `tools/nc_rpc_adapter.py` (`_get_active_blockhash`, `_rpc_call`)
- **Root Cause & Exploit:** `_get_active_blockhash` swallows `RuntimeError` timeouts and drops the target tx from `cv["txs"]` while still returning `node_reachable=True` (silent missing-evidence fail-open), and `_rpc_call` misclassifies HTTP 404 transport/proxy errors as Namecoin RPC `-5` (`not found`).
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py) (`M-07A: node_reachable=True, target_tx_present=False`; `M-07B: http_404_as_not_found=True`).
- **Minimal Surgical Fix:** Propagate transport/timeout errors from `_get_active_blockhash` to set `node_reachable=False`; treat HTTP 404 without a valid JSON-RPC `-5` body as a fatal transport error (`CHAIN_UNHEALTHY`).

#### `M-08` — FIDO2 Bare `localhost` HTTP Downgrade, Step 1 Native Origin Rejection Before `executor_cfg`, & `clientDataJSON` I-JSON `> 2^53 - 1`
- **Locations:** `tools/seallink_ref.py:1530-1565`; `tools/seallink_verifier.py` (Step 1 wire check vs `executor_cfg.allowed_fido2_origins`)
- **Root Cause & Exploit:**
  - **8A:** Bare `expected_rp_id="localhost"` accepts plaintext `http://localhost` (downgradeable over cleartext HTTP).
  - **8B:** Step 1 `_verify_object_wire` validates FIDO2 origin syntax *before* `executor_cfg.allowed_fido2_origins` is passed, unconditionally rejecting native app origins (`android:apk-key-hash:...`) with `WIRE_SIGNATURE` and breaking the documented native-app allowlist feature.
  - **8C:** `_parse_fido2_client_data` rejects `10^400` (`inf`) but admits I-JSON-violating integers `> 2^53 - 1` (e.g., `2^53 + 1`) in `clientDataJSON` (`verdict=ADMIT`).
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py) (M-08A, M-08B, M-08C all reproduced).
- **Minimal Surgical Fix:** Require `https://` unless an explicit dev-mode flag allows `http://localhost`; defer/pass `allowed_origins` into Step 1 or enforce origin matching strictly in the service-context verification step; reject integers outside `[-(2^53 - 1), 2^53 - 1]` in `_parse_fido2_client_data`.

#### `M-09` — Tier-1 `_parse_update_value` Rejects `OP_0` Empty Value `""` & Non-Global RFC 6890 / mDNS-Private Host SSRF Gaps
- **Locations:** `tools/seallink_verifier.py:2473-2494`; `tools/seallink_ref.py:4380-4484`; Spec: `SPEC-01 §7`, `SPEC-02 §2.1`
- **Root Cause & Exploit:**
  - **9A:** `SPEC-02 §2.1` and Tier-2 treat an `OP_0` empty name value (`""`) as empty object `{}`, but Tier-1 `_parse_update_value` rejects it with `NAME_VALUE_INVALID` (Tier-1/Tier-2 consensus divergence).
  - **9B:** `is_public_locator_host` omits RFC 6890 non-global ranges (`5f00::/16` SRv6, `192.88.99.0/24` 6to4 relay, `2001:20::/28` ORCHIDv2) and private-use DNS suffixes (`.internal`, `.local`, `.home.arpa`), admitting `https://metadata.google.internal/computeMetadata/v1/` and `https://printer.local/admin`.
- **PoC:** [`poc_08_witness_w_dec4_fido2_and_ssrf.py`](poc_08_witness_w_dec4_fido2_and_ssrf.py) (M-09A, M-09B reproduced).
- **Minimal Surgical Fix:** Map `parsed["value"] == ""` to `{}` in `_parse_update_value`; add `ip.is_global` (plus explicit RFC 6890 deny prefixes) and reject `.local`, `.internal`, `.home.arpa`, `.corp`, `.lan` suffixes in `is_public_locator_host`.

#### `M-10` — `tools/mutation_audit.py` Structural AST Blind Spots & `AssertionError` Misclassification Behind 100.0% Bar
- **Locations:** `tools/mutation_audit.py:107-157, 241, 274-293, 414, 560`
- **Root Cause & Exploit:** Despite advertising a `3499/3499 (100.0%)` strict-semantic mutation kill bar in `release.yml`, `mutation_audit.py`:
  - Completely skips security-critical `return None` guards (`seallink_ref.py:1393` CBOR duplicate numeric key guard; `seallink_verifier.py:2961` role allowlist guard),
  - Completely skips multi-operand boolean assignments (`seallink_verifier.py:12810-12818` `is_batch_sib_linkage`), and
  - Misclassifies internal production `AssertionError` crashes as `'semantic_fail'` (`560`) instead of `crash/error`!
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py) (`ref:1393 -> False`, `verifier:2961 -> False`, `verifier:12810 -> False`, `AssertionError -> 'semantic_fail'`).
- **Minimal Surgical Fix:** Include `return None` guards and boolean `Assign` RHS expressions in `enumerate_sites`; classify unhandled `AssertionError` tracebacks as `runtime_error` (never `semantic_fail`) unless explicitly raised by the test harness assertion wrapper.

---

### LOW Findings (`L-01` – `L-04`)

#### `L-01` — `CHANGELOG.md:14` vs `schemas/name-value.schema.json:7` `additionalProperties` Contradiction
- **Locations:** `CHANGELOG.md:14`, `schemas/name-value.schema.json:7`
- **Detail:** `CHANGELOG.md:14` claims `D18-DEC-5` enforced `"additionalProperties": false` on `schemas/name-value.schema.json`, while `schemas/name-value.schema.json:7` still declares `"additionalProperties": true` (intentionally per `SL-IDEN-002`).
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py).
- **Fix:** Correct `CHANGELOG.md:14` (or align schema if closure was truly intended — note `SL-IDEN-002` permits unknown owner keys).

#### `L-02` — Adult `person` Without `guardian_policy` Carrying `claims.majority_commitment` Fails `GUARDIAN_TRANSFER_PENDING`
- **Locations:** `tools/seallink_verifier.py:6076-6097`
- **Detail:** `emancipation_triggered = capacity_confirmed or majority_cutoff_reached` triggers `_check_emancipation_handover` even when `"guardian_policy" not in op`, rejecting an autonomous adult `person` who carries `majority_commitment` once `chain.now >= opened_majority` with `GUARDIAN_TRANSFER_PENDING`.
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py) (`st=None, err=GUARDIAN_TRANSFER_PENDING`).
- **Fix:** Gate `emancipation_triggered` on `"guardian_policy" in op`.

#### `L-03` — `tools/build_site.py` Protocol-Relative External Link Bypass (`//evil.com/path`)
- **Locations:** `tools/build_site.py:79-115`
- **Detail:** `_render_inline("[phish](//evil.com/path)", {})` emits `<a href="//evil.com/path">phish</a>` without `rel="noopener noreferrer"` (whereas `javascript:` is blocked).
- **PoC:** [`poc_09_adapter_spv_ci_and_mutation_audit.py`](poc_09_adapter_spv_ci_and_mutation_audit.py).
- **Fix:** Treat `href.startswith("//")` as external (or reject protocol-relative URLs in markdown rendering).

#### `L-04` — `FencedJournal.append("nonce")` Flat Scope Collision, `verify_statement:10585` Misleading `WIRE_SIGNATURE`, & Stale `PROFILE-artifact-v1.md:33` Heartbeat Prose
- **Locations:** `tools/seallink_verifier.py:1174, 10585`; `profiles/PROFILE-artifact-v1.md:33`
- **Detail:**
  - `FencedJournal.append("nonce")` stores `self.nonces[body["nonce"]]` ignoring `body["scope"]`, causing `"auth"` and `"owner-command"` nonces to collide in a flat dict (`poc_10`: `flat_collision=True`).
  - `verify_statement:10585` returns `WIRE_SIGNATURE` instead of `SERVICE_MIGRATION_INVALID` when `service.receipt_key` is missing on `migration-accept`/`migration-fence` (`poc_10`: `REFUSE/WIRE_SIGNATURE`).
  - `profiles/PROFILE-artifact-v1.md:33` still says `heartbeat_max_blocks unless terminal == true`, lagging `SPEC-05 §6:136,180` which exempts only permanent EOL without `handover_next_policy`.
- **PoC:** [`poc_10_medium_and_low_regressions.py`](poc_10_medium_and_low_regressions.py).
- **Fix:** Key `self.nonces` by `(body["scope"], body["nonce"])`; return `SERVICE_MIGRATION_INVALID` when `service.receipt_key` is missing; align `PROFILE-artifact-v1.md:33` prose with `SPEC-05 §6`.

---

## Dropped / Unconfirmed Hypotheses

The following hypotheses were adversarially tested and **explicitly dropped** after failing to reproduce or proving to be test-harness artifacts:

1. **`draft.17 poc_12::run_attack_3` (`0x01` missing-funding bypass):** Initially appeared to reproduce on `draft.18` ONLY because `rm.normalize_chain_fixture()` auto-synthesizes missing funding prevouts `< a_h`. Testing without post-mutation normalization confirmed `0x01` missing funding tx IS properly refused `CHAIN_TX_CONSTRUCTION` (while isolating the genuine `0x02` `is_batch_sib_linkage` & `h_T < a_h` bypasses in **`H-10`**).
2. **CBOR Tag 2/3 non-canonical / leading-zero / numeric duplicate / depth-17 / `2^64-1` container DoS:** Tested systematically against `seallink_ref.py`; canonical Tag 2/3 enforcement, depth-16 ceiling, int/float duplicate rejection, and length bounds all held cleanly.
3. **`D18-DEC-1` `FencedJournal` `chain_scope` `\x00` delimiter ambiguity:** Replaced by paired JCS `seallink-journal-init/1` + `seallink-journal-step/1` commitments; no canonicalization ambiguity or cross-chain collision reproduced.
4. **`draft.17 H-11` multi-branch reorg `removed_sets` rollback:** Verified across multi-branch reorg fixtures; `removed_sets` monotonicity held cleanly.
5. **`D18-B10` `ColdNamecoinObserver` stop-coin `delegate.groups[].ranges` 1-based ordinal off-by-one:** Tested boundary ordinals (`1`, `max`); 1-based indexing and range expansion matched `Tier1Verifier` cleanly.
6. **`D18-DEC-6` cross-label `migration-fence`/`migration-accept` mixing:** Label binding across `migration`, `inventory`, and holder manifest `providers[]` refused mismatches with `SERVICE_MIGRATION_INVALID` / `SERVICE_PROVIDER_UNBOUND`.
7. **`D18-DEC-2` exact-maturity same-block `0x10`/`0x0c` races under valid `B_2`:** Validated `Phase 2b` exact-maturity tie-breaking; same-block `0x10` cancellation took precedence cleanly when `B_2` was valid.
8. **`draft.17 H-04` forged `seq==1` `predecessor_terminal_denials_root`:** Verified cryptographically bound to the predecessor terminal checkpoint's `denials_root`.

---

## `VERIFIED — NO EXPLOIT FOUND` Inventory

Every hardened `draft.18` surface below was actively probed and held up cleanly against adversarial inputs:

- **`SPEC-01` Wire & Crypto:**
  - Strict `decode_opreturn` per-action byte lengths (`80B` strictly limited to `0x13` with `loc_type=0x00`; zero relaxation in `0x01..0x14`).
  - Deterministic RFC 8949 §4.2.1 CBOR parser: depth limit `<= 16`, Tag 2/3 canonical bignums (no leading zeros, no `< 2^64` Tag 2/3, no duplicate with int/float), numeric key duplicates (`{0, 0.0}`, `{+0.0, -0.0}`, `{-1, -1.0}`, f16/f32/f64).
  - `https://evil.localhost`, bare `host:port`, effective-port mismatch, IPv6 SIIT `::ffff:0:0:0/96`, `magnet:` `xt.*`/`mt`/`x.pe`, and `sftp://` query/fragment/backslash rejections.
- **`SPEC-02` Chain & Tier-2 SPV:**
  - `0x01` same-block funding ancestry rejection (`D18-DEC-4`).
  - Tier-2 SPV Page-1 pre-registration header bridge (`updates=[]` + `has_more=False` refusal without leaking `final_owner_policy`/`next_cursor`), `0x0b` `registration_height` lower-bound enforcement across pages, `parse_name_output` `> 1023B` refusal, `MTP(11)` short/mature windows, and AuxPoW verification.
  - `ColdNamecoinObserver`: `D18-B10` stop-coin `delegate.groups[].ranges` (1-based ordinal), `D18-B11` `name_history` lineage filtering, `pre_effect_recheck` `blocks`, pure mempool eviction race, and `D18-H13` mandatory `credible_utc_interval` default.
- **`SPEC-03`, `SPEC-05`, `SPEC-06`, `SPEC-07` Authz, Journal & Contracts:**
  - `D18-DEC-1` paired `seallink-journal-init/1` + `seallink-journal-step/1` and write-ahead local staging (`_staged_entry` discarded cleanly on CAS failure).
  - `removed_sets` monotonicity across multi-branch reorgs (`H-11`).
  - Depth-2 `parent_row_caps` narrowing and bearer/session R8.5 enforcement (`H-14`).
  - `D18-DEC-6` mandatory `label` enforcement across `migration`, `inventory`, and holder manifest `providers[]`, plus `verify_migration(mode="stage")` `dest_executor` authentication (`H-15`).
  - `verify_credential(eternal/log_tracked, name)` `0x0c` binding, `verify_set_entry` / `verify_member_entry_proof` `forbid_ward`, and `root-cancel` `override_id` scope key (`M-09`).
  - `verify_termination` confirmed `c_seal`, `arbiter_or_both` witness branch, and pubkey-disjoint `arbiter_signing_policy` (`H-16`).
- **`SPEC-04` Origin & `SPEC-05 §6` Logs:**
  - `B-02` trailing-space `0x0c` preimage poisoning rejection.
  - `H-04` `seq==1` `predecessor_terminal_denials_root` binding, `H-05` handover-terminal `heartbeat_max_blocks` enforcement in verifier code, `M-04` Mode 3 `seq_ib` adjacency, `D18-M03` release `provisional_revocations` issuer binding, and `0x04` eternal act veto non-discharge.
- **Site Build:**
  - `build_site.py` `--archive-tags`, HTML/XSS escaping, CSP header generation, and `&amp;amp;` double-encoding fixes.

---

## Reproduction Instructions

From the repository root at commit `4522c4baa63ca309034258e32f49db1fb4e2ef15` (or any audit commit adding only `audit-artifacts/`):

```bash
bash audit-artifacts/draft18-targeted-security/run_all.sh
```

Full captured execution transcript is preserved in [`repro.log`](repro.log) (`10/10 PoCs REPRODUCED AND PASSED (exit 0)`).
