# Surface N (+ X-05): Phase-2 results — SealLink `v1.0.0-draft.27` @ `bff3788`

*Sub-reviewer N results. The harness blocks subagent report files, so the lead auditor saved this condensed copy.*

**Method.**
- Every verdict comes from the unmodified `tools/` reference, run through `../_harness.py` or a `Tier1Verifier` configured the same way.
- Tier-2 material uses real regtest PoW headers from the pinned genesis, BIP-141 commitments, Merkle branches and BIP-143 witnesses, built with primitives from `tools/build_draft11_suite.py`.
- Class II spec-literal models replace exactly one reference predicate, in memory only.
- `run_all_N.py` runs every N script (about 20 s).

| ID | Class | Severity | Script |
| --- | --- | --- | --- |
| N-01 | II | HIGH | `poc_N-01_t2_witness_owner_binding.py` |
| N-02 | I | MEDIUM | `poc_N-02_t2_cross_page_fork_splice.py` |
| N-03 | I | MEDIUM | `poc_N-03_reorg_shifted_0x0b_brick.py` |
| N-04 | III | n/a | `check_N-04_inherited_owner_history.py` |
| N-05 | I | MEDIUM | `poc_N-05_cosigner_sighash_voids_0x0b.py` |
| N-06 | II | LOW | `poc_N-06_slnk_near_miss_recognition.py` |
| N-07 | III | n/a | `check_N-07_non_owner_frames_inert.py` |
| N-08 | III (documented root-of-trust boundary) | n/a | `check_N-08_owner_key_thief_backdated_0x0b.py` |
| N-09 | III (acknowledged Tier-2 prefix-only boundary) | n/a | `check_N-09_t2_tail_omission.py` |
| N-10 | I | LOW | `poc_N-10_uncapped_history_scan_cost.py` |
| N-11 | II | LOW | `poc_N-11_selector_malleation_sighash_extraction.py` |
| N-12 | I | LOW | `poc_N-12_reorg_collapses_batch_causality.py` |
| N-13 | II | LOW | inspection (no reference code path) |
| N-14 | III (LOW hardening) | n/a | `check_N-14_t2_fake_registration_unpinned.py` |
| N-15 … N-21 | III | n/a | inspection |
| N-22 | I | LOW | `poc_N-22_X-05_mempool_role_closure.py` |
| X-05 | III | n/a | `poc_N-22_X-05_mempool_role_closure.py` |
| N-NEW-1 | LOW (defeated by registration pin) | LOW | `check_N-NEW-1_t2_page_not_bound_to_queried_name.py` |

## Class I / II

**N-01 — Class II — HIGH.** Tier-2 `SegWitNameUpdateProof` check 7 (PROFILE-artifact-v1.md:84) only says each signature must "verify over its exact BIP-143 sighash".
- **Not stated:**
  - which policy keys the signatures must match;
  - how many signatures are required, and in what order;
  - NULLDUMMY;
  - that `witness[-1]`/pk hashes to the program.
- **Contrast:** Witness Profile W, SPEC-02:207-208, does state these.
- **Reference:** binds all of them (`tools/seallink_ref.py:4971-5006,:5057-5071`). It refuses all 7 forged-witness variants with `TICKET_PROOF_INVALID`.
- **Spec-literal model:** the reference with only those predicates relaxed to the step-7 text. It admits all 7 with `writer_verified=true`, which is owner-authorship forgery in Tier-2. None of the 223 published Tier-2 vectors would catch it.
- **Fix:** make check 7 require the exact consensus stack for `cur_owner_policy`, and add the 7 negative vectors.

**N-02 — Class I — MEDIUM.** Multi-page Tier-2 history is not bound into one chain.
- The `last_block_hash` binding applies only when `trusted_checkpoint == null or height >= headers[0].height` (PROFILE:68).
- Freshness is checked only on terminal pages (`:70`).
- **Result:**
  - Admitted: page 1 over a single stale fork block, followed by a page 2 of honest headers from the client's own later checkpoint. The client accepts a state that never existed on the honest chain.
  - Controls: the same fork as a single terminal page returns `CHAIN_TIP_STALE`; page 2 anchored before the fork returns `TICKET_PROOF_INVALID`.
- **Code:** `tools/seallink_verifier.py:17171-17174,:17445-17448`.
- **Fix:**
  - Carry the verified tip (hash, height, work) in the cursor, and require each continuation page to start at it or prove ancestry.
  - Never adopt a bridge page's `next_header_checkpoint` as trusted.

**N-03 — Class I — MEDIUM.** A 2-block reorg can re-mine an owner's `0x0b(h_c = tip)` below `h_c`.
- **Result:**
  - The frame then fails `h_c <= confirmed_height` (SPEC-02:271), and live resolution of the issuer becomes `CHAIN_FRAME_INVALID` permanently (SPEC-02:269; non-retryable).
  - A credential anchored just before the reorg flips from ADMIT to refused.
  - The hypothesised "forged items revive" part is refuted.
- **Code:** `tools/seallink_verifier.py:4445-4451`.
- **Fix:** treat `h_c > inclusion_height` as inert and retryable, or clamp it; add a wallet MUST `h_c <= tip − 6`.

**N-05 — Class I — MEDIUM.** On a multi-signer owner policy, one cosigner signing the mandated emergency rotation with `SIGHASH_ALL|ANYONECANPAY` (`0x81`) changes the outcome. `0x81` still commits to every output.
- **Effect:**
  - The rotation becomes a custody break (SPEC-02:153,:156).
  - The owner's follow-up `0x0b` becomes inert (`h_c < h_seg`), so credentials issued with the stolen key stay valid.
  - The owner's later credentials are refused `NAME_WRITER_UNVERIFIED`.
- **Control:** with every cosigner using `0x01`, the break applies.
- **Code:** `tools/seallink_verifier.py:3893-3896,:4052-4060,:4452-4454`.
- **Fix:** treat base type ALL (`0x01`/`0x81`) as authorizing, and/or add a wallet/PSBT MUST for `0x01`.

**N-06 — Class II — LOW.** "SLNK output" recognition is not defined beyond the canonical layout and the non-minimal PUSHDATA forms (SPEC-02:217,:270).
- **Result:** the reference ignores near-miss OP_RETURNs, while other spec-consistent recognizers brick the identity or void a `0x0b` as a duplicate.
- **Fix:** a normative recognizer, plus vectors.

**N-10 — Class I — LOW.** Historical scans continue past 16,384 updates, as SPEC-02:156 requires.
- **Cost:** about 0.48 ms per update, linear and uncapped (for example 9.6 s at 20,000 updates). The name holder must pay for every update.
- **Fix:** a cacheable per-registration index, or a documented fail-closed budget.

**N-11 — Class II — LOW.**
- **Gap:** the spec has no normative rule for which witness items supply `sighash_bytes` in name history; the selector rule exists only for Profile W (SPEC-02:208).
- **Effect:** a miner-malleated OP_IF selector flips a spec-literal adapter's authorship result.
- **Reference:** the adapter extracts signatures by template position (`tools/nc_rpc_adapter.py:152-163`).
- **Fix:** make template-position extraction normative; add `minItems: 1` to `sighash_bytes`.

**N-12 — Class I — LOW.** A reorg that re-mines `T_i` into the `0x02` anchor's own block turns an admitted batch grant into a non-retryable `CHAIN_TX_CONSTRUCTION` (SPEC-02:212).
- **Fix:** a depth rule for `T_i` relative to A, or accept same-block ordered linkage.

**N-13 — Class II — LOW.** The SPEC-03:208 clause on cancelling a trust-root override via an owner update defines no trigger, window or marker, and the reference implements only `root-cancel` statements.
- **Fix:** specify the clause precisely, or delete it.

**N-22 — Class I — LOW.** A mempool-observed `link.grant` rotation writes a durable `NAME_ROLE_CHANGED` closure (SPEC-03:44).
- **Effect:** if the rotation is RBF-replaced and never confirms, stateful verifiers keep refusing while fresh verifiers admit.
- **Fix:** keep mempool-derived role closures provisional until confirmation.

**N-NEW-1 — LOW.** `verify_tier2_name_history_page` has no expected-name input (`tools/seallink_verifier.py:16849-16864`), so an unpinned caller can be answered with a sibling name's genuine history.
- **Mitigation:** a registration pin defeats it.
- **Fix:** a mandatory expected name or registration.

## Class III (defended or documented)

- **N-04:** pre-sale owner-authored "pills" survive an authorized transfer, as specified (SPEC-02:156,:269; SPEC-05:112). Adoption note: legacy non-JCS owner values are permanent.
- **N-07:** non-owner frames are inert. Authorship is checked before frames are extracted (`tools/seallink_verifier.py:4424-4426`).
- **N-08:** a cold-owner-key thief's backdated `0x0b` is the documented root-of-trust boundary.
- **N-09:** Tier-2 tail omission is the acknowledged prefix-only boundary (PROFILE:102,:164; OPEN-QUESTIONS OQ-002).
- **N-14:** a fake registration on a fork is defeated by the registration pin that every spec consumer uses. Hardening: make the pin mandatory.
- **N-15:** Tier-1 and Tier-2 agree on `h_seg`. The rebind knob exists in both tiers.
- **N-16:** strict `log_root_height < h_seg`, by design.
- **N-17:** custody latching is the design; the wallet footgun is documented.
- **N-18:** OQ-006 is open and affects latency only.
- **N-19:** registry `retryable` granularity is informational.
- **N-20:** the retarget boundary semantics are fixed by code (`tools/seallink_verifier.py:16937,:16984-16994,:17020-17029`), and the checkpoint is verifier-local. Doc fix: "first boundary strictly greater than `checkpoint.height`".
- **N-21:** custody is evaluated at whole-block granularity, by design (SPEC-04:258). Tier-1 and Tier-2 agree.
- **X-05:** stateful and fresh verifiers agree on the verdict after confirmation; `_closure_is_subsumed` keeps the max (`tools/seallink_verifier.py:2151-2154`).
