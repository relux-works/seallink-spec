# SPEC-GAPS notes: `internal/tier2` (`tier2_name_history` runner, draft.16)

This file lists the places where I had to choose an interpretation. Header-chain and AuxPoW gaps G-1 to G-12 are in `internal/ledger/SPEC-GAPS-notes.md`. G-1 (`epoch_start_time`), G-2 (byte order of Hex64 branches) and G-5 (comparing `next_header_checkpoint.recent_11_times`) also apply to this runner.

---

## T-1 (MEDIUM): liveness rule for header-only continuation pages is not stated

- **Citation:** `profiles/PROFILE-artifact-v1.md` §3 l.47 (header-only bridging pages) and l.50 (`< cursor_height + name_expiry_blocks` is stated only for `updates[0]`).
- **Exposed by:** `d14-b08-tier2-post-fu-bridging-before-expiry-admit`, `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse` ("prev_h == cursor_height + name_expiry"). The rule exists only in the vector notes.
- **Chosen:** on every page, the verified tip `headers[-1].height` must be `< h_last + name_expiry_blocks`. `h_last` is the height of the last verified update, or `cursor_height` when the page has no updates. Otherwise the page refuses `TICKET_PROOF_INVALID`.
- **Patch:** add to §3: "On every page, `headers[-1].height` MUST be `< h_last + name_expiry_blocks`, where `h_last` is the last verified update's `block_height` (or `cursor_height` on header-only continuation pages); otherwise `TICKET_PROOF_INVALID`."

## T-2 (LOW): `cursor_owner_policy` vs `expected_owner_policy`

- **Citation:** PROFILE-artifact-v1 §3 l.50 ("starting policy verification from `cursor_owner_policy` (when provided, else `expected_owner_policy`)").
- **Exposed by:** `d13-mk-tier2-cursor-owner-policy-mismatch-refuse` (mismatch → refuse) and `d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit` (equal → admit).
- **Problem:** the text implies the two may differ, with the cursor policy taking precedence. The vectors require them to be equal.
- **Chosen:** when `cursor_owner_policy` is present it must canonically equal `expected_owner_policy` (JCS bytes); otherwise `TICKET_PROOF_INVALID`.
- **Patch:** "When present, `cursor_owner_policy` MUST equal (canonical JCS) the caller's `expected_owner_policy` (`TICKET_PROOF_INVALID` otherwise)."

## T-3 (LOW): `name_vout` is not carried in `SegWitNameUpdateProof`

- **Citation:** PROFILE-artifact-v1 §3 l.49–52 (`registration.vout`, `updates[i - 1].name_vout`, `next_cursor.vout`); schema `SegWitNameUpdateProof` has no `name_vout` or `txid` member.
- **Exposed by:** every case with updates, e.g. `d12-b4-tier2-cursor-pagination-admit` and `d12-mut-tier2-bad-next-cursor-refuse`.
- **Chosen:** `txid = txid(tx_hex)`. `name_vout` is the index of the unique name output in `tx`. A transaction with zero name outputs, more than one, or a malformed one is refused `TICKET_PROOF_INVALID`.
- **Patch:** "`name_vout` is the index of the single `OP_NAME_*` output of `tx` (exactly one MUST exist)."

## T-4 (LOW): which updates have their SLNK frames activated, and which have their values checked

- **Citation:** PROFILE-artifact-v1 §3 l.52 ("`owner_authored` MUST be marked `false` on the transfer transaction itself" … "SLNK frames … evaluated strictly when authorized by `SIGHASH_ALL`"; "Every decoded name value MUST pass … (when `owner_authored == true`, `TICKET_PROOF_INVALID` on violation)").
- **Exposed by:** `d12-b4-tier2-bad-slnk-frame-refuse`, `d12-mut-tier2-future-critical-0x15-incomplete`, `d13-blk8-tier2-0x13-surfaced-refuse-incomplete` and `d14-b08-tier2-owner-key-reused-as-role-refuse`. All of these are owner-authored, so none of them tells the readings apart.
- **Chosen (Tier-1 parity with `SL-LDGR-007`):**
  - SLNK frames are active when the spend is by the current owner policy with all signatures `SIGHASH_ALL`. That includes owner-signed transfers. For a registrar-funded `FIRSTUPDATE` they are inert.
  - The 520-byte JCS and `name-value.schema.json` check applies to every update.
  - The SL-IDEN-003 disjointness check applies only when `owner_authored == true`.
- **Patch:** scope each of the three rules explicitly to "owner-signed `SIGHASH_ALL`", "every update", or "`owner_authored`".

## T-5 (LOW): precedence of `ORIGIN_STATUS_INCOMPLETE` vs `TICKET_PROOF_INVALID`

- **Citation:** PROFILE-artifact-v1 §3 l.52 and SPEC-02 §5.2 rules 2–3.
- **Exposed by:** `d12-mut-tier2-future-critical-0x15-incomplete` and `d13-blk8-tier2-0x13-surfaced-refuse-incomplete`. Each is single-fault, so the order can't be seen.
- **Chosen:** a critical `0x15–0x1f` frame, or an unresolved `0x13` frame without `allow_unresolved_voluntary_rebind`, is recorded. `ORIGIN_STATUS_INCOMPLETE` is returned only after every other proof, cursor and checkpoint check has passed. A forged proof therefore always refuses `TICKET_PROOF_INVALID`.
- **Patch:** "`ORIGIN_STATUS_INCOMPLETE` is reported only for an otherwise fully valid page."

## T-6 (LOW): runner outputs `next_cursor_owner_policy` / `final_owner_policy`

- **Citation:** `vectors/RUNNERS.md` §4.5 l.158 `tier2_name_history` row (lists `expect_next_cursor_owner_policy` and `expect_final_owner_policy_is_none` but does not define the result fields).
- **Exposed by:** `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit`. It is a terminal page with no `next_cursor`, yet it expects `next_cursor_owner_policy = P2`. Also `d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none`.
- **Chosen:**
  - `next_cursor_owner_policy` is the owner policy in effect after the page, revealed by `next_cursor.owner_policy` or `final_owner_policy`. It is `None` after an undisclosed trailing rotation.
  - `final_owner_policy` (terminal pages only) is the verified `final_owner_policy`. When the page doesn't end on a rotation it is the current policy. It is `None` when a trailing rotation is undisclosed.
  - A revealed policy must compile to the last name output's trailing scriptPubKey.
- **Patch:** define both result fields in RUNNERS.md §4.5.

## T-7 (LOW): `minimum_chainwork` scope

- **Citation:** PROFILE-artifact-v1 §3 l.46 ("explicit non-zero operator `minimum_chainwork` threshold when syncing from genesis `height == 0`").
- **Exposed by:** `d16-b09-tier2-mainnet-height0-exact-work-admit`, `-insufficient-work-refuse` and `-no-checkpoint-or-work-refuse`.
- **Chosen:** when no `trusted_checkpoint` is given and `minimum_chainwork > 0`, the cumulative `GetBlockProof` of all page headers, genesis included, must be `>= minimum_chainwork`. When a checkpoint is given, `minimum_chainwork` is not compared against page-local work, which would be partial. On `main` without a checkpoint the page must start at height 0.
- **Patch:** "`minimum_chainwork` is compared with the cumulative work of `headers[]` starting at genesis and applies only when no `trusted_checkpoint` is configured."

## T-8 (LOW): refusal code for a non-canonical witnessScript discovered by rotation

- **Citation:** PROFILE-artifact-v1 §3 l.42 ("`branch` templates refuse `CHAIN_SCRIPT_UNSUPPORTED` at Step 9b") and l.52 ("advances `cur_owner_policy` from EITHER the P2WPKH pubkey or P2WSH `m-of-n` `witnessScript`").
- **Exposed by:** none. The rotation vectors `d13-mk-tier2-p2wsh-1of2-rotation-len-wit-3-admit` and `d13-blk8-tier2-p2wsh-cold-rotation-*` use canonical sorted keys.
- **Chosen:** if a post-rotation witnessScript is not a canonical `OP_m <sorted pks> OP_n OP_CHECKMULTISIG`, the page refuses `TICKET_PROOF_INVALID`, not `CHAIN_SCRIPT_UNSUPPORTED`.
- **Patch:** state the refusal code for a revealed non-`key`/`multisig` or non-canonical successor policy.
