# sl-tier2 — SPEC gaps and forced interpretations (v1.0.0-draft.16)

Scope: `profiles/PROFILE-artifact-v1.md` §3 / §3.1 (`SL-ARTF-005`, `SL-ARTF-006`) and the
`tier2_name_history` runner (`vectors/RUNNERS.md` §4.5). Consensus primitives (headers, AuxPoW,
retarget, BIP-143, ECDSA, name scripts, `SLNK` frames) are `sl-ledger`'s; their gaps are in
`crates/sl-ledger/SPEC-GAPS-notes.md` (`SL-LEDGER-G1`..`G10`).

Each entry lists the citation, the vectors that expose it, the interpretation implemented (code
marked `// SPEC-GAP <id>`), and a minimal spec patch. T2-G2 is the only case where a vector
contradicts the literal spec text.

---

## T2-G1 — Liveness at the verified tip, including header-only pages

- **Citation:**
  - `PROFILE-artifact-v1.md §3`: "`updates[0]` MUST spend exact `(cursor_txid, cursor_vout)` at `block_height >= cursor_height` and `< cursor_height + name_expiry_blocks`".
  - Same section, on bridging pages: "pages MAY carry `updates: []` with `has_more: true`".
  - `SPEC-02 §2.1`: "A name is live at tip height `H` iff its latest name operation confirmed at height `h` satisfies `H < h + D`".
- **Gap:** §3 bounds only the height of the next update. It never says whether a page whose headers run past `h + D` with no further update must be refused.
- **Vectors:**
  - `d14-b08-tier2-post-fu-bridging-before-expiry-admit` (cursor 749982, tip 750011: admits).
  - `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse` (cursor 749981, tip 750011: refuses). No update carries the expiry here, only the headers.
- **Interpretation (`page.rs`):** let `h` be the height of the latest name operation known after the page: `updates[-1].block_height`, else `cursor_height`. Require `height(headers[-1]) < h + name_expiry_blocks`, or refuse `TICKET_PROOF_INVALID`. A first page with neither updates nor a cursor has no operation yet and is not checked. The result reports `expires_at_height = h + D`.
- **Patch:** "Every page MUST satisfy `height(headers[-1]) < h_last + name_expiry_blocks`, where `h_last` is the height of `updates[-1]` (or `cursor_height` when `updates == []`), else `TICKET_PROOF_INVALID`."

## T2-G2 — `cursor_owner_policy` must equal `expected_owner_policy` (vector vs. text)

- **Citation:** `PROFILE-artifact-v1.md §3`: "…starting policy verification from `cursor_owner_policy` (when provided, else `expected_owner_policy`)."
- **Two readings:**
  - *Literal text:* `cursor_owner_policy` overrides `expected_owner_policy`.
  - *Vectors:* the operator's `expected_owner_policy` is authoritative, and a page-supplied `cursor_owner_policy` must match it.
- **Vectors:**
  - `d13-mk-tier2-cursor-owner-policy-mismatch-refuse` ("Mismatched `cursor_owner_policy` vs `expected_owner_policy` MUST refuse"). It has no updates, so under the literal reading it would ADMIT.
  - `d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit` and `d12-b4-tier2-cursor-pagination-admit`: the two policies are equal.
- **Interpretation (`page.rs`):** the vectors are followed. When `cursor_owner_policy` is present it must equal `expected_owner_policy` structurally (canonical policy), else `TICKET_PROOF_INVALID`. Verification then starts from that policy. On page `k+1`, the caller passes page `k`'s `next_cursor.owner_policy` as `expected_owner_policy`; `verify_tier2_name_history` does this automatically.
- **Patch:** "…starting policy verification from `expected_owner_policy` (the caller's pin for the cursor output, i.e. the previous page's verified `next_cursor.owner_policy`); a supplied `cursor_owner_policy` MUST equal it (`TICKET_PROOF_INVALID`)."

## T2-G3 — Scope of `minimum_chainwork`

- **Citation:** `PROFILE-artifact-v1.md §3`:
  - "**BOTH** a local operator-configured `trusted_checkpoint` … — or an explicit non-zero operator `minimum_chainwork` threshold when syncing from genesis `height == 0` — **AND** a non-null `current_time` … are **UNCONDITIONALLY REQUIRED**".
  - "Never waive `trusted_checkpoint` at `height == 0` without verifying cumulative chainwork `>= minimum_chainwork`".
- **Gaps:**
  - The spec does not say whether the genesis header's own work counts.
  - It does not say whether a non-zero threshold also applies when a checkpoint is configured.
  - It does not say how "cumulative" carries across pages.
- **Vectors:** `d16-b09-tier2-mainnet-height0-exact-work-admit` (`minimum_chainwork == work(genesis nBits) == 2199090366464` admits), `d16-b09-tier2-mainnet-height0-insufficient-work-refuse` (`+1` refuses), and `d16-b09-tier2-mainnet-height0-no-checkpoint-or-work-refuse`.
- **Interpretation:**
  - Chain work counts every header the page verifies, including `headers[0]`.
  - On non-regtest networks, a page is anchored if it has a checkpoint, or if `headers[0].height == 0 && minimum_chainwork > 0`. Otherwise it refuses.
  - Whenever `minimum_chainwork > 0`, the page's verified work must reach it, on any network, with or without a checkpoint (fail-closed).
  - `verify_tier2_name_history` checks the threshold once, against the work accumulated across pages.
- **Patch:** "Cumulative chainwork is `Σ GetBlockProof(nBits)` over every verified header from the anchor (the genesis header included); when `minimum_chainwork > 0` it is enforced at the end of the verified sync regardless of the anchor."

## T2-G4 — `epoch_start_time` of an unanchored start header

- **Citation:** `schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint` ("retarget epoch start timestamp"). `SL-LEDGER-G8` fixes the meaning: `nTime` of `nHeightFirst` for the next retarget boundary.
- **Gap:** without a checkpoint, a non-genesis start header (allowed on `regtest` only) gives no way to derive the epoch start.
- **Vectors:** `d14-b08-tier2-height0-matching-pinned-genesis-admit` and `d16-b09-tier2-mainnet-height0-exact-work-admit`: the genesis start emits `epoch_start_time == nTime(genesis)`. No vector covers a non-genesis unanchored start.
- **Interpretation (`headers.rs`):** the unanchored seed's own `nTime` is used. This is exact for genesis. On `regtest` (`fPowNoRetargeting`) it only reaches the emitted `next_header_checkpoint`. A non-regtest page is never unanchored unless it starts at genesis (T2-G3).
- **Patch:** "Without a `trusted_checkpoint` (regtest only), `epoch_start_time` of the emitted checkpoint is undefined unless `headers[0].height == 0` (then `nTime(genesis)`); such checkpoints MUST NOT seed a retargeting network."

## T2-G5 — Comparing a page-supplied `next_header_checkpoint`

- **Citation:**
  - The schema description reads "Optional verified header checkpoint at `headers[-1]` for header-only bridging pages…", with `recent_11_times` optional (1..11 items).
  - `PROFILE-artifact-v1.md §3` speaks of "`next_header_checkpoint: TrustedHeaderCheckpoint` carrying verified header state across pages".
  - The byte order of `nbits_hex` is not stated.
- **Gap:** the spec does not say how a claimed checkpoint is compared with the verified state, in particular when `recent_11_times` is omitted or shorter than the verified window.
- **Vectors:**
  - `d14-b08-tier2-bridging-next-header-checkpoint-admit` (full 11-entry window), and `-tampered-refuse` (wrong `block_hash`).
  - `d16-b09-tier2-mainnet-height0-exact-work-admit` (claim omits `recent_11_times`: admits).
  - `d14-b08-tier2-tc-recent-11-times-*` (`nbits_hex "207fffff"` for `nBits = 0x207fffff`).
- **Interpretation (`checkpoint.rs`):**
  - The checkpoint computed at `headers[-1]` is always emitted, with the full window.
  - A claimed checkpoint must equal it in `height`, `block_hash`, `nbits_hex` and `epoch_start_time`.
  - A claimed `recent_11_times` must equal the same-length suffix of the verified window. It may be omitted.
  - `nbits_hex` is the big-endian hex of the 32-bit `nBits`, as shown by `getblockheader`.
- **Patch:** "`next_header_checkpoint` MUST equal the verifier's state at `headers[-1]`; when `recent_11_times` is present it MUST equal the last `len(recent_11_times)` verified timestamps. `nbits_hex` is `%08x` of `nBits`."

## T2-G6 — Which name-value checks depend on `owner_authored`

- **Citation:** `PROFILE-artifact-v1.md §3`: "Every decoded name value MUST pass 520-byte Restricted JCS, closed `schemas/name-value.schema.json`, AND `SL-IDEN-003` role/owner disjointness (when `owner_authored == true`, `TICKET_PROOF_INVALID` on violation)."
- **Gap:** the parenthetical may scope all three checks or only the disjointness check.
- **Vectors:** `d12-mut-tier2-bad-jcs-value-refuse`, `d13-mk-tier2-non-jcs-value-refuse`, `d13-blk8-tier2-name-value-schema-casefold-LINK-refuse` and `d14-b08-tier2-owner-key-reused-as-role-refuse`. All of them are owner-authored, so no vector separates the readings.
- **Interpretation (`updates.rs`, `namevalue.rs`):**
  - Every decoded value, including one written by a registrar or with a non-`SIGHASH_ALL` signature, must pass Restricted JCS (≤ 520 bytes, no LF) and the closed name-value schema.
  - `SL-IDEN-003` disjointness applies only when `owner_authored`. It is checked against the signing owner policy, the `link.*` direct keys and pins, and `nostr`.
  - All failures map to `TICKET_PROOF_INVALID`. `namevalue` itself returns the SPEC-03 codes (`WIRE_DUPLICATE` for duplicates and case-fold aliases, otherwise `NAME_VALUE_INVALID`).
- **Patch:** "Every decoded name value MUST pass 520-byte Restricted JCS and the closed name-value schema; when `owner_authored == true` it MUST also pass `SL-IDEN-003` disjointness against the signing `owner_policy` (`TICKET_PROOF_INVALID` on any violation)."

## T2-G7 — Policies revealed by a spend (cold rotation, registrar funding)

- **Citation:** `PROFILE-artifact-v1.md §3`:
  - "the verifier advances `cur_owner_policy` from EITHER the P2WPKH pubkey or P2WSH `m-of-n` `witnessScript`".
  - Check 7: "When `OP_NAME_FIRSTUPDATE` spends a distinct registrar/funding native SegWit `OP_NAME_NEW`, verify that spend and mark `owner_authored = false`."
- **Gaps:**
  - The spec does not say whether a revealed `witnessScript` must form a canonical `OwnerScriptPolicy` (ascending keys, distinct x-coordinates). Consensus accepts any key order.
  - It does not say what "verify that spend" means for a funding script that is neither P2WPKH nor bare `m-of-n`.
- **Vectors:** `d12-mut-tier2-cold-p2wpkh-rotation-admit`, `d13-blk8-tier2-p2wsh-cold-rotation-page1-admit`, `d13-mk-tier2-p2wsh-1of2-rotation-len-wit-3-admit`, and `d12-b4-tier2-firstupdate-registrar-funded-admit`. Every revealed policy in them is canonical.
- **Interpretation (`updates.rs`):**
  - A new owner policy revealed after a transfer must pass `ScriptPolicy::validate`, so that it can be emitted as `next_cursor.owner_policy` / `final_owner_policy`.
  - A registrar funding script must be P2WPKH or a bare `OP_m <pks> OP_n OP_CHECKMULTISIG` P2WSH script. It is verified with consensus semantics, without canonical-order checks.
  - Anything else refuses `TICKET_PROOF_INVALID`.
- **Patch:** "A revealed owner `witnessScript` MUST be the canonical `multisig` compilation of an `OwnerScriptPolicy`; a registrar funding input MUST be P2WPKH or bare `m-of-n` P2WSH (`TICKET_PROOF_INVALID` otherwise)."

## T2-G8 — `SLNK` frames on an owner-signed transfer

- **Citation:**
  - `PROFILE-artifact-v1.md §3` says "When an update transfers `owner_policy`, `owner_authored` MUST be marked **`false`** on the transfer transaction itself". It also says "`SLNK` frames … are evaluated strictly when authorized by `SIGHASH_ALL`, matching Tier-1 parity".
  - `SPEC-02 §5.2`: "require an owner-authored `SIGHASH_ALL` update (`SL-LDGR-007`)".
  - `SPEC-02 §3.3`: "To prove a name value or ownership transfer was **authored** by `owner_policy`…".
- **Gap:** under the PROFILE flag a transfer is `owner_authored = false`, while under `SL-LDGR-007` it is authored by the old owner. Whether the transfer's frames are inert depends on which definition applies.
- **Vectors:** none (no tested transfer carries an `SLNK` output).
- **Interpretation (`updates.rs`):** frames are evaluated (`evaluate_name_history_slnk`) whenever the tracked owner signed the name input and every signature is `SIGHASH_ALL`, so transfers are included (`SL-LDGR-007` parity). Frames are inert for a registrar-funded `OP_NAME_FIRSTUPDATE` and for any non-`SIGHASH_ALL` spend. `owner_authored` (the PROFILE flag) stays `false` on transfers.
- **Patch:** "`SLNK` frames are evaluated iff the spent name input is signed by the tracked `owner_policy` with only `SIGHASH_ALL` signatures (including the transfer transaction); `owner_authored` is a separate per-update value flag."

## T2-G9 — Result fields asserted by the runner

- **Citation:**
  - `RUNNERS.md §4.5` lists `expect_final_owner_policy_is_none`, `expect_next_cursor_owner_policy`, `expect_next_header_checkpoint` and `expect_owner_authored` without defining the verifier output they compare.
  - The schema description reads: "`final_owner_policy`: Optional revealed post-rotation ScriptPolicy on the terminal page (has_more=false) when the final name update rotated ownership".
- **Gap:** the output fields have no normative definition, in particular on terminal pages and after a trailing rotation.
- **Vectors:**
  - `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit`: `expect_next_cursor_owner_policy` on a terminal page equals the supplied `final_owner_policy`.
  - `d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none`: "never stale P1".
  - `d13-blk8-tier2-p2wsh-cold-rotation-page1-*` and `d14-b08-tier2-bridging-next-header-checkpoint-admit`.
- **Interpretation (`page.rs`):**
  - `next_cursor_owner_policy` is the verified `next_cursor.owner_policy` on a continuing page, and the resulting `final_owner_policy` on a terminal page.
  - `final_owner_policy` is the supplied value. That value must compile to the latest name output, else `TICKET_PROOF_INVALID`, which also applies to `next_cursor.owner_policy`. If no value is supplied, it is the tracked policy, or `None` when the page ends on an unrevealed rotation.
  - `next_header_checkpoint` is the computed state at `headers[-1]`.
  - `owner_authored` holds one flag per update.
  - A failed post-condition is reported by the runner as a harness error.
- **Patch:** add a normative `Tier2PageResult` definition: `{owner_authored[], next_cursor_owner_policy, final_owner_policy (null after an unrevealed trailing rotation), next_header_checkpoint, verified_tip_height}`.

## T2-G10 — Binding `SegWitNameUpdateProof.block_hash` to the page headers

- **Citation:** `PROFILE-artifact-v1.md §3`: "Every `seallink-tier2-name-history/1` page MUST enforce **unbroken registration-to-tip chain continuity**". Checks 1–7 verify `block_header_hex` against `block_hash`, but never against `headers[]`.
- **Gap:** the spec does not say where an update's block must appear among the verified headers.
- **Vectors:** `d11-mut-tier2-header-hash-mismatch-refuse` ("Verified header hash mismatching `SegWitNameUpdateProof.block_hash`") and `d12-mut-tier2-same-height-diff-block-refuse`.
- **Interpretation (`updates.rs`):** `block_height` must fall within the page's `headers[]`, and `block_hash` must equal the verified hash at that height. `sl-ledger` checks 1–5 then require `hash(block_header_hex) == block_hash`.
- **Patch:** "Each update's `block_hash` MUST equal the hash of the page's verified `headers[]` entry at `block_height` (`TICKET_PROOF_INVALID`)."

## T2-G11 — Meaning of `limit`

- **Citation:** `schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage`: `"limit": {"type": "integer", "minimum": 1, "maximum": 64}`. No prose defines it.
- **Vectors:** `d11-mut-tier2-over-limit-refuse` (`limit 1`, 2 updates: refuses) and `d11-bnd-tier2-exact-limit-and-same-height-admit` (`limit 2`, 2 updates: admits).
- **Interpretation (`page.rs`):** `len(updates) <= limit`, else `TICKET_PROOF_INVALID`. The bound is checked before any proof.
- **Patch:** "`limit` is the requested page size; `len(updates) > limit` refuses `TICKET_PROOF_INVALID`."

## T2-G12 — Refusal precedence inside `verify_tier2_name_history_page`

- **Citation:** `RUNNERS.md §4.5` ("calls `verify_tier2_name_history_page(...)`") and `SPEC-01 §7` (first failure wins, for the wire part only).
- **Gap:** the spec gives no order between the wire pipeline, the network binding, the `expected_owner_policy` scope and the proof checks.
- **Vectors:** `d11-tier2-core-only-action-unsupported`, `d11-mut-tier2-chain-mismatch`, `d12-b4-tier2-branch-policy-unsupported` and `d13-mk-tier2-bad-trusted-checkpoint-schema-refuse`. They are mutually consistent with the order below; none of them conflicts.
- **Interpretation (`page.rs`):**
  1. The SPEC-01 §7 pipeline on the page: `WIRE_*`, the 7b `ACTION_UNSUPPORTED`, and the 9b `WIRE_KEY` / `CHAIN_SCRIPT_UNSUPPORTED` passes.
  2. Network binding (`CHAIN_MISMATCH`).
  3. `expected_owner_policy` (`CHAIN_SCRIPT_UNSUPPORTED` / `WIRE_KEY`).
  4. The checkpoint schema.
  5. Non-regtest anchoring and the clock.
  6. `limit`.
  7. Cursor policy.
  8. Headers.
  9. Updates, in order.
  10. Liveness.
  11. `next_cursor` / `final_owner_policy`.
  12. `next_header_checkpoint`.
  13. Minimum work.
- **Patch:** state this order (or another one) normatively in §3.

## T2-G13 — `allow_unresolved_voluntary_rebind`

- **Citation:**
  - `RUNNERS.md §4.5` lists `allow_unresolved_voluntary_rebind` as an optional input without semantics.
  - `PROFILE-artifact-v1.md §3`: "(`ORIGIN_STATUS_INCOMPLETE` on unresolved owner-authored `0x13`)".
  - `SPEC-02 §5.2`: "…fail closed `ORIGIN_STATUS_INCOMPLETE` unless resolved through the subject's `origin_bundle`".
- **Vectors:** `d13-blk8-tier2-0x13-surfaced-refuse-incomplete` (flag absent: refuses). No vector sets the flag.
- **Interpretation (`updates.rs`):** with the flag set, an evaluated `0x13` frame does not refuse. Its height is returned in `voluntary_rebinds` so that the caller resolves it through the origin bundle. Without the flag it refuses `ORIGIN_STATUS_INCOMPLETE`.
- **Patch:** "`allow_unresolved_voluntary_rebind = true` makes the Tier-2 verifier return evaluated `0x13` frames for origin-bundle resolution by the caller instead of refusing."
