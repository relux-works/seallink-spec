# sl-ledger — SPEC gaps and forced interpretations (v1.0.0-draft.16)

Each entry: id, citation with a short verbatim quote, exposing vector id(s), the interpretation implemented
(code marked `// SPEC-GAP <id>`), and a minimal spec patch. No vector was found to contradict the spec text.

---

## SL-LEDGER-G1 — AuxPoW `merkle_size` / `merkle_nonce`: proof fields vs. coinbase bytes

- **Citation:** `PROFILE-artifact-v1.md §3.1` AuxPoW bullet: "`merkle_size == (1 << len(chain_branch))`, `merkle_nonce`, expected slot `GetExpectedIndex(merkle_nonce, chain_id, merkle_size)`"; `schemas/profile-artifact.schema.json#/$defs/AuxPowProof` carries `chain_merkle_size` and `chain_merkle_nonce`.
- **Ambiguity:** `nc28.0` reads size and nonce from the two LE32 words after `aux_merkle_root` in `parent_coinbase.vin[0].scriptSig`, but the wire proof also carries them. The spec does not say which source is authoritative, or whether they must agree.
- **Vectors:** `security-conformance.json` `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit` (both sources agree: 16 / 7); `d11-mut-tier2-auxpow-invalid-refuse` (proof nonce `12345`, coinbase nonce `0`).
- **Interpretation (`auxpow.rs`):** read both words from the coinbase. Require `size == 1 << len(chain_branch)`, `chain_merkle_size == size` and `chain_merkle_nonce == nonce`. Fewer than 8 bytes after the root refuses.
- **Patch:** "`merkle_size` and `merkle_nonce` are the two little-endian `uint32` words immediately following `aux_merkle_root` in `parent_coinbase.vin[0].scriptSig` (refuse if fewer than 8 bytes follow); `AuxPowProof.chain_merkle_size` / `chain_merkle_nonce` MUST equal them."

## SL-LEDGER-G2 — `GetExpectedIndex` formula not written out

- **Citation:** `PROFILE-artifact-v1.md §3.1`: "expected slot `GetExpectedIndex(merkle_nonce, chain_id, merkle_size)`".
- **Ambiguity:** The slot function is only named. The proof carries no chain index, so the fold position must come from this function.
- **Vectors:** `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit` (nonce 7, chain id 1, height 4). The formula below reproduces its committed root; no other formula was tried.
- **Interpretation (`auxpow::expected_chain_index`):** `r = nonce; r = r*1103515245 + 12345; r += chain_id; r = r*1103515245 + 12345` (all `uint32` wrapping), then `index = r % merkle_size`.
- **Patch:** add the formula above to §3.1, and state that `chain_branch` folds `block_hash` at that index (Bitcoin `CheckMerkleBranch`, SHA256d), with the root compared byte-reversed (display order) against the coinbase bytes.

## SL-LEDGER-G3 — "within the first 20 bytes": is offset 20 allowed?

- **Citation:** `PROFILE-artifact-v1.md §3.1`: "merged-mining magic `fabe6d6d` immediately preceding `aux_merkle_root` (or omitted iff `aux_merkle_root` starts within the first 20 bytes of `parent_coinbase.vin[0].scriptSig`)".
- **Ambiguity:** Read literally, the root may start at offsets 0..19. The same section also claims to match `nc28.0 src/auxpow.cpp` exactly, which accepts offsets up to and including 20.
- **Vectors:** none at the boundary (`wire-jcs-and-hashes.json` `auxpow_parent_is_auxpow_reject` and the regtest no-magic cases use offset 1).
- **Interpretation:** without the magic, refuse only when the root starts at an offset `> 20` (consensus-exact reading).
- **Patch:** "…or omitted iff `aux_merkle_root` starts at byte offset `<= 20` of `parent_coinbase.vin[0].scriptSig`."

## SL-LEDGER-G4 — Profile `W`: which witness items are "signature items"; meaning of "non-empty"

- **Citation:** `SPEC-02 §5.1`: "**Every input** … MUST be non-empty and native SegWit v0 (`P2WPKH` or `P2WSH`) with empty `scriptSig`, and every signature item in the witness stack (strictly excluding `witnessScript` on `P2WSH` inputs) MUST be valid strict ASN.1 DER ending with `SIGHASH_ALL` (`0x01`)".
- **Ambiguity:** P2WSH witnesses also carry NULLDUMMY `""` items and branch selectors (`""` and `"01"`, §3.1 table), which are not signatures. "Non-empty" could apply to the input list, the witness, or both.
- **Vectors:** `security-conformance.json` invocation cases with Profile `W` anchors (for example `d8-mk-h6-non-linkage-same-block-refuse`, `d8-mk-h6-linkage-future-block-refuse`). Their witnesses use placeholder pubkeys, so `W` must stay structural.
- **Interpretation (`witness.rs`):** the transaction needs at least one input, and each input needs a non-empty witness. For P2WPKH, `[sig, pk]` exactly, and item 0 is the signature. For P2WSH, every item except the trailing `witnessScript`, empty items, and the exact one-byte `0x01` selector is a signature item. A signature item must pass BIP-66 strict DER and end with `0x01`. When the spent `scriptPubKey` is known, a Namecoin name prefix is stripped first and the tail must be P2WPKH or P2WSH. When it is unknown, the type is inferred from the witness shape. No ECDSA or pubkey-hash check is done here, because Tier 1 relies on its node for consensus.
- **Patch:** "Signature items are all witness items except the final `witnessScript` (P2WSH), the P2WPKH public key, empty items (NULLDUMMY / false selectors) and the exact one-byte truthy selector `0x01`. A transaction under `W` has at least one input and every input carries a non-empty witness."

## SL-LEDGER-G5 — Advisory range `0x20..0x2f`: what "standard framing" checks

- **Citation:** `SPEC-02 §5.2 item 4`: "A v1.0 verifier verifies standard 42B/74B `SLNK` v1 framing (`CHAIN_FRAME_INVALID` if malformed) and then safely ignores well-formed frames at all heights."
- **Ambiguity:** The spec does not say whether `loc_type` must be a registered locator and must agree with the payload length. No per-action `allowed_locators` exist for advisory codes.
- **Vectors:** `ledger-scripts-and-opreturn.json` `future-0x20-advisory`, `future-0x2f-advisory`; `security-conformance.json` `d10-f3-name-history-0x20-malformed-frame-invalid`.
- **Interpretation (`opreturn.rs`):** `version == 0x01`, `N ∈ {34, 66}`, `loc_type ∈ 0x00..0x05` (registry `locator_types`), and `N == 34 + pointer_bytes(loc_type)`. Any of the six locators is accepted.
- **Patch:** "…standard v1 framing: `version == 0x01`, a registered `loc_type`, and `N = 34` for `loc_type = 0x00` or `N = 66` otherwise (any registered locator is permitted)."

## SL-LEDGER-G6 — What counts as "an `SLNK` `OP_RETURN` output"; foreign magics; unreported value

- **Citation:** `SPEC-02 §5.2 item 1`: "At most ONE `SLNK` `OP_RETURN` output per transaction, strictly `value_sat == 0`, total script `9 <= len <= 83` bytes starting with `6a 05 534c4e4b <action:1B>`"; and "Every `SLNK` parser **MUST ignore** `OP_RETURN` outputs carrying `SLSC`".
- **Ambiguity:**
  - The duplicate count and the "missing" rule need a test for SLNK membership that works on malformed scripts, such as a magic pushed with `OP_PUSHDATA1` or with a 4-byte push.
  - The spec does not say what happens to `OP_RETURN`s with other magics.
  - `RUNNERS.md` `opreturn_decode` does not define the result for a non-`OP_RETURN` script.
  - ChainView's legacy single `opreturn_hex` field carries no `value_sat`.
- **Vectors:** `ledger-scripts-and-opreturn.json` `sibling-prefix-SLSC-ignored-by-SLNK-parser`, `non-minimal-op-pushdata1`, `op5-instead-of-direct-len-prefix`; `security-conformance.json` `d8-cov-duplicate-opreturn-outputs-refuse`, `d10-l8-name-history-opreturns-two-slnk-frame-invalid`, `d14-b09-frame-bad-forward-only-at-exact-h-refuse`.
- **Interpretation (`opreturn.rs`):**
  - An output counts as SLNK when it is `0x6a` followed by any push opcode (direct, `PUSHDATA1/2/4`, possibly truncated) whose data starts with `SLNK`. It is then counted, and strictly decoded.
  - `SLSC` (registry `reserved_sibling_prefixes`) and every other foreign `OP_RETURN` are ignored and never counted.
  - `decode_opreturn` refuses `CHAIN_FRAME_INVALID` for a non-`OP_RETURN` script.
  - A scanned SLNK output whose `value_sat` is not reported (`None`) fails closed with `CHAIN_FRAME_INVALID`. Callers mapping ChainView's legacy `opreturn_hex` must decide its value explicitly.
- **Patch:** "An `OP_RETURN` output is an `SLNK` output iff the data of its first push begins with `534c4e4b` (regardless of push opcode); such outputs are counted and validated strictly. `OP_RETURN` outputs with any other magic are ignored. Adapters MUST report `value_sat` for every `SLNK` output; the legacy `opreturn_hex` field denotes a zero-value output."

## SL-LEDGER-G7 — Malformed (non-`CompressedPubkey66`) key strings in a non-wire `ScriptPolicy`

- **Citation:** `SPEC-02 §3.1`: "All compressed secp256k1 keys MUST be valid points on the curve (`WIRE_KEY` otherwise)"; `§3.2 item 2`: "Mismatch or unknown template MUST refuse with `CHAIN_SCRIPT_UNSUPPORTED`".
- **Ambiguity:** Policies inside wire objects are pattern-checked at Step 8 (`WIRE_MEMBER`). Policies reaching the compiler from ChainView or runner inputs (e.g. `expected_owner_policy`) are not, and a string such as `"00"` or `"04…"` could be classed either as an invalid key (`WIRE_KEY`) or as an unsupported policy (`CHAIN_SCRIPT_UNSUPPORTED`).
- **Vectors:** `security-conformance.json` `branch-name-bad-expected-owner-policy` and `branch-seal-unsupported-script` (`{"kind":"bad_kind","pk":"00"}`, where the kind fails first); `d14-b03-origin-off-curve-disposer-pk-wire-key` (`WIRE_KEY` before `CHAIN_SCRIPT_UNSUPPORTED`).
- **Interpretation (`keys.rs`, `policy.rs`):** the refusal order is:
  1. Structure, including key strings not matching `^0[23][0-9a-f]{64}$`, refuses `CHAIN_SCRIPT_UNSUPPORTED`.
  2. Every well-formed key must be on the curve, else `WIRE_KEY`.
  3. Canonical order, thresholds, CSV bounds and distinct x-coordinates refuse `CHAIN_SCRIPT_UNSUPPORTED`.
- **Patch:** "When a `ScriptPolicy` has not passed Step 8, a key that is not a `CompressedPubkey66` string refuses `CHAIN_SCRIPT_UNSUPPORTED`; a well-formed but off-curve key refuses `WIRE_KEY`, evaluated before canonical-order and x-coordinate rules."

## SL-LEDGER-G8 — `TrustedHeaderCheckpoint.epoch_start_time`: which block's time

- **Citation:** `PROFILE-artifact-v1.md §3.1` retarget bullet ("Clamp `actual_timespan = block[H - 1].nTime - block[nHeightFirst].nTime`") and the `profile-artifact.schema.json` description "retarget epoch start timestamp".
- **Ambiguity:** The spec does not say which block `epoch_start_time` names relative to the checkpoint height, or how it advances across pages and boundaries.
- **Vectors:** `security-conformance.json` `d16-b09-tier2-mainnet-height0-exact-work-admit` (genesis checkpoint output `epoch_start_time == genesis nTime`); `d14-b08-tier2-bridging-next-header-checkpoint-admit` (value carried unchanged inside an epoch); `ledger-scripts-and-opreturn.json` `namecoin_consensus_retargets` (`epoch_start_time` = time of `ancestor_height = H - 2017`).
- **Interpretation (`header::HeaderChainState`):** `epoch_start_time` is the `nTime` of block `nHeightFirst(N)` for the first retarget boundary `N` after the state height. After a boundary `h` is verified, it becomes `nTime(h - 1)` or `nTime(h)`, whichever equals `nHeightFirst(h + 2016)`. It is updated the same way on regtest, where it is unused.
- **Patch:** "`epoch_start_time` is `nTime` of the block at `nHeightFirst` of the next retarget boundary strictly after `height` (for `height == 0`, the genesis `nTime`)."

## SL-LEDGER-G9 — "rejecting odd-position duplicate siblings" and the `tx_index` range

- **Citation:** `PROFILE-artifact-v1.md §3` check 3: "`tx_index >= 1`, `len(txid_branch) == len(wtxid_branch) == len(wtxid_coinbase_branch) == D_tree`, rejecting odd-position duplicate siblings".
- **Ambiguity:** The spec does not say exactly which sibling equalities are rejected, or whether `tx_index` must lie inside the depth-`D_tree` tree. Bits above `D_tree` are silently ignored by `CheckMerkleBranch`, which would let a forged `tx_index` pass the same-block ordering rule.
- **Vectors:** all 24 `tier2_name_history` ADMIT cases (must still pass); `d11-tier2-spv-depth-mismatch-refuse`.
- **Interpretation (`tx::fold_merkle_branch_strict`, `spv.rs`):** at each level where the current node is a right child (index bit 1), a sibling equal to the current hash (a phantom duplicated node) is refused. A left child may still equal its sibling, which is the legitimate odd-level last node. `index < 2^len(branch)` is also required.
- **Patch:** "…rejecting any step where the running node is a right child (index bit `1`) and equals its left sibling, and requiring `tx_index < 2^D_tree`."

## SL-LEDGER-G10 — Height rule for the depth-2 parent `row_coin` input of `A`

- **Citation:** `SPEC-02 §5.1`: "Only the linkage output(s) (and for a depth-2 child grant, the parent's confirmed `row_coin`) may be spent together with `T`; all other funding inputs of `A` MUST be confirmed at a block height strictly `< anchor_height` (`CHAIN_TX_CONSTRUCTION`). `T` and `A` MAY confirm in the same block."
- **Ambiguity:** The linkage outputs may confirm in `A`'s block. The spec says only that the row coin is "confirmed", without saying whether it may share `A`'s block or must be strictly older.
- **Vectors:** `security-conformance.json` `d8-r3-b1-child-0x01-missing-seal-linkage-refuse`, `d8-mk-h6-linkage-future-block-refuse`, `d8-mk-h6-non-linkage-same-block-refuse` (all evaluated by the grant pipeline using `witness::check_w_linkage`).
- **Interpretation (`witness::check_w_linkage`):** the linkage inputs and the row coin must be confirmed at `<= anchor_height`. Every other funding input must be confirmed at `< anchor_height`. Unconfirmed or unknown heights refuse.
- **Patch:** "…the parent's `row_coin` (confirmed at any height `<= anchor_height`) …"

