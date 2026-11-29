# SPEC-GAPS notes — `internal/ledger` (clean-room Go, draft.16)

These are places where the normative text was ambiguous or underspecified and I had to pick a reading to make the vectors pass. Each entry gives: severity (my guess), citation, the vectors that expose it, what I chose, and a minimal spec patch.

---

## G-1 (MEDIUM): `TrustedHeaderCheckpoint.epoch_start_time` does not say which block's timestamp it is

- **Citation:** `schemas/profile-artifact.schema.json` `$defs/TrustedHeaderCheckpoint` (l.31: "retarget epoch start timestamp"); `profiles/PROFILE-artifact-v1.md` §3 l.46–47 and §3.1 l.79 (`nHeightFirst = H - 2017`).
- **Exposed by:** `security-conformance.json` `d14-b08-tier2-bridging-next-header-checkpoint-admit` (and its `-tampered-` sibling), `d16-b09-tier2-mainnet-height0-exact-work-admit`, `d14-b08-tier2-height0-matching-pinned-genesis-admit`. All of these sit either at genesis or inside one epoch, so they cannot tell the two readings apart.
- **Problem:** the Namecoin time-warp fix makes the retarget ancestor `H - 2017`, which is **not** the first block of the epoch (`H - 2016`). "Epoch start" can be read either way. Two mainnet SPV verifiers that pick differently compute different `nBits` at the first retarget after a checkpoint. That is fail-closed, but it means false refusals and divergence between implementations.
- **Chosen:** `epoch_start_time` = `nTime` of the ancestor `nHeightFirst = RetargetFirstHeight(B)`, where `B` is the first retarget boundary `> checkpoint.height`. That is `B - 2017` on mainnet from 20160 on, and `B - 2016` before the AuxPoW start. It equals `time(0)` at genesis, which matches the vectors. `next_header_checkpoint` is emitted with the same meaning.
- **Patch:** in the `TrustedHeaderCheckpoint` description and PROFILE-artifact-v1 §3.1, add: "`epoch_start_time` is the `nTime` of block `nHeightFirst` (`= B - 2017` on mainnet for `B >= 20160`) used by the first retarget boundary `B > height`."

## G-2 (MEDIUM): byte order of Hex64 Merkle-branch entries is unspecified

- **Citation:** `schemas/profile-artifact.schema.json` `AuxPowProof.coinbase_branch` / `chain_branch` (l.13–22), `SegWitNameUpdateProof.coinbase_merkle_branch` / `txid_branch` / `wtxid_branch` / `wtxid_coinbase_branch` (l.61, l.90); PROFILE-artifact-v1 §3 checks 2–5 and §3.1 l.75.
- **Exposed by:** `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit`. Its `chain_branch` and `coinbase_branch` only verify when byte-reversed. Every ADMIT `SegWitNameUpdateProof` behaves the same way: the branches fold to `hashMerkleRoot` only when reversed. Cases with empty branches cannot show the difference.
- **Chosen:** every Hex64 branch entry, `block_hash` and `TrustedHeaderCheckpoint.block_hash` are display (RPC, byte-reversed) hex. They are reversed to internal order before `SHA256d` folding.
- **Patch:** in PROFILE-artifact-v1 §3, add: "All Hex64 hashes (`block_hash`, `*_branch[]` entries, checkpoint `block_hash`) use Bitcoin RPC display order (byte-reversed `uint256`); they are reversed to internal order before Merkle folding."

## G-3 (MEDIUM): `AuxPowProof.chain_merkle_nonce` / `chain_merkle_size` vs the values embedded in the coinbase

- **Citation:** PROFILE-artifact-v1 §3.1 l.75 (`merkle_size == (1 << len(chain_branch))`, `merkle_nonce`, `GetExpectedIndex(merkle_nonce, chain_id, merkle_size)`); schema `AuxPowProof` l.9, l.23.
- **Exposed by:** `d11-mut-tier2-auxpow-invalid-refuse`. Its JSON `chain_merkle_nonce = 12345`, but the coinbase embeds nonce 0, and the child merkle root was also mutated. Upstream `CAuxPow` serializes `nChainIndex` and reads size and nonce **only from the coinbase scriptSig**. The SealLink wire form instead carries nonce and size and no index.
- **Chosen:** derive `chain_index = GetExpectedIndex(json_nonce, chain_id, len(chain_branch))` and fold with it. Then read `nSize` and `nNonce` from the coinbase after the root and require `nSize == 1 << h`, `json_size == nSize`, `json_nonce == nNonce` and `index == GetExpectedIndex(nNonce, …)`, failing closed on any mismatch.
- **Patch:** add to §3.1: "`chain_merkle_size` and `chain_merkle_nonce` MUST equal the little-endian `nSize` / `nNonce` that immediately follow `aux_merkle_root` in the parent coinbase scriptSig; the chain slot is `GetExpectedIndex(nNonce, chain_id, h = len(chain_branch))`." Also change the third argument from `merkle_size` to `h`. Upstream computes `rand % (1 << h)`. Read literally, `GetExpectedIndex(…, merkle_size)` means `rand % (1 << merkle_size)`, which is wrong.

## G-4 (MEDIUM): what counts as an "SLNK `OP_RETURN` output" for the at-most-one / duplicate rule

- **Citation:** `spec/SPEC-02-ledger-and-names.md` §5.2 l.195 and rule 1 l.232 ("starting with `6a 05 534c4e4b`").
- **Exposed by:** no current vector. It is the boundary of `opreturn_ignored` / `opreturn_negative`.
- **Problem:** `6a 4c 05 534c4e4b …` (a non-minimal push of the magic) or `6a 06 534c4e4b…` is not "starting with `6a 05 534c4e4b`". One implementation may ignore it as a foreign `OP_RETURN`. Another may count it as a malformed or duplicate SLNK frame and refuse `CHAIN_FRAME_INVALID`. The verdict on the same transaction then differs between implementations.
- **Chosen:** an output is an SLNK output iff its script starts with the exact 6 bytes `6a 05 534c4e4b` (`IsSLNK`). Everything else, including SLSC, is ignored and never counted.
- **Patch:** in rule 1, add: "An output is an SLNK output iff its scriptPubKey begins with the exact bytes `6a 05 534c4e4b`; any other `OP_RETURN` (including `SLSC` and alternative pushes of the magic) is ignored and never counted."

## G-5 (MEDIUM): `next_header_checkpoint.recent_11_times` presence is inconsistent across vectors

- **Citation:** PROFILE-artifact-v1 §3 l.47; schema `Tier2NameHistoryPage.next_header_checkpoint`.
- **Exposed by:** `d14-b08-tier2-height0-matching-pinned-genesis-admit` includes `recent_11_times: [t0]`. `d16-b09-tier2-mainnet-height0-exact-work-admit`, an identical one-header genesis page, omits it. `d14-b08-tier2-bridging-next-header-checkpoint-admit` includes the full 11-entry window and checks it exactly through `expect_next_header_checkpoint`.
- **Problem:** the spec does not say whether a page's `next_header_checkpoint` must equal the verifier-computed checkpoint exactly, or only on the fields present. With exact equality, `d16-b09` fails whichever choice is made about emitting `recent_11_times`.
- **Chosen (in the test harness only; the decision belongs to the tier2 runner):** compare `height`, `block_hash`, `nbits_hex` and `epoch_start_time` exactly. Compare `recent_11_times` only when the page carries it or `expect_next_header_checkpoint` is given. `HeaderChain.Checkpoint()` always emits the known window, up to 11 entries.
- **Patch:** either require `recent_11_times` in `next_header_checkpoint` (and fix `d16-b09-*`), or state: "`recent_11_times`, when present in `next_header_checkpoint`, MUST equal the last `min(11, known)` verified timestamps; when absent it is not compared."

## G-6 (LOW): MTP(11) with fewer than 11 known predecessors

- **Citation:** PROFILE-artifact-v1 §3.1 l.73 ("whenever 11 prior headers are present").
- **Exposed by:** `d13-blk8-tier2-header-mtp11-violation-refuse` (full window) and `d14-b08-tier2-tc-recent-11-times-*` (seeded window). No vector covers heights 1..10 from genesis.
- **Chosen:** for chains anchored at genesis, MTP is computed upstream-exactly over all available predecessors (`GetMedianTimePast` uses fewer than 11 near genesis). Otherwise (checkpoint or untrusted anchor), MTP(11) is enforced only once 11 timestamps are known.
- **Patch:** "When the header chain is anchored at genesis, MTP uses all `min(11, H)` predecessors (as `nc28.0`); otherwise MTP(11) is enforced once 11 predecessor timestamps are known (seeded by `recent_11_times`)."

## G-7 (LOW): chain-ID rule below `nLegacyBlocksBefore` differs from upstream

- **Citation:** PROFILE-artifact-v1 §3.1 l.72 and l.74 ("Whenever `height >= nLegacyBlocksBefore`, require `chain_id == 0x0001`").
- **Exposed by:** `d12-b3-non-auxpow-missing-chain-id-refuse`, which agrees with both readings.
- **Problem:** in upstream `CheckAuxPowProofOfWork`, every non-legacy header (`nVersion != 1`) must have chain ID 1 at any height, and legacy headers are rejected at `height >= nLegacyBlocksBefore`. Read literally, the profile accepts e.g. `nVersion = 2` with chain ID 0 below 19200 on mainnet. In practice this only matters for pre-19200 mainnet SPV.
- **Chosen:** upstream-exact. Non-legacy headers need chain ID 1. Legacy or non-1 chain IDs are refused at `height >= nLegacyBlocksBefore`. Height 0 is checked only against the pinned genesis.
- **Patch:** "Non-legacy headers (`nVersion != 1`) MUST have `chain_id == 0x0001`; legacy `nVersion == 1` headers are only allowed at `height < nLegacyBlocksBefore`."

## G-8 (LOW): serialization mode of `parent_coinbase_hex`

- **Citation:** schema `AuxPowProof.parent_coinbase_hex`; PROFILE-artifact-v1 §3.1 l.75 (`!parent_coinbase.vin.empty()`).
- **Exposed by:** `d13-blk8-cauxpow-empty-vin-refuse`. Its coinbase `02000000 00 02 …` is a valid legacy (`TX_NO_WITNESS`) empty-vin transaction, but under Bitcoin's witness-aware deserializer it reads as an invalid marker/flag `00 02`. That vector is also refused earlier, by the coinbase merkle-root check.
- **Chosen:** parse witness-aware first, as Bitcoin Core does, and fall back to strict legacy parsing. The `vin.empty()` rule is therefore reachable. `txid` is always computed over the non-witness serialization.
- **Patch:** "`parent_coinbase_hex` is the transaction's serialization (BIP-144 witness form permitted); its txid is computed over the non-witness serialization."

## G-9 (LOW): "rejecting odd-position duplicate siblings" (CVE-2012-2459 guard)

- **Citation:** PROFILE-artifact-v1 §3 check 3 (l.58).
- **Exposed by:** none directly. All ADMIT proofs pass.
- **Problem:** rejecting every step with `sibling == cur` would reject legitimate proofs for the last transaction of an odd-sized level, where Bitcoin duplicates that element. The phrase "odd-position" suggests only right-child positions. That is not explicit.
- **Chosen (`FoldTxMerkleBranch` helper):** reject only when the current node is at an odd (right-child) index and its left sibling equals it. Also reject `tx_index >= 2^len(branch)`.
- **Patch:** "Reject any step where the current node is the right child (`index & 1 == 1`) and the supplied left sibling equals the current node."

## G-10 (LOW): advisory range `0x20–0x2f` locator rules

- **Citation:** SPEC-02 §5.2 rule 4 (l.235: "verifies standard 42B/74B `SLNK` v1 framing"); `registry/opreturn-actions.json` has no `allowed_locators` for `0x20–0x2f`.
- **Exposed by:** `opreturn_criticality` `future-0x20-advisory` / `future-0x2f-advisory`. Both use `loc_type 0x00`, so either reading passes.
- **Chosen:** `version == 0x01`, and either `N == 34` with `loc_type 0x00` or `N == 66` with `loc_type ∈ 0x01..0x05` and a 32-byte pointer. `loc_type >= 0x06` → `CHAIN_FRAME_INVALID`.
- **Patch:** in rule 4, add "(`loc_type ∈ 0x00..0x05` with matching pointer length; no per-action locator restriction)".

## G-11 (LOW): name values of 521..1023 bytes

- **Citation:** SPEC-02 §3.2 l.127 (`OP_PUSHDATA2` for 256..520B) vs §2.1 l.48 (`nc28.0` consensus `MAX_VALUE_LENGTH = 1023`).
- **Exposed by:** none.
- **Problem:** a value of 521..1023 bytes is consensus-valid in Namecoin, and so can appear in confirmed history. Under this grammar it is an unparseable name script (`CHAIN_SCRIPT_UNSUPPORTED`), but an implementation that parses it may instead return a value-level refusal. The refusal codes then diverge.
- **Chosen:** reject pushes `> 520` bytes in the name prefix with `CHAIN_SCRIPT_UNSUPPORTED`.
- **Patch:** in §3.2, add: "A name-prefix push longer than 520 bytes (consensus-valid up to 1023) MUST refuse `CHAIN_SCRIPT_UNSUPPORTED`."

## G-12 (LOW): `kind = "multisig"` with `m = 1, pks = [pk]` (1-of-1)

- **Citation:** SPEC-02 §3.1 l.81 ("no `1-of-1` object form") vs `schemas/common.schema.json` `ScriptPolicy` multisig (`pks.minItems = 1`); §3.1 table l.92 (`1 <= k <= n <= 15`).
- **Exposed by:** none.
- **Problem:** l.81 can be read as forbidding a 1-of-1 multisig `ScriptPolicy` (it duplicates `kind = "key"` semantically), or as applying only to the `BranchKeySpec` object form, which l.87 forbids explicitly.
- **Chosen:** accepted. The schema allows it and it compiles to a distinct P2WSH. Only the 1-of-1 `BranchKeySpec` object is refused.
- **Patch:** in l.81, say "no `1-of-1` `BranchKeySpec` object form", or add `minItems: 2` to the multisig schema if 1-of-1 multisig is meant to be forbidden.
