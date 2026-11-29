# Tier-2 SPV (`tier2_name_history`) — clean-room gap notes

Runner result: **78 / 78** `tier2_name_history` cases of `vectors/security-conformance.json` pass
(`SEALLINK_RUNNER=tier2_name_history ./target/release/conformance --suite security`).
Sources used: `profiles/PROFILE-artifact-v1.md` §3 / §3.1, `schemas/profile-artifact.schema.json`,
`spec/SPEC-01 §7`, `spec/SPEC-02 §3.2 / §5.2`, `spec/SPEC-03 §1`, `vectors/RUNNERS.md §2 / §4.5`,
`registry/*.json`. Every item below is a place where the expected outcome of a vector could not be
derived from that text alone and had to be inferred from the vector (id + `note`).

Severity is a suggestion for the parent report (`HIGH` = a second implementation would plausibly
diverge on a published vector; `MEDIUM` = diverges on realistic inputs not all pinned by vectors;
`LOW` = editorial / unexercised).

- **T2-01 (HIGH) — runner post-conditions and verifier result shape are undefined.**
  `RUNNERS.md §4.5` lists `expect_owner_authored`, `expect_next_cursor_owner_policy`,
  `expect_next_header_checkpoint`, `expect_final_owner_policy_is_none` as optional inputs with no
  semantics, and nothing specifies what `verify_tier2_name_history_page(...)` returns.
  Exposing vectors: `d11-tier2-spv-non-sighash-all-owner-authored-false-admit`,
  `d12-mut-tier2-cold-p2wpkh-rotation-admit`, `d13-blk8-tier2-p2wsh-cold-rotation-page1-admit`,
  `d14-b08-tier2-bridging-next-header-checkpoint-admit`,
  `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit` (asserts
  `expect_next_cursor_owner_policy` on a page with `has_more = false`, i.e. where no `next_cursor`
  exists), `d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none`.
  Guessed: `expect_owner_authored[i]` = per-update `owner_authored`;
  `expect_next_cursor_owner_policy` = "policy controlling the last verified name output" on both
  continuing and terminal pages; `..._is_none` = that policy is unknown after an unrevealed trailing
  rotation; `expect_next_header_checkpoint` = exact object equality incl. `recent_11_times`.
  Patch: add a "Verified page result" table to PROFILE-artifact §3
  (`verified_tip_height`, `updates[i].{txid, name_vout, owner_authored, signing_owner_policy}`,
  `final_owner_policy | null`, `next_header_checkpoint`) and define each `expect_*` key in RUNNERS §4.5.

- **T2-02 (MEDIUM) — byte order of every hash field is unstated.**
  `schemas/profile-artifact.schema.json` types `coinbase_merkle_branch[]`, `txid_branch[]`,
  `wtxid_branch[]`, `wtxid_coinbase_branch[]`, AuxPoW `coinbase_branch[]` / `chain_branch[]`,
  `block_hash`, `registration.txid`, `cursor_txid`, `next_cursor.txid` only as `Hex64`.
  Vectors (all ADMIT cases, e.g. `d11-tier2-spv-p2wpkh-low-s-admit`,
  `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit`) verify only when every one of them is read
  in RPC display order (byte-reversed relative to the hashing order). Patch: one sentence in §3.

- **T2-03 (MEDIUM) — what `trusted_checkpoint` anchors.**
  §3 says the checkpoint "anchors" the header chain but not whether it IS `headers[0]` or its
  parent. Vectors `d12-mut-tier2-bad-trusted-checkpoint-refuse`,
  `d14-b08-tier2-bridging-next-header-checkpoint-admit` require
  `trusted_checkpoint.height == headers[0].height` and `block_hash == hash(headers[0])`;
  I additionally require `nbits_hex == headers[0].nBits` (unpinned).
  Patch: "`headers[0]` MUST be the checkpoint block itself: equal `height`, `block_hash`, `nbits_hex`".

- **T2-04 (MEDIUM) — `epoch_start_time` is not defined.**
  `TrustedHeaderCheckpoint.epoch_start_time` is only described as "retarget epoch start timestamp".
  With the `H - 2017` rule of §3.1 the first block of the retarget window is NOT the first block of
  the epoch. Vectors pin only: genesis-start page -> `nTime(height 0)`
  (`d14-b08-tier2-height0-matching-pinned-genesis-admit`, `d16-b09-tier2-mainnet-height0-exact-work-admit`)
  and "carried unchanged from the checkpoint" (`d14-b08-tier2-bridging-next-header-checkpoint-admit`).
  Guessed: `epoch_start_time` = `nTime(block nHeightFirst)` of the NEXT retarget boundary after the
  checkpoint height (so it becomes `nTime(B - 1)` after crossing boundary `B >= 20160`). The value
  produced after crossing a boundary, and on regtest pages that start mid-chain without a
  checkpoint, is unpinned. Patch: define it normatively and add one boundary-crossing vector.

- **T2-05 (MEDIUM) — `next_header_checkpoint` equality rule.**
  `d16-b09-tier2-mainnet-height0-exact-work-admit` carries `next_header_checkpoint` WITHOUT
  `recent_11_times`, `d14-b08-tier2-height0-matching-pinned-genesis-admit` carries
  `recent_11_times: [t0]`, both ADMIT; `d14-b08-tier2-bridging-next-header-checkpoint-tampered-refuse`
  refuses. Guessed: `height`, `block_hash`, `nbits_hex`, `epoch_start_time` MUST equal the verified
  state at `headers[-1]`; `recent_11_times` is compared only when present. Not in §3 prose.

- **T2-06 (MEDIUM) — MTP(11) with fewer than 11 known timestamps.**
  §3.1: "median of the 11 preceding headers' timestamps whenever 11 prior headers are present,
  seeded from `recent_11_times`" while `recent_11_times` may hold `1..11` entries. Pinned only for
  exactly 11 (`d13-blk8-tier2-header-mtp11-violation-refuse`,
  `d14-b08-tier2-tc-recent-11-times-mtp11-enforced-on-header1`). Guessed (Bitcoin
  `GetMedianTimePast`): when the window is complete knowledge (seeded, or the page starts at
  height 0) use the median of the available `<= 11` entries, element `n / 2` after sorting;
  otherwise enforce only once 11 page headers precede.

- **T2-07 (MEDIUM) — `cursor_owner_policy` vs `expected_owner_policy`.**
  §3: policy verification starts "from `cursor_owner_policy` (when provided, else
  `expected_owner_policy`)", which reads as the cursor overriding the expectation. Vector
  `d13-mk-tier2-cursor-owner-policy-mismatch-refuse` requires TICKET_PROOF_INVALID whenever the two
  differ. Patch: "`cursor_owner_policy`, when present, MUST equal the verifier's
  `expected_owner_policy` (TICKET_PROOF_INVALID)".

- **T2-08 (MEDIUM) — liveness at the verified tip.**
  §3 bounds expiry only for `updates[i].block_height` against its predecessor / cursor.
  `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse` (header-only page, `updates = []`) requires
  `headers[-1].height < cursor_height + name_expiry_blocks`. Guessed generalisation: the verified
  tip MUST be `< last_name_op_height + name_expiry_blocks` also when the page has updates
  (unpinned). Patch: state the tip-liveness rule once for all page shapes.

- **T2-09 (MEDIUM) — `next_cursor`, `final_owner_policy` and `limit` rules exist only in vector notes.**
  PROFILE §3 never states: `len(updates) <= limit` (`d11-mut-tier2-over-limit-refuse`);
  `next_cursor.{height, txid, vout}` MUST name the last verified name output, or the cursor itself
  on a header-only page (`d12-mut-tier2-bad-next-cursor-refuse`,
  `d14-b08-tier2-post-fu-bridging-before-expiry-admit`); `next_cursor.owner_policy` /
  `final_owner_policy` MUST compile to the last trailing script even when NO rotation happened
  (`d13-mk-tier2-next-cursor-owner-policy-mismatch-refuse`,
  `d14-b08-tier2-terminal-non-rotation-wrong-final-policy-refuse`,
  `d14-b08-tier2-terminal-trailing-rotation-wrong-final-policy-refuse`); an omitted
  `final_owner_policy` after a trailing rotation is admitted with an unknown final policy.

- **T2-10 (MEDIUM) — `minimum_chainwork` scope.**
  `d16-b09-tier2-mainnet-height0-exact-work-admit` / `...-insufficient-work-refuse` pin that the
  height-0 genesis header's own work counts (`2199090366464 = floor(2^256 / (target(0x1c007fff) + 1))`)
  although "nBits / AuxPoW checks apply from height >= 1". How a non-zero `minimum_chainwork`
  applies to a page that starts at a `trusted_checkpoint` (only partial work is visible) is
  undefined; I enforce it only for pages starting at height 0.

- **T2-11 (LOW) — where `expected_owner_policy.kind = "branch"` is refused.**
  §3 says branch templates refuse CHAIN_SCRIPT_UNSUPPORTED "at Step 9b", but in
  `d12-b4-tier2-branch-policy-unsupported` the branch policy is the verifier input
  `expected_owner_policy`, which is not part of the wire object and never passes SPEC-01 §7.
  Its precedence against CHAIN_MISMATCH / trusted-checkpoint checks is unstated (I check it right
  after the page's wire pipeline).

- **T2-12 (MEDIUM) — authorization scope of SLNK frames and name-value checks.**
  §3: frames "are evaluated strictly when authorized by SIGHASH_ALL", name-value rules apply
  "(when `owner_authored == true`, ...)". Unclear: (a) is a frame on a SIGHASH_ALL *transfer*
  transaction (`owner_authored = false` by rule) evaluated? (b) do the 520-byte JCS and schema
  checks apply to non-owner-authored updates, or only SL-IDEN-003? Guessed: frames are evaluated
  iff the current owner policy signed with SIGHASH_ALL (transfers included, registrar-funded
  FIRSTUPDATE excluded); JCS + schema always, SL-IDEN-003 only when `owner_authored`. All pinning
  vectors (`d12-b4-tier2-bad-slnk-frame-refuse`, `d12-mut-tier2-bad-jcs-value-refuse`,
  `d13-mk-tier2-non-jcs-value-refuse`, `d13-blk8-tier2-name-value-schema-casefold-LINK-refuse`,
  `d14-b08-tier2-owner-key-reused-as-role-refuse`) are owner-authored self-updates.

- **T2-13 (LOW) — `allow_unresolved_voluntary_rebind` is never exercised.**
  Listed in RUNNERS §4.5; no vector sets it. Semantics inferred from the note of
  `d13-blk8-tier2-0x13-surfaced-refuse-incomplete` (opt-in tolerates an owner-authored `0x13`).

- **T2-14 (LOW) — registrar-funded `OP_NAME_FIRSTUPDATE` funding scripts.**
  "verify that spend" for a "distinct registrar/funding native SegWit `OP_NAME_NEW`" does not say
  which funding scripts are verifiable. Only P2WPKH is pinned
  (`d12-b4-tier2-firstupdate-registrar-funded-admit`). I accept P2WPKH and canonical m-of-n P2WSH
  and refuse any other witnessScript.

- **T2-15 (LOW) — revealing the post-rotation policy from a witness.**
  "the verifier advances `cur_owner_policy` from EITHER the P2WPKH pubkey or P2WSH `m-of-n`
  `witnessScript`": a consensus-valid multisig witnessScript whose keys are not in canonical
  ascending order cannot be expressed as a `ScriptPolicy` (SPEC-02 §3.1). Guessed: refuse
  TICKET_PROOF_INVALID. Pinned only for canonical scripts
  (`d13-blk8-tier2-p2wsh-cold-rotation-page1-admit`, `d13-mk-tier2-p2wsh-1of2-rotation-len-wit-3-admit`).

- **T2-16 (LOW) — regtest `nBits` rule is implicit.**
  "On `regtest` (`fPowNoRetargeting == true`), `nBits` does not retarget" does not say that every
  regtest header MUST repeat the previous `nBits`, including at `H % 2016 == 0`; vectors
  `d11-tier2-retarget-2016-bad-bits-refuse` / `d12-b3-non-retarget-nbits-drift-refuse` require it.

- **T2-17 (LOW) — AuxPoW proof attached to a non-AuxPoW header.**
  Behaviour for a `BlockHeaderProof` that carries `auxpow` while `nVersion & 0x100 == 0` is
  unspecified (I refuse). Unexercised.

- **T2-18 (LOW) — `name_vout` and the spent name input are implicit.**
  `SegWitNameUpdateProof` has no `name_vout` / input-index member although §3 reasons about
  `updates[i].name_vout`. Guessed: the single `OP_NAME_FIRSTUPDATE` / `OP_NAME_UPDATE` output of
  `tx`, and the single input spending a name output of `prevout_tx`.

- **T2-19 (LOW) — order of the two unconditional mainnet requirements.**
  `d14-b08-tier2-main-without-trusted-checkpoint-refuse` omits BOTH `trusted_checkpoint` and
  `current_time`, so it does not isolate the checkpoint rule (same refusal code either way). A
  local probe (`tests/tier2_mutations.rs::mainnet_requires_checkpoint_even_with_current_time`)
  isolates it.

Evidence beyond the published vectors: `tests/tier2_mutations.rs` (11 single-mutation negative
probes derived from ADMIT vectors, each paired with its unmutated positive control), and a
control plant of 7 deliberately wrong expectations / corrupted proofs against a scratch copy of
the suite — all 7 were reported as failures while the 78 real cases kept passing.
