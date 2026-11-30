# sl-merkle: spec gaps (SealLink v1.0.0-draft.16)

Each entry gives the spec citation, the exposing vectors, the reading this crate chose and a minimal patch.
Code sites carry `// SPEC-GAP <id>`.

## MERKLE-G1: journal commitment hashes an abridged entry, not the schema `JournalEntry`

- **Spec:** SPEC-06 §6 item 1: "`c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n))`. Every `entry_n` MUST pass full `SPEC-01 §7` wire validation ... with `entry_n.pos == n` and `entry_n.prev_commitment == c(n-1)`". `schemas/invocation.schema.json#/$defs/JournalEntry` requires `type, journal_id, pos, prev_commitment, kind, body`.
- **Vectors:** `wire-jcs-and-hashes.json` `journal_commit_vectors.steps[]` (`step-1-closure`, `step-2-nonce`). Each `entry` holds only `{body, kind, pos}`. `c_after` equals `H_tag(c(n-1) || JCS({body, kind, pos}))`. It does **not** match once `type`, `journal_id` and `prev_commitment = c(n-1)` are added (checked both ways).
- **Interpretation:** `journal::journal_next{,_jcs}` and `JournalChain::append` hash exactly the object or bytes they receive, and the vector passes as-is. The crate does not decide which members a production FencedJournal hashes. `sl-journal` must pick one: the spec text says the full schema entry, the vector says the 3-member projection.
- **Patch:** Either (a) regenerate the vector with a full schema-valid `JournalEntry` (`type`, `journal_id`, `prev_commitment`) in `entry`, or (b) amend SPEC-06 §6 item 1 to read "`c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS({"body","kind","pos"} of entry_n))`".

## MERKLE-G2: sparse set internal nodes, child order and proof step order are not stated in SPEC-03

- **Spec:** SPEC-03 §3.1 item 1 defines `leaf_digest`, "`L = H_tag("seallink-merkle-leaf/1", leaf_digest)`", the slot PRF and "`M(level, prefix) = H_tag("seallink-set-mask/1", mask_seed_32B || uint8(level) || uint64_be(prefix))`". It never defines the internal node hash, which child of `(level, prefix)` is left, or the order and meaning of `SetEntryMerkleProof.steps`. Only `common.schema.json#/$defs/SetEntryMerkleProof.description` hints at it: "... under seallink-merkle-leaf/1 and seallink-merkle-node/1".
- **Vectors:** `wire-jcs-and-hashes.json` `artifact_and_log_primitives.salted_set_merkle_construction` (all 4 items: `sparse-set-d16-empty`, `sparse-set-d16-auth`, `sparse-set-d20-certs`, `sparse-set-d34-members-gt-2pow32`).
- **Interpretation:**
  - `node(level, prefix) = H_tag("seallink-merkle-node/1", child(level-1, 2·prefix) || child(level-1, 2·prefix+1))`.
  - An occupied level-0 slot holds `L`; an empty subtree holds `M(level, prefix)`.
  - `steps[i]` is the sibling at level `i` (bottom-up). `side = "R"` iff bit `i` of `slot` is 0. The fold follows SPEC-02 §5.3 step 5.
  - The roots, published proofs and `slot_index = 17075411532` all reproduce.
- **Patch:** Append to SPEC-03 §3.1 item 1: "Internal node at `(level, prefix)`, `level >= 1` = `H_tag("seallink-merkle-node/1", N(level-1, 2·prefix) || N(level-1, 2·prefix+1))`; occupied slots hold `L`. `SetEntryMerkleProof.steps[i]` (`i = 0..D-1`) is the sibling at level `i`, with `side = "R"` iff bit `i` of the slot is `0`, folded per SPEC-02 §5.3 step 5."

## MERKLE-G3: log `batch_root` "over tagged leaves" has two readings

- **Spec:** SPEC-05 §6 item 2: "`batch_root`: constructed via `SPEC-02 §5.3` over tagged leaves `H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`".
- **Readings:**
  - (A) The log-entry digest is the SPEC-02 item digest `d_i`, so `L_i = H_tag("seallink-merkle-leaf/1", d_i)`.
  - (B) The log-entry digest *replaces* `L_i`.
- **Vectors:** `security-conformance.json` checkpoints with `batch_count == 1`, e.g. `d11-release-log-tracked-admit`, `d11-release-reinstated-allowed-admit`, `d12-b8-routine-role-and-owner-rotation-state-inclusion-admit`, `d15-cred-log-tracked-valid-admit`. All 31 distinct roots checked match (A); none match (B).
- **Interpretation:** (A). `log::log_batch_root` feeds entry digests to `batch::BatchTree`, and `BatchMerkleProof.leaf_digest` is the entry digest.
- **Patch:** "`batch_root`: the SPEC-02 §5.3 tree over item digests `d_i = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)` (so `L_i = H_tag("seallink-merkle-leaf/1", d_i)` and `BatchMerkleProof.leaf_digest = d_i`)".

## MERKLE-G4: `peaks[]` and `append_rfc9162_leaf` are undefined

- **Spec:** SPEC-05 §6 item 4 (`invalid_checkpoint_chain`): "given confirmed `cp_prev` and `peaks[]` of length `popcount(k - 2)` matching `cp_prev.checkpoints_root`) violates `append_rfc9162_leaf(peaks, k - 2, C_{k-2}) == cp_next.checkpoints_root`". The spec does not say:
  - the order of the peaks;
  - what "matching" means (how peaks bag into a root);
  - how to handle `k == 2`, where there are zero peaks but `checkpoints_root = H_tag("seallink-log-ckpt-empty/1", b"")`;
  - how append works.
- **Vectors:** `wire-jcs-and-hashes.json` `rfc9162_checkpoints_tree.peaks_3 = [MTH(C0,C1), C2]`, which fixes left-to-right, largest-first order. The derived checks `append(peaks_3, 3, C3) == mth_4` and `append(peaks(4), 4, C4) == mth_5` also pass.
- **Interpretation:**
  - The peaks are the roots of the perfect subtrees of the binary decomposition of `n`, taken left to right.
  - "Matching" means the right fold `M(p0, M(p1, … p_last))` equals the root, which is the RFC 9162 MTH.
  - Zero peaks match only `H_tag("seallink-log-ckpt-empty/1", b"")`.
  - Append pushes the new leaf, merges the last two peaks once per trailing 1-bit of `n`, then bags.
- **Patch:** Add those four sentences to SPEC-05 §6 item 4 (or §6 item 2 next to `checkpoints_root`).

## MERKLE-G5: SMT child order and bitmap-to-sibling mapping are implicit

- **Spec:** SPEC-05 §6 item 3 says: "Uses MSB-first bit order (`d = 0` at root, `d = 255` at leaf)" … "MSB-first `bitmap_hex` (32 B) and bottom-up `siblings[]` (`h = 1..256`, `len == popcount(bitmap_hex)`), enforcing canonical **`sib != D[h - 1]`** for every `1`-bit". It does not say that key bit `0` selects the left child, or that bitmap bit `d` governs the sibling consumed at step `h = 256 - d`.
- **Vectors:** `wire-jcs-and-hashes.json`:
  - `smt256_fixed_depth.absence_proof` (bitmap `0x80…`, one root-level sibling);
  - `smt256_fixed_depth.inclusion_proof` (bitmap `0x08…`);
  - `smt256_multi_leaf.proofs[0..2]`.
- **Interpretation:** At depth `d`, a key with bit `d` = 0 goes to the left child. Bitmap bit `d` (MSB-first) is set iff the sibling of the depth-`d+1` path node is non-default. Siblings are consumed for `h = 1..256` (`d = 255..0`).
- **Patch:** Append to SPEC-05 §6 item 3: "At depth `d` the path descends left iff bit `d` of `k` is `0`; bitmap bit `d` (MSB-first) is set iff the sibling at height `h = 256 - d - 1` is not `D[h]`; `siblings[]` lists the set bits from `d = 255` down to `d = 0`."

## MERKLE-G6: the SMT leaf value `v` is never defined (informational, for sl-logs)

- **Spec:** SPEC-05 §6 item 3 says: "leaf `L(k, v) = H_tag("seallink-smt-leaf/1", k || v_32B)`". `SmtProof.value` is `Hex64`. Nothing says what `v` is.
- **Vectors:** In `security-conformance.json`, all 54 `"included"` `SmtProof.value`s equal `content_addr` of a `seallink-log-revocation/1` (25) or `seallink-log-reinstatement/1` (29) envelope present in the same case, e.g. `d11-fraud-mode3a-illegal-deletion-to-empty-admit` and `d11-fraud-mode3b-state-seq-rollback-admit`.
- **Interpretation:** `sl-merkle::smt` is generic over `v`. Callers (sl-logs) should use `v = content_addr(state_record)`.
- **Patch:** "… where `v = content_addr(state_record)` of the current `seallink-log-revocation/1` / `seallink-log-reinstatement/1` for `k`."

## MERKLE-G7: the checkpoints-tree leaf input is named inconsistently

- **Spec:** SPEC-05 §6 item 2 says: "`C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || object_id_32B(cp_{i+1}.payload))`". `schemas/log.schema.json#/$defs/CheckpointsInclusionProof.description` instead says "where each leaf C_i = object_id(cp_i.payload)", which has no tag, no `uint64_be` prefix, and is off by one in the index.
- **Vectors:** `wire-jcs-and-hashes.json` `rfc9162_checkpoints_tree.checkpoint_content_addrs`. The label says *content addresses*, but the values are fed where the spec says `object_id`. `mth_3/4/5` reproduce only with the SPEC-05 formula (tag plus `uint64_be(i+1)`).
- **Interpretation:** This crate follows SPEC-05. `rfc9162::checkpoint_leaf(seq, object_id)` uses `seq = i + 1`, and the vector values are treated as opaque 32-byte payload object ids.
- **Patch:**
  - Rename the vector field to `checkpoint_object_ids`.
  - Change the schema description to "each leaf `C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i+1) || object_id(cp_{i+1}.payload))`".
