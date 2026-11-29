# internal/merkle — SPEC-GAPS notes (clean-room, v1.0.0-draft.16)

Scope: salted sparse masked sets, SPEC-02 §5.3 batch tree, RFC 9162 checkpoints
tree, SMT256, fs-verity / target ids, log ids / entry digests, journal chain,
clause commitments. Every vector in scope passes. The items below are places where
the vector pins something the normative text leaves unstated or contradicts.

---

## G-01 — MEDIUM — Sparse-set internal node hash, tree positions and proof-step semantics missing from SPEC-03

- **Citation:** `spec/SPEC-03-identity-and-custody.md` §3.1 lines 72–83 define only the leaf
  (`L = H_tag("seallink-merkle-leaf/1", leaf_digest)`), `slot()`, and `M(level, prefix)`.
  The internal node `seallink-merkle-node/1` appears only in the *description* of
  `schemas/common.schema.json#/$defs/SetEntryMerkleProof` (line 853). The `{side, hash}` fold
  rules appear only in `SPEC-02 §5.3` step 5 (lines 246–248), and only for the batch `MerkleProof`.
  The following are never stated: the child numbering of `(level, prefix)`; which slot bit picks
  left or right; and that `steps[]` runs bottom-up from level 0.
- **Exposed by:** every `salted_set_merkle_construction` proof (`sparse-set-d16-auth`,
  `sparse-set-d20-certs`, `sparse-set-d34-members-gt-2pow32`). A publisher needs the prefix
  numbering to place the right `M(level, prefix)` siblings.
- **Chosen:** `node(l, r) = H_tag("seallink-merkle-node/1", l || r)`. The children of
  `(level, prefix)` are `(level-1, 2·prefix)` on the left and `(level-1, 2·prefix+1)` on the right.
  Slot `s` sits in subtree `(level, s >> level)`. `steps[l]` is the sibling at level `l`, with
  `side = "L"` iff bit `l` of `s` is 1. The fold is SPEC-02 §5.3 step 5.
- **Patch (SPEC-03 §3.1, after the mask bullet):** "Internal nodes are
  `node(l, r) = H_tag("seallink-merkle-node/1", l || r)`. For `level >= 1` the subtree `(level, prefix)`
  has left child `(level-1, 2·prefix)` and right child `(level-1, 2·prefix+1)`; slot `s` lies in
  `(level, s >> level)`. `SetEntryMerkleProof.steps[l]` (`l = 0..D-1`, bottom-up) is the sibling
  subtree at level `l`, with `side = "L"` iff bit `l` of the slot is 1, folded exactly as SPEC-02 §5.3 step 5."

## G-02 — MEDIUM — Checkpoint leaf `C_i`: schema description and vector naming contradict SPEC-05

- **Citation:** `spec/SPEC-05-contracts-and-credentials.md` line 156 gives
  `C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i+1) || object_id_32B(cp_{i+1}.payload))`.
  `schemas/log.schema.json` line 120 (`CheckpointsInclusionProof.description`) says
  "each leaf C_i = object_id(cp_i.payload)". That form is untagged, has no seq prefix, and uses
  index `i` where SPEC-05 uses `i+1`. The vector input key is `checkpoint_content_addrs`
  (`vectors/wire-jcs-and-hashes.json` line 163). But SPEC-05 requires the payload `object_id`,
  NOT `content_addr` (envelope hash). That is the stated reason chaining survives RBF re-signing.
- **Exposed by:** `rfc9162_checkpoints_tree` (`mth_3/4/5`, `peaks_3`, `inclusion_idx2_in_5`).
  These pass ONLY with the SPEC-05 tagged formula, treating the supplied values as `object_id`s.
- **Chosen:** the SPEC-05 text.
- **Patch:** change the schema description to
  "C_i = H_tag('seallink-log-ckpt-leaf/1', uint64_be(i+1) || object_id(cp_{i+1}.payload)) (SPEC-05 §6)".
  Rename the vector key to `checkpoint_object_ids`.

## G-03 — MEDIUM — SMT256 bitmap bit ↔ depth mapping and child direction not stated

- **Citation:** SPEC-05 lines 160–161 say "MSB-first bit order (`d = 0` at root, `d = 255` at leaf)"
  and "MSB-first `bitmap_hex` (32 B) and bottom-up `siblings[]` (`h = 1..256`)". `schemas/log.schema.json`
  line 73 says "bottom-up siblings ordered d=255..0". Nothing says which bitmap bit stands for which
  `d`/`h`. Listing siblings by `h = 1..256` actually suggests bit `i` ↔ `h = i+1`, which is the reverse
  of what the vectors use. Nothing says that key bit 0 means the left child.
- **Exposed by:** `smt256_fixed_depth.inclusion_proof` (`08 00..` → d=4), `.absence_proof` (`80 00..` → d=0),
  and `smt256_multi_leaf.proofs[2]` (`62 00..` → d ∈ {1,2,6}).
- **Chosen:** bitmap bit `d` (MSB of byte 0 is `d = 0`) is 1 iff the sibling at the depth-`d` branch
  (parent height `h = 256-d`, sibling height `h-1`) differs from `D[h-1]`. `siblings[]` lists the 1-bits
  from `d = 255` down to `d = 0`. Key bit `d` = 0 means the path goes left.
- **Patch (SPEC-05 §6 item 3):** "Bit `d` of `bitmap_hex` (bit `7 - (d mod 8)` of byte `floor(d/8)`)
  refers to the branch at depth `d`. `siblings[]` lists the set bits in decreasing `d`. At depth `d`,
  key bit 0 descends left: `node(cur, sib)`; key bit 1 descends right: `node(sib, cur)`."

## G-04 — MEDIUM — `journal_commit_vectors` entries are not schema-valid `JournalEntry` objects

- **Citation:** SPEC-06 §6 item 1 (`spec/SPEC-06-grants-and-delegation.md` line 190) requires every
  `entry_n` to pass full wire validation before hashing. `schemas/invocation.schema.json` `JournalEntry`
  (lines 521+) requires `type, journal_id, pos, prev_commitment, kind, body`. The vector `steps[].entry`
  (`wire-jcs-and-hashes.json` line 1115+) is only `{kind, pos, body}`, and `c_after` is computed over the
  JCS of that partial object. A conformant implementation that validates before hashing cannot consume
  the vector. A reader also cannot tell whether `type`/`journal_id`/`prev_commitment` are meant to be
  left out of the hash. The spec also leaves implicit that `journal_id` and `c(n-1)` enter the hash as
  raw 32 bytes, not hex text. Only the vector pins that.
- **Exposed by:** `journal_commit_vectors` (`c0`, `step-1-closure`, `step-2-nonce`).
- **Chosen:** `JournalNext` hashes exactly the object it is given. Raw 32-byte `journal_id` / `c(n-1)`.
- **Patch:** regenerate the vector with full entries
  (`{type: "seallink-journal-entry/1", journal_id, pos, prev_commitment: hex(c(n-1)), kind, body}`).
  Add to SPEC-06: "`journal_id` and `c(n-1)` are the raw 32-byte values".

## G-05 — LOW (resolved only by out-of-scope vectors) — `batch_root` leaf construction

- **Citation:** SPEC-05 line 154 says "`batch_root`: constructed via SPEC-02 §5.3 over tagged leaves
  `H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`". It is unclear whether these values
  replace `L_i`, or are the `item_digest_32B` inputs (deduplicated, sorted, then wrapped by
  `seallink-merkle-leaf/1`). It is also unclear whether `batch_count` counts entries before or after dedup.
- **Exposed by:** no in-scope vector (`log_entry_digests` gives only the digests).
  `vectors/security-conformance.json` cases 790 (`d11-fraud-mode2-unified-100pct-close`) and 1060
  confirm the item-digest reading: `leaf_digest == entry digest`, and `batch_root == MerkleLeaf(leaf_digest)` for N=1.
- **Chosen:** item-digest reading (`LogBatchRoot`).
- **Patch:** "`batch_root` = SPEC-02 §5.3 root with `item_digest_32B = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`;
  `batch_count` = number of distinct item digests." Add a multi-entry `batch_root` vector to `wire-jcs-and-hashes.json`.

## G-06 — LOW — `log_id` preimage: `issuer_registration` shape unstated; vector input keys differ

- **Citation:** SPEC-05 line 141 gives the shape of `genesis_seal_outpoint` (`{"txid","vout"}`) but
  lists `"issuer_registration"` with no shape. The vectors `log_id_golden` / `log_id_with_predecessor`
  supply `name` / `registration` rather than `issuer_name` / `issuer_registration`.
- **Exposed by:** `log_id_golden`, `log_id_with_predecessor`. They pass only with
  `issuer_registration` = Outpoint object `{txid, vout}`, i.e. the checkpoint's `issuer.registration`
  (`RoleIssuerPin`, `common.schema.json` line 456).
- **Patch:** spell out the template: `{"genesis": Hex64, "genesis_seal_outpoint": {"txid","vout"}, "issuer_name": issuer.name,
  "issuer_registration": {"txid","vout"} (= issuer.registration), "network", "role" [, "predecessor_log_id", "predecessor_terminal_denials_root"]}`.
  Rename the vector keys to match.

## G-07 — LOW — `append_rfc9162_leaf` and `peaks[]` are used but not defined

- **Citation:** SPEC-05 line 172 (Mode 4) uses "`peaks[]` of length `popcount(k - 2)`" and
  `append_rfc9162_leaf(peaks, k - 2, C_{k-2})`. It defines neither the peak order nor the fold. It also
  does not say that zero peaks (k = 2) map to `H_tag("seallink-log-ckpt-empty/1")` rather than RFC 9162's `SHA-256("")`.
- **Exposed by:** `rfc9162_checkpoints_tree.peaks_3` (= `[MTH(C0,C1), C2]`).
- **Chosen:** peaks run left to right, largest subtree first. Root = `M(p_0, M(p_1, … p_last))`.
  Append merges trailing peaks while the low bits of `size` are 1. Zero peaks give the ckpt-empty root.
- **Patch:** add those three sentences to SPEC-05 §6 item 4.

## G-08 — LOW — Sparse-set collision order unspecified; no multi-entry set vector

- **Citation:** SPEC-03 lines 74–77 say "(with counter `ctr = 0, 1, ...` skipping any collision)" but
  do not give the order in which entries are placed, so it is unclear which entry keeps `ctr = 0` on a
  collision. This only affects publishers, but no vector has N ≥ 2. So the multi-leaf masked construction
  (masks only on fully empty subtrees, `node()` over mixed subtrees) and collision skipping are not
  vector-tested.
- **Chosen:** entries are placed in the given order. Duplicate leaf digests are rejected.
- **Patch:** add a vector with N ≥ 2 and a forced collision (e.g. D=1 or a crafted seed). Either state
  "entries are placed in ascending `leaf_digest` order" or mark the order as publisher-local.

## G-09 — LOW — `SetEntryMerkleProof.root` / `.leaf_digest` equality not mandated

- **Citation:** SPEC-03 line 83 requires "Merkle inclusion of `H_tag(entry.type, JCS(entry))` in
  `head.merkle_root`". It never requires `proof.root == head.merkle_root` or
  `proof.leaf_digest == H_tag(entry.type, JCS(entry))`. A verifier that folds from the recomputed digest
  and ignores `proof.root` / `proof.leaf_digest` would accept proofs whose redundant members are junk,
  which creates acceptance divergence between implementations.
- **Chosen:** require all three to be equal (`ErrLeafMismatch` / `ErrRootMismatch`).
- **Patch:** add "`proof.leaf_digest` MUST equal `H_tag(entry.type, JCS(entry))` and `proof.root` MUST equal `head.merkle_root`".

## G-10 — LOW — `fsverity_sha256_linux[2]` describes its data in free text

- **Citation:** `vectors/wire-jcs-and-hashes.json` line 62: `"pattern": "4096*0x41 || 100*0x42"`.
  The other cases use `data_hex` or a structured `data_pattern {byte, length}`, so a runner has to parse prose.
- **Patch:** `"data_pattern": [{"byte": 65, "length": 4096}, {"byte": 66, "length": 100}]`, or `data_hex`.

## G-11 — LOW — `content_addr` of unsigned objects (set heads)

- **Citation:** SPEC-01 §3 SL-WIRE-011 defines `content_addr = SHA256(signed_bytes)`, but `signed_bytes`
  is only defined for signed envelopes. SPEC-03 line 83 still requires
  `content_addr(head) == owner_manifest.sets[set_kind].sha256` for the unsigned `seallink-set-head/1`.
- **Chosen:** `SHA256(JCS(full document))` (`ContentAddrUnsigned`, used by `CheckSetHeadPin`).
  No in-scope vector exercises it.
- **Patch:** add "for unsigned objects `signed_bytes = payload_bytes` = JCS of the full document".
