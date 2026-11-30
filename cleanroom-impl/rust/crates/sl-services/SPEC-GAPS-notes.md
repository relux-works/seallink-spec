# sl-services: SPEC gaps (SealLink v1.0.0-draft.16)

Each entry: id, citation (with a short verbatim quote), exposing vectors, the interpretation this
implementation chose (marked `// SPEC-GAP <id>` in code), and a minimal spec patch. All entries
live in `crates/sl-services`; the `migration` / `federation` runners
(`crates/sl-conform/src/runners/services.rs`) add no interpretation of their own.

## SERV-G1: who signs `migration-accept`
- **Spec:** SPEC-03 §3.1 signer matrix: "`"migration-accept"` | **`link.grant` (`bip340` `SignatureSet`) ONLY**"; SPEC-07 §2.2 (d): "Verified `dest_executor`-signed `seallink-statement/1` (`statement_kind = "migration-accept"`, `issuer == dest_executor` exact `NamePin`, ...)".
- **Vectors:** `d7-obj-migration-4step-cutover-admit` (dest `id/mail-host-b` has no `link.grant`; the statement is signed by its manifest `service.receipt_key` `95971f…`), `d8-2a-migration-activate-full-proofs-admit` (dest `link.grant` `47d031…` != signer `f3a21b…` = its `service.receipt_key`), `d8-mk-2a-migration-assent-exact-iat-admit`, `d10-h14-migration-spent-predecessor-seal-and-fence-admit`, `d10-l1-migration-exact-depth-predecessor-spend-admit`.
- **Readings:** spec text: `link.grant` only; vectors: the destination's confirmed `service.receipt_key` (the same signer class as `migration-fence`).
- **Interpretation:** follow the vectors. `migration-accept` is verified like `migration-fence` (wire, observation, pins, `not_before <= now < not_after`, issuer pinned to `dest_executor` and resolved, origin gate, confirmed manifest `service.receipt_key` binding, optional seal) by `statement::verify_receipt_key_statement`; `migration-fence` itself uses `sl_identity::verify_statement`.
- **Patch:** SPEC-03 §3.1 row `migration-accept`: "Incoming destination `service.receipt_key` (`bip340` `SignatureSet`) ONLY — NEVER device key".

## SERV-G2: total check order of `verify_federation_disclosure`
- **Spec:** SPEC-07 §3 lists the Phase 1 / Phase 2 requirements ("require BOTH live `ChainView` and `FencedJournal` (`FEDERATION_POLICY_DENIED` if either is omitted), require a **concrete `executor`** ..., enforce full grant height & calendar window ..., Witness Profile `W` ..., live revocation seal ..., AND full `contract_id` / `framework_id` verification ...") but no first-failure order.
- **Vectors:** `d8-mk-2a-federation-wrong-network` (`CHAIN_MISMATCH` although no journal: pins before the journal requirement), `d9-b3-core-only-federation-action-unsupported` (gate first, no journal), `d15-federation-grant-not-after-unix-refuse` (`GRANT_WINDOW_CLOSED` although the peer is untrusted), `d14-h08-federation-missing-issuance-txid-refuse` (`CHAIN_FRAME_INVALID` although quotas are missing), `d13-mk-federation-grant-issuer-0x0b-compromised-refuse` (`CRED_ISSUER_CLOSED` although quotas and `issuance_txid` are missing), `d10-l1-federation-ward-pii-deferred-refuse` (`WARD_AUTONOMOUS_FORBIDDEN` although approval and anchor are missing), `d9-m9-federation-bare-key-recipient-refuse` (recipient mode before the owner command's `target_executor`), `d16-mut-federation-local-executor-mismatch-refuse` (executor before contract), `branch-fed-pii-level1-approval-rejected`.
- **Interpretation:** module gate → wire + pins of grant / contract / framework / manifests → ChainView + journal present → phase → concrete executor and local pins → SPEC-06 §4 Step 4 observation, Step 5 journal → Step 6 closures → Step 7 issuer / role / `0x0b` / origin / ward (Phase-2 ward → `WARD_AUTONOMOUS_FORBIDDEN`) → Step 10a window → `revocation.mode == "seal"` and not `single_use` → issuance anchor → live seal → contract (SERV-G9) → phase policy (`FEDERATION_POLICY_DENIED`) → Phase-2 owner command (read-only) → one `nonce` entry. The approval's `command` / `level` are policy-checked (`FEDERATION_POLICY_DENIED`) before its own wire pipeline (whose schema pins `level: 2`). An approval whose `owner` is not the grant issuer refuses `DEVICE_UNAUTHORIZED` (no vector). "Zero PII and zero external mutation tools inside the screening context" is read as a runtime boundary of the screening executor, not an admission refusal.
- **Patch:** add a numbered first-failure order to SPEC-07 §3 (as SPEC-06 §4 does for invocations).

## SERV-G3: federation `policy` / `peer_ctx` members
- **Spec:** SPEC-07 §3: "`peer_id` in `policy.trusted_peers`", "concrete isolated vault `executor` (matching `expected_target_executor` when configured)", "`len(route_hops) == 1`, AND `route_hops[0].actor == grant.recipient.name`", "via `issuance_txid`"; no schema defines `policy` or `peer_ctx`.
- **Vectors:** `d16-mut-federation-local-executor-mismatch-refuse` (`policy.local_executor` `{name, key}` vs `grant.executor` → `GRANT_EXECUTOR_MISMATCH`), `d12-mut-fed-*` (`policy.peer_min_tier` / `peer_ctx.peer_tier`), `d16-*` (`policy.peer_policies`), `federation-contour-a-p256-l2-admit`, `d8-2a-federation-multi-hop-relay-refuse`.
- **Interpretation:** `policy.local_executor` `{name, key}` and `policy.expected_target_executor` (name) must equal the concrete `grant.executor` (`GRANT_EXECUTOR_MISMATCH`; the latter also becomes the owner command's expected `target_executor`); `peer_ctx.peer_tier >= policy.peer_min_tier` when the floor is set; `policy.peer_policies[peer].allow_pii == false` refuses Phase 2 (peer = `peer_id`, else the named recipient); `policy.pii_contour` other than `"A"` refuses Phase 2; `peer_ctx.route_hops[0].role ∈ {screening_agent, hub, relay}` refuses; `peer_ctx.{issuance_txid, batch_proof}` form the grant's single `ProofPathEntry`; `peer_ctx.{contract, framework_contract, disclosed_clauses, manifests, origin_bundle, origin_bundles_by_oid}` form the presentation bundle. All policy failures are `FEDERATION_POLICY_DENIED`.
- **Patch:** add `FederationPolicy` / `FederationPeerContext` `$defs` (e.g. in `schemas/runner-contract.schema.json`) listing these members.

## SERV-G4: freshness of a migration holder assent
- **Spec:** SPEC-07 §2.2 (b): "Verified `seallink-assent/1` (`target_type = "seallink-migration/1"`, ...)"; SPEC-05 §2.2 item 1 anchors assent freshness at a contract / grant anchor `block_time`, which a migration does not have.
- **Vectors:** `d8-mk-2a-migration-assent-exact-iat-admit` (`now == issued_at` admits), `d8-mk-2a-migration-assent-exact-exp-refuse` (`now == expires_at` refuses).
- **Interpretation:** evaluated on the live decision clock: `issued_at <= now < expires_at` and `expires_at - issued_at <= 259200`, else `SERVICE_MIGRATION_INVALID`.
- **Patch:** SPEC-07 §2.2 (b): "fresh at the decision clock: `issued_at <= now < expires_at`, lifetime `<= 72` hours".

## SERV-G5: an origin bundle presented for a subject without origin certification
- **Spec:** SPEC-07 §2.2 (b): "if `holder` is origin-certified, `origin_bundle` MUST verify the exact matching `origin_id` AND exact canonical `NamePin` equality between `effective_binding` and `migration.holder`"; SPEC-06 §4 Step 7b applies only "If origin-certified".
- **Vectors:** `d10-l1-migration-unrelated-origin-bundle-refuse` and `d10-l1-federation-unrelated-origin-bundle-refuse` (subject `id/alice` carries no `link.origin`; the bundle certifies `id/child-leo`; both expect `ORIGIN_BINDING_INVALID`).
- **Interpretation:** a presented bundle is always verified (`sl_origin::origin_gate`) and its effective binding must equal the subject (`ORIGIN_BINDING_INVALID`), even when history detects no origin; on-chain detection still decides ward / autonomous status. Migration additionally compares the full canonical `NamePin` of the effective binding with `migration.holder`.
- **Patch:** "A presented `origin_bundle` MUST verify and bind to the subject (`ORIGIN_BINDING_INVALID`) whether or not the subject is origin-certified."

## SERV-G6: binding of the inventory and export coordinates to the signed migration
- **Spec:** SPEC-07 §2.2 step 1: "canonical `MigrationInventory` allowlist, and exact `SHA256(canonical_JCS(inventory)) == migration.inventory_sha256`"; the relation of `inventory.{migration_id, holder_name, service_type}` and `export_bundle.{source_journal_pos, source_journal_commitment}` to the migration manifest is not stated.
- **Vectors:** none isolates it (every admit case is consistent; `d10-h14-migration-stage-forbidden-export-item-refuse` also differs).
- **Interpretation:** they must equal `migration.{migration_id, holder.name, service_type, journal_pos, journal_commitment}` (`SERVICE_MIGRATION_INVALID`), checked after the item allowlist and before the hash.
- **Patch:** state the equalities in §2.2 step 1.

## SERV-G7: matching the execution-secret blocklist
- **Spec:** SPEC-07 §2.1 item 3: "a forbidden credential media type (...), a reserved secret path prefix (`.seallink/`, `seallink-secrets/`, `secrets/`, `keys/`), or a secret key-file extension (...)", while "Ordinary holder documents ... MUST NOT be falsely refused".
- **Vectors:** `d10-l1-migration-benign-prose-filename-stage-admit`, `d10-l1-migration-forbidden-pem-media-type-refuse`, `d10-h14-migration-stage-forbidden-export-item-refuse`, matrix `SERVICE_MIGRATION_INVALID`.
- **Interpretation:** media types compare by lowercase essence (parameters stripped); the prefix test applies to the start of the path after stripping leading `/` and `./`, case-insensitively; the extension test is a case-insensitive suffix of the path. `mykeys/x` and `notes/history-of-private-keys.md` are not refused.
- **Patch:** specify case-insensitive matching and the normalized path the prefix applies to.

## SERV-G8: migration mode spelling
- **Spec:** RUNNERS.md §2: "`mode` | `"activate"` (`"fence"` \| `"activate"`)"; SPEC-07 §2.2: "staging (`mode = "stage"`)" and activation (`mode = "activate"`).
- **Vectors:** `d8-2a-migration-stage-zero-writes-admit` (`"stage"`), `d8-mk-2a-migration-unknown-mode-refuse` (`"bogus"`).
- **Interpretation:** `"stage"` and `"activate"` only; any other value (including `"fence"`) refuses `SERVICE_MIGRATION_INVALID`.
- **Patch:** RUNNERS.md §2: `"stage"` \| `"activate"`.

## SERV-G9: refusal codes and order of the federation contract check
- **Spec:** SPEC-07 §3: "full `contract_id` / `framework_id` verification ... (matching `SPEC-06 §4` Step 8: live contract/framework seal, contract window & `not_after_unix`, disclosed `machine_clause_indices` -> `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`)".
- **Vectors:** `d16-mut-federation-missing-contract-refuse` and `d16-mut-federation-missing-framework-contract-refuse` (expect `FEDERATION_POLICY_DENIED`, spec `CONTRACT_NOT_PRESENTED`), `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` (expects `FEDERATION_POLICY_DENIED`, spec `GRANT_WINDOW_CLOSED`), `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (a contract whose machine clause `0` is undisclosed must not preempt the anchor refusal).
- **Readings:** spec text: `CONTRACT_NOT_PRESENTED` / `GRANT_WINDOW_CLOSED` inside the SPEC-06 Step 8 position (before Step 10); vectors: `FEDERATION_POLICY_DENIED`, after the anchor and seal checks.
- **Interpretation:** follow the vectors as far as they go: the contract check runs after the issuance anchor and live seal; missing contract / framework and a closed contract or framework window (height or calendar) refuse `FEDERATION_POLICY_DENIED`; the remaining sub-checks keep the spec codes in the §3 listing order: presentation (both) → ids (`CONTRACT_ID_MISMATCH`) and pins → live contract / framework seals (`CONTRACT_SEAL_MISSING` / `SEAL_SPENT` / `SEAL_UNAVAILABLE`) → windows → disclosed machine clauses and narrowing (`CONTRACT_TERMS_MISMATCH` / `CONTRACT_CONFIG_MISMATCH`). No assents are required (a live bearer-style check).
- **Patch:** either change the vectors to the spec codes or state in §3 that federation reports presentation and contract-window failures as `FEDERATION_POLICY_DENIED`, and give the order.

## SERV-G10: issuance anchor at the `recent_block` height
- **Spec:** SPEC-02 §4 item 4: "anchor height `A` MUST satisfy `R < A <= R + K` (... else `CHAIN_RECENCY_INVALID`)"; SPEC-06 §4 Step 10c: "`recent_block` recency (`CHAIN_RECENCY_INVALID`)".
- **Vectors:** `d16-bnd-federation-recent-block-eq-anchor-height-refuse` expects `CHAIN_FRAME_INVALID` at `A == R`; the invocation vector `bnd-grant-recency-a-eq-r-refuse` expects `CHAIN_RECENCY_INVALID` for the same condition; `d12-mut-fed-missing-recent-block-recency-invalid` expects `CHAIN_RECENCY_INVALID` for a `recent_block` off the active chain.
- **Readings:** spec and invocation vectors: `CHAIN_RECENCY_INVALID`; federation vector: `CHAIN_FRAME_INVALID`.
- **Interpretation:** in the federation anchor check only, an anchor confirmed at or below a known `recent_block` height is not this grant's issuance frame (`CHAIN_FRAME_INVALID`); an unknown `recent_block` or `A > R + K` stays `CHAIN_RECENCY_INVALID`. `sl-exec` keeps the spec code for invocations.
- **Patch:** pick one code for `A <= R` in every entry point and align the vectors.

## SERV-G11: the linkage output of `T` absent from the snapshot
- **Spec:** SPEC-02 §5.1: "`T` MUST create a native SegWit linkage output at `vout = seal_vout + 1`, and `A` MUST spend exact prevout `(seal_txid, seal_vout + 1)`".
- **Vectors:** `d10-l1-federation-ward-screening-admit` (seal tx `97c8ad44…` reports only output `0`; anchor `2c374888…` spends `:1` with an empty `scriptSig` and a P2WPKH witness `[sig, pk]`; expects `ADMIT`).
- **Interpretation:** when the snapshot does not report `T`'s output at `seal_vout + 1`, its `scriptPubKey` is reconstructed from `A`'s spending input (P2WPKH `[sig, pk]` → `OP_0 HASH160(pk)`, P2WSH → `OP_0 SHA256(witness_script)`), as Witness Profile `W` already infers unknown prevouts from the witness shape; a reported non-SegWit output, a non-empty `scriptSig` or an unparseable witness still refuses `CHAIN_TX_CONSTRUCTION`. Applies to the federation anchor check.
- **Patch:** ChainView ABI: "the snapshot MUST report every output of a seal-creation transaction that an anchor spends", or allow the witness-implied script explicitly.

## SERV-G12: migration refusal-code mapping
- **Spec:** SPEC-07 §2.2 step 4: "fail closed (`SERVICE_PROVIDER_UNBOUND` if holder's manifest does not pin `dest_executor`, `SERVICE_MIGRATION_INVALID` otherwise) unless ALL four normative activation proofs pass".
- **Vectors:** inner codes propagate in `stranger-signed-migration-rejected` (`WIRE_SIGNATURE`), `branch-mig-chain-mismatch` (`CHAIN_MISMATCH`), `branch-mig-missing-source-name` (`NAME_NOT_FOUND`), `branch-mig-missing-source-manifest` (`MANIFEST_UNAVAILABLE`), `d7-6b-migration-origin-holder-missing-bundle-refuse` (`ORIGIN_UNVERIFIED`), `d10-l1-migration-unrelated-origin-bundle-refuse` (`ORIGIN_BINDING_INVALID`), `d8-mk-2a-migration-holder-manifest-rollback` (`MANIFEST_ROLLBACK`); while `branch-mig-source-no-receipt-key`, `d7-6b-migration-bad-holder-assent-refuse` and `d10-l1-migration-bad-predecessor-script-policy-refuse` (inner `CHAIN_SCRIPT_UNSUPPORTED`) expect `SERVICE_MIGRATION_INVALID`.
- **Interpretation:** observation, resolution, manifest, origin / guardian and journal refusals of the migration, its source and its holder propagate, as does the migration's own source-key signature binding (`WIRE_SIGNATURE`); the content of the four proofs — fence and accept statements (including every inner failure), assent content and signature, predecessor seal spends, inventory — and a source manifest without `service.receipt_key` refuse `SERVICE_MIGRATION_INVALID`. A `0x0b` break of the holder's `link.grant` propagates `CRED_ISSUER_CLOSED` (no vector).
- **Patch:** list in §2.2 which codes propagate and which collapse into `SERVICE_MIGRATION_INVALID`.
