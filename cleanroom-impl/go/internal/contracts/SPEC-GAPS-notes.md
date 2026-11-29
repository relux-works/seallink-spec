# SPEC-GAPS notes — `internal/contracts` (assent / contract_assents / termination / verdict / historical_rereg / Step 8)

Clean-room findings where `v1.0.0-draft.16` spec text was silent, ambiguous or contradictory
and behavior had to be inferred from `vectors/*.json`. Severity is a guess.

## G-1 (LOW) — autonomous assent signed under a non-party policy: `WIRE_SIGNATURE` vs `CONTRACT_ASSENT_INVALID`
- Citations: SPEC-05 §2.2 item 1, bullet "autonomous party" (`signatures.policy` MUST strictly equal `party.signing_policy`, citing `SL-WIRE-013`); SPEC-01 §4.2 rule 4 (policy mismatch → `WIRE_SIGNATURE`); `registry/refusal-codes.json` `CONTRACT_ASSENT_INVALID` ("invalid party seallink-assent/1").
- Vectors: `branch-contract-assents-invalid-member`. Party p2's assent carries a valid signature under p1's policy, and the vector expects `CONTRACT_ASSENT_INVALID`.
- Chosen: `verify_assent` returns `CONTRACT_ASSENT_INVALID` when `signatures.policy != party.signing_policy`. A signature that does not verify against its own embedded policy still fails `WIRE_SIGNATURE` at SPEC-01 §7 Step 9b.
- Patch (SPEC-05 §2.2 item 1): "…whose `signatures.policy` MUST strictly equal `party.signing_policy` (`CONTRACT_ASSENT_INVALID` on mismatch; signatures that fail against their own policy refuse `WIRE_SIGNATURE` at the wire step)."

## G-2 (MEDIUM) — ward-mode party whose origin is no longer a ward
- Citations: SPEC-05 §2.1 item 1 (a ward party has no static `signing_policy`), §2.2 item 1 ward bullet, §2.3 item 3; SPEC-04 §3.3 applies only "while a subject is in `ward` status". Nothing says what happens when a `ward_origin_id` party is emancipated or its origin was never a ward.
- Vectors: `branch-assent-adult-missing-signing-policy` and `d14-b10-assent-origin-party-name-mismatch-refuse` expect `CONTRACT_ASSENT_INVALID`. `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse` expects `GUARDIAN_QUORUM_UNMET`, even though its party `name_pin` does not match the origin binding. That means the ward-status branch must run before the `name_pin` ↔ binding (`ORIGIN_BINDING_INVALID`) check.
- Chosen: verify the origin bundle, then check `origin_id`, then branch on ward status:
  - not a ward and `guardian_approvals[]` present → `GUARDIAN_QUORUM_UNMET`;
  - not a ward and a `signatures` envelope → `CONTRACT_ASSENT_INVALID`;
  - otherwise bind `name_pin` (`ORIGIN_BINDING_INVALID`), then run the SL-ORIG-006 precedence.
- Patch (SPEC-05 §2.2 item 1): "If the verified origin of a `ward_origin_id` party is not in `ward` status at the evaluation height, that party cannot act. `guardian_approvals[]` refuse `GUARDIAN_QUORUM_UNMET` and self-signed envelopes refuse `CONTRACT_ASSENT_INVALID`. These checks run before the `name_pin` binding check. The contract must be re-concluded with an autonomous party entry."

## G-3 (MEDIUM) — freshness reference for live / unanchored assents
- Citations: SPEC-05 §2.2 item 1 "Assent freshness anchored at conclusion/issuance". It requires the `0x07` `block_time`, or the confirmed `0x01` grant-anchor `block_time` for unanchored contract grants, fails closed with `CHAIN_FRAME_INVALID` when the `block_time` is missing, and says "NEVER silently falling back to local wall-clock `now`".
- Vectors that evaluate live assents against ChainView `now` (no `anchor_time` or `anchor_height`): `bnd-assent-now-eq-exp-refuse` ("exact now == expires_at"), `bnd-assent-exact-72h-ttl-admit`, `branch-assent-expired`.
- Invocation vectors: `d7-b10-issuance-prep-without-assent-addrs-admit` admits, but its `0x01` grant anchor tx has no `block_time`. `d8-r2-02-contract-anchor-missing-block-time-refuse` refuses `CHAIN_FRAME_INVALID` only when a `0x07` anchor is presented.
- Chosen:
  - explicit `anchor_time` wins;
  - with no `anchor_height` (live), use the decision clock `now`;
  - anchored, require `block_time` from the presented `0x07` tx (`CHAIN_FRAME_INVALID`).
- `VerifyContractBundle` exposes `BundleOpts.AnchorTime` so the pipeline can pass a `0x01` grant-anchor `block_time` when it has one.
- Patch: "Live verification of a not-yet-anchored contract (`anchor_height = None`) evaluates freshness against the decision clock `now`. Once a `0x07` anchor is presented its `block_time` is mandatory (`CHAIN_FRAME_INVALID`)." Alternatively, add `block_time` to the `0x01` anchors in the invocation vectors and keep the strict text.

## G-4 (MEDIUM) — `machine_terms.config_sha256` mismatch code
- Citations: SPEC-05 §2.1 item 3(b) puts `machine_terms.config_sha256 == contract.config_sha256` under "`CONTRACT_TERMS_MISMATCH` on missing disclosure or mismatch". SPEC-05 §2.4 and PROFILE-agent-v1 §6 use `CONTRACT_CONFIG_MISMATCH` for runtime config.
- Vector: `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` expects `CONTRACT_CONFIG_MISMATCH`.
- Chosen: `CONTRACT_CONFIG_MISMATCH`.
- Patch (SPEC-05 §2.1 item 3): "(b) any declared `machine_terms.config_sha256` equals `contract.config_sha256` (`CONTRACT_CONFIG_MISMATCH`)".

## G-5 (MEDIUM) — `0x08` termination / `0x03` verdict frames need not sit in the seal-spending tx
- Citations: SPEC-05 §2.3 item 3 ("The **spending transaction** SHOULD carry `OP_RETURN` action `0x08`…") and §3 item 3 ("A grant-seal revocation spend MAY include `OP_RETURN` action `0x03`…").
- Vectors: `d7-obj-termination-party-signed-0x08-admit` (`spend_txid` has no inputs) and `d7-obj-verdict-ordinal1-0x03-admit` (`anchor_txid` has no inputs) both admit.
- Chosen: check only that the frame is confirmed, unique and valid (`SLNK`), with the right action and commitment (`typed_digest`). Missing tx or frame → `CHAIN_FRAME_INVALID`. The spend relationship is not checked.
- Risk: anyone can anchor "evidence" frames in unrelated transactions. Closure still follows the seal spend alone, so the impact is evidentiary.
- Patch: require `spend_txid` to spend `contract.seal` (termination) and `anchor_txid` to spend the bound grant's revocation seal (verdict), else `CHAIN_FRAME_INVALID`. Regenerate the two admit vectors with the spending input.

## G-6 (LOW) — `termination_branch` vs script-derived termination type
- Citations: SPEC-05 §2.3 item 2 (type derived strictly from `seal.script_policy`) and item 3 (signer class keyed by `termination_branch`). Nothing says whether the claimed branch must be consistent with the derived type.
- Vector: `d13-m10-termination-by-ward-with-guardian-approvals-admit` admits `termination_branch = "either_party"` under an `arbiter_or_both` seal.
- Chosen: not enforced; the branch only selects the signer class.
- Patch: either state "the branch selects the authorized signer class only", or require `termination_branch ∈ allowed(TerminationType(seal))` (`arbiter_or_both` → {`arbiter`, `both_together`}) and fix the vector.

## G-7 (LOW) — ward arbiter-branch / non-party ward termination refusal codes
- Citations: RUNNERS.md §3.2 lists `WARD_AUTONOMOUS_FORBIDDEN` for `verify_termination` ("ward `arbiter` branch refused"). SPEC-05 §2.3 item 3 says `WIRE_SIGNATURE` on signer mismatch. SPEC-04 §3.3 step 2 maps a `guardian_context.origin_id` mismatch to `ORIGIN_UNVERIFIED`.
- Vectors: `d14-h08-termination-ward-arbiter-branch-refuse` expects `WIRE_SIGNATURE`. `d13-mk-termination-ward-nonparty-origin-refuse` (`guardian_context.origin_id` is not a contract ward party) also expects `WIRE_SIGNATURE`.
- Chosen: `WIRE_SIGNATURE` for both. A ward origin that is not a party means no authorized signer, so it is not an SL-ORIG-006 step-2 mismatch.
- Patch: in the RUNNERS.md §3.2 `verify_termination` row, change the refusal to `WIRE_SIGNATURE` (arbiter branch / non-party origin) and keep `WARD_AUTONOMOUS_FORBIDDEN` only for a ward-context termination without `guardian_approvals[]`.

## G-8 (LOW) — SL-ORIG-006 "Pass 1 before any signature" vs SPEC-01 §7 Step 9b
- Citations: SPEC-04 §3.3 item 4 says Pass 1 runs "before testing any entry's cryptographic signature". SPEC-01 §7 Step 9b.4 already verifies every `guardian_approvals[i].signatures` against its embedded policy at the wire step (`WIRE_SIGNATURE`).
- Vectors: none exposes the conflict (an inactive slot whose approval signature is also self-inconsistent).
- Chosen: wire step first, which matches the "first failure" rule of SPEC-01 §7.
- Patch (SPEC-04 §3.3): "Pass 1 precedes the authoritative-policy, `0x0b` and quorum checks. A self-inconsistent `SignatureSet` already fails `WIRE_SIGNATURE` at SPEC-01 §7 Step 9b."

## G-9 (LOW) — distinct-guardian key `(name, registration)` vs registration outpoint
- Citations: SPEC-04 §3.1 item 4 and §3.3 item 4: "pairwise-distinct `(name, registration)` guardians".
- Vector: `branch-ward-duplicate-guardian-registration`. Two slots name different guardians (`id/parent-a`, `id/parent-b`) with the same registration outpoint, and the vector expects `GUARDIAN_INACTIVE`. On a real chain a registration outpoint names exactly one name.
- Chosen: (in `origin.VerifyApprovals`, owned by the origin package) key distinctness on the registration outpoint. See the requested change in the final report.
- Patch: "pairwise-distinct `registration` outpoints (and hence `(name, registration)`)".

## G-10 (LOW) — `historical_rereg` "old holder live `NAME_OWNER_MISMATCH`"
- Citations: RUNNERS.md §4.4 `historical_rereg`; SPEC-02 §1.1 (lineages addressable by pinned registration after expiry); SPEC-02 §2.1 liveness (`NAME_EXPIRED`).
- Vector: `accept-historical-eternal-credential-survives-expiry-and-reregistration`. Resolving by the pinned, expired old registration naturally yields `NAME_EXPIRED`, but the contract demands `NAME_OWNER_MISMATCH`.
- Chosen: live lookup of the current lineage of the name string with `expected_owner_policy = old_owner_policy` → `NAME_OWNER_MISMATCH`.
- Patch (RUNNERS.md): "old holder live: `resolve_name(name, expected_owner_policy=old_owner_policy)` (current lineage) → `NAME_OWNER_MISMATCH`".

## G-11 (LOW) — `assent_output` "N-of-N P2WSH" not enforced
- Citations: SPEC-05 §2.2 item 3(a); `schemas/contract.schema.json` `assent_output` description ("N-of-N P2WSH").
- Vector: `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` uses a `{"kind":"key"}` (P2WPKH) `assent_output` and admits.
- Chosen: require that the output exists with the compiled `script_policy` and that the confirmed `0x07` tx (`h <= h_anchor`, committing `contract_id`) spends it. No N-of-N shape check.
- Patch: either drop "N-of-N P2WSH" from the normative text or require `script_policy = multisig(N, parties' keys)` and regenerate the vector.

## G-12 (LOW) — `CONTRACT_SEAL_MISSING` vs `SEAL_UNAVAILABLE` boundary
- Citations: SPEC-05 §2.3 item 1 ("`CONTRACT_SEAL_MISSING` on conclusive absence/mismatch; `SEAL_UNAVAILABLE` on inconclusive read"); SPEC-02 §6.1 (an unknown or unconfirmed creation tx is `unavailable`).
- Vectors: only "no `seal` member" (`branch-fw-contract-missing-seal`, matrix `CONTRACT_SEAL_MISSING`).
- Chosen:
  - `CONTRACT_SEAL_MISSING`: `seal` absent, uncompilable or non-`ContractSealScriptPolicy`, creation tx unknown to the txindex node, output missing, or script mismatch;
  - `SEAL_UNAVAILABLE`: node unreachable, creation tx unconfirmed, or depth below `operator_min_depth`.
- Patch: enumerate the cases in SPEC-05 §2.3 item 1.
