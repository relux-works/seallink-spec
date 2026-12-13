# SealLink `v1.0.0-draft.27` — Phase 1 Formal Verification & Schema Audit Report

## 1. Executive Summary & Immutable Provenance

- **Audited Target:** SealLink `v1.0.0-draft.27` pinned commit `bff37882bcfdc0c13a3f72920d9c4699480a575b` (upstream tree `d42d7b36c3cc271510377954d7864dadacdca163`, `55` spec/schema/registry/profile/conformance-schema files; **0 diff** vs `bff37882`).
- **Strict Isolation / Anti-Contamination:** Phase 1 was executed strictly clean-room against normative prose, registries, profiles, and JSON schemas ONLY. Zero Python reference scripts (`tools/*`), conformance test vectors (`vectors/*`), or external repositories were opened before this report and `lean/spec-attestation.json` were locked and SSH-signed.
- **Audit Branch & Lock Commits (SSH-signed, local only — NOT pushed to `origin`):**
  - **Commit A (`SOURCE_SHA` — Lean 4 SpecModel + Manifests):** `41679a59ef57f1fd17c71d871daec49015d77105`
  - **Commit B (`lean/spec-attestation.json` ONLY):** `6c1b1d75087c01666566712ea174c38439be2b71`
  - **`spec-model-attestation/v1` Digest (`spec_attestation_sha256`):** `4480a6324cf4ad499b01da1bd14babc8d0253def6df888cd1b217ddb661a6ccc`
  - **Verifier Binary (`rust-test 0.2.4` pinned verification host):** `fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7`
  - **Lean Toolchain:** `leanprover/lean4:v4.36.0` (`Lean (version 4.36.0, arm64-apple-darwin24.6.0, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release)`)
- **Headline Findings:**
  - **20 Confirmed Upstream Spec/Schema Defects (`SBUG-001`–`SBUG-020`):** **7 P1** + **13 P2**, all independently reproduced via two-gate upstream citation filter (`bff37882` verbatim clause anchor + `upstream_literal` Lean/schema witness) and logged on `seallink-d27` (`PROOF-001` + `FSPEC-001..008`).
  - **9 Reconciled Observations:** Verified non-bugs explicitly distinguished from SBUGs so downstream auditors avoid false positives.
  - **15-Module Lean 4 SpecModel:** `12,445` LOC across 15 modules (largest module `1,286` LOC `<= 1,500` LOC, zero concrete crypto/JSON byte emulators, `0` forbidden tokens, `0` warnings under `--wfail`, `202` pinned rule-theorem bindings across **`123/123` `SL-*` rules**, `0` `unmodeled_rules`, all `216` public theorems verified in `lean/CheckAxioms.lean` strictly within `{propext, Classical.choice, Quot.sound}`).
  - **Prose-First Schema Audit (`rust-test 0.2.4 schema-audit`):** **`2299/2299`** recursive subschema pointers covered (`1395` Lean-mapped + `904` justified harness/wrapper exemptions, `0` unreviewed); **`88/88`** boundary cases passed (`0` blocking findings on `lean/schema-audit-manifest.json`), while the pure prose-first divergence run (`lean/schema-audit-prose-first.json`) isolates **5/5** single-defect prose-vs-schema contradictions (`DIV-W1-03`, `DIV-W2-03A`, `DIV-W2-03C`, `DIV-W2-04`, `DIV-W6-01`).
  - **Independent Defensive Review & Remediation:** Completed multi-round read-only Gate-1 design review and Gate-2 theorem/schema/timing review (`0 P0`), followed by a surgical remediation pass closing all 7 concrete model/fixture defects (`P2-1`, `P1-1`, `P1-3`, `P1-4`, `P1-8`, `P1-16`, `P2-4`), with all remaining modeling scope boundaries candidly disclosed in Section 7.

## 2. Phase-1 Spec & Schema Defect Catalog (`SBUG-001`–`SBUG-020`)

Every SBUG passed the two-gate upstream citation filter: (1) verbatim `bff37882` clause anchor check, and (2) `upstream_literal` counterexample/witness firing strictly under literal upstream rules (never an artifact of a local patch).

### 2.1 P1 Spec/Schema Contradictions (`SBUG-001`–`SBUG-007`)

| Key | Candidate | Governing FSPEC | Summary | Formal / Schema Witness |
|---|---|---|---|---|
| `SBUG-001` | `CAND-W1-02` | `FSPEC-002` | CAND-W1-02: SPEC-02:317 & refusal-codes.json:32 omit D27-FORK-1 second non-closing SEAL_SPENT case | `SealLinkD27.GrantsDelegation.d27_fork1_non_closing_seal_spent_witness` |
| `SBUG-002` | `CAND-W1-03` | `FSPEC-001` | CAND-W1-03: LocatorUri '#' fragment refusal-stage split between Step 8 WIRE_MEMBER and Step 9b.2 WIRE_STRING | `SealLinkD27.Wire.locator_fragment_refusal_split_witness` |
| `SBUG-003` | `CAND-W2-03` | `FSPEC-002` | CAND-W2-03: ChainViewSnapshot prose-vs-schema required-field mismatch (txs, blocks, history_truncated) | `SealLinkD27.LedgerCore.chainview_required_fields_divergence_witness` |
| `SBUG-004` | `CAND-G1-01` | `FSPEC-003` | CAND-G1-01: SPEC-03:102 permits live rotated link.grant fallback for root-rotate, contradicting SPEC-03:208 | `SealLinkD27.Identity.root_rotate_fallback_contradiction_witness` |
| `SBUG-005` | `CAND-W5-01` | `FSPEC-005` | CAND-W5-01: Shallow confirmed 0x09/0x04 anchor refusal code disagrees between SPEC-05 and refusal-codes.json | `SealLinkD27.Contracts.shallow_anchor_refusal_contradiction_witness` |
| `SBUG-006` | `CAND-W6-01` | `FSPEC-006` | CAND-W6-01: SessionOpen op=='close' permits omitting quotas in SPEC-06:185 but schema unconditionally requires quotas | `SealLinkD27.SessionsJournal.session_close_omit_quotas_witness` |
| `SBUG-007` | `CAND-W7-02` | `FSPEC-008` | CAND-W7-02: Artifact Gatekeeper refusal precedence unspecified when trusted 'fail' and LOG_COMPROMISED co-occur | `SealLinkD27.Profiles.artifact_veto_tie_unspecified_witness` |

### 2.2 P2 Spec/Schema Ambiguities & Drift (`SBUG-008`–`SBUG-020`)

| Key | Candidate | Governing FSPEC | Summary | Formal / Schema Witness |
|---|---|---|---|---|
| `SBUG-008` | `CAND-W1-01` | `FSPEC-001` | CAND-W1-01: registry/constraints.json:36,44 narrowing_rule expressions omit D27-FORK-2 declared-type guard | `SealLinkD27.Constraints.narrowsLiteral_discrepancy_witness` |
| `SBUG-009` | `CAND-W1-04` | `FSPEC-001` | CAND-W1-04: SPEC-01:126 classifies unsigned seallink-contract/1 among signed objects | `SealLinkD27.Wire.contract_unsigned_classification_witness` |
| `SBUG-010` | `CAND-W1-05` | `FSPEC-001` | CAND-W1-05: SPEC-01:246 cites nonexistent schema file schemas/migration.schema.json | `SealLinkD27.Wire.migration_schema_pointer_witness` |
| `SBUG-011` | `CAND-W2-01` | `FSPEC-002` | CAND-W2-01: SPEC-02:278 overbroadly restricts 0x02 BATCH_ANCHOR to 'root grants ONLY' omitting assent leaves | `SealLinkD27.LedgerCore.batch_anchor_assent_leaf_witness` |
| `SBUG-012` | `CAND-W2-02` | `FSPEC-002` | CAND-W2-02: SPEC-02:287-288 applies proof.root == op_return.commitment to 0x14 LOG_CHECKPOINT | `SealLinkD27.LedgerCore.checkpoint_batch_root_commitment_witness` |
| `SBUG-013` | `CAND-W2-04` | `FSPEC-002` | CAND-W2-04: ChainViewOutput output_script_hex 10,000 B cap cannot represent arbitrary raw trailing scripts from SPEC-02:127,136 | `SealLinkD27.LedgerCore.raw_output_script_cap_witness` |
| `SBUG-014` | `CAND-W3-02` | `FSPEC-003` | CAND-W3-02: SPEC-03:147-150 leaves anchoring_txid and new > old semantics ambiguous on unchanged-pin renewal | `SealLinkD27.Identity.unchanged_pin_renewal_ambiguity_witness` |
| `SBUG-015` | `CAND-W4-01` | `FSPEC-004` | CAND-W4-01: SPEC-04:20 overstates unspent status_seal as proving no emancipation under Path-2 calendar 0x0c | `SealLinkD27.OriginGuardianship.path2_emancipation_unspent_status_seal_witness` |
| `SBUG-016` | `CAND-W4-02` | `FSPEC-004` | CAND-W4-02: SPEC-04:27 exhaustive both_of_2(disposer_pk, arbiter_pk) list omits 0x12 initial activation | `SealLinkD27.OriginGuardianship.initial_activation_cosign_omission_witness` |
| `SBUG-017` | `CAND-W5-02` | `FSPEC-005` | CAND-W5-02: SPEC-05:161 unconditional successor handover at seq==4096 conflicts with permanent EOL | `SealLinkD27.TransparencyLog.permanent_eol_at_cap_witness` |
| `SBUG-018` | `CAND-W5-03` | `FSPEC-005` | CAND-W5-03: SPEC-05:148 references nonexistent NotaryAct member notary.issuer instead of payload.notary | `SealLinkD27.Contracts.notary_issuer_member_path_witness` |
| `SBUG-019` | `CAND-W6-02` | `FSPEC-006` | CAND-W6-02: Receipt.payload.required omits settlements[] while SPEC-06:76-80,88 requires 1-to-1 reconciliation | `SealLinkD27.GrantsDelegation.receipt_settlements_omission_witness` |
| `SBUG-020` | `CAND-W7-01` | `FSPEC-008` | CAND-W7-01: agent/session duration-only halt wording conflicts with registry/actions.json unconditional starts quota | `SealLinkD27.Profiles.agent_session_halt_quota_wording_witness` |

### 2.3 Detailed Clause Anchors & Upstream-Literal Witnesses (`SBUG-001`–`SBUG-020`)

#### SBUG-001 (`P1`, `FSPEC-002`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-02-ledger-and-names.md:317, registry/refusal-codes.json:32 vs spec/SPEC-06-grants-and-delegation.md:163,217
- **Gate-2 Upstream-Literal Witness:** A confirmed single_use 0x11 spend at spend_h <= recovery_boundary_height produces SEAL_SPENT with zero closure writes per SPEC-06:163,217 (D27-FORK-1), contradicting SPEC-02:317 ('sole non-closing SEAL_SPENT case') and refusal-codes.json:32.
- **Formal SpecModel Witness:** `SealLinkD27.GrantsDelegation.d27_fork1_non_closing_seal_spent_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-002 (`P1`, `FSPEC-001`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-01-wire-and-crypto.md:217,236 vs schemas/common.schema.json:227-229, registry/locator-schemes.json:50
- **Gate-2 Upstream-Literal Witness:** https://example.org#frag is rejected by common.schema.json:227 at Step 8 (WIRE_MEMBER), whereas https://example.org/#frag passes Step 8 and is rejected at Step 9b.2 (WIRE_STRING); SPEC-01:236 describes '#' fragments on LocatorUri as refusing at Step 9b.2 WIRE_STRING.
- **Formal SpecModel Witness:** `SealLinkD27.Wire.locator_fragment_refusal_split_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-003 (`P1`, `FSPEC-002`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-02-ledger-and-names.md:68-69 vs conformance/schemas/chainview.schema.json:158-164,266-269
- **Gate-2 Upstream-Literal Witness:** SPEC-02:68 groups txs and blocks as optional while chainview.schema.json:269 requires both; SPEC-02:69 specifies history_truncated: bool without optional marker while chainview.schema.json:158 omits it from ChainViewLineage.required. Reproduced by rust-test schema-audit (DIV-W2-03A, DIV-W2-03C).
- **Formal SpecModel Witness:** `SealLinkD27.LedgerCore.chainview_required_fields_divergence_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-004 (`P1`, `FSPEC-003`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-03-identity-and-custody.md:102 vs spec/SPEC-03-identity-and-custody.md:208
- **Gate-2 Upstream-Literal Witness:** When pinned_grant_policy has a 0x0b(role='grant') compromise break and the owner rotated link.grant live, SPEC-03:102 permits authenticating root-rotate against the live rotated link.grant policy, whereas SPEC-03:208 requires signing root-rotate strictly by the old pinned_grant_policy and failing CRED_ISSUER_CLOSED on 0x0b(grant) (granting the fallback only to root-cancel).
- **Formal SpecModel Witness:** `SealLinkD27.Identity.root_rotate_fallback_contradiction_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-005 (`P1`, `FSPEC-005`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-05-contracts-and-credentials.md:126,148 vs registry/refusal-codes.json:29,66
- **Gate-2 Upstream-Literal Witness:** A confirmed matching 0x09 credential or 0x04 notary anchor at depth 1 with required depth 2 refuses CHAIN_DEPTH_INSUFFICIENT under SPEC-05:126,148 (and refusal-codes.json:29), whereas refusal-codes.json:66 defines CRED_ANCHOR_MISSING as 'missing or below required depth'.
- **Formal SpecModel Witness:** `SealLinkD27.Contracts.shallow_anchor_refusal_contradiction_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-006 (`P1`, `FSPEC-006`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-06-grants-and-delegation.md:185 vs schemas/invocation.schema.json:132,155-174
- **Gate-2 Upstream-Literal Witness:** A valid seallink-session-open/1 with op=='close' omitting quotas is explicitly contemplated by SPEC-06:185 ('vacuously satisfied when op == "close" omits quotas'), yet invocation.schema.json:132 unconditionally lists 'quotas' in payload.required. Reproduced by rust-test schema-audit (DIV-W6-01).
- **Formal SpecModel Witness:** `SealLinkD27.SessionsJournal.session_close_omit_quotas_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-007 (`P1`, `FSPEC-008`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P1` / `under_specified`
- **Gate-1 Verbatim Anchors:** profiles/PROFILE-artifact-v1.md:36,40-44 vs registry/refusal-codes.json:2
- **Gate-2 Upstream-Literal Witness:** A ticket with two trusted notary entries — one verified verdict='fail' (unconditional ARTIFACT_POLICY_DENIED veto) and one with durable LOG_COMPROMISED (unconditional non-masked propagation) — has no normative tie-breaker ordering between ARTIFACT_POLICY_DENIED and LOG_COMPROMISED despite refusal-codes.json:2 requiring deterministic first failure.
- **Formal SpecModel Witness:** `SealLinkD27.Profiles.artifact_veto_tie_unspecified_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-008 (`P2`, `FSPEC-001`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** registry/constraints.json:34-36,42-44 vs spec/SPEC-01-wire-and-crypto.md:180-185
- **Gate-2 Upstream-Literal Witness:** Isolated narrowing_rule expressions in registry/constraints.json:36,44 permit eq('12') / in(['12']) to narrow prefix('1') / suffix('2') without checking declared arg_type == 'string' (and omit isinstance(v, str) on in), diverging from SPEC-01:185 D27-FORK-2 (though current registered uint53 fields in actions.json do not enable prefix/suffix).
- **Formal SpecModel Witness:** `SealLinkD27.Constraints.narrowsLiteral_discrepancy_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-009 (`P2`, `FSPEC-001`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-01-wire-and-crypto.md:126 vs registry/object-types.json:215-219, schemas/contract.schema.json:34-39, spec/SPEC-05-contracts-and-credentials.md:24,41
- **Gate-2 Upstream-Literal Witness:** SPEC-01:126 lists seallink-contract/1 under 'All other signed objects', contradicting object-types.json:215 ('signed': false) and contract.schema.json:34-39 (unsigned terms document signed only via separate seallink-assent/1 envelopes).
- **Formal SpecModel Witness:** `SealLinkD27.Wire.contract_unsigned_classification_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-010 (`P2`, `FSPEC-001`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-01-wire-and-crypto.md:246 vs schemas/invocation.schema.json:1071, spec/SPEC-07-services-and-portability.md:36
- **Gate-2 Upstream-Literal Witness:** SPEC-01:246 references schemas/migration.schema.json#/$defs/MigrationExportBundle, which does not exist in schemas/; MigrationExportBundle is defined in schemas/invocation.schema.json#/$defs/MigrationExportBundle (line 1071).
- **Formal SpecModel Witness:** `SealLinkD27.Wire.migration_schema_pointer_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-011 (`P2`, `FSPEC-002`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-02-ledger-and-names.md:211,278 vs registry/opreturn-actions.json:80,83,133, spec/SPEC-04-origin-and-guardianship.md:130, spec/SPEC-05-contracts-and-credentials.md:59
- **Gate-2 Upstream-Literal Witness:** SPEC-02:278 states 0x02 is 'permitted for root grants ONLY — never depth-2 child grants', contradicting opreturn-actions.json:80,83,133, SPEC-04:130, and SPEC-05:59 which permit seallink-assent/1 leaves inside 0x02 batches.
- **Formal SpecModel Witness:** `SealLinkD27.LedgerCore.batch_anchor_assent_leaf_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-012 (`P2`, `FSPEC-002`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-02-ledger-and-names.md:287-288 vs registry/opreturn-actions.json:266, spec/SPEC-05-contracts-and-credentials.md:179,186
- **Gate-2 Upstream-Literal Witness:** SPEC-02:287 cites 0x14 LOG_CHECKPOINT batch_count and line 288 unconditionally requires proof.root == op_return.commitment, whereas for 0x14 op_return.commitment is content_addr(seallink-log-checkpoint/1) while batch proofs verify against checkpoint.payload.batch_root.
- **Formal SpecModel Witness:** `SealLinkD27.LedgerCore.checkpoint_batch_root_commitment_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-013 (`P2`, `FSPEC-002`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `under_specified`
- **Gate-1 Verbatim Anchors:** spec/SPEC-02-ledger-and-names.md:127,136 vs conformance/schemas/chainview.schema.json:108,131
- **Gate-2 Upstream-Literal Witness:** SPEC-02:127,136 preserves arbitrary trailing_script_pubkey in updates[] with history_truncated=false, whereas chainview.schema.json:108 caps output_script_hex at 20,000 hex chars (10,000 bytes). Reproduced by rust-test schema-audit (DIV-W2-04).
- **Formal SpecModel Witness:** `SealLinkD27.LedgerCore.raw_output_script_cap_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-014 (`P2`, `FSPEC-003`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `under_specified`
- **Gate-1 Verbatim Anchors:** spec/SPEC-03-identity-and-custody.md:44,147-150 vs registry/refusal-codes.json:43
- **Gate-2 Upstream-Literal Witness:** When an ordinary owner-authored name renewal T2 preserves identical (m.h, m.s) while initial publication T1 remains active, SPEC-03:147-150 does not unambiguously specify whether anchoring_txid remains T1 or updates to T2 or whether T2 triggers manifest.seq new > old.
- **Formal SpecModel Witness:** `SealLinkD27.Identity.unchanged_pin_renewal_ambiguity_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-015 (`P2`, `FSPEC-004`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-04-origin-and-guardianship.md:20 vs spec/SPEC-04-origin-and-guardianship.md:177,190-195
- **Gate-2 Upstream-Literal Witness:** SPEC-04:20 asserts an unspent status_seal proves neither emancipation nor subject end has occurred, whereas SPEC-04:177,193 permit Path-2 calendar-majority 0x0c emancipation into State 4 without spending status_seal.
- **Formal SpecModel Witness:** `SealLinkD27.OriginGuardianship.path2_emancipation_unspent_status_seal_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-016 (`P2`, `FSPEC-004`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-04-origin-and-guardianship.md:27 vs spec/SPEC-04-origin-and-guardianship.md:115-117, registry/opreturn-actions.json:240-247
- **Gate-2 Upstream-Literal Witness:** SPEC-04:27 says both_of_2(disposer_pk, arbiter_pk) is invoked strictly for (0x0d, 0x0f) and (0x0c), omitting 0x12 GUARDIAN_INITIAL_ACTIVATION which requires both disposer_pk and arbiter_pk co-signature at SPEC-04:117.
- **Formal SpecModel Witness:** `SealLinkD27.OriginGuardianship.initial_activation_cosign_omission_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-017 (`P2`, `FSPEC-005`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-05-contracts-and-credentials.md:161 vs spec/SPEC-05-contracts-and-credentials.md:175,182,206, schemas/log.schema.json:247-254
- **Gate-2 Upstream-Literal Witness:** SPEC-05:161 states operators MUST hand over cleanly to a successor log L_{m+1} at or before seq == 4096, conflicting with permanent EOL (terminal=true without handover_next_policy) explicitly permitted at SPEC-05:175,182,206.
- **Formal SpecModel Witness:** `SealLinkD27.TransparencyLog.permanent_eol_at_cap_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-018 (`P2`, `FSPEC-005`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** spec/SPEC-05-contracts-and-credentials.md:148 vs schemas/credential.schema.json:144,150
- **Gate-2 Upstream-Literal Witness:** SPEC-05:148 writes (notary.issuer.name, notary.issuer.registration), whereas closed NotaryAct.payload schema (credential.schema.json:144,150) defines payload.notary (RoleIssuerPin) with no issuer member.
- **Formal SpecModel Witness:** `SealLinkD27.Contracts.notary_issuer_member_path_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-019 (`P2`, `FSPEC-006`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `under_specified`
- **Gate-1 Verbatim Anchors:** spec/SPEC-06-grants-and-delegation.md:69,76-80,88 vs schemas/invocation.schema.json:58,69-71,639
- **Gate-2 Upstream-Literal Witness:** SPEC-06:88 lists settlements[] without the adjacent optional qualifier and §2.2 requires 1-to-1 reconciliation with reservations[] ([] for quota-free), while invocation.schema.json:58 omits settlements from Receipt.payload.required without defining omission-vs-empty equivalence.
- **Formal SpecModel Witness:** `SealLinkD27.GrantsDelegation.receipt_settlements_omission_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

#### SBUG-020 (`P2`, `FSPEC-008`)
- **Upstream Commit:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (`v1.0.0-draft.27`)
- **Severity / Category:** `P2` / `contradiction`
- **Gate-1 Verbatim Anchors:** registry/actions.json:205-210 vs spec/SPEC-06-grants-and-delegation.md:69,194, profiles/PROFILE-agent-v1.md:41,107
- **Gate-2 Upstream-Literal Witness:** registry/actions.json:205-210 and PROFILE-agent:41 unconditionally require seallink/count ('starts') on agent/session, while SPEC-06:69,194 and PROFILE-agent:107 specify halt accounting 'when only seallink/duration (without starts) is declared' without expressing a required_quotas waiver.
- **Formal SpecModel Witness:** `SealLinkD27.Profiles.agent_session_halt_quota_wording_witness`
- **Upstream Disposition:** `none` (read-only audit against pinned `bff37882`; zero edits to upstream files)

## 3. Nine Reconciled Non-Bug Observations

The following 9 cross-spec questions were investigated and explicitly reconciled as non-defects (NOT filed as `SBUG-*`):
1. **`W3-01` (`seallink-manifest/1` `record_head` default):** Defaults on for standalone verification; opt-out is explicitly scoped.
2. **`W5-05` (`0x14` `checkpoints_root` empty-log hash):** Consistently anchored to `emptyRoot` at `seq = 1` (checked as Step 8 supplemental constraint).
3. **`W4-03` (Calendar majority straddle window):** `[t_low, t_high]` conservative refusal `GUARDIAN_TIME_BOUNDARY` is intentional fail-closed design.
4. **`W7-03` (Malformed `NameHistoryCursor` refusal):** Directly checked in `ArtifactSPV.tier2_malformed_cursor_refused_direct` (`TICKET_PROOF_INVALID`).
5. **`OBS-W1-LATTICE` (Constraint algebra non-existence of general meet):** Distinct `eq` values have no meet (`Constraints.distinct_eq_no_meet`); conservative `narrows` is sound by design.
6. **`OBS-W3-DEVICE-KEY-SPEC` (Device key `alg` omission for `bip340`):** Uniformly specified across `SPEC-01`, `SPEC-03`, and `common.schema.json`.
7. **`OBS-W4-MAJORITY-COMMITMENT` (Adult privacy after State-4):** `majority_unix` disclosure is intentionally dropped after confirmed emancipation (`CustodyRebind.state4_adult_privacy_sticky`).
8. **`OBS-W2-05` (Single-source Tier-2 SPV tail completeness):** Explicitly documented honest threat-model boundary (`ArtifactSPV.tier2_single_source_tail_completeness_boundary`).
9. **`OBS-W5-04` (Log checkpoint `seq = 4097` representability):** Schema intentionally allows `seq > 4096` so `seallink-log-fraud/1` can carry invalid checkpoint evidence (`TransparencyLog.sequence_4097_controls`).

## 4. Prose-First Cross-Layer Schema Audit Summary

- **Frozen Expectations (`lean/prose-expectations-frozen.json`):** `88` expectations derived strictly from normative spec prose FIRST with 4 separated layers (`structural_schema_expect`, `procedural_wire_expect`, `domain_verifier_expect`, `durable_effect_expect`).
- **Prose-First Divergence Run (`lean/schema-audit-prose-first.json`):** `blocking_findings = 5`, `cases_executed = 5`, `cases_errored = 0` — isolating the exact 5 genuine single-defect schema-vs-prose divergences (`DIV-W1-03`, `DIV-W2-03A`, `DIV-W2-03C`, `DIV-W2-04`, `DIV-W6-01`), while every positive sibling fixture passes cleanly.
- **Full Attested Manifest (`lean/schema-audit-manifest.json`):** `2299/2299` recursive subschema pointers audited (`1395` verified Lean declarations in the Lean 4.36.0 kernel, `904` explicitly justified harness/wrapper exemptions, `0` unreviewed, `0` stale bindings; `credit_scope = inventory_only`), `88/88` boundary cases passed (`83` passing prose-first/domain cases + `5` linked `UPSTREAM-CHAR-*` upstream characterization cases), `0` blocking findings.

## 5. Modular Lean 4 SpecModel Inventory & Build Discipline

| Module | LOC | Public Theorems | Scope |
|---|---:|---:|---|
| `lean/SealLinkD27/ArtifactSPV.lean` | 821 | 12 | Consensus-exact Tier-2 SPV refinement of Tier-1, empty-update header bridges, high-S DER |
| `lean/SealLinkD27/Constraints.lean` | 681 | 8 | Canonical uint64 parser, 7-predicate ConstraintPred algebra, capNarrows, R8.5 pool bounds |
| `lean/SealLinkD27/Contracts.lean` | 768 | 14 | N-party contracts, symmetric assents, allocation conservation, 0x0b cutoff monotonicity |
| `lean/SealLinkD27/CustodyRebind.lean` | 742 | 13 | Voluntary 0x13 rebind, 257-hop recovery burn, State-4 adult privacy stickiness |
| `lean/SealLinkD27/GrantsDelegation.lean` | 1286 | 20 | Depth-2 grants, R8.5/R8.6 conservation & unique ordinals, 2-phase accounting & burn |
| `lean/SealLinkD27/Identity.lean` | 885 | 17 | 520B name value, cross-role disjointness, statements, auth challenge/upgrade, override liveness |
| `lean/SealLinkD27/Journal.lean` | 1096 | 17 | FencedJournal, ReadOnlyJournalOverlay, CAS fencing, 1-entry crash recovery |
| `lean/SealLinkD27/LedgerCore.lean` | 707 | 18 | NamePin binding, parametric-cap historical resolution, 5-part Prefix Stability, SLNK frames |
| `lean/SealLinkD27/OriginGuardianship.lean` | 655 | 17 | Eternal origin, status/roster spines, 4-class quorum monotonicity, slot fast-halt, ward bans |
| `lean/SealLinkD27/Profiles.lean` | 1144 | 26 | Mail profile, Agent profile (strict_drop + contract session), Artifact Gatekeeper deny-wins |
| `lean/SealLinkD27/Services.lean` | 825 | 12 | Exclusive 4-step migration cut-over, source_pos monotonicity, Contour A single-hop federation |
| `lean/SealLinkD27/SessionsJournal.lean` | 901 | 7 | Bearer sessions independent refinement of direct admission, session-only quota narrowing |
| `lean/SealLinkD27/TransparencyLog.lean` | 888 | 17 | 0x14 log checkpoints, trusted epoch anchors, 3-mode fraud completeness & non-framing |
| `lean/SealLinkD27/Types.lean` | 269 | 1 | Core domain ADTs, RefusalCode, Decision, abstract CryptoOracle & ChainOracle |
| `lean/SealLinkD27/Wire.lean` | 777 | 17 | Steps 1-10 wire pipeline, parseThresholdPolicy_iff, tagged hash separation, locator URI |
| **Total (15 modules)** | **12445** | **216** | **Zero concrete byte emulators; aggregate `proof-tree --spec-only` strictly `<= 300s` (each module `<= 60s`) on the verification host** |

### 5.1 Aggregate Build Budget & Overrun Protocol (`Gate-1 R3 #6`)

- **Aggregate Acceptance Criterion:** Total cold offloaded `rust-test 0.2.4 proof-tree --spec-only --strict-fspec` runtime on the verification host (compiling all 15 Lean modules + `CheckAxioms.lean` + statement-pin probe + 2,299-pointer `schema-audit`) MUST complete strictly within **`<= 300s`** (with every individual module `<= 1,500 LOC` and **`<= 60s`** compile time, and `--timeout` NEVER raised above `300s`).
- **Mandatory Overrun Response:** If any module exceeds `60s` (`> 60s`) or aggregate `proof-tree` exceeds `300s` (`> 300s`), STOP immediately, profile slow elaboration/decision terms, replace concrete bit/string computation with abstract oracle boundaries or split modules further, and re-verify in an isolated clean offloaded run before locking Phase 1.
- **Isolated Clean Run Evidence (verification host):** Verified live in `lean/spec-attestation.json` against immutable Commit A (`SOURCE_SHA`) strictly within the `300s` ceiling; clean remote `lake build --wfail` completed with `0` warnings across all 34 jobs (`max` module compile `9.2s <= 60s` for `SealLinkD27.Identity`).

## 6. Semantic Theorem Statement Review Table (§7)

- **Pinned Rule-Theorem Bindings (`lean/spec-manifest.json`):** **202** bindings covering **`123/123` `SL-*` rules** across `FSPEC-001`–`FSPEC-008` (`0` `unmodeled_rules`).
- **Unique Pinned Theorems:** **172** (**129** Universal `∀`-quantified Proofs, **24** SBUG/Boundary Witnesses, **19** Positive/Negative Controls). Every theorem statement and transitive non-core definition closure is cryptographically pinned via `lean-kernel-expr/v2` and `lean-def-closure/v2` and verified against `leanprover/lean4:v4.36.0` inside `{propext, Classical.choice, Quot.sound}`.

| Module | Theorem | Kind | Rules | `stmt_sha256` / `def_sha256` | Kernel-Elaborated Statement (Summary) |
|---|---|---|---|---|---|
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.auxpow_rejects_nested_auxpow_and_self_chain` | Universal | `FSPEC-008:SL-ARTF-006` | `445fc7d61545bb9c` / `903e83d16dd42180` | `∀ (a : SealLinkD27.ArtifactSPV.AuxPowProof) (target : Nat), a.parentBlock.isAuxpow = true ∨ a.parentBlock.chainId = 1 → SealLinkD27.Artifact...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.bip94_regtest_timewarp_guard` | Universal | `FSPEC-008:SL-ARTF-006` | `c6b8c2f6a6c93952` / `275f198fc90b6f5d` | `∀ (q : SealLinkD27.ArtifactSPV.Policy) (c : SealLinkD27.ArtifactSPV.TrustedHeaderCheckpoint) (b : SealLinkD27.ArtifactSPV.BlockHeaderProof),...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.retarget_uses_h_minus_2017_after_19200` | Universal | `FSPEC-008:SL-ARTF-006` | `72d92c6a15b3e361` / `5e93cffd92838b19` | `∀ (h : SealLinkD27.Types.Height), h ≥ 19201 → SealLinkD27.ArtifactSPV.retargetAncestor h = h - 2017` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_high_s_der_accepted` | Universal | `FSPEC-008:SL-ARTF-005` | `4cf358a782664940` / `98f1ec6eefaa3506` | `∀ (k : SealLinkD27.Types.CryptoOracle) (s : SealLinkD27.ArtifactSPV.Signature), s.bip66 = true → s.sighash ≤ 255 → s.exactBip143 = true → (s...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_historical_custody_halt_precedes_tip_staleness` | Universal | `FSPEC-008:SL-ARTF-005` | `987c798f54d64815` / `f68b3db0892532b6` | `∀ (q : SealLinkD27.ArtifactSPV.Policy) (cp : SealLinkD27.ArtifactSPV.TrustedHeaderCheckpoint) (c : SealLinkD27.ArtifactSPV.NameHistoryCursor...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_malformed_cursor_refused_direct` | Universal | `FSPEC-008:SL-ARTF-005` | `07221bf2fc295954` / `68ec44127d1d9a8d` | `∀ (k : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (q : SealLinkD27.ArtifactSPV.Policy) (seed : Option SealLinkD27.Art...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_pre_and_post_reg_bridges_preserve_invariants` | Universal | `FSPEC-008:SL-ARTF-005` | `7e5d285b3f257eac` / `27cca9772a51a2c4` | `∀ (k : SealLinkD27.Types.CryptoOracle) (q : SealLinkD27.ArtifactSPV.Policy) (seed : Option SealLinkD27.ArtifactSPV.TrustedHeaderCheckpoint) ...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_single_source_tail_completeness_boundary` | Universal | `FSPEC-008:SL-ARTF-005` | `277b9428f9fd2583` / `b5027759aac1af07` | `∀ (j : SealLinkD27.Journal.Journal), SealLinkD27.ArtifactSPV.Tier1HistoryComplete SealLinkD27.ArtifactSPV.node✝ ∧ SealLinkD27.ArtifactSPV.He...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_spv_refines_tier1` | Universal | `FSPEC-002:SL-LDGR-002, FSPEC-008:SL-ARTF-005` | `3bb8696d3336f00a` / `a163b226911aa888` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (q : SealLinkD27.ArtifactSPV.Policy) (seed : Option SealLinkD2...` |
| `SealLinkD27.ArtifactSPV` | `ArtifactSPV.tier2_stale_tip_refuses` | Universal | `FSPEC-002:SL-LDGR-008` | `c5b1646f73c35685` / `f68b3db0892532b6` | `∀ (q : SealLinkD27.ArtifactSPV.Policy) (cp : SealLinkD27.ArtifactSPV.TrustedHeaderCheckpoint) (c : SealLinkD27.ArtifactSPV.NameHistoryCursor...` |
| `SealLinkD27.Constraints` | `Constraints.capNarrows_where_sound` | Universal | `FSPEC-001:SL-ARCH-005, FSPEC-001:SL-WIRE-017` | `787797a09b7de617` / `99c8fc4ecb720511` | `∀ (oracle : SealLinkD27.Types.CryptoOracle) (argTypes : String → SealLinkD27.Constraints.ArgType) (parent child : SealLinkD27.Constraints.Ca...` |
| `SealLinkD27.Constraints` | `Constraints.distinct_eq_no_meet` | Universal | `FSPEC-001:SL-WIRE-016` | `ca715edebfacb22a` / `a58c1bb930c19e31` | `∀ (t : SealLinkD27.Constraints.ArgType), ¬∃ m, SealLinkD27.Constraints.narrowsPatched t (SealLinkD27.Constraints.ConstraintPred.eq (SealLink...` |
| `SealLinkD27.Constraints` | `Constraints.narrowsLiteral_discrepancy_witness` | SBUG Witness | `FSPEC-001:SL-WIRE-016` | `6a797578f4219c9a` / `fd371f15a0527cfd` | `have p := SealLinkD27.Constraints.ConstraintPred.prefixOp "1"; have c := SealLinkD27.Constraints.ConstraintPred.eq (SealLinkD27.Constraints....` |
| `SealLinkD27.Constraints` | `Constraints.narrowsPatched_sound` | Universal | `FSPEC-001:SL-WIRE-015, FSPEC-001:SL-WIRE-016, FSPEC-008:SL-MAIL-004` | `663f4b408b955fe0` / `978453e8e686637d` | `∀ (oracle : SealLinkD27.Types.CryptoOracle) (argType : SealLinkD27.Constraints.ArgType) (parent child : SealLinkD27.Constraints.ConstraintPr...` |
| `SealLinkD27.Constraints` | `Constraints.parseCanonicalUint64_injective` | Universal | `FSPEC-001:SL-WIRE-008` | `1bde7f7ee690bf3d` / `d3c8cba39a098b24` | `∀ {x y : String} {k : Nat}, SealLinkD27.Constraints.parseCanonicalUint64 x = some k → SealLinkD27.Constraints.parseCanonicalUint64 y = some ...` |
| `SealLinkD27.Constraints` | `Constraints.r85_grouped_rejects_flattened_split_counterexample` | Bounded Witness | `FSPEC-006:SL-GRNT-010` | `e8393bc70cda055d` / `62eb951796416f02` | `have w1 := SealLinkD27.Constraints.QuotaKey.mk "seallink/count" "box" "messages" (SealLinkD27.Constraints.QuotaWindow.seconds 60); have w2 :...` |
| `SealLinkD27.Constraints` | `Constraints.r85_pool_bound_implies_totals_bounded` | Universal | `FSPEC-006:SL-GRNT-010` | `c07eb1c26183fc6c` / `62eb951796416f02` | `∀ (totals : List (SealLinkD27.Constraints.QuotaKey × Nat)) (pools : List SealLinkD27.Constraints.PoolEntry) (matchedParents : List SealLinkD...` |
| `SealLinkD27.Contracts` | `Contracts.Controls.cutoff_controls` | Control | `FSPEC-005:SL-CONT-008` | `e03de4176a973e66` / `37fac13aa7ba65db` | `SealLinkD27.Contracts.resolutionHeight SealLinkD27.Contracts.Controls.ctx SealLinkD27.Contracts.Controls.issuance = 10 ∧ (SealLinkD27.Contra...` |
| `SealLinkD27.Contracts` | `Contracts.Controls.structure_controls` | Control | `FSPEC-005:SL-CONT-001, FSPEC-005:SL-CONT-003` | `b245119a89024e20` / `611819d35fef907b` | `SealLinkD27.Contracts.structureCheck SealLinkD27.Contracts.Controls.doc = SealLinkD27.Types.Decision.allow ∧ SealLinkD27.Contracts.structure...` |
| `SealLinkD27.Contracts` | `Contracts.Controls.symmetric_assent_controls` | Control | `FSPEC-005:SL-CONT-004` | `d5f910f5612b9fbf` / `5fa9b89995b129e1` | `(SealLinkD27.Contracts.verifyContractAssents SealLinkD27.Contracts.Controls.ctx SealLinkD27.Contracts.Controls.journal SealLinkD27.Contracts...` |
| `SealLinkD27.Contracts` | `Contracts.allocation_conserves` | Universal | `FSPEC-005:SL-CONT-002` | `cbe18a76be5d60ab` / `384b95c2e71b06ca` | `∀ (types : String → SealLinkD27.Constraints.ArgType) (ps : List SealLinkD27.Constraints.CapabilitySpec) (rs : List SealLinkD27.Contracts.All...` |
| `SealLinkD27.Contracts` | `Contracts.compromise_cutoff_monotonicity` | Universal | `FSPEC-005:SL-CONT-009` | `2b445141d7893000` / `7ed4bef81ca3286b` | `∀ {a b h k : SealLinkD27.Types.Height}, a ≤ b → h ≤ k → SealLinkD27.Contracts.compromised h b = true → SealLinkD27.Contracts.compromised k a...` |
| `SealLinkD27.Contracts` | `Contracts.contract_post_auth_closure_flush` | Universal | `FSPEC-005:SL-CONT-005` | `fdc0fd49903ff190` / `b44f19eb0b81b34b` | `∀ (e : SealLinkD27.Contracts.Context) (j j' : SealLinkD27.Journal.Journal) (k : SealLinkD27.Contracts.RoleKey) (h hc : SealLinkD27.Types.Hei...` |
| `SealLinkD27.Contracts` | `Contracts.contract_pre_auth_zero_mutation` | Universal | `FSPEC-005:SL-CONT-005` | `66138ac11a3c2657` / `b44f19eb0b81b34b` | `∀ (e : SealLinkD27.Contracts.Context) (j : SealLinkD27.Journal.Journal) (k : SealLinkD27.Contracts.RoleKey) (h : SealLinkD27.Types.Height) (...` |
| `SealLinkD27.Contracts` | `Contracts.contract_termination_requires_seal_and_branch` | Universal | `FSPEC-005:SL-CONT-005` | `e581b48b6dee3a02` / `b961a914358550b0` | `∀ (e : SealLinkD27.Contracts.Context) (j : SealLinkD27.Journal.Journal) (c : SealLinkD27.Contracts.ContractRaw) (a : SealLinkD27.Contracts.F...` |
| `SealLinkD27.Contracts` | `Contracts.notary_issuer_member_path_witness` | SBUG Witness | `FSPEC-005:SL-CONT-011` | `64d61941a0c6540a` / `f860e02dfd377258` | `∀ (n : SealLinkD27.Contracts.NotaryAct), SealLinkD27.Contracts.notaryPath SealLinkD27.Types.SpecMode.upstreamLiteral n = none ∧ SealLinkD27....` |
| `SealLinkD27.Contracts` | `Contracts.notary_ruling_validates_clause_indices` | Universal | `FSPEC-005:SL-CONT-011` | `27dcaa22b53c8429` / `d993a5ebafdd0910` | `∀ (e : SealLinkD27.Contracts.Context) (j : SealLinkD27.Journal.Journal) (ev : SealLinkD27.Contracts.Evidence) (n : SealLinkD27.Contracts.Not...` |
| `SealLinkD27.Contracts` | `Contracts.shallow_anchor_refusal_contradiction_witness` | SBUG Witness | `FSPEC-005:SL-CONT-010` | `90941549afe375f3` / `44d7f1752f738140` | `SealLinkD27.Contracts.anchorDepth SealLinkD27.Types.SpecMode.upstreamLiteral 1 2 = SealLinkD27.Types.Decision.refuse SealLinkD27.Types.Refus...` |
| `SealLinkD27.Contracts` | `Contracts.verdict_chain_requires_grant_continuity` | Universal | `FSPEC-005:SL-CONT-007` | `d937736978d7200d` / `39d251bf091024ef` | `∀ (e : SealLinkD27.Contracts.Context) (j : SealLinkD27.Journal.Journal) (c : SealLinkD27.Contracts.ContractRaw) (a : SealLinkD27.Contracts.F...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.emancipation_and_privacy_controls` | Control | `FSPEC-001:SL-ARCH-012` | `5e51a7e6078f7806` / `d105e5811769f714` | `have cfg := have __src := SealLinkD27.CustodyRebind.cfg0✝; SealLinkD27.CustodyRebind.Config.mk __src.caps __src.delay SealLinkD27.CustodyReb...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.genuine_truncation_fails_closed` | Universal | `FSPEC-004:SL-ORIG-017` | `22a1a031a39f90a7` / `69de3fc2e6413fd7` | `∀ (cfg : SealLinkD27.CustodyRebind.Config) (s : SealLinkD27.CustodyRebind.RebindState) (x : SealLinkD27.CustodyRebind.History) (h : SealLink...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.intercept_and_cancellation_controls` | Control | `FSPEC-004:SL-ORIG-014` | `cffd09b804343f66` / `9570f225856cd67c` | `have b := SealLinkD27.CustodyRebind.Batch.mk 11 none none none [] [] [SealLinkD27.CustodyRebind.veto✝ SealLinkD27.CustodyRebind.newName✝ Sea...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.owner_veto_timing_strictly_before_deadline` | Universal | `FSPEC-004:SL-ORIG-014` | `a384dc9ddbc0e5e4` / `c3dfa08046a1c0fe` | `∀ (cfg : SealLinkD27.CustodyRebind.Config) (b : SealLinkD27.CustodyRebind.Batch) (same : Bool) (s : SealLinkD27.CustodyRebind.RebindState) (...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.rebind_attempt_cap_inert_preserves_governed_recovery` | Universal | `FSPEC-004:SL-ORIG-013` | `25a15acde6ed143c` / `81527439d932167d` | `∀ (cfg : SealLinkD27.CustodyRebind.Config) (db : SealLinkD27.CustodyRebind.Histories) (h : SealLinkD27.Types.Height) (s : SealLinkD27.Custod...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.rebind_conditional_progress` | Universal | `FSPEC-004:SL-ORIG-017` | `b333d1330f2cc9ed` / `e5d320fc1a458ef0` | `∀ (cfg : SealLinkD27.CustodyRebind.Config) (db : SealLinkD27.CustodyRebind.Histories) (mtp : SealLinkD27.Types.Height → Option SealLinkD27.T...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.recovery_hop_257_preserves_active_binding` | Universal | `FSPEC-004:SL-ORIG-013` | `19f1ff6f5cb22295` / `d8faaaef7a7f7c8b` | `∀ (s : SealLinkD27.CustodyRebind.RebindState) (h d : Nat) (r : SealLinkD27.CustodyRebind.RecoverySpend), 256 ≤ s.recoveryHops → have t := Se...` |
| `SealLinkD27.CustodyRebind` | `CustodyRebind.state4_adult_privacy_sticky` | Universal | `FSPEC-001:SL-ARCH-009, FSPEC-004:SL-ORIG-011` | `146585b406849f8d` / `c5aa2b51c000b33f` | `∀ (cfg : SealLinkD27.CustodyRebind.Config) (db : SealLinkD27.CustodyRebind.Histories) (mtp : SealLinkD27.Types.Height → Option SealLinkD27.T...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.clock_regression_precedes_exceeded` | Universal | `FSPEC-006:SL-GRNT-007` | `cbe88099af20823a` / `a1e7ee8eb2efaa1f` | `∀ (b : SealLinkD27.GrantsDelegation.Book) (now : SealLinkD27.Types.UnixTime) (ds : List SealLinkD27.GrantsDelegation.Debit), (∃ d, d ∈ ds ∧ ...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.d27_fork1_non_closing_seal_spent_witness` | SBUG Witness | `FSPEC-002:SL-LDGR-012` | `eeefebf845e4d4b9` / `8f155b79bd08e155` | `SealLinkD27.GrantsDelegation.singleUseSpendDuringRecovery SealLinkD27.Types.SpecMode.upstreamLiteral 100 105 = (SealLinkD27.Types.Decision.c...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.durable_accounting_matches_journal_replay` | Universal | `FSPEC-006:SL-GRNT-006, FSPEC-006:SL-GRNT-007` | `75beb01471c96374` / `0c079de3a0f10a4c` | `∀ (ch : SealLinkD27.Types.ChainId) (o : SealLinkD27.Types.CryptoOracle) (j0 j1 j1m j2 j2m j3 : SealLinkD27.Journal.Journal) (mid1 mid2 : Lis...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.foreign_executor_zero_closure` | Universal | `FSPEC-002:SL-LDGR-011, FSPEC-006:SL-GRNT-003` | `b14bdf9a13aac94b` / `16153de817abbba9` | `∀ (v : SealLinkD27.GrantsDelegation.GrantView) (crypto : SealLinkD27.Types.CryptoOracle) (ov : SealLinkD27.Journal.ReadOnlyJournalOverlay) (...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.grant_positive_and_negative_controls` | Control | `FSPEC-006:SL-GRNT-001, FSPEC-006:SL-GRNT-002, FSPEC-006:SL-GRNT-004, FSPEC-006:SL-GRNT-009` | `bea7d017ab671d36` / `670e1872482d0703` | `have w := have __src := SealLinkD27.GrantsDelegation.Controls.root; SealLinkD27.GrantsDelegation.GrantRaw.mk __src.id __src.chain __src.issu...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.invocation_gate_ordered_refusals` | Universal | `FSPEC-006:SL-GRNT-012` | `34dab80c2a8baa2e` / `5c0808c59ecea0ab` | `∀ (v : SealLinkD27.GrantsDelegation.GrantView) (i : SealLinkD27.GrantsDelegation.InvocationRaw), (i.chain ≠ v.chain → SealLinkD27.GrantsDele...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.journal_recovery_append_burns_unsettled` | Universal | `FSPEC-006:SL-GRNT-007` | `d22c2282102ccb6f` / `1e9cf63eeec74ba8` | `∀ (ch : SealLinkD27.Types.ChainId) (o : SealLinkD27.Types.CryptoOracle) (j j1 j2 : SealLinkD27.Journal.Journal) (invId gid nonce : SealLinkD...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.journal_settlement_reconciles_reservation` | Universal | `FSPEC-006:SL-GRNT-007` | `022446a9e052b051` / `53cc747236a4470c` | `∀ (ch : SealLinkD27.Types.ChainId) (o : SealLinkD27.Types.CryptoOracle) (j j1 j2 j3 : SealLinkD27.Journal.Journal) (invId gid nonce recDiges...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.notary_required_refuses_when_unverified` | Universal | `FSPEC-006:SL-GRNT-011` | `a7c2d62d35c4124a` / `3995439750a2abb5` | `∀ (v : SealLinkD27.GrantsDelegation.GrantView) (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (p c : SealLinkD2...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.ordinary_restart_marks_pending_uncertain` | Universal | `FSPEC-006:SL-GRNT-007` | `e7ceea8e17871a1d` / `de136a1400f1a339` | `∀ (ch : SealLinkD27.Types.ChainId) (o : SealLinkD27.Types.CryptoOracle) (j j' : SealLinkD27.Journal.Journal) (invId gid nonce : SealLinkD27....` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.r85_template_and_aggregate_conservation` | Universal | `FSPEC-006:SL-GRNT-010` | `d9eafca7552aba2b` / `2b7d6780f9cf0f75` | `∀ (types : SealLinkD27.GrantsDelegation.ArgSchema) (ps : List SealLinkD27.Constraints.CapabilitySpec) (d : SealLinkD27.GrantsDelegation.Dele...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.r86_disjoint_ranges_unique_ordinal` | Universal | `FSPEC-006:SL-GRNT-010` | `4f10b13cc98ef991` / `78b282400df853d4` | `∀ (s : SealLinkD27.Types.Outpoint) (gs : List SealLinkD27.GrantsDelegation.Group), SealLinkD27.GrantsDelegation.verifyR86 s gs = true → ∀ (a...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.receipt_check_requires_complete_settlements` | Universal | `FSPEC-006:SL-GRNT-008` | `33fb5256783fde1c` / `087a58f51aafa203` | `∀ (ds : List SealLinkD27.GrantsDelegation.Debit) (r : SealLinkD27.GrantsDelegation.Receipt), SealLinkD27.GrantsDelegation.receiptCheck ds r ...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.receipt_settlements_omission_witness` | SBUG Witness | `FSPEC-006:SL-GRNT-008` | `767af77d8b9aa14a` / `81852a7ad21ea787` | `have d := SealLinkD27.GrantsDelegation.Debit.mk ((SealLinkD27.GrantsDelegation.Account.own "p", SealLinkD27.Constraints.QuotaKey.mk "seallin...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.recovery_consumes_all_unsettled_reservations` | Universal | `FSPEC-006:SL-GRNT-007` | `05ca4d5ccfbcb033` / `47c677e28682102a` | `∀ (s : SealLinkD27.GrantsDelegation.Accounting) (i : SealLinkD27.Types.Hash32) (x : SealLinkD27.GrantsDelegation.Slot), s.slots i = some x →...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.stop_coin_durable_closure_lifecycle` | Universal | `FSPEC-006:SL-GRNT-011` | `a7042b9eb0c95be4` / `5ecfe5fc12307ebb` | `∀ (v : SealLinkD27.GrantsDelegation.GrantView) (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (parentId : SealL...` |
| `SealLinkD27.GrantsDelegation` | `GrantsDelegation.two_phase_quota_conservation` | Universal | `FSPEC-006:SL-GRNT-007` | `ec7c45fcd7f4eea7` / `72e60823dad5f37c` | `∀ (b : SealLinkD27.GrantsDelegation.Book) (now : SealLinkD27.Types.UnixTime) (ds : List SealLinkD27.GrantsDelegation.Debit) (r : SealLinkD27...` |
| `SealLinkD27.Identity` | `Identity.advanceSets_rejects_rollback_and_retired_reuse` | Universal | `FSPEC-003:SL-IDEN-008` | `0dcdc52ab141133c` / `17a8f65e91e7b664` | `∀ (active : Bool) (prev : SealLinkD27.Identity.ManifestState) (new : SealLinkD27.Identity.SetPins), (∀ (k : String) (n : Nat) (h : SealLinkD...` |
| `SealLinkD27.Identity` | `Identity.checkChallenge_enforces_ttl_and_key_pinning` | Universal | `FSPEC-003:SL-IDEN-010` | `f6906aa113b21738` / `a9ba677c017b0da3` | `∀ (now : SealLinkD27.Types.UnixTime) (n : SealLinkD27.Identity.AuthNonce) (key prior : Option SealLinkD27.Wire.DeviceThresholdPolicy), (n.ex...` |
| `SealLinkD27.Identity` | `Identity.custody_controls` | Control | `FSPEC-003:SL-IDEN-005` | `ba8ab84a54b30d2d` / `b1d79f3397d74803` | `have cmd := SealLinkD27.Identity.OwnerCommandRaw.mk (have __src := SealLinkD27.Identity.stmt✝.wire; SealLinkD27.Wire.RawWireInput.mk __src.b...` |
| `SealLinkD27.Identity` | `Identity.identity_controls` | Control | `FSPEC-001:SL-ARCH-008, FSPEC-003:SL-IDEN-001` | `f768c3b073a8a3c7` / `50685519180e96df` | `have name := SealLinkD27.Identity.NameValueRaw.mk (SealLinkD27.Identity.NameValue.mk [] none []) 520 [("site", "a")] false true true [] []; ...` |
| `SealLinkD27.Identity` | `Identity.marker_persists` | Universal | `FSPEC-003:SL-IDEN-012` | `b86ea36922f7dfe3` / `30a26a7e389b4650` | `∀ {ch : SealLinkD27.Types.ChainId} {o : SealLinkD27.Types.CryptoOracle} {j n : SealLinkD27.Journal.Journal} {h : SealLinkD27.Journal.Stateme...` |
| `SealLinkD27.Identity` | `Identity.override_anti_brick_liveness` | Universal | `FSPEC-003:SL-IDEN-012` | `960fe18fbfb18132` / `bdf3d3714cb83e78` | `∀ (o : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Identity.LocalVerifier) (j jCommitted : SealLinkD27.Journal.Journal) (p : SealLinkD2...` |
| `SealLinkD27.Identity` | `Identity.owner_command_forbids_foreign_service` | Universal | `FSPEC-003:SL-IDEN-011` | `e97d1d68acf4040b` / `d0391c4cc8e2fe22` | `∀ (o : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Identity.LocalVerifier) (j : SealLinkD27.Journal.Journal) (s : SealLinkD27.Identity....` |
| `SealLinkD27.Identity` | `Identity.resolveSource_cascade_precedence` | Universal | `FSPEC-003:SL-IDEN-009` | `4ef776ca1daae70b` / `20ebdcaa23681e6d` | `∀ (inlineDoc cache wellKnown relay : Option SealLinkD27.Identity.ManifestRaw) (verifiedDomain : Bool) (redirects : Nat) (nostr : Bool), (∀ (...` |
| `SealLinkD27.Identity` | `Identity.role_disjoint_iff` | Universal | `FSPEC-001:SL-ARCH-006, FSPEC-003:SL-IDEN-003` | `1f59f5298b79dc5d` / `ce8fd37636f21b19` | `∀ (hash : SealLinkD27.Identity.PolicyHash) (rs : List SealLinkD27.Identity.RoleView), SealLinkD27.Identity.roleDisjoint hash rs = true ↔ ∀ (...` |
| `SealLinkD27.Identity` | `Identity.root_rotate_fallback_contradiction_witness` | SBUG Witness | `FSPEC-003:SL-IDEN-012` | `ab939550576395dc` / `5b7c93ba70c5c003` | `SealLinkD27.Identity.rootPolicy SealLinkD27.Types.SpecMode.upstreamLiteral true SealLinkD27.Identity.pending✝ (SealLinkD27.Identity.view✝ tr...` |
| `SealLinkD27.Identity` | `Identity.statement_post_auth_0x0b_closure_flush` | Universal | `FSPEC-003:SL-IDEN-006` | `0ce30f85a569f508` / `a9729ef957630ead` | `∀ (o : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Identity.LocalVerifier) (ov : SealLinkD27.Journal.ReadOnlyJournalOverlay) (a : SealL...` |
| `SealLinkD27.Identity` | `Identity.statement_pre_auth_zero_mutation` | Universal | `FSPEC-003:SL-IDEN-006` | `92f293676eda0772` / `2f7a562a19430990` | `∀ (o : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Identity.LocalVerifier) (ov : SealLinkD27.Journal.ReadOnlyJournalOverlay) (a : SealL...` |
| `SealLinkD27.Identity` | `Identity.unchanged_pin_renewal_ambiguity_witness` | SBUG Witness | `FSPEC-003:SL-IDEN-006` | `35215fd7cf2fcb67` / `5e35699abb73914e` | `have old := SealLinkD27.Journal.ManifestHeadRecord.mk SealLinkD27.Identity.pin✝ 1 "h" "a"; have cur := SealLinkD27.Journal.ManifestHeadRecor...` |
| `SealLinkD27.Identity` | `Identity.unknown_namevalue_members_ignored` | Universal | `FSPEC-003:SL-IDEN-002` | `1af2ebbadd8d1a49` / `273c702de0da105d` | `∀ (o : SealLinkD27.Types.CryptoOracle) (r : SealLinkD27.Identity.NameValueRaw) (k v : String) (extra : Nat), r.bytes + extra ≤ 520 → (List.m...` |
| `SealLinkD27.Identity` | `Identity.watermark_controls` | Control | `FSPEC-003:SL-IDEN-008` | `4bb006713275ba5a` / `5582d017a2101fca` | `have h := SealLinkD27.Journal.StatementHeadRecord.mk SealLinkD27.Identity.pin✝ "profile-section" "s" SealLinkD27.Journal.SignerClass.role 2 ...` |
| `SealLinkD27.Journal` | `Journal.cas_append_preserves_closures` | Universal | `FSPEC-001:SL-ARCH-002` | `c7c398ad6d0e9df5` / `e2caa859ca47c93f` | `∀ (chain : SealLinkD27.Types.ChainId) (oracle : SealLinkD27.Types.CryptoOracle) (j j' : SealLinkD27.Journal.Journal) (eff : SealLinkD27.Jour...` |
| `SealLinkD27.Journal` | `Journal.crash_restart_one_entry_recovers` | Universal | `FSPEC-006:SL-GRNT-014` | `be1c50765f943799` / `52108281010a1094` | `∀ (oracle : SealLinkD27.Types.CryptoOracle) (chain : SealLinkD27.Types.ChainId) (j0 : SealLinkD27.Journal.Journal) (eff : SealLinkD27.Journa...` |
| `SealLinkD27.Journal` | `Journal.post_auth_closure_flush_positive_control` | Control | `FSPEC-001:SL-ARCH-011` | `dc393c3f6164e386` / `34951d67786422f5` | `have ch := SealLinkD27.Types.ChainId.mk SealLinkD27.Types.Network.main "genesis"; have j0 := SealLinkD27.Journal.Journal.mk "j1" (some ch) 1...` |
| `SealLinkD27.Journal` | `Journal.pre_auth_zero_mutation` | Universal | `FSPEC-001:SL-ARCH-002, FSPEC-006:SL-GRNT-012` | `72bd194cf3431c64` / `9a2de6b654ad5de5` | `∀ {α : Type} (ov : SealLinkD27.Journal.ReadOnlyJournalOverlay) (code : SealLinkD27.Types.RefusalCode), (SealLinkD27.Journal.preAuthRefuse ov...` |
| `SealLinkD27.Journal` | `Journal.stale_epoch_zero_mutation` | Universal | `FSPEC-006:SL-GRNT-014` | `0cc26ea7fcf9f9d1` / `5d380d32b2688b71` | `∀ (chain : SealLinkD27.Types.ChainId) (oracle : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (eff : SealLinkD27.Journal...` |
| `SealLinkD27.Journal` | `Journal.transient_cas_failure_discards_overlay` | Universal | `FSPEC-006:SL-GRNT-014` | `5cbdf5b385bc0780` / `42c79d56497b51cc` | `∀ (chain : SealLinkD27.Types.ChainId) (oracle : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (eff : SealLinkD27.Journal...` |
| `SealLinkD27.Journal` | `Journal.uncleared_recovery_allows_boundary_progress` | Universal | `FSPEC-006:SL-GRNT-014` | `ef854fe28c704aa6` / `303b3e599f7d0a6c` | `∀ (oracle : SealLinkD27.Types.CryptoOracle) (ledger : SealLinkD27.Types.ChainOracle) (chain : SealLinkD27.Types.ChainId) (j : SealLinkD27.Jo...` |
| `SealLinkD27.Journal` | `Journal.witness_ahead_fenced` | Universal | `FSPEC-006:SL-GRNT-014` | `1eaa79938266b984` / `b4da9d4c8a4ef5d0` | `∀ (chain : SealLinkD27.Types.ChainId) (j : SealLinkD27.Journal.Journal), j.chainScope = some chain → j.witness.readable = true → j.witness.j...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.batch_anchor_assent_leaf_witness` | SBUG Witness | `FSPEC-002:SL-LDGR-014` | `9178f9723d9c78a2` / `3e03fedfa4d34132` | `SealLinkD27.LedgerCore.permitsBatchLeaf SealLinkD27.Types.SpecMode.upstreamLiteral false true = false ∧ SealLinkD27.LedgerCore.permitsBatchL...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.cap_boundary_and_cutoff_witnesses` | Bounded Witness | `FSPEC-002:SL-LDGR-007` | `2b9e18aa1efd9815` / `bb880dd74a758bc5` | `have u1 := SealLinkD27.LedgerCore.mkUpdate✝ 10 "v10"; have u2 := SealLinkD27.LedgerCore.mkUpdate✝ 20 "v20"; have u3 := SealLinkD27.LedgerCor...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.cap_counts_at_or_below_horizon` | Universal | `FSPEC-002:SL-LDGR-007` | `aa11cc098c288023` / `7864c2f52da01d68` | `∀ (h : SealLinkD27.Types.Height) (hist suffix : List SealLinkD27.LedgerCore.NameUpdateRaw), (∀ (u : SealLinkD27.LedgerCore.NameUpdateRaw), u...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.chain_pin_mismatch_refused_before_state` | Universal | `FSPEC-002:SL-LDGR-003` | `e3eac106e124a9c8` / `2cf6b6cbbc12b5a0` | `∀ (expected observed : SealLinkD27.Types.ChainId), expected ≠ observed → SealLinkD27.LedgerCore.checkChainPin expected observed = SealLinkD2...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.chainview_required_fields_divergence_witness` | SBUG Witness | `FSPEC-002:SL-LDGR-015` | `fbc5adde7640ff9b` / `654311a6ae6a451f` | `have snapNoTxs := SealLinkD27.LedgerCore.ChainViewSnapshot.mk (SealLinkD27.Types.ChainId.mk SealLinkD27.Types.Network.main "g") 100 "th" 100...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.checkpoint_batch_root_commitment_witness` | SBUG Witness | `FSPEC-002:SL-LDGR-010` | `30f6010503f2aacd` / `a13f47781234cca0` | `SealLinkD27.LedgerCore.verifyMerkleRoot SealLinkD27.Types.SpecMode.upstreamLiteral SealLinkD27.Types.OpReturnCode.logCheckpoint "batch_root_...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.disposable_seal_output_policy_check` | Universal | `FSPEC-002:SL-LDGR-013` | `64b60ba28bd1189b` / `d4005792996efc9d` | `∀ (d : SealLinkD27.LedgerCore.DisposableSealOutput), SealLinkD27.LedgerCore.verifyDisposableSealOutput d = SealLinkD27.Types.Decision.allow ...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.effective_name_pin_enforces_owner_policy_and_supersession` | Universal | `FSPEC-004:SL-ORIG-017` | `500bf26d3baa9bde` / `0610f1a25ed5ccc6` | `∀ (expected presented : SealLinkD27.Types.NamePin) (originEffectivePin : Option SealLinkD27.Types.NamePin) (hasOrigin : Bool), (expected.own...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.full_threshold_renewal_forbids_lower_branch` | Universal | `FSPEC-002:SL-LDGR-004, FSPEC-002:SL-LDGR-006` | `883e1c5cf0282874` / `15f0ff67ca8ca87d` | `∀ (pks : List SealLinkD27.Types.PubKey) (fullT renewT : Nat), renewT < fullT → SealLinkD27.LedgerCore.verifyScriptPolicyPairOrder pks fullT ...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.historical_value_and_frames_prefix_stable` | Universal | `FSPEC-002:SL-LDGR-007` | `d1037954bcea10a8` / `cb37d7b00f63f114` | `∀ (h : SealLinkD27.Types.Height) (hist suffix : List SealLinkD27.LedgerCore.NameUpdateRaw), (∀ (u : SealLinkD27.LedgerCore.NameUpdateRaw), u...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.non_owner_tip_inert_and_owner_restores` | Universal | `FSPEC-002:SL-LDGR-007, FSPEC-003:SL-IDEN-004` | `706424c967b52384` / `bcd68f301cb87f4e` | `∀ (cap : Nat) (h : SealLinkD27.Types.Height) (reg : SealLinkD27.Types.Outpoint) (hist : List SealLinkD27.LedgerCore.NameUpdateRaw) (uNonOwne...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.post_custody_break_isolates_earlier` | Universal | `FSPEC-002:SL-LDGR-007, FSPEC-003:SL-IDEN-004` | `bee6882679e442ed` / `524634e80958f567` | `∀ (h : SealLinkD27.Types.Height) (pre : List SealLinkD27.LedgerCore.NameUpdateRaw) (uBreak : SealLinkD27.LedgerCore.NameUpdateRaw) (afterBre...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.raw_output_script_cap_witness` | SBUG Witness | `FSPEC-002:SL-LDGR-005` | `adcb8d2efe3d6223` / `66d058b3af0da90e` | `SealLinkD27.LedgerCore.outputScriptRepresentable SealLinkD27.Types.SpecMode.upstreamLiteral 10001 = false ∧ SealLinkD27.LedgerCore.outputScr...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.retrospective_post_cap_visibility` | Universal | `FSPEC-002:SL-LDGR-007` | `bb8ffe390a3f5ec8` / `1a3e539f3774b9d3` | `∀ (cap : Nat) (h : SealLinkD27.Types.Height) (reg : SealLinkD27.Types.Outpoint) (pre post : List SealLinkD27.LedgerCore.NameUpdateRaw) (uLat...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.truncation_without_error_height_fails_closed` | Universal | `FSPEC-002:SL-LDGR-007` | `281275eb13474ad4` / `bcd68f301cb87f4e` | `∀ (cap : Nat) (h : SealLinkD27.Types.Height) (lin : SealLinkD27.LedgerCore.ChainViewLineage), lin.historyTruncated = some true → lin.firstEr...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.updatesAtOrBelow_append_future` | Universal | `FSPEC-002:SL-LDGR-001` | `4e27f7aea918a91e` / `78da75ad24efa4f5` | `∀ (h : SealLinkD27.Types.Height) (hist suffix : List SealLinkD27.LedgerCore.NameUpdateRaw), (∀ (u : SealLinkD27.LedgerCore.NameUpdateRaw), u...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.verifyEffectiveNamePin_exact` | Universal | `FSPEC-004:SL-ORIG-017` | `d32d27e674b6855b` / `345e95b4e6bb89ed` | `∀ (expected presented : SealLinkD27.Types.NamePin) (originEffectivePin : Option SealLinkD27.Types.NamePin) (hasOrigin : Bool), SealLinkD27.L...` |
| `SealLinkD27.LedgerCore` | `LedgerCore.witness_w_requires_all_five_checks` | Universal | `FSPEC-002:SL-LDGR-009` | `36a3afc93a5e6fd3` / `539c2dac4c98abdb` | `∀ (w : SealLinkD27.LedgerCore.WitnessWCheck), SealLinkD27.LedgerCore.verifyWitnessW w = SealLinkD27.Types.Decision.allow ↔ w.prevoutMatched ...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.calendar_controls` | Control | `FSPEC-004:SL-ORIG-010` | `ec07989bc34e6a3d` / `5e78d8e3ebca5248` | `have check := fun t => SealLinkD27.OriginGuardianship.calendarGate t 10 SealLinkD27.Types.RefusalCode.GUARDIAN_TRANSFER_PENDING; check (Seal...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.deriveEventClass_exact` | Universal | `FSPEC-004:SL-ORIG-005` | `5a826ec80e8f863b` / `a4e2a1b153c2e89b` | `∀ (f : SealLinkD27.OriginGuardianship.EventFlags) (cs : List SealLinkD27.Constraints.CapabilitySpec), (SealLinkD27.OriginGuardianship.derive...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.guardian_slot_closure_persists_across_eviction` | Universal | `FSPEC-001:SL-ARCH-003` | `41acde785ac06631` / `a935e043b7c840a3` | `∀ (j : SealLinkD27.Journal.Journal) (id : SealLinkD27.Types.OriginId) (op : SealLinkD27.Types.Outpoint) (h l : SealLinkD27.Types.Height), h ...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.guardian_slot_confirmed_after_effective_height_exception` | Universal | `FSPEC-004:SL-ORIG-007` | `a016eb058cd2de11` / `8b8fca21c06ca2d3` | `∀ (j : SealLinkD27.Journal.Journal) (id : SealLinkD27.Types.OriginId) (op : SealLinkD27.Types.Outpoint) (eff h : SealLinkD27.Types.Height), ...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.guardian_slot_eviction_refuses_inactive` | Universal | `FSPEC-004:SL-ORIG-007` | `d47e7f8f41b40ef1` / `8eb17308e0ba90f4` | `∀ (j : SealLinkD27.Journal.Journal) (id : SealLinkD27.Types.OriginId) (op : SealLinkD27.Types.Outpoint) (l : Option SealLinkD27.Types.Height...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.initial_activation_cosign_omission_witness` | SBUG Witness | `FSPEC-004:SL-ORIG-007` | `f16fb9d21afe1f00` / `8a5a96c7dc7a04af` | `SealLinkD27.OriginGuardianship.cosignRequired SealLinkD27.Types.SpecMode.upstreamLiteral SealLinkD27.Types.OpReturnCode.guardianInitialAct =...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.path2_emancipation_unspent_status_seal_witness` | SBUG Witness | `FSPEC-004:SL-ORIG-003` | `ed6b1205bf000b28` / `2fd60ad5e3690f64` | `SealLinkD27.OriginGuardianship.wardState SealLinkD27.Types.SpecMode.upstreamLiteral true false true false true true = SealLinkD27.OriginGuar...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.quorum_controls` | Control | `FSPEC-004:SL-ORIG-016` | `5058bea573081f05` / `824a4dd2b3a168f9` | `SealLinkD27.OriginGuardianship.requiredSlots 2 3 1 5 = 4 ∧ SealLinkD27.OriginGuardianship.requiredSlots 1 3 3 5 = 3 ∧ SealLinkD27.OriginGuar...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.required_quorum_monotonicity` | Universal | `FSPEC-004:SL-ORIG-005` | `b1630cec1a3714d6` / `53bf0da4a49ffca9` | `∀ (q : SealLinkD27.OriginGuardianship.QuorumMap) (n : Nat), SealLinkD27.OriginGuardianship.ordered q n → ∀ (a b : SealLinkD27.OriginGuardian...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.required_slots_size_monotone` | Universal | `FSPEC-004:SL-ORIG-004` | `2551bfe505698701` / `2b6b542b19f1af95` | `∀ (n d m a b : Nat), a ≤ b → SealLinkD27.OriginGuardianship.requiredSlots n d m a ≤ SealLinkD27.OriginGuardianship.requiredSlots n d m b` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.roster_rotation_forbids_retention` | Universal | `FSPEC-004:SL-ORIG-015` | `ae6c13b3270781e6` / `46e9dac50cf77bde` | `∀ (a b : SealLinkD27.OriginGuardianship.RosterKeys) (m : SealLinkD27.OriginGuardianship.Retention), a.disposer ≠ b.disposer ∨ a.arbiter ≠ b....` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.slot_and_roster_controls` | Control | `FSPEC-004:SL-ORIG-008` | `1bd46114b17d7114` / `6b40d632cf61f3ce` | `have j := SealLinkD27.OriginGuardianship.clean✝.applyEffect (SealLinkD27.OriginGuardianship.slotClosure "id" SealLinkD27.OriginGuardianship....` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.status_spine_controls` | Control | `FSPEC-004:SL-ORIG-001, FSPEC-004:SL-ORIG-002` | `85b5494859f14d41` / `c5aa128fce7f6c55` | `have run := fun v j es d => (SealLinkD27.OriginGuardianship.evaluateOrigin v j SealLinkD27.OriginGuardianship.sample✝ true SealLinkD27.Types...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.subject_ended_anti_resurrection` | Universal | `FSPEC-004:SL-ORIG-012` | `9e35eb9475f5b9a7` / `a1b0bad76da35591` | `∀ (v : SealLinkD27.OriginGuardianship.View) (j : SealLinkD27.Journal.Journal) (o : SealLinkD27.OriginGuardianship.OriginRaw) (b : SealLinkD2...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.ward_autonomous_forbidden` | Universal | `FSPEC-004:SL-ORIG-006` | `33f310fdc1d90970` / `23574285880eb953` | `∀ (live ctx top : Bool) (d : SealLinkD27.Types.Decision), (!ctx \|\| top) = true → SealLinkD27.OriginGuardianship.wardGate (SealLinkD27.Origin...` |
| `SealLinkD27.OriginGuardianship` | `OriginGuardianship.ward_state_controls` | Control | `FSPEC-004:SL-ORIG-009` | `5599489ec8b0ba00` / `846cdd9be612eb81` | `have a := SealLinkD27.OriginGuardianship.Approval.mk 1 1 SealLinkD27.OriginGuardianship.pin✝ SealLinkD27.OriginGuardianship.op✝ SealLinkD27....` |
| `SealLinkD27.Profiles` | `Profiles.absent_log_tracked_notary_vetoes` | Universal | `FSPEC-008:SL-ARTF-004` | `6cf4a3cb62b4623c` / `af35dface60e6c5c` | `∀ (v : SealLinkD27.Profiles.ArtifactVerifier) (p : SealLinkD27.Profiles.ArtifactPolicy) (t : SealLinkD27.Profiles.ArtifactTicket) (n : SealL...` |
| `SealLinkD27.Profiles` | `Profiles.agent_actions_forbid_executor_ref` | Universal | `FSPEC-008:SL-AGNT-001` | `4022a8c6b925b89e` / `8a0597b5caaa06bd` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (c : SealLinkD27.Profiles.AgentContext) (a : SealLinkD27.Profiles.AgentActionRaw), c.executorRef...` |
| `SealLinkD27.Profiles` | `Profiles.agent_guardian_message_strict_drop_enforced` | Universal | `FSPEC-008:SL-AGNT-004` | `ba9f09c98398a6c7` / `ca66937eb35dc021` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (c : SealLinkD27.Profiles.AgentContext) (a : SealLinkD27.Profiles.GuardianMessageRaw), a.mode = ...` |
| `SealLinkD27.Profiles` | `Profiles.agent_result_digest_binds_canonical_result` | Universal | `FSPEC-008:SL-AGNT-003` | `d4278e5ac0a9f06b` / `bdfc54753c967c37` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (canonicalResult : String) (receiptResultSha : SealLinkD27.Types.Hash32), SealLinkD27.Profiles.v...` |
| `SealLinkD27.Profiles` | `Profiles.agent_session_halt_quota_wording_witness` | SBUG Witness | `FSPEC-008:SL-AGNT-005` | `e778443d1d43fd6b` / `d185a81e5f203323` | `SealLinkD27.Profiles.agentSessionQuota SealLinkD27.Types.SpecMode.upstreamLiteral SealLinkD27.Profiles.AgentSessionOp.halt none (some (4, 4)...` |
| `SealLinkD27.Profiles` | `Profiles.agent_session_requires_contract_and_config_match` | Universal | `FSPEC-005:SL-CONT-006, FSPEC-008:SL-AGNT-005` | `572ed78ce658a4bf` / `8a0597b5caaa06bd` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (c : SealLinkD27.Profiles.AgentContext) (op : SealLinkD27.Profiles.AgentSessionOp) (slot : Strin...` |
| `SealLinkD27.Profiles` | `Profiles.agent_station_target_requires_authorized_slot` | Universal | `FSPEC-008:SL-AGNT-002` | `59645c4d2d10002f` / `8a0597b5caaa06bd` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (c : SealLinkD27.Profiles.AgentContext) (a : SealLinkD27.Profiles.AgentActionRaw), c.executorRef...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_best_prefix_length_permutation` | Universal | `FSPEC-008:SL-ARTF-003` | `75aa20edd7aa6bc8` / `5a06d10badfcec0b` | `∀ {xs ys : List SealLinkD27.Profiles.ReleaseIssuer}, xs.Perm ys → ∀ (product : String), SealLinkD27.Profiles.bestPrefixLength xs product = S...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_compromised_propagates` | Universal | `FSPEC-008:SL-ARTF-003` | `00085f948fb8031f` / `9624a85cebffbed3` | `∀ (p : SealLinkD27.Profiles.ArtifactPolicy) (entries : List SealLinkD27.Profiles.ArtifactFinding), SealLinkD27.Profiles.hasCompromise✝ entri...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_deny_wins_resolved_fail` | Universal | `FSPEC-008:SL-ARTF-003` | `2a3e097d36b9b785` / `9624a85cebffbed3` | `∀ (p : SealLinkD27.Profiles.ArtifactPolicy) (entries : List SealLinkD27.Profiles.ArtifactFinding), SealLinkD27.Profiles.hasDeny✝ entries = t...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_gate_permutation_invariant` | Universal | `FSPEC-008:SL-ARTF-003` | `111162ee290bf95b` / `741e29b68379f9c1` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Profiles.ArtifactVerifier) (p : SealLinkD27.Profiles.ArtifactPolicy) (j : SealL...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_module_disabled_refuses_action_unsupported` | Universal | `FSPEC-008:SL-ARTF-001` | `ef27250f267deec5` / `a0b5d09be0615a09` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Profiles.ArtifactVerifier) (p : SealLinkD27.Profiles.ArtifactPolicy) (j : SealL...` |
| `SealLinkD27.Profiles` | `Profiles.artifact_veto_tie_unspecified_witness` | SBUG Witness | `FSPEC-008:SL-ARTF-004` | `cb4f55ccab6586d1` / `b93f08bfa8073645` | `have ch := SealLinkD27.Types.ChainId.mk SealLinkD27.Types.Network.main "g"; have j0 := SealLinkD27.Journal.Journal.mk "j" (some ch) 1 0 "c" ...` |
| `SealLinkD27.Profiles` | `Profiles.gossip_deny_overridden_only_by_newer_same_lineage_head` | Universal | `FSPEC-008:SL-ARTF-004` | `fefbe35c96e0128b` / `9af786bda110ca25` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Profiles.ArtifactVerifier) (p : SealLinkD27.Profiles.ArtifactPolicy) (j : SealL...` |
| `SealLinkD27.Profiles` | `Profiles.mail_authority_requires_provider_binding` | Universal | `FSPEC-008:SL-MAIL-001` | `39fbd005b866e950` / `3cc5bb863604cc94` | `∀ (c : SealLinkD27.Profiles.MailContext), (c.executorRefLabel.isSome = true ∨ c.selfHosted = false → SealLinkD27.Profiles.verifyMailboxAutho...` |
| `SealLinkD27.Profiles` | `Profiles.mail_list_nonzero_page_requires_snapshot` | Universal | `FSPEC-008:SL-MAIL-005` | `cb622adb906617cd` / `0ac04f863a176abe` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (c : SealLinkD27.Profiles.MailContext) (snaps : List SealLinkD...` |
| `SealLinkD27.Profiles` | `Profiles.mail_mechanical_terms_text_forbidden` | Universal | `FSPEC-001:SL-ARCH-004, FSPEC-006:SL-GRNT-005` | `92f5c11c2258603a` / `a16726c8f5123c08` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (c : SealLinkD27.Profiles.MailContext) (snaps : List SealLinkD...` |
| `SealLinkD27.Profiles` | `Profiles.mail_result_digest_binds_canonical_result_and_mime` | Universal | `FSPEC-008:SL-MAIL-006` | `efaf5e68b0304948` / `ac58fc94ae0b6263` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (canonicalResult : String) (receiptResultSha : SealLinkD27.Types.Hash32) (rawMime : Option Strin...` |
| `SealLinkD27.Profiles` | `Profiles.mail_seal_spent_evicts_grant_snapshots` | Universal | `FSPEC-008:SL-MAIL-005` | `92051a7d31139e49` / `b217be4d0fb3098d` | `∀ (c : SealLinkD27.Profiles.MailContext) (snaps : List SealLinkD27.Services.MailSnapshot) (out : SealLinkD27.Journal.EvalOutcome SealLinkD27...` |
| `SealLinkD27.Profiles` | `Profiles.mail_send_forbids_executor_ref` | Universal | `FSPEC-008:SL-MAIL-003` | `9a86de35a0b5caf2` / `a16726c8f5123c08` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (j : SealLinkD27.Journal.Journal) (c : SealLinkD27.Profiles.MailContext) (snaps : List SealLinkD...` |
| `SealLinkD27.Profiles` | `Profiles.mail_transport_requires_spki_and_sig` | Universal | `FSPEC-008:SL-MAIL-002` | `4529cdb88f6d3ed4` / `170ce23be223b8b9` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (pinnedSpki observedSpki : SealLinkD27.Types.Hash32) (receiptKey : SealLinkD27.Types.PubKey) (re...` |
| `SealLinkD27.Services` | `Services.contour_a_exact_single_hop_direct` | Universal | `FSPEC-007:SL-SERV-004` | `afc67e0cf6b0fe01` / `7c015b2778ee1a93` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (p : SealLinkD27.Services.FederationPolicy) (j : SealLinkD27.Journal.Journal) (now : SealLinkD27...` |
| `SealLinkD27.Services` | `Services.migration_duplicate_id_rejected` | Universal | `FSPEC-007:SL-SERV-003` | `6552b7e1553f76fc` / `6b9af6a3ff25e91c` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (v : SealLinkD27.Services.MigrationVerifier) (j : SealLinkD27.Journal.Journal) (s : SealLinkD27....` |
| `SealLinkD27.Services` | `Services.migration_four_step_exclusive` | Universal | `FSPEC-007:SL-SERV-003` | `67c58603e0c30594` / `68f8c232419dbdbe` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (chain : SealLinkD27.Types.ChainOracle) (v : SealLinkD27.Services.MigrationVerifier) (j : SealLi...` |
| `SealLinkD27.Services` | `Services.migration_invalidates_mail_snapshots` | Universal | `FSPEC-008:SL-MAIL-005` | `210eb7cbcb8dfee9` / `6c6b450f2bb26ab9` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (chain : SealLinkD27.Types.ChainOracle) (v : SealLinkD27.Services.MigrationVerifier) (j : SealLi...` |
| `SealLinkD27.Services` | `Services.migration_journal_replay_enforces_monotonicity_after_restart` | Universal | `FSPEC-007:SL-SERV-003` | `ae1212f9f4814126` / `a8c382efdbac3406` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (chain : SealLinkD27.Types.ChainOracle) (v : SealLinkD27.Services.MigrationVerifier) (j : SealLi...` |
| `SealLinkD27.Services` | `Services.migration_snapshot_and_export_controls` | Control | `FSPEC-007:SL-SERV-002` | `a7b52776f174a029` / `dc5af15e33b36bfa` | `Option.map SealLinkD27.Services.MigrationState.snapshots (SealLinkD27.Services.exampleAdvance✝ SealLinkD27.Services.exampleAccepted✝ SealLin...` |
| `SealLinkD27.Services` | `Services.migration_source_pos_monotonic` | Universal | `FSPEC-007:SL-SERV-003` | `76aa7815f099d900` / `fcd43386042d7aa6` | `∀ (crypto : SealLinkD27.Types.CryptoOracle) (chain : SealLinkD27.Types.ChainOracle) (v : SealLinkD27.Services.MigrationVerifier) (j : SealLi...` |
| `SealLinkD27.Services` | `Services.provider_binding_requires_exact_label_and_effective_pin` | Universal | `FSPEC-003:SL-IDEN-007, FSPEC-007:SL-SERV-001` | `b024515157ef6734` / `19460d8f06b7b409` | `∀ (bindings : SealLinkD27.Services.ProviderBindings) (key : SealLinkD27.Services.ProviderBindingKey) (provider : SealLinkD27.Types.NamePin) ...` |
| `SealLinkD27.Services` | `Services.service_extension_refuses_unprofiled_or_mutating_ref` | Universal | `FSPEC-007:SL-SERV-005` | `e9e77620b1e99815` / `9992315625e4dc65` | `∀ (listed customNamespace : Bool) (action : SealLinkD27.Services.ActionRegistration), (listed = false → customNamespace = false → SealLinkD2...` |
| `SealLinkD27.SessionsJournal` | `SessionsJournal.bearer_backtracking_positive_control` | Control | `FSPEC-006:SL-GRNT-013` | `65a8e436bbd9106d` / `b7dcf532a827b4d0` | `have key1 := SealLinkD27.Constraints.QuotaKey.mk "seallink/count" "mailbox:a" "messages" SealLinkD27.Constraints.QuotaWindow.term; have key2...` |
| `SealLinkD27.SessionsJournal` | `SessionsJournal.bearer_session_refines_direct_allow` | Universal | `FSPEC-006:SL-GRNT-013` | `838736c95ef5bb04` / `f09e172f3afc913b` | `∀ (rt : SealLinkD27.SessionsJournal.Runtime) (s : { s // SealLinkD27.SessionsJournal.Reachable s }) (u : SealLinkD27.SessionsJournal.BearerC...` |
| `SealLinkD27.SessionsJournal` | `SessionsJournal.pre_recovery_session_rejected` | Universal | `FSPEC-006:SL-GRNT-013` | `467106a91066bcd0` / `5a2225df7f8dfff8` | `∀ (rt : SealLinkD27.SessionsJournal.Runtime) (s : SealLinkD27.SessionsJournal.SessionState) (u : SealLinkD27.SessionsJournal.BearerCall) (r ...` |
| `SealLinkD27.SessionsJournal` | `SessionsJournal.session_close_omit_quotas_witness` | SBUG Witness | `FSPEC-006:SL-GRNT-013` | `a0102be7d8bb6b98` / `58e661c1c3c23808` | `SealLinkD27.SessionsJournal.quotaMember SealLinkD27.Types.SpecMode.upstreamLiteral SealLinkD27.SessionsJournal.SessionOp.close none = false ...` |
| `SealLinkD27.SessionsJournal` | `SessionsJournal.session_only_quota_narrowing_boundary` | Universal | `FSPEC-006:SL-GRNT-013` | `567e5004abc4aa87` / `1713b90027671435` | `∀ (rt : SealLinkD27.SessionsJournal.Runtime) (s : SealLinkD27.SessionsJournal.SessionState) (u : SealLinkD27.SessionsJournal.BearerCall) (i ...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.fraud_proof_completeness` | Universal | `FSPEC-005:SL-CONT-012` | `e863c4249b52adc1` / `a79d2acc74dc29f0` | `∀ (v : SealLinkD27.TransparencyLog.View) (p : SealLinkD27.TransparencyLog.PolicyConfig) (j j' : SealLinkD27.Journal.Journal) (t : SealLinkD2...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.history_legal` | Universal | `FSPEC-005:SL-CONT-012` | `1ffb2ae052a8355d` / `7c81283a7f337d06` | `∀ {v : SealLinkD27.TransparencyLog.View} {p : SealLinkD27.TransparencyLog.PolicyConfig} {t : SealLinkD27.TransparencyLog.Trace} {k : SealLin...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.honest_operator_non_framing` | Universal | `FSPEC-005:SL-CONT-012` | `fc38107541341535` / `a05db52527f718d9` | `∀ (v : SealLinkD27.TransparencyLog.View) (p : SealLinkD27.TransparencyLog.PolicyConfig) (j : SealLinkD27.Journal.Journal) (t : SealLinkD27.T...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.log_compromised_absorbing_vs_revoked_reversible` | Universal | `FSPEC-005:SL-CONT-012` | `06570e88801f5877` / `b870ced32a321edb` | `∀ (j : SealLinkD27.Journal.Journal) (id : SealLinkD27.Types.LogId), (j.hasClosure SealLinkD27.Journal.ClosureCause.logCompromised (SealLinkD...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.permanent_eol_at_cap_witness` | SBUG Witness | `FSPEC-005:SL-CONT-012` | `8d13788fd201bad9` / `8d78a3c0d632293e` | `SealLinkD27.TransparencyLog.permanent (SealLinkD27.TransparencyLog.Examples.second 4096) = true ∧ SealLinkD27.TransparencyLog.epochEnd SealL...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.target_id_excludes_params` | Universal | `FSPEC-005:SL-CONT-013, FSPEC-008:SL-ARTF-002` | `941940d8a47d68e2` / `47ac84f0da0f939d` | `∀ (o : SealLinkD27.Types.CryptoOracle) (enc : SealLinkD27.Types.Hash32 → String → String) (a : SealLinkD27.TransparencyLog.ArtifactIdentity)...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.trusted_epoch_anchor_log_id_bound` | Universal | `FSPEC-005:SL-CONT-012` | `fad685ad2dbfc8fb` / `5aacc14a8bcb32e5` | `∀ (v : SealLinkD27.TransparencyLog.View) (cap : Nat) (a : SealLinkD27.TransparencyLog.TrustedEpochAnchor), SealLinkD27.TransparencyLog.valid...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.unchanged_leaf_zero_mutation` | Universal | `FSPEC-005:SL-CONT-012` | `5ec88f8d1ba8d5f0` / `949824d0a199d11f` | `∀ (v : SealLinkD27.TransparencyLog.View) (p : SealLinkD27.TransparencyLog.PolicyConfig) (j : SealLinkD27.Journal.Journal) (t : SealLinkD27.T...` |
| `SealLinkD27.TransparencyLog` | `TransparencyLog.verifyRelease_forbids_revocable_and_zero_seq` | Universal | `FSPEC-005:SL-CONT-013` | `836d24c33c03578b` / `152c71fa4c09232a` | `∀ (e : SealLinkD27.Contracts.Context) (j : SealLinkD27.Journal.Journal) (ev : SealLinkD27.Contracts.Evidence) (issuer : SealLinkD27.Types.Na...` |
| `SealLinkD27.Types` | `Types.default_oracles_satisfiable` | Bounded Witness | `FSPEC-001:SL-ARCH-001` | `1321caba8e5e1b02` / `9337df8fd2d57e6c` | `∃ c ch, c.verifyBip340 "pk" "m" "bip340:pk:m" = true ∧ ch.txConfirmedDepth (SealLinkD27.Types.ChainId.mk SealLinkD27.Types.Network.main "g")...` |
| `SealLinkD27.Wire` | `Wire.authority_requires_local_independent_pins` | Universal | `FSPEC-001:SL-ARCH-001` | `52bf5119fe5598aa` / `95734ad84b057461` | `∀ (o : SealLinkD27.Types.CryptoOracle) (ch : SealLinkD27.Types.ChainId) (j : SealLinkD27.Journal.Journal) (e : SealLinkD27.Wire.AuthorityEvi...` |
| `SealLinkD27.Wire` | `Wire.contract_unsigned_classification_witness` | SBUG Witness | `FSPEC-001:SL-WIRE-010` | `fa66924392d15162` / `7fe5f31fbecc4c05` | `SealLinkD27.Wire.signedType SealLinkD27.Types.SpecMode.upstreamLiteral "seallink-contract/1" = true ∧ SealLinkD27.Wire.signedType SealLinkD2...` |
| `SealLinkD27.Wire` | `Wire.hash_tags_distinct` | Bounded Witness | `FSPEC-001:SL-ARCH-007, FSPEC-001:SL-WIRE-011` | `614f70a9726ba387` / `c242b71cb160ccb2` | `SealLinkD27.Wire.objectIdTag ≠ SealLinkD27.Wire.contentAddrTag ∧ SealLinkD27.Wire.objectIdTag ≠ "seallink-grant/1" ∧ SealLinkD27.Wire.conten...` |
| `SealLinkD27.Wire` | `Wire.locator_fragment_refusal_split_witness` | SBUG Witness | `FSPEC-001:SL-WIRE-018` | `11aa0f7feadd6b65` / `ca4972dcd0b7b08e` | `SealLinkD27.Wire.fragmentResult✝ SealLinkD27.Types.SpecMode.upstreamLiteral true = some SealLinkD27.Types.RefusalCode.WIRE_MEMBER ∧ SealLink...` |
| `SealLinkD27.Wire` | `Wire.migration_schema_pointer_witness` | SBUG Witness | `FSPEC-001:SL-ARCH-010` | `3654362786d93a1d` / `632bafa19f79f50d` | `SealLinkD27.Wire.migrationSchemaPointer SealLinkD27.Types.SpecMode.upstreamLiteral ≠ SealLinkD27.Wire.migrationSchemaPointer SealLinkD27.Typ...` |
| `SealLinkD27.Wire` | `Wire.parseThresholdPolicy_iff` | Universal | `FSPEC-001:SL-WIRE-012` | `a8326299ae4f5ac3` / `5e579ad0fe975063` | `∀ (o : SealLinkD27.Types.CryptoOracle) (raw : SealLinkD27.Wire.PolicyRaw) (p : SealLinkD27.Wire.ThresholdPolicy), SealLinkD27.Wire.parseThre...` |
| `SealLinkD27.Wire` | `Wire.parseThresholdPolicy_refusal_step8` | Universal | `FSPEC-001:SL-WIRE-018` | `16986a97352dcba6` / `61ca85b411e3b673` | `∀ (o : SealLinkD27.Types.CryptoOracle) (raw : SealLinkD27.Wire.PolicyRaw), SealLinkD27.Wire.policySchema raw SealLinkD27.Types.SigAlg.bip340...` |
| `SealLinkD27.Wire` | `Wire.parseThresholdPolicy_refusal_step9b3_key` | Universal | `FSPEC-001:SL-WIRE-018` | `5f3d8b6f369c69e2` / `61ca85b411e3b673` | `∀ (o : SealLinkD27.Types.CryptoOracle) (raw : SealLinkD27.Wire.PolicyRaw), SealLinkD27.Wire.policySchema raw SealLinkD27.Types.SigAlg.bip340...` |
| `SealLinkD27.Wire` | `Wire.parseThresholdPolicy_refusal_step9b4_sig` | Universal | `FSPEC-001:SL-WIRE-018` | `c402a26bba1bfb4f` / `61ca85b411e3b673` | `∀ (o : SealLinkD27.Types.CryptoOracle) (raw : SealLinkD27.Wire.PolicyRaw), SealLinkD27.Wire.policySchema raw SealLinkD27.Types.SigAlg.bip340...` |
| `SealLinkD27.Wire` | `Wire.policy_controls` | Control | `FSPEC-001:SL-WIRE-013` | `bf1abd274facefbe` / `5dd0e664f0cc2068` | `SealLinkD27.Wire.parseThresholdPolicy SealLinkD27.Types.defaultCryptoOracle SealLinkD27.Wire.one✝ = Except.ok (SealLinkD27.Wire.ThresholdPol...` |
| `SealLinkD27.Wire` | `Wire.salted_clause_commit_domain_isolated` | Universal | `FSPEC-001:SL-WIRE-014` | `fd184c6eaab3f374` / `65a8b6e381cdb054` | `∀ (o : SealLinkD27.Types.CryptoOracle) (salt body : String), SealLinkD27.Wire.clauseCommit o salt body = o.tagHash "seallink-clause/1" (salt...` |
| `SealLinkD27.Wire` | `Wire.wire_positive_controls` | Control | `FSPEC-001:SL-WIRE-003` | `a087049f5fe8f39c` / `2bd4b59d05ad8473` | `∀ (ov : SealLinkD27.Journal.ReadOnlyJournalOverlay), SealLinkD27.Wire.verdict✝ ov SealLinkD27.Wire.sample✝ = SealLinkD27.Types.Decision.allo...` |
| `SealLinkD27.Wire` | `Wire.wire_pre_auth_zero_mutation` | Universal | `FSPEC-001:SL-WIRE-018` | `c55b871c8b04238a` / `77f938b480645ace` | `∀ (o : SealLinkD27.Types.CryptoOracle) (cfg : SealLinkD27.Wire.WireConfig) (r : SealLinkD27.Wire.RawWireInput) (ov : SealLinkD27.Journal.Rea...` |
| `SealLinkD27.Wire` | `Wire.wire_raw_pipeline_ordered_refusals` | Universal | `FSPEC-001:SL-WIRE-001, FSPEC-001:SL-WIRE-002, FSPEC-001:SL-WIRE-003, FSPEC-001:SL-WIRE-004, FSPEC-001:SL-WIRE-005, FSPEC-001:SL-WIRE-006, FSPEC-001:SL-WIRE-007` | `834a65b63978feeb` / `ca41b70e11e7b819` | `∀ (cfg : SealLinkD27.Wire.WireConfig) (r : SealLinkD27.Wire.RawWireInput), have cap := if (cfg.expectedType == some "seallink-tier2-name-his...` |
| `SealLinkD27.Wire` | `Wire.wire_rejects_unknown_type_and_closed_members` | Universal | `FSPEC-001:SL-WIRE-009, FSPEC-001:SL-WIRE-010` | `a5b9f43d1b9d3949` / `90022c8e8edd9bc2` | `∀ (o : SealLinkD27.Types.CryptoOracle) (cfg : SealLinkD27.Wire.WireConfig) (r : SealLinkD27.Wire.RawWireInput), (SealLinkD27.Wire.rawFailure...` |
| `SealLinkD27.Wire` | `Wire.wire_step_total_and_deterministic` | Universal | `FSPEC-001:SL-WIRE-018` | `630fb94fb4f0a214` / `77f938b480645ace` | `∀ (o : SealLinkD27.Types.CryptoOracle) (cfg : SealLinkD27.Wire.WireConfig) (r : SealLinkD27.Wire.RawWireInput) (ov : SealLinkD27.Journal.Rea...` |

## 7. Independent Review, Surgical Remediation & Residual Scope Boundaries

### 7.1 Gate-1 & Gate-2 Review Progression
- **Gate-1 Review (independent read-only):** 3 review rounds prior to Lean implementation; surfaced `SBUG-004` (`CAND-G1-01`) and locked all 20 design/precision obligations.
- **Gate-2 Review (independent read-only):** Full static, theorem-statement, schema-inventory, and timing audit across three rounds:
  - **R1:** `CHANGES_REQUIRED` (`0 P0`, `16 P1`, `5 P2`).
  - **R2:** `CHANGES_REQUIRED` (`0 P0`, `14 P1`, `3 P2`; closed `P1-6`, `P1-9`, `P2-2`, `P2-3`).
  - **R3 (cap):** `CHANGES_REQUIRED` (`0 P0`, `12 P1`, `2 P2`; additionally closed `P1-11`, `P1-12`, `P2-5`; 100% pass on mechanical pin/axiom/schema/timing/isolation checks).
- **Remediation Disposition:** With `0` open `P0` findings after round 3, a single surgical remediation pass fixed all 7 concrete model/fixture defects, re-verified live on the verification host (`lake build --wfail` + immutable-OID `proof-tree` + `--validate-attestation-stdin` + `--compare-attestation` + prose-first `schema-audit`), and candidly disclosed all residual modeling scope boundaries below.

### 7.2 Concrete Model & Fixture Defects Remediated Post-Round-3
| Finding | Remediation Applied in Commit A (`SOURCE_SHA`) |
|---|---|
| `P2-1` | Fixed `Identity.verifyStatement` `cancelBypass` to match `(some (p, rv), some epol)` explicitly (preventing `none == none` fallback match) and enforce `p.pending`, `p.effectiveHeight == p.startedHeight + 1008`, and `s.hostId == some p.hostId`. |
| `P1-1` | Changed `GrantsDelegation.checkStopCoinOutcome` to persist/query row-scoped `.grantRow parentId rowOrdinal` (`ClosureCause.grantRowStopped`), enforce stop-coin creation depth prior to spend classification, propagate durable stop-coin closures through `SessionsJournal.backingOutcome` (`manage` & `useBearerSession`), and persist `.credRevokedForCause` in `Contracts.verifyIssued`. |
| `P1-3` | Replaced length-only summaries in `Journal.encodeJournalEffect` with complete pure kernel-reducible encoding of every typed field across all 12 `JournalEffect` constructors (including `ClosureCause`, full `NamePin`, `KeyRole`, `SignerClass`, all 8 `LogHeadRecord` fields, and every individual debit/settlement line). |
| `P1-4` | Added `blockHash : Hash32` to `ConfirmedHeader` and `blockHeaderHash`/`blockHeaderTime` to `ChainOracle`; updated `verifyConfirmedBoundaryHeader` to verify exact block hash and actual header timestamp (`SPEC-06:215`) rather than `blockMtp`, and allowed `.recovery` to preserve `cleared` iff `boundaryHeaderTime > fencedAt + 7200`. |
| `P1-8` | Added dedicated `JournalEffect.sessionUse` (`SPEC-06:194`) and updated `GrantsDelegation.applyReplayEffect` so bearer uses replay debits/watermarks/halts directly without creating pending invocation slots (proved in `bearer_session_refines_direct_allow`). |
| `P1-16` | Added atomic `JournalEffect.sessionState` embedding the session-management nonce (`SPEC-06:182,188`) in `SessionsJournal.manage`, made `SBUG-019` `receiptSchemaRequiredFields` require `result_sha256` conditionally only on `outcome == .executed` (`invocation.schema.json:58,103-105`), and aligned `filed-sbugs.json` descriptions with witnessed behavior. |
| `P2-4` | Replaced placeholder all-`a` roots in `LOG-CKPT-SEQ1-OK` with the exact pinned SHA-256 empty-batch (`9d3bb7c7f17316c64266e25abb574ffd2047e71b93862cb75c6d6c307cfa500d`) and empty-checkpoint-tree (`879764857a8da79fec30dd6ca78d608e114e090f6d844dc485e8a35a7944fb19`) roots, and updated all 3 session-management expectations to atomic `session-state(op=...; nonce embedded)`. |

### 7.3 Candid Residual Scope Boundaries (Gate-2 R3 Open Items Not Re-Audited in R4)
The following 7 Gate-2 R3 modeling boundaries remain explicitly disclosed as known `SpecModel` abstractions (zero open `P0` defects; post-round-3 patches were re-verified via Lean `lake build --wfail` and `rust-test 0.2.4` without an additional round-4 review pass):
1. **`P1-2` (Historical Predecessor Linkage):** `LedgerCore.NameUpdateRaw` models predecessor presence via `prevInputPresent : Bool` rather than concrete `(txid, vout)` outpoint equality across confirmed updates (`SPEC-02:153`); inert-tip suspension, owner restoration, cap counting, and retrospective isolation are proved.
2. **`P1-5` (Origin Applicability & Expected-Pin Provenance):** `Types.NamePin` carries `ownerPolicy : Hash32` and all 7 consumers invoke `verifyEffectiveNamePin`, while caller-level origin applicability flags (`hasOrigin`, `destHasOrigin`) and fallback expected pins in `SessionsJournal` remain explicit verifier inputs rather than derived from a global confirmed-chain index.
3. **`P1-7` (Complete Two-Phase Accounting Replay):** `durable_accounting_matches_journal_replay` proves chronological replay agreement for reservation balances, watermarks, arbitrary non-accounting entries, ordinary restart, and post-settlement balances/receipt digests, while full halt-counter decrement on refused settlements and general multi-slot recovery-burn equivalence over full `reserve`/`commitResult` transitions remain abstracted.
4. **`P1-10` (Fraud-Proof Representability & Opening Admissibility — Section 8 Boundary):** `fraud_proof_completeness` constructs concrete `LOG_COMPROMISED` witnesses across all 8 raw violation constructors; exact serialized JSON/Merkle byte sizing (`serializedFraudBytes`) and per-violation proof-opening construction remain abstracted under the Section-8 anti-over-modeling rule (zero byte-level JSON/Merkle serializers in Lean).
5. **`P1-13` & `P1-14` (Clause-Level Rule Coverage vs `--strict-fspec` Constraint):** All `123/123` `SL-*` rule IDs carry verified kernel-pinned Lean theorems (`202` bindings, `0` `unmodeled_rules` required by `--strict-fspec`). Non-formalizable architectural principles (e.g., `SL-ARCH-007` availability-only storage, `SL-ARCH-008` actor-agnostic core, `SL-ARCH-012` ledger privacy) and secondary sub-clauses (e.g., canonical pair ordering in `SL-LDGR-004`, pre-funded v2 form in `SL-LDGR-013`, `seallink-tier2-name-history/1` in `SL-ARTF-001`) are covered by intermediate/control propositions rather than full end-to-end universal proofs.
6. **`P1-15` (Schema Semantic Projections vs `credit_scope = inventory_only`):** All `2,299/2,299` schema pointers resolve to `128` verified first-party Lean declarations (`1,395` mapped + `904` exempt, `0` unreviewed, `274` refined in R3); several nested DTOs (ChainView witness policies, `CapacityRecord` auxiliary fields, `CheckpointsInclusionProof.tree_size`, `SmtProof.bitmap_hex`, Mail/Agent display result fields) remain semantic projections rather than 1:1 field mirrors.

### 7.4 Immutable-OID Attestation & Lock Verification
- Verified live on the verification host via `rust-test 0.2.4 --rev <SOURCE_SHA> --worker-sha256 fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7 --timeout 300 proof-tree --spec-only --strict-fspec` (`--write-attestation`, `--compare-attestation`, and `--validate-attestation-stdin` all `exit 0`; `freshness_mode = live`; `0` diff on upstream `bff37882` files).

