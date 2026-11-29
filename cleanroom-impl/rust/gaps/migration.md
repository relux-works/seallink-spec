# SPEC-GAPs — `migration` runner (`verify_migration`, SPEC-07 §2, module `service-migration`)

Work-stream log for `src/migration.rs` / `src/runners/migration_r.rs`.
Status: security-conformance `migration` 43/44, refusal-coverage-matrix `migration` 1/1.
The one open case (`d10-l1-migration-unrelated-origin-bundle-refuse`) is blocked on the origin
automaton (`origin::verify_origin_and_status` is still the fail-closed stub in this base); the
migration-side logic for it is in place (see MG-06).

Sources read: `spec/SPEC-07 §2`, `spec/SPEC-03 §3.1` (statement matrix), `spec/SPEC-05 §2.1`
(assent), `spec/SPEC-04 §3.1` (event classes), `spec/SPEC-01 §7` Step 7b, `spec/SPEC-06 §4/§6`,
`CONFORMANCE.md §1.1`, `schemas/invocation.schema.json` (`MigrationManifest`,
`MigrationExportBundle`, `MigrationInventory`, `JournalEntry` kind `migration-applied`),
`schemas/manifest.schema.json` (`Statement` kinds `migration-accept` / `migration-fence`),
`schemas/contract.schema.json` (`Assent`), `vectors/RUNNERS.md §2, §3.2, §4.6`.

Severity is a suggestion for the final ranking.

## A. Gaps forced by vectors

### MG-01 (HIGH) — `migration-accept` signer: spec says `link.grant` ONLY, every ADMIT vector uses `service.receipt_key`

- Spec: `SPEC-03 §3.1` statement matrix, row `"migration-accept"`: "**`link.grant` (`bip340`
  `SignatureSet`) ONLY** — NEVER device key". `SPEC-07 §2.2` step 4(d) only says "Verified
  `dest_executor`-signed `seallink-statement/1`".
- Vectors: all five activate-mode ADMIT cases carry a `dest_accept_stmt` whose
  `signatures.policy` is `{"m":1,"pks":[<dest manifest service.receipt_key>]}`:
  `d7-obj-migration-4step-cutover-admit`, `d8-2a-migration-activate-full-proofs-admit`,
  `d8-mk-2a-migration-assent-exact-iat-admit`,
  `d10-h14-migration-spent-predecessor-seal-and-fence-admit`,
  `d10-l1-migration-exact-depth-predecessor-spend-admit`. In three of them (`d7-obj-…`,
  `d10-h14-…`, `d10-l1-…exact-depth…`) `id/mail-host-b` has **no `link.grant` at all**; in the
  other two it has a `link.grant` key that differs from the signing key. A verifier that
  follows SPEC-03 literally refuses all five.
- Chosen: `migration-accept` is verified against the destination's confirmed manifest
  `service.receipt_key` (1-of-1 BIP-340 policy), symmetric with `migration-fence`. `link.grant`
  is not accepted (no vector shows it admitted).
- Minimal patch: SPEC-03 §3.1 row `"migration-accept"` → "**Accepting destination
  `service.receipt_key` (`bip340` `SignatureSet`) ONLY** — NEVER device key"; SPEC-07 §2.2(d) →
  "…`seallink-statement/1` signed under `dest_executor`'s confirmed manifest
  `service.receipt_key`". (Or re-sign the five vectors with `link.grant` and add the role to the
  fixture names.)

### MG-02 (MEDIUM) — which sub-failures collapse to `SERVICE_MIGRATION_INVALID` and which keep their own code

- Spec: `SPEC-07 §2.2` step 4: "fail closed (`SERVICE_PROVIDER_UNBOUND` if holder's manifest does
  not pin `dest_executor`, `SERVICE_MIGRATION_INVALID` otherwise) unless ALL four normative
  activation proofs pass". Read literally, every other defect is `SERVICE_MIGRATION_INVALID`.
- Vectors require a mixed mapping that no table states:
  - keep their own code: `stranger-signed-migration-rejected` → `WIRE_SIGNATURE` (source
    signature), `branch-mig-missing-source-name` → `NAME_NOT_FOUND`,
    `branch-mig-missing-source-manifest` → `MANIFEST_UNAVAILABLE`, `branch-mig-chain-mismatch` →
    `CHAIN_MISMATCH`, `d8-mk-2a-migration-holder-manifest-rollback` → `MANIFEST_ROLLBACK`,
    `d7-6b-migration-origin-holder-missing-bundle-refuse` → `ORIGIN_UNVERIFIED`,
    `d10-l1-migration-unrelated-origin-bundle-refuse` → `ORIGIN_BINDING_INVALID`;
  - collapse: `d7-6b-migration-bad-holder-assent-refuse` (assent signed by the wrong key → SMI,
    not `WIRE_SIGNATURE`), `branch-mig-source-no-receipt-key` (valid source manifest without a
    `service` block → SMI),
    `d10-l1-migration-bad-predecessor-script-policy-refuse` (uncompilable `ScriptPolicy` inside
    the fence statement → SMI, although SPEC-01 §7 Step 9b assigns `CHAIN_SCRIPT_UNSUPPORTED` to
    that statement on the wire), every bundle-schema defect → SMI (not `WIRE_MEMBER`).
- Chosen: own code for (1) the `seallink-migration/1` wire pipeline and its source signature,
  (2) chain observation / journal continuity / chain pin, (3) name resolution and manifest
  resolution of source, holder and destination, (4) origin / guardian / `0x0b` codes of the
  holder; `SERVICE_MIGRATION_INVALID` for everything else (bundle schema, inventory, fence
  statement incl. its wire and signature, predecessor seals, holder assent incl. its wire,
  freshness, target and signature, `migration-accept` incl. its wire and signature, duplicates).
- Minimal patch: add to SPEC-07 §2.2 a refusal table "check → code" with exactly that split.

### MG-03 (MEDIUM) — evaluation order of the activation checks is not specified

- Spec: `SPEC-07 §2.2` step 4 orders only "`local_executor_pin` FIRST", then the bundle schema;
  proofs (a)–(d) are an unordered "ALL four" list.
- Vectors that only pass under one order:
  - source signature before fence presence: `stranger-signed-migration-rejected` (no
    `fencing_statement`, wants `WIRE_SIGNATURE`, not SMI);
  - (b) before (c): `d7-6b-migration-holder-assent-wrong-target-id-refuse` and
    `d7-6b-migration-bad-holder-assent-refuse` (holder manifest does not pin `dest_executor`,
    yet want SMI, not `SERVICE_PROVIDER_UNBOUND`);
  - holder origin check before (d): `d7-6b-migration-origin-holder-missing-bundle-refuse` (no
    `dest_accept_stmt`, wants `ORIGIN_UNVERIFIED`);
  - (c) before (d): `d7-6b-migration-holder-manifest-unbound-dest-refuse` (no
    `dest_accept_stmt`, wants `SERVICE_PROVIDER_UNBOUND`).
- Chosen order (first failure wins): wire(`seallink-migration/1`) → mode → `local_executor_pin`
  → ChainView present → chain observation → journal continuity → payload chain pin → closed
  bundle schema → source name / manifest / `receipt_key` → source signature → inventory →
  [stage ends] → (a) fence + predecessor seals → (b) holder assent, holder identity, origin →
  (c) provider pin → (d) `migration-accept`, uniqueness → append `migration-applied`.
- Minimal patch: number these steps in SPEC-07 §2.2 and add "returning the first failure", as
  SPEC-06 §4 does for invocations.

### MG-04 (MEDIUM) — freshness clock of a migration holder assent is undefined

- Spec: `SPEC-05 §2.1` defines assent freshness only against the confirmed anchor `block_time`
  of a contract ("NEVER silently falling back to local wall-clock `now`"); a
  `target_type = "seallink-migration/1"` assent has no anchor. `SPEC-07 §2.2(b)` says only
  "Verified `seallink-assent/1`".
- Vectors: `d8-mk-2a-migration-assent-exact-iat-admit` (`chain.now == issued_at` → ADMIT) and
  `d8-mk-2a-migration-assent-exact-exp-refuse` (`chain.now == expires_at` → SMI).
- Chosen: `issued_at <= decision_now < expires_at`, else SMI; additionally
  `expires_at - issued_at <= 259200` by analogy with SPEC-05 (not exercised by any vector).
- Minimal patch: SPEC-07 §2.2(b): "…evaluated against the verifier's decision clock:
  `issued_at <= now < expires_at` and `expires_at - issued_at <= 259200`
  (`SERVICE_MIGRATION_INVALID`)".

### MG-05 (MEDIUM) — signer and party fields of a migration holder assent are undefined

- Spec: `SPEC-05 §2.1`: an autonomous assent's `signatures.policy` "MUST strictly equal
  `party.signing_policy`" — but a `seallink-migration/1` has no `parties[]` and no
  `signing_policy`. `party_id` / `party_role` are schema-required yet have no migration meaning
  (vectors use `"holder-1"`, `"holder"`, `"h"` for `party_id`).
- Vectors: every admitted holder assent is signed under the holder's confirmed `link.grant`
  (`ff3dd5d9…`); `d7-6b-migration-bad-holder-assent-refuse` (other key) wants SMI.
- Chosen: autonomous holder ⇒ `signatures.policy` must equal the holder's confirmed
  `link.grant` role policy (with `0x0b` cut-off → `CRED_ISSUER_CLOSED`); `party_name ==
  holder.name`; `party_id` / `party_role` unconstrained.
- Minimal patch: SPEC-07 §2.2(b): "signed under `holder`'s confirmed `link.grant` (autonomous) or
  by `guardian_approvals[]` (ward); `party_role` MUST be `"holder"`; `party_id` is not
  interpreted".

### MG-06 (MEDIUM) — a presented origin bundle must bind the holder even when the holder is not origin-certified

- Spec: `SPEC-07 §2.2(b)`: "**if `holder` is origin-certified**, `origin_bundle` MUST verify the
  exact matching `origin_id` AND exact canonical `NamePin` equality between `effective_binding`
  and `migration.holder`".
- Vector: `d10-l1-migration-unrelated-origin-bundle-refuse` — `id/alice` has no `link.origin` and
  no binding anywhere in her history; the request carries a chain-verifiable bundle for
  `id/child-leo`; expected `ORIGIN_BINDING_INVALID`. The spec's condition is false here, so the
  text gives ADMIT.
- Chosen: whenever an `origin_bundle` is presented it is verified and its effective binding
  must equal the holder `NamePin` (`name`, `registration`, `owner_policy`), else
  `ORIGIN_BINDING_INVALID`; a history-pinned origin without a matching bundle is
  `ORIGIN_UNVERIFIED`.
- Minimal patch: replace the condition by "if `holder` is origin-certified **or an
  `origin_bundle` is presented**".

### MG-07 (LOW) — missing ChainView

- Spec: `SPEC-07 §2` never says what a migration verifier does without a `ChainView` (compare
  §3: "`FEDERATION_POLICY_DENIED` if either is omitted"). It is also silent on whether the
  SPEC-02 §4 consistent-observation checks and SPEC-06 §6 journal continuity are part of
  `verify_migration`.
- Vector: `branch-mig-no-chain` (`chain: null`) → `SERVICE_MIGRATION_INVALID`.
- Chosen: no ChainView → SMI (after the `local_executor_pin` check); with a ChainView the
  observation checks and journal continuity run before any ledger read (their codes propagate).
- Minimal patch: SPEC-07 §2.2: "Both modes REQUIRE a live `ChainView` (and `activate` a
  `FencedJournal`); a missing one refuses `SERVICE_MIGRATION_INVALID`. Run SPEC-02 §4 and
  SPEC-06 §6 continuity first."

### MG-08 (LOW) — two refusal vectors are not single-defect

- `d7-6b-migration-bad-dest-accept-refuse` carries no `holder_assent`, so it refuses at proof
  (b) before the mismatched `migration-accept` subject is ever looked at;
  `branch-mig-duplicate-migration-id` carries neither `holder_assent` nor `dest_accept_stmt`, so
  it refuses regardless of duplicate detection. Both expect SMI, which every earlier defect also
  yields, so neither vector can detect an implementation that lacks the check named in its note.
  (Control: `tests/migration_mutations.rs::second_activation_on_same_journal_refuses_without_writes`
  and the single-defect vectors `d10-h14-migration-duplicate-migration-id-refuse` /
  `d10-l1-migration-dest-accept-wrong-issuer-refuse` do cover those checks.)
- Minimal patch: add a valid `holder_assent` (and `dest_accept_stmt`) to those two vectors.

## B. Underspecified points not exercised by any vector (choice recorded, no vector forces it)

- **Bundle-carried proofs.** `schemas/invocation.schema.json#/$defs/MigrationExportBundle` admits
  `holder_assent` and `dest_accept_stmt` members; `SPEC-07 §2.2` step 1 lists only `inventory`,
  `source_journal_pos`, `source_journal_commitment`, optional `fencing_statement`, and
  `RUNNERS.md §4.6` passes both proofs as separate inputs. Chosen: an explicitly supplied proof
  wins; otherwise the bundle-carried one is used.
- **Inventory binding.** The spec requires only the hash equality
  `SHA256(JCS(inventory)) == migration.inventory_sha256`. Chosen: additionally
  `inventory.migration_id == migration.migration_id`, `inventory.holder_name ==
  migration.holder.name`, `inventory.service_type == migration.service_type` (else SMI).
- **Journal coordinates in stage mode.** Whether `export_bundle.source_journal_pos/commitment`
  must equal `migration.journal_pos/journal_commitment` before fencing is not stated
  (`d10-h14-migration-stage-forbidden-export-item-refuse` has them unequal but refuses for
  another reason). Chosen: enforced only in activate, where fence subject, bundle and migration
  must all agree.
- **Blocklist matching semantics (`SPEC-07 §2.1`).** Case sensitivity, media-type parameters and
  whether a reserved prefix matches only at the path root are not stated. Chosen:
  ASCII-case-insensitive; media type compared without parameters; prefixes anchored at the
  root after stripping leading `/` and `./`; extensions matched as path suffixes.
- **"Duplicate or conflicting `migration_id`".** "Conflicting" is undefined. Chosen: any
  already-applied `migration_id` refuses SMI.
- **`migration-applied.recorded_at`.** Schema-required, clock unspecified. Chosen: decision
  clock `now` of the ChainView.
- **Ward holder.** The `custody_change` guardian-quorum path is implemented against the shared
  `guardian::verify_guardian_approvals` interface but no `migration` vector exercises a ward
  holder.
