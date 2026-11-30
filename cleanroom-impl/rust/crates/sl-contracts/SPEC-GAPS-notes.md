# sl-contracts — SPEC gaps and forced interpretations (v1.0.0-draft.16)

Each entry: id, citation with a short quote, exposing vector(s), the interpretation implemented
(marked `// SPEC-GAP <id>` in the code), and a minimal spec patch.

## CONT-G1 — Freshness clock of a live (unanchored) assent

- **Spec:** SPEC-05 §2.2 item 1: "Assent freshness is evaluated strictly against the confirmed
  **`block_time`** of the `0x07` contract anchor (or confirmed `0x01` grant anchor for unanchored
  contract grants; missing anchor `block_time` MUST fail closed with `CHAIN_FRAME_INVALID` —
  NEVER silently falling back to local wall-clock `now`)".
- **Vectors:** `bnd-assent-now-eq-exp-refuse` ("Assent at exact now == expires_at"),
  `bnd-assent-exact-72h-ttl-admit`, `branch-assent-expired` (no anchor inputs; judged at
  `chain.now`); invocation `d7-bnd-framework-exact-window-and-unix-admit`,
  `d7-b10-issuance-prep-without-assent-addrs-admit` (unanchored contract; the grant's `0x01`
  anchor tx carries no `block_time` and there are no `block_times`, yet `ADMIT`).
- **Interpretation:** live verification of an unanchored contract (`anchor_height = None`, no
  `contract_anchor_txid`) evaluates freshness at the decision clock `now`. `CHAIN_FRAME_INVALID`
  applies only when an anchor is presented without a confirmed time (`anchor_height` without
  `anchor_time` / `block_times[h]`, or a `0x07` anchor without `block_time`, e.g.
  `d8-r2-02-contract-anchor-missing-block-time-refuse`). No `now` at all refuses
  `CHAIN_CLOCK_ERROR`.
- **Patch:** replace the parenthetical with "(for live verification of a not-yet-anchored
  contract, `anchor_height = None`, against the verifier's decision clock `now`; a presented
  anchor whose `block_time` is missing MUST fail closed with `CHAIN_FRAME_INVALID`)".

## CONT-G2 — `0x07` anchor height vs. runner `anchor_height`

- **Spec:** SPEC-05 §2.2 item 3: "(a) spending the contract's `N-of-N` `P2WSH` `assent_output`
  inside the confirmed `0x07` `contract_anchor_txid` transaction". RUNNERS.md §4.4 passes
  `anchor_height` and `contract_anchor_txid` as independent inputs.
- **Vectors:** `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` (both agree, 749999).
- **Interpretation:** the `0x07` transaction is the contract anchor, so its confirmed height must
  equal `anchor_height` (`CHAIN_FRAME_INVALID` otherwise); the `assent_output` spend is checked by
  outpoint only (the vector's witness is a placeholder, so no script re-verification).
- **Patch:** RUNNERS.md §4.4 `assent`: "`anchor_height` MUST equal the confirmed height of
  `contract_anchor_txid` when both are given."

## CONT-G3 — Autonomous assent policy mismatch code

- **Spec:** SPEC-05 §2.2 item 1: "`signatures.policy` MUST strictly equal `party.signing_policy`
  (`SL-WIRE-013`)" — SL-WIRE-013 rule 4 refuses `WIRE_SIGNATURE`; the same item says assents that
  do not validly cover a party refuse `CONTRACT_ASSENT_INVALID`.
- **Vectors:** `branch-contract-assents-invalid-member` (p2's assent signed by p1's key, a valid
  signature under its self-declared policy) expects `CONTRACT_ASSENT_INVALID`.
- **Interpretation:** an assent whose (cryptographically valid) `signatures.policy` differs from
  the party's `signing_policy` is not that party's assent: `CONTRACT_ASSENT_INVALID`. A
  self-inconsistent signature still fails the wire pipeline with `WIRE_SIGNATURE`.
- **Patch:** SPEC-05 §2.2 item 1: "... MUST strictly equal `party.signing_policy`
  (`CONTRACT_ASSENT_INVALID` on mismatch)".

## CONT-G4 — Guardian approvals presented for a non-ward origin

- **Spec:** SPEC-04 §3.3 applies "While a subject is in `ward` status"; nothing specifies the
  code when a contract's ward-mode party (`ward_origin_id`) resolves to an autonomous origin but
  the statement carries `guardian_context` + `guardian_approvals[]`.
- **Vectors:** `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse` expects
  `GUARDIAN_QUORUM_UNMET`, although the party `name_pin` (`id/child-leo`) also differs from the
  origin's effective binding (`id/alice-v1`).
- **Interpretation:** after origin verification, a non-ward status with `guardian_approvals[]`
  refuses `GUARDIAN_QUORUM_UNMET` (no roster can satisfy any quorum) *before* the `name_pin`
  binding check (`ORIGIN_BINDING_INVALID`). Applied identically to assents and terminations.
- **Patch:** SPEC-04 §3.3: "`guardian_approvals[]` presented for an origin that is not in ward
  status refuse `GUARDIAN_QUORUM_UNMET` (checked before party/binding equality)."

## CONT-G5 — Ordinary assent for a ward-mode party that is now autonomous

- **Spec:** SPEC-05 §2.1 item 1: ward parties omit "static `signing_policy` so guardian
  succession never invalidates a live contract"; no rule covers an emancipated subject listed as a
  ward party signing an ordinary envelope.
- **Vectors:** `branch-assent-adult-missing-signing-policy`, `d14-b10-assent-origin-party-name-mismatch-refuse`.
- **Interpretation:** origin verified autonomous + ordinary `signatures` refuses
  `CONTRACT_ASSENT_INVALID` (there is no authoritative policy to bind, SL-WIRE-013 rule 4); while
  still a ward it is `WARD_AUTONOMOUS_FORBIDDEN` (SL-ORIG-006 step 1).
- **Patch:** SPEC-05 §2.2 item 1: "A ward-mode party that has emancipated cannot assent with an
  ordinary envelope (no `signing_policy`): `CONTRACT_ASSENT_INVALID`; the contract must be
  re-issued with an autonomous party entry."

## CONT-G6 — Autonomous party assenting through `guardian_approvals[]`

- **Spec:** SPEC-05 §2.2 item 1 defines autonomous assents only via `signatures`.
- **Vectors:** none.
- **Interpretation:** `CONTRACT_ASSENT_INVALID` (the party is not covered by a valid assent).
- **Patch:** "An autonomous party's assent MUST use the ordinary envelope (`CONTRACT_ASSENT_INVALID`)."

## CONT-G7 — `name_pin` / `link.grant` disagreement code

- **Spec:** SPEC-05 §2.1 item 1: "verify `party.signing_policy` matches that name's `link.grant`
  policy at the contract anchor height (or current tip pre-anchor)" — no code given.
- **Vectors:** `d7-h32-autonomous-party-signing-policy-mismatch-refuse`,
  `d12-h5-assent-mempool-role-rotation-without-rbh-refuse` (note: "mapped by verify_assent to
  CONTRACT_ASSENT_INVALID").
- **Interpretation:** every failure of `resolve_role_policy(name, "grant")` (absent role, live
  mempool rotation `NAME_ROLE_CHANGED`, hash-pin preimage mismatch) and any inequality map to
  `CONTRACT_ASSENT_INVALID`; name resolution (`NAME_*`), origin (`ORIGIN_*`,
  `WARD_AUTONOMOUS_FORBIDDEN`) and `0x0b` (`CRED_ISSUER_CLOSED`) codes pass through.
- **Patch:** append "(`CONTRACT_ASSENT_INVALID` on mismatch or role-continuity failure)".

## CONT-G8 — `termination_branch` vs. script-derived termination type

- **Spec:** SPEC-05 §2.3 item 2: "Every reader ... MUST derive the contract's termination type
  strictly from `seal.script_policy`"; item 3 segregates signers by `termination_branch` but never
  requires `termination_branch` to equal the derived type.
- **Vectors:** `d13-m10-termination-by-ward-with-guardian-approvals-admit` (`either_party` under an
  `arbiter_or_both` seal) admits.
- **Interpretation:** `termination_branch` only selects the signer class (arbiter vs. party /
  ward quorum); it is not cross-checked against the script type (which is reported separately and
  governs semantics).
- **Patch:** SPEC-05 §2.3 item 3: "`termination_branch` selects the authorized signer class only
  and is not required to equal the script-derived type."

## CONT-G9 — `0x08` evidence transaction linkage

- **Spec:** SPEC-05 §2.3 item 3: "The spending transaction SHOULD carry `OP_RETURN` action `0x08`
  committing `typed_digest(seallink-termination/1)`".
- **Vectors:** `d7-obj-termination-party-signed-0x08-admit` (the `spend_txid` transaction has no
  inputs, so it does not spend the contract seal) admits; `d7-tm-bad-0x08-spend-refuse`,
  `d13-mk-termination-ward-bad-spend-txid-refuse` (unknown txid) refuse `CHAIN_FRAME_INVALID`.
- **Interpretation:** `spend_txid` must be a confirmed transaction with exactly one well-formed
  `SLNK` `0x08` frame committing `typed_digest(termination)` (`CHAIN_FRAME_INVALID`); spending the
  contract seal is not required (the seal spend alone terminates, independently).
- **Patch:** RUNNERS.md §4.4 `termination`: "`spend_txid` is verified as a confirmed `0x08`
  evidence anchor only; seal-spend linkage is not checked."

## CONT-G10 — Verdict chain without `prev_verdict`

- **Spec:** SPEC-05 §3 item 1: verdicts are "chained via `ordinal` and `prev_verdict_id`".
- **Vectors:** `d7-obj-verdict-ordinal2-chained-admit`, `d7-obj-verdict-ordinal2-broken-chain-refuse`.
- **Interpretation:** the link is verified only when `prev_verdict` is presented
  (`prev_verdict_id == id(prev)`, `ordinal == prev.ordinal + 1`, same contract / rules / moderator,
  else `CONTRACT_TERMS_MISMATCH`; a `prev_verdict` for an ordinal-1 verdict is a broken chain).
  An ordinal >= 2 verdict without `prev_verdict` is verified standalone.
- **Patch:** SPEC-05 §3 item 1: "Verifiers presented with the predecessor MUST check the link
  (`CONTRACT_TERMS_MISMATCH`)."

## CONT-G11 — `machine_terms.config_sha256` mismatch code

- **Spec:** SPEC-05 §2.1 item 3: "(b) any declared `machine_terms.config_sha256` equals
  `contract.config_sha256` ... (`CONTRACT_TERMS_MISMATCH` on missing disclosure or mismatch)".
- **Vectors:** `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` expects
  `CONTRACT_CONFIG_MISMATCH`.
- **Interpretation (vector wins):** (b) refuses `CONTRACT_CONFIG_MISMATCH`; (a) and (c) stay
  `CONTRACT_TERMS_MISMATCH`.
- **Patch:** SPEC-05 §2.1 item 3: "(... `CONTRACT_CONFIG_MISMATCH` for (b), `CONTRACT_TERMS_MISMATCH`
  otherwise)".

## CONT-G12 — Contract seal "conclusive absence" vs. "inconclusive read"

- **Spec:** SPEC-05 §2.3 item 1: "`CONTRACT_SEAL_MISSING` on conclusive absence/mismatch;
  `SEAL_UNAVAILABLE` on inconclusive read" — the boundary is not defined.
- **Vectors:** `branch-fw-contract-missing-seal`, matrix `CONTRACT_SEAL_MISSING` (no `seal`).
- **Interpretation:** no declared seal, a confirmed creating transaction without the output, or a
  script mismatch -> `CONTRACT_SEAL_MISSING`; an unknown or unconfirmed creating transaction ->
  `SEAL_UNAVAILABLE` (as for every other seal, SPEC-02 §6.1).
- **Patch:** define "conclusive" as "the creating transaction is confirmed and the output is
  missing or its script mismatches".

## CONT-G13 — Issuer ↔ key-only party matching

- **Spec:** SPEC-05 §2.1 item 1 (grant participant binding): parties match "by exact
  `(name, registration, canonical owner_policy)` for named actors ..., or exact BIP-340
  `signing_policy` match for key/group recipients" — a root issuer is always named, but contract
  parties may be key-only.
- **Vectors:** every contract-bound invocation (e.g. `d7-bnd-framework-exact-window-and-unix-admit`,
  `bnd-grant-exact-window-recency-rk-depth-admit`): issuer `id/alice` is matched to key-only party
  `client-1` whose `signing_policy` equals `issuer.role_policy`.
- **Interpretation:** an issuer matches a `name_pin` party by exact `NamePin`, and a key-only party
  by `signing_policy == issuer.role_policy` (ward issuers: `ward_origin_id ==
  guardian_context.origin_id` plus `NamePin`).
- **Patch:** add "or, for a key-only party, `party.signing_policy == issuer.role_policy`".

## CONT-G14 — Position of the contract `CHAIN_MISMATCH` check in Step 8

- **Spec:** SPEC-06 §4 Step 8 lists no `CHAIN_MISMATCH`; SPEC-05 §2.1 requires the `network` /
  `genesis` header fields.
- **Vectors:** `d7-contract-chain-mismatch-refuse`, `d7-fw-chain-mismatch-refuse`.
- **Interpretation:** contract and framework `(network, genesis)` are checked right after ID
  recomputation (before closures, assents and seals).
- **Patch:** SPEC-06 §4 Step 8: "... ID recomputation (`CONTRACT_ID_MISMATCH`), chain pins
  (`CHAIN_MISMATCH`), ...".

## CONT-G15 — Persisted framework closure before framework presentation

- **Spec:** SPEC-06 §4 Step 8: "presentation (`CONTRACT_NOT_PRESENTED`), ID recomputation
  (`CONTRACT_ID_MISMATCH`), persisted `contract`/`framework` closure (`SEAL_SPENT`)"; Step 6d
  separately checks "closed contract, framework ..." before Step 7.
- **Vectors:** `d8-mk-framework-persisted-closure` (journal closes `contract:<framework_id>`, the
  bundle omits `framework_contract`) expects `SEAL_SPENT`, not `CONTRACT_NOT_PRESENTED`.
- **Interpretation:** Step 8 checks persisted closures keyed by the *declared* ids as soon as they
  are known — `grant.contract_id` before contract presentation, `contract.framework_id` before
  framework presentation (Step 6d semantics) — and then presentation / ID recomputation.
- **Patch:** SPEC-06 §4 Step 8: "persisted closures of `grant.contract_id` and
  `contract.framework_id` (`SEAL_SPENT`, Step 6d) precede framework presentation".

## CONT-G16 — Distinct guardians: `(name, registration)` pair vs. registration (cross-crate: `sl-origin`)

- **Spec:** SPEC-04 §3.1 item 4: "Two slots MAY NOT simultaneously be held by the same
  `(name, registration)`"; SPEC-01 §4.2 rule 5: "All approving slots MUST resolve to distinct
  `(name, registration)` guardians ... (`GUARDIAN_INACTIVE` on duplicate guardian ...)".
- **Vectors:** `branch-ward-duplicate-guardian-registration` (slot 1 `id/parent-a` and slot 2
  `id/parent-b` share registration `22b81e6f…:0`) expects `GUARDIAN_INACTIVE` ("Same guardian
  registration appearing in two slots"). Read literally (distinct *pairs*), the two guardians are
  distinct and the assent admits.
- **Interpretation:** a registration outpoint identifies exactly one name output, so a shared
  registration is a duplicate guardian whatever the names: Pass 1 must key distinctness on the
  registration (and, independently, on the name). This lives in `sl-origin`'s SL-ORIG-006 Pass 1
  (`verify_guardian_approvals`); `sl-contracts` cannot re-check it without breaking the Pass 1 /
  Pass 2 precedence. **Resolved in `sl-origin`** (its `ORIG-G15`: distinct names AND distinct
  registrations); this is the only vector exercising it.
- **Patch:** SPEC-04 §3.1 item 4 / SPEC-01 §4.2 rule 5: "pairwise-distinct registrations (and
  names)".
