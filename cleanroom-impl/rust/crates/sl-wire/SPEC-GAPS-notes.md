# sl-wire: SPEC gap notes

Each entry: citation and short quote, the vectors that expose it, the reading this crate
implements (marked `// SPEC-GAP <id>` in code), and a minimal spec patch. Steps 1–5 gaps are
logged by sl-core (`CORE-G1`..`CORE-G7`); the `max_bytes` override is `CORE-G5`, the
object-input path is `CORE-G6`.

---

## WIRE-G1: Non-object `payload` refuses `WIRE_MEMBER`, not `WIRE_TYPE`

- **Citation:** SPEC-01 §7 Step 6: "Registered `type` check (`SL-WIRE-010`) -> `WIRE_TYPE`". §3: "`type` (top-level for unsigned pinned objects, or `payload.type` for signed envelopes)".
- **Vectors:** `branch-wire-payload-not-dict` (`{"payload":1,"signatures":{}}` → `WIRE_MEMBER`), `branch-wire-missing-type-with-signatures` (`{"signatures":{}}` → `WIRE_TYPE`), `branch-wire-bare-signatures-no-payload` (→ `WIRE_TYPE`).
- **Ambiguity:** Step 6 only names `WIRE_TYPE`. Under a literal reading, a document whose `payload` is not an object has no locatable `type` and refuses `WIRE_TYPE`, but the vector expects `WIRE_MEMBER`.
- **Interpretation (`pipeline::locate_type`):**
  1. A root `type` member is the type (non-string → `WIRE_TYPE`).
  2. Otherwise, if `payload` is present but not an object → `WIRE_MEMBER`.
  3. Otherwise `payload.type` (missing or non-string → `WIRE_TYPE`). With no `payload` at all → `WIRE_TYPE`.
- **Patch:** Step 6: "Locate `type` at the root, else at `payload.type`. A present `payload` that is not a JSON object refuses `WIRE_MEMBER`. A missing, non-string or unregistered `type` refuses `WIRE_TYPE`."

## WIRE-G2: `expected_type` is a Step 6 check with code `WIRE_TYPE`

- **Citation:** RUNNERS.md §4.1 `raw_wire`: "`_verify_object_wire(object, expected_type=...)`". SPEC-01 §7 does not mention a caller-expected type.
- **Vectors:** `branch-wire-expected-type-mismatch` (card presented where a manifest is expected → `WIRE_TYPE`), `d8-1b-agent-majority-commitment-forbidden-refuse` (raw bytes plus `expected_type`).
- **Ambiguity:** neither the step nor the code of an expected-type mismatch is specified, nor whether it applies on the raw-bytes path.
- **Interpretation:** the mismatch is checked right after the registered-type check in Step 6, before Step 7 `max_bytes`, and refuses `WIRE_TYPE`. It applies on both the byte and the value path.
- **Patch:** SPEC-01 §7 Step 6: "... and, when the caller supplies an expected type, equal to it (`WIRE_TYPE`)."

## WIRE-G3: `raw_wire` `max_wire_bytes` is a Step 1 ceiling

- **Citation:** RUNNERS.md §4.1 `raw_wire`: "`_verify_object_wire(object, expected_type=...)` + optional `len(jcs_encode(obj)) <= max_wire_bytes -> WIRE_SIZE`."
- **Vectors:** `accept-receipt-max-32-quotas-64-settlements-admit` (`max_wire_bytes: 65536`, admits). No vector exceeds the bound.
- **Ambiguity:** "+" does not say whether the size bound runs before the pipeline (like `SL-WIRE-001`) or after a successful pipeline. The two readings differ for an oversized object that also has a schema error.
- **Interpretation:** the effective Step 1 ceiling is `min(max_bytes_override or 1 MiB, max_wire_bytes or ∞)`. It is applied to `JCS(object)` before Step 4 on the value path, and to the input bytes on the byte path.
- **Patch:** RUNNERS.md §4.1: "`max_wire_bytes` lowers the Step 1 pre-parse ceiling for this call."

## WIRE-G4: Where SL-ORIG-016 / SPEC-04 §2.1 origin invariants run in the pipeline

- **Citation:** SPEC-01 §7 9b.1 note: "`guardian_policy` / `guardian-roster` consistency ... are enforced in their respective domain verifiers". Schema descriptions say otherwise. `common.schema.json#/$defs/QuorumMap`: "Step 9b enforces non-decreasing monotonicity ... (`WIRE_INTEGER`)". `RationalQuorum`: "Step 9b enforces 1 <= num <= den and 1 <= min <= revision_size (`WIRE_INTEGER`)". SPEC-04 §3.2: "Every verifier validating `seallink-origin/1`, `seallink-guardian-roster/1` ... MUST enforce these mechanical invariants".
- **Vectors:** `d7-g09-origin-duplicate-seal-outpoint-refuse` (`raw_wire` → `ORIGIN_UNVERIFIED`), `d7-g09-origin-recovery-seal-script-mismatch-refuse` (`raw_wire` → `CHAIN_SCRIPT_UNSUPPORTED`), `d14-b03-origin-off-curve-disposer-pk-wire-key` ("`WIRE_KEY` ... precedence before `CHAIN_SCRIPT_UNSUPPORTED`"), and `constraints-and-schemas.json` `negative_guardian_consistency_fixtures`.
- **Ambiguity:** SPEC-01 says these checks are domain-verifier work, yet `verify_wire_bytes` must refuse `seallink-origin/1` with `ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`. No text places them in the step order.
- **Interpretation:**
  - **9b.1** (`WIRE_INTEGER`): the quorum bounds, monotonic `required(E)`, and the exact slot coverage `{1..revision_size}`, on `origin.guardian_policy` and on roster payloads.
  - **9c**, after 9b.6, on the root payload only:
    - pairwise-distinct origin seal outpoints and `disposer_pk != arbiter_pk` on both `guardian_policy` and `name_recovery` → `ORIGIN_UNVERIFIED`;
    - `roster_seal` / `recovery_seal` / `next_roster_policy` / `new_vacant_policy` = `both_of_2(disposer_pk, arbiter_pk)` → `CHAIN_SCRIPT_UNSUPPORTED`.
  - Transition-only rules (rotation `retain_*` ban, delay floor, term ceiling) need the previous roster, origin or majority opening. They are exposed as `guardian::check_guardian_consistency(gp, prev)` for domain verifiers.
- **Patch:** SPEC-01 §7: add "9c. Origin/roster structural invariants (`SPEC-04 §2.1` item 4, `§3.2` items 2–3) -> `ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`". Move the SL-ORIG-016 integer rules into the 9b.1 list.

## WIRE-G5: The Step 9a FIDO2 scan skips the opaque user-keyed maps

- **Citation:** SPEC-01 §7 9a: "Inspect the schema-validated object for any FIDO2 construct (`alg ∈ {...}`, ..., `authenticator_data_hex`, `client_data_hex`)". 9b.3 lists the opaque maps (`Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`, `ArtifactIdentity.params`, `Invocation.arguments`) only for the key pass.
- **Vectors:** none put such member names inside an opaque map. `d10-h13-*` and the FIDO2 `device_signature_algorithms` exercise the gate.
- **Ambiguity:** a credential claim named `presence` with value `"up"` would gate an ordinary core credential.
- **Interpretation:** the 9a scan walks the whole document but skips the same opaque maps as 9b.3.
- **Patch:** 9a: "... (skipping the user-keyed opaque maps listed in 9b.3)".

## WIRE-G6: Invocation profile argument schema: step and code

- **Citation:** `SL-WIRE-010`: "closed member set ... defined in `schemas/` (plus action profile schemas for `Invocation.arguments`)". SPEC-06 §4 step 1: "syntax, JCS, closed schema, Step 9a `webauthn-fido2` gate, profile argument schema, keys, and self-consistent `DeviceSignatureSet` -> `WIRE_*`".
- **Vectors:** `closed-schema-unknown-profile-argument` (`invocation` runner, → `WIRE_MEMBER`).
- **Ambiguity:** SPEC-01 §7 has no step for the argument schema. SPEC-06 orders it after 9a and before the key pass, and its code is implied only by `SL-WIRE-010`.
- **Interpretation:** for `seallink-invocation/1` with an action registered in `registry/actions.json`, `payload.arguments` is validated against the action's `args_schema` right after Step 9a (`WIRE_MEMBER`). Unregistered actions are left to the executor (`INVOKE_ACTION_DENIED`).
- **Patch:** SPEC-01 §7: add "9a+. For `seallink-invocation/1` with a registered action, validate `arguments` against its `args_schema` (`WIRE_MEMBER`)."

## WIRE-G7: Per-scheme `LocatorUri` syntax left open

- **Citation:** SPEC-01 §7 9b.2: "`https://<public-host-or-path>` with no userinfo/loopback/link-local literal, `blossom://<host>/<64hex>`, `ipfs://<cid>`, `nostr:<nip19>`, `magnet:?xt=urn:(btmh|btih):...` forbidding `tr=`, `ws=`, `xs=`, `as=`, `x.pe=` ..., `seallink://<name>...`". `registry/locator-schemes.json` adds `sftp` without syntax.
- **Vectors:** `d16-bnd-locator-blossom-port-65535-admit` / `-65536-wire-string`, `d14-h06-*` (unknown `ar://` admits; `http://` and magnet `tr=http://` refuse), `d13-c2-card-*`.
- **Ambiguity:** none of the following is defined:
  - which host literals count as loopback or link-local;
  - whether `localhost` counts;
  - port rules for `https` / `sftp`;
  - the CID alphabet;
  - the bech32 HRP set;
  - indexed magnet keys (`tr.1=`).
- **Interpretation (`locator.rs`):**
  - Host literals refused: `localhost` / `*.localhost`, IPv4 `127/8`, `0/8`, `169.254/16`, IPv6 `[::1]`, `[::]`, `[fe80::/10]`, `[::ffff:127.*]`.
  - Port: optional, `1..65535` with no leading zero (all authority schemes).
  - `blossom`: path is exactly `/<64 lowercase hex>`.
  - `ipfs`: CIDv1 multibase `b` (base32 lowercase) or `k` (base36).
  - `nostr`: HRP ∈ {`nevent`, `naddr`, `note`, `npub`, `nprofile`} with a bech32 data part.
  - `magnet`: requires `xt=urn:btmh:1220<64hex>` or `urn:btih:<40hex | 32 base32>`, and refuses `tr`/`ws`/`xs`/`as` (also with an `.n` index suffix) and `x.pe`.
  - `seallink`: requires a non-empty authority with no `@` or `:`.
- **Patch:** add per-scheme ABNF to `registry/locator-schemes.json` (`allowed_schemes[].syntax`) and an explicit literal-host denylist (reuse `ssrf_protection_rules`).

## WIRE-G8: An `uncertain` terminal settlement must not release quota

- **Citation:** SPEC-06 §2.2 item 4: "if an external effect outcome is uncertain, the full reservation MUST be retained; replay MUST return `outcome = "uncertain"` and MUST NOT refund". Item 3: "Pass 2 (exact arithmetic & meter conservation -> `WIRE_MEMBER`)". The schema `JournalSettlementLine` does not encode the rule.
- **Vectors:** `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` (standalone `raw_wire` → `WIRE_MEMBER`).
- **Ambiguity:** SPEC-01 §7 Step 8 lists four cross-field invariants. This fifth one is implied only by the vector note ("Standalone `verify_wire_bytes` MUST refuse `WIRE_MEMBER`").
- **Interpretation:** Step 8 cross-field rule: in a `seallink-journal-entry/1` with `kind = "settlement"` and `body.outcome = "uncertain"`, every `settlements[].released` must equal `"0"` (`WIRE_MEMBER`).
- **Patch:** add it to the SPEC-01 §7 Step 8 invariant list, or express it in `invocation.schema.json` (`if outcome == uncertain then settlements.items.released const "0"`).

## WIRE-G9: `SL-WIRE-017` "incompatible window counting mode"

- **Citation:** SPEC-01 §6.2 rule 3: "`C.quotas` MUST NOT introduce a quota with an incompatible `window` counting mode."
- **Vectors:** none at the wire level (delegation runners may exercise it).
- **Ambiguity:** "incompatible" is undefined.
- **Interpretation (`algebra::capability_narrows`):** a child quota whose `(kind, resource, unit)` matches a parent quota must use one of the windows the parent declares for that triple. Child quotas over new triples are additional restrictions and are allowed.
- **Patch:** "A child quota sharing `(kind, resource, unit)` with a parent quota MUST use a `window` the parent declares for that triple."

## WIRE-G10: Signature verification scope of Step 9b.4

- **Citation:** 9b.4: "For any signed envelope (`signatures` or `guardian_approvals`), enforce strictly ascending `sigs[].pk` / `guardian_approvals[].slot`, ... and verify cryptographic signatures ... and threshold `>= policy.m`". SPEC-04 §3.3 items 4–5: Pass 1 slot states (`GUARDIAN_INACTIVE`) come "before any signature ... checks", and Pass 2 verifies guardian signatures (`WIRE_SIGNATURE`).
- **Vectors:**
  - `branch-ward-unsorted-guardian-approvals` (`assent` → `WIRE_SIGNATURE` from slot order);
  - matrix `WIRE_SIGNATURE` (root grant signature);
  - `d16-mut-wire-fido2-payload-vs-policy-rpid-mismatch-refuse`;
  - every `auth_challenge` FIDO2 negative.
- **Ambiguity:** if the wire step verified `guardian_approvals[i].signatures`, a ward object with an inactive slot and a bad approval signature would refuse `WIRE_SIGNATURE` at the wire step. SPEC-04 requires `GUARDIAN_INACTIVE`. The scope of "any signed envelope" (the root only, or nested envelopes in bundles) is also unstated.
- **Interpretation:** the wire step verifies only the root envelope's `signatures` against its own `signatures.policy`. It applies the `webauthn-fido2` checks with `allowed_fido2_origins` and the `payload.rp_id` equality. For `guardian_approvals` it checks only strictly ascending `slot`. Approval signatures are Pass 2 (domain), via `sl_crypto::verify_guardian_approval`. Nested envelopes, for example inside tickets, fraud proofs or migration bundles, get only the embedded-policy bounds. Their signatures are verified by their domain verifiers. `WireOptions::verify_signatures = false` skips root verification.
- **Patch:** 9b.4: "Verify the root `signatures` against `signatures.policy`. For `guardian_approvals[]` check only slot order; guardian signatures are verified in SPEC-04 §3.3 Pass 2."

## WIRE-G11: `allowed_where_predicates` lookup for an unlisted argument key

- **Citation:** SPEC-01 §6.1: "For any `action` registered in `registry/actions.json`, every predicate operator used in `where` MUST be listed in that action's `allowed_where_predicates` (`WIRE_CONSTRAINT` otherwise)". The registry value is a map `arg_name -> [ops]`.
- **Vectors:** `d8-r3-h2-disallowed-where-op-for-standard-action-refuse` (`suffix` on `mail/read` `folder` → `WIRE_CONSTRAINT`).
- **Ambiguity:** the text reads as a flat operator list, but the registry keys it by argument. For a `where` key absent from the map, the text could mean "no operator allowed" or "unchecked".
- **Interpretation:** operator `op` on key `k` is allowed iff `op ∈ allowed_where_predicates[k]`. An unlisted `k` allows no operator.
- **Patch:** §6.1: "... every `(arg_name, op)` in `where` MUST satisfy `op ∈ allowed_where_predicates[arg_name]` (an arg not listed admits no predicate)."

## WIRE-G12: `GRANT_TEXT_FORBIDDEN` fixture without an executor or invocation

- **Citation:** SPEC-06 §1: "Any mechanical effect executor (`mail/*`, ...) MUST refuse any grant containing `terms_text` (`GRANT_TEXT_FORBIDDEN`)". `registry/actions.json` `mechanical`.
- **Vectors:** `constraints-and-schemas.json` `negative_semantic_fixtures/grant-terms-text-on-mechanical-mail`.
- **Ambiguity:** the rule is phrased per executor at SPEC-06 §4 step 11c, but the fixture is a bare grant with no invocation or executor, in a file about the wire pipeline.
- **Interpretation:** the grant first passes the full wire pipeline. `grant::check_text_ban(grant, None)` then refuses when any of the grant's own capability actions is registered with `mechanical = true`. With `Some(action)`, the executed action decides.
- **Patch:** in `constraints-and-schemas.json`, state that semantic fixtures run "wire pipeline + SPEC-06 §4 step 11c against the grant's capability actions".

## WIRE-G13: Precedence among SL-ORIG-016 violations in one object

- **Citation:** SPEC-04 §3.2 items 1–3 give `WIRE_INTEGER`, `ORIGIN_UNVERIFIED` and `CHAIN_SCRIPT_UNSUPPORTED` with no ordering. SPEC-02 §3.1 also refuses a `both_of_2` with `a == b` (`CHAIN_SCRIPT_UNSUPPORTED`).
- **Vectors:** `negative_guardian_consistency_fixtures/orig-disposer-equals-arbiter`. There `disposer_pk == arbiter_pk` and `roster_seal` is `both_of_2(a = b)`, which SPEC-02 §3.1 would also refuse. The fixture expects `ORIGIN_UNVERIFIED`.
- **Interpretation:** `check_guardian_consistency` runs in item order: integers (`WIRE_INTEGER`), then distinct outpoints and key independence (`ORIGIN_UNVERIFIED`), then script binding and the rotation ban (`CHAIN_SCRIPT_UNSUPPORTED`). In the full wire pipeline, 9b.6 still runs before 9c (WIRE-G4), so the same `origin/1` presented as a wire object would refuse `CHAIN_SCRIPT_UNSUPPORTED` first.
- **Patch:** SPEC-04 §3.2: "Checks run in item order 1, 2, 3; the first failure is returned." State whether 9b.6 precedes them on the wire path.
