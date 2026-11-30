# sl-identity: SPEC gap notes

Each entry gives:

- the citation and a short verbatim quote;
- the vectors that expose it;
- the reading this crate implements (marked `// SPEC-GAP <id>` in code);
- a minimal spec patch.

Vector ids are from `vectors/security-conformance.json` unless marked "matrix".

---

## IDEN-G1: Set-entry proofs use the unified `SetHead` / `SetEntryMerkleProof` schemas, not the kind-specific `*EntryProof` schemas

- **Citation:**
  - `schemas/manifest.schema.json#/$defs/AuthEntryProof` (and `DeviceEntryProof`, `CertEntryProof`, `MemberEntryProof`) pin `head.set_kind` with `const` and the step count with `"minItems":16,"maxItems":16` (20 for certs, 34 for members).
  - SPEC-01 §7 Step 8: "**ANY** JSON Schema validation error ... maps **unconditionally to `WIRE_MEMBER`**".
  - SPEC-03 §3.1 lists `head.set_kind == expected_kind` and "exact step count `D`" as verification steps of `verify_set_entry`. §5.2 says "`proof` MUST have exact length **`16`** steps ... (`AUTH_KEY_UNPINNED` on mismatch)".
- **Vectors:**
  - A wrong head `set_kind` refuses with a semantic code: `d15-cert-entry-proof-bad-head-refuse` and `d15-member-entry-proof-bad-head-refuse` (`MANIFEST_MISMATCH`), `d13-c2-auth-proof-wrong-head-type-refuse` (`AUTH_KEY_UNPINNED`).
  - Off-by-one step counts inside 16..34 also refuse semantically: `d15-cert-entry-proof-19-steps-refuse` and `d15-member-entry-proof-33-steps-refuse` (`MANIFEST_MISMATCH`), `d13-c2-auth-proof-steps-over-16-refuse` (`AUTH_KEY_UNPINNED`).
  - Fewer than 16 steps refuses `WIRE_MEMBER`: `d16-h07-set-entry-15-steps-wire-member`, `d14-h01-salted-merkle-proof-under-16-steps-refuse`.
  - A cross-set entry type refuses `WIRE_TYPE`: `d13-c2-auth-proof-cross-set-device-entry-refuse`, `d15-cert-entry-proof-bad-entry-refuse`, `d13-c2-device-proof-cross-set-auth-entry-refuse`.
  - A non-head object as head refuses `WIRE_TYPE`: `d16-h07-set-entry-non-sethead-wire-type`.
- **Ambiguity:** validating the presented wrapper against the kind-specific `*EntryProof` schema would refuse all of the above with `WIRE_MEMBER`. The vectors instead treat `set_kind` and the exact depth as semantic checks ("under unified SetEntryMerkleProof (16..34)").
- **Interpretation (`sets::parse_entry_proof`):**
  1. The wrapper is closed `{head, entry, proof}` (`WIRE_MEMBER`).
  2. `head` runs the wire pipeline with expected type `seallink-set-head/1`, and `entry` with the kind's entry type (`WIRE_TYPE` on a type mismatch, `WIRE_MEMBER` on schema errors).
  3. `proof` is validated against the unified `common.schema.json#/$defs/SetEntryMerkleProof` (16..34 steps, `WIRE_MEMBER`).
  4. `head.set_kind` and the exact depth `D` are then semantic checks with the code from IDEN-G2.
- **Patch:** drop the `set_kind` `const` and the per-kind `minItems` / `maxItems` from the four `*EntryProof` schemas. State in SPEC-03 §3.1 that `head.set_kind != expected_kind` and `len(steps) != D` refuse with the set's mismatch code, not `WIRE_MEMBER`.

## IDEN-G2: Refusal codes of set-entry mismatches and missing set pins, per set kind

- **Citation:**
  - SPEC-03 §5 item 2 (auth): "`head` MUST match confirmed `manifest.sets.auth`, `entry` MUST match ..., `proof` ... (`AUTH_KEY_UNPINNED` on mismatch)".
  - §6 item 1 (devices): "match an active entry ... (`DEVICE_UNAUTHORIZED` otherwise)".
  - §3.1 (certs, members) names no code.
- **Vectors:**
  - Missing `sets.auth` pin → `AUTH_KEY_UNPINNED`: `d7-obj-auth-upgrade-manifest-unpinned-auth-key-refuse`.
  - Missing `sets.devices` pin → `DEVICE_UNAUTHORIZED`: `d13-h6-owner-command-missing-owner-manifest-refuse`.
  - Missing `sets.members` / `sets.certs` pin → `MANIFEST_MISMATCH`: `d15-member-entry-proof-missing-pin-refuse`, `d7-csh-missing-manifest-pin-refuse`.
  - Device head / entry owner mismatch → `MANIFEST_MISMATCH`: `d13-c2-device-head-owner-mismatch-refuse`, `d7-oc-wrong-device-list-owner-refuse`, `d7-stmt-device-list-unregistered-refuse`, `d13-mk-statement-device-list-manifest-mismatch-refuse`.
- **Ambiguity:** the code for a head / entry / Merkle mismatch is stated only for `auth`. The code for a missing set pin is stated for no kind.
- **Interpretation (`sets::mismatch_code`, `sets::unpinned_code`):**

  | Kind | Head / entry / Merkle mismatch | Missing `sets[kind]` pin |
  | --- | --- | --- |
  | `auth` | `AUTH_KEY_UNPINNED` | `AUTH_KEY_UNPINNED` |
  | `devices` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` (no active entry can exist) |
  | `certs` | `MANIFEST_MISMATCH` | `MANIFEST_MISMATCH` |
  | `members` | `MANIFEST_MISMATCH` | `MANIFEST_MISMATCH` |

  Callers may override both codes (`SetEntryOptions`).
- **Patch:** add this table to SPEC-03 §3.1 under "Unified chain-anchored set-entry verification".

## IDEN-G3: A presented `owner_manifest` vs. channel lookup

- **Citation:**
  - SPEC-03 §6 item 1: "verify `owner_manifest` (`seallink-manifest/1`) against the confirmed on-chain `m.h` manifest pin (`MANIFEST_MISMATCH` if missing or mismatched)".
  - §4: "Bytes from ANY channel are accepted **if and only if** `SHA256(bytes)` equals the confirmed ledger/manifest pin ... Missing bytes refuse `MANIFEST_UNAVAILABLE`".
- **Vectors:**
  - A presented but unanchored manifest → `MANIFEST_MISMATCH`, even when the snapshot cache holds the pinned one: `d16-h07-cert-entry-proof-unanchored-manifest-refuse`, `d13-h6-statement-device-tampered-manifest-refuse`, `d7-oc-unpinned-owner-manifest-refuse`.
  - No `owner_manifest` input, but the pinned manifest is in the snapshot cache, so verification proceeds to the set pin: `d13-h6-owner-command-missing-owner-manifest-refuse`. `DEVICE_UNAUTHORIZED` is expected, not `MANIFEST_MISMATCH`.
- **Ambiguity:** "missing" could mean "not presented" (`MANIFEST_MISMATCH`) or "unavailable from every channel" (`MANIFEST_UNAVAILABLE`, per §4 and SPEC-07 §3 "missing manifest fails closed `MANIFEST_UNAVAILABLE`").
- **Interpretation (`sets::resolve_owner_manifest`):**
  - A presented `owner_manifest` must hash to `m.h` (`MANIFEST_MISMATCH`, with no fallback to other channels).
  - With no presented manifest, the inline `manifests` channel and then the snapshot cache are consulted (`MANIFEST_UNAVAILABLE` if absent).
  - A name without an `m` pin refuses `MANIFEST_MISMATCH` when a manifest is presented, and `MANIFEST_UNAVAILABLE` otherwise.
- **Patch:** in SPEC-03 §6 item 1, replace "(`MANIFEST_MISMATCH` if missing or mismatched)" with: "(a presented manifest whose hash differs from `m.h` refuses `MANIFEST_MISMATCH`; a manifest unavailable from every channel refuses `MANIFEST_UNAVAILABLE`)".

## IDEN-G4: Where the consistent observation runs in SPEC-03 verifiers

- **Citation:**
  - SPEC-02 §4: "Every chain-dependent decision executes inside one **consistent observation**".
  - SPEC-03 §5 / §6 list wire validation, journal continuity, `network` / `genesis`, time and name checks, but never the observation step or its position.
- **Vectors:**
  - Unreachable node → `CHAIN_UNHEALTHY`: `d10-h2-statement-node-unreachable-chain-unhealthy`, `d10-h2-owner-command-node-unreachable-chain-unhealthy`.
  - Wire failures win without any manifest: `owner-command-p256-high-s-refused` (`WIRE_SIGNATURE`).
- **Interpretation:** every entry point runs `check_chain_observation(risk_class)` (Steps 4a–4f) after the wire pipeline, as in SPEC-06 §4. For auth and owner commands it runs after journal continuity. It always runs before the payload `network` / `genesis` pin (`CHAIN_MISMATCH`) and the time checks, which use the observation's decision clock `now`.
- **Patch:** in SPEC-03 §5 item 1 and §6 item 1, add "run the SPEC-02 §4 consistent observation (after wire validation and journal continuity, before `network`/`genesis`)".

## IDEN-G5: Selecting the statement signer class (device vs. `link.grant`)

- **Citation:** SPEC-03 §3.1 signer matrix: "`link.grant` OR `sets.devices` (local own host ONLY)". The privileged kinds are "**`link.grant` (`bip340` `SignatureSet`) ONLY** — NEVER device key". The spec does not say how a verifier decides which class a `DeviceSignatureSet` claims; a `bip340` device key looks like a 1-of-1 grant policy.
- **Vectors:**
  - `d14-b06-statement-non-device-p256-alg-bypass-refuse`: `p256` with no `device_proof` → `DEVICE_UNAUTHORIZED`.
  - `d14-b06-statement-privileged-root-rotate-device-refuse`: a `device_proof` on `root-rotate` → `DEVICE_UNAUTHORIZED`.
  - `d13-c2-statement-device-multisig-refuse`: a 2-of-2 device policy → `DEVICE_UNAUTHORIZED`.
- **Interpretation (`statement::verify_statement`):** a statement is device-signed iff a `device_proof` is presented or `signatures.policy.alg` is present (non-BIP-340). Then:
  - A device signer on a privileged kind refuses `DEVICE_UNAUTHORIZED`.
  - A foreign verifier refuses every device signer with `DEVICE_UNAUTHORIZED`.
  - Otherwise the signer is `link.grant`, bound by exact policy equality (`WIRE_SIGNATURE`).
  - A non-BIP-340 policy with no `device_proof` refuses `DEVICE_UNAUTHORIZED`.
- **Patch:** in SPEC-03 §3.1, add "The verifier treats a statement as device-signed iff the presenter supplies a `DeviceEntryProof` or `signatures.policy.alg` is present; otherwise the signer is `link.grant`."

## IDEN-G6: Lifetime refusal codes differ between `auth-challenge/1` and `auth-upgrade/1`

- **Citation:**
  - SPEC-03 §5 item 1 (challenge): "records ... with `issued_at < expires_at <= issued_at + 120`", and "verifies `issued_at <= now < expires_at` (`AUTH_CHALLENGE_EXPIRED`)".
  - Item 4 (upgrade): "`TTL <= 120` refusing `AUTH_CHALLENGE_EXPIRED`".
  - No code is given for `expires_at <= issued_at`.
- **Vectors:**
  - `d7-bnd-auth-challenge-exp-eq-iat-refuse` and `bnd-auth-challenge-exp-eq-iat-refuse` (challenge, `expires_at == issued_at`) → `AUTH_CHALLENGE_EXPIRED`.
  - `d7-bnd-auth-upgrade-exp-eq-iat-refuse` (upgrade, the same shape: the stored record equals the payload) → `AUTH_CHALLENGE_INVALID`.
  - `d14-b11-auth-upgrade-ttl-over-120s-refuse` → `AUTH_CHALLENGE_EXPIRED`.
- **Ambiguity:** the two vectors are structurally identical but expect different codes. Neither reading is derivable from the text.
- **Interpretation:**
  - Challenge: `expires_at - issued_at > 120` or `now` outside `[issued_at, expires_at)` → `AUTH_CHALLENGE_EXPIRED`. This covers `expires_at <= issued_at`.
  - Upgrade: `expires_at <= issued_at` is first refused as a malformed issued-nonce window (`AUTH_CHALLENGE_INVALID`). Then the same lifetime / `now` rule applies (`AUTH_CHALLENGE_EXPIRED`).
- **Patch:** pick one code for an inverted or empty window and use it for both objects, e.g. "`expires_at <= issued_at` refuses `AUTH_CHALLENGE_INVALID`". Adjust `d7-bnd-auth-challenge-exp-eq-iat-refuse` / `bnd-auth-challenge-exp-eq-iat-refuse` or `d7-bnd-auth-upgrade-exp-eq-iat-refuse` to match.

## IDEN-G7: `auth-upgrade/1` without the service journal

- **Citation:** SPEC-03 §5 item 4: "using a service-issued `nonce` (unknown or mismatched `nonce` MUST refuse **`AUTH_CHALLENGE_INVALID`** ...)". RUNNERS.md §4.3 lists `journal` as optional for `auth_upgrade`.
- **Vectors:** `d13-c2-auth-upgrade-chain-mismatch-refuse` and `d13-c2-auth-upgrade-audience-mismatch-refuse` carry no journal and refuse earlier. Every admitting upgrade carries a journal with the issued nonce record.
- **Interpretation:** without a journal the verifier cannot prove the nonce was issued. After the `audience` / `channel_binding` checks it fails closed with `AUTH_CHALLENGE_INVALID`.
- **Patch:** make `journal` a required `auth_upgrade` input in RUNNERS.md §4.3, or state "no issued-nonce record ⇒ `AUTH_CHALLENGE_INVALID`".

## IDEN-G8: `auth-upgrade/1` `firstupdate_txid` binding code and depth

- **Citation:** SPEC-03 §5 item 4: "Once `OP_NAME_FIRSTUPDATE` confirms at `>= operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT` otherwise), client signs `seallink-auth-upgrade/1` (... `firstupdate_txid` ...)". No code is given for a `firstupdate_txid` that is not the name's registration.
- **Vectors:** `d7-obj-auth-upgrade-wrong-firstupdate-refuse` → `NAME_OWNER_MISMATCH` ("registered code"). `d14-b11-auth-upgrade-firstupdate-depth-insufficient-refuse` (depth 5 < 6) → `CHAIN_DEPTH_INSUFFICIENT`.
- **Interpretation:** `firstupdate_txid` must equal the txid of the resolved registration outpoint, i.e. `updates[0]` (`NAME_OWNER_MISMATCH`). Its depth is `tip_height - h_firstupdate + 1 >= max(1, operator_min_depth)` (`CHAIN_DEPTH_INSUFFICIENT`). Both checks run after the signature and before the `AuthEntryProof`.
- **Patch:** in SPEC-03 §5 item 4, add "`firstupdate_txid` MUST equal the confirmed registration's `OP_NAME_FIRSTUPDATE` txid (`NAME_OWNER_MISMATCH`)".

## IDEN-G9: FIDO2 `rp_id` vs. "the parsed ASCII hostname of `service_id`"

- **Citation:** SPEC-03 §5 item 1: "for `fido2-*`, verifying `rp_id` strictly against explicit `expected_rp_id` if configured, or strictly matching the parsed ASCII hostname of `service_id` (rejecting bare TLDs, `?`, `#`, `@`, and mismatched suffixes with `AUTH_CHALLENGE_INVALID`)".
- **Vectors:**
  - Registrable suffix admits: `d15-hw-auth-challenge-fido2-es256-uv-admit` (`rp_id = example.org`, `service_id = sso.example.org`).
  - Port bounds: `d16-bnd-rpid-service-port-65535-admit` / `d16-bnd-rpid-service-port-65536-refuse` (`https://sso.example.org:<port>`).
  - Mismatches → `AUTH_CHALLENGE_INVALID`: `d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse`, `d15-hw-auth-upgrade-fido2-bad-rpid-refuse`, `d16-b04-fido2-expected-rp-id-mismatch-refuse`.
- **Ambiguity:** "matching" could mean equality or WebAuthn registrable-suffix matching, and the accepted syntaxes of `service_id` (bare host, `host:port`, URL) are undefined.
- **Interpretation (`util::service_host`, `util::rp_id_matches_service`):**
  - `service_id` is `host`, `host:port` or `https://host[:port]`, with no path, `?`, `#`, `\`, `@` or space, and a port in `1..65535` with no leading zero. Anything else refuses.
  - `rp_id` must equal `host` or be a dot-suffix of it. A bare TLD never matches; `localhost` is allowed.
  - With `expected_rp_id` configured, only exact equality counts.
- **Patch:** define the `service_id` grammar in SPEC-03 §5, and say "`host == rp_id` or `host` ends with `"." + rp_id`".

## IDEN-G10: Owner command without a configured local executor identity

- **Citation:** SPEC-03 §6 item 1: "verify `target_executor` matches the local executor's own identity (`DEVICE_UNAUTHORIZED` on mismatch)". RUNNERS.md §4.3 lists `expected_target_executor` as optional.
- **Vectors:** most `owner_command` cases (for example `owner-command-ed25519-admit`) carry no `expected_target_executor` and admit. `d14-b11-owner-command-wrong-target-executor-refuse` → `DEVICE_UNAUTHORIZED`.
- **Interpretation:** `target_executor` is compared only when the verifier has a configured identity (`OwnerCommandOptions::expected_target_executor`).
- **Patch:** RUNNERS.md §4.3: "without `expected_target_executor` the local executor identity is unconfigured and the `target_executor` check is skipped". Alternatively, make the input required.

## IDEN-G11: Preimage source for a hash-pinned `link.grant` that signs a statement

- **Citation:** SPEC-03 §1.2: "When `link.<role>` is `{"p":h}`, the presenter supplies the full `ThresholdPolicy` (inside the signed object's `issuer.role_policy` and/or `manifest.role_policies.<role>`)". A statement's `issuer` is a `NamePin` with no `role_policy`.
- **Vectors:** `d14-h04-hash-pin-role-policy-collides-nostr-refuse` (hash-pinned 1-of-2 `link.grant` whose expanded key equals `nostr.names._`) → `NAME_VALUE_INVALID`.
- **Interpretation:** for `{"p": H}`, the preimage is the presented `signatures.policy` if `SHA256(JCS(policy)) == H`. Otherwise it is `owner_manifest.role_policies.grant` with the same hash check. The expanded keys join SL-IDEN-003 disjointness (`NAME_VALUE_INVALID`) before policy binding (`WIRE_SIGNATURE`).
- **Patch:** in SPEC-03 §1.2, add "or the presented `signatures.policy` itself, for signed objects whose issuer pin carries no `role_policy` (e.g. `seallink-statement/1`)".

## IDEN-G12: A ward `identity-link` whose `guardian_context.ward_name` is not the issuer

- **Citation:** SPEC-04 §3.3 item 2: "`payload.guardian_context.origin_id` or `ward_name` mismatch -> **`ORIGIN_UNVERIFIED`**".
- **Vectors:** `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` ("guardian_context.ward_name != issuer.name MUST refuse GUARDIAN_QUORUM_UNMET"). Only `ward_name` changes, and the approval is re-signed.
- **Ambiguity:** the vector contradicts the SPEC-04 precedence.
- **Interpretation (vector reading, statements only):** before the SL-ORIG-006 pass, `guardian_context.ward_name != payload.issuer.name` refuses `GUARDIAN_QUORUM_UNMET`, because the quorum does not authorize this issuer. Other ward carriers keep the SPEC-04 code through `sl-origin`.
- **Patch:** either change the vector to `ORIGIN_UNVERIFIED`, or add to SPEC-04 §3.3: "for `seallink-statement/1`, `ward_name != issuer.name` refuses `GUARDIAN_QUORUM_UNMET`".

## IDEN-G13: Runner journals for `owner_command` and `auth_challenge`

- **Citation:**
  - SPEC-03 §6 item 1: "durably persist a `nonce` entry (`scope: "owner-command"`) in the fenced journal".
  - RUNNERS.md §4.3: `journal` is optional for `owner_command` and required for `auth_challenge`.
- **Vectors:** `owner-command-ed25519-admit` and most other `owner_command` cases carry no `journal`.
- **Interpretation:** when `journal` is absent, the runner gives the verifier a fresh `FencedJournal` (`journal_id = 0^32`, `pos = 0`). The nonce is persisted there, so the replay check and the write still execute.
- **Patch:** RUNNERS.md §4.3: "absent `journal` ⇒ a fresh empty journal".

## IDEN-G14: SPEC-03 entry points check, but do not append, `manifest-head` entries

- **Citation:**
  - SPEC-03 §3.2 (`SL-IDEN-008`): "Verifiers journal `(seq, manifest_sha256, anchoring_txid)` for the manifest and `(seq, sha256)` plus removal marks for each set, keyed by `(name, registration)`".
  - SPEC-06 §6 item 1: "`manifest-head` entries persist per-set `(seq, sha256)` watermarks".
- **Vectors:** in `multi_step_journal`, an admitting owner command or auth upgrade appends exactly one entry, the `nonce` (`expect_entries_delta: 1`):
  - `d14-b11-owner-command-durable-nonce-replay-across-restart` (`oc-first-admit`);
  - `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` (`au-exact-depth-6-admit`).
- **Ambiguity:** journaling the verified manifest head on every authentication or command would make those deltas 2. The text does not say which flows write heads; it only says that verifiers do.
- **Interpretation:** `verify_set_entry`, `verify_statement`, `verify_auth_*` and `verify_owner_command` enforce SL-IDEN-008 against the journaled heads (`MANIFEST_ROLLBACK`) but do not append new ones. `OwnerOptions::record_manifest_head` defaults to `false`. The `manifest` operation, or a caller that sets the flag, records heads.
- **Patch:** in SPEC-03 §3.2, add "Heads are recorded by the manifest-refresh flow; authentication, owner-command and statement verification only enforce them."
