# SPEC-GAPS — identity / auth / owner-control / statement / set-entry runners

Clean-room findings from implementing `auth_challenge`, `auth_upgrade`, `owner_command`,
`statement`, `set_entry`, `cert_entry_proof`, `member_entry_proof`, `init_verifier` against
`v1.0.0-draft.16`. Each entry: severity guess, citations, exposing vectors, what the
implementation does, and a minimal spec patch.

---

## G-SETPROOF-SCHEMA — per-kind `*EntryProof` $defs contradict the vectors (MEDIUM)

- **Citations:** `schemas/manifest.schema.json#/$defs/AuthEntryProof|DeviceEntryProof|CertEntryProof|MemberEntryProof`
  (pin `head.set_kind` const and `proof.steps` `minItems == maxItems == D`); `schemas/common.schema.json#/$defs/SetEntryMerkleProof`
  (`16..34`); SPEC-03 §3.1 "exact step count `D`", §5 item 2 "`proof` MUST have exact length 16 ... (`AUTH_KEY_UNPINNED` on mismatch)".
- **Exposing vectors:** `d13-c2-auth-proof-steps-over-16-refuse` (17 steps -> `AUTH_KEY_UNPINNED`), `d13-c2-auth-proof-wrong-head-type-refuse`
  (head `set_kind=devices` -> `AUTH_KEY_UNPINNED`), `d15-cert-entry-proof-19-steps-refuse`, `d15-member-entry-proof-33-steps-refuse`,
  `d15-cert-entry-proof-bad-head-refuse`, `d15-member-entry-proof-bad-head-refuse` (-> `MANIFEST_MISMATCH`), versus
  `d14-h01-salted-merkle-proof-under-16-steps-refuse`, `d16-h07-set-entry-15-steps-wire-member` (15 steps -> `WIRE_MEMBER`),
  `d13-c2-auth-proof-cross-set-device-entry-refuse` / `d15-*-bad-entry-refuse` (wrong entry type -> `WIRE_TYPE`), `d16-h07-set-entry-non-sethead-wire-type`.
- **Problem:** validating the wrapper against its per-kind $def (the natural reading) yields `WIRE_MEMBER` for 17/19/33 steps and for a cross-set
  head, and `WIRE_MEMBER` (not `WIRE_TYPE`) for a cross-set entry. The vectors instead assume: closed `{head, entry, proof}` wrapper; `head` and
  `entry` each run through SPEC-01 §7 as their own registered types (`WIRE_TYPE` on type mismatch); `proof` validated only against the generic
  16..34 `SetEntryMerkleProof`; then `set_kind`/exact `D` are semantic checks.
- **Chosen:** exactly that layering (`setentry.go`).
- **Patch (SPEC-03 §3.1, verify_set_entry):** "The wrapper MUST have exactly the members `head`, `entry`, `proof` (`WIRE_MEMBER`). `head` and `entry`
  are each verified by SPEC-01 §7 with `expected_type` `seallink-set-head/1` / the kind's entry type (`WIRE_TYPE` on mismatch); `proof` MUST satisfy
  `common.schema.json#/$defs/SetEntryMerkleProof` (`WIRE_MEMBER`). `head.set_kind != expected_kind` and `len(steps) != D` are semantic failures
  (table G-SETENTRY-CODES)." Drop the `set_kind` const / exact `minItems`/`maxItems` from the four per-kind $defs (or mark them informative).

## G-SETENTRY-CODES — `verify_set_entry` failure codes are entry-point specific and unspecified (MEDIUM)

- **Citations:** SPEC-03 §3.1 "Unified chain-anchored set-entry verification" (lists checks, no codes); §5 item 2 (`AUTH_KEY_UNPINNED` on mismatch);
  §6 item 1 (`MANIFEST_MISMATCH` for the manifest, `DEVICE_UNAUTHORIZED` "otherwise"); §3.1 `certs` bullet.
- **Exposing vectors:** auth: `d7-obj-auth-upgrade-manifest-unpinned-auth-key-refuse` (no `sets.auth` -> `AUTH_KEY_UNPINNED`),
  `d13-c2-auth-proof-tampered-sibling-refuse`. devices: `d13-h6-owner-command-missing-owner-manifest-refuse` (no `sets.devices` -> `DEVICE_UNAUTHORIZED`)
  but `d7-oc-wrong-device-list-owner-refuse`, `d13-c2-device-head-owner-mismatch-refuse`, `d7-stmt-device-list-unregistered-refuse`
  (owner mismatch -> `MANIFEST_MISMATCH`), `d13-mk-statement-device-list-manifest-mismatch-refuse` (head seq != pin -> `MANIFEST_MISMATCH`).
  certs/members: `d7-csh-missing-manifest-pin-refuse`, `d15-member-entry-proof-missing-pin-refuse` (no pin -> `MANIFEST_MISMATCH`),
  `d7-obj-certset-head-tampered-set-refuse`, `d15-member-entry-proof-tampered-refuse` (-> `MANIFEST_MISMATCH`).
- **Chosen:** `(network, owner)` binding mismatch head<->manifest or entry<->head -> `MANIFEST_MISMATCH` for every kind; missing `sets.<kind>` pin ->
  `AUTH_KEY_UNPINNED` / `DEVICE_UNAUTHORIZED` / `MANIFEST_MISMATCH` (auth / devices / certs+members); `set_kind`, exact `D`, Merkle inclusion,
  `content_addr(head)`/`seq` pin -> `AUTH_KEY_UNPINNED` for auth, `MANIFEST_MISMATCH` otherwise. Untested and therefore inferred: an auth head whose
  owner disagrees returns `MANIFEST_MISMATCH` although §5 item 2 says `AUTH_KEY_UNPINNED` "on mismatch"; a tampered `sets.devices` sibling returns
  `MANIFEST_MISMATCH`.
- **Patch:** add a code table to SPEC-03 §3.1 with rows {binding (network/owner), missing pin, set_kind/depth/Merkle/pin hash} x {auth, devices,
  certs, members}, matching the vectors.

## G-STMT-ROLE-PREIMAGE — hash-pinned `link.grant` on statements has no listed preimage source (MEDIUM)

- **Citations:** SPEC-03 §1.2 ("the presenter supplies the full `ThresholdPolicy` (inside the signed object's `issuer.role_policy` and/or
  `manifest.role_policies.<role>`)"); `manifest.schema.json#/$defs/Statement` (`issuer` is a closed `NamePin`, no `role_policy`); SPEC-01 §4.2 item 4.
- **Exposing vector:** `d14-h04-hash-pin-role-policy-collides-nostr-refuse` — `link.grant = {"p":H}`, the name has no `m` pin (so no manifest), and
  the vector expects the SL-IDEN-003 collision `NAME_VALUE_INVALID`, which is only reachable if `signatures.policy` is accepted as the preimage.
- **Problem:** following §1.2 literally, a statement under a hash-pinned grant role can never be verified (`WIRE_SIGNATURE`), so implementations
  diverge between `WIRE_SIGNATURE` and `NAME_VALUE_INVALID`.
- **Chosen:** `signatures.policy` is the presented preimage; it is authoritative only if `SHA256(JCS(policy)) == H` (then exact equality,
  disjointness, `0x0b` cutoff).
- **Patch (§1.2):** "...inside `issuer.role_policy`, `manifest.role_policies.<role>`, or — for objects whose issuer is a closed `NamePin` —
  `signatures.policy` itself; any candidate is authoritative only when its canonical hash equals `h`."

## G-STMT-SIGNER-CLASS — how a statement's signer class is chosen is unspecified (LOW)

- **Citations:** SPEC-03 §3.1 statement_kind matrix ("`link.grant` OR `sets.devices`"); SPEC-01 §4.2 items 2/4.
- **Exposing vector:** `d14-b06-statement-non-device-p256-alg-bypass-refuse` (no `device_proof`, `signatures.policy.alg = "p256"` ->
  `DEVICE_UNAUTHORIZED`; SL-WIRE-013 item 4 alone would give `WIRE_SIGNATURE`).
- **Chosen:** `guardian_approvals` -> ward quorum path; `device_proof` present -> device path; else a policy carrying `alg` -> `DEVICE_UNAUTHORIZED`;
  else `link.grant` (or `service.receipt_key` for `migration-fence`).
- **Patch (§3.1):** "The signer class is determined by the envelope: `guardian_approvals[]` (ward), a presented `DeviceEntryProof` (device), otherwise
  `link.grant` (or `receipt_key` for `migration-fence`). A `DeviceThresholdPolicy` carrying `alg` without a `DeviceEntryProof` MUST refuse
  `DEVICE_UNAUTHORIZED`."

## G-AUTH-TTL — `expires_at <= issued_at` classified differently by challenge vs upgrade (LOW)

- **Citations:** SPEC-03 §5 item 1 (record invariant `issued_at < expires_at <= issued_at + 120`, no code; `issued_at <= now < expires_at` ->
  `AUTH_CHALLENGE_EXPIRED`); §5 item 4 ("`TTL <= 120` refusing `AUTH_CHALLENGE_EXPIRED`", "symmetric with `auth-challenge/1`").
- **Exposing vectors:** `d7-bnd-auth-challenge-exp-eq-iat-refuse` (now = iat = exp -> `AUTH_CHALLENGE_EXPIRED`), `bnd-auth-challenge-exp-eq-iat-refuse`
  vs `d7-bnd-auth-upgrade-exp-eq-iat-refuse` (now = iat = exp -> `AUTH_CHALLENGE_INVALID`).
- **Chosen:** upgrade: `exp <= iat` -> `AUTH_CHALLENGE_INVALID`; both: `exp - iat > 120` or `now` outside `[iat, exp)` -> `AUTH_CHALLENGE_EXPIRED`.
- **Patch:** pick one code for both entry points (e.g. "`issued_at < expires_at <= issued_at + 120` MUST hold (`AUTH_CHALLENGE_EXPIRED`)") and align
  `d7-bnd-auth-upgrade-exp-eq-iat-refuse`.

## G-UPGRADE-CODES — provisional-cell / firstupdate mismatch codes not named (LOW)

- **Citations:** SPEC-03 §5 item 4 ("under the exact same provisional `(auth_alg, auth_pubkey, rp_id?)`" — no code; only `expected_rp_id` ->
  `AUTH_CHALLENGE_INVALID` is named; `firstupdate_txid` binding has no code).
- **Exposing vectors:** `d7-obj-auth-upgrade-wrong-provisional-key-refuse`, `d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse`
  (-> `AUTH_KEY_UNPINNED`), `d7-obj-auth-upgrade-wrong-firstupdate-refuse` (-> `NAME_OWNER_MISMATCH`).
- **Chosen:** provisional `(account_id, auth_alg, auth_pubkey, rp_id)` mismatch -> `AUTH_KEY_UNPINNED` (account_id untested, chosen by analogy);
  `firstupdate_txid != registration.txid` -> `NAME_OWNER_MISMATCH`; FIRSTUPDATE depth < `operator_min_depth` -> `CHAIN_DEPTH_INSUFFICIENT`.
- **Patch (§5 item 4):** "A mismatch with the recorded provisional cell `(account_id, auth_alg, auth_pubkey, rp_id?)` refuses `AUTH_KEY_UNPINNED`;
  `firstupdate_txid` MUST equal the resolved `registration.txid` (`NAME_OWNER_MISMATCH`)."

## G-WARD-STMT-CODES — ward identity-link edge codes (LOW)

- **Citations:** SPEC-01 §4.2 item 5 (payload binds `(origin_id, ward_name, revision, event_class)`, no code for `ward_name`); RUNNERS.md §3.2.
- **Exposing vectors:** `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` (`guardian_context.ward_name != issuer.name` ->
  `GUARDIAN_QUORUM_UNMET`), `d13-c2-stmt-adult-origin-guardian-approvals-refuse` (autonomous origin + `guardian_approvals` -> `GUARDIAN_QUORUM_UNMET`).
- **Chosen:** as the vectors; a non-origin issuer carrying `guardian_approvals` -> `GUARDIAN_QUORUM_UNMET` (untested).
- **Patch (SPEC-04 / SPEC-01 §4.2 item 5):** "`guardian_context.ward_name` MUST equal the issuer name and `origin_id` the verified origin; a non-ward
  issuer presenting `guardian_approvals[]` refuses `GUARDIAN_QUORUM_UNMET`."

## G-OWNER-CMD-WINDOW — owner command time window not stated in SPEC-03 §6 (LOW)

- **Citations:** SPEC-03 §6 item 1 (no `iat`/`exp` rule); `invocation.schema.json#/$defs/OwnerCommand` (`iat`, `exp`); only SPEC-07 Phase 2 states
  `iat <= now < exp` for `approve-pii-disclosure`.
- **Exposing vectors:** `branch-oc-expired`, `bnd-owner-cmd-now-eq-exp-refuse`, `bnd-owner-cmd-now-eq-iat-admit` (`INVOKE_TIME_INVALID`).
- **Chosen:** `iat < exp` and `iat <= now < exp`, else `INVOKE_TIME_INVALID`; no maximum TTL (none is specified, so a nonce journal entry may have to
  be retained until an arbitrarily far `exp`).
- **Patch (§6 item 1):** "verify `iat <= now < exp` (`INVOKE_TIME_INVALID`)", optionally with a TTL cap.

## G-RUNNER-JOURNAL — absent / id-less `journal` inputs (LOW, RUNNERS.md)

- **Citations:** SPEC-03 §5/§6 (fenced journal continuity + durable nonce mandatory); RUNNERS.md §4.3 (`journal` optional for `auth_upgrade`,
  `owner_command`); the `journal` dict shape (`auth_nonces{issued_at, expires_at, service_id, audience?, channel_binding?, used}`, `closures`
  keyed `seal:<txid>:<vout>`, `nonces`) is not documented in RUNNERS.md.
- **Exposing vectors:** `d13-c2-auth-upgrade-chain-mismatch-refuse` (no journal), `d16-h13-auth-upgrade-unissued-nonce-refuse` (`journal: {}`),
  `d15-member-entry-proof-journal-closed-refuse` (closures only, no `journal_id`), every `owner_command` case (no journal).
- **Chosen:** an absent journal is a fresh empty `FencedJournal`; a missing `journal_id` gets a fixed verifier default so durable `nonce` / `closure`
  entries stay wire-valid (`Hex64`).
- **Patch (RUNNERS.md §2):** add "`journal` absent -> fresh empty FencedJournal (in-sync witness) with a verifier-chosen `journal_id`" and document the
  `journal` dict keys.

## G-SERVICE-ID-HOST — "parsed ASCII hostname of `service_id`" has no grammar (LOW)

- **Citations:** SPEC-03 §5 item 1.
- **Exposing vectors:** `d15-hw-auth-challenge-fido2-es256-uv-admit` (bare `sso.example.org`), `d15-hw-auth-challenge-fido2-eddsa-up-admit`
  (`https://sso.example.org`), `d16-bnd-rpid-service-port-65535-admit` / `d16-bnd-rpid-service-port-65536-refuse`.
- **Chosen:** `service_id` is either `host[:port]` or `https://host[:port][/path]` (`http://` only for `localhost`); port canonical `1..65535`;
  host must satisfy `RpIdStr` (or be `localhost`); any `?`, `#`, `@`, `\` or whitespace refuses; `rp_id` must equal the host or be a dot-suffix of it.
  Non-DNS service ids (e.g. `id/mail-host-a`) cannot carry a FIDO2 `rp_id` unless `expected_rp_id` is configured.
- **Patch (§5 item 1):** give the `service_id` host grammar explicitly (as above).
