# Area `stmt` — Statements, salted Sets, Contracts, Assents, Terminations, Owner Commands, Auth

Audited commit `5a33f31`. Run each PoC as `.temp/venv/bin/python audit-artifacts/spec3-auth/<file>`
(exit `0` = reproduced). The negative battery is `checks_stmt_negative_battery.py` (123/123 rows).

| ID | Sev | Title | PoC |
| --- | --- | --- | --- |
| STMT-01 | **HIGH** | Ward-assent backdating: any `assent_output` satisfies the mandatory on-chain anchoring | `poc_stmt_01_ward_assent_backdating_via_assent_output.py` |
| STMT-02 | MEDIUM | `migration-accept` / `migration-fence` signer matrix: spec, `verify_statement` and `verify_migration` disagree | `poc_stmt_02_migration_statement_signer_matrix.py` |
| STMT-03 | MEDIUM | "Distinct party identities" not enforced | `poc_stmt_03_duplicate_party_identities_admitted.py` |
| STMT-04 | MEDIUM | `verify_termination` never binds the statement to the contract seal | `poc_stmt_04_termination_evidence_unbound_from_seal.py` |
| STMT-05 | MEDIUM | `verify_owner_command` has no trust-root pin; two MUST checks fail open | `poc_stmt_05_owner_command_no_trust_root_pin.py` |
| STMT-06 | MEDIUM | Assent freshness falls back to wall clock; presenter selects the anchor | `poc_stmt_06_assent_freshness_wallclock_fallback.py` |
| STMT-07 | LOW | FIDO2 `expected_rp_id` is ANDed with the `service_id` hostname rule (spec: OR) | `poc_stmt_07_fido2_expected_rp_id_and_hostname.py` |
| STMT-08 | LOW | `SL-IDEN-008` manifest rollback is never armed | `poc_stmt_08_manifest_rollback_never_journaled.py` |

## STMT-01 (HIGH) — Ward assent backdated through an attacker-controlled `assent_output`

- **Spec:** `spec/SPEC-05-contracts-and-credentials.md:52` — a ward assent MUST be bound on chain at or before
  `h_anchor` via (a) spending the contract's `N-of-N` `P2WSH` `assent_output` in the `0x07` anchor tx, or (b) a
  `0x01`/`0x02` anchor of `content_addr(assent)`; the stated purpose is "preventing former guardians from
  backdating a forged ward assent".
- **Schema:** `schemas/contract.schema.json:114` — `assent_output` is a plain `Seal`, so any `ScriptPolicy` validates.
- **Code:** `tools/seallink_verifier.py:5753-5767` checks only script match, `confirmed_height == anchor_height`,
  and "spent by `contract_anchor_txid`". It does not check N-of-N shape, any link between the keys and parties
  or guardians, or `SIGHASH_ALL`.
- **Shipped vector:** `d14-h08-historical-ward-assent-output-spent-by-0x07-admit`
  (`tools/build_draft14_suite.py:1432`) itself uses a single unrelated key.
- **Attack:** `0x07` commits only `contract_id`, so a counter-party can pre-anchor "sleeper" contracts naming a
  ward, each spending its own single-key UTXO as `assent_output`. Later, guardian keys that were valid at that
  height (resigned guardians, rotated or leaked keys, emancipated ward) sign an assent with a backdated
  `issued_at`, and it verifies "at `h_anchor`".

```
POSITIVE  honest 0x01-anchored assent    : ADMIT
NEGATIVE1 no assent_output, no 0x01      : CONTRACT_ASSENT_INVALID
NEGATIVE2 retired keys, live assent      : WIRE_SIGNATURE
ATTACK    backdated assent + own UTXO    : ADMIT   (spec: CONTRACT_ASSENT_INVALID)
```

- **Fix:** for ward parties accept only path (b).
```diff
@@ verify_assent (ward branch, D14-H08)
-                    if "assent_output" in contract_obj and isinstance(contract_anchor_txid, str):
-                        ... ward_bound_ok = True
-                    if not ward_bound_ok and isinstance(assent_anchor_txid, str):
+                    if isinstance(assent_anchor_txid, str):   # only an on-chain commitment to the signed assent proves timing
```
  Keeping path (a) would need the contract to bind each `assent_output` key to a party, plus an exact multisig
  shape, `SIGHASH_ALL`, and the `0x07(contract_id)` frame.

## STMT-02 (MEDIUM) — Migration statement signer matrix is contradictory

- **Spec:** `spec/SPEC-03-identity-and-custody.md:103` — `migration-accept` is "`link.grant` … ONLY"; `:104` —
  `migration-fence` is "source `service.receipt_key` … ONLY". `spec/SPEC-07-services-and-portability.md:43`
  says only "`dest_executor`-signed".
- **Code:** `verify_statement` (`tools/seallink_verifier.py:8530-8539`, `:8625-8638`) has no per-kind signer rule;
  without caller-supplied `expected_policy` everything is checked against `link.grant`. `verify_migration`
  (`:11262`, `:11404`) forces `service.receipt_key` for both kinds.
- **Shipped vector:** `d7-obj-migration-4step-cutover-admit` signs the accept with the receipt key
  (`tools/build_draft7_suite.py:1683-1696`).
- **Effect:** the hot receipt key can accept a migration that SPEC-03 reserves for the isolated grant role, and
  the spec-conformant signer is refused. The same signed bytes get opposite verdicts from two reference entry
  points.

```
verify_migration : accept by dest receipt_key -> ADMIT ; accept by dest link.grant -> SERVICE_MIGRATION_INVALID
verify_statement : migration-fence by link.grant -> ADMIT ; by receipt_key -> WIRE_SIGNATURE
verify_statement : migration-accept by link.grant -> ADMIT ; by receipt_key -> WIRE_SIGNATURE
```

- **Fix:** in `verify_migration` proof (d), call `verify_statement(d_stmt, …)` without `expected_policy` so it
  uses `link.grant`. In `verify_statement`, derive the receipt key from the issuer's confirmed manifest for
  `migration-fence` and refuse a caller `expected_policy` for the other privileged kinds. Alternatively change
  the SPEC-03 table and align SPEC-07 and `registry/key-roles.json`.

## STMT-03 (MEDIUM) — Duplicate party identities concluded and admitted

- **Spec:** `spec/SPEC-05-contracts-and-credentials.md:28` — parties "MUST represent pairwise-distinct party
  identities (… duplicate party identities refuse `CONTRACT_TERMS_MISMATCH`)"; also
  `spec/SPEC-06-grants-and-delegation.md:149` Step 8.
- **Code:** `_party_identity_key` (`tools/seallink_verifier.py:8715`) is used once, at `:9580-9585`, and compares
  only the issuer's party with the recipient's. `verify_contract_assents` (`:5855-5909`) and Step 8
  (`:1493-1498`) only de-duplicate `party_id` strings.
- **Attack:** one actor pads `parties[]` with extra `party_id`s carrying its own `signing_policy` and signs every
  assent itself.

```
POSITIVE 2 distinct parties                         : ADMIT
NEGATIVE issuer == recipient identity (2 party_ids) : CONTRACT_TERMS_MISMATCH
ATTACK A 3 party_ids / 2 identities  verify_contract_assents : ADMIT  verify_invocation : ADMIT
ATTACK B 4 party_ids / 2 identities  verify_contract_assents : ADMIT  verify_invocation : ADMIT
```

- **Fix:**
```diff
@@ verify_contract_assents
+        idents = [self._party_identity_key(pt) for pt in contract_obj["parties"]]
+        if len(idents) != len(set(idents)):
+            return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
```
  The Step 8 caller already passes the code through.

## STMT-04 (MEDIUM) — Termination evidence not bound to the contract seal

- **Spec:** `spec/SPEC-05-contracts-and-credentials.md:63` — "The spending transaction SHOULD carry `0x08` …
  (`SIGHASH_ALL`)"; `:64` — ordinary parties "STRICTLY FORBIDDEN" on the arbiter branch; `:57-62` — termination
  type MUST be derived from `seal.script_policy`. `registry/opreturn-actions.json:136-143` says "inside a
  contract-seal spend".
- **Code:** `tools/seallink_verifier.py:8370-8373` (ward path `:8342-8345`) only decodes the frame with
  `require_confirmed=False`; `contract.seal` is never read. `:8349-8360` uses the self-declared
  `termination_branch` only to choose the key class.
- **Impact:** this is forged evidence, not an authority bypass — the seal spend still decides closure.
- **Related, not separately PoC'd:** `verify_verdict` `anchor_txid` (`:8287-8290`) has the same shape. The shipped
  ADMIT vector `d7-obj-termination-party-signed-0x08-admit` (and likewise `d7-obj-verdict-ordinal1-0x03-admit`)
  "spends" via a tx with no inputs.

```
POSITIVE  0x08 in the real seal-spend tx            : ADMIT  seal=revoked
NEGATIVE1 0x08 commits a different digest           : CHAIN_FRAME_INVALID
NEGATIVE2 party on arbiter branch / stranger signer : WIRE_SIGNATURE / WIRE_SIGNATURE
ATTACK A  0x08 in unrelated UNCONFIRMED tx          : ADMIT  seal=unspent
ATTACK B  both_of_2 seal, 1 party, 'either_party'   : ADMIT
ATTACK C  arbiter policy == party policy, 'arbiter' : ADMIT
```

- **Fix:** require `self._tx_spends_outpoint(stx, c_res["seal"])` and `self._tx_satisfies_witness_w(stx)` alongside
  the frame check. Refuse when `termination_branch` differs from the type derived from `seal.script_policy` (or
  there is no seal). On the arbiter branch, drop any allowed policy that equals a party's `signing_policy`.

## STMT-05 (MEDIUM) — Owner commands: no trust-root pin; fail-open checks

- **Spec:** `spec/SPEC-03-identity-and-custody.md:183` (`SL-IDEN-012`) — the host pins `(root_name, registration,
  owner_policy, …)`; `:90` — a local verifier is one configured to obey the issuer "(`target_executor` / local
  trust-root pin)"; `:177` — MUST verify `target_executor`, reject replayed nonces, persist the nonce.
- **Schema:** `schemas/invocation.schema.json:279` — `owner` is a bare `NameStr`.
- **Code:** `tools/seallink_verifier.py:3292-3298` resolves `owner` with no registration or owner-policy parameter
  (none exists; `verify_auth_challenge` has `expected_registration` at `:2970`). `:3360` returns only
  `{device_alg, device_label}`. `:3272` and `:3277` skip the target and replay checks when the argument is
  `None`; `vectors/RUNNERS.md §4.3` lists both as optional.
- **Caveat:** this is an API-contract gap, not a presenter-forgeable bypass. The fail-open part is a
  verifier-local integration choice, and the only existing hook for "is this my controller" is the
  caller-computed `is_foreign_service` boolean.

```
POSITIVE  Alice L2 device, pinned executor + journal        : ADMIT
NEGATIVE  expected_target_executor = id/station-b            : DEVICE_UNAUTHORIZED
NEGATIVE  replay with the same journal                       : ADMIT -> INVOKE_REPLAY
NEGATIVE  resolve_name(id/alice, expected_registration=R1)   : NAME_OWNER_MISMATCH
ATTACK A  re-registered name (R2 != pinned R1), Mallory's key : ADMIT  details={'device_alg': 'bip340', 'device_label': 'mallory-l2'}
ATTACK B  expected_target_executor omitted (other executor)  : ADMIT
ATTACK B  journal omitted, same command twice                : ADMIT -> ADMIT
```

- **Fix:** make `expected_target_executor` and a `trust_root_pin: NamePin` required. Compare `p["owner"]` to the
  pin name and pass the pin's registration and owner policy into `resolve_name`. Refuse `journal is None` unless
  `record_nonce=False` (e.g. `JOURNAL_LOST`). Move these to Required in `vectors/RUNNERS.md §4.3`.

## STMT-06 (MEDIUM) — Assent evaluation uses wall clock; presenter picks the anchor

- **Spec:** `spec/SPEC-05-contracts-and-credentials.md:46` — "missing anchor `block_time` MUST fail closed with
  `CHAIN_FRAME_INVALID` — NEVER silently falling back to local wall-clock `now`"; `:45` — verify at `h_anchor`.
- **Code:** `tools/seallink_verifier.py:9527-9544` — `contract_anchor_txid` comes from the bundle; the `0x07` path
  fails closed, but the `0x01` fallback leaves both anchor values `None` when `block_time` is absent. `:5708`
  then uses `chain.now`. `:5753` enforces the ward on-chain binding only when `anchor_height` is set.
- **Reachability:** `tools/nc_rpc_adapter.py:797` omits `block_time` when MTP is unavailable, so the gap is
  reachable in a real chain view.
- **Shipped vectors:** all 7 ADMIT vectors for contract-bound invocations rely on this fallback (e.g.
  `d8-g7-01-station-owner-self-issuer-admit`).
- **Impact:** exploitability is limited, since the missing `block_time` is a verifier-local condition and
  evaluation then uses tip-state keys. The presenter can still dodge an unfavourable `0x07` anchor by omitting
  the txid.

```
P   0x01 grant anchor block_time = T+5                        : ADMIT
N   0x01 grant anchor block_time = T-1000 (post-dated)        : CONTRACT_ASSENT_INVALID
C   0x01 grant anchor block_time MISSING                      : ADMIT   (spec: CHAIN_FRAME_INVALID)
N2  0x07 anchor w/o block_time, presented                     : CHAIN_FRAME_INVALID
C2  same chain, presenter omits contract_anchor_txid          : ADMIT   (spec: CHAIN_FRAME_INVALID)
N3  0x07 anchor block_time = T-1000, presented                : CONTRACT_ASSENT_INVALID
C3  same chain, presenter omits contract_anchor_txid          : ADMIT
shipped ADMIT vectors for contract-bound invocations          : 7, of which 7 rely on the fallback
```

- **Fix:** in Step 8, a confirmed `0x01` anchor without `block_time` returns `CHAIN_FRAME_INVALID`. In
  `verify_assent`, `anchor_height` set with `anchor_time` `None` returns `CHAIN_FRAME_INVALID`. Add `block_time`
  to the 7 vectors and the base fixture. The spec should also say which anchor wins when both exist.

## STMT-07 (LOW) — FIDO2 `expected_rp_id` AND hostname

- **Spec:** `spec/SPEC-03-identity-and-custody.md:165` — `service_id` may be a "verified provider `NamePin`
  identity"; verify `rp_id` "against explicit `expected_rp_id` if configured, **or**" the hostname of
  `service_id`.
- **Code:** `tools/seallink_verifier.py:3013-3018` and `:3162-3167` require both. `_rp_id_matches_service`
  (`:270-296`) is false for any `service_id` containing `/`, such as the `"id/mail-host-a"` used in the refusal
  matrix.
- **Effect:** fail-closed contradiction; a name-identified service can never admit a FIDO2 login.

```
POSITIVE  service_id=sso.example.org, expected_rp_id=example.org        : ADMIT
NEGATIVE  service_id=sso.example.org, expected_rp_id=other.example.net  : AUTH_CHALLENGE_INVALID
CONTRA    service_id=id/mail-host-a,  expected_rp_id=example.org        : AUTH_CHALLENGE_INVALID (spec: ADMIT)
```

- **Fix:** `or (sig_rp_id != expected_rp_id if expected_rp_id is not None else not _rp_id_matches_service(sig_rp_id,
  service_id))` in both functions.

## STMT-08 (LOW) — `SL-IDEN-008` rollback never armed

- **Spec:** `spec/SPEC-03-identity-and-custody.md:134-136` — "Verifiers journal `(seq, manifest_sha256,
  anchoring_txid)` … `manifest.seq` MUST strictly increase"; `:83`; `:189`.
- **Code:** `tools/seallink_verifier.py:2879` defaults `record_head` to `False`, `:2931` writes only when set, and
  no call site in the verifier sets it. Only the `multi_step_journal` test step does.
- **Impact:** reaching it needs an on-chain re-pin by the name owner or a regressed chain view, hence LOW.

```
step 1  NEW device under manifest seq 2                      : ADMIT   journal.manifest_heads entries = 0
step 2  OLD device after re-pin of manifest seq 1 (rollback) : ADMIT   (spec: MANIFEST_ROLLBACK)
CONTROL explicit resolve_manifest(record_head=True) first    : then step 2 -> MANIFEST_ROLLBACK
```

- **Fix:** default `record_head=True` (and `verify_set_entry(record_manifest_head=True)`); read-only
  sub-validations pass `False` explicitly.

# VERIFIED — NO EXPLOIT FOUND

Items marked [B] are executed by `checks_stmt_negative_battery.py`.

**Statements**
- Foreign device ban (H-01): bip340 and ssh-ed25519 device statements with proof are refused
  `DEVICE_UNAUTHORIZED` for profile-section, transport-binding and identity-link; with the proof withheld, a
  non-bip340 alg gives `DEVICE_UNAUTHORIZED` and a bip340 device key gives `WIRE_SIGNATURE`. [B]
- Privileged kinds signed by a device key, the ceiling matrix (L1 on config-section, L0 on profile-section), and
  m-of-n device policies are all refused. [B]
- `AuthEntryProof` offered as `device_proof`, another owner's `DeviceEntryProof`, an unenrolled key, and spent or
  unconfirmed entry seals are refused. [B]
- `(transport, key_alg)` matrix, including case and pseudo-custom transport variants, off-curve bip340 and
  low-order x25519 keys. [B]
- Salted private `profile-section`: wrong body, wrong salt, unsalted commitment, missing or short salt,
  `locators` on private. [B]
- Time-window boundaries, wrong genesis, foreign registration in `issuer`, spent optional seal, rotated-out
  `link.grant`, stranger key, `guardian_context` on a non-identity-link kind. [B]
- `0x0b` cutoff and ward/origin gate: shipped `d10-m1-…` and `d13-c2-stmt-ward-*` vectors re-read, no gap.
- `subject_scope_key`: canonical `SHA256(JCS(subject))` with no delimiter surface; no collision found.

**Sets**
- Cross-`set_kind` in both directions, entry under the other set's head, relabelled `head.set_kind`, relabelled
  `entry.type`. [B]
- Step count 15 and 17, tampered sibling, flipped side, salt change, replaced `proof.root` or
  `head.merkle_root`, bumped `head.seq`, internal node offered as leaf. [B]
- Stale head and stale manifest after rotation, another owner's proof, rewritten `entry.owner`, extra bundle
  member, unknown `set_kind`, spent or unconfirmed seal, `required_depth`. [B]
- `DeviceEntry` / `AuthEntry` schema rules (presence `none` caps ceiling at 1, single presence encoding,
  alg/rp_id consistency): schema and shipped vectors re-read.

**Owner command**
- Foreign service, level above ceiling, declared-level downgrade, L0 escalation, `sets.auth` key with
  `AuthEntryProof`, `link.grant` key, another owner's proof, `owner` not matching the manifest owner, revoked
  device, expiry, wrong target, journaled replay, `ssh-ed25519` stripped to `ed25519`. [B]

**Auth challenge / upgrade**
- Unissued nonce, nonce issued for another service, relayed `service_id`, replay, client-extended `expires_at`,
  TTL 121 s, unexpected audience, channel-binding mismatch, foreign signing key, withheld proof, unenrolled key,
  device key with `DeviceEntryProof`, `link.grant` key, `p256` entry claimed as `fido2-es256`,
  `expected_registration` pin. [B]
- Upgrade: unissued nonce, different provisional key, foreign `account_id`, foreign `firstupdate_txid`. [B]
- FIDO2 rp_id, presence and origin hardening: shipped `d15-hw-*` and `d16-b0x-*` vectors re-read; nothing beyond
  STMT-07.

**Assents / contracts / terminations**
- Non-party signer, party A signing as `party_id` B, unknown `party_id`, wrong role, other `contract_id`, TTL over
  72 h, expired or post-dated at anchor, duplicate or missing assent. [B]
- Threshold: 2-of-3 with one signer, same signer twice, `m` downgraded in `signatures.policy`. [B]
- Termination: stranger, party on the arbiter branch with an independent arbiter, arbiter on a party branch,
  arbiter branch without arbiter or moderator, replay against another contract. [B]
- Multi-ward paths, guardian slot/revision/event class, `0x0b` at `h_anchor`: shipped vectors re-read; nothing
  beyond STMT-01.
- Framework nesting, window and seal: shipped `branch-fw-*`, `d7-fw-*`, `d7-h18-*` re-read.

# UNCONFIRMED / observations (not counted as findings)

1. **Body disclosure ignored for non-private statements.** `verify_statement` checks `private_body_*` only when
   `visibility == "private"`; a wrong body supplied for a public `profile-section` returns ADMIT with the body
   silently ignored. The spec is silent on this.
2. **Autonomous-party assent backdating (spec-level).** On-chain assent binding is only optional for autonomous
   parties, so the sleeper-`0x07` trick of STMT-01 also works with a rotated-out autonomous `link.grant` key (no
   `0x0b`, or `h_c > h_anchor`). Design weakness, not a code divergence.
3. **Arbiter/party key overlap.** Beyond exact policy equality (STMT-04 C), an arbiter policy that merely shares a
   key with a party is not detected and the spec does not address it.
4. **Class-based identity comparison (spec-level).** A named party and a key-only party with the same
   `signing_policy` count as distinct under `SPEC-05:28`, which allows same-key self-dealing between issuer and
   recipient.
5. **Refusal-code nits.** Auth proof with 15 steps gives `WIRE_MEMBER` but 17 gives `AUTH_KEY_UNPINNED` /
   `MANIFEST_MISMATCH`, while the `AuthEntryProof` schema pins exactly 16 and SPEC-03 §5.2 says
   `AUTH_KEY_UNPINNED`. `SPEC-03:177` says "`MANIFEST_MISMATCH` if missing" but the code and §4 return
   `MANIFEST_UNAVAILABLE`. `exp <= iat` returns `AUTH_CHALLENGE_EXPIRED` on challenge but
   `AUTH_CHALLENGE_INVALID` on upgrade.
6. **Fail-open defaults.** `is_foreign_service=False` is the default for `verify_statement` and
   `verify_cert_entry_proof` (documented in `vectors/RUNNERS.md §2`), so a foreign relying party that omits it
   admits device-signed statements.
7. **Not tested.** `_verify_guardian_incoming_assent` (`tools/seallink_verifier.py:3367-3412`) checks only
   `expires_at > issued_at`, with no freshness or `0x0b` cutoff. Statements verified through `expected_policy`,
   and `verify_migration`'s source and destination resolution, skip the universal origin/`SUBJECT_ENDED` gate
   unless a voluntary rebind exists (same family as NR-01 / ORIG-03 in `REPORT.md`).
