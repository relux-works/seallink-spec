# SealLink `v1.0.0-draft.24` — Phase 1 Blind Adversarial Attack Hypotheses

- **Target Commit:** `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` (tree `487552175261ab2c8d2a81c6b785d1ef597ac5d5`, tag `v1.0.0-draft.24` @ `d54911cd6e383e234950fcc8861bf9f5e1da5620`)
- **Audit Branch:** `audit/draft24-cold-redteam`
- **Phase 1 Protocol Compliance:** Derived strictly from the normative specification corpus (`spec/SPEC-00`–`SPEC-07`, `profiles/PROFILE-{agent,artifact,mail}-v1.md`, `schemas/*.schema.json`, `registry/*.json`, `conformance/schemas/*.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`). Zero inspection of `tools/`, `CHANGELOG.md`, `decisions/`, `vectors/`, `git log`, `git diff`, or `audit/*` branches prior to this commit.

---

## Surface 1: Wire Format, Cryptography, Hardware Auth & SSRF Locators

### H1.1 — Restricted JCS `x-seallink-allow-lf` Path Scoping & Step 2b/2c Precedence Smuggling
- **Spec Refs:** `SPEC-01 §1 (SL-WIRE-005)`, `SPEC-01 §7 (Steps 2b–6)`
- **Adversarial Hypothesis:**
  1. On a bare untyped `ClauseObject` (`{"text": "...", "machine_terms": {...}}`), if LF validation checks key name `"text"` at any depth rather than strictly root path `("text",)`, LF could be smuggled inside nested objects.
  2. When root contains `"payload"` (even a non-object such as `"payload":"x"`) alongside `"type":"seallink-card/1"` and `"role":"a\nb"`, Step 4d MUST refuse `WIRE_STRING` strictly without falling back to root `"type"`.
  3. Lexical depth scan (Step 2b) vs malformed numeric token substitution (Step 2c) vs unpaired surrogate preservation (`\uD800`): crafted inputs combining unpaired surrogates, malformed numeric tokens (`01`, `+1`, `1e+`, `.5`, `1..2`, `1e9999`, 5000-digit integer), `null`, and duplicate keys may diverge from the exact normative Step 2b -> 2c -> 3 -> 4a -> 4b -> 4c -> 4d precedence or trigger host recursion/big-int DoS.

### H1.2 — `SL-IDEN-003` Disjointness Gaps (`m-of-n` `owner_policy` vs Dormant `{"p": H}` & `nostr.names.<other>`)
- **Spec Refs:** `SPEC-02 §3.2`, `SPEC-03 §1.2 (SL-IDEN-003)`, `schemas/name-value.schema.json`
- **Adversarial Hypothesis:**
  1. **Spec-vs-Spec / Clean-Room Gap:** `SPEC-02 §3.2` mandates checking canonical `H_policy(owner_policy)` for `m-of-n` multisig against dormant `{"p": H}` role pins, whereas `SPEC-03 §1.2` only states `SHA256(JCS({"m":1,"pks":[k]}))` for single keys `k`. Moreover, compressed secp256k1 keys sorted with `02`/`03` prefixes (e.g., `["02ffff...", "030001..."]`) invert sort order when converted to x-only 64-hex (`["0001...", "ffff..."]`). If `H_policy(owner_policy)` fails to re-sort stripped x-only pubkeys (or ignores `both_of_2`/`either_of_2` `owner_policy`), an `m-of-n` `owner_policy` can reuse its exact keyset inside a dormant `link.<role> = {"p": H}` pin.
  2. `schemas/name-value.schema.json` types `nostr.names.<other>` as `XOnlyPubkey64`. While `SL-IDEN-003` intentionally restricts disjointness to `nostr.names._`, invalid off-curve secp256k1 x-coordinates in `nostr.names.<other>` might escape curve validation during name-value parsing.

### H1.3 — `webauthn-fido2` Deterministic CBOR (RFC 8949 §4.2.1) Parsing & Duplicate-Key Bypasses
- **Spec Refs:** `SPEC-01 §4.1 (item 2)`
- **Adversarial Hypothesis:** When `authenticatorData[32] & 0x80 == 0x80` (`ED = 1`), adversarial CBOR extension maps may bypass strict RFC 8949 §4.2.1 checks via:
  1. Numerically equal map keys across IEEE 754 float and MT 6 bignum: e.g., `f32(2^64)` (`fa 5f 80 00 00`) colliding with Tag 2 bignum `2^64` (`c2 49 01 00 00 00 00 00 00 00 00`), or `f32(-2^64 - 2^40)` vs Tag 3 bignum, or `+0.0` vs `-0.0` vs `0`, or duplicate `NaN`.
  2. Non-shortest floats (`f32`/`f64` encoding of `-0.0`, `Infinity`, `-Infinity`, or subnormal `f16` values) or non-canonical `NaN` bit patterns (`!= f9 7e 00`).
  3. Nesting depth `> 16` achieved strictly through nested CBOR Major Type 6 tags (`c6 c6 ...`), unassigned 1-byte simple values `0xf8 <v>` with `<v> < 32`, non-MT-2 Tag 2/3 bignum payloads, Tag 3 encoding `-2^64` (within MT 1 range), or invalid UTF-8 inside MT 3 text strings.

### H1.4 — `webauthn-fido2` `clientDataJSON` I-JSON Edge Cases & Cross-Subdomain / Cross-Port Origin Replay
- **Spec Refs:** `SPEC-01 §4.1 (items 1, 3)`
- **Adversarial Hypothesis:**
  1. In `clientDataJSON`, boundary numbers (`-9007199254740992` = `-2^53`, `9007199254740992.5` rounding to integral `2^53` in float64, `1e-324` underflowing to `0.0`), nested duplicate keys, or noncharacters/C1 controls may escape I-JSON enforcement.
  2. In `expected_hosts` matching: bare `host` entries (e.g., `"example.com"` or `"localhost"`) may ambiguously match arbitrary ports or mismatch `http://localhost` (port 80) when `allow_http_localhost = true`.
  3. When `verify_owner_command`, `verify_statement`, `admit_and_reserve`, or `verify_session_open` configures `expected_rp_id = "example.com"` without `expected_hosts`, a sibling subdomain (`https://evil-sub.example.com`) may replay WebAuthn assertions across services sharing an apex RP ID.

### H1.5 — `service_id` vs `NameStr` Collision Causing Silent Fallback to Apex `expected_rp_id` in Auth Challenge / Upgrade
- **Spec Refs:** `SPEC-03 §5 (item 1)`, `SPEC-01 §4.1 (item 3b)`, `schemas/common.schema.json#/$defs/NameStr`
- **Adversarial Hypothesis:** `NameStr` (`^[a-z0-9][a-z0-9./_-]{0,254}$`) matches ANY lowercase bare DNS hostname (e.g., `"evil.other.com"` or `"app.example.com"`), because `/` is NOT required in `NameStr`! When `expected_rp_id = "example.com"` is configured on `verify_auth_challenge` / `verify_auth_upgrade`:
  1. If `service_id = "evil.other.com"` (incompatible foreign hostname without `https://`) fails the web-origin check against `example.com` and falls through to `is_valid_name_str(service_id)`, the verifier could silently derive `expected_hosts = {"example.com"}` and accept `clientData.origin = "https://example.com"` for an incompatible `service_id`!
  2. If `service_id = "app.example.com"` (bare subdomain hostname) is misclassified as a `NameStr` instead of a host origin, it could either falsely reject `"https://app.example.com"` or falsely admit `"https://example.com"`.

### H1.6 — SSRF & Locator URI Bypasses on Transport Endpoints, `magnet:`, `ipfs://`, `sftp://`, `seallink://`, and `nostr.relays`
- **Spec Refs:** `SPEC-01 §7 (Step 9b.2)`, `SPEC-03 §4`, `registry/locator-schemes.json`, `schemas/card.schema.json`, `schemas/manifest.schema.json`, `schemas/name-value.schema.json`
- **Adversarial Hypothesis:**
  1. `Card.transports[].address` and `TransportBindingSubject.endpoint` use raw `string` (not `LocatorUri` / `HttpsUri`). Attackers may smuggle non-`://` forbidden schemes (`javascript:alert(1)`, `data:text/html,...`, `file:/etc/passwd`), uppercase schemes (`HTTP://127.0.0.1`, `HTTPS://127.0.0.1`), or `https://example.com#frag` / `https://example.com?q=1` (missing `/`) / `ssh://user@127.0.0.1` past Step 9b.2.
  2. In `magnet:` locators, dot-splitting parameter keys may misparse `x.pe=127.0.0.1:80` or `x.pe.0=127.0.0.1:80` (splitting `"x.pe"` into base `"x"` instead of `"x.pe"`), miss bare keys without `=` (`&tr`), miss uppercase keys (`&TR=`), or mishandle `xt.0=` without bare `xt=`.
  3. In `LocatorUri`, opaque non-`//` variants of authority schemes (`https:127.0.0.1`, `wss:127.0.0.1`, `blossom:127.0.0.1/...`, `sftp:127.0.0.1/a`, `ipfs:Qm...`) match the second branch of `LocatorUri` regex at Step 8 and rely entirely on Step 9b.2 rejection.
  4. In `seallink://id/..` (note `id/..` matches `NameStr`!), `sftp://example.com/` (empty path), `ipfs://bafy.../%2E%2E/x` (uppercase percent-encoding), `nostr:` NIP-19 (non-zero Bech32 padding bits, Bech32m polymod, 2nd TLV-1 relay pointing to `wss://127.0.0.1`), and `NameValue.nostr.relays` under non-`_` keys (e.g., `nostr.relays["other"] = ["wss://127.0.0.1"]`), partial validation may permit SSRF or path traversal.

### H1.7 — Step 9b.3 (`WIRE_KEY`), Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED`), and Step 7b Coverage / Crash Gaps
- **Spec Refs:** `SPEC-01 §7 (Steps 7b, 9b.3, 9b.6)`
- **Adversarial Hypothesis:**
  1. Step 9b.3 (`WIRE_KEY`) or Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED`) may omit recursive validation of typed keys or `ScriptPolicy` objects in less common schema locations: `AuthChallenge`/`AuthUpgrade.payload.auth_pubkey`, `DeviceSignatureEntry.pk` (wrong length vs `policy.alg`), unused keys in `policy.pks`, `Grant.payload.delegate.{key, child_seal_key, notaries[].owner_policy, groups[].template.executor.key, groups[].template.recipient_rule, groups[].ranges[].{script_policy, stop_script_policy}}`, `Manifest.{service.receipt_key, providers[].transport_key, {cred,notary,release}.log.genesis_seal}`, `LogCheckpoint.{next_log_policy, handover_next_policy}`, `JournalEntry` (`log-head`, `session-state`), or `TransportBindingSubject.key_hex` (`x25519` low-order / non-canonical bit 255).
  2. Step 7b executes before Step 8 schema validation; submitting `seallink-journal-entry/1` with `kind: "nonce"` and non-object `body: "x"` (or `seallink-statement/1` with non-object `payload`) may trigger an unhandled exception instead of cleanly delegating to Step 8 (`WIRE_MEMBER`).

### H1.8 — Step 9a `webauthn-fido2` Module Gate Scope & Opaque-Map Exclusions
- **Spec Refs:** `SPEC-01 §7 (Step 9a)`, `CONFORMANCE.md §1.1`
- **Adversarial Hypothesis:**
  1. When `webauthn-fido2` is disabled, `min_presence: "up"` nested inside `seallink-grant/1` `delegate.groups[].template.recipient_rule` or `presence: "up"` inside `recipient(mode="group")` may escape Step 9a detection.
  2. Conversely, benign user-keyed opaque maps (`Credential.claims: {"presence": "up"}`, `ArtifactIdentity.params: {"alg": "fido2-es256"}`, `Capability.where: {"presence": {"eq": "up"}}`) may falsely trigger `ACTION_UNSUPPORTED` if Step 9a fails to skip all 7 enumerated opaque maps.

---

## Surface 2: Namecoin Consensus, Scripts, Custody Continuity & Tier-2 SPV

### H2.1 — Witness Profile `W` & Branch Attribution `CastToBool` Negative-Zero (`0x80`) & `> 520` B Selector Mishandling
- **Spec Refs:** `SPEC-02 §3.1`, `SPEC-02 §5.1`, `SPEC-02 §6.2`
- **Adversarial Hypothesis:** In Bitcoin/Namecoin Script, `CastToBool` evaluates `""`, `"00"`, `"80"`, and `"0080"` as `FALSE`, while `"01"`, `"8000"`, and `"0180"` evaluate as `TRUE`, and pushes `> 520` bytes are consensus-invalid. If Witness Profile `W` or branch classifiers (`single_use_1_of_2`, `arbiter_or_both`, `guardian_slot_pending`, `either_of_2`) use naive `bool(bytes)` or `any(b != 0)` or buggy `v[-1] == 0x80` logic (forgetting preceding non-zero bytes in `"0180"`), an attacker or miner can flip `issuer` vs `grantee` attribution on `single_use_1_of_2`, `arbiter` vs `both_together` on `0x08` contract termination, or `disposer`/`challenger` vs `guardian` on `0x0e` guardian activation.

### H2.2 — Witness Profile `W` Stack Layout on `both_of_2` `BranchKeySpec`, `NULLDUMMY`, & `guardian_slot_pending` `<D>`
- **Spec Refs:** `SPEC-02 §3.1`, `SPEC-02 §5.1`
- **Adversarial Hypothesis:**
  1. In `both_of_2(a, b)` with `BranchKeySpec`, `<clause_verify(a)> <clause(b)>` consumes `sigs_of(a)` from the top and `sigs_of(b)` from the bottom (`[...sigs_of(b), ...sigs_of(a), witnessScript]`). Witness Profile `W` may miscompute `NULLDUMMY` (`""`) indices when `a` and `b` have different `m` or mix single-key and multisig, or may accept non-empty `"00"` instead of strict `""` for `NULLDUMMY`, or accept extra unused DER signatures (`len(sigs) > m`).
  2. In `P2WSH` `<33B_pk> OP_CHECKSIG` or `guardian_slot_pending`, non-minimal `CScriptNum` `<D>` (e.g., `0x01 0x01` instead of `OP_1`), out-of-range `<D>` (`0` or `65536`), or invalid curve points embedded in `witnessScript` may bypass Witness Profile `W`.

### H2.3 — `0x0e` Stage-2 Guardian Activation Missing `version` / `sequence` or Premature Block Height
- **Spec Refs:** `SPEC-02 §3.4`, `SPEC-04 §3.4`, `conformance/schemas/chainview.schema.json`
- **Adversarial Hypothesis:** Both `ChainViewTx.version` and `ChainViewInput.sequence` are optional in `chainview.schema.json`. On a `0x0e` Stage-2 CSV activation transaction:
  1. Omitting `version` or `sequence` (or setting `version = 1`, bit 31 set `0x80000000`, bit 22 time-lock bit set `0x00400000`, or `(sequence & 0xffff) < delay_blocks`) might default permissively instead of failing closed.
  2. Even with valid `nVersion >= 2` and `sequence`, confirming `0x0e` at `h_act < h_app + delay_blocks` in a synthetic/compromised view may bypass delay enforcement if `h_act - h_app >= delay_blocks` is not checked alongside BIP-68 fields.

### H2.4 — `SLNK` Frames on `OP_NAME_FIRSTUPDATE`, Multi-Break Streaming `current_h_seg`, & `0x0b` vs `16,384` Historical Bound
- **Spec Refs:** `SPEC-02 §1.2`, `SPEC-02 §3.3 (SL-LDGR-007)`, `SPEC-02 §5.2`, `SPEC-05 §4.1`
- **Adversarial Hypothesis:**
  1. `SLNK` frames (`0x0b`, `0x13`, `0x15..0x1f`, malformed `SLNK`) placed on a self-funded `updates[0]` (`OP_NAME_FIRSTUPDATE`) may be skipped if name-history walkers only scan `updates[1:]` (`OP_NAME_UPDATE`).
  2. Across two custody breaks (`seg1` at `h=100`, valid `0x0b(h_c=110)` at `h=120`, `break1` at `h=150`, `break2` at `h=200`), a post-`break2` `0x0b(h_c=90)` (where `h_c < registration_height = 100 <= current_h_seg = 200`) MUST be strictly inert (NEVER refusing `CHAIN_FRAME_INVALID`), while the earlier valid `0x0b(h_c=110)` from `seg1` MUST NOT be retroactively erased by `break1`/`break2`.
  3. **Cross-spec `16,384` non-retroactive cliff:** When resolving a historical eternal credential at `at_height = 120` on an issuer whose total lineage has `> 16,384` updates (with `<= 16,384` updates `<= 120` and NO custody break), `resolve_name(..., at_height=120)` enforces `16,384` only up to `at_height`, whereas `0x0b` compromise scanning must inspect updates past `at_height` — potentially either failing closed with a retroactive `NAME_HISTORY_UNAVAILABLE` cliff or silently missing `0x0b` frames past entry `16,384`.

### H2.5 — Tier-2 SPV `CAuxPow::check` SegWit `parent_coinbase`, Negative/Overflow `nBits`, & Retarget Boundaries
- **Spec Refs:** `PROFILE-artifact-v1 §3.1`, `PROFILE-artifact-v1 §3.2`
- **Adversarial Hypothesis:**
  1. Real Bitcoin merge-mined blocks since 2017 use SegWit `parent_coinbase` transactions (`00 01` marker/flag + 32B witness reserved value). If Tier-2 AuxPoW computes `txid(parent_coinbase)` without stripping SegWit witness bytes, valid mainnet AuxPoW proofs will fail; conversely, if `parent_coinbase.vin` is empty or `aux_root_be` occurs before `0xfabe6d6d`, forgery may occur.
  2. Compact `nBits` decoding may accept negative mantissas (`0x1d800001`, bit `0x00800000` set) or overflowed `size > 34`, or miscompute the Namecoin mainnet `nBlocksBack = 2016` boundary (`H = 18144 -> 20160` where `nHeightFirst = H - 2017 = 18143 = B - 1`).
  3. Supplying a forged `updates[i].block_header_hex` that differs from `headers[updates[i].block_height].header_hex` (while matching `block_hash` only on `headers[]`) must fail closed `TICKET_PROOF_INVALID`.

### H2.6 — Tier-2 SPV `NameHistoryCursor` Pagination, Same-Block Ordering, & Historical `stop-at-h_seg`
- **Spec Refs:** `PROFILE-artifact-v1 §3`
- **Adversarial Hypothesis:**
  1. On continuation pages (`expected_cursor != None`), a malicious SPV server may attempt to spoof `page.next_cursor.{h_seg, last_tx_index, custody_broken, tip_value_validated}`, override `expected_cursor.owner_policy` via `cursor_owner_policy`, submit a `LegacyFirstUpdateProof` on Page 2+, submit a 0-progress 1-header bridge (`updates = [], len(headers) == 1`), or reorder two same-block updates across a page boundary (`updates[0].tx_index <= expected_cursor.last_tx_index`).
  2. When `at_height` is supplied and a custody break occurs at `h_seg == at_height` (NOT `< h_seg`), early `stop-at-h_seg` must NOT trigger; conversely when `at_height < h_seg`, stopping at `h_seg` must still validate `updates` / `headers` up to `h_seg` and preserve any valid `0x0b` emitted in the same block strictly before the custody-breaking `tx_index`.
  3. A `LegacyFirstUpdateProof` spending a native SegWit v0 `OP_NAME_NEW` prevout (stripping witness to bypass `SegWitNameUpdateProof`) must fail closed `TICKET_PROOF_INVALID`.

### H2.7 — `CNameScript` Consensus Raw Parse Mode vs SealLink Authoring Mode & Non-Owner Value Inertness
- **Spec Refs:** `SPEC-02 §3.2`, `SPEC-02 §3.3`, `PROFILE-artifact-v1 §3`
- **Adversarial Hypothesis:**
  1. Non-owner-authored updates (`owner_authored == false`) carrying non-UTF-8 bytes, `521..1023`-byte values, non-minimal pushes, or invalid JSON MUST remain completely inert (`{}`) with `history_truncated = false` in both Tier-1 and Tier-2 without poisoning earlier history or `0x0c` recovery.
  2. Consensus `CNameScript` parsers must reject `OP_1..OP_16` (`0x51..0x60`) pseudo-pushes as data pushes, exclude `P2A` (`51024e73`) and bare multisig outputs, and classify valid SegWit trailing scripts with value defects strictly by trailing script (never misclassifying them as `unsupported_script`).

---

## Surface 3: Origin Certificates & Guardianship State Machine (`SPEC-04`)

### H3.1 — `0x13 VOLUNTARY_REBIND` Pre-Activation Alien `link.origin` Gap `(h_13 + D, h_act)` & Dual-Origin Race
- **Spec Refs:** `SPEC-04 §2.2`, `SPEC-04 §6.1`
- **Adversarial Hypothesis:** Suppose clean name `B_2` receives concurrent `0x13` proposals from `origin_1` (maturing at `h = 200`) and `origin_2` (maturing at `h = 210`). Both check `B_2` free of `link.origin` across `[h_firstupdate, maturity)` and both promote to `(B_2, awaiting_activation = true)`. At `h = 220`, `B_2` writes `link.origin = origin_1` (activating `origin_1`). At `h = 230`, `B_2` writes `link.origin = origin_2`. Because `h = 220` lies strictly in the gap `(h_mat_2 = 210, h_act_2 = 230)` — after `origin_2`'s maturity and BEFORE `origin_2`'s Step-3 activation — if `SPEC-04 §6.1` only forbids alien `link.origin` *before maturity* and *after activation*, `origin_2` may unlawfully activate on a registration already claimed by `origin_1`, violating reverse uniqueness (`SL-ORIG-003` item 4).

### H3.2 — `0x13` `T_offer` Authorship/Rotation Bypasses, Post-Maturity Custody Break, & `B_2` JSON Field Spoofing
- **Spec Refs:** `SPEC-04 §6.1`
- **Adversarial Hypothesis:**
  1. A `T_offer` on `B_2` that is non-`SIGHASH_ALL`, an ownership transfer (`owner_authored == false`), creates a consent output locked to a script `!= compile(B_2.owner_policy_at_h_offer)`, or where `B_2` rotated `owner_policy` between `h_offer` and `h_13` (`h_offer < h_rot <= h_13`) must be inert / `aborted_b2_invalid`.
  2. If `B_2` suffers a non-`SIGHASH_ALL` custody break strictly AFTER maturity (`h_13 + D < h_break < h_act`) and the thief then performs a `SIGHASH_ALL` self-update writing `link.origin = origin_id`, `B_2` is no longer a clean owner-authored descendant policy and must NOT complete valid Step-3 activation / live admission.
  3. On final active `B_2` (`binding_mode = "voluntary"`) or final active `0x0c` `B_k` (`binding_mode = "recovery"`), tampering with off-chain JSON fields (`consent_outpoint`, `delay_blocks`, `supersedes_binding_id`, `seq`, `name`, `owner_policy`, `next_recovery_vout`, `next_recovery_policy`) while setting on-chain `cand_id = object_id(B_2)` (or `binding_id = object_id(B_k)`) must fail `ORIGIN_BINDING_INVALID`.

### H3.3 — State-4 Emancipation Pubkey Disjointness Bypass Across Superseded Childhood `0x0c` Bindings & `BranchKeySpec`
- **Spec Refs:** `SPEC-04 §5.1 (SL-ORIG-011)`
- **Adversarial Hypothesis:**
  1. If a minor's `B_1` (`intended_owner_policy = G1`) rotates to `G2`, then undergoes a childhood `0x0c` recovery to `B_2` (`G3`), colluding guardians at age 18 may attempt to emancipate via `capacity/1` or post-`T` `0x0c` to `G2` (a pre-trigger guardian key from superseded `B_1`). If the verifier only inspects `intended_owner_policy` and the *current* binding's updates (missing historical updates of superseded childhood bindings), `G2` escapes disjointness and bypasses `GUARDIAN_TRANSFER_PENDING`.
  2. Negated secp256k1 point reuse (`02X` -> `03X`) nested inside `BranchKeySpec` (`either_of_2`, `both_of_2`, `arbiter_or_both`, `multisig`) or a `capacity/1` handover transfer occurring strictly BEFORE `h_capacity_anchor` (`h_xfer < h_capacity_anchor`) may bypass State-4 authentication.

### H3.4 — Status-Spine One-Way Capacity Violation (Double `capacity/1` or `capacity/1` on Guardian-Less `person`/`agent`)
- **Spec Refs:** `SPEC-00 §1.1`, `SPEC-04 §2.1`, `SPEC-04 §4`, `SPEC-04 §5.1`
- **Adversarial Hypothesis:**
  1. Spending `status_seal` with a first `seallink-capacity/1` (entering State 4 with `K_adult`) and then spending `next_status_vout` with a **second** `seallink-capacity/1` naming a different `subject_new_owner_policy` MUST fail closed `ORIGIN_STATUS_INCOMPLETE` (never re-locking an emancipated adult or overwriting `subject_new_owner_policy`).
  2. Spending `status_seal` with `seallink-capacity/1` on a guardian-less `origin_class = "person"` or `"agent"` origin (no `guardian_policy`) MUST fail closed `ORIGIN_STATUS_INCOMPLETE` just like `origin_class = "organization"`.

### H3.5 — `0x10` Cancellation Lockout Boundaries & Adult-Privacy `majority_commitment` Disambiguation
- **Spec Refs:** `SPEC-04 §4`, `SPEC-04 §5.1`, `SPEC-04 §6`, `SPEC-04 §6.1`
- **Adversarial Hypothesis:**
  1. Same-block `h_cancel == h_emancipated` cancellation by a former guardian MUST NOT bypass State-3 lockout (`h_emancipated < h_cancel` strict inequality required).
  2. On a `person` origin with `majority_commitment` whose opening `opened_majority_unix` is withheld, if a historical `0x10` occurred during a `pending_rec` window BEFORE State-4 emancipation was established (even if `capacity/1` occurred later!), omitting `opened_majority_unix` MUST fail closed `ORIGIN_STATUS_INCOMPLETE` rather than admitting `B_1` or `B_2` split-brain.
  3. On a `0x13`-promoted `b2_reg` while `awaiting_activation == true`, broadcasting `0x10` on `b2_reg` against a rescuing `0x0c` MUST be strictly denied.

### H3.6 — `0x0f` Roster Transition Slot Duplication, Straddle Spends, `0x12` Replay, & Premature `0x0d`
- **Spec Refs:** `SPEC-04 §3.2`, `SPEC-04 §3.4`, `SPEC-04 §3.5`
- **Adversarial Hypothesis:**
  1. A `0x0f` roster transition citing the **same `active_outpoint`** in two `retain_active` slots (forging 2 slots from 1 active guardian) or the **same `vacant_outpoint`** in two `retain_vacant` slots, or supplying a mismatched `guardian_id` on `retain_active`, must fail closed.
  2. If a `retain_vacant` slot is spent via `0x0d` during `[h_roster(R+1), eff_h(R+1)]`, Revision `R+1` must mark that slot `contested_burned` rather than carrying forward a pending appointment across the roster boundary.
  3. Replaying `activation_mode = "initial"` (`0x12`) on a post-halt `vacant` slot at `revision == 1` must transition to `contested_burned`, and a premature `0x0d` at `h_app < eff_h(R)` must remain invalid even if `0x0e` confirms at `h_act >= eff_h(R)`.

### H3.7 — Historical Contract Ward Verification Poisoned by Tip-Level `guardian_slot` Closures or Post-`h_anchor` `0x0f`
- **Spec Refs:** `SPEC-04 §3.3`, `SPEC-04 §3.4`, `SPEC-05 §2.2`
- **Adversarial Hypothesis:** When verifying an already-anchored contract at historical `h_anchor` (`at_height = h_anchor`):
  1. If an approving guardian's slot was lawfully halted *after* `h_anchor` (recording a durable `guardian_slot` `SEAL_SPENT` closure in `FencedJournal` at tip), applying that tip-level journal closure during historical `at_height = h_anchor` evaluation would falsely invalidate a concluded contract (`GUARDIAN_INACTIVE`).
  2. If a `0x0f` roster transition confirmed at `h_roster <= h_anchor` with `eff_h(R+1) > h_anchor`, historical evaluation at `h_anchor` must evaluate strictly against Revision `R` (not `R+1`).

### H3.8 — `guardian_approvals[]` Extra-Slot Bypass, Cross-Slot Shared Signer Key, & `indefinite` Term on Human Minor
- **Spec Refs:** `SPEC-01 §4.2`, `SPEC-04 §3.1`, `SPEC-04 §3.3`, `SPEC-04 §4`
- **Adversarial Hypothesis:**
  1. Supplying `> required(E)` entries in `guardian_approvals[]` where the first `required(E)` slots are valid and an extra trailing slot is inactive, mismatched, or `0x0b`-broken must fail closed across all entries (Pass 1 before Pass 2).
  2. Two distinct guardian names sharing a single BIP-340 `link.grant` verifying key in `sigs[].pk` across two slots must refuse `GUARDIAN_INACTIVE`.
  3. Presenting `seallink-guardian/1` with `term = {"mode": "indefinite"}` for a human minor (`origin_class = "person"`) should be checked for consistency with `SPEC-04 §4` vs `schemas/guardian.schema.json` (potential Class II spec ambiguity).

---

## Surface 4: Contracts, Credentials, `0x14` Logs, SMT, RFC 9162 & Gatekeeper (`SPEC-05`, `PROFILE-artifact-v1`)

### H4.1 — Contract Party Key-Disjointness (`SPEC-05 §2.1` vs `§2.2`) & `verify_verdict` Ward-Guardian Moderator Collision
- **Spec Refs:** `SPEC-05 §2.1`, `SPEC-05 §2.2`, `SPEC-05 §2.3`, `SPEC-05 §3`
- **Adversarial Hypothesis:**
  1. `SPEC-05 §2.1` forbids *key-only* parties from sharing `signing_policy.pks` with another party, while `SPEC-05 §2.2` forbids *all* parties carrying `signing_policy` (including two named parties!) from sharing `signing_policy.pks`. Testing two named parties sharing one `signing_policy.pks` key checks for Class I/II divergence.
  2. In `verify_verdict` (`SPEC-05 §3`), `contract.moderation.moderator_key` is checked for disjointness from `parties[].signing_policy.pks`, but if a contract includes a `ward_origin_id` party (no `signing_policy`), a ward's active/historical guardian `link.grant` key (or emancipated adult key) used as `moderator_key` may bypass disjointness in `verify_verdict` (unlike `verify_termination`).

### H4.2 — Framework Contract `config_sha256` Bypass & Anchored `0x01`/`0x02` Assent Anchor Witness `W` Gap
- **Spec Refs:** `SPEC-05 §2.1`, `SPEC-05 §2.2`, `SPEC-06 §4 (Step 8)`, `SPEC-06 §5`
- **Adversarial Hypothesis:**
  1. If a framework contract `F` declares `config_sha256 = H1` while child contract `C` omits `config_sha256`, verifying a grant bound to `C` (in `admit_and_reserve`, `verify_bearer_session`, or `verify_federation_disclosure`) with wrong or omitted `runtime_config_sha256` may bypass `F.config_sha256` if `require_runtime_config` is only triggered by `C.config_sha256`.
  2. On anchored contracts (`0x07` or sealed grant `0x01`/`0x02`), if a party's `0x01`/`0x02` assent anchor transaction violates Witness Profile `W` (e.g., non-`SIGHASH_ALL`, non-SegWit input, or missing prevout) or lacks active-chain `blocks[block_hash] == confirmed_height`, `verify_assent` / `verify_contract_assents` may accept an unauthentic assent anchor.

### H4.3 — `0x08` `verify_termination` `spend_txid` Branch Mismatch, Non-Zero `vin`, & State-4 `0x13` Emancipated Party
- **Spec Refs:** `SPEC-05 §2.3`, `SPEC-04 §6.1`
- **Adversarial Hypothesis:**
  1. On `arbiter_or_both` contract seals, spending via branch `0` (`arbiter`, selector `""` or negative zero `"80"`) while `seallink-termination/1` declares `termination_branch = "both_together"` (or vice versa), or spending `contract.seal` at `inputs[1]` while `inputs[0]` is a decoy UTXO, or presenting an unconfirmed mempool `spend_txid`, may bypass branch attribution in `verify_termination`.
  2. When a `ward_origin_id` contract party has emancipated to State 4 and migrated via `0x13` onto `B_2` whose `link.grant` later suffered a `0x0b` break, `verify_termination` must check `0x0b` and durable `CRED_ISSUER_CLOSED` on `B_2`.

### H4.4 — RFC 9162 §2.1.3 Audit Path & §2.1.4.2 Consistency Proof Edge Cases
- **Spec Refs:** `SPEC-05 §6 (item 2)`
- **Adversarial Hypothesis:**
  1. In RFC 9162 §2.1.3 (`CheckpointsInclusionProof`) and §2.1.4.2 (`Rfc9162ConsistencyProof`), edge cases such as right-edge leaves in non-power-of-two trees (`idx = 2, n = 3`; `idx = 4, n = 5`), trailing unconsumed hashes (`sn == 0` with extra elements), `first == 0`, `first > second`, empty `hashes: []` when `first < second`, or `first == second` with non-empty `hashes` may fail to reject forged proofs or reject valid proofs.
  2. Presenting a superfluous `head_consistency_proof` / `reorg_prev_consistency_proof` when `prev_head.max_seq == 1` or on a tracked-peaks consecutive `seq == prev_head.max_seq + 1` advance MUST refuse `CHAIN_FRAME_INVALID` (`TICKET_PROOF_INVALID` in Gatekeeper tickets) rather than being silently ignored.

### H4.5 — `TrustedEpochAnchor` (`TEA`) Historical Same-Epoch Post-Handover & Pre-TEA Epoch Gaps
- **Spec Refs:** `SPEC-05 §6 (item 1)`
- **Adversarial Hypothesis:**
  1. **Post-TEA Handover Historical Item Breakage/Bypass:** Suppose `TEA` pins a non-terminal checkpoint on `L1` (`seq = 10, terminal = false`), `L1` later terminates at `seq = 12` and hands over to `L2`, and `head_checkpoint` is on `L2` (`seq = 3`) with `predecessor_chain = [L1(seq=12)]`. Verifying a historical `LogCtx.checkpoint` item from `L1` at `seq = 5 <= TEA.seq = 10` cannot prove inclusion into `head_checkpoint.checkpoints_root` (`L2`) and `TEA` is not terminal — it must prove inclusion into `L1(seq=12).checkpoints_root` without failing against `TEA`! Similarly, when `TEA` is terminal (`L1, seq = 10`), a historical item at exact `seq == 10` cannot be in `anchor.checkpoints_root` (which covers `1..9`) and must match `anchor` directly.
  2. **Pre-TEA Epoch `cp_item` Authentication:** For a historical item `cp_item` in an earlier pre-TEA epoch (`cp_item.log_id ∈ anchor.ancestor_log_ids`), omitting `compute_log_id`, `seq <= 4096`, `issuer.(name, registration) == anchor`, `role == expected_role`, `h_item <= h_head`, or full `0x14` UTXO spine validation back to `cp_item.genesis_seal_outpoint` would allow forging pre-TEA historical credentials/notarizations/releases.

### H4.6 — `TrustedEpochAnchor` Orphaned `prev_head` Interaction & Non-Power-of-Two `TEA.seq + 1` Forgery
- **Spec Refs:** `SPEC-05 §6 (item 1 & item 2)`
- **Adversarial Hypothesis:**
  1. When `TEA` has `terminal == false` and `popcount(TEA.seq - 1) > 1` (e.g., `TEA.seq = 4`, `TEA.seq - 1 = 3`), a dishonest log operator publishing `seq = 5` (`TEA.seq + 1`) with matching `prev_checkpoint_id` but rewritten `checkpoints_root` MUST be blocked by requiring both `head_inclusion_proof` and `head_consistency_proof`.
  2. When a persisted `journal.log_heads[log_id]` exists with `max_seq > TEA.seq` AND its `block_hash` was orphaned by a chain reorg, the verifier must neither stop the UTXO walk at the orphaned `prev_head` nor waive consistency checks against `TEA` / `reorg_prev_*`.

### H4.7 — `0x0b(role="log_seal")` `log_root_height` Warm-Handover Propagation & Frozen-Head Stale Replay
- **Spec Refs:** `SPEC-05 §4.1`, `SPEC-05 §6 (items 1, 2)`
- **Adversarial Hypothesis:**
  1. When root log `L_0` (`h_cp1 = 100`) hands over to `L_1` (`h(L_1, seq=1) = 600`) after a custody break at `h_seg = 500`, warm `FencedJournal` handover verification MUST propagate `L_1.log_root_height = 100` (from `L_0`), NOT `600`; otherwise a post-break thief issuing `0x0b(log_seal, h_c=550, log_id=L_1)` causes warm-vs-cold divergence and freezes `L_1` on warm verifiers. Conversely, a post-break thief launching brand-new `L_thief` at `h_cp1 = 600` using a pre-theft UTXO funded at `h = 50` must get `log_root_height = 600 >= 500` so post-break `0x0b(log_seal)` freezes it.
  2. Under a `0x0b(log_seal, h_c)` EOL-equivalent frozen head, presenting an older checkpoint `cp_stale` whose `(cp_stale, 1)` was spent at `h_spend < h_c` (before the freeze!) or is `absent_from_utxo` without a known spending tx in `chain.txs` MUST refuse `CHAIN_FRAME_INVALID` (preventing stale-head rollback after freeze).

### H4.8 — Mode 4 `seallink-log-fraud/1` False-Positive Honest-Log Framing Attacks (CRITICAL)
- **Spec Refs:** `SPEC-05 §6 (item 4.3)`, `schemas/log.schema.json#/$defs/LogFraudProof`
- **Adversarial Hypothesis:** Because `seallink-log-fraud/1` is unsigned and publicly submittable, ANY false-positive conviction permanently kills an honest log (`LOG_COMPROMISED` = 100% `CLOSE`):
  1. **Genesis Mode 4 (`cp_prev` omitted) on `cp_next.seq >= 2`:** `schemas/log.schema.json` does NOT restrict `cp_next.payload.seq == 1` when `cp_prev` is omitted! If `verify_log_fraud` runs genesis checks (`checkpoints_root == EMPTY`, `cumulative_entries_count == batch_count`) on a `cp_next` with `seq >= 2` without first requiring `cp_next.payload.seq == 1`, any attacker can permanently frame ANY honest `seq >= 2` log!
  2. **Handover `cp_next_raw_hex` on Lawful `L2` `seq == 1`:** Submitting `cp_prev = L1_terminal (handover)` + `cp_next_raw_hex = raw_bytes(lawful L2 seq=1)` with `fraud.log_id = L2` MUST recognize `L2` as a 100% lawful handover successor and refuse `CHAIN_FRAME_INVALID` (NOT trigger Mode 4a `cp_prev.terminal == true` -> `LOG_COMPROMISED`!).
  3. **Invalid `peaks[]` or Malformed Presenter `origin_bundle`:** Submitting a valid `cp_prev -> cp_next` pair with bogus `peaks[]` (not bagging to `cp_prev.checkpoints_root`) or an invalid/tampered `origin_bundle` MUST refuse non-closing (`CHAIN_FRAME_INVALID` / `ORIGIN_UNVERIFIED`) with ZERO journal closure.

### H4.9 — Mode 2 & Mode 3 `seallink-log-fraud/1` Edge Cases (Missing `rec_b`, Wrong Key/Chain, Cross-Handover `delta`, & `0x0b` Back-Date Guard)
- **Spec Refs:** `SPEC-05 §6 (items 4.1, 4.2)`
- **Adversarial Hypothesis:**
  1. In Mode 2 (`revocation_omission`), submitting `smt_proof.state == "included"` while omitting BOTH `rec_b` and `rec_b_raw_hex` must refuse `CHAIN_FRAME_INVALID` (not convict). Submitting a valid `rec_b` with `rec_b.state_seq > revocation.state_seq` but mismatched `denial_key`, `network`, or `genesis` must convict `LOG_COMPROMISED`.
  2. In Mode 3 (`illegal_reversion`), submitting `seq_a > seq_b` or unchanged leaf `content_addr(rec_b) == content_addr(rec_a)` must refuse `CHAIN_FRAME_INVALID`; across multi-hop handovers with a 1-checkpoint terminal epoch `M` (`tail_seq = 1`), `delta` must add `M.tail_seq - 1 = 0` (not `1`).
  3. Under the Mode 2c/3 `0x0b(role)` back-date guard, an emergency `0x0b(role)` confirmed at `inclusion_height >= h_intro` (same block or later) MUST NEVER frame an honest log; when `rec_b_inclusion` is omitted, `0x0b` must only count as conclusive for heights `h_cand` where `inclusion_height < h_cand`.

### H4.10 — Gatekeeper `seallink-ticket/1` Policy & Gossip Bypasses
- **Spec Refs:** `PROFILE-artifact-v1 §2`
- **Adversarial Hypothesis:**
  1. **Global Longest-Prefix & Optional Release:** An issuer authorized for `"org.example/"` signing `"org.example/sub/app"` when another issuer owns `"org.example/sub/"` (or an equal-length tie between two distinct `issuer_pin`s) must refuse `ARTIFACT_POLICY_DENIED`. When `require_release == false` and the ticket still presents an untrusted/revoked `release`, it must NOT be silently skipped.
  2. **Provisional Gossip Deny-Wins:** A live-signed `seallink-log-revocation/1` from an *absent* trusted notary in `standard` mode, OR scoped to the immediate handover successor `L1` of a terminal handover `head_checkpoint`/`TEA`, must refuse `ARTIFACT_POLICY_DENIED` with **zero `FencedJournal.log-head` writes**.
  3. **Quorum & Global Deny-Wins:** A single trusted notarization repeating the same `claim_id` with `"pass"` twice must count as at most 1 vote toward `quorum_m`. A verified `"fail"` verdict or `LOG_COMPROMISED` on entry #2 must NOT be masked by a non-veto error (`CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_TX_CONSTRUCTION`) on entry #1.

---

## Surface 5: Grants, Delegation, `FencedJournal`, Optional Modules & Supply-Chain Gate (`SPEC-06`, `SPEC-07`, `CONFORMANCE.md`)

### H5.1 — Depth-2 R8.5 Whole-Parent & Contract Pool Conservation, `direct_cap == 0`, & `uint32` `vout` Overflows
- **Spec Refs:** `SPEC-05 §2.1`, `SPEC-06 §2.2`, `SPEC-06 §3`
- **Adversarial Hypothesis:**
  1. On a contract-bound root grant with `delegate`, setting `delegate.pools` `pool_max > contract_cap` (while `sum(rows * cap) <= pool_max`) must refuse `CONTRACT_TERMS_MISMATCH`.
  2. When a delegating root grant is invoked directly at depth 1 with `pool_max == root_cap` (`direct_cap == 0`), a `1`-cost action (`mail/send`) must refuse `QUOTA_EXCEEDED`, while a `0`-cost emergency `agent/session` `op = "halt"` should remain admissible (or check exact boundary).
  3. In R8.6 / Step 10c, `seal.vout == 0xFFFFFFFF` (`seal.vout + 1 == 2^32`) or `first + count > 2^32` / `stop_first + count > 2^32` must fail closed (`GRANT_ROW_INVALID` / `CHAIN_TX_CONSTRUCTION`) rather than computing an out-of-range 33-bit vout.

### H5.2 — Depth-2 `member_class` `MemberEntryProof` Verification & Bearer-Session `member_entry_seal` Persistence
- **Spec Refs:** `SPEC-06 §3 (item 3)`, `SPEC-06 §5 (items 1, 2)`
- **Adversarial Hypothesis:**
  1. In depth-2 `recipient_rule.mode == "member_class"`, presenting a `MemberEntryProof` for a different member name/registration, from an unpinned operator, from a ward or `SUBJECT_ENDED` operator, or with a spent `MemberEntry.seal` must fail closed (`GRANT_CHILD_WIDER` / `SEAL_SPENT` / `SUBJECT_ENDED`). Comparing `MemberEntry.owner_policy` by raw dict equality instead of compiled `scriptPubKey` equality could diverge on `multisig(1,[a,b])` vs `either_of_2(a,b)`.
  2. Opening a bearer session (`op = "open"`) on a depth-2 `member_class` grant must persist `member_entry_seal` so spending `member_entry_seal` immediately invalidates subsequent `verify_bearer_session` and `op = "extend"` calls.

### H5.3 — `window_only` Overrides, Constraint `bool`-vs-`int` Confusion, & Unconditional Host Payload/Path Bindings
- **Spec Refs:** `SPEC-01 §6.2`, `SPEC-06 §1.4`, `SPEC-06 §4`, `SPEC-06 §5`, `PROFILE-mail-v1 §4.1`, `PROFILE-agent-v1 §4, §6`
- **Adversarial Hypothesis:**
  1. `registry/actions.json` `require_seal = true` must unconditionally override local `executor_cfg` `window_only` opt-in (`GRANT_SEAL_REQUIRED`). On `window_only` `agent/brief`, `not_before_height - recent_block_height > 432` must refuse `CHAIN_RECENCY_INVALID` and `not_after_height > issuer_name_expiry` must refuse `GRANT_WINDOW_CLOSED`.
  2. In Python implementations of `where` predicates (`eq`, `in`, `not_in`, `range`), `isinstance(True, int)` can confuse `True`/`False` with `1`/`0` on custom actions.
  3. Across BOTH `admit_and_reserve` and `verify_bearer_session`: (a) omitting mandatory raw payload bytes (`raw_body_bytes` on `mail/send`, `raw_brief_bytes` on `agent/brief`, `raw_input_bytes` on `agent/tool`, `raw_message_bytes` on `agent/guardian-message`) or `executed_resource_path` (when `arguments.resource_path` is present on `agent/tool`) must fail closed `INVOKE_CONSTRAINT_FAILED`; (b) on `mail/read` with empty `where: {}`, supplying a forged `arguments.folder != actual_message_meta.folder` must still refuse `INVOKE_CONSTRAINT_FAILED`; (c) on `agent/session` `op ∈ {"checkpoint", "halt"}`, mismatched `arguments.config_sha256` or `runtime_config_sha256` must refuse `CONTRACT_CONFIG_MISMATCH`.

### H5.4 — Bearer Sessions `session.quotas` Window Swap, Multi-Capability Backtracking Leaks, & Token Reuse
- **Spec Refs:** `SPEC-06 §4 (Step 11d)`, `SPEC-06 §5`
- **Adversarial Hypothesis:**
  1. Opening a bearer session with `session.quotas` using a different `window` (e.g., `blocks:10`) than the backing grant's `term` quota (or swapping windows on `op = "extend"`) may bypass ceiling enforcement or miscompute debits.
  2. Multi-capability backtracking across `grant.capabilities[]` on `QUOTA_EXCEEDED` must not leak partial quota debits or `seconds:*` watermarks from the failed capability, must match the right depth-2 parent template capability, and must NOT swallow `QUOTA_CLOCK_REGRESSION`.
  3. Reusing a `bearer_token` (`token_sha256`) from an expired-but-unclosed, closed, or superseded session on a new `op = "open"` or `op = "extend"` must refuse `SESSION_INVALID` with zero journal/manifest-head writes.

### H5.5 — `FencedJournal` Crash Recovery, `Pending` Catch-Up, `recovery` Reservation Burn, & `single_use` Cutoff
- **Spec Refs:** `SPEC-06 §6 (SL-GRNT-014)`
- **Adversarial Hypothesis:**
  1. Under `Pending` 1-entry witness catch-up (`store.pos == witness.pos + 1`), if `write_token` is fenced (`write_token_active == false`), `check_continuity()` MUST refuse `JOURNAL_FENCED` without advancing the witness; if `store.pos == witness.pos + 2` or `entries[-1].prev_commitment != witness.commitment`, it MUST refuse `JOURNAL_LOST`.
  2. After `append("recovery", ...)` (and after `replay_persisted_entries` restart), any pre-fencing unsettled reservation must be forcibly moved to `terminal_invocations` so `commit_result(outcome="refused", released>0)` refuses `INVOKE_REPLAY` rather than refunding burned quota.
  3. A `single_use` `0x11` spend confirmed at `use_tx_height <= recovery_boundary_height` carrying a pre-signed invocation with future `iat >= recovery_boundary_header_time` MUST still be rejected as already consumed (`SEAL_SPENT` / `INVOKE_REPLAY`).
  4. Repeated `recovery` or `boundary` entries with lower `boundary_height` or `boundary_header_time` must never regress established cutoffs (`max(existing, new)`).

### H5.6 — Universal Zero-Pre-Auth Journal Mutation Violations Across All 18 Verifier Entrypoints (HIGH PRIORITY)
- **Spec Refs:** `SPEC-06 §6 (item 1)`, `SPEC-03 §3.1, §3.2, §5, §6`, `SPEC-07 §3`
- **Adversarial Hypothesis:** An unauthenticated caller submitting forged signatures, wrong `trust_root_pin`, or wrong `role_policy` while referencing real spent seals, ended origins, halted guardian slots, `0x0b` breaks, or fresh manifests/log heads may trigger premature `FencedJournal` / CAS writes (enabling CAS sequence exhaustion or premature closure poisoning):
  - **Specific prime suspect:** In `admit_and_reserve` (`SPEC-06 §4`), Step 7b (`verify_origin` — walking `status_seal` and guardian slots) executes *before* Step 7c (verifying `root_grant` was actually signed by the issuer's `link.grant`!). An attacker forging a root grant for an origin-certified actor and signing the invocation with their own attacker recipient key passes Step 5.5 and reaches Step 7b before root-grant authentication!
  - Same zero-pre-auth mutation audit across `verify_set_entry`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_credential`, `verify_notary_act`, `verify_release`, `verify_log_checkpoint`, `verify_log_fraud`, `verify_session_open`, `verify_migration`, `verify_federation_disclosure`, and `verify_artifact_ticket`.

### H5.7 — `statement-head` Per-Class vs Cross-Class Anti-Rollback Bypass & Restart Replay
- **Spec Refs:** `SPEC-03 §3.1`, `SPEC-06 §6`
- **Adversarial Hypothesis:** After owner `role` publishes `R1` (`seq = 5`), a legitimate L2 `device` publishes `D1` (`seq = 6`, advancing `latest = (6, D1)` while `prev_role = (5, R1)`). Replaying old `R1` (`role, seq = 5`) satisfies `seq >= prev_role_seq (5)`; if equal-`seq` comparison checks `statement_id == prev_role_id` (instead of `latest_id`) or only checks `latest_id` when `seq == latest_seq`, old `R1` rolls back newer `D1`! Similarly, after `D_max` (`device, seq = 2^53 - 1`) is superseded by owner `role` `R2` (`seq = 2`), replaying `D_max` must refuse `MANIFEST_ROLLBACK` both before and after `replay_persisted_entries` restart.

### H5.8 — `service-migration` Secret-Path Normalization, `source_journal_pos == 0` Replay, & `fencing_statement_id` Equivocation
- **Spec Refs:** `SPEC-07 §2.1`, `SPEC-07 §2.2`, `schemas/invocation.schema.json`, `schemas/manifest.schema.json`
- **Adversarial Hypothesis:**
  1. **Secret-Path Filter Gaps:** `SPEC-07 §2.1` trims leading/trailing ASCII space/tab on the *whole* path, then splits on `/` and strips *trailing* dots/spaces per segment — potentially letting **leading space/tab on an inner segment** (e.g., `"mail/ .env"`, `"mail/ secrets/a.txt"`, `"mail/ id_rsa"`) or backslash traversal (`"mail\\..\\secrets\\a.txt"`) bypass the secret-exclusion filter!
  2. **Falsy-Zero Watermark Bug:** If a first completed migration records `source_journal_pos == 0`, a second migration with `source_journal_pos == 0` may bypass `<= prev_source_journal_pos` if Python checks `if prev_pos:` instead of `if prev_pos is not None:`.
  3. **Activation Proof Gaps:** Substituting a different source-signed `migration-fence` (violating `migration-accept.subject.fencing_statement_id`), presenting a mempool-only or `absent_from_utxo` `predecessor_grant_seals[]` spend, signing `migration-accept` with `dest_executor`'s `link.grant` instead of `service.receipt_key`, or presenting a ward `holder_assent` with `event_class = "contract_assent"` instead of `"custody_change"` must refuse fail-closed.

### H5.9 — `federated-screening` Policy Gaps & `policy-apply` / `root-cancel` / `root-rotate` Seams
- **Spec Refs:** `SPEC-07 §3`, `SPEC-03 §6`
- **Adversarial Hypothesis:**
  1. In `verify_federation_disclosure`, check Phase 1/2 enforcement of: `single_use` ban, multi-capability grants where only cap 0 has quotas, ward recipient in Phase 2, omitted `runtime_config_sha256` on a contract declaring `config_sha256`, `approve-pii-disclosure` nonce replay, and `route_hops` length/actor check.
  2. In `root-cancel` (`SPEC-03 §6` item 3), verify the rotated-`link.grant` fallback activates *strictly* when old `pinned_grant_policy` was invalidated by `0x0b(role="grant")` / durable `CRED_ISSUER_CLOSED` (never on ordinary rotation), refuses if the rotated key is also `0x0b`-broken, and rejects `root-rotate` under a `0x0b`-broken old `pinned_grant_policy`.
  3. In `policy-apply`, verify paired `config-section` statement undergoes full `verify_statement` (including `ceiling == 2`, expiry, `statement-head` anti-rollback, and spent device seal).

### H5.10 — `verify_rc1_gate.py` & Supply-Chain `rcN -> v1.0.0` Promotion Gate Bypasses
- **Spec Refs:** `CONFORMANCE.md §4`, `CONFORMANCE.md §4.1`, `conformance/schemas/independent-verification.schema.json`
- **Adversarial Hypothesis:**
  1. **Cross-Key-Type SSH Alias:** Supplying the same underlying 32-byte Ed25519 or P-256 public key material under `ssh-ed25519` vs `sk-ssh-ed25519@openssh.com` (or `ecdsa-sha2-nistp256` vs `sk-ecdsa-sha2-nistp256@openssh.com`) across Go, Rust, and `ALLOWED_SIGNERS` may bypass distinct-key enforcement if only raw SSH wire blobs are compared instead of extracted cryptographic key material.
  2. **Normalization / Regex & Armor Injection:** Unescaped regex `.` in `<bare>` version replacement during `normative_content_sha256` computation, trailing data or multiple armor blocks in `attestation_sig`, or non-canonical signer lines (`\r`, `\v`, wildcards, `cert-authority`, quoted option decoys) may allow attestation forgery or covert edits during `rcN -> v1.0.0` promotion.
  3. **Promotion Scope Gaps:** During `--promoted-from`, mutating files outside the 41 normative files and tracked `tools/*.py` — such as `tools/requirements-ci.txt`, `conformance/implementer-signers`, `conformance/floor.json`, symlinks, or executable mode bits (`0o100755` vs `0o100644`) — or presenting mismatched `repo_commit` / `total_cases` / `live_traces_sha256` may slip past promotion verification.
