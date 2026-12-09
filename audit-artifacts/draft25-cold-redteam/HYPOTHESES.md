# Phase 1 — Blind Spec-Only Threat Model & Attack Hypotheses (`v1.0.0-draft.25`)

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.25` (`c18fb6a2e79845b2a6e60fe7b95ec7bc87451548`)
- **Target Commit:** `93eb5971579f5acc0088fda1f06384f96fe53363` (tree `a974ab2ebef14acd141e7d84697e9a1edb97a81c`)
- **Audit Mode:** Cold-Start Phase 1 (Spec-Only Blind Threat Modeling)
- **Strict Anti-Anchoring Attestation:** Derived **exclusively** from the normative specification corpus (`spec/SPEC-00..07`, `profiles/PROFILE-{agent,artifact,mail}-v1.md`, `schemas/*.schema.json`, `registry/*.json`, `conformance/schemas/*.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`). Zero files in `tools/`, `CHANGELOG.md`, `decisions/`, `git log`, `git diff`, or other `audit/*` branches were read or inspected prior to committing this document.

---

## Hypothesis Summary Index

| ID | Surface | Target Mechanism / Seam | Primary Risk Class |
| --- | --- | --- | --- |
| `H1-01` | 1: Wire & Crypto | Restricted JCS `SL-WIRE-005` `ClauseObject` nested `\n` smuggling & UTF-16 code-unit sort divergence | Wire Canonicality / Refusal Divergence |
| `H1-02` | 1: Wire & Crypto | Raw-token malformed-number & surrogate-preserving precedence (`SPEC-01 §7` Steps 2c–4d) | Parser Divergence / DoS |
| `H1-03` | 1: Wire & Crypto | Cryptographic signature & curve-point edge cases (`bip340`, `p256` low-S, `ed25519` small-order `A`/`R` & non-canonical `y`/`-0`, `ssh-ed25519`, `x25519`) | Signature Forgery / Key Malleability |
| `H1-04` | 1: Wire & Crypto | `webauthn-fido2` RFC 8949 CBOR extensions (cross-type numeric dup keys, huge bignum float overflow, non-bstr Tag 2/3, non-shortest floats, MT 6 depth) & I-JSON edge cases | FIDO2 Bypass / Verifier Crash / Divergence |
| `H1-05` | 1: Wire & Crypto | `webauthn-fido2` `rp_id`, default `{expected_rp_id}` `expected_hosts`, `allow_localhost_fido2` port/scheme confusion, namespace-only `service_id`, and cross-entrypoint propagation | Cross-Origin / Subdomain WebAuthn Replay |
| `H1-06` | 1: Wire & Crypto | Transport endpoints & SSRF locators: colon-bearing bare non-public hosts (`localhost:80/x`, `fe80::1`, `fc00::1`) falling into opaque `<scheme>:<opaque>`, uppercase `Card.transports[].transport`, `ipfs://` CIDv1 pad-bits/varints, NIP-19/magnet/IPv6 edge cases | SSRF / Spec-Code Parser Bypass |
| `H1-07` | 1: Wire & Crypto | `nostr.names.*` on-curve enforcement & `SL-IDEN-003` dormant `{"p": H}` / `H_policy(owner_policy, m')` x-only re-sort across `BranchKeySpec` & Tier-1/Tier-2 | Key-Role Separation Bypass |
| `H1-08` | 1: Wire & Crypto | Constraint Algebra (`SPEC-01 §6.2`) Python `bool`-is-`int` coercion (`True`/`False` vs `uint53`/`uint64_str`), non-`uint53` negative ints in `not_in`, invalid operand forms | Authorization Constraint Bypass |
| `H2-01` | 2: Ledger & Names | `ScriptPolicy` `either_of_2(2-of-2, b)` collision & Witness Profile `W` (`CastToBool`, >520B selectors, `NULLDUMMY`, extra witness items, high-S DER, `P2A` input, unconfirmed/non-causal prevout) | Witness Construction / Script Ambiguity |
| `H2-02` | 2: Ledger & Names | Custody continuity, `stop-at-h_seg` on `unsupported_script`/P2PKH transfer, `_scan_confirmed_0x0b_breaks`, and missing/mismatched `prev_input` on post-`at_height` updates | Eternal Credential Bricking / Hidden `0x0b` |
| `H2-03` | 2: Ledger & Names | `resolve_role_policy` `has_baseline` / `recent_block_height` edge cases (`K1 -> K2 -> K1` when `link.grant` absent at `recent_block`, or `K2 -> K1` after `recent_block`) & mempool acceleration | Revoked Grant Resurrection |
| `H2-04` | 2: Ledger & Names | `ChainView` observation invariants (`blocks` non-1-to-1, `block_times` non-monotonic, `rebracket_tip` under `require_observation_bracket=False`, non-`regtest` custom profile `clock_source`, signed `tip_age` clamp) | Stale/Forged Chain Acceptance |
| `H2-05` | 2: Ledger & Names | Tier-2 SPV `at_height` historical snapshot validation (`tip_value_validated` at `at_height` vs tip, tip-expiry falsely rejecting live `at_height`, post-`at_height` `0x15`/malformed `SLNK`, `stop-at-h_seg`, `next_cursor.at_height_snapshot` spoofing) | Historical SPV Bypass or Bricking |
| `H2-06` | 2: Ledger & Names | Tier-2 SPV `NameHistoryCursor.last_block_hash` on header-only/empty continuations, `compact_to_target` overflow/sign-bit/zero, `B >= 18144` retarget boundary, SegWit AuxPoW `parent_coinbase_hex`, `LegacyFirstUpdateProof` witness-strip guard | PoW / Header Chain Forgery |
| `H3-01` | 3: Origin & Guardians | `0x0c` recovery & `16,384`-entry anti-brick rules: post-`h_promo` spam on `B_1` forfeiting a pre-cap `0x10` cancel, over-cap `0x0c` target `B_2` handling, `unknown_unspent_spk` target publishing `link.*`/`nostr` | Identity Hijack / Bricking |
| `H3-02` | 3: Origin & Guardians | `0x12`/`0x0d`/`0x0e`/`0x0f` guardian activation, `0x0e` `nVersion`/`sequence` bypass, `link.grant` pubkey overlap across approving slots (Pass 1 vs Pass 2), `zero_authority` tenure continuation, and `disposer`/`arbiter`/`challenger` x-coord disjointness | Guardian Quorum Forgery / Slot Burn |
| `H3-03` | 3: Origin & Guardians | Durable `guardian_slot` `SEAL_SPENT` closures across `0x0f` `retain_active` when `observed_height` is omitted (`None`), evicted halt vs confirmed post-`eff_h` halt, and slot renumbering | Halted Guardian Resurrection / Crash |
| `H3-04` | 3: Origin & Guardians | `0x13` voluntary rebind: `B_2` `history_truncated` during `awaiting_activation` / pending `0x0c`, `first_error_height >= cutoff` exact boundary, open-gap `(h_13 + D, h_act)` alien `link.origin`, same-block Step-3 / handover ordering, 16-abort DoS cap & reset | Unauthorized Rebind / Recovery Bricking |
| `H3-05` | 3: Origin & Guardians | State-4 emancipation: `F-16` unknown pre-trigger SPK fail-closed, `02X`/`03X` negated-point reuse, same-block `h_cancel == h_emancipated` former-guardian `0x10`, `W1 -> W2` pre-majority rotation, withheld `majority_unix` with historical `0x10` | Emancipation Forgery / Split-Brain |
| `H4-01` | 4: Contracts & Logs | Contract arbiter/moderator disjointness against ward active & historical guardians, emancipated wards, and undisclosed hashed `{"p": H}` `link.grant`; duplicate `party_id` / ward+autonomous same `(name, registration)`; `ClauseObject` duplicate quotas | Arbiter / Moderator Collusion |
| `H4-02` | 4: Contracts & Logs | `0x03` verdict anchor (active-chain `blocks[]` & Profile `W`), `0x08` termination seal-spend (creation Profile `W`, witness branch match, retired named-party key rejection), and symmetric `0x01`/`0x02` assent anchoring + framework `config_sha256` | Forged Termination / Backdated Assent |
| `H4-03` | 4: Contracts & Logs | `0x14` pre-TEA `predecessor_terminal_denials_root` (required at non-root `seq >= 2`, forbidden elsewhere) & `TEA.log_root_height` freeze scoping on pre-TEA items | Shadow-Epoch Forgery / Incorrect Freeze |
| `H4-04` | 4: Contracts & Logs | `0x14` `L_0 seq == 1` reorg to a different block height vs preserved `log_root_height` (self-brick / cold-warm split-brain) & persisted/TEA `log_root_height` cross-checks | Warm Verifier Self-Brick / Split-Brain |
| `H4-05` | 4: Contracts & Logs | `0x14` non-terminal TEA + warm `prev_head` reorg / equivocation / TEA policy upgrade, superfluous consistency/inclusion proofs (cold start, `max_seq == 1`, tracked peaks, reorg), and warm predecessor-head persistence on late failure | Log History Rewrite / Pre-Refusal Pollution |
| `H4-06` | 4: Contracts & Logs | `0x14` Mode 1–4 fraud proofs: Mode 4 genesis `cp_next.seq != 1`, Mode-3 `L_1` `log_root_height`, raw `cp_next_raw_hex` vs structured parity (permanent-EOL `P2A`, 7-check `L1_zombie`, dead-zone invariant checks), Mode 3 unchanged-leaf & `0x0b` back-date guard, presenter `origin_bundle` isolation | False Log Conviction / Unprovable Fraud |
| `H4-07` | 4: Contracts & Logs | Gatekeeper (`verify_artifact_ticket`): global longest-prefix & tie-breaking, provisional gossip across terminal handover `L_0 -> L_1`, zero pre-refusal `log-head` writes, global deny-wins masking, `hardened` mode `eternal` downgrade & `absent_notary_proof` TEA binding | Artifact Admission Policy Bypass |
| `H5-01` | 5: Grants, Journal & Modules | **Schema-vs-Prose Defect:** `schemas/grant.schema.json` `single_use` `revocation.seal.vout` permits `0xFFFFFFFF` (`Vout`) instead of `SealVout` (`<= 0xFFFFFFFE`), overflowing linkage `seal_vout + 1` | uint32 Overflow / Spec-Schema Divergence |
| `H5-02` | 5: Grants, Journal & Modules | R8.5 per-parent-cap narrowing (cross-capability budget pooling, unmatched-cap `pool_max` inflation, bipartite assignment, direct depth-1 invocation of delegating root) & R8.6 `stop_first + count > 2^32` | Quota Amplification / Delegation Bypass |
| `H5-03` | 5: Grants, Journal & Modules | `agent/session` `checkpoint`/`halt` (`max(1, starts_ceiling)` vs `duration`-only `1`, `max="0"`, `config_sha256` on all ops) across BOTH `admit_and_reserve` AND **`verify_bearer_session`** (unbounded `halt` journal flooding via `session-use`!) | Journal Exhaustion / Config Bypass |
| `H5-04` | 5: Grants, Journal & Modules | `F-31(b)` multi-capability session quotas, `session-state.member_entry_seal` persistence/enforcement/ban, `opener_auth_seal` schema (`Seal` vs `RevocableSeal`), `extend` omitting `token_sha256`, and `mail/read` unconditional bindings (`F-17A`) across invocation & bearer session | Quota Bypass / Revocation Bypass |
| `H5-05` | 5: Grants, Journal & Modules | Universal authenticate-before-write audit across all stateful entrypoints (`admit_and_reserve`, `verify_session_open`, `verify_migration`, `verify_log_fraud`, `verify_member_entry_proof`, `verify_artifact_ticket`, `verify_federation_disclosure`, `verify_auth_*`, `verify_owner_command`, `verify_statement`) | Pre-Auth Journal/CAS Exhaustion & Poisoning |
| `H5-06` | 5: Grants, Journal & Modules | `FencedJournal.check_continuity` `JOURNAL_FENCED` (external witness ahead under same `write_token`, `Pending` 1-entry catch-up before `recovery` wait), monotonic recovery cutoff, unsettled-reservation burn, closure monotonicity, and `replay_persisted_entries` | Anti-Rollback / Quota Refund Bypass |
| `H5-07` | 5: Grants, Journal & Modules | `service-migration` 6-tuple watermark isolation, `fencing_statement_id` binding, `dest_executor.service.receipt_key` enforcement, and export denylist normalization bypasses (trailing dots/spaces, colons, leaf reserved dirs, `.env.`, `Cc`/`Cf`/`Zs`, `.. ` traversal) | Credential Exfiltration / Migration Replay |
| `H5-08` | 5: Grants, Journal & Modules | `seallink-statement/1` cross-class `statement-head` rollback (`role` vs `device` at `seq = 2^53 - 1`), `root-cancel` post-`0x0b` rotated `link.grant` recovery (`F-34`), `policy-apply` paired `config-section` discrimination, and ward autonomous bypasses across modules | Statement Rollback / Privilege Escalation |
| `H5-09` | 5: Grants, Journal & Modules | Supply-chain release gate (`verify_rc1_gate.py`): `refs/seallink/trusted-main` & `refs/tags/origin/*` shadow-tag, Ed25519 mixed-order subgroup (`l * P != O`), `ssh-rsa` / cert / cross-key-type alias drop, canonical ASCII signer grammar, and whole-tree `--promoted-from` allowlist | Supply-Chain Attestation Forgery |

---

## Detailed Adversarial Hypotheses

### Surface 1 — Wire, Crypto & Hardware Auth

#### `H1-01` — Restricted JCS `ClauseObject` Nested `\n` Smuggling & UTF-16 Sort Order
- **Normative refs:** `SPEC-01 §1 (SL-WIRE-005, SL-WIRE-006)`, `SPEC-01 §6.2`, `schemas/contract.schema.json#/$defs/ClauseObject`.
- **Attack Vector:**
  1. Construct a standalone untyped `ClauseObject` containing `"machine_terms": {"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"text": {"eq": "a\nb"}}}]}` (where key `"text"` appears nested inside `machine_terms` rather than solely at root `["text"]`). If the Step 4d scanner permits `\n` on any key named `"text"` whenever root looks like a `ClauseObject`, LF is smuggled into `SingleLine` / `ConstraintPredicate` fields!
  2. Construct a signed envelope `{"payload": {"type": "seallink-card/1", ...}, "role": "a\nb"}` or `{"payload": "x", "terms_text": "a\nb"}` to verify strict envelope-vs-bare partitioning with zero fallback to root `"type"`.
  3. Construct a JCS object (and `ConstraintPredicate` `in` / `not_in` array) containing both a BMP character `>= U+E000` (e.g., `"\uE000"`) and a supplementary-plane scalar `>= U+10000` (e.g., `"\U00010000"`, UTF-16 surrogate pair `0xD800 0xDC00 < 0xE000`). If sorted by Unicode code point instead of UTF-16 code units, canonical order and `in`/`not_in` sort validation diverge from RFC 8785!
- **Impact:** Signature/ID canonicalization split-brain across Python/Go/Rust verifiers (`BLOCKER`/`HIGH` if exploited).
- **Phase-2 Test Plan:** Test wire validator + `jcs_dumps` + Step 9b.5 `in`/`not_in` sort check with exact nested `"text"` LF and `U+E000` vs `U+10000` ordering; negative control with valid root `ClauseObject.text` containing `\n` and UTF-16-sorted keys.

#### `H1-02` — Raw-Token Malformed-Number & Surrogate-Preserving Precedence (`SPEC-01 §7`)
- **Normative refs:** `SPEC-01 §7` Steps 2b–4d (`SL-WIRE-001..007`).
- **Attack Vector:**
  1. Crafted inputs combining malformed numbers with duplicate keys, `null`, depth `> 16`, unpaired surrogates, and invalid syntax:
     - `{"a":01,"b":null}` (must refuse `WIRE_VALUE`, NOT `WIRE_NUMBER`!)
     - `{"a":"\uD800","b":01}` (must refuse `WIRE_NUMBER`, NOT `WIRE_STRING` or `WIRE_JSON`!)
     - `{"\uD800":1,"\uD800":2}` (must refuse `WIRE_DUPLICATE`!)
     - `{"a":1,01:2}` (malformed numeric token in key position -> must refuse `WIRE_JSON`, NOT `WIRE_NUMBER`!)
     - `{"a":1` + `"0"*5000` + `}` (5000-digit integer -> must refuse `WIRE_NUMBER` without big-int CPU DoS!)
     - `{"a":` + `"["*17` + `}` (depth 17 before syntax error -> must refuse `WIRE_SIZE`!)
     - `{"a":` + `"]"*1` + `"["*20` + `}` (closer underflow before depth 17 -> must refuse `WIRE_JSON`!)
- **Impact:** Refusal-code divergence across clean-room implementations or CPU DoS on unbounded integer parsing.
- **Phase-2 Test Plan:** Feed all boundary raw byte buffers into wire ingress and verify exact refusal codes.

#### `H1-03` — Core Cryptographic Signature & Curve-Point Edge Cases
- **Normative refs:** `SPEC-01 §4.1 (SL-WIRE-012)`, `registry/crypto-algorithms.json`.
- **Attack Vector:**
  1. `p256`: High-S signature (`s = n - s_low > n/2`), `r = 0`, `s = 0`, `r >= n`, off-curve compressed pubkey (`02` + invalid `x`, or `x >= p`).
  2. `ed25519` & `ssh-ed25519`:
     - All 8 small-order curve points for both `A` (pubkey -> `WIRE_KEY`) and `R` (sig nonce point -> `WIRE_SIGNATURE`), including identity `0100..00` and non-canonical sign-bit `-0` (`0100..80`, `ecff..7f`, `ecff..ff`).
     - Non-canonical `y >= p` (e.g., `y = p` = `edff..7f` or `y = p + 1` = `eeff..7f`) for both `A` and `R`.
     - Cofactored forgery: `R' = R + T_8`, `A' = A` (or `A' = P + T_8` mixed-order with `[8][S]B == [8](R + [k]A)` passing cofactored verification while failing strict cofactorless `[S]B == R + [k]A`!).
     - `S >= L` (non-canonical scalar `S = S_valid + L`).
     - `ssh-ed25519`: raw Ed25519 signature directly over `digest` instead of 103-byte `SSHSIG` preimage (cross-algorithm confusion).
  3. `bip340`: `pk >= p`, `r >= p`, `s >= n`, non-residue `x^3 + 7`.
  4. `x25519`: All 5 canonical low-order u-coordinates, bit-255 set (`raw[31] & 0x80 != 0`), and `u = 2^255 - 19` (`edff..7f`).
- **Impact:** Signature malleability, cross-algorithm replay, or invalid-key admission (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Construct each adversarial key/signature in Python and test both standalone crypto primitives and full wire Step 9b.3 / 9b.4 verification.

#### `H1-04` — `webauthn-fido2` RFC 8949 CBOR & I-JSON Edge Cases
- **Normative refs:** `SPEC-01 §4.1` (`webauthn-fido2` rules 2 & 3).
- **Attack Vector:**
  1. **CBOR (`ED = 1`, `authenticator_data[37:]`):**
     - Cross-type numeric duplicate map keys: `{0: 1, -0.0: 2}`, `{1: 1, 1.0 (f16): 2}`, `{2^64 (f32 fa5f800000): 1, Tag2(2^64): 2}`!
     - Huge Tag 2 bignum (`2^2000`, 251-byte bstr) paired with a float map key -> tests whether numeric-key deduplication calls `float(bignum)` and crashes with unhandled `OverflowError`!
     - Tag 2 / Tag 3 wrapping a non-byte-string item (e.g., `c2 00` or `c2 69 ...`) or non-minimal bignum (`< 9` bytes or leading `0x00` byte).
     - Non-shortest floats: `0.0` as `f32`, `1.5` as `f32`, `2^-24` (exact `f16` subnormal!) as `f32`, non-canonical NaN (`f9 7e 01`, `f9 fe 00`, `fa 7fc00000`).
     - Duplicate `NaN` map keys (`{f9 7e 00: 1, f9 7e 00: 2}` — note `NaN != NaN` in Python `set`/`dict` if compared naively!).
     - Non-shortest simple value (`f8 14` for `false`) or invalid UTF-8 inside MT 3 text string.
     - Nesting depth `17` achieved via nested CBOR Major Type 6 tags inside root map (`depth(root map) = 1` + 16 nested tags = `17`!).
     - `ED = 0` with 38 bytes (1 trailing byte -> must reject); `AT = 1` (`0x40`) or `UP = 0` (`0x00`) -> must reject.
  2. **I-JSON `clientDataJSON`:**
     - Integral floats outside safe range (`9007199254740992.0`, `-9007199254740992.0`, `1e20`), non-zero float underflowing to `0.0` (`1e-9999`, `-1e-9999`), overflow (`1e9999`), UTF-8 BOM, duplicate nested member names, C1 control / noncharacter (`\uFDD0`, `\uFFFF`), nesting depth `17`, `crossOrigin: true`, `topOrigin` present.
- **Impact:** Verifier crash (DoS), CBOR malleability / cross-implementation divergence, or FIDO2 assertion bypass.
- **Phase-2 Test Plan:** Sign real FIDO2 P-256/Ed25519 assertions over crafted `authenticatorData` and `clientDataJSON` and run through FIDO2 verifier.

#### `H1-05` — `webauthn-fido2` `rp_id`, Default `{expected_rp_id}` `expected_hosts`, `allow_localhost_fido2`, Namespace-Only `service_id`, & Cross-Entrypoint Propagation
- **Normative refs:** `SPEC-01 §4.1` (rules 1 & 3b), `SPEC-03 §5`, `SPEC-03 §6`, `SPEC-06 §1.2, §4, §5`, `SPEC-07 §3`.
- **Attack Vector:**
  1. **Default `{expected_rp_id}` enforcement on objects without `service_id`:** On `owner-command`, `statement`, `invocation` (key/group/name), and `session-open`, configure `expected_rp_id = "example.com"` with `expected_hosts = None`, and replay a FIDO2 assertion from `origin = "https://sub.example.com"` OR `origin = "https://example.com:8443"`. Must refuse `WIRE_SIGNATURE`!
  2. **`allow_localhost_fido2` port/scheme confusion:** With `expected_rp_id = "localhost"`, `allow_localhost_fido2 = True`, `expected_hosts = None` (defaults to `{"localhost"}`), test `origin = "http://localhost:443"`, `origin = "https://localhost:80"`, `origin = "http://evil.localhost"`, and explicit `expected_hosts = ["https://localhost:3000"]` with `origin = "http://localhost:3000"`.
  3. **Namespace-only `service_id` (`auth-challenge` & `auth-upgrade`):** With `expected_rp_id = "example.com"` and `expected_hosts = None`, test `service_id` values: `"evil.other.com/login"`, `"app.example.com/login"`, `"sub.localhost/login"`, `"id/valid-svc/extra-slash"`, `"http://example.com"`, `"https://app.example.com:8443/login"` (with `origin = "https://app.example.com"`). Must fail closed `AUTH_CHALLENGE_INVALID` (or `WIRE_SIGNATURE`) without falling back to `{expected_rp_id}`! Also test `expected_rp_id = None` with `service_id = "id/sso-host"` -> must fail closed!
  4. **Cross-entrypoint FIDO2 parameter propagation:** Test `verify_federation_disclosure` Phase 2 (which calls `verify_owner_command` for L2 `approve-pii-disclosure`) and `verify_cert_entry_proof` (which calls `verify_statement`) with FIDO2 keys: do `expected_rp_id`, `expected_hosts`, `allowed_origins`, and `allow_localhost_fido2` propagate cleanly, and does omitting `expected_rp_id` fail closed `WIRE_SIGNATURE`?
  5. **Native `allowed_origins` sanitization:** Initialize verifier with forbidden schemes inside `allowed_origins` (`"http://localhost"`, `"https://example.com"`, `"javascript:alert(1)"`, `"android:apk-key-hash:"` empty suffix, `"android:apk-key-hash:abc\x00"` control char) -> must fail closed on init!
- **Impact:** Cross-subdomain / cross-port / cross-scheme WebAuthn assertion replay (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test every FIDO2-accepting entrypoint with valid FIDO2 crypto over mismatched origins/ports/schemes/service_ids, plus negative controls with exact valid origins.

#### `H1-06` — Transport Endpoints & SSRF Locators (`Card.transports[].address`, `TransportBindingSubject.endpoint`, `ipfs://` CIDv1, `nostr:`, `magnet:`, IPv6/IPv4)
- **Normative refs:** `SPEC-01 §7 Step 9b.2`, `SPEC-03 §4`, `registry/locator-schemes.json`, `schemas/card.schema.json`, `schemas/manifest.schema.json`.
- **Attack Vector:**
  1. **Colon-bearing non-public hosts slipping into opaque `<scheme>:<opaque>` (Clause 4 of Step 9b.2):**
     In `Card.transports[].address` or `TransportBindingSubject.endpoint` (e.g., `transport = "ssh"` or `"xmpp"` or `"matrix"` or `"com.example/svc"`), submit:
     - `"localhost:80/admin"`, `"a.localhost:80/x"`, `"meta.internal:80/x"` (`<scheme>` matches `^[a-z][a-z0-9+.-]{1,15}$`!)
     - `"fe80::1"`, `"fc00::1"`, `"fd00::1"` (bare unbracketed private IPv6 starting with hex letter `f` -> `<scheme>="fe80"`, `<opaque>=":1"`!)
     - `"HTTPS:127.0.0.1"`, `"HTTP:127.0.0.1"` (uppercase colon-bearing without `://`)
     - `"127.0.0.1:22"`, `"[::1]:22"`, `"localhost:5222"`, `"0177.0.0.1:22"`, `"2130706433:22"`
  2. **Uppercase `Card.transports[].transport` dispatch bypass:**
     In `seallink-card/1`, submit `{"transport": "HTTPS", "address": "example.com"}` or `{"transport": "HTTPS", "address": "custom://example.com"}` or `{"transport": "NOSTR", "address": "example.com"}` or `{"transport": "EMAIL", "address": "alice@example.com"}`. Because `card.schema.json` does not force lowercase `transport`, case-sensitive dispatch bypasses `https://` / `nostr` checks!
  3. **`ipfs://` CIDv1 binary & multibase edge cases:**
     - Unpadded `b` base32lower with **non-zero trailing unused bits** in the final 5-bit quantum (malleable CID encoding).
     - Non-minimal LEB128 varints (`0x81 0x00` for version 1, `0x80 0x00` for multicodec, `0xa0 0x00` for length 32), `version == 0`, `multihash_length == 0`, truncated varint, trailing garbage bytes, CIDv0 `Qm...`, and `/<path>` containing `%2e%2e`, `%2E%2E`, `/..`, `//`.
  4. **Other SSRF & locator edge cases:**
     - `ssh://example.com/%2e%2e/etc` or `custom://example.com:80?x=1` or `custom://127.0.0.1/` or `custom://[2001:db8::1]/` or `custom://[::ffff:8.8.8.8]/`.
     - `https://[2001:30::1]/`, `https://[5f00::1]/`, `https://[3fff::1]/`, `https://[64:ff9b::8.8.8.8]/`, `https://[2002:0808:0808::1]/`, `https://[2001:db8::127.0.0.1]/`, `https://localhost./`, `https://EXAMPLE.COM/`.
     - `nostr:NPROFILE1...` (uppercase Bech32) with embedded TLV-1 relay `wss://127.0.0.1` or `WSS://127.0.0.1`, or `naddr1` with invalid UTF-8 d-tag or missing Type 2.
     - `magnet:?xt=urn:btmh:1220<64hex>&TR=http://127.0.0.1`, `&tr%2e0=http://127.0.0.1`, `&xt.1=urn:bad`, `;tr=http://127.0.0.1`, `#frag`.
- **Impact:** SSRF to loopback/link-local/metadata/RFC1918 hosts or scheme-enforcement bypass (`HIGH`/`MEDIUM`).
- **Phase-2 Test Plan:** Run full wire validation (`SPEC-01 §7`) on `seallink-card/1`, `seallink-statement/1` (`transport-binding`, `profile-section`), and `seallink-manifest/1` carrying each adversarial URI/endpoint.

#### `H1-07` — `nostr.names.*` On-Curve Validation & `SL-IDEN-003` Dormant `{"p": H}` / `H_policy(owner_policy, m')` Re-Sort
- **Normative refs:** `SPEC-02 §3.2`, `SPEC-03 §1.1–1.2`, `PROFILE-artifact-v1 §3`.
- **Attack Vector:**
  1. Publish a `NameValue` with valid `nostr.names._` but an **off-curve** secp256k1 x-only key in `nostr.names.alice` (`{"nostr": {"names": {"_": "<valid>", "alice": "<off_curve>"}}}`). Test in BOTH Tier-1 `resolve_name` (`NAME_VALUE_INVALID`) AND Tier-2 SPV (`TICKET_PROOF_INVALID`).
  2. Construct a multi-key `owner_policy` (`multisig`, `either_of_2`, `both_of_2`, `arbiter_or_both` with nested `BranchKeySpec` dicts) whose compressed pubkeys sort in **opposite order** from their x-only pubkeys (e.g., `pk1 = 02ff... < pk2 = 0300...`, while x-only `x2 = 00... < x1 = ff...`). Publish a dormant `link.cred = {"p": SHA256(JCS({"m": m', "pks": [x2, x1]}))}` for BOTH `m' == owner_policy.m` AND `m' != owner_policy.m` (e.g., `m' = 1` on a `2-of-2` `owner_policy`, or `m' = 2` on a `1-of-2` `owner_policy`). Must refuse `NAME_VALUE_INVALID` (Tier-1) / `TICKET_PROOF_INVALID` (Tier-2)!
  3. Also test dormant `link.cred = {"p": SHA256(JCS({"m": 1, "pks": [k]}))}` colliding with a disclosed `sets.auth` or `sets.devices` BIP-340 key `k` or `nostr.names._`.
- **Impact:** Key-role separation violation (`SL-ARCH-006` / `SL-IDEN-003`) enabling dormant on-chain/off-chain key reuse.
- **Phase-2 Test Plan:** Construct exact opposite-sort compressed pubkeys and `BranchKeySpec` `owner_policy` fixtures; verify Tier-1 and Tier-2 refusal + positive control with distinct keys.

#### `H1-08` — Constraint Algebra `bool`-as-`int` Coercion & Operand/Arg Boundary Bypass
- **Normative refs:** `SPEC-01 §6.2 (SL-WIRE-016)`, `registry/constraints.json`.
- **Attack Vector:**
  1. In Python, `isinstance(True, int)` is `True` and `True == 1`, `False == 0`. Test standalone predicate matching and attenuation with:
     - `arg = True` vs `{"eq": "1"}`, `{"in": ["1"]}`, `{"not_in": ["1"]}`, `{"range": ["0", "2"]}`
     - `arg = False` vs `{"eq": "0"}`, `{"in": ["0"]}`, `{"not_in": ["0"]}`, `{"range": ["0", "2"]}`
     - `child = {"eq": True}` narrowing `parent = {"not_in": ["a"]}`, `{"in": ["true"]}`, `{"range": ["0", "1"]}`
  2. Test `arg = -1` or `arg = 2**53` against `{"not_in": ["a"]}` (must return `False`!).
  3. Test invalid operand form `{"eq": 100}` or `{"in": [100]}` or `{"range": ["01", "10"]}` or `{"range": ["10", "5"]}` in standalone match & narrow evaluators (must fail closed `False`!).
  4. Test `arg = "01"`, `"1\n"`, `"+1"`, `"18446744073709551616"` (`2^64`) against `{"range": ["0", "18446744073709551615"]}` (must fail!).
- **Impact:** Constraint Algebra bypass admitting unauthorized invocations or widening delegated child capabilities (`HIGH`).
- **Phase-2 Test Plan:** Test constraint match and attenuation helpers directly AND through grant/invocation verification.

---

### Surface 2 — Namecoin Consensus, Scripts & Ownership Continuity

#### `H2-01` — `ScriptPolicy` Collision & Witness Profile `W` Edge Cases
- **Normative refs:** `SPEC-02 §3.1, §5.1`, `schemas/common.schema.json`.
- **Attack Vector:**
  1. `either_of_2` where `a` is `{"m": 2, "pks": [p1, p2]}` and `b` is `{"m": 2, "pks": [p3, p4]}` (valid `JCS(a) < JCS(b)`, yet `a` is `2-of-2` colliding with `arbiter_or_both` -> must refuse `CHAIN_SCRIPT_UNSUPPORTED` at Step 9b.6!).
  2. `ScriptPolicy` sharing a 32-byte x-coordinate via negated keys (`02X` and `03X`) across `a`/`b`/`arbiter`/`disposer`/`challenger`/`guardian` or within `pks[]` -> must refuse `CHAIN_SCRIPT_UNSUPPORTED`.
  3. Witness Profile `W`:
     - `OP_IF` selector element > 520 bytes (`"01" * 521`), or non-minimal `CastToBool` false (`"00"`, `"80"`, `"0080"`) vs true (`"02"`, `"81"`).
     - Non-empty `NULLDUMMY` (`"00"` instead of `""`) in `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY`.
     - Extra unused DER signature (`len(sigs) == m + 1`) or `sighash != 0x01` (`0x81`, `0x02`, `0x03`, `0x00`) vs consensus-valid high-S DER + `0x01` (must accept!).
     - Input spending `P2A` (`51024e73`) or Taproot (`5120<32B>`) or legacy `P2PKH` -> must refuse `CHAIN_TX_CONSTRUCTION`.
     - Confirmed anchor tx (`0x01`/`0x02`/`0x09`/`0x14`/etc.) spending an `in_mempool` prevout, or `ph_T == h_T < h_A`, or `h_T < ph_T < h_A`, or missing funding prevout tx -> must refuse `CHAIN_TX_CONSTRUCTION`.
- **Impact:** Malleable anchor transactions, unconfirmed-input chaining, or `ScriptPolicy` ambiguity (`HIGH`).
- **Phase-2 Test Plan:** Run Witness Profile `W` validator and Step 9b.6 against crafted transactions and `ScriptPolicy` fixtures.

#### `H2-02` — Custody Continuity, `stop-at-h_seg` on `unsupported_script`/P2PKH, `_scan_confirmed_0x0b_breaks`, & Missing `prev_input`
- **Normative refs:** `SPEC-02 §3.2–3.3 (SL-LDGR-007)`, `SPEC-05 §4.1`.
- **Attack Vector:**
  1. Eternal credential issued at `h = 110` under `P2WPKH(K1)`. At `h = 200`, thief transfers `P2WPKH(K1) -> unsupported_script(P2PKH)` **with `SIGHASH_ALL`** (or without `SIGHASH_ALL`), then at `h = 201` spends `P2PKH -> P2WPKH(K_thief)`, then spams 16,385 updates OR broadcasts `0x0b(h_c = 105)` (and `0x0b(h_c = 50 < reg_h = 100)`). Test BOTH `resolve_name(..., at_height=110)` AND `_scan_confirmed_0x0b_breaks` AND `verify_credential`! Must stop cleanly at `h_seg`, preserve eternal credential at `h = 110`, treat `0x0b(h_c < h_seg)` as strictly inert (even when `h_c < reg_h`), and NEVER brick on post-`h_seg` spam or emit `CHAIN_SCRIPT_UNSUPPORTED`!
  2. Same scenario where the thief stops at `h = 200` (`P2WPKH -> P2PKH` with `SIGHASH_ALL`, NO `u_2` after `h = 200`): does `resolve_name(..., at_height=110)` succeed, while live `resolve_name` refuses `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_OWNER_MISMATCH`?
  3. `OP_NAME_UPDATE` at `h = 150 > at_height = 110` (in the SAME unbroken custody segment!) has **missing or mismatched `prev_input`**. Does `resolve_name(..., at_height=110)` AND `_scan_confirmed_0x0b_breaks` fail closed `NAME_HISTORY_UNAVAILABLE` (because missing `prev_input` could hide a `0x0b` break)?
  4. Two custody breaks: break #1 at `h = 200`, valid `0x0b(h_c = 105)` in segment #0 at `h = 150`, break #2 at `h = 300`. Does break #2 leave the valid segment-#0 `0x0b(h_c = 105)` intact (streaming per-segment `current_h_seg`)?
- **Impact:** Permanent bricking of eternal credentials/origins by post-theft spam, or erasure of valid `0x0b` compromise breaks (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Build exact multi-segment `ChainViewLineage` fixtures testing `resolve_name`, `_scan_confirmed_0x0b_breaks`, and `verify_credential`.

#### `H2-03` — `resolve_role_policy` `has_baseline` / `recent_block_height` & Mempool Rotation Acceleration
- **Normative refs:** `SPEC-03 §1.2 (SL-IDEN-004)`, `SPEC-02 §3.3`.
- **Attack Vector:**
  1. **`has_baseline == False` `K1 -> K2 -> K1` bypass:** At `h = 100`, `link.grant` is absent. Grant sets `recent_block_height = 105`. At `h = 110`, owner sets `link.grant = K1`. Grant anchors at `h = 112`. At `h = 120`, owner rotates `link.grant = K2` (revoking `K1`!). At `h = 130`, owner rotates back to `link.grant = K1`. Verify `resolve_role_policy` at tip `135` with `recent_block_height = 105`: MUST refuse `NAME_ROLE_CHANGED` (NOT admit `K1` because `has_baseline` was `False` at `105`!)!
  2. **Pre-`K1` `recent_block_height`:** At `h = 100`, `link.grant = K2`. Grant sets `recent_block_height = 105`. At `h = 110`, owner rotates `K2 -> K1`. Verify `resolve_role_policy` for `K1` with `recent_block_height = 105`: MUST refuse `NAME_ROLE_CHANGED` because `link.grant` changed between `recent_block = 105` and tip!
  3. **Mempool acceleration when `recent_block_height` is omitted vs supplied:** Mempool `OP_NAME_UPDATE` (chained `M1 -> M2`) rotates `link.grant` (`SIGHASH_ALL`) or transfers `owner_policy` (even non-`SIGHASH_ALL` `0x81`!) -> MUST immediately refuse `NAME_ROLE_CHANGED` / `NAME_OWNER_MISMATCH` regardless of `recent_block_height`, whereas an `unparseable: true` mempool update MUST refuse retryable `NAME_HISTORY_UNAVAILABLE` with ZERO closures!
- **Impact:** Resurrection of revoked grants across `K1 -> K2 -> K1` rotations (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test `resolve_role_policy` and `admit_and_reserve` with all three history patterns and negative control (clean renewal + `64-hex <-> {"p": H}` repacking).

#### `H2-04` — `ChainView` Observation Invariants & `pre_effect_recheck`
- **Normative refs:** `SPEC-02 §2.2 (SL-LDGR-015)`, `SPEC-02 §4 (SL-LDGR-008)`.
- **Attack Vector:**
  1. `ChainView.blocks` mapping two distinct hashes to the same height (`{"h1": 100, "h2": 100}`), or height `> tip_height`, or `block_times` non-monotonic (`block_times["101"] < block_times["100"]`), or `block_times["100"] > tip_median_time_past`.
  2. `rebracket_tip` present with `require_observation_bracket = False` (or provisional `auth-challenge`) carrying `rebracket_tip.now < chain.now`, `rebracket_tip.now < clock_watermark`, or `header_time - rebracket_tip.now > S`, OR `observation_bracket.consistent = False` with matching `rebracket_tip` (attempting to resurrect voided bracket!).
  3. Custom registered non-`regtest` `LedgerBindingProfile` (`slchain:main`, `is_regtest = False`) supplied with `clock_source = "regtest_deterministic"` -> must refuse `CHAIN_CLOCK_ERROR` (must key on `not profile.is_regtest`, NOT `network == "main"`!).
  4. `tip_header_time = now + 300` (valid within `S = 600s` -> `tip_age` clamped to `0`, NOT underflowed!) vs `tip_header_time = now + 601` (`CHAIN_CLOCK_ERROR`).
- **Impact:** Bypass of chain observation freshness/consistency or clock-regression protection (`HIGH`/`MEDIUM`).
- **Phase-2 Test Plan:** Test `check_chain_observation` and `pre_effect_recheck` across all four cases.

#### `H2-05` — Tier-2 SPV `at_height` Historical Snapshot Validation & Post-`at_height` Forward-Only Rules
- **Normative refs:** `PROFILE-artifact-v1 §3`, `SPEC-02 §3.3, §5.2`.
- **Attack Vector:**
  1. **Tip expiry falsely breaking live historical `at_height`:** Name registered at `h = 50` (regtest `D = 30`), updated at `h = 75` (`75 < 80`). Query `at_height = 95` (`95 < 75 + 30`, LIVE at `at_height`!), while `headers[-1].height = 120` (`120 >= 75 + 30`, EXPIRED at tip!). Does `verify_tier2_name_history_page` falsely refuse `NAME_EXPIRED` against `headers[-1].height` instead of honoring `at_height = 95`?!
  2. **Invalid `at_height` name value masked by later clean tip update:** Update at `h = 90` (`<= at_height = 100`) has invalid `name-value.schema.json` / `SL-IDEN-003` / off-curve `nostr.names.*`; update at `h = 110` (`> at_height`) overwrites with valid `{}`. At tip, `tip_value_validated == True`, but at `at_height = 100`, `at_height_snapshot.tip_value_validated == False` -> MUST refuse `TICKET_PROOF_INVALID` (both on terminal page AND on `stopped_at_h_seg` return!).
  3. **Post-`at_height` `0x15` critical forward-only / `0x13` / malformed `SLNK`:** Confirmed at `h = 110 > at_height = 100` -> MUST be ignored for `at_height = 100` (while refusing `ORIGIN_STATUS_INCOMPLETE` / `TICKET_PROOF_INVALID` when `at_height == None` or `at_height >= 110`).
  4. **Multi-page `next_cursor.at_height_snapshot` spoofing:** Continuation page with `has_more = True` attempts to tamper `page.next_cursor.at_height_snapshot` (e.g. flipping `tip_value_validated` or `writer_verified` or `custody_broken`) -> MUST refuse `TICKET_PROOF_INVALID`!
  5. **Post-theft `stop-at-h_seg` with `16,385`-update spam:** Custody break at `h_seg = 110 > at_height = 100` stops scanning immediately and returns `ADMIT` with `stopped_at_h_seg = 110`!
- **Impact:** Historical eternal credential bypass (admitting invalid `at_height` value) or permanent bricking of historical queries (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Construct real consensus-valid Tier-2 SPV pages with Namecoin headers/Merkle/BIP-143 proofs and test all 5 cases.

#### `H2-06` — Tier-2 SPV `last_block_hash`, `compact_to_target`, Retarget `B >= 18144`, SegWit AuxPoW Coinbase, & `LegacyFirstUpdateProof`
- **Normative refs:** `PROFILE-artifact-v1 §3, §3.1, §3.2`.
- **Attack Vector:**
  1. **Cross-page same-height fork (`last_block_hash`):** Page 1 ends at `height = 100`, `block_hash = H_A`. Page 2 has `headers[0]` at `height = 100`, `block_hash = H_B != H_A`, BOTH when `updates` is non-empty AND when `updates == []` (header-only continuation / empty terminal page)! Must refuse `TICKET_PROOF_INVALID`.
  2. **`compact_to_target` edge cases:** `0x1d800001` (negative sign bit), `0x1d000000` (zero mantissa), `0x00000001` (`target == 0`), `0x23000001` (`size > 34`), `0x22000100` (`mant > 0xff && size > 33`), `0x21010000` (`mant > 0xffff && size > 32`) -> ALL must reject!
  3. **Mainnet retarget `epoch_start_time` at `B = 18144` vs `B = 16128`:** Crossing `B = 18144` must set `pinned_epoch_start_time = nTime(18143)` (since `20160 - 2017 = 18143`), whereas crossing `B = 16128` must set `nTime(16128)` (since `18144 - 2016 = 16128`).
  4. **SegWit AuxPoW `parent_coinbase_hex`:** A real modern Bitcoin SegWit parent coinbase transaction carries `00 01` marker/flag + witness. If `CAuxPow::check` hashes `SHA256d(raw_parent_coinbase)` instead of `txid(non_witness_parent_coinbase)`, valid Bitcoin SegWit AuxPoW blocks fail or malformed ones confuse txid/wtxid! Also test `parentBlock.IsAuxpow() == true` (recursive AuxPoW -> must reject!), `parent_chain_id == 1` (must reject!), `len(chain_branch) > 30`, `merkle_size != 1 << len(chain_branch)`, and `0`-progress 1-header bridge page (`len(headers) == 1, updates == []` -> must reject!).
  5. **`LegacyFirstUpdateProof` witness-strip guard (`H-9`):** Present a `LegacyFirstUpdateProof` whose `prevout_tx`'s `OP_NAME_NEW` output has a native SegWit v0 (`P2WPKH`/`P2WSH`) trailing scriptPubKey -> MUST refuse `TICKET_PROOF_INVALID`!
- **Impact:** Forged SPV header chains / difficulty bypass / SegWit witness stripping (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Test `compact_to_target`, `namecoin_retarget_ancestor_height`, AuxPoW verification, and full `verify_tier2_name_history_page` on each case.

---

### Surface 3 — Origin & Guardianship State Machine

#### `H3-01` — `0x0c` Emergency Recovery, `16,384`-Entry Anti-Brick Rules, & Pre-Cap `0x10` Veto Preservation
- **Normative refs:** `SPEC-04 §6 (SL-ORIG-013, SL-ORIG-014)`, `SPEC-02 §1.2`.
- **Attack Vector:**
  1. **Post-`h_promo` spam erasing a valid pre-cap `0x10` cancel:** `B_1` has 50 updates. Rogue `0x0c` confirms at `h_rec = 200` (`D = 144`, `h_promo = 344`). Honest `B_1` confirms a valid `0x10` cancel at `h = 210` (update #51 `<= 16,384`!). Later, at `h = 400..500`, `B_1` accumulates `> 16,384` total updates (`history_truncated = False`). If the `max_name_history_entries` check counts the full lineage instead of strictly `confirmed_height < h_promo`, `B_1`'s valid `0x10` at `h = 210` is wrongly forfeited and the cancelled rogue `0x0c` hijacks the identity!!
  2. **Genuine over-cap `B_1` (`> 16,384` updates BEFORE `h_promo`, `history_truncated = False`):** Hostile `B_1` spams `> 16,384` updates before `h_promo` -> `B_1` MUST forfeit `0x10` veto and allow clean `0x0c` promotion to `B_2` (NOT fail closed `ORIGIN_STATUS_INCOMPLETE`!).
  3. **Over-cap `0x0c` target `B_2` (`> 16,384` updates by `h_promo`, `history_truncated = False`):** Must abort deterministically as `aborted_rec_invalid` preserving `B_1` alive (NOT fail closed `ORIGIN_STATUS_INCOMPLETE` bricking `B_1`!).
  4. **`unknown_unspent_spk` `0x0c` target publishing `link.grant` or `nostr`:** Must fail closed `ORIGIN_STATUS_INCOMPLETE` (undecidable `SL-IDEN-003` disjointness), whereas publishing only `link.origin` must promote cleanly!
- **Impact:** Identity hijack via retroactive `0x10` cancellation erasure, or permanent recovery bricking (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Test origin verification with `max_history_steps` harness override across all 4 scenarios.

#### `H3-02` — Guardian Activation (`0x12`/`0x0d`/`0x0e`), `link.grant` Overlap Across Slots, `zero_authority` Continuation, & Step-10 Disjointness
- **Normative refs:** `SPEC-04 §3.1–3.4 (SL-ORIG-004..007, SL-ORIG-016)`, `SPEC-01 §7 Step 10`.
- **Attack Vector:**
  1. **`link.grant` policy pubkey overlap across approving slots (`D25-FIX-10`):** Guardian 1 has `1-of-2` `link.grant = [K_A, K_SHARED]` (signs with `K_A`); Guardian 2 has `1-of-2` `link.grant = [K_B, K_SHARED]` (signs with `K_B`). Verifying `sigs[].pk` are disjoint (`K_A != K_B`), yet resolved `gpol.pks` overlap on `K_SHARED`! Test across ALL 4 ward-envelope kinds (`grant`, `assent`, `termination`, `statement(identity-link)`), BOTH live AND historical `h_anchor`, and verify Pass-1 `GUARDIAN_INACTIVE` precedes Pass-2 `CRED_ISSUER_CLOSED` / `WIRE_SIGNATURE`!
  2. **`0x0e` BIP-68 / BIP-112 bypasses:** `nVersion = 1`, `sequence = 0x80000000 | D` (disable flag), `sequence = 0x00400000 | D` (time-lock flag), `sequence = D - 1`, or `disposer`/`challenger` veto spend carrying `OP_RETURN 0x0e` (truthy selector in witness)!
  3. **Step 10 `BranchKeySpec` negated-key overlap:** `disposer_pk = {"m": 2, "pks": [02X, 02Y]}` and `arbiter_pk = 03X` (or `challenger_pk = 03X`) -> must refuse `ORIGIN_UNVERIFIED`!
  4. **Premature `0x0d` after `0x0f`:** `0x0d` spending `new_vacant` at `h_app < eff_h(R)` -> must refuse `GUARDIAN_INACTIVE`!
  5. **Incoming guardian assent failure (`zero_authority`) & clean successor:** `G_1`'s assent fails (`block_time` missing, or inverted `expires_at <= issued_at`, or later `0x0b` on `G_1`), marking `G_1` `zero_authority`, followed by clean `active -> vacant` and `0x0d -> 0x0e` appointing `G_2`. `G_2` MUST be `active` (not `contested_burned`)!
- **Impact:** Guardian quorum bypass (single key colluding across 2 slots) or premature appointment activation (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test all 5 scenarios through `verify_origin` / ward envelope verification.

#### `H3-03` — Durable `guardian_slot` `SEAL_SPENT` Closures Across `0x0f` `retain_active` (`observed_height = None`, Evicted vs Post-`eff_h` Confirmed Halt)
- **Normative refs:** `SPEC-04 §3.4–3.5`, `schemas/invocation.schema.json#/$defs/JournalEntry`.
- **Attack Vector:**
  1. **Persisted `guardian_slot` closure with omitted `observed_height` (`None`):** `JournalEntry(kind="closure")` allows omitting `observed_height`. Seed a `guardian_slot` `SEAL_SPENT` closure on `(origin_id, U_1)` with `observed_height` omitted, then evaluate a `0x0f` transition with `retain_active` on `U_1`! Check for unhandled `TypeError` crash (`None <= eff_h`) OR silent resurrection of the halted guardian!
  2. **Evicted mempool halt (`observed_height <= eff_h(R+1)`) + `0x0f retain_active` (with slot renumbering `1 -> 2`):** Must mark ONLY that slot `contested_burned` (never resurrecting!).
  3. **Confirmed post-`eff_h` halt (`observed_height <= eff_h(R+1)` superseded by confirmed spend at `h_confirmed > eff_h(R+1)`):** Must allow `retain_active` at `eff_h(R+1)` and then transition cleanly to `vacant` at `h_confirmed` (stateful/cold parity!).
  4. **Post-`eff_h` durable closure (`observed_height > eff_h(R+1)`, evicted):** Must allow `retain_active` into Revision `R+1` and mark the slot `halted` (NOT `contested_burned`) in Revision `R+1`!
- **Impact:** Halted guardian resurrection across `0x0f` roster transitions, or verifier crash (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Construct `FencedJournal` + `0x0f` `retain_active` fixtures covering all 4 closure timing / `None` combinations.

#### `H3-04` — `0x13` Voluntary Rebind Edge Cases (`awaiting_activation` Truncation, `first_error_height >= cutoff`, Open-Gap Alien `link.origin`, Handover/Step-3 Ordering, 16-Abort Cap)
- **Normative refs:** `SPEC-04 §6.1 (SL-ORIG-017)`.
- **Attack Vector:**
  1. **Open-gap `(h_13 + D, h_act)` alien `link.origin`:** `0x13` matures at `h = 200` (`awaiting_activation = True`). At `h = 205`, `B_2` writes owner-authored `{"link": {"origin": "<alien>"}}`; at `h = 210`, `B_2` writes `{"link": {"origin": "<origin_id>"}}`. Must refuse `ORIGIN_BINDING_INVALID`! Also test alien `link.origin` at exact `h = 200` before/after Step-3 update!
  2. **`B_2` `history_truncated == True` while `awaiting_activation == True`:** Both during live admission (`first_error_height <= eval_h`) AND inside a pending `0x0c` window (`first_error_height <= min(deadline - 1, eval_h)`) -> MUST fail closed `ORIGIN_STATUS_INCOMPLETE`!
  3. **`first_error_height` exact boundary on superseded `B_1`:** `first_error_height == cutoff` (`h_13 + D` or `h_rec + D_rec`) -> must allow `B_2` cleanly; `first_error_height == cutoff - 1` -> must fail closed `ORIGIN_STATUS_INCOMPLETE`!
  4. **Same-block ordering:** (a) `T_rebind` preceding State-4 handover update in the same block -> inert; (b) `0x10` or chained `0x13` at `u_idx <= step3_u_idx` in block `h_13 + D` -> ignored; (c) `0x10` on `b2_reg` while `awaiting_activation == True` -> strictly denied (must NOT cancel a pending `0x0c`!).
  5. **Step-3 activation update value validation:** Step-3 update writing `link.origin == origin_id` alongside an off-curve `nostr.names.*` or `SL-IDEN-003` violation, followed by a clean renewal -> MUST fail uniformly regardless of later renewals!
  6. **16-abort `0x13` DoS cap & reset:** 17th `0x13` on same `B_1` must be strictly inert (0 automaton steps); after `0x0c` promotes `B_1 -> B_2`, counter resets to 0!
- **Impact:** Unauthorized identity takeover, split-brain across verifiers, or recovery DoS (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test each state-machine transition path in `verify_origin`.

#### `H3-05` — State-4 Emancipation (`F-16` Unknown Pre-Trigger SPK, Negated-Key Reuse, `0x10` Same-Block Bypass, Withheld `majority_unix`)
- **Normative refs:** `SPEC-04 §4, §5.1, §6 (SL-ORIG-010, SL-ORIG-011, SL-ORIG-014)`.
- **Attack Vector:**
  1. **`F-16` unknown pre-trigger SPK:** Pre-trigger guardian update (or childhood `0x0c` target) carries `owner_policy = {"kind": "unknown_unspent_spk", "spk_hex": "..."}`. Emancipation via `capacity/1` or post-trigger `0x0c` -> disjointness is undecidable -> MUST fail closed `ORIGIN_STATUS_INCOMPLETE`!
  2. **Negated-point `02X`/`03X` reuse:** Pre-trigger guardian used `02X`, emancipated `subject_new_owner_policy` uses `03X` (same 32-byte x-coordinate!) -> MUST refuse `GUARDIAN_TRANSFER_PENDING`!
  3. **Same-block former-guardian `0x10` (`h_cancel == h_emancipated`):** Former guardian broadcasts `0x10` in the exact same block as `h_emancipated` -> MUST NOT cancel a State-3/State-4 `0x0c`!
  4. **Pre-majority `W1 -> W2` guardian rotation + `0x10` after `T`:** Rotating guardian key before `T` MUST NOT bypass State-3 lockout at `cancel_block_time >= T`!
  5. **Adult privacy vs historical `0x10` during `pending_rec`:** With `claims.majority_commitment` present, if a historical `0x10` occurred during `pending_rec` and State-4 autonomy strictly prior to `h_cancel` cannot be proved without `T`, omitting `opened_majority_unix` (even after `capacity/1`!) MUST fail closed `ORIGIN_STATUS_INCOMPLETE`!
- **Impact:** Colluding guardian impersonation of emancipated adult or State-3 recovery blocking (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Run State-4 emancipation and `0x10` cancellation scenarios in `verify_origin`.

---

### Surface 4 — Contracts, Credentials & `0x14` Transparency Logs

#### `H4-01` — Contract Arbiter/Moderator Disjointness (Ward Guardians, Emancipated Wards, Hashed `{"p": H}`) & Party/Clause Invariants
- **Normative refs:** `SPEC-05 §2.1, §2.3, §3`, `schemas/contract.schema.json`.
- **Attack Vector:**
  1. Contract with a `ward_origin_id` party where `arbiter_signing_policy` or `moderation.moderator_key` shares a key with: (a) an active guardian's `link.grant` or `owner_policy` x-only, (b) a **historical** (halted/replaced) guardian's `link.grant` or `owner_policy` x-only, (c) an emancipated ward's live `effective_binding` `link.grant` or `owner_policy` x-only. Test BOTH `verify_termination(arbiter)` AND `verify_verdict` -> MUST refuse `WIRE_SIGNATURE`!
  2. Same contract where `origin_bundle` for the `ward_origin_id` party is omitted -> MUST refuse `ORIGIN_UNVERIFIED`!
  3. Any named party, guardian, or emancipated ward publishes dormant hashed `link.grant = {"p": H}` without disclosing `manifest.role_policies.grant` -> MUST fail closed `WIRE_SIGNATURE` (both when `H` collides with `arbiter`/`moderator` AND when `H` is opaque undisclosed)!
  4. Contract where Party 1 is a `ward_origin_id` party (`name_pin = Alice_reg1`) and Party 2 is an autonomous party (`name_pin = Alice_reg1`, same `(name, registration)`!) -> MUST refuse `CONTRACT_TERMS_MISMATCH`!
  5. Disclosed `ClauseObject` in `machine_clause_indices` carrying duplicate `(kind, resource, unit, window)` quota tuples inside `machine_terms.capabilities[].quotas` -> MUST refuse `CONTRACT_TERMS_MISMATCH` (NOT silently overwrite an earlier lower ceiling)!
- **Impact:** Party/guardian self-arbitration or quota-ceiling clobbering (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test `verify_termination`, `verify_verdict`, `verify_contract_assents`, and `admit_and_reserve`.

#### `H4-02` — `0x03` Verdict Anchor, `0x08` Termination Spend, Retired-Key Termination, & Symmetric Assent Anchoring
- **Normative refs:** `SPEC-05 §2.2, §2.3, §3`.
- **Attack Vector:**
  1. `verify_verdict` with `anchor_txid` whose `block_hash` is absent from `chain.blocks` (`CHAIN_FRAME_INVALID`) OR fails Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`).
  2. `verify_termination` with `spend_txid`: (a) `contract.seal` creation tx fails Profile `W` (`CHAIN_TX_CONSTRUCTION`), (b) `spend_txid` spends `arbiter_or_both` via branch `1` (`both_together`) while `termination.termination_branch == "arbiter"` (`CHAIN_FRAME_INVALID`), (c) `termination_branch == "arbiter"` signed by `guardian_approvals[]` (`WIRE_SIGNATURE`), (d) non-arbiter termination signed by a **retired** `link.grant` key of a named party (`NAME_ROLE_CHANGED` / `WIRE_SIGNATURE`).
  3. Anchored contract (`0x07`) with one party's assent unanchored or anchored at `h_assent == h_anchor + 1` -> `CONTRACT_ASSENT_INVALID`. `verify_assent` called with `anchor_time` without `anchor_height` -> `CHAIN_FRAME_INVALID`.
  4. Framework contract with `framework.config_sha256 != child.config_sha256` -> `CONTRACT_CONFIG_MISMATCH` (both in `admit_and_reserve` and `verify_bearer_session`).
- **Impact:** Forged termination/verdict evidence or backdated contract assent (`HIGH`).
- **Phase-2 Test Plan:** Test `verify_verdict`, `verify_termination`, `verify_assent`, `verify_contract_assents`, `admit_and_reserve`, and `verify_bearer_session`.

#### `H4-03` — `0x14` Pre-TEA `predecessor_terminal_denials_root` & `TEA.log_root_height` Freeze Scoping
- **Normative refs:** `SPEC-05 §6`, `PROFILE-artifact-v1 §2`, `schemas/log.schema.json`.
- **Attack Vector:**
  1. With `TEA` pinned at `L_2` (`root_log_id = L_0`, `predecessor_log_id = L_1`, `ancestor_log_ids = [L_0, L_1]`):
     - Pre-TEA non-root item in `L_1` at `seq >= 2` omitting `predecessor_terminal_denials_root` -> MUST refuse `CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID`!
     - Pre-TEA non-root item in `L_1` at `seq >= 2` with wrong `genesis_seal_outpoint` (shadow epoch!) -> recomputed `log_id != cp.log_id` -> MUST refuse!
     - Superfluous `predecessor_terminal_denials_root` supplied on `L_1 seq == 1`, or on root `L_0`, or on post-TEA `L_2` -> Spec says "strictly forbidden otherwise" -> MUST refuse across ALL 4 carriers (`LogCtx`, `StateRecordInclusion`, `NotarizationTicketEntry`, `ArtifactTicket.release_predecessor_terminal_denials_root`)!
  2. Post-custody-break `0x0b(role="log_seal", h_c >= h_seg)` when `TEA.log_root_height < h_seg <= h_L1_cp1` vs `h_seg <= TEA.log_root_height`: freeze decision on pre-TEA `L_1` item MUST use `TEA.log_root_height`, NOT `L_1`'s local `seq == 1` height!
- **Impact:** Shadow-epoch item forgery or incorrect `0x0b(log_seal)` freeze (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Test `verify_credential`, `verify_notary_act`, `verify_release`, and `verify_artifact_ticket` with multi-epoch `L_0 -> L_1 -> L_2` TEA fixtures.

#### `H4-04` — `0x14` `L_0 seq == 1` Reorg to Different Block Height vs Preserved `log_root_height` & Lineage Cross-Checks
- **Normative refs:** `SPEC-05 §6` (item 1 rule 1, item 2 `log-head` reorg & warm handover).
- **Attack Vector:**
  1. **Root `L_0 seq == 1` reorg height drift:** Verify `L_0 seq == 1` confirmed at `h = 100` (persisting `log-head` with `confirmed_height = 100, log_root_height = 100`). Next, block 100 is orphaned and `L_0 seq == 1` (with identical `checkpoint_state_id`) re-confirms at `h = 102`. Verify `L_0 seq == 1` again (re-anchoring the orphaned head), and then advance to `L_0 seq == 2` or hand over to `L_1 seq == 1`! Check whether `log_root_height` stays stuck at `100` while `confirmed_height == 102`, causing warm handover/lineage cross-checks (`log_root_height != confirmed_height` on root `seq == 1` head) to **self-brick** with `CHAIN_FRAME_INVALID` or diverge from cold verifiers (`log_root_height = 102`)!
  2. **Conflicting `log_root_height` injection:** Seed `journal.log_heads` with conflicting `log_root_height` vs `TEA.log_root_height` or vs ancestor `log_heads` or vs confirmed `L_0 seq == 1` height -> MUST fail closed `CHAIN_FRAME_INVALID`!
- **Impact:** Permanent self-bricking of stateful verifiers after a shallow reorg of `L_0 seq == 1`, or cold/warm `0x0b(log_seal)` divergence (`HIGH`/`MEDIUM`).
- **Phase-2 Test Plan:** Reproduce exact `L_0 seq == 1` reorg (`h = 100 -> h = 102`) followed by `seq == 2` and `L_0 -> L_1` handover on `FencedJournal`, plus mismatch cross-check tests.

#### `H4-05` — `0x14` Non-Terminal TEA Warm Reorg/Equivocation/Upgrade, Superfluous Consistency Proofs, & Warm Predecessor-Head Persistence
- **Normative refs:** `SPEC-05 §6` (item 1 rules 2–4, item 2).
- **Attack Vector:**
  1. **Non-terminal TEA + warm `prev_head`:** `prev_head` at `seq = 2`, non-terminal `TEA` at `seq = 5`, new head at `seq = 7`:
     - Honest policy upgrade / reorg (`reorg_prev_*` for `prev_head` + `head_inclusion_proof`/`head_consistency_proof` for `TEA`) -> MUST ADMIT!
     - Equivocated `reorg_prev_checkpoint` (`checkpoint_state_id != prev_head.checkpoint_state_id`) -> MUST persist `LOG_COMPROMISED`!
     - Missing/invalid `head_consistency_proof` for `TEA` while `reorg_prev_*` is valid -> MUST refuse `CHAIN_FRAME_INVALID`!
  2. **Superfluous proofs:** Supply invalid/superfluous `head_inclusion_proof` or `head_consistency_proof` on: (a) cold start (no `prev_head`, no `TEA`), (b) `prev_head.max_seq == 1`, (c) tracked-peaks consecutive `seq == prev_head.max_seq + 1`, (d) `reorg_prev_*` path without higher non-terminal TEA, and (e) `reorg_prev_consistency_proof` when `prev_head.max_seq == 1` -> ALL must refuse `CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID`!
  3. **Warm predecessor-head persistence on late failure:** Cold handover `L_0 -> L_1` where `L_0_term` authenticates, then `L_1` fails (`is_head` spent `vout 1`, or `heartbeat_max_blocks`, or SMT check) -> check that `L_0_term` was NOT prematurely persisted into `FencedJournal`!
- **Impact:** Log equivocation bypass, proof-stripping, or pre-refusal journal mutation (`HIGH`).
- **Phase-2 Test Plan:** Test all 3 groups on `verify_log_checkpoint` and `verify_credential`/`verify_notary_act`/`verify_artifact_ticket`.

#### `H4-06` — `0x14` Mode 1–4 Fraud Proofs Parity, Dead-Zone Audit, `L_1` `log_root_height`, & Pre-Auth Isolation
- **Normative refs:** `SPEC-05 §6` item 4, `schemas/log.schema.json#/$defs/LogFraudProof`.
- **Attack Vector:**
  1. Mode 4 genesis (`cp_prev` omitted) with `cp_next.payload.seq == 2` -> `WIRE_MEMBER` (with schema) and `CHAIN_FRAME_INVALID` (without schema).
  2. Mode 3 / Mode 2 / Mode 4 on handed-over `L_1` (`L_0` `h_cp1 = 100`, custody break `h_seg = 150`, `L_1` `h_cp1 = 200`, post-break `0x0b(log_seal, h_c = 160)`): must use `L_0`'s `log_root_height = 100 < 150` so `L_1` is NOT falsely frozen (`CRED_ISSUER_CLOSED`) during fraud verification!
  3. Raw `cp_next_raw_hex` vs structured `cp_next` parity:
     - Permanent-EOL `cp_prev` (`handover_next_*` absent) spent via `P2A` -> BOTH raw and structured refuse `CHAIN_FRAME_INVALID` BEFORE Witness Profile `W`!
     - Handover `cp_prev` with `fraud.log_id == L1`: raw OR structured `cp_next` with `seq <= cp_prev.seq` (or wrong `genesis_seal_outpoint` or unparseable raw bytes) -> MUST refuse `CHAIN_FRAME_INVALID`, NEVER closing honest `L1`!
     - Raw `cp_next_raw_hex` with valid wire/schema/signature that violates Mode 4a–4d invariants (`seq == 4096, terminal == false`, `seq == 4097`, wrong `prev_checkpoint_id`, wrong `cumulative_entries_count`, wrong `checkpoints_root` at `seq == 1`, non-P2A spendable `vout 1` on permanent EOL) -> MUST close with `LOG_COMPROMISED` (zero dead zone!).
  4. Mode 3 unchanged-leaf (`content_addr(rec_b) == content_addr(rec_a)`) -> `CHAIN_FRAME_INVALID`; Mode 2c/3 `0x0b(role)` with `inclusion_height >= h_intro` -> MUST NOT convict honest log; Mode 4 raw with corrupted presenter `origin_bundle` -> non-closing refusal with ZERO journal closures!
  5. `_auth_cp` encountering an equivocated `cp` matching `journal.log_heads` -> MUST refuse `LOG_COMPROMISED` with ZERO premature journal mutations!
- **Impact:** False conviction of honest logs (`BLOCKER`), unprovable log fraud dead zone (`HIGH`), or pre-auth journal mutation (`MEDIUM`).
- **Phase-2 Test Plan:** Test all Mode 2/3/4 raw & structured cases against `verify_log_fraud`.

#### `H4-07` — Gatekeeper (`verify_artifact_ticket`) Policy & Gossip Edge Cases
- **Normative refs:** `PROFILE-artifact-v1 §2 (SL-ARTF-003, SL-ARTF-004)`.
- **Attack Vector:**
  1. Global longest-prefix matching across out-of-order `trusted_release_issuers[]`, equal-length tie between two issuers, and `.`/`..` in `allowed_product_prefixes` / `release_floor`.
  2. Provisional gossip revocation signed for immediate deterministic handover successor `L_1` when verified head/TEA is terminal handover `L_0_term` -> MUST refuse `ARTIFACT_POLICY_DENIED` with ZERO `log-head` journal writes!
  3. Global deny-wins ordering: `[Notary_1 (CHAIN_DEPTH_INSUFFICIENT), Notary_2 (verdict = "fail")]` -> MUST refuse `ARTIFACT_POLICY_DENIED` (not `TICKET_PROOF_INVALID`); `[Notary_1 (CHAIN_DEPTH_INSUFFICIENT), Notary_2 (LOG_COMPROMISED)]` -> MUST propagate `LOG_COMPROMISED`!
  4. `hardened` mode: pinned-`log_id` notary presenting `eternal` (`0x04`) act -> `ARTIFACT_POLICY_DENIED`; `absent_notary_proof` with mismatched `head_checkpoint.issuer` or TEA mismatched to pinned `log_id` -> `TICKET_PROOF_INVALID` with ZERO journal mutation!
- **Impact:** Bypass of Gatekeeper veto/release policy or pre-refusal `log-head` journal pollution (`HIGH`).
- **Phase-2 Test Plan:** Construct multi-notary `seallink-ticket/1` fixtures testing all 4 scenarios.

---

### Surface 5 — Grants, Delegation, `FencedJournal`, Optional Modules & Release Gate

#### `H5-01` — Schema-vs-Prose Defect: `single_use` `revocation.seal.vout == 0xFFFFFFFF` (`4294967295`)
- **Normative refs:** `schemas/grant.schema.json` line 196, `schemas/common.schema.json#/$defs/SealVout` lines 67–72, `SPEC-02 §5.1`, `SPEC-06 §3` (R8.6), `SPEC-06 §4` Step 10c.
- **Attack Vector:**
  - `schemas/common.schema.json` defines `SealVout` (`0..4294967294 = 0xFFFFFFFE`) explicitly so linkage output `seal.vout + 1` never overflows `uint32`, and applies `SealVout` to `Seal`, `RevocableSeal`, and `P2wpkhSeal`.
  - **HOWEVER**, `schemas/grant.schema.json` line 196 (the `revocation.kind == "single_use"` branch) defines `seal.vout` using `"$ref": "common.schema.json#/$defs/Vout"` (`maximum: 4294967295 = 0xFFFFFFFF`)!
  - Because `single_use` grants ALSO require linkage output `(seal_txid, seal_vout + 1)` under Witness Profile `W`, a `single_use` grant with `seal.vout = 4294967295` **passes** strict Draft 2020-12 Step 8 schema validation (`WIRE_MEMBER` is NOT raised!) and feeds `seal_vout + 1 = 4294967296` (a 33-bit uint32 overflow!) into downstream anchor linkage & R8.6 logic!
- **Impact:** Confirmed schema defect; clean-room Go/Rust `uint32` implementations computing `seal.vout + 1` can wrap to `0` (aliasing `vout 0` as the linkage output!) or diverge on refusal code (`WIRE_MEMBER` vs `CHAIN_TX_CONSTRUCTION`) (`MEDIUM`/`HIGH` depending on Phase-2 empirical behavior!).
- **Phase-2 Test Plan:** Validate a `single_use` grant with `seal.vout = 4294967295` against strict Draft 2020-12 `schemas/grant.schema.json` AND through `tools/` wire pipeline + `admit_and_reserve` (negative control: `revocable` grant with `seal.vout = 4294967295` refused `WIRE_MEMBER`).

#### `H5-02` — R8.5 Per-Parent-Cap Narrowing & R8.6 `stop_first + count` Bounds
- **Normative refs:** `SPEC-06 §3 (SL-GRNT-009, SL-GRNT-010)`, `SPEC-06 §4 Step 9`, `SPEC-05 §2.1`.
- **Attack Vector:**
  1. **Cross-capability quota pooling:** Parent has `pcap_0` (`@a.com`, `max = 10`) and `pcap_1` (`@b.com`, `max = 10`). Delegation group has `rows = 1`, `tcap_0` (`x@a.com`, `max = 15`), `delegate.pools = [max: 20]`. Globally `15 <= 20`, but `tcap_0` only narrows `pcap_0` (`15 > 10`) -> MUST refuse `GRANT_CHILD_WIDER`!
  2. **Unmatched-cap `pool_max` inflation:** Same `pcap_0`/`pcap_1`, `tcap_0` (`@a.com`, `max = 10`, `rows = 1`), NO group narrows `pcap_1`, `delegate.pools = [max: 20]` -> `pool_max (20) > sum_{matched pcap} (10)` -> MUST refuse `GRANT_CHILD_WIDER`!
  3. **Bipartite assignment (non-greedy):** `pcap_0` (`where: {}`, `max = 10`), `pcap_1` (`@a.com`, `max = 10`), `tcap_0` (`@a.com`, `max = 8`), `tcap_1` (`@b.com`, `max = 8`). Greedy assignment fails falsely; valid matching `tcap_0 -> pcap_1, tcap_1 -> pcap_0` MUST ADMIT!
  4. **Direct depth-1 invocation & bearer session of delegating root:** (a) Invalid R8.5 on root grant MUST fail `GRANT_CHILD_WIDER` even on depth-1 invocation and `verify_session_open`; (b) Valid R8.5 (`root_cap = 10, pool_max = 7`) caps direct depth-1 `own` usage at `10 - 7 = 3`!
  5. **R8.6 uint32 overflow on `first + count` AND `stop_first + count`:** `first = 4294967295, count = 2` OR `stop_first = 4294967295, count = 2` -> MUST refuse `GRANT_ROW_INVALID`!
- **Impact:** Delegated quota amplification exceeding parent capability ceilings (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Test all 5 cases in `admit_and_reserve`, `verify_session_open`, and contract-bound R8.5.

#### `H5-03` — `agent/session` `checkpoint`/`halt` Cap, `max="0"`, & `config_sha256` Across BOTH `admit_and_reserve` AND `verify_bearer_session`
- **Normative refs:** `PROFILE-agent-v1 §6 (SL-AGNT-005)`, `SPEC-06 §2.2, §5`.
- **Attack Vector:**
  1. **`verify_bearer_session` zero-debit `agent/session` `op = "halt"` flooding:** `SPEC-06 §2.2` and `PROFILE-agent-v1 §6` cap zero-debit `agent/session` `halt` reservations at `max(1, starts_ceiling)` (or `1` when only `seallink/duration` is present), counting existing `FencedJournal` `reservation` entries with `action == "agent/session"` and `amount == "0"`. **HYPOTHESIS:** In `verify_bearer_session`, bearer uses append `JournalEntry(kind = "session-use")` (NOT `kind = "reservation"`!) — check whether `verify_bearer_session` enforces the `halt` cap at all (or misses `session-use` entries), allowing an attacker with a bearer session token to send **unlimited zero-debit `agent/session` `op = "halt"` calls** flooding `FencedJournal` / CAS witness!
  2. **`admit_and_reserve` `agent/session`:** Test (a) `op = "checkpoint"` debits `1` `starts`; (b) `op = "halt"` with `starts.max = "0"` succeeds once and fails `QUOTA_EXCEEDED` on the 2nd `halt`; (c) `op = "halt"` with `starts.max = "2"` (already exhausted by 2 `start`s) succeeds twice and fails `QUOTA_EXCEEDED` on the 3rd `halt`; (d) `duration`-only session quota without `starts` caps `halt` at `1`; (e) `config_sha256` mismatch on `op = "start"`, `"checkpoint"`, AND `"halt"` refuses `CONTRACT_CONFIG_MISMATCH` in BOTH `admit_and_reserve` AND `verify_bearer_session`!
- **Impact:** Unbounded `FencedJournal`/CAS witness flooding DoS via bearer session `halt`, or `config_sha256` bypass (`HIGH`/`MEDIUM`).
- **Phase-2 Test Plan:** Execute `start`/`checkpoint`/`halt` loops against BOTH `admit_and_reserve` AND `verify_bearer_session`.

#### `H5-04` — `F-31(b)` Multi-Capability Session Quotas, `session-state.member_entry_seal` / `opener_auth_seal`, & `mail/read` Unconditional Bindings (`F-17A`)
- **Normative refs:** `SPEC-06 §5`, `PROFILE-mail-v1 §4.1`, `schemas/invocation.schema.json`.
- **Attack Vector:**
  1. **`F-31(b)` multi-capability session quotas:** Grant has `cap_0` (`mail/read`, `folder="Invoices"`, NO `quotas`) and `cap_1` (`mail/read`, `folder="Receipts"`, `quotas=[reads max 5]`), session has `session.quotas=[reads max 2]`. Invoking `mail/read` on `"Invoices"` (`cap_0`) MUST still debit `session` `reads` (refusing 3rd call with `QUOTA_EXCEEDED`), whereas a `session.quotas` entry belonging exclusively to a different action (`mail/send` `messages`) MUST NOT be debited by `mail/read`!
  2. **`session-state.member_entry_seal`:** On a depth-2 `member_class` bearer session: (a) `open` MUST record `member_entry_seal`, (b) `extend` MUST verify & preserve `member_entry_seal`, (c) spending `member_entry_seal` MUST halt `verify_bearer_session` & `extend` with `SESSION_INVALID` + durable `SEAL_SPENT` closure, (d) non-`member_class` sessions MUST NOT emit `member_entry_seal`!
  3. **`session-state` schema gaps (`opener_auth_seal` & `extend` without `token_sha256`):** Check whether `opener_auth_seal` accepts `single_use_1_of_2` in `JournalEntry` schema (vs `RevocableSeal`), and what happens if a persisted `session-state` (`op = "extend"`) omits `token_sha256` during `replay_persisted_entries`!
  4. **`mail/read` unconditional client-supplied bindings (`F-17A`):** With `cap.where == {}` (unconstrained!), invoke `mail/read` supplying `arguments.sender_domain = "good.com"` or `arguments.max_bytes = "100"` while `actual_message_meta` has `"evil.com"` / `"500"` (or `actual_message_meta` is omitted!) OR mismatched `actual_message_meta.folder`. Test in BOTH `admit_and_reserve` AND `verify_bearer_session` -> MUST refuse `INVOKE_CONSTRAINT_FAILED`!
- **Impact:** Session quota bypass, revoked member continuing bearer access, or `mail/read` metadata spoofing (`HIGH`).
- **Phase-2 Test Plan:** Test all 4 scenarios across `verify_session_open`, `verify_bearer_session`, `admit_and_reserve`, and `replay_persisted_entries`.

#### `H5-05` — Universal Authenticate-Before-Write Audit Across All Stateful Entrypoints
- **Normative refs:** `SPEC-06 §6`, `SPEC-03 §3.1, §3.2, §5, §6`, `SPEC-05 §4.2, §6`, `SPEC-07 §2, §3`, `PROFILE-artifact-v1 §2`.
- **Attack Vector:**
  - For EVERY stateful entrypoint (`admit_and_reserve`, `verify_session_open`, `verify_migration`, `verify_log_fraud`, `verify_member_entry_proof`, `verify_set_entry`, `verify_artifact_ticket`, `verify_federation_disclosure`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `verify_credential`, `verify_notary_act`, `verify_release`), submit an **unauthenticated / signature-tampered / wrong-executor / wrong-trust-root / invalid-Merkle-proof** request carrying valid-looking trigger objects (a spent seal, a `0x0b` break, a newer manifest, a `seallink-end/1` origin bundle, or a `0x14` head advancement).
  - Assert `journal.pos` and `journal.entries` remain **strictly unchanged** (0 writes!) on every single unauthenticated refusal!
- **Impact:** Pre-auth `FencedJournal`/CAS exhaustion DoS or premature closure/head poisoning (`HIGH`/`MEDIUM`).
- **Phase-2 Test Plan:** Build a comprehensive matrix harness checking `before_pos == after_pos` across every entrypoint on unauthenticated inputs.

#### `H5-06` — `FencedJournal.check_continuity` `JOURNAL_FENCED`, Recovery Burn, Closure Monotonicity, & Restart Replay
- **Normative refs:** `SPEC-06 §6 (SL-GRNT-014)`, `schemas/invocation.schema.json#/$defs/JournalEntry`.
- **Attack Vector:**
  1. External CAS witness `pos > local store.pos` under the **same `write_token`** -> `check_continuity()` and `append()` MUST refuse `JOURNAL_FENCED` (NOT `JOURNAL_LOST`).
  2. `Pending` 1-entry crash after staging a `recovery` entry (`store.pos == witness.pos + 1`, `recovery_boundary_cleared == False`) -> `check_continuity()` MUST complete witness catch-up BEFORE enforcing the `boundary` wait, and `append("boundary", ...)` MUST clear the fence!
  3. Unsettled regular AND `single_use` reservations burned by `recovery` -> subsequent `commit_result(outcome="refused", released>0)` MUST refuse `INVOKE_REPLAY`, and new `single_use` invocation MUST refuse `INVOKE_REPLAY`!
  4. Second `recovery` or `boundary` with lower `boundary_height`/`boundary_header_time` (must keep `max`) or lower `fenced_at` (must refuse!).
  5. Direct `journal.append()` with `chain_scope = None` -> MUST refuse `JOURNAL_LOST`.
  6. `CRED_ISSUER_CLOSED` unbounded `cutoff_height = None` followed by bounded `500` -> must NOT weaken `None`; `NAME_ROLE_CHANGED` unbounded `retired_before_height = None` followed by bounded `500` -> must NOT weaken `None`; `GRANT_CLOSED` must NOT be overwritten by `SINGLE_USE_CONSUMED`.
  7. `replay_persisted_entries` with corrupted entry (invalid `checkpoints_peaks` bagging, missing required fields, bad `session_token_map` rebinding closed/superseded token, missing witness when `require_witness=True`) -> MUST fail closed `JOURNAL_LOST`!
- **Impact:** Quota refund after crash/recovery, single-use double-spend, or rollback acceptance (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Exercise `FencedJournal` state transitions and `replay_persisted_entries` directly on all 7 cases.

#### `H5-07` — `service-migration` 6-Tuple Watermark, `fencing_statement_id`, & Export Denylist Bypass
- **Normative refs:** `SPEC-07 §2 (SL-SERV-002, SL-SERV-003)`, `schemas/invocation.schema.json`, `schemas/manifest.schema.json`.
- **Attack Vector:**
  1. **Export denylist normalization bypasses (`SPEC-07 §2.1`):**
     Test `MigrationInventory.items[]` with:
     - Leaf/interior reserved segments: `"docs/keys"`, `"docs/secrets"`, `"a/.ssh"`, `"a/.gnupg"`, `"a/.seallink"`, `"a/seallink-secrets"`, `"a/.env"`, `"a/.env.prod"`, `"a/.env.local/cfg.json"`, `"a/.env."`, `"a/ .env "`, `"a\\secrets\\x.txt"`, `"a/secrets..."`, `"a/SECRETS/x.txt"`.
     - Forbidden filenames/extensions/trailing dots/spaces/colons: `"a/ID_RSA"`, `"a/wallet.dat.. "`, `"a/foo_sk."`, `"a/key.PEM."`, `"a/doc.txt::$DATA"`, `"C:doc.txt"`, `"a/.. /b"`, `"a/.../b"`, `"a/ /b"`.
     - Invisible/control/Unicode chars: `"a/\u200b.env"`, `"a/foo\u00a0bar"`, `"a/foo\u202e.txt"`, `"a/foo\u0085bar"`, `media_type = " APPLICATION/X-PEM-FILE ; charset=utf-8"`, plus ASCII-only lowercasing check (`U+212A` Kelvin sign) and negative controls (`"notes/history-of-private-keys.md"`, `"docs/public_env.json"`).
  2. **6-tuple watermark:** Same 6-tuple `(holder_name, holder_registration, service_type, label, source_name, source_registration)` with `source_journal_pos <= prev` refuses `SERVICE_MIGRATION_INVALID`, while differing `label` or `holder_registration` or `source_registration` succeeds cleanly!
  3. **`dest_accept_stmt` & `fencing_statement` binding:** `dest_accept_stmt` signed by `dest_executor`'s `link.grant` instead of `service.receipt_key` -> refuse; `fencing_statement_id != object_id(fencing_statement.payload)` -> refuse; mempool-only `predecessor_grant_seals` spend -> refuse `SERVICE_MIGRATION_INVALID`; `mode = "stage"` with `source_journal_pos != migration.journal_pos` -> refuse `SERVICE_MIGRATION_INVALID`!
- **Impact:** Credential/secret exfiltration across providers, migration replay, or unclosed predecessor grant double-spend (`HIGH`/`BLOCKER`).
- **Phase-2 Test Plan:** Run `verify_migration` (both `stage` and `activate`) over all denylist and 6-tuple/fence/accept attack vectors.

#### `H5-08` — Cross-Class `statement-head` Rollback, `root-cancel` Post-`0x0b` Recovery, `policy-apply`, & Ward Bypass Across Modules
- **Normative refs:** `SPEC-03 §3.1, §6`, `SPEC-04 §3.3`, `SPEC-06 §5`, `SPEC-07 §2, §3`.
- **Attack Vector:**
  1. **Cross-class `statement-head`:** Compromised `device` publishes `seq = 2^53 - 1`; owner `role` (`link.grant`) publishes `seq = 1` (no `prev_role`) -> MUST supersede device! Next, `role` at `seq = 10`, `device` at `seq = 11`, then replay of old `role` at `seq = 10` -> MUST refuse `MANIFEST_ROLLBACK`! Next, `device` tries equal `seq` with different `statement_id` -> MUST refuse `MANIFEST_ROLLBACK`!
  2. **`root-cancel` (`F-34`):** When old `pinned_grant_policy` has confirmed `0x0b(role="grant")`, issuer's rotated live non-compromised `link.grant` MUST succeed on `root-cancel`; when old `pinned_grant_policy` has NO `0x0b`, rotated `link.grant` MUST refuse `WIRE_SIGNATURE`; future-dated `pending_override.started_height > tip_height` or `effective_height != started_height + 1008` -> `MANIFEST_MISMATCH`; `tip_height >= effective_height` -> `INVOKE_TIME_INVALID`!
  3. **`policy-apply` paired statement discrimination:** Pass a `transport-binding` statement (no `subject.host_id`) as the paired statement to `verify_owner_command(policy-apply)` -> MUST refuse `MANIFEST_MISMATCH` (NOT `KeyError` or `DEVICE_UNAUTHORIZED`)!
  4. **Ward autonomous bypass across modules:** Test a non-emancipated `ward` actor attempting: (a) `verify_session_open(op="close")` via root issuer `link.grant`, (b) `admit_and_reserve` / `verify_session_open` as `recipient.mode = "name"`, (c) `verify_migration` as `source_executor`/`dest_executor` or autonomous `holder`, (d) `verify_federation_disclosure` as Phase-1/2 `issuer` or `recipient`, (e) `verify_auth_challenge` / `verify_owner_command` -> ALL must refuse `WARD_AUTONOMOUS_FORBIDDEN`!
- **Impact:** Rollback by compromised device, permanent custody deadlock on admin override, or ward guardianship bypass (`HIGH`).
- **Phase-2 Test Plan:** Test all 4 vectors directly against `verify_statement`, `verify_owner_command`, `verify_session_open`, `verify_migration`, and `verify_federation_disclosure`.

#### `H5-09` — Supply-Chain Release Gate (`CONFORMANCE.md §4 & §4.1` `tools/verify_rc1_gate.py`)
- **Normative refs:** `CONFORMANCE.md §4, §4.1`, `conformance/schemas/independent-verification.schema.json`.
- **Attack Vector:**
  1. **Ref ambiguity / shadow tag:** Create a local temporary git repo clone containing shadow tag `refs/tags/origin/main` or untrusted ref -> verify gate fetches strictly `+refs/heads/main:refs/seallink/trusted-main` and rejects shadow tags!
  2. **Ed25519 mixed-order subgroup key (`P + T`, where `8 * A != O` YET `l * A != O`):** Craft an `implementer-signers` / `ALLOWED_SIGNERS` entry carrying a valid compressed Edwards25519 point `A = P + T` (`y < p`, `A != O`, not in the 8 small-order points, **but** `l * A != O`!). Verify `verify_rc1_gate.py` enforces strict prime-order subgroup `l * A == O` (not merely `8 * A != O`)!
  3. **`ssh-rsa`, certificate keys, canonical ASCII grammar, & cross-key-type alias:**
     - Signer file containing `ssh-rsa`, `ssh-ed25519-cert-v01@openssh.com`, `\r` (CR), `\x0b` (VT), wildcard `*`/`?`/`!`, `cert-authority`, quoted option decoy `namespaces="a b"`, or same 32B Ed25519 key material registered under BOTH `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` (or shared between Go/Rust and `ALLOWED_SIGNERS`) -> ALL must fail closed!
  4. **Whole-tree `--promoted-from` allowlist bypasses:**
     - Final semver tag `v1.0.0` invoked WITHOUT `--promoted-from` -> must fail closed!
     - Added file under `tools/evil.py` or `tools/jsonschema/__init__.py` (module shadowing!) or `.so` file or symlink or executable-mode flip (`0o755`) or prose edit in `guides/GUIDE-01-custody-and-signers.md` or edit in `vectors/` / `conformance/implementer-signers` / `ALLOWED_SIGNERS` / `.github/` -> ALL must fail closed!
     - Duplicate RC numbers (`v1.0.0-rc1` + `v1.0.0-rc.1`) and numeric ordering (`rc10 > rc9`) in release workflows / promotion!
- **Impact:** Supply-chain forgery of `v1.0.0-rc1` / `v1.0.0` clean-room implementer attestations or sneaking unreviewed code/vectors into final `v1.0.0` (`BLOCKER`/`HIGH`).
- **Phase-2 Test Plan:** Test `tools/verify_rc1_gate.py` (and workflow YAML scripts) in isolated temporary directories / git repos with crafted keys, signer files, and promotion diffs, plus valid negative controls.
