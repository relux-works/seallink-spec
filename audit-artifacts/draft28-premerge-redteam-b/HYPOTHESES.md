# Phase 1 — Blind Normative Spec-Only Threat Model & Exploit Hypotheses
## SealLink `v1.0.0-draft.28` (PR #14 Pre-Merge Candidate)

- **Audit Target:** `origin/draft28/unit1-architectural-closure` @ commit `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (tree `2366c0bf68ed587b0c711a8f2399659be95eb848`)
- **Delivery Branch:** `audit/draft28-premerge-redteam-b`
- **Methodology:** Strictly blind Phase-1 normative threat modeling. **ZERO** files outside the authorized Phase-1 normative surface (`spec/SPEC-00`..`SPEC-07`, `profiles/PROFILE-{mail,agent,artifact}-v1.md`, `schemas/*.schema.json`, `conformance/schemas/*.schema.json`, `registry/*.json`, `CONFORMANCE.md`, `vectors/RUNNERS.md`) were read before committing and pushing this checkpoint. No `tools/*.py`, `vectors/*.json`, `.github/`, `CHANGELOG.md`, `decisions/`, `.externalReports/`, `git log`, `main`, or prior `audit/*` branches were inspected.
- **Hypothesis Inventory:** **85 concrete, falsifiable hypotheses** (`H-S1-01`..`H-S6-15`) plus a consolidated **Spec / Schema / Registry / Runners Contradictions Register** across all 6 attack surfaces (`S1`–`S6`).

---

## Executive Index of Highest-Priority Blind Hypotheses

| Priority | ID | Surface | Summary | Threat Class |
| :-: | --- | :-: | --- | --- |
| P0 | `H-S1-01` | S1 | `statement-head` valid device-at-equality replacement creates forbidden duplicate `(set_seq, seq)` rank -> self-bricking `JOURNAL_LOST` on reload | Permanent Bricking / Split-Brain |
| P0 | `H-S1-02` | S1 | `statement-head` `device(seq=2, nb=1500)` after `role(seq=1, nb=2000)` admitted live, but reload flips `latest` back to `role` -> silent rollback & idempotence break | Rollback / Replay / Divergence |
| P0 | `H-S3-01` | S3 | Withheld `opened_majority_unix` + `SPEC-04:219` vs `:179` contradiction lets rogue `capacity/1` + `0x0c` lock out State-4 adult's `0x10` veto | Identity Hijack / Contradiction |
| P0 | `H-S3-02` | S3 | Childhood `0x0c` maturing post-Path-1 handover (`h_rec < h_cap <= h_emancipated < h_promo`) bypasses `D28-FORK-4`/`D26-FORK-1` or wipes adult handover | Origin Hijack / Bricking |
| P0 | `H-S3-03` | S3 | Missing post-Phase-3 Step-3 re-check permanently traps matured `B_2` in `awaiting_activation == true` after `0x10` cancels concurrent `0x0c` | Permanent Bricking / Split-Brain |
| P0 | `H-S3-06` | S3 | Mempool `observed_height = tip + 1` `guardian_slot` closure permanently burns successor across `0x0f` (`tip == eff_h - 1`) and split-brains historical contracts | Permanent Bricking / Split-Brain |
| P0 | `H-S3-08` | S3 | Spiteful ex-guardian burn P2WSH on superseded `B_1` permanently bricks Path-1 emancipation; P2SH-P2WPKH/P2PK/P2TR bypasses `D26-FORK-1` key reuse | Permanent Bricking / Policy Bypass |
| P0 | `H-S4-03` | S4 | False conviction (`LOG_COMPROMISED`) of 100% honest `0x14` log in Mode 2c via `SPEC-05:239` adjacent-sequence `h_intro = h_b` misapplied when `rec_b == revocation` | Honest-Log False Conviction |
| P0 | `H-S4-05` | S4 | `0x0b(log_seal)` terminal rollback ratchet paradox (`SPEC-05:160`): warm verifier triggers `LOG_COMPROMISED` instead of ratcheting down to pre-`h_c` terminal head | Honest-Log False Conviction / Split |
| P0 | `H-S4-06` / `H-S2-01` | S2/S4 | Tier-2 SPV `PROFILE-artifact-v1:68` `last_block_hash` immediate-successor rule mathematically bricks multi-page mainnet header bridges (`updates = []`) | Permanent Bricking / Fork Splicing |
| P0 | `H-S2-02` | S2 | Tier-2 SPV Check-7 knife-edge on post-`at_height` unresolved P2WSH: `0x0b` erasure on `branch` `OwnerScriptPolicy` vs bricking on 2+-item custom P2WSH | Revocation Erasure / Bricking |
| P0 | `H-S5-01` | S5 | `FencedJournal` live `append("recovery")` authenticates `MTP(11)` without bounding `fenced_at` or `boundary_height` recency -> 0s fence bypass, quota & single-use replay | Double-Spend / Fence Bypass |
| P0 | `H-S5-02` | S5 | `FencedJournal` multi-recovery `prior_store_lost` single-boolean state clobbering (resurrects pre-loss quotas OR bricks post-loss grants) + `pos == 1` bypass | Double-Spend / Bricking |
| P0 | `H-S5-03` | S5 | `verify_session_open(op="close")` dynamic `risk_class = 1` + `session-terminate` Class 1 refuse `CHAIN_TIP_STALE` at `3600 < tip_age <= 5400` while Class-2 `mail/read` continues exfiltrating | Asymmetric Revocation Fail-Open |
| P0 | `H-S5-05` | S5 | `SPEC-06 §4 Step 5.5` pre-grant-auth `manifest-head` / `SEAL_SPENT` journal writes contradict `§6` `ReadOnlyJournalOverlay` -> unauthenticated journal/CAS exhaustion | Journal Exhaustion / Contradiction |
| P0 | `H-S5-14` | S5 | Multi-capability bearer sessions forbid cross-action exclusion of non-count quotas -> self-bricks `agent/session` + `agent/tool` grants (including emergency `op="halt"`) | Self-Bricking / Emergency Halt DoS |
| P0 | `H-S5-16` | S5 | `mailbox_bindings` `owner_policy` spec contradiction enables post-transfer mailbox takeover; `station_slot_bindings` `[]`/`{}` truthiness erases slot revocation | Privilege Escalation / Revocation Erasure |
| P0 | `H-S5-17` | S5 | Federation Phase-1/Phase-2 missing `prior_store_lost` quota exhaustion (no `iat` cutoff in Phase 1 -> full screening quota reset after store loss) | Quota Double-Spend |
| P0 | `H-S6-01` | S6 | Non-AST-scoped or escape-blind `<RELEASE_TAG>` normalization allows silent normative schema/registry mutation preserving `normative_content_sha256` | Supply-Chain / Promotion Bypass |
| P0 | `H-S6-05` | S6 | SSH key canonicalization / `sk-*` `application` / SEC1 aliasing or duplicate-principal shadowing bypasses Go-vs-Rust & `ALLOWED_SIGNERS` key separation | Supply-Chain Attestation Forgery |

---

## Surface S1 — Wire, Crypto, Typed Constraint Algebra, `statement-head` & SSRF/FIDO2

### `H-S1-01` — `statement-head` Journal Self-Bricking via Permitted Device-at-Equality Replacement Creating Conflicting Duplicate Rank
- **Citations:** `spec/SPEC-03-identity-and-custody.md:102-104`, `schemas/invocation.schema.json:1029-1050`
- **Attack / Failure Scenario:**
  1. Device (`devices_set_head_seq = 1`) commits `S_A(seq=10, ID_A, nb=1000)` -> journal writes `device(set=1, seq=10, ID_A)`.
  2. Role (`link.grant`) commits `S_B(seq=10, ID_B != ID_A, nb=1000)` -> permitted (`role.seq >= device.seq`); `latest` becomes `(role, seq=10, ID_B)`.
  3. Device (same `set=1`) signs the identical payload `S_B` (`statement_id = ID_B`). `SPEC-03:104` explicitly permits *"Only a device matching the already superseding role's ID and sequence may replace its old ID at equality"* and requires writing because *"Skip a write only on an identical own head within the same set"* (`ID_A != ID_B`).
  4. Journal now contains two `device` `statement-head` entries for the same scope at identical rank `(set=1, seq=10)` with conflicting IDs (`ID_A` vs `ID_B`).
  5. On restart/seeding (`SPEC-03:104`), *"Derive seeded heads independent of array order by selecting the highest set sequence then highest statement sequence per device scope ... Conflicting duplicate ranks are invalid"* rejects the honestly produced journal (`JOURNAL_LOST`) or diverges across implementations.
- **Phase-2 Test:** Run `[D(set=1, seq=10, ID_A), R(seq=10, ID_B), D(set=1, seq=10, ID_B)]` via `verify_statement`, then reload/seed journal (both in-order and permuted).

### `H-S1-02` — `statement-head` Silent Rollback & Idempotence Break on Reload (`device.seq > role.seq` with `device.not_before < role.not_before`)
- **Citations:** `spec/SPEC-03-identity-and-custody.md:102-104`
- **Attack / Failure Scenario:**
  1. Role verifies `R1(seq=1, nb=2000, na=9000, ID_R1)` at `now=2100`.
  2. Device (`set=1`, or `set=2` after `D0(set=1, seq=100, nb=1000)`) verifies `D1(seq=2, nb=1500, na=9000, ID_D1)` at `now=2100`. Valid window (`1500 <= 2100 < 9000`), `D1.seq (2) > max(0, role.seq=1)` (and `1500 > 1000` on set rotation) -> live admits `D1` (`latest = D1`).
  3. On restart/seeding (`SPEC-03:104`): *"Where both exist, choose role as latest if it satisfies the supersession rule, otherwise device."* Since `R1.not_before (2000) > D1.not_before (1500)` satisfies supersession, reload **flips `latest` backwards from `D1` to `R1`**!
  4. Post-reload: re-verifying `D1` fails `MANIFEST_ROLLBACK` (breaking `SBUG-004` idempotence), while replaying already-superseded `R1` **ADMITS** (silent rollback).
- **Phase-2 Test:** Admit `R1(seq=1, nb=2000)` then `D1(set=1, seq=2, nb=1500)` at `now=2100` (and set-rotation variant `D0->R1->D1`); reload journal and test both `D1` re-verification and `R1` replay.

### `H-S1-03` — `statement-head` Compromised-Device Resurrection After Second Role Update (`R2.not_before <= prev_dev.not_before`)
- **Citations:** `spec/SPEC-03-identity-and-custody.md:102-104`
- **Attack / Failure Scenario:** Compromised device commits `D1(set=1, seq=100, nb=1000)`. Owner recovers via `R1(role, seq=1, nb=2000)` (`2000 > 1000`). Owner later signs `R2(role, seq=2, nb=900)`. If live checks only enforce device supersession when `latest.signer_class == "device"`, `R2` is admitted; on reload (`SPEC-03:104`), `best_role = R2(seq=2, nb=900)` fails supersession over `best_dev = D1(seq=100, nb=1000)` -> **resurrects compromised `D1` as `latest`**.
- **Phase-2 Test:** Run `D1(seq=100, nb=1000) -> R1(seq=1, nb=2000) -> R2(seq=2, nb=900)` and check both live verdict and post-restart seeded `latest`.

### `H-S1-04` — Untyped `ClauseObject` (`allow_untyped`) Wire-Pipeline Precedence & Typed-Object Confusion
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:21, 201, 207-228`
- **Attack / Failure Scenario:**
  1. `SPEC-01:201` puts a 65,536 B `WIRE_SIZE` ceiling *"before string checks"* without fixing ordering relative to Steps 1, 2a–2c (`WIRE_JSON`), 3 (`WIRE_DUPLICATE`), 4b (`WIRE_VALUE`), 4c (`WIRE_NUMBER`); lowering Step 1 globally to 65,536 B breaks valid 100 KB `seallink-grant/1` passed through the same path.
  2. `{"extra":1,"text":"a\nb"}` refuses `WIRE_STRING` at Step 4d under `SPEC-01:21` vs `WIRE_MEMBER` at Step 8 under `SPEC-01:201`.
  3. Passing a valid typed object (e.g., `seallink-card/1`) to `validate_wire(raw, allow_untyped=True)` succeeds as a typed object; clause-disclosure callers that fail to assert `ClauseObject` shape admit arbitrary typed objects as clauses.
- **Phase-2 Test:** Test `validate_wire(..., allow_untyped=True)` on 70 KB `{null}` / `{dup}` / `{\t}`, `{"extra":1,"text":"a\nb"}`, `{"extra":1,"text":"ok"}`, a valid `seallink-card/1`, and a 100 KB `seallink-grant/1`.

### `H-S1-05` — Step 6 `expected_type` vs Step 7b Pre-Schema Crashes, Step 9a `delegate` Path-Skip Omission, & `MigrationExportBundle` Embedded Envelopes
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:219-230, 252`, `schemas/invocation.schema.json:1089-1109`, `schemas/grant.schema.json:259`
- **Attack / Failure Scenario:**
  1. Step 6 `expected_type` vs Step 7b (`ACTION_UNSUPPORTED`): verify `expected_type="seallink-grant/1"` on a `seallink-session-open/1` (with `bearer-sessions` disabled) refuses `WIRE_TYPE` at Step 6, never `ACTION_UNSUPPORTED` at Step 7b.
  2. Step 7b runs pre-schema and inspects `body.scope`, `body.reservations[].account`, `body.settlements[].account`, `payload.settlements[].account`; hostile types (`body: "x"`, `reservations: [123]`, `settlements: "bad"`) can crash unguarded parsers.
  3. Step 9a skips `Capability.where`; check whether `payload.delegate.groups[].template.capabilities[].where` is ALSO skipped (else custom actions with `authenticator_data_hex` keys falsely refuse `ACTION_UNSUPPORTED`).
  4. `MigrationExportBundle` has no `type` field yet `SPEC-01:252` mandates Step 9b.4 recursive signature verification on its embedded envelopes (`fencing_statement`, `holder_assent`, `dest_accept_stmt`); check tampered embedded `guardian_approvals` on `holder_assent`, tampered signatures in `mode="stage"`, and `seallink-ticket/1` recursive coverage across all nested envelopes.
- **Phase-2 Test:** Fuzz Step 6/7b/9a/9b.4 with all 4 categories above.

### `H-S1-06` — Step 9b.3 (`WIRE_KEY`) Missed Key Paths, `DeviceSignatureEntry.pk` Length Mismatch, & Supplementary Unicode Noncharacters / UTF-16 Sorting
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:21-22, 249, 254`, `schemas/common.schema.json:632-644`, `schemas/manifest.schema.json:54, 160`, `schemas/invocation.schema.json:783-790, 980, 990`
- **Attack / Failure Scenario:** `DeviceSignatureEntry.pk` accepts both 64-hex and 66-hex at Step 8 regardless of `policy.alg`; wrong-length `pk` must refuse `WIRE_KEY` (Step 9b.3), not `WIRE_SIGNATURE` (Step 9b.4). Secondary key paths (`providers[].transport_key`, `log.genesis_seal.script_policy`, `session-state` seals, `log-head` `next_log_policy`/`handover_next_policy`, `delegate` template keys/`stop_script_policy`, `transport-binding` `key_hex`, `migration-fence` `predecessor_grant_seals`) may skip curve/torsion/low-order checks. Also test supplementary noncharacters `\uD83F\uDFFE` / `\uDBFF\uDFFF` and UTF-16 vs UTF-8 sort order (`\U00010000` < `\uE000`).
- **Phase-2 Test:** Inject off-curve/wrong-length/mixed-order/low-order keys at every secondary path and test supplementary noncharacters + UTF-16 sort vectors.

### `H-S1-07` — Typed Constraint Algebra: Standalone `narrow_predicate` Missing Operand Pre-Validation, `bool`/`int` Coercion, `arg_types` vs Omitted/Conflicting `args_schema`, & Delegation Template `allowed_where_predicates`
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:46, 173-187, 254`, `registry/constraints.json:11-62`, `registry/actions.json:24-35, 244-259`
- **Attack / Failure Scenario:**
  1. Standalone `narrow_predicate` without operand pre-validation admits `{"eq": 100} <= {"eq": 100}`, `{"prefix": ""} <= {"prefix": ""}`, `{"in": ["b", "a"]} <= {"in": ["b", "a"]}`, `{"range": ["10", "5"]} <= {"range": ["10", "5"]}`, or crashes on `child={"eq": True}` vs `parent={"range": ["0", "1"]}`.
  2. Python `isinstance(True, int)` or `re.match("$")` trailing-`\n` bugs coerce `True == 1` into `uint53`/`range`/`eq` or accept `"10\n"`.
  3. On custom actions with `arg_types = {"x": "string"}` and omitted or permissive `args_schema`, if execution skips `arg_types` validation, parent `prefix("1")` narrowed to child `eq("10")` widens to admit integer `10` (which parent rejects!).
  4. Step 8 `Invocation.arguments` vs Step 9a `webauthn-fido2` precedence (`mail/list` with `page: true` + FIDO2 when disabled must return `WIRE_MEMBER`, not `ACTION_UNSUPPORTED`).
  5. Step 9b.5 `allowed_where_predicates` must also cover `delegate.groups[].template.capabilities[].where`.
- **Phase-2 Test:** Test all 5 vectors across standalone `narrow_predicate`, `match_predicate`, `admit_and_reserve`, `verify_bearer_session`, and wire validation.

### `H-S1-08` — Opaque Scheme & Unknown Authority Scheme SSRF Bypasses
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:203, 241, 247`, `registry/locator-schemes.json:15-41`, `schemas/common.schema.json:223-230`
- **Attack / Failure Scenario:** `SPEC-01:203` mandates private host restrictions on opaque schemes, while `:241(4)`/`:247` specify checks only on `auth_cand` before `/` or `?` (`::`, `ipaddress.ip_address(auth_cand)`, `<host>:<digits>`). Concrete bypass candidates:
  1. Uncompressed IPv6 after scheme: `custom:fe80:0:0:0:0:0:0:1/admin`, `custom:0:0:0:0:0:0:0:1`, `custom:0:0:0:0:0:0:ffff:127.0.0.1`;
  2. Bracketed IPv6 in opaque URI: `custom:[::1]:80/admin`, `custom:[::1]`, `custom:[fe80::1%25eth0]:80`;
  3. Bare private IPv4 / non-public DNS / non-canonical IPv4 in opaque URI: `custom:127.0.0.1`, `custom:169.254.169.254/latest/meta-data`, `custom:localhost/admin`, `custom:meta.internal`, `custom:0177.0.0.1`, `custom:127.1`, `custom:2130706433`, `did:web:localhost`, `did:web:127.0.0.1`;
  4. Uppercase opaque schemes in `Card.transports[].address` / `TransportBindingSubject.endpoint`: `HTTP:127.0.0.1`, `JAVASCRIPT:alert(1)`, `HTTPS:127.0.0.1`, `MAGNET:?xt=...&tr=http://127.0.0.1`;
  5. Uppercase single-label blocklist on unknown authority schemes: `ar://LOCALHOST`, `ar://METADATA`, `ar://KUBERNETES`, `ar://2130706433`.
- **Phase-2 Test:** Submit all payloads through `LocatorUri`, `Card.transports[].address`, and `TransportBindingSubject.endpoint`.

### `H-S1-09` — Authority Path Traversal (`%2f`/`%5c`/`%00`), Query-Glued Dot Segments, Empty Port `:/`, IPv6 Trailing-Slash `canonicalize_endpoint` Split, Magnet `x.pe`, `ssh://`, & `age` Bech32
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:203, 241-247`, `spec/SPEC-03-identity-and-custody.md:95`, `registry/locator-schemes.json:41, 72, 87`
- **Attack / Failure Scenario:**
  1. Query-glued dot segments (`https://example.com/..?x=1`, `/a/%2e%2e?x=1`) evade naive `path.split("/")` before `?` stripping; `%2f`/`%2F`/`%5c`/`%5C`/`%00` across all authority schemes (including `ipfs://`, `ssh://`, bare `host:port/path`, unknown `<scheme>://`); double-encoded `%252e%252e%252f` / `%0d%0a`.
  2. Empty port `https://example.com:/`, `https://[2606:4700:4700::1111]:/`, `wss://relay.example.com:/`, `blossom://example.com:/<64hex>` pass Step 8 regex and Python `urlsplit().port == None`.
  3. IPv6 trailing slash (`https://[2606:4700:4700::1111]/` falsely rejected by naive empty-segment check) AND bare `[2606:4700:4700:0::ABCD]:22/` vs `[2606:4700:4700::abcd]:22` failing RFC 5952 canonicalization in `canonicalize_endpoint`, splitting `statement-head` anti-rollback `subject_scope_key`.
  4. Magnet `x.pe` / `x.pe.0` bypassed by naive `key.split(".")[0]` -> `"x"`; invalid `%ZZ` in magnet params.
  5. `ssh://` accepted on non-`ssh` `transport`; loose `age1[a-z0-9]{1,256}` accepting invalid Bech32 checksum / wrong byte length instead of exact 32-byte lowercase Bech32 (`SPEC-01:203`).
- **Phase-2 Test:** Test all 5 vector groups against wire validation and `canonicalize_endpoint`.

### `H-S1-10` — WebAuthn `https://localhost` Contradiction (`SPEC-01:93` vs `:203`), `sub.localhost` `RpIdStr`, & Step 9b.4 Native-Origin / Dev-Flag Plumb-Through
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:91-93, 203, 252`, `spec/SPEC-03-identity-and-custody.md:193`, `schemas/common.schema.json:87-94`
- **Attack / Failure Scenario:**
  1. `SPEC-01:93` & `SPEC-03:193` allow `https://localhost` without `allow_localhost_fido2`, contradicting `SPEC-01:203` (*"Localhost WebAuthn origins require the explicit development flag even over HTTPS. Subdomains of localhost are invalid."*).
  2. `sub.localhost` matches `RpIdStr` at Step 8 (`schemas/common.schema.json:91`) — verify `is_valid_rp_id` and origin binding both reject `rp_id="sub.localhost"` and `origin="https://sub.localhost"`.
  3. Verify `allowed_origins` (native Android/iOS) and `allow_localhost_fido2` plumb cleanly through Step 9b.4 in domain entrypoints, and invalid configured `allowed_origins` entries return `WIRE_SIGNATURE` (never unhandled exception).
- **Phase-2 Test:** Run FIDO2 vectors for `https://localhost` (`allow_localhost_fido2=False/True`), `rp_id="sub.localhost"`, native `android:apk-key-hash:...`, and invalid `allowed_origins=["https://example.com"]`.

### `H-S1-11` — `clientDataJSON` I-JSON & `authenticatorData` Deterministic CBOR Edge Cases
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:75-90, 203`
- **Attack / Failure Scenario:** Test `clientDataJSON` `0e1000` / `-0.0e-1000` (zero mantissa, `|exp| > 999`), `0.<350 zeros>1` (underflow to `0.0`), `9007199254740991.00000000000000001` (`> 2^53 - 1`), `crossOrigin: null/0/"false"`, `topOrigin: null/""`; and `authenticatorData` CBOR cross-type duplicate keys (`f64(2^64)` vs `Tag2(2^64)`, `0` vs `f16(-0.0)`, two `f16(NaN)`), non-canonical NaN/float, Tag 2/3 non-bstr or `<= 8B` or leading `0x00`, depth 16 vs 17 counting MT 6 tags, RFC 8949 §4.2.1 `{24: ..., -1: ...}` bytewise sort, and `BE == 0 && BS == 1`.
- **Phase-2 Test:** Feed targeted I-JSON and CBOR vectors to FIDO2 verification.

### `H-S1-12` — `root-rotate` Off-Chain `new_role_policy` Hijack Surviving `0x0b(role="grant")` Emergency Recovery
- **Citations:** `spec/SPEC-03-identity-and-custody.md:108, 215`, `schemas/invocation.schema.json:470-483`
- **Attack / Failure Scenario:** Compromised `K_old` signs `root-rotate(new_role_policy = K_attacker)` (never published on-chain) before owner confirms `0x0b(role="grant")` + rotates on-chain `link.grant` to `K_safe`. If `verify_statement` checks `0x0b` invalidation strictly by matching `expected_policy` (`K_attacker`) against on-chain compromised `policy_sha256`, `K_attacker` was never on-chain, so `K_attacker` remains valid to block `K_safe` fallback and cancel every 1008-block admin override via `root-cancel`.
- **Phase-2 Test:** Call `verify_statement` (`root-rotate` / `root-cancel`) with `expected_policy = K_attacker` (off-chain) when chain has `K_old -> 0x0b(grant) -> K_safe`, testing both `K_attacker`-signed and `K_safe`-signed statements.

### `H-S1-13` — `SL-IDEN-003` Polynomial Dormant-Pin Disjointness Gaps & `auth-challenge` vs `auth-upgrade` Stage Asymmetry
- **Citations:** `spec/SPEC-03-identity-and-custody.md:43, 106, 153, 194, 196, 209`
- **Attack / Failure Scenario:**
  1. `SPEC-03:43` Sentence 2 omits disclosed BIP-340 `AuthEntry`/`DeviceEntry` keys from sets `R` and cross-role union `U` (allowing 2-key dormant pin `{K_own, K_auth}` to slip past multi-key check).
  2. `n >= 9` polynomial bound skips subset sizes `3..n-2` (3-key subset of 9-key `owner_policy` hidden in dormant pin).
  3. Self-slot exclusion bug risk when two distinct roles share identical dormant `{"p": H}` and one is revealed.
  4. `auth-challenge` runs `SL-IDEN-003` at Step 11 (after `entry.seal` and origin gate), whereas `auth-upgrade` (Step 9) and `owner-command` (Step 10) run it before presence/origin/seal — causing refusal-code and closure-write divergence on colliding key + spent seal.
  5. `manifest.sets = {}` serialized into `manifest-head` (which forbids empty `sets` via `minProperties: 1`).
- **Phase-2 Test:** Test all 5 constructions against `resolve_name`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, and `resolve_manifest`.

---

## Surface S2 — Namecoin Ledger, `OP_RETURN` Merge, Custody, Role Closures, Cold Observer & Tier-2 SPV

### `H-S2-01` — Tier-2 SPV Cross-Page `last_block_hash` Immediate-Successor Rule Bricks Multi-Page Header Bridges (or Re-Opens Fork-A/Fork-B Cursor Splicing)
- **Citations:** `profiles/PROFILE-artifact-v1.md:56, 58-61, 68`; `schemas/profile-artifact.schema.json:130-198, 200-307`
- **Attack / Failure Scenario:** `PROFILE-artifact-v1:68` mandates that whenever `expected_cursor.height < headers[0].height`, `headers[0]` MUST be `expected_cursor.height + 1` with `prev_block == last_block_hash`, *"even with a trusted checkpoint"*. Because `NameHistoryCursor` only tracks the last *name update* (not `headers[-1]`), ANY Page 1 with headers trailing after an update (`headers = [0..500]`, `FIRSTUPDATE` at `10`), or ANY 2-hop post-registration header bridge (`updates = []`), produces `expected_cursor.height < headers[0].height` with gap `> 1` -> **unconditionally refuses `TICKET_PROOF_INVALID`**, bricking mainnet Tier-2 SPV on names idle > ~1,600 blocks! Conversely, relaxing line 68 without binding `verified_tip_hash` inside `NameHistoryCursor` allows Fork-A/Fork-B cursor splicing across `trusted_checkpoint`.
- **Phase-2 Test:** Run 2-page & 3-page regtest Tier-2 pagination with trailing headers / empty `updates = []` bridge, AND test Fork-A cursor at `h=1` spliced onto Fork-B `trusted_checkpoint` at `h=5`.

### `H-S2-02` — Tier-2 SPV Check-7 Knife-Edge on Post-`at_height` Unresolved P2WSH (`0x0b` Erasure on `branch` Policy vs Bricking on 2+-Item Custom P2WSH)
- **Citations:** `profiles/PROFILE-artifact-v1.md:50, 71, 81, 84`; `spec/SPEC-02-ledger-and-names.md:87, 158`
- **Attack / Failure Scenario:**
  1. **Side A (`0x0b` Erasure):** Issuer rotates post-`at_height` from `key` to a valid SealLink `OwnerScriptPolicy` `branch` template (`arbiter_or_both`), then emits a valid `0x0b(h_c <= at_height)`. If Tier-2 Check 7 treats the revealed `branch` `witnessScript` as an unsupported-script custody break (`stopped_at_h_seg`) instead of refusing `CHAIN_SCRIPT_UNSUPPORTED` (Tier-1 fallback), Tier-2 returns `ADMIT` and **erases `0x0b`**.
  2. **Side B (Bricking / Registrar Parity):** `PROFILE-artifact-v1:84` restricts non-template P2WSH revelation to a *"single-item witness"*, bricking post-`at_height` 2+-item non-template P2WSH thefts (`OP_DROP OP_TRUE`, `["00", "7551"]`) and custom 2+-item P2WSH registrar `OP_NAME_NEW`s (contradicting line 81).
- **Phase-2 Test:** Test post-`at_height` `key -> arbiter_or_both` + `0x0b`, post-`at_height` `key -> OP_DROP OP_TRUE` (2-item witness), and 2-item custom P2WSH registrar `OP_NAME_NEW`.

### `H-S2-03` — Tier-2 Multi-Page `at_height_snapshot` Boundary (`cursor.height > at_height`) & Snapshot Forgery
- **Citations:** `profiles/PROFILE-artifact-v1.md:68, 70-71`; `schemas/profile-artifact.schema.json:130-198`
- **Attack / Failure Scenario:** Test continuation pages with: (a) `cursor.height (200) > at_height (100) >= registration_height (50)` and omitted `at_height_snapshot` (must fail closed, never fall back to height-200 fields!); (b) mismatched `at_height_snapshot.at_height != caller_at_height`; (c) `at_height_snapshot` smuggled when `caller_at_height is None` alongside `owner_policy = unknown_unspent_spk`; (d) `at_height_snapshot.custody_broken = true` with `cursor.custody_broken = false`; (e) stale `tip_value_validated = true` across unparsed post-`at_height` updates.
- **Phase-2 Test:** Construct and execute all 5 Tier-2 continuation cases.

### `H-S2-04` — `OP_RETURN` Merge-All `(vout, spk, value_sat)` Dedup Collisions, `opreturn_hex` Paradox, & `outputs{}` Key Aliasing
- **Citations:** `spec/SPEC-02-ledger-and-names.md:68, 274`; `conformance/schemas/chainview.schema.json:44-53, 112-113, 222-239`
- **Attack / Failure Scenario:**
  1. Two identical unindexed `SLNK` entries in `opreturns[]` (`vout = None`) collapsing into one during `(None, spk, value_sat)` dedup (masking a duplicate-`SLNK` tx!).
  2. `outputs["0"]` omitting `value_sat` masked by `opreturns[0]` supplying `(vout: 0, value_sat: 0)`; non-canonical `outputs: {"0": ..., "00": ...}` key aliasing; Python `value_sat: false` (`isinstance(False, int)`).
  3. `opreturn_hex` alone on `ChainViewTx` (with empty `outputs{}`) vs `ChainViewConfirmedNameUpdate`, and missing merge of `chain.txs[u.txid].opreturns[]` / `opreturn_hex` on name updates.
  4. Non-minimal `OP_PUSHDATA1/2/4` (`6a 4c/4d/4e ...`) and 4-byte/combined `"SLNK"` push handling.
- **Phase-2 Test:** Test all 4 vector classes against both anchor and `resolve_name` `OP_RETURN` extraction.

### `H-S2-05` — Undocumented `{"unparseable": true}` Mempool Update & Chained Mempool `M1 -> M2` Bounce-Back Erasure
- **Citations:** `conformance/schemas/chainview.schema.json:141-154`; `spec/SPEC-02-ledger-and-names.md:159`; `spec/SPEC-03-identity-and-custody.md:44`
- **Attack / Failure Scenario:**
  1. `{"unparseable": true}` in `mempool_updates[]` must refuse `NAME_HISTORY_UNAVAILABLE` without writing a permanent closure (never silently skipped).
  2. Chained mempool `M1(SIGHASH_ALL, K_old -> K_new) -> M2(SIGHASH_ALL, K_new -> K_old)` must NOT erase `NAME_ROLE_CHANGED`; `M1(P -> Q) -> M2(Q -> P)` must NOT erase `NAME_OWNER_MISMATCH`; `M1(SIGHASH_ALL, K_old -> K_new) -> M2(P -> Q)` must still record durable `NAME_ROLE_CHANGED` closure (preventing eviction resurrection); `M1(0x81 P -> P) -> M2(0x01 P -> P, K_new)` must not stop walking at `M1`.
  3. Reorg / evicted-mempool `NAME_ROLE_CHANGED` durability (`retired_before_height = tip + 1` vs re-introduced policy on active chain, `SPEC-03:44`).
- **Phase-2 Test:** Execute all chained-mempool and 1-block-reorg `NAME_ROLE_CHANGED` sequences.

### `H-S2-06` — Past-256-Block `CHAIN_UNHEALTHY` Cross-Notary DoS / `LOG_COMPROMISED` Masking & `single_use_1_of_2` / `§6.1` Closing Precedence
- **Citations:** `spec/SPEC-02-ledger-and-names.md:68, 208, 274, 302-323`; `profiles/PROFILE-artifact-v1.md:27, 36, 42`
- **Attack / Failure Scenario:**
  1. One stale `head_checkpoint` (`next_log_vout` spent > 256 blocks ago) in a 2-of-3 Gatekeeper ticket triggers `CHAIN_UNHEALTHY`, DoSing fault-tolerant admission and masking `LOG_COMPROMISED` on another notary.
  2. `single_use_1_of_2` branch-0 spend with non-Profile-W (`0x81`) + matching `0x11` OR malformed `0x11` (`value_sat=546`): ambiguity between non-closing `CHAIN_TX_CONSTRUCTION`/`CHAIN_FRAME_INVALID` vs closing `SEAL_SPENT`; confirm bare `absent_from_utxo` and missing `spent_by_txid` tx refuse non-closing `SEAL_UNAVAILABLE` with 0 closures.
  3. `§6.1` revocable seal with `spent_by_txid` pointing to missing/unconfirmed-non-mempool/orphan/non-spending tx, or `absent_from_utxo: true` on unconfirmed or script-mismatched creation tx, must NEVER write a durable `SEAL_SPENT` closure.
- **Phase-2 Test:** Run all 3 vector classes against `evaluate_seal` / `admit_and_reserve` / `verify_artifact_ticket`.

### `H-S2-07` — Witness Profile `W` Edge Cases (`version == 0x7100` Prefix Strip, BIP-68 Height Maturity, Self-Spend Cycle, `CastToBool` Negative-Zero `"80"`, P2WSH Curve Checks)
- **Citations:** `spec/SPEC-02-ledger-and-names.md:86, 101, 117, 176, 208-217`; `conformance/schemas/chainview.schema.json:177, 220`
- **Attack / Failure Scenario:**
  1. `0x13` with parent `version` omitted in `ChainViewTx` (optional in schema, required `== 0x7100` by `SPEC-02:217`).
  2. `guardian_slot_pending` CSV branch at `h_tx == prev_h + D - 1` with valid `sequence = D`, plus minimal `CScriptNum` boundaries (`1, 16, 17, 127, 128, 32767, 32768, 65535`).
  3. Self-spend cycle `prev_txid == txid`; grant anchor spending `(seal_txid, seal_vout + 2)` at `h_T == h_A`; depth-2 `linkage == row_coin`.
  4. `CastToBool` negative zero (`"80"`, `"0080"` = FALSE; `"8000"` = TRUE) on `single_use_1_of_2` and `guardian_slot_pending` selectors (miner malleation must not falsely close a grantee's `0x11` spend!).
  5. Off-curve 33B pubkeys / unsorted keys / `02X`/`03X` duplicate x-coords / `n = 16` / `> 520`-byte witness items inside P2WSH `witnessScript` / `witness`.
- **Phase-2 Test:** Construct and run all 5 Profile `W` test suites.

### `H-S2-08` — Tier-1 `unknown_unspent_spk` Non-SegWit Misclassification, `owner_policy` vs `output_script_hex` Desync, & `firstupdate_self_funded` Checks
- **Citations:** `spec/SPEC-02-ledger-and-names.md:137, 154-155, 158`; `conformance/schemas/chainview.schema.json:58-65, 98, 108-111`
- **Attack / Failure Scenario:** `chainview.schema.json:63` permits non-SegWit hex (P2PKH/P2TR/`OP_TRUE`) in `unknown_unspent_spk.spk_hex` (potentially bypassing `custody_broken = true`); desynced `updates[i].owner_policy` vs `trailing_spk(output_script_hex)`; `firstupdate_self_funded: true` paired with `unknown_unspent_spk` or non-corroborating `prev_input`; `updates[0].op == "NAME_UPDATE"` or `(txid, vout) != registration`.
- **Phase-2 Test:** Test all 4 Tier-1 `resolve_name` fixtures.

### `H-S2-09` — `at_height` & `history_truncated` Boundary Matrix (Future `at_height > tip`, Falsy `at_height == 0`, Inter-Update Expiry, `first_error_height` Exact Inequalities)
- **Citations:** `spec/SPEC-02-ledger-and-names.md:51, 155, 158`; `profiles/PROFILE-artifact-v1.md:53, 67, 69-71`
- **Attack / Failure Scenario:** Test Tier-1 and Tier-2 on `at_height ∈ {-1, 0, reg_h - 1, reg_h, h_0 + D - 1, h_0 + D, tip_height, tip_height + 1}` (catching falsy `0` -> live fallback and unmined `at_height > tip_height`), inter-update expiry gap `h_1 >= h_0 + D` / retrograde `h_1 < h_0` in Tier-1, exact `first_error_height` vs `h_seg` vs `at_height` inequalities (`at_height == h_seg < first_error_height` must refuse!), and `entries_seen ∈ {16384, 16385}` both `<= at_height` and `> at_height`.
- **Phase-2 Test:** Run the complete boundary matrix on both Tier-1 `resolve_name` and Tier-2 SPV.

### `H-S2-10` — Tier-2 SPV Clean-Room Gaps (`entries_seen` Page-1 Contradiction, Multi-Output `0x7100` Check-6, Non-Minimal Push & `SLNK` Parity, Unsigned `tip_age` Underflow)
- **Citations:** `profiles/PROFILE-artifact-v1.md:53, 67, 70, 71, 80-82, 95`; `spec/SPEC-02-ledger-and-names.md:138, 274-278`
- **Attack / Failure Scenario:** Page 1 with `registration_height > at_height` (`entries_seen = 0` vs `1`); `0x7100` tx with both `OP_NAME_NEW` (`vout 0`) and `OP_NAME_UPDATE` (`vout 1`); owner-authored non-minimal `CNameScript` push (`OP_PUSHDATA1 0x02 "{}"`) and `SLNK` `value_sat = 546` / duplicate / `0x06` / `0x20(loc=0x02)` parity in Tier-2; `headers[-1].nTime > current_time` (`+300s` valid, `+7201s` invalid, incl. `len(headers) == 1`).
- **Phase-2 Test:** Run all 4 Tier-2 parity fixtures.

### `H-S2-11` — `ChainView` Cross-Field Integrity Gaps (`block_times` vs `tx.block_time`, Lagging-Height Fake Peer Agreement, `rebracket_tip.clock_watermark`, & `blocks` Missing `tip_hash`)
- **Citations:** `spec/SPEC-02-ledger-and-names.md:66-69`; `conformance/schemas/chainview.schema.json:251-352`
- **Attack / Failure Scenario:** Test `block_times[str(tip_height)] != tip_median_time_past`, `block_times` key `> tip_height`, `tx.block_time != block_times[str(confirmed_height)]`, healthy peer with `height < tip_height` claiming `hash_at_tip == tip_hash`, `rebracket_tip.clock_watermark > rebracket_tip.now`, `pre_effect_start != pre_effect_end` with `consistent: true`, and `blocks` omitting `tip_hash`.
- **Phase-2 Test:** Run all `ChainView` cross-field consistency fixtures.

### `H-S2-12` — `SPEC-02:292` `0x04`/`0x09` "Batch Anchors" Contradicts `registry/opreturn-actions.json`
- **Citations:** `spec/SPEC-02-ledger-and-names.md:280-293`; `registry/opreturn-actions.json:76-84, 95-104, 145-154`
- **Attack / Failure Scenario:** `SPEC-02:292` mentions *"`0x02`, `0x04` and `0x09` batch anchors"*, contradicting `opreturn-actions.json` (only `0x02` commits a Merkle root). Verify a grant/assent `MerkleProof` anchored under `0x04` or `0x09` refuses `CHAIN_FRAME_INVALID`.
- **Phase-2 Test:** Submit a `MerkleProof` pointing to a `0x04` and `0x09` `OP_RETURN` whose commitment equals `proof.root`.

### `H-S2-13` — `0x0b` `h_c_le64` High-Bit Overflow & Post-`at_height` Mixed `[valid 0x0b, second SLNK]` Precedence
- **Citations:** `spec/SPEC-02-ledger-and-names.md:158, 236, 273-275`; `profiles/PROFILE-artifact-v1.md:71`
- **Attack / Failure Scenario:** Test `h_c_le64 ∈ {0x8000000000000000, 0xffffffffffffffff, (1<<53)+1}` under `had_custody_break = false/true`, and test a post-`at_height` update carrying both a valid `0x0b` and a second `SLNK` output.
- **Phase-2 Test:** Execute `0x0b` parsing and post-`at_height` resolution tests.

### `H-S2-14` — `PROFILE-artifact-v1.md` `regtest` `height == 0` `chain_id` Self-Contradiction & Historical `final_owner_policy` Validation
- **Citations:** `profiles/PROFILE-artifact-v1.md:70, 91, 93-96`
- **Attack / Failure Scenario:** Line 96 requires `chain_id == 0x0001` for `height >= nLegacyBlocksBefore` (`0` on `regtest`), contradicting lines 93–94 (genesis `height == 0` has `nVersion == 1, chain_id == 0`); line 70 omits verifying `final_owner_policy` on historical terminal pages (`at_height != null, has_more == false`).
- **Phase-2 Test:** Test unseeded regtest genesis `height == 0` and historical terminal page with mismatched `final_owner_policy`.

---

## Surface S3 — Origin Automaton (`0x13` / `0x0c`), Ward Emancipation & Guardianship

### `H-S3-01` — State-4 Adult Identity Hijack via Withheld `opened_majority_unix` (`SPEC-04:179` vs `:219` Direct Contradiction)
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:179, 219`
- **Attack / Failure Scenario:** Human ward emancipates to State 4 via Path-2 `0x0c` (`B_1 -> B_rec0`, `block_times[h_rec0] >= T`, `h_emancipated = 4200`). At `5000`, rogue `capacity_authority` anchors `capacity/1`; at `5001`, rogue `disposer + arbiter` open `0x0c` (`B_rec0 -> B_hijack`); at `5002`, legitimate State-4 adult on `B_rec0` broadcasts `0x10(id(B_hijack))`. Attacker presents `origin_bundle` **omitting `opened_majority_unix`**. Under `SPEC-04:219` (*"a known capacity or majority trigger locks out a guardian veto even when an opening ... is missing"*), verifier locks out the adult's `0x10` and promotes `B_hijack` as State-4 autonomous — contradicting `SPEC-04:179` (`ORIGIN_STATUS_INCOMPLETE`).
- **Phase-2 Test:** Run the 6-step sequence with and without `opened_majority_unix`; assert `ORIGIN_STATUS_INCOMPLETE` when omitted and `ADMIT B_rec0` when supplied.

### `H-S3-02` — Childhood `0x0c` Time-Bomb Maturing Post-Path-1 Handover (`h_rec < h_cap <= h_emancipated < h_promo`)
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:195, 219, 261-262`
- **Attack / Failure Scenario:** Childhood `0x0c` (`B_1 -> B_2`, `B_2` owned by guardian key `G_1`) opens at `h_rec = 100` (`h_promo = 244`). At `240`, `capacity/1` names `K_adult`; at `242`, cooperative handover transfers `B_1 -> K_adult`; at `243`, adult confirms `u_self` (`h_emancipated = 243`, sticky State 4; earliest legal `0x10` is `244 == h_promo`, so adult has 0 blocks to cancel!). At `244`, Phase 2 matures the childhood `0x0c` while `emancipated == True` — risking direct State-4 promotion of guardian-keyed `B_2` bypassing `D28-FORK-4` and `D26-FORK-1`, or wiping `K_adult`'s handover.
- **Phase-2 Test:** Execute `h_rec=100 < h_cap=240 < u_xfer=242 < u_self=243 < h_promo=244` with `B_2.owner_policy = G_1` and check state at `tip = 250`.

### `H-S3-03` — Missing Post-Phase-3 Step-3 Re-Check Traps Matured `B_2` in `awaiting_activation == true` & Causes Non-Monotonic Retroactive Activation
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:259-266`
- **Attack / Failure Scenario:** `0x13` (`B_1 -> B_2`) matures at `200` (`awaiting_activation_since = 200`); `0x0c` opens at `201`; `B_2` confirms Step-3 at `205` (skipped by Phase 1 while `pending_rec != None`); `B_2` cancels `0x0c` via `0x10` at `210` (Phase 3 runs *after* Phase 2b!). With no later scheduled height in `(210, 220]`, `B_2` stays stuck in `awaiting_activation == true` (`ORIGIN_BINDING_INVALID`) at `tip = 220` — permanently bricking `B_2` if `205` was update #16,384, blocking same-block `0x13` at `210`, and retroactively flipping to active only if an unrelated event later lands at `215`! Also check `step3_u_idx` per-block vs global index bug and combining Step-3 + `0x10` in one tx.
- **Phase-2 Test:** Run `200 -> 201(0x0c) -> 205(Step-3) -> 210(0x10)` and evaluate at `tip = 220` with and without an unrelated event at `215`, plus single-tx Step-3 + `0x10`.

### `H-S3-04` — Proposer `B_1` History Check `"through H"` (`<= H`) Contradicts `first_error_height >= cutoff` (`< H`) and Grants Hostile `B_1` a 1-Block Late Veto
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:250, 257, 258, 267`
- **Attack / Failure Scenario:** At exact maturity `H = h_13 + D = 244` (after `[h_13, H)` closed), hostile `B_1` confirms an owner-authored malformed `SLNK` / `0x15` / alien `link.origin`, OR `B_1` has `history_truncated = true, first_error_height = 244 == cutoff` (allowed by L267). `SPEC-04:250` checks proposer history *"through `H`"* (`<= H`), granting a 1-block late abort contradicting L257/L258 and creating split-brain against L267 truncation.
- **Phase-2 Test:** Place owner-authored malformed `SLNK` / `0x15` / alien `link.origin` on `B_1` at exact `H = h_13 + D`, and test `B_1.history_truncated = true, first_error_height = H`.

### `H-S3-05` — `b2_reg` Truncation Scoping (`h_13` & `min(H, deadline - 1)` Off-by-One) and Same-Height `H` Boundaries (`<= 16383` Cap & Semi-Expired `B_2`)
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:240, 247, 249-250, 267`
- **Attack / Failure Scenario:**
  1. Unscoped `b2_reg.history_truncated` at `h_13` bricks `B_1` when `0x13` was cancelled at `110` and `b2_reg` truncated later at `500`.
  2. `min(H, deadline - 1)` at `H == deadline` misses `b2_reg` truncation AT `first_error_height == deadline`, promoting a potentially invalid `B_2`.
  3. Same-height `H == deadline`: `b2_reg` with `16,383` updates `< H` + same-height Step-3 vs non-Step-3 update `#16,384` at `H`; semi-expired `b2_reg` (`u_prev + D - 1 == H`) without renewal, with Step-3 at `H`, and with non-`SIGHASH_ALL` renewal at `H`.
- **Phase-2 Test:** Test all 3 boundary constructions against the `0x13` automaton.

### `H-S3-06` — Mempool `observed_height = tip + 1` `guardian_slot` Closure Permanently Burns Successor Across `0x0f` and Split-Brains Historical Contracts
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:106, 130, 159`
- **Attack / Failure Scenario:**
  1. Rev 2 `0x0f` retains active Slot 1 (`outpoint_A`, `G1`) at `eff_h(2) = 344`. At `tip = 343`, low-fee `T_halt` enters mempool; Verifier V1 journals `SEAL_SPENT(origin_id, outpoint_A)` with `observed_height = 343 + 1 = 344`. `T_halt` actually confirms at `345` (`> 344`), followed by successor `G2`. Because `SPEC-04:130, 159` applies `observed_height (344) <= eff_h(2) (344)` even when confirmed later, V1 permanently burns Slot 1 (`contested_burned`) and rejects `G2` forever while all other verifiers admit `G2`!
  2. Identically, mempool `T_halt` seen at `tip = 500` (`observed_height = 501`) that confirms at `505` permanently breaks historical verification of a valid ward contract `0x07` confirmed at `h_anchor = 501` on V1 only.
- **Phase-2 Test:** Seed V1 via mempool halt at `tip = 343` / `500`, then confirm `T_halt` at `345` (+ `G2`) / `505` (+ `0x07` at `501`), and compare V1 vs fresh V2.

### `H-S3-07` — Confirmed `depth = 1` `active -> vacant` Spend Pre-Advance Persistence vs Two-Pass Auth Paradox
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:106, 130-131`
- **Attack / Failure Scenario:** At `operator_min_depth = 1`, Slot 1 (`G1`, `outpoint_A`) halts cleanly at `tip = 500` (`depth = 1`). Because the spend-first walk immediately advances `cur` to `vacant` (returning `state = "vacant"`, not `"halted"`), either: (a) Pass 1 drops the overlay without authenticating `G1` or persisting `SEAL_SPENT(origin_id, outpoint_A)` -> a 1-block reorg resurrects `G1`; OR (b) persisting unconditionally before caller auth lets an unauthenticated attacker with forged `guardian_approvals[]` write durable journal entries.
- **Phase-2 Test:** At `operator_min_depth = 1` and confirmed halt at `tip = 500`, test both forged `guardian_approvals[]` (must write 0 entries) and authentic `G1` signature (must persist `SEAL_SPENT`, surviving reorg of block `500`).

### `H-S3-08` — Ex-Guardian Burn P2WSH Bricks Path-1 Emancipation (`Rule 3`), P2SH-P2WPKH/P2PK/P2TR Bypasses `D26-FORK-1`, & Path-2 Pre-Maturity Rotation Key-Smuggling
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:195, 211`
- **Attack / Failure Scenario:**
  1. **Permanent Path-1 Bricking:** Spiteful ex-guardian `Evil` on superseded childhood `B_1` rotates `B_1` (`i = 1`) to an unspendable burn P2WSH (`0020 || SHA256("burn")`) pre-trigger (or even post-trigger if `eval_h` collects superseded `B_1` post-trigger updates!). Under `Rule (3)`, Path-1 cooperative emancipation on honest `B_2` permanently returns `ORIGIN_STATUS_INCOMPLETE` forever!
  2. **`D26-FORK-1` Key-Reuse Bypass:** On superseded `B_1`, guardian rotates at `i = 1` to unspent P2SH-P2WPKH(`G_2`), raw P2PK(`G_2`), or P2TR(`x_G2`). Rule (1) checks only P2WPKH/P2PKH and Rule (3) explicitly exempts unsupported P2SH from `unknown_p2wsh` -> Path-1 admits guardian key `G_2` as emancipated!
  3. **Path-2 Pre-Maturity Rotation Smuggling:** Post-trigger `0x0c` registers `B_2.updates[0]` under `K_fresh`, then rotates `updates[1]` to guardian key `G_1` before `h_promo` and executes `u_self` under `G_1`.
- **Phase-2 Test:** Execute all 3 emancipation constructions against `verify_origin_and_status`.

### `H-S3-09` — `block_times[h_rec] >= T` vs `credible_utc_interval` (`t_high < T`) Pre-Majority Emancipation & Missing `block_times[h_rec]`
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:179-180, 195, 261`; `conformance/schemas/chainview.schema.json:216, 329`
- **Attack / Failure Scenario:** When `tip_median_time_past = block_times[h_rec] = T` while verifier `credible_utc_interval = [T - 3000, T - 2000]` (`t_high < T`, possible under 2h future timestamp drift): test whether (a) Phase-1 majority latching returns `GUARDIAN_TRANSFER_PENDING` instead of L180's `GUARDIAN_TIME_BOUNDARY`, (b) Path-2 `0x0c` + `u_self` grants sticky State-4 adulthood while `t_high < T`, and (c) omitted `block_times[h_rec]` with `block_times[h_rec - 1] >= T` or `tx.block_time >= T` diverges.
- **Phase-2 Test:** Run all 3 timing-boundary tests.

### `H-S3-10` — `status_seal` Profile-W Refusal Contradiction (`SPEC-04:49` vs `:96`) & Late Duplicate `0x09` vs `SUBJECT_ENDED` Ordering
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:49, 63, 96, 120, 198`
- **Attack / Failure Scenario:**
  1. Non-Profile-W `status_seal` spend: `SPEC-04:49` mandates `CHAIN_TX_CONSTRUCTION`, contradicting `SPEC-04:96` (`ORIGIN_STATUS_INCOMPLETE`).
  2. Late duplicate `0x09` (`h_dup >= h_firstupdate`) on an ended origin: L198 checks initial `binding_seal` (`ORIGIN_BINDING_INVALID`) before `status_seal` (`SUBJECT_ENDED`), contradicting L49; for an ended ward (`h_init < h_dup < h_end`), L120 rejects `h_init < h_origin` during pre-end quorum auth, suppressing durable `SUBJECT_ENDED` closure persistence.
- **Phase-2 Test:** Test non-Profile-W `status_seal` spend and late duplicate `0x09` on ended autonomous and ward origins.

### `H-S3-11` — Same-Block Competing `0x13` + `b2_reg` `0x10` Split-Brain, Immediate `aborted_b2_invalid` Count, & Dual-Origin `0x13` Hostage Veto
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:244, 249-250, 259, 266`
- **Attack / Failure Scenario:**
  1. Same block `H`: `B_1` confirms `0x13(cand_1 -> B_2a)` at `u_idx=10` and `0x13(cand_2 -> B_2b)` at `u_idx=11`, while `B_2a` confirms `0x10(cand_1)` at block `H` (no relative index vs `B_1.updates[]` -> split-brain on whether `cand_2` opens!).
  2. Immediate `aborted_b2_invalid` at `h_13` (malformed `b2_reg` frame `<= h_13`): test 16-cap counter increment (`17th` valid `0x13`) and `count = 15` same-block `0x13 -> 0x10 -> 0x13(truncated)`.
  3. Dual-origin `0x13` targeting same `b2_reg`: `b2_reg` activates `O_1` (`link.origin = O_1`), leaving `O_2` in `awaiting_activation`; L259 retains `b2_reg`'s `0x10` veto over `O_2`'s emergency `0x0c` rescue!
- **Phase-2 Test:** Execute all 3 `0x13` multi-event fixtures.

### `H-S3-12` — `BranchKeySpec` `2-of-2` `disposer_pk` vs `either_of_2` Branch-`a` Ban Deadlock & `0x0f` / `0x0b` Edge Cases
- **Citations:** `schemas/origin.schema.json:62-65`; `schemas/guardian.schema.json:124-139`; `schemas/common.schema.json:419-422`; `spec/SPEC-04-origin-and-guardianship.md:92, 132, 162-163`
- **Attack / Failure Scenario:**
  1. `origin.schema.json` allows `disposer_pk = {"m": 2, "pks": [d1, d2]}`, `guardian.schema.json` hardcodes `active_policy.template = "either_of_2"`, and Step 9b.6 bans a `2-of-2` multisig on branch `a` (`CHAIN_SCRIPT_UNSUPPORTED`). Check whether `2-of-2` `disposer_pk` bricks guardian activation or bypasses `arbiter_or_both` canonicalization via branch `b`.
  2. Retroactive `0x0b` published at `h_break > eval_h_g` with `h_c <= eval_h_g` on incoming guardian assents (L132 ambiguity *"through `eval_h_g`"*).
  3. Unconfirmed `0x0f` without JSON (L132 vs L163); Rev `R >= 2` `0x0d` enforcing updated `appointment_delay_blocks`; `0x0f` `retain_vacant(initial_vacant)` rejecting `0x12` in Rev `>= 2`.
- **Phase-2 Test:** Test all 3 guardian/roster fixtures.

---

## Surface S4 — Contracts (`h_formation`), `0x14` Transparency Logs, `TEA`, Revocable `0x0b` & Gatekeeper

### `H-S4-01` — `h_formation` Neutrality Split-Brain: Biased Moderator/Arbiter Evasion (Omitting `0x07`) & Honest Moderator/Arbiter Griefing (Duplicate/Late `0x07`)
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:43, 58, 71-76, 92`
- **Attack / Failure Scenario:**
  1. **Evasion:** `contract.seal` confirms at `h = 50` (Party A `link.notary = K_clean`); at `h = 60`, Party A rotates `link.notary = moderator_key`; contract is anchored via `0x07` at `h = 75`. Party A calls `verify_verdict` or `verify_termination` **omitting `contract_anchor_txid`**: `h_formation` falls back to `h_seal = 50`, admitting Party A's self-signed verdict/termination!
  2. **Honest Moderator/Arbiter Griefing:** Honest contract anchored via `tx_0x07_1` at `h = 100`. At `h = 150`, malicious Party A sets her own `link.notary = moderator_key` and broadcasts a valid single-party-authored duplicate `tx_0x07_2(contract_id)`. Passing `contract_anchor_txid = tx_0x07_2` overrides `h_formation` to `150`, **permanently disqualifying the honest moderator/arbiter (`WIRE_SIGNATURE`)**!
  3. **Multi-Party Assent Gap:** Party A holds `link.notary == M` at `h_assent_A = 50`, rotates away at `60`, Party B assents at `70`, `0x07` at `75` -> `{h_formation=75, max=70}` skips `50`.
- **Phase-2 Test:** Test both (1) omitting `contract_anchor_txid` on `verify_verdict`/`verify_termination` and (2) duplicate late `tx_0x07_2` griefing.

### `H-S4-02` — On-Chain `seal.script_policy.template == "arbiter_or_both"` Neutrality Bypass & `not_before_height == 0` Gap
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:43, 71-76, 78-79`; `schemas/contract.schema.json:38-39, 102-111`
- **Attack / Failure Scenario:** Contract sets `seal.template = "arbiter_or_both"` with `seal.keys.arbiter` sharing x-coord with Party A's `link.notary` or `signing_policy`, omits `arbiter_signing_policy` and `moderation`, and sets `window.not_before_height = 0` (allowed by `contract.schema.json:38-39`!). `SPEC-05:43` step (iii) only invokes neutrality when `arbiter_signing_policy` or `moderation` is present (contradicting `SPEC-05:76`), and `verify_termination(..., branch="both_together")` omits neutrality.
- **Phase-2 Test:** Test `arbiter_or_both` without `moderation`/`arbiter_signing_policy` (with `not_before_height = 0` and confirmed/unconfirmed seal) in `verify_contract_assents` and `verify_termination(branch="both_together")`.

### `H-S4-03` — False Conviction (`LOG_COMPROMISED`) of 100% Honest `0x14` Log in Mode 2c via Adjacent-Sequence `h_intro = h_b` Misapplication
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:227, 238-239`; `schemas/log.schema.json:467-515`
- **Attack / Failure Scenario:**
  1. `h_a = 20`: Honest log (`link.notary = K_1`) publishes `cp_a(seq=1)` inserting `rev(state_seq=1, signed by K_1)` into `batch_root` and `denials_root`.
  2. `h = 25`: `K_1` compromised; honest owner rotates to `K_2` and confirms `0x0b(K_1, h_c = 24)` at `inclusion_height = 25` (`rev` at `h_a = 20 < 24` lawfully survives!).
  3. `h_b = 30`: Honest log publishes adjacent `cp_b(seq=2, signed by K_2)` keeping `rev` untouched in `denials_root`.
  4. Attacker submits Mode 2 (`revocation_omission`) fraud proof with `cp_a`, `cp_b`, `revocation = rev`, `rec_b = rev`, and `rec_b_inclusion` omitted.
  5. Under literal `SPEC-05:239` (*"Genesis and adjacent sequences have a known introduction height equal to the checkpoint height"*), verifier sets `h_intro = h_b = 30`. Since `inclusion_height (25) < h_intro (30)`, segment `h=20` (`K_1`) fails `CRED_ISSUER_CLOSED` and segment `h=25` (`K_2`) fails `WIRE_SIGNATURE` -> **falsely convicts the 100% honest log with permanent `LOG_COMPROMISED`!**
- **Phase-2 Test:** Execute steps 1–4 against `verify_log_fraud`; confirm whether it refuses `CHAIN_FRAME_INVALID` or falsely writes `LOG_COMPROMISED`!

### `H-S4-04` — `0x14` Dishonest-Log Evasion in Modes 2c / 3 / 4 via Retired-Key Interval Widening (`[h_0, h_b]`, `[h_a, h_intro]`, Cross-Epoch `delta == 1`)
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:227-230, 237-240, 248`
- **Attack / Failure Scenario:**
  1. **Genesis (`seq == 1`) Poisoning Immune to Mode 3:** `h=10` `K_1`, `h=100` routine rotation to `K_2`, `h_b=1000` dishonest genesis `cp_b(seq=1)` commits `rec_b` signed by retired `K_1`. Normal verifiers reject `rec_b` at `1000`, yet Mode 3 evaluates `[h_0=10, h_b=1000]` where `K_1` was active -> unconvictable!
  2. **Mode 2c Poisoning Immune Even With Exact `rec_b_inclusion`:** `cp_a(h=20, K_1)` revokes `k`, `h=25` routine rotation `K_1 -> K_2`, `h_intro=1000` dishonest `cp_b` overwrites `k` with `rec_b(state_seq=2)` signed by retired `K_1`. Evaluating `[h_a=20, h_intro=1000]` finds `K_1` at `20` -> unconvictable!
  3. **Cross-Epoch `delta == 1` (`L_0_term -> L_1 seq 2`) `0x0b` Evasion:** Check whether "adjacent sequences" covers cross-epoch `delta == 1` (else omitting `rec_b_inclusion` lets broken `K_1` evade Mode 3).
- **Phase-2 Test:** Test all 3 evasion scenarios against `verify_log_fraud`.

### `H-S4-05` — `0x0b(log_seal)` Terminal Rollback Ratchet Paradox (`SPEC-05:160`): Warm-vs-Cold Split & `TEA` Freeze Deadlock
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:117, 160, 172-173, 214, 222`
- **Attack / Failure Scenario:**
  1. Honest `L_0` publishes `cp_2(seq=2, terminal=true, h=20)`. Attacker steals `P_h` + role key, mines post-terminal `cp_3(seq=3, h=25)`, advancing warm verifier's `journal.log_heads[L_0]` to `max_seq = 3, confirmed_height = 25`. Owner confirms `0x0b(role="log_seal", h_c = 25)` at `h = 28` to preserve pre-`25` items. Client presents frozen head `cp_2(seq=2, terminal=true, h=20)`.
  2. Cold verifier admits `cp_2`. Warm verifier following `SPEC-05:160` (*"subject to the independent terminal contradiction check"*: `terminal && seq < prev_head.max_seq => LOG_COMPROMISED`) permanently bricks `L_0` with `LOG_COMPROMISED`, destroying 100% of pre-compromise items `< 25`!
  3. Policy-pinned `TEA` at `h_TEA >= h_c` before backdated `0x0b(log_seal, h_c)` deadlocks all pre-freeze history.
- **Phase-2 Test:** Seed warm journal with `max_seq=3, confirmed_height=25`, confirm `0x0b(log_seal, h_c=25)`, call `verify_log_checkpoint(cp_2[seq=2, terminal=true, h=20], is_head=True)` vs cold; test `TEA` at `h_TEA=25` + `0x0b(h_c=22)`.

### `H-S4-06` — Tier-2 SPV `last_block_hash` Multi-Page Bridge Deadlock
- *(Cross-referenced with `H-S2-01` above; independently derived in both S2 and S4 from `PROFILE-artifact-v1.md:56-61, 68`.)*

### `H-S4-07` — `0x14` Mode 2 & Mode 3 `prev_record_id` Linkage Evasion (`delta >= 2` & Shadow Substitution)
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:218, 227, 237`
- **Attack / Failure Scenario:**
  1. Mode 3 (`SPEC-05:237` (3c)) enforces `rec_b.prev_record_id != content_addr(rec_a)` **strictly when `delta == 1`**: a dishonest log publishing empty withheld `cp_2` (or handing over `L_0 -> L_1`, `delta = 2`) and committing `rec_b(state_seq = rec_a.state_seq + 1)` with forged `prev_record_id != content_addr(rec_a)` evades Mode 3!
  2. Mode 2 (`SPEC-05:227`) never checks `rec_b.state_seq == revocation.state_seq + 1 => rec_b.prev_record_id == content_addr(revocation)`, allowing shadow-record substitution at `cp_a` followed by valid `reinst` at `cp_b`.
- **Phase-2 Test:** Test Mode 3 at `delta = 2` (`state_seq 1 -> 2`, bad `prev_record_id`) and Mode 2 (`revocation state_seq=1`, `rec_b state_seq=2`, bad `prev_record_id`).

### `H-S4-08` — `LogFraudProof` Schema Omits `predecessor_terminal_denials_root`, Breaking Cross-TEA Mode 2/3 Fraud Proofs
- **Citations:** `schemas/log.schema.json:450-462, 463-611`; `spec/SPEC-05-contracts-and-credentials.md:170, 172, 222-237`
- **Attack / Failure Scenario:** On lineage `L_0 -> L_1 -> L_2` with policy-pinned `TEA` at `L_2` and `L_1_term.seq >= 2`, Mode 2/3 `LogFraudProof` cannot carry `predecessor_terminal_denials_root` (omitted from schema) to recompute `L_1.log_id` without appending `L_0_term` (which violates Pass-2 zero-trailing-entries and breaches `maxItems: 64` at depth > 65). Either cross-TEA fraud deadlocks (`CHAIN_FRAME_INVALID`) or `L_1.log_id` recomputation is skipped (shadow-epoch forgery!).
- **Phase-2 Test:** Submit Mode 2 / Mode 3 fraud proof spanning `L_1(seq=2) -> L_2(seq=3)` under pinned `TEA` at `L_2`.

### `H-S4-09` — Revocable `0x04`/`0x09` `A -> B -> A` Backdating Bypass, `0x0b` Precedence Contradiction, & Unspecified Refusal Code
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:124, 131, 152`
- **Attack / Failure Scenario:** Issuer enrolls `K_1` at `h=10`, rotates `K_1 -> K_2` at `50`, rogue `K_1` anchors revocable `0x09`/`0x04` at `h_anchor = 70` (while `K_1` is inactive!), issuer later rolls back `K_2 -> K_1` at `100` and confirms `0x0b(K_1, h_c=90)` at `110`. Checking only `h_anchor (70) >= first_active_height (10)` + live `K_1` **admits `C_rogue` anchored while `K_1` was inactive!** Also test exact refusal code for `h_anchor < first_active_height` and `CRED_ISSUER_CLOSED` vs `NAME_ROLE_CHANGED` precedence when live role rotated + `0x0b` exists (`SPEC-05:124` vs `:131/:152`).
- **Phase-2 Test:** Execute `A -> B -> A` backdated revocable `0x09`/`0x04`, `h_anchor < first_active_height`, and rotated + `0x0b` revocable `0x09`/`0x04`.

### `H-S4-10` — Handover `L_2 seq == 1` Smuggled `0x03` Reinstatement Bypassing `0x0b` via `StateRecordInclusion`
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:219, 239, 242, 248`; `schemas/log.schema.json:450-462`
- **Attack / Failure Scenario:** Dishonest log puts `0x03 || content_addr(reinst)` (`K_1`) into handover `L_2(seq=1).batch_root` at `h=100` while preserving `denials_root == L_1_term.denials_root`. After `0x0b(K_1, h_c=140)` at `150`, `L_2(seq=2)` applies `reinst` at `200` and presents `StateRecordInclusion(cp_intro = L_2 seq 1)`. Unless `StateRecordInclusion` rejects handover `seq == 1`, post-`0x0b` reinstatement is admitted and `L_2(seq=1)` cannot be convicted in Modes 2/3/4!
- **Phase-2 Test:** Present `StateRecordInclusion` pointing to handover `L_2(seq=1)` carrying `0x03` leaf.

### `H-S4-11` — `0x13`-Rebound Autonomous Party: Broken `0x08` Termination Continuity & Post-`0x13` Superseded-`B_1` Impersonation
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:27, 29, 79`; `registry/opreturn-actions.json:259`
- **Attack / Failure Scenario:**
  1. After `0x13` rebind `B_1 -> B_2` (`B_1` wiped to `{}`), `verify_termination` (`SPEC-05:79`) provides `effective_binding` resolution ONLY for emancipated `ward_origin_id`, breaking `B_2`'s ability to sign `seallink-termination/1` for contracts concluded under `B_1`.
  2. Conversely, if `P_1` is later compromised at `h = 90` (after `0x13` moved Alice to `B_2` at `80`), writing a fresh `link.grant` on superseded `B_1` and anchoring a new contract at `100` could bind `O_A`'s `B_2` identity unless `h_anchor < h_13_effective` is enforced.
- **Phase-2 Test:** Test both `verify_termination` signed by `B_2` after `0x13` and post-`0x13` new contract anchored under superseded `B_1`.

### `H-S4-12` — Contract `0x08` Closure/Registry Conflict, Non-W Seal Spend Unclosed, Historical Ward `0x08`, Dormant Pin DoS, & `verify_verdict` Stale `D26-FORK-2` Spec
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:43, 58, 76, 78-80, 92`; `registry/refusal-codes.json:29`
- **Attack / Failure Scenario:**
  1. Mempool/shallow `0x08` writes `contract` closure while returning `CHAIN_DEPTH_INSUFFICIENT` (`creates_closure: false` in registry) — check whether subsequent confirmed retry succeeds or falsely refuses `SEAL_SPENT`! Also check whether confirmed non-W/corrupt-`0x08` `contract.seal` spend still records `contract` closure.
  2. Historical confirmed ward `0x08` after post-`h_spend` `0x0f` roster transition.
  3. `verify_verdict` when Party A has `link.notary = moderator_key` or dormant `link.notary = {"p": H}` with missing manifest (testing whether code implements `D28-FORK-1` vs stale `SPEC-05:92` `D26-FORK-2`).
- **Phase-2 Test:** Execute all 3 contract termination/verdict fixtures.

### `H-S4-13` — Gatekeeper Provisional Gossip Precedence & `0x0b` Live-Key `2^53 - 1` Lockup, `handover_next_outpoint.vout` Seed Validation, & Tier-2 Registrar Custody-Break Contradiction
- **Citations:** `profiles/PROFILE-artifact-v1.md:30, 36, 42, 67, 81, 84`; `spec/SPEC-05-contracts-and-credentials.md:201`
- **Attack / Failure Scenario:**
  1. Ticket with Notary 1 `LOG_COMPROMISED` + Notary 2 provisional gossip veto -> `LOG_COMPROMISED` must NOT be masked by Step-2 gossip short-circuit!
  2. Compromised notary/release key after `0x0b` (before rotation) signs provisional gossip veto with `state_seq = 9007199254740991` (`2^53 - 1`) -> impossible to override via `head_state_seq > gossip.state_seq` unless `0x0b` is enforced on gossip!
  3. Wrong-network gossip item injected alongside valid ticket must not DoS admission via `CHAIN_MISMATCH`.
  4. Persisted/seeded `log-head` with `handover_next_outpoint.vout != 1` (or `txid != checkpoint_txid`) permitting double-handover.
  5. Tier-2 Page-1 `OP_NAME_FIRSTUPDATE` spending custom P2WSH (`OP_TRUE`) registrar `OP_NAME_NEW` under `require_custody_chain = true` (`PROFILE-artifact-v1:84` vs `:67, :81`).
- **Phase-2 Test:** Execute all 5 Gatekeeper / handover / Tier-2 registrar fixtures.

---

## Surface S5 — `FencedJournal`, Universal `ReadOnlyJournalOverlay`, `R8.5`, Sessions, Migration & Federation

### `H-S5-01` — `FencedJournal` Unbounded `fenced_at` & Historical Block Acceptance Bypassing 7200s Fence, `prior_store_lost`, `iat`, and `single_use` Cutoffs
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:225-228`; `schemas/invocation.schema.json:883-899`
- **Attack / Failure Scenario:** On a fresh start-anew journal (`pos = 0`), `append("recovery", fenced_at=1, prev_write_token=1, new_write_token=2, prior_store_lost=true, boundary_height=10, block_hash=hash(10), boundary_header_time=MTP(10))` satisfies `fenced_at > 0`, `MTP(10) > 1 + 7200`, and active-chain `(10, hash(10), MTP(10))` -> clears the 7200s fence immediately (`0s` wait) and sets `recovery_boundary_height = 10`, bypassing `prior_store_lost` exhaustion, `iat < boundary_header_time`, and `spend_h <= boundary_height`! Also test non-clearing `recovery` with bogus `block_hash`/`boundary_height` without `ChainView`.
- **Phase-2 Test:** Call `journal.append("recovery", ...)` with `fenced_at = 1` + confirmed historical block at height `0`/`10` on `ChainView(tip_height=1000, now=1700000000)`.

### `H-S5-02` — `FencedJournal` Multi-Recovery `prior_store_lost` State Clobbering / Post-Loss Bricking & `pos == 1` Auto-Detection Evasion
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:225`; `schemas/invocation.schema.json:892`
- **Attack / Failure Scenario:**
  1. Lost-store recovery at `h = 500` (`prior_store_lost = true`), fresh grant `G_new` issued at `not_before_height = 550`, then *in-place* recovery at `h = 700` (`prior_store_lost = false` or omitted): overwriting `prior_store_lost = False` resurrects pre-500 exhausted quotas; ORing `prior_store_lost |= True` while comparing against shared `recovery_boundary_height = 700` falsely bricks post-loss `G_new` (`550 <= 700`)!
  2. Explicit `prior_store_lost: false` at `pos = 1` (`prev_write_token > 0`), OR appending a non-recovery entry at `pos = 1` before `recovery` at `pos = 2`, OR replaying a persisted `pos = 1` recovery omitting `prior_store_lost`.
- **Phase-2 Test:** Run both two-recovery sequences and `pos == 1` / `pos == 2` evasion tests live and across restart replay.

### `H-S5-03` — `FencedJournal` Settlement `bucket_id` / `grant_id` Mismatch & Missing `single_use_consumed` / `closes_grant_id` Reconciliation
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:72-80, 224`; `schemas/invocation.schema.json:75, 521-559, 643-667`
- **Attack / Failure Scenario:**
  1. `commit_result` crossing a `seconds:S` / `blocks:N` bucket boundary must copy `res_line.bucket_id` (not recompute from `receipt.recorded_at`).
  2. Direct `append("settlement")` / replay checking only the 6-tuple `(account, row_ordinal?, kind, resource, unit, window)` without checking `sline.bucket_id == rline.bucket_id` and `sline.grant_id == rline.grant_id` (`account == "row"` uses `parent_grant_id != body.grant_id`) allows negative-balance quota fabrication.
  3. Omitting `single_use_consumed` on first settlement of a `single_use` reservation (or setting foreign `closes_grant_id` on a non-`single_use` reservation).
- **Phase-2 Test:** Execute cross-bucket `commit_result`, mismatched `bucket_id`/`grant_id` settlement append & replay, and `single_use_consumed` tampering tests.

### `H-S5-04` — `Pending` 1-Entry Tail Validation Bypass of `recovery_boundary_cleared == false`, Indeterminate CAS Token Bumping, & `halt` Replay Accounting
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:69, 220-225`
- **Attack / Failure Scenario:**
  1. Local WAL has `[entry_1(recovery, non-clearing), entry_2(reservation)]` (`store.pos = 2, witness.pos = 1`): Step (4) `Pending` completion runs *before* Step (5) `boundary` wait; if full-chain replay doesn't reject non-`recovery`/non-`boundary` entries while `recovery_boundary_cleared == false`, the witness advances over an unfenced entry!
  2. Indeterminate CAS read-back when another writer bumped `active_write_token` at equal `(pos, commitment)` must self-fence (`JOURNAL_FENCED`), not retry.
  3. Duplicate lines in `reservation`/`session-use`; `agent/session` `halt` `zero_debit_halt_counts` restoration and `outcome == "refused"` decrement across restart replay; `new_write_token` exceeding active witness token.
- **Phase-2 Test:** Test all 3 `FencedJournal` `Pending`/CAS/replay edge cases.

### `H-S5-05` — Pre-Grant-Auth `manifest-head` & `SEAL_SPENT` Journal Exhaustion at `verify_invocation` Step 5.5
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:150` vs `:208, 210`
- **Attack / Failure Scenario:** Attacker owning ANY Namecoin name `id/attacker` crafts a **forged `seallink-grant/1`** (bad issuer signature or foreign executor) with `recipient = {mode: "name", name: "id/attacker"}` and signs a valid `seallink-invocation/1` with `id/attacker`'s `sets.auth` key. If Step 5.5 commits `manifest-head` / `SEAL_SPENT` before Step 7c grant auth & Step 9/10d executor verification, `id/attacker` floods any executor's journal/CAS on rejected requests!
- **Phase-2 Test:** Call `admit_and_reserve` with valid `recipient.mode="name"` auth + forged `root_grant` signature (and foreign `leaf_grant.executor`) and assert `0` journal writes & `0` closures.

### `H-S5-06` — `verify_cert_entry_proof` Composite Overlay Leak & `SUBJECT_ENDED` Pre-Auth vs Post-Auth Dilemma
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:208, 210`; `spec/SPEC-03-identity-and-custody.md:93`; `vectors/RUNNERS.md:225`
- **Attack / Failure Scenario:** Present a valid public `cert_proof` + `owner_manifest` paired with (a) a forged `statement` (`WIRE_SIGNATURE` -> must write `0` entries, no `manifest-head`!), (b) `SUBJECT_ENDED` / spent `entry.seal` + forged `statement` (must write `0` entries!), and (c) `SUBJECT_ENDED` + validly signed `statement` (must persist `SUBJECT_ENDED` closure without `manifest-head`/`statement-head`!).
- **Phase-2 Test:** Execute all 3 `verify_cert_entry_proof` scenarios.

### `H-S5-07` — `verify_migration` (`stage` and `activate`) Overlay Leak, Rogue-Source Flooding, & Authentication-Boundary Contradiction
- **Citations:** `spec/SPEC-07-services-and-portability.md:36, 39-45`; `spec/SPEC-06-grants-and-delegation.md:208, 210`
- **Attack / Failure Scenario:**
  1. `mode = "stage"` with valid manifest + `SUBJECT_ENDED` `dest_executor` MUST write `0` journal entries (`SPEC-07:36`).
  2. `mode = "activate"` with rogue self-declared `source_executor` + forged `dest_accept_stmt` + `SUBJECT_ENDED` `holder` (or valid Proof (a)+(b) failing Proof (c)/(d)) MUST write `0` journal entries (no `manifest-head`, no `assent` nonce burn, no unauthenticated `SUBJECT_ENDED` flood!).
- **Phase-2 Test:** Execute `verify_migration(mode="stage")` and `verify_migration(mode="activate")` across all refusal points and inspect journal entries before/after.

### `H-S5-08` — Nested Head/Closure Leaks Across Remaining Entrypoints (`verify_bearer_session`, `verify_verdict`, `verify_federation_disclosure` Phase 2, `verify_set_entry`, etc.)
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:194-199, 208, 210`; `spec/SPEC-07-services-and-portability.md:75-82`; `vectors/RUNNERS.md:245`
- **Attack / Failure Scenario:** Audit ALL 26 entrypoints for `ReadOnlyJournalOverlay` isolation on pre-auth refusals and non-closure post-auth refusals — specifically testing `verify_bearer_session` failing `INVOKE_CONSTRAINT_FAILED`/`QUOTA_EXCEEDED` with fresh `manifests`/`notary_log_ctx`, `verify_verdict` with forged signature + fresh party `manifests`, and `verify_federation_disclosure` Phase 2 with valid `approval_command` + bad `route_hops`/`QUOTA_EXCEEDED`/cross-phase reuse AND forged `approval_command` + `SUBJECT_ENDED` recipient.
- **Phase-2 Test:** Run an exhaustive zero-pre-auth / zero-head-on-refusal test sweep across all 26 public verifier entrypoints.

### `H-S5-09` — `R8.5` Item 4 `pcap_pool_sig` Memo-Key Collision Causes False `GRANT_CHILD_WIDER`
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:107-113`
- **Attack / Failure Scenario:** `pcap_pool_sig` (`SPEC-06:111`) encodes declared pool key `q` as `(1, max_q)`, omitting other windows `w_r` declared by parent `j` on the same `(kind, resource, unit)` axis (checked by Item 3(a) `SPEC-06:108`). When `future_mask == 0` empties `capped_remaining = {}`, a parent failing Item 3(a) (`{term:100, blocks:10:50}`) and a parent passing Item 3(a) (`{term:100}`) produce identical memo keys, caching false `GRANT_CHILD_WIDER` (order-dependent!).
- **Phase-2 Test:** Inspect `SL-WIRE-017` quota narrowing; if cross-window omission is permitted, execute the exact 2-class / 4-parent counterexample and swap `pcap_0`/`pcap_1`.

### `H-S5-10` — `R8.5` Terminal-Check CPU Amplification (`MAX_R85_DP_STATES = 4096`), Step-8 Pre-Anchor R8.5 Trigger, & Item-2 Class-Collapse Completeness
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:105-113, 161-162`
- **Attack / Failure Scenario:**
  1. Because terminal checks don't consume the `4096` state budget, `64` distinct parents × `8` classes can expand `~4000` depth-7 states × `64` candidates = `~262,144` full Item-3 evaluations.
  2. Step 8 contract `machine_clause_indices` runs `root_grant.delegate` pool/template conservation BEFORE Step 9 `leaf.executor` and Step 10 issuance anchors (allowing unanchored contract-bound grants to trigger R8.5).
  3. Item-2 class collapse merges two identical-quota groups (`rows=5 + 5 = 10`) that could split across `pcap_0(6, 10)` and `pcap_1(10, 6)` -> deterministic false `GRANT_CHILD_WIDER`.
- **Phase-2 Test:** Benchmark the 64×8 R8.5 worst-case grant, test Step-8 pre-anchor R8.5 invocation order, and check exact `MAX_R85_DP_STATES = 4096` determinism.

### `H-S5-11` — Dynamic `risk_class = 1` in `verify_session_open(op="close")` & `session-terminate` Blocks Emergency Closure While Class-2 `verify_bearer_session` Keeps Exfiltrating
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:185, 188, 194`; `registry/actions.json:39-107`
- **Attack / Failure Scenario:** On a mixed `[mail/read (Class 2), mail/send (Class 1)]` or contract-bound `mail/read` bearer session, when `3600s < tip_age <= 5400s` (routine PoW variance), BOTH `verify_session_open(op="close")` (dynamically forced to Class 1!) and `verify_owner_command(session-terminate)` (Class 1) refuse `CHAIN_TIP_STALE`, while the attacker's stolen bearer token keeps calling `verify_bearer_session(mail/read)` (Class 2, `5400s`) and exfiltrating data!
- **Phase-2 Test:** Open session over `[mail/read, mail/send]` (and contract-bound `mail/read`), advance `tip_age = 4000s`, and test `op="close"`, `session-terminate`, and `verify_bearer_session(mail/read)`.

### `H-S5-12` — `verify_session_open(op="close")` Full Step-6 Re-Check Contradicts Idempotent Halt of Expired/Revoked Sessions & `extend` Secondary-Key Seal Gap
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:188-193`
- **Attack / Failure Scenario:**
  1. `SPEC-06:193` mandates `op = "close"` on an expired non-closed session returns `ADMIT`, while Step 6 (`line 190`) runs full backing-grant verification (failing `GRANT_WINDOW_CLOSED` / `SEAL_SPENT` / `NAME_ROLE_CHANGED` when the backing grant also expired/revoked!).
  2. `op = "close"` targeting unknown/closed `session_id` must NOT leak `manifest-head` during Step 6 (`§6:208`).
  3. `op = "extend"` signed by a second `sets.auth` key `K2` (`seal_2`) preserves `existing.opener_auth_seal` (`seal_1`), so spending compromised `seal_2` does not fast-halt the session.
- **Phase-2 Test:** Test all 3 `verify_session_open` lifecycle scenarios.

### `H-S5-13` — `session-terminate` Step 7b Ordering (`manifest-head` Leak), Cross-Scope `(grant_id, nonce)` Replay Collision, & Expired Session Close
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:187, 208, 218`; `schemas/invocation.schema.json:320-345, 767-811`
- **Attack / Failure Scenario:**
  1. Authenticated `session-terminate` targeting unknown/already-closed `session_id` with newer `owner_manifest` must refuse `SESSION_INVALID` with `0` journal writes (no `manifest-head` leak!).
  2. `cmd.payload.nonce == open.payload.nonce`: `verify_owner_command` checks `scope = "owner-command"` only, then appends `session-state(op="close", grant_id=existing.grant_id, nonce=cmd.payload.nonce)`, colliding with `(grant_id, nonce)` either live (`INVOKE_REPLAY` blocking emergency termination!) or on restart replay (`JOURNAL_LOST`!).
  3. Verify `session-terminate` on an expired-but-non-closed session, and disabled `"bearer-sessions"` + malformed schema (`ACTION_UNSUPPORTED` before `WIRE_MEMBER`).
- **Phase-2 Test:** Execute all 3 `session-terminate` tests including restart `replay_persisted_entries`.

### `H-S5-14` — Multi-Capability Bearer Session Cross-Action Non-Count Quota Self-Bricking (Incl. `op="halt"`), 96-Line `WIRE_SIZE`, & `bundle.runtime_config_sha256` Substitution
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:69, 190, 199, 208`; `schemas/invocation.schema.json:835-839`; `vectors/RUNNERS.md:120, 122`
- **Attack / Failure Scenario:**
  1. Because `SPEC-06:199` never suppresses non-count quotas (`cost`/`tokens`/`duration`/`bytes`/`coins`) across actions, a bearer session over `[agent/session(starts+duration), agent/tool(calls+cost)]` pulls `seallink/cost` into `agent/session` (`op="start"` AND `op="halt"`!) and `seallink/duration` into `agent/tool`, failing closed `QUOTA_EXCEEDED` on every call!
  2. 96-line `session-use` (`32` quotas × `own`/`row`/`session` with long `resource`/`unit`) can exceed `JournalEntry` `65,536` B (`WIRE_SIZE`).
  3. Untrusted `bundle.runtime_config_sha256` substituting for missing or mismatched `executor_cfg.runtime_config_sha256` (`SPEC-06:208`).
- **Phase-2 Test:** Test multi-capability bearer session (`agent/tool` and `agent/session op="halt"`), 96-line `session-use` sizing, and `bundle.runtime_config_sha256` injection.

### `H-S5-15` — `verify_migration(activate)` Spend-Hint Spoofing, Merged Hint Overflow (`> 256`), Bare `absent_from_utxo` / Shallow Spend, & `source_journal_pos == 0` Truthiness Rollback
- **Citations:** `spec/SPEC-07-services-and-portability.md:40, 43`; `schemas/invocation.schema.json:867, 1101-1107`; `vectors/RUNNERS.md:277`
- **Attack / Failure Scenario:**
  1. `predecessor_seal_spend_hints` pointing to a confirmed Profile W tx that does NOT spend `(seal_txid, seal_vout)`, or disagreeing with materialized `spent_by_txid`, or pointing to an unconfirmed/orphan/shallow (`< operator_min_depth`) spend while creation tx is old (`p_cre_h` deep).
  2. Top-level `inputs.predecessor_seal_spend_hints` merged with `export_bundle.predecessor_seal_spend_hints` exceeding `256` distinct outpoints or carrying non-canonical vout (`"00"`, `4294967296`).
  3. Bare `absent_from_utxo: true` without explicit confirmed Profile W spender must refuse `SERVICE_MIGRATION_INVALID`.
  4. Back-to-back migrations with `source_journal_pos == 0` bypassing naive `if prev_pos and pos <= prev_pos:`.
- **Phase-2 Test:** Execute all 4 migration activation fixtures.

### `H-S5-16` — `station_slot_bindings` Explicit Revocation `[]`/`{}` Truthiness Erasure & `mailbox_bindings` Post-Transfer Takeover via `owner_policy` Contradiction
- **Citations:** `profiles/PROFILE-agent-v1.md:49`; `profiles/PROFILE-mail-v1.md:63`; `spec/SPEC-06-grants-and-delegation.md:30, 173, 208`
- **Attack / Failure Scenario:**
  1. `executor_cfg.station_slot_bindings = {}` or `{target: []}` falling through falsy checks to self-ownership, admitting revoked grants!
  2. Self-ownership without `executor_cfg.pin` falling back to bare `issuer.name == executor.name`.
  3. `mailbox_bindings[target]` carrying `owner_policy = P_alice` while `id/alice` was transferred on Namecoin to `id/mallory` (`owner_policy = P_mallory`, same `(name, registration)`): following `PROFILE-mail-v1:63` / `SPEC-06:30, 173` instead of `SPEC-06:208` allows `id/mallory` to take over `id/alice`'s hosted mailbox!
- **Phase-2 Test:** Test `station_slot_bindings = {}` and `{target: []}` (both `admit_and_reserve` and `verify_bearer_session`), and `mailbox_bindings` with mismatched `owner_policy`.

### `H-S5-17` — Federation Phase-1 / Phase-2 `prior_store_lost` Quota Exhaustion Bypass, Phase-2 Multi-Capability `discloses_data`, & Ward Quorum Downgrade
- **Citations:** `spec/SPEC-07-services-and-portability.md:70, 74-83`; `spec/SPEC-06-grants-and-delegation.md:225`
- **Attack / Failure Scenario:**
  1. Phase-1 screening grant (`not_before_height = 100`) exhausts quotas, then start-anew recovery (`prior_store_lost = true`, `boundary_height = 200`) runs. Phase 1 has no `iat`; if `verify_federation_disclosure` omits `prior_store_lost` exhaustion, screening quotas reset to `0` -> **double-spend**! (Test Phase 2 with quotas too.)
  2. Phase-2 grant carrying 2 capabilities `[mail/read (discloses_data=true), agent/brief (discloses_data=false)]` vs single `[agent/brief]` (`discloses_data=false`).
  3. Phase-1 repeated 4-tuple `[max=10, max=3]` under `max_screening_cap = 5` (combine-before-cap vs cap-before-combine).
  4. Phase-1 ward grant carrying `[mail/read (routine_read), agent/brief (effect_grant)]` checked with `routine_read`-only guardian quorum (detecting `capabilities[0]`-only downgrade).
- **Phase-2 Test:** Execute all 4 federation fixtures.

### `H-S5-18` — `D28-FORK-9` Federation Metering Underspecified Publication Order & `p` Anchor (Clean-Room Journal Hash-Chain Fork)
- **Citations:** `spec/SPEC-07-services-and-portability.md:79-82`
- **Attack / Failure Scenario:** `SPEC-07:79-82` omits the exact relative publication order among deferred `manifest-head`, `nonce(scope="owner-command")`, and synthetic 64-line `(reservation, settlement)` batches, and whether `p` is `journal.pos` before outer commits or immediately before batching — risking clean-room `journal_commitment` / `invocation_id` forks.
- **Phase-2 Test:** Inspect exact emitted journal entries, `p`, `nonce`, `invocation_id`, and `c(n)` on Phase-2 federation with fresh `owner_manifest` and `> 64` quota keys (`i = 0, 64`).

---

## Surface S6 — Supply-Chain, Promotion Gate & Conformance Tooling

### `H-S6-01` — Non-AST-Scoped / Escape-Blind Bijective `<RELEASE_TAG>` Normalization in Normative JSON
- **Citations:** `CONFORMANCE.md:70, 90-95, 103`; `conformance/schemas/*.schema.json`; `schemas/*.schema.json`; `registry/*.json`
- **Attack / Failure Scenario:** Text/regex substitution without AST field-scope checking (`$id`-only on `schemas/*.schema.json`, `$id`+`$ref`-only on `conformance/schemas/*.schema.json`, root `"version"`-only on `registry/*.json`) allows mutating a normative `const`/`pattern`/`description` or nested `"$id"`/`"version"` across `rcN -> final` while keeping `normative_content_sha256` identical; raw-text placeholder checks miss JSON escapes (`\u003cRELEASE_TAG\u003e`, `\/`); compact vs whitespace-varied JSON (`{"$id":"..."}`, `"$id" : "..."`) and prefix tags (`v1.0.0` vs `v1.0.0-rc1`) can break round-trip bijectivity.
- **Phase-2 Test (`verify_rc1_gate.py`):** Test non-`$ref` release URLs, nested `$id`/`version`, `\u003cRELEASE_TAG\u003e` and `\/` escapes, compact/weird-whitespace JSON, and reverse-substitution bijectivity.

### `H-S6-02` — Markdown Placeholder-Line Swap & `GUIDE-01` Promotion Allowlist Abuse
- **Citations:** `CONFORMANCE.md:70, 91-92, 98, 101, 103`; `vectors/RUNNERS.md:1, 3`
- **Attack / Failure Scenario:** Standalone `- **Version:** \`<RELEASE_VERSION>\`` on a later line of a Markdown file can be swapped with line 3 between RC and final while keeping `normative_content_sha256` equal (breaking reverse-substitution); test same on `vectors/RUNNERS.md` line 1 and test prose/mode edits on allowlisted `guides/GUIDE-01-custody-and-signers.md`.
- **Phase-2 Test (`verify_rc1_gate.py`):** Run Markdown placeholder swap and `GUIDE-01` mutation tests.

### `H-S6-03` — `--promoted-from` Bypass, Tag-Classification Confusion (`rc0`/`rc01`/`rc.1`), & Git-Tree vs Filesystem Diff Evasion
- **Citations:** `CONFORMANCE.md:68, 70, 76`; `conformance/schemas/independent-verification.schema.json:8-14`
- **Attack / Failure Scenario:**
  1. Substring draft checks (`"-draft." in tag`) bypassing RC/final gate on `v1.0.0-rc1-draft.1`; leading-zero `rc01` / zero `rc0` / duplicate `rc1` + `rc.1`.
  2. Self-promotion (`--promoted-from <final_root>`), cross-version (`v0.9.0-rc1 -> v1.0.0`), or draft promotion (`v1.0.0-draft.28 -> v1.0.0`).
  3. Workflows picking highest `vX.Y.Z-rc*` tag before verifying its SSH signature against `refs/seallink/trusted-main:ALLOWED_SIGNERS` (unsigned `rc999` DoS/spoofing).
  4. Filesystem `os.walk` vs `git ls-tree` missing symlinks (`120000`), gitlinks/submodules (`160000`), or executable-bit mode flips (`100644` vs `100755`), or falsely breaking under Linux `umask 0002` (`0o100664`).
- **Phase-2 Test (`verify_rc1_gate.py`, `.github/workflows/{release,deploy-site}.yml`):** Audit tag classification, `--promoted-from` RC-tag binding, SSH verification of promoted RC, and tree diffing.

### `H-S6-04` — Unverified `chain-tested` Maturity Inflation & `repo_commit` / `total_cases` Attestation Gaps
- **Citations:** `CONFORMANCE.md:65, 67, 69-70, 74, 76`; `conformance/schemas/independent-verification.schema.json:15-21, 72-170`
- **Attack / Failure Scenario:** `CONFORMANCE.md:70` (`11/11 dual-impl`) contradicts `:76` (`dual-impl` or `chain-tested`, with zero mainnet-trace digest in schema!); test uniform-digit `repo_commit` (`0000...`, `aaaa...`), identical Go/Rust `repo_commit`, exact `total_cases == len(live_ndjson_lines)`, and live checking of all 11 `vector_suite_sha256` entries.
- **Phase-2 Test (`verify_rc1_gate.py`):** Test all 4 attestation validation checks.

### `H-S6-05` — SSH Key Canonicalization, `sk-*` `application` / SEC1 Aliasing, Duplicate-Principal Shadowing, & `SSHSIG` Malleability
- **Citations:** `CONFORMANCE.md:68, 74, 113, 124-132`; `conformance/schemas/independent-verification.schema.json:28-41`
- **Attack / Failure Scenario:**
  1. Reusing identical underlying Ed25519 or P-256 key across `ssh-ed25519` <-> `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256` <-> `sk-ecdsa-sha2-nistp256@openssh.com`, two `sk-*` keys with distinct `application` strings, or compressed vs uncompressed SEC1 ECDSA point encoding to bypass `go_signing_pubkey != rust_signing_pubkey` and `ALLOWED_SIGNERS` separation.
  2. Signer-file trailing comments, `namespaces="*"` options, non-canonical base64 / trailing blob bytes, duplicate lines for the same principal (dict last-wins hiding an `ALLOWED_SIGNERS` collision), leading-`-` principals (`-f` flag injection into `ssh-keygen`).
  3. `PROTOCOL.sshsig` binary parser: non-empty `reserved`, wrong `namespace`, trailing bytes, off-curve/infinity points on `nistp256`/`nistp384`/`nistp521`, Ed25519 torsion / `y >= p`.
- **Phase-2 Test (`verify_rc1_gate.py`):** Test all 3 SSH key / signer-file / `SSHSIG` classes.

### `H-S6-06` — Attestation JSON Escaping Desync, §4.1 HTML OpenSSH Digest / XSS (`build_site.py`), Gated Archive Leakage, & CI `sys.path` Shadowing
- **Citations:** `CONFORMANCE.md:68, 70, 107, 115-132`; `spec/SPEC-00-architecture.md:114`
- **Attack / Failure Scenario:**
  1. `ensure_ascii=True` or HTML escaping in attestation payload serialization on non-ASCII / `<>&` `toolchain`.
  2. `build_site.py`: HTML-encoding or global tag replacement corrupting `CONFORMANCE.md §4.1` OpenSSH golden digest/signature; post-RC allowlisted `README.md`/`CHANGELOG.md` or `toolchain` XSS; draft/unsigned tags or `profiles/drafts/` leaking into gated RC/final archives.
  3. CI workflows (`release.yml`, `deploy-site.yml`): verify `refs/seallink/trusted-main` pins ALL transitively imported `tools/*.py` modules and invokes `python3 -I`/`-P` so an untrusted tag cannot shadow imports via cwd `.py`/`.so`/package dirs.
- **Phase-2 Test (`verify_rc1_gate.py`, `build_site.py`, `.github/workflows/*.yml`):** Inspect serialization, HTML rendering, archive gating, and CI Python isolation.

### `H-S6-07` — `conformance/floor.json` Fail-Closed Parsing & Silent Corpus-Floor Downgrade
- **Citations:** `CONFORMANCE.md:63, 70, 82`; `vectors/RUNNERS.md:8, 396, 399`
- **Attack / Failure Scenario:** Unschema'd and unhashed `conformance/floor.json` fuzzed with missing file, `{}`, `NaN`/`Infinity` (`actual < NaN == False` in Python!), `false`/`true` (`isinstance(False, int)` -> `0`!), negative ints, floats, string numbers, duplicate keys, extra/typo keys, and omitted/duplicated `required_vector_suites`.
- **Phase-2 Test (`speclint.py`, `verify_rc1_gate.py`):** Fuzz `floor.json` loader across every malformed input class.

### `H-S6-08` — `SHA256SUMS` Parser Ambiguity, Path Traversal, Duplicates, & `run_traces_regtest.py --self-check` 17-vs-27 Coverage Gap
- **Citations:** `CONFORMANCE.md:67, 70, 76, 82, 89`
- **Attack / Failure Scenario:** Malformed `SHA256SUMS` with truncated/uppercase hex, single-space/`\t`/`*filename`/CRLF, `./observed-traces.json` or `../` path traversal, duplicate filenames (first-match vs dict-last-wins), extra unhashed sibling tampering (`trace-07-tier2-spv-fixture.json`, `run_traces_regtest.py`); plus verifying whether `run_traces_regtest.py --self-check` hashes all 27 (17 schemas + 10 registries) vs only 17 (`CONFORMANCE.md:70`).
- **Phase-2 Test (`verify_rc1_gate.py`, `speclint.py`, `run_traces_regtest.py`):** Test `SHA256SUMS` parser and audit `--self-check` file list.

### `H-S6-09` — Canonical NDJSON Duplicate/Missing Rows, `ok: false` Acceptance, & Invisible Non-NDJSON Pre-Checks
- **Citations:** `vectors/RUNNERS.md:199, 319, 349, 363, 380-426`; `schemas/runner-contract.schema.json:7379-7778`
- **Attack / Failure Scenario:** Duplicate `id`s within or across suites, `total_cases != len(cases)`, `ok: false` row emission with exit 0, CRLF/BOM/trailing-blank-line/HTML-escaped NDJSON, and verification that the 5 non-NDJSON pre-checks (`cpfp_anchor`, `trace-01` MIME, `trace-03` R8.5/R8.6) actually run in `speclint.py`.
- **Phase-2 Test (`speclint.py`, `verify_rc1_gate.py`):** Audit NDJSON generator and validator.

### `H-S6-10` — Runner Contract Ambiguities (`journal_cas_fence`, `JournalSeed`, `MultiStepJournalStep`, `manifests` Precedence)
- **Citations:** `vectors/RUNNERS.md:80, 99, 107, 111, 113, 122, 139, 270, 273, 275`; `schemas/runner-contract.schema.json`
- **Attack / Failure Scenario:** Clean-room divergence from `journal_cas_fence` hidden Replica B auto-fencing (`RUNNERS.md:80` vs `:273`), `JournalSeed` `fenced_at: 0` / `write_token: 0`, `MultiStepJournalStep` `bearer_session` omitting `slot_binding`, and `inputs.manifests[name]` hash mismatch vs `chain.manifests[m.h]` fallback.
- **Phase-2 Test (`speclint.py`, `seallink_verifier.py`):** Audit all 4 contract behaviors.

### `H-S6-11` — `ColdNamecoinObserver` 256-Block Spend-Scan DoS Amplification & Seal-Kind Misclassification
- **Citations:** `CONFORMANCE.md:53`; `conformance/schemas/chainview.schema.json:192-208`
- **Attack / Failure Scenario:** Unauthenticated spent outpoints triggering repeated 256-block `getblock(verbosity=2)` RPC scans (CPU/RPC DoS & `CHAIN_OBSERVATION_VOID`), and misclassifying single-use `0x11` or state-carrying `0x09`/`0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x12`/`0x14` seals spent > 256 blocks ago as `absent_from_utxo: true` instead of failing closed `CHAIN_UNHEALTHY`.
- **Phase-2 Test (`tools/nc_rpc_adapter.py`):** Audit spend-scan bounds/caching and seal-kind classification.

### `H-S6-12` — `ColdNamecoinObserver` Mempool BFS Fan-Out, Dual-`gettxout` RBF/Eviction Race, & Unscoped `0x0c`/`0x13` Discovery
- **Citations:** `CONFORMANCE.md:53`; `conformance/schemas/chainview.schema.json:192-208, 241-250`
- **Attack / Failure Scenario:** Non-`*_vout` / `P2A` / `0x14` outputs entering BFS (exhausting `max_spend_hops = 257`), dual-`gettxout` race when `gettxout(include_mempool=True)` is `None` and `gettxout(include_mempool=False)` is non-`None` (mempool eviction/RBF blindness or emitting both `spent_by_txid` and `absent_from_utxo`), and unconfirmed/untracked `0x0c`/`0x13` triggering `name_history` walks.
- **Phase-2 Test (`tools/nc_rpc_adapter.py`):** Audit BFS filter, dual-`gettxout` race handling, and `0x0c`/`0x13` discovery scoping.

### `H-S6-13` — `ColdNamecoinObserver` False `absent_txids` Certification on Non-`-5` RPC Errors or Lagging `txindex`
- **Citations:** `CONFORMANCE.md:53`; `conformance/schemas/chainview.schema.json:337-341`
- **Attack / Failure Scenario:** Catching generic RPC/network exceptions (instead of strictly structured JSON-RPC `error.code == -5`) or querying a `txindex` whose `best_block_height < tip_h` (or slipped behind mid-observation) falsely certifies existing transactions as `absent_txids`, corrupting `0x13`/`0x0c` inertness.
- **Phase-2 Test (`tools/nc_rpc_adapter.py`):** Audit `absent_txids` error handling and `getindexinfo` bracket checks.

### `H-S6-14` — `ColdNamecoinObserver` IEEE-754 Float-to-Satoshi Rounding, Non-UTF-8 `name_history` Mangling, & Unvalidated `ChainView` Map Keys
- **Citations:** `CONFORMANCE.md:33, 43, 53`; `conformance/schemas/chainview.schema.json:222-226, 325-356`
- **Attack / Failure Scenario:** Parsing RPC JSON amounts via IEEE-754 `float` (`int(v * 1e8)` violates `CONFORMANCE.md:43` and corrupts `value_sat`), crashing/mangling on hostile non-UTF-8 `OP_NAME_UPDATE` values, and accepting uppercase hex keys or `"00"` vout keys in `ChainView` maps.
- **Phase-2 Test (`tools/nc_rpc_adapter.py`, `tools/seallink_verifier.py`):** Inspect RPC JSON float parsing, raw-tx `CNameScript` decoding, and `ChainView` key validation.

### `H-S6-15` — `ColdNamecoinObserver` Operational Clock Persistence, `clock_mode` Mainnet Downgrade, & Comparison-Node / `pre_effect_recheck` Boundaries
- **Citations:** `CONFORMANCE.md:53-54`; `conformance/schemas/chainview.schema.json:18-43, 280-324`
- **Attack / Failure Scenario:** Allowing `clock_mode="regtest_deterministic"` on `main`, non-atomic clock file writes / silent watermark reset to `0`, evicting active `tip_hash` from `first_sight_by_hash`, comparison peers missing genesis verification / aliasing reading node / missing RPC timeouts & size caps, and `pre_effect_recheck` bracket verification.
- **Phase-2 Test (`tools/nc_rpc_adapter.py`, `tools/seallink_verifier.py`):** Audit clock persistence, `clock_mode` guard, comparison peers, and `observation_bracket` enforcement.

---

## Consolidated Clean-Room Spec / Schema / Registry / Runners Contradictions Register

Selected high-signal normative contradictions found strictly during blind Phase-1 reading (to be tested against unmodified `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` in Phase 2):

1. **`C-S1-01` (`SPEC-01:93` & `SPEC-03:193` vs `SPEC-01:203`):** `https://localhost` allowed without `allow_localhost_fido2` vs *"Localhost WebAuthn origins require the explicit development flag even over HTTPS."*
2. **`C-S1-02` (`SPEC-01:203` vs `SPEC-01:241(2b)`):** `age` address requires exact 32-byte lowercase Bech32 with `age` HRP vs loose regex `age1[a-z0-9]{1,256}`.
3. **`C-S1-03` (`SPEC-03:102-104` internal):** Permitted device-at-equality replacement creates conflicting duplicate `(set_seq, seq)` rank forbidden by order-independent seeding; live `D1(seq=2, nb=1500)` after `R1(seq=1, nb=2000)` flips back to `R1` on reload.
4. **`C-S1-04` (`SPEC-01:21` vs `SPEC-01:201`):** Untyped `ClauseObject` 65,536 B ceiling *"before string checks"* and LF-with-unknown-member (`WIRE_STRING` vs `WIRE_MEMBER`).
5. **`C-S1-05` (`SPEC-01:241` internal):** `ssh://` restricted strictly to `transport == "ssh"` vs item `(3)` dispatching `scheme == "ssh"` on any transport.
6. **`C-S1-08` (`SPEC-03:43` internal):** `SL-IDEN-003` Sentence 2 omits disclosed BIP-340 `AuthEntry`/`DeviceEntry` keys from multi-key sets `R` and union `U`.
7. **`C-S1-09` (`SPEC-01:219, 221, 252` vs `object-types.json`):** `MigrationExportBundle` has no `type` yet Step 9b.4 mandates recursive signature verification on it and Step 7b omits it.
8. **`C-S2-01` / `C-S4-11` (`PROFILE-artifact-v1:58-61` vs `:68`):** Post-registration multi-page header bridges vs mandatory `headers[0].height == expected_cursor.height + 1`.
9. **`C-S2-02` (`PROFILE-artifact-v1:53, 68` vs `:67`):** `entries_seen = 0` vs `= 1` on Page 1 when `registration_height > at_height`.
10. **`C-S2-03` / `C-S4-12` (`PROFILE-artifact-v1:67, 81` vs `:84`):** Non-SealLink P2WSH registrar `OP_NAME_NEW` (`custody_broken = false`, any witness) vs single-item witness & custody break.
11. **`C-S2-04` (`SPEC-02:292` vs `registry/opreturn-actions.json:100, 150`):** `SPEC-02:292` calls `0x04`/`0x09` "batch anchors" requiring `proof.root == op_return.commitment`.
12. **`C-S2-05` (`chainview.schema.json:145-152` vs `SPEC-02`):** `{"unparseable": true}` mempool update defined in schema, undocumented in `SPEC-02` (referenced in `SPEC-03:44`).
13. **`C-S2-07` (`chainview.schema.json:63` vs `profile-artifact.schema.json:153`):** `unknown_unspent_spk.spk_hex` allows arbitrary even hex (non-SegWit) in Tier-1 `ChainView` vs SegWit-v0-only in Tier-2.
14. **`C-S2-10` (`PROFILE-artifact-v1:93-94` vs `:96`):** `regtest` genesis `height == 0` `chain_id == 0` vs `chain_id == 0x0001` for `height >= nLegacyBlocksBefore (0)`.
15. **`C-S3-01` (`SPEC-04:179` vs `SPEC-04:219`):** Withheld `opened_majority_unix` with historical `0x10` refuses `ORIGIN_STATUS_INCOMPLETE` with no `capacity/1` exception vs `capacity/1` locking out veto even when opening is missing.
16. **`C-S3-02` (`SPEC-04:49` vs `SPEC-04:96`):** Non-Profile-W `status_seal` spend returns `CHAIN_TX_CONSTRUCTION` vs `ORIGIN_STATUS_INCOMPLETE`.
17. **`C-S3-03` (`SPEC-04:250` vs `:250, 257, 258, 267`):** Proposer `B_1` check *"through `H`"* (`<= H`) contradicts `H - 1` cap, `[h_13, H)` veto cutoff, and `first_error_height >= cutoff` (`< H`).
18. **`C-S3-04` (`SPEC-04:45-48` vs `:54-55, 123`):** `(name, registration)` cold-rotation-invariant authority matching vs *"exact authority `NamePin`"* (includes `owner_policy`).
19. **`C-S3-05` (`SPEC-04:49` vs `:63, 120, 198`):** Late duplicate `0x09` anchor must still return `SUBJECT_ENDED` and persist closure vs `binding_seal` (`ORIGIN_BINDING_INVALID`) and `h_init < h_origin` ordering.
20. **`C-S4-01` (`SPEC-05:43` vs `SPEC-05:58`):** `0x07` non-W (`CHAIN_TX_CONSTRUCTION`) / shallow (`CHAIN_DEPTH_INSUFFICIENT`) vs *"returns `CHAIN_FRAME_INVALID` without fallback"*.
21. **`C-S4-02` (`SPEC-05:76` vs `SPEC-05:92`):** `D28-FORK-1` neutrality (`link.notary`, `keys.arbiter`, no dormant subset enum, inactive former guardians) vs stale `D26-FORK-2` in `verify_verdict`.
22. **`C-S4-03` (`SPEC-05:76` vs `SPEC-05:43` & `contract.schema.json:38-39`):** Neutrality & `not_before_height >= 1` for `seal.template == "arbiter_or_both"` without off-chain arbiter/moderator.
23. **`C-S4-04` (`SPEC-05:80` vs `registry/refusal-codes.json:29`):** Mempool/shallow `0x08` writes durable `contract` closure while returning `CHAIN_DEPTH_INSUFFICIENT` (`creates_closure: false`).
24. **`C-S4-05` (`SPEC-05:124` vs `:131, :152`):** Revocable `0x04`/`0x09` `0x0b` (`CRED_ISSUER_CLOSED`) before `NAME_ROLE_CHANGED` vs `NAME_ROLE_CHANGED` before `CRED_ISSUER_CLOSED`, plus missing refusal code for `h_anchor < first_active_height`.
25. **`C-S4-06` (`SPEC-05:160` internal):** `0x0b(log_seal)` rollback ratchet down to pre-`h_c` terminal head vs unconditional terminal contradiction check (`LOG_COMPROMISED`).
26. **`C-S4-07` (`SPEC-05:218` vs `:237`):** `prev_record_id == content_addr(prev)` across every epoch vs Mode 3 checking it strictly at `delta == 1`.
27. **`C-S4-08` (`SPEC-05:239` sentence 3 vs sentence 7 & `:248`):** *"In Modes 2c, 3 and **4**, a `0x0b(role)` break..."* vs Mode 4 ignoring content-role `0x0b` (`CRED_ISSUER_CLOSED` excluded).
28. **`C-S4-10` (`SPEC-05:170` vs `schemas/log.schema.json:463-611`):** `predecessor_terminal_denials_root` omitted from `LogFraudProof` Mode 2 & Mode 3.
29. **`C-S5-01` (`PROFILE-mail-v1:96, 111-112` vs `vectors/RUNNERS.md:19, 352`):** `trace-01` closure `subject_kind = "seal"` (`SEAL_SPENT`) vs `"grant"` (`GRANT_CLOSED`).
30. **`C-S5-02` (`SPEC-06:188` vs `vectors/RUNNERS.md:54`):** `verify_session_open` dynamic `min(risk_class)` (Class 1 for contracts/Class-1 actions) vs fixed `risk_class = 2`.
31. **`C-S5-03` (`SPEC-06:156` vs `invocation.schema.json:560-568` & `refusal-codes.json:53`):** `SPEC-06:156` cites "`guardian_slot` `GUARDIAN_INACTIVE` closures", which is invalid under `ClosureCause` enum (`SEAL_SPENT`).
32. **`C-S5-04` (`SPEC-06:208` vs `SPEC-06:30, 173` & `PROFILE-mail-v1:63`):** `mailbox_bindings` `owner_policy` matching mandatory vs omitted.
33. **`C-S5-05` (`SPEC-06:150` vs `SPEC-06:208, 210`):** Step 5.5 committing `manifest-head` & `SEAL_SPENT` pre-grant-auth vs universal `ReadOnlyJournalOverlay`.
34. **`C-S5-06` (`SPEC-06:208` vs `SPEC-06:210` & `SPEC-07:36, 39-44`):** `SUBJECT_ENDED` closure flush timing in `verify_cert_entry_proof`, `verify_migration`, and `verify_federation_disclosure` Phase 2.
35. **`C-S5-08` (`SPEC-06:193` vs `SPEC-06:190`):** `op = "close"` idempotent halt on expired session vs Step-6 full backing-grant verification.
36. **`C-S6-01` (`CONFORMANCE.md:70` vs `:76`):** `11/11 dual-impl` vs `dual-impl` or `chain-tested` (with zero mainnet-trace field in `independent-verification.schema.json`).
37. **`C-S6-02` (`CONFORMANCE.md:70` vs `:16` & `SPEC-00:94`):** `run_traces_regtest.py --self-check` says *"all 17 schemas/registries"* vs `27` (`17` schemas + `10` registries).
38. **`C-S6-03` (`vectors/RUNNERS.md:80` vs `:273`):** `journal_cas_fence` default witness synthesis vs hidden Replica B token-2 recovery.
39. **`C-S6-04` (`vectors/RUNNERS.md:78, 99, 111, 113, 122, 270` vs `schemas/runner-contract.schema.json`):** Corrupted §2.0 row (`is_head`), `LogHeadSeed.denials_root` requiredness, `MultiStepJournalStep` `bearer_session` missing `slot_binding`, `JournalSeed.recovery_epoch_cutoff.fenced_at` `Uint53` vs `PositiveUint53`, `MatrixCase` vs `SecurityCase` drift.

---

## Phase-2 Execution Plan

1. Commit and push this `HYPOTHESES.md` checkpoint cleanly as Commit #1 on `audit/draft28-premerge-redteam-b` before reading any file in `tools/`, `vectors/*.json`, or `.github/`.
2. Inspect `tools/*.py`, `vectors/*.json`, and `.github/workflows/*.yml` at `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb`.
3. Verify Python 3.11/3.12+ environment with hash-pinned `tools/requirements-ci.txt` and active Draft 2020-12 `jsonschema`, and confirm the baseline `4,897`-row canonical NDJSON SHA-256 (`47e2f2655ba818a880fe7e3d3ea0c23bed0d731c7360ba0dd5ddbf82912d9d30`).
4. Systematically verify all 85 Phase-1 hypotheses AND perform fresh white-box code-level bug hunting across `tools/seallink_verifier.py`, `tools/seallink_ref.py`, `tools/nc_rpc_adapter.py`, `tools/verify_rc1_gate.py`, `tools/speclint.py`, `tools/build_site.py`, `conformance/traces-regtest/run_traces_regtest.py`, and `.github/workflows/*.yml`.
5. Write standalone, public-API-only reproducible PoCs (with paired positive exploit/defect + honest/negative control assertions, strict Draft 2020-12 `jsonschema`, zero private helpers, zero monkey-patching) for every confirmed Class I and Class II finding, capture `repro.log`, author `REPORT.md`, and push Commit #2 with zero diffs outside `audit-artifacts/draft28-premerge-redteam-b/`.
