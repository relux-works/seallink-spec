# Phase 1 — Blind Spec-Only Threat Model & Attack Hypotheses

- **Target Repository:** `relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.22`
- **Target Commit:** `20750efe02d677e7ec7922bb781577bebe9f4c81` (tree `8beb5f0692f5962cecd31346692140f923200ea3`, tag `ff9ed4b92d6afa929c0629064a3082c93f57ca84`)
- **Audit Mode:** Cold-start, unanchored, zero-prior-context Phase 1 (strictly normative corpus ONLY: `spec/`, `profiles/PROFILE-*.md`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`). Zero inspection of `tools/`, `CHANGELOG.md`, `decisions/`, `git log`, `git diff`, or any `audit/*` branch prior to this commit.
- **Total Hypotheses:** 30 concrete attack hypotheses spanning all 5 protocol surfaces.

---

## Surface 1: Wire Format, Cryptography & Hardware Auth

### H1-01 — SSRF & Locator URI Smuggling via Trailing-Dot FQDNs, Non-Canonical IPv4 Literals, Case Variations, Uppercase `magnet:` Params, and `NameValue.nostr.relays` / `Card.avatars` Traversal Gaps
- **Target Invariant:** `SL-WIRE-018` (Step 9b.2 `WIRE_STRING`), `SL-IDEN-009` SSRF defense (`registry/locator-schemes.json` sole SSOT).
- **Attacker Model:** Unauthenticated or remote publisher supplying malicious `seallink-card/1`, `seallink-manifest/1`, `seallink-statement/1` (`profile-section`), or on-chain `NameValue.nostr.relays` URIs to force verifiers/clients to probe internal services (`127.0.0.1`, RFC 1918, cloud metadata `169.254.169.254`) or bypass wire SSRF filters.
- **Attack Mechanism:**
  1. **Trailing-dot FQDN bypass:** `https://localhost./x`, `https://evil.localhost./x`, `https://meta.internal./x`, `https://printer.local./x`, `https://home.arpa./x`, `wss://localhost./`, `blossom://localhost./<64hex>`, `sftp://localhost./etc/passwd`. `HttpsUri`, `RelayUri`, and `LocatorUri` regexes in `schemas/common.schema.json` permit trailing `.`, and neither `SPEC-01 §7 Step 9b.2` nor `registry/locator-schemes.json` specifies stripping trailing dots before matching `block_nonpublic_dns_names` / `block_nonpublic_dns_suffixes`.
  2. **Non-canonical IPv4 literal bypass:** `https://127.1/x`, `https://2130706433/x`, `https://0x7f000001/x`, `https://0177.0.0.1/x`, `https://169.254.43518/latest/meta-data/`. Standard strict `ip_address()` parsers reject these as non-IP strings, causing naive implementations to classify them as public DNS names while OS resolvers (`getaddrinfo` / `inet_aton` / HTTP clients) dial loopback or link-local metadata endpoints.
  3. **Case sensitivity & `magnet:` parameter casing:** Uppercase hosts (`https://LOCALHOST/x`, `https://[::FFFF:127.0.0.1]/x`) or uppercase forbidden `magnet:` query keys (`magnet:?xt=urn:btmh:1220<64hex>&TR=http://169.254.169.254/`, `WS=...`, `X.PE=...`).
  4. **Missing Step 9b.2 paths:** Verify whether `Card.avatars.<key>.locators[]` (note `Card.avatars` is listed in the Step 9a / 9b.3 opaque-map skip list!) and `NameValue.nostr.relays` (`SPEC-03 §4` vs `SPEC-01 §7 Step 9b.2`) actually run full Step 9b.2 SSRF checks.
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:221,231-238`, `spec/SPEC-03-identity-and-custody.md:168`, `registry/locator-schemes.json:15-92`, `schemas/common.schema.json:209-239`, `schemas/name-value.schema.json:64-71`, `schemas/card.schema.json:17-23`.

### H1-02 — WebAuthn/FIDO2 Cross-Port Origin Replay (`effective_port` Unchecked Against `expected_hosts`) & RFC 8949 §4.2.1 Deterministic CBOR Extension Map Enforcement Gaps
- **Target Invariant:** `SL-WIRE-012` (`webauthn-fido2` strict `(scheme, host, effective_port)` origin binding and deterministic CBOR map validation).
- **Attacker Model:** Adversary controlling a service on a different port of a shared host (e.g., `https://auth.example.com:9999` or `http://localhost:3000` vs `https://localhost:8443`) who phishes a FIDO2 assertion and replays it to `service_id = "https://auth.example.com"` (port 443) or `https://auth.example.com:8443`; or adversary submitting non-deterministic CBOR extensions in `authenticator_data_hex`.
- **Attack Mechanism:**
  1. `SPEC-01 §4.1` rule 3(b) heading mandates exact `(scheme, host, effective_port)` origin binding and computes `effective_port`, yet the actual rule text only binds `<ascii-host> in expected_hosts` without checking `effective_port` against the port implied by `service_id` (e.g., `443` for `https://auth.example.com`, or `8443` for `https://auth.example.com:8443`). Thus `clientData.origin = "https://auth.example.com:9999"` could pass verification for `service_id = "https://auth.example.com"`.
  2. `SPEC-01 §4.1` rule 2 requires `authenticator_data[37:]` (when `ED = 1`) to parse as a deterministic RFC 8949 §4.2.1 CBOR map (depth `<= 16` counting arrays/maps/tags). Check whether RFC 8949 §4.2.1 canonical map-key bytewise ordering, valid UTF-8 in Major Type 3 text strings, unassigned simple values (`mt=7`), shortest-form float encoding (`1.0` as float64 vs float16), `-0.0` vs `0` numeric duplicate keys, and Major Type 6 tag depth accounting are enforced.
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:72-91`, `spec/SPEC-03-identity-and-custody.md:178`.

### H1-03 — Wire Pipeline Precedence & Edge-Case Divergences: Signed Zero (`-0`), Standalone `ClauseObject` vs Untyped `name-value` LF Exception, and Step 2c Lexical Numeric Scanner
- **Target Invariant:** `SL-WIRE-005`, `SL-WIRE-007`, `SL-WIRE-018` (deterministic library-independent Steps 1–5 wire refusal precedence).
- **Attacker Model:** Adversarial wire input targeting parser divergence between Python/Go/Rust verifiers or injecting `\n` into untyped objects.
- **Attack Mechanism:**
  1. `{"a":-0}` is valid RFC 8259 JSON whose integer value in Python `json.loads` collapses to `int(0)`, dropping the leading `-` sign. Under `SL-WIRE-007` ("no sign ... -> `WIRE_NUMBER`"), Step 4c MUST emit `WIRE_NUMBER`, NOT fall through to Step 5 `WIRE_NOT_CANONICAL`.
  2. `SL-WIRE-005` states: "Untyped objects (including `name-value` objects, which lack a root `type`) have NO `\n` exception" while simultaneously granting an `\n` exception to standalone `ClauseObject` (`text` ONLY) — which ALSO has no `type` member (`schemas/contract.schema.json:23-33`). A standalone untyped object `{"text":"line1\nline2"}` is syntactically ambiguous between a `name-value` object and a standalone `ClauseObject` unless the caller signals expected schema context.
  3. Test Step 2c lexical malformed ASCII numeric token scanner against edge cases (`{01:1}`, `{"a":1e-0}`, `{"a":-0.0}`, `{"a":0e0}`, `{"a":1.0}`, `{"a":9007199254740992}`, `{"a":null,"b":01}`).
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:21-22,34,198-210`, `schemas/contract.schema.json:23-33`.

### H1-04 — Cryptographic Signature & Curve Validation Gaps: Excess Invalid Signatures in `SignatureSet`, Ed25519 Small-Order/Non-Canonical/Cofactor, P-256 High-S, and X25519 Canonicality
- **Target Invariant:** `SL-WIRE-012`, `SL-WIRE-013` (strict signature & key validation with zero malleability or small-order bypass).
- **Attacker Model:** Adversary forging or malleating signatures, supplying small-order Ed25519 `A`/`R` points, high-S P-256 signatures, non-canonical X25519 `u >= 2^255 - 19`, or smuggling an invalid extra signature entry past `m`-of-`n` threshold short-circuiting.
- **Attack Mechanism:**
  1. `SignatureSet` / `DeviceSignatureSet` with `m = 1, pks = [K1, K2]`, `sigs = [{pk: K1, sig: valid}, {pk: K2, sig: GARBAGE}]`: if a verifier short-circuits once `valid >= m`, it violates `SL-WIRE-013` item 3 ("Each entry in `sigs` ... MUST verify strictly").
  2. Ed25519 (`ed25519`, `ssh-ed25519`, `fido2-eddsa`): small-order `A` or `R` (all 8 order-1/2/4/8 points), non-canonical `y >= 2^255 - 19`, non-canonical sign bit on `x = 0` (`00..0080`), `S >= L`, and cofactorless `[S]B == R + [k]A` vs cofactored `[8S]B == [8]R + [8k]A` divergence.
  3. P-256 (`p256`, `fido2-es256`): `s > n // 2` (high-S), `r = 0`, `s = 0`, `r >= n`, `s >= n`, point not on curve.
  4. X25519 (`transport-binding` with `key_alg = "x25519"`): all 5 canonical low-order points, bit-255 set (`raw[31] & 0x80 != 0`), and `u ∈ [2^255 - 19, 2^255 - 1]` (e.g., `u = 2^255 - 19`).
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:61-68,122-125`, `registry/crypto-algorithms.json:7-112`.

### H1-05 — Missing Schema-Path Traversal Coverage in Wire Steps 9b.3 (`WIRE_KEY`), 9b.4 (`WIRE_SIGNATURE`), and 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED`)
- **Target Invariant:** `SL-WIRE-018` Steps 9b.3, 9b.4, 9b.6 (every typed key, embedded threshold policy, and `ScriptPolicy`/`BranchKeySpec` anywhere in any object MUST be validated even if unused).
- **Attacker Model:** Adversary embedding invalid curve points, unsorted/invalid-threshold policies, or malformed `ScriptPolicy` templates (`either_of_2(2-of-2, b)`, duplicate x-coordinates, `a >= b`) inside nested fields skipped by a partial path walker.
- **Attack Mechanism:** Place malformed keys/policies in secondary paths across all 39 types: `AuthChallenge.payload.auth_pubkey` / `AuthUpgrade.payload.auth_pubkey`, `Statement(transport-binding).payload.subject.key_hex`, `Statement(root-rotate).payload.subject.new_role_policy`, `Statement(migration-fence).payload.subject.predecessor_grant_seals[].script_policy`, `Grant.payload.delegate.{key, child_seal_key, notaries, groups}`, `Origin.payload.{subject_initial_key, capacity_authority, end_authority, guardian_policy, name_recovery}`, `Manifest.{service.receipt_key, providers, role_policies, {cred,notary,release}.log.genesis_seal}`, `Credential.payload.subject`, `JournalEntry.body.{opener_auth_seal, member_entry_seal, next_log_policy, handover_next_policy}`, `LogFraudProof.{cp_*, rec_*, predecessor_chain}`, and `ArtifactTicket`.
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:239-249`.

### H1-06 — On-Chain `NameValue` `SL-IDEN-003` Key-Role Disjointness Bypass via `BranchKeySpec` `owner_policy`, `manifest.role_policies` Overlap, or NIP-05 `names` Collision
- **Target Invariant:** `SL-ARCH-006`, `SL-IDEN-003` (strict key-role separation across `owner_policy`, `link.*`, `nostr`, `sets.auth`, `sets.devices`, and dormant `{"p": H}` pins).
- **Attacker Model:** Compromised or misconfigured identity reusing the same key x-coordinate across `owner_policy` (nested inside a `BranchKeySpec` `m-of-n` object), `link.<role>`, `manifest.role_policies`, `nostr`, or `sets.auth` / `sets.devices`.
- **Attack Mechanism:**
  1. Embed a shared secp256k1 x-coordinate inside an `m-of-n` `BranchKeySpec` of `owner_policy` (`either_of_2`, `both_of_2`, `arbiter_or_both`) and in `link.grant` or `nostr`.
  2. Pin `link.grant = {"p": H1}` (2-of-3 `{k1, k2, k3}`) and `link.cred = {"p": H2}` (2-of-3 `{k1, k4, k5}`), disclosing both in `manifest.role_policies`, OR disclosing `k1` directly in `link.cred` while `link.grant = {"p": H1}` is revealed via `issuer.role_policy`.
  3. Supply NIP-05 `nostr: {"names": {"_": k_unique, "alias": k_owner}}` (confirming `names._` IS checked while `names.alias` does NOT falsely fail, per `SPEC-03 §1.2`).
- **Normative Citations:** `spec/SPEC-03-identity-and-custody.md:43`, `schemas/name-value.schema.json:47-75`, `schemas/manifest.schema.json:58-68`.

### H1-07 — Step 9a Optional `webauthn-fido2` Module Gate Bypass
- **Target Invariant:** `CONFORMANCE.md §1.1`, `SPEC-01 §7 Step 9a` (fail-closed `ACTION_UNSUPPORTED` with zero journal writes whenever `webauthn-fido2` is disabled).
- **Attacker Model:** Caller submitting FIDO2 constructs (`fido2-es256`, `fido2-eddsa`, `presence: "up"|"uv"`, `min_presence: "up"|"uv"`, `authenticator_data_hex`, `client_data_hex`) to a `core`-only verifier.
- **Attack Mechanism:** Test FIDO2 constructs inside EVERY schema that permits them (`AuthChallenge`, `AuthUpgrade`, `AuthEntry`, `DeviceEntry`, `Grant.recipient` [all 3 modes], `Grant.delegate.groups[].template.recipient_rule` [all 3 modes], `Invocation`, `SessionOpen`, `OwnerCommand`, `Statement`) with `enabled_modules = {"core"}`, AND verify that opaque user maps (`Credential.claims`, `Capability.where`, `Invocation.arguments`) containing `"alg": "fido2-es256"` do NOT falsely trigger `ACTION_UNSUPPORTED`.
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md:72,220-221`, `CONFORMANCE.md:25`.

---

## Surface 2: Namecoin Consensus, Scripts & Ownership Continuity

### H2-01 — Witness Profile `W` Bypass via Non-Minimal `CastToBool` (`0x80`, `0x0080`, `0x8000`, `>520B`), Non-Empty `NULLDUMMY`, 3-Byte Signed `CScriptNum` (`delay_blocks >= 128`), and `BranchKeySpec` Witness Stack Layouts
- **Target Invariant:** `SL-LDGR-004`, `SL-LDGR-009` (canonical-template prevout-bound Witness Profile `W` and exact BIP-141/BIP-68/BIP-112 script compilation).
- **Attacker Model:** Block producer or malicious spender exploiting script-compilation or witness-parser divergences to smuggle non-`SIGHASH_ALL` signatures, extra witness items, invalid `NULLDUMMY`, or wrong branch attribution on `single_use_1_of_2`, `arbiter_or_both`, `guardian_slot_pending`, `either_of_2`, or `both_of_2`.
- **Attack Mechanism:**
  1. Test `CastToBool` with `"80"` (negative zero -> FALSE!), `"0080"` (FALSE!), `"8000"` (TRUE!), `"00"` (FALSE), `"02"` (TRUE), and a 521-byte push (`> 520` B -> MUST reject `CHAIN_TX_CONSTRUCTION`).
  2. Test `NULLDUMMY` violation (`"00"` instead of `""`) on `multisig` and `BranchKeySpec` `m-of-n` clauses (`either_of_2`, `both_of_2`, `arbiter_or_both`, `guardian_slot_pending`).
  3. Test minimal signed `CScriptNum` encoding for `guardian_slot_pending.delay_blocks` at `D = 16` (`0x60`), `17` (`0111`), `127` (`017f`), `128` (`028000`), `32767` (`02ff7f`), `32768` (`03008000`), `65535` (`03ffff00`) — checking both compilation and Witness Profile `W` decompilation!
  4. Test all 4 `BranchKeySpec` combinations in `both_of_2` (`single/single`, `single/msig`, `msig/single`, `msig/msig`) to verify exact witness stack ordering `[...sigs_of(b), ...sigs_of(a), witnessScript]` and signature-position sighash checks.
- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md:86-118,171,203-205`.

### H2-02 — Custody-Break (`custody_broken == true`) Bypass on `0x0b` Compromise Breaks, `TrustedOriginIssuerPin`, `capacity_authority`, `end_authority`, and `ActorRegistrationPin`
- **Target Invariant:** `SL-LDGR-007` (custody continuity breaks on non-owner-authored transfer `P1 -> P2` and MUST NOT be erased by a subsequent `P2 -> P2` `SIGHASH_ALL` self-update).
- **Attacker Model:** Adversary acquiring a name via a non-`SIGHASH_ALL` transfer (`P1 -> P2`, setting `custody_broken = true`), then performing a `SIGHASH_ALL` self-update (`P2 -> P2`, restoring `writer_verified = true`) to retroactively forge `0x0b` breaks against `P1`'s historical credentials/logs or impersonate an institutional authority (`TrustedOriginIssuerPin`, `capacity_authority`, `end_authority`, Gatekeeper `ActorRegistrationPin`).
- **Attack Mechanism:** Construct a lineage `FIRSTUPDATE(P1) -> non-SIGHASH_ALL transfer(P1 -> P2) -> SIGHASH_ALL self-update(P2 -> P2)` and test whether (a) `P2` can issue `0x0b(h_c)` breaking `P1`'s pre-transfer credentials/logs, (b) `P2` is accepted as `TrustedOriginIssuerPin`, `capacity_authority`, `end_authority`, or `guardian-roster` issuer, and (c) `P2` is accepted as a Gatekeeper `ActorRegistrationPin` (`notary_pin` / `issuer_pin`).
- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md:148-153`, `spec/SPEC-04-origin-and-guardianship.md:35,43-47`, `spec/SPEC-05-contracts-and-credentials.md:105,139`.

### H2-03 — Tier-2 SPV Multi-Page Custody-Break Erasure & State Loss Across `NameHistoryCursor`
- **Target Invariant:** `SL-LDGR-007`, `SL-ARTF-005` (Tier-2 SPV pagination MUST yield 100% identical security state to single-page / Tier-1 verification).
- **Attacker Model:** Malicious Tier-2 SPV server splitting a name's update history across Page 1 and Page 2 so a custody-breaking transfer on Page 1 disappears on Page 2.
- **Attack Mechanism:**
  1. Page 1 (`has_more = true`) ends with a non-`SIGHASH_ALL` ownership transfer `P1 -> P2` (`custody_broken = true`, `writer_verified = false`). Inspect `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` — `custody_broken` is NOT a cursor field!
  2. Page 2 (`expected_cursor = next_cursor`, `has_more = false`) contains a `SIGHASH_ALL` self-update `P2 -> P2`. Check whether Page 2 reports `custody_broken = false` (erasing Page 1's custody break!) or whether Tier-2 tracks `custody_broken` at all.
  3. Also test Page 1 (`updates = [u0, u1]` setting `link.notary = K1`, `has_more = true`) followed by empty terminal Page 2 (`updates = []`, `has_more = false`): verify whether Page 2 loses the effective `value` or allows a spoofed `tip_value_validated`.
- **Normative Citations:** `profiles/PROFILE-artifact-v1.md:65-72`, `schemas/profile-artifact.schema.json:130-147`.

### H2-04 — Tier-2 SPV Proof Forgery Seams: Unbound `block_header_hex`, Multi-Input `prevout_tx` Misbinding, SegWit Parent Coinbase `txid` / 64B Leaf, and Retarget / `target_to_compact` Edge Cases
- **Target Invariant:** `SL-ARTF-005`, `SL-ARTF-006` (consensus-exact 7-check SPV verification and Namecoin Core `nc28.0` AuxPoW / retarget parity).
- **Attacker Model:** Malicious SPV server forging name updates or fake blocks without mining valid Namecoin PoW.
- **Attack Mechanism:**
  1. Supply a valid `headers[]` chain in `Tier2NameHistoryPage`, but inside `updates[i]` set `updates[i].block_hash == headers[h].block_hash` while supplying a **forged `updates[i].block_header_hex`** carrying an attacker-controlled `hashMerkleRoot`! Test if `SHA256d(updates[i].block_header_hex)` is verified against `updates[i].block_hash` (or `block_header_hex == headers[h].header_hex`).
  2. Craft a multi-input `tx` where `vin[0]` spends an ordinary UTXO from `prevout_tx` and `vin[1]` spends the name UTXO (or vice versa, where `prevout_tx` has `OP_NAME_NEW` at an unspent `vout` different from `vin[k].prev_vout`): verify exact `(prev_txid, prev_vout)` binding and BIP-143 `input_index = k` & `amount = prevout_tx.vout[prev_vout].value`.
  3. Test `AuxPowProof` with a SegWit `parent_coinbase_hex` (ensuring `txid` hashes stripped non-witness bytes), a 64-byte `parent_coinbase_hex`, trailing garbage bytes on `parent_coinbase_hex` / `tx_hex` / `prevout_tx_hex`, negative/overflow `nBits` (`0x03800000`, `0x00000000`), and `target_to_compact` high-bit shifting (`0x00800000`).
- **Normative Citations:** `profiles/PROFILE-artifact-v1.md:54-61,69,75-102,108-134`, `schemas/profile-artifact.schema.json:6-129`.

### H2-05 — Grant Anchor Funding Height (`ph_T < h_T`) & Depth-2 `row_coin` Confirmation Height Contradiction
- **Target Invariant:** `SL-LDGR-009` (`SPEC-02 §5.1`), `SL-GRNT-009` (`SPEC-06 §3` — row coins MUST be pre-confirmed `<= parent.recent_block`).
- **Attacker Model:** Malicious delegator or issuer forging/backdating grant anchors with same-block funding or using row coins confirmed AFTER `parent.recent_block` (or matching a wrong `script_policy`).
- **Attack Mechanism:**
  1. Note the spec tension: `SPEC-06 §3` line 100 requires row coins to be "pre-confirmed P2WPKH row coins ... confirmed `<= parent.recent_block`", while `SPEC-02 §5.1` line 209 explicitly exempts `(and parent row_coin for 0x01 depth-2)` from `prevout_confirmed_height < h_A` (permitting `prevout_confirmed_height == h_A`!). Test whether `tools/` enforces `row_coin_height <= parent.recent_block_height` AND checks `row_coin` `scriptPubKey == compile(range.script_policy)`!
  2. Test `0x01` and `0x02` grant anchors where a funding input of `T` has `prevout_script_pubkey_hex` set while the funding prevout tx is omitted from `chain.txs`, or where `ph_T == h_T < h_A`, or `h_T > h_A`.
- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md:207-209`, `spec/SPEC-06-grants-and-delegation.md:100,162`.

### H2-06 — Cold Namecoin RPC Adapter (`nc_rpc_adapter`) Consensus/RPC Spoofing & Observation Bracket Seams
- **Target Invariant:** `SL-LDGR-005`, `SL-LDGR-008`, `SL-LDGR-015`, `CONFORMANCE.md §3`.
- **Attacker Model:** Hostile on-chain transaction author crafting non-standard consensus-valid `CNameScript` outputs (non-UTF-8 value, `> 520` B value, empty `<trailing_script_pubkey>`, non-minimal pushes, `OP_NOP` drops, legacy P2PKH) or transient RPC / mempool RBF conditions to poison `history_truncated` or `absent_txids` or bypass `observation_bracket` / `MTP(11)`.
- **Attack Mechanism:** Test `nc_rpc_adapter.py` against synthetic RPC mocks: (1) consensus-valid hostile `CNameScript` outputs MUST emit `history_truncated = false` and `unsupported_script` (never `unknown_unspent_spk` when spent); (2) RPC error without structured code `-5` or with `-txindex=0` `"no such mempool transaction."` MUST NOT populate `absent_txids`; (3) `block_time` MUST come from `mediantime` (MTP-11), never `time`; (4) `blocks[block_hash]` MUST be populated for all confirmed txs (including funding prevouts); (5) `P2A` (`51024e73`) MUST NOT be treated as `OP_NAME_NEW` or chased in spend walks.
- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md:66-69,123-139,179-195`, `CONFORMANCE.md:53`.

---

## Surface 3: Origin & Guardianship State Machine

### H3-01 — Single-Guardian Ward-Bricking DoS via `0x0f retain_active` + Post-Effective-Height Slot Halt Interacting with `FencedJournal` `SEAL_SPENT` Closures
- **Target Invariant:** `SL-ORIG-007`, `SL-ORIG-015` (a single retiring or halted guardian in a multi-guardian roster MUST NOT brick the remaining active guardian quorum or invalidate an already-effective `0x0f` roster transition).
- **Attacker Model:** One compromised or retiring guardian (out of `N >= 2`, e.g. 1 of 3 in a 2-of-3 quorum) whose slot was carried forward via `retain_active` in an effective `0x0f` Revision 2 (`eff_h(2)`), spending their own `active_outpoint` (`either_of_2(guardian, disposer)`) AFTER `eff_h(2)` (either in mempool or confirmed at `h_halt > eff_h(2)`).
- **Attack Mechanism:**
  1. Revision 1 has active slots 1, 2, 3. At height `150`, `0x0f` Revision 2 (`eff_h(2) = 200`) carries slots 1, 2, 3 via `retain_active`.
  2. At height `250` (`> eff_h(2)`), Guardian 1 halts/resigns by spending slot 1's `active_outpoint` (mempool OR confirmed at `250`). Verifier persists durable `SEAL_SPENT` closure on `(origin_id, slot1_active_outpoint)` in `FencedJournal` (`SPEC-04 §3.4`).
  3. On the next verification at height `250` (with honest Guardians 2 & 3 meeting quorum 2-of-3!), the verifier walks `roster_seal` from Revision 1 -> Revision 2, tracing Revision 1's slots up to `eff_h(2) = 200` to check `retain_active` eligibility (`SPEC-04 §3.5` line 161).
  4. Because `SPEC-04 §3.5` line 157 states *"During live tip evaluation (`at_height` omitted), tracing predecessor slots for `0x0f` `retain_active` eligibility MUST STILL record and enforce durable `SEAL_SPENT` closures on spent active seals (never suppressing closure recording/enforcement via the `eff_h(R + 1)` snapshot cutoff)"*, the Revision-1 trace up to `200` does NOT see the confirmed spend at `250` (`> 200`), hits the durable `FencedJournal` `SEAL_SPENT` closure on `(origin_id, slot1_active_outpoint)`, classifies slot 1 as **`halted`** (not `active`/`zero_authority`) in Revision 1, and **FAILS `retain_active` eligibility for Revision 2 -> `ORIGIN_STATUS_INCOMPLETE`**, permanently bricking the entire ward across ALL remaining honest guardians!
- **Normative Citations:** `spec/SPEC-04-origin-and-guardianship.md:128-129,157,161`.

### H3-02 — Cross-Origin Double-Binding / Ward-to-Autonomous Hijack via `0x13 VOLUNTARY_REBIND` Alien `link.origin` Window Gaps & Unchecked `T_rebind` `value == "{}"`
- **Target Invariant:** `SL-ORIG-003` (reverse uniqueness; removing `link.origin` NEVER unbinds an origin or allows a ward to bypass guardianship), `SL-ORIG-017` (`0x13` voluntary rebind `B_2` cleanliness and `B_1` clearing to `"{}"`).
- **Attacker Model:** Colluding or compromised owner of an autonomous origin `origin_B` and a target registration `B_2` that ALREADY belonged to another origin `origin_A` (e.g., a ward or ended origin), attempting to double-bind `B_2` to `origin_B` via `0x13`, or leaving `B_1`'s active `link.grant` populated in `T_rebind`.
- **Attack Mechanism:**
  1. **Pre-offer alien `link.origin` gap (`[h_firstupdate, h_offer)`):** `B_2` registers with `link.origin = origin_A` at height `100`, removes `link.origin` (writes `{}`) at height `110`, creates `T_offer` at `h_offer = 120`, and receives `0x13` from `origin_B` at `h_13 = 130`. If `0x13` maturity ONLY checks `[h_offer, h_13 + D]` for alien `link.origin` (`SPEC-04 §6.1` line 247), `origin_B` promotes onto `B_2` despite `B_2` already belonging to `origin_A`!
  2. **Post-maturity pre-activation alien `link.origin` gap (`(h_13 + D, h_act)`):** `B_2` stays clean through `h_13 + D`, then writes `link.origin = origin_A` at `h_13 + D + 1`, then writes `link.origin = origin_B` at `h_act = h_13 + D + 2`. Check whether `SPEC-04 §6.1` line 256 ("post-activation") misses `(h_13 + D, h_act)`!
  3. **`T_rebind` `value != "{}"`:** `SPEC-04 §6.1` line 239 requires `T_rebind` to update `B_1` to `"{}"` (or `OP_0`), but line 242's explicit inertness list omits `value != "{}"`. Test if `T_rebind` with non-empty `value` (`{"link": {"grant": "..."}}`) is properly treated as inert or mistakenly promotes!
- **Normative Citations:** `spec/SPEC-04-origin-and-guardianship.md:62-63,238-256`.

### H3-03 — Double `seallink-capacity/1` Overwriting `subject_new_owner_policy` & Emancipation Key-Disjointness Bypass via Rotation
- **Target Invariant:** `SL-ARCH-009` (one-way legal capacity transition at most once), `SL-ORIG-002` (status spine allows `capacity/1` ONLY from `initial`), `SL-ORIG-011` (emancipated `owner_policy` shares zero 32-byte x-coordinates with guardian/pre-trigger policies).
- **Attacker Model:** Compromised `capacity_authority` attempting a second `capacity/1` on an already-`emancipated` (or guardian-less) origin, or colluding guardian attempting to reuse a guardian x-coordinate after `0x0c` or `capacity/1` emancipation.
- **Attack Mechanism:**
  1. Spend `next_status_vout` of an already-confirmed `seallink-capacity/1` with a SECOND `seallink-capacity/1` naming `subject_new_owner_policy = K_attacker` (and also test `seallink-capacity/1` on an origin without `guardian_policy`). Verify it fails closed `ORIGIN_STATUS_INCOMPLETE` rather than overwriting `subject_new_owner_policy`.
  2. Test Path 1 (`capacity/1` handover) where the `NAME_UPDATE` transferring `B_1` to `subject_new_owner_policy` is non-`SIGHASH_ALL`, OR where `B_1` transfers `K_g -> K_adult` then `K_adult -> K_g` before `H_self`.
  3. Test Path 2 (post-trigger `0x0c` recovery) where `B_2` starts at `K_adult`, rotates to `K_g` (guardian key) before `h_promo` or before `H_self`, OR starts at `K_g` and rotates to `K_adult` before `H_self`, OR uses negated point `03X` when guardian used `02X`.
- **Normative Citations:** `spec/SPEC-00-architecture.md:39,71`, `spec/SPEC-04-origin-and-guardianship.md:49-54,193`.

### H3-04 — Interleaved `capacity/1` + `0x0c` + `0x10` + `0x13` Ordering Races & Premature `0x0f` Evaluation
- **Target Invariant:** `SL-ORIG-011`, `SL-ORIG-014`, `SL-ORIG-015`, `SL-ORIG-017` (deterministic 6-subphase automaton and non-retroactive State-3 lockout).
- **Attacker Model:** Hostile former guardian racing `0x10` against `h_capacity_anchor` or `h_emancipated`, rogue `disposer + arbiter` racing `0x0c` against Path-1 handover emancipation, or early adopter invoking Revision `R + 1` before `eff_h(R + 1)`.
- **Attack Mechanism:**
  1. Confirm `capacity/1` at `h_cap = 100` (State 3); launch rogue `0x0c` at `h_rec = 120` (`delay = 200`); complete Path-1 handover (`u_xfer` + `u_self`) at `h_emancipated = 150` while `pending_rec` is open; then emancipated adult broadcasts `0x10` at `h_cancel = 160`. Verify whether the adult can cancel the rogue `0x0c` (`SPEC-04 §6` line 217).
  2. Test former guardian broadcasting `0x10` at exact same height `h_cancel == h_capacity_anchor` or `h_cancel == h_emancipated` (MUST be locked out!).
  3. Confirm `0x0f` Revision 2 at `h_roster = 200` with `effective_delay_blocks = 50` (`eff_h(2) = 250`). Evaluate at `tip_height = 220` (`200 <= 220 < 250`): verify Revision 1 remains active while Revision 2 refuses `GUARDIAN_QUORUM_UNMET`, AND verify Revision 2 `0x0d` appointment at `h_app = 220 < 250` refuses `GUARDIAN_INACTIVE` even after `250`.
- **Normative Citations:** `spec/SPEC-04-origin-and-guardianship.md:94,161,193,217,257-263`.

### H3-05 — Incoming Guardian `seallink-assent/1` Freshness / Verification Underspecification & Cross-Slot Signer Key Disjointness
- **Target Invariant:** `SL-ORIG-005`, `SL-ORIG-006`, `SL-ORIG-007` (unambiguous incoming guardian assent verification across clean-room implementations; strict cross-slot distinctness).
- **Attacker Model:** Adversary forging, replaying, or backdating an incoming guardian's `seallink-assent/1` (`target_type = "seallink-guardian/1"`), or clean-room Go/Rust implementation diverging from Python due to underspecified freshness window (`block_time` vs `now`, lag slack, `0x01`/`0x02` anchor requirement).
- **Attack Mechanism:**
  1. Check `SPEC-04 §3.4` lines 116–130 vs `SPEC-05 §2.2` lines 46–59: `SPEC-04` does NOT specify whether incoming guardian `seallink-assent/1` uses `h_init`/`h_app` `block_time` with `profile.block_time_lag_slack_seconds`, whether `block_time` omission fails closed, or whether `0x01`/`0x02` assent anchoring applies. Compare against `tools/` in Phase 2 for Class I or Class II divergence!
  2. Test `guardian_approvals[]` with: (a) two distinct slots resolving to two distinct guardian names sharing the same `registration` outpoint (impossible on Namecoin, possible in synthetic `ChainView` or bug), (b) two distinct guardians sharing a signing key `pk` inside `entry.signatures.sigs[].pk`, and (c) an incoming guardian who is itself a `ward` or `SUBJECT_ENDED`.
- **Normative Citations:** `spec/SPEC-04-origin-and-guardianship.md:86,104-105,116-130`, `spec/SPEC-05-contracts-and-credentials.md:46-59`.

### H3-06 — Missing Universal Origin / Ward / `SUBJECT_ENDED` Gate Across Secondary Entrypoints
- **Target Invariant:** `SL-ORIG-002`, `SL-ORIG-006`, `SL-ORIG-012` (universal `resolve_actor(pin)` gate across ALL entrypoints whenever `link.origin` or `0x13` is in confirmed history or `origin_bundle` is presented).
- **Attacker Model:** Non-emancipated `ward`, `SUBJECT_ENDED` actor, or superseded `B_1` registration (after `0x13` voluntary rebind) executing protocol actions via an entrypoint that skipped `resolve_actor`.
- **Attack Mechanism:** Test a `ward`, a `SUBJECT_ENDED` actor, and a superseded `B_1` registration against EVERY entrypoint: `verify_log_checkpoint`, `verify_release`, `verify_notary_act`, `verify_credential` (both `issuer` AND revocable `subject.mode = "name"`!), `verify_bearer_session` (both `issuer` AND `recipient.mode = "name"`!), `verify_session_open` (`op = "close"` under `link.grant`), `verify_statement` (`expected_policy` `root-rotate`/`root-cancel` and `migration-accept`/`migration-fence`), `verify_termination`, and `member_class` operator resolution.
- **Normative Citations:** `spec/SPEC-03-identity-and-custody.md:102`, `spec/SPEC-04-origin-and-guardianship.md:35,264`, `spec/SPEC-05-contracts-and-credentials.md:120-121,142`, `spec/SPEC-06-grants-and-delegation.md:184,191`.

---

## Surface 4: Contracts, Credentials & `0x14` Transparency Logs

### H4-01 — Inverted RFC 9162 §2.1.4.2 Formula in `SPEC-05 §6` Prose AND Silent `checkpoints_root` Leaf Substitution on `seq == prev_head.max_seq + 1` When `checkpoints_peaks == []`
- **Target Invariant:** `SL-CONT-012` (RFC 9162 §2.1.4 append-only consistency of `checkpoints_root` across stateful head catch-up; zero clean-room divergence).
- **Attacker Model:** (1) Clean-room Go/Rust implementer following `SPEC-05 §6` line 195 verbatim; (2) Dishonest `0x14` log operator advancing `seq = prev_head.max_seq + 1` against a verifier that cold-started at a non-power-of-two `prev_head.max_seq - 1` (e.g., `prev_head.max_seq = 4`, so `N = 3`, `checkpoints_peaks == []`).
- **Attack Mechanism:**
  1. **Inverted Spec Formula (Class I or Class II BLOCKER/HIGH):** `SPEC-05 §6` line 195 explicitly specifies *"initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`"*. In RFC 9162 §2.1.4.2, the exact opposite holds (`fr = sr = first_root` when `m` is a power of two, and `fr = sr = proof[0]` when `m` is NOT a power of two)! Following the spec verbatim breaks ALL consistency proofs for `m >= 2`.
  2. **Silent Leaf Substitution on `seq == prev_head.max_seq + 1` with `checkpoints_peaks == []`:** At `prev_head.max_seq = 4` (`checkpoints_peaks == []`), `prev_head.checkpoints_root` commits ONLY to leaves `[C_0, C_1, C_2]` (`m = 3`) — NOT to checkpoint `#4` (`C_3`)! When `cp_5` (`seq = 5`, `n = 4`) arrives, `SPEC-05 §6` line 194 requires ONLY `head_consistency_proof(first=3, second=4)` (no `head_inclusion_proof`!). A dishonest operator sets `cp_5.prev_checkpoint_id = prev_head.checkpoint_state_id` and `cp_5.checkpoints_root = MTH([C_0, C_1, C_2, FAKE_C_3])` with a valid RFC 9162 consistency proof `[C_2, FAKE_C_3, M(C_0, C_1)]`. Because `head_consistency_proof(3, 4)` never checks `FAKE_C_3 == C(4, prev_head.checkpoint_state_id)`, the verifier accepts `cp_5` and locks `checkpoints_peaks = [cp_5.checkpoints_root]` (since `popcount(4) == 1`) with the forged leaf `#4` permanently accepted!
- **Normative Citations:** `spec/SPEC-05-contracts-and-credentials.md:190-196`.

### H4-02 — `TrustedEpochAnchor` (`TEA`) Cold/Warm Boundary Bypasses (`prev_checkpoint_id`, `denials_root`, `next_log_policy`, `log_id` Derivation, and `ancestor_log_ids`)
- **Target Invariant:** `SL-CONT-012` (`TrustedEpochAnchor` cold/warm verification MUST preserve all single-use-seal, state-chain, handover `denials_root`, and `0x0b(log_seal)` freeze invariants).
- **Attacker Model:** Dishonest log operator exploiting a verifier configured with a `TrustedEpochAnchor` (non-terminal OR handover-terminal) to splice a broken `prev_checkpoint_id`, alter `denials_root` across handover, skip `next_log_policy`, or smuggle a forged/inconsistent `TEA`.
- **Attack Mechanism:**
  1. Configure non-terminal `TEA(L0, seq=10, checkpoint_state_id=S10)` (both with and without optional `next_log_policy` — note `schemas/log.schema.json:389-391` makes `next_log_policy` optional even when `terminal == false`!). Present `cp_11` (`seq = 11`) spending `(tx10, 1)` with `cp_11.prev_checkpoint_id = WRONG != S10`: test whether cold verification checks `cp_11.prev_checkpoint_id == TEA.checkpoint_state_id`!
  2. Present exact-match `cp_10` (`seq = 10`, `tx10`) with tampered `denials_root != TEA.denials_root` or tampered `checkpoint_state_id != TEA.checkpoint_state_id` (if another tx or reorged tx).
  3. Configure terminal handover `TEA(L0, terminal=true, denials_root=D0, handover_next_policy=P)` and present `L1(seq=1)` with `predecessor_terminal_denials_root != D0` or `L1.denials_root != D0` or wrong `genesis_seal_outpoint != (tx10, 1)`.
  4. Test malformed `TEA` where `log_id != root_log_id` yet `predecessor_log_id` is omitted, or `log_id != compute_log_id(...)`, or `ancestor_log_ids` has wrong endpoints (`[0] != root_log_id`, `[-1] != predecessor_log_id`, or `log_id in ancestor_log_ids`).
- **Normative Citations:** `spec/SPEC-05-contracts-and-credentials.md:155-160`, `schemas/log.schema.json:343-398`.

### H4-03 — 3-Mode `seallink-log-fraud/1` & Permanent EOL Seams: Unauthenticated `L1_zombie` Closing Honest `L1`, Mode 4 Genesis Non-Empty `denials_root` with `batch_count == 0`, Mode 3 `rec_b_raw_hex` Unchanged-Leaf Bypass, and Permanent EOL Spendable `vout 1`
- **Target Invariant:** `SL-CONT-012` (no false `LOG_COMPROMISED` DoS against honest logs; zero dead zones for dishonest operators; strict EOL layout).
- **Attacker Model:** (1) Attacker holding compromised `L2` `handover_next_policy` key (WITHOUT `L1`'s `link.<role>` BIP-340 key!) attempting to falsely close honest already-terminated `L1` via Mode 4 `cp_next_raw_hex`; (2) Dishonest operator anchoring a `seq = 1` genesis checkpoint with `batch_count = 0` and bogus `denials_root != SMT_EMPTY_ROOT`, or a permanent EOL checkpoint with a spendable P2WPKH `vout 1`; (3) Attacker attempting Mode 3 false conviction via `rec_b_raw_hex == hex(JCS(rec_a))`.
- **Attack Mechanism:**
  1. `L1` honestly terminates at `cp_prev` (`terminal = true`, `handover_next_vout = 1`, `handover_next_policy = P_L2`). Holder of `P_L2` spends `(cp_prev_txid, 1)` with `0x14 || SHA256(cp_zombie_raw)` where `cp_zombie_raw` carries `log_id = L1` and a **forged/invalid `link.<role>` signature**. Submit Mode 4 `cp_next_raw_hex` with `fraud.log_id = L1`: if `tools/` doesn't verify `L1`'s `link.<role>` signature on `cp_zombie_raw` before convicting `L1`, honest `L1` gets falsely closed!
  2. Mode 4 Genesis (`cp_prev` omitted, `seq = 1`, `batch_count = 0`, `denials_root = NON_EMPTY != SMT_EMPTY_ROOT`, or handover `seq = 1` with `denials_root != predecessor_terminal_denials_root`): verify whether Mode 4 convicts `LOG_COMPROMISED`.
  3. Mode 3 with `smt_proof_a.state == "included"` (`rec_a`) and `smt_proof_b.state == "included"` (`smt_proof_b.value == smt_proof_a.value`) using `rec_b_raw_hex = hex(JCS(rec_a))`: verify unchanged-leaf guard refuses `CHAIN_FRAME_INVALID` with zero closure!
  4. Permanent EOL checkpoint (`terminal = true`, no `handover_next_policy`) carrying a spendable P2WPKH output at `vout 1` (instead of absent or `P2A` `51024e73`): test BOTH `verify_log_checkpoint` AND Mode 4 fraud proof!
- **Normative Citations:** `spec/SPEC-05-contracts-and-credentials.md:175,213,220-228`, `schemas/log.schema.json:448-621`.

### H4-04 — Gatekeeper (`PROFILE-artifact-v1 §2`) Quorum Inflation via Duplicate `claim_id` in One `NotaryAct`, Shorter-Prefix Release Hijack, and Unlisted-Notary Gossip Bypass
- **Target Invariant:** `SL-ARTF-003`, `SL-ARTF-004` (`quorum_m` distinct trusted notaries per `claim_id`; deterministic longest-prefix release issuer selection; global deny-wins across all trusted notaries and gossip).
- **Attacker Model:** (1) Single compromised trusted notary (`1` of `quorum_m >= 2`) trying to pass Gatekeeper quorum alone; (2) Broad-prefix release issuer (`org.example/`) trying to hijack a narrower-prefix product (`org.example/critical/wallet`) assigned to a specialized issuer (`org.example/critical/`); (3) Ticket presenter omitting a trusted notary that published a provisional gossip `target:` revocation in `standard` mode.
- **Attack Mechanism:**
  1. **Single-notary quorum inflation:** Notary `N1` signs ONE `NotaryAct` with `details.claims = [{"claim_id": "c/scan", "verdict": "pass"}, {"claim_id": "c/scan", "verdict": "pass"}]` (valid under `schemas/credential.schema.json:200-215`, which lacks uniqueness on `claim_id`!) and presents it to a Gatekeeper with `quorum_m = 2`, `required_claims = ["c/scan"]`. Also test `N1` with `[{"claim_id": "c/scan", "verdict": "pass"}, {"claim_id": "c/scan", "verdict": "fail"}]`.
  2. **Longest-prefix release issuer hijack:** Configure `trusted_release_issuers = [(IssuerA, ["org.example/"]), (IssuerB, ["org.example/critical/"])]`. Have `IssuerA` sign a release for `"org.example/critical/app"` and check whether Gatekeeper refuses `ARTIFACT_POLICY_DENIED` (because `IssuerB` owns the longer matching prefix) or wrongly admits `IssuerA`! Also check tie behavior when two issuers share the exact same longest prefix.
  3. **Gossip from omitted notary:** In `standard` mode (`quorum_m = 1`, `trusted_notaries = [N1, N2]`), present only `N2`'s valid notarization while `gossip_revocations` carries a `N1`-signed `seallink-log-revocation/1` targeting `target:<target_id>|*`: verify Gatekeeper refuses `ARTIFACT_POLICY_DENIED` with zero `log-head` writes!
- **Normative Citations:** `profiles/PROFILE-artifact-v1.md:30-40`, `schemas/credential.schema.json:200-215`, `schemas/profile-artifact.schema.json:367-443`.

### H4-05 — Contracts & Framework Nesting Seams: `framework_contract` Missing `machine_clause_indices` / `assents` / `seal`, Depth-2 Child Grant Bypassing `contract.parties[]` / `machine_terms`, and Anchored Assent Depth / Profile `W`
- **Target Invariant:** `SL-CONT-002`, `SL-CONT-003`, `SL-CONT-004`, `SL-CONT-005` (framework nesting, complete machine-clause enforcement, participant binding, and anchored assent authenticity).
- **Attacker Model:** Delegator or party bypassing framework `machine_clause_indices` / `config_sha256` / `assents`, delegating a contract-bound depth-2 child grant outside `contract.machine_terms` or to a non-party recipient, or anchoring a forged `0x01`/`0x02` assent violating Profile `W` or `operator_min_depth`.
- **Attack Mechanism:**
  1. Bind a grant to `contract` with `framework_id = F`, where `F` has `machine_clause_indices = [0]` (or `config_sha256` mismatching `contract.config_sha256`, or missing/invalid `framework_assents`, or unconfirmed `F.seal`). Test `admit_and_reserve`, `verify_session_open`, `verify_bearer_session`, and `verify_federation_disclosure`.
  2. Issue a depth-2 child grant `C` under contract-bound delegating root `P` (`P.contract_id = C.contract_id`), where `P.capabilities` narrows `contract.machine_terms`, while `P.delegate.groups[0].template.capabilities` (and `C.capabilities`) is WIDER than `contract.machine_terms` (or `C.recipient` is NOT in `contract.parties[]`): test whether Step 8 checks `leaf_grant` (`C`) against `contract.machine_terms` and `contract.parties[]`!
  3. Test anchored contract (`0x07`) where a party's `0x01`/`0x02` assent anchor transaction violates Witness Profile `W` or has depth `< operator_min_depth`, OR where a `ward_origin_id` contract party has ALREADY emancipated at `h_anchor`.
- **Normative Citations:** `spec/SPEC-05-contracts-and-credentials.md:29,36-37,43-59,63`, `spec/SPEC-06-grants-and-delegation.md:157,193`.

---

## Surface 5: Grants, Delegation, `FencedJournal` & Optional-Module Seams

### H5-01 — Depth-2 Delegation, Multi-Capability Matching, `uint32` Range Overflow, `row_coin` Verification, and `single_use` Mempool-Revocation Resurrection
- **Target Invariant:** `SL-WIRE-017`, `SL-LDGR-012`, `SL-GRNT-007`, `SL-GRNT-009`, `SL-GRNT-010`, `SL-GRNT-012`.
- **Attacker Model:** Malicious delegatee or grantee exploiting multi-capability grants, `uint32` vout overflow, unverified `row_coin` script/height, or mempool eviction of a `single_use` branch-1 revocation.
- **Attack Mechanism:**
  1. **Multi-capability matching & quota ceiling confusion:** Construct a root grant (and depth-2 parent template) with TWO capabilities for the same `(action, target)`: `Cap_0` (`where: folder="Invoices"`, `max: 1`) and `Cap_1` (`where: folder="Receipts"`, `max: 100`). Test: (a) invoking `"Receipts"` (must NOT fail on `Cap_0`'s `where`); (b) child narrowing `Cap_0` invoked for `"Invoices"` with quota 2 (must NOT inherit `Cap_1`'s `max = 100`!).
  2. **`uint32` range overflow:** `delegate.groups[0].ranges[0]` with `first = 4294967295, count = 2` (or `stop_first = 4294967295, count = 2`): passes Step 8 schema (`Vout` + `count <= 2048`), MUST fail `GRANT_ROW_INVALID` (`SPEC-06 §3` line 100).
  3. **`single_use` mempool branch-1 revocation resurrection:** Issuer spends a `single_use_1_of_2` grant seal via branch `1` (revoke) in mempool -> verifier records durable `SEAL_SPENT` closure and refuses `SEAL_SPENT`. Next, the branch `1` mempool tx is evicted and replaced by a confirmed grantee branch `0` `0x11` spend. Because Step 6 (`SPEC-06 §4` line 148) skips `seal` closures for `single_use` grants, check whether Step 10c checks `FencedJournal` for the persisted `SEAL_SPENT` closure (or whether Step 10c closed `grant_id`) — if neither, the revoked `single_use` grant is resurrected!
- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md:300-313`, `spec/SPEC-06-grants-and-delegation.md:69,100-117,148,162-164`.

### H5-02 — `FencedJournal` Recovery Epoch Cutoff, Multi-Recovery State, `session-use` Watermark Replay, and Post-Recovery `uncertain` Quota Release
- **Target Invariant:** `SL-GRNT-007`, `SL-GRNT-014` (`recovery_epoch_cutoff` enforcement, monotonic `seconds:*` watermarks across restarts, and forced burn of pre-fencing unsettled reservations).
- **Attacker Model:** Adversary replaying pre-recovery `single_use` `0x11` transactions (`use_tx_height <= boundary_height`), exploiting weak `recovery`/`boundary` validation, resetting `seconds:*` bearer-session watermarks across restart, or reconciling a pre-recovery `uncertain` reservation to release burned quota.
- **Attack Mechanism:**
  1. After `recovery` (`boundary_height = 500`, `boundary_header_time = 20000`) + `boundary` clearing, present a `single_use` invocation (`iat = 20010 >= boundary_header_time`) whose `0x11` `use_tx` confirmed at `use_tx_height = 500 <= boundary_height`: verify it refuses `SEAL_SPENT` / `INVOKE_REPLAY` (`SPEC-06 §6` line 218).
  2. Record `recovery` #1 + `boundary` #1, then record `recovery` #2 WITHOUT `boundary` #2, then run `replay_persisted_entries`: verify `recovery_boundary_cleared` is `False` (`JOURNAL_FENCED`). Also test `boundary` with `header_time <= fenced_at + 7200` (must NOT clear!).
  3. Debit a `seconds:60` quota via `verify_bearer_session` (`session-use` entry), restart via `replay_persisted_entries`, and attempt a second `session-use` with regressed `now < prev_recorded_at`: verify `QUOTA_CLOCK_REGRESSION` (checking if `replay_persisted_entries` restores `quota_watermarks` from `session-use` entries!).
  4. Reserve quota `10` -> record `recovery` (forcibly burning unsettled reservation) -> clear `boundary` -> attempt `commit_result` with `settled = 0, released = 10` on the pre-recovery `invocation_id`: verify burned quota is NEVER released back!
- **Normative Citations:** `spec/SPEC-06-grants-and-delegation.md:216-220`.

### H5-03 — Pre-Auth `FencedJournal` / CAS Mutation DoS Across ALL Verifier Entrypoints
- **Target Invariant:** `SL-IDEN-008`, `SL-SERV-004` (`SPEC-07 §3` line 70: ALL request-triggered durable `FencedJournal`/CAS writes — closures, `manifest-head`, `statement-head`, `log-head`, `nonce` — MUST be deferred until AFTER cryptographic authentication of the presented caller credential/signature/grant succeeds).
- **Attacker Model:** Unauthenticated remote attacker spamming forged/bad-signature requests carrying real spent seals, `0x0b` names, `SUBJECT_ENDED` origins, or valid manifests/log heads to exhaust the executor's `FencedJournal` / external CAS witness quota or trigger premature state transitions.
- **Attack Mechanism:** Send requests with a **wrong signer / forged policy / unauthenticated outer envelope** paired with valid spent seals, spent guardian slots, `SUBJECT_ENDED` origins, valid manifests, or valid `0x14` checkpoints to EVERY stateful entrypoint: `admit_and_reserve`, `verify_session_open`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `verify_assent`, `verify_termination`, `verify_set_entry`, `verify_cert_entry_proof`, `verify_federation_disclosure`, `verify_migration`, `verify_artifact_ticket`, `verify_credential`, `verify_notary_act`, `verify_release`. Assert `journal.pos` is **UNCHANGED** on every unauthenticated refusal!
- **Normative Citations:** `spec/SPEC-03-identity-and-custody.md:102,147`, `spec/SPEC-06-grants-and-delegation.md:156`, `spec/SPEC-07-services-and-portability.md:70`, `profiles/PROFILE-artifact-v1.md:30,39`.

### H5-04 — Bearer Sessions (`SPEC-06 §5`) Seams: `bearer_token` Reuse/Collision Across Sessions, `member_entry_seal` Persistence/Revocation, Delegating-Root Cap, and `verify_bearer_session` Checks
- **Target Invariant:** `SL-GRNT-013` (closed/superseded bearer tokens permanently rejected; fast-to-halt revocation via `opener_auth_seal` and `member_entry_seal`; quota ceilings strictly enforced across `session`/`own`/`row`).
- **Attacker Model:** Session holder or caller reusing a closed/active `bearer_token` across sessions, continuing to use a `member_class` bearer session after the member's `sets.members` seal is spent, or bypassing `root_cap - pool_max` on a delegating root grant via bearer sessions.
- **Attack Mechanism:**
  1. Open Session 1 with explicit `bearer_token = T`, close Session 1 (or keep it open), then open Session 2 (or extend Session 2) supplying the **same** `bearer_token = T`: verify `SESSION_INVALID` (no token remapping or resurrection!).
  2. Open a bearer session backed by a depth-2 `member_class` child grant -> verify `member_entry_seal` is persisted in `session-state` -> spend `member_entry_seal` on chain -> call `verify_bearer_session` AND `verify_session_open(op="extend")`: verify `SESSION_INVALID` + durable `SEAL_SPENT` closure!
  3. Open a bearer session on a depth-1 delegating root grant with `root_cap = 10`, `pool_max = 8` (leaving direct cap `2`): attempt `session.quotas` with `max = 5` (MUST refuse `SESSION_INVALID`!) and attempt 3 bearer uses (3rd MUST refuse `QUOTA_EXCEEDED`!).
  4. Test `verify_bearer_session` when `recipient.mode == "name"` has `NAME_EXPIRED`, `NAME_OWNER_MISMATCH`, or `SUBJECT_ENDED` (without spending `opener_auth_seal`).
- **Normative Citations:** `spec/SPEC-06-grants-and-delegation.md:179-196`, `schemas/invocation.schema.json:759-835`.

### H5-05 — Service Migration (`SPEC-07 §2`) & Federated Screening (`SPEC-07 §3`) Seams: MIME Parameter & NBSP Secret-Filter Bypasses, `source_journal_pos == 0` Replay, Journal Coordinate Mismatch, and Unregistered Action in Phase-1 Screening
- **Target Invariant:** `SL-SERV-002`, `SL-SERV-003`, `SL-SERV-004` (zero execution secrets exported; monotonic migration activation; Phase-1 screening strictly non-mutating and quota-bounded).
- **Attack Mechanism:**
  1. **MIME parameter secret-filter bypass (`SPEC-07 §2.1`):** Export an item in `MigrationInventory` with `path = "mail/export.dat"` and `media_type = "application/x-pem-file; charset=utf-8"` (or `"application/pkcs8; name=k.p8"`). If the filter compares `media_type.lower() in FORBIDDEN` without stripping `;...` RFC 2045 parameters, execution secrets pass straight through!
  2. **Unicode whitespace / NBSP path-filter bypass (`SPEC-07 §2.1`):** Export `path = "mail/tls.pem.\u00a0."` or `"secrets\u00a0/wallet.dat"` (note `U+00A0` passes `SL-WIRE-005`!). Check whether `rstrip(". \t").strip().lower()` handles `".\u00a0."` iteratively!
  3. **`source_journal_pos == 0` truthiness replay & coordinate mismatch:** Activate a migration with `source_journal_pos = 0`, then replay a second migration from the same `(holder_name, service_type, label, source_name)` with `source_journal_pos = 0` (`SERVICE_MIGRATION_INVALID` expected!). Also test `export_bundle.source_journal_pos != migration.payload.journal_pos` or `export_bundle.source_journal_commitment != migration.payload.journal_commitment`.
  4. **Phase-1 Federated Screening unregistered custom action bypass (`SPEC-07 §3`):** Present a Phase-1 screening grant carrying an unregistered custom action `"com.evil/mutate-db"` (not in `registry/actions.json`) with a dummy quota. If the verifier defaults `external_mutation` to `False` for unknown actions, a mutating custom action bypasses Phase-1 screening!
- **Normative Citations:** `spec/SPEC-07-services-and-portability.md:30,36-45,56-76`, `schemas/invocation.schema.json:1008-1077`.

### H5-06 — Host Control Plane (`root-rotate` / `root-cancel` / `policy-apply`) & `v1.0.0-rc1` Supply-Chain Release Gate (`verify_rc1_gate.py`) Seams
- **Target Invariant:** `SL-IDEN-011`, `SL-IDEN-012`, `CONFORMANCE.md §4` (L2 pairing integrity, delayed admin override security, and tamper-proof dual-impl release attestation verification).
- **Attack Mechanism:**
  1. **Host control plane:** Test `policy-apply` paired with an L1-signed `config-section` statement (MUST fail `DEVICE_UNAUTHORIZED`), expired `config-section` statement, or mismatched `config_sha256` — verifying that a failed `policy-apply` does NOT burn `cmd.nonce` in `FencedJournal`. Test `root-cancel` with `pending_override.started_height > chain.tip_height` (future start) or `state != "pending"`.
  2. **Release gate (`verify_rc1_gate.py`) supply-chain seams:** Test: (a) duplicate `implementations[].language` entries (e.g., two `"go"` entries or a 3rd forged entry alongside `"go"` and `"rust"`); (b) `implementer-signers` lines containing OpenSSH options (`namespaces=...`), comma-separated principals (`go@x,rust@x`), or wildcards (`*`) bypassing disjoint-key separation between Go and Rust or `ALLOWED_SIGNERS`; (c) release-label normalization (`normative_content_sha256` & `--promoted-from`) smuggling a normative edit via a line matching `- **Version:**` or rewriting a `$ref` path inside `conformance/schemas/*.schema.json`.
- **Normative Citations:** `spec/SPEC-03-identity-and-custody.md:193,196`, `CONFORMANCE.md:64-97`, `conformance/schemas/independent-verification.schema.json:1-153`.
