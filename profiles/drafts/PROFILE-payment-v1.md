# PROFILE-payment-v1: Universal Payment Endpoints, Anti-Spam Proof-of-Payment, and L1 PSBT Handshakes

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.25`)
- **Status:** `exploratory-draft (non-normative)` — NOT part of the frozen v1.0 Core conformance bar; candidate for a post-v1.0 Standard Profile SLIP (`SPEC-07 §4`).
- **Profile Section Kind:** `org.seallink.payment/endpoints` (carried via `seallink-statement/1`, `statement_kind = "profile-section"` in depth-20 `manifest.sets.certs`)
- **Exploratory Companion Registry:** [`profiles/drafts/registry/payment-schemes.json`](registry/payment-schemes.json) *(strictly non-normative until promoted via a post-v1.0 SLIP)*
- **Core Primitives Used:** `SPEC-01` (JCS, `uint64_str`), `SPEC-03` (unified `seallink-set-head/1` for `sets.certs` depth-20 `SetEntryMerkleProof`, `profile-section` with `visibility = "public" | "private"` and salted `body_sha256`, `identity-link`, `sets.members` depth-34), `SPEC-05` (`seallink-contract/1`, `0x07`).

---

## 1. Design Goals & Public vs. Private Visibility

Actors need to publish verifiable payment coordinates (Bitcoin BIP-352 Silent Payments, crypto addresses, Lightning BOLT 12, and traditional fiat rails like IBAN, SBP, PayPal, UPI, Pix, M-Pesa, card) bound directly to their sovereign `id/` identity — without leaking private banking details onto public relays or ledgers.

`PROFILE-payment-v1` anchors payment payloads strictly via **`seallink-statement/1 (statement_kind = "profile-section", subject.section_kind = "org.seallink.payment/endpoints")`** signed by `link.grant` inside the actor's **depth-20 salted sparse Merkle tree `manifest.sets.certs`** (`seallink-set-head/1` with `set_kind = "certs"`, `SPEC-03 §3.1`):

1. **Public Payment Endpoints (`visibility = "public"`):**
   - Intended for open donations, NGO/grant transparency, merchant checkouts, and public invoicing.
   - `locators[]` MAY be populated on the `profile-section` statement (Blossom, IPFS, HTTPS `.well-known`, Nostr).
   - **Honest UI warning:** Clients MUST warn users before publishing `visibility = "public"` payment details that external archivers may cache the published document indefinitely.
2. **Private Payment Endpoints (`visibility = "private"`):**
   - Intended for personal bank accounts, card numbers, SBP phone numbers, and private crypto addresses shared solely with trusted friends, family, or business counterparties.
   - Per `SPEC-03 §3.1`, `locators[]` is **STRICTLY FORBIDDEN** (`WIRE_MEMBER`) when `visibility = "private"`, and top-level **`payload.body_sha256` MUST be salted** using a fresh 32-byte CSPRNG `body_salt` (`H_tag("seallink-clause/1", body_salt_32B || canonical_JCS(body))`) delivered alongside `body` over E2EE transport so an observer holding `body_sha256` cannot offline-brute-force short phone numbers, IBANs, or card numbers!
   - Because `sets.certs` is a depth-20 salted sparse Merkle tree (`seallink-set-head/1` + `seallink-cert-entry/1`), the very existence of a private payment section remains invisible to outsiders until the holder selectively delivers `(body_json, body_salt, statement, SetEntryMerkleProof)` over E2EE transport (e.g., auto-responding to verified contacts or requiring manual 1-tap approval).
   - **Honest UI disclaimer:** Clients MUST inform holders that once a recipient receives the signed `SetEntryMerkleProof` + `body_json` + `body_salt`, the recipient possesses cryptographic proof linking that payload to `id/<owner>` if they choose to leak it.

---

## 2. Exploratory `x-seallink-payment-endpoints/1` Body (Inside `profile-section`)

Extension payloads MUST NOT claim the reserved `seallink-*/1` Core namespace (`SPEC-01 §3`, `SL-WIRE-010`); `PROFILE-payment-v1` therefore uses `type = "x-seallink-payment-endpoints/1"` as the hashed body of `seallink-statement/1 (statement_kind = "profile-section")`. Revocation uses the **outer `seallink-statement/1.seal`** directly (no duplicate inner `seal` field!). All monetary thresholds use canonical `uint64_str` (`SPEC-01 §2`, never IEEE 754 floats), and blockchain networks are identified strictly by **CAIP-2 `chain_id`**:

```json
{
  "crypto_addresses": [
    { "address": "nc1q...", "antispam_min_atomic": "1000000", "chain_id": "bip122:000000000062b72c5e2ceb45fbc8587e" },
    { "address": "0x...", "antispam_min_atomic": "1000000000000000", "chain_id": "eip155:1" },
    { "address": "...", "antispam_min_atomic": "5000000", "chain_id": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" },
    { "antispam_min_atomic": "1000", "offer": "lno1...", "protocol": "bolt12" }
  ],
  "network": "main",
  "owner": "id/alice",
  "silent_payments": {
    "chains": [
      { "antispam_min_atomic": "1000", "chain_id": "bip122:000000000019d6689c085ae165831e93", "protocol": "bip352-p2tr" }
    ],
    "scan_pk": "02<64hex_compressed>",
    "spend_pk": "03<64hex_compressed>"
  },
  "traditional": [
    { "currencies": ["EUR"], "details": { "account_holder": "Alice Example", "bic": "COBADEFFXXX", "iban": "DE89..." }, "scheme": "iban" },
    { "currencies": ["RUB"], "details": { "bank_ids": ["bank100000000004", "bank100000000111"], "phone": "+79990000000", "recipient_hint": "Alice E." }, "scheme": "sbp" },
    { "currencies": ["USD", "EUR"], "details": { "handle": "alice@example.org" }, "scheme": "paypal" },
    { "currencies": ["INR"], "details": { "payee_name": "Alice Example", "vpa": "alice@okhdfcbank" }, "scheme": "upi" },
    { "currencies": ["USD"], "details": { "cardholder_name": "ALICE EXAMPLE", "pan": "4242..." }, "scheme": "card" }
  ],
  "type": "x-seallink-payment-endpoints/1"
}
```

- **CRITICAL Namecoin Taproot Warning (`p2tr` FORBIDDEN on Namecoin!):** Namecoin Core `nc28.0` does **NOT** implement Taproot (BIP-341). A SegWit v1 (`OP_1 <32B>`) output on Namecoin is **anyone-can-spend by miners**! Therefore `protocol = "bip352-p2tr"` **MUST ONLY** be used on chains with active BIP-341 Taproot consensus (such as Bitcoin mainnet `bip122:000000000019d6689c085ae165831e93`). On Namecoin (`bip122:000000000062b72c5e2ceb45fbc8587e`), holders MUST use standard `nc1q...` `p2wpkh` addresses in `crypto_addresses` (or a future formally specified SegWit-v0 stealth scheme once audited — never `p2tr`!).
- **Extensible fiat rails (`profiles/drafts/registry/payment-schemes.json`):** Eight baseline rails (`iban`, `sbp`, `paypal`, `upi`, `card`, `pix`, `mpesa`, `alipay`) are currently modeled in the exploratory companion registry; additional national rails (e.g., SEPA Instant, FedNow, FPS) can be added upon SLIP promotion via lightweight `Registry Update` without changing frozen Core v1.0 schemas.

---

## 3. Anti-Spam Proof-of-Payment & Contact Policy

To defeat unsolicited spam from unknown senders across Email, XMPP, Matrix, or Nostr without centralized gatekeepers:
1. A recipient declares `antispam_min_atomic` (in chain base units: satoshis / wei / lamports / msats) on their chosen `silent_payments` (Bitcoin BIP-352) or `crypto_addresses` entry.
2. On Bitcoin (`bip352-p2tr`), an unknown sender (`id/bob`) executes the **full BIP-352 specification** (never omitting `input_hash` or output counter `k`!):
   - `input_hash = H_tag("BIP0352/Inputs", smallest_outpoint || ser_P(A_sum))`
   - `ecdh_shared_secret = ser_P((input_hash * a_sum) * B_scan)`
   - `t_k = H_tag("BIP0352/SharedSecret", ecdh_shared_secret || uint32_be(k))`
   - `P_k = B_spend + t_k * G` (output `k = 0, 1, ...`)
   - Pays `>= antispam_min_atomic` to `P_k` and attaches `{chain_id, txid, vout, msg_hash_sig}` (signed by an input key proving authorship over the incoming message digest) inside the E2EE message envelope.
3. The recipient's client verifies: (a) output ownership via `b_scan` and full BIP-352 `input_hash` + `k` scanning, (b) amount `>= antispam_min_atomic`, (c) input signature over `msg_hash`, and (d) single-use consumption of `(chain_id, txid, vout)` in its local anti-replay table — promoting the message to Priority Inbox while keeping the payment unlinkable on chain!
4. **Zero-fee exemptions:** Mutual contacts (`identity-link`), verified colleagues sharing a common organization (`MemberEntryProof` in `sets.members`), and parallel reciprocal messages bypass the anti-spam fee automatically; unpaid messages from strangers route quietly to a "Requests" folder.

---

## 4. Public Web of Trust & Consensus-Exact 2-Step L1 PSBT Handshake

### 4.1 Scalable Web of Trust (`identity-link`)
Everyday professional and social trust graphs (co-workers, endorsements, verified contacts) are built off-chain from reciprocal `seallink-statement/1 (statement_kind = "identity-link")` anchored through `m.h` — scaling to hundreds of relationships per single `OP_NAME_UPDATE` with zero L1 bloat.

### 4.2 Ceremonial 2-Step L1 PSBT Handshake (`T_prep` -> `T_handshake`)
For high-assurance bilateral `seallink-contract/1` anchoring (`0x07`), two parties `id/alice` and `id/bob` execute a **two-step BIP-174 PSBT ceremony** fully compliant with Namecoin Core `nc28.0` consensus (`CheckNameTransaction`: max 1 name input and max 1 name output per tx), `SPEC-02 §3` (`BranchKeySpec` `n <= 5`), `SL-ARCH-006` (cold `name_owner` keys sign **only** name transactions, NEVER non-name ceremony UTXOs!), and `SPEC-05 §2.3` (confirmed `contract_seal` required before signing `seallink-assent/1`):

1. **Step 1 — Preparation Transaction(s) (`T_prep`):**
   - Each party selects a dedicated non-name compressed secp256k1 key (`CompressedPubkey66`, strictly disjoint from cold `name_owner`): `seal_pk_A` and `seal_pk_B` (note that in `schemas/common.schema.json`, `both_of_2` and `arbiter_or_both` take single compressed keys for `a` and `b`, while `arbiter_or_both.arbiter` supports a full `BranchKeySpec` — single key OR `P2WSH` `m-of-n` with `n <= 5`).
   - `T_prep` creates the confirmed `contract_seal` (`both_of_2(seal_pk_A, seal_pk_B)` or `arbiter_or_both(seal_pk_A, seal_pk_B, arbiter_spec)`, required before signing `seallink-assent/1` per `SPEC-05 §2.3`) AND two ordinary **non-name** native SegWit funding outputs (or one shared `2-of-2` funding output) controlled by the parties' dedicated ceremony keys (NEVER name UTXOs and NEVER cold `name_owner` keys!).
   - Once `T_prep` confirms, both parties sign their BIP-340 `seallink-assent/1` envelopes referencing the confirmed `contract_seal`.
2. **Step 2 — Atomic Co-Signed Anchor (`T_handshake`):**
   - **Inputs:** Spends Party A's non-name ceremony UTXO (`Input 0`) AND Party B's non-name ceremony UTXO (`Input 1`) with `SIGHASH_ALL (0x01)`.
   - **Output 0 (`0 sat`):** `OP_RETURN SLNK 0x07 <contract_id>` (`42B`/`74B`) for a bilateral contract. *(For non-contract public social/vouching ceremonies, use `PROFILE-social-v1`'s versioned `SLSC` framing strictly outside `SLNK` so the two prefixes never collide!)*
   - **Output 1+:** Fee change outputs.
   - **Atomicity & permanence:** Neither party can unilaterally broadcast `T_handshake` without the other's `SIGHASH_ALL` signature; once mined, the block height provides an eternal, censorship-resistant proof surviving future name rotations or expiry.
