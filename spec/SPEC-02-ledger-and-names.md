# SPEC-02: Ledger Interface, Namecoin Binding, ScriptPolicy, Merkle Batching, and UTXO Seals

- **Version:** `1.0.0-draft.20`
- **Status:** `draft` (normative rules `decided`; general Tier 2 profile marked `open` in `OPEN-QUESTIONS.md`)
- **Evidence / Maturity:** `vectors` (`vectors/ledger-scripts-and-opreturn.json`, `vectors/refusal-coverage-matrix.json`; two-node P2A regtest proof in `conformance/p2a-regtest/`)
- **Registries:** `registry/opreturn-actions.json`, `registry/refusal-codes.json`
- **Schemas:** `schemas/common.schema.json`, `conformance/schemas/chainview.schema.json` (test-harness snapshot ABI)

---

## 1. Abstract Ledger Interface (`ChainView`)

Core SealLink semantics (`SPEC-03` through `SPEC-07`) depend solely on an abstract ledger interface (`ChainView`) satisfied by any public ledger providing eight primitives (`SL-LDGR-001`, `decided`):

1. **Globally unique names** owned by an authenticated script/policy.
2. **Totally ordered name updates** forming an auditable history chain from initial registration.
3. **Name liveness / expiry rules** deterministically evaluable at any block height.
4. **Compact name-attached value** sufficient for role keys/policy pins and one manifest SHA-256 head.
5. **Single-spend transaction outputs (UTXOs)** powering revocable seals, single-use seals, row coins, stop coins, status spines, and guardian slots.
6. **Compact arbitrary data commitments** (`OP_RETURN` or equivalent) anchored to block height.
7. **Script-agnostic output control** supporting single-key and `m-of-n` threshold policies without changing ledger consensus.
8. **Verifiable chain tip, block height, and median block time.**

### 1.1 Verifier Conformance Tiers (`SL-LDGR-002`, `decided` Tier 1 / `open` Tier 2)

| Tier | Architecture | Cryptographic Guarantees & Honest Boundaries | Permitted Use |
| --- | --- | --- | --- |
| **Tier 1 (Full-Node Verifier)** | Verifier reads its own locally controlled, read-only, tx-indexed full node (`txindex=1`, plus `namehistory=1` or equivalent historical registration archive), cross-checked against `>= 1` independent comparison node. | Full cryptographic verification of current and historical registration lineages (addressable independently by pinned `registration` outpoint even after expiry and re-registration of the same spelling), anchor inclusion, and **absence of spends or name updates in the active chain and its locally observed mempool**. Does not guarantee instant observation of unpropagated network transactions. | **Normative default; REQUIRED** for all effect executors (mail hosts, agent runtimes, wallets, locks, notaries). |
| **Tier 2 (Light / Proof-Bundle Verifier)** | PoW block header chain (anchored to a mandatory operator `trusted_checkpoint` on non-regtest networks) + Merkle transaction inclusion proofs + cross-query of `k >= 2` independent UTXO/name servers. | **Proves:** transaction inclusion, signatures, and already-observed spends. **Cannot cryptographically prove on Namecoin/Bitcoin** (no UTXO state root in block headers) that servers did not withhold a newer seal spend or name update, nor observe mempool spends. Security rests on at least 1 honest, non-eclipsed source among `k`. | Standalone header-verified SPV name-history protocol (`seallink-tier2-name-history/1`, `PROFILE-artifact-v1.md §3`; note that `seallink-ticket/1` verifies against a local `ChainView`); general Tier 2 remains `open` in `OPEN-QUESTIONS.md`. |

> **Implementation Note (non-normative — Compact Tier-1 / OS-Gatekeeper Disk Footprint):** Stock `namecoind -prune=550` is incompatible with `-txindex=1` (Namecoin Core refuses startup when both are set). Deployments requiring a compact Tier-1 verifier or OS Gatekeeper with full historical lookup SHOULD run `namecoind -prune=1` (manual pruning) paired with a lightweight local SealLink sidecar indexer that streams validated blocks from the local node and persists `OP_NAME_*` histories, `SLNK`/`SLSC` frames, input `prevout`/`witness` tuples, and outpoint spend edges **before** invoking `pruneblockchain`.

### 1.2 Multi-Chain, Multi-Genesis & `LedgerBindingProfile` Architecture

Because Core SealLink semantics depend strictly on the 8-primitive `ChainView` interface (`SL-LDGR-001`), the wire layer decouples object framing from any single blockchain while keeping chain consensus parameters strictly explicit:

1. **Qualified `Network` identifiers:** `schemas/common.schema.json#/$defs/Network` accepts `"main"` and `"regtest"` (reserved for Namecoin Binding Profile v1) as well as chain-qualified identifiers `<chain-slug>:<net>` matching `^(main|regtest|[a-z][a-z0-9-]{1,30}:[a-z0-9][a-z0-9._-]{0,31})$` (max 64 chars, e.g. `slchain:main`) for future Ledger Binding Profiles.
2. **Registered `LedgerBindingProfile` requirement (fail-closed `CHAIN_MISMATCH`):** Every active `(network, genesis)` pair handled by a verifier MUST be bound to an explicitly registered **`LedgerBindingProfile`** specifying its normative chain consensus parameters: `name_expiry_blocks` (`D`, owned strictly by the local profile — `ChainView` MUST NOT override `name_expiry_blocks`), `voluntary_rebind_max_delay_blocks` (capped at `<= D - 1000` on production networks `not profile.is_regtest` so a voluntary rebind quiet window can mature within a single name renewal cycle), `recency_window_blocks` (`K = 432`), `block_time_lag_slack_seconds` (`7200` s on Namecoin, compensating for BIP-113 `MTP(11)` lag behind wall clock when validating historical anchored `seallink-assent/1` freshness, `SPEC-05 §2.2`), **`max_name_history_entries`** (**fixed consensus parameter `= 16384`** for Namecoin Binding Profile v1 — NOT an operator-configurable constructor knob — counted **non-retroactively** over strictly entries of the target registration with `confirmed_height <= at_height`, or full lineage when `at_height` is omitted, so eternal origins and historical credentials never hit a retroactive cliff! High-volume actors approaching the live history bound SHOULD rotate onto a fresh registration via `0x13 VOLUNTARY_REBIND` or publish via `0x14` logs), `supports_namecoin_tier2_spv`, and `is_regtest`. A verifier initialized with or receiving an unregistered `<chain-slug>:<net>` (such as `"nmc:main"` without a registered profile) MUST fail closed with **`CHAIN_MISMATCH`** — security checks (`clock_mode="operational"`, mandatory `trusted_checkpoint`, difficulty retargets) MUST key strictly on `not profile.is_regtest` (NEVER on `network == "main"`).
3. **Multi-genesis isolation & journal partitioning:** A single verifier process MAY hold multiple `(network, genesis) -> ChainView` instances, but every verification session and every object binds strictly to ONE `(network, genesis)` pair (`CHAIN_MISMATCH` on mismatch) and `FencedJournal` state, closures, nonces, and caches MUST be strictly partitioned by `(network, genesis)`. SealLink v1.0 defines **zero cross-chain bridge semantics**.

---

## 2. Namecoin Binding Profile v1

### 2.1 Chain Pins and Consensus Facts (`SL-LDGR-003`, `decided`)

- **Networks (`LedgerBindingProfile` values):**
  - `main`: genesis `000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770`, SegWit-era name expiry `D = 36000` blocks (`voluntary_rebind_max_delay_blocks = 35000`; all SealLink registrations occur post-SegWit height `475000`), recency window `K = 432` blocks, `block_time_lag_slack_seconds = 7200` seconds (2 hours, absorbing Namecoin BIP-113 `MTP(11)` lag), consensus **`max_name_history_entries = 16384`**, SegWit ([BIP-141]) and CSV ([BIP-112]) activated at height `475000`, Taproot inactive, `is_regtest = false`, `supports_namecoin_tier2_spv = true`.
  - `regtest`: verifier-configured genesis hash, name expiry `D = 30` blocks, recency window `K = 432`, `block_time_lag_slack_seconds = 7200` seconds, consensus **`max_name_history_entries = 16384`**, SegWit active from genesis and CSV ([BIP-112]) active from height `1` (matching Namecoin Core `nc28.0`), `is_regtest = true`, `supports_namecoin_tier2_spv = true`. *(Explicit `is_regtest` exception: because `D = 30` on Namecoin `regtest` is shorter than mainnet's `144..35000`-block voluntary rebind window, `regtest` intentionally exempts `voluntary_rebind_max_delay_blocks <= D - 1000` and sets `voluntary_rebind_max_delay_blocks = 35000` for deterministic test parity with mainnet delay ranges.)*
- **Name value byte limit & empty `OP_0` equivalence:** Although `CheckNameTransaction` (`nc28.0` `MAX_VALUE_LENGTH`) permits mining name outputs with values up to `1023` bytes, spending or updating a name evaluates the full `scriptPubKey` through `VerifyScript` / `EvalScript`, where `MAX_SCRIPT_ELEMENT_SIZE = 520` rejects any push `> 520` bytes (`SCRIPT_ERR_PUSH_SIZE`) — rendering `521..1023`-byte name values consensus-unspendable until expiry (`36,000` blocks), which is why Namecoin Core wallets enforce `MAX_VALUE_LENGTH_UI = 520`. SealLink therefore fixes **`520` bytes** as its protocol limit (`SPEC-03`, while parsing consensus-mined `521..1023`-byte pushes in `§3.2` as `NAME_VALUE_INVALID`). An empty Namecoin value pushed as `OP_0` (`0x00`, 0 bytes) is treated as equivalent to the empty JSON object `{}` (carrying no `link` and no `m`).
- **Name registration, liveness & renewal deadline:** Two-step flow (`OP_NAME_NEW` committing salted `HASH160(rand || name)`, followed `>= 12` blocks later by `OP_NAME_FIRSTUPDATE` revealing name and initial value, locking `0.01 NMC`). A name is live at tip height `H` iff its latest name operation confirmed at height `h` satisfies `H < h + D` (`NAME_EXPIRED` otherwise). Operational renewals MUST confirm at or before height `h + D - 1` (meaning the last mineable tip from which to broadcast a renewal is `h + D - 2`; operators SHOULD renew with ample safety margin, e.g. `<= h + D - 4000`). Note that Namecoin `OP_NAME_*` transactions use transaction version `0x7100` (`NAMECOIN_TX_VERSION`), so name transactions CANNOT use TRUC v3 (`nVersion = 3`); TRUC/P2A fee bumping (`§6.3`) applies exclusively to non-name seal-spend transactions.
- **Read-only node route:** Verifier node credentials MUST NOT expose wallet or transaction-submission RPCs (e.g., restricted via `rpcwhitelist`).

### 2.2 Normative `ChainView` Snapshot Fields and Fail-Closed Defaults (`SL-LDGR-015`, `decided`)

To ensure deterministic cross-language verification between Rust, Go, TypeScript, and Python implementations, every chain adapter populating an immutable `ChainView` snapshot (formally schema-described for conformance testing in `conformance/schemas/chainview.schema.json`) MUST supply the following exact fields and units (omitted or malformed fields fail closed as indicated):

| Field | Type & Unit | Fail-Closed Requirement |
| --- | --- | --- |
| `network`, `genesis` | `string` (`Network`), `hex64` | MUST match local verifier config (with a registered `LedgerBindingProfile`) AND the reading node's `getblockchaininfo()["chain"]` (`CHAIN_MISMATCH` / `CHAIN_UNHEALTHY`). |
| `tip_height`, `tip_hash`, `tip_header_time` | `uint53` blocks, `hex64`, `uint53` Unix seconds | Active tip block height, hash, and header timestamp. |
| `tip_median_time_past` | `uint53` Unix seconds (BIP-113 `mediantime`) | REQUIRED for evaluating any ward origin with `majority_commitment` (`GUARDIAN_TIME_BOUNDARY` if omitted). |
| `best_header_height`, `in_ibd`, `txindex`, `node_reachable` | `uint53`, `bool`, `bool`, `bool` | ALL four fields are REQUIRED (omitted or non-conforming type fails closed `CHAIN_UNHEALTHY`). MUST satisfy `node_reachable == true`, `in_ibd == false`, `txindex == true` (verified via `getindexinfo`), and `best_header_height - tip_height <= LAG` where `LAG` and future bound `S` are owned strictly by local verifier configuration (never overridden by untrusted snapshot fields). |
| `now`, `tip_first_sight`, `clock_watermark`, `clock_source` | `uint53` Unix seconds (`clock_source ∈ {"operational_utc", "operational_persisted", "operational_memory", "regtest_deterministic"}`) | `now`, `tip_first_sight`, and `clock_watermark` are ALL REQUIRED (`CHAIN_CLOCK_ERROR` if omitted). `now < clock_watermark` refuses `CHAIN_CLOCK_ERROR`; `tip_header_time - now > S` refuses `CHAIN_CLOCK_ERROR`; `tip_first_sight` records durable first observation of `tip_hash`. On all non-`regtest` profiles (`not profile.is_regtest`), `clock_source == "regtest_deterministic"` MUST refuse `CHAIN_CLOCK_ERROR`. |
| `credible_utc_interval` *(optional)* | `[t_low, t_high]` (`uint53` Unix seconds, `t_low <= t_high`) | REQUIRED when evaluating a human ward (`origin_class = "person"`) with `majority_commitment` prior to sticky State-4 emancipation (`GUARDIAN_TIME_BOUNDARY` if absent or straddling `T`; skipped once sticky State-4 emancipation is reached unless a State-3 `0x10`-during-`pending_rec` disambiguation requires `opened_majority_unix`, `SPEC-04 §5.1, §6.1`). Optional on mainnet and regtest for all non-ward evaluations. |
| `observation_bracket` *(+ optional `rebracket_tip`)* | `{consistent: bool, start: {hash, height}, end: {hash, height}}` | REQUIRED by default (`require_observation_bracket = true`); checked BEFORE peer comparison and downstream stages. Missing bracket, `consistent != true`, `start != end`, or `start != (tip_hash, tip_height)` ALWAYS refuses `CHAIN_OBSERVATION_VOID` (even if `rebracket_tip` is present; when `rebracket_tip` is present it MUST additionally match `(tip_hash, tip_height)`). During `pre_effect_recheck` (and whenever `rebracket_tip` is present, regardless of `require_observation_bracket` or provisional auth mode), `consistent` MUST remain `prev_consistent && (recheck_start == recheck_end)` (a voided bracket MUST NEVER be resurrected), and `rebracket_tip` MUST enforce `rebracket_tip.now >= clock_watermark`, `rebracket_tip.now >= chain.now`, and `header_time - rebracket_tip.now <= S` (`CHAIN_CLOCK_ERROR`). |
| `comparison_peers` | array of `{id, healthy, height, hash_at_tip}` (`conformance/schemas/chainview.schema.json#/$defs/ChainViewComparisonPeer`) | REQUIRED (`CHAIN_UNHEALTHY` if omitted or empty). At least one peer with `healthy == true`, valid `uint53` `height`, and 64-hex `hash_at_tip` is required (`CHAIN_UNHEALTHY`); any healthy peer with `height > tip_height` or `hash_at_tip != tip_hash` vetoes (`CHAIN_NODE_DISAGREEMENT`). |
| `txs`, `blocks`, `block_times`, `absent_txids` *(optional)* | closed `ChainViewTx` maps (`conformance/schemas/chainview.schema.json#/$defs/ChainViewTx`); `blocks` maps `block_hash -> height` (1-to-1 unique active-chain heights `<= tip_height`); `block_times` maps `height_str -> uint53` monotonically non-decreasing BIP-113 `mediantime` (`MTP(11)`); `absent_txids: list[Hex64]` | Every confirmed tx MUST carry `confirmed_height <= tip_height` (`uint53`, omitted — NEVER `null` — on unconfirmed mempool txs) AND `block_hash` (`Hex64`), and verifiers MUST enforce `confirmations >= 1` and `blocks[tx.block_hash] == tx.confirmed_height` on **every** confirmed transaction (adapters MUST populate `blocks[block_hash] = confirmed_height` for ALL confirmed txs included in `txs` — including funding prevout txs checked under Witness Profile `W`; every confirmed spend MUST satisfy `h_spender >= h_output` and NEVER spend an `in_mempool` parent). **Positive non-existence evidence (`absent_txids`):** `ChainView.is_txid_known_absent(txid)` MUST require `txindex == true` AND `txid not in txs` AND `txid in absent_txids`; adapters populate `absent_txids` **strictly** when a synced `txindex=1` node (`best_block_height >= tip_height`) positively returns structured JSON-RPC error `-5` ("No such mempool or blockchain transaction", NEVER bare substring `"-5:"` or `-txindex=0` `"no such mempool transaction."`) for a queried `txid` (such as a `0x13` `b2_reg_txid` or 78-byte `0x0c` `target_reg_txid`); an omitted txid NOT listed in `absent_txids` is inconclusive and MUST fail closed. **BIP-113 `MTP(11)` lock everywhere:** `ChainViewTx.block_time`, `ChainViewNameUpdate.block_time`, and `block_times[height_str]` MUST ALL record strictly non-decreasing verified BIP-113 `mediantime` (`MTP(11)`, `MTP(h_1) <= MTP(h_2)` for all `h_1 < h_2`, `MTP(h) <= tip_median_time_past` for `h <= tip_height`). `OP_RETURN` extraction precedence on `ChainViewTx` is strictly `opreturns[] > 6a outputs{} > deprecated opreturn_hex` (positive fixtures and adapters use indexed `outputs[]` as authoritative). Production mainnet adapters follow frameless `vout 0` ONLY for known seal policies in `policies_by_spk` (never chasing arbitrary wallet change UTXOs past hop 1), bound forward spend walks to `max_spend_hops = 257`, never scan arbitrary mempool txs for `0x13`, and perform live dual `gettxout` (`include_mempool=True` and `False`) + mempool recheck — emitting `absent_from_utxo = true` when both `gettxout` modes return `null` (including when cold spend scan exceeds 255 blocks with both `gettxout` modes `null`), while failing closed `CHAIN_UNHEALTHY` on transient RPC errors or mempool RBF `-5` races. |
| `names`, `name_registrations` | closed `ChainViewLineage` records (`conformance/schemas/chainview.schema.json#/$defs/ChainViewLineage`) keyed by `name` -> `{registration, history_truncated, first_error_height?, updates, mempool_updates?}` | Each lineage records ordered confirmed updates (`ChainViewConfirmedNameUpdate`: REQUIRED `txid, vout, op, confirmed_height, block_hash, output_script_hex`, optional `block_time?` [BIP-113 `mediantime`], `owner_policy`, `firstupdate_self_funded?`, `prev_input?, opreturn_hex? / opreturns?`), per-registration `history_truncated: bool`, optional `first_error_height`, and optional `mempool_updates[]`. **Observed unparseable/legacy updates vs. missing RPC data (`D20-DEC-5`):** when `namecoind` returns a complete confirmed name transaction carrying a non-UTF-8 value, non-minimal push, legacy `P2PKH` output, or spent non-template `P2WSH` (e.g., `P2WSH(OP_TRUE)`), adapters MUST parse name pushes as raw bytes and emit a complete observed entry with `owner_policy = {"kind": "unsupported_script", "spk_hex": ...}` (NEVER `unknown_unspent_spk` when spent!) and **`history_truncated = false`** — reserving `history_truncated = true` strictly for missing/truncated RPC history or broken spend chains (`NAME_HISTORY_UNAVAILABLE`). Namecoin Core `nc28.0` RPC error codes `-1` / `-4` with missing-name message map to absent name (`NAME_NOT_FOUND`). `ChainView` carries NO out-of-band `registered_bindings` table (`SPEC-04 §6.1`). |

---

## 3. Unified `ScriptPolicy` (On-Chain Ownership and Seal Scripts)

SealLink uses one deterministic **`ScriptPolicy`** primitive covering **name ownership**, **contract termination seals**, **guardianship slots**, **status/roster spines**, and **single-use seals**.

### 3.1 Supported Templates, Canonical Pair Ordering, and `BranchKeySpec` (`SL-LDGR-004`, `decided`)

Every `ScriptPolicy` deterministically compiles to an exact native SegWit v0 trailing `scriptPubKey` (`P2WPKH` 22 bytes or `P2WSH` 34 bytes). All compressed secp256k1 keys MUST be valid points on the curve (`WIRE_KEY` otherwise).

- **Strict canonical input order & distinct x-coordinates:** Within `multisig.pks[]`, `BranchKeySpec.pks[]`, and ALL unordered key pairs `(a, b)` (`either_of_2`, `both_of_2`, and `(a, b)` in `arbiter_or_both`), inputs MUST be supplied in **strict ascending canonical order** (`a < b` as lowercase hex for single keys, or `canonical_JCS(a) < canonical_JCS(b)` when either side is a `BranchKeySpec` object). Furthermore, all compressed secp256k1 keys appearing across any distinct keys or roles within the same `ScriptPolicy` MUST have **pairwise distinct 32-byte x-coordinates** (rejecting duplicate keys and `02X`/`03X` negated-point pairs with `CHAIN_SCRIPT_UNSUPPORTED`).
- **On-chain vs. off-chain policy identity:**
  1. *On-chain UTXO matching & `NamePin` equality* compare the compiled trailing `scriptPubKey` byte-for-byte (`compile(a) == compile(b)`), ensuring that on-chain resolution (`resolve_name`) and off-chain `NamePin` equality agree identically.
  2. *Canonical `ScriptPolicy` spelling:* Because single-key `either_of_2(a, b)` and `both_of_2(a, b)` compile to the exact same `P2WSH` `OP_CHECKMULTISIG` script as `1-of-2` and `2-of-2` `multisig` (while contract seals use the `branch` template name to carry human-facing `either_party` / `both_together` termination semantics per `SPEC-05 §2.3`), `OwnerScriptPolicy` in `NamePin` SHOULD use `multisig` for plain `1-of-2`/`2-of-2` single-key ownership and reserve `branch` for contract seals or multi-clause `BranchKeySpec` policies; distinct-party checks (`SPEC-05 §2.1`) key named parties strictly on `(name, registration)` regardless of `owner_policy` spelling.
  3. *`ThresholdPolicy` equality* compares canonical JCS bytes (`SPEC-01 §1`).
- **Relative locktime `<D>`:** Uses minimal Bitcoin Script `CScriptNum` encoding (`1 <= D <= 65535`, BIP-68 16-bit block-based relative locktime ceiling with bit 22 cleared: `1..16` MUST compile to single-byte `OP_1`..`OP_16` `0x51..0x60`; `D >= 17` uses minimal little-endian signed push).
- **Name ownership & contract seal restriction (`OwnerScriptPolicy`):** `NamePin.owner_policy`, `RoleIssuerPin.owner_policy`, `NameBinding.owner_policy`, `Origin.claims.intended_owner_policy`, `CapacityRecord.subject_new_owner_policy`, and `Contract.seal.script_policy` MUST use **`OwnerScriptPolicy`** (closed in `schemas/common.schema.json` to `key`, `multisig`, `either_of_2`, `both_of_2`, or `arbiter_or_both`; `single_use_1_of_2` and `guardian_slot_pending` are forbidden on name ownership policies and contract seals).

**Institutional `BranchKeySpec` (single key OR compact `m-of-n`):** To allow institutional roles (`disposer`, `arbiter`, `challenger`, and the `arbiter` branch of `arbiter_or_both`) to use either a single key / threshold-ECDSA MPC signer OR a native offline PSBT `m-of-n` multisig without inflating single-key scripts, those branch slots accept a **`BranchKeySpec`**:
- Either a single `CompressedPubkey66` string `pk` -> `clause(pk) = <pk> OP_CHECKSIG`, `clause_verify(pk) = <pk> OP_CHECKSIGVERIFY`;
- Or a compact native multisig object `{"m": k, "pks": [p_1, ..., p_n]}` with `2 <= n <= 5`, `1 <= k <= n`, strictly ascending `CompressedPubkey66` keys with distinct x-coordinates (`1-of-1` object form is FORBIDDEN to guarantee a single canonical encoding) -> `clause(spec) = OP_k <p_1> ... <p_n> OP_n OP_CHECKMULTISIG`, `clause_verify(spec) = OP_k <p_1> ... <p_n> OP_n OP_CHECKMULTISIGVERIFY`.

| `kind` / `template` | Compilation to Output `scriptPubKey` | Primary Use |
| --- | --- | --- |
| `{"kind":"key","pk":"<66hex>"}` | `P2WPKH` (22B): `OP_0 PUSH20 HASH160(pk)`. Spent with ECDSA. *(Namecoin `P2WPKH` validates strictly ECDSA, never BIP-340 Schnorr / FROST; any single-key threshold custody MUST use qualified threshold ECDSA.)* | Individual actor name, ordinary revocable grant seal, row coin, stop coin, disposable revoke seal. |
| `{"kind":"multisig","m":k,"pks":[...]}` | `P2WSH` (34B): `OP_0 PUSH32 SHA256(witnessScript)`, where `witnessScript = OP_k <pk_1> ... <pk_n> OP_n OP_CHECKMULTISIG`, `1 <= k <= n <= 15`. | Child name (`2-of-3`), organization name (`3-of-5`), multi-guardian agent name (`2-of-3`), signed via `namepsbt`. |
| `{"kind":"branch","template":"either_of_2","keys":{"a","b"}}` | `P2WSH` (34B), requiring `a < b` (single-key hex or `canonical_JCS`) and **forbidding `a` from being a `2-of-2` `BranchKeySpec`** (`{"m":2,"pks":[p1,p2]}` on branch `a` collides with `arbiter_or_both`, which is the sole canonical form -> `CHAIN_SCRIPT_UNSUPPORTED`). If `a` and `b` are single keys: `OP_1 <a> <b> OP_2 OP_CHECKMULTISIG` (71B). If either is an `m-of-n` `BranchKeySpec` (`a` not `2-of-2`): `OP_IF <clause(a)> OP_ELSE <clause(b)> OP_ENDIF`. | Contract seal (`either_party`); active guardian slot (`guardian OR disposer`); `status_seal`. |
| `{"kind":"branch","template":"both_of_2","keys":{"a","b"}}` | `P2WSH` (34B), requiring `a < b` (single-key hex or `canonical_JCS`). If `a` and `b` are single keys: `OP_2 <a> <b> OP_2 OP_CHECKMULTISIG` (71B). If either is an `m-of-n` `BranchKeySpec`: `<clause_verify(a)> <clause(b)>`. | Contract seal (`both_together`); on-chain 2-party assent; vacant guardian slot (`disposer AND arbiter`); `roster_seal`; `recovery_seal`. |
| `{"kind":"branch","template":"arbiter_or_both","keys":{"a","b","arbiter"}}` | `P2WSH` (34B), requiring `a < b` (`a, b` single keys; `arbiter` is `BranchKeySpec`, all x-coords pairwise disjoint): `OP_IF OP_2 <a> <b> OP_2 OP_CHECKMULTISIG OP_ELSE <clause(arbiter)> OP_ENDIF`. | Contract seal (`arbiter` termination branch `0` or mutual termination branch `1`). |
| `{"kind":"branch","template":"single_use_1_of_2","keys":{"issuer","grantee"}}` | `P2WSH` (34B): `OP_IF <issuer> OP_CHECKSIG OP_ELSE <grantee> OP_CHECKSIG OP_ENDIF` (`issuer, grantee` single keys with distinct x-coordinates; witness selector evaluated via Bitcoin Script `CastToBool`: non-empty truthy `0x01` = issuer revoke; empty `""` = grantee use). | Single-use UTXO grant seal (unambiguous branch attribution). |
| `{"kind":"branch","template":"guardian_slot_pending","keys":{"disposer","challenger","guardian"},"delay_blocks":D}` | `P2WSH` (34B): `OP_IF <clause(disposer)> OP_ELSE OP_IF <clause(challenger)> OP_ELSE <D> OP_CHECKSEQUENCEVERIFY OP_DROP <guardian> OP_CHECKSIG OP_ENDIF OP_ENDIF` (`disposer, challenger` are `BranchKeySpec`; `guardian` is a single key; all x-coords pairwise disjoint; witness selectors evaluated via Bitcoin Script `CastToBool`). | Stage 1 pending guardian slot: disposer or challenger MAY veto during delay `D`; after `D` blocks, guardian spends to Stage 2 active `either_of_2(guardian, disposer)` (`SPEC-04 §3.3`), permanently terminating challenger veto. |

#### Normative Witness Stack Layouts (Bottom-to-Top, BIP-141)

For every `m-of-n` `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` clause (`multisig` or `m-of-n` `BranchKeySpec`), BIP-141 `NULLDUMMY` REQUIRES a leading empty byte vector `""` (`OP_0` dummy) immediately below the `m` DER+`SIGHASH_ALL` signatures (`sigs_of(spec)` denotes `[sig]` for a single key, or `["", sig_1, ..., sig_m]` for an `m-of-n` `BranchKeySpec`):

| Template & Branch | Exact Witness Stack (Bottom -> Top) | Sequence / Notes |
| --- | --- | --- |
| `key` (`P2WPKH`) | `[sig, pk]` | `sig` is strict ASN.1 DER + `0x01` (`SIGHASH_ALL`) |
| `multisig` (`P2WSH`) | `["", sig_1, ..., sig_k, witnessScript]` | Signatures ordered matching ascending `pks[]` |
| `either_of_2` (single keys) | `["", sig, witnessScript]` | `OP_1 <a> <b> OP_2 OP_CHECKMULTISIG` |
| `either_of_2` (`BranchKeySpec`, branch `a` / `b`) | `[...sigs_of(a), "01", witnessScript]` / `[...sigs_of(b), "", witnessScript]` | Truthy `"01"` selects `a`; empty `""` selects `b` |
| `both_of_2` (single keys) | `["", sig_a, sig_b, witnessScript]` | `sig_a` before `sig_b` matching `a < b` |
| `both_of_2` (`BranchKeySpec`) | `[...sigs_of(b), ...sigs_of(a), witnessScript]` | `<clause_verify(a)>` consumes top first, then `<clause(b)>` |
| `arbiter_or_both` (both / arbiter) | `["", sig_a, sig_b, "01", witnessScript]` / `[...sigs_of(arbiter), "", witnessScript]` | Branch `1` = both parties; branch `0` = arbiter |
| `single_use_1_of_2` (issuer / grantee) | `[sig_issuer, "01", witnessScript]` / `[sig_grantee, "", witnessScript]` | Branch `1` = revoke; branch `0` = grantee use + `0x11` |
| `guardian_slot_pending` (disposer / challenger / CSV guardian) | `[...sigs_of(disposer), "01", witnessScript]` / `[...sigs_of(challenger), "01", "", witnessScript]` / `[sig_guardian, "", "", witnessScript]` | CSV guardian branch MUST have exact 4-item witness with `wit[-1] == witnessScript`, `CastToBool(wit[-2]) == false`, `CastToBool(wit[-3]) == false`, `sig_guardian` strict DER ending in `0x01`, AND BIP-68 input `sequence` with bit 31 & bit 22 cleared and `(sequence & 0xffff) >= delay_blocks` |

> **Namecoin Core `nc28.0` compatibility note:** In `src/script/solver.cpp:146-148`, Namecoin strips the `OP_NAME_*` prefix before evaluating `WITNESS_V0_SCRIPTHASH` (`IsWitnessProgram(true, ...)`), so native `P2WSH` name outputs pass standard relay policy up to 3,600-byte witness scripts and 100 stack items. Even a worst-case `guardian_slot_pending` with 5-of-5 `disposer` and 5-of-5 `challenger` compiles to under 400 bytes.

### 3.2 Name Output Prefix Grammars and Pre-Spend Verification (`SL-LDGR-005`, `decided`)

1. **Exact Namecoin name script grammars:** A Namecoin name output `scriptPubKey` MUST match one of the three exact prefix forms followed immediately by a trailing native SegWit `scriptPubKey` (`P2WPKH` 22 bytes or `P2WSH` 34 bytes; legacy `P2PKH` is NOT supported):

| Operation | Opcode | Exact Prefix Before Trailing `scriptPubKey` |
| --- | :-: | --- |
| `NAME_NEW` | `0x51` (`OP_NAME_NEW`) | `OP_NAME_NEW <20B_hash> OP_2DROP <scriptPubKey>` |
| `NAME_FIRSTUPDATE` | `0x52` (`OP_NAME_FIRSTUPDATE`) | `OP_NAME_FIRSTUPDATE <name> <rand> <value> OP_2DROP OP_2DROP <scriptPubKey>` |
| `NAME_UPDATE` | `0x53` (`OP_NAME_UPDATE`) | `OP_NAME_UPDATE <name> <value> OP_2DROP OP_DROP <scriptPubKey>` |

   - **Namecoin `nc28.0` data-push & `CNameScript` strictness:** Inside Namecoin name prefixes (`src/script/names.cpp` `CNameScript`), an empty value MUST be pushed as `OP_0` (`0x00`), any 1-byte argument (including `0x01..0x10` and `0x81`) MUST be pushed as a direct 1-byte data push (`0x01 <byte>`, NOT `OP_1..OP_16` / `OP_1NEGATE`), and multi-byte arguments MUST use minimal `0x02..0x4b`, `OP_PUSHDATA1` (`0x4c` for 76..255B), or `OP_PUSHDATA2` (`0x4d` for 256..1023B). On **owner-authored** updates, a minimal `OP_PUSHDATA2` value push of `521..1023` bytes or non-UTF-8 value bytes refuses **`NAME_VALUE_INVALID`**, and any non-minimal push or push `> 1023` bytes refuses **`CHAIN_SCRIPT_UNSUPPORTED`**. On **non-owner-authored** updates (`§3.3`), non-UTF-8 values, non-minimal pushes, legacy `P2PKH` outputs, or spent non-template `P2WSH` scripts emit `owner_policy = {"kind": "unsupported_script"}` with `owner_authored = false`, `custody_broken = true`, and **`history_truncated = false`** — remaining completely inert for earlier history and `0x0c` recovery while failing live resolution on that unsupported output with `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_OWNER_MISMATCH`.
   - **Standard witness program exclusion (`P2A` / Witness v1–v16 non-collision):** Because `OP_NAME_NEW` shares opcode byte `0x51` with `OP_1` (witness version 1, including `P2A` `51024e73` and BIP-341 Taproot `5120<32B>`), parsers and adapters inspecting arbitrary transaction outputs MUST exclude standard BIP-141/341/P2A witness programs (`len == 2 + spk[1]` with `spk[0] == 0x00` or `0x51 <= spk[0] <= 0x60` and `2 <= spk[1] <= 40`) AND bare-multisig scripts (`OP_1..OP_3 <pks> OP_N OP_CHECKMULTISIG`) by matching the exact `OP_NAME_*` push/drop grammar **before** treating an output as a name output.
   - **Fail-closed history parsing:** Missing/unfetchable transactions or RPC truncation MUST set `history_truncated = true` and fail closed (`NAME_HISTORY_UNAVAILABLE` / `ORIGIN_STATUS_INCOMPLETE`). Observed consensus-valid hostile scripts (`unsupported_script`) MUST remain present in `updates[]` with `history_truncated = false` (never silently dropped and never masquerading as missing RPC history).
2. **Pre-spend verification:** Because an unspent `P2WSH` output exposes only `OP_0 PUSH32 SHA256(witnessScript)` on chain, any pin, contract, manifest, or origin naming an output MUST include its complete `ScriptPolicy`. The verifier compiles `ScriptPolicy` to the exact trailing `scriptPubKey` (`22` bytes for `key`, `34` bytes for `multisig` and `branch`) and requires byte-for-byte equality with the trailing `scriptPubKey` extracted from the on-chain output. On a live seal UTXO evaluation (`§6.1`), a script mismatch refuses **`SEAL_UNAVAILABLE`** (non-closing; never inferred as a spend); an invalid `ScriptPolicy` template or unsupported name output script refuses **`CHAIN_SCRIPT_UNSUPPORTED`**.
3. **No covenant renewal-only branch (`SL-LDGR-006`, `decided`):** Unmodified Namecoin lacks output covenants (`OP_CTV`). Any spending branch in a name's `ScriptPolicy` can technically transfer the name to another script. Deployments MUST NOT add a low-threshold "renewal-only" branch to a name output; renewals MUST use the name's full `ScriptPolicy` threshold.

### 3.3 Unified Name-History Authorship, Custody Continuity, and Mempool Updates (`SL-LDGR-007`, `decided`)

Receiving a name output proves neither authorship nor consent. ALL SealLink layers — `SPEC-03` (`SL-IDEN-004`), `SPEC-04` (all origin/guardian authorities, `0x10`, `0x13`), Tier-1 verifiers, and Tier-2 SPV verifiers (`PROFILE-artifact-v1.md §3`) — MUST enforce ONE unified authorship and custody continuity rule on every confirmed name operation:

1. **Universal `OP_0` equivalence:** An empty name value pushed as `OP_0` (`0x00`, `""`) parses as the empty JSON object `{}` everywhere (both Tier-1 and Tier-2).
2. **Owner-authored qualification (`SIGHASH_ALL` + previous script match):** An update `u` is **owner-authored** by `owner_policy` iff:
   - For `OP_NAME_FIRSTUPDATE` (`updates[0]`): it spent a native SegWit `OP_NAME_NEW` output whose trailing `scriptPubKey` equals `compile(owner_policy)` with strict `SIGHASH_ALL` (`firstupdate_self_funded == true`). If `OP_NAME_FIRSTUPDATE` was funded by a distinct registrar/funding script (`firstupdate_self_funded == false` or omitted), `updates[0]` is **non-owner-authored** (`writer_verified = false`);
   - For `OP_NAME_UPDATE` (`updates[i]`, `i >= 1`): the spent previous name input's trailing `scriptPubKey` equals `compile(prev_owner_policy)` (an unresolved `unknown_unspent_spk` previous policy MUST fail closed `NAME_HISTORY_UNAVAILABLE` rather than silently returning `false`), the spending witness satisfies `prev_owner_policy`, every authorizing ECDSA signature in that input's witness is valid strict BIP-66 ASN.1 DER ending with sighash byte **`0x01` (`SIGHASH_ALL`, without `ANYONECANPAY`)**, AND `new_spk == prev_spk` (self-update, NOT an ownership transfer `new_spk != prev_spk`).
3. **Inertness of non-owner-authored updates (zero permanent poisoning):** Values and `SLNK` frames — including invalid JSON, non-UTF-8 bytes, over-520B values, non-minimal pushes, malformed or reserved `0x15`–`0x1f` frames, `link.origin`, `0x0b`, `0x10`, and `0x13` — carried on ANY **non-owner-authored** update (registrar-funded `OP_NAME_FIRSTUPDATE`, ownership transfers `new_spk != prev_spk`, or non-`SIGHASH_ALL` updates) are **completely inert** (both in Tier-1 — regardless of `require_writer` — and in Tier-2 SPV) and MUST NEVER permanently brick the name, erase prior `0x0b` breaks, or taint `link.origin`. Non-owner-authored updates produce an effective value of `{}` without failing `NAME_VALUE_INVALID`.
4. **Temporary suspension vs. recovery of `writer_verified`:** A same-policy non-`SIGHASH_ALL` update (`new_spk == prev_spk`) suspends `writer_verified = false` **only until the next clean `SIGHASH_ALL` self-update** of the same `owner_policy` (never retroactively trusting values or frames inside the non-`SIGHASH_ALL` interval, and NEVER permanently bricking `0x10` cancellation, `0x13` rebinds, or certifying issuers). Likewise, an ownership transfer (`new_spk != prev_spk`) resets `writer_verified = false` for the incoming owner until the incoming owner signs a subsequent clean `SIGHASH_ALL` self-update (`new_spk == prev_spk`). **Note on emergency `0x0b` during key rotation (`SPEC-05 §4.1`):** because `SLNK` frames are evaluated strictly on self-updates (`owner_authored == true`, `new_spk == prev_spk`), emergency rotation + compromise break MUST use two transactions: `tx1` rotates `old -> new` (`SIGHASH_ALL`), and `tx2` performs a `new -> new` self-update carrying `0x0b(h_c)`.
5. **Custody continuity rule:** Custody continuity of a registration breaks **ONLY** at a non-owner-authored change of `owner_policy` (a transfer whose `prev_input` failed `SIGHASH_ALL` or witness validation). An owner-authored `SIGHASH_ALL` transfer (`P1 -> P2`) preserves continuous custody across planned cold rotations (`SL-CONT-009`, `SL-CONT-012`), while requiring `P2`'s own `SIGHASH_ALL` self-update before `P2` becomes `writer_verified`.
6. **Chained mempool `OP_NAME_UPDATE` acceleration:** Tier 1 verifiers inspect locally observed mempool transactions spending the current active name output AND any chained mempool descendants (`M1 -> M2 -> ...`, maintaining sequential `prev_upd` continuity). Any valid owner-authored (`SIGHASH_ALL`) mempool `OP_NAME_UPDATE` that changes or removes `link.grant` (or transfers the name to a different `owner_policy`) immediately accelerates revocation locally (`NAME_ROLE_CHANGED` / `NAME_OWNER_MISMATCH`), whereas new grants, manifest advances, and recoveries take effect only once confirmed on the active chain.

### 3.4 Normative Bitcoin / Namecoin Script Constants

| Constant | Hex / Value | Role |
| --- | --- | --- |
| `OP_0` / `OP_1..OP_16` | `0x00` / `0x51..0x60` | Empty push, multisig thresholds, minimal `CScriptNum` `1..16` |
| `OP_IF` / `OP_ELSE` / `OP_ENDIF` | `0x63` / `0x67` / `0x68` | Branch templates (`either_of_2` multisig, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending`) |
| `OP_RETURN` | `0x6a` | Framed `SLNK` commitment output (single zero-value output per anchor tx) |
| `OP_2DROP` / `OP_DROP` | `0x6d` / `0x75` | Namecoin prefix cleanup & `OP_CHECKSEQUENCEVERIFY` stack cleanup |
| `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` | `0xac` / `0xad` | Single-key signature check (`clause` / `clause_verify`) |
| `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` | `0xae` / `0xaf` | `m-of-n` multisig check (`clause` / `clause_verify`) |
| `OP_CHECKSEQUENCEVERIFY` | `0xb2` | Relative block locktime (`BIP-112`, bit 22 cleared, `1 <= D <= 65535`, `nVersion >= 2`) |
| `OP_NAME_NEW` / `FIRSTUPDATE` / `UPDATE` | `0x51` / `0x52` / `0x53` | Namecoin name prefix opcodes (`src/script/names.cpp`) |
| `SIGHASH_ALL` | `0x01` | Required final byte of every authorizing ECDSA signature |
| `P2WPKH` / `P2WSH` / `P2A` | `00 14 <20B>` / `00 20 <32B>` / `51 02 4e73` | SegWit v0 outputs (22B, 34B) and TRUC v3 CPFP anchor output (4B, dust `240` base units) |

---

## 4. Observation, Multi-Node Freshness, and Risk Cutoffs

Every chain-dependent decision executes inside one **consistent observation** (`SL-LDGR-008`, `decided`):

1. **Snapshot bracket (checked first):** Read tip `(hash_0, height_0)` on the reading node before all queries, and `(hash_1, height_1)` after. If `(hash_0, height_0) != (hash_1, height_1)`, discard the observation with `CHAIN_OBSERVATION_VOID` **before** evaluating comparison peers or downstream admission steps (no closure written, except any validated seal spend already witnessed).
2. **Active-chain authenticity & multi-node health:** Reading node MUST be synced (`!IBD`, real `txindex=1` verified via `getindexinfo` or equivalent, `best_header - tip <= LAG`, `LAG = 1` decided; else `CHAIN_UNHEALTHY`). Every confirmed transaction and block hash (`recent_block`, anchor tx, seal tx, name history tx) MUST be verified on the active chain (`confirmations >= 1` AND `getblockhash(block_height) == block_hash`); unverified presenter hints MUST NEVER be treated as confirmed spends or chain facts. Verifier MUST cross-check `(hash_0, height_0)` against `>= 1` independent healthy comparison node (distinct operator source, querying `getblockhash(height_0)` on each healthy peer); if zero healthy comparison nodes are configured or reachable, refuse `CHAIN_UNHEALTHY`. If *any* healthy comparison node reports a different hash at `height_0` or a higher height than `height_0`, refuse `CHAIN_NODE_DISAGREEMENT` (a single disagreeing healthy peer vetoes).
3. **Dual tip-age freshness:** Verifier maintains a durable monotonic UTC clock watermark (clock regression -> `CHAIN_CLOCK_ERROR`; on all non-`regtest` profiles (`not profile.is_regtest`), operational wall-clock mode is MANDATORY and deterministic test-clock overrides are FORBIDDEN) and rejects headers with `header_time - now > S` (`S = 600s` decided). Verifier durably records `first_sight_time` on first observation of each block hash using atomic transactional read-modify-write merging (`min(first_sight_time)`, `max(clock_watermark)`):
   ```text
   tip_age = max(now - header_time, now - first_sight_time)
   ```
   Risk cutoffs:
   - **Class 1 (money, irreversible effects, custody/guardian transitions, issuance, `artifact_ticket` in `hardened` mode, and all entrypoints not explicitly listed as Class 2):** `tip_age <= 3600s` (60 min; default if unstated).
   - **Class 2 (privileged/read-only actions, `verify_session_open`, `verify_verdict`, `verify_artifact_ticket` in `standard` mode, and Class-2 `admit_and_reserve` / `verify_bearer_session` actions):** `tip_age <= 5400s` (90 min).
   Exceeding cutoff refuses `CHAIN_TIP_STALE`.
4. **Recency & confirmation depth:** Grant `recent_block` `R` MUST lie on the active chain (`getblockhash(R.height) == R.hash`); anchor height `A` MUST satisfy `R < A <= R + K` (`K = 432` blocks, ~72h on Namecoin; else `CHAIN_RECENCY_INVALID`). Confirmation depth is `H - h + 1`, requiring `>= max(signed_min_depth, operator_floor)` where `signed_min_depth` is `grant.min_depth` (default `1` if omitted) and `operator_floor` is `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`).
5. **Pre-effect recheck:** Immediately before reserving or executing an irreversible effect, the executor MUST execute a bounded `pre_effect_recheck` that:
   - preserves the initial observation snapshot for auditability;
   - advances to one unified decision clock `now_recheck >= now_initial` (verified against `clock_watermark` and `header_time - now_recheck <= S`) applied consistently to invocation expiry (`expires_at`), active `not_after_unix` cutoffs (`SPEC-06 §4`), and refreshed `tip_age`;
   - re-verifies node sync/lag (`!IBD`, `best_header - tip <= LAG`), comparison peers, all relevant name outputs (including mempool `OP_NAME_UPDATE`), and all active seals (including mempool spends);
   - closes the recheck bracket with a second tip read AFTER all refreshed queries and preserves `consistent = prev_consistent && (recheck_open == recheck_close)` (so a previously voided snapshot is NEVER resurrected, and any tip move mid-recheck refuses `CHAIN_OBSERVATION_VOID`); and
   - persists updated operational watermark / `first_sight` records via atomic transactional read-modify-write merge.

---

## 5. Witness Profile (`W`), `SLNK` `OP_RETURN` Framing, and Merkle Batching (`0x02`)

### 5.1 Witness Construction Profile (`W`) (`SL-LDGR-009`, `decided`)

- **Unified zero-waiver canonical-template prevout-bound witness verification on EVERY input:** Witness Profile `W` is enforced uniformly with zero waivers on **ALL** seal-creation and anchoring transactions (`0x01`, `0x02`, `0x04`, `0x05`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x0c`, `0x0d`, `0x0e`, `0x0f`, `0x11`, `0x12`, `0x13`, `0x14`) and Profile-W-checked spends. Every transaction MUST have `len(inputs) >= 1`; every input MUST carry empty `scriptSig` (`script_sig_hex == ""`), carry `len(witness) >= 2`, and bind `witness[-1]` cryptographically to the spent `prevout` `scriptPubKey` (resolved from `chain.txs[prev_txid].outputs[prev_vout]` or explicit `input.prevout_script_pubkey_hex`, stripping any consensus `OP_NAME_*` prefix before matching the trailing native SegWit v0 script; missing prevout or non-SegWit-v0 prevout refuses **`CHAIN_TX_CONSTRUCTION`**):
  - **`P2WPKH` (`00 14 <20B>`):** Exact 2-item witness `[sig, pk]` where `pk` (`witness[-1]`) is a 33-byte valid compressed secp256k1 pubkey with `HASH160(pk) == prevout_spk[2:22]` and `sig` (`witness[0]`) is a strict BIP-66 ASN.1 DER ECDSA signature ending with `0x01` (`SIGHASH_ALL`).
  - **`P2WSH` (`00 20 <32B>`):** `len(witness) >= 2`, `SHA256(witness[-1]) == prevout_spk[2:34]`, AND `witness[-1]` (`witnessScript`) MUST strictly parse into a **canonical supported template** — `<33B_pk> OP_CHECKSIG`, standard `m-of-n` `OP_CHECKMULTISIG` (`1 <= m <= n <= 15`), or one of the 5 canonical SealLink branch templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending` per `§3.1`, rejecting ALL arbitrary or dead opcodes such as `OP_0 OP_IF ... OP_ENDIF OP_DROP OP_1`) — AND `witness[:-1]` MUST match the **exact normative witness stack shape** of the executed branch (`§3.1` table): exact equality **`len(sigs) == m`** (NOT `>= m`, rejecting extraneous unused DER blobs!), mandatory leading `""` (`NULLDUMMY`) for every `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` clause, every `OP_IF` branch selector element within the standard `<= 520`-byte script push ceiling evaluated strictly by consensus Bitcoin/Namecoin **`CastToBool`** (false iff empty `""` or all-zero bytes with optional final `0x80` sign byte; true otherwise — because `MINIMALIF` is relay policy, not SegWit v0 consensus, a block producer can rewrite `""` -> `"00"` or `"01"` -> `"02"` without changing `txid`, `D20-DEC-4`), and every signature item at the **actual signature stack positions of the executed branch** (NEVER scanning an `OP_IF` branch selector element as a DER signature!) MUST parse as a strict BIP-66 ASN.1 DER ECDSA signature ending with **`0x01` (`SIGHASH_ALL`, without `ANYONECANPAY`)** (`CHAIN_TX_CONSTRUCTION` on any violation or missing `inputs` on `T` or `A`).
- **Exact linkage output & strict confirmed funding prevout heights (`ph_A < h_A` AND `ph_T < h_T`):**
  - For **every** individual grant anchor (`0x01`) — both root grants AND depth-2 child grants — when `A` anchors a grant whose seal was created in `T` at `seal_vout`, `T` MUST create a native SegWit linkage output at `vout = seal_vout + 1`, and `A` MUST spend exact prevout `(seal_txid, seal_vout + 1)` (never spending the seal). For a depth-2 child grant, `A` therefore spends **both** the parent's delegation `row_coin` AND the child's own `(child_seal_txid, child_seal_vout + 1)` linkage output.
  - For a Merkle batch anchor (`0x02`), **root grants ONLY** are permitted (depth-2 child grants spending a delegation row coin MUST use individual `0x01` anchors so row-coin linkage is unambiguous; `CHAIN_FRAME_INVALID` otherwise). Every root grant leaf `i` in a `0x02` batch MUST have its seal-creation tx `T_i` create linkage output `(seal_txid_i, seal_vout_i + 1)` spent directly by an input of `A`.
  - In ANY grant anchor transaction `A` (`0x01` or `0x02`), the **ONLY** inputs of `A` permitted to have `prevout_confirmed_height == anchor_height` (`h_A`) are the explicitly presented grant's own linkage output `(seal_txid, seal_vout + 1)` (and parent `row_coin` for `0x01` depth-2). **Every other input** of `A` (including sibling grant inputs in multi-leaf `0x02` batches) MUST resolve to a verified active-chain confirmed prevout satisfying strictly **`prevout_confirmed_height < h_A`**, AND `T` MUST be confirmed at `h_T <= h_A` with **every funding input of `T`** resolving to a verified active-chain confirmed prevout satisfying strictly **`prevout_confirmed_height < h_T`** (NEVER merely `< h_A`, closing same-block `ph_T == h_T < h_A` and non-causal `h_T < ph_T < h_A` admissions, `D20-FIX-34`; omitting a funding prevout transaction or its confirmed height from `ChainView` MUST **fail closed `CHAIN_TX_CONSTRUCTION`** — zero skip/waiver!). Multi-leaf `0x02` batch issuers therefore confirm seal-creation transaction(s) `T_i` at `h_T < h_A` from already-buried funding coins (`ph_T < h_T`), preserving 100% selective disclosure with zero sibling heuristics.
- **Single v1.0 construction profile (`"W"`):** In SealLink v1.0, `Grant.revocation.construction` is strictly `"W"` (`schemas/grant.schema.json` `"const": "W"`); legacy non-SegWit construction `"L"` is removed from v1.0 schemas.

### 5.2 Framed `OP_RETURN` Format (`SLNK`) (`SL-LDGR-010`, `decided`)

Every SealLink on-chain commitment uses **exactly one** zero-value (`value == 0`) `SLNK` `OP_RETURN` output per anchoring transaction (`CHAIN_FRAME_INVALID` if missing, duplicated, non-zero value, reserved `0x06`, malformed, or carrying a `loc_type` outside the action's normative `allowed_locators` in `registry/opreturn-actions.json`):

```text
OP_RETURN (0x6a)  PUSH5 (0x05)  "SLNK" (53 4c 4e 4b)  <action:1B>  <PUSH_N>  <payload:N bytes>
```

Standard payload (`N = 34` for `loc_type = 0x00`, total script **42 bytes**; `N = 66` for `loc_type = 0x01 | 0x02 | 0x03 | 0x04 | 0x05`, total script **74 bytes** — strictly below the 83-byte standard relay limit):

```text
<version:1B = 0x01> || <commitment:32B> || <loc_type:1B> || [pointer:0B|32B]
```

Exception 1 — Action `0x0b` (`KEY_COMPROMISE_BREAK`, total script **50 bytes**, `N = 42`, push `0x2a`):

```text
<version:1B = 0x01> || <typed_digest:32B> || <h_c_le64:8B> || <loc_type:1B = 0x00>
```

Exception 2 — Action `0x0c` (`NAME_BINDING`, self-describing on-chain frame, total script **78 bytes <= 83 B**, `N = 70`, direct push `0x46`, `allowed_locators = ["0x00"]`, `D20-DEC-8`):

```text
<version:1B = 0x01> || <binding_id:32B> || <target_reg_txid:32B> || <target_reg_vout_le32:4B> || <loc_type:1B = 0x00>
```

where `binding_id` is `object_id(seallink-name-binding/1)` (32 bytes), `target_reg_txid` is the 32-byte display-order hex bytes `bytes.fromhex(txid_hex)` of the target `OP_NAME_FIRSTUPDATE` transaction, and `target_reg_vout_le32` is the `uint32_le` output index (`<I`, `0..4294967295`). Legacy 42B/74B `0x0c` frames MUST be rejected as `CHAIN_FRAME_INVALID`. Embedding `(binding_id, target_reg_txid, target_reg_vout)` directly on chain makes both initial `seq = 1` binding and governed `0x0c` recovery 100% deterministic from ledger state alone — enabling true `{origin/1, active B_k}` minimal lifetime backup (`SPEC-04 §2.2, §6.1`).

Exception 3 — Action `0x13` (`VOLUNTARY_REBIND`, self-describing on-chain frame, total script **82 bytes <= 83 B**, `N = 74`, direct push `0x4a`, `allowed_locators = ["0x00"]`):

```text
<version:1B = 0x01> || <cand_id:32B> || <b2_reg_txid:32B> || <b2_reg_vout_le32:4B> || <delay_blocks_le32:4B> || <loc_type:1B = 0x00>
```

where `cand_id` is `object_id(B_2)` (32 bytes), `b2_reg_txid` is the 32-byte display-order hex bytes `bytes.fromhex(txid_hex)` of candidate `B_2`'s `OP_NAME_FIRSTUPDATE` transaction (matching `commitment` byte order), `b2_reg_vout_le32` is the `uint32_le` output index (`0..4294967295`, `<II` paired with `delay_blocks_le32`), and `delay_blocks_le32` is the `uint32_le` quiet-window block count (`SPEC-04 §6.1`). Embedding `(cand_id, b2_reg_txid, b2_reg_vout, delay_blocks)` directly on chain makes `0x13` transition evaluation 100% deterministic from ledger state alone even when off-chain `B_2` JSON is withheld.

Example hex (`action = 0x01`, `loc_type = 0x00`, 42 bytes):
```text
6a 05 534c4e4b 01 22 01 <commitment:32B> 00
```

All action codes (`0x01`–`0x14`, with `0x06` reserved) and locator types (`0x00`–`0x05`) are authoritatively registered in `registry/opreturn-actions.json`. Locators are strictly non-exclusive hints: an unavailable locator NEVER invalidates a document whose exact bytes match `commitment` when supplied inline or via any other channel.

| `loc_type` | Canonical Name | Pointer | Script Size | Semantics (`registry/opreturn-actions.json`) |
| --- | --- | --- | --- | --- |
| `0x00` | `none` | 0B | 42B (50B for `0x0b`; 78B for `0x0c`; 82B for `0x13`) | No public locator on chain. Default for private documents delivered inline or via E2EE transport. |
| `0x01` | `content_sha256` | 32B | 74B | Content-addressed SHA-256 pointer. Normative 4-step lookup cascade: (1) local hash cache -> (2) actor manifest `mirror_endpoints` / Blossom (BUD-01 `GET /<sha256>`) -> (3) `.well-known/seallink/blobs/<sha256>` (subject to `registry/locator-schemes.json` SSRF guards, `well_known_max_redirects = 0`) -> (4) IPFS CIDv1 raw (`0x01 0x55 0x12 0x20 \|\| sha256`). |
| `0x02` | `bt_v2` | 32B | 74B | BitTorrent v2 (BEP 52) public swarm SHA-256 infohash (allowed on `0x02 BATCH_ANCHOR` only). |
| `0x03` | `ipfs_cidv1_dag_pb` | 32B | 74B | Raw 32-byte SHA-256 multihash digest of an IPFS CIDv1 `dag-pb` object (reconstructed as `0x01 0x70 0x12 0x20 \|\| pointer`). |
| `0x04` | `bt_v2_private` | 32B | 74B | BitTorrent v2 (BEP 52) private swarm SHA-256 infohash (tracker/authorized peers only; DHT disabled). |
| `0x05` | `nostr_event_id` | 32B | 74B | Raw 32-byte NIP-01 Nostr event ID (e.g., kind `30079` addressable mirror). |

- **Reserved sibling `OP_RETURN` prefix `SLSC` (`534c5343`):** Prefix `SLSC` is officially reserved in `registry/opreturn-actions.json` for a sibling protocol namespace. Every `SLNK` parser **MUST ignore** `OP_RETURN` outputs carrying `SLSC` (neither counting them as a duplicate `SLNK` frame nor raising `CHAIN_FRAME_INVALID`). Note: because Namecoin Core `nc28.0` standard relay policy permits at most one data-carrier `OP_RETURN` output per transaction, `SLSC` frames travel in separate transactions on Namecoin.

**Name-history `SLNK` criticality & deterministic decoding precedence (forward-only preservation):** When walking confirmed name history (`resolve_name`, covering EVERY confirmed entry from `updates[0]` `OP_NAME_FIRSTUPDATE` through the tip), EVERY confirmed entry carrying an `SLNK` `OP_RETURN` output MUST be validated in strict outer-before-semantic precedence. All semantic `SLNK` effects on name history — including `0x0b`, `0x10`, `0x13`, and the future critical forward-only reserved range `0x15`–`0x1f` — require an owner-authored `SIGHASH_ALL` update (`SL-LDGR-007`): any `SLNK` frame placed inside a non-`SIGHASH_ALL` or non-owner-authored transaction is **completely inert** and MUST NOT trigger a compromise break, cancel, or `ORIGIN_STATUS_INCOMPLETE` (nor retroactively taint `at_height < h_frame`). Malformed `SLNK` frames (violating outer framing or v1.0 action decoding) on an owner-authored update at height `h_frame` act strictly **forward-only** (refusing `CHAIN_FRAME_INVALID` on live evaluation and historical evaluations at `at_height >= h_frame`, while never invalidating earlier historical facts at `at_height < h_frame` or an origin whose active binding already promoted to a successor name `B_2`):
1. **Outer envelope check (always FIRST -> `CHAIN_FRAME_INVALID`):** At most ONE `SLNK` `OP_RETURN` output per transaction, strictly `value_sat == 0`, total script `9 <= len <= 83` bytes starting with `6a 05 534c4e4b <action:1B>`, followed by exactly one **direct length prefix** (`0x01..0x4b` for `1 <= N <= 75`, reaching end-of-script with non-empty payload; forbidding `OP_PUSHDATA1` `0x4c`, `OP_PUSHDATA2`/`4`, `OP_0`, and `OP_1..16`, refusing **`CHAIN_FRAME_INVALID`**). Any violation refuses **`CHAIN_FRAME_INVALID`** before consulting action-range criticality.
2. **Known v1.0 actions (`0x01`–`0x05`, `0x07`–`0x14`):** Strict body decode (`version == 0x01`, exact length 42B/74B, 50B for `0x0b`, 78B for `0x0c`, or 82B for `0x13`, allowed `loc_type`, and **`reg_h <= h_c <= confirmed_height`** for `0x0b`, forbidding backdating prior to the registration's own `OP_NAME_FIRSTUPDATE` height `reg_h`!); any violation refuses **`CHAIN_FRAME_INVALID`**. Confirmed **owner-authored (`SIGHASH_ALL`, non-transfer `new_spk == prev_spk`)** `0x13 VOLUNTARY_REBIND` frames in name history act strictly forward-only: historical lookups at `at_height < h_13` succeed normally, while live lookups or `at_height >= h_13` fail closed **`ORIGIN_STATUS_INCOMPLETE`** unless resolved through the subject's `origin_bundle` (`SPEC-04 §6.1`, `SL-ORIG-017`). Confirmed `0x14 LOG_CHECKPOINT` frames anchor single-use transparency/denial log checkpoints for `role ∈ {"notary", "release", "cred"}` (`SPEC-05 §6`, `SL-CONT-012`).
3. **Critical forward-only reserved range (`0x15`–`0x1f`):** Reserved exclusively for future state transitions that act strictly forward from `confirmed_height` without retroactively altering earlier blocks (SealLink v1.0 has **NO** retroactive unknown-opcode range, guaranteeing that already-anchored eternal credentials and historical records at `at_height < confirmed_height` can never be wiped retroactively by a future or compromised frame). A v1.0 verifier MUST NOT attempt to parse future payload internals: on live evaluation (`at_height == None`) or historical evaluation with `at_height >= confirmed_height`, fail closed **`ORIGIN_STATUS_INCOMPLETE`**; on historical evaluation strictly prior to the frame (`at_height < confirmed_height`), the future forward-only frame does NOT invalidate the earlier historical fact.
4. **Advisory ignorable range (`0x20`–`0x2f`):** Reserved for non-critical soft-fork annotations. A v1.0 verifier verifies standard 42B/74B `SLNK` v1 framing (`CHAIN_FRAME_INVALID` if malformed) and then safely ignores well-formed frames at all heights.
5. **Reserved `0x06` or any unknown action outside `0x15`–`0x2f`:** MUST fail closed **`CHAIN_FRAME_INVALID`**.

### 5.3 Merkle Batch Anchor Construction (`0x02`) (`SL-LDGR-014`, `decided`)

Action `0x02` (`BATCH_ANCHOR`, permitted for **root grants ONLY** — never depth-2 child grants) commits to a non-empty set of `1 <= N <= 65536` distinct 32-byte item commitments (`item_digest_32B`) in a single `OP_RETURN` frame:

1. **Ordering:** Deduplicate all `item_digest_32B` entries and sort them in strictly ascending unsigned byte order (`d_0 < d_1 < ... < d_{N-1}`).
2. **Tagged leaf hash:** `L_i = H_tag("seallink-merkle-leaf/1", d_i)`.
3. **Tagged internal node hash:** `node(left, right) = H_tag("seallink-merkle-node/1", left || right)`.
4. **Odd-node promotion (no duplication):** At each level of length `k > 1`, pair `(level[0], level[1])`, `(level[2], level[3])`, ...; if `k` is odd, promote `level[k - 1]` unchanged to the next level. *(Promoting rather than duplicating prevents tree-duplication second-preimage malleability.)* If `N == 1`, `root = L_0`.
5. **Proof verification (`MerkleProof`):** Starting with `cur = H_tag("seallink-merkle-leaf/1", leaf_digest)`, for each step `{side, hash}` in `steps[]` (`len <= 16`):
   - If `side == "L"`, `cur = node(hash, cur)`.
   - If `side == "R"`, `cur = node(cur, hash)`.
   Verify `cur == proof.root` and `proof.root == op_return.commitment` (`CHAIN_FRAME_INVALID` on mismatch). Reference 5-leaf odd-promotion vector is published in `vectors/ledger-scripts-and-opreturn.json`.

---

## 6. UTXO Seal State Machine and Fast-Revocation Fee Bumping

### 6.1 Unified Three-Valued Seal State (`SL-LDGR-011`, `decided`)

Every standard revocable seal (grant seal, contract seal, credential seal, active guardian slot seal, device seal, member seal, auth seal, row stop coin) follows this deterministic state table (with `effective_depth = max(required_depth, operator_min_depth)` enforced unconditionally):

| Observed Ledger Condition | Seal State | Verifier Action | Refusal Code |
| --- | --- | --- | --- |
| Creation tx confirmed at `>= effective_depth`, trailing script matches compiled `ScriptPolicy`, UTXO unspent at tip and no valid spend in mempool. | **`unspent`** | Continue verification. | — |
| Creation tx confirmed with matching `ScriptPolicy`, AND either (a) a valid spend is witnessed in mempool or confirmed block, OR (b) confirmed output is absent from node's UTXO set (`gettxout == null` -> adapter MUST report `absent_from_utxo = true`, NEVER silent `unspent`). | **`revoked`** | Durably write permanent `closure` entry to fenced journal (`SPEC-06 §6`) BEFORE returning refusal. Reorgs or mempool eviction MUST NOT reopen a closed seal. | `SEAL_SPENT` |
| Creation tx unknown, unconfirmed, depth `< effective_depth`, script mismatches `ScriptPolicy`, or node read inconclusive. | **`unavailable`** | Refuse WITHOUT writing permanent closure. | `SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT` on shallow depth) |

### 6.2 Single-Use Attribution (`SL-LDGR-012`, `decided`)

For `single_use_1_of_2` grant seals, a spend has **two distinct branches** and MUST NOT be folded blindly into `SEAL_SPENT`:

| Observed Seal Condition | Single-Use State | Verifier Action | Refusal / Outcome |
| --- | --- | --- | --- |
| Seal unspent (no grantee spend observed). | `awaiting_spend` | Refuse without closure (grantee must spend branch `0` first). | `SEAL_UNAVAILABLE` |
| Spent via branch `1` (`issuer`), OR spent without valid `0x11` frame, OR absent from UTXO with unknown branch. | `revoked` | Write permanent `closure(cause="SEAL_SPENT")` to journal. | `SEAL_SPENT` |
| Spent via branch `0` (`grantee`) with a valid `0x11` frame whose `txid` or committed `content_addr` belongs to a *different* invocation (foreign/mismatched `0x11` presentation). | `revoked` (non-closing) | Refuse **WITHOUT** writing a permanent `grant` closure (anti-DoS: a mismatched invocation presentation MUST NOT poison the legitimate `0x11` spend). | `SEAL_SPENT` |
| Spent via branch `0` (`grantee`, `SIGHASH_ALL`) with `OP_RETURN 0x11` committing `content_addr(invocation/1)`, depth `< effective_depth` (mempool or shallow block). | `pending_confirm` | Refuse without closure; retryable once depth reaches `effective_depth`. | `CHAIN_DEPTH_INSUFFICIENT` |
| Spent via branch `0` with matching `0x11`, confirmed `>= effective_depth`, NOT yet reserved or settled in journal. | `ready_once` | Execute at most once; refuse `INVOKE_REPLAY` if an unsettled reservation already exists for this `single_use` grant under any different `invocation_id` (`D20-FIX-13`); commit completion atomically in ONE `settlement` journal entry (`single_use_consumed: true`, `use_txid`, `closes_grant_id`, `SPEC-06 §6`) updating derived single-use and grant closure state with `+1` witness advance. Across an `uncertain -> executed/refused` reconciliation, `single_use_consumed: true` MUST be recorded **at most once** (on the first settlement entry for that `invocation_id`, never duplicated on reconciliation). | **Admit** (`executed`) |
| Spent via branch `0`, already recorded as `single_use_consumed: true` in journal `settlement`. | `consumed` | Identical `invocation_id`: perform zero second effect and return cached receipt (or `INVOKE_REPLAY` if profile forbids cached return). Different `invocation_id`: refuse. | Cached receipt or `INVOKE_REPLAY` |

Block and mempool scanners projecting seal candidates MUST index tracked outpoints first and parse only transactions spending tracked seals.

### 6.3 Pre-Signed Disposable Seals and TRUC/P2A CPFP Anchor Output (`SL-LDGR-013`, `decided` format / `open` production propagation qualification)

Fast-revocation seals for devices, auth keys, and member entries use a **CSPRNG-only private key** (never BIP-39 derived) whose private key is **destroyed immediately** after pre-signing and replicating `tx_revoke`:
- A zero-fee pre-signed `tx_revoke` **MUST** use `nVersion = 3` (TRUC topology rules, [BIP-431]) signed with `SIGHASH_ALL` spending the seal UTXO and creating **one standard Pay-to-Anchor (`P2A`) output** ([BIP-433]): 4-byte witness v1 scriptPubKey `OP_1 PUSH2 0x4e73` (`51024e73`, classified as standard type `"anchor"` in Namecoin Core `nc28.0`) alongside its burn/return output. *(An `nVersion = 2` `tx_revoke` is permitted ONLY if pre-funded with a standalone fee `>= minrelaytxfee`, because Namecoin Core `nc28.0` rejects zero-fee v2 parents even inside 1p1c packages.)* The `P2A` output value MUST meet or exceed Namecoin Core `nc28.0`'s `P2A` dust floor of **`240` base units**. Bare `OP_TRUE` (`nonstandard` in `nc28.0`) MUST NOT be used.
- **Namecoin minimum relay fee note:** Namecoin Core `nc28.0` sets default `minrelaytxfee = 0.001 NMC / 1000 vB` (`100,000` base units per 1000 vB — 100× Bitcoin's default). A zero-fee pre-signed `tx_revoke` parent is therefore rejected standalone (`min relay fee not met`) and is relayed as a 1-parent-1-child (`1p1c`) v3 package with a dynamically signed CPFP child spending the `P2A` output and funding the combined package fee (`>= minrelaytxfee` and current mempool feerate), without ever needing the destroyed seal private key.
- A reproducible two-node Namecoin Core `nc28.0` regtest positive control proving standalone parent rejection, `submitpackage` acceptance, P2P propagation before mining, and block confirmation is preserved in `conformance/p2a-regtest/` (production propagation and fee-competition qualification remain tracked under `OQ-006`).

---

## 7. Security Considerations

- **Mempool visibility is observer-local:** Revocation operates at mempool speed at each witnessing verifier; network propagation latency remains a physical limit.
- **Cold emergency fee reserve:** A hot signer compromise MUST NOT allow an attacker to drain fee UTXOs required for emergency name updates or CPFP revocations; emergency fee UTXOs remain in cold custody (`SPEC-03 §2`).
- **History walk DoS protection:** Verifiers MUST enforce the fixed protocol entry bound (`max_name_history_entries = 16384` confirmed entries of the target registration with `confirmed_height <= at_height`, or full lineage when `at_height` is omitted) when walking a name's update chain; hitting the bound refuses `NAME_HISTORY_UNAVAILABLE` without closure (`D20-DEC-5`).

---

## 8. References

- **Normative:** [BIP-112], [BIP-141], [BIP-143], [BIP-174], [BIP-340].
- **Informative:** [BIP-431], [BIP-433], [NC28].
