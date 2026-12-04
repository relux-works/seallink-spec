# ledger slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (tag e28f381)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

Live evidence comes from a private loopback-only `nc28.0` regtest node and is stored in three `fixture_*.json.gz` files, so every PoC runs offline and read-only. The reviewer ran all of them on the tag; the node is stopped. Not covered: Tier-2 first-refusal order, and a few ADR line checks.

## 1. Verdict for the slice

**2 BLOCKER, 1 HIGH, 2 MEDIUM, 1 LOW — do not freeze `rc1` as-is for this slice.**

Two problems block the freeze:
- **LEDGER-01:** a single merge-miner can confirm blocks that `nc28.0` accepts but no schema-valid `seallink-tier2-name-history/1` page can carry, making name histories permanently unverifiable by Tier-2. The caps causing this are relay-policy numbers, but ADR-027 and the CHANGELOG call them consensus caps.
- **LEDGER-03:** the D20-DEC-5 rule for classifying observed name outputs is under-specified, makes a false claim about `CNameScript`, and the reference adapter does not follow it. One confirmed history yields three different Tier-1 verdicts. In the reference, a seller's transfer using a consensus-valid `OP_DROP OP_DROP OP_DROP` cleanup leaves the buyer's registration at `NAME_HISTORY_UNAVAILABLE` forever.

Both fixes change closed-schema caps or verdicts on confirmed-chain facts.

The rest holds:
- `SLNK` framing is byte-exact across prose, registry, vectors, reference and live traces for every action.
- D20-DEC-4 makes witness malleation invisible to the verifier on all 17 template branches, so draft.19 B-3 is fixed.
- 80/80 ledger primitive vectors reproduce from a prose-only implementation.

## 2. Findings table

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| LEDGER-01 | BLOCKER | Tier-2 caps are below Namecoin consensus; miners can make name updates and headers impossible to carry in any page | `profiles/PROFILE-artifact-v1.md:54`, `:97`; `schemas/profile-artifact.schema.json:13-15`, `:69-71`, `:113-115`; `decisions/ADR-027…:31`; `CHANGELOG.md:18`; `tools/seallink_ref.py:4903` | `poc_t2_consensus_valid_blocks_exceed_wire_caps.py` |
| LEDGER-02 | HIGH | Updates that `SPEC-02 §3.3` declares inert in Tier-2 permanently brick the registration for Tier-2 (Tier-1 ADMIT, Tier-2 REFUSE) | `spec/SPEC-02-ledger-and-names.md:139`, `:145`; `PROFILE-artifact-v1.md:50`, `:71`, `:80`; `seallink_ref.py:4415`, `:4454` | `poc_t2_inert_updates_brick_tier2.py` |
| LEDGER-03 | BLOCKER | D20-DEC-5 classification is ambiguous, wrong about `CNameScript`, and not followed by the reference adapter: three Tier-1 verdicts for one chain, and the reference bricks permanently | `SPEC-02:69`, `:123`, `:129`, `:131`, `:133`; `seallink_ref.py:2748`; `tools/nc_rpc_adapter.py:1500`, `:1521-1551` | `poc_observed_name_output_classification_split.py` |
| LEDGER-04 | MEDIUM | The 16384 history bound and its `confirmed_height <= at_height` count are pinned by no vector; the only bound vector uses a knob the prose forbids | `SPEC-02:38`; `PROFILE:52-53`; `seallink_verifier.py:3069-3071`, `:12490` | `poc_history_bound_16384_unpinned.py` |
| LEDGER-05 | MEDIUM | Tier-2 `require_writer` default is unstated; RUNNERS says `true`, the reference uses `false`; 6 Tier-2 ADMIT vectors flip | `vectors/RUNNERS.md:54`, `:192`; `tools/build_security_suite.py:738` | `poc_t2_require_writer_default_split.py` |
| LEDGER-06 | LOW | Editorial drift | see below | grep |

## 3. Finding details

### LEDGER-01 (BLOCKER) — Tier-2 caps below consensus

**What is wrong.**
- `PROFILE:54` caps `tx_hex`, `prevout_tx_hex` and `coinbase_tx_hex` at 800000 hex ("400 KB") and the parent `coinbase_branch` at 32.
- `PROFILE:97` lists "`len(coinbase_branch) <= 32`" among the `CAuxPow::check` rules.
- ADR-027:31 calls these "real Namecoin consensus wire caps"; `CHANGELOG.md:18` calls them "Tier-2 consensus caps".

None of these is a consensus rule:
- 400 kB is relay policy (`MAX_STANDARD_TX_WEIGHT`); a coinbase is bounded only by the 1 MB stripped block (about 2,000,000 hex).
- A name tx can reach about 4 MB with witness.
- `CAuxPow::check` bounds only `chain_branch <= 30`; the parent coinbase branch is bounded only by block size.

**Live evidence.** `nc28.0` accepted into the active chain:
- block 124, with a 450,181 B coinbase confirming the victim's `OP_NAME_UPDATE`;
- AuxPoW block 130 with `coinbase_branch` = 33;
- AuxPoW block 131 with `coinbase_branch` = 1000.

The same experiments show `chain_branch` 31 rejected and a parent coinbase of 990 kB accepted but 1.00005 MB rejected, so the `chain_branch` ≤ 30 and `parent_coinbase_hex` ≤ 2,000,000 caps do match consensus.

**Impact.**
- **Coinbase cap:** any merge-mining pool can mine a victim's pending update in a block with a coinbase over 400 kB, at roughly zero cost on near-empty Namecoin blocks; the victim's registration is then unprovable by every Tier-2 client forever.
- **Branch cap:** one block with a 33+-hash branch stops Tier-2 header sync at that height, and every name whose FIRSTUPDATE came earlier becomes Tier-2-dead. Cost is about one Namecoin block mined on a fake parent, paid once for a global, permanent effect.
- Raising closed-schema caps after rc1 would make old and new Tier-2 verifiers disagree.

```
  schema Tier2NameHistoryPage errors: ['updates/1/coinbase_tx_hex maxLength=800000']
  reference (as shipped)              : REFUSE/WIRE_MEMBER
  reference, only schema caps lifted  : ADMIT/None entries_seen=2
  bridge 129..132: as shipped REFUSE/WIRE_MEMBER; caps lifted REFUSE/TICKET_PROOF_INVALID;
                   + `len(coinbase_branch)>32` removed: ADMIT bridged_pre_registration; control 132..134 ADMIT
CONFIRMED: nc28.0 accepted blocks … no schema-valid Tier-2 page can carry …
```

**B.2 page feasibility (arithmetic, not scripted).**
- `entries_seen <= 16384` with `limit <= 64` means at least 256 pages, which is consistent.
- Under the current caps, a one-update page whose `headers[0]` is the update's own block is at most about 3.6 MB.
- Two maximal AuxPoW headers come to about 4.01 MB, which fits under 4 MiB.
- If `headers[0]` is a different block that also has a maximal AuxPoW, the page can reach about 4.8 MB, so provers must align page boundaries; the prose does not tell them so.
- With consensus-faithful caps, the coinbase and a ~31k-hash branch (about 2.09 MB of JSON) still fit. A 4 MB non-standard name tx (owner plus miner only) can never fit.

**Fix.**
- Derive caps from consensus: `coinbase_tx_hex` at least 2,000,070; parent `coinbase_branch` bounded only by page size.
- Remove "`len(coinbase_branch) <= 32`" from the `CAuxPow::check` list.
- State the residual limit for name txs over about 2 MB.
- Correct the ADR-027 and CHANGELOG wording.
- Add vectors for a 33-hash branch and a 401 kB coinbase.

### LEDGER-02 (HIGH) — inert updates brick Tier-2

**What is wrong.**
- `SPEC-02:145` says non-owner-authored values, explicitly including "non-UTF-8 bytes" and "non-minimal pushes", are "completely inert (both in Tier-1 … and in Tier-2 SPV) and MUST NEVER permanently brick the name"; `:139` and `PROFILE:71` repeat that parity.
- `PROFILE:80` (step 6) says to locate name outputs with the "complete `SPEC-02 §2.1` push/drop grammar (`parse_name_output`)".
- The reference Tier-2 uses that strict parser on every new and previous output (`seallink_ref.py:4415`, `:4454`) and on failure returns `TICKET_PROOF_INVALID` whether or not the update is owner-authored.
- `PROFILE:50` limits Tier-2 to `key`/`multisig`, so any P2PKH hop (now an inert `unsupported_script` in Tier-1) or any `branch`-policy hop is fatal for Tier-2. Nothing says such registrations are permanently outside Tier-2.

**Impact.**
- A seller (or a registrar on a registrar-funded FIRSTUPDATE) bricks the name for Tier-2 forever, while Tier-1 admits it.
- Implementers following §3.3(3) and those following step 6 will disagree.

```
  S1_nonutf8_value_on_transfer  Tier-1 ADMIT  Tier-2 REFUSE/TICKET_PROOF_INVALID
  S1c_control_clean_transfer    Tier-1 ADMIT  Tier-2 ADMIT
  S2_alien_p2pkh_hop            Tier-1 ADMIT  Tier-2 REFUSE/TICKET_PROOF_INVALID
(3) S1 Tier-2 with ONLY the strict parse_name_output swapped for a binary-safe parser: ADMIT
CONFIRMED
```

The lead's draft.19 `artifact/poc_non_utf8_value_bricks_name_both_tiers.py`, re-run on draft.20, shows the same split for the registrar-FIRSTUPDATE and non-minimal-push variants.

**Fix.**
- Use binary-safe consensus parsing in step 6, and apply UTF-8, minimal-push and JCS checks only to owner-authored values.
- Fix the `§2.1` → `§3.2` cross-reference.
- Either add a Tier-2 proof form for non-SegWit hops, or state plainly that such registrations are outside Tier-2.
- Add Tier-2 vectors for these cases.

### LEDGER-03 (BLOCKER) — D20-DEC-5 classification splits Tier-1 and the reference bricks

**What is wrong.**
1. `SPEC-02:123` and `:129` call the grammar exact (`… OP_2DROP OP_DROP <spk>`), and `:131` describes minimal pushes as "`CNameScript` strictness". In fact `nc28.0` accepts non-minimal pushes and any run of `OP_DROP`/`OP_2DROP`/`OP_NOP`. Live: `… <{}> OP_DROP OP_DROP OP_DROP <P2WPKH>` was mined at h=280, listed by `name_history`, and spent normally at h=281.
2. The prose says observed consensus-valid scripts "MUST remain present … with `history_truncated = false`" (`:69`, `:133`). The adapter uses a parser that requires exactly `6d 75` (`seallink_ref.py:2748`) and sets `history_truncated = true` when it fails (`nc_rpc_adapter.py:1500`, `:1521-1551`).
3. `:69` and `:131` say a non-UTF-8 value must produce `unsupported_script`; the adapter emits `key` instead.

**Impact.** The same chain, reference verifier, `require_writer=true`:

```
S3  reference adapter          tip 280/281/282 -> NAME_HISTORY_UNAVAILABLE x3 (forever)
    prose: unsupported_script  tip 280/281/282 -> CHAIN_SCRIPT_UNSUPPORTED, CHAIN_SCRIPT_UNSUPPORTED, ADMIT
    alt reading: key(D2)       tip 280/281/282 -> NAME_WRITER_UNVERIFIED, ADMIT, ADMIT
S1  reference adapter (key)    tip 214/215 -> NAME_WRITER_UNVERIFIED, ADMIT
    prose (unsupported_script) tip 214/215 -> CHAIN_SCRIPT_UNSUPPORTED, CHAIN_SCRIPT_UNSUPPORTED
CONFIRMED
```

Conformant Tier-1 stacks therefore disagree on confirmed facts, and the reference lets a seller permanently brick a buyer's registration — exactly what D20-DEC-5 was meant to close. No vector pins any of this, because vectors take `ChainView` as given.

**Fix.**
- State the exact consensus `CNameScript` grammar.
- Classify outputs by the trailing script only; treat value defects (non-UTF-8, non-minimal, over 520 B) as inert or `NAME_VALUE_INVALID`, never as a script class or as truncation.
- Fix the adapter and add regtest adapter traces.

### LEDGER-04 (MEDIUM) — 16384 bound unpinned

`SPEC-02:38` says the 16384 bound is fixed, "NOT an operator-configurable constructor knob", and counted non-retroactively.
- No vector in any suite expects the bound to refuse, in either tier.
- The only bound vector, `bnd-name-history-exact-max-steps-admit`, is an ADMIT that lowers the bound with `max_history_steps = 2`, i.e. a knob.
- A mutant that counts the full lineage instead of the `at_height` prefix survives all 569 history-walking vectors.
- The reference applies the bound only when `require_history` is set (`seallink_verifier.py:3069-3071`); the prose does not say so.
- Tier-2 enforces `entries_seen` (`:12490`) without a vector.

On honesty: hitting the bound is permanent, yet it is reported as `NAME_HISTORY_UNAVAILABLE`, an availability-class code. The `0x13` escape only works before the bound is reached, since the frame is itself an entry (reasoned from the counting rule, not tested).

### LEDGER-05 (MEDIUM) — Tier-2 `require_writer` default

- `RUNNERS.md:54` defaults `require_writer` to `true`; the Tier-2 row (`:192`) and PROFILE §3 state no default.
- The reference runner uses `False` (`build_security_suite.py:738`), and no Tier-2 vector sets it.
- With `true`, six ADMIT vectors flip to `NAME_WRITER_UNVERIFIED`: `d11-…-non-sighash-all-…`, `d12-b4-…-registrar-funded-admit`, `d13-blk8-…-future-2h-exact-admit`, `d14-b08-…-trailing-rotation-…`, `d19-mc4-…-cold-rotation-exact-2-updates-admit` and `d20-dec9-…-legacy-firstupdate-…`.
- The new Tier-2 refusal code `NAME_WRITER_UNVERIFIED` is pinned by no vector.

**Fix:** state the default (`true` matches RUNNERS §2), set it explicitly in the six vectors, and add refusal vectors.

### LEDGER-06 (LOW) — editorial

- `CHANGELOG.md:13` cites a nonexistent "SPEC-02 §2.3" and garbles the CSV rule as "`0 < (nSequence & 0xFFFF) >= delay_blocks`"; the correct rule is at `SPEC-02:117`.
- `nVersion >= 2` for `0x0e` appears only in the `§3.4` table (`:160`).
- `PROFILE:80` cites §2.1 instead of §3.2 and names a reference function in normative text.
- `registry/opreturn-actions.json:17-18` has a duplicate alias `critical_reserved_range`.
- There is no positive frame vector for `0x03`, `0x05`, `0x08` or `0x0a`.
- The adapter omits the `spk_hex` that `:69` shows for `unsupported_script`.

## 4. Verified clean

- **B.1 frame lengths** (`check_opreturn_frame_lengths.py`, CLEAN): prose formulas (`SPEC-02:212-238`), registry, vectors, reference encoder/decoder and live traces all agree. Sizes are 42 B, 74 B, 50 B (`0x0b`), 78 B (`0x0c`, push `0x46`) and 82 B (`0x13`, push `0x4a`), all direct pushes ≤ 83 B. All 72 allowed (action, loc_type) pairs encode to ≤ 82 B, and 68 non-registered pairs are refused.
- **D20-DEC-4** (`check_witness_malleation_equivalence.py`, CLEAN): 454 consensus-equivalent witnesses across 17 branches, covering CastToBool selector re-encodings up to 520 B (including `00`, `80`, `0080`) and high-S flips. None changes `sighash_bytes` (the adapter uses the same extractor), Profile W, the single-use branch, the `0x0e` CSV branch or the `0x08` termination branch; the negative controls do change them. The `0x0e` rule matches the BIP-112 masked comparison, and `nSequence` is committed by the txid.
- **Prose-only implementation** (`cleanroom_ledger_primitives.py`): 80/80 primitive vectors reproduce.
- **Parent coinbase with witness:** accepted by consensus and by the reference, which hashes the stripped bytes as `PROFILE:110` defines.
- **Lead PoCs re-run:** H-1 superseded values agree across tiers (5/5); H-2 bare-multisig/P2TR/P2A outputs are admitted (4/4).

**Answers to the "who can brick a name" questions:**
- A previous owner: in Tier-1 in the reference (LEDGER-03) and in Tier-2 everywhere (LEDGER-02).
- An owner-authored non-JCS value bricks the registration permanently, including for later owners. That is by design (`SPEC-03:44`), but the prose never says "permanent".
- A third-party miner: Tier-2 only (LEDGER-01).
- No path found for a third party who is not a miner.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| B-3 | **FIXED** | Prose `SPEC-02:100,101,112,117,197`; reference extractor also used by the adapter; new vectors `d20-dec4-cast-to-bool-*`; `d19-mc2-wit-arbiter-bad-sel` re-based; sweep CLEAN; the lead's PoC gives A=B=C=False |
| B-5(a) | **FIXED** (prose + reference); no vector | `PROFILE:71`; `seallink_verifier.py:12541` gates on `owner_authored`. The lead's PoC can't show it: its no-frame control is itself refused by Tier-2 |
| B-5(b) | **PARTIALLY FIXED; the fix introduces a new defect** | Tier-1 fixed (4/4 ADMIT); Tier-2 still bricks (LEDGER-02); the new classification splits Tier-1 (LEDGER-03) |
| H-1, H-2 | **FIXED** | Lead PoCs re-run |
| H-3 | **PARTIALLY FIXED** | A 101 kB parent coinbase and a 205 kB transfer now fit; the 33-hash branch and the 800k caps remain (LEDGER-01) |
| H-9 | **PARTIALLY FIXED** | Non-retroactive count (16385 entries: live refuses, historical admits), Tier-2 `entries_seen`, harness default 16384; still unpinned (LEDGER-04) |
| `either_of_2` collision gap | **STILL OPEN** (MEDIUM) | Lead PoC still CONFIRMED |
| `poc_low_misc_ledger_drift` (crashes) | Reasoned from the tree | (f) fixed (vector renamed `…-refuse`); (c), (e), (g), (h) still open by inspection; (a), (b), (d) not re-run |
| ARTF-16 (crashes) | **PARTIALLY FIXED** | The writer gate exists but defaults to `false` and is unpinned (LEDGER-05); the two-`link.origin` `ORIGIN_UNVERIFIED` rule is absent from PROFILE §3 and from `verify_tier2_name_history_page` (checked by grep) |

## 6. Dropped hypotheses

- Ambiguity over which serialization `parent_coinbase_hex` uses: the txid is defined over non-witness bytes and the reference strips correctly.
- A maximal page cannot be built under 4 MiB: it can, if pages are aligned.
- Third-party non-miner bricking: no path found.
- Ambiguity over selectors longer than 520 bytes or non-minimal selectors: the prose bounds it and the sweep confirms it.

## 7. Not covered

- Tier-2 first-refusal order against RUNNERS §3.3.
- `SPEC-02 §4` observation brackets and recency, beyond what the clean-room vectors exercise.
- `§5.3` Merkle batching and the `§6` seal state machine in depth.
- Semantics of `ChainViewPrevInput` beyond D20-DEC-4.
- Line-by-line checks of ADR-001/004/005/006/017.
- Draft.19 LOW items (a), (b), (d).

## Files

- PoCs: `poc_t2_consensus_valid_blocks_exceed_wire_caps.py`, `poc_t2_inert_updates_brick_tier2.py`, `poc_observed_name_output_classification_split.py`, `poc_history_bound_16384_unpinned.py`, `poc_t2_require_writer_default_split.py`
- Live-regtest fixtures: `fixture_t2_caps_live_regtest.json.gz`, `fixture_tier1_tier2_split_live_regtest.json.gz`, `fixture_noncanonical_cleanup_live_regtest.json.gz`
- Predecessor's checks, re-run: `check_opreturn_frame_lengths.py`, `check_witness_malleation_equivalence.py`, `cleanroom_ledger_primitives.py`
- Predecessor's cold list: `cold_candidates.txt`
