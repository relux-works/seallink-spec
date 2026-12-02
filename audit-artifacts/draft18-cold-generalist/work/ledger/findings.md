# Ledger-layer domain audit — SealLink v1.0.0-draft.18 @ 4522c4b

Scope: Namecoin binding, ChainView, seals, OP_RETURN framing, Tier-2 SPV.
Status: COMPLETE. Work dir: `audit-artifacts/draft18-cold-generalist/work/ledger/` (PoCs `poc_*.py`, verification scripts `check_*.py`; run from repo root).

## Confirmed findings

## HIGH

### L-01 — One empty (`OP_0`) or non-owner-authored historical name value permanently bricks grant issuance (SPEC-02 §2.1/§3.3 vs SPEC-03 SL-IDEN-004 vs reference) — proposed **HIGH** (BLOCKER-candidate under "permanent DoS reachable by ordinary operation")

**Normative artifacts disagree (defect in prose, plus reference follows a third variant).**
- `spec/SPEC-02-ledger-and-names.md:50`: "An empty Namecoin value pushed as `OP_0` (`0x00`, 0 bytes) is treated as equivalent to the empty JSON object `{}` (carrying no `link` and no `m`)."
- `spec/SPEC-02-ledger-and-names.md:140` (§3.3(2)): an earlier non-`SIGHASH_ALL` update leaves `writer_verified = false` "**without** permanently bricking the registration".
- `spec/SPEC-02-ledger-and-names.md:142` (§3.3(4)): a registrar-funded `OP_NAME_FIRSTUPDATE` "is **NOT** owner-authored ... the pinned `owner_policy` MUST sign one subsequent `SIGHASH_ALL` `OP_NAME_UPDATE` of its own before any value ... takes effect".
- `spec/SPEC-03-identity-and-custody.md:44` (SL-IDEN-004): "Every historical update MUST parse cleanly under the exact Namecoin prefix grammar and 520-byte JCS rules (unparseable historical updates fail closed with `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_VALUE_INVALID`, never silently skipped) and MUST pass writer verification against the pinned `owner_policy`" — read literally, any registrar-funded FIRSTUPDATE, any transfer/cold rotation, any non-`SIGHASH_ALL` update or any `OP_0` value anywhere in the lineage disables grants forever.
- Reference: `tools/seallink_verifier.py:2775-2782` (`resolve_role_policy`, executed for every root grant with `recent_block_height`) runs strict `_parse_update_value()` (`:2483` `jcs_validate(...)`, `jcs_validate(b"")` -> `(False,'WIRE_JSON')`) over **every** confirmed update of the lineage, before/regardless of `recent_block` and of authorship. `resolve_name` does the opposite: `:2621` "Check authorship ... BEFORE JCS validation so non-owner/registrar/seller transfers never poison history!" and `:2639` treats `""` as no-op. Tier-2 also treats `""` as acceptable (`:9815` `if pu["value"] != "" and spv_res["owner_authored"]:`), but Tier-1 `resolve_name` refuses an `OP_0` tip value with `NAME_VALUE_INVALID` (Tier-1/Tier-2 split).

**Counterexample (shipped ADMIT vector, one byte-level change in name history before `recent_block`).** Vector `d7-b01-control-owner-mailbox-admit`: issuer `id/alice` FIRSTUPDATE@748000, self-update@749000 restoring identical `link.grant`, grant `recent_block`@749990. Changing only the value pushed at h=748000:
(A) owner-authored `OP_0` value (e.g. an operator who registered with an empty value — Namecoin's `CScript << valtype{}` encoding — and configured SealLink later) -> `REFUSE NAME_VALUE_INVALID`;
(B) registrar-funded FIRSTUPDATE with value `registrar-garbage` -> `REFUSE NAME_VALUE_INVALID`;
(C) registrar-funded FIRSTUPDATE with schema-invalid JSON -> `REFUSE NAME_VALUE_INVALID`;
(D) `OP_0` on the tip self-update -> `resolve_name` refuses `NAME_VALUE_INVALID` (SPEC-02 says `{}`; Tier-2 accepts).
Because name history is immutable, every future grant of that `(name, registration)` refuses forever. Attackers: the registrar of a registrar-funded name; the seller of a transferred name (writes garbage in the transfer tx — exactly the "seller poisons buyer lineage" case §3.3(3) claims to prevent); ordinary operation (empty initial value). A clean-room verifier following SPEC-02 §2.1/§3.3 ADMITs all four; one following SL-IDEN-004 literally (or the reference) REFUSEs -> split-brain on the same chain.

**Why freeze-relevant:** verdict-determining rule on immutable chain data with two incompatible normative readings; no false admit (fail-closed), hence HIGH rather than BLOCKER, but the DoS is permanent for the registration and reachable by a third party (registrar/seller) or by ordinary wallet use.

**PoC:** `poc_name_value_history_poison.py` (drives `build_security_suite.execute_security_case` on the shipped vector).
```
baseline d7-b01-control-owner-mailbox-admit: id/alice updates at heights [748000, 749000], grant recent_block height = 749990
control (unmodified)                                  -> ('ADMIT', None)
A owner-authored OP_0 value at h=748000 (SPEC-02 '{}') -> ('REFUSE', 'NAME_VALUE_INVALID')
B registrar-funded FU, non-JSON value at h=748000    -> ('REFUSE', 'NAME_VALUE_INVALID')
C registrar-funded FU, schema-invalid JSON value     -> ('REFUSE', 'NAME_VALUE_INVALID')
resolve_name(id/alice) on lineage B                  -> OK | value_obj has link.grant: True
resolve_role_policy(..., recent_block_height=749990) -> NAME_VALUE_INVALID
D resolve_name(id/alice) with OP_0 value on tip update -> NAME_VALUE_INVALID
CONFIRMED: a single empty (OP_0) or non-owner-authored historical name value before recent_block makes every later grant of that registration refuse NAME_VALUE_INVALID (SPEC-02 §2.1/§3.3 vs SPEC-03 SL-IDEN-004 vs reference)
```

**Minimal fix:** (1) SPEC-03:44 — scope the strict-parse + writer-verification requirement to *owner-authored, non-transfer* updates in `[recent_block, tip]` (plus prefix-grammar parse of every update), state explicitly that non-owner-authored values are inert and never refuse, and that `OP_0` parses as `{}` (cross-reference SPEC-02 §2.1). (2) Reference: in `resolve_role_policy` (`seallink_verifier.py:2776-2794`) skip `_parse_update_value` for updates that are not owner-authored/same-owner (mirror `resolve_name:2621-2637`), and in `_parse_update_value` (`:2482`) map `raw_b == b""` to `{}`. (3) Add vectors: OP_0 FIRSTUPDATE value; registrar-funded garbage FU; seller garbage transfer value — all ADMIT.

### L-02 — Seller/outgoing-guardian bricks the incoming owner's name forever with a *malformed* SLNK frame or non-canonical name script on the transfer tx (SPEC-02 §3.3(3) carve-out incomplete) — proposed **HIGH**

**Normative defect (prose), faithfully implemented by both Tier-1 and Tier-2 reference paths.**
- `spec/SPEC-02-ledger-and-names.md:141` (§3.3(3)): only "`link.origin`, `0x13`, or `0x15`–`0x1f` frame attached to a transfer transaction (`new_spk != prev_spk`) MUST NOT be attributed to the incoming owner (preventing a seller from poisoning a buyer's registration lineage ...)".
- `spec/SPEC-02-ledger-and-names.md:246` (§5.2): "Malformed `SLNK` frames (violating outer framing or v1.0 action decoding) on an owner-authored update at height `h_frame` act strictly **forward-only** (refusing `CHAIN_FRAME_INVALID` on live evaluation and historical evaluations at `at_height >= h_frame` ...)". A transfer is signed `SIGHASH_ALL` by the *outgoing* owner, hence "owner-authored".
- Reference Tier-1 `tools/seallink_verifier.py:2678-2696`: `same_owner` is computed but the `frame_bad` / `decode_opreturn_with_criticality` refusals (`return None, "CHAIN_FRAME_INVALID"` at `:2687`/`:2695`, and `:2706` for an out-of-range `0x0b` `h_c`) run before any `same_owner` gate; only well-formed `0x13` (`:2709`) and `0x15..0x1f` (`:2698`) are skipped on transfers. Tier-2 `:9825-9833` authorises frames by `prev_owner_sighash_all` and refuses `TICKET_PROOF_INVALID` on any undecodable frame regardless of `owner_rotated`.

**Counterexample.** Shipped ADMIT vector `d7-b01-control-owner-mailbox-admit`, re-shaped so that `id/alice` was bought: FIRSTUPDATE@748000 owned by seller S -> transfer S->alice @748500 (S signs `SIGHASH_ALL`) -> alice self-update @749000 -> alice's grant (`recent_block`@749990, unchanged). Results: no frame -> ADMIT; well-formed `0x15` on the transfer -> ADMIT (ignored); well-formed `0x13` -> ADMIT (ignored); **reserved `0x06` 42-byte frame (standard, relayable) -> `REFUSE CHAIN_FRAME_INVALID`**; **`0x0b` with `h_c < reg_h` -> `REFUSE CHAIN_FRAME_INVALID`**. Because the frame is in immutable history at `h_frame` < every future tip, every live evaluation of the buyer's `(name, registration)` refuses forever. The same poisoning works one layer down, through the name script the seller writes for the buyer: (f) a non-minimal `OP_PUSHDATA2` value push (accepted by Namecoin `CNameScript`, which takes any push opcode `<= OP_PUSHDATA4`, and — by my recall of nc28.0 `Solver` stripping the name prefix — standard to create; the buyer's later spend may itself be non-standard under MINIMALDATA, so (g) is the cleaner variant) and (g) non-UTF-8 value bytes both make the buyer's lineage `NAME_HISTORY_UNAVAILABLE` forever — (f) is even mandated by `spec/SPEC-02-ledger-and-names.md:130-132` ("any non-minimal push ... refuses `CHAIN_SCRIPT_UNSUPPORTED`"; "Fail-closed history parsing ... MUST NEVER silently drop an unparseable history transaction"), and the reference adapter additionally marks such a lineage `history_truncated` (`tools/nc_rpc_adapter.py:1346-1369`). The same applies to any custody hand-over that is a transfer authored by the outgoing party, e.g. SPEC-04 State 4 cooperative handover (`spec/SPEC-04-origin-and-guardianship.md:188`: guardians' "`NAME_UPDATE` at `u_xfer` ... transferring the active binding to `subject_new_owner_policy`"), and routine cold-rotation PSBTs built by a hot coordinator.

**Why freeze-relevant:** adversary-reachable (seller, outgoing guardian quorum member who builds the PSBT) permanent DoS of a registration; the spec's stated anti-poisoning goal is contradicted by its own malformed-frame rule. Fail-closed (no false admit), so HIGH; arguably BLOCKER under "custody deadlock reachable by an adversary" for the guardian-to-ward hand-over path (whether origin-level `0x13` rescue is possible is a SPEC-04 question I did not establish).

**PoC:** `poc_transfer_frame_poison.py`
```
control (unmodified vector)            -> ('ADMIT', None)
a no frame on transfer                          -> ('ADMIT', None) 
b well-formed 0x15 critical frame               -> ('ADMIT', None) (frame 42 B)
c well-formed 0x13 frame                        -> ('ADMIT', None) (frame 80 B)
d reserved 0x06 frame (42 B)                    -> ('REFUSE', 'CHAIN_FRAME_INVALID') (frame 42 B)
e 0x0b with h_c < reg_h                         -> ('REFUSE', 'CHAIN_FRAME_INVALID') (frame 50 B)
f transfer output: non-minimal PUSHDATA2 value  -> ('REFUSE', 'NAME_HISTORY_UNAVAILABLE')
g transfer output: non-UTF-8 value bytes        -> ('REFUSE', 'NAME_HISTORY_UNAVAILABLE')
CONFIRMED: a seller-authored malformed SLNK frame on the transfer tx permanently refuses the buyer's name (CHAIN_FRAME_INVALID on every live evaluation), while well-formed 0x13/0x15 frames on the same transfer are ignored
```

**Minimal fix:** SPEC-02:141 — make *every* `SLNK` output of a transfer transaction (`new_spk != prev_spk`) inert for the incoming owner's lineage, including outer-envelope/decoding failures (keep `0x0b`/`0x10` effects only if well-formed, if that is intended), and amend SPEC-02:246 to say "owner-authored **non-transfer** update". Reference: in `resolve_name` move the `if not same_owner:` skip (for everything except well-formed `0x0b`/`0x10`) before `:2685`; in Tier-2 skip frame decoding when `owner_rotated` (`:9827`). For the script layer, define that a transfer output whose prefix parses under Namecoin `CNameScript` but violates SealLink's canonical-push/UTF-8 value rules makes only that *value* inert (the incoming owner's next self-update restores a clean value), instead of truncating the lineage. Add vectors (reserved/malformed frame, non-minimal push, non-UTF-8 value on a transfer -> ADMIT after the buyer's self-update).

### L-04 — Hard lifetime of 4096 updates per name: the 4097th ordinary owner-signed update makes the registration permanently unverifiable — proposed **HIGH** (MEDIUM if the lead deems >4096 updates out of v1 scope)

**Normative design gap (no resume/compaction for name histories), plus the bound is not actually profile-owned in the reference.**
- `spec/SPEC-02-ledger-and-names.md:38`: `max_name_history_entries` "(default `4096`, preventing unbounded history-walk DoS while configurable per profile)"; `:308`: "Verifiers MUST enforce a configurable maximum step bound when walking a name's update chain; hitting the bound refuses `NAME_HISTORY_UNAVAILABLE` without closure."
- A lineage never resets: renewals and every manifest change (the single on-chain `m` head pins `seallink-manifest/1`, `spec/SPEC-03-identity-and-custody.md:22,67` — every `auth`/`devices`/`certs`/`members`/providers change needs a new head) append to the same lineage. ADR-035 (`decisions/ADR-035-...md:32`) gives `0x14` logs an O(1) stateful `log-head` resume but nothing for name histories, and no document states that a name dies after 4096 updates.
- Reference: `tools/seallink_verifier.py:2528` `len(updates) > self.max_history_steps` with `max_history_steps` a per-deployment constructor argument (`:1540`), not `LedgerBindingProfile` — two operators configuring different bounds split on the same chain.

**Counterexample.** Shipped ADMIT vector `d7-b01-control-owner-mailbox-admit`, issuer lineage padded with ordinary owner-authored self-updates (identical value, one per block): 2 updates -> ADMIT; 4096 -> ADMIT; **4097 -> `REFUSE NAME_HISTORY_UNAVAILABLE`** — for every grant, credential, origin, auth, manifest... operation on that registration, forever (history is immutable; only migration to a new registration, breaking every `NamePin`). At one manifest change per day the cap is reached in ~11 years; at one per hour (an organisation with churning `members`/`auth` sets, the scale SPEC-00 targets) in ~171 days.

**Why freeze-relevant:** permanent DoS reachable by ordinary operation; fixing it needs a normative mechanism (stateful verified-history checkpoint like the `0x14` `log-head`, or an explicit, much larger profile constant plus a stated name lifetime) and vector changes; changing the bound after freeze splits old and new verifiers.

**PoC:** `poc_name_history_lifetime_cap.py`
```
issuer lineage with     2 confirmed owner-authored updates -> ('ADMIT', None)
issuer lineage with  4096 confirmed owner-authored updates -> ('ADMIT', None)
issuer lineage with  4097 confirmed owner-authored updates -> ('REFUSE', 'NAME_HISTORY_UNAVAILABLE')
CONFIRMED: the 4097th ordinary owner-signed update of a name permanently disables it for every default verifier (NAME_HISTORY_UNAVAILABLE), with no compaction/resume path
```

**Minimal fix:** before freeze, either (a) add a stateful name-history checkpoint (journal entry pinning `(name, registration, last_verified_update, derived breaks/cancels/origin)` so later walks resume from it, mirroring ADR-035's `log-head`), or (b) at minimum state the lifetime limit normatively, raise the Namecoin profile constant, and make the reference read it from `LedgerBindingProfile` (replace `self.max_history_steps` at `seallink_verifier.py:2528`).

## MEDIUM

### L-03 — `ChainViewNameUpdate.confirmed_height`/`block_hash` optional in the ABI schema; reference silently drops such updates from every history walk (fail-open) — proposed **MEDIUM**

**Prose ↔ schema contradiction + fail-open reference handling.**
- `spec/SPEC-02-ledger-and-names.md:68`: lineage updates are "ordered confirmed updates (`ChainViewNameUpdate`: `txid, vout, op, confirmed_height, block_time?` ...)" — `confirmed_height` is not marked optional (and §4 item 2 requires every name-history tx to be verified on the active chain).
- `conformance/schemas/chainview.schema.json:95`: `"required": ["op", "txid", "vout", "output_script_hex", "owner_policy"]` — neither `confirmed_height` nor `block_hash` is required (the def is shared with `mempool_updates[]`).
- Reference: `tools/seallink_verifier.py:2546` D18-M08 active-chain check only runs `if u.get("confirmed_height") is not None`; the SLNK criticality walk `:2661-2663` (`uh_conf = u.get("confirmed_height")` ... `continue`), the origin scan (`:2608-2610`) and the role-continuity walk (`:2777-2779`) all `continue` past such an update.

**Counterexample.** Shipped ADMIT vector `d7-b01-control-owner-mailbox-admit` + one owner-authored self-update U_mid@748500 carrying a well-formed critical `0x15` frame: with `confirmed_height`/`block_hash` -> `REFUSE ORIGIN_STATUS_INCOMPLETE` (correct). The same snapshot with U_mid's `confirmed_height`/`block_hash` omitted still validates against `chainview.schema.json`, and the reference returns `ADMIT` — the critical frame (and equally a `0x0b` break or a `link.grant` rotation on that update) is ignored instead of failing closed.

**Impact / why not higher:** the snapshot is produced by the verifier's own adapter, so exploitation needs a buggy or non-reference adapter; but the ABI schema is the declared cross-language conformance boundary (SPEC-02 §2.2 "To ensure deterministic cross-language verification ... MUST supply the following exact fields"), and a schema-valid snapshot yields a silent false admit instead of `NAME_HISTORY_UNAVAILABLE`. Errata-fixable.

**PoC:** `poc_chainview_update_missing_height.py`
```
chainview.schema.json validation of the snapshot WITHOUT confirmed_height: VALID
U_mid(0x15 critical frame) with confirmed_height   -> ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
U_mid(0x15 critical frame) without confirmed_height -> ('ADMIT', None)
CONFIRMED: a schema-valid ChainView whose name update omits confirmed_height makes the reference silently ignore that update's critical SLNK frame (ADMIT instead of ORIGIN_STATUS_INCOMPLETE)
```

**Minimal fix:** split the schema def: `ChainViewLineage.updates.items` -> a `ChainViewConfirmedNameUpdate` requiring `confirmed_height` and `block_hash` (keep the optional form for `mempool_updates`); in `resolve_name` refuse `NAME_HISTORY_UNAVAILABLE` when any `updates[]` entry lacks them (`seallink_verifier.py:2545-2547`).

### L-07 — Chain-freshness risk class of non-grant verification entry points is unspecified; reference picks Class 2 (90 min) for credentials/auth/tickets/verdicts but Class 1 (60 min) for notary acts/releases/assents/statements — proposed **MEDIUM**

- `spec/SPEC-02-ledger-and-names.md:173-175`: "**Class 1** (money, irreversible effects, custody/guardian transitions, issuance): `tip_age <= 3600s` (60 min; **default if unstated**)" / "**Class 2** (other privileged/read-only actions): `tip_age <= 5400s`". Classes are assigned normatively only to grant actions (action registry; e.g. `profiles/PROFILE-mail-v1.md:51-52`); no text classifies `verify_credential`, `verify_auth_challenge`, `verify_artifact_ticket`, `verify_verdict`, `verify_notary_act`, `verify_release`, `verify_assent`, `verify_statement`; `vectors/RUNNERS.md:51` only says the runner default is `1`. No vector exercises these verbs with `3600 < tip_age <= 5400`.
- Reference: `tools/seallink_verifier.py:3667` (auth challenge), `:7131` (credential), `:9220` (artifact ticket; only the `log_tracked`-only path avoids the inner Class-1 re-checks), `:9981` (verdict) call `check_chain_observation(chain, risk_class=2)`; `:7318` (notary act), `:9139` (release), `:6889` (assent), `:10416` (statement) use `risk_class=1` — "read-only" verification verbs are split both ways, so the classification cannot be derived from the prose.

**Counterexample:** the same shipped ADMIT vectors aged to `tip_age = 4000 s`: credential and auth-challenge still ADMIT, notary act / release / assent / statement refuse `CHAIN_TIP_STALE`. A clean-room verifier applying the prose default (Class 1) refuses the first two -> split verdicts on the same observation; the reference sits on the less conservative side for credentials (revocation-sensitive) and auth sessions.

**PoC:** `poc_risk_class_unspecified.py`
```
credential      accept-0x0b-retired-key-a-before-cutoff-admit                tip_age=4000s -> ('ADMIT', None)
auth_challenge  bnd-auth-challenge-ttl-exact-120-admit                       tip_age=4000s -> ('ADMIT', None)
notary_act      d7-obj-notary-standalone-admit                               tip_age=4000s -> ('REFUSE', 'CHAIN_TIP_STALE')
release         d11-release-eternal-0x09-admit                               tip_age=4000s -> ('REFUSE', 'CHAIN_TIP_STALE')
assent          bnd-assent-exact-72h-ttl-admit                               tip_age=4000s -> ('REFUSE', 'CHAIN_TIP_STALE')
statement       d7-obj-statement-transport-binding-admit                     tip_age=4000s -> ('REFUSE', 'CHAIN_TIP_STALE')
SPEC-02 §4 says: - **Class 1 (money, irreversible effects, custody/guardian transitions, issuance):** `tip_age <= 3600s` (60 min; default
CONFIRMED: at tip_age 4000 s the reference admits credential/auth verification (Class 2) but refuses notary acts (Class 1); no normative text assigns these classes, prose default is Class 1
```

**Minimal fix:** add a normative table in SPEC-02 §4 (or RUNNERS.md runner contract) assigning a risk class to every verification entry point (or state that all non-action verbs are Class 1), align the reference, and add `tip_age = 3601/5400` boundary vectors per verb.

## LOW

### L-05 — `LedgerBindingProfile` parameter set/naming differs across prose, runner-contract schema, vectors and reference; `K` and the history bound are not profile-owned in the reference — proposed **LOW** (no observable effect on the two shipped Namecoin profiles)

- Prose `spec/SPEC-02-ledger-and-names.md:38` lists `name_expiry_blocks`, `voluntary_rebind_max_delay_blocks`, `recency_window_blocks` (`K`), `block_time_lag_slack_seconds`, `max_name_history_entries`, `supports_namecoin_tier2_spv`, `is_regtest` as profile-owned chain parameters.
- Reference `tools/seallink_verifier.py:1356` dataclass has `supports_namecoin_spv` (different name) and no `max_name_history_entries`; constructing a profile with the prose names raises `TypeError`. `schemas/runner-contract.schema.json:827` (`LedgerBindingProfileCfg`) accepts **both** `supports_namecoin_tier2_spv` and `supports_namecoin_spv` plus `max_name_history_entries`, and does not require `is_regtest` — which the reference dataclass needs (so runner-contract-valid inputs can crash the reference runner). Vectors use `supports_namecoin_spv`.
- The verifier enforces recency with the constructor knob `self.recency_k` (`:12798` `if not (r_h < a_h <= r_h + self.recency_k)`) and history depth with `self.max_history_steps` (`:2528`); `binding_profile.recency_window_blocks` is never read. A registered non-Namecoin profile with `K = 144` is silently enforced with `K = 432`.

**PoC:** `poc_binding_profile_fields.py`
```
prose  (SPEC-02:38)        : ['block_time_lag_slack_seconds', 'is_regtest', 'max_name_history_entries', 'name_expiry_blocks', 'recency_window_blocks', 'supports_namecoin_tier2_spv', 'voluntary_rebind_max_delay_blocks']
reference dataclass        : ['block_time_lag_slack_seconds', 'is_regtest', 'name_expiry_blocks', 'recency_window_blocks', 'supports_namecoin_spv', 'voluntary_rebind_max_delay_blocks']
runner-contract schema     : [... 'supports_namecoin_spv', 'supports_namecoin_tier2_spv', ...] required: ['network', 'name_expiry_blocks', 'voluntary_rebind_max_delay_blocks', 'recency_window_blocks']
security vectors use       : ['is_regtest', 'name_expiry_blocks', 'recency_window_blocks', 'supports_namecoin_spv', 'voluntary_rebind_max_delay_blocks']
LedgerBindingProfile(**prose field names) -> TypeError LedgerBindingProfile.__init__() got an unexpected keyword argument 'supports_namecoin_tier2_spv'. ...
registered profile K=144; verifier enforces recency_k=432 (...) and history bound max_history_steps=4096
verifier source reads binding_profile.recency_window_blocks: False
CONFIRMED: LedgerBindingProfile field set/naming differs between prose, runner-contract, vectors and reference; K and max_name_history_entries are verifier-local constructor knobs, not profile-owned
```

**Minimal fix:** pick one field name (`supports_namecoin_tier2_spv`) in prose/runner-contract/vectors/reference; add `max_name_history_entries` to the dataclass; make the verifier read `K` and the history bound from `self.binding_profile` (drop the `recency_k`/`max_history_steps` constructor knobs or make them profile defaults); require `is_regtest` in `LedgerBindingProfileCfg`.

### L-06 — Registry carries an undefined `critical_scope: "forward_only"` on `0x13` and `0x14`; golden-vector coverage/claims incomplete — proposed **LOW**

- `registry/opreturn-actions.json:251` (`0x13`) and `:264` (`0x14`): `"critical_scope": "forward_only"`. The attribute appears nowhere in `spec/*.md`; SPEC-02 §5.2 (`spec/SPEC-02-ledger-and-names.md:248`) defines `0x13` forward-only behaviour explicitly but treats `0x14` in name history as non-critical ("Confirmed `0x14 LOG_CHECKPOINT` frames anchor single-use transparency/denial log checkpoints"), and the reference ignores a well-formed `0x14` on an owner-authored name update (ADMIT) while a `0x15` frame refuses `ORIGIN_STATUS_INCOMPLETE`. Since SL-ARCH-010 makes the registry SSOT for "exact identifiers, grammars", an implementation deriving name-history criticality from `critical_scope` refuses where the reference admits.
- `vectors/ledger-scripts-and-opreturn.json` description and `vectors/RUNNERS.md:17,231` claim `SLNK` coverage of `0x01`–`0x14`, but `opreturn_frames` has no golden vector for decided actions `0x03`, `0x05`, `0x08`, `0x0a`; `vectors/RUNNERS.md:233` says `namecoin_consensus_retargets` contains "`CAuxPow` / `GetExpectedIndex` golden checks" but that section only has `mainnet_archival` + `rule` (AuxPoW cases live in `security-conformance.json`/`wire-jcs-and-hashes.json`).
- Otherwise the frame grammar agrees 4-way (see Verified clean V-01).

**PoC:** `poc_registry_critical_scope.py`
```
registry actions with critical_scope: {'0x13': 'forward_only', '0x14': 'forward_only'} | registry critical range: 0x15..0x1f
occurrences of 'critical_scope' in spec/*.md: 0
owner-authored self-update carrying well-formed 0x14 (registry: critical_scope=forward_only) -> ('ADMIT', None)
owner-authored self-update carrying well-formed 0x15 (critical forward-only range)          -> ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
decided actions without a golden opreturn_frames vector: ['0x03', '0x05', '0x08', '0x0a']
RUNNERS.md: - `namecoin_consensus_retargets`: archival Namecoin mainnet `H - 2017` retarget heights (...) and `CAuxPow` / `GetExpectedIndex` golden c...
ledger vectors namecoin_consensus_retargets keys: ['mainnet_archival', 'rule']
CONFIRMED: registry flags 0x14 critical_scope=forward_only (undefined in prose) yet the reference ignores a 0x14 frame in name history; golden frame vectors missing for ['0x03', '0x05', '0x08', '0x0a']
```

**Minimal fix:** delete `critical_scope` from `0x13`/`0x14` (or define it in SPEC-02 §5.2 and state that it does not make `0x14` critical in name history); add golden frames for `0x03`/`0x05`/`0x08`/`0x0a`; fix RUNNERS.md:233.

### L-08 — `block_time_lag_slack_seconds = 7200` gives no "never falsely fail" guarantee: ~0.76 % of honestly signed, promptly anchored assents fail permanently — proposed **LOW** (false assurance; liveness only)

- `spec/SPEC-05-contracts-and-credentials.md:46`: anchored assent freshness `issued_at <= anchor_block_time + profile.block_time_lag_slack_seconds` "so contracts signed and anchored within the `MTP(11)` lag window **never falsely fail**"; slack owned by the profile (`spec/SPEC-02-ledger-and-names.md:38,48`, 7200 s) and read by the reference (`tools/seallink_verifier.py:6899` `or ap["issued_at"] > ref_t + slack_s`).
- `anchor_block_time` = RPC `mediantime` of the anchor block = median nTime over blocks `[h-10, h]` = nTime of block `h-5` (the Tier-2 header rule instead uses the window `[H-11, H-1]`, also called "MTP(11)" — the two notions are distinct but each is internally consistent). For a signer who signs at a random instant and is mined in the very next block, `issued_at - anchor_block_time` = tip age + 4 gaps ~ Gamma(5, 600 s), so P[refusal] = P[Poisson(12) <= 4] = 0.76 %. The failure is permanent for that anchor (`CONTRACT_ASSENT_INVALID`); remedy is re-signing and re-anchoring (costly for ward contracts with guardian approvals). Mitigable in guidance (sign with `issued_at` back-dated by >= 1 h) or by a larger slack.

**PoC:** `poc_mtp_slack_assurance.py` (seeded stationary Poisson chain, reference predicate)
```
profile main block_time_lag_slack_seconds = 7200; SPEC-05 claims 'never falsely fail': True; reference predicate present: True
closed form P[Poisson(12) <= 4] = 0.00760
Monte-Carlo: 1450/200000 = 0.00725 of honestly signed, next-block-anchored assents refused
CONFIRMED: ~0.7-0.8% of honestly signed contracts anchored in the next block permanently fail anchored-assent freshness despite the 'never falsely fail' assurance
```

**Minimal fix:** drop "never" (state the residual probability) and add signer guidance, or raise the Namecoin slack (4 h -> P ~ 1e-6) — a profile constant change best made before freeze since it changes verdicts.

## Verified clean

- **V-01 SLNK frame grammar, 4-way, every action byte.** For all 256 action bytes x 7 frame shapes (42 B loc 0x00, 74 B loc 0x01, 74 B loc 0x02, 50 B `0x0b`, 80 B `0x13`, 9 B minimal, 83 B max) both reference decoders (`seallink_ref.py:2555` `decode_opreturn`, `:2609` `decode_opreturn_with_criticality`) agree with SPEC-02 §5.2 (`spec/SPEC-02-ledger-and-names.md:202-251`) and `registry/opreturn-actions.json`: registry `allowed_locators` == `ACTION_ALLOWED_LOCATORS` (`seallink_ref.py:2474`) for `0x01`–`0x14`; `0x06` refused; `0x15`–`0x1f` critical for any well-formed envelope; `0x20`–`0x2f` advisory only for 42/74 B v1 framing; everything else refused; all 19 `opreturn_frames` vectors decode and re-encode byte-exact with `script_bytes == len`; criticality/negative/`SLSC`-ignored vectors behave as declared. Size arithmetic 42/74/50/80 B (`0x48` push for `0x13`) all <= 83 B = registry `max_relay_script_bytes`. Script: `check_slnk_frames.py` (exit 0; only gaps reported in L-06).
- **V-02 Ledger vectors re-derive.** `script_policies` (11), BIP-68 CSV goldens (16/17/127/128/32767/32768/65535, minimal `CScriptNum`), `merkle_batch_0x02` (root, 5 proofs, tampered negative, frame), Namecoin prefix scripts (incl. `OP_0` empty value), mainnet retarget tuples (24192/30240/733824, ancestor `H-2017`, nBits), P2A constants — all reproduced by the reference primitives. Script: `check_ledger_vectors.py` (exit 0).
- **V-03 Merkle batch `0x02`.** Tagged leaf vs node (`seallink-merkle-leaf/1` / `-node/1`) prevents leaf/node confusion; odd-node *promotion* (no CVE-2012-2459 duplication); `N == 1` root is the tagged leaf; max proof length for `N = 65536` under promotion is exactly 16 = the `steps <= 16` bound (`seallink_ref.py:2664-2722`, SPEC-02:253-264).
- **V-04 Name liveness arithmetic** matches Namecoin `isExpired` (`nPrevHeight + D <= nHeight` -> expired): live iff `H < h + D`, last confirming renewal height `h + D - 1`, last broadcast tip `h + D - 2`; `D = 36000` (main, post-48000) / `30` (regtest) — prose SPEC-02:48-51, `resolve_name` (`seallink_verifier.py:2566`), Tier-2 (`:9792`, `:9890`), B_2 invariant (`:4394`, `:4421`) all use the same inequality. `NAME_NEW -> FIRSTUPDATE >= 12` blocks, rand <= 20 B, name <= 255 B, value <= 1023 B consensus / 520 B spendable, tx version `0x7100`, 0.01 NMC lock: consistent with my knowledge of nc28.0 `CheckNameTransaction` (recall-based, not re-run).
- **V-05 Tier-2 consensus checks** (`seallink_ref.py:3844-4096`, `:4101-4312`, `seallink_verifier.py:9584-9947`) re-checked against Bitcoin/Namecoin rules: 64-byte guards; coinbase depth `D_tree` binding; odd-position duplicate-sibling guard (legit last-odd duplication still accepted at even index); last `6a24aa21a9ed` output + single 32-byte reserved value; wtxid tree with coinbase `00*32`; BIP-143 scriptCode (`76a914..88ac` / witnessScript) with CompactSize; CHECKMULTISIG ordered key scan + NULLDUMMY; high-S and non-ALL sighash accepted but de-authorising. AuxPoW: parent chain-id != 1 (`fStrictChainId`), parent `!IsAuxpow`, branch <= 30, `nSize == 1 << h`, `getExpectedIndex` LCG `% (1<<h)`, single `fabe6d6d` immediately before root else root at offset <= 20, >= 8 trailing bytes. Retarget: `nBlocksBack = 2016` once `H-1 >= 19200 && H > 2016`, clamp `[302400, 4838400]`, `target_to_bits` == `GetCompact` (sign-bit renormalisation) and `bits_to_target` == `SetCompact` for all accepted ranges. Header MTP window `[H-11, H-1]` (short windows for `H < 11`), `+7200 s` future bound, contiguous prev-hash chain, `recent_11_times` length `min(h+1, 11)`. (Recall-based comparison to nc28.0 sources; no network.)
- **V-06 Chain observation** (`seallink_verifier.py:2026-2167`): order VOID -> MISMATCH -> UNHEALTHY -> DISAGREEMENT -> CLOCK -> TIP_STALE as in `vectors/RUNNERS.md:119`; bracket `consistent && start == end == (tip_hash, tip_height)`, `rebracket_tip` equality, `LAG = 1`, `S = 600`, `tip_age = max(now-header, now-first_sight)`, 3600/5400 cutoffs, single healthy-peer veto, `regtest_deterministic` clock refused on non-regtest — all match SPEC-02 §2.2/§4 (risk-class *assignment* is L-07).
- **V-07 Seal state machines** `evaluate_seal` (`:2281`) / `evaluate_single_use_seal` (`:2334`) match SPEC-02 §6.1/§6.2 tables: unspent needs depth >= `max(required, operator_min_depth)`; spend or `absent_from_utxo` writes the durable closure *before* returning `SEAL_SPENT`; mismatched-`0x11` grantee spend is non-closing; `pending_confirm` / `ready_once` depth logic. Adapter (`nc_rpc_adapter.py:860-1006`) never emits `absent_from_utxo` without mempool recheck + final `gettxout`, maps malformed/erroring `gettxout` and unscannable ranges to `CHAIN_UNHEALTHY`, and never tracks name outputs as seals (`:1827`).
- **V-08 Witness Profile W** (`seallink_verifier.py:2185-2250`): >= 1 input, empty scriptSig, `wit[-1]` bound by HASH160/SHA256 to the (name-prefix-stripped) prevout SPK, `wit[:-1]` allowlist `{"", "01"}` + strict BIP-66 DER ending `0x01`, >= 1 signature per input — identical to SPEC-02 §5.1 and ADR-005.
- **V-09 ScriptPolicy / BranchKeySpec.** `compile_script_policy` (`seallink_ref.py:2233`) enforces strict ascending hex / JCS order, pairwise-distinct x-coordinates across all roles, `2 <= n <= 5` and no `1-of-1` object, CSV `1..65535` minimal push; parsers (`:2117-2230`) round-trip through compile (max witnessScript 349 B); `either_of_2`/`both_of_2` single-key == `1-of-2`/`2-of-2` multisig is acknowledged in prose and `NamePin` equality compares compiled SPKs (`seallink_verifier.py:170`). No non-owner path to pass the writer check found: authorship requires `witness_policy` SPK == previous owner SPK plus all-`0x01` sighash bytes (`:2409-2434`).
- **V-10 Adapter does not fabricate chain facts.** `block_time`/`block_times`/`tip_median_time_past` come only from `getblockheader`/`getblockchaininfo` `mediantime` of active-chain blocks (`nc_rpc_adapter.py:775-800`, `:1925-1979`); `txindex` via `getindexinfo`; unknown `recent_block` omitted without poisoning `node_reachable`; `pre_effect_recheck` never resurrects a voided bracket (`:2236-2249`); clock watermark is the pre-sample persisted value so regressions surface as `CHAIN_CLOCK_ERROR`.
- **V-11 MTP / slack ownership.** `block_time_lag_slack_seconds = 7200` is profile-owned in prose (SPEC-02:38,48) and read from `binding_profile` by the reference (`seallink_verifier.py:4107`, `:6896`); live assents use 0 slack. `block_time` = RPC `mediantime` = median over `[h-10, h]` consistently in prose ("BIP-113 `mediantime`"), schema descriptions and adapter; Tier-2 header MTP is the distinct `[H-11, H-1]` window — each internally consistent (residual-risk issue is L-08).
- **V-12 Tier-1/Tier-2 SLNK-authorisation parity** (self-funded vs registrar FIRSTUPDATE, `SIGHASH_ALL` prev-owner, `0x13`/`0x15..0x1f` inert on transfers, `reg_h <= h_c <= h` for `0x0b`) — identical apart from L-01 (empty value) and L-02 (malformed frame on transfers, both tiers).
- **V-13** `python3 tools/speclint.py --require-jsonschema` -> `PASS: 0 errors` (ran once; none of L-01..L-08 is detected by it).

## Dropped leads

- `0x13` 80-byte frame relayability under nc28.0 default policy: arithmetic is fine (80 <= 83, one OP_RETURN per tx) and traces claim live relay with `-acceptnonstdtxn=0`; cannot re-run nodes offline — no finding.
- Tier-2 stale/forked page (server chooses the last header; no lower freshness bound; old checkpoints allow cheap low-difficulty forks; `minimum_chainwork` defaults to 0): documented trust boundary (PROFILE-artifact §3.1 "prefix authenticity up to `verified_tip_height`", `k >= 2` providers) — not a defect.
- Tier-2 `page.registration` is not bound to the caller's pinned `NamePin.registration` (API takes only `expected_owner_policy`; result does not surface the registration outpoint): no false admit constructible — owner-policy binding + `owner_authored` gating defeat attacker re-registrations; only staleness-equivalent replays remain. Editorial clarification advisable.
- Tier-2 refuses registrations whose `NAME_NEW` was funded by a legacy (non-SegWit) script (spec requires a native SegWit registrar witness) while Tier-1 accepts them as registrar-funded: fail-closed parity gap, not PoC'd.
- Prose chain-id rule for mainnet heights `< 19200` is weaker than Namecoin `CheckProofOfWork` (reference matches Namecoin): unreachable with post-475000 checkpoints.
- Reorged-out spends / evicted mempool spends leaving durable closures; stateful vs fresh verifier divergence: by design (SL-ARCH-003/011).
- `pre_effect_recheck` requires recheck tip == initial tip (any new block voids) and a comparison peer lagging one block vetoes (`hash_at_tip` = its own best hash): liveness only, spec-mandated.
- `0x02` "sibling linkage" heuristic (`seallink_verifier.py:12810-12818`) relaxes the `prevout_confirmed_height < anchor_height` rule for any `vout >= 1` input of a W-compliant tx: rule's security purpose is undocumented and no exploit found.
- `TrustedHeaderCheckpoint.epoch_start_time` "next boundary" wording ambiguous when `height % 2016 == 0`: wrong choice only causes fail-closed refusals.
- ChainView schema dead fields `ChainViewLineage.expired` / `expires_at_height` (never read; prose forbids ChainView overriding expiry): editorial.
- Well-formed `0x0b`/`0x10` on a transfer tx are attributed (not in the §3.3(3) carve-out): outgoing owner can only break policies it already knows — low risk.
- 256-transition caps on `status_seal`/`roster_seal`/slot spines: same shape as L-04 but realistic transition counts are far below 256.
