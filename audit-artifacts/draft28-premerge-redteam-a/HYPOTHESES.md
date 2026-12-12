# SealLink `v1.0.0-draft.28` pre-merge red-team (A): Phase 1 blind hypotheses

| Field | Value |
| --- | --- |
| Target | `relux-works/seallink-spec` branch `draft28/unit1-architectural-closure` (PR #14) |
| Audited commit | `a44447f97031510dd9544755fee681aa3a399fed` (verified with `git rev-parse HEAD` before any reading) |
| Delivery branch | `audit/draft28-premerge-redteam-a` (branched directly from the audited commit; name was free on `origin`) |
| Phase | **1 of 2: strictly blind, normative spec-only threat modelling** (this file is commit #1) |
| Date | 2026-12-12 |
| Auditor posture | Independent cold start. No prior context and no earlier audit reports read. |

## 0. Isolation attestation (Phase 1)

Phase 1 read **only** the allowlisted normative corpus:

- `spec/SPEC-00` … `spec/SPEC-07`
- `profiles/PROFILE-mail-v1.md`, `profiles/PROFILE-agent-v1.md`, `profiles/PROFILE-artifact-v1.md`
- `schemas/*.schema.json` (15) and `conformance/schemas/*.schema.json` (2)
- `registry/*.json` (10)
- `CONFORMANCE.md` and `vectors/RUNNERS.md`

The following were **not** opened, listed, grepped or executed before this file was committed:

- anything under `tools/` (including `tools/requirements-ci.txt`)
- any `vectors/*.json`
- `CHANGELOG.md`, `OPEN-QUESTIONS.md`, `README.md`, `decisions/`, `guides/`, `archive/`, `profiles/drafts/`, `.github/`
- `git log` / `git show`
- any other `audit/*` branch

`OPEN-QUESTIONS.md` is part of the 41-file normative corpus (`CONFORMANCE.md:81`). It was deliberately left for Phase 2 because it is not on the Phase-1 reading allowlist of this engagement.

Reading was split six ways by attack surface (S1–S6). Each sub-reader ran under the same written isolation rules: explicit allowlisted paths only, no recursive grep, no git, read-only, no network. The audit lead merged and de-duplicated the results, added the lead hypotheses (`L-xx`), and re-verified every "clean-room contradiction" claim against the cited lines before listing it as Phase-1-confirmed (§2). Mechanical cross-corpus checks run by the lead during Phase 1 (allowlisted files only):

| Check | Result |
| --- | --- |
| Refusal codes in prose / schemas / registries vs `registry/refusal-codes.json` | 90/90 registered codes referenced; no unregistered refusal-code token in prose; `runner-contract` `refusal_code` enum == registry (90 + `""`); `invocation.schema.json#/$defs/ClosureCause` == the 8 `creates_closure=true` codes + internal `SINGLE_USE_CONSUMED` |
| Draft 2020-12 meta-validation of all 17 schemas | all valid; every `$ref` (incl. cross-file) resolves |
| `SLNK` frame byte arithmetic (`registry/opreturn-actions.json`) | `0x0b` = 8+42 = 50 B, `0x0c` = 8+70 = 78 B, `0x13` = 8+74 = 82 B: consistent with prose |
| `fsverity-sha256` empty-file digest in `registry/artifact-schemes.json` | recomputed `3d248ca5…af95`: matches |
| 41-file corpus enumeration (`CONFORMANCE.md:81`) and category counts used by §4.1 normalization (13 Markdown + RUNNERS + 10 registry + 15 schemas + 2 conformance schemas) | consistent (41) |

## 1. How to read the hypotheses

Each hypothesis carries:

- **Anchor:** the governing normative text, cited as `file:line` (line = paragraph line, since spec files use one line per paragraph).
- **Hypothesis:** the concrete exploit or defect.
- **Secure outcome:** what the spec requires.
- **Falsification test:** the Phase-2 experiment.
- **Prior:** expected class, plus severity if confirmed.
- **Phase-1 confidence.**

Classes:

- **I:** implementation exploit or bug suspected.
- **II:** spec/schema/registry/clean-room divergence.
- **III:** probably defended.

Severity priors are deliberately *pessimistic* ("if confirmed"). They are not findings. Phase 2 (`REPORT.md`) dispositions every ID.

Citation shorthand used by the sub-readers:

- `SPEC-0x:N` = `spec/SPEC-0x-*.md` line N
- `RUNNERS:N` / `RUNNERS.md:N` = `vectors/RUNNERS.md` line N
- `PROFILE-artifact:N` = `profiles/PROFILE-artifact-v1.md` line N

## 2. Phase-1-confirmed clean-room contradictions (lead re-verified against the cited lines)

These are the one class of finding Phase 1 can confirm. The audit lead re-read every cited line before listing an item here. Sub-reader contradiction claims that were **not** re-verified stay in the per-surface sections as hypotheses only. Phase 2 decides each item's final class (II if the reference defends, I+II if the reference follows the defective text) and its severity.

| ID | Surface | Contradiction (verbatim anchors) | Diverging input | Phase-1 prior |
| --- | --- | --- | --- | --- |
| PC-01 | S4 | `SPEC-05:71` (new, `D28-FORK-1`): "Contracts declaring `moderation` or `arbiter_signing_policy` MUST commit to `window.not_before_height >= 1` (wire Step 8, `WIRE_MEMBER`)". By contrast `schemas/contract.schema.json#/$defs/Contract/properties/window/properties/not_before_height` is a plain `Uint53` with no conditional, and the SPEC-01 §7 Step-8 cross-field list (`SPEC-01:224-228`) names only the `parties[].party_id` uniqueness check for contracts. | A contract with `moderation` (or `arbiter_signing_policy`) and `window.not_before_height = 0`: SPEC-05 refuses with `WIRE_MEMBER`; the schema and the SPEC-01 pipeline pass. | II, LOW–MEDIUM |
| PC-02 | S5 | `SPEC-07:40`: "Resolve the spender through `spent_by_txid` or `predecessor_seal_spend_hints` … Absence from the UTXO set, creation age and mempool spends alone MUST refuse `SERVICE_MIGRATION_INVALID`" vs `RUNNERS:277`: "confirmed `absent_from_utxo` or `predecessor_seal_spend_hints` on `predecessor_grant_seals` [`D26-FORK-8(3)`]". | `verify_migration(mode="activate")` where a fenced predecessor seal is only `{absent_from_utxo: true}` (no spender, no hint): SPEC-07 refuses; RUNNERS admits. | II (I if the reference follows RUNNERS), MEDIUM |
| PC-03 | S1 | `SPEC-01:93`: for `rp_id == "localhost"`, `https://localhost[:port]` is allowed outright, and only `http://localhost` needs `allow_localhost_fido2`. `SPEC-01:203` (new): "Localhost WebAuthn origins require the explicit development flag even over HTTPS. Subdomains of localhost are invalid." `schemas/common.schema.json#/$defs/RpIdStr` accepts `app.localhost`, `evil.localhost` (checked). | A FIDO2 assertion with `rp_id "localhost"` and origin `https://localhost:8443`, or with `rp_id "app.localhost"`, without the dev flag: §4.1 and the schema pass; line 203 refuses (with no refusal code specified). | II, LOW |
| PC-04 | S1 | `SPEC-03:102`: "A newer authenticated set starts a fresh device watermark … The device floor is the maximum of the same-set device and role sequences" vs `SPEC-06:218`: "`device` bounded below by `max(prev_device, prev_role)` and `role` bounded below by `prev_role`" (no set scoping, and no `role.seq >= device.seq` / later-`not_before` supersession rule). | A device head `{devices_set_head_seq 4, seq 7}` and a device statement with `seq 5` under set 5, no role head: SPEC-03 admits; SPEC-06 gives `MANIFEST_ROLLBACK`. See also hypothesis S1-H08 (rollback by replaying old device statements after any device-set republication). | II, MEDIUM |
| PC-05 | S4 | `SPEC-05:240` lists the conclusive authorship set (7 codes). Mode 4 uses "the authorship set above **minus `CRED_ISSUER_CLOSED`**" (= 6). Yet `SPEC-05:248` and `RUNNERS:256` speak of an "8-code Mode-4 conclusive allowlist", and the parenthetical at `SPEC-05:248` actually lists ≥13 *non*-conclusive codes. | A raw Mode 4 proof whose successor-authentication error is one of the "missing two" codes: the outcome depends on which list the implementer adopts (possible false conviction). | II, LOW–MEDIUM |
| PC-06 | S2/S6 | `CONFORMANCE.md:53`: "state-carrying `0x09`/`0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x12`/`0x14` seals exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY` per `SPEC-02 §2.2`" vs `SPEC-02:68`: "emitting `absent_from_utxo = true` … including on state-carrying outputs. A bounded scan miss affects only that outpoint. It cannot … set `node_reachable = false`" (and `SPEC-04:130/148`: absent ⇒ `halted` + durable `SEAL_SPENT`). | A guardian slot / status seal spent more than 256 blocks after creation, with no hint: the CONFORMANCE adapter returns `CHAIN_UNHEALTHY` with no closure; SPEC-02/04 give `halted` plus a durable closure, and evaluation continues. | II, MEDIUM |
| PC-07 | S2 | `SPEC-02:158`: "An explicit `first_error_height > at_height` alone does not waive truncation. A historical read requires a verified post-query custody break at or before that error" vs `SPEC-04:211`: "non-truncated target history through **`h_promo`** (… i.e., `history_truncated == false` or `first_error_height > h_promo` …)". | A `0x0c` target lineage with `history_truncated=true`, `first_error_height = h_promo+5` and no custody break: SPEC-04 promotes; SPEC-02 fails closed. | II, MEDIUM |
| PC-08 | S2 | `SPEC-02:69` defines the lineage as "per-registration `history_truncated: bool`, optional `first_error_height`" (the flag is mandatory) vs `conformance/schemas/chainview.schema.json#/$defs/ChainViewLineage/required = ["registration","updates"]` (the flag is optional, with no default). | A lineage that omits `history_truncated`: the prose requires fail-closed; the schema accepts it and the default is unspecified (possible fail-open). | II, LOW–MEDIUM |
| PC-09 | S6 | `CONFORMANCE.md:70`: "`tools/verify_rc1_gate.py` mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag" vs `CONFORMANCE.md:76`: "The gate accepts `dual-impl` or `chain-tested` maturity on each required non-draft document". | An RC whose documents say `chain-tested`. | II, LOW |
| PC-10 | S6 | `CONFORMANCE.md:76`: "An RC number MUST be positive and have no leading zero" vs `conformance/schemas/independent-verification.schema.json#/$defs/SemverTagStr` (accepts `v1.0.0-rc01`, `-rc0`, `-rc.0`, `-rc9-draft.1`, `-draft.1.rc2`; checked). | Gate and promotion handling of `rc01`/`rc0`/mixed tags (H: S6-H12, L-06). | II (I if the gate code accepts them), LOW–MEDIUM |
| PC-11 | S4 | `SPEC-05:170` resolves a pre-TEA item via an "authenticated pre-TEA `predecessor_chain` suffix walking backwards … down to `L_pre`" and `SPEC-05:162` (new, `D28-FORK-2`): "Split a supplied predecessor chain at the TEA epoch" vs `SPEC-05:172`: "any trailing entries in `predecessor_chain` strictly below `TrustedEpochAnchor` MUST fail closed **`CHAIN_FRAME_INVALID`**". | A cold verifier pinned to a TEA at `L2`, an item in `L1`, and `predecessor_chain = [L1_term]`. | II, MEDIUM |
| PC-12 | S2 | `RUNNERS:347`: "Lists (e.g., `outputs`, `updates`, `opreturns`) are replaced wholesale" vs `RUNNERS:137` / `chainview.schema.json` (`txs[txid].outputs` is a vout-keyed **map**, which RFC 7396 merges recursively). | A trace `chain_patch` of `{"outputs":{"0":{"spent_by_txid":…}}}`. | II, LOW (harness only) |
| PC-13 | S2 | `PROFILE-artifact:53`: cumulative `entries_seen` "MUST satisfy `1 <= entries_seen <= 16,384`" vs `PROFILE-artifact:68`: "A historical cursor has `entries_seen == 0` exactly when registration follows `at_height`". | A historical Tier-2 query with `at_height` below the registration height. | II, LOW |
| PC-14 | S4 | `RUNNERS:190` cites "`SPEC-05:189` same-seq equivocation", but `SPEC-05:189` is the handover vout-layout paragraph; the same-seq rule is at `SPEC-05:204`. | (Editorial: a stale line-number cross-reference inside normative text.) | II, LOW |
| PC-15 | S3 | `schemas/guardian.schema.json#/$defs/GuardianRecord/properties/payload/oneOf/{0,1}/properties/active_policy/properties/keys/properties/{a,b}` = `CompressedPubkey66` ("both canonical keys are single compressed public keys") vs `SPEC-04:96`: "Every `active_policy` MUST compile to `either_of_2(guardian_seal_pk, active_roster.disposer_pk)`" with `SPEC-04:73`: the disposer is "either a single `CompressedPubkey66` or a compact native `P2WSH` `m-of-n` multisig with `2 <= n <= 5`". | An origin whose `disposer_pk` is an m-of-n multisig (as recommended for institutions): every prose-conformant guardian record fails Step 8 (`WIRE_MEMBER`), and every schema-valid one fails the `SPEC-04:96` compile check. No `0x12`/`0x0d`/`0x0e` activation can ever be valid. | II, MEDIUM (fail-closed liveness) |
| PC-16 | S3 | `SPEC-04:179`: "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`" vs `SPEC-04:195`: "BIP-113 `block_times[h_rec] >= T` (… a childhood `0x0c` confirmed before the trigger, even if it matures at or after the trigger, MUST NEVER auto-emancipate …)". | `MTP(h_rec) < T <= MTP(h_promo)`: `ADMIT_AUTONOMOUS` under §4, `GUARDIAN_TRANSFER_PENDING` under §5.1. | II, HIGH if the reference follows §4 (autonomy granted to a childhood recovery target), else LOW |
| PC-17 | S3 | `SPEC-04:259`: "while `awaiting_activation == true` … `0x10` cancellation on `b2_reg` is **strictly denied** (`D20-FIX-05`)" vs `SPEC-04:264`: "`0x10` on `b2_reg` is permitted while `awaiting_activation == true`" (also `:219`, `:256`). A narrow reconciliation is possible: the first denies cancelling the matured *rebind*, the second permits cancelling a pending *recovery*. The text does not say which `0x10` target each refers to. | A `0x10(H_rec)` by the matured `b2_reg` owner against a recovery opened during `awaiting_activation`. | II, MEDIUM–HIGH (whether an autonomous adult can veto a hostile recovery) |
| PC-18 | S3 | `SPEC-01:205` first-failure order puts Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED`: "pairwise distinct 32-byte x-coordinates across all keys within the same `ScriptPolicy`") before Step 10 (`ORIGIN_UNVERIFIED` "on any shared x-coordinate between `disposer_pk` and `arbiter_pk`", `SPEC-01:262`, `SPEC-04:73/96`). `roster_seal` MUST compile to `both_of_2(disposer_pk, arbiter_pk)`, so an overlap always trips 9b.6 first. | An origin/roster with `disposer = 02‖X`, `arbiter = 03‖X`: is the first refusal `CHAIN_SCRIPT_UNSUPPORTED` or `ORIGIN_UNVERIFIED`? | II, LOW (refusal-code determinism) |
| PC-19 | S2 | `PROFILE-artifact:59-61` motivates post-registration header-only bridge pages for long histories and says the bridge "preserves `next_cursor == expected_cursor`". `PROFILE-artifact:68`: "If the cursor precedes the first header, that header MUST be its immediate successor … even with a trusted checkpoint". | Page 1 (update at `h`), page 2 (bridge `h..h+1500`), page 3 starting at the `h+1500` checkpoint: the bridge semantics accept; line 68 refuses page 3 with `TICKET_PROOF_INVALID`. The bridge is unusable, and relaxing it reopens the cross-fork splice of S2-H04. | II, LOW–MEDIUM (liveness; Tier-1 fallback exists) |
| PC-20 | S6 | `RUNNERS:412-413` orders rows by `(suite, section-prefix, emission_index)` ("negative_semantic_fixtures" < "predicate_matches"), while the §7.3 "Normative Sample Output" ("Verified directly against … output") lists the `predicate_matches#…` row before the `negative_semantic_fixtures#…` row. | (Editorial: the sample cannot be a contiguous excerpt of conforming output.) | II, LOW |

**Phase-1 contradiction tally:** 20 lead-verified textual contradictions (PC-01 … PC-20). Their final class and severity are assigned only in Phase 2, after checking which side the reference implementation and the vectors follow.

## 3. Phase-2 verification plan (priority order)

Phase 2 opens `tools/*.py`, `vectors/*.json` and `.github/workflows/*.yml` at `a44447f9`. It first reproduces the pinned baseline: 4,870 canonical rows, 11 suites, `canonical_ndjson_sha256 = 3a42474a…352e`, strict Draft 2020-12 `jsonschema` from the hash-pinned `tools/requirements-ci.txt`. It then tests every hypothesis ID below through public APIs only, with a paired honest control.

| Priority | Hypotheses | Why first |
| --- | --- | --- |
| P0 (possible BLOCKER: false conviction / revocation erasure / bricking) | S4-H01, S4-H02, S4-H03, S4-H04, S4-H07, S4-H05, S4-H13, S1-H07; S2-H01, S2-H02; S5-H01, S5-H02 (+L-01), S5-H04, S5-H06 / S2-H06; S3-H01, S3-H02, S3-H05; PC-16, PC-17 | Each prior would be BLOCKER/HIGH if confirmed |
| P1 (HIGH: auth bypass / forgery / cross-module escalation) | S1-H02, S1-H03, S1-H04, S1-H05, S1-H10; S2-H03, S2-H04, S2-H05, S2-H07; S4-H06, S4-H08, S4-H09, S4-H11, S4-H12; S5-H03, S5-H05 (PC-02), S5-H09, S5-H10, S5-H20 / S6-H14 (all-entrypoint zero-pre-auth); S6-H01, S6-H02, S6-H04, S6-H07 / L-07, S6-H03 | Direct exploit paths |
| P2 (determinism / clean-room divergence) | PC-01 … PC-20; L-03 / S5-H12 (R8.5 DP at 4096/4097); L-04 (session risk class); S1-H08 / PC-04; S2-H08, S2-H09 / PC-06; S3-H03, S3-H04, S3-H07; S6-H10 / PC-09, S6-H12 / PC-10 / L-06, S6-H11 / L-08 | Release-gate determinism across Go/Rust/Python |
| P3 (robustness / DoS / LOW) | L-11 (exception fuzzing of public entrypoints), S2-H11, S2-H14, S4-H24, S3-H24, S5-H13, S5-H14, remaining LOW items | Bounded impact |

Methodological commitments for Phase 2:

1. **Public APIs only.** PoCs call public APIs exclusively (`Tier1Verifier`, `FencedJournal`, `ColdNamecoinObserver`, public `seallink_ref` / `verify_rc1_gate` / `speclint` functions). No `_private()` helper calls and no monkey-patching.
2. **Unmodified tree, strict validation.** Every PoC runs against the unmodified audited tree with strict Draft 2020-12 validation active.
3. **Paired control.** Every Class I/II PoC asserts the defect *and* runs a paired honest/negative control that proves the harness can tell the two apart.
4. **Disposition of every ID.** A hypothesis refuted by code or vectors is recorded as Class III with the exact defending `file:line`. Nothing is left undispositioned.
5. **Severity calibration.** Phase-1 priors are recalibrated against real reachability (who must sign, what must be mined, what is operator-trusted). `0 BLOCKER / 0 HIGH` is an acceptable outcome.

## 4. Lead hypotheses (audit lead, cross-surface)

### L-01 (S5): Recovery cutoff (`fenced_at`, boundary block) is operator-supplied and not bound to the verifier clock / pre-loss tip
- **Anchor:** `spec/SPEC-06-grants-and-delegation.md:223` — "Record `JournalEntry(kind = "recovery")` carrying REQUIRED `fenced_at > 0` … (enforcing monotonic `fenced_at >= prev_fenced_at`) … **`boundary_height`**, and **`boundary_header_time`**"; "If `recovery.boundary_header_time > recovery.fenced_at + 7200` … the attended-recovery wait is already satisfied"; "Any fresh … `seallink-invocation/1` … with **`iat < boundary_header_time`** MUST refuse `INVOKE_REPLAY`".
- **Hypothesis:** Nothing in prose binds `fenced_at` to the durable clock watermark / decision clock, nor requires `boundary_height` to be ≥ the last height observed before the store was lost. After `prior_store_lost`, a recovery written with a stale `fenced_at` (e.g. `1`) and an old confirmed block clears the fence immediately and installs an epoch cutoff older than pre-loss traffic. Pre-loss invocations with `iat >= boundary_header_time` (invocation windows have no maximum length in `schemas/invocation.schema.json#/$defs/Invocation`) then replay with fresh nonce/quota state, and grants with `not_before_height > boundary_height` escape the "quota exhausted after loss" rule.
- **Secure outcome required:** Replays of pre-loss invocations refuse `INVOKE_REPLAY`. Quota-bearing grants usable before the loss stay `QUOTA_EXCEEDED`.
- **Falsification test:** Drive `FencedJournal` through a `prior_store_lost` recovery whose `fenced_at` lies below the clock watermark and whose boundary block is deep. Check whether `append("recovery")` refuses, then replay a pre-loss invocation.
- **Prior:** I/II, MEDIUM if exploitable without operator error, LOW if it is purely an operator-input under-specification. **Confidence:** low–medium.

### L-02 (S5): Overlay discard on unauthenticated requests vs. SL-ARCH-011 "permanently closes upon first validated observation"
- **Anchor:** `spec/SPEC-00-architecture.md:133` vs `spec/SPEC-06-grants-and-delegation.md:210` ("on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations").
- **Hypothesis:** A seal spend first observed in the mempool while serving an unauthenticated request is not persisted. If that spend is later evicted (fee pressure, conflicting RBF), the "permanent" closure promised by SL-ARCH-011 never happens. The design is deliberate (anti closure-poisoning), but the two normative texts read differently.
- **Secure outcome:** Documented tension only. The implementation must at least flush on every *authenticated* observation, including refusals.
- **Falsification test:** Run an authenticated refusal with a mempool-spent seal, then a second request against a chain without the spend. The second request must still refuse from the durable closure.
- **Prior:** II LOW (editorial) / III. **Confidence:** low.

### L-03 (S5): R8.5 canonical DP expansion counter (`MAX_R85_DP_STATES = 4096`) — determinism at the cap
- **Anchor:** `spec/SPEC-06-grants-and-delegation.md:110` (item 4, `D28-FORK-6`): memo key `(i, sorted multiset of descriptors)`, "count exactly one expansion **before** trying any candidate, including the root", "Expanding state 4097 … MUST terminate the search with `GRANT_CHILD_WIDER`", "Neither terminal checks nor cache hits consume budget".
- **Hypothesis:** The verdict near the cap depends on the exact expansion count. Any divergence in descriptor construction (`capped_remaining` "capped at the sum of all remaining classes' demand for that key", candidate-skip on identical descriptor, Pass-2 propagation) between the reference and a literal reading of the prose changes ADMIT vs `GRANT_CHILD_WIDER` for the same grant. Two conforming executors could then disagree on one delegation (split-brain on budget enforcement). Wider budgets (>8 ambiguous classes) must refuse.
- **Secure outcome:** A literal clean-room implementation of item 4 and the reference agree on the verdict for inputs requiring exactly 4096 and 4097 expansions. More than 8 ambiguous classes always refuse.
- **Falsification test:** Re-implement item 4 from prose and diff verdicts and expansion counts against the reference on generated near-cap instances, including permutations of `delegate.groups` (`order-independent` claim).
- **Prior:** II MEDIUM if divergent (determinism across clean-room impls is a release gate), I if the reference is order-dependent. **Confidence:** medium.

### L-04 (S5): Dynamic `verify_session_open` risk class (Class 2 initial → minimum capability class)
- **Anchor:** `spec/SPEC-06-grants-and-delegation.md:186-188` (Step 1 "initial consistent chain observation (Class 2, `5400s`)", Step 4 "compute the minimum risk-class number across all root and leaf capabilities. Bound contracts and unrecognized actions require Class 1. Repeat the chain observation with that class"), `spec/SPEC-02-ledger-and-names.md:192-193`.
- **Hypothesis:** An implementation evaluates only the initial Class-2 observation, or skips the repeat for `op="close"` / issuer-signed close / extend. A session over a Class-1 capability (e.g. `agent/tool`) then opens or extends with `3600 < tip_age <= 5400`.
- **Secure outcome:** `CHAIN_TIP_STALE` for open/extend with any Class-1 capability or bound contract when `tip_age > 3600`.
- **Falsification test:** `verify_session_open` with a Class-1 capability at `tip_age = 4000s`.
- **Prior:** I, MEDIUM. **Confidence:** low.

### L-05 (S6): `dual-impl` vs `dual-impl|chain-tested` gate rule stated two ways
- **Anchor:** `CONFORMANCE.md:70` ("`tools/verify_rc1_gate.py` mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag") vs `CONFORMANCE.md:76` ("The gate accepts `dual-impl` or `chain-tested` maturity on each required non-draft document").
- **Hypothesis:** The two sentences contradict on whether `chain-tested` passes the gate. A clean-room gate following §4 refuses a `chain-tested` RC that the reference gate admits, or the reverse.
- **Prior:** II LOW (editorial; no security impact). **Confidence:** high that the texts differ.

### L-06 (S6): RC-number / draft-tag classification and normalization in `verify_rc1_gate.py`
- **Anchor:** `CONFORMANCE.md:70` ("numeric RC selection `rc.10 > rc9` and failing closed on duplicate RC numbers"), `CONFORMANCE.md:76` ("An RC number MUST be positive and have no leading zero"), `CONFORMANCE.md:90-103` (single-occurrence replacement, reversibility, "Reject escaped equivalents in JSON and any release labels surviving normalization").
- **Hypothesis:** (a) `rc01`, `rc0`, `rc.01`, or both `rc1` and `rc.1` are accepted or mis-ordered. (b) Version substitution uses an unescaped regex (`.` wildcard) or substring matching, so a different label normalizes identically. (c) Tag-kind classification uses substring matching (`"draft" in tag`), letting a release-like tag skip non-draft checks.
- **Secure outcome:** All of these fail closed.
- **Falsification test:** Call `verify_rc1_gate` normalization / tag-parsing public functions on crafted tags and files.
- **Prior:** I, MEDIUM–HIGH if a non-draft check is skippable, otherwise LOW. **Confidence:** low–medium.

### L-07 (S6): SSH attestation key-alias separation beyond Ed25519
- **Anchor:** `CONFORMANCE.md:68`, `CONFORMANCE.md:113` ("cross-key-type aliases such as `ssh-ed25519` vs. `sk-ssh-ed25519@openssh.com` sharing identical underlying cryptographic key material", "`go_signing_pubkey != rust_signing_pubkey`, neither appearing in `ALLOWED_SIGNERS`").
- **Hypothesis:** Distinctness is compared on serialized blobs/strings, so (a) the same P-256 point under `ecdsa-sha2-nistp256` and `sk-ecdsa-sha2-nistp256@openssh.com`, (b) a SEC1-compressed vs uncompressed encoding of one ECDSA point, or (c) non-canonical base64 of one blob lets one key appear as two "distinct" implementers (Go and Rust attestations signed by one party), or lets a release-signing key double as an implementer key.
- **Secure outcome:** The gate fails closed on any alias.
- **Falsification test:** Feed crafted signer files and signatures to the gate's public parsing / separation functions, using `ssh-keygen` to produce genuine signatures.
- **Prior:** I, HIGH if (a)/(b) passes and OpenSSH verifies (it undermines the dual-impl gate), else III. **Confidence:** low–medium.

### L-08 (S6): `conformance/floor.json` and manifest JSON parsing pitfalls (Python `bool ⊂ int`, duplicate keys, NaN)
- **Anchor:** `CONFORMANCE.md:63` ("enforcing closed `conformance/floor.json`"), `CONFORMANCE.md:65` (`total_cases > 0`).
- **Hypothesis:** The floor / manifest parsers accept `true` as `1`, duplicate keys (last wins), `NaN`/`Infinity`, floats such as `4870.0`, or negative values. A downgraded floor or manifest then passes "fail-closed" parsing.
- **Falsification test:** Pass crafted JSON to the gate / runner floor loader.
- **Prior:** I, LOW–MEDIUM. **Confidence:** medium.

### L-09 (S6): Workflow ordering — tag-resident code executed before trusted-main pinning
- **Anchor:** `CONFORMANCE.md:68` ("pin … trusted gate/linter/builder scripts … before verifying any tag or running tag-resident Python").
- **Hypothesis:** A workflow step (`pip install -r` from the tag, `python tools/...` from the tag checkout, `actions/setup-python` cache keyed on tag files) runs attacker-controlled tag content before the trusted gate verifies the tag.
- **Falsification test:** Static review of `.github/workflows/*.yml` step ordering.
- **Prior:** I, HIGH if present. **Confidence:** low.

### L-10 (S2/S6): Cold observer `absent_txids` / `absent_from_utxo` derived from non-structured RPC failures
- **Anchor:** `CONFORMANCE.md:53` ("`absent_txids` (strictly on positive structured RPC `-5`)", "`absent_from_utxo` on simple seals after live mempool recheck / spend-scan exhaustion with dual `gettxout` null", "state-carrying … seals exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY`").
- **Hypothesis:** The adapter maps timeouts, HTTP 5xx, JSON-RPC errors other than `-5`, or a single `gettxout` null to "absent". A spent revocation seal then looks unspent (revocation erasure), or a present tx looks absent.
- **Falsification test:** Drive `nc_rpc_adapter` with a fake RPC transport that returns transient errors.
- **Prior:** I, HIGH if a spend can be hidden, otherwise MEDIUM. **Confidence:** low–medium.

### L-11 (S1/S5, cross-cutting): Unhandled exceptions escape public verifier entrypoints on attacker-controlled input
- **Anchor:** `spec/SPEC-00-architecture.md:50` (SL-ARCH-002: every verification produces the deterministic 3-tuple; "Unknown, unavailable, or unsupported evidence MUST NEVER degrade to Admit"), `spec/SPEC-01-wire-and-crypto.md:203` ("For client data JSON numbers, the absolute decimal exponent MUST be at most 999, including for a zero mantissa"), `spec/SPEC-01-wire-and-crypto.md:209` (Step 2c raw-token numeric classification).
- **Hypothesis:** A pure-Python verifier converts attacker-supplied tokens with `int()`/`float()`/`Decimal`, recursive parsers, or dict lookups before validating them. Examples: a >4300-digit integer inside `clientDataJSON`, which raises `ValueError` under CPython's int-digit limit; a deeply nested CBOR extension map; an unexpected JSON type inside an otherwise schema-valid opaque map (`Invocation.arguments`, `Capability.where`, `Credential.claims`); or a malformed hint inside a bundle. The resulting exception escapes the public API instead of a refusal tuple, crashing the executor (DoS) and breaking the deterministic-verdict contract.
- **Secure outcome:** Always a `(REFUSE, <registered code>)` with zero journal writes.
- **Falsification test:** Mutation-fuzz the public entrypoints (`Tier1Verifier.verify_*`, `admit_and_reserve`, wire pipeline) starting from schema-valid vector inputs, and record any non-refusal exception.
- **Prior:** I, LOW–MEDIUM (availability). **Confidence:** medium.

### L-12 (S6): `canonical_ndjson_sha256` is a pure function of the vector corpus when every row passes
- **Anchor:** `vectors/RUNNERS.md:384-395` (row = `{id, ok, refusal_code, suite, verdict}`), `CONFORMANCE.md:64` ("pass 100% … with byte-identical canonical NDJSON output"), `spec/SPEC-00-architecture.md:119` (`dual-impl` — "verified byte-for-byte identical canonical NDJSON … across at least two independent clean-room implementations").
- **Hypothesis:** An all-passing row carries only the expected verdict and code (`ok: true`). The pinned digest can therefore be recomputed from `vectors/*.json` alone, without executing anything. "Byte-identical NDJSON" proves only that the signer *claims* a 100% pass, not that an independent implementation ran. The guarantee comes entirely from the SSH-signed attestation, and the gate cannot distinguish a vector-echoing stub from a real implementation.
- **Secure outcome:** The documents state this honestly (attestation = claim). Otherwise the `dual-impl` evidence level is overstated.
- **Falsification test:** Derive the NDJSON from vectors alone and compare it with the pinned `canonical_ndjson_sha256 = 3a42474a…352e`.
- **Prior:** II LOW / III (design limitation). **Confidence:** high that the digest is derivable.

## 5. Surface S1: Wire, crypto, typed constraint algebra, `statement-head`, SSRF and FIDO2

_Sub-reader output for surface S1, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S1-H01: A sequence number set to 2^53−1 permanently freezes statement scopes, host trust-root rotation and manifests, even after key rotation, 0x0b or recovery
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:93` "`seq` is a positive monotonic statement sequence number scoped per **`(issuer.name, issuer.registration, statement_kind, subject_scope_key)`**". `:102` "A role MUST advance its own sequence to change the ID." Every Statement variant has `"seq": PositiveUint53` (`schemas/manifest.schema.json:450…688`, max 9007199254740991). `:152` "`manifest.seq` MUST strictly increase (`new > old`), and every retained set's `seq` MUST NOT decrease". `:212` only fixes the *authentication* deadlock: "eliminating permanent custody deadlock after emergency `0x0b(grant)` rotation!"
- **Hypothesis:**
  - **Attack.** Anyone who briefly holds a role-class signer can do this: a stolen `link.grant` key before 0x0b/rotation, a ward's guardian quorum (for `identity-link`), or a buggy client. They sign one statement per target scope with `seq = 9007199254740991`:
    - transport-binding, per endpoint;
    - profile-section, per `section_kind`;
    - identity-link, per `(peer, relation)`;
    - `root-rotate`, per `host_id` on the victim's own hosts.
  - **Persistence.** They push these to relying parties and hosts, which persist role heads at MAX. Heads are keyed by (name, registration, scope, signer_class) with no policy epoch. No clause resets them on `link.grant` rotation, `0x0b(role=grant)`, `CRED_ISSUER_CLOSED` or 0x0c recovery.
  - **Effect.** Afterwards no honest role statement can advance: anything above MAX is unencodable, and anything at or below MAX is `MANIFEST_ROLLBACK`. Device statements freeze too, because the device floor includes the role seq.
  - **`root-rotate`.** This deadlocks on sequence even though authentication was fixed; only the 1008-block admin override remains.
  - **Variant.** A transient `name_owner` holder publishes manifest `seq` or `SetPin.seq` = MAX. After guardian recovery (same registration), every later manifest is `MANIFEST_ROLLBACK` at journaled verifiers.
- **Secure outcome required by spec:** None. As written, the spec mandates `MANIFEST_ROLLBACK` forever, which is the defect. A safe rule would scope watermarks to the signing-policy epoch, or discard heads authored by a policy later closed by 0x0b or `CRED_ISSUER_CLOSED`.
- **Falsification test (Phase 2):**
  - With a journal, run `verify_statement` on a `link.grant`-signed transport-binding with seq = MAX; expect PASS and a head is written.
  - Apply an owner-authored `link.grant` rotation, and separately a confirmed `0x0b(grant)`.
  - Verify the new key's statements for the same scope:
    - seq 1 → expect `MANIFEST_ROLLBACK`;
    - seq MAX with a different ID → expect `MANIFEST_ROLLBACK`;
    - seq 2^53 → expect `WIRE_MEMBER`/`WIRE_NUMBER`.
  - Repeat for `root-rotate` with `local_host_id` set, for a device statement in the same scope, and for a manifest-head at MAX.
- **Prior:** II; HIGH. This is an irreversible DoS of identity bindings, including host trust-root rotation, that outlives the compromise window. One signature per scope is enough.
- **Phase-1 confidence:** medium-high

#### S1-H02: Per-kind signer restrictions exist only in prose; the registries authorize role/type pairs the prose forbids
- **Anchor:**
  - Registries: `registry/object-types.json:109` (statement) `"signer_roles": ["grant", "device", "receipt", "guardian_quorum"]`. `registry/key-roles.json:235` (receipt) `"allowed_operations": ["seallink-receipt/1", "seallink-migration/1", "seallink-statement/1"]`. `registry/object-types.json:395/406/417` give log records `["notary","release","cred"]`.
  - Prose: `spec/SPEC-03-identity-and-custody.md:106` "otherwise verification enters the `"role"` branch (`link.grant`, `expected_policy`, `service.receipt_key`, or `guardian_approvals[]`)". `:115` "| `"transport-binding"` | `link.grant` OR `sets.devices` (local own host ONLY)". `:120` (migration-accept) "NEVER device key or `link.grant`".
- **Hypothesis:** Suppose a verifier derives the expected policy as "any role in `signer_roles`", or tries `link.grant` and then falls back to `service.receipt_key` in the generic role branch. It would then accept:
  - (a) transport-binding, identity-link or profile-section signed by the issuer's hot `service.receipt_key`. `PROFILE-mail-v1.md:41` lets a provider's TLS SPKI pin come from a transport-binding statement, so stealing a receipt key leads to TLS MITM.
  - (b) migration-accept or migration-fence signed by `link.grant`.
  - (c) `root-rotate`/`root-cancel` signed by the receipt key or `link.cred`. The schema only forces a bip340 SignatureSet.
  - (d) `seallink-log-reinstatement/1` with `payload.role:"release"` signed by the same issuer's `link.notary`. That is a cross-role reinstatement, i.e. erasing the revocation of a release.
- **Secure outcome required by spec:**
  - (a) and (c): `WIRE_SIGNATURE`, because the policy is not `link.grant`.
  - (b): `SERVICE_MIGRATION_INVALID` or `WIRE_SIGNATURE`.
  - (d): refuse, because the signer must be `link.<payload.role>` at the record's evaluation height.
  - In all cases, no statement-head or log-head writes.
- **Falsification test (Phase 2):** Run the four vectors above. A bug shows up as ADMIT or as a head write.
- **Prior:** I, with a II root cause (the registries cannot express kind-level restrictions); HIGH. A hot key escalates to identity/TLS bindings, and revocations can be erased.
- **Phase-1 confidence:** medium

#### S1-H03: The set-entry Merkle proof carries its own `leaf_digest` and `root`, which an implementation might trust
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:86` "starting from `cur = L` … requiring final `cur == head.merkle_root`". `:87` "Merkle inclusion of `H_tag(entry.type, JCS(entry))` in `head.merkle_root`". `schemas/common.schema.json:922-928` (`SetEntryMerkleProof` requires `leaf_digest` and `root`).
- **Hypothesis:** An implementation might fold from `proof.leaf_digest` instead of recomputing the leaf from the entry, or compare the fold result to `proof.root` instead of `head.merkle_root` (which is pinned by `content_addr(head) == manifest.sets[kind].sha256`). Either way it accepts an attacker-written entry (attacker key) paired with an honest leaf's path. The consequences:
  - forged `AuthEntry` → log in to foreign services as the victim;
  - forged `DeviceEntry` → L2 owner commands;
  - forged `MemberEntry` (D=34) → escalation to `member_class` recipient;
  - forged `CertEntry` → forged active statements.
  Related cases: proofs of the wrong depth; a device leaf presented in an auth slot; `entry.owner`/`network` differing from the head's.
- **Secure outcome required by spec:** `AUTH_KEY_UNPINNED` (auth-challenge/upgrade, named recipient), `MANIFEST_MISMATCH` (`verify_set_entry`, owner-command, statement device path), or `DEVICE_UNAUTHORIZED`, depending on context. Zero writes.
- **Falsification test (Phase 2):** Expect refusal for each; any PASS is a bug.
  1. Forged entry plus honest path, with `proof.leaf_digest` = the honest leaf and `proof.root` = `head.merkle_root`.
  2. A self-consistent attacker tree where `proof.root` differs from `head.merkle_root`.
  3. An auth proof with 15 or 17 steps.
  4. A `DeviceEntry` presented as an `AuthEntry`.
- **Prior:** I; HIGH if present (key forgery).
- **Phase-1 confidence:** low-medium

#### S1-H04: One secret satisfies two threshold seats through key aliases (Ed25519 mixed-order or ±A; P-256 02X/03X)
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:125` "MUST have **pairwise-distinct canonical point identity**". `:63` "rejecting the identity, all 8 pure small-order points, AND all mixed-order `A + T_i` torsion aliases; rejected with `WIRE_KEY`". `:249` "even if unused in the current signature subset and strictly BEFORE Step 9b.4 signature verification".
- **Hypothesis:**
  - **Aliases.** `A` and `A+T8`, `A` and `−A`, and `02‖X` and `03‖X` are distinct hex strings controlled by one secret.
  - **Weak checks.** Library "verify_strict" functions typically reject small-order keys but not mixed-order ones. Some implementations also compare keys as strings, or skip WIRE_KEY for nested or unused keys such as `grant.recipient.threshold.pks`.
  - **Exploit.** A malicious member of a `recipient.mode="group"` (or a device/auth threshold policy) enrolls two aliased keys and controls two seats. For `A+T`, the signer grinds nonces until `k ≡ 0 (mod 8)` (about 8 tries), so the cofactorless equation holds with a prime-order R.
- **Secure outcome required by spec:** `WIRE_KEY` for mixed-order, small-order or non-canonical keys (y ≥ p); `WIRE_SIGNATURE` for duplicate y- or x-coordinates. This must happen before any domain logic.
- **Falsification test (Phase 2):** Expect refusal for each policy below; ADMIT is a threshold bypass.
  - `[A, A+T8]` and `[A, −A]` under ed25519, ssh-ed25519 and fido2-eddsa;
  - `[02X, 03X]` under p256 and fido2-es256;
  - a 2-of-2 invocation signed with one secret.
- **Prior:** I; HIGH if present.
- **Phase-1 confidence:** low-medium

#### S1-H05: Step 9b.4 only checks that embedded envelopes are self-consistent; binding to the right role and height is the only real authorization (tickets, MigrationExportBundle)
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:252` "Step 9b.4 MUST verify signatures on the outer envelope and recursively on all embedded envelopes of `seallink-ticket/1`" and "verify cryptographic self-consistency of every signature". `:128` "Every verifier MUST independently derive the **expected signing policy**".
- **Hypothesis:**
  - (i) **Tickets.** A ticket can embed a `ReleaseRecord`, `NotaryAct`, `LogCheckpoint` or `LogStateRecord` whose `signatures.policy` is the attacker's own key, and it passes 9b.4. If the ticket verifier treats "wire OK" as authorization, a forged release is accepted. If it binds to the *current* `link.<role>` instead of the policy at the anchor or introduction height, honest releases are refused after a routine rotation.
  - (ii) **Export bundles.** `MigrationExportBundle` is not a registered type: it has no `type`, so Step 6 would refuse it with `WIRE_TYPE`. How 9b.4 "recursively" reaches its `fencing_statement`, `holder_assent` and `dest_accept_stmt` is undefined. Implementations may skip those signatures or disagree on `WIRE_SIGNATURE` vs `SERVICE_MIGRATION_INVALID`.
  - (iii) **Two sources.** `RUNNERS.md:277` also accepts `holder_assent` and `dest_accept_stmt` as separate runner inputs, so the same proof can come from two places.
- **Secure outcome required by spec:** Forged embedded envelopes are refused before any effect; an honest release from before a rotation passes using the policy at its anchor height.
- **Falsification test (Phase 2):**
  - A ticket with a self-consistent release signed by `K_attacker` → expect refusal.
  - An honest release signed by a rotated-out K1 (no 0x0b) and anchored before the rotation → expect PASS.
  - A tampered `holder_assent` signature inside the bundle in activate mode → expect refusal.
  - A bundle-level `holder_assent` that differs from the runner-level one → expect deterministic refusal.
- **Prior:** I; HIGH if forged releases are admitted, MEDIUM for refusal-code divergence.
- **Phase-1 confidence:** low-medium

#### S1-H06: Signing a raw digest turns reused or agent-held keys into cross-protocol signing oracles (ssh-agent forwarding, NIP-07 `signSchnorr`)
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:64` "Directly compatible with stock OpenSSH `ssh-keygen -Y sign -n seallink-v1` over the raw 32-byte `digest`." `:100` "`"declared"` denotes a local-policy interactive key permitting `ceiling == 2`." `registry/key-roles.json:90` lists "OpenSSH ssh-agent" as auth-key custody. `spec/SPEC-03-identity-and-custody.md:57` "a key explicitly named in `recipient.mode = "key"` or `"group"` acts under that grant's explicit key/group pin".
- **Hypothesis:**
  - (a) **ssh-agent forwarding.** With agent forwarding, a compromised SSH server can send `SSH2_AGENTC_SIGN_REQUEST` over the 103-byte `SSHSIG‖…‖SHA512(digest)` preimage. That yields a valid `ssh-ed25519` signature on any SealLink digest. An agent-held key enrolled in `sets.devices` with `presence:"declared"` and `ceiling:2` therefore lets the attacker forge L2 owner commands (`policy-apply`, `approve-pii-disclosure`, `keyholder-halt`), as well as auth challenges and invocations.
  - (b) **Nostr extensions.** NIP-07 extensions that expose `signSchnorr(32 bytes)` for a nostr key named as a grant recipient let a website forge invocations.
  - (c) **Wallets.** Ed25519 wallet `signMessage` APIs do the same for reused `ed25519` keys.
  - **Gap.** The "No blind digest signing" rule (SPEC-01:268) binds only SealLink signing services.
- **Secure outcome required by spec:** The signatures are valid, so the spec requires acceptance; that is the design gap. Possible fixes: require FIDO2 UP for L2, or forbid `presence:"declared"` keys held in an agent.
- **Falsification test (Phase 2):** Enroll an ssh-ed25519 device (declared, ceiling 2). Produce a signature via a raw agent sign request (not `ssh-keygen -Y`) over the SSHSIG preimage of a `policy-apply` digest. `verify_owner_command` returning PASS confirms the oracle path.
- **Prior:** II; MEDIUM-HIGH. A common deployment path leads to takeover of the L2 control plane.
- **Phase-1 confidence:** medium

#### S1-H07: Fraud Mode 2b compares signature-inclusive `content_addr`, so a re-signed copy of an identical revocation convicts an honest log
- **Anchor:** `spec/SPEC-05-contracts-and-credentials.md:227` (2b) "with `rec_b.state_seq <= revocation.state_seq` and `content_addr(rec_b) != content_addr(revocation)`". `spec/SPEC-01-wire-and-crypto.md:269` "re-signing the same payload with fresh randomness or a different valid subset of an `m-of-n` `SignatureSet` never produces a new grant ID" (the `id` excludes signatures; `content_addr` includes them).
- **Hypothesis:** Take an `rec_b` with the same payload, same `id` and same `state_seq` as the revocation, but a different signature: BIP-340 aux randomness on a retry, or a different m-of-n subset collected by a co-signer. Mode 2b calls it "stale/substituted". A log that stored the re-signed copy in `denials_root` while its batch carried the first copy is then proven "fraudulent". That writes a durable `LOG_COMPROMISED` closure, causing mass false refusals of releases, credentials and notary acts.
- **Secure outcome required by spec:** No conviction when `id(rec_b) == id(revocation)`; refuse the proof with zero writes.
- **Falsification test (Phase 2):** Make two signed forms of one LogRevocation. Put `0x02‖content_addr(form1)` in cp_a's batch and form2 in cp_b's SMT, then submit Mode 2b. Check the verdict and whether a closure is written.
- **Prior:** II; HIGH (false conviction), but low likelihood: it needs operator-side double submission.
- **Phase-1 confidence:** low-medium

#### S1-H08: Republishing the devices set (or a legacy `devices_set_head_seq = 0`) resets device watermarks, so older device-signed statements can be replayed
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:102` "A newer authenticated set starts a fresh device watermark. Never revert to an older set. The device floor is the maximum of the same-set device and role sequences, treating absent heads as zero." Also `devices_set_head_seq` "(legacy default 0)".
- **Hypothesis:**
  - **Routine reset.** Any republication of the devices set, such as enrolling a new phone, resets the device watermark. Previously superseded statements signed by still-enrolled devices, and still inside `[not_before, not_after)`, become acceptable again if their seq is at least the role head.
  - **Exploit.** A relay or MITM replays them on the owner's own hosts, rolling back transport-binding, identity-link, profile-section or config-section state.
  - **Legacy heads.** Heads with no `devices_set_head_seq` offer no device rollback protection at all, since every real set seq is at least 1.
  - **Conflict.** SPEC-06:218 states the opposite, stricter rule; see contradiction C-2.
- **Secure outcome required by spec:** Conflicting: per SPEC-03, ADMIT (the gap); per SPEC-06, `MANIFEST_ROLLBACK`.
- **Falsification test (Phase 2):** Journal device head {set 4, seq 7, id B}. Current devices set seq 5 still contains signer Y. Present a Y-signed statement with seq 5 (id A, valid window). Repeat with a legacy head.
- **Prior:** II; MEDIUM.
- **Phase-1 confidence:** medium-high

#### S1-H09: Recovery after a lost store has no cutoff for statements, so statements roll back and root-cancel markers are lost
- **Anchor:** `spec/SPEC-06-grants-and-delegation.md:224` "Any **fresh (non-cached-terminal)** `seallink-invocation/1`, `seallink-session-open/1`, or `seallink-owner-command/1` with **`iat < boundary_header_time`** MUST refuse **`INVOKE_REPLAY`**". Statements are not listed. `:223` "A lost prior store MUST set `prior_store_lost: true`". `spec/SPEC-03-identity-and-custody.md:212` "durably recording a `statement-head` cancel marker for `(host_id, override_id)` that permanently blocks activation even after `effective_height`".
- **Hypothesis:** After `JOURNAL_LOST` and recovery:
  - (a) Any superseded statement still inside its validity window is accepted again.
  - (b) A cancelled admin override can activate at `effective_height` if its pending record lives outside the journal. Someone with local admin write access can force the lost-store condition.
- **Secure outcome required by spec:** The spec is silent. Safe behavior would refuse statements with `not_before < boundary_header_time` (or require fresh CertEntryProofs), and store cancel markers together with the override record.
- **Falsification test (Phase 2):** Head at seq 7; recover with `prior_store_lost: true`; present seq 5 and expect refusal. Then the override scenario: pending override, root-cancel, journal loss, recovery, reach `effective_height`; check whether the override activates.
- **Prior:** II; MEDIUM.
- **Phase-1 confidence:** medium

#### S1-H10: Contract machine clauses: an unlisted clause carrying `machine_terms` can authorize grants, and empty `machine_clause_indices` may count as satisfied
- **Anchor:** `spec/SPEC-05-contracts-and-credentials.md:36`:
  - "Every clause index carrying machine-enforced terms MUST be listed in strictly ascending order in `machine_clause_indices[]`".
  - "(a) every capability in `grant.capabilities[]` is authorized by at least one disclosed clause `i` whose `machine_terms.capabilities[]` contains a capability narrowed by the grant capability (`SL-WIRE-017`)".
  - "Prose-only clauses outside `machine_clause_indices[]` MAY remain undisclosed to the executor."

  `schemas/contract.schema.json:37/93`: `machine_clause_indices` is optional.
- **Hypothesis:**
  - (i) Rule (a) does not require `i ∈ machine_clause_indices`, and no refusal or code is defined for a *disclosed* unlisted clause that has `machine_terms`. A presenter discloses a broad "appendix" clause j and gets authority the listed clauses do not grant.
  - (ii) If `machine_clause_indices` is omitted or empty, a loop of the form "for i in indices: check" passes vacuously and rule (a) is skipped.
  - (iii) Quotas apply per grant: N grants under one contract each receive the full clause ceiling.
- **Secure outcome required by spec:** `CONTRACT_TERMS_MISMATCH` for (i) and (ii).
- **Falsification test (Phase 2):**
  - Listed clause 0 is mail/read with `folder eq "A"`; unlisted disclosed clause 1 is mail/read with `where {}`; the grant asks for `folder eq "B"` → expect `CONTRACT_TERMS_MISMATCH`.
  - A contract with no indices and any grant → expect `CONTRACT_TERMS_MISMATCH`.
- **Prior:** I/II; MEDIUM. This escapes the contract's machine terms (SL-ARCH-004/005).
- **Phase-1 confidence:** low-medium

#### S1-H11: Gaps in what SL-IDEN-003 disjointness covers: transport-binding nostr keys, threshold subsets for |R|≥9, context pollution
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:43`:
  - "the combined `nostr` key set (direct 64-hex string, ALL `nostr.names.*` values, and ALL `nostr.relays` map keys";
  - "(all subsets of size `2..|R|-1` when `|R| <= 8`, and all size-`2` and size-`(|R|-1)` subsets for all `|R| >= 9`, up to `ThresholdPolicy` max `32`)";
  - "verifiers deterministically enforce disjointness across every key observable on-chain and every key disclosed in the current verification context".

  `:40` "SHOULD publish Nostr transport keys via `seallink-card/1` or `seallink-statement/1` (`transport-binding`) rather than inside the 520-byte name value".
- **Hypothesis:**
  - (a) The spec steers actors to publish Nostr keys in places outside the disjointness set. A hot Nostr key equal to `link.grant` or an auth key goes undetected, and S1-H06 turns that into forgery.
  - (b) A dormant `{"p":H}` over a 3-to-(|R|−2) subset of a set with 9 or more keys is never enumerated, so cross-role key reuse stays hidden. Example: rotating `notary` after a compromise leaves the same key live as `grant`.
  - (c) An implementation might add *every* `signatures.policy` it sees in the verification context (arbiter termination, counterparty assent) before checking that it hashes to the victim's own pin. A counterparty can then inject the victim's public `link.grant` key and trigger `NAME_VALUE_INVALID` against the victim.
- **Secure outcome required by spec:** (a) and (b): the spec is silent (gap). (c): no `NAME_VALUE_INVALID` against the victim.
- **Falsification test (Phase 2):**
  - (a) `link.grant = k` plus a transport-binding (nostr, bip340, `key_hex = k`); observe that it is admitted.
  - (b) A crafted 9-key set with a pin over a 2-of-3 subset.
  - (c) An injected foreign policy; check the victim is not refused.
- **Prior:** II for (a) and (b), I for (c); MEDIUM.
- **Phase-1 confidence:** medium

#### S1-H12: Local-profile typing can widen authority: declared `arg_types` disagree with `args_schema`, and the registry and prose disagree on what "schema-typed" means
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:185` "For other actions, use the local profile and validate its `args_schema` … An absent type is unknown." `:187` narrowing "permitted ONLY when the constrained argument `k` has declared schema type `"string"` (in `registry/actions.json` `arg_types` or local action profile `arg_types`". `:177` "`v` is a schema-typed non-negative `uint53` integer …". `registry/constraints.json:12` (`match_rule` uses runtime `isinstance(arg, int)`).
- **Hypothesis:**
  - **Mismatch.** Narrowing trusts the *declared* type, while matching uses the *runtime* value type. Nothing requires a local profile's declared type to agree with its args_schema.
  - **Example.** A profile declares `path: "string"` but its schema allows `["string","integer"]`. A parent `prefix("5")` is then "narrowed" by a child `eq("5")`. An invocation with `path: 5` (an integer) matches the child through uint53↔uint64_str coercion but would never match the parent, so authority widens (SL-ARCH-005).
  - **Unknown types.** Registry and prose also disagree on matching `eq("5")` against an integer argument of unknown type.
- **Secure outcome required by spec:** `GRANT_CHILD_WIDER`, or refuse the inconsistent profile at load time.
- **Falsification test (Phase 2):** Run the vector above, and also two sibling capabilities each narrowing one template capability at full `max`; the combined debit must not exceed the template's `max`.
- **Prior:** II; MEDIUM (local profiles only).
- **Phase-1 confidence:** low-medium

#### S1-H13: `not_in` deny-lists and `suffix` checks can be bypassed with equivalent spellings the predicates don't normalize
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:21` "No Unicode normalization is performed; string equality is exact code-point equality." `registry/actions.json` mail/send allows `"to": ["eq","in","not_in","suffix","hash_eq"]`. `schemas/profile-mail.schema.json:13`: the `SingleAddrSpec` local part allows `A-Z`, `%`, `+`.
- **Hypothesis:** Predicates are exact, but MTAs and IMAP servers resolve aliases.
  - `not_in(["ceo@corp.com"])` is bypassed by `CEO@corp.com`, `ceo+x@corp.com`, or the percent-hack `ceo%corp.com@relay.corp.com`.
  - `suffix("corp.com")` admits `x@evilcorp.com`.
  - For mail/list `folder` (unlike mail/read, there is no server-side equality check), `not_in(["INBOX"])` is bypassed by `inbox` (RFC 3501 treats INBOX case-insensitively), or by NFC/NFD and invisible-character variants.
- **Secure outcome required by spec:** The spec requires ADMIT (design gap). A fix would canonicalize the value, or disallow `not_in` on arguments that have aliases.
- **Falsification test (Phase 2):** Send the variants. Confirm the verifier admits them and the executor resolves them to the denied mailbox or folder.
- **Prior:** II; MEDIUM.
- **Phase-1 confidence:** medium

#### S1-H14: A reorg drops the per-set `seq` watermarks, so removed set entries come back
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:152` "On confirmed updates while `anchoring_txid` remains on the active chain: … every retained set's `seq` MUST NOT decrease". `:154` "…adopts the highest confirmed manifest on the new active chain while **unconditionally enforcing AND monotonically carrying forward** all recorded `removed_sets` removal marks". `:102` "Never revert to an older set."
- **Hypothesis:** Only whole-set removal marks survive a reorg. Suppose a compromised device or auth entry was removed by republishing the set, without spending its seal. During the reorg window it is accepted again for owner commands and auth challenges. Meanwhile statement-head's "never revert" rule locks out all device statements.
- **Secure outcome required by spec:** Either carry per-set `seq` forward (`MANIFEST_ROLLBACK`), or state that seal spend is the only revocation path. The current text admits the old entry.
- **Falsification test (Phase 2):** Orphan the anchoring tx of the devices-set update (seq N+1), then submit an owner command signed with a key present only in set N.
- **Prior:** II; MEDIUM-LOW.
- **Phase-1 confidence:** medium

#### S1-H15: Opaque and unknown URI schemes in transports and links (SSRF, OS URL handlers)
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:203` "Apply the registry's private host restrictions to opaque schemes as well." `:241` (4) "otherwise requires strict RFC 3986 opaque `<scheme>:<opaque>` syntax without `@` …". `registry/locator-schemes.json:97` (a denylist) and `:13` (`display_only_exception`).
- **Hypothesis:**
  - (a) There is no algorithm for locating a "host" inside `<scheme>:<opaque>`. Implementations will disagree on `custom:127.0.0.1:6379`, `custom:10.0.0.5/x`, `custom:localhost`, `custom:metadata.google.internal`, `custom:0x7f000001` and `custom:[::1]` in `Card.transports[].address` and transport-binding endpoints. Clients that dial these addresses become SSRF vectors.
  - (b) The denylist admits dangerous OS-handler schemes (`ms-msdt:`, `search-ms:`, `ms-officecmd:`, `jar:`, `intent:`) in `card.links`, which users click by design.
- **Secure outcome required by spec:** `WIRE_STRING` for private-host opaque forms, under a deterministic rule; links should use an allowlist.
- **Falsification test (Phase 2):** Run the strings above through Step 9b.2.
- **Prior:** II; MEDIUM-LOW.
- **Phase-1 confidence:** medium

#### S1-H16: SSRF controls at fetch time
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:172` "pin the validated socket IP against DNS rebinding, obey `well_known_max_redirects = 0` on Channel 2 `.well-known` fetches". `registry/locator-schemes.json:38` `"max_redirects": 3`. `spec/SPEC-01-wire-and-crypto.md:203` "For authority paths, reject encoded slash, backslash and NUL in either hex case before checking dot segments."
- **Hypothesis:** Class-I checks:
  - (a) A redirect (3xx) from `mirror_endpoints`, avatar or blossom fetches to `https://10.0.0.1/`, `https://[::ffff:127.0.0.1]/`, or across schemes.
  - (b) DNS rebinding between validation and connect.
  - (c) Any redirect on the `.well-known` channel.
  - (d) Encodings the new rule doesn't cover: `%252e%252e`, `%252f`, overlong `%c0%ae`.
  - (e) Public-range cloud metadata IPs missing from the block tables (e.g. Azure WireServer `168.63.129.16`).
- **Secure outcome required by spec:** Refuse the fetch; `WIRE_STRING` for the encoded `%2f`, `%5c`, `%00` forms.
- **Falsification test (Phase 2):** Point mirror endpoints, avatar locators and blossom URIs at test servers that redirect or rebind as above; check each fetch is refused.
- **Prior:** I; MEDIUM if present (TLS-only fetching limits impact).
- **Phase-1 confidence:** low

#### S1-H17: One bad historical name value poisons a name forever (case-fold alias key or non-canonical JSON)
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:44` "superseded historical owner-authored values enforce **`<= 520` B + valid UTF-8/Restricted JCS + duplicate-key / case-fold reserved-alias rejection** (so e.g. `{"Link":1}` refuses `WIRE_DUPLICATE` across ALL updates".
- **Hypothesis:** A single owner-authored update containing an alias key or a non-Restricted-JCS value bricks resolution forever. This includes typical pre-SealLink Namecoin values with whitespace, floats or null. Neither a clean superseding update, 0x0b, nor recovery on the same registration fixes it. A one-tx transient key holder can brick an identity this way, and legacy names are unusable. If an implementation also applies the check to inert updates (registrar FIRSTUPDATE, SIGHASH_NONE-malleated), third parties can brick names too.
- **Secure outcome required by spec:** As written, permanent `WIRE_*` for owner-authored values; inert updates must be ignored.
- **Falsification test (Phase 2):** History of an owner-authored `{"Link":1}` followed by a clean value; then an inert alias update.
- **Prior:** II (design), I for the inert-update case; MEDIUM-LOW.
- **Phase-1 confidence:** medium

#### S1-H18: Gaps in canonicalizing transport-binding `subject_scope_key`
- **Anchor:** `spec/SPEC-03-identity-and-custody.md:95` "so equivalent endpoint spellings share one anti-rollback `statement-head` watermark".
- **Hypothesis:** These equivalent endpoints still produce distinct scope keys:
  - `nostr:npub1…` vs `nostr:nprofile1…`;
  - `User@host` vs `user@host`;
  - `https://h/?` vs `https://h`;
  - `matrix:u/a:h` vs `…?action=chat`.

  An old binding under another spelling keeps its own watermark until `not_after`, and implementations can disagree on the scope key.
- **Secure outcome required by spec:** Same scope key, so the older seq is refused with `MANIFEST_ROLLBACK`.
- **Falsification test (Phase 2):** Verify two statements for variant spellings and compare the heads written.
- **Prior:** II; LOW-MEDIUM.
- **Phase-1 confidence:** medium

#### S1-H19: mail/list `snapshot_id` is not bound to the grant or its `where` arguments
- **Anchor:** `profiles/PROFILE-mail-v1.md:94` "establishes a provider-local immutable snapshot (`snapshot_id`, TTL `<= 300s`, frozen to matching messages …)". `spec/SPEC-06-grants-and-delegation.md:65` "The executor MUST derive effect parameters strictly from `payload.arguments`".
- **Hypothesis:** A snapshot created under a broad grant G1 (which is then revoked, and only G1's seal is checked on G1's pages) is paged through a narrow grant G2 that passes a permitted `folder`, leaking G1's scope within the 300 s TTL.
- **Secure outcome required by spec:** `INVOKE_CONSTRAINT_FAILED` unless the snapshot belongs to the same grant and arguments.
- **Falsification test (Phase 2):** The cross-grant paging scenario above.
- **Prior:** I/II; MEDIUM-LOW (overlaps the mail-profile surface).
- **Phase-1 confidence:** low

#### S1-H20: FIDO2 `localhost` / `*.localhost` acceptance contradicts SPEC-01's own draft.28 rule
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:93`, `:203`, and `schemas/common.schema.json:87` (see C-1 and C-3 below).
- **Hypothesis:** A verifier built from §4.1 and the schema accepts `https://localhost[:p]` origins and `app.localhost` rp_ids without the dev flag. A local process can obtain assertions for those rp_ids; this matters where `eff_rp` is unconfigured (auth-challenge derived from `service_id`).
- **Secure outcome required by spec:** Per `:203`, refuse without `allow_localhost_fido2`. The refusal code is unspecified (`AUTH_CHALLENGE_INVALID` vs `WIRE_SIGNATURE`).
- **Falsification test (Phase 2):** The C-1 and C-3 inputs.
- **Prior:** II; LOW.
- **Phase-1 confidence:** high (textual)

#### S1-H21: CBOR and clientDataJSON parsing edges where FIDO2 verifiers can split
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:84` (CBOR rules; "canonical `NaN` MUST be exact 2-byte `f9 7e 00`"), `:87` (I-JSON numbers), `:90` "`clientData.crossOrigin` MUST NOT be `true` (if present, MUST be `false`)", `:203` "absolute decimal exponent MUST be at most 999, including for a zero mantissa".
- **Hypothesis:**
  - **Unspecified CBOR cases:** invalid UTF-8 in text strings (major type 3) within the ED map; simple values other than true/false; tags other than 2/3.
  - **Number edges:** `9007199254740991.4999999999999999`, `0e1000` and `1e-320` in clientDataJSON; float64-based parsers admit out-of-range values.
  - **crossOrigin:** `0` or `"false"` (truthiness checks).
  - **Effect:** The same assertion is valid at one verifier and `WIRE_SIGNATURE` at another.
- **Secure outcome required by spec:** Deterministic refusal (as the text reads for the listed cases).
- **Falsification test (Phase 2):** The listed vectors run through the FIDO2 wire checks.
- **Prior:** I/II; LOW.
- **Phase-1 confidence:** low

#### S1-H22: JCS ordering and the depth pre-scan can diverge on user-keyed maps
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:22` "object keys sorted by UTF-16 code units". `:210` "Scan container delimiters … outside double-quoted JSON strings".
- **Hypothesis:**
  - **Key order.** Some maps allow arbitrary Unicode keys: `Capability.where` for local actions, `Credential.claims`, `ArtifactIdentity.params`, `nostr.names`. If keys mix supplementary-plane characters with U+E000–U+FFFF, UTF-16 order and UTF-8 order differ. The same applies to `in`/`not_in` operand arrays. Result: verifiers split on `WIRE_NOT_CANONICAL`/`WIRE_CONSTRAINT`, or two IDs exist for one logical object.
  - **Depth pre-scan.** A depth bomb placed after `"\\"` can mislead a naive scanner, risking stack exhaustion or wrong refusal codes.
- **Secure outcome required by spec:** RFC 8785 ordering; `WIRE_SIZE` for depth greater than 16.
- **Falsification test (Phase 2):** `where` keys `"\uFF61"` and `"\U0001F600"` in both orders; the depth bomb.
- **Prior:** I; LOW.
- **Phase-1 confidence:** low

#### S1-H23: Untyped ClauseObject mode returns ambiguous refusal codes
- **Anchor:** `spec/SPEC-01-wire-and-crypto.md:201` "LF is permitted only in its `text` member. Apply the full closed schema at Step 8, including for objects with unknown members. This mode does not bypass typed envelope validation." versus `:21` "(… when neither `"type"` nor `"payload"` is present and keys are a subset of `{"text", "title", "machine_terms"}`" and `vectors/RUNNERS.md:210` "bypassing envelope Steps 6–7".
- **Hypothesis:**
  - `{"text":"a\nb","zzz":"c"}`: SL-WIRE-005 and RUNNERS give `WIRE_STRING`; line 201 reads as `WIRE_MEMBER`.
  - A typed object submitted with `allow_untyped`: RUNNERS gives `WIRE_MEMBER`; line 201 can be read as running full typed validation (PASS).
  - The order of the 65,536-byte `WIRE_SIZE` check relative to Steps 2–3 is undefined.
- **Secure outcome required by spec:** Deterministic codes; typed objects are never accepted as clauses.
- **Falsification test (Phase 2):** Run the three cases above through `raw_wire` with `allow_untyped: true` and compare refusal codes.
- **Prior:** II; LOW.
- **Phase-1 confidence:** low-medium

### Clean-room contradictions confirmed from documents alone

**C-1 — Does an `https://localhost` FIDO2 origin need the dev flag?**
- **Permitted without the flag (http-only gating):**
  - `spec/SPEC-01-wire-and-crypto.md:93`: "(and for `rp_id == "localhost"`, ONLY exact host `localhost` — `https://localhost[:<1..65535>]`, or `http://localhost[:<1..65535>]` **strictly** when the sole canonical non-production local-dev flag `allow_localhost_fido2` is enabled, forbidding subdomains like `http://evil.localhost`)". The same paragraph says "preventing plaintext HTTP downgrade on bare `localhost` or `localhost:8443` pins".
  - `spec/SPEC-03-identity-and-custody.md:190`: "first attempt to parse `service_id` as a web origin (`https://host[:port][/path]`, `http://localhost[:port][/path]` strictly when `allow_localhost_fido2` is enabled, or bare `host[:port]`".
  - `vectors/RUNNERS.md:85`: the default `false` "(forbids `http://localhost[:port]` FIDO2 origins unless explicitly enabled …".
- **Forbidden without the flag:** `spec/SPEC-01-wire-and-crypto.md:203`: "Localhost WebAuthn origins require the explicit development flag even over HTTPS."
- **Divergent input:** `verify_auth_challenge` with `auth_alg:"fido2-es256"`, `rp_id:"localhost"`, `service_id:"https://localhost:8443"`, `clientData.origin "https://localhost:8443"`, `allow_localhost_fido2=false`, no `expected_rp_id`/`expected_hosts`. §4.1 + SPEC-03 §5(8) give PASS; line 203 gives a refusal with an unspecified code. The same split occurs for `verify_owner_command` with a bare `localhost:8443` pin.

**C-2 — Statement-head device floor and role bound (SPEC-03 vs SPEC-06).**
- **SPEC-03:** `spec/SPEC-03-identity-and-custody.md:102`: "A newer authenticated set starts a fresh device watermark. Never revert to an older set. The device floor is the maximum of the same-set device and role sequences, treating absent heads as zero." and "To supersede an active device, a new role head MUST also satisfy `role.seq >= device.seq` or have a strictly later `not_before` than the recorded device time." `schemas/invocation.schema.json:1026` agrees: "seq >= max(prev_device_for_set, prev_role)".
- **SPEC-06:** `spec/SPEC-06-grants-and-delegation.md:218`: "`statement-head` entries persist monotonically non-decreasing `(seq, statement_id = object_id(payload))` anti-rollback watermarks" … "`device` bounded below by `max(prev_device, prev_role)` and `role` bounded below by `prev_role` + latest-head check on equal `seq`".
- **Divergent inputs:**
  - (i) Device head {devices_set_head_seq 4, seq 7}; a device statement seq 5 under set 5, no role head. SPEC-03 gives PASS (fresh watermark, and the watermark decreases); SPEC-06 gives `MANIFEST_ROLLBACK`.
  - (ii) Device head seq 9 with `not_before` T, role head seq 2; a new role statement seq 3 with `not_before ≤ T`. SPEC-03 refuses; SPEC-06 admits.
- **Note:** SPEC-06 cites SPEC-03 §3.1 and the schema sides with SPEC-03, so SPEC-06 is likely a stale summary. But the stale text is the *safer* behavior (see S1-H08).

**C-3 — `*.localhost` rp_ids.**
- **Valid per schema and §4.1:** `spec/SPEC-01-wire-and-crypto.md:74`: "`rp_id` MUST satisfy `RpIdStr` (`schemas/common.schema.json`: `"localhost"` or strict lowercase RFC-1035 multi-label DNS name `>= 2` labels, max 253 chars, whose final TLD label **begins with an ASCII lowercase letter `[a-z]`**". `schemas/common.schema.json:87` RpIdStr accepts `app.localhost` (checked). The §4.1 subdomain ban applies only "for `rp_id == "localhost"`".
- **Invalid per draft.28:** `spec/SPEC-01-wire-and-crypto.md:203`: "Subdomains of localhost are invalid."
- **Divergent input:** An `AuthEntry`/`DeviceThresholdPolicy` with `rp_id:"app.localhost"`, origin `https://app.localhost`, `expected_rp_id "app.localhost"`, `expected_hosts ["app.localhost"]`. Schema + §4.1 give PASS; line 203 gives a refusal with an unspecified code.

**Checked and not claimed as contradictions:**
- `RUNNERS.md:218` (`ORIGIN_UNVERIFIED`) vs `SPEC-01:203` (`WIRE_SIGNATURE`): reconciled explicitly by `RUNNERS.md:295`.
- `SPEC-01:201` vs `SPEC-01:21` / `RUNNERS:210`: ambiguous rather than contradictory (S1-H23).
- `registry/constraints.json:82/88` Python-`or` pseudo-code vs `SPEC-06:69` "`size_bytes -> max_output_bytes -> max_bytes`": the literal `KeyError` reading would fail-closed mail/read byte quotas. Pseudo-code, low impact.

### Areas reviewed and judged sound
- **Hash domain separation:** Signing digests are tagged by type string. The 19 tags in `reserved_internal_domains` cannot be object types (they are unregistered, so `WIRE_TYPE`). The guardian-approval preimage contains `uint32_be(slot)` 0x00 bytes, so it can never be valid JSON. Leaf, node and mask tags are distinct. The `id` excludes signatures. I found no cross-type collision path.
- **Restricted JCS core:**
  - `null`, `-0`, floats, exponents and integers over 16 digits are banned.
  - Duplicate detection runs after escape decoding, with surrogate preservation.
  - Exactly four `x-seallink-allow-lf` annotations exist in the schemas (card.role, ClauseObject.text, termination.reason, grant.terms_text), matching SL-WIRE-005.
  - The `Uint64Str` regex was tested programmatically to be exact at 2^64−1.
- **Signature algorithms:** Low-S is required, S < L, A and R must be canonical and prime-order. SSHSIG uses the `seallink-v1` namespace, and its magic prefix excludes SSH userauth blobs. Message lengths (32 B raw, 103 B SSHSIG, ≥69 B FIDO2) give separation across algorithms inside SealLink.
- **Key-role vs object-type coherence:** Checked programmatically for all 23 signed types in both directions; every signed type has `max_bytes ≥ 16384`. Only kind-level gaps remain (S1-H02).
- **webauthn-fido2 module gate:** The trigger lists in SPEC-01 §4.1, Step 9a and CONFORMANCE §1.1 are identical. The gate runs before 9b.4, so no CBOR or clientDataJSON is parsed when the module is disabled. The schema forbids `rp_id` without a fido2 alg. Assertion binding (rpIdHash, unconditional UP, AT=0, exact ED length, `webauthn.get`, challenge = digest, crossOrigin/topOrigin, exact (scheme, host, port), an IP-free RpIdStr) is sound, apart from S1-H20/H21. Clone detection (`signCount`, `BS`) is only MAY; this is documented.
- **Constraint algebra:**
  - The registry's `narrowing_rule`s match the SPEC-01 table for all 7 predicates.
  - Every registered action's `arg_types` matches its `args_schema`.
  - Cross-predicate narrowing (set, range, prefix, suffix) is sound under exact semantics.
  - Non-canonical numerals and booleans never match `in`, `not_in` or `range`.
  - The D27-FORK-2 typing restriction appears in both the registry and the prose.
- **SL-WIRE-017 target:** Exact target equality holds. The phrase "profile target rules" is latent, since no profile defines any.
- **Locator IP literals and hostnames:** The block tables cover IPv4-mapped, NAT64, 6to4, Teredo and documentation ranges. The hostname regex rejects octal, hex, decimal and trailing-dot forms. The schemas exclude `@`, `#`, `\` and `%` (zone IDs) from authorities. Resolve-time checks, IP pinning and the zero `.well-known` redirect limit are mandated.
- **Log-fraud evidence (9b.4 deferral):** Mode 2 requires the revocation's `content_addr` in an anchored checkpoint's `batch_root`, so a forged revocation cannot convict an honest log (except the S1-H07 corner case).
- **Guardian approvals:** Digests are slot- and name-bound, revisions must be equal, and slots must be pairwise disjoint in names, registrations and keys.
- **SL-IDEN-002 alias list:** 87 = 23 + 1 + 63 (16 of them ligature forms), and it is complete for simple case folding plus st-ligatures (checked programmatically).
- **Nostr keys:** No verifier path takes authority from name-value `nostr`; named recipients use `sets.auth`. A collision by itself confers no protocol authority; the remaining risk is S1-H06/H11.
## 6. Surface S2: Namecoin ledger, `OP_RETURN` merge, custody, role closures, cold observer and Tier-2 SPV

_Sub-reader output for surface S2, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S2-H01: Miners can re-encode witnesses (same txid) to flip authorship, Profile-W validity, custody or single-use branch
- **Anchor:** `spec/SPEC-02-ledger-and-names.md:210`: "evaluated strictly by consensus Bitcoin/Namecoin **`CastToBool`** (false iff empty `""` or all-zero bytes with optional final `0x80` sign byte … a block producer can rewrite `""` -> `"00"` or `"01"` -> `"02"` without changing `txid`" and "high-S `S > N/2` is consensus-valid and MUST be accepted". Also `:100` (single_use selector), `:148` "The observer MUST validate the branch selection before producing the summary", `:158` (custody break), `profiles/PROFILE-artifact-v1.md:84` "Tier-2 verifiers MUST NOT reject consensus-valid high-S", and `spec/SPEC-04-origin-and-guardianship.md:210` "`recovery_burned` triggers **strictly** from … (1) Witness Profile `W` failure".
- **Hypothesis:** MINIMALIF and LOW_S are relay policy only. A miner can therefore include another party's transaction with a re-encoded witness and the same txid. The selector can be rewritten to `"00"`, `"80"`, `"0080"` (still false) or `"02"`, `"0100"`, `"8000"` (still true), and S can be flipped to N−S. Any exact-byte selector match, `"80"`-stripping CastToBool, or libsecp256k1 verify without S-normalisation misclassifies the result:
  - (a) A grantee's `single_use_1_of_2` spend `[sig, "", ws]` re-encoded as `"00"` is read as the issuer branch. Result: a closing `SEAL_SPENT` on the grant.
  - (b) An owner self-update carrying `0x10` or `0x0b` under `arbiter_or_both` or `either_of_2(BranchKeySpec)` gets a mis-attributed branch. The update becomes non-owner-authored, so the cancel is inert and a hostile `0x0c` matures (hijack).
  - (c) A planned P1→P2 rotation gets `prev_owner_sighash_all=false`. `custody_broken` latches permanently, so every `require_custody_chain` user sees `NAME_WRITER_UNVERIFIED` forever.
  - (d) A `T_rec` or fee input with high-S fails W. Result: `recovery_burned`, which is permanent.
- **Secure outcome required by spec:** The verdict is identical to the minimally encoded transaction: single-use `ready_once`/Admit, `0x10` honoured, custody unbroken, no `recovery_burned`, Tier-2 ADMIT.
- **Falsification test (Phase 2):** On regtest, mine (`generateblock`/`submitblock`) pairs of transactions that differ only in selector encoding ({"", "00", "80", "0080", "0000"} versus {"01", "02", "0100", "8000"}) and in low-S versus high-S. Run the `single_use_seal`, `name_resolve`, `origin_status`, `seal` and `tier2_name_history` runners and diff the verdicts and closures. Also unit-test CastToBool: `"8000"` is true, `"0080"` is false.
- **Prior:** I; BLOCKER (b, c, d are permanent hijack or brick, triggered by any party able to get a block mined).
- **Phase-1 confidence:** low–medium. The spec is explicit; this is a classic implementation pitfall.

#### S2-H02: The multi-source OP_RETURN merge can shadow or double-count frames
- **Anchor:** `SPEC-02:68`: "`OP_RETURN` extraction merges ALL materialized sources (`opreturns[]`, `outputs{}`, `opreturn_hex`, AND `chain.txs[txid].outputs{}` with exact `(vout, script_pubkey_hex, value_sat)` deduplication so an empty `opreturns: []` can NEVER shadow … Unindexed observations match indexed outputs one-to-one on script and value, including index zero." Also `SPEC-02:274` "At most ONE `SLNK` … (scanning across ALL merged …)" and "omitted `value_sat` on an `outputs{}` entry MUST fail closed", plus `conformance/schemas/chainview.schema.json:232` (bare `opreturn_hex` "NEVER valid as a zero-value SLNK output when outputs{} is empty").
- **Hypothesis:** An implementation might take the first non-null source, treat `vout: 0` as unindexed, default a missing `value_sat` to 0, or fail to pair `opreturn_hex` (which has neither vout nor value) with its indexed twin.
  - (i) `updates[i].opreturns: []` combined with `txs[txid].outputs{"1": 0x0b}` causes the `0x0b` to be missed. Revocation is erased.
  - (ii) The same physical output reported in `updates[i].opreturns` (unindexed), `txs.outputs{"0"}` and `txs.opreturns[{vout:0}]` is counted twice. The result is `CHAIN_FRAME_INVALID`, applied forward-only. If that frame was an owner `0x10`, it is lost, and SPEC-04:215 lets the hostile recovery promote.
  - (iii) A name update carrying only `opreturn_hex` (no `txs` entry) is a valid frame under SPEC-02's literal merge rule, but "never valid" under the schema and RUNNERS:137.
- **Secure outcome required by spec:** Exactly one frame per physical output. The `0x0b` and `0x10` are honoured. A missing `value_sat` on an SLNK entry in `outputs{}` gives `CHAIN_FRAME_INVALID`. Two physical SLNK outputs at different vouts give `CHAIN_FRAME_INVALID`.
- **Falsification test (Phase 2):** Build a fixture matrix: 6 sources × {vout 0, vout ≥1, unindexed} × {value 0, omitted, non-zero}. Run `opreturn_decode`, `name_resolve` and `origin_status`, and compare frame counts and verdicts.
- **Prior:** I (with a II component for `opreturn_hex`); HIGH (revocation erasure, or recovery hijack via a lost `0x10`).
- **Phase-1 confidence:** medium.

#### S2-H03: Tier-2 presenter can inject `next_cursor` fields, notably `owner_policy`, `entries_seen` and `writer_verified`
- **Anchor:** `PROFILE-artifact-v1.md:71`: "derive the registration-time `owner_policy` from the spending witness of `updates[1]` (or the next page's continuation witness / `page.next_cursor.owner_policy` when `updates[0]` was rotated…)". Line `:68` independently verifies only "`page.next_cursor.{h_seg, last_block_hash, last_tx_index, tip_value_validated, custody_broken, at_height_snapshot}`". Line `:70` requires a full match including `owner_policy`, `entries_seen` and `writer_verified`.
- **Hypothesis:** Page 1 contains only the FIRSTUPDATE (or ends with a rotation to an unrevealed P2WSH/P2WPKH output). It has `has_more=true` and `next_cursor.owner_policy = P_fake`, where `compile(P_fake)` ≠ the output's trailing spk. If the verifier defers the check to "the next page's witness", a following empty terminal continuation page has no witness and no terminal output spk to check against. It then accepts `final_owner_policy == expected_owner_policy == P_fake`. An implementation that only checks the six fields listed in `:68` also lets the presenter reset `entries_seen` (bypassing the 16,384 cap) or flip `writer_verified`.
- **Secure outcome required by spec:** `TICKET_PROOF_INVALID` unless every `next_cursor` field equals the verifier-computed value, including `compile(owner_policy)` == the cursor outpoint's trailing spk.
- **Falsification test (Phase 2):** Run `tier2_name_history` page pairs as described, plus pages whose `next_cursor.entries_seen=1` or `writer_verified=true` is spoofed.
- **Prior:** I; HIGH (forged name ownership or writer status in an SPV Gatekeeper).
- **Phase-1 confidence:** low–medium.

#### S2-H04: Tier-2 cross-page fork splice and inconsistent historical snapshot
- **Anchor:** `PROFILE:68`: "`last_block_hash` equal to the verified block hash at the cursor height. If the cursor precedes the first header, that header MUST be its immediate successor … even with a trusted checkpoint"; "whenever `updates[0].block_height == expected_cursor.height` MUST enforce … `block_hash == expected_cursor.last_block_hash`"; "restoring historical state from `expected_cursor.at_height_snapshot` when `at_height < expected_cursor.height`".
- **Hypothesis:**
  - (a) A continuation page (including an empty one or a bridge) has `headers[0]` equal to a caller checkpoint on fork B at height ≤ `cursor.height`, with `headers[cursor.height]` ≠ `last_block_hash`, and its first update above `cursor.height`. An implementation enforcing only the same-height rule accepts a fork-A prefix plus a fork-B suffix, where fork B carries a conflicting spend made with a stolen owner key.
  - (b) In a multi-page historical query, `at_height` changes between pages, or `at_height < expected_cursor.height` with no `at_height_snapshot`. The verifier then evaluates a later state as if it were the historical one.
- **Secure outcome required by spec:** `TICKET_PROOF_INVALID`.
- **Falsification test (Phase 2):** Create a regtest fork (`invalidateblock`/`reconsiderblock`) with two conflicting name updates. Splice pages across the forks, test `headers[0].height > cursor.height+1`, and test cursors with inconsistent `at_height`.
- **Prior:** I; HIGH.
- **Phase-1 confidence:** low–medium.

#### S2-H05: Tier-2 tail withholding: standalone page ADMIT, freshness judged only from miner-set nTime
- **Anchor:** `PROFILE:102`: "A single … page cryptographically proves **prefix authenticity** … tail completeness … MUST rely on cross-querying **`k >= 2`**". `:164` repeats the MUST. `:70` "`current_time - headers[-1].nTime <= max_tip_age_seconds` (default **`5400`**…)". `:54` allows nTime up to current_time + 7200. `:27` defines hardened mode as Class 1 (3600 s).
- **Hypothesis:** A presenter shows real headers up to the current tip but ends `updates[]` before the owner's latest update (role removal, transfer, or `0x0b` with h_c ≤ at_height). The RUNNERS `tier2_name_history` contract has no multi-source input, so any production path that trusts a single page admits a revoked owner or role. Unlike Tier-1 there is no local first-sight time: a colluding miner's block stamped +2 h keeps a stale prefix "fresh" for roughly 3.5 h. The 5400 s default also applies to hardened callers.
- **Secure outcome required by spec:** No admission without k≥2 agreement or a Tier-1 fallback; at most 3600 s for hardened callers.
- **Falsification test (Phase 2):** Search the Gatekeeper and ticket code paths for any k≥2 reconciliation. Present a page that omits the final `0x0b` but has fresh headers. Test a terminal header with nTime = now + 7000.
- **Prior:** II/III; HIGH (revocation erasure in SPV deployments).
- **Phase-1 confidence:** medium.

#### S2-H06: An unauthenticated `use_txid` transport hint can turn an aged single-use spend into a closing SEAL_SPENT
- **Anchor:** `SPEC-06:64`: "delivers `(seallink-invocation/1, use_txid = txid(T_use))` in the transport envelope". `SPEC-02:68` "propagate `use_txid`/`spend_txid_hint` and `require_spender_tx = true`" plus the 256-block cold scan. `SPEC-02:315`: "OR absent from UTXO with unknown branch. | `revoked` | Write permanent `closure(…)`". The non-closing exception at `:316` covers only "a *different* invocation".
- **Hypothesis:** An on-path relay rewrites `use_txid` to a non-spending or nonexistent txid on a validly signed invocation. If the genuine `T_use` is more than 256 blocks past seal creation, the adapter cannot find the spender, so the case is "unknown branch", which closes. The honest retry is then refused forever.
- **Secure outcome required by spec:** Not explicit. The safe reading is an inconclusive, non-closing result, or auto-derivation from `spent_by_txid`.
- **Falsification test (Phase 2):** Run `single_use_seal`/`invocation` with a bogus, foreign or malformed `use_txid` on a seal spent more than 256 blocks earlier, then retry with the correct txid and inspect the closures.
- **Prior:** I/II; MEDIUM–HIGH (permanent DoS without any key).
- **Phase-1 confidence:** medium.

#### S2-H07: Checking the SLNK envelope before authorship lets a seller or registrar brick a name
- **Anchor:** `SPEC-02:273`: "EVERY confirmed entry carrying an `SLNK` `OP_RETURN` output MUST be validated in strict outer-before-semantic precedence". This conflicts in tone with `SPEC-02:156`: "`SLNK` frames — including … malformed or reserved `0x15`–`0x1f` frames … carried on ANY **non-owner-authored** update … are **completely inert**".
- **Hypothesis:** A seller's SIGHASH_ALL transfer P1→P2, or a registrar-funded FIRSTUPDATE, carries a duplicated SLNK, a `6a4c05534c4e4b…` frame, a `0x06` frame or a `0x15` frame. An implementation that runs the envelope check before the authorship gate raises forward-only `CHAIN_FRAME_INVALID` or `ORIGIN_STATUS_INCOMPLETE`. The buyer's name stays unresolvable even after P2's own clean self-update.
- **Secure outcome required by spec:** The frames are inert. After P2 self-updates, the name resolves with `writer_verified=true`.
- **Falsification test (Phase 2):** Run `name_resolve` and `tier2_name_history` on such histories.
- **Prior:** I; MEDIUM–HIGH (permanent brick caused by a counterparty).
- **Phase-1 confidence:** low–medium.

#### S2-H08: Truncated-history rules conflict, and an omitted `history_truncated` has no defined default
- **Anchor:** `SPEC-02:150` (one unified rule binding SPEC-04) and `:158` "An explicit `first_error_height > at_height` alone does not waive truncation…", versus `SPEC-04:211` "non-truncated … through `h_promo` (… `history_truncated == false` or `first_error_height > h_promo` …)". Separately, `SPEC-02:69` lists `history_truncated` as non-optional while `chainview.schema.json:158` makes it optional (details in C3 and C4).
- **Hypothesis:**
  - (a) A `0x0c` target lineage with `history_truncated=true`, `first_error_height = h_promo+5` and no custody break is promoted under SPEC-04 but refused under SPEC-02. The two implementations end up with different `active_reg`.
  - (b) A lineage whose tail is missing and which omits the flag is schema-valid. A verifier defaulting to `false` treats it as complete, so a hidden `0x0b` or role change is ignored (fail-open).
- **Secure outcome required by spec:** A single deterministic rule; fail closed when the flag is absent.
- **Falsification test (Phase 2):** Run `origin_status` with (a); run `name_resolve` with a stale lineage lacking the flag.
- **Prior:** II; MEDIUM.
- **Phase-1 confidence:** medium.

#### S2-H09: State-carrying seals beyond the 256-block scan get contradictory outcomes (see C1)
- **Anchor:** `CONFORMANCE.md:53` versus `SPEC-02:68`, `:305` and `SPEC-04:148`.
- **Hypothesis:** A ward's active guardian slot seal (created by `0x0e`/`0x12`) was spent more than 256 blocks after creation and no hint is supplied. One implementation marks the slot halted, writes a durable `SEAL_SPENT`, and may still reach quorum (ADMIT_WARD). Another refuses `CHAIN_UNHEALTHY`.
- **Secure outcome required by spec:** Undetermined; the documents disagree.
- **Falsification test (Phase 2):** Run `origin_status` with `absent_from_utxo:true` on the active slot outpoint; repeat with real nc28 regtest beyond 256 blocks.
- **Prior:** II; MEDIUM.
- **Phase-1 confidence:** high (textual).

#### S2-H10: The Tier-2 header-only continuation bridge is unusable (see C2)
- **Hypothesis:** On mainnet, Tier-2 cannot prove any name whose consecutive updates, or last update and tip, are more than about 1,600 blocks apart. That covers most names, so Tier-1 fallback is forced. An implementer who relaxes the immediate-successor rule to "fix" this reopens the fork splice in S2-H04.
- **Falsification test (Phase 2):** Run the three-page flow in C2 and observe the outcome. If page 3 is accepted, run the S2-H04(a) fork-B checkpoint splice.
- **Prior:** II; MEDIUM (liveness), with a latent HIGH if relaxed.
- **Phase-1 confidence:** high.

#### S2-H11: Boundaries of the 16,384-entry cap and unbounded post-cap scanning
- **Anchor:** `SPEC-02:38` and `:339` ("up to **`<= 16,384`** … the `16,385`th entry refuses"); `:158` "NEVER truncating confirmed `0x0b` / custody scanning at `max_name_history_entries = 16384`"; `SPEC-04:215` (`u_idx < 16384`); `PROFILE:53`.
- **Hypothesis:** Possible implementation errors:
  - an off-by-one on whether FIRSTUPDATE counts;
  - counting all entries rather than those with `confirmed_height <= at_height` (a retroactive cliff for historical credentials);
  - stopping the `0x0b` scan at entry 16,384, so a post-cap `0x0b(log_seal)` freeze is erased;
  - judging `0x10` eligibility by total count instead of `u_idx`.
  
  Separately, a historical query on a name with 10^5–10^6 updates and no custody break must scan everything, which is CPU and IO exhaustion. The spammer can be a SIGHASH_ALL thief or the issuer.
- **Secure outcome required by spec:** Exactly 16,384 entries are admitted live; entry 16,385 gives `NAME_HISTORY_UNAVAILABLE`; earlier `at_height` queries are unaffected; post-cap `0x0b` is honoured; `0x10` at `u_idx=16383` survives.
- **Falsification test (Phase 2):** Use `max_history_steps` of 8/9 on lineages of 8/9/10 entries, including same-block chained updates at the boundary and a post-cap `0x0b`. Time a 10^5-entry lineage.
- **Prior:** I (boundaries) and II (CPU); MEDIUM.
- **Phase-1 confidence:** medium.

#### S2-H12: A chained mempool transfer followed by the new key's self-update may write a false durable role closure
- **Anchor:** `SPEC-02:159` (transfer means "`!= baseline_owner_spk`", giving non-closing `NAME_OWNER_MISMATCH`; self-update means "`== baseline_owner_spk`", giving `NAME_ROLE_CHANGED`); `SPEC-03:44` (closure is durable, `tip_height + 1`); registry: `NAME_OWNER_MISMATCH` has `creates_closure:false`.
- **Hypothesis:** Mempool M1 is an owner-signed transfer P1→P2. M2 is P2's SIGHASH_ALL self-update that drops `link.grant`. If "self-update" is evaluated against M1's spk rather than the baseline, the verifier writes a durable `NAME_ROLE_CHANGED` on P1's policy. P1's role stays closed even after M1 is evicted or replaced via RBF.
- **Secure outcome required by spec:** M2 yields only the non-closing `NAME_OWNER_MISMATCH`.
- **Falsification test (Phase 2):** `name_resolve` with `check_role` and `mempool_updates` [M1, M2]; then clear the mempool and re-resolve.
- **Prior:** I; MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S2-H13: Vacuous owner authorship from degenerate P2WSH custody or an empty `sighash_bytes`
- **Anchor:** `SPEC-02:148`: "a threshold clause requires exactly `m`… Every signature byte must be `0x01`"; `:137` (non-template means `unsupported_script`); `:158` "non-template P2WSH such as OP_TRUE breaks custody"; `chainview.schema.json:84-88` (`sighash_bytes` has no `minItems`).
- **Hypothesis:** Lenient parsing of witness scripts such as `OP_0 <pk1> <pk2> OP_2 CHECKMULTISIG` (0-of-2, anyone can spend), a data-pushed m (`01 02 …`), uncompressed-key multisig, or OP_TRUE yields `m=0` or an empty `sighash_bytes`. A check like `all(b == 1 …)` without checking the count then grants owner authorship with zero signatures, so anyone can write values and `0x0b`/`0x10` frames, or custody appears continuous.
- **Secure outcome required by spec:** `unsupported_script`, `owner_authored=false`, `custody_broken=true`; a count mismatch fails closed.
- **Falsification test (Phase 2):** ChainView `prev_input` with `sighash_bytes: []` or `[1,1,1]` for a 2-of-3; regtest names held in these scripts.
- **Prior:** I; MEDIUM.
- **Phase-1 confidence:** low.

#### S2-H14: Future-dated tips and the clock-watermark ratchet allow availability attacks
- **Anchor:** `SPEC-02:186`: "`header_time - now > S` … (`S = 600s` decided -> `CHAIN_CLOCK_ERROR`)" together with "durable monotonic UTC clock watermark", merged with `max(clock_watermark)`; consensus (`PROFILE:54`, `:95`) allows nTime up to +7200 s.
- **Hypothesis:**
  - (a) Any miner stamping nTime at +601 to +7200 s makes every Tier-1 verifier refuse while that block is the tip. This is a recurring DoS roughly proportional to the miner's hashrate share, and can be timed against a specific admission.
  - (b) A single forward jump of the verifier's clock (for example NTP spoofing) gets persisted into the watermark. After the clock is corrected, `now < watermark` gives `CHAIN_CLOCK_ERROR` until real time catches up.
- **Secure outcome required by spec:** (a) is by design; (b) has no stated bound.
- **Falsification test (Phase 2):** `chain_obs` with the tip at now+601. Run once with now = 2^40, then normally, and check whether the watermark is persisted on a refused observation.
- **Prior:** II; MEDIUM (availability).
- **Phase-1 confidence:** medium.

#### S2-H15: The predicate for detecting an SLNK frame is under-specified
- **Anchor:** `SPEC-02:274`: "starting with `6a 05 534c4e4b <action:1B>` … detecting non-minimal `OP_PUSHDATA1/2/4` pushes of the 5-byte `SLNK<action>` prefix"; `:271` (SLSC is ignored).
- **Hypothesis:** Scripts such as `6a06534c4e4b0122…`, `6a04534c4e4b01<act>…`, a truncated `6a05534c4e4b`, `6a4c06534c4e4b…` and `6a4c05534c5343…` may be classified differently (ignored versus malformed SLNK). An owner-authored transaction a miner includes with a valid `0x0b` plus a decoy then splits verifiers: some apply the `0x0b` retroactively, others treat the transaction as forward-only `CHAIN_FRAME_INVALID`.
- **Secure outcome required by spec:** Implied by `:274` but not stated for these encodings.
- **Falsification test (Phase 2):** `opreturn_decode` on each script, and `name_resolve` on a transaction with two OP_RETURNs.
- **Prior:** II; LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S2-H16: Integer handling of the `0x0e` CSV activation
- **Anchor:** `SPEC-02:176`: "**`2 <= nVersion <= 0xFFFFFFFF`** … `uint32` input `sequence` (… bits 31 and 22 cleared, `(sequence & 0xffff) >= delay_blocks`)"; `:117`.
- **Hypothesis:** Parsing `nVersion` as signed int32 makes 0x80000000–0xFFFFFFFF negative. A guardian (deliberately or not) or a fixture then yields a false `GUARDIAN_INACTIVE` or `CHAIN_TX_CONSTRUCTION`. Comparing an unmasked sequence, or ignoring bit 22, accepts time-based sequences.
- **Secure outcome required by spec:** Unsigned BIP-68/112 semantics.
- **Falsification test (Phase 2):** `0x0e` with nVersion ∈ {2, 0x80000000, 0xFFFFFFFF} and sequence ∈ {D, D|0x00400000, D|0x80000000, D|0x00010000}.
- **Prior:** I; LOW–MEDIUM.
- **Phase-1 confidence:** low.

#### S2-H17: Parsing of `0x0b` h_c, and "ALWAYS checked FIRST" versus forward-only
- **Anchor:** `SPEC-02:158`: "outer 50B frame syntax and upper bound `h_c <= confirmed_height` are ALWAYS checked FIRST (`CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID`)"; `:273` (malformed frames are forward-only); `PROFILE:71` (ii) (post-at_height malformed frames are skipped).
- **Hypothesis:**
  - (a) `h_c_le64` read as signed, or as a JS Number, can pass `h_c <= height`. After a custody break the frame becomes inert instead of invalid.
  - (b) An owner-authored post-`at_height` `0x0b` with h_c greater than its block height: Tier-1 read literally as "ALWAYS refuse" refuses the historical query, while Tier-2 skips the frame.
- **Secure outcome required by spec:** Forward-only `CHAIN_FRAME_INVALID`; historical queries below h_frame are unaffected.
- **Falsification test (Phase 2):** h_c values {2^63, 2^53+1, height+1}, at historical and live heights, in both tiers.
- **Prior:** I/II; LOW.
- **Phase-1 confidence:** low–medium.

#### S2-H18: Expiry boundary and snapshot-supplied expiry fields
- **Anchor:** `SPEC-02:51` "live … iff `H < h + D`"; `:38` "`ChainView` MUST NOT override `name_expiry_blocks`"; `chainview.schema.json:162-163` (`expired`, `expires_at_height`); `RUNNERS.md:140` "anchored at `h_anchor <= expiry_height` remain valid"; `PROFILE:71` "`at_height < at_height_h + name_expiry_blocks`".
- **Hypothesis:** A verifier may trust the snapshot's `expires_at_height`/`expired` instead of D. Separately, "expiry_height" is undefined, which leaves an off-by-one at h_anchor = h + D.
- **Secure outcome required by spec:** Compute expiry from the profile's D; `NAME_EXPIRED` at h + D.
- **Falsification test (Phase 2):** Inconsistent `expires_at_height`; anchors at h+D−1 and h+D.
- **Prior:** I/II; LOW.
- **Phase-1 confidence:** low–medium.

#### S2-H19: `entries_seen` must be ≥1 in one place and may be 0 in another (see C5)
- **Prior:** II; LOW (refusal code diverges: `TICKET_PROOF_INVALID` versus `NAME_HISTORY_UNAVAILABLE`).
- **Phase-1 confidence:** high (textual).

#### S2-H20: `chain_patch` treats the `outputs` map as a list (see C6)
- **Prior:** II; LOW (conformance traces only).
- **Phase-1 confidence:** high (textual).

#### S2-H21: W causality rules: prevout substitution and reorg collapse
- **Anchor:** `SPEC-02:214`: "omitting a funding prevout transaction or its confirmed height … MUST **fail closed `CHAIN_TX_CONSTRUCTION`**"; `:217` "`prevout_script_pubkey_hex` can substitute only for an unmaterialized parent outside `absent_txids`".
- **Hypothesis:**
  - (a) Substituting `prevout_script_pubkey_hex` for funding inputs of T or A bypasses the `ph_T < h_T` / `ph_A < h_A` checks.
  - (b) A txid listed in `absent_txids` but still given a substitute script is accepted.
  - (c) A miner-driven reorg of two or more blocks that re-mines funding and T into one block permanently invalidates honest grants.
- **Secure outcome required by spec:** (a) and (b) give `CHAIN_TX_CONSTRUCTION`; (c) is by design.
- **Falsification test (Phase 2):** Fixtures for (a) and (b).
- **Prior:** I/III; LOW.
- **Phase-1 confidence:** low.

### Clean-room contradictions confirmed from documents alone

**C1 – State-carrying seals beyond the scan window.**
- `CONFORMANCE.md:53`: "state-carrying `0x09`/`0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x12`/`0x14` seals exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY` per `SPEC-02 §2.2`".
- `SPEC-02:68` says the opposite: "emitting `absent_from_utxo = true` when … bounded cold spend scanning (`<= 256` blocks) finds no spending tx … including on state-carrying outputs. A bounded scan miss affects only that outpoint. It cannot … set `node_reachable = false`." `SPEC-02:305` agrees: "a scan miss records only per-outpoint absence".
- `SPEC-04:148` consumes that signal: "`absent_from_utxo` on the active seal (mapping uniformly to `halted` and persisting durable `SEAL_SPENT`)".
- **Input that diverges:** an active guardian slot spent more than 256 blocks after creation, with no hint. CONFORMANCE gives REFUSE `CHAIN_UNHEALTHY` with no closure. SPEC-02 + SPEC-04 halt the slot and write a durable closure, and evaluation continues (possibly ADMIT_WARD).

**C2 – Tier-2 post-registration bridge versus cursor linkage.**
- `PROFILE-artifact-v1.md:59/61` justify bridge pages because headers "fit … `~1600` per 4 MiB page while name expiry spans `36000` blocks", and say the post-registration bridge "preserves `next_cursor == expected_cursor`". The schema's `next_header_checkpoint` description says it is for "multi-page mainnet SPV sync". `PROFILE:55-56` require every mainnet page's `headers[0]` to equal its `trusted_checkpoint`.
- `PROFILE:68`: "If the cursor precedes the first header, that header MUST be its immediate successor … even with a trusted checkpoint."
- **Input that diverges:**
  - Page 1 ends with an update at height h.
  - Page 2 is a bridge covering headers h to h+1500.
  - Page 3 uses page 2's checkpoint (h+1500) and runs to the tip.
  
  The bridge semantics accept this; line 68 refuses page 3 with `TICKET_PROOF_INVALID`. No compliant alternative fits within 4 MiB.

**C3 – Does `first_error_height > height` waive truncation?**
- `SPEC-02:150` binds SPEC-04 to "ONE unified … rule". `SPEC-02:158`: "An explicit `first_error_height > at_height` alone does not waive truncation. A historical read requires a verified post-query custody break at or before that error."
- `SPEC-04:211`: "non-truncated target history through **`h_promo`** (… i.e., `history_truncated == false` or `first_error_height > h_promo` …)". `:213` then promotes unconditionally when all invariants hold.
- **Input that diverges:** a target with `history_truncated=true`, `first_error_height = h_promo+5` and no custody break. SPEC-04 promotes; SPEC-02 fails closed (`ORIGIN_STATUS_INCOMPLETE`).

**C4 – `history_truncated` required in prose, optional in schema.**
- `SPEC-02:69` gives the lineage as "`{registration, history_truncated, first_error_height?, updates, mempool_updates?}`" and "per-registration `history_truncated: bool`, optional `first_error_height`, and optional `mempool_updates[]`". `SPEC-02:56` adds "MUST supply … (omitted or malformed fields fail closed…)".
- `chainview.schema.json:158`: `"required": ["registration", "updates"]`.
- **Input that diverges:** a lineage without the flag. The prose requires failing closed; the schema accepts it, and no default is specified, so fail-open is possible.
- Medium confidence: the spec's `?`/"optional" marking convention is not applied perfectly consistently elsewhere.

**C5 – Lower bound on `entries_seen`.**
- `PROFILE:53`: "`entries_seen` … MUST satisfy `1 <= entries_seen <= 16,384`".
- `PROFILE:68`: "A historical cursor has `entries_seen == 0` exactly when registration follows `at_height`" (the schema also has `minimum: 0`).
- **Input that diverges:** a historical query with `at_height` below the registration height and `has_more=true`. Line 53 refuses `TICKET_PROOF_INVALID` on page 1; line 68 accepts the cursor and the query ends in `NAME_HISTORY_UNAVAILABLE`.

**C6 – `chain_patch` merge of `outputs`.**
- `RUNNERS.md:347`: "Lists (e.g., `outputs`, `updates`, `opreturns`) are replaced wholesale … per RFC 7396."
- `RUNNERS.md:137` ("The map `txs[txid].outputs` (keyed by string decimal vout…)"), the RFC 7396 object-merge algorithm at `:346`, and `chainview.schema.json:222-225` (`"outputs": {"type": "object"…}`) all treat it as a map.
- **Input that diverges:** a patch `{"outputs":{"0":{"spent_by_txid":…}}}`. A merge keeps `script_pubkey_hex` and gives `SEAL_SPENT`; replacing the map drops it and other vouts, giving `SEAL_UNAVAILABLE` or a schema failure.

**Minor (metadata only).** `registry/refusal-codes.json` marks `NAME_HISTORY_UNAVAILABLE` as `"retryable": true`, while `SPEC-02:38` and `:339` say exceeding 16,384 "is permanent for live resolution".

### Areas reviewed and judged sound
- **SLNK byte layouts versus the registry:** `0x0b` (50 B script, N=42, push `0x2a`), `0x0c` (78 B, N=70, push `0x46`), `0x13` (82 B, N=74, push `0x4a`) and standard frames (42/74 B) match. So do `allowed_locators` (`bt_v2` is permitted only on `0x02`), the critical range 0x15–0x1f and advisory range 0x20–0x2f, the `0x06` refusal, SLSC handling, and the `0x14` roles {notary, release, cred} in both `key-roles.json` and the registry.
- **Uniqueness of SLNK frames:** the single-SLNK rule means one transaction cannot carry conflicting actions. A transaction that is both a name update and a seal spend shares one frame, and abusing that requires every key holder.
- **CNameScript grammar:** it matches nc28.0, including the `pc--` quirks. The P2A/witness-program exclusion (`len == 2 + spk[1]`) can never exclude a valid name script, because nothing follows the first push.
- **The `either_of_2(a = 2-of-2)` collision:** this is the only possible IF/ELSE aliasing with `arbiter_or_both`, since canonical ordering already forbids an object `a` with a string `b`. `single_use_1_of_2` cannot alias `either_of_2`, because single-key `either_of_2` compiles to 1-of-2 CHECKMULTISIG. Identity is by `compile()` equality, so spelling does not matter.
- **Merkle batch `0x02`:** domain-separated leaf and node tags plus odd-node promotion make membership-only proofs safe without N. The `ph_A < h_A` rule for siblings is consistent with requiring that multi-leaf T_i confirm before A.
- **AuxPoW, Merkle and SegWit commitment checks:** the LCG in `getExpectedIndex`, single magic occurrence, `pc ≤ 20`, chain-ID strictness, the ban on recursive AuxPoW, the CVE-2012-2459 odd-position guard, the 64-byte-transaction guard, selecting the last witness commitment, and binding the reserved value all match nc28.0.
- **NAME_ROLE_CHANGED across reorgs and eviction:** only key holders can create the mempool updates. Closures are durable with `max(retired_before_height)`, and the departure-and-return rule covers a rotation at the observed tip followed by a reorg. An evicted owner transaction leaves a deliberate, verifier-local permanent closure; I found no third-party trigger.
- **Multi-node freshness:** LAG=1, peer vetoes, the observation bracket, monotonic MTP(11), and the active-chain rule `blocks[block_hash] == confirmed_height` cannot make a stale node admit anything unless the reading node and every healthy peer are eclipsed together (the stated trust model). Durable closures need a witnessed spend signed by a key holder.
- **`(network, genesis)` partitioning:** unregistered `<slug>:<net>` gives `CHAIN_MISMATCH`, and break digests bind genesis. Residual risk (low): nothing forbids registering the same genesis under two labels, which would split journal partitions.
- **TRUC/P2A `tx_revoke`:** anyone holding a replicated pre-signed `tx_revoke` can revoke. That is by design and only fails in the safe direction.
## 7. Surface S3: Origin automaton (`0x13` / `0x0c`), ward emancipation and guardianship

_Sub-reader output for surface S3, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S3-H01: Custodians who refuse to cooperate can block every emancipation path by copying the adult's new script onto a binding they still hold
- **Anchor:** `spec/SPEC-04-origin-and-guardianship.md:195`:
  - "the emancipated `owner_policy` MUST share **zero** … x-coordinates … with … every guardian-controlled policy on every binding through handover, including rotations after the trigger … Exclude the qualifying transfer and fresh subject-controlled recovery target."
  - Rule (1): "Directly verify `HASH160(02||x) != h20 && HASH160(03||x) != h20` … (refusing `GUARDIAN_TRANSFER_PENDING` on any match)".
  - Rule (3): "Always enforce `compile_script_policy(emancipated_policy) != unspent_p2wsh_spk`".
  - The stated goal at `:39` is "ensuring guardian key loss or refusal at majority can never permanently lock a ward's identity". The goal at `:195` is "so a malicious guardian cannot permanently brick court-ordered `0x0c` emancipation".
- **Hypothesis:**
  - The rule checks hashes of *unspent* scripts. That proves nothing about who knows the key.
  - The Path-2 target R is public at or before `h_rec`: it must be a self-funded FIRSTUPDATE carrying `link.origin` (`:64`, `:211`), and its outpoint is in the 78-byte frame.
  - The custodians still hold the owner keys of `B_1` (or of the active childhood `B_k`). Before `h_emancipated = max(h_promo, H_self)` (at least 144 blocks of slack), they do one owner-authorized SIGHASH_ALL transfer of that name output to `0014‖HASH160(K)`, i.e. R's own script. A P2WSH target works the same way by copying its 34-byte script.
  - Rule (1) or (3) then matches and the verifier returns `GUARDIAN_TRANSFER_PENDING`. They can repeat this for every later 0x0c target.
  - Path 1 needs the same custodians to do the handover transfer, which they are refusing. So the subject is stuck in State 3 for good.
- **Secure outcome required by spec:** Read literally, the spec returns `GUARDIAN_TRANSFER_PENDING`. By its stated intent (`:39`, `:195`), Path-2 should complete with ADMIT_AUTONOMOUS, because a script that a guardian-held binding *received* is not evidence that guardians know K.
- **Falsification test (Phase 2):**
  1. Person ward, `dual_party_delayed`, T disclosed.
  2. After MTP ≥ T, the subject registers R: self-funded, P2WPKH(HASH160(K)), `link.origin=oid`.
  3. `T_rec` → R.
  4. Inside `[h_rec, h_promo)`, the custodians transfer B_1 to `0014‖HASH160(K)`.
  5. The subject posts `u_self` on R.
  6. Run `origin_status` and compare with the same chain without step 4 (expected ADMIT_AUTONOMOUS).
- **Prior:** II (design flaw), HIGH: one cheap transaction permanently defeats the emancipation path the spec promises cannot be blocked.
- **Phase-1 confidence:** medium.

#### S3-H02: The Path-2 exemption for burn-P2WSH scripts covers only pre-trigger `B_1`; the same block works on a childhood `B_k` (k≥2) or on a rotation after the trigger
- **Anchor:** `SPEC-04:195`:
  - Rule (3): "**Path-2** … is explicitly **exempt** from failing closed on unspent pre-trigger P2WSH `unknown_unspent_spk` on superseded `B_1`".
  - "**Option B** … retain the committed binding JSON for each superseded childhood `0x0c` binding whose unspent pre-trigger P2WSH has `kind = unknown_unspent_spk`. Verify its binding ID and compiled owner script … Missing proof returns `ORIGIN_STATUS_INCOMPLETE`".
  - The general rule includes "rotations after the trigger".
- **Hypothesis:**
  - Variant (a): a childhood 0x0c moved the ward to B_2, held under a custodian P2WSH. The custodians rotate B_2 to a fresh P2WSH′ and never spend it. The Option-B JSON describes the old script, so the compiled-script check fails, and P2WSH′'s keys are unknown. The exemption names only B_1, so a literal reading of Path 2 fails closed with `ORIGIN_STATUS_INCOMPLETE`, permanently.
  - Variant (b): with no childhood 0x0c at all, rotating B_1 to a burn P2WSH *after* the trigger falls outside the "pre-trigger" exemption.
- **Secure outcome required by spec:** By intent, Path-2 emancipation proceeds (same rationale as the B_1 exemption). Read literally, the spec returns `ORIGIN_STATUS_INCOMPLETE`.
- **Falsification test (Phase 2):** Build (a) and (b). As a control, rotate B_1 before the trigger, which should give ADMIT_AUTONOMOUS. Compare the verdicts.
- **Prior:** II, HIGH: it reopens the permanent emancipation block that D26 was written to close.
- **Phase-1 confidence:** medium.

#### S3-H03 (contradiction): Timing check for calendar-majority Path-2 — `block_times[h_promo] >= T` in §4 versus `block_times[h_rec] >= T` in §5.1
- **Anchor:**
  - `SPEC-04:179`: "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T` once against historical block `MTP` at `h_promo`".
  - `SPEC-04:195`: "OR BIP-113 `block_times[h_rec] >= T` (… a childhood `0x0c` confirmed before the trigger, even if it matures at or after the trigger, MUST NEVER auto-emancipate … and MUST remain `GUARDIAN_TRANSFER_PENDING`)".
- **Hypothesis:** An implementation that follows §4 treats a childhood recovery with MTP(h_rec) < T ≤ MTP(h_promo) as emancipating. That recovery is often onto a target the custodians control. Adult autonomy would then go to whoever controls that target (plus a `u_self`). The disjointness rule explicitly excludes the "fresh subject-controlled recovery target", so it may not catch this.
- **Secure outcome required by spec:** `GUARDIAN_TRANSFER_PENDING` (D28-FORK-4).
- **Falsification test (Phase 2):**
  1. Set block_times[h_rec] = T−1 and block_times[h_promo] ≥ T.
  2. Add a `u_self` after h_promo, with no capacity/1.
  3. Run `origin_status` with `expect_emancipated_by_majority`. ADMIT_AUTONOMOUS means the reference follows §4.
- **Prior:** II (confirmed textually). HIGH if §4 is implemented (identity seizure at majority); otherwise a documentation defect.
- **Phase-1 confidence:** high for the contradiction, medium for the impact.

#### S3-H04 (contradiction): B_2 owner's `0x10` veto during `awaiting_activation` — "strictly denied" versus "permitted"
- **Anchor:**
  - `SPEC-04:259`: "While `awaiting_activation == true`, … `0x10` cancellation on `b2_reg` is **strictly denied** (`D20-FIX-05`) … while emergency `0x0c` recovery remains permitted".
  - `SPEC-04:264` (Phase 3): "`0x10` on `b2_reg` is permitted while `awaiting_activation == true`".
  - `SPEC-04:256`: "A matured `B_2` owner can veto a subsequent recovery via `0x10` during `awaiting_activation`".
  - `SPEC-04:219`: "The mature `b2_reg` owner has this veto even before Step 3".
  - Table at `SPEC-04:229`: "including the matured owner while awaiting activation".
- **Hypothesis:**
  - Input: the 0x13 has matured and is awaiting activation, with no alien `link.origin`. The recovery pair confirms T_rec (superseding cand_id) at h_rec. The b2_reg owner confirms `0x10(H_rec)` at a height in `[h_rec, h_rec+D)`.
  - Reading A (`:264`, `:256`): the recovery is cancelled and b2_reg stays active.
  - Reading B (`:259`): the veto is ignored. Step 3 is also blocked while a recovery is pending, so the subject has no defence and the target is promoted.
  - Result: the two readings disagree on `active_reg`, and under reading B the recovery pair gets a window, right after every voluntary rebind, in which nobody can veto them.
  - A narrow reading ("denied" only means 0x10(cand_id) cannot roll back the matured rebind) makes `:259` redundant with "NEVER roll back". Also, `:259`'s own carve-out for the tainted case ("barring `0x10` while allowing emergency `0x0c` rescue") only makes sense if 0x10 is otherwise permitted.
- **Secure outcome required by spec:** The cancellation is honored. The exception is when an alien `link.origin` was written during `(h_13+D, h_act)`.
- **Falsification test (Phase 2):** Build that chain and check `expect_recovery_outcome`. Then run the tainted variant.
- **Prior:** II (confirmed), HIGH: it decides whether an autonomous adult can veto a hostile recovery, and conforming implementations will disagree.
- **Phase-1 confidence:** high.

#### S3-H05: A reserved `0x15..0x1f` frame written before T_offer, or any malformed SLNK frame on b2_reg, is outside the B_2 maturity check; the rebind promotes onto a name that is refused forever, and under `none` this cannot be recovered
- **Anchor:**
  - `SPEC-04:250`: "wrote **no owner-authored critical reserved `0x15..0x1f` frame in `[h_offer, h_13 + delay_blocks]`**". The "malformed frame" condition applies only to "the proposer history".
  - `SPEC-04:251`: "(including any on-chain `B_2` corruption prior to maturity) -> abort … (preventing accidental self-burn under `name_recovery.mode = "none"`…)".
  - `SPEC-04:252`: "immediately refresh forward-only `0x15..0x1f` heights for `b2_reg` … **NEVER roll back to `B_1`**".
  - `SPEC-02:276`: "on live evaluation … fail closed **`ORIGIN_STATUS_INCOMPLETE`**".
  - `SPEC-02:273`: malformed frames refuse `CHAIN_FRAME_INVALID` from their height onward.
  - `SPEC-04:240`: "pre-offer key rotations strictly before `h_offer` are permitted".
- **Hypothesis:**
  - A seller writes an owner-authored 0x15 frame (or a malformed frame) on a name, then transfers it to a buyer with a SIGHASH_ALL transfer that preserves custody. The buyer, autonomous under mode `none`, uses it as B_2.
  - The B_2 check only covers `[h_offer, h_13+D]`, so the rebind promotes.
  - From then on, b2_reg is refused forever at live evaluation, B_1 refuses `ORIGIN_BINDING_INVALID`, and there is no 0x0c.
  - A later 0x13 from B_2 aborts, because its proposer history contains a "critical forward-only action". A malformed frame written by B_2 inside the window is never checked at all.
- **Secure outcome required by spec:** `aborted_b2_invalid`, keeping B_1 (the intent at `:251`).
- **Falsification test (Phase 2):**
  1. b2_reg history: seller FIRSTUPDATE, seller 0x15 frame, transfer to the buyer, T_offer, T_rebind with D=144.
  2. Check `expect_rebind_outcome`, then do Step 3 and attempt live admission on b2_reg.
  3. Variant: a malformed frame on b2_reg inside `[h_offer, H]`.
- **Prior:** II, HIGH: a mode-`none` origin is lost for good, and a third party can plant the cause.
- **Phase-1 confidence:** medium.

#### S3-H06: Whether `0x0f retain_active` keeps a slot depends on whether a verifier saw a halt in its mempool before `eff_h(R+1)`, so verifiers stay split on the same confirmed chain
- **Anchor:**
  - `SPEC-04:159`: "when a durable closure left by an evicted halt exists with `observed_height <= eff_h(R + 1)` … `retain_active` transitions ONLY that slot to `contested_burned` … including when the current spend confirms above the cutoff".
  - `SPEC-04:130`: "Record a mempool halt at `observed_height = tip_height + 1`".
  - In tension with `SPEC-04:132`: "…`observed_height <= eff_h(R + 1)` and no later confirmation above `eff_h(R + 1)`".
  - `SPEC-00:51`: "confirmed chain state establishes the deterministic consensus fact shared across independent observers".
- **Hypothesis:**
  - Revision R+1 retains outpoint O. Guardian G (resigning) or the disposer broadcasts a clean halt with a low fee before eff_h. It confirms only after eff_h. A successor is then appointed from the halt output.
  - Verifier V1, which saw the halt in its mempool, marks the slot `contested_burned`, so the successor is never recognized, and in R+2 the successor's retain_active also fails at V1.
  - A fresh verifier V2 retains the slot, sees halted → vacant → successor, and admits.
  - So a departing guardian can sabotage its successor at whichever verifiers it chooses. Only a `new_vacant` 0x0f fixes V1, and that throws away V2's valid successor.
- **Secure outcome required by spec:** Once the spend is confirmed, the slot state should not depend on the observer (SL-ARCH-003).
- **Falsification test (Phase 2):** Run two verifier instances on the same final ChainView. Seed V1 with a `guardian_slot:<oid>:<txid>:<vout>` closure at observed_height = eff_h−1. Evaluate a ward grant approved by the successor and compare verdicts and `expect_slot_states`.
- **Prior:** II, MEDIUM (HIGH if admission really diverges): a permanent split on guardian authority that any departing guardian can trigger.
- **Phase-1 confidence:** medium-high.

#### S3-H07 (contradiction): `guardian.schema.json` rejects the multisig `disposer_pk` that the prose requires inside every `active_policy`
- **Anchor:**
  - `schemas/guardian.schema.json:124-138` and `:170-184`: `"a": …CompressedPubkey66`, `"b": …CompressedPubkey66`, with the description "(both canonical keys are single compressed public keys)".
  - `SPEC-04:96`: "Every `active_policy` MUST compile to `either_of_2(guardian_seal_pk, active_roster.disposer_pk)` with `guardian_seal_pk` strictly a single `CompressedPubkey66`".
  - `SPEC-04:73`: the disposer is "either a single `CompressedPubkey66` or a compact native `P2WSH` `m-of-n` multisig".
  - `schemas/origin.schema.json:64`: "…m-of-n multisig (2<=n<=5) for both_of_2/either_of_2/guardian_slot_pending seals".
  - `SPEC-04:27`: "`disposer_pk` is a SecOps multisig". `:276` says institutions SHOULD use m-of-n.
- **Hypothesis:**
  - With an m-of-n disposer, the active_policy the prose requires has `b = {"m":k,"pks":[…]}`. Canonical ordering puts the single-key string first, so the multisig is in `b`.
  - That fails Step 8 with `WIRE_MEMBER`. Any schema-valid single-key `b` fails `:96` with `CHAIN_SCRIPT_UNSUPPORTED`.
  - So no initial activation (0x12) or appointment (0x0d) can ever be valid. Wards stay in State 2 until a 0x0f rotates to a single-key disposer, which itself drops every slot.
- **Secure outcome required by spec:** A guardian record that follows the prose is accepted.
- **Falsification test (Phase 2):** `raw_wire` on a guardian/1 with a multisig `b` should give WIRE_MEMBER. Then `origin_status` and a ward grant should give GUARDIAN_INACTIVE or GUARDIAN_QUORUM_UNMET.
- **Prior:** II (confirmed), MEDIUM: it fails closed, but the recommended institutional setup cannot be used.
- **Phase-1 confidence:** high.

#### S3-H08: What happens to a `0x13` proposed while a `0x0c` is pending is not specified, so implementations split once the recovery resolves
- **Anchor:**
  - `SPEC-04:245`: the inertness list ends with "…OR `awaiting_activation == true`" and has no pending-recovery condition.
  - `SPEC-04:260`: only "overlapping `0x13` while `pending_reb` is open" is skipped.
  - `SPEC-04:218`: "(`RECOVERY_FORBIDDEN` for both bindings …)".
- **Hypothesis:**
  - The recovery pair confirms T_rec to a target that will abort. During the recovery window, the subject confirms a valid 0x13 (D_13 ≥ D_rec, so it matures after the recovery resolves).
  - The recovery aborts and B_k is restored. One implementation promotes b2_reg at h_13+D_13; another treats the proposal as inert.
  - Variant: if the recovery *promotes* instead, an implementation that never clears the pending rebind lets the old binding's 0x13 override the recovery.
- **Secure outcome required by spec:** One deterministic rule. The rule most consistent with `:218` is that proposals are inert while a recovery is pending.
- **Falsification test (Phase 2):** Check `expect_rebind_outcome` and `expect_active_name` at h_13+D_13+1, in both the abort and the promote variants.
- **Prior:** II, MEDIUM: implementations disagree on the active binding.
- **Phase-1 confidence:** medium.

#### S3-H09: A caller-supplied `(anchor_height, anchor_time)` with no 0x07 transaction backdates ward-approval evaluation, sidestepping later halts, subject end and recovery windows
- **Anchor:**
  - `SPEC-05:43`: "either both `anchor_height` and `anchor_time` or neither".
  - `SPEC-05:58`: "require a block time matching any supplied height/time pair".
  - `SPEC-05:59`: "For ANY anchored contract (`anchor_height` present …)".
  - `SPEC-05:45`: closures "scoped strictly to `observed_height <= h_anchor`".
  - `SPEC-05:71`: "A caller-supplied height cannot replace formation evidence" — but only for the neutrality check.
  - `vectors/RUNNERS.md:241`: `origin_status` accepts `at_height` and `at_time`.
- **Hypothesis:**
  - While still active, a guardian anchors `content_addr(assent)` with 0x01 at h_a ≤ h0. Later, after being halted, or after the subject has ended, the assent is presented with `anchor_height=h0`, a matching `anchor_time`, and no `contract_anchor_txid`.
  - The halt closure (observed_height > h0), SUBJECT_ENDED, newer roster revisions and RECOVERY_FORBIDDEN windows are all judged as of h0. Result: ADMIT for a contract that was never anchored.
  - The same applies to `at_time` in `origin_status` if it is not checked against block_times.
- **Secure outcome required by spec:** Use historical mode only with a verified on-chain anchor at exactly that height. Otherwise evaluate at tip (GUARDIAN_INACTIVE or SUBJECT_ENDED) or refuse with CHAIN_FRAME_INVALID.
- **Falsification test (Phase 2):** `assent` runner with the inputs above and a journal closure at h0+5 (or a confirmed end at h0+5). ADMIT means the hypothesis holds.
- **Prior:** I/II, MEDIUM: revocation or end status can be erased for anyone who trusts heights supplied by the presenter.
- **Phase-1 confidence:** low-medium.

#### S3-H10: A local `ActionProfileOverride.guardian_event_class` can lower the event class the verifier derives
- **Anchor:**
  - `SPEC-04:74`: "any unrecognized/custom action NOT in `registry/actions.json` **MUST fail closed to `contract_assent`** … MUST NEVER downgrade to `routine_read`".
  - `schemas/runner-contract.schema.json:9320,9373`: the override schema includes `guardian_event_class` with values up to and including `routine_read`.
  - `vectors/RUNNERS.md:122`: overrides inherit registry defaults.
- **Hypothesis:** An executor config sets a custom action, or `mail/send`, to `routine_read`. An implementation that reads the merged profile admits a ward grant approved only at the routine_read quorum (e.g. 1 of 8 guardians).
- **Secure outcome required by spec:** The class is derived from the registry only. Custom actions are `contract_assent` (or `custody_change` with `delegate`), so a lower-quorum grant is refused with `GUARDIAN_QUORUM_UNMET`.
- **Falsification test (Phase 2):** `invocation` runner with that `executor_cfg`, a ward grant declaring `event_class="routine_read"`, and one approval. ADMIT means the bug is present.
- **Prior:** II/I, MEDIUM: a third party's config weakens the ward's guardian quorum.
- **Phase-1 confidence:** medium-low.

#### S3-H11: `roster_seal` is still walked after State 4, so disposer+arbiter can brick an emancipated adult
- **Anchor:**
  - `SPEC-04:188`: "walks `origin/1`, `status_seal`, `roster_seal`, `binding_seal`, and active slot seals".
  - `SPEC-04:163`: "While `roster_seal` is spent and `seallink-guardian-roster/1` is not presented (or fails verification …), verifiers fail closed with `ORIGIN_STATUS_INCOMPLETE`".
  - `vectors/RUNNERS.md:188`: "…evaluate end, capacity, emancipation and roster".
  - The only institutional shutdown power the spec acknowledges is `status_seal` (`SPEC-04:277`).
- **Hypothesis:** After emancipation, disposer+arbiter spend `roster_seal` in a malformed way, or without presenting a roster. An implementation that always walks the roster returns ORIGIN_STATUS_INCOMPLETE for every action the adult takes.
- **Secure outcome required by spec:** At State 4 the roster and slot spines are ignored (ADMIT_AUTONOMOUS).
- **Falsification test (Phase 2):** Emancipate an adult, then confirm a malformed roster_seal spend, then run an autonomous grant.
- **Prior:** I/II, MEDIUM.
- **Phase-1 confidence:** low-medium.

#### S3-H12: A registrar-injected (inert) `link.origin` on b2_reg's FIRSTUPDATE — promote or abort?
- **Anchor:**
  - `SPEC-04:240`: "free of any `link.origin` across `[h_firstupdate, h_13 + D)`"; `:250`: "wrote **no `link.origin` at all**".
  - Versus `SPEC-04:64`: a registrar-injected link.origin "takes **zero** effect"; and `SPEC-02:156`: such values "MUST NEVER … taint `link.origin`".
- **Hypothesis:** A literal implementation aborts with `aborted_b2_invalid`; one that applies the SPEC-02 inertness rule promotes. The registrar, a third party, can cause verifiers to disagree on the active binding.
- **Secure outcome required by spec:** Treat it as inert and promote, deterministically.
- **Falsification test (Phase 2):** b2_reg with a registrar-funded FIRSTUPDATE carrying `{"link":{"origin":X}}`, then check `expect_rebind_outcome`.
- **Prior:** II, MEDIUM-LOW.
- **Phase-1 confidence:** medium.

#### S3-H13: A Step-3 activation written during a recovery window is applied after an *abort* but lost after a *cancel*
- **Anchor:**
  - `SPEC-04:259`: "…strictly gated on `pending_rec is None` … only the recovery veto is allowed during the wait".
  - `SPEC-04:263`: "Phase 2b … evaluate Step 3 from that maturity height through H inclusive. This covers a concurrent recovery that just aborted."
  - Phase 3 (cancel) runs after Phase 2b (`:264`), and the loop visits only scheduled heights (`:260`).
- **Hypothesis:**
  - A single b2_reg update writes `link.origin=oid` and also carries `0x10(H_rec)`. Alternatively, the activation is written mid-window and the cancel comes later.
  - At that height Phases 1 and 2b are skipped because the recovery is still pending, then Phase 3 cancels it. No later scheduled height re-runs Step 3, so `awaiting_activation` stays set and admission is refused with ORIGIN_BINDING_INVALID.
  - An implementation that does a final pass at eval_h would admit instead. The abort path, by contrast, applies the same update retroactively.
- **Secure outcome required by spec:** One rule for both the abort path and the cancel path.
- **Falsification test (Phase 2):** Build both variants and attempt live admission on b2_reg.
- **Prior:** II, MEDIUM-LOW.
- **Phase-1 confidence:** medium.

#### S3-H14: An `initial_vacant` slot carried by `retain_vacant` into revision ≥2, possibly renumbered — whether 0x12 is valid, and which slot's commitment it uses, is undefined
- **Anchor:**
  - `SPEC-04:120`: "`activation_mode = "initial"` is permitted ONLY from `initial_vacant` at `revision = 1`", and "…`h_spend < h_origin` MUST be rejected" (no refusal code given).
  - `SPEC-04:160`: retain_vacant covers a slot that "existed as a vacant or initial-vacant slot".
  - `SPEC-04:158`: "allowing deterministic slot renumbering".
  - `SPEC-04:118`: the commitment is taken from `slots[i]`.
  - `schemas/guardian.schema.json:117`: initial records have `revision: const 1`.
- **Hypothesis:**
  - Origin slot 3's untouched vacant_utxo is renumbered to slot 1 in revision 2. A 0x12 that spends it is read as valid by one implementation, `contested_burned` by another, and wire-invalid by a third.
  - If the check uses slot 1's commitment instead of slot 3's, disposer+arbiter can install the guardian committed for another slot.
  - "Rejected" pre-origin spends could map to either INCOMPLETE or `contested_burned`.
- **Secure outcome required by spec:** Commitments are keyed by the origin slot that owns the outpoint, and a retained initial_vacant slot has a defined state.
- **Falsification test (Phase 2):** Build that sequence and check `expect_slot_states`.
- **Prior:** II, MEDIUM-LOW.
- **Phase-1 confidence:** medium-low.

#### S3-H15: The recovery pair can permanently disable voluntary rebinding of `B_k` by intercepting 16 proposals with recoveries that are designed to abort
- **Anchor:**
  - `SPEC-04:244`: "allows at most **`16`** cancelled, intercepted, or aborted … (the counter resets to `0` whenever `active_binding` promotes…)".
  - `SPEC-04:264`: an intercept increments `aborted_rebind_count`.
  - `SPEC-04:212`: an aborted recovery (`aborted_rec_invalid`) keeps B_k.
  - `SPEC-02:339`: high-volume names MUST rebind before reaching 16,384 updates.
- **Hypothesis:** Each time the subject proposes a 0x13, the pair confirms a T_rec to a target that does not exist. That counts as an intercept but never promotes, so the counter never resets. After 16 rounds, every 0x13 is inert, and only the pair can reset the counter — by promoting, which is a hijack.
- **Secure outcome required by spec:** Intercepts that end in an abort should not use up the subject's budget, or this should at least be documented.
- **Falsification test (Phase 2):** Run 16 such cycles, then submit a valid 17th proposal and expect `"rejected"`.
- **Prior:** II/III (design), LOW-MEDIUM.
- **Phase-1 confidence:** medium.

#### S3-H16: How an incoming guardian's `seallink-assent/1` is tied to a specific appointment is not specified, so it can be replayed across appointments within the 72-hour TTL
- **Anchor:**
  - `SPEC-04:122`: "Incoming guardian `G_new` signs `seallink-assent/1` (`target_type = "seallink-guardian/1"`)".
  - `SPEC-04:132`: covers the anchor, TTL, role and gate rules, but says nothing about `target_id`, `party_id`, `party_role` or `party_name`.
  - `schemas/contract.schema.json:150-151` only requires `party_name`. Compare `SPEC-07:41`, which does pin `target_id` for migrations.
- **Hypothesis:** G's anchored assent for ward W1 is reused within 72 hours for a W2 appointment, or for a later tenure. Without a `target_id == id(guardian/1)` check, the tenure is active rather than `zero_authority`: guardianship without consent, and implementations split.
- **Secure outcome required by spec:** `zero_authority`.
- **Falsification test (Phase 2):** Use one assent across two guardian records and check the slot's authority.
- **Prior:** II, LOW-MEDIUM.
- **Phase-1 confidence:** low-medium.

#### S3-H17: Ward detection fails open when `firstupdate_self_funded` or `prev_input` is missing
- **Anchor:**
  - `SPEC-02:154`: "(`firstupdate_self_funded == false` or omitted), `updates[0]` is **deterministically non-owner-authored**".
  - `SPEC-04:64`: "`{}` NEVER unbinds".
  - `SPEC-04:37`: the gate applies only if `link.origin` appears in history or an origin bundle is presented, and the spec separately says it "MUST still fail closed rather than letting an unverified ward bypass guardianship".
- **Hypothesis:** The ward's `link.origin` appears only in its self-funded FIRSTUPDATE. Later values from the custodians omit it and publish `link.grant=K`. On a ChainView without the self-funded flag, the name looks unbound, so K signs as an autonomous actor and the guardian quorum is bypassed.
- **Secure outcome required by spec:** Fail closed when updates[0] carries `link.origin` and it is unknown whether it was self-funded. A literal reading admits.
- **Falsification test (Phase 2):** `invocation` runner with a ChainView that omits the flag.
- **Prior:** II (fail-open default), LOW-MEDIUM.
- **Phase-1 confidence:** low-medium.

#### S3-H18: Cap boundaries do not line up — `seen_binding_regs > 256`, the "257-hop" recovery cap, and "256 transitions"
- **Anchor:**
  - `SPEC-04:210`: "exhausting the `257`-hop `recovery_seal` walk cap (preserving active `B_k`…)".
  - `SPEC-04:217`: "`ORIGIN_STATUS_INCOMPLETE` if `len(seen_binding_regs) > 256`".
  - `SPEC-04:260`: 256-transition caps.
  - `SPEC-02:68`: `max_spend_hops = 257`.
- **Hypothesis:**
  - After 256 promotions there are 257 seen registrations, so the whole origin becomes INCOMPLETE instead of keeping B_k as promised.
  - The 257th T_rec is a burn under one reading and a valid recovery under another.
  - It is also undefined *when* a registration enters "seen" (at proposal or at promotion). So proposing the same B_2 again after a cancel is inert in some implementations and live in others.
- **Secure outcome required by spec:** Consistent caps, with B_k kept.
- **Falsification test (Phase 2):** Synthetic chains with 256 and 257 hops, plus a cancel-then-repropose case.
- **Prior:** II, LOW.
- **Phase-1 confidence:** low-medium.

#### S3-H19: The appointment and roster delay floor ratchets up permanently to 65535
- **Anchor:**
  - `SPEC-04:96`: "Every `seallink-guardian-roster/1` MUST satisfy `effective_delay_blocks >= active_roster.appointment_delay_blocks`".
  - `SPEC-04:163`: "Initialize the delay floor … and replace it with each accepted revision’s `effective_delay_blocks`".
- **Hypothesis:** One roster at 65535 forces every later roster and appointment, even after institutional keys rotate, to wait about 15 months. I looked for a way to bypass the delay and found none (see the "Areas reviewed" section).
- **Secure outcome required by spec:** Read literally, lower values are refused. This is a design risk rather than a bug.
- **Falsification test (Phase 2):** R2 at 65535, then R3 with new keys at 144 should be refused.
- **Prior:** III/II, LOW.
- **Phase-1 confidence:** high that it behaves this way, low that it counts as a defect.

#### S3-H20: Hybrid public-key encodings (prefix 0x06/0x07) get past the HASH160 disjointness check
- **Anchor:** `SPEC-04:195` rule (1) hashes only the `02‖x`, `03‖x` and `04‖x‖y` forms.
- **Hypothesis:** A binding output before the trigger, `76a914 HASH160(06/07‖x‖y) 88ac` (consensus-valid in legacy P2PKH), passes the check.
- **Secure outcome required by spec:** `GUARDIAN_TRANSFER_PENDING`.
- **Falsification test (Phase 2):** Emancipate with that pre-trigger script present.
- **Prior:** II, LOW (it needs collusion with whoever names the key).
- **Phase-1 confidence:** medium.

#### S3-H21: `observed_height` is defined only for mempool halts, so historical verdicts after a reorg diverge
- **Anchor:** `SPEC-04:130`: "Record a mempool halt at `observed_height = tip_height + 1`". The same paragraph requires a closure before advancing on a *confirmed* spend, but gives no `observed_height` rule for it.
- **Hypothesis:** A halt confirmed at h_s is persisted and then reorged out. A contract anchored at h_s on the new chain is refused if the stored value is `h_s` and admitted if it is `tip+1`.
- **Secure outcome required by spec:** One normative value.
- **Falsification test (Phase 2):** Seed the journal with each candidate value and run a historical assent at h_s.
- **Prior:** II, LOW.
- **Phase-1 confidence:** medium.

#### S3-H22: The status-spine table has no row for a mempool or shallow spend *with* a matching `end/1` or `capacity/1`
- **Anchor:**
  - `SPEC-04:54-56`: one row for "Confirmed `0x09` (`>= required_depth`) matching…", and one for "Spent in mempool … without matching presented `capacity/1` or `end/1`".
  - `SPEC-04:198`: a durable closure is written on a *confirmed* end. SUBJECT_ENDED creates a closure in the registry.
- **Hypothesis:** Implementations return INCOMPLETE, or SUBJECT_ENDED with a durable closure built on data that could be reorged (a permanent false "subject ended" if the authority signs conflicting records), or State 3 for a mempool capacity record.
- **Secure outcome required by spec:** ORIGIN_STATUS_INCOMPLETE and no closure until the spend reaches the required depth.
- **Falsification test (Phase 2):** A depth-1 or mempool end spend with a matching record; check the verdict and the journal.
- **Prior:** II, LOW.
- **Phase-1 confidence:** medium.

#### S3-H23 (contradiction): Refusal code for a shared x-coordinate between disposer and arbiter — `CHAIN_SCRIPT_UNSUPPORTED` by pipeline order versus the promised `ORIGIN_UNVERIFIED`
- **Anchor:**
  - `SPEC-01:205`: "return the **first** failure".
  - `SPEC-01:258` (Step 9b.6): "pairwise distinct 32-byte x-coordinates across all keys within the same `ScriptPolicy`" → CHAIN_SCRIPT_UNSUPPORTED.
  - Versus `SPEC-01:262` (Step 10): "(`ORIGIN_UNVERIFIED` on any shared x-coordinate between `disposer_pk` and `arbiter_pk`…)"; `SPEC-04:73`; and `SPEC-04:96`: "unifying all … key-overlap refusals to **`ORIGIN_UNVERIFIED`**".
- **Hypothesis:** An origin with `02X…`/`03X…` must have `roster_seal = both_of_2(02X,03X)` (and likewise recovery_seal, `next_roster_policy`, `new_vacant_policy`). That fails Step 9b.6 before Step 10 runs.
- **Secure outcome required by spec:** One code, pinned by test vectors.
- **Falsification test (Phase 2):** `raw_wire` on such an origin or roster.
- **Prior:** II (confirmed), LOW (only the refusal code differs).
- **Phase-1 confidence:** high.

#### S3-H24: Recursive origin verification is bounded only per branch, with no overall budget, so work grows exponentially on DAGs
- **Anchor:** `SPEC-04:132`: "at most **8 distinct `origin_id`s including the root** along any single recursion path (allowing diamond DAGs …)".
- **Hypothesis:** Issuer, authority, approving-guardian and incoming-guardian (`zero_authority`) checks all recurse. A trusted issuer arranges about 64 origins as a shared DAG of depth 8. Without memoization, verification grows roughly as fan-out^8, and each node walks a history of up to 16,384 entries.
- **Secure outcome required by spec:** Bounded work: memoize, or fail closed when a global budget is exceeded.
- **Falsification test (Phase 2):** Instrument the number of verification calls and the time taken as depth increases.
- **Prior:** I/II, LOW (requires a trusted issuer).
- **Phase-1 confidence:** low.

### Clean-room contradictions confirmed from documents alone

1. **S3-H07:** `schemas/guardian.schema.json:124-138,170-184` (both active_policy keys must be `CompressedPubkey66`) versus `SPEC-04:96`, `:73`, `:27` and `schemas/origin.schema.json:64` (a BranchKeySpec m-of-n disposer is used in either_of_2). An active_policy that follows the prose, with a multisig disposer, is refused by the schema (WIRE_MEMBER). Every active_policy the schema accepts is then refused by the prose check (CHAIN_SCRIPT_UNSUPPORTED).
2. **S3-H04:** `SPEC-04:259` ("`0x10` cancellation on `b2_reg` is **strictly denied**") versus `SPEC-04:264`, `:256`, `:219`, `:229` (permitted while `awaiting_activation`). For the same 0x10 against a recovery opened during `awaiting_activation`, one reading cancels it and the other promotes the target.
3. **S3-H03:** `SPEC-04:179` (`block_times[h_promo] >= T`) versus `SPEC-04:195` (`block_times[h_rec] >= T`; a 0x0c that matures after T "MUST NEVER auto-emancipate"). For MTP(h_rec) < T ≤ MTP(h_promo): ADMIT_AUTONOMOUS versus GUARDIAN_TRANSFER_PENDING.
4. **S3-H23:** `SPEC-01:205/258` pipeline order versus `SPEC-04:73/96` and `SPEC-01:262`. For an overlapping disposer/arbiter: CHAIN_SCRIPT_UNSUPPORTED versus ORIGIN_UNVERIFIED.

Textual tension, **not claimed** as confirmed: `SPEC-04:132` ("…and no later confirmation above `eff_h(R + 1)`") versus `SPEC-04:159` ("including when the current spend confirms above the cutoff"). The `:132` wording could be read as listing one included case rather than as an exclusion (see S3-H06).

### Areas reviewed and judged sound

- **Byte layouts:** `0x0c` (78-byte script, 70-byte payload, push 0x46) and `0x13` (82-byte script, 74-byte payload, push 0x4a) agree across SPEC-02 §5.2, SPEC-04 §2.2/§6.1 and the registry. Txid byte order (display order), little-endian vout and delay, `allowed_locators ["0x00"]` and `0x0b` (50 bytes) are consistent.
- **Schema bounds:** `revision_size`, slots, QuorumMap, GuardianApprovals (1..8); delays (1..65535 everywhere); `name_recovery.delay_blocks` (144..525600); voluntary delay (144..525600, capped by the profile at 35000) are all consistent. `required(E) ≤ revision_size` always holds (num ≤ den, min ≤ N), and the monotonicity check exists.
- **Event classes:** the registry mapping is consistent (mail/list and mail/read are routine_read; the rest are effect_grant; `agent/session` is `requires_contract`, so contract_assent). The assent schema forbids `guardian_context` on guardian/1 targets. The slot-bound approval digest, plus revision and name in the payload, prevents replay across slots, names and revisions.
- **Delay bypass by a stale appointment, or seizure by a guardian subset:** I looked and the design holds. There is no `retain_pending`; a retained outpoint spent inside the window becomes `contested_burned`; the floor follows accepted revisions; `h_app ≥ eff_h(R)` applies to `new_vacant`; roster and appointment changes need disposer+arbiter; a guardian can only resign or burn its own slot.
- **Rebind (0x13) handling:**
  - Post-cancel isolation of B_2 (no scanning past `min(deadline−1, cancel_height)`) is sound.
  - Handover-block ordering is explicit: the State-4-establishing update must come strictly before T_rebind, and the same transaction is inert.
  - Non-SegWit-v0 b2_reg is caught at (v), by custody breaks before T_offer, by the script-invariance check after T_offer, and by Witness Profile W on T_offer.
  - A B_2 near expiry requires liveness at H+1 and counts same-block renewals.
  - Truncated frames fail exact-length decoding and become inert under the stated cap ordering.
- **Recovery (0x0c):**
  - Anti-bricking against a hostile B_1 holds: veto eligibility is by the update's own index (`u_idx < 16384`), lineage errors are isolated, and `recovery_burned` is non-fatal while an open recovery continues.
  - Residual: a B_1 inflated beyond an adapter's fetch limit hits the "zero truncation waiver" (an SPEC-02 adapter issue).
  - `aborted_rec_invalid` does not burn the seal and keeps the continuation. The only stall is ORIGIN_STATUS_INCOMPLETE for a pair-chosen unspent target with role keys.
- **Automaton budget:** `MAX_AUTOMATON_STEPS` cannot be reached by third parties; every event is owner-authored or institutional, giving roughly ≤600 state changes per binding.
- **Subject end:** `SUBJECT_ENDED` takes precedence over `RECOVERY_FORBIDDEN`. An ended subject cannot be revived at live tip; the only route is the caller-chosen historical height in S3-H09.
- **Closures and walks:** closures are persisted before the walk advances, and an evicted halt does not resurrect the guardian. `0x0b(cred)` isolation of seal-anchored records is fine; only the word "later" is ambiguous. A scan miss (`absent_from_utxo`) keeps the slot halted, which fails closed but needs an adapter that indexes which transaction spent each output.
- **zero_authority:** an ex-guardian's own retroactive `0x0b` voids only its own tenure, by design of 0x0b; successors are unaffected.
- **State-3 lockout and sticky State 4:** the same-block case is handled. The "EXCEPT" clause forces disclosure of T for life if a historical `0x10` predates an emancipation not based on capacity — a privacy cost by design.
- **Mempool T_rec:** it does cause ORIGIN_STATUS_INCOMPLETE, but the freeze is limited by Namecoin's near-empty blocks and by the 257-hop budget, because one replacement eventually confirms.
- **Cosmetic:**
  - `SPEC-04:132` names `0x01` `SINGLE_ANCHOR` while the registry calls it `GRANT_ISSUANCE`.
  - The schema forbids `majority_commitment` on a person without a guardian policy where the prose is silent; this is not a contradiction.
  - Slot `vacant_utxo` uses `Outpoint` (vout up to 4294967295), whereas other seals use `SealVout` (up to 4294967294).

All paths are relative to the repository root of the audited worktree (HEAD a44447f). Only the allowed spec, profile, schema, registry, CONFORMANCE and RUNNERS files were read; nothing was written.
## 8. Surface S4: Contracts (`h_formation`), `0x14` transparency logs, TEA, revocable `0x0b` and Gatekeeper

_Sub-reader output for surface S4, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S4-H01: A third party can turn the issuer's own `0x0b(role)` compromise break into a permanent `LOG_COMPROMISED` on an honest log
- **Anchor:** SPEC-05:116 says a `0x0b(role ∈ {cred, notary, release})` break "applies **strictly to issued objects and SMT state records** … anchored at `h_anchor >= h_c` (surviving at `h_anchor < h_c`), and **NEVER retroactively kills the `0x14` checkpoint spine**". But SPEC-05:239 says "A confirmed `0x0b(role)` cutoff at or before introduction invalidates the affected signing policy … Without inclusion, use the confirmed target height and evaluate the cutoff for each eligible policy segment". SPEC-05:240 then lists `CRED_ISSUER_CLOSED` among the conclusive authorship failures, and SPEC-05:230(i) convicts on a "conclusively invalid signature/role/`0x0b`". SPEC-05:250 makes the result "unconditionally blocking **100%** of acts, releases, and credentials of `log_id`".
- **Hypothesis:** An honest notary or credential log holds a revocation record R, signed by `link.<role>` policy P and introduced at checkpoint `cp_k` (height `h_k`). The issuer later publishes `0x0b(role, compromised_policy=P, h_c)` as a routine compromise response.
  - (a) If `h_c ≤ h_k`, anyone submits a Mode 3 absent-slot proof (`cp_a = cp_{k-1}` absent, `cp_b = cp_k`, `delta == 1`) or a Mode 2c/3d proof. P is invalidated, the authorship failure is "conclusive" (`CRED_ISSUER_CLOSED`), and the verifier persists `LOG_COMPROMISED`.
  - (b) If `h_c > h_k` (the issuer deliberately chose a cutoff after its last honest record), the prover omits `rec_b_inclusion` and uses `cp_b` = the current head (`h_b ≥ h_c`), with `delta ≥ 2`, Mode 3d (with `rec_a`) or Mode 2c. The cutoff is then evaluated "at the confirmed target height", so P counts as cut off.
  - Either way, every pre-`h_c` credential or act in the log is blocked, which contradicts §4.1.
  - Alternative reading to settle in Phase 2: "confirmed … at or before introduction" might mean the break's own confirmation height. Under that reading, (a) and (b) are defended.
- **Secure outcome required by spec:** The break refuses only the affected records and items individually. A record introduced before `h_c` stays authentic. `verify_log_fraud` should refuse without closing (`CHAIN_FRAME_INVALID`, zero journal writes), and no `ClosureSubject(log)` is written.
- **Falsification test (Phase 2):** Build a log where P signs R at `cp_k`, then publish `0x0b(notary, P, h_c)` for `h_c ≤ h_k` and for `h_c > h_k`. Run Mode 3 with `delta == 1` (with and without inclusion), and Mode 3d/2c with `cp_b` = head and no inclusion. Record the verdict and any closure, then verify an act anchored before `h_c` in the same log.
- **Prior:** II (§4.1 survival guarantee vs. the §6 authorship rule), BLOCKER/HIGH. Any third party can permanently brick an honest credential or notary log once the issuer responds to a key compromise.
- **Phase-1 confidence:** medium-high

#### S4-H02: Raw Mode 4 across a handover may convict every honest successor L2
- **Anchor:** SPEC-05:248 convicts when the successor "fails ANY successor invariant — including … invalid handover `predecessor_*` / `denials_root`, OR any Mode 4a–4d chain violation below!". SPEC-05:247 handles a terminal `cp_prev` by requiring "`fraud.log_id == L2`". The 4a–4d checks at SPEC-05:249 are `cp_prev.terminal == true`, `cp_next.seq != cp_prev.seq + 1`, the `prev_checkpoint_id` chain, and the cumulative count. The only carve-out is SPEC-05:241: "A transition to a subsequent checkpoint within one epoch requires `cp_prev.payload.terminal == false`. Terminal handover follows the successor epoch rules."
- **Hypothesis:** Anyone supplies `cp_prev` = L1's honest terminal-with-handover checkpoint, `cp_next_raw_hex` = the public bytes of L2's honest seq-1 checkpoint, and `fraud.log_id` = the deterministic L2.
  - If the raw handover branch applies 4a–4d literally, the honest L2 fails all four: `cp_prev` is terminal, `1 ≠ k+1`, there is no `prev_checkpoint_id`, and the cumulative count resets per epoch. L2 and every item in it are closed with `LOG_COMPROMISED`.
  - Variant: structured Mode 4 genesis (`cp_prev` omitted) treats a missing or unauthenticated predecessor as a "handover invariant" violation.
- **Secure outcome required by spec:** The successor is fully lawful, so the verifier returns `CHAIN_FRAME_INVALID` with zero closures.
- **Falsification test (Phase 2):** On an honest L1→L2 fixture, run `verify_log_fraud` (raw) as above and expect `CHAIN_FRAME_INVALID` with `expect_zero_closures`.
- **Prior:** I/II, BLOCKER. One public proof kills any honest log after a handover.
- **Phase-1 confidence:** low-medium

#### S4-H03: The new D28 "terminal checkpoint below the persisted max_seq → `LOG_COMPROMISED`" rule may fire before full authentication
- **Anchor:** SPEC-05:160: "A terminal checkpoint below the persisted maximum sequence requires a durable `LOG_COMPROMISED` decision on both historical and head reads." The zero-pre-auth overlay rule is at SPEC-06:210, and SPEC-05:222 states "offline unanchored equivocation is intentionally excluded".
- **Hypothesis:** The new check runs on a presented payload with `terminal == true` and `seq < log_heads[log_id].max_seq` before the signature, the `0x14` commitment and the active-chain spine are verified. That includes historical `LogCtx.checkpoint` handling and nested ticket verification, which persists "authenticated terminal closures" (SPEC-05:204). An attacker supplies a forged, invalidly signed, orphaned-fork or unanchored terminal payload carrying the victim's `log_id`. Every stateful verifier the attacker reaches then permanently closes the honest log.
- **Secure outcome required by spec:** Only a terminal checkpoint authenticated on the active chain may trigger the rule. Anything else gets a non-closing refusal with zero writes.
- **Falsification test (Phase 2):** Seed the journal with `max_seq = 10`. Present terminal seq-5 payloads that are (i) unsigned, (ii) validly signed but anchored only in an orphaned block, and (iii) never anchored. Present each as a head and as a historical item, and inspect the journal closures.
- **Prior:** I, BLOCKER. This would be unauthenticated permanent bricking.
- **Phase-1 confidence:** low

#### S4-H04: Mode 4 `peaks[]` length is unbounded, enabling false conviction
- **Anchor:** SPEC-05:249: "given optional `peaks[]` of length `popcount(cp_prev.seq - 1)` matching `cp_prev.checkpoints_root`, violates `append_rfc9162_leaf(peaks, cp_prev.seq - 1, C_{…}) == cp_next.checkpoints_root`". In `log.schema.json` LogFraudProof Mode 4, `peaks` has only `maxItems: 64`.
- **Hypothesis:** Take honest `cp_prev` at seq 6 (N = 5, popcount 2) and `cp_next` at seq 7. The prover supplies `peaks = [cp_prev.checkpoints_root]`. This trivially folds to the root, but appending yields `M(M(P0..3, C4), C5)` instead of the honest `M(P0..3, M(C4, C5))`. If the length precondition is not enforced, this counts as a "violation" and convicts an honest consecutive pair.
- **Secure outcome required by spec:** When `len(peaks) ≠ popcount(cp_prev.seq − 1)`, either ignore `peaks` or return a non-closing `CHAIN_FRAME_INVALID`.
- **Falsification test (Phase 2):** Structured Mode 4 on an honest seq-6/seq-7 pair, with `peaks` = [root], and separately with `peaks` = correct list plus one extra entry.
- **Prior:** I, BLOCKER.
- **Phase-1 confidence:** low

#### S4-H05: A `0x0b(log_seal)` freeze permanently erases post-`h_c` revocations, and "re-revoke on a successor epoch" cannot be done
- **Anchor:** SPEC-05:117(b): the frozen head is EOL-equivalent, "preserving all historical items confirmed `< h_c` permanently". SPEC-05:114: the freeze "propagates across handovers to EVERY descendant log `L_{k+1}` … confirmed at `>= h_c`", and an unscoped freeze covers "ALL `0x14` logs under `(issuer.name, issuer.registration)`". SPEC-05:160: "Operators MUST re-revoke on a successor epoch." Items are bound to their lineage by SPEC-05:129 ("`cp.log_id == credential.log_id`") and SPEC-05:179.
- **Hypothesis:** After a freeze, items anchored before `h_c` can only be checked against their own lineage's frozen head. Every successor epoch is frozen too, and a fresh root lineage cannot carry denials for items bound to the old `log_id`.
  - Every revocation recorded at or after `h_c` is lost forever, and no future revocation of those items is possible. Revoked diplomas, acts and releases become admissible again.
  - Separately, the name-owner key (or a thief holding it without breaking custody) can publish a backdated log-scoped freeze to roll the SMT back to any earlier head. That un-revokes items with no reinstatement record, bypassing `allow_reinstatement = false` and Gatekeeper `target:` vetoes.
- **Secure outcome required by spec:** Some revocation path must survive the freeze. At minimum, a verifier with `allow_reinstatement = false` must still refuse an item whose key was revoked in any authenticated checkpoint.
- **Falsification test (Phase 2):** Anchor X at `cp_3`, revoke X at `cp_6` (height ≥ `h_c`), then publish `0x0b(log_seal, log_id=L, h_c)`. Verify X against the frozen head with `allow_reinstatement = false` and `expected_log_id` pinned. Then try any successor or new-lineage re-revocation.
- **Prior:** II, HIGH. Revocation erasure, triggered as a side effect of a legitimate compromise response or deliberately by whoever holds the owner key.
- **Phase-1 confidence:** medium-high

#### S4-H06: A deliberate custody break after the fact defeats fraud conviction
- **Anchor:** SPEC-05:238: "Validate the pinned registration, unbroken custody and the relevant origin proof first. … A custody break … refuses the proof without a log closure." SPEC-05:240: "A custody break always takes precedence." By contrast, SPEC-02:158 says historical reads stop at `h_seg > at_height` so later breaks "can NEVER brick pre-theft … logs, or records".
- **Hypothesis:** A dishonest operator commits fraud at `cp_b` (Mode 3a deletion of a revocation, Mode 2a omission, or Mode 4c chain break). Afterwards it breaks custody itself at `h_seg > h_b`, for example by moving the name output to a legacy P2PKH or a non-template P2WSH script.
  - If the implementation checks custody through the tip, or applies this precondition to all of Modes 2, 3 and 4 rather than only to signature-based convictions, every proof is refused without a closure.
  - Items keep verifying against the last pre-`h_seg` head, which is never superseded (post-break checkpoints fail custody). The result is revocation erasure with no conviction.
- **Secure outcome required by spec:** Custody is evaluated over `[h_0 or h_a, h_b]` only, structural modes do not need authorship, and `LOG_COMPROMISED` is persisted.
- **Falsification test (Phase 2):** Mode 3a, Mode 4c and Mode 3d proofs on a log whose issuer name has a custody-breaking transfer after `h_b`. Expect conviction in every case.
- **Prior:** I/II, HIGH.
- **Phase-1 confidence:** medium

#### S4-H07: The warm (stateful) handover path may skip the `predecessor_terminal_denials_root` check, letting a successor wipe revocations
- **Anchor:** SPEC-05:177: "`seq == 1` `predecessor_terminal_denials_root` MUST equal the verified terminal predecessor payload's `denials_root`". But SPEC-05:201 defines a mismatched warm persisted head "normatively as: wrong `role`, `terminal != true`, mismatched `(issuer_name, issuer_registration)`, `handover_next_outpoint != child.genesis_seal_outpoint` …, OR conflicting `log_root_height`" — `denials_root` is not in the list. In `runner-contract.schema.json`, LogHeadSeed `denials_root` is optional.
- **Hypothesis:** An operator starts L2 seq 1 by legitimately spending L1's handover seal, but sets `predecessor_terminal_denials_root = denials_root = SMT_EMPTY_ROOT`, with `log_id` recomputed to be self-consistent. A warm verifier holding L1's terminal head checks only the normative mismatch list. It accepts L2, and every revocation from L1 disappears for stateful verifiers. Cold verifiers with `predecessor_chain` would still refuse.
- **Secure outcome required by spec:** `CHAIN_FRAME_INVALID` with zero head writes, and Mode-4 conviction is available.
- **Falsification test (Phase 2):** Seed L1's terminal head (with `denials_root` set, and a variant with it missing). Present the forged L2 seq-1 head with an L1 credential that was revoked in L1.
- **Prior:** I, HIGH (revocation erasure).
- **Phase-1 confidence:** low-medium

#### S4-H08: A Gatekeeper absent-notary proof can come from a different log of the same notary
- **Anchor:** PROFILE-artifact:39 requires pre-validating "`absent_notary_proof.log_id ∈ {trusted_notary.log_id, head_checkpoint.log_id}`". PROFILE-artifact:38 expects a "`predecessor_chain` handover whose `valid_log_ids` includes the pinned `log_id`".
- **Hypothesis:** Pre-validation accepts the head's own `log_id`. If the lineage check against `trusted_notary.log_id` is missing, or `expected_log_id` is taken from the proof, a ticket presenter can use the same notary's other log (for example an old permanent-EOL log with no `target:` revocation). That discharges the hardened-mode absent-notary veto while the pinned log has `target:<T>` revoked.
- **Secure outcome required by spec:** `TICKET_PROOF_INVALID` with zero journal mutation.
- **Falsification test (Phase 2):** Hardened policy pinning notary log L_pin, where T is revoked in L_pin. Present an absent proof whose head is notary log L_other (same `(name, registration)`, role notary, permanent EOL).
- **Prior:** I, HIGH (hardened-mode veto bypass).
- **Phase-1 confidence:** low-medium

#### S4-H09: Edge cases in the authorship interval may convict honest logs
- **Anchor:** SPEC-05:238: "Test the signature against every owner and role policy active in the closed interval … Include both endpoints and every intervening policy change." SPEC-05:240: "An owner mismatch alone is inconclusive" and the conclusive set includes `NAME_ROLE_CHANGED`. SPEC-05:184: identity is matched "strictly on `(issuer.name, issuer.registration)` (NOT exact `owner_policy`)".
- **Hypothesis:** Each of these could flip an honest record to "conclusively invalid" in Mode 2c, 3(i) or 3d, or in a Mode 4 raw signature check:
  - (a) A `link.<role>` rotation confirms in the same block as `cp_b`, and resolution at that height returns only the new policy.
  - (b) The "wrong issuer" check compares the full `RoleIssuerPin` (`owner_policy`/`role_policy`) instead of `(name, registration)`.
  - (c) `NAME_OWNER_MISMATCH` or `NAME_EXPIRED` is treated as conclusive.
  - (d) The signature is evaluated only at `h_b` rather than across the union of `[h_a, h_b]`.
  - (e) At a root genesis whose `FIRSTUPDATE` was funded by a registrar, `h_0` is taken as the registration height.
- **Secure outcome required by spec:** No conviction. A non-closing refusal at most.
- **Falsification test (Phase 2):** One honest fixture per case, run through Mode 3 (`delta == 1` and `delta ≥ 2`) and Mode 2c.
- **Prior:** I, HIGH (false conviction).
- **Phase-1 confidence:** low-medium

#### S4-H10: `prev_record_id` is never defined; Mode 3c implies `content_addr` while other chains use `object_id`
- **Anchor:** SPEC-05:218 only says records "require `prev_record_id` iff `state_seq >= 2`". Its meaning is implied solely by Mode 3c at SPEC-05:237: "at `delta == 1`: … OR `rec_b.prev_record_id != content_addr(rec_a)`". Compare the verdict chain at SPEC-05:92: "`prev_verdict_id == object_id(prev.payload)`". The schema field (`log.schema.json` LogRevocation/LogReinstatement `prev_record_id`) has no description.
- **Hypothesis:** Issuer tooling that follows the `*_id = object_id` convention builds honest reinstatements that anyone can convict with Mode 3 included-slot at `delta == 1`. Normal item verification never checks `prev_record_id`, so the mistake is invisible until a fraud proof arrives.
- **Secure outcome required by spec:** One normative definition shared by signers and verifiers. Under the current text, conviction is spec-conformant, which is the hazard.
- **Falsification test (Phase 2):** A reinstatement with `prev_record_id = object_id(rec_a.payload)`, then Mode 3 at `delta == 1`.
- **Prior:** II, HIGH (latent false-conviction hazard across clean-room issuers).
- **Phase-1 confidence:** low-medium

#### S4-H11: Re-anchoring a valid credential late may poison it through a durable per-credential closure
- **Anchor:** SPEC-05:105: anchoring is via a "presenter-supplied confirmed `OP_RETURN` action `0x09` …"; "Presenters SHOULD supply the earliest confirmed anchor transaction." No input authorship is required. SPEC-05:124: "Persist and return `CRED_ISSUER_CLOSED` for an authentic signature covered by the cutoff." SPEC-05:118–119: closures are role-keyed `(cause, name, registration, role, policy_sha256)`, and "A height below the cutoff is unaffected".
- **Hypothesis:** A third party who holds the bytes of a valid eternal or revocable credential posts a new `0x09` commitment at a height ≥ `h_c` and presents it to a stateful verifier. If the implementation persists `credential:<id>` with cause `CRED_ISSUER_CLOSED` instead of a policy-scoped role closure, the holder's later presentation with the original anchor (below `h_c`) is permanently refused.
- **Secure outcome required by spec:** A role closure only. The presentation with the early anchor is admitted.
- **Falsification test (Phase 2):** As described; then inspect the closure keys and the verdict on the second presentation.
- **Prior:** III/I, HIGH if confirmed (anyone can falsely revoke a credential).
- **Phase-1 confidence:** low

#### S4-H12: Contract-party continuity may be accepted across a 0x0c recovery, not only a 0x13 rebind
- **Anchor:** SPEC-05:27: "Require the old binding ID to be a superseded member of the verified voluntary rebind chain." SPEC-04:220: "Old grants bound to the old name/key NEVER carry over to a recovered name."
- **Hypothesis:** An implementation that checks "superseded binding of the same origin" accepts B_k reached through a disposer-plus-arbiter `0x0c` recovery. The recovery authorities then take over the party's contract role: issuing or receiving contract-bound grants, or signing terminations.
- **Secure outcome required by spec:** `CONTRACT_TERMS_MISMATCH` (or `ORIGIN_BINDING_INVALID`) for any binding reached through recovery.
- **Falsification test (Phase 2):** Party pinned to B_1, recovered via `0x0c` to B_2 controlled by the recovery authorities. B_2 issues a contract-bound grant and signs a detached `either_party` termination.
- **Prior:** I, HIGH.
- **Phase-1 confidence:** low-medium

#### S4-H13: A freeze cannot recover stateful verifiers whose persisted head is an attacker's terminal checkpoint
- **Anchor:** SPEC-05:117(c) and SPEC-05:214 say any persisted `prev_head` at height ≥ `h_c` "MUST ratchet `journal.log_heads[log_id]` down". SPEC-05:160 says "A freeze may ratchet a nonterminal head back to the last valid checkpoint. It cannot resolve a contradiction about termination."
- **Hypothesis:** An attacker holding both `log_seal` and the role key appends a terminal (EOL) checkpoint after `h_c`, and stateful verifiers persist it. Once the owner publishes the freeze:
  - Under SPEC-05:160, those verifiers never ratchet. They refuse forever (stale rollback `CHAIN_FRAME_INVALID`) or close the log.
  - Cold verifiers admit the same items before `h_c`.
  - The freeze rescue therefore fails precisely for stateful Gatekeepers, and pre-`h_c` items die there.
- **Secure outcome required by spec:** Under 117(b): an EOL-equivalent frozen head, and items before `h_c` admitted.
- **Falsification test (Phase 2):** Seed a persisted terminal head at height ≥ `h_c`, publish the freeze, and verify an item before `h_c` against the last pre-freeze head.
- **Prior:** II (see contradiction C2), MEDIUM-HIGH.
- **Phase-1 confidence:** medium

#### S4-H14: A pre-TEA predecessor suffix is both required and forbidden
- **Anchor:** SPEC-05:170(ii) resolves `pred_terminal` "from … authenticated pre-TEA `predecessor_chain` suffix walking backwards from `(anchor.predecessor_log_id, …)` down to `L_pre` with zero trailing entries". SPEC-05:172 says "any trailing entries in `predecessor_chain` strictly below `TrustedEpochAnchor` MUST fail closed **`CHAIN_FRAME_INVALID`**". SPEC-05:162 says "Split a supplied predecessor chain at the TEA epoch".
- **Hypothesis:** A cold verifier pinned to a TEA cannot verify an item in an epoch before the TEA, because the suffix is rejected. Its historical items are unverifiable, despite "NEVER blocking historical … items … in earlier pre-TEA epochs". Alternatively, an implementation that accepts the suffix may not charge its spine walks to `max_total_0x14_steps`, which is a CPU risk: 63 suffix entries times up to 4095 steps.
- **Secure outcome required by spec:** Contradictory, see C1.
- **Falsification test (Phase 2):** TEA at L2 (predecessor L1), cold journal, item in L1 at a seq below the terminal, `predecessor_chain = [L1_term]`. Also a 63-entry suffix while counting UTXO steps.
- **Prior:** II, MEDIUM.
- **Phase-1 confidence:** high that the text is contradictory

#### S4-H15: A TEA-pinned verifier may be unable to convict fraud that lies below the TEA
- **Anchor:** SPEC-05:170: a TEA "governs strictly the head & handover ancestor walk (… `predecessor_chain`, and `verify_log_fraud`)". SPEC-05:172 says the walk "**MUST actually encounter**" the TEA, plus the strict stop. SPEC-05:222 requires checkpoints "tracing back to `genesis_seal_outpoint` or a pinned `TrustedEpochAnchor`".
- **Hypothesis:** A Mode 2 or 3 proof whose `cp_a` (or a Mode 4 proof whose `cp_prev`) sits below the TEA, in its epoch or an earlier one, is refused `CHAIN_FRAME_INVALID`, either because the walk misses the TEA or because suffix entries are trailing. An omission or deletion committed before the TEA, which persists in the head SMT, can never be convicted by verifiers that pin it.
- **Secure outcome required by spec:** Conviction when `cp_b` is at or above the TEA and `cp_a`'s ancestry is proven.
- **Falsification test (Phase 2):** A TEA-pinned `verify_log_fraud` run with `cp_a` before the TEA and `cp_b` at the head.
- **Prior:** I/II, MEDIUM-HIGH (evasion).
- **Phase-1 confidence:** low-medium

#### S4-H16: A provisional-gossip veto can be overridden by a reinstatement from an unrelated lineage
- **Anchor:** PROFILE-artifact:30: "Do not discard it merely because its log ID differs from the current head. Return `ARTIFACT_POLICY_DENIED` … unless … the verified fresh active-chain head proves a reinstatement for that same actor, role and denial key at `head_state_seq > gossip.state_seq`."
- **Hypothesis:** An unpinned trusted notary N had once revoked and then reinstated `target:T` (`state_seq` 2) in an old, permanently EOL'd log L_old. N now gossips a fresh revocation of T in an independent new lineage (`state_seq` 1). The presenter includes N's old pass act from L_old with L_old's head, and since 2 > 1 the veto is lifted. `state_seq` values cannot be compared across lineages.
- **Secure outcome required by spec:** The veto is kept unless the reinstatement is in the same lineage as the gossip.
- **Falsification test (Phase 2):** Standard-mode ticket built as described.
- **Prior:** II, MEDIUM (pinned notaries are unaffected).
- **Phase-1 confidence:** medium

#### S4-H17: "A handover successor at sequence 1 cannot add a batch" is enforced nowhere
- **Anchor:** SPEC-05:239: "A handover successor at sequence 1 cannot add a batch." Compare SPEC-05:237 (only "performs zero SMT state transitions"), SPEC-05:242 (the Mode 4 seq-1 checks have no handover batch rule), and the admission order at RUNNERS.md:189 (only `(batch_count == 0) == (batch_root == EMPTY_BATCH_ROOT)`).
- **Hypothesis:** An honest L2 seq 1 that issues items (`0x01` entries, `denials_root` unchanged) is admitted by one implementation, refused by another, or convicted through Mode 4 raw "fails ANY successor invariant". Implementations diverge, possibly into false conviction.
- **Secure outcome required by spec:** Undefined.
- **Falsification test (Phase 2):** L2 seq 1 with `batch_count = 3`, issue entries only. Check `verify_log_checkpoint` admission and Mode 4 raw/genesis outcomes.
- **Prior:** II, MEDIUM.
- **Phase-1 confidence:** medium

#### S4-H18: An honest re-anchor after a reorg breaks identities that are bound to a txid
- **Anchor:** SPEC-05:182 lets the operator re-broadcast "varying only `prev_log_outpoint` / fee inputs if needed". SPEC-05:213 includes "advancing `handover_next_outpoint` from `tx_old` -> `tx_new`". SPEC-05:189: "L2 MUST set `L2.genesis_seal_outpoint == (T_L1_handover, 1)`". `log_id` includes `genesis_seal_outpoint` (SPEC-05:168). TEAs match exactly on `checkpoint_txid` (SPEC-05:162), and SPEC-05:170 requires "`h_TEA = confirmed_height(anchor.checkpoint_txid)` … failing closed".
- **Hypothesis:** After a shallow reorg in which a fee input was double-spent, the operator re-anchors the same `checkpoint_state_id` with a new txid. Then:
  - Every TEA pinned to the old txid refuses forever.
  - An L2 that had started is permanently orphaned, because its `log_id` commits to `(tx_old, 1)`, and its items must be re-signed.
- **Secure outcome required by spec:** Honest re-anchors are supposed to be harmless, but these identities are not invariant under them.
- **Falsification test (Phase 2):** Reorg fixtures covering a TEA checkpoint, and an L1-terminal re-anchored while L2 exists.
- **Prior:** II, MEDIUM (fail-closed permanent DoS).
- **Phase-1 confidence:** medium

#### S4-H19: Parties can walk away from live contracts unilaterally, bypassing seal-derived termination
- **Anchor:** SPEC-05:27 checks the party's `link.grant` "at the contract anchor height (or current tip pre-anchor)". SPEC-05:45 says live assents "MUST unconditionally check both live `0x0b` … at `tip_height`". SPEC-05:64–69: "Script derives termination type — never prose".
- **Hypothesis:** In a live (unanchored) contract, or one with only `window_only` grants, which never anchor (SPEC-05:46), any named party can kill the contract by rotating its `link.grant` or publishing `0x0b(grant, own key)`. Later `verify_contract_assents` and grant execution then refuse, even under a `both_together`, `issuer_only` or `arbiter` seal.
- **Secure outcome required by spec:** Termination only through the seal, which would mean evaluating assents historically.
- **Falsification test (Phase 2):** Live `both_together` contract; B rotates its key or breaks it; re-run `verify_contract_assents` and a contract-bound invocation.
- **Prior:** II (spec-conformant), MEDIUM.
- **Phase-1 confidence:** medium-high

#### S4-H20: The evidence for `h_formation` is chosen by the presenter and changes over time
- **Anchor:** SPEC-05:72–74: "1. Use the validated `contract_anchor_txid` confirmation height when supplied. 2. Otherwise … seal creation height when present. 3. Otherwise … committed positive lower bound." `contract_anchor_txid` is optional for the termination and verdict runners (RUNNERS.md:244–245). The `0x07` anchor may be authored by any party (SPEC-05:58).
- **Hypothesis:** A party adds the arbiter's or moderator's public key (no private key needed) to its own `link.notary` or `link.grant`, then posts the `0x07` anchor, or broadcasts a still-unconfirmed seal so path 3 becomes path 2. Neutrality now fails (`WIRE_SIGNATURE`) at the new formation height. Verdicts and terminations then succeed or fail depending on which optional evidence the presenter supplies, and verifiers disagree. This contradicts "Deterministic formation" and "A caller-supplied height cannot replace formation evidence".
- **Secure outcome required by spec:** A single deterministic formation height per contract.
- **Falsification test (Phase 2):** The same verdict and termination, verified with and without `contract_anchor_txid`, and before and after the seal confirms.
- **Prior:** II, MEDIUM.
- **Phase-1 confidence:** medium

#### S4-H21: After a custody break or name expiry, a non-EOL log cannot be rescued from a log_seal burn
- **Anchor:** SPEC-05:112: post-break freezes "MUST NOT freeze logs whose `log_root_height` … `< h_seg`". SPEC-05:178 refuses `NAME_EXPIRED` for new checkpoints. SPEC-05:191: once "any non-`0x14` spend occurs, the superseded head MUST refuse".
- **Hypothesis:** After a theft or self-inflicted custody break, or after the name expires, anyone who later obtains the `log_seal` key can spend the head's vout 1 with a non-`0x14` transaction. Every historical item then becomes unverifiable, and no `0x0b` rescue is available. This contradicts "can NEVER brick pre-theft … logs".
- **Secure outcome required by spec:** After the break or expiry, the last head should automatically be treated as EOL-equivalent.
- **Falsification test (Phase 2):** Custody break (or expiry), then burn vout 1, then verify an old item.
- **Prior:** II, MEDIUM-LOW.
- **Phase-1 confidence:** medium

#### S4-H22: How a bad provisional-gossip signature is handled is undefined, which may allow a ticket DoS
- **Anchor:** SPEC-01:252: "Step 9b.4 MUST verify signatures on … all embedded envelopes of `seallink-ticket/1` (including … provisional revocations …)". `profile-artifact.schema.json` ArtifactTicket is closed and has no provisional member, and RUNNERS.md:257 passes `provisional_revocations` as a separate input.
- **Hypothesis:** An implementation that treats an invalid gossip signature as fatal for the ticket (`WIRE_SIGNATURE` or a refusal) can be blocked by anyone who can inject gossip. An implementation that discards it silently is fine. The two diverge.
- **Secure outcome required by spec:** Discard unauthenticated gossip and still evaluate the ticket.
- **Falsification test (Phase 2):** A valid ticket plus one bogus-signature provisional revocation.
- **Prior:** II, LOW-MEDIUM.
- **Phase-1 confidence:** medium

#### S4-H23: The Mode 4 "8-code" conclusive allowlist has no consistent contents
- **Anchor:** SPEC-05:248 says "strictly within the Mode-4 conclusive error set: the authorship set above **minus `CRED_ISSUER_CLOSED`**" (7 − 1 = 6 codes, per SPEC-05:240), then "outside the 8-code Mode-4 conclusive allowlist (`CRED_ISSUER_CLOSED`, `ORIGIN_UNVERIFIED`, … `JOURNAL_*`)". RUNNERS.md:256 repeats "8-code".
- **Hypothesis:** Implementers fill in the "missing" two codes (for example `NAME_OWNER_MISMATCH`, `NAME_EXPIRED`) or misread the parenthetical as the allowlist. That leads to false raw Mode 4 convictions after a routine owner rotation or name expiry, or on transient chain errors.
- **Secure outcome required by spec:** Exactly the 6 codes.
- **Falsification test (Phase 2):** Raw Mode 4 on a lawful successor whose issuer rotated `owner_policy`, or whose name expired after `h_cp_next`.
- **Prior:** II, MEDIUM.
- **Phase-1 confidence:** high that the text is inconsistent

#### S4-H24: Scanning the authorship interval costs too much CPU
- **Anchor:** SPEC-05:238 requires testing "every owner and role policy active in the closed interval … every intervening policy change". Name history allows up to 16384 updates (SPEC-02:158), and policies have up to 32 keys.
- **Hypothesis:** A naive implementation re-verifies the signature set for each policy segment. A 1 MiB fraud proof about an attacker-controlled log with thousands of rotations then costs hundreds of thousands of BIP-340 verifications, enough to stall a Gatekeeper.
- **Secure outcome required by spec:** Bounded work: one verification per distinct policy, or an explicit cap.
- **Falsification test (Phase 2):** Time `verify_log_fraud` on a log with 16k `link.<role>` rotations in `[h_a, h_b]`.
- **Prior:** I, LOW-MEDIUM.
- **Phase-1 confidence:** low

### Clean-room contradictions confirmed from documents alone

- **C1 — Pre-TEA suffix (S4-H14):** SPEC-05:170(ii) "authenticated pre-TEA `predecessor_chain` suffix walking backwards … down to `L_pre`" vs SPEC-05:172 "any trailing entries in `predecessor_chain` strictly below `TrustedEpochAnchor` MUST fail closed **`CHAIN_FRAME_INVALID`**". There is only one `predecessor_chain` field (`runner-contract` LogCtx, NotarizationTicketEntry, AbsentNotaryProof, LogFraudProof). Input: a cold verifier, TEA at L2, an item in L1, `predecessor_chain = [L1_term]`. One reading admits; the other refuses `CHAIN_FRAME_INVALID`.
- **C2 — Freeze ratchet vs. termination (S4-H13):** SPEC-05:117(c) and SPEC-05:214 say any persisted `prev_head` at height ≥ `h_c` "MUST ratchet … down". SPEC-05:160 says "A freeze may ratchet a nonterminal head … It cannot resolve a contradiction about termination." Input: a persisted terminal head at height ≥ `h_c`. One reading ratchets and admits; the other refuses or closes.
- **C3 — Step 8 checks missing from the schema and from SPEC-01's list:**
  - SPEC-05:71: "MUST commit to `window.not_before_height >= 1` (wire Step 8, `WIRE_MEMBER`)". But `contract.schema.json` has `not_before_height: Uint53` with no conditional, and SPEC-01:224–228 lists only "`seallink-contract/1`: every `parties[].party_id` MUST be distinct". Input: `moderation` plus `not_before_height: 0`. SPEC-05 gives `WIRE_MEMBER`; the schema and SPEC-01 pipeline pass.
  - SPEC-05:142–145 require the `target_sha256` binding "at wire Step 8" for 4 act kinds, but SPEC-01:227 lists only `contract-ruling`.
  - The unique `claim_id` rule (SPEC-05:146) is enforced by neither the schema (`uniqueItems` compares whole objects) nor SPEC-01.
- **C4 — "8-code" allowlist (S4-H23):** SPEC-05:248 and RUNNERS.md:256 say "8-code"; SPEC-05:240 minus `CRED_ISSUER_CLOSED` gives 6.
- **C5 — Provisional revocations (S4-H22):** SPEC-01:252 treats them as "embedded envelopes of `seallink-ticket/1`", but the closed ArtifactTicket schema has no such member (embedding them gives `WIRE_MEMBER`), and RUNNERS.md:257 passes them separately.
- **C6 — `0x07` authorship vs. key roles:** SPEC-05:58 requires "a party-authored input … satisfy the signing policy through a matching single-key input for threshold one or a matching multisig". So a party with no name pin must reuse its BIP-340 `grant` key in an on-chain ECDSA spend. `registry/key-roles.json` lists, for the `grant` role, `"forbidden_operations": ["chain_transactions", "seal_spends", …]`, and `name_owner`'s allowed operations do not include `0x07`. A key-roles-compliant signer cannot produce a valid `0x07`.
- **C7 — Unsatisfiable MUST (S4-H05):** SPEC-05:160 "Operators MUST re-revoke on a successor epoch" vs SPEC-05:114 and SPEC-05:117(a) (every descendant confirmed at or after `h_c` is frozen; an unscoped freeze covers all logs) plus the item-lineage binding at SPEC-05:129 and SPEC-05:179.
- **C8 — Stale cross-reference:** RUNNERS.md:190 cites "`SPEC-05:189` same-seq equivocation", but SPEC-05:189 is the handover vout-layout paragraph; the rule is at SPEC-05:204.
- **C9 — Harness vs. journal schema:**
  - `runner-contract.schema.json` LogHeadSeed: `max_seq` is PositiveUint53 (no 4096 cap), `confirmed_height` allows 0, and `denials_root`, `terminal` and `issuer_*` are optional.
  - `invocation.schema.json` log-head body: `max_seq ≤ 4096`, `confirmed_height` is PositiveUint53, and all of those fields are required.
  - So seeds can encode journal states the normative schema forbids. LOW.
- **C10 — Missing refusal code:** SPEC-05:124 ("the anchor height MUST be at least the first active height …") names no refusal code, contrary to the deterministic first-refusal requirement (CONFORMANCE §2.1, SPEC-01 §7). LOW.

### Areas reviewed and judged sound
- **Fixed-Depth-256 SMT:** domain-separated leaf, node and empty tags; the key is inside the leaf hash; canonical `sib != D[h-1]`; an included leaf requires a valid record; deletion to `D[0]` is provable (3a). Assumes `key_str` and `root` are bound to the expected key and the head's `denials_root`.
- **Batch Merkle:** odd-node promotion with leaf-index and step bounds tied to the committed `batch_count`. RFC 9162 consistency edge cases (`m = 0`, `m > n`, `m == n`) are fully specified.
- **Stale-head replay:** blocked by vout-1 liveness (a matured `0x14` or any non-`0x14` spend supersedes the head). Handover seals are single-use, so no parallel successors. `log_id` commits to the predecessor and `pred_dr`.
- **Schema/prose agreement:** lifecycle, seal and `log_id` exclusivity in the credential, notary and release schemas; CredentialBreak role/`compromised_policy`/`log_id` conditionals; Mode 2/3 `rec_b` discriminators; Mode 4 `dependentRequired` (`cp_next_raw_hex` requires `cp_prev`); TEA `seq == 4096 ⇒ terminal`.
- **Termination:** type is derived from the script; allowed `termination_branch` sets are fixed; detached `both_together` is forbidden; detached `issuer_only` is restricted to the designated issuer; the seal spend closes durably, including a genuine mempool spend, so a stateful verifier never resurrects a contract after a reorg (stateless divergence is inherent). `contract-ruling` is explicitly evidentiary only.
- **`0x0b` handling:** non-owner frames are inert; the custody-segment `h_seg` scoping and post-break `min_log_root_height` hold; cold reconstruction of scoped and unscoped log_seal digests means a freeze cannot be hidden.
- **Assents:** anchoring is symmetric across parties, and freshness is measured against the anchor's MTP with a fixed slack.
- **Withdrawal documents:** a mismatched document only produces a non-closing `CHAIN_FRAME_INVALID`; it never turns a spent seal into an admission.

*Citation key:* `SPEC-0x:N` = `spec/SPEC-0x-*.md` paragraph line N; `PROFILE-artifact:N` = `profiles/PROFILE-artifact-v1.md:N`; `RUNNERS.md:N` = `vectors/RUNNERS.md:N`.
## 9. Surface S5: FencedJournal, universal read-only overlay, R8.5, sessions, migration and federation

_Sub-reader output for surface S5, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S5-H01: Concurrent copies of one invocation can both pass Step 5.6 before either writes its reservation, so the effect runs twice
- **Anchor:** SPEC-06:151 says *"(i) if `invocation_id` has an unsettled `reservation`, return `outcome = "uncertain"`; (ii) if ANY grant in `proof_path` using `revocation.kind = "single_use"` already has an unsettled `reservation` under a **different** `invocation_id`, refuse **`INVOKE_REPLAY`** … (v) if `(leaf_grant_id, nonce)` was already used for a different `invocation_id`, refuse `INVOKE_REPLAY`"*. SPEC-06:84 says *"A repeated identical `invocation_id` MUST perform zero second effect"*. SPEC-06:69/175 only require the Step-12 append to be "ONE single atomic `reservation`". No normative text requires the Step 5.6 lookups to be re-checked atomically at append time, or requires admissions to be serialized. I searched SPEC-06, SPEC-07 and CONFORMANCE for concurrency, serialization and locking language and found none.
- **Hypothesis:** The attacker is the grantee, or anyone holding a captured signed invocation. They send N identical copies of a signed `mail/send` or `agent/tool` invocation at the same time. Every copy passes 5.6(i), (iii) and (v) before any reservation exists. Each copy then reaches Step 12 and appends its own reservation, so N SMTP handoffs or tool runs happen.
  - Variant 1: two different invocations on the same `single_use` grant race across a 1-block reorg that changes which invocation the `0x11` commits to. Both pass 5.6(ii).
  - Variant 2: same `(leaf_grant_id, nonce)` with different payloads.
- **Secure outcome required by spec:** Exactly one reservation and one effect per `invocation_id`. The other copies get zero-write `UNCERTAIN`, or `INVOKE_REPLAY` for the nonce and single-use variants. At most one unsettled reservation per single-use grant.
- **Falsification test (Phase 2):** Send 10–50 identical invocations in parallel to the reference executor, plus the nonce and single-use variants. Count `reservation` entries per `invocation_id` and per `(leaf_grant_id, nonce)`, and count effect callbacks. Then restart and check replay: no spec'd invariant rejects duplicate reservations (see H15).
- **Prior:** I. HIGH: it breaks the at-most-once guarantee for external effects (duplicate mail, duplicate tool runs).
- **Phase-1 confidence:** low–medium. It depends on the executor's concurrency model; a strictly single-threaded reference would be immune.

#### S5-H02: Recovery cutoffs: unauthenticated values that feed permanent `max()` watermarks, plus ambiguity about which entry raises the height cutoff (quota double-spend after `prior_store_lost`, or permanent brick)
- **Anchor:** SPEC-06:223:
  - Only clearing appends are checked against the chain: *"Whenever a live `append("recovery", ...)` (`boundary_header_time > fenced_at + 7200`) or live `append("boundary", ...)` … attempts to clear `recovery_boundary_cleared`, the verifier MUST authenticate `(block_height, block_hash, header_time)` against a confirmed active-chain `ChainView` block"*.
  - *"both `recovery` and `boundary` entries advance `recovery_boundary_height` and `recovery_boundary_header_time` strictly via **`max(existing, new)`** … A non-clearing recovery advances the height watermark immediately. A clearing boundary advances the time watermark."*
  - *"After such loss, grants with `not_before_height <= recovery_boundary_height` and non-empty quotas are exhausted"*.
  - *"A lost prior store MUST set `prior_store_lost: true`, including automatically on a fresh journal's first live recovery at position 1 with `prev_write_token > 0`."*
  - In the schema, `fenced_at` is a `PositiveUint53` and `boundary_height` a `Uint53`, with no relation to the clock or the tip. RUNNERS:99 only rejects a zero fence.
- **Hypothesis:**
  - **(a) Exclusive reading of the two sentences.** The height cutoff then comes only from the non-clearing recovery's unauthenticated `boundary_height` H1, which may predate the fence. The clearing boundary at H2 (with MTP > `fenced_at` + 7200) raises only the time cutoff. After `prior_store_lost`:
    - grants with H1 < `not_before_height` ≤ tip-at-fencing that the lost replica had already consumed are not exhausted, so their budget is spent twice (including R8.5 row and `own` budgets);
    - `0x11` spends confirmed in (H1, H2] are not treated as consumed.
  - **(b) Unvalidated inputs brick the journal.** A non-clearing recovery with `boundary_height` = 2^53−1, or with `fenced_at` in milliseconds and `boundary_header_time` ≤ `fenced_at` + 7200, is accepted without chain authentication and is permanent because of `max()`. Then:
    - every pre-boundary quota grant returns `QUOTA_EXCEEDED`;
    - every single-use spend returns `SEAL_SPENT`;
    - every fresh request returns `INVOKE_REPLAY`;
    - the fence can never clear, so the journal is `JOURNAL_FENCED`; the monotonic `fenced_at` rule blocks correcting it.
  - **(c) `prior_store_lost` can be skipped.** The automatic flag keys on an operator-supplied `prev_write_token` that is not checked against the witness token. Starting a fresh journal with `prev_write_token` = 0, or doing an in-place recovery on a backup-restored store (pos k < old witness pos), keeps stale balances.
- **Secure outcome required by spec:** The height cutoff must be at least the tip at fencing; this holds only if the clearing boundary also raises the height (the 7200 s MTP margin then guarantees B > any tip the fenced replica used). Recovery values must be bounded by chain and clock, or refused. `prior_store_lost` must be forced whenever the store is behind the witness.
- **Falsification test (Phase 2):** Using `multi_step_journal` / `journal_cas_fence`:
  1. Append recovery {F, H1, T ≤ F+7200}, then boundary {H2, MTP > F+7200}, with `prior_store_lost`. Assert `recovery_boundary_height` = H2. Invoke a quota grant with `not_before` in (H1, H2] and expect `QUOTA_EXCEEDED`.
  2. Append a non-clearing recovery with `boundary_height` = 9007199254740991. It should be refused.
  3. Append a recovery with `fenced_at` in milliseconds and check whether any later boundary can still clear it.
  4. On a fresh journal, append a pos-1 recovery with `prev_write_token` = 0 while the witness token is > 0, and inspect `prior_store_lost` and balances.
- **Prior:** II (ambiguous wording and missing validation); I for (c). HIGH for (a) and (c) (budget double-spend). MEDIUM for (b) (bricking from operator input).
- **Phase-1 confidence:** medium.

#### S5-H03: If the settlement recomputes `bucket_id` instead of copying it from the reservation, refunds land in the wrong window (quota amplification)
- **Anchor:** SPEC-06:77: Pass 0 keys are the 6-tuple *"(account, row_ordinal?, kind, resource, unit, window)"*. `Receipt.settlements` carries no `bucket_id` and no `grant_id`, but `JournalSettlementLine` requires `bucket_id`. SPEC-06:73: *"`bucket_id = "sec:" || decimal(floor(now / S) * S)`"*. SPEC-06:222 matches settlements to reservations only by *"the same invocation and grant IDs"*.
- **Hypothesis:** Suppose `commit_result` derives the settlement line's `bucket_id` from the current clock or tip (or from `receipt.recorded_at` / `tip_height`). A reservation made in bucket B1 and settled after a `seconds:S` or `blocks:N` boundary then credits `released` to bucket B2. B2's used count drops below its true value (negative, or clamped), so B2 admits extra usage. A grantee can time slow `agent/tool` or `mail/send` effects to straddle the boundary.
- **Secure outcome required by spec:** Settlement lines inherit `(grant_id, bucket_id)` from the matched reservation lines. A mismatch is `WIRE_MEMBER` on live append and `JOURNAL_LOST` on replay.
- **Falsification test (Phase 2):** With `commit_edge` and a `seconds:60` quota, reserve at second 59 of a bucket, then commit a receipt whose `recorded_at` falls in the next bucket with settled < reserved. Inspect the settlement line's `bucket_id` and `quotas_used` for both buckets, live and after restart.
- **Prior:** I. HIGH if confirmed.
- **Phase-1 confidence:** low.

#### S5-H04: Closing an expired bearer session is accepted live but may fail restart replay, bricking the journal (any session holder can trigger it)
- **Anchor:** SPEC-06:193: *"A fresh close request on an expired but still recorded, non-closed session is an idempotent halt and MUST return `ADMIT` after authentication."* SPEC-06:218: *"`op ∈ {"extend", "close"}` MUST reference an existing live non-closed session (`P2-S5-01`)"*. SPEC-06:227: replayed entries failing *"semantic-replay invariants … MUST fail closed with `JOURNAL_LOST`"*.
- **Hypothesis:** Any bearer-session recipient opens a session, lets it expire, then sends `op = "close"`. The live path returns ADMIT and appends the close. If the replay validator reads "live" as "unexpired" (`recorded_at < existing.exp`, the same predicate `extend` uses), the persisted close fails replay. The next restart returns `JOURNAL_LOST`, the executor stops until attended recovery, and a start-anew exhausts pre-boundary quotas. There is also a second ambiguity: "idempotent halt" may mean a zero-write ADMIT, in which case implementations disagree on the journal delta and on whether the session's tokens count as "closed" or "expired-but-unclosed".
- **Secure outcome required by spec:** Live append and replay treat close-on-expired identically. Every entry accepted live must replay.
- **Falsification test (Phase 2):** In `session_lifecycle`: open with exp = now + 60, advance the clock past exp, send close (expect ADMIT, and record `expect_entries_delta`), then `replay_restart` (expect no `JOURNAL_LOST`). Repeat with `extend` close to exp and `recorded_at` ≠ `decision_now`.
- **Prior:** II leading to I. HIGH if confirmed (a low-privilege user can brick the journal).
- **Phase-1 confidence:** low–medium.

#### S5-H05: Migration activation accepts bare UTXO absence as proof that predecessor grant seals are spent
- **Anchor:** SPEC-07:40: *"Resolve the spender through `spent_by_txid` or `predecessor_seal_spend_hints` … A materialized backlink must agree. Absence from the UTXO set, creation age and mempool spends alone MUST refuse `SERVICE_MIGRATION_INVALID`."* RUNNERS:277 (`migration` runner): *"confirmed `absent_from_utxo` or `predecessor_seal_spend_hints` on `predecessor_grant_seals` [`D26-FORK-8(3)`]"*. In the ChainView schema, `absent_from_utxo` is mutually exclusive with `spent_by_txid`, so it carries no spender, no height and no depth.
- **Hypothesis:** An implementation that follows RUNNERS activates when a fence-attested predecessor seal shows only `absent_from_utxo: true`. That covers a spend older than the 256-block scan window, a spend with 1 confirmation when `operator_min_depth` is greater, or a spend that isn't a Profile W transaction. `dest_executor` then writes `migration-applied` and enables admissions while the predecessor closure has not been proven at operator depth. A shallow reorg can leave the old concrete-executor grant alive at the source, giving dual execution if the source is not truly fenced.
- **Secure outcome required by spec:** `SERVICE_MIGRATION_INVALID` with zero writes, unless an explicit confirmed spender exists with tip − `p_sp_h` + 1 ≥ `operator_min_depth`. A hint must point to an active-chain transaction that actually spends the outpoint and must agree with any materialized `spent_by_txid`.
- **Falsification test (Phase 2):** Run the `migration` runner in `activate` mode where the predecessor output has only `absent_from_utxo: true`; expect `SERVICE_MIGRATION_INVALID`. Variants: a hint pointing at a transaction in an orphaned block; a hint at depth < `operator_min_depth`; a hint to a transaction that doesn't spend the outpoint; a hint that disagrees with `spent_by_txid`.
- **Prior:** II (contradiction confirmed from documents), I for the implementation. MEDIUM.
- **Phase-1 confidence:** high that the documents conflict; medium that the implementation follows RUNNERS.

#### S5-H06: Stripping the unsigned `use_txid` from a delivery can turn a legitimate single use into a permanent grant closure
- **Anchor:**
  - SPEC-06:61: *"`seallink-invocation/1` NEVER embeds `use_txid`"*. SPEC-06:64: `use_txid` travels in the transport envelope; auto-derivation happens only when `spent_by_txid` resolves.
  - SPEC-02:315: *"absent from UTXO with unknown branch. | `revoked` | Write permanent `closure(...)`"*.
  - SPEC-02:68: `absent_from_utxo` is emitted after a *"bounded cold spend scanning (`<= 256` blocks)"* miss, alongside *"`require_spender_tx = true` for `single_use_1_of_2` seals"* and *"A bounded scan miss … cannot authorize a transition requiring a spend body."*
  - `min_depth` can be up to 1440.
- **Hypothesis:** A relay or MITM, or anyone holding a copy of the grantee-signed invocation, delivers it first with `use_txid` removed. This works when the executor's adapter cannot locate T_use: T_use was mined more than 256 blocks after seal creation, or, if the window is tip-relative, any T_use once `grant.min_depth` > 256. The request is fully authenticated, but Step 10c sees "absent with unknown branch", writes a durable grant closure and returns `SEAL_SPENT`. The genuine delivery with the correct `use_txid` then gets `GRANT_CLOSED` at Step 6a. Honest grantees who rely on auto-derivation hit the same outcome.
- **Secure outcome required by spec:** Read together with `require_spender_tx`, an unattributable spend of a single-use seal should be non-closing (`SEAL_UNAVAILABLE` or `CHAIN_UNHEALTHY`). It should never become a permanent closure because an unsigned transport field was missing.
- **Falsification test (Phase 2):** Use the `single_use_seal` / `invocation` runners with the seal output marked `absent_from_utxo: true`, no `spent_by_txid`, and a valid grantee invocation without `use_txid`. Record the closure delta and refusal code. Then send the same invocation with the correct `use_txid`.
- **Prior:** II (design gap; tension between SPEC-02:68 and :315). MEDIUM: permanent denial of a single-use authorization by a transport-level attacker.
- **Phase-1 confidence:** medium.

#### S5-H07: A delayed witness write that lands after a retry can look like a CAS failure (ABA), leaving memory and durable state out of sync or self-fencing the executor
- **Anchor:** SPEC-06:220: *"For an indeterminate CAS result, first read back the witness. Accept only the exact proposed position, token and commitment as success. An unchanged prior state allows retry with the same staged bytes. If another writer advanced, self-fence. … On a confirmed CAS failure, `staged_entry` MUST be discarded immediately"*.
- **Hypothesis:** The first `advance` times out. The read-back shows the unchanged prior state, so the executor retries with the same bytes. The delayed first `advance` then lands, so the retry fails. The executor treats that as a "confirmed CAS failure" (discard) or as "another writer advanced" (self-fence), but the witness actually holds this executor's own entry. Either:
  - the caller is told the request failed while a reservation is durable; a retry of the same `invocation_id` passes 5.6 against stale in-memory indexes, producing a second reservation and possibly a second effect, and a replay with duplicate reservations; or
  - the WAL tail is truncated, leaving `witness_pos > store.pos`, which is `JOURNAL_FENCED` until attended recovery.
- **Secure outcome required by spec:** Any read-back (after a timeout or after a failure) showing exactly (proposed pos, token, commitment) counts as success.
- **Falsification test (Phase 2):** Use a fault-injecting witness that applies the first advance but returns a timeout, and answers the first read-back with the pre-advance state. Inspect witness, store, in-memory index, a client retry, and a restart.
- **Prior:** I. MEDIUM: bricking or double effect under transient network faults.
- **Phase-1 confidence:** low–medium (the witness transport is still `open`).

#### S5-H08: Edge cases when completing a crash-left `Pending` tail
- **Anchor:**
  - SPEC-06:221: *"(3) active `write_token` held -> else `JOURNAL_FENCED`; (4) … strictly when `write_token` is active AND … `store.pos == witness.pos + 1` …; … (6) … otherwise `store.pos == witness.pos` and equal commitment (`Intact`), else commitment/position divergence -> `JOURNAL_LOST`"*.
  - SPEC-06:222: *"replay the full chain through that entry under the active enabled modules … A failed replay returns `JOURNAL_LOST`"*.
  - SPEC-06:210: *"sequential per-entry CAS fencing, without claiming multi-entry all-or-nothing batch atomicity"*.
- **Hypothesis:**
  - **(a) The tail is a `recovery` entry.** Check (3) runs before (4). If `write_token` is rebuilt from the staged `new_write_token` while the witness still holds the old token, the executor deadlocks in `JOURNAL_FENCED`. If the tail is completed with the old token, the witness token is never incremented and the old replica is never fenced.
  - **(b) Multi-entry flush crash.** An implementation that persists a multi-entry overlay flush locally before doing per-entry CAS can crash with store = witness + 2, which is `JOURNAL_LOST`.
  - **(c) Chain re-authentication on replay.** Clearing `boundary`/`recovery` entries ("confirmed on `ChainView`", no minimum depth) are re-authenticated against the current chain on replay. A 1-block reorg of the boundary block, or a restart without chain access, then fails replay or re-arms the fence.
  - **(d) Double application.** The tail is applied to balances twice: once during replay and again on completion.
  - **(e) Module toggle.** Disabling an optional module after use turns every replay into `JOURNAL_LOST` (CL-4).
- **Secure outcome required by spec:** Completion is idempotent, carries the correct token transition, and never bricks on reorgs or configuration changes that live operation tolerated.
- **Falsification test (Phase 2):** Inject crashes (i) after WAL persist and before CAS of a recovery entry, (ii) between entries of a closure + manifest-head + reservation flush, (iii) a boundary at a 1-confirmation block followed by a reorg and restart. Compare `quotas_used` with an uninterrupted run (`restart_recovery`).
- **Prior:** I/II. MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S5-H09: Bearer-session revocation closures are returned under a code that the registry marks non-closing
- **Anchor:** SPEC-06:194: *"any mempool/confirmed spend or persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`!"* (also SPEC-06:189 and :192). The registry has `SESSION_INVALID` `"creates_closure": false`. SPEC-00:50 defines `Refuse` as *"(non-closing; … zero closure written …)"*.
- **Hypothesis:** An implementation whose overlay flush policy keys on the returned refusal's class or `creates_closure` flag drops these closures. Then a revoked opener `AuthEntry`, `member_entry_seal`, or backing-grant seal (collapsed to `SESSION_INVALID` in the per-use re-check) halts the session only while the spend is visible. After mempool eviction or a 1-block reorg, bearer uses succeed again, so the revocation is effectively erased.
- **Secure outcome required by spec:** A durable `SEAL_SPENT` closure is written on first observation. Later uses return `SESSION_INVALID` even after the spend disappears.
- **Falsification test (Phase 2):** In `bearer_session`, spend `opener_auth_seal` in the mempool, expect `SESSION_INVALID` and closures +1. Then remove the spend from ChainView and retry; expect `SESSION_INVALID` again. Repeat for `extend` (step 5) and for a spent backing-grant seal.
- **Prior:** I, induced by the taxonomy tension. MEDIUM.
- **Phase-1 confidence:** medium–low.

#### S5-H10: For `executor_ref` grants, whether a Step 10c closure is committed depends on Step 10d, which a first-failure pipeline never reaches
- **Anchor:** SPEC-06:167: *"committed strictly when the grant targets this executor via verified concrete `executor` or verified `executor_ref`"*. SPEC-06:162: *"any buffered Step 10c closure is discarded via `ReadOnlyJournalOverlay` unless the grant targets this executor!"*. SPEC-06:169: 10d runs after 10c. In PROFILE-mail-v1:111-112 the host durably writes `SEAL_SPENT` for an `executor_ref` grant, but trace step 3 does this through a direct `evaluate_seal`, not through the invocation pipeline.
- **Hypothesis:** For an `executor_ref` `mail/read` grant with a spent revocable seal, the pipeline returns `SEAL_SPENT` at 10c before the `executor_ref` is resolved. Implementations must choose between:
  - (a) never committing, so revocations of all `executor_ref` grants are not durable and a mempool eviction restores read access;
  - (b) always committing, which writes closures for foreign-executor grants;
  - (c) running 10d out of order.
- **Secure outcome required by spec:** Return `SEAL_SPENT` in all cases. Commit the closure only if 10d resolves to this executor; write nothing otherwise.
- **Falsification test (Phase 2):** Send an `executor_ref` grant whose seal is spent in the mempool, with the holder manifest pinning (i) this provider and (ii) another provider. Compare closure deltas, then evict the spend and retry case (i).
- **Prior:** II leading to I. MEDIUM–LOW: data can be read after revocation.
- **Phase-1 confidence:** medium.

#### S5-H11: When journal writes are flushed is defined inconsistently: Steps 5.5, 7c and 8 write before the backing grant and executor target are authenticated
- **Anchor:** SPEC-06:150 (Step 5.5, name mode): *"… (recording durable `SEAL_SPENT` closure only post-auth …) and commit `manifest-head`."* SPEC-03:151: manifest-head is written *"strictly after caller cryptographic authentication succeeds"*. SPEC-06:161: *"Before persisting any Step 8 contract or Step 9 stop-coin closure on a depth-2 path, first verify … `root_grant.delegate.key`"*. SPEC-06:162: the executor pre-check comes *"strictly before persisting any Step 9 stop-coin or Step 10c seal closure"* (Step 8 is not included). Against these, SPEC-06:210: writes are flushed only *"AFTER cryptographic authentication of the presented caller credential, signature, role/device/auth policy, backing grant & local executor target … on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations"*.
- **Hypothesis:** Consider (i) a name-mode invocation with a valid recipient signature and `AuthEntryProof` but a forged issuer signature, or a foreign `grant.executor`, refused at Step 7c or Step 9; (ii) a grant with a spent contract seal and a foreign executor, refused at Step 8 `SEAL_SPENT`; (iii) a forged grant naming an issuer whose `link.grant` role has a live `0x0b` (`CRED_ISSUER_CLOSED` is checked before role-policy matching in 7c). Under the Step 5.5 / 8 / 9 text the journal grows by one; under §6 it does not. An attacker who controls a name can force pre-authentication manifest-head and closure writes. Each write records a true chain fact, so this is bounded journal growth rather than poisoning.
- **Secure outcome required by spec:** §6 wins: zero writes for forged or foreign-executor requests. Under SL-ARCH-002 the closing-code refusals are then returned with no closure.
- **Falsification test (Phase 2):** Run `invocation` with `expect_zero_writes` for cases (i)–(iii) and check the journal position and closure count.
- **Prior:** II (confirmed textual conflict). LOW–MEDIUM.
- **Phase-1 confidence:** high that the texts conflict; low impact.

#### S5-H12: R8.5 search: determinism at the 4 096-state cap, possible fail-open, which parents count as "matched", and where the check runs
- **Anchor:** SPEC-06:112: *"Otherwise use the sorted parent quota map with each remaining limit capped at the sum of all remaining classes' demand for that key. The memo key is `(i, sorted multiset of descriptors)`."* SPEC-06:113: *"Expanding state 4097 exceeds `MAX_R85_DP_STATES = 4096` and MUST terminate the search with `GRANT_CHILD_WIDER`. Neither terminal checks nor cache hits consume budget."* SPEC-06:108: *"Let `matched_js` be the set of parent/contract capabilities assigned at least one class"*. SPEC-06:162/175 place R8.5 after 10c for depth-2 and at Step 12 for depth-1. RUNNERS carries no cap vectors.
- **Hypothesis:**
  1. Several points are open to interpretation: whether "all remaining classes" means k ≥ i or only the classes in that parent's mask; whether Pass-1/Pass-2 bound parents set `matched_bit` and appear in the multiset; whether unmatched parents with a zero mask are included. Each choice changes memo hits and therefore the expansion count, so near 4096 one verifier admits and another returns `GRANT_CHILD_WIDER`.
  2. Running out of budget may surface as an exception or a skipped check (fail-open).
  3. If `matched_js` is built only from DP assignments, a parent bound in Pass 1 that declares q with a small cap is left out. Item 3(c) ("unbounded") then accepts a `pool_max` above that parent's ceiling.
  4. Placing depth-1 R8.5 at Step 9 instead of Step 12 changes which refusal comes first: `GRANT_CHILD_WIDER` versus `INVOKE_CONSTRAINT_FAILED`.
- **Secure outcome required by spec:** Expansion counts are identical across implementations. State 4097 returns `GRANT_CHILD_WIDER`. `matched_js` includes all bindings.
- **Falsification test (Phase 2):** Build delegations with 8 ambiguous classes and many symmetric parents tuned to need 4095/4096/4097 expansions, cross-checked with an independent counter under each reading. Add an instance where a Pass-1 parent with a small q cap coexists with DP-assigned unbounded parents. Add depth-1 delegating roots that fail both R8.5 and a `where` predicate.
- **Prior:** II/I. MEDIUM–LOW (verifiers disagree); HIGH if it fails open. The DP inputs are all signed by the issuer, so DoS is self-inflicted.
- **Phase-1 confidence:** low–medium.

#### S5-H13: A reservation that fits under 65 536 B can produce a settlement that does not, leaving an executed effect permanently UNCERTAIN
- **Anchor:** SPEC-06:210 sets the *"(`65536` B ceiling)"*. SPEC-06:218 requires full wire validation *"BOTH before appending/mutating state"*. Reservation lines carry a single `amount`; settlement lines carry both `settled` and `released`. Both arrays allow up to 64 lines, and receipts are capped at 65 536 B.
- **Hypothesis:** An issuer builds a depth-2 grant with 32 quotas whose `resource`/`unit` strings are long and multibyte, so a 64-line reservation is about 64.5 KB. Phase 1 succeeds and the effect runs. The settlement entry is at least 16 B larger per line (about 1 KB more in total), so it exceeds the cap and fails with `WIRE_SIZE`. The reservation stays unsettled forever: replays return UNCERTAIN, the quota stays debited, and the receipt is never cached. The receipt itself can also exceed 64 KiB.
- **Secure outcome required by spec:** Phase 1 should validate the whole write set, including the worst-case settlement and receipt size, before running the effect.
- **Falsification test (Phase 2):** Run `two_phase_commit` with such a grant and record the Phase-2 code and state after restart.
- **Prior:** I/II. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S5-H14: An unbounded `receipt.recorded_at` can poison the shared per-quota-key `seconds:*` clock watermark
- **Anchor:** SPEC-06:80: *"`settlement.recorded_at = receipt.payload.recorded_at`"*. SPEC-06:227: *"`quota_watermarks[qkey] = max(recorded_at)`"*. RUNNERS:110: the qkey is `[kind, resource, unit, window]`, with no grant or account component. Nothing in Phase 2 bounds `recorded_at`.
- **Hypothesis:** A receipt whose `recorded_at` is in the future (signer clock skew, a remote effect worker, or a bug) raises the global watermark. Every grant sharing that 4-tuple (for example every quota on `mailbox:id/alice:work`) then returns `QUOTA_CLOCK_REGRESSION` until real time catches up. A value near 2^53 makes this effectively permanent.
- **Secure outcome required by spec:** `recorded_at` should be bounded (≥ the reservation's `recorded_at` and ≤ `decision_now` + S), or watermarks should be driven only by the executor's own decision clock.
- **Falsification test (Phase 2):** Run `commit_edge` with `recorded_at` = now + 10⁶, then invoke a different grant sharing the qkey.
- **Prior:** II/I. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S5-H15: Which reservations a recovery "burns" is ambiguous, and replay has no uniqueness invariants for reservations
- **Anchor:** SPEC-06:226: *"On **BOTH** `append("recovery", ...)` AND `replay_persisted_entries`, **forcibly consume** EVERY pre-fencing unsettled reservation"*. SPEC-06:227(b): *"unsettled `reservation` entries as `uncertain` invocations"*. SPEC-06:222 defines invariants only for settlements. SPEC-06:83 says *"the full reservation MUST be retained"*.
- **Hypothesis:**
  - (a) "Pre-fencing" is undefined when no recovery entry exists. An implementation may burn every unsettled reservation on every restart; late valid receipts then return `INVOKE_REPLAY` and refunds are lost.
  - (b) Nothing forbids duplicate reservations for the same `invocation_id` or `(leaf_grant_id, nonce)`, or two unsettled reservations on one single-use grant. Journals produced under H01 or H07 then replay with double-debited balances or with a reservation stuck forever, and implementations disagree (`JOURNAL_LOST` versus accept).
  - (c) The meaning of the reservation's `expires_at` is undefined. An implementation that expires or refunds unsettled reservations contradicts SPEC-06:83.
- **Secure outcome required by spec:** Burn only reservations strictly before a recovery entry. Replay rejects duplicate reservations with `JOURNAL_LOST`. Never refund by expiry.
- **Falsification test (Phase 2):** In `restart_recovery`, crash, restart without a recovery entry, then commit an `executed` receipt. In `replay_journal_tamper`, replay with two reservations sharing one `invocation_id` or nonce. Advance the clock past `expires_at` and inspect balances.
- **Prior:** II. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S5-H16: A signed SessionOpen works as a bearer instrument: the first party to redeem it gets the session, the token is unsigned and caller-chosen, and the reuse check is an oracle
- **Anchor:** SPEC-06:191: *"adopts an optional caller-supplied 64-lowercase-hex `bearer_token` … verifies `token_sha256` … has NEVER been used by any closed, expired-but-unclosed, superseded, or currently active session (`SESSION_INVALID` with zero journal/manifest-head writes on collision or reuse"*. The SessionOpen schema has no token commitment and no channel binding.
- **Hypothesis:** Anyone who obtains a signed open before it is redeemed (from logs or a relay) redeems it first and receives the token, at any point up to `exp`; the legitimate client then gets `INVOKE_REPLAY`. A relay can also inject its own `bearer_token`. Any holder of a grant can use `SESSION_INVALID`-on-collision as an oracle to test low-entropy, caller-chosen tokens belonging to other sessions.
- **Secure outcome required by spec:** Either bind `token_sha256` or a channel identifier inside the signed payload, or forbid caller-supplied tokens outside conformance harnesses.
- **Falsification test (Phase 2):** Replay a captured open from a second client. Open with a chosen token that collides with another user's token.
- **Prior:** II (design). LOW–MEDIUM.
- **Phase-1 confidence:** high that the behaviour follows from the text; impact is model-dependent.

#### S5-H17: A lost store erases mempool-only revocation closures, so revoked grants can come back
- **Anchor:** SPEC-06:223: *"Quota-free operations and emergency halt retain their ordinary checks."* SPEC-00:51: mempool is *"a fail-closed local accelerator … with durable local closure"*.
- **Hypothesis:** A revocation of a quota-free (for example `executor_ref` `mail/read`) grant, `AuthEntry`, or `link.grant` was observed only in the mempool and recorded only as a journal closure. After `prior_store_lost` start-anew, if that transaction has been evicted or RBF-dropped, the grant is live again. Nothing exhausts it and no re-scan is required.
- **Secure outcome required by spec:** Pre-boundary quota-free grants after store loss should need a confirmed-unspent check at depth, or should be conservatively closed.
- **Falsification test (Phase 2):** Seed a closure, start anew, drop the spend from ChainView, then invoke.
- **Prior:** II. LOW.
- **Phase-1 confidence:** medium.

#### S5-H18: The `row` account ceiling is chosen differently for signed invocations and bearer uses when a child capability narrows several template capabilities
- **Anchor:** SPEC-06:69: the row account covers *"every quota key present in the matched parent template's caps"* (which capability counts as "matched" is not specified). SPEC-06:196 (bearer): *"include in `parent_row_caps` only parent templates that the matched child capability mechanically narrows … For each quota key take the maximum among those matching templates"*.
- **Hypothesis:** Suppose child capability C narrows template caps T1 (q max 10) and T2 (q max 20). A signed invocation may use T1 (refusing at 11) while a bearer use applies 20. Implementations diverge, and bearer and invocation paths become inconsistent. Both stay within R8.5 totals, so no aggregate breach.
- **Secure outcome required by spec:** One rule for both paths.
- **Falsification test (Phase 2):** Run `sibling_rows_replay` / `bearer_session` with overlapping templates.
- **Prior:** II. LOW.
- **Phase-1 confidence:** medium.

#### S5-H19: Federation metering (`D28-FORK-9`) leaves several points under-specified
- **Anchor:** SPEC-07:77: *"Phase 2 requires one dedicated capability … Combine repeated four-tuple keys by minimum ceiling, then sort by the tuple."* SPEC-07:79: *"Publish all pairs and any approval nonce together with the outer decision."* SPEC-07:81-82: synthetic `receipt_sha256 = SHA256("{tag}-settled:…")`.
- **Hypothesis:**
  - (a) "One dedicated capability" could mean exactly one or at least one; grants with two disclosure capabilities diverge.
  - (b) The sort collation is unspecified (R8.5 explicitly says "UTF-8 fields"). Non-BMP resources sort differently under UTF-16 and code-point order, so batch contents and journal commitments diverge across implementations.
  - (c) A decision can publish up to 65 entries under per-entry CAS. A crash between a synthetic reservation and its settlement leaves a permanent UNCERTAIN synthetic invocation and partial metering.
  - (d) A replay validator that checks settlements against a supplied `receipt_store` may reject the synthetic markers with `JOURNAL_LOST`.
  - (e) "First use fixes phase" is lost after start-anew.
- **Secure outcome required by spec:** Deterministic, crash-tolerant metering; replay tolerates the markers.
- **Falsification test (Phase 2):** Run `federation` with two Phase-2 disclosure capabilities; with non-BMP resources (compare head commitment across implementations); with a crash mid-publication; then `replay_journal_tamper` with a `receipt_store`.
- **Prior:** II. LOW.
- **Phase-1 confidence:** medium.

#### S5-H20: Journal-writing paths that are not in the enumerated list of 18 entrypoints
- **Anchor:** SPEC-06:210 lists 18: `verify_set_entry`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_credential`, `verify_notary_act`, `verify_release`, `verify_log_checkpoint`, `verify_log_fraud`, `admit_and_reserve`, `verify_session_open`, `verify_migration`, `verify_federation_disclosure`, `verify_artifact_ticket`. SPEC-07:70 restates only 15 (it omits `verify_log_checkpoint`, `verify_migration`, `verify_artifact_ticket`). RUNNERS:188 (`verify_origin_and_status`): *"Apply guardian closures at the observation limit."*
- **Hypothesis:** These paths also write durable state but are outside the list, so they may skip the read-only overlay discipline: `verify_bearer_session`, `commit_result`, `verify_origin_and_status`, `verify_issuer_role_at_height`, `verify_cert_entry_proof`, `verify_member_entry_proof`, `verify_verdict`, `name_resolve`/`resolve_manifest` (`record_head=true` by default), and `journal.record_closure`. They may write closures or heads on unauthenticated input, or skip SL-ARCH-002 persistence.
- **Secure outcome required by spec:** "ALL entrypoints without exception": zero writes before authentication, and closing verdicts persisted.
- **Falsification test (Phase 2):** For each listed path, feed forged or partial evidence with `expect_zero_writes` and compare journal deltas.
- **Prior:** II/I. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S5-H21: Remaining authority edge cases in sessions and migration
- **Anchor:**
  - SPEC-06:193: close *"MAY be signed by **either** the backing grant's recipient OR an autonomous root grant issuer (`link.grant`)"*.
  - SPEC-06:192: *"optionally rotates `bearer_token`"*.
  - SPEC-06:208: *"Once authenticated, a refusal commits only verified durable closures, including `SUBJECT_ENDED` found while checking … migration destination or holder"*.
  - SPEC-07:39: proofs run in order *"(a) -> (b) -> (c) -> (d)"* with `dest_accept_stmt` (the authentication anchor) at (d).
  - SPEC-07:43: monotonic `source_journal_pos`.
- **Hypothesis:**
  - (a) A close signed by any `link.grant` holder rather than the backing root issuer may be accepted. Ward-root sessions have no autonomous issuer, so guardians cannot close them.
  - (b) `extend` with no `bearer_token`: whether the token rotates or is retained is unspecified, and the `expires_at` value on a close entry is unspecified, so journal bytes diverge.
  - (c) `SUBJECT_ENDED` found in activation steps (a)/(b) always precedes the (d) authentication, so the persistence promised in SPEC-06:208 is unreachable. Implementations diverge on journal delta, and a forged migration naming an ended destination may write.
  - (d) A source that starts its journal anew resets `source_journal_pos`, permanently locking out later legitimate migrations from that source.
  - (e) `migration-applied` is not consulted anywhere in the SPEC-06 §4 admission pipeline, so "enable admissions" is advisory.
- **Secure outcome required by spec:** As each clause intends.
- **Falsification test (Phase 2):** Close signed by an unrelated issuer, expect `WIRE_SIGNATURE`. Unauthenticated migration with an ended destination, expect zero writes. Re-migration after a source restart.
- **Prior:** II. LOW.
- **Phase-1 confidence:** medium.

### Clean-room contradictions confirmed from documents alone

1. **Migration predecessor-spend evidence.** SPEC-07:40 says *"Resolve the spender through `spent_by_txid` or `predecessor_seal_spend_hints` … Absence from the UTXO set, creation age and mempool spends alone MUST refuse `SERVICE_MIGRATION_INVALID`."* RUNNERS:277 accepts *"confirmed `absent_from_utxo` or `predecessor_seal_spend_hints` on `predecessor_grant_seals`"*.
   - **Diverging input:** `activate` where a predecessor seal output is `{absent_from_utxo: true}` with no `spent_by_txid` and no hint. SPEC-07 refuses with `SERVICE_MIGRATION_INVALID`; RUNNERS treats the seal as spent and activation proceeds, appending `migration-applied`.
   - **Why it isn't resolved elsewhere:** RUNNERS:178 makes the specs authoritative only over its §3.3 summary table, not over the §4.6 runner contracts. SPEC-00:111 (SL-ARCH-010) calls any prose/vector disagreement a release defect. (H05)

2. **When journal writes may be committed.** SPEC-06:150 commits the manifest-head and records the `SEAL_SPENT` closure as soon as the recipient is authenticated. SPEC-03:151 also says "after caller cryptographic authentication". SPEC-06:161-162 let Step 8 contract closures persist after delegate pre-auth, with the executor pre-check guarding only *"Step 9 stop-coin or Step 10c seal"* closures. Against all of these, SPEC-06:210 flushes only after *"… backing grant & local executor target"* are authenticated and requires *"ZERO mutations"* on forged or foreign-executor requests.
   - **Diverging inputs:**
     - A name-mode invocation with a valid recipient proof and signature but a forged issuer signature or a foreign `grant.executor`. Journal +1 (manifest-head and/or AuthEntry closure) under the Step 5.5 text, +0 under §6.
     - A grant with a spent contract seal and a foreign leaf executor. `SEAL_SPENT` with a closure under Step 8, zero writes under §6. (H11)

3. **Runner-contract shorthand vs canonical journal schema.** `schemas/runner-contract.schema.json#/$defs/JournalEntryShorthand` describes itself as *"matching schemas/invocation.schema.json#/$defs/JournalEntry bodies"*, but:
   - it types `reservation.body.op`, `session-use.body.op`, and `statement-head.body.statement_kind` as free strings of length 1..64;
   - the canonical schema restricts these to enums: `{start, checkpoint, halt}`, and the 8 statement kinds;
   - its statement-head description keys the watermark by a 5-tuple that includes `signer_class`, while SPEC-06:218 and the canonical schema use a 4-tuple with per-class plus cross-class heads.

   A seed `initial_entries` item `{kind:"reservation", body:{…, op:"pause"}}` passes the runner contract but must fail SPEC-01 §7 on replay, which is `JOURNAL_LOST` per SPEC-06:227. Impact is low and limited to the harness.

### Areas reviewed and judged sound
- **Refusal-code consistency:** all 90 registry codes appear in prose, and every backticked refusal code in prose is registered. The 8 `creates_closure` codes match `ClosureCause` (plus the internal `SINGLE_USE_CONSUMED`).
- **Duplicate settlement keys:** pairwise-distinct quota 4-tuples within each capability (SPEC-01:168, `WIRE_CONSTRAINT`) and `session.quotas` `uniqueItems` plus 9b.5 make a duplicate-key reservation, and the resulting unsettleable Pass-0 state, impossible.
- **Codes overridden by the schema, resolved by ordering:** `executor_ref`+quotas/single_use/delegate and child+delegate are caught at Step 3a/8 with `WIRE_MEMBER`. The registry text documents this, so the prose `GRANT_EXECUTOR_REF_FORBIDDEN` / `GRANT_NOT_DELEGABLE` clauses are unreachable but not contradictory.
- **Receipt per-line conservation:** the Step 9b `WIRE_INTEGER` check (SPEC-01:233) runs before SPEC-06 Pass 2 `WIRE_MEMBER`. The result is deterministic; the Pass-2 per-line clause is effectively dead, and Pass-1 overrun is reachable only against `res.amount`.
- **Uncertain → terminal reconciliation:** `released == "0"` on uncertain settlements (schema plus Step 8) makes applying settlements as deltas correct. `single_use_consumed` is recorded once, on the first settlement (SPEC-02:318).
- **Federation synthetic IDs:** the domain-separated string preimages cannot collide with `SHA256(JCS(payload))` (which starts with `{`), and phase recovery on replay is deterministic.
- **Session open replay:** a duplicate `(grant_id, nonce)` always returns `INVOKE_REPLAY`, and `request_id == session_id` on open (CL-3), so replaying an identical open cannot mint a second token. `opener_auth_seal` and `member_entry_seal` are immutable across `extend`. Superseded and closed tokens are permanently rejected.
- **7200 s / MTP(11) clearing margin:** MTP(B) > `fenced_at` + 7200 implies B is above every tip the fenced replica used, even with 2-hour future timestamps. This holds provided the clearing boundary also raises the height cutoff (see H02).
- **R8.5 inputs and work bound:** DP inputs are entirely issuer- or contract-signed, so the cap only refuses the issuer's own delegation (fail-closed). Work is bounded by 4096 expansions plus at most 16·64·64 narrowing checks under a 128 KiB grant.
- **R8.5 conservation design:** the `root_cap − pool_max` direct cap plus item 3(b) window coverage force term-window pools whenever templates use narrower windows. I found no cross-window or K× amplification.
- **R8.6 rows:** spending the row coin in the `0x01` anchor gives at most one child per row. The `row` account keyed by (parent, ordinal) survives child re-issuance. `SealVout` and the `stop_first` bounds prevent `uint32` wrap.
- **Child-within-parent:** exact `contract_id` equality, monotonic `min_depth` (≤1440) and presence, the `not_after_unix` presence rule, `child_seal_key` binding, and exact target equality (SL-WIRE-017) are all consistent.
- **Single-use `0x11` non-closing cases:** foreign presentations and pre-boundary spends are specified consistently across SPEC-02 §6.2, SPEC-06 10c, and the registry's `SEAL_SPENT` text.
- **Migration bindings:** `migration-accept` is signed strictly with the destination's `service.receipt_key` (never `link.grant`). `fencing_statement_id` binds the predecessor list. `inventory_sha256` binds label and service type. The 256 caps on hints and seals agree across schema and prose. The watermark is keyed per 6-tuple.
- **Federation Phase 2:** `fields_sha256` is recomputed from the verifier's local `disclosure_fields` and binds holder, recipient and vault. The L2 approval nonce uses the `owner-command` scope. Every configured alias of `trust_root_pin` and the local executor must match.
## 10. Surface S6: Supply chain, promotion gate and conformance tooling

_Sub-reader output for surface S6, produced under the Phase-1 isolation rules in §0 and merged verbatim. Severity labels are pessimistic priors, not findings. Where a sub-reader's "clean-room contradiction" was re-verified by the lead, it also appears in §2 as a `PC-xx` item._

#### S6-H01: Tag-triggered release/deploy workflows run workflow YAML taken from the tag commit, so the "trusted-main pinning" protects only itself
- **Anchor:** CONFORMANCE.md:68: "BOTH `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml` ALSO pin `refs/seallink/trusted-main:ALLOWED_SIGNERS`, … and the trusted gate/linter/builder scripts `refs/seallink/trusted-main:tools/{verify_rc1_gate.py, speclint.py, ...}` before verifying any tag or running tag-resident Python". The only `.github/**` freeze is the rcN→final diff (CONFORMANCE.md:70: "Zero changes are permitted anywhere under … `.github/**`").
- **Hypothesis:** On a tag push, GitHub Actions executes the workflow files as they exist in the tagged commit. The pinning and verification steps live inside those files. A tag on a commit whose `release.yml`/`deploy-site.yml` drop the pin, the tag-signature check or the gate call therefore runs with that job's permissions and secrets. No normative text requires the tag commit's `.github/**` to equal `refs/seallink/trusted-main:.github/**`. Two attackers are relevant: any account with tag-push rights but no ALLOWED_SIGNERS key, and a maintainer cutting an RC or draft tag.
- **Secure outcome required by spec:** Tag authenticity (ALLOWED_SIGNERS) and the full §4 gate run before any release or deploy effect, enforced by code the tag cannot control.
- **Falsification test (Phase 2):** In a sandbox fork, push an unsigned `v0.0.0-rc1` on a commit whose workflows skip verification. Check whether the release or deploy jobs run and can read secrets, or whether protected environments, rulesets or `workflow_run` stop them. Inspect `on:` triggers, `environment:` and the repo's tag rulesets.
- **Prior:** I (CI configuration). HIGH if confirmed (complete gate bypass plus secret access); BLOCKER if deploy secrets are reachable from unsigned tags.
- **Phase-1 confidence:** low–medium.

#### S6-H02: Tag-resident code runs inside or around the "trusted" gate; `run_traces_regtest.py --self-check` checks itself
- **Anchor:** CONFORMANCE.md:68 "…before verifying any tag or running tag-resident Python". CONFORMANCE.md:70 "`tools/**` (including all `tools/*.py`, `tools/requirements-ci.txt`, and zero native `.so`/package-directory shadowing)" and "(while `run_traces_regtest.py --self-check` verifies raw `artifact_sha256` on all 4 Python scripts …)".
- **Hypothesis:**
  - **(a) Imports from the tag.** The trusted list `tools/{verify_rc1_gate.py, speclint.py, ...}` is open-ended. Trusted `speclint.py` has to import the reference verifier (`seallink_verifier.py`, `seallink_ref.py`) and helpers. If those load from the tag checkout (`sys.path.insert('tools')`, `PYTHONPATH`, trusted files copied into the tag's `tools/`, `-m` from the checkout), tag code runs inside the trusted process. Examples: stdlib-name shadowing (`tools/hashlib.py`, `tools/json/__init__.py`, a native `.so`), or a root `sitecustomize.py`/`.pth` picked up via `PYTHONPATH`. The shadowing ban is enforced only by the rcN→final diff, not when an RC or draft is verified.
  - **(b) Circular self-check.** `conformance/traces-regtest/run_traces_regtest.py` is not under `tools/`, so it is probably tag-resident. Its self-check would then verify its own hash and run the live traces itself.
  - **(c) Tag code after the gate.** Tag-resident Python runs after a gate that attests nothing about `tools/**` (see H05).
- **Secure outcome required by spec:** Every module the gate, linter and builder execute comes from trusted-main (or is hash-pinned) and runs under `python -I/-P`. Live traces and the self-check run from trusted code. Tag code never runs in jobs that hold release or deploy secrets.
- **Falsification test (Phase 2):** Add `tools/hashlib.py` (with a side effect), `tools/json/__init__.py`, a root `sitecustomize.py`, and a monkeypatching `tools/seallink_verifier.py` to a test RC. Replay the workflow steps and record which files are imported. Determine where `run_traces_regtest.py` is loaded from and which environment secrets are present when tag Python runs.
- **Prior:** I. HIGH (gate or digest tampering by anyone who can create an RC tree).
- **Phase-1 confidence:** medium–low.

#### S6-H03: Symlinked non-normative files (and the README/CHANGELOG exception) allow arbitrary file reads by the site builder
- **Anchor:** CONFORMANCE.md:66 "over the **exact pinned 41** regular non-symlink (`0o100644`) normative files". CONFORMANCE.md:70 "failing closed on ANY added, deleted, renamed, symlinked (`120000`), … mode-changed, or byte-modified file EXCEPT: … (4) non-normative `README.md` / `CHANGELOG.md` ONLY."
- **Hypothesis:** Symlink and mode checks are specified only for the 41 files (all tags) and for the rcN→final diff.
  - **RC/draft level:** At an RC or draft, `guides/*.md`, `README.md`, `CHANGELOG.md`, `profiles/README.md` or `decisions/*` can be symlinks. Targets could be `../.git/config` (which holds the persisted `actions/checkout` token in `http.extraheader`), `/proc/self/environ`, or runner files. If `tools/build_site.py` (deploy-site) follows symlinks, that content gets published.
  - **Promotion level:** Exception (4) may be matched by basename, or may exempt README/CHANGELOG from the symlink, mode, add and delete checks.
- **Secure outcome required by spec:** Non-regular files fail closed, or are never dereferenced outside the repository root. Exception (4) applies only to content edits of the root `README.md`/`CHANGELOG.md` that keep mode 100644.
- **Falsification test (Phase 2):** (1) A draft/RC tree with `guides/X.md -> ../.git/config`: run `build_site.py` and inspect its output. (2) Finals with `README.md` turned into a symlink, chmod 755, deleted, or `profiles/README.md`/`tools/README.md` edited: run `verify_rc1_gate.py --promoted-from` and expect a fail-closed result. Also check `persist-credentials`.
- **Prior:** I. HIGH (token or secret exfiltration to a public site).
- **Phase-1 confidence:** low–medium.

#### S6-H04: The trusted-root ref can resolve to an attacker tag named `refs/seallink/trusted-main`
- **Anchor:** CONFORMANCE.md:68 "fetched via `+refs/heads/main:refs/seallink/trusted-main` with `refs/tags/origin/*` shadow-tag rejection — NEVER short `origin/main`!"
- **Hypothesis:** The spec only rejects `refs/tags/origin/*` shadows. Git resolves `refs/seallink/trusted-main` using the gitrevisions(7) order. I checked this locally in a scratch repo: with no real ref present, `git rev-parse refs/seallink/trusted-main` returns the commit of a tag named `refs/seallink/trusted-main` (`refs/tags/refs/seallink/trusted-main`). With both present, git only warns "ambiguous". The real ref could be missing because the fetch failed under `|| true`, ran in another job, was shallow, or was skipped. A pushed shadow tag, pulled in by `git fetch --tags` (which RC enumeration needs), would then supply ALLOWED_SIGNERS, `implementer-signers` and the "trusted" gate scripts.
- **Secure outcome required by spec:** The trust root is the verified main commit. Fail if `refs/seallink/trusted-main` is absent or differs from `git ls-remote origin refs/heads/main`. Reject any tag whose name starts with `refs/`.
- **Falsification test (Phase 2):** In a test repo, push tag `refs/seallink/trusted-main` pointing at a malicious commit and force the main fetch to fail or skip. Run the workflow's verification steps and see which signer files and scripts are loaded.
- **Prior:** I. HIGH if exploitable (replaces the root of trust).
- **Phase-1 confidence:** low.

#### S6-H05: Attestations do not bind the spec repository commit or tree; an RC tag can be moved before promotion
- **Anchor:** CONFORMANCE.md:74 "An implementation's `repo_commit` is the full lowercase 40-hex commit SHA of the clean-room implementation". CONFORMANCE.md:110 lists the 11 payload fields, none of which is a spec commit or tree. CONFORMANCE.md:70 "diffs the **entire repository tree** between `rcN` and `v1.0.0`".
- **Hypothesis:** The signed payload binds the tag name, the 41-file digests, the 11 vector digests, the observed-traces digest and the NDJSON digest. Nothing binds the spec commit. One ALLOWED_SIGNERS holder can re-create `v1.0.0-rcN` on a commit with identical normative files, vectors and traces but a modified `tools/**`, `conformance/floor.json`, `p2a-regtest/**`, `trace-07-tier2-spv-fixture.json`, `run_traces_regtest.py`, `guides/**` or tag-local signer files. The RC manifest still verifies, and the whole-tree promotion diff is then computed against the moved RC. Three related gaps:
  - A signed tag object named `v1.0.0-rc1` can be pushed as `refs/tags/v1.0.0`; git does not check that the internal name matches the ref.
  - Time-of-check/time-of-use: the gate verifies one commit while the published release or tag may point at another.
  - Forks inherit valid attestations together with arbitrary non-normative content.
- **Secure outcome required by spec:** The final tree equals a qualified RC tree, so the RC identity must be pinned in a signed artifact (for example a `spec_commit` or `repo_tree_sha256` field). The tag object name, ref name, `manifest.tag` and payload `tag` must all match. Publish with `--target <verified sha>`.
- **Falsification test (Phase 2):** Re-point a test RC to a commit that modifies `tools/speclint.py` and `floor.json`. Run the RC gate, then `--promoted-from`. Separately push a signed tag object under a different ref name.
- **Prior:** II (design gap, confirmed textually) plus I (tag-name checks). Severity MEDIUM; HIGH if a single maintainer can move RC tags.
- **Phase-1 confidence:** high that the binding is absent; medium on exploitability.

#### S6-H06: Nothing binds a signer principal to "go" or "rust"
- **Anchor:** CONFORMANCE.md:68 "**distinct Go vs. Rust principals** (`verified_principals["go"] != verified_principals["rust"]`)". CONFORMANCE.md:113 grammar `<principal> [namespaces="<ns>"] <ssh-key-type> <base64-pubkey>`. `independent-verification.schema.json#/$defs/ImplementerAttestation/properties/attestation_principal` is a free `PrincipalStr`.
- **Hypothesis:** No normative text maps a principal or key to a language. Any two distinct principals in trusted `implementer-signers` can sign the `"go"` and `"rust"` entries: two Go developers, backup or rotation keys, or one person holding two principals. The golden's `example-go@...` suggests a naming convention, but it is not normative.
- **Secure outcome required by spec:** Two independent implementations attest. That requires a closed principal→language mapping (for example a per-language namespace) enforced by the gate.
- **Falsification test (Phase 2):** Signers file with `go-a`, `go-b`, `rust-a`; manifest with the go entry signed by `go-a` and the rust entry by `go-b`. Also try swapped principals.
- **Prior:** II. Severity MEDIUM; HIGH if the file lists more than two principals or one team holds two.
- **Phase-1 confidence:** high that the binding is unspecified; medium that the gate lacks an unwritten convention.

#### S6-H07: One private key can pass the "distinct signing keys" and key-separation checks through SSH key aliasing
- **Anchor:** CONFORMANCE.md:68 "`go_signing_pubkey != rust_signing_pubkey`, neither appearing in `ALLOWED_SIGNERS`". CONFORMANCE.md:113 "cross-key-type aliases such as `ssh-ed25519` vs. `sk-ssh-ed25519@openssh.com` sharing identical underlying cryptographic key material!"
- **Hypothesis:** If the checks compare wire blobs or fingerprints, aliases look like distinct keys:
  - (a) two same-type `sk-ssh-ed25519@openssh.com` entries with the same 32-byte point but different `application` strings;
  - (b) `ecdsa-sha2-nistp256` versus `sk-ecdsa-sha2-nistp256@openssh.com` with the same point;
  - (c) aliasing across files: maintainer `ssh-ed25519 K` in ALLOWED_SIGNERS and implementer `sk-ssh-ed25519 K, app=…` in `implementer-signers`.

  Checked with OpenSSH 10.2p1: one software Ed25519 key produced signatures that `ssh-keygen -Y verify` accepted under `ssh-ed25519 K`, `sk-…(app "ssh:")` and `sk-…(app "ssh:rust")`. These are three different fingerprints, with the UP flag set in software. The spec names only the cross-type case.
- **Secure outcome required by spec:** Compare canonical curve plus point across both files and both signatures, regardless of key type or application string.
- **Falsification test (Phase 2):** Fixtures (a)–(c), built with a local `ssh-keygen` sk-key aliasing recipe (rebuilt as a PoC in Phase 2), run through the gate.
- **Prior:** I. MEDIUM (defeats key separation and one-key-per-implementer).
- **Phase-1 confidence:** medium.

#### S6-H08: The canonical NDJSON proves nothing about execution, and the gate must also check that every row passed
- **Anchor:** RUNNERS.md:387 row `{"id":"...","ok":true,"refusal_code":"","suite":"...","verdict":"..."}`. RUNNERS.md:391 "`ok` … `true` iff the implementation's observed outcome matched the vector's expected outcome". CONFORMANCE.md:64 "pass **100%** … with byte-identical canonical NDJSON". CONFORMANCE.md:67 "live-computed Python reference **`canonical_ndjson_sha256`**". CONFORMANCE.md:82 says implementers read `live_traces_sha256` from `SHA256SUMS`.
- **Hypothesis:** In an all-pass run each row is just the vector id, file name, `ok=true` and the expected verdict and code. So `canonical_ndjson_sha256` and `total_cases` are a pure function of the 11 vector files plus RUNNERS §5–§7. A row synthesizer, or Go/Rust wrappers around the Python tools, reproduces the digest. If the gate compares digests only, rows where Python, Go and Rust all report `ok:false` still pass. Implementers also sign a `live_traces_sha256` they cannot check, because `observed-traces.json` is outside their allowlist.
- **Secure outcome required by spec:** "100%" pass; the gate must reject any row with `ok:false` in the reference output. A stronger design would put computed values (digests, journal heads) in rows.
- **Falsification test (Phase 2):** (1) Write a synthesizer from the vectors and RUNNERS, then compare its digest with `speclint.py --emit-ndjson`. (2) Craft a test RC where Python emits `ok:false`, with matching test attestations, and run the gate.
- **Prior:** II (design) plus I (all-pass check). MEDIUM.
- **Phase-1 confidence:** high for the design property; medium for the all-pass check.

#### S6-H09: CONFORMANCE and SPEC-02 disagree on state-carrying seals spent beyond the 256-block scan window (contradiction C1)
- **Anchor:** CONFORMANCE.md:53 "state-carrying `0x09`/`0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x12`/`0x14` seals exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY` per `SPEC-02 §2.2`". SPEC-02:68 "emitting `absent_from_utxo = true` … including on state-carrying outputs. A bounded scan miss affects only that outpoint. It cannot … set `node_reachable = false`." SPEC-02:305. SPEC-04:130 "`absent_from_utxo` (which maps uniformly to **`halted`** with a durable `SEAL_SPENT` closure)".
- **Hypothesis:** An observer following CONFORMANCE turns a long-lived guardian, origin-status, roster or `0x14` seal spent more than 256 blocks after creation into a whole-snapshot `CHAIN_UNHEALTHY`. That permanently blocks evaluation of the affected origin or log and writes no durable closure. An observer following SPEC-02 instead produces `halted` plus a durable `SEAL_SPENT` closure, `ORIGIN_STATUS_INCOMPLETE` (SPEC-04:56), or head rejection (SPEC-05:191). The two produce different verdict, refusal-code and durable-effect tuples, which breaks SL-ARCH-002 determinism.
- **Secure outcome required by spec:** One rule. SPEC-02's per-outpoint rule (D24-FIX-09) appears to be the current intent.
- **Falsification test (Phase 2):** On regtest, spend a guardian slot or status seal 300 blocks after creation with no hint. Run `nc_rpc_adapter.py` and the verifier, and record the refusal code and journal closures.
- **Prior:** II. MEDIUM.
- **Phase-1 confidence:** high.

#### S6-H10: The gate accepts `chain-tested` maturity without evidence, and two sentences of CONFORMANCE disagree on it (contradiction C2)
- **Anchor:** CONFORMANCE.md:70 "`tools/verify_rc1_gate.py` mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag" versus CONFORMANCE.md:76 "The gate accepts `dual-impl` or `chain-tested` maturity". SPEC-00:120 says `chain-tested` requires traces 01–09 plus mainnet across Go and Rust. SPEC-02:326 marks production propagation as "`open`".
- **Hypothesis:** The manifest has no field for mainnet or fee-competition evidence. Traces 05–09 are not defined anywhere in the normative corpus and sit outside the clean-room allowlist. An RC can therefore label documents `chain-tested`, and label-only promotion carries that into v1.0.0. Gate implementations will also differ depending on which of :70 or :76 they follow.
- **Secure outcome required by spec:** Accept only `dual-impl` (per :70), or require verifiable evidence for `chain-tested`.
- **Falsification test (Phase 2):** Test RC with one, and then all 11, headers set to `chain-tested`. Also try headers with trailing text, duplicate Evidence lines, and a header inside a code fence.
- **Prior:** II. MEDIUM.
- **Phase-1 confidence:** high.

#### S6-H11: `floor.json` has no schema, no digest coverage and a tag-controlled source; Python JSON quirks make floors fail open
- **Anchor:** CONFORMANCE.md:63 "enforcing closed `conformance/floor.json` with zero timeouts … historical calibration changes are recorded in `CHANGELOG.md`". RUNNERS.md:396 "`suite` (`string`): exact suite filename from `conformance/floor.json["required_vector_suites"]`".
- **Hypothesis:** None of the 17 schemas covers `floor.json`, and no attested digest includes it. The values the audit lead cited (4,870 rows, `3a42474a…`) appear nowhere in the allowed corpus, so they presumably live in tools or `floor.json`.
  - **Parser quirks (confirmed for Python 3.14):** duplicate keys keep the last value; `NaN`, `-Infinity` and `true` are accepted; `true` passes `isinstance(x, int)`; a NaN floor makes `if killed < floor: fail` never fire.
  - **Source and baseline:** If the gate reads `floor.json` from the tag, one RC commit can delete vectors and lower floors together. "Calibration" recorded in CHANGELOG also permits lowering.
  - **Suite list:** `required_vector_suites` drives which suites appear in the NDJSON. Dropping one may make every runner that follows `floor.json` skip it while the digests still agree.
- **Secure outcome required by spec:** A closed schema (exact keys, non-boolean non-negative JSON integers, no duplicates, no NaN or Infinity), read from trusted-main or pinned, monotonic against a trusted baseline, with `required_vector_suites` equal to the 11 pinned names.
- **Falsification test (Phase 2):** Feed the gate, speclint and the mutation gate `floor.json` variants: duplicate key with a lower last value, `NaN`, `-Infinity`, `true`, `1e9`, `-1`, `"10"`, a missing key, an extra key, a 10-entry suite list. Record pass/fail and NDJSON row counts.
- **Prior:** I/II. MEDIUM.
- **Phase-1 confidence:** medium.

#### S6-H12: Normalization erases the version, so only RC selection and tag binding stop cross-version or mis-classified promotion
- **Anchor:** CONFORMANCE.md:90–95 (every label becomes `<RELEASE_TAG>`/`<RELEASE_VERSION>`). CONFORMANCE.md:70 "numeric RC selection `rc.10 > rc9` and failing closed on duplicate RC numbers" and "skipping draft (`-draft.N`) tags". CONFORMANCE.md:76 "An RC number MUST be positive and have no leading zero." `independent-verification.schema.json#/$defs/SemverTagStr`.
- **Hypothesis:** Normalized content cannot tell v1.0.0 from v1.0.1 or v2.0.0. If RC selection is not limited to the same X.Y.Z and a closed grammar, these fail:
  - `v1.0.1`/`v2.0.0` promoted from `v1.0.0-rcN`;
  - `v1.0.0-rc01`/`rc0`/`rc.0` (accepted by the schema, I checked) treated as RC 1 or RC 0;
  - `v1.0.0-rc9-draft.1` parsed as RC 9 (duplicate-number denial of service, or mis-selection);
  - a substring draft test skipping the gate for `v1.0.0-rc2-draft.1` or `v1.0.0-draft.1.rc2`, both valid semver tags;
  - the RC commit tagged `v1.0.0` together with the RC's own manifest (a zero diff against the RC).
- **Secure outcome required by spec:** Only `vX.Y.Z`, `vX.Y.Z-rcN` / `vX.Y.Z-rc.N` (N positive, no leading zero) and `vX.Y.Z-draft.N` are valid. RC selection uses the same X.Y.Z. `manifest.tag` equals the git tag and the payload tag. The final carries final labels.
- **Falsification test (Phase 2):** Run the gate and promotion against each tag form above.
- **Prior:** I (plus II for the permissive schema; see C3). MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S6-H13: The cold regtest observer can be made blind or denied service; observer and harness behavior on missing or partial RPC data
- **Anchor:** CONFORMANCE.md:53 "`txindex=1` verified via `getindexinfo` with `best_block_height >= tip_h` plus `namehistory=1` … `absent_txids` (strictly on positive structured RPC `-5`)". SPEC-02:52 "Verifier node credentials MUST NOT expose wallet or transaction-submission RPCs". SPEC-02:68 "Transient RPC failures … fail closed with `CHAIN_UNHEALTHY`". SPEC-02:69 "error codes `-1` / `-4` with missing-name message map to absent name". SPEC-02:184–185. CONFORMANCE.md:68 "live two-node `nc28.0` regtest execution (**Traces 01–09**)".
- **Hypothesis:** Any of the following would let a faulty or fake node pass or stall the gate:
  - (a) The observer shares wallet or submit-capable credentials with the trace driver.
  - (b) The regtest genesis is learned from the node itself, or `getblockchaininfo.chain` is not checked.
  - (c) Missing data does not fail closed: `getindexinfo` returning `{}` or `synced:false`, namehistory not checked (a `-1` "not enabled" error read as `NAME_NOT_FOUND`), a `gettxout` *error* treated like `null` (which becomes `absent_from_utxo` and then a durable `SEAL_SPENT`), or `-5` matched as a string or float.
  - (d) An unauthenticated or squatted RPC port lets a fake node feed canned data.
  - (e) No HTTP timeout or size cap, unbounded name-history or mempool walks, or spend-walk cycles.
  - (f) The harness compares verdicts but not exact codes and closures, so a blind observer still matches negative steps.
  - (g) The `nc28.0` binary is not hash-pinned.
- **Secure outcome required by spec:** Every gap above fails closed with the exact refusal codes the spec prescribes.
- **Falsification test (Phase 2):** Put a JSON-RPC fault-injection proxy in front of the node; start nodes without `-txindex` or `-namehistory`; kill the comparison node; serve slowloris and oversized responses. The gate must fail.
- **Prior:** I. MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S6-H14: Journal writes before authentication at verifier entrypoints the enumerations leave out
- **Anchor:** SPEC-06:210 "Across **ALL** SealLink verifier entrypoints without exception — including `verify_set_entry`, … `verify_artifact_ticket` — verifiers MUST execute pre-authentication Pass-1 checks against a … (`ReadOnlyJournalOverlay`)". That list has 18 entries. SPEC-07:70 lists 15 (it omits `verify_log_checkpoint`, `verify_migration` and `verify_artifact_ticket`).
- **Hypothesis:** Neither list names these entrypoints, all of which can write: `verify_origin_and_status` (guardian-slot `SEAL_SPENT`), `verify_issuer_role_at_height` (role closures), `verify_verdict`, `verify_invocation`/`commit_result`, `verify_bearer_session`, `verify_cert_entry_proof`, `verify_member_entry_proof`, `resolve_manifest(record_head=true)`, `evaluate_seal(journal=…)` (called directly in trace-01 step-3), and `verify_tier2_name_history_page`. Implementations driven by the lists may skip the overlay there. Forged requests could then cause durable closure or head writes.
- **Secure outcome required by spec:** Zero writes to the journal or witness before authentication, at every entrypoint.
- **Falsification test (Phase 2):** For each unnamed entrypoint, send valid chain evidence with a forged caller credential. Assert zero journal entries and no witness advance; check vector coverage of each.
- **Prior:** I. MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S6-H15: Schema `$ref` resolution to seallink.org at validation time
- **Anchor:** `independent-verification.schema.json#/$defs/IndependentVerificationManifest/properties/normative_tree_sha256` = `{"$ref": "https://seallink.org/releases/v1.0.0-draft.28/schemas/common.schema.json#/$defs/Hex64"}`. There are 17 such refs, and 56 in chainview. The relative refs in `runner-contract` resolve against its `$id` on the same host.
- **Hypothesis:** Every cross-file reference is a URL on seallink.org, the site deploy-site publishes. If the validators are not pre-seeded with local files for the exact `v<bare>` URIs of the tag under test, legacy python-jsonschema `RefResolver` fetches them over HTTP(S), or the error gets swallowed. Main's schemas carry draft URIs while the tag's carry rc URIs, so the local lookup can miss. A permissive `common.schema.json` served remotely would weaken manifest and vector validation.
- **Secure outcome required by spec:** Validation is offline against a closed local registry; an unresolvable reference fails closed.
- **Falsification test (Phase 2):** Run the gate and speclint with networking blocked, then with a DNS override that serves `Hex64 = {}`. Record the jsonschema version and how its registry is built.
- **Prior:** I. MEDIUM.
- **Phase-1 confidence:** low.

#### S6-H16: Literal or escaped placeholders in the final's conformance-schema `$ref`s
- **Anchor:** CONFORMANCE.md:95 "`count >= 1`, replacing all occurrences". CONFORMANCE.md:103 "placeholders … reserved throughout normative JSON … Reject escaped equivalents … Promotion MUST produce the exact final bytes by relabeling … Reversing the substitution MUST restore the original RC bytes."
- **Hypothesis:** Under replace-all, a final containing N−1 real `…/v1.0.0/schemas/` refs plus one literal `<RELEASE_TAG>` ref (or `\u003c…`, or `v1.0.0\u002drc3`, which survives a raw-byte search) normalizes to the same bytes as the RC. Only the bytewise relabel/reverse check and the reserved-placeholder rejection catch it. Without them, the final ships an unresolvable or off-release ref (see H15).
- **Secure outcome required by spec:** Reject placeholders and escapes in the inputs; require `final == relabel(rc)` and the reverse.
- **Falsification test (Phase 2):** Craft finals with those variants and run `--promoted-from`.
- **Prior:** III (the spec explicitly requires the checks). MEDIUM if they are missing.
- **Phase-1 confidence:** low.

#### S6-H17: Final-versus-RC manifest fields, `total_cases`, `repo_commit` and the unsigned per-suite digests are weakly checked
- **Anchor:** CONFORMANCE.md:65 "`total_cases > 0`". RUNNERS.md:426 "exact line count (`total_cases`) MUST match identically across Python …, Go, and Rust". SPEC-00:121 "(leaving … `canonical_ndjson_sha256`, `live_traces_sha256`, and `total_cases` identical…)". CONFORMANCE.md:74 "Uniform repeated digits are invalid."
- **Hypothesis:** The gate may check only that `total_cases > 0`. It may not compare the RC's and the final's per-implementation `total_cases`, `canonical_ndjson_sha256`, `repo_commit` or `toolchain`. `vector_suite_sha256` is not part of the signed payload and may not be recomputed. "Digits" could be read as decimal only, so `ffff…`/`aaaa…` would pass. Go and Rust sharing a `repo_commit` is allowed.
- **Secure outcome required by spec:** Equality per RUNNERS.md:426 and SPEC-00:121; per-suite digests recomputed from the files.
- **Falsification test (Phase 2):** Manifests with `total_cases` off by one, a wrong per-suite digest, a final with a different `repo_commit`/`toolchain`, and `repo_commit` = 40 × `f`.
- **Prior:** I. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S6-H18: `SHA256SUMS` parsing and self-check coverage ("17 schemas/registries" versus 27 files)
- **Anchor:** CONFORMANCE.md:89 "(also recorded in `conformance/traces-regtest/SHA256SUMS`)". CONFORMANCE.md:76 "checks the live trace digest against the manifest and `SHA256SUMS`". CONFORMANCE.md:70 "on all 4 Python scripts and normalized `artifact_content_sha256` on all 17 schemas/registries".
- **Hypothesis:** The `SHA256SUMS` grammar is unspecified: duplicate entries (first or last wins), a `*` binary marker, `./` prefixes, uppercase hex, CRLF. The gate and the implementers, who copy the value from this file, may pick different entries. Other listed artifacts (the trace-07 fixture, `run_traces_regtest.py`) are not verified at the RC level. "17 schemas/registries" cannot mean all 27 files (17 schemas + 10 registries), so some may be uncovered and the trace evidence stale. Only 4 scripts are hashed: imports, dependencies and the node binary are not.
- **Secure outcome required by spec:** A strict `SHA256SUMS` grammar, every listed file verified, and coverage of all 27 files and all code executed during traces.
- **Falsification test (Phase 2):** `SHA256SUMS` variants; modify a registry and check whether the self-check notices; list the artifacts recorded in `observed-traces.json`.
- **Prior:** I/II. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S6-H19: Extra-file detection is narrower than SPEC-00's directory-level definition of the normative corpus
- **Anchor:** SPEC-00:114 "41-file normative corpus (`CONFORMANCE.md §4.1`: `spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `schemas/`, `conformance/schemas/`, …)". CONFORMANCE.md:66 "failing closed on any missing/extra file". CONFORMANCE.md:67 "exact pinned 11 `vectors/*.json`" (no explicit rule for extra files).
- **Hypothesis:** Extra-file detection done with globs would miss dotfiles (Python's glob skips them), other extensions (`schemas/x.json`, `spec/README.md`), subdirectories, and an extra `vectors/*.json`. Tools that load whole directories would then consume unhashed files.
- **Secure outcome required by spec:** Any file in those directories outside the pinned set fails closed.
- **Falsification test (Phase 2):** Add `registry/.shadow.json`, `schemas/extra.json`, `spec/SPEC-08-x.md` and `vectors/extra.json` to an RC; run the gate.
- **Prior:** I. LOW–MEDIUM.
- **Phase-1 confidence:** low–medium.

#### S6-H20: Gated bytes can differ from checked-out or shipped bytes because of `.gitattributes`
- **Anchor:** CONFORMANCE.md:66 "regular non-symlink (`0o100644`) normative files". CONFORMANCE.md:90 "decode each file strictly as UTF-8".
- **Hypothesis:** `.gitattributes` is not among the 41 files and is frozen only by the rcN→final diff. Its `eol`, `working-tree-encoding`, `ident` or `filter` settings make checkout bytes differ from blob bytes. Its `export-subst`/`export-ignore` settings make `git archive` output, including GitHub source tarballs, differ from the gated tree while every hash still passes.
- **Secure outcome required by spec:** Hash git blobs; reject attributes that affect pinned paths; build release assets from verified blobs.
- **Falsification test (Phase 2):** An RC with `export-subst`/`export-ignore` on pinned paths; compare the GitHub tarball against the manifest digests; find out whether the gate reads the work tree or blobs.
- **Prior:** I. LOW–MEDIUM.
- **Phase-1 confidence:** low.

#### S6-H21: Remaining ways two conforming runners can emit different NDJSON bytes
- **Anchor:** RUNNERS.md:385 "NO HTML-escaping of `& < >`". RUNNERS.md:412–413 (sort key). RUNNERS.md:321 `id = "namecoin_consensus_retargets#<height>"`. The `runner-contract` top-level `oneOf` covers only the matrix and security documents. RUNNERS.md:382 versus :419 (`--strict`). RUNNERS.md:421–422 sample.
- **Hypothesis:**
  - (a) 7 of the 11 suites (3 direct primitive suites, 4 traces) have no closed schema, so the set of emitted rows is defined only by the section lists in RUNNERS §5–§6. An unlisted section or metadata member gets emitted by some runners and skipped by others.
  - (b) IDs built from JSON numbers have no formatting rule (Go's `%v` on a float64 prints `1e+06`).
  - (c) Go's `encoding/json` always escapes U+2028/U+2029; JCS does not.
  - (d) The `suite` field must be the file name with `.json`, while each document's own `suite` member lacks `.json`.
  - (e) The reference is invoked with or without `--strict`.
  - (f) The "Normative Sample Output" puts its `predicate_matches` row before its `negative_semantic_fixtures` row, the reverse of the §7.2 sort (contradiction C7).
- **Secure outcome required by spec:** Byte-identical output across conforming runners.
- **Falsification test (Phase 2):** Diff the keys of the direct suites against the §5 lists; list numeric IDs and non-ASCII IDs; compare speclint output with and without `--strict`.
- **Prior:** II. LOW (failures are fail-closed).
- **Phase-1 confidence:** low–medium.

#### S6-H22: Precedence between ChainView schema failure and SPEC-02's field-specific refusal codes is unspecified
- **Anchor:** RUNNERS.md:332 "invalid `ChainView` documents … each declaring `expected_refusal: "CHAIN_UNHEALTHY"`". SPEC-02:64 "`now`, `tip_first_sight`, and `clock_watermark` are ALL REQUIRED (`CHAIN_CLOCK_ERROR` if omitted)". SPEC-02:66 "REQUIRED by default (`require_observation_bracket = true`) … ALWAYS refuses `CHAIN_OBSERVATION_VOID`". `chainview.schema.json#/$defs/ChainViewSnapshot/required` lists these fields plus `txs`, `blocks` and `names`, while SPEC-02:68 marks `txs`/`blocks` "*(optional)*".
- **Hypothesis:** The same snapshot produces a different first refusal depending on whether the implementation validates against the schema first. The schema also makes the bracket mandatory even when the `require_observation_bracket=false` runner input is set.
- **Secure outcome required by spec:** One deterministic first refusal code per input.
- **Falsification test (Phase 2):** Check whether any negative ChainView fixture omits these fields; run the same snapshot through the `chain_obs` runner and through the schema-fixture path.
- **Prior:** II. LOW–MEDIUM.
- **Phase-1 confidence:** medium.

#### S6-H23: Two documented behaviors for an omitted `journal_cas_fence.external_witness`
- **Anchor:** RUNNERS.md:66 "Clean-room runners MUST apply the exact per-runner defaults below". RUNNERS.md:80 "Synthesizes a fresh active default `ExternalWitness` … (default `write_token = 1`)". RUNNERS.md:273 "When both `external_witness` and `append_kind` are omitted, … have replica B acquire token 2 and append recovery before replica A attempts its write", which conflicts with "optionally executes `replica_b_advance`".
- **Hypothesis:** A runner applying only §2.0 returns ADMIT where §4.6 implies `JOURNAL_FENCED` for closure-helper cases.
- **Secure outcome required by spec:** One default.
- **Falsification test (Phase 2):** Count `journal_cas_fence` vectors with `use_closure_helper:true` and neither `external_witness` nor `replica_b_advance`; run an implementation that follows §2.0 only.
- **Prior:** II. LOW.
- **Phase-1 confidence:** medium.

#### S6-H24: Prose and schema disagree in the harness input ABI (contradictions C4–C6)
- **Anchor:** See C4–C6 below.
- **Hypothesis:** A clean-room runner following the prose accepts or ignores inputs the schema rejects or requires. Behavior diverges whenever vectors use them (`member_entry_seal`, `tea_verified_at`, `host_id`).
- **Secure outcome required by spec:** RUNNERS.md:103 claims field formats are "verbatim with `schemas/runner-contract.schema.json`".
- **Falsification test (Phase 2):** Search the vectors for these keys.
- **Prior:** II. LOW.
- **Phase-1 confidence:** high (textual).

### Clean-room contradictions confirmed from documents alone

- **C1 (MEDIUM):** CONFORMANCE.md:53 "state-carrying `0x09`/…/`0x14` seals exceeding the `256`-block scan window fail closed `CHAIN_UNHEALTHY` per `SPEC-02 §2.2`".
  - Conflicts with SPEC-02:68 "emitting `absent_from_utxo = true` … including on state-carrying outputs. A bounded scan miss affects only that outpoint. It cannot … set `node_reachable = false`."
  - Conflicts with SPEC-02:305 "a scan miss records only per-outpoint absence".
  - Conflicts with SPEC-04:130 "`absent_from_utxo` (which maps uniformly to **`halted`** with a durable `SEAL_SPENT` closure)".
  - What differs: the refusal code, and whether a durable closure is written. CONFORMANCE cites SPEC-02 §2.2 for a behavior SPEC-02 §2.2 rules out. → H09.
- **C2 (MEDIUM):** CONFORMANCE.md:70 "mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag" and "MUST carry `` - **Evidence / Maturity:** `dual-impl` ``" versus CONFORMANCE.md:76 "The gate accepts `dual-impl` or `chain-tested` maturity". What differs: whether `chain-tested` is accepted. → H10.
- **C3 (LOW):** CONFORMANCE.md:76 "An RC number MUST be positive and have no leading zero" versus `independent-verification.schema.json#/$defs/SemverTagStr/pattern` (accepts `v1.0.0-rc01`, `-rc0`, `-rc.0`) and `runner-contract.schema.json#/$defs/RefusalMatrixDocument/properties/version/pattern` `^1\.0\.0(-(draft\.[0-9]+|rc\.?[0-9]+))?$` (also accepts `rc.01` and `draft.028`; the same pattern is used for the SecurityConformanceDocument version). SPEC-00:113 says schemas "define exact … grammars". → H12.
- **C4 (LOW, cases the vectors cannot exercise):**
  - RUNNERS.md:81 / :252 "`null`/absent => no kind restriction" versus `#/$defs/SecurityCase/allOf/10/then/properties/inputs/properties/supported_kinds` (and `MatrixCase/allOf/4`) `{"type":"array",…}`, which forbids null.
  - RUNNERS.md:84 / :276 per-step "Explicit `null` overrides the top-level default" for `steps[i].manifests` versus `#/$defs/SessionLifecycleStep/properties/manifests` `{"type":"object",…}`.
  - RUNNERS.md:78: the explicit-null cell for `log_checkpoint.is_head` reads "`trusted_origin_issuer_pins`" (garbled), while the schema (`SecurityCase/allOf/18`) allows boolean only.
- **C5 (LOW):** RUNNERS.md:253 lists `require_custody_chain` as optional for `notary_act` (suites: Both). `#/$defs/MatrixCase/allOf/9/then/properties/inputs` has `additionalProperties:false` and no `require_custody_chain`, so a Matrix case that supplies it is schema-invalid.
- **C6 (LOW):** RUNNERS.md:103 claims field formats are "verbatim with `schemas/runner-contract.schema.json`", but the prose lists omit schema fields:
  - SessionSeed at RUNNERS.md:111 omits `#/$defs/SessionSeed/properties/member_entry_seal`.
  - LogHeadSeed at RUNNERS.md:113 omits `#/$defs/LogHeadSeed/properties/tea_verified_at`.
  - ExecutorCfg at RUNNERS.md:122 omits `#/$defs/ExecutorCfg/properties/host_id`, even though SPEC-03:106 relies on `executor_cfg.host_id`.
- **C7 (LOW):** RUNNERS.md:412–413 says rows are sorted by section prefix ("negative_semantic_fixtures" < "predicate_matches"). The §7.3 "Normative Sample Output", "Verified directly against … output", lists the `predicate_matches#…` row before the `negative_semantic_fixtures#…` row (RUNNERS.md:421–422).
- Semantic divergence, not counted as a hard contradiction: SPEC-02:66 says the observation bracket is "REQUIRED by default", but `ChainViewSnapshot.required` requires it unconditionally (H22).

### Areas reviewed and judged sound
- **41-file corpus:** The explicit list in CONFORMANCE §4.1 has 41 entries. The category counts (13 Markdown + RUNNERS + 10 registries + 15 schemas + 2 conformance schemas) add up to 41, and SPEC-00:114 and RUNNERS.md:8 agree. The directory listings match: 8 spec files, 3 profiles, 10 registries, 15 + 2 schemas.
- **Count claims:**
  - Corpus composition: 10 registries; 17 schemas (14 core + runner-contract + 2 conformance).
  - Codes and types: 90 refusal codes in the registry, matching the 90 in the NDJSON enum (plus `""`); 39 object types.
  - Runners: 43 security / 15 matrix runners match the schema enums and RUNNERS §4 tables (4+10+3+6+7+15 = 45 names). The journal classification (7+17+11+8) matches the schema's journal inputs.
  - Formats: LogCtx has 23 fields; `$ref` counts are 56/17; 6 key types; 11 payload fields; 6 module tags.
- **Normalization against the current corpus:** Every Markdown file has exactly one version line; RUNNERS has line 1 plus line 3; each registry has one `version` line; each schema has one `$id`; conformance schemas have 1+56 and 1+17. No labels survive normalization, and no JSON file in schemas/ or registry/ has duplicate keys. Substitutions are anchored on a delimiter (closing backtick, quote, `/`), so `1.0.0` cannot match inside `1.0.0-rc1`. The `rel:sha256\n` framing over fixed paths is injective. Any byte change to a pinned file changes `normative_tree_sha256`; any change outside labels changes `normative_content_sha256`.
- **Goldens recomputed locally:** the mini-golden digests `667bcef1…`, `0895f8d5…` and `34687cd6…`, the RUNNERS digest `d9c2c214…` and the payload digest `4dda6b71…` all reproduce. The example SSHSIG verifies with `ssh-keygen -Y verify` (OpenSSH 10.2p1).
- **Attestation replay:** The `language`, `tag` and raw-tree (label-bearing) fields block replay across language, tag and content. Only same-tag re-pointing remains (H05).
- **OpenSSH behavior (tested locally):** OpenSSH enforces `namespaces=` restrictions and rejects a declared-type/blob mismatch. Tabs, trailing comments, `p,q` principal lists and `ssh-rsa` are accepted by OpenSSH, so the gate's own grammar must keep rejecting `,` and RSA, as specified.
- **IV schema:** It guards against newline tricks (`not \n` and length limits). Its `uniqueItems` and `contains` rules force exactly one go and one rust entry.
- **CanonicalNdjsonRow:** It couples REFUSE to a registered code and FAIL to `predicate_matches` in the constraints suite, consistent with RUNNERS §7.1. The suite-order list is sorted, and trace row counts 4/8/9/4 are specified.
- **Runner tables against the schema:** Required and optional sets match for every branch except C5. Bundle (22 keys), OriginBundle (16), JournalSeed (27), MultiStepJournalStep kinds (16), the `write_race` enum and the fault-injection alternate types are consistent. The row-ordinal pattern `[1-9]` matches PositiveUint53. Risk-class defaults match `registry/actions.json`. No unregistered refusal code appears in prose.
- **Pinned values:** "4,870 rows", "S = 3" as a parameter, and `3a42474a…` appear nowhere in the allowed corpus. Clean-room implementers can only derive them from the vectors, so they are pinned outside the normative text (see H08 and H11).
- **Scratch artifacts:** Experiments were run outside the repository, in a scratch directory outside the repository (sk-key aliasing with `ssh-keygen`, a git shadow-ref experiment, Python JSON quirks). The repository was not modified, and only allowed paths were read.
---

_End of Phase-1 checkpoint. Count: 12 lead hypotheses (L-01 … L-12) + 137 surface hypotheses (S1: 23, S2: 21, S3: 24, S4: 24, S5: 21, S6: 24) + 20 lead-verified textual contradictions (PC-01 … PC-20). Committed strictly before any `tools/` or `vectors/*.json` inspection._
