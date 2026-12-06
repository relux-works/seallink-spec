# SealLink `v1.0.0-draft.22` — Independent Cold-Start Red-Team Security Audit Report

## 1. Executive Verdict

> **VERDICT: `NO-GO` for freezing `v1.0.0-rc1`**

This report presents the findings of an **independent, unanchored, cold-start two-phase cryptographic and protocol red-team audit** of SealLink `v1.0.0-draft.22`:

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.22` (tag `ff9ed4b92d6afa929c0629064a3082c93f57ca84`)
- **Target Commit:** `20750efe02d677e7ec7922bb781577bebe9f4c81` (tree `8beb5f0692f5962cecd31346692140f923200ea3`)
- **Phase 1 Checkpoint (Spec-Only Blind Modeling):** `audit-artifacts/draft22-cold-redteam/HYPOTHESES.md` committed as Commit #1 (`48a5f75e701892086ec2f817824e23002ad1d8c2`) strictly **before** reading any file in `tools/`, `CHANGELOG.md`, `decisions/`, or git history.
- **Verification Environment:** Python `3.14.4`, `jsonschema 4.19.2` (strict Draft 2020-12 JSON Schema validation enabled throughout: `enforce_schemas=True, require_jsonschema=True`), OpenSSH `ssh-keygen`.
- **Reproducibility:** Every Class I and Class II finding is backed by a standalone runnable Python PoC script (`poc_01_*.py`..`poc_09_*.py`) containing both a positive exploit assertion and a negative control, executed cleanly via `audit-artifacts/draft22-cold-redteam/run_all.sh` (log captured in `repro.log`).

### Summary of Findings

Overall, SealLink `v1.0.0-draft.22` exhibits strong cryptographic hygiene across core BIP-340 / Ed25519 / low-S P-256 / X25519 verification, Witness Profile `W`, `FencedJournal` CAS fencing & recovery cutoffs, depth-2 delegation narrowing, and 3-mode `0x14` fraud proofs (18 of 30 blind Phase-1 hypotheses were cleanly defeated by both spec and code).

However, **three `BLOCKER` findings (2 Class I + 1 Class II)**, **five `HIGH` findings (4 Class I + 1 Class II)**, and **eight `MEDIUM` findings (6 Class I + 2 Class II)** were empirically confirmed against unmodified `20750efe02d677e7ec7922bb781577bebe9f4c81`. Freezing `v1.0.0-rc1` prior to resolving all `BLOCKER` and `HIGH` items would ship exploitable authority bypasses, supply-chain gate subversion, and guaranteed Go/Rust clean-room incompatibility:

| ID | Class | Severity | Hypothesis | Title | PoC Script |
| --- | :---: | :---: | :---: | --- | --- |
| **`F-01`** | Class I | **BLOCKER** | `H4-04` | Gatekeeper Longest-Prefix Release Issuer Hijack (`verify_artifact_ticket`) | `poc_01_gatekeeper_longest_prefix_hijack.py` |
| **`F-02`** | Class I | **BLOCKER** | `H5-06` | RC1 Supply-Chain Gate Go/Rust Key-Separation Bypass via OpenSSH Wildcard Principal | `poc_02_rc1_gate_wildcard_signer_bypass.py` |
| **`D-01`** | Class II | **BLOCKER** | `H4-01` | Exact Logical Inversion of RFC 9162 §2.1.4.2 Power-of-Two Rule in `SPEC-05 §6:195` | `poc_09_class2_spec_divergences.py` |
| **`F-03`** | Class I | **HIGH** | `H2-03` | Tier-2 SPV Custody-Break Bypass & Multi-Page History Erasure (`NameHistoryCursor`) | `poc_03_tier2_spv_custody_break_erasure.py` |
| **`F-04`** | Class I | **HIGH** | `H2-02` | Retroactive `0x0b` Compromise Break & `0x14` Log Freeze After Custody-Breaking Transfer | `poc_04_custody_broken_0x0b_retroactive_kill.py` |
| **`F-05`** | Class I | **HIGH** | `H5-04` | Closed & Active Bearer-Token Resurrection / Cross-Session Hijack (`verify_session_open`) | `poc_05_bearer_token_resurrection_hijack.py` |
| **`F-06`** | Class I | **HIGH** | `H5-05` | Service Migration Secret-Exclusion Filter Omits 4 Normatively Forbidden Credential Filenames | `poc_06_migration_secret_filter_bypass.py` |
| **`D-02`** | Class II | **HIGH** | `H1-01` | Undocumented `is_valid_rp_id` SSRF Guard Contradicting `registry/locator-schemes.json` Sole-SSOT Rule | `poc_09_class2_spec_divergences.py` |
| **`F-07`** | Class I | **MEDIUM** | `H4-02` | Non-Terminal `TrustedEpochAnchor` Cold Continuation Skips `prev_checkpoint_id == TEA.checkpoint_state_id` | `poc_07_tea_forged_prev_checkpoint_id.py` |
| **`F-08`** | Class I (+II) | **MEDIUM** | `H3-05` | Incoming Guardian `seallink-assent/1` Freshness Bypass When `0x12`/`0x0d` Omits `block_time` | `poc_08_origin_guardian_and_statement_edges.py` |
| **`F-09`** | Class I | **MEDIUM** | `H3-01` | `0x0f retain_active` + Evicted Post-`eff_h` Mempool Halt Falsely Flips Retained Slot to `contested_burned` | `poc_08_origin_guardian_and_statement_edges.py` |
| **`F-10a`** | Class I | **MEDIUM** | `H3-03` | `verify_origin_and_status` Accepts `seallink-capacity/1` on Guardian-Less `organization` Origin | `poc_08_origin_guardian_and_statement_edges.py` |
| **`F-10b`** | Class I | **MEDIUM** | `H5-06` | `verify_statement('root-cancel')` Admits Future-Dated (`started_height > tip`) & Already-Completed Overrides | `poc_08_origin_guardian_and_statement_edges.py` |
| **`F-10c`** | Class I | **MEDIUM** | `H4-01` | `Rfc9162ConsistencyProof` Schema (`Uint53`) & `rfc9162_verify_consistency` Admit `first == 0` Against `SPEC-05 §6:195(i)` | `poc_08_origin_guardian_and_statement_edges.py` |
| **`D-03`** | Class II | **MEDIUM** | `H1-02` | Undocumented `effective_port` Matching on `expected_hosts` in WebAuthn Origin Validation | `poc_09_class2_spec_divergences.py` |
| **`D-04`** | Class II | **MEDIUM** | `H5-05` | Undocumented RFC 2045 MIME Parameter Stripping on Service Migration Secret Filter | `poc_06_migration_secret_filter_bypass.py` |
| **`D-05`** | Class II | **LOW** | `H3-02`/`H2-06` | Minor Spec-vs-Code Boundary Clarifications (`0x13` `B_2` Scan Window & `nc_rpc_adapter` 256-Block Scan Limit) | *(code/spec citations)* |

---

## 2. Class I — Confirmed Spec + Implementation Exploits

### `F-01` (BLOCKER) — Gatekeeper Longest-Prefix Release Issuer Hijack (`H4-04`)

- **Locations:**
  - Spec: `profiles/PROFILE-artifact-v1.md:31`
  - Code: `tools/seallink_verifier.py:12683-12699`
- **Root Cause:** `PROFILE-artifact-v1.md §2` mandates that `trusted_release_issuers[]` governs `product_id` namespaces via *"deterministic longest-prefix matching across configured issuers"*. However, `Tier1Verifier.verify_artifact_ticket` filters `trusted_release_issuers` by the presented release's issuer **before** computing the longest matching prefix:
  ```python
  # tools/seallink_verifier.py:12683-12699
  for tr in trusted_rel_issuers:
      if not _same_actor_reg(rel_p["issuer"], tr["issuer_pin"]):
          continue
      for pfx in tr.get("allowed_product_prefixes", []):
          if rel_p["product_id"].startswith(pfx):
              matched_rel_entries.append((len(pfx), tr))
  ```
- **Attacker Model & Impact:** Any organization that delegates a broad namespace prefix (e.g., `"org.example/"` to a general/docs publisher `Issuer A`) while carving out a high-assurance sub-namespace (e.g., `"org.example/critical/"` to a dedicated cold-signed wallet publisher `Issuer B`) has its namespace isolation completely broken. A compromised or malicious `Issuer A` signs a release for `"org.example/critical/wallet"` and passes OS Gatekeeper admission even in `"hardened"` mode.
- **Minimal Surgical Fix:** Compute the globally longest matching prefix across **all** entries in `trusted_rel_issuers` first, collect all issuers tied at `best_len` (or require a unique longest-prefix owner in `GatekeeperPolicy` validation), and admit **only** if `rel_p["issuer"]` matches the winning longest-prefix issuer entry:
  ```python
  all_matches = [
      (len(pfx), tr)
      for tr in trusted_rel_issuers
      for pfx in tr.get("allowed_product_prefixes", [])
      if rel_p["product_id"].startswith(pfx)
  ]
  if not all_matches:
      return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
  best_len = max(m[0] for m in all_matches)
  winners = [tr for ln, tr in all_matches if ln == best_len]
  matched = [tr for tr in winners if _same_actor_reg(rel_p["issuer"], tr["issuer_pin"])]
  if len(winners) != 1 or len(matched) != 1:
      return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
  ```
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_01_gatekeeper_longest_prefix_hijack.py` (Exploit: `ADMIT`; Negative control for `"other.example/wallet"`: `REFUSE/ARTIFACT_POLICY_DENIED`).

---

### `F-02` (BLOCKER) — RC1 Supply-Chain Gate Go/Rust Key-Separation Bypass via OpenSSH Wildcard Principal (`H5-06`)

- **Locations:**
  - Spec: `CONFORMANCE.md §4` (RC1 dual-implementer verification gate / `D22-FIX-15`)
  - Code: `tools/verify_rc1_gate.py:395-427` (`parse_ssh_allowed_signers`) & `645-680` (`verify_rc1_gate`)
- **Root Cause:** `verify_rc1_gate.py` enforces dual clean-room implementer separation (`D22-FIX-15`) by indexing each line of `conformance/implementer-signers` under literal principal strings (`imp_by_princ[p]`) and checking `p_go != p_rust` and `imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust])`. However, `ssh-keygen -Y verify` interprets OpenSSH glob wildcards (`*`, `?`) in the `principals` column of `allowed_signers`.
- **Attacker Model & Impact:** If `conformance/implementer-signers` contains:
  ```text
  go@impl.example   <DUMMY_KEY_A>
  rust@impl.example <DUMMY_KEY_B>
  *@impl.example    <SINGLE_KEY>
  ```
  `verify_rc1_gate` sees `imp_by_princ["go@impl.example"]` and `imp_by_princ["rust@impl.example"]` as disjoint, yet `ssh-keygen -Y verify` validates **both** Go and Rust attestations signed by the **exact same single SSH private key** (`<SINGLE_KEY>`), completely defeating the RC1 dual-implementer supply-chain gate. (Additionally, `parse_ssh_allowed_signers` does not reject wildcard principals in `ALLOWED_SIGNERS` or `implementer-signers`, and `_validate_manifest_schema` at `verify_rc1_gate.py:456-465` silently skips schema validation if `jsonschema` is absent.)
- **Minimal Surgical Fix:**
  1. In `parse_ssh_allowed_signers`, explicitly forbid OpenSSH wildcard/negation characters (`*`, `?`, `!`) in the principals token of both `ALLOWED_SIGNERS` and `conformance/implementer-signers` (raising `RuntimeError` fail-closed).
  2. In `_verify_ssh_attestation`, also run `ssh-keygen -Y find-principals` or filter a per-principal temporary `allowed_signers` file containing strictly exact-matching lines for `principal`, and verify the exact signing key fingerprint from the `.sig` blob is disjoint between Go and Rust (and disjoint from `ALLOWED_SIGNERS`).
  3. Make missing `jsonschema` fail closed in `_validate_manifest_schema` on non-draft tags.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_02_rc1_gate_wildcard_signer_bypass.py` (Real `ssh-keygen -Y sign`/`verify`: Exploit with `*@impl.example` PASSES; Negative control listing the same key directly under both principals is REJECTED).

---

### `F-03` (HIGH) — Tier-2 SPV Custody-Break Bypass & Multi-Page History Erasure (`H2-03`)

- **Locations:**
  - Spec: `spec/SPEC-02-ledger-and-names.md:145, 153` (`SL-LDGR-007`), `spec/SPEC-05-contracts-and-credentials.md:139`
  - Schema & Profile: `schemas/profile-artifact.schema.json:130-147` (`NameHistoryCursor`), `profiles/PROFILE-artifact-v1.md:65-72`
  - Code: `tools/seallink_verifier.py:13119-13608` (`verify_tier2_name_history_page`)
- **Root Cause:** `SPEC-02 §3.3:145,153` requires Tier-1 and Tier-2 SPV verifiers to enforce one unified authorship and custody-continuity rule: any non-`SIGHASH_ALL` change of `owner_policy` (`P1 -> P2`) permanently sets `custody_broken = true` on that registration (breaking `ActorRegistrationPin` cold-rotation continuity in `SPEC-05 §5:139`). However, `verify_tier2_name_history_page` and `NameHistoryCursor` **never track, carry across pages, enforce, or return `custody_broken`**.
- **Attacker Model & Impact:** An attacker `P2` who obtains an actor's registration via a non-`SIGHASH_ALL` transfer (`0x82` `SIGHASH_NONE|ANYONECANPAY`, e.g., via a vulnerable marketplace/PSBT partial signature) and subsequently performs a `SIGHASH_ALL` self-update `P2 -> P2` is refused (`NAME_WRITER_UNVERIFIED`) by Tier-1 verifiers enforcing `require_custody_chain=True`, yet **ADMITTED with `writer_verified = True`** by Tier-2 SPV verifiers — on both single-page and multi-page proofs — with Page 1's `prev_owner_sighash_all = False` rotation completely erased from `next_cursor`!
- **Minimal Surgical Fix:**
  1. Add required boolean `custody_broken` to `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` (default `False` on Page 1, carried monotonically as `custody_broken = custody_broken or (owner_rotated and not prev_owner_sighash_all)` on every update, and validated against `expected_cursor["custody_broken"]` on continuation pages).
  2. Return `custody_broken` in `verify_tier2_name_history_page` result details and add `require_custody_chain: bool = False` (refusing `NAME_WRITER_UNVERIFIED` when `require_custody_chain and custody_broken` on terminal pages), updating `PROFILE-artifact-v1.md §3` to document the field and enforcement rule.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_03_tier2_spv_custody_break_erasure.py` (Exploit: Tier-2 SPV Page 1 -> Page 2 AND single-page both `ADMIT` with `writer_verified=True` and zero `custody_broken`; Negative control: Tier-1 `require_custody_chain=True` refuses `NAME_WRITER_UNVERIFIED`).

---

### `F-04` (HIGH) — Retroactive `0x0b` Compromise Break & `0x14` Log Freeze After Custody-Breaking Transfer (`H2-02`)

- **Locations:**
  - Spec: `spec/SPEC-05-contracts-and-credentials.md:105` (`SL-CONT-009`), `spec/SPEC-02-ledger-and-names.md:153` (`SL-LDGR-007`)
  - Code: `tools/seallink_verifier.py:3302-3350` (`resolve_name`) & `3686-3721` (`_scan_confirmed_0x0b_breaks`)
- **Root Cause:** `SPEC-05 §4.1:105` requires `0x0b` compromise breaks to originate *"along the registration's continuous writer-verified history (`SPEC-02 §3.3` `SL-LDGR-007`)"*. Both `resolve_name` and `_scan_confirmed_0x0b_breaks` check only local `cls["owner_authored"]` on the `0x0b` update itself (`P2 -> P2` with `SIGHASH_ALL`), without tracking cumulative `custody_broken` across `updates[1..idx]`.
- **Attacker Model & Impact:** If an actor's registration undergoes a custody-breaking transfer `P1 -> P2` (non-`SIGHASH_ALL` spend, or via `unsupported_script`), `P2` is supposed to have zero retroactive authority over `P1`'s historical lineage. Yet by issuing a `SIGHASH_ALL` self-update `P2 -> P2` carrying `0x0b(h_c = h_reg)`, `P2` retroactively revokes **100%** of `P1`'s historical `eternal` credentials (`CRED_ISSUER_CLOSED`) and freezes **100%** of `P1`'s pre-transfer `0x14` transparency logs (`CRED_ISSUER_CLOSED`), causing permanent ecosystem-wide denial of service against historical credentials and artifacts anchored strictly before the custody break.
- **Minimal Surgical Fix:** Track cumulative `custody_broken` while iterating `updates[0..idx]` in both `resolve_name` (`3302-3350`) and `_scan_confirmed_0x0b_breaks` (`3686-3721`): once `cls["custody_broken"]` becomes `True`, ignore (treat as inert) any `0x0b` frame at or after the custody-breaking update (and document explicitly in `SPEC-05 §4.1:105` that `0x0b` frames emitted after a custody-breaking transfer are inert).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_04_custody_broken_0x0b_retroactive_kill.py` (Exploit A kills `P1`'s pre-transfer eternal credential -> `REFUSE/CRED_ISSUER_CLOSED`; Exploit B freezes `P1`'s pre-transfer `0x14` log -> `REFUSE/CRED_ISSUER_CLOSED`; Negative control without `P2`'s `0x0b`: both `ADMIT`).

---

### `F-05` (HIGH) — Closed & Active Bearer-Token Resurrection / Cross-Session Hijack (`H5-04`)

- **Locations:**
  - Spec: `spec/SPEC-06-grants-and-delegation.md:189` (`SL-GRNT-013`)
  - Code: `tools/seallink_verifier.py:1305-1313, 1551-1583` (`FencedJournal.append`) & `17034-17048` (`verify_session_open`)
- **Root Cause:** `SPEC-06 §5:189` explicitly mandates *"forbidding any previously seen, superseded, or closed `token_sha256` from being accepted or remapped"*. While `FencedJournal` maintains `self._seen_session_tokens` (and `self.sessions`), neither `verify_session_open` (when receiving caller-supplied `bearer_token` on `open` or `extend`) nor `FencedJournal.append("session-state", ...)` checks whether `token_sha256` is already in `_seen_session_tokens` or `sessions`! Instead, `FencedJournal.append` unconditionally executes `self.sessions[tok_h] = sess_rec` (overwriting any closed or live session entry).
- **Attacker Model & Impact:**
  1. **Closed-Token Resurrection:** After a session `S1` (token `T`) is closed (`op = "close"`), opening a new session `S2` (or rotating `extend` on `S2`) with the previously revoked token `T` overwrites `journal.sessions[SHA256(T)]` and resurrects `T` as an active bearer token.
  2. **Active Cross-Session Hijack:** Opening `S4` with a currently active session `S3`'s bearer token `T_live` silently overwrites `journal.sessions[SHA256(T_live)]`, hijacking `S3`'s token binding and redirecting subsequent bearer requests to `S4`'s grant/quotas/slot.
- **Minimal Surgical Fix:**
  1. In `verify_session_open` (before appending `session-state` for `op == "open"`, and on `op == "extend"` whenever a new `bearer_token` is supplied so `tok_hash != existing["token_sha256"]`), refuse `SESSION_INVALID` if `tok_hash in journal._seen_session_tokens` or `tok_hash in journal.sessions`.
  2. Enforce the same invariant inside `FencedJournal.append("session-state", ...)` and `replay_persisted_entries` (raising `ValueError("SESSION_INVALID")` if `op == "open"` reuses any `tok_hash in self._seen_session_tokens`, or if `op == "extend"` switches to a `tok_hash` already in `self._seen_session_tokens` belonging to a different session or previously retired).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_05_bearer_token_resurrection_hijack.py` (Exploit A resurrects closed `tok_closed` -> `open2=ADMIT`, `use=ADMIT`; Exploit B overwrites active `sessions[H(tok_active)]` `S3 -> S4`; Negative control before remap: `REFUSE/SESSION_INVALID`).

---

### `F-06` (HIGH) — Service Migration Secret-Exclusion Filter Omits 4 Normatively Forbidden Credential Filenames (`H5-05`)

- **Locations:**
  - Spec: `spec/SPEC-07-services-and-portability.md:30` (`SL-SERV-002`)
  - Code: `tools/seallink_verifier.py:74-109` (`_is_forbidden_export_item`)
- **Root Cause:** `SPEC-07 §2.1:30` explicitly enumerates four forbidden credential basenames alongside `.env`/`.env.*` and private-key extensions: `wallet.dat`, `id_rsa`, `id_ed25519`, and `id_ecdsa`. However, `_is_forbidden_export_item` (`seallink_verifier.py:106-109`) checks only `base == ".env" or base.startswith(".env.")` and `any(base.endswith(ext) for ext in _FORBIDDEN_EXPORT_EXTENSIONS)`, omitting all four filenames.
- **Attacker Model & Impact:** During service migration (`stage` and `activate`), a compromised or misconfigured source provider can exfiltrate a user's Namecoin/Bitcoin `wallet.dat` and SSH private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`) tagged with generic `media_type = "application/octet-stream"`, passing `verify_migration` cleanly under strict schema validation.
- **Minimal Surgical Fix:** Add `_FORBIDDEN_EXPORT_FILENAMES = frozenset({"wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa"})` to `tools/seallink_verifier.py` and reject `if base in _FORBIDDEN_EXPORT_FILENAMES: return True` inside `_is_forbidden_export_item`.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_06_migration_secret_filter_bypass.py` (Exploit: `backup/wallet.dat`, `ssh/id_rsa`, `ssh/id_ed25519`, `ssh/id_ecdsa` all `ADMIT` in both `stage` and `activate`; Negative control `keys/priv.pem`: `REFUSE/SERVICE_MIGRATION_INVALID`).

---

### `F-07` (MEDIUM) — Non-Terminal `TrustedEpochAnchor` Cold Continuation Skips `prev_checkpoint_id == TEA.checkpoint_state_id` (`H4-02`)

- **Locations:**
  - Spec: `spec/SPEC-05-contracts-and-credentials.md:155-158, 185` (`SL-CONT-012`)
  - Code: `tools/seallink_verifier.py:10396-10408` (`_verify_0x14_utxo_chain`)
- **Root Cause:** When `_verify_0x14_utxo_chain` terminates its backward UTXO walk at a persisted warm `journal.log_heads` entry (`ex_head`, line 10373), it explicitly verifies `exp_sid == ex_head["checkpoint_state_id"]`. When stopping at a pinned non-terminal `TrustedEpochAnchor` (`tid == anc_stop_txid`, lines 10396-10408), it checks `rem == anc_stop_seq` and optional `anc_next_spk`, **but omits checking `exp_sid == trusted_epoch_anchor["checkpoint_state_id"]`** (and omits checking `cp_2.checkpoints_root` consistency with `TEA.checkpoint_state_id`!).
- **Attacker Model & Impact:** A compromised log operator can confirm `cp_{k+1}` spending `(TEA.checkpoint_txid, 1)` with a forged `prev_checkpoint_id != TEA.checkpoint_state_id` (and arbitrary `checkpoints_root`). Cold verifiers pinned to `TEA` (`seq = k`) **ADMIT** `cp_{k+1}` and persist it as their new `log-head`, whereas warm verifiers holding `ex_head(seq = k)` **REFUSE `LOG_COMPROMISED`** — causing a silent cold-vs-warm split-brain across the `TrustedEpochAnchor` boundary!
- **Minimal Surgical Fix:** In `_verify_0x14_utxo_chain` (`seallink_verifier.py:10396-10408`), when `tid == anc_stop_txid` and `rem == anc_stop_seq`, require:
  ```python
  if exp_sid is not None and exp_sid != trusted_epoch_anchor["checkpoint_state_id"]:
      return False, "LOG_COMPROMISED", {}
  ```
  (and in `verify_log_checkpoint`, persist durable `LOG_COMPROMISED` closure when `p["seq"] == TEA["seq"] + 1` contradicts `TEA["checkpoint_state_id"]`, aligning cold TEA continuation with warm `ex_head`!). Also document this check explicitly in `SPEC-05 §6:158`.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_07_tea_forged_prev_checkpoint_id.py` (Exploit: cold TEA continuation `ADMIT`s `cp_2` with `prev_checkpoint_id = "ff"*32` and persists `max_seq=2`; Negative control: warm `journal.log_heads` refuses `LOG_COMPROMISED`).

---

### `F-08` (MEDIUM, Class I + Class II) — Incoming Guardian `seallink-assent/1` Freshness Bypass When `0x12`/`0x0d` Omits `block_time` (`H3-05`)

- **Locations:**
  - Spec: `spec/SPEC-04-origin-and-guardianship.md:116-130` (omits explicit TTL / `block_time` requirement for incoming guardian assents — Class II gap)
  - Code: `tools/seallink_verifier.py:5150-5153` (`_verify_guardian_incoming_assent`) & `7828-7829`
- **Root Cause:** `_verify_guardian_incoming_assent` wraps the `issued_at <= ref_time + lag_slack and ref_time < expires_at` freshness gate inside `if ref_time is not None:`. When the confirmed `0x12` or `0x0d` transaction in `ChainView` omits `block_time` and `chain.block_times[str(h_stx)]` is absent, `ref_time` is `None`, silently bypassing freshness validation.
- **Attacker Model & Impact:** An expired incoming guardian assent (even expired years before `0x12`/`0x0d` confirmation) is **ADMITTED as `"active"`** whenever `block_time` is missing for the activation tx, rather than failing closed (`zero_authority` or `CHAIN_FRAME_INVALID`).
- **Minimal Surgical Fix:** Fail closed (`return False`) inside `_verify_guardian_incoming_assent` whenever `ref_time is None`, and normatively specify in `SPEC-04 §3.4` that incoming guardian `seallink-assent/1` freshness uses confirmed `0x12`/`0x0d` `block_time` (`MTP(11)`) with `profile.block_time_lag_slack_seconds` and `expires_at - issued_at <= 259200` (failing closed if `block_time` is missing).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_08_origin_guardian_and_statement_edges.py` (`F-08`: without `block_time` -> `state="active"`; Negative control with `block_time` -> `state="zero_authority"`).

---

### `F-09` (MEDIUM) — `0x0f retain_active` + Evicted Post-`eff_h` Mempool Halt Falsely Flips Retained Slot to `contested_burned` (`H3-01`)

- **Locations:**
  - Spec: `spec/SPEC-04-origin-and-guardianship.md:128-129, 157, 161`
  - Code: `tools/seallink_verifier.py:7779-7781, 8094-8185, 8282-8358`
- **Root Cause:** When evaluating Rev 2's `0x0f retain_active` snapshot of Rev 1 at `max_h = eff_h(Rev 2)`, `seallink_verifier.py:7779-7781` disables `is_hist_cutoff` during live tip evaluation (`at_height is None`) so durable `SEAL_SPENT` closures are still checked. If Slot 1's retained `active_outpoint` `A1` is halted in mempool at `h > eff_h(Rev 2)` (recording `SEAL_SPENT(origin_id, A1)` with `observed_height = tip > eff_h`), and that mempool tx is subsequently evicted, re-running `trace_slot(Rev 1, max_h=eff_h)` finds `A1` unspent on chain, falls through line 8094 to line 8160, and **retroactively applies the post-`eff_h` durable `SEAL_SPENT` closure at `max_h = eff_h`**. Rev 1 therefore reports Slot 1 as `"halted"` before `eff_h`, causing Rev 2's `retain_active` check (line 8322) to misclassify Slot 1 as **`"contested_burned"`** instead of `"halted"`!
- **Impact:** Stateful-vs-cold divergence and false permanent slot-burn classification (`contested_burned` instead of `halted`) following any post-`eff_h` mempool halt eviction on a retained slot.
- **Minimal Surgical Fix:** When applying a durable `SEAL_SPENT` closure inside `trace_slot(..., max_h=max_h)` during a `0x0f retain_active` snapshot (`max_h is not None`), do NOT retroactively treat a closure whose `observed_height > max_h` (and whose spend did not confirm at `<= max_h`) as having occurred prior to `max_h` — let Rev 1 snapshot see Slot 1 as `"active"` at `eff_h` so Rev 2 retains the slot cleanly and then applies the durable `SEAL_SPENT` closure in Rev 2 (producing `"halted"`, matching both the pre-eviction and confirmed-halt states!).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_08_origin_guardian_and_statement_edges.py` (`F-09`: pre-eviction `"halted"` -> post-eviction stateful `"contested_burned"` vs cold control `"active"`).

---

### `F-10a` (MEDIUM) — `verify_origin_and_status` Accepts `seallink-capacity/1` on Guardian-Less `organization` Origin (`H3-03`)

- **Locations:**
  - Spec & Schema: `spec/SPEC-04-origin-and-guardianship.md §4` (capacity/emancipation applies to wards), `schemas/origin.schema.json:130-131` (`guardian_policy` forbidden on `organization`)
  - Code: `tools/seallink_verifier.py:5979-6015`
- **Root Cause:** The status-spine walk in `verify_origin_and_status` processes a `seallink-capacity/1` record spending `status_seal` without checking `"guardian_policy" in op` (or `op["origin_class"] == "person"`).
- **Impact:** A `capacity_authority` / origin issuer can spend an `organization` origin's `status_seal` with a `seallink-capacity/1` record to rotate `cur_status_seal` to a different `next_status_policy` (an unauthorized status-spine key rotation on an autonomous organization that has no guardianship lifecycle).
- **Minimal Surgical Fix:** In `verify_origin_and_status` (`seallink_verifier.py:5979`), refuse (`ORIGIN_STATUS_INCOMPLETE`) any `seallink-capacity/1` spend when `"guardian_policy" not in op` (or `op.get("origin_class") != "person"`), and document this invariant explicitly in `SPEC-04 §4`.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_08_origin_guardian_and_statement_edges.py` (`F-10a`).

---

### `F-10b` (MEDIUM) — `verify_statement('root-cancel')` Admits Future-Dated and Already-Completed Overrides (`H5-06`)

- **Locations:**
  - Spec: `spec/SPEC-03-identity-and-custody.md §3.1` (1008-block pending override cancellation window)
  - Code: `tools/seallink_verifier.py:14489-14509`
- **Root Cause:** `verify_statement` checks `h_start_ov >= 0`, `eff_h_ov == h_start_ov + 1008`, and `chain.tip_height < eff_h_ov`, **but omits** checking `h_start_ov <= chain.tip_height` and `pending_override.get("state", "pending") == "pending"`.
- **Impact:** A caller or local state adapter passing a future-dated `started_height > tip_height` or an already-`"completed"` / `"cancelled"` override record is falsely `ADMIT`ted by `verify_statement("root-cancel")`.
- **Minimal Surgical Fix:** At `seallink_verifier.py:14494-14508`, enforce `0 <= h_start_ov <= chain.tip_height` (refusing `MANIFEST_MISMATCH` if `h_start_ov > chain.tip_height`) and `pending_override.get("state", "pending") == "pending"` (refusing `MANIFEST_MISMATCH` otherwise).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_08_origin_guardian_and_statement_edges.py` (`F-10b`).

---

### `F-10c` (MEDIUM) — `Rfc9162ConsistencyProof` Schema (`Uint53`) & `rfc9162_verify_consistency` Admit `first == 0` Against `SPEC-05 §6:195(i)` (`H4-01`)

- **Locations:**
  - Spec: `spec/SPEC-05-contracts-and-credentials.md:195` (*"(i) `m == 0` in a presented `Rfc9162ConsistencyProof` is ALWAYS invalid (`false`)"*)
  - Schema: `schemas/log.schema.json#/$defs/Rfc9162ConsistencyProof` (`first` references `Uint53`, permitting `0`!)
  - Code: `tools/seallink_ref.py:3907-3910` & `tools/seallink_verifier.py:10777-10811` (`_valid_consistency_proof`)
- **Root Cause:** Both the Draft 2020-12 schema (`first: Uint53`) and `sl.rfc9162_verify_consistency` return `True` for `first == 0` when `first_root == EMPTY_CHECKPOINTS_ROOT and hashes == []`. Consequently, presenting `head_consistency_proof = {"first": 0, "second": n, "hashes": []}` when jumping from `prev_head(max_seq = 1)` is **ADMITTED** by Python yet **REFUSED (`CHAIN_FRAME_INVALID`)** by any conforming Go/Rust implementation following `SPEC-05 §6:195(i)`.
- **Minimal Surgical Fix:** Change `Rfc9162ConsistencyProof.properties.first` and `second` in `schemas/log.schema.json` to `common.schema.json#/$defs/PositiveUint53`, and change `if first == 0:` in `tools/seallink_ref.py:3907` to `if first <= 0: return False` (matching `SPEC-05 §6:195(i)`).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_08_origin_guardian_and_statement_edges.py` (`F-10c`: `schema_err=None`, `rfc9162_verify_consistency(0, 5, EMPTY, ANY, []) == True`).

---

## 3. Class II — Confirmed Spec-Only / Clean-Room Divergence Vulnerabilities

These findings occur where `tools/*.py` defends in code, **but** a conforming Go/Rust clean-room implementation reading ONLY `spec/` + `schemas/` + `registry/` either fails interoperability or is directly exploitable.

### `D-01` (BLOCKER) — Exact Logical Inversion of RFC 9162 §2.1.4.2 Power-of-Two Rule in `SPEC-05 §6:195` (`H4-01`)

- **Locations:**
  - Spec (BUGGY): `spec/SPEC-05-contracts-and-credentials.md:195` — *"initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`"*
  - Code (CORRECT): `tools/seallink_ref.py:3922-3930` —
    ```python
    if (first & (first - 1)) == 0:
        proof = [first_root_b] + proof
    fr = sr = proof[0]
    ```
    (i.e., `fr = sr = first_root` **when `m` IS a power of two**, and `fr = sr = proof[0]` **when `m` is NOT a power of two**!)
- **Impact:** **Immediate `v1.0.0-rc1` freeze blocker.** Any clean-room Go/Rust implementer translating `SPEC-05 §6:195` verbatim rejects **100% of genuine RFC 9162 consistency proofs** for every `0 < m < n` (tested across `(2,3), (2,4), (3,5), (4,7), (5,8)` -> `0/5` pass under spec-literal vs `5/5` pass under Python/RFC 9162), completely breaking stateful `0x14` transparency-log catch-up and Gatekeeper verification.
- **Minimal Surgical Fix:** Fix `spec/SPEC-05-contracts-and-credentials.md:195` to read:
  > *"if `m` is a power of two, prepend `first_root` to `proof` (equivalently, initialize `fr = sr = first_root` and fold `proof[0..]` if `m` is a power of two, else require `len(proof) >= 1`, initialize `fr = sr = proof[0]`, and fold `proof[1..]`)"*
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_09_class2_spec_divergences.py` (`D-01`: 0/5 pass spec-literal vs 5/5 pass Python).

---

### `D-02` (HIGH) — Undocumented `is_valid_rp_id` SSRF Guard Contradicting `registry/locator-schemes.json` Sole-SSOT Rule (`H1-01`)

- **Locations:**
  - Spec & Registry: `spec/SPEC-01-wire-and-crypto.md:231-238` & `registry/locator-schemes.json:15-38` (line 37 explicitly mandates: *"Verifiers MUST evaluate ONLY the explicit CIDR tables and DNS suffix lists above"*, with zero mention of trailing-dot rejection or alphabetic-leading TLD!)
  - Code: `tools/seallink_ref.py:5213` (`is_public_locator_host`) — ends with `return "." in host_l and is_valid_rp_id(host_l)`.
- **Attacker Model & Impact:** A clean-room Go/Rust verifier following `SPEC-01 §7 Step 9b.2` and `registry/locator-schemes.json:37` literally (using `net/netip.ParseAddr` / `IpAddr::from_str` + the registry CIDR/DNS tables) **ADMITS all 10 SSRF bypass URIs**:
  - Trailing-dot FQDNs bypassing exact-name and suffix matching: `https://localhost./secret`, `https://meta.internal./latest`, `https://svc.local./admin`, `wss://localhost./relay`, `blossom://localhost./<64hex>`
  - Non-canonical OS-resolvable IPv4 literals (accepted by glibc/BSD `getaddrinfo`/`inet_aton`!): `https://127.1/admin`, `https://0177.0.0.1/admin`, `https://0x7f.0.0.1/admin`, `https://169.254.43518/latest/meta-data/`, `https://2130706433/admin`
- **Minimal Surgical Fix:** Normatively specify in `SPEC-01 §7 Step 9b.2` AND `registry/locator-schemes.json` that any non-IP `<public-host>` MUST satisfy strict RFC-1035 multi-label lowercase DNS syntax with **no trailing dot**, **at least one internal `.`**, and an **alphabetic-leading final TLD label** (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`, matching `is_valid_rp_id` minus `"localhost"`), which deterministically eliminates both trailing-dot FQDNs and octal/hex/decimal/shorthand IPv4 bypasses across all languages.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_09_class2_spec_divergences.py` (`D-02`: 10/10 SSRF bypasses admitted by spec-literal vs 0/10 by Python).

---

### `D-03` (MEDIUM) — Undocumented `effective_port` Matching on `expected_hosts` in WebAuthn Origin Validation (`H1-02`)

- **Locations:**
  - Spec: `spec/SPEC-01-wire-and-crypto.md:90` (rule 3(b) checks only `<ascii-host> MUST belong to expected_hosts` without specifying port parsing or default-port enforcement on `expected_hosts`)
  - Code: `tools/seallink_ref.py:1518-1544` & `tools/seallink_verifier.py:289-300, 4546-4554` (parses `scheme://host:port` / `host:port` / bare `host` defaulting to `443`/`80` and enforces `eh_port == port`)
- **Attacker Model & Impact:** A clean-room Go/Rust verifier following rule 3(b) literally allows cross-port WebAuthn origin replay (accepting an assertion signed for `https://auth.example.com:9999` against a SealLink service bound to `service_id = "https://auth.example.com"` on default port `443`).
- **Minimal Surgical Fix:** Explicitly document in `SPEC-01 §4.1:90` rule 3(b) the exact `expected_hosts` entry grammar (`scheme://host[:port]`, `host:port`, or bare `host` defaulting to `443` for `https` / `80` for `http`) and require exact `(host, effective_port)` matching (plus scheme match when the `expected_hosts` entry carries a scheme).
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_09_class2_spec_divergences.py` (`D-03`: `https://auth.example.com:9999` admitted by spec-literal vs refused `WIRE_SIGNATURE` by Python).

---

### `D-04` (MEDIUM) — Undocumented RFC 2045 MIME Parameter Stripping on Service Migration Secret Filter (`H5-05`)

- **Locations:**
  - Spec: `spec/SPEC-07-services-and-portability.md:30` (states only *"lowercased before comparison"*)
  - Code: `tools/seallink_verifier.py:76` (`str(item.get("media_type", "")).split(";", 1)[0].strip().lower()`)
- **Attacker Model & Impact:** A clean-room Go/Rust verifier lowercasing `media_type` verbatim fails to block `application/x-pem-file; charset=utf-8` or `application/pkcs8; name=k.p8`, allowing private keys to pass the migration secret filter.
- **Minimal Surgical Fix:** Update `SPEC-07 §2.1:30` to mandate stripping any RFC 2045 `";..."` parameters and ASCII whitespace before lowercasing (`media_type.split(";", 1)[0].strip().lower()`), and add a conformance test vector with `"application/x-pem-file; charset=utf-8"`.
- **Reproduction:** `python3 audit-artifacts/draft22-cold-redteam/poc_06_migration_secret_filter_bypass.py` (`D-04`).

---

### `D-05` (LOW) — Minor Spec-vs-Code Boundary Clarifications (`H3-02`, `H2-06`)

1. **`0x13 VOLUNTARY_REBIND` `B_2` alien `link.origin` scan range (`SPEC-04 §6.1:238,247` vs `seallink_verifier.py:5513`):** `SPEC-04 §6.1:247` writes *"across `[h_offer, h_13 + delay_blocks]`"* while line 238 states *"free of any `link.origin` until Step 3"* and `seallink_verifier.py:5513` scans from `idx = 0` (`h_firstupdate`). Clarify line 247 to `[h_firstupdate, h_13 + delay_blocks]` and include `T_rebind` `value != "{}"` in line 242's explicit inertness list (already enforced at `seallink_verifier.py:6737`).
2. **Cold UTXO spender scan limit (`SPEC-02 §2.2:68` vs `tools/nc_rpc_adapter.py:1183-1185`):** `SPEC-02 §2.2:68` says emitting `absent_from_utxo = true` *"including when cold spend scan exceeds 255 blocks with both `gettxout` modes `null`"*, whereas `nc_rpc_adapter.py:1185` raises `SPENDER_SCAN_LIMIT_EXCEEDED` -> `CHAIN_UNHEALTHY` (avoiding false `contested_burned` when an unhinted valid `0x0f`/`0x0c`/`0x14` continuation spend happened > 256 blocks after creation). Align `SPEC-02 §2.2:68` with `nc_rpc_adapter.py`'s safer fail-closed `CHAIN_UNHEALTHY` behavior.

---

## 4. Class III — `VERIFIED — NO EXPLOIT FOUND` (Complete Phase-1 Hypothesis Traceability Matrix)

Every single hypothesis committed in Phase 1 (`HYPOTHESES.md`, `H1-01`..`H5-06`) was empirically tested against unmodified `20750efe02d677e7ec7922bb781577bebe9f4c81`. The 18 hypotheses (plus sub-parts of split hypotheses) defeated cleanly by both the normative spec and the reference implementation are logged transparently below:

| Hypothesis | Outcome | Defending Citations (Spec + Code) |
| --- | --- | --- |
| `H1-01` | **Class II (`D-02`)**; remaining sub-parts Class III | Case variations, uppercase `magnet:` params, `NameValue.nostr.relays`, and `Card.avatars` ARE properly validated in `tools/seallink_ref.py:5150-5280` & `seallink_verifier.py:2100-2350`. Trailing-dot & non-canonical IPv4 bypasses confirmed as **Class II `D-02`**. |
| `H1-02` | **Class II (`D-03`)**; CBOR part Class III | Deterministic RFC 8949 §4.2.1 CBOR map ordering IS strictly enforced in `tools/seallink_ref.py:1200-1390`. WebAuthn `expected_hosts` `effective_port` gap confirmed as **Class II `D-03`**. |
| `H1-03` | **Class III — NO EXPLOIT FOUND** | `-0` rejected as `WIRE_NUMBER`; `clause_commit` uses `CLAUSE_LF_PATHS` while untyped `jcs_validate` rejects `\n`; Step 2c lexical numeric scanner precedence (`WIRE_VALUE` before `WIRE_NUMBER`) matches `SPEC-01 §7` (`tools/seallink_ref.py:210-490`, `tools/seallink_verifier.py:2030-2120`). |
| `H1-04` | **Class III — NO EXPLOIT FOUND** | `verify_signature_set` checks EVERY entry in `sigs[]` without short-circuiting; strict cofactorless Ed25519 + small-order `A`/`R` + `_ed_recover_x` (`y >= _ED_P`, `x=0, sign=1` rejected at `seallink_ref.py:860-874`); low-S P-256; canonical X25519 `u < 2^255-19` & low-order ban (`seallink_ref.py:720-1180`). |
| `H1-05` | **Class III — NO EXPLOIT FOUND** | `_collect_curve_key_errors` traverses all typed key fields including `ScriptPolicy`, `BranchKeySpec`, `ThresholdPolicy`, `AuthChallenge`/`AuthUpgrade`, `transport-binding`, and `sigs[].pk` (`seallink_verifier.py:2279-2365`). |
| `H1-06` | **Class III — NO EXPLOIT FOUND** | `_extract_policy_pubkeys` recurses into `BranchKeySpec`; `resolve_manifest`, `resolve_role_policy`, and `_check_name_value_disjointness` enforce full pairwise disjointness across active + dormant `{"p": H}` pins and `nostr.names._` (`seallink_verifier.py:3057-3130, 3967-4220`). |
| `H1-07` | **Class III — NO EXPLOIT FOUND** | `_uses_webauthn_fido2` checks `alg`, `auth_alg`, `presence`, and `min_presence` across all protocol paths while skipping only the exact 7 opaque user-data maps (`seallink_verifier.py:2165-2195`). |
| `H2-01` | **Class III — NO EXPLOIT FOUND** | `cast_to_bool` handles `80`/`0080`/`8000` and `parse_selector_bool` enforces `<= 520B`; `NULLDUMMY` `""` enforced; `encode_script_int` + `parse_p2wsh_supported_template` round-trip all `delay_blocks` `1..65535`; `both_of_2` extracts `[...b, ...a]` accurately (`seallink_ref.py:2200-2750`). |
| `H2-02` | **Class I (`F-04`)**; remaining sub-parts Class III | `TrustedOriginIssuerPin`, `capacity_authority`, `end_authority`, and Gatekeeper `ActorRegistrationPin` DO enforce `require_custody_chain=True` (`seallink_verifier.py:3890-3898`). `0x0b` retroactive break after custody-breaking transfer confirmed as **Class I `F-04`**. |
| `H2-03` | **Class I (`F-03`)** | Confirmed in `poc_03_tier2_spv_custody_break_erasure.py`. |
| `H2-04` | **Class III — NO EXPLOIT FOUND** | `verify_segwit_name_update_proof` binds `dsha256(hdr) == block_hash`, exact `d_tree`, `tx_index >= 1`, `wtxid` commitment, anti-64B Merkle leaf guard, multi-input `prev_tx` matching, BIP-143 sighash, AuxPoW `parent_coinbase >= 91B`, and `target_to_bits` (`seallink_ref.py:4200-4950`). |
| `H2-05` | **Class III — NO EXPLOIT FOUND** | `_verify_backing_grant_chain:16082-16098` enforces `row_cre_h <= root_recent_h`, `script_policy`, and Profile W; `_verify_issuance_anchor_live:17146-17171` enforces `ph_i < h_A` (except own linkage/row_coin) and `ph_T < h_T <= h_A`. |
| `H2-06` | **Class III — NO EXPLOIT FOUND** (+ `D-05` note) | `nc_rpc_adapter.py` enforces strict `_is_rpc_not_found` (`221-241`), `CNameScript` raw parsing (`1563-1579`), `is_witness_program_script` P2A/P2TR exclusion (`1419`), per-lineage `history_truncated`, and closed-bracket `pre_effect_recheck` (`2623-2845`). |
| `H3-01` | **Class I (`F-09`)** (refined) | Does not brick honest remaining guardians (`ORIGIN_STATUS_INCOMPLETE` avoided), but post-`eff_h` evicted mempool halt falsely flips retained slot to `contested_burned` — confirmed as **Class I `F-09`**. |
| `H3-02` | **Class III — NO EXPLOIT FOUND** (+ `D-05` note) | `seallink_verifier.py:5513, 6737` scans `B_2` from `idx=0` (`h_firstupdate`) and enforces `T_rebind` `value == "{}"`. Minor spec prose ambiguity logged in `D-05`. |
| `H3-03` | **Class I (`F-10a`)**; emancipation part Class III | Double `seallink-capacity/1` and emancipation key-disjointness are properly enforced (`seallink_verifier.py:5245-5400`). Acceptance of `seallink-capacity/1` on guardian-less `organization` confirmed as **Class I `F-10a`**. |
| `H3-04` | **Class III — NO EXPLOIT FOUND** | `_check_0x10_at_h:6458-6484` lets emancipated State-4 adult cancel rogue `0x0c` at `h > h_emancipated`, locks out former guardian at `<= h_cap`/`<= h_emancipated`, and `0x0f` enforces `eval_h < roster_eff_h` & `h_stx < min_appoint_height`. |
| `H3-05` | **Class I (`F-08`)**; cross-slot disjointness Class III | Cross-slot guardian approval deduplication & key checks hold (`seallink_verifier.py:8373-8550`). Missing `block_time` freshness bypass confirmed as **Class I `F-08`**. |
| `H3-06` | **Class III — NO EXPLOIT FOUND** | Every `resolve_name` call site audited across all secondary entrypoints (`verify_session_open(op="close")` ward check at `16884`, `verify_termination`, `verify_statement`, `verify_migration`, `verify_federation_disclosure`, `verify_artifact_ticket`); all invoke `_verify_rebound_pin` or `verify_origin_and_status`. |
| `H4-01` | **Class II (`D-01` BLOCKER) + Class I (`F-10c`)**; `seq == max_seq + 1` part Class III | `verify_log_checkpoint:10883-10910` DOES enforce both `head_inclusion_proof` and `head_consistency_proof` when `seq == max_seq + 1` and `eff_peaks is None`. Inverted `SPEC-05 §6:195` formula confirmed as **Class II `D-01`**, and `first == 0` acceptance confirmed as **Class I `F-10c`**. |
| `H4-02` | **Class I (`F-07`)**; remaining sub-parts Class III | `TEA` `log_id` derivation, `ancestor_log_ids` endpoint/exclusion checks, and mandatory encounter hold (`seallink_verifier.py:9404-9960`). Missing `prev_checkpoint_id == TEA.checkpoint_state_id` confirmed as **Class I `F-07`**. |
| `H4-03` | **Class III — NO EXPLOIT FOUND** | Mode 4 `is_raw_terminal_l1_zombie_cand` verifies `L1`'s `link.<role>` signature before convicting `L1` (`11975-11997`); Mode 3 enforces `rec_b_ca != rec_a_ca` (`11864`); `_cp_vout1_lawful` rejects spendable `vout 1` on permanent EOL (`11903-11914`). |
| `H4-04` | **Class I (`F-01` BLOCKER)**; remaining sub-parts Class III | Duplicate `claim_id` is deduplicated in `passed_here` set per notary (`12944-12955`), `"fail"` triggers global `policy_denied`, and omitted-notary gossip is checked globally. Longest-prefix release issuer hijack confirmed as **Class I `F-01`**. |
| `H4-05` | **Class III — NO EXPLOIT FOUND** | `_verify_contract_and_framework` enforces framework `machine_clause_indices`, `config_sha256`, `assents`, `seal`, and checks `leaf_gp` against `contract.parties[]` & `machine_terms` (`seallink_verifier.py:15446-15745`). |
| `H5-01` | **Class III — NO EXPLOIT FOUND** | Multi-capability `where` matching iterates all matching capabilities; `parent_row_caps` filters via `_capability_narrows`; `check_disjoint_ranges_r86` checks `first + cnt <= 0x100000000`; `single_use` mempool branch-1 spend closes `grant_id` blocked at Step 6. |
| `H5-02` | **Class III — NO EXPLOIT FOUND** | `evaluate_single_use_seal:2873` enforces `spend_h > recovery_boundary_height`; `FencedJournal.append` handles multi-recovery, `> fenced_at + 7200`, `session-use` `quota_watermarks`, and clears `unsettled_reservations` on `recovery` (`seallink_verifier.py:1590-1638`). |
| `H5-03` | **Class III — NO EXPLOIT FOUND** | AST & call-graph sweep across all `_append_journal_checked` / `_record_closure_checked` sites verified `admit_and_reserve`, `verify_session_open`, `verify_assent`, `verify_statement`, `verify_federation_disclosure`, and `_verify_named_recipient_auth` authenticate caller signatures before persisting closures/state. *(Minor hardening note: `verify_credential` / `verify_issuer_role_at_height` persists genuinely confirmed on-chain `0x0b`/origin closures before `verify_signature_set` after verifying a confirmed `0x09` anchor; no unauthenticated journal corruption or unbounded DoS is possible because closures are idempotent and require confirmed on-chain spends/breaks.)* |
| `H5-04` | **Class I (`F-05`)**; remaining sub-parts Class III | `member_entry_seal` persistence/revocation, delegating-root cap, and `verify_bearer_session` re-checks hold (`16848-17920`). Closed/active bearer-token resurrection & hijack confirmed as **Class I `F-05`**. |
| `H5-05` | **Class I (`F-06`) + Class II (`D-04`)**; remaining sub-parts Class III | `source_journal_pos == 0` replay, journal coordinate validation, and federated screening action checks hold (`17923-18800`). Omitted forbidden filenames confirmed as **Class I `F-06`** and MIME parameter stripping gap as **Class II `D-04`**. |
| `H5-06` | **Class I (`F-02` BLOCKER + `F-10b`)** | Wildcard principal bypass in `verify_rc1_gate.py` confirmed as **Class I `F-02`**, and `root-cancel` future/completed override gap confirmed as **Class I `F-10b`**. |

---

## 5. Recommended Remediation Roadmap Before Freezing `v1.0.0-rc1`

1. **Blockers (Must Fix Before RC1 Freeze):**
   - Fix `F-01` in `tools/seallink_verifier.py:12683-12699` (compute global longest prefix across all `trusted_release_issuers` before matching `rel_p["issuer"]`) and add a cross-language conformance vector.
   - Fix `F-02` in `tools/verify_rc1_gate.py:395-427, 645-680` (forbid `*`/`?`/`!` glob wildcards in `ALLOWED_SIGNERS` & `implementer-signers`, verify per-principal exact signing key fingerprints, fail closed if `jsonschema` is unavailable).
   - Fix `D-01` in `spec/SPEC-05-contracts-and-credentials.md:195` (invert the power-of-two initialization clause to match RFC 9162 §2.1.4.2 and `seallink_ref.py:3922-3930`).
2. **High-Severity Fixes (Must Fix Before RC1 Freeze):**
   - Fix `F-03` in `schemas/profile-artifact.schema.json`, `profiles/PROFILE-artifact-v1.md §3`, and `tools/seallink_verifier.py:13119-13608` (add `custody_broken` to `NameHistoryCursor` and enforce `require_custody_chain`).
   - Fix `F-04` in `tools/seallink_verifier.py:3302-3350, 3686-3721` & `spec/SPEC-05-contracts-and-credentials.md:105` (ignore `0x0b` frames emitted after a custody-breaking transfer).
   - Fix `F-05` in `tools/seallink_verifier.py:1551-1583, 17034-17048` (reject any `token_sha256` already in `_seen_session_tokens` or active `sessions` on `open`/`extend`).
   - Fix `F-06` in `tools/seallink_verifier.py:74-109` (block `wallet.dat`, `id_rsa`, `id_ed25519`, `id_ecdsa` basenames) and `D-04` in `spec/SPEC-07-services-and-portability.md:30` (document RFC 2045 parameter stripping).
   - Fix `D-02` in `spec/SPEC-01-wire-and-crypto.md:231-238` and `registry/locator-schemes.json` (document strict RFC-1035 no-trailing-dot, alphabetic-leading TLD hostname syntax for public locators).
3. **Medium/Low Cleanup (Recommended Before RC1 Freeze):**
   - Fix `F-07` (`TEA` `prev_checkpoint_id == TEA.checkpoint_state_id`), `F-08` (fail-closed `ref_time is None` on incoming guardian assents + document in `SPEC-04 §3.4`), `F-09` (scope durable `SEAL_SPENT` closure height in `0x0f retain_active` snapshots), `F-10a` (forbid `seallink-capacity/1` without `guardian_policy`), `F-10b` (`root-cancel` `started_height <= tip_height` & `state == "pending"`), `F-10c` (`Rfc9162ConsistencyProof` `PositiveUint53` & `first <= 0 -> False`), `D-03` (`SPEC-01 §4.1:90` `expected_hosts` port syntax), and `D-05` (`SPEC-04 §6.1:247` & `SPEC-02 §2.2:68` clarifications).
4. **Re-run Full Gate:** Regenerate `vectors/*.json`, verify Go + Rust clean-room implementations pass the new regression vectors for `F-01`..`F-10c` and `D-01`..`D-04`, and re-run `tools/verify_rc1_gate.py`.
