# SealLink `v1.0.0-draft.28` Pre-Merge Clean-Room & Systems Audit Report

## 1. Executive Summary & Pre-Merge Verdict

| Field | Value |
| --- | --- |
| **Target Repository** | `https://github.com/relux-works/seallink-spec` |
| **Target Candidate** | `origin/draft28/unit1-architectural-closure` (PR #14 pre-merge candidate) |
| **Exact Verified Commit** | `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` |
| **Exact Verified Tree** | `2366c0bf68ed587b0c711a8f2399659be95eb848` |
| **Audit Delivery Branch** | `audit/draft28-premerge-pre-rc1` (branched directly off `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb`) |
| **Runtime Environment** | Python `3.12.16` (isolated venv with hash-pinned `tools/requirements-ci.txt`: `jsonschema==4.23.0`, `referencing==0.35.1`, `attrs==24.2.0`, `rpds-py==0.20.1`); OpenSSH `10.2p1` (`/usr/bin/ssh-keygen`) |
| **Release Gate Policy** | `0 BLOCKER / 0 CRITICAL / 0 HIGH` |
| **Findings Count** | **0 BLOCKER, 0 CRITICAL, 4 HIGH, 3 MEDIUM, 1 LOW** |
| **Verdict** | **`HOLD`** — Close `H-01` through `H-04` before merging PR #14 into `main`, signing `v1.0.0-draft.28`, and opening Unit 2 |

### Verdict Rationale

The engineering, cryptographic, vector-corpus, mutation-floor, site-rendering, RC1-promotion, and CI/workflow trust-boundary foundations of `v1.0.0-draft.28` are **exceptionally strong**:
- All **4 attestation digests** (`CONFORMANCE.md §4.1`), **`4,897` canonical NDJSON rows**, **`47e2f265...` dual-seed zero-byte diff**, **`90/90` executable refusal codes**, **`10/10` built-in meta-mutations**, **`7/7` permanent `speclint.py` invariants**, **`6,628/6,628` mutation site floor counts**, **strictly monotonic fail-closed `conformance/floor.json`**, **`seallink_ref` / `nc_rpc_adapter` / `run_traces_regtest` / `build_bundle` / `build_site` (`M-25`) / `verify_rc1_gate` self-tests**, **untouched `conformance/p2a-regtest/` (`2e513a72...`)**, and **synthetic `v1.0.0-rc1 -> v1.0.0` promotion controls** verified cleanly with **zero BLOCKER or CRITICAL defects**.

However, performing a **cold clean-room audit of all 41 normative files prior to reading `tools/`** uncovered **4 HIGH clean-room implementability defects (`H-01`–`H-04`)** directly inside the decided core specifications (`SPEC-01`, `SPEC-04`, `SPEC-05`) and `vectors/RUNNERS.md` / `registry/refusal-codes.json`:
1. **`H-01`**: Direct internal contradiction inside `SPEC-04` (`SPEC-04:49` vs `SPEC-04:96`) plus underivable historical funding refusal mapping (`SPEC-05:107`), causing clean-room divergence on **5 pinned `draft.28` vectors**.
2. **`H-02`**: Direct internal contradiction inside `SPEC-05` (`SPEC-05:71-76` `D28-FORK-1` vs stale `SPEC-05:43, 70, 92` & `vectors/RUNNERS.md:243-245` `D26-FORK-2`), causing clean-room divergence (including **false `ADMIT`**) on **3 pinned `draft.28` vectors**.
3. **`H-03`**: Direct internal security-policy contradiction inside `SPEC-01` (`SPEC-01:93` & `vectors/RUNNERS.md:85` vs `SPEC-01:203` & `tools/seallink_ref.py:1565`) over whether production FIDO2 verifiers (`allow_localhost_fido2 = false`) accept `https://localhost[:port]`, compounded by **zero pinned negative vectors** isolating that exact check.
4. **`H-04`**: Missing / clean-room underivable refusal codes (`CRED_ANCHOR_MISSING` for pre-activation revocable `0x04`/`0x09` anchors and `WIRE_SIGNATURE` for unpinned `issuer.role_policy`) in `SPEC-05:124, 131, 152` and `registry/refusal-codes.json:66`, breaking clean-room derivation on **4 pinned `draft.28` vectors**.

All 4 HIGH defects (and `M-01`–`M-03`, `L-01`) have small, surgical fixes requiring zero architectural changes. Resolving them on `draft28/unit1-architectural-closure` before merging into `main` will bring the 41-file normative corpus to genuine `SL-ARCH-010` clean-room closure ahead of Unit 2 (`sl-pqc` + `rolling_owner`) and `v1.0.0-rc1`.

---

## 2. Ranked Findings Summary

| ID | Severity | Location (`file:line`) | Summary | Clean-Room / Systems Impact | PoC |
| --- | :---: | --- | --- | --- | --- |
| **H-01** | **HIGH** | `spec/SPEC-04-origin-and-guardianship.md:49, 96`; `spec/SPEC-05-contracts-and-credentials.md:107` | Direct contradiction on `status_seal` Witness Profile `W` refusal code (`CHAIN_TX_CONSTRUCTION` vs `ORIGIN_STATUS_INCOMPLETE`) + underivable historical funding refusal (`CHAIN_TX_CONSTRUCTION`) | Clean-room impl following `SPEC-04:96` & `SPEC-05:107` fails **5 pinned `draft.28` vectors** (`d28-capacity-spend-sighash`, `d28-terminal-status-partial-sighash`, `d28-end-after-capacity-profile-w`, `d28-historical-binding-funding`, `d28-historical-status-funding`) | [`poc_h01_spec04_profile_w_contradiction.py`](poc/poc_h01_spec04_profile_w_contradiction.py) |
| **H-02** | **HIGH** | `spec/SPEC-05-contracts-and-credentials.md:43, 70, 71-76, 92`; `vectors/RUNNERS.md:243-245` | Stale `D26-FORK-2` rules in `verify_contract_assents` (`:43`) and `verify_verdict` (`:92`, explicitly instructing dormant `{"p": H}` subset enumeration & omitting `keys.arbiter`/`link.notary`) directly contradict `D28-FORK-1` (`:71-76`) | Clean-room impl following `SPEC-05:43, 92` fails **3 pinned `draft.28` vectors** (`d28-dormant-neutral-withheld` -> **false `ADMIT`**, `d28-neutrality-at-assent-overlap`, `d28-seal-arbiter-overlap`) | [`poc_h02_spec05_neutrality_contradiction.py`](poc/poc_h02_spec05_neutrality_contradiction.py) |
| **H-03** | **HIGH** | `spec/SPEC-01-wire-and-crypto.md:93, 203`; `vectors/RUNNERS.md:85` | Direct security-boundary contradiction on `https://localhost[:port]` FIDO2 origins (`SPEC-01:93` & `RUNNERS.md:85` allow it without `allow_localhost_fido2`; `SPEC-01:203` & `seallink_ref.py:1565` forbid it) + 0 pinned vectors isolating `https://localhost` with flag `false` | Clean-room Go/Rust impl following `SPEC-01:93` passes all `4,897` vectors while accepting `https://localhost` FIDO2 assertions in production | [`poc_h03_spec01_https_localhost_contradiction.py`](poc/poc_h03_spec01_https_localhost_contradiction.py) |
| **H-04** | **HIGH** | `spec/SPEC-05-contracts-and-credentials.md:124, 131, 152`; `registry/refusal-codes.json:66` | Pre-activation revocable `0x04`/`0x09` anchor rule omits required refusal code (`CRED_ANCHOR_MISSING`), `rerr or CRED_ANCHOR_MISSING` precedence, and unpinned `issuer.role_policy` refusal (`WIRE_SIGNATURE`) | Clean-room impl cannot unambiguously derive exact refusal codes for **4 pinned `draft.28` vectors** (`d28-revocable-role-before`, `d28-credential-anchor-before-registration`, `d28-notary-act-anchor-before-registration`, `d28-revocable-role-unpinned`) | [`poc_h04_spec05_revocable_anchor_code.py`](poc/poc_h04_spec05_revocable_anchor_code.py) |
| **M-01** | **MEDIUM** | `tools/build_site.py:779-786, 844-847` | `_archive_gate_passes` passes unfiltered `all_tags` to `--select-rc-tag`, allowing any stray unsigned or off-main higher `vX.Y.Z-rc*` tag to silently evict a genuine signed final `vX.Y.Z` archive while exiting `0` | Fail-silent availability loss of live immutable `/releases/vX.Y.Z/schemas/` `$id` endpoints if a stray/aborted RC tag exists (zero tag-code execution; S6-NEW-3 sandbox holds) | Verified in §4.3 |
| **M-02** | **MEDIUM** | `profiles/PROFILE-mail-v1.md:112` vs `vectors/trace-01-mail-offline-revoke.json:2, 1266-1298` & `vectors/RUNNERS.md:19, 352` | Normative mail profile walkthrough claims `trace-01` step 4 hits a `subject_kind = "seal"` closure and returns `SEAL_SPENT`; actual trace writes a `subject_kind = "grant"` closure and expects `GRANT_CLOSED` | Normative profile prose directly contradicts the pinned trace vector it specifies | Verified in §3 |
| **M-03** | **MEDIUM** | `CONFORMANCE.md:70` vs `CONFORMANCE.md:76`; `tools/verify_rc1_gate.py:164, 1240, 1380, 1574` | `CONFORMANCE.md:70` asserts `verify_rc1_gate.py` enforces strictly `11/11` `dual-impl` headers on non-draft tags, directly contradicting `CONFORMANCE.md:76` (and `verify_rc1_gate.py:1263` / `ADR-037`), which accept `dual-impl` or `chain-tested` | Internal normative contradiction on non-draft release-gate maturity rules | Verified in §3 |
| **L-01** | **LOW** | `vectors/RUNNERS.md:78, 111, 113, 122` vs `schemas/runner-contract.schema.json` | Stray paste `` `trusted_origin_issuer_pins` `` in `log_checkpoint | is_head` explicit-`null` cell (`:78`); lists required `LogHeadSeed.denials_root` as optional (`:113`); omits optional schema fields `tea_verified_at`, `member_entry_seal`, `host_id` (`:111, 113, 122`) | Prose-vs-schema drift in runner contract documentation (schema itself is closed and enforced) | Verified in §3 |

---

## 3. Detailed Findings & Minimal Concrete Fixes

### [H-01] Direct Normative Contradiction on `status_seal` Witness Profile `W` Refusal Codes (`SPEC-04:49` vs `SPEC-04:96`) + Underivable Historical Funding Refusal (`SPEC-05:107`)

- **Severity:** `HIGH`
- **Locations:**
  - `spec/SPEC-04-origin-and-guardianship.md:49`
  - `spec/SPEC-04-origin-and-guardianship.md:96`
  - `spec/SPEC-05-contracts-and-credentials.md:107`
  - Reference implementation: `tools/seallink_verifier.py:7720-7721`, `7734-7735`, `7878-7880`, `7907-7908`, `8256-8258`, `10693-10695`
  - PoC: [`audit-artifacts/draft28-premerge-pre-rc1/poc/poc_h01_spec04_profile_w_contradiction.py`](poc/poc_h01_spec04_profile_w_contradiction.py)

- **Evidence:**
  - `SPEC-04:49`:
    > `A status spend outside Witness Profile W returns CHAIN_TX_CONSTRUCTION.`
  - `SPEC-04:96`:
    > `Invalid Witness Profile W on a status_seal or roster_seal spine yields ORIGIN_STATUS_INCOMPLETE during live evaluation. A malformed binding transaction yields CHAIN_TX_CONSTRUCTION.`
  - `SPEC-05:107` (describing `historical_existence_only` for `eternal`/`log_tracked` `subject.mode = "origin"`):
    > `confirmed binding_seal and status_seal UTXOs at <= h_anchor [failing closed ORIGIN_STATUS_INCOMPLETE if missing/unconfirmed]` (never mentions `CHAIN_TX_CONSTRUCTION` for Witness Profile `W` failures on historical funding transactions).
  - Actual verifier behavior (`tools/seallink_verifier.py`) & pinned `draft.28` vectors in `vectors/security-conformance-01-wire-identity-origin.json`:
    - Live `status_seal` **spending** tx (`stx`, `:7907-7908`): **`CHAIN_TX_CONSTRUCTION`** — pinned by `d28-capacity-spend-sighash`, `d28-terminal-status-partial-sighash`, and `d28-end-after-capacity-profile-w` (all `at_height = None`, contradicting `SPEC-04:96`!).
    - Historical (`historical_existence_only = True`) `binding_seal` and `status_seal` **funding** tx (`:7720-7721`, `:7734-7735`): **`CHAIN_TX_CONSTRUCTION`** — pinned by `d28-historical-binding-funding` and `d28-historical-status-funding` (contradicting live `status_seal` funding at `:7878-7880`, which returns `ORIGIN_STATUS_INCOMPLETE`, and unstated in `SPEC-04:96` and `SPEC-05:107`!).
    - Live `status_seal` **funding** tx (`st_tx`, `:7878-7880`), `roster_seal` funding/spend (`:10693`), and `recovery_seal` funding (`:8256`): **`ORIGIN_STATUS_INCOMPLETE`** — pinned by `d28-roster-funding-sighash`, `d28-revision-spend-sighash`, and `d28-recovery-funding-sighash`.

- **Minimal Concrete Fix:**
  1. Replace the final two sentences of `spec/SPEC-04-origin-and-guardianship.md:96` with the exact non-contradictory mapping:
     > `During live evaluation, invalid Witness Profile W on a status_seal funding transaction, a recovery_seal funding transaction, or a roster_seal funding/spending transaction yields ORIGIN_STATUS_INCOMPLETE; invalid Witness Profile W on a status_seal spending transaction, a binding_seal funding/spending transaction, or a historical-existence binding_seal/status_seal funding transaction yields CHAIN_TX_CONSTRUCTION.`
  2. Update `spec/SPEC-05-contracts-and-credentials.md:107` to state:
     > `confirmed binding_seal and status_seal UTXOs at <= h_anchor (ORIGIN_STATUS_INCOMPLETE if missing/unconfirmed or script mismatch; CHAIN_TX_CONSTRUCTION if either funding transaction fails Witness Profile W)`

---

### [H-02] Direct Normative Contradiction Inside `SPEC-05` (+ `vectors/RUNNERS.md`) on Contract & Verdict Neutrality (`D28-FORK-1` vs Stale `D26-FORK-2`)

- **Severity:** `HIGH`
- **Locations:**
  - `spec/SPEC-05-contracts-and-credentials.md:43` (`verify_contract_assents` step `iii`)
  - `spec/SPEC-05-contracts-and-credentials.md:70` (heading) vs `SPEC-05:71-76` (`D28-FORK-1`)
  - `spec/SPEC-05-contracts-and-credentials.md:92` (`verify_verdict`)
  - `vectors/RUNNERS.md:243-245` (`contract_assents`, `termination`, `verdict`)
  - Reference implementation: `tools/seallink_verifier.py:11628-11649`, `18174-18253`, `18355-18365`
  - PoC: [`audit-artifacts/draft28-premerge-pre-rc1/poc/poc_h02_spec05_neutrality_contradiction.py`](poc/poc_h02_spec05_neutrality_contradiction.py)

- **Evidence:**
  - `SPEC-05:71-76` (`D28-FORK-1`) specifies:
    - Check neutrality at **both** `h_formation` and the maximum authenticated assent inclusion height (for `verify_contract_assents`).
    - Check **every** neutral actor including the on-chain `arbiter_or_both` `seal.script_policy.keys.arbiter`, **even when neither `arbiter_signing_policy` nor `moderation` is present**.
    - Check both **`link.grant` and `link.notary`**.
    - For dormant `{"p": H}` pins: **`Require a matching preimage and check all its keys directly. Never enumerate subsets.`**
  - However, **three other normative sections in the same file + `RUNNERS.md` still specify the superseded `D26-FORK-2` rules**, directly contradicting `SPEC-05:71-76`:
    - `SPEC-05:92` (`verify_verdict`): mandates `"the complete fail-closed D26-FORK-2 neutrality disjointness check ... covering parties[].signing_policy, contract.seal.script_policy party ECDSA x-coords, owner_policy including kind == 'branch', link.grant & dormant {'p': H} across thresholds/subsets"` — omitting `keys.arbiter`, omitting `link.notary`, and explicitly instructing **subset enumeration** instead of requiring a preimage!
    - `SPEC-05:43` (`verify_contract_assents` step `iii`): mandates `"evaluate D26-FORK-2 arbiter/moderator neutrality disjointness at h_formation whenever arbiter_signing_policy or moderation is present"` — omitting BOTH the second max-assent-height slice AND seal-only `arbiter_or_both` checks!
    - `SPEC-05:70` and `vectors/RUNNERS.md:243-245` still cite `D26-FORK-2` at `h_formation` only.
  - Impact on pinned `draft.28` vectors (`vectors/security-conformance-02-logs-contracts-spv.json`):
    - `d28-dormant-neutral-withheld` (`verdict`, omits `manifests`) -> expects **`REFUSE / WIRE_SIGNATURE`** under `D28-FORK-1`, whereas a clean-room implementer following `SPEC-05:92`'s subset-enumeration rule returns **false `ADMIT`**!
    - `d28-neutrality-at-assent-overlap` (`contract_assents`) -> expects **`REFUSE / WIRE_SIGNATURE`** (requires max-assent-height slice omitted at `SPEC-05:43`).
    - `d28-seal-arbiter-overlap` (`contract_assents`) -> expects **`REFUSE / WIRE_SIGNATURE`** (requires `arbiter_or_both` `keys.arbiter` vs `link.notary` check with no `arbiter_signing_policy`/`moderation`, omitted at `SPEC-05:43`).

- **Minimal Concrete Fix:**
  1. Update `SPEC-05:43` step `(iii)` to reference **`D28-FORK-1`** (§2.3 item 3) at both `h_formation` and the maximum authenticated assent height whenever `arbiter_signing_policy`, `moderation`, or `seal.script_policy.template == "arbiter_or_both"` is present.
  2. Update `SPEC-05:70` heading to cite `D28-FORK-1`.
  3. Update `SPEC-05:92` (`verify_verdict`) to reference the **`D28-FORK-1`** neutrality check (§2.3 item 3) at `h_formation` — covering `keys.arbiter`, both `link.grant` and `link.notary`, and requiring a matching preimage for dormant `{"p": H}` (removing `"across thresholds/subsets"`).
  4. Update `vectors/RUNNERS.md:243-245` from `D26-FORK-2` to `D28-FORK-1` (noting the dual-slice check on `contract_assents` and seal-only `arbiter_or_both` neutrality).

---

### [H-03] Direct Normative Security-Policy Contradiction Inside `SPEC-01` (+ `vectors/RUNNERS.md:85`) on `https://localhost[:port]` WebAuthn Origins

- **Severity:** `HIGH`
- **Locations:**
  - `spec/SPEC-01-wire-and-crypto.md:93` (§4.1 WebAuthn origin validation)
  - `spec/SPEC-01-wire-and-crypto.md:203` (§7 Deterministic Wire Validation Pipeline)
  - `vectors/RUNNERS.md:85` (`allow_localhost_fido2` default behavior)
  - Reference implementation: `tools/seallink_ref.py:1565`
  - PoC: [`audit-artifacts/draft28-premerge-pre-rc1/poc/poc_h03_spec01_https_localhost_contradiction.py`](poc/poc_h03_spec01_https_localhost_contradiction.py)

- **Evidence:**
  - `SPEC-01:93` explicitly permits `https://localhost[:port]` **without** `allow_localhost_fido2`:
    > `and for rp_id == "localhost", ONLY exact host localhost — https://localhost[:<1..65535>], or http://localhost[:<1..65535>] strictly when the sole canonical non-production local-dev flag allow_localhost_fido2 is enabled`
  - `vectors/RUNNERS.md:85` agrees with `SPEC-01:93`:
    > `false (forbids http://localhost[:port] FIDO2 origins unless explicitly enabled for non-production local-dev tests, SPEC-01 §4.1, D25-FIX-13 / L12)`
  - `SPEC-01:203` **directly contradicts** both:
    > `Localhost WebAuthn origins require the explicit development flag even over HTTPS. Subdomains of localhost are invalid.`
  - `tools/seallink_ref.py:1565` enforces `SPEC-01:203`:
    ```python
    if host.endswith(".localhost") or (host == "localhost" and not allow_http_localhost):
        return None
    ```
    Running `d25-fix13-l12-auth-challenge-localhost-https-admit` with `allow_localhost_fido2 = False` refuses `WIRE_SIGNATURE`.
  - Worse, **zero pinned conformance vectors** across all 11 suites isolate an otherwise-valid `https://localhost[:port]` assertion with `allow_localhost_fido2 = False` (all positive `https://localhost` vectors pass `allow_localhost_fido2 = True`, and the negative `localhost` vectors either use `http://localhost` or `.localhost` subdomains). Consequently, a clean-room Go/Rust implementation following `SPEC-01:93` and `RUNNERS.md:85` would pass `4,897/4,897` vectors while silently shipping a **production security regression** that accepts `https://localhost` FIDO2 assertions by default.

- **Minimal Concrete Fix:**
  1. Update `spec/SPEC-01-wire-and-crypto.md:93` to align with `SPEC-01:203`:
     > `and for rp_id == "localhost", ONLY exact host localhost — both https://localhost[:<1..65535>] and http://localhost[:<1..65535>] strictly require the sole canonical non-production local-dev flag allow_localhost_fido2 = true (forbidding subdomains like https://evil.localhost)`
  2. Update `vectors/RUNNERS.md:85` from ``forbids `http://localhost[:port]` `` to ``forbids `localhost` (`https://localhost[:port]` and `http://localhost[:port]`)``.
  3. Recommended hardening: add a negative vector (in `wire-jcs-and-hashes.json` and/or `security-conformance-01-wire-identity-origin.json`) asserting `https://localhost` with `allow_localhost_fido2 = false` refuses `WIRE_SIGNATURE`.

---

### [H-04] Missing / Clean-Room Underivable Refusal Codes for Pre-Activation Revocable Anchors (`SPEC-05:124`, `registry/refusal-codes.json:66`)

- **Severity:** `HIGH`
- **Locations:**
  - `spec/SPEC-05-contracts-and-credentials.md:124` (and §4.2 Step 6 at `:131`, §5 Step 3 at `:152`)
  - `registry/refusal-codes.json:66` (`CRED_ANCHOR_MISSING`)
  - Reference implementation: `tools/seallink_verifier.py:5523-5546`
  - PoC: [`audit-artifacts/draft28-premerge-pre-rc1/poc/poc_h04_spec05_revocable_anchor_code.py`](poc/poc_h04_spec05_revocable_anchor_code.py)

- **Evidence:**
  - `SPEC-05:124` states:
    > `For revocable 0x04 and 0x09 records, the anchor height MUST be at least the first active height of the signing policy under the pinned registration. If the live role changed or disappeared, authenticate against the issuer pin and evaluate any confirmed 0x0b cutoff before reporting the rotation. Persist and return CRED_ISSUER_CLOSED for an authentic signature covered by the cutoff.`
  - Notice what is **omitted** from `SPEC-05:124`, `SPEC-05:131`, `SPEC-05:152`, `vectors/RUNNERS.md:187`, and `registry/refusal-codes.json:66`:
    1. When `anchor_height < first_active_height` (including when `anchor_height < registration_height`), `tools/seallink_verifier.py:5542-5543` returns **`rerr or "CRED_ANCHOR_MISSING"`** — i.e. **`CRED_ANCHOR_MISSING`** whenever live role resolution succeeded (`d28-revocable-role-before`, `d28-credential-anchor-before-registration`, `d28-notary-act-anchor-before-registration`), or the live role resolution error `rerr` otherwise. Because `registry/refusal-codes.json:66` defines `CRED_ANCHOR_MISSING` strictly as `"Signed-form credential or notary anchor (0x09 / 0x04) missing"`, a clean-room implementer with a present, confirmed `0x09`/`0x04` anchor predating role activation cannot derive `CRED_ANCHOR_MISSING` (vs `WIRE_SIGNATURE`, `NAME_ROLE_CHANGED`, `CRED_WINDOW_CLOSED`, or `NAME_NOT_FOUND`).
    2. When `issuer.role_policy` is omitted/unpinned on a revocable `0x04`/`0x09` record (`d28-revocable-role-unpinned`), `tools/seallink_verifier.py:5528-5529` returns **`WIRE_SIGNATURE`**, which is likewise omitted from `SPEC-05:124`.

- **Minimal Concrete Fix:**
  1. Expand `spec/SPEC-05-contracts-and-credentials.md:124` (and cross-reference in Step 6c at `:131`) to state explicitly:
     > `For revocable 0x04 and 0x09 records, issuer.role_policy MUST be explicitly pinned (WIRE_SIGNATURE if omitted), and anchor_height MUST be at least the first confirmed owner-authored height at which that pinned signing policy appeared under the pinned registration (returning any live role resolution error rerr if present, else CRED_ANCHOR_MISSING). If the live role changed or disappeared (NAME_ROLE_CHANGED or WIRE_SIGNATURE) after an activation at <= anchor_height, authenticate against the pinned role_policy and evaluate any confirmed 0x0b cutoff at anchor_height before reporting the live rotation/removal; persist and return CRED_ISSUER_CLOSED for an authentic signature covered by the cutoff.`
  2. Update `registry/refusal-codes.json:66` (`CRED_ANCHOR_MISSING` description) to include `"or predates first activation of the revocable signing policy under the pinned registration"`.

---

### [M-01] `tools/build_site.py:_archive_gate_passes` Passes Unfiltered `all_tags` to `--select-rc-tag`, Allowing a Stray Unsigned/Off-Main RC Tag to Silently Evict a Genuine Signed Final Release From `seallink.org/releases/`

- **Severity:** `MEDIUM`
- **Locations:**
  - `tools/build_site.py:779-786`, `844-847`

- **Evidence:**
  - In `tools/build_site.py:779-786`, when archiving a final semver tag `vX.Y.Z` under `--archive-tags auto`, `_archive_gate_passes` passes the **entire unfiltered** `all_tags` list (`git tag --list v*`) to `verify_rc1_gate.py --select-rc-tag <tag>`:
    ```python
    if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        rc = subprocess.check_output(
            [sys.executable, "-I", str(gate), "--select-rc-tag", tag], input="\n".join(all_tags),
            text=True, cwd=tmp, stderr=subprocess.PIPE,
        ).strip()
        if not rc:
            return False
        promotion = ["--promoted-from", str(snapshot(rc)), "--promoted-from-tag", rc]
    ```
  - **Empirical reproduction (isolated temp clone of `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb`):**
    - Repo with signed `v1.0.0-rc1` + signed promoted `v1.0.0` on `main`, PLUS unsigned `v1.0.0-rc2` and off-main `v1.0.0-rc3` (both carrying poisoned `tools/speclint.py`):
      - Zero tag-resident code executed (sandbox intact).
      - `v1.0.0-rc2` and `v1.0.0-rc3` were correctly skipped.
      - **HOWEVER**, `--select-rc-tag v1.0.0` selected `v1.0.0-rc3`, `snapshot("v1.0.0-rc3")` failed `merge-base`, `_archive_gate_passes("v1.0.0")` returned `False`, and **`build_site.py` exited `0` while silently dropping the genuine signed `v1.0.0` release** (`Archived releases built: ['v1.0.0-rc1', 'v1.0.1-draft.1']`)!
    - Re-testing the exact same `v1.0.0-rc1` + `v1.0.0` repo without the stray `v1.0.0-rc2`/`v1.0.0-rc3` tags returned `_archive_gate_passes("v1.0.0") == True`.

- **Minimal Concrete Fix:**
  - Before invoking `--select-rc-tag <tag>` inside `_archive_gate_passes` (`tools/build_site.py:779-786`), filter candidate `vX.Y.Z-rc*` tags in `all_tags` to those that pass `_signed_archive_tag(root, t, release)` AND `git merge-base --is-ancestor refs/tags/<t> refs/tags/<tag>` (so an unsigned, off-main, or post-final stray RC tag can never shadow the legitimate signed ancestor RC tag of an already-released final tag).

---

### [M-02] Direct Normative Contradiction Between `profiles/PROFILE-mail-v1.md:112` and `vectors/trace-01-mail-offline-revoke.json` (+ `vectors/RUNNERS.md:19, 352`)

- **Severity:** `MEDIUM`
- **Locations:**
  - `profiles/PROFILE-mail-v1.md:112`
  - `vectors/trace-01-mail-offline-revoke.json:2, 1266-1298`
  - `vectors/RUNNERS.md:19, 352`

- **Evidence:**
  - `profiles/PROFILE-mail-v1.md:112` (describing `vectors/trace-01-mail-offline-revoke.json` step 8 / JSON step 4):
    > `Step 6d of SPEC-06 §4 hits the durable subject_kind = "seal" closure journal and returns the single deterministic refusal code SEAL_SPENT (reserving GRANT_CLOSED strictly for subject_kind = "grant" closures, D26-FIX-16 / H-S5-15) with signed seallink-receipt/1 (outcome = "refused", refusal_code = "SEAL_SPENT").`
  - Actual `vectors/trace-01-mail-offline-revoke.json`:
    - Line `1266-1277` (step 3): writes a `closure` entry with `cause = "SEAL_SPENT"` and **`subject_kind = "grant"`** (`subject_id = grant_id`), matching `vectors/RUNNERS.md:352` (`evaluate_seal(..., subject_id=grant.object_id, subject_kind="grant")`).
    - Line `1297, 1346` (step 4 `post_revocation_request_returns_exact_grant_closed`): hits `SPEC-06 §4` Step 6a and expects **`GRANT_CLOSED`**, matching `vectors/RUNNERS.md:19`.

- **Minimal Concrete Fix:**
  - Update `profiles/PROFILE-mail-v1.md:111-112` to describe accurately that step 3 records a `subject_kind = "grant"` closure (`cause = "SEAL_SPENT"`) via `evaluate_seal(..., subject_kind="grant")` and step 4 hits Step 6a returning `GRANT_CLOSED` (noting that `subject_kind = "seal"` closures recorded by invocation Step 10c return `SEAL_SPENT` at Step 6d).

---

### [M-03] Internal Contradiction Inside `CONFORMANCE.md` on Non-Draft Maturity Headers (`CONFORMANCE.md:70` vs `CONFORMANCE.md:76`)

- **Severity:** `MEDIUM`
- **Locations:**
  - `CONFORMANCE.md:70` vs `CONFORMANCE.md:76`
  - Companion docstrings/comments: `tools/verify_rc1_gate.py:164, 1240, 1380, 1574`

- **Evidence:**
  - `CONFORMANCE.md:70`:
    > `Evidence / Maturity headers across all 11 decided SPEC-00..07 and PROFILE-* documents MUST carry - **Evidence / Maturity:** \`dual-impl\` at v1.0.0-rc1 ... tools/verify_rc1_gate.py mechanically enforces 11/11 dual-impl headers on every non-draft (rc and final) tag`
  - `CONFORMANCE.md:76` (matching `decisions/ADR-037-*.md` and `tools/verify_rc1_gate.py:1263`):
    > `The gate accepts dual-impl or chain-tested maturity on each required non-draft document`

- **Minimal Concrete Fix:**
  - Update `CONFORMANCE.md:70` (and stale comments in `tools/verify_rc1_gate.py:164, 1240, 1380, 1574`) to state `dual-impl` or `chain-tested` consistently with `CONFORMANCE.md:76` and `verify_rc1_gate.py:1263`.

---

### [L-01] `vectors/RUNNERS.md` Prose-vs-Schema Mismatches & Stray Paste Typo

- **Severity:** `LOW`
- **Locations:**
  - `vectors/RUNNERS.md:78, 111, 113, 122` vs `schemas/runner-contract.schema.json`

- **Evidence:**
  1. `vectors/RUNNERS.md:78`: `"Explicit null Behavior"` column for `log_checkpoint | is_head` contains stray text `` `trusted_origin_issuer_pins` `` instead of `"Same as omitted (true)"` or `"—"`.
  2. `vectors/RUNNERS.md:113`: lists `denials_root` as **optional** on `LogHeadSeed`, whereas `schemas/runner-contract.schema.json#/$defs/LogHeadSeed` requires `denials_root` (and also defines optional `tea_verified_at`, omitted from `RUNNERS.md:113`).
  3. `vectors/RUNNERS.md:111, 122`: omits optional schema-defined properties `member_entry_seal` (`SessionSeed`) and `host_id` (`ExecutorCfg`).

- **Minimal Concrete Fix:**
  - Replace `` `trusted_origin_issuer_pins` `` at `vectors/RUNNERS.md:78`, move `denials_root` into the required list of `LogHeadSeed` at `:113`, and list `tea_verified_at`, `member_entry_seal`, and `host_id` as optional fields matching `schemas/runner-contract.schema.json`.

---

## 4. Full Empirical Verification Log

### 4.1 Scope 1 — 41-File Normative Coherence & Cold Clean-Room Audit (Executed Before Reading `tools/`)

| Check | Result | Measured Output / Exact Digests |
| --- | :---: | --- |
| Exact target commit & tree | **PASS** | `HEAD = 59b1cd426a31261d7477f2fe73a1afec7c4ec3bb`, `HEAD^{tree} = 2366c0bf68ed587b0c711a8f2399659be95eb848` |
| `normative_tree_sha256` (41 files, independent calculation) | **PASS** | `6d65d405a520a4996780bb31275d86367b6abb90b8a894c2f301cb6d5a293bb8` (exact match) |
| `normative_content_sha256` (41 files, independent calculation) | **PASS** | `166ff25423788cd09b5d1b36ab75340e18ab118cb5769147ee7a1ea865a1ed4e` (exact match; `chainview.schema.json` = 56 `$ref`s, `independent-verification.schema.json` = 17 `$ref`s) |
| `vectors_tree_sha256` (11 suites, independent calculation) | **PASS** | `9150a7098a674000438592edd021c9fee2f050b08a1664d159ccab60a0f48e73` (exact match) |
| `live_traces_sha256` (`observed-traces.json`) | **PASS** | `994843f17d7667a7496d7c8371be5ea49b83f0f6386915ccf5eb55319e275ac1` (exact match) |
| Version / Status / Maturity headers | **PASS** | All `Version: 1.0.0-draft.28`, `Status: decided`; `Evidence / Maturity`: `vectors` on SPEC-01..07 + 3 PROFILEs, `prose` on SPEC-00 |
| Unit-2 leakage (`sl-pqc`, `rolling_owner`, `hashlocked_`, `H_tag512`) | **PASS** | `0` occurrences across all 41 normative files |
| Premature Go/Rust parity or `dual-impl` claims | **PASS** | `0` premature claims |
| ADR `## Decision` coherence (38 ADRs) | **PASS** | `0` contradicting ADR Decision lines (`ADR-037` aligns with `CONFORMANCE.md:76`) |
| Markdown local & anchor links (41 normative files) | **PASS** | `0` broken local files or heading anchors |
| Closed Draft 2020-12 schemas (17 files) | **PASS** | `17/17` pass `Draft202012Validator.check_schema`, `0` broken `$ref`s; all object types closed (`DeviceKeySpec`/`DeviceEntryKeySpec` closed via `unevaluatedProperties: false` at all 4 call sites); `guardian.schema.json` `BranchKeySpec` disposer, `contract.schema.json` `not_before_height >= 1`, `invocation.schema.json` `handover_next_outpoint.vout == 1`, `log.schema.json` `prev_record_id := content_addr`, `runner-contract.schema.json` `LogHeadSeed` & strict tag grammar all verified |
| 10 SSOT registries under `registry/` | **PASS** | `39` object types, `25` key roles (100% bidirectional match), `90` refusal codes (`0` unregistered refusal tokens in prose), `7` actions (`arg_types` 100% match schemas), `7` predicates (`prefix`/`suffix` `arg_type == 'string'` guard verified), `20` `opreturn` actions, `9` standard service types, `locator-schemes.json` verified |
| Normative internal coherence & 311 `d28-*` vector clean-room derivation | **FAIL** | **4 HIGH** (`H-01`..`H-04`), **2 MEDIUM** (`M-02`, `M-03`), **1 LOW** (`L-01`) — see §2–§3 |

### 4.2 Scope 2 — Independent Execution, Physical/Journal Coherence & Mutation Audit Integrity

| Check | Result | Measured Output |
| --- | :---: | --- |
| Dual-seed strict lint (`PYTHONHASHSEED=1` full vs `PYTHONHASHSEED=42` `--vectors-only`) | **PASS** | `RC1=0`, `RC2=0`, `0` errors, **`0`-byte diff** (`cmp -s`), exact **`4,897`** rows, `canonical_ndjson_sha256 = 47e2f2655ba818a880fe7e3d3ea0c23bed0d731c7360ba0dd5ddbf82912d9d30`, `90/90` refusal codes executed, `10/10` verifier meta-mutations killed, `558` crypto/logic checks, `4,436` live verifier checks, `27,640` Draft 2020-12 schema checks |
| 7 permanent `speclint.py` invariants | **PASS** | Verified in code (`audit_d27_fix01_chain_txs` [1,2,5], `audit_d27_fix01_journal` [3,4,6], `audit_predicate_rules` [`D28-FIX-01` independent AST execution of `registry/constraints.json`]) and executed with `0` errors |
| Independent 11-suite physical/journal coherence scan | **PASS** | Security shard counts: **`1,628 / 1,503 / 1,188`** (`45.13 / 50.78 / 43.51 MiB`, all `<= 55 MiB`); `0` non-exempt empty `outputs: {}` + `opreturn_hex` (the 6 txs across 4 cases are all `allow_malformed_chain = true` REFUSE cases); `0` positive/UNCERTAIN `allow_malformed_chain = true`; `0` BIP-113 MTP plateau violations (`dt < floor(dh/6)`); `0` broken `spent_by_txid` input reciprocity; `0` missing `denials_root` on `log_heads` |
| `conformance/floor.json` monotonicity vs `v1.0.0-draft.27` (`bff37882`) | **PASS** | Strictly monotonic upward across all 15 raised floors (`min_exec_checks 4125->4436`, `min_schema_checks 25737->27640`, `min_security_cases 4008->4319`, `min_security_refuse_cases 2869->3074`, `min_vector_checks 555->558`, all 10 raised `mutation_min_sites` entries); **0 lowered or removed floors** |
| `conformance/floor.json` fail-closed parser (`speclint.py` & `mutation_audit.py` shared `load_floor_json_strict`) | **PASS** | Rejects duplicate top/nested keys, `NaN`/`Infinity`/`-Infinity` (in both int and float `mutation_min_kill_pct` fields), booleans, floats-for-int, negatives, unknown top/nested keys, empty/duplicate/non-string `required_vector_suites`, and empty `mutation_min_sites` / `vectors_only`; `tools/mutation_audit.py --list-sites --target all --mode all` enumerates exact **`6,628`** sites matching `floor.json` 1-to-1 |
| `tools/seallink_ref.py --self-test` | **PASS** | `PASS` (`clause_commit=b030a8a82ef79e9d6829f08c2e0bfc74db8b6c259a3b052988027ecc50ffd368`) |
| `tools/nc_rpc_adapter.py --self-test` | **PASS** | `PASS` |
| `conformance/traces-regtest/run_traces_regtest.py --self-check` & `SHA256SUMS` | **PASS** | Offline `--self-check` `PASS` (19/19 raw-tx provenance); `sha256sum -c SHA256SUMS` `OK` (`observed-traces.json`, `trace-07-tier2-spv-fixture.json`); Trace 03 (`:2602-2638`) confirms two-phase Phase 1 `admit_and_reserve()` before receipt signing + Phase 2 `commit_result()`; Trace 04 (`:3073-3131`) confirms post-admission canonical `AuthorityFrame` & `AgentGuardianMessageResult` schema validation + separate-process witness-verified restart recovery |
| `conformance/p2a-regtest/` untouched | **PASS** | Exact tree hash `2e513a722d7f0cd900a13aece0f31289349f2a5b` (last modified in `4ff84e22` `v1.0.0-draft.2`) |
| `tools/build_bundle.py --version v1.0.0-draft.28 --check` | **PASS** | 2 independent builds byte-identical: `1,872,435` bytes, `sha256 = ba5ef2d6fc717e9299f795b306221dbbf3cfc996018169effe6b998a58443e23` |

### 4.3 Scope 3 — Local Site Rendering (`M-25`), Gated Archives (`S6-NEW-3`), Synthetic `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run & Workflows

| Check | Result | Measured Output |
| --- | :---: | --- |
| Local site build (`build_site.py --version v1.0.0-draft.28 --archive-tags none`) | **PASS** | Built `146` files, `header_rules = 41`, `externalized_vectors = 3`, `bundle_sha256 = ba5ef2d6fc717e9299f795b306221dbbf3cfc996018169effe6b998a58443e23` |
| Rendered `docs/CONFORMANCE.html` §4.1 OpenSSH golden JSON (`M-25`) | **PASS** | Extracted 625-byte block (`has_backslash = False`, zero stray backslash escaping) -> exact SHA-256 **`4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`** |
| `tools/verify_rc1_gate.py --self-test` | **PASS** | `PASS` (all controls: stray-backslash, mini-golden + RUNNERS example, SSHSIG extract, 15/15 BLK-7/H-1, BLK-4 `sk-` aliases, FORK #5 Ed25519 torsion/identity/non-canon & `ssh-rsa` drop, M-25/L15 numeric tag select, whole-tree promotion allowlist, D26-FORK-7 maturity, F-20 160000 gitlink, H-S5-10 `$ref >= 1`, BUG-009/010/027/028, 7 lint invariants, signed synthetic RC & promotion, 41/11 pinned) |
| Independent synthetic `v1.0.0-rc1 -> v1.0.0` promotion dry-run (isolated `/tmp` clone + real OpenSSH keys) | **PASS** | Signed `v1.0.0-rc1` (mixed `dual-impl` + `chain-tested` across 11 docs) verified; promoted `v1.0.0` (`README.md` + `CHANGELOG.md` + metadata-only relabel across 179 whole-tree files) verified; **all adversarial controls rejected**: compact conformance schema accepted, non-`$ref` release URL rejected, raw `<RELEASE_TAG>` & Unicode-escaped `\u003cRELEASE_TAG\u003e` rejected, all-zero `repo_commit` rejected, `v1.0.0-rc01`/`v1.0.0-rc0` & duplicate `rc1`/`rc.1` rejected (`rc.10 > rc9` accepted), `ssh-ed25519`/`sk-ssh-ed25519` & `ecdsa-sha2-nistp256`/`sk-ecdsa-sha2-nistp256` collapsed to identical canonical key material, `ssh-rsa` rejected, Ed25519 identity / order-2 torsion / mixed-order `K+T2` / `y >= p` rejected, `tools/` promotion diff rejected, `160000` gitlink & `120000` symlink rejected, unlisted `trace-99-unlisted.json` in `SHA256SUMS` rejected on ordinary RC path, non-canonical whitespace NDJSON rejected, `vectors` maturity downgrade rejected |
| Gated archive discovery (`build_site.py --archive-tags auto`, `S6-NEW-3`) | **PARTIAL (`M-01`)** | Unsigned `v1.0.0-rc2` and off-main ungated `v1.0.0-rc3` (with poisoned `tools/speclint.py`) were rejected with **zero tag-resident code execution**; valid `v1.0.0-rc1` archived; clean `[v1.0.0-rc1, v1.0.0]` repo passed `_archive_gate_passes("v1.0.0") == True`; **however**, stray `v1.0.0-rc3` silently evicted valid `v1.0.0` (`M-01`) |
| `.github/workflows/{ci,release,deploy-site}.yml` trust-boundary audit | **PASS** | All actions pinned by full commit SHA; `persist-credentials: false`; `refs/tags/origin/*` shadow-tag rejection + `+refs/heads/main:refs/seallink/trusted-main` staging of gate/linter/builder scripts, `ALLOWED_SIGNERS`, `implementer-signers`, and hash-pinned `requirements-ci.txt` before verifying or touching any tag; embedded tag-name replay guard; `tag_commit` TOCTOU pin on `workflow_call`; zero-secret `build` job isolated from `environment: production` Cloudflare `deploy` job; exact 12 draft profiles / 17 schemas / 41 normative files / 10 registries counts in release notes accurate |
