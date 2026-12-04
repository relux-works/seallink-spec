# PROFILE-rental-v1: Contract-Bound Physical and Digital Asset Leases

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.21`)
- **Status:** `exploratory-draft (non-normative)` — Reserved `open` standard service type (`registry/service-types.json`, `OPEN-QUESTIONS.md §3`); requires full SLIP + Draft 2020-12 schema + conformance vectors per `SPEC-07 §4.1` before promotion.
- **Service Type:** `rental`

---

## 1. Scope, Bilateral Contract & Hardware-Key Composition (`SPEC-05` + `SPEC-06`)

Governs physical smart locks (apartments, vehicles, lockers, workspaces) and leased digital infrastructure where the lessee assumes binding obligations (payment, care, return deadline) and cannot be unilaterally evicted without arbiter/mutual seal termination (`SPEC-05 §1`, `SPEC-05 §2.3`):

1. **Mandatory Bilateral Contract (`requires_contract = true`):** Every `rental/*` grant MUST bind a concluded `seallink-contract/1` (`GRANT_CONTRACT_REQUIRED` on unilateral grants) with lease window bounds in `contract.window` (`not_before_height`, `not_after_height`, optional calendar `not_after_unix`) and disclosed `machine_clause_indices[]` matching the leased asset (`target`), permitted actions, and typed `machine_terms`. Per Core `SPEC-05 §1–§2`, `seallink-contract/1`, `seallink-assent/1`, and `contract.parties[].signing_policy` remain strictly **BIP-340**.
2. **Clean Hardware-Key Unlock Binding (`recipient.mode = "name"` + `sets.auth` + `min_presence`):** Because Core binds `recipient.mode = "name"` to the tenant's confirmed **`manifest.sets.auth`** (`AuthEntryProof`, never `link.nostr`!) and supports optional **`min_presence: "up" | "uv"`** (`SPEC-06 §1.2`), a BIP-340 bilateral lease contract composes cleanly with hardware-backed door unlocks:
   - The contract party entry identifies the tenant by `name` + `owner_policy` + `registration` (with BIP-340 `signing_policy` for signing `seallink-assent/1`).
   - The landlord issues the contract-bound `seallink-grant/1` with flat Core `recipient = {"mode": "name", "name": "id/tenant", "owner_policy": <tenant_owner_policy>, "registration": <tenant_reg>, "min_presence": "uv"}` (matching `schemas/grant.schema.json`; requiring optional module `webauthn-fido2` on the smart lock) — or omits `min_presence` to allow enrolled `ssh-ed25519` / `ed25519` / `p256` keys in `id/tenant`'s `sets.auth`.
   - At unlock time, the tenant signs `seallink-invocation/1` with an enrolled `sets.auth` hardware key (`fido2-es256`/`fido2-eddsa` with `presence = "uv"`) and attaches `recipient_auth_proof` (`AuthEntryProof` + `recipient_manifest`) in the presentation bundle! The tenant can even rotate a lost phone/YubiKey in `sets.auth` without re-signing the bilateral lease contract.
3. **Arbiter-Protected Termination (`arbiter_or_both`) & Evidentiary `contract-ruling`:** Lease contracts SHOULD lock `contract.seal` with `arbiter_or_both(lessor, lessee, arbiter)` so neither landlord nor tenant can unilaterally falsify termination during the active term (`SPEC-05 §2.3`). Courts or arbitration panels may record dispute outcomes via `seallink-notary/1 (act_kind = "contract-ruling")` (`SPEC-05 §5`) without exposing unrelated confidential clauses; per `SPEC-05 §5`, `contract-ruling` is strictly **evidentiary** and NEVER replaces spending `contract.seal` to terminate contract-bound lock access!
4. **Co-Tenant & Sub-Access Modeling:** Multiple tenants share role `"tenant"` via unique `party_id` (`"tenant-1"`, `"tenant-2"`). Note that Core `SPEC-06 §4 Step 8` requires a contract-bound grant's leaf `recipient` to be a named party to the bound `seallink-contract/1` (`CONTRACT_TERMS_MISMATCH` otherwise); therefore temporary guest/cleaner sub-access either requires adding the guest/cleaner as a bounded party (or issuing a separate unilateral service-access action leaf with `requires_contract = false` under a future `PROFILE-rental-v1` SLIP) while enforcing monotonic `child.min_presence >= parent.min_presence` (`GRANT_CHILD_WIDER`) and `child.min_depth >= parent.min_depth`.

---

## 2. Candidate Action Leaves & Orthogonal Flags (`SPEC-07 §4.1`)

| Action | `external_mutation` | `discloses_data` | `quota_consuming` | `allows_executor_ref` | `allows_bearer_session` | `requires_contract` | `require_seal` | Risk Class |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `rental/unlock` | `true` | `false` | `true` | `false` | `false` | `true` | `true` | Class 1 (`3600s`) |
| `rental/access-log` | `false` | `true` | `false` | `false` | `false` | `true` | `true` | Class 2 (`5400s`) |
| `rental/checkin` | `true` | `false` | `true` | `false` | `false` | `true` | `true` | Class 1 (`3600s`) |

- **Target grammar:** `^rental:id/[a-z0-9][a-z0-9._-]{0,63}:[a-z0-9._-]{1,64}$` (e.g., `rental:id/smartlock-42:apt-3b`).
- **Hardware presence:** High-security locks MAY enable optional module `webauthn-fido2` and require `recipient.min_presence: "up" | "uv"` on `recipient.mode = "name"` (matched against an active `sets.auth` `fido2-es256`/`fido2-eddsa` entry).
- **Mechanical `terms_text` ban:** All `rental/*` actions refuse `terms_text` (`GRANT_TEXT_FORBIDDEN`).

---

## 3. Open SLIP Checklist Items (`SPEC-07 §4.1`)
1. Formal `schemas/profile-rental.schema.json` covering lock telemetry, offline-grace vs fail-closed emergency egress rules, and `result_sha256`.
2. Standard `contract-ruling` evidentiary workflow paired with `0x08` arbiter termination / deposit escrow settlement.
3. Full conformance vectors (co-tenant `party_id` assents, `recipient.mode = "name"` + `min_presence: "uv"` `sets.auth` unlock, arbiter termination `0x08`, `not_after_unix` expiry, `GRANT_CONTRACT_REQUIRED`).
