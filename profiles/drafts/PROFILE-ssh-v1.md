# PROFILE-ssh-v1: Sovereign SSH Host Authentication (Zero-MITM) and Grant-Gated Access Control

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.26`)
- **Status:** `exploratory-draft (non-normative)` — NOT part of the frozen v1.0 Core conformance bar; candidate for a post-v1.0 Standard Profile SLIP (`SPEC-07 §4`).
- **Service Type (proposed):** `org.seallink/ssh` *(reverse-domain extension prior to a formal `Registry Update` registering `ssh` in `registry/service-types.json`)*
- **Core Primitives Used:** `SPEC-01` (`mti_v1` `ssh-ed25519` 103B `PROTOCOL.sshsig` `-n seallink-v1` / `sha512` / `SHA512(digest32)`, plus optional module `webauthn-fido2` for `fido2-es256` / `fido2-eddsa` `presence: "up" | "uv"`), `SPEC-02` (`ChainView`, mempool `SEAL_SPENT`), `SPEC-03` (unified `seallink-set-head/1` for `sets.auth` depth-16, `sets.devices` depth-16, `sets.certs` depth-20 `transport-binding` / `config-section`, `sets.members` depth-34 `MemberEntryProof`), `SPEC-06` (`seallink-grant/1` with `not_after_unix`, `single_use_1_of_2` break-glass, `recipient.mode = "key" | "name"` with optional `min_presence`).

---

## 1. Problem Statement & Zero-MITM Guarantee

Traditional OpenSSH operations suffer from three chronic structural failures:
1. **Trust-On-First-Use (TOFU) host key verification:** Operators blindly type `yes` on first login (`~/.ssh/known_hosts`), leaving ephemeral cloud VMs, fresh bare-metal installs, and rotating bastions exposed to Man-in-the-Middle (MITM) interception.
2. **Stale `authorized_keys` sprawl & slow offboarding:** Static `~/.ssh/authorized_keys` files drift across hundreds or thousands of servers; revoking a lost laptop or departing contractor requires pushing config changes to every host (which fails on temporarily unreachable hosts).
3. **Centralized SSH CA single point of failure:** Enterprise SSH Certificate Authorities (Vault, Teleport, Smallstep) solve TOFU and expiry only by introducing a single centralized online signing authority and identity provider.

**`PROFILE-ssh-v1`** eliminates all three failure modes using unmodified OpenSSH (`AuthorizedKeysCommand`, `KnownHostsCommand`, `ProxyCommand`) backed by a Tier-1 SealLink verifier (`nc28.0` read-only node + `>= 1` comparison peer):
- **Zero-MITM host identity:** Every server (or host cluster) publishes its SSH host public key(s) in a `link.grant`-signed `seallink-statement/1 (statement_kind = "transport-binding", transport = "ssh", key_alg ∈ {"ed25519", "p256"})` committed in its confirmed `manifest.sets.certs` (depth-20 `seallink-set-head/1` + `SetEntryMerkleProof`), with an optional disposable UTXO `seal` for mempool-speed emergency key revocation.
- **Mempool-speed offboarding across an entire fleet:** Removing an engineer or revoking a lost hardware token spends ONE UTXO (`entry.seal` in `sets.members`, `sets.devices`, `sets.auth`, or a contractor's `grant.revocation.seal`). Every SSH server watching the ledger rejects the key within seconds — with zero central SSH CA and zero fleet push!
- **Clear separation of `ssh-ed25519`, `webauthn-fido2`, and OpenSSH `sk-*`:**
  - Core `mti_v1` **`ssh-ed25519`** signs deterministic 103-byte OpenSSH `PROTOCOL.sshsig` preimages (`b"SSHSIG" || string("seallink-v1") || string("") || string("sha512") || string(SHA512(digest32))`, directly producible by `ssh-keygen -Y sign -n seallink-v1`); it does **NOT** carry WebAuthn `UP`/`UV` flags (`presence` is absent on `AuthEntry`/`Grant.recipient` and `"none" | "declared"` on `DeviceEntry`).
  - Authenticator-asserted physical presence (**`presence: "up" | "uv"`**) belongs strictly to optional module **`webauthn-fido2`** (`fido2-es256` / `fido2-eddsa`, `SPEC-01 §4.1`, WebAuthn `authenticatorData` + `clientDataJSON` with RFC-1035 `rp_id`).
  - Native OpenSSH FIDO2 transport keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) use OpenSSH's `ssh:` application ID with **no** `clientDataJSON` and are strictly distinct from SealLink's `fido2-*` signing wire format; they operate solely at the SSH transport layer (enforced via `authorized_keys` `verify-required` when mapped by a SealLink policy or grant), never inside `seallink-invocation/1` `fido2-*` signatures!

---

## 2. Host Identity & Zero-MITM Client Verification

### 2.1 Publishing a Server's SSH Host Key on SealLink

Each managed SSH host (e.g., `id/prod-eu-01`) holds a ledger registration `(name, registration, owner_policy)` — or a fleet organization (`id/acme-infra`) issues per-host `transport-binding` statements inside `sets.certs` keyed by `subject` (`statement.seq` is scoped per `(issuer.name, issuer.registration, statement_kind, SHA256(JCS(subject)))`, so one fleet actor can publish hundreds of independent host bindings cleanly!):

```json
{
  "payload": {
    "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
    "issuer": {
      "name": "id/prod-eu-01",
      "owner_policy": {
        "kind": "multisig",
        "m": 2,
        "pks": [
          "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
          "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
          "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        ]
      },
      "registration": { "txid": "<64hex>", "vout": 0 }
    },
    "network": "main",
    "not_after": 1826755200,
    "not_before": 1795219200,
    "seal": {
      "script_policy": { "kind": "key", "pk": "02<disposable_csprng_pk>" },
      "txid": "<64hex>",
      "vout": 0
    },
    "seq": 4,
    "statement_kind": "transport-binding",
    "subject": {
      "endpoint": "ssh://prod-eu-01.infra.example:22",
      "key_alg": "ed25519",
      "key_hex": "<64hex_host_ed25519_pubkey>",
      "transport": "ssh"
    },
    "type": "seallink-statement/1"
  },
  "signatures": {
    "policy": { "m": 1, "pks": ["<64hex_host_grant_key>"] },
    "sigs": [{ "pk": "<64hex_host_grant_key>", "sig": "<128hex_bip340>" }]
  }
}
```

- **Signer authority (`SL-ARCH-006`):** `transport-binding` statements verified by external SSH clients (foreign verifiers) **MUST** be signed by the host's (or fleet authority's) **`link.grant`** policy — NEVER by a `sets.devices` key (`DEVICE_UNAUTHORIZED` on foreign verifiers per `SPEC-03 §3.1`) — and pinned inside the confirmed depth-20 sparse Merkle tree `manifest.sets.certs` (`seallink-set-head/1` with `set_kind = "certs"` + `seallink-cert-entry/1`). Valid `key_alg` values for `transport = "ssh"` are strictly `"ed25519"` or `"p256"` (`schemas/manifest.schema.json`).
- **Compromise response:** If `/etc/ssh/ssh_host_ed25519_key` is compromised, broadcasting the pre-signed TRUC v3 `P2A` `tx_revoke` for `statement.seal` invalidates the host key across all connecting clients at mempool speed (`SEAL_SPENT`) — even before rotating the manifest on chain!

### 2.2 Client-Side Zero-MITM (`KnownHostsCommand` + `~/.ssh/config`)

Operators connect using familiar OpenSSH UX (`ssh deploy@id/prod-eu-01` or `ssh prod-eu-01.sl`):

```sshconfig
# ~/.ssh/config
Host *.sl
    StrictHostKeyChecking yes
    UserKnownHostsFile /dev/null
    KnownHostsCommand /usr/local/bin/seallink-ssh-knownhosts %H %p %t
    # Optional: resolve IP/port from verified SealLink card/DNS & wrap transport
    # ProxyCommand /usr/local/bin/seallink-ssh-proxy %h %p
```

**Execution flow of `seallink-ssh-knownhosts`:**
1. Maps host target (`%H`, e.g., `prod-eu-01.sl` -> `id/prod-eu-01`) against local pin configuration (`network`, `genesis`, and mandatory `NamePin` `(name, registration, owner_policy)` pin — never authorizing host identities by bare mutable name string alone, per `SL-ARCH-001`).
2. Resolves `id/prod-eu-01` via a local **Tier-1 full-node verifier** (required to prove live unspent `statement.seal` freshness; note that Tier-2 SPV `seallink-tier2-name-history/1` proves only name-history prefix authenticity up to `verified_tip_height` and requires `k >= 2` independent providers or a Tier-1 node for tail/UTXO freshness per `SPEC-02 §1.1` and `PROFILE-artifact-v1.md §3.1`), verifying `m.h` -> `seallink-manifest/1` -> `sets.certs` depth-20 `SetEntryMerkleProof` via chain-anchored `verify_set_entry`.
3. Validates the `link.grant`-signed `seallink-statement/1 (transport-binding, transport="ssh")`: signature, `not_before <= now < not_after`, monotonic `seq` per subject, matching `endpoint`, and **unspent `statement.seal`** (`SEAL_SPENT` -> exit non-zero, aborting connection immediately!).
4. Emits the verified OpenSSH `known_hosts` line (`<host> ssh-ed25519 <base64_wire_pubkey>`) to stdout. OpenSSH performs standard cryptographic handshake verification against that exact key with **zero TOFU prompts and zero MITM** (under Tier-1 full-node seal observation).

---

## 3. Expressing Host Access Policy (Two Deployment Models)

How does a server know **who** is allowed to log in as `root`, `deploy`, or `readonly`? SealLink supports two composable, cryptographically verifiable host policy models:

### 3.1 Model A — Owner-Managed Host (`config-section` + `policy-apply`)
Ideal for personal servers, sovereign infrastructure, and small teams where one owner `id/alice` controls the host:
1. The host pins its **Trust-Root** (`SPEC-03 §6`, `SL-IDEN-012`) in admin-owned read-only storage (`/etc/seallink/trust-root.json`): `(network, genesis, root_name = "id/alice", registration, owner_policy, pinned_grant_policy)`.
2. Policy updates are authored as a canonical JSON `ssh-host-policy/1` document hashed into a `seallink-statement/1 (statement_kind = "config-section", subject = {"host_id": "id/prod-eu-01", "section": "ssh-access"})` and applied via an L2 `seallink-owner-command/1 (command = "policy-apply", level = 2)` signed by an enrolled `sets.devices` key (`presence = "declared"` for non-FIDO2 L2 keys, or `presence = "up" | "uv"` under optional module `webauthn-fido2`).
3. Direct owner logins authenticate an active `sets.devices` key (`alg ∈ {"ssh-ed25519", "ed25519"}` for direct OpenSSH transport, or pre-authenticated via `webauthn-fido2` `fido2-es256`/`fido2-eddsa`) whose `ceiling` meets the mapped principal level (e.g., `root` requires `ceiling = 2` + `presence ∈ {"declared", "up", "uv"}`, `deploy` requires `ceiling >= 1`) and whose disposable `entry.seal` is unspent.

### 3.2 Model B — Organization / Fleet RBAC (`sets.members` Depth-34 + `sets.auth` / `seallink-grant/1`)
Ideal for fleets of 10 to 100,000 servers managed by an organization `id/acme`:
1. **Strict Separation of Role Discovery vs. Execution Authorization (`SPEC-03 §3.1`, `SPEC-06 §3`):** `sets.members.roles[]` is strictly a **group-membership attribute** (`seallink-member-entry/1`) and confers **ZERO standalone execution authorization** for ANY OS principal (`sre`, `deploy`, `audit`, OR `root`)! Every host pins `org = NamePin(id/acme)` in its `link.grant`/`policy-apply`-authorized `ssh-host-policy/1`, and routes ALL fleet SSH access strictly through explicit **`seallink-grant/1`** authorization:
   - for routine role-mapped fleet principals (`sre`, `deploy`, `audit`): a **depth-2 delegated `seallink-grant/1`** whose parent grant specifies `RecipientRule(mode = "member_class", operator = NamePin(id/acme), required_roles = ["ssh.prod.sre"])`, presented with a verified depth-34 `MemberEntryProof` (plus optional reciprocal `identity-link`) and the engineer's verified depth-16 `AuthEntryProof` (`recipient.mode = "name"`, optional `min_presence: "up" | "uv"`); AND
   - for privileged **`root`** access: an explicit time-bounded root-issued **`seallink-grant/1`** (`ssh/session`, `not_after_unix`, optional `single_use_1_of_2` `0x11` break-glass, `recipient.mode = "name"` + `min_presence = "uv"` when `webauthn-fido2` is enabled) — never granting any shell principal from `sets.members.roles[]` without a verified `seallink-grant/1`!
   ```json
   {
     "policy_version": 1,
     "host_id": "id/prod-eu-01",
     "trusted_orgs": [
       {
         "org_pin": {
           "name": "id/acme",
           "owner_policy": {
             "kind": "multisig",
             "m": 2,
             "pks": [
               "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
               "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
               "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
             ]
           },
           "registration": { "txid": "<64hex>", "vout": 0 }
         },
         "require_reciprocal_identity_link": true,
         "role_mappings": {
           "ssh.prod.sre": { "principals": ["sre", "deploy"], "requires_grant": true, "min_presence": "up", "options": ["no-port-forwarding"] },
           "ssh.prod.ro":  { "principals": ["audit"], "requires_grant": true, "options": ["restrict", "command=\"/usr/local/bin/audit-shell\""] }
         }
       }
     ],
     "root_requires_grant": true,
     "allow_grants_from": [
       {
         "name": "id/acme",
         "owner_policy": {
           "kind": "multisig",
           "m": 2,
           "pks": [
             "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
             "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
             "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
           ]
         },
         "registration": { "txid": "<64hex>", "vout": 0 }
       },
       {
         "name": "id/acme-oncall-lead",
         "owner_policy": { "kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" },
         "registration": { "txid": "<64hex_lead>", "vout": 0 }
       }
     ]
   }
   ```
2. **Selective-disclosure fleet authentication:** Because `id/acme`'s `sets.members` is a depth-34 sparse masked salted Merkle tree (`seallink-set-head/1` with `set_kind = "members"` + `seallink-member-entry/1`, `SPEC-03 §3.1`), proving that `id/bob` holds role `"ssh.prod.sre"` takes **`~3.1–3.9 KiB`** (`SetEntryMerkleProof` + wrapper) without revealing any other employee or total headcount.
3. **Instant fleet-wide offboarding:** Spending `id/bob`'s single disposable `seallink-member-entry/1.seal` UTXO immediately terminates `id/bob`'s SSH access across **every** `id/acme` server on Earth at mempool speed (`SEAL_SPENT`)!

---

## 4. Time-Bounded Contractor & Break-Glass Access (`seallink-grant/1`)

For temporary contractor access, `root` escalation, or automated CI/CD deploy jobs, the host owner or authorized org issues a **`seallink-grant/1`** directly to the contractor's key (`recipient.mode = "key"` with `alg: "ssh-ed25519"` — `presence` omitted — or `webauthn-fido2` `fido2-es256`/`fido2-eddsa` with `presence: "up" | "uv"`) or SealLink name (`recipient.mode = "name"`, authenticated via `manifest.sets.auth` `AuthEntryProof` with optional `min_presence: "up" | "uv"`):

### 4.1 Proposed Action Leaves (`SPEC-07 §4.1` Matrix)

| Action | `external_mutation` | `discloses_data` | `quota_consuming` | `allows_executor_ref` | `allows_bearer_session` | `requires_contract` | `require_seal` | Risk Class |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `ssh/session` | `true` | `true` | `true` | `false` | `false` | `false` | `true` | Class 1 (`3600s`) |
| `ssh/exec` | `true` | `true` | `true` | `false` | `false` | `false` | `true` | Class 1 (`3600s`) |
| `ssh/port-forward` | `true` | `true` | `true` | `false` | `false` | `false` | `true` | Class 1 (`3600s`) |

- **Target grammar:** `^ssh:id/[a-z0-9][a-z0-9._-]{0,63}:[a-z_][a-z0-9_-]{0,31}$` (e.g., `ssh:id/prod-eu-01:deploy`).
- **Mechanical `terms_text` ban:** All `ssh/*` actions are mechanical effect leaves and MUST refuse grants carrying `terms_text` (`GRANT_TEXT_FORBIDDEN`).
- **Calendar & block bounds:** Combines Namecoin block window `[not_before_height, not_after_height)` with exact wall-clock **`not_after_unix`** (`SPEC-06 §1.4`, e.g., a 4-hour maintenance window!), plus `quotas` (`seallink/count` using unit `"calls"` per `registry/constraints.json`, or proposed `"sessions"` via SLIP `Registry Update`) and `where` constraints:
  - `principal`: `eq` / `in` (OS user account, e.g., `"deploy"`)
  - `command_prefix`: `prefix` / `eq` (forced command restriction for `ssh/exec`, e.g., `"systemctl restart app"`)
  - `allow_pty`: `eq` (`true` / `false`)
  - `allow_port_forwarding`: `eq` (`true` / `false`)
  - `source_cidr`: `in` / `eq` (optional source network restriction)
- **Single-use emergency break-glass (`0x11`):** Setting `revocation.kind = "single_use"` (`single_use_1_of_2`) requires the on-call engineer to broadcast `0x11 SINGLE_USE_CONSUMPTION` committing to their signed `seallink-invocation/1` — creating an immutable, publicly timestamped on-chain audit record of exactly one emergency root login!

---

## 5. Server-Side OpenSSH Integration (`AuthorizedKeysCommand`)

```sshdconfig
# /etc/ssh/sshd_config.d/90-seallink.conf
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile none
AuthorizedKeysCommand /usr/local/bin/seallink-sshd-auth %u %k %t %f
AuthorizedKeysCommandUser seallink-auth
```

**Pre-auth staging & double-invocation handling:** OpenSSH invokes `AuthorizedKeysCommand` **twice** per public-key login (first during key-offer probing, second during final signature verification) and passes only `(%u, %k, %t, %f)` — NOT a SealLink envelope! Therefore:
1. **Out-of-band pre-auth staging (for grants & `webauthn-fido2`):** Before initiating the SSH handshake (e.g., inside `ProxyCommand` or a companion HTTPS pre-auth endpoint on the bastion), the client submits its signed `seallink-invocation/1` (or `seallink-auth-challenge/1` signed by `webauthn-fido2` or `ssh-ed25519` + `AuthEntryProof`/`MemberEntryProof`) to a local staging daemon (`seallink-ssh-stager`), which runs the **full Tier-1 SealLink verification pipeline** against its read-only `nc28.0` node (+ `>= 1` comparison peer) and `FencedJournal` (Step 1–12 `admit_and_reserve`, deducting quota **once** per invocation `nonce`, never twice on OpenSSH's double `AuthorizedKeysCommand` call!).
2. On `ADMIT`, `seallink-ssh-stager` writes a short-lived (`<= 30s`), single-session capability ticket indexed by `(principal, ssh_pubkey_fingerprint)` (bound to an ephemeral or enrolled `ssh-ed25519` / OpenSSH `sk-*` transport key) into a root-readable memory-only cache.
3. `seallink-sshd-auth` checks that the ticket is still valid, re-verifies no closure (`SEAL_SPENT` / `GRANT_WINDOW_CLOSED`) arrived in `FencedJournal`, and outputs a single locked-down OpenSSH `authorized_keys` line with synthesized restrictions (`restrict,no-port-forwarding,command="..."`, plus `verify-required` when transport uses OpenSSH `sk-*` keys) so `sshd` enforces the exact admitted capabilities at OS level — idempotently across OpenSSH's offer + verify calls.
4. For direct owner `sets.devices` (`ssh-ed25519`) logins on a host pinned to the owner's Trust-Root (`Model A`), `seallink-sshd-auth` MAY look up a verified `DeviceEntryProof` directly against the local Tier-1 verifier; fleet member access (`Model B`) ALWAYS requires a verified `seallink-grant/1` (depth-2 `member_class` grant + `MemberEntryProof` + `AuthEntryProof`) staged via `seallink-ssh-stager`.
5. On ANY refusal (`SEAL_SPENT`, `GRANT_WINDOW_CLOSED`, `DEVICE_UNAUTHORIZED`, `CHAIN_UNHEALTHY`), emits **zero output** and logs the structured SealLink refusal code to the host audit log.

---

## 6. Operational Security Boundaries & Failure Modes

- **No lockout on ledger outage (break-glass):** Operators SHOULD retain an out-of-band console / IPMI / serial recovery path (never relying exclusively on online ledger reachability for physical host recovery), while keeping network SSH strictly fail-closed (`CHAIN_UNHEALTHY` / `CHAIN_TIP_STALE` MUST NEVER degrade to open SSH!).
- **SSH session revocation:** Spending a seal blocks all *new* SSH authentications and `AuthorizedKeysCommand` calls immediately; optionally, a lightweight local watchdog daemon (`seallink-sshd-reaper`) subscribes to `FencedJournal` closure events (`SEAL_SPENT` / `GRANT_WINDOW_CLOSED`) and sends `SIGTERM`/`SIGKILL` to active `sshd` session PIDs mapped to that revoked seal or expired `not_after_unix`!
- **Forwarding hygiene:** Hosts SHOULD disable `AllowAgentForwarding` by default so a compromised bastion cannot proxy `ssh-ed25519` or OpenSSH `sk-*` signatures to downstream hosts.
