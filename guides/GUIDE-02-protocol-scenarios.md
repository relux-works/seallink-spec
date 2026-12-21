# GUIDE-02 Protocol scenarios

- **Version:** `1.0.0-draft.29`
- **Status:** Informative Implementation Guide (non-normative)

These six walkthroughs follow a decision from the bytes a reader can fetch to the state an executor can safely change. The actors and business rules are synthetic. Under [SL-ARCH-010](../spec/SPEC-00-architecture.md), the [47-file normative corpus](../CONFORMANCE.md) and registered vector outcomes govern the protocol. Application policy determines what to do with the verified facts.

Read a case link by opening the JSON file and finding the displayed `cases[].id`. [RUNNERS](../vectors/RUNNERS.md) describes how to replay the steps. Cases in suites 14–16 use deterministic chain views and conformance keys. The [recorded two-node regtest](../conformance/traces-regtest/observed-traces.json) documents the actual mined transactions, including controller actions in Trace 10. A matching opcode in that record does not establish that a particular example below was mined.

In every example, enable `seallink_v2` explicitly. The default verifier has only `seallink_v1` and `core`. Add the indicated modules to `core` at both verifier and journal construction. Check the same Namecoin network, genesis, observation heights and block hashes across all proofs. Use `object_id(payload)` for logical identity and `content_addr(envelope)` for the exact signed form. Hash Restricted JCS bytes in each case.

## 1. A caller asks an executor to run one job

**Parties and scope.** An issuer authorizes a recipient to send `agent/brief` to a third party's station. This direct request uses Core. A later rental adds `contracts-v1` and `agent-rental-v1` together.

1. Resolve the issuer, recipient and executor from verified name history. Fetch each `ControllerRecord/2` by the payload ID in `link.ctrl`, follow the authorized control transitions and fetch the active `Manifest/2` by `m.h`, its complete signed address. Check role policies and scoped breaks at the relevant heights. For an auth-set recipient use `verify_set_entry_v2` with the recipient's current `sets.auth` head, depth-16 path, label, signing key and unspent seal. A key supplied by the caller alone cannot identify the recipient.
2. Check the issuer's signed `Grant/2`. Bind the executor actor, epoch and policy, the recipient, the exact station target, the time limits and the `starts` quota. Compare the signed `config_sha256` where required with the digest of the actual local configuration. For `agent/session` additionally match the signed `contract_id`, all assents, machine openings and active contract seal. An omitted executor fails with `GRANT_EXECUTOR_MISMATCH` before any hold. Obtain a new signed grant without guessing the executor from a URL.
3. The recipient signs `Invocation/2` with the grant ID, nonce, argument digest and expiry. The executor checks the argument bytes, matches the first qualifying capability, checks quotas and calls `admit_and_reserve_v2`. Before the effect, one `FencedJournalV2` CAS records the reservation, nonce, debits and staged heads and clocks. If the reservation or any required settlement form would exceed 65,536 bytes, `WIRE_SIZE` leaves the witness untouched.
4. Suppose the worker disconnects after starting. The executor signs a `Receipt/2` with `verdict="UNCERTAIN"` and zero released on each line. `settle_invocation_v2` leaves the original hold in place. After restart the same authenticated request returns `UNCERTAIN` while authority is live. Do not run it again. Reconcile with the recorded executor and one final signed receipt. If five units were reserved, three settled and two released, credit two exactly once to the original bucket. Repeating the identical receipt succeeds with zero writes. A different terminal receipt fails with `INVOKE_REPLAY`.

**Transport is independent.** Check the selected `TransportBinding/2` using `verify_transport_binding_v2`. One MLS endpoint can rotate `purpose="signing"` and `purpose="kem"` independently. For `ml-kem-768` check the exact public encoding and coefficient bounds. For `x25519+ml-kem-768` also check the leading canonical X25519 public key. Selection establishes the current public pin. The protocol still needs authenticated key possession and channel establishment. A pin gives no grant or login permission.

**Replay.** [E-uncertain-final](../vectors/core-authority-v2.json), [E-uncertain-release](../vectors/core-authority-v2.json), [E-omit-executor](../vectors/core-authority-v2.json), [E-session-config-mismatch](../vectors/product-modules-v2.json), [B-selected-ml-kem-768](../vectors/core-authority-v2.json), [B-selected-x25519-ml-kem-768](../vectors/core-authority-v2.json) and [B-purpose-ml-kem-768](../vectors/core-authority-v2.json).

## 2. A phone reads a collar while the original service is offline

**Parties and scope.** A finder scans a public reference for a managed subject. Two managers and a professional have independent identities. Core verifies the relationships and the private opening. Add `devices-auth-v1` for a public card, login and device control, and `notarization-v1` for an anchored professional credential.

The collar can carry a name and mirror hints. A fresh phone gets the active chain and controller lineage independently, follows `link.ctrl` and `m.h` as in §1 and fetches public bytes from a surviving mirror. The manifest pin for `sets.certs` is the hash of the entire `SetHead/2`. Check its actor, epoch, sequence and set kind before using its Merkle root. Verify the SMT256 path for `cert:<scope_key>`, the salted entry, sequence, payload ID and exact signed address. Cache availability matters here. A commitment cannot reconstruct missing bytes, and a locator cannot confer authority.

For each manager, call `verify_statement_v2` with both presentations and require current selection on both sides.

| Signed by | Required binding | What the finder can use |
|---|---|---|
| Subject | `identity-link`, `managed-by`, `direction_role="subject"`, manager actor and epoch | A separate scope for each manager |
| Manager | `direction_role="manager"`, subject actor and epoch, `managed_statement_id` equal to the exact first payload ID | Only roles confirmed in both statements |

Suppose the first manager's scope now has an authenticated absence proof. A reader with earlier inclusion can report `removed`. A fresh reader reports `not_selected`. Both refuse current reliance with `MANIFEST_MISMATCH`. The second manager's separate pair can still pass. A missing mirror proof yields `MANIFEST_UNAVAILABLE` without overwriting a live head. Try another mirror or wait for the proof. A historical signature yields `signed_only` at the earlier horizon, without reactivating a manager. Even a current management pair grants no implicit ability to run a command.

An authorized human can privately deliver the canonical body and a fresh secret 32-byte salt. Use `verify_private_section_disclosure_v2` on the private `profile-section`. For a requested current opening verify selection first, then `H_tag("seallink-clause/1", salt || body)` against `body_sha256`. The certificate leaf uses an independent salt. A wrong opening fails `WIRE_VALUE` with no head advance. There is no grant, invocation or reservation.

For the professional, call `verify_credential_v2` with issuer history, subject lineage, the signed `Credential/2`, its `0x09` anchor and any applicable status proof. Evaluate issuer eligibility locally. Same-epoch rotation can preserve a match. A subject transfer at height 115 changes `subject_epoch_matched` from true at 114 to false at 115 under the same later horizon. With incomplete history pause and recover the missing proof. Qualification does not release a private file.

| Surface | Proof source | Boundary |
|---|---|---|
| Foreign login | `verify_auth_challenge_v2` with `sets.auth` and a service-bound challenge | Consume the nonce once. A device leaf fails `AUTH_KEY_UNPINNED`. |
| Own-host commands | `verify_owner_command_v2` with `sets.devices`, risk ceiling and host binding | Remove a lost device and spend its seal. A confirmed spend refuses `SEAL_SPENT`. |
| Channel pin | `TransportBinding/2` for the exact purpose | Recheck selection at key rotation. |
| Discovery | `verify_card_v2` on a depth-16 `sets.card` path | Public contact details alone establish no role. |

The collar, pet and community vocabulary belongs to the application. Legacy ward guardianship has its own origin and roster checks. The deferred `slip-civil` module is outside this workflow.

**Replay.** [B-managed-two](../vectors/core-authority-v2.json), [B-managed-removed](../vectors/core-authority-v2.json), [B-managed-missing-manager](../vectors/core-authority-v2.json), [B-private-current](../vectors/core-authority-v2.json), [B-private-reused-salt](../vectors/core-authority-v2.json), [C-subject-transfer-114](../vectors/product-modules-v2.json), [C-subject-transfer-115](../vectors/product-modules-v2.json), [E-verify_card_v2](../vectors/product-modules-v2.json) and [E-lost-device](../vectors/product-modules-v2.json).

## 3. An organization delegates two rows and rents a session

**Parties and scope.** An organization authorizes a coordinator, who gives a bounded child grant to an operator. A compute host enforces it. Use Core, `delegation-pools-v1`, `contracts-v1` and `agent-rental-v1`. Add `notarization-v1` only for a required act and `transparency-v1` if that act is tracked.

**Who is a member?** The parent pins the coordinator's membership and the child pins the operator's. For each `affiliation_ref`, authenticate the organization's `sets.members` head, depth-34 salted path and unspent `MemberEntry/2` seal. The tagged leaf is distinct from `member_entry_id = object_id(entry)`. Resolve the recipient's reciprocal `member-of` statement by its signed reference, check the exact member ID, epochs, seals and required roles on both sides, and insist on the member's current `sets.certs` inclusion. A path refresh for an unchanged entry is harmless. Missing current evidence suspends new reliance with `AFFILIATION_UNAVAILABLE` and no new closure.

**Which row pays?** Before using row 1, check the whole signed allocation under [R8.5 and R8.6](../spec/SPEC-06-grants-and-delegation.md). For a limit of ten starts and two pools of three starts each in the same window, direct use retains at most four. Row and stop outpoints are disjoint across the parent. Number rows from one. Require the exact assigned row coin spend with `0x01` committing `content_addr(child_grant_env)`. A `0x02` batch fails `GRANT_ROW_INVALID`. Recheck action narrowing, the same executor, contract and framework, signed limits and any `child-within-parent` notary act for the child, parent and ordinal.

**One-shot alternative.** An independent `single_use` grant has its own spend rules. The executor obtains the spending transaction and witness from its chain view. Here is the [six-case `0x11` check](../spec/SPEC-02-ledger-and-names.md) for a new request.

| Observed fact | Result and journal effect |
|---|---|
| Seal still unspent | `SEAL_UNAVAILABLE`, zero writes |
| Missing spending transaction or unattributable selector | `SEAL_UNAVAILABLE`, zero writes |
| Confirmed issuer branch 1 | `SEAL_SPENT`, one closure. Retry returns `GRANT_CLOSED`. |
| Grantee branch 0, missing or malformed frame | `CHAIN_FRAME_INVALID`, zero writes |
| Grantee branch 0, different commitment, no hold yet | `SEAL_SPENT`, zero writes |
| Grantee branch 0, exact signed invocation address | Require depth first (`CHAIN_DEPTH_INSUFFICIENT`), then a spend strictly after the recovery boundary (`SEAL_SPENT` otherwise). Only a fresh use can reserve once. |

An active hold for a different invocation takes precedence over a mismatched commitment and gives `INVOKE_REPLAY`. For the same authenticated ID, a pending reservation also gives `INVOKE_REPLAY`, an uncertain hold on a live grant gives `UNCERTAIN`, and a consumed use gives `INVOKE_REPLAY`. None adds another hold.

**Revocable rental.** Use a separate revocable grant and a prefunded, active contract. Call `verify_session_open_v2` with a signed `SessionOpen/2` for `open`, `extend` or `close`. Derive the session ID from the canonical grant ID, nonce and quota list. Open for at most 3,600 seconds. Extend only when `recorded_at < previous.expires_at < expires_at`. Recheck the caller, contract, configuration and both applicable affiliations at open, extension and every protected use. A nonce-only access calls `verify_session_use_v2`. For an effect call `admit_and_reserve_v2`, which consumes the use nonce in the reservation itself.

Match `own`, `row` (parent ID and ordinal) and `session` (session ID) accounts separately. Suppose row 1 goes uncertain just before a window changes. On restart, authenticate the prefix and witness. Settle row 1 against the recorded Phase-1 bucket and leave row 2 untouched. A row-2 receipt against row 1 fails `WIRE_MEMBER` without releasing the hold. If the coordinator's membership seal is spent, persist the authenticated closure and stop new child effects. An authenticated close and settlement of accepted work remain possible. Rejoining with new membership and statement IDs requires new grants. The closed store returns `GRANT_CLOSED` and a clean reader comparing the replacement IDs returns `AFFILIATION_INVALID`.

**Replay.** [D-refresh-path](../vectors/core-authority-v2.json), [D-reenrollment-closed](../vectors/core-authority-v2.json), [D-reenrollment-clean](../vectors/core-authority-v2.json), [E-single-exact-depth](../vectors/core-authority-v2.json), [E-single-malformed](../vectors/core-authority-v2.json), [E-two-row-reconcile](../vectors/product-modules-v2.json), [E-cross-row-settlement](../vectors/product-modules-v2.json), [E-cross-affiliation-members](../vectors/product-modules-v2.json) and [E-session-membership-recheck](../vectors/product-modules-v2.json).

## 4. Two companies approve a private PDF

**Parties and scope.** Company A proposes a purchase agreement to company B. The counterparties use Core and `contracts-v1`. Independent reviewers use `notarization-v1` and add `transparency-v1` for tracked decisions. The approval thresholds in this example are local policy.

1. A and B agree on the exact submitted file. Each computes `D = SHA256(pdf_bytes)` before any rendering or conversion. Agree on a canonical clause with `text` equal to the literal ASCII string `PDF SHA256 ` followed by lowercase hex D. Bind its fixed index and `H_tag("seallink-clause/1", salt32 || JCS(clause))` in the unsigned `Contract/2`. Exchange the document, index, clause and independent opening salt privately. Never put them on a public mirror.
2. Each party hashes the complete contract to obtain `contract_id` and signs an `Assent/2` under its grant role for that target type and ID. Check disjoint parties, epochs, signatures, windows and all required machine openings with `verify_contract_assents_v2`. The parties can form live with no formation anchors or anchor `0x07` on the contract ID with separate `0x01` signed assent addresses or a `0x02` batch no later than formation. Prefund the contract seal before forming an agreement used for grants or script-derived termination.
3. Before combining facts, the application recomputes D from the submitted bytes, verifies the clause opening at the agreed index on that exact contract and checks the precise text. The executor also verifies every disclosed machine clause in `machine_clause_indices` order. An old opening, another PDF or a later contract revision cannot satisfy this join. Obtain the matching file and opening or start a new approval round. This application check has no journal effect.
4. Require `document-approval` acts targeting D. Under `verify_document_approval_policy_v2`, require one legal organization, two of three finance organizations and one technical organization. Filter on document, purpose, scope, exact policy reference, eligible actor, authority and lifecycle status before counting distinct organizations in each group. Assent, a certified copy, a fact attestation and a professional credential each contribute zero votes.

For finance, A1 and A2 are acts from the same eligible organization. B1 comes from a second organization. The first two columns below describe the independently established facts and the possible number of qualifying organizations in this presentation.

| Change | Lower / upper | Outcome for finance |
|---|---:|---|
| A1 and A2 only | 1 / 1 | `NOTARY_REQUIRED` |
| Add B1 | 2 / 2 | Pass |
| Verified `0x05` withdrawal of A1 | 2 / 2 | A2 still qualifies |
| Lose A2's status proof | 1 / 2 | `SEAL_UNAVAILABLE`, preserve A1's closure |
| Verify A2's `0x14` revocation | 1 / 1 | `NOTARY_REQUIRED` |
| Verify permitted reinstatement of A2 | 2 / 2 | Pass, A1 stays withdrawn |

Treat any proven group failure as decisive. Also require fresh proof from each configured veto authority. An unresolved veto can suspend a 2/2 approval without a new closure. An active veto refuses it. An omitted act alone cannot prove absence beyond the presented scope. Obtain independent inventory evidence before making a closed-universe claim.

A plain confirmed seal spend closes the item. Only the matching signed withdrawal document and exact frame prove a cause (`0x05` for a notary act, `0x0a` for a credential). For `0x14` check batch inclusion, the selected denial key and the authenticated checkpoint lineage. A pinned trusted epoch anchor (TEA) must be encountered and preserve ancestor closures. A fraud proof can permanently compromise a log. A scoped `0x0b` role break applies to the broken policy at issuance. A log freeze instead follows the specified log and authenticated descendants at checkpoint height.

If a party terminates the contract, call `verify_termination_v2`. The confirmed seal spend closes it even if the `0x08` explanation is wrong. An `arbiter_or_both` branch-0 witness uses the script's L1 arbiter key. Authenticating the signed explanation additionally requires the neutral PQ arbiter policy pinned by the contract. Its signed address must match `0x08`. No judicial verdict is implied.

**Replay.** [E-unanchored-contract](../vectors/product-modules-v2.json), [B-01-assent](../vectors/product-modules-v2.json), [E-assent-too-late](../vectors/product-modules-v2.json), [C-finance-six-observations](../vectors/product-modules-v2.json), [C-incomplete-veto-2-of-2](../vectors/product-modules-v2.json), [B-08-arbiter-verified](../vectors/product-modules-v2.json) and [B-08-arbiter-wrong-commitment](../vectors/product-modules-v2.json).

## 5. A mailbox moves between providers

**Parties and scope.** A holder changes the provider for one mailbox label. Use Core plus `mail-v1` for sealed `mail/list`, `mail/read` and `mail/send`. Add `contracts-v1` for contract-bound mail or migration. Federated screening and approval for PII disclosure add `devices-auth-v1` and require the corresponding local owner command through `verify_mail_screening_v2`. An unsealed `window_only` read fails `GRANT_SEAL_REQUIRED` before dispatch.

The holder signs a `service-provider` statement for the service, label, provider actor, epoch and revision. Retrieve its current `sets.certs` proof and call `verify_service_provider_v2`. Confirm the station's executor policy separately. If the selected provider and requested executor disagree, stop with `SERVICE_PROVIDER_UNBOUND`. Fetch a current selection proof before trying again.

| Call to `verify_migration_v2` | What must agree | Observable effect |
|---|---|---|
| `stage` at the destination | Source-signed `Migration/2`, hash of the permitted inventory, holder's `Assent/2` for the migration payload ID, live contract and current source selection at revision r | The destination can prepare the inventory. It has no service authority yet. |
| `fence` at the source | Position and commitment of the last accepted prefix **before** the fence, sorted outstanding IDs, inventory, holder and provider epochs | Prepare the signed `migration-fence` privately. Persist one `migration-fenced` entry and retain the bytes by digest before publication. |
| `activate` at the destination | Recoverable source fence, separate source journal, destination-signed `migration-accept` committing `fence_object_id`, same inventory and outstanding IDs, current destination selection at r + 1 | Persist one `migration-applied` entry. Repeating the identical activation adds nothing. |

If the source crashes after CAS and before publication, reopen its authenticated prefix and use `recover_fence` to republish the exact retained bytes. New source effects remain blocked with `SERVICE_MIGRATION_INVALID`. The old executor can still reconcile work in `outstanding_ids` once. A different prefix or a conflicting fence fails without activating the destination. Restore the original proof chain, never synthesize a second fence. Exclude private authentication material from the inventory and keep E2EE keys with the holder.

**Replay.** [E-mail-read](../vectors/product-modules-v2.json), [E-mail-window](../vectors/product-modules-v2.json), [E-mail-other-provider](../vectors/product-modules-v2.json), [E-migration-stage](../vectors/product-modules-v2.json), [E-migration-source-crash](../vectors/product-modules-v2.json) and [E-migration-wrong-fence](../vectors/product-modules-v2.json).

## 6. A messenger points an operator to a package

**Parties and scope.** A sender posts a package reference. A bridge forwards it to an operator, who checks the locally acquired directory against a publisher and two independent notaries. The following A–D ladder is illustrative application policy. It adds no wire field or protocol privilege.

| Level | What the receiver can authenticate | Handling |
|---|---|---|
| A | A verified signed envelope and the exact subject and scope it covers | Route to the applicable SealLink authority check before acting. |
| B | A verified E2EE channel bound to its current transport key | Accept the channel identity. Require a separately verified request for effects. |
| C | The platform account asserted by a locally trusted bridge | Record the bridge as the source and retain its trust boundary. |
| D | Untrusted intake with no attributable proof | Isolate as data or drop under local policy. |

In the legacy agent profile, [PROFILE-agent-v1 §§4–5](../profiles/PROFILE-agent-v1.md) binds `station:<host_name>:<workspace_or_slot>` to the executor. When `station_slot_bindings` is configured, the root issuer must match an entry for that target. A missing target cannot fall through to self-ownership. Only an absent configuration permits the verified station-owner test. A ward's `agent/guardian-message` requires the pinned origin, current roster and slot seals, approvals, matching target and effect-grant admission. By default `strict_drop` drops malformed, refused or unauthenticated input before it reaches model context. Only explicit administrator policy may enable isolated `untrusted_fallback` outside the Authority Frame. Neither a bridge nor this illustration activates a deferred civil module.

**Check the directory independently.** For the example in [GUIDE-03](GUIDE-03-curator-v2-interop.md), recompute the directory digest locally with the named Curator scheme. The canonical interchange pair is

```json
{"digest":"82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d","scheme":"works.relux.curator/dir-tree-sha256"}
```

The `seallink-artifact-id/1` tagged hash of that pair is `3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105`. Call `build_curator_artifact_evidence_v2` with this local identity, the original signed packets, an authenticated chain and the local policy. Preserve the entire result.

- **Direct.** Core and `artifact-release-v1` suffice for `verification="release"` with an eternal signed `Release/2` anchored by its complete address at `0x09`. Add `notarization-v1` to check a matching `0x04` review. Distinguish the logical act ID from its signed address. Direct evidence reports `none` or `presented_only` and omits `per_authority_status`. A valid signature on a different target gives `ARTIFACT_POLICY_DENIED` and creates no grant.
- **Tracked.** Add `transparency-v1`. For `hardened-gatekeeper`, pin the publisher log and both required notary logs locally. Check signed `0x14` checkpoints, batch issuance, publisher `rel:` status, each `act:` status and each required `target:` proof, including a required authority without a review. Missing coverage means `SEAL_UNAVAILABLE`. Recover the exact proof at a fresh authenticated head. A verified active veto yields `ARTIFACT_POLICY_DENIED`. Never retry a failed hardened request in a weaker mode as if it had succeeded.
- **Keep decisions separate.** A signed withdrawal notice links to the earlier review. A verified cause permanently closes that logical item. Reinstatement can change an eligible reversible log status only. Keep independent local closures. Curator decides whether the observed claims, source coverage, consent and local policy allow installation or execution.

**Replay.** [A1-ml-dsa-65-package](../vectors/curator-interop-v2.json), [A1-slh-dsa-sha2-192s-unrelated](../vectors/curator-interop-v2.json), [B1-hardened](../vectors/curator-interop-v2.json), [B1-omitted](../vectors/curator-interop-v2.json), [B2-absent-veto](../vectors/curator-interop-v2.json), [C1-notice](../vectors/curator-interop-v2.json) and [C2-upgrade](../vectors/curator-interop-v2.json). These are deterministic observations. They establish no messaging-suite, SDK or live Curator qualification.

### Integrator checklist

- Pin network, genesis, independent clock and evidence horizon. Distinguish historical signatures from current selection at the tip.
- Preserve exact signed bytes, separately identified payloads, active role policy, inclusion proofs and the proof of each required absence. Store or mirror public dependencies independently. Keep private openings off the public path.
- Treat login, device control, transport, membership, qualification, delegation and execution as distinct checks. A successful read creates no new grant.
- Reserve before a side effect and reopen against an independent witness. Do not use unsigned bearer sessions for wallets, name changes or irreversible financial transfers. Keep one-shot and window-only grants out of bearer sessions.
- Stop new reliance on an unresolved required proof. Keep confirmed adverse facts, authenticated close and reconciliation available. Record who made the final local decision.
