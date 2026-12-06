# ADR decisions, navigation and wire budgets

**The zero-contradiction criterion fails.** The index explicitly gives the specification, schemas and registries precedence over ADRs at `decisions/README.md:9`. A blind implementer following those sources can resolve the ADR discrepancies below. The independent normative RFC 9162 issue is covered separately in the main report.

| Rank | Decision | Evidence and consequence |
| --- | --- | --- |
| MEDIUM | ADR-023:31 makes `log_id` required on a `log_seal` break. The same paragraph later writes `log_id?`. | SPEC-05:107, `schemas/credential.schema.json:110–126` and `registry/opreturn-actions.json:174` agree that omission freezes **all** the issuer's logs. A reader enforcing the Decision's first sentence drops the issuer-wide form. Correct the word “required” and spell out both scopes. |
| LOW | ADR-007:30 requires both a pinned SHA-256 and a cryptographic signature on **every** fetched object. | SPEC-03:157–166 and `registry/object-types.json:28–36` authenticate an unsigned manifest by the confirmed name-value hash and binding fields after wire validation. Requiring a manifest signature would reject ordinary manifests, including from configured mirrors. Qualify signature checks by object type. |
| LOW | ADR-033:28 instructs the opener to persist and check an immutable `opener_auth_seal` without a recipient-mode qualification. | SPEC-06:187 requires that seal **when the grant recipient is named**. A direct-key opener has no `sets.auth` entry. The positive `d7-obj-session-open-full-lifecycle-admit` uses `mode="key"`. ADR-031's summary of persisted fields would also benefit from the same qualification. |
| LOW | ADR-038:34 describes both commit and tag signatures as verified against release `ALLOWED_SIGNERS`. | `.github/workflows/release.yml:33–45` and `.github/workflows/deploy-site.yml:86–94` verify the signed tag and pin its commit. The workflows do not separately verify the commit signature. At this target, `git -c gpg.ssh.allowedSignersFile="$PWD/ALLOWED_SIGNERS" verify-commit 20750ef` exits 1 after identifying the commit signature and reporting “No principal matched.” The annotated tag provides the authenticated binding to this commit. This is a discrepancy in the description of release evidence, separate from GitHub OP-01. |

## Decision coverage

All 38 current Decision sections and their index were read. The table records the controlling reference and the point compared for each. A matching architectural choice does not certify every historical benchmark, provider claim, or externally asserted property of earlier releases.

| ADR | Controlling source at the tag | Review |
| --- | --- | --- |
| 001 | SPEC-02 §§1.1–1.2, common schema `Network` | Namecoin main/regtest, network/genesis binding and profile-owned constants. |
| 002 | SPEC-00 §§1.1, 3.1 and SPEC-04 §1 | Local issuer trust, certified class and capacity are separate decisions. |
| 003 | SPEC-00 §2 and SPEC-06 §§2.2, 4 | Reversible refusals, durable closures, local mempool halt, unsettled retry. |
| 004 | SPEC-02 §§5–6, SPEC-06 §1.4, opcode registry | Single-use seals, opt-in root-only window grants, 19 defined action bytes, reserved 0x06. |
| 005 | SPEC-02 §§3.1, 5–6, common schema `BranchKeySpec`, recorded traces 03 and 07 | Witness-to-prevout binding, parsed signature positions, branch limits, P2A and v3. For ordinary name authorship, SPEC-02 §3.3 explicitly checks the authorizing **name input**. Physical vector checks are reported separately. |
| 006 | SPEC-02 §§2.2, 3.3, 4–5, opcode registry | Owner-authored forward-only range, inert transfers, observation-bracket and indexed absence rules. |
| 007 | SPEC-03 §§3.1, 4, locator registry | Four channels, restricted schemes and raster avatars. Universal signature claim conflicts as above. |
| 008 | SPEC-01 §5 and SPEC-03 §3.1 | Per-opening salt and tagged commitments, including raw private section bodies. |
| 009 | SPEC-01 §§1, 2, 4.1, 7, object-type registry | Restricted JCS, depth, duplicate and number partitions, external WebAuthn CBOR. |
| 010 | SPEC-01 §§3, 7 and object-type registry | Identifier, signing digest, content address, exceptional name-value root, per-type byte caps. |
| 011 | SPEC-01 §4.1, crypto-algorithms registry and CONFORMANCE §1.1 | Four Core signing algorithms, OpenSSH framing, optional WebAuthn and local RP pin. |
| 012 | SPEC-03 §§1.2, 2 and key-roles registry | BIP-340 authority, multi-algorithm client keys, active/dormant role separation. |
| 013 | SPEC-01 §7 | Pre-schema selection, Step 8, module gate, ordered typed refusals and structural origin checks. |
| 014 | SPEC-00 §5.1, directory inventories and CONFORMANCE §4.1 | Ten registries, separate exploratory directory, two companion conformance schemas and bundle scope. |
| 015 | SPEC-01 §6, SPEC-06 §1.5 and constraints registry | Seven operators, strict hash_eq, narrowing, mechanical-action text ban and integer arithmetic. |
| 016 | SPEC-03 §3.1, manifest schema | Four leaves and one head, 16/16/20/34 depths, masked empty nodes, secret slot selection. SPEC-03 also permits equivalent CSPRNG sampling without replacement. |
| 017 | SPEC-02 §3.3, SPEC-03 §1.2, GUIDE-01 §1.2 | 520 B, inline versus hashed role pins, historical values, same-policy renewal and `destAddress`. |
| 018 | SPEC-03 §§1, 5, SPEC-06 §§1.2, 4–5 | Named recipients use an auth entry and pinned manifest before backing grant checks, with locally bound WebAuthn RP. |
| 019 | SPEC-04 §§1, 5 and SPEC-01 §7 | Guardianship in Core, 8-slot approvals, one-way capacity, calendar versus capacity-based emancipation and historical cancellation exception. |
| 020 | SPEC-04 §§3–5, common schema | Registration-bound authorities, slot independence, durable outpoint halt, zero-authority tenure and majority time gates. |
| 021 | SPEC-04 §6, opcode registry | 74/70-byte payloads and 82/78-byte scripts, one qualifying consent input, on-chain activation, maturity and recovery abort. |
| 022 | SPEC-03 §§3.1, 6, invocation and manifest schemas | Local/foreign signer matrix, scoped heads, private opening and delayed root rotation. Root rotation and cancellation are `statement_kind` values. |
| 023 | SPEC-05 §4.1, credential schema and opcode registry | Registration/height scoping matches, but issuer-wide freeze is contradicted above. |
| 024 | SPEC-05 §§3–5, 7 and credential schema | Separate credential, notary and release objects, withdrawal matching and evidentiary rulings. |
| 025 | SPEC-05 §§2.2–2.3, SPEC-02 §1.2 and contract schema | Script-derived termination, separate arbiter signing policy, symmetric anchored assent, profile-owned lag slack. |
| 026 | SPEC-05 §6 and log schema | Three roots, outpoint-free state ID, three fraud modes, closure, handovers and five stateful proof sites. The Decision cites RFC 9162 and does not restate the disputed initializer in SPEC-05:195. |
| 027 | PROFILE-artifact §3, SPEC-02 §1.1 | Trusted headers, pre-registration bridge, bounded Tier-2 proofs, name cursor, fallback and pruning sidecar. |
| 028 | PROFILE-artifact §§2–4, artifact-schemes registry | Content digests and target identity, standard/hardened quorum, release floors and veto proofs. |
| 029 | SPEC-06 §§1.4, 3 and grant schema | Depth-two row coins, stop ranges, 0x01 child anchor, narrowing, 432-block Namecoin recency. |
| 030 | SPEC-06 §§2.2, 4 | Authenticated replay lookup, reservation then durable receipt/settlement, count quotas and short root windows. |
| 031 | SPEC-06 §6 and SPEC-03 §3.2 | Domain-separated CAS journal chain, crash replay, manifest and statement heads. Conditional opener field as discussed under ADR-033. |
| 032 | SPEC-07 §2 and SPEC-03 §3.1 | Cooperative staging/activation, service label, four proofs and provider receipt-key authentication. |
| 033 | SPEC-06 §5, SPEC-07 §3 and invocation schema | One-hop disclosure with local policy, bearer lifecycle, quota and backing-grant checks. Named-opener condition missing as above. |
| 034 | CONFORMANCE §1.1, profiles directory and object-type registry | Five optional modules, three decided profiles, twelve exploratory profiles. |
| 035 | SPEC-04 §§1, 3, 6, SPEC-05 §6, PROFILE-artifact §§2–3 | Spine/history, 4,096 per epoch, 64-hop cold walk, 16,384 aggregate steps, off-wire local anchor and wire budget. |
| 036 | Common schema, SPEC-03 §6, SPEC-06 §3 and OPEN-QUESTIONS §2 | Shared key specifications, presence monotonicity and 1/600/432/3,600/5,400/1,008/144 defaults in their respective units. |
| 037 | CONFORMANCE §4, floor, trace README and release/deploy workflows | Four maturity stages, hash/attestation gate and cold observer. For actual mutation, trace and gate results see the main report. |
| 038 | CONFORMANCE §§2, 4, floor, release/deploy workflows | Full/portable mutation populations, two seeds and signed release tags. The separate commit-signature claim fails as above. |

## Links and byte measurements

From the repository root run `python3 audit-artifacts/draft22-cold-pre-rc1/check_adr_budgets.py`. The standard-library script reads Markdown and published schemas/fixtures, and uses OpenSSL 3 for valid Ed25519 assertion framing. It writes no fixture or repository state. Measured totals:

- **338/338 local inline links** resolved in the 38 ADRs, their index and GUIDE-01. All eight fragments resolved, including six chapter headings and the GUIDE-01:40 link to ADR-017:35. That destination discusses the renewal/public-key exposure trade-off.
- **Member entry** uses at most **4,179 B** in the current closed schema for compact ASCII JSON. Both policies can be 15-key multisigs, both names 255 characters, all 16 role tags 64 characters, both output indices 10 decimal digits and the qualified network name 64 characters. A two-clause branch permits only five keys per clause and is smaller. The numeric and text fields have no escape expansion under their alphabets. The registered 8,192 B cap leaves 4,013 B.
- **Fraud and ticket** each have a **1,048,576 B** cap in SPEC-01:17, 211. SPEC-05:205–206 and PROFILE-artifact:23 require resource-heavy presentations to shorten predecessor chains with verifier-policy-pinned `TrustedEpochAnchor`s. With threshold policies and signature fields expanded to 32-of-32 widths in published positive fixture shapes, one P2WPKH terminal checkpoint with its txid was **12,553 B**. A Mode 2 proof with 64 such hops was **840,906 B**. A release with 24 zero-hop notarization entries was **605,134 B**. These figures measure compact serialization. The expanded entries have no independently generated ledger linkage or signatures and cannot serve as accepted fraud/ticket proofs. Both the 64-hop and 32-notary cardinality limits remain subject to the total byte cap. The profile gives no universal admissible hop count for a fixed signer count.
- **Tier-2** has a **4,194,304 B** cap at wire entry when that type is expected and at per-type lookup. PROFILE-artifact:50 explicitly directs a verifier to Tier-1 on oversized transactions/pages, out-of-scope scripts or excessive branches. A transport refusal establishes neither fraud nor non-existence.
- **Session opening** has a **16,384 B** wire cap. SPEC-01:122 and SPEC-06:179 quote 23 minimal and 17 typical Chrome signers. These can be planning examples only. With the 679 B published `d7-obj-session-open-full-lifecycle-admit` payload, 37-byte authenticator data and locally generated, independently OpenSSL-verified `fido2-eddsa` signatures, the byte boundaries vary as follows. This check signs the exact typed payload and checks each WebAuthn assertion. It does not claim the existing fixture grant authorizes these replacement recipients.

| RP and client data | Bytes of clientDataJSON | Largest count within cap | First count over cap |
| --- | ---: | ---: | ---: |
| `a.b`, three required fields | 104 | 25, 16,000 B | 26, 16,609 B |
| `example.org`, plus `crossOrigin:false` | 132 | 23, 16,078 B | 24, 16,743 B |
| Same RP and field, plus optional Chromium-sized field | 241 | 17, 15,794 B | 18, 16,677 B |

The last serialization models the extra key's length from a pinned Chromium revision. The first two measurements show why a verifier must apply the registered byte ceiling and the schema's 32-key policy limit directly. A separate hard-coded 17- or 23-signer rejection would produce different results. The extra key has the length of the Chromium field, and no claim about the present distribution of browser-generated assertions follows from this calculation. [Chromium serialization, lines 151–159](https://chromium.googlesource.com/chromium/src/+/f0b1a99a6af801ce883d2076103fb34e6fb1f65c/content/browser/webauth/client_data_json.cc#151)
