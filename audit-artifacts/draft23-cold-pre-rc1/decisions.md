# Decision records and links

The pinned tree contains one ADR for every number from 001 through 038. Each appears in the chapter index in `decisions/README.md`. The references below identify the Decision section reviewed and its comparison point. The index describes these records as informative and gives the specifications, schemas and registries precedence. “Consistent” records a comparison of the decision with its cited protocol rule. It does not certify implementation correctness.

| ADR and Decision lines | Comparison and result |
| --- | --- |
| 001 · 29–35 | SPEC-02 §1.2 and the common network schema support the Namecoin binding, genesis pin and profile-specific constants. |
| 002 · 28–34 | SPEC-00 §§2–3 gives verifiers local trust roots and separates certified class from legal capacity. |
| 003 · 27–35 | SL-ARCH-002/003 distinguish durable closure, reversible refusal and fail-fast revocation. The journal supplies the distinction when the external verdict is a refusal. |
| 004 · 26–32 | SPEC-02 §§5–6 and the action registry give 19 assigned codes in the range ending at 0x14. SPEC-06 §1.4 provides the stated window-only seal exception. |
| 005 · 28–34 | Profile W, BIP68 and the P2A policy appear in SPEC-02. The assertion that every positive fixture is mineable is false. A confirmed issuance in the admitted Trace 01 has an ECDSA signature that cannot verify for any message. See [fixtures.md](fixtures.md). |
| 006 · 27–30 | The action registry and SPEC-02 distinguish critical 0x15–0x1f from advisory 0x20–0x2f and require an active block binding and observation bracket. The hostile-update shorthand needs the trailing-script distinction discussed under ADR-021. |
| 007 · 28–32 | SPEC-03 §4 and the seven-entry locator allowlist put retrieval under verifier policy and bind retrieved bytes to a digest. |
| 008 · 26–34 | SL-WIRE-014 and SPEC-03 agree on independently salted, tagged commitments and raw private-profile body bytes. |
| 009 · 27–34 | SPEC-01 §§1–2 restrict JSON depth, scalar forms and canonical bytes. External authenticator CBOR has its separate profile rules. |
| 010 · 26–32 | SPEC-01 §3, the object registry and closed schemas distinguish payload ID, tagged signing digest and content address. The Tier-2 history page has the stated 4 MiB ceiling. |
| 011 · 28–37 | The algorithm registry and SPEC-01 §4.1 separate four required signature algorithms from the two WebAuthn algorithms. |
| 012 · 27–33 | The key-role registry and SPEC-03 distinguish BIP-340 authority policies and recipient/device keys, including dormant policy pins. |
| 013 · 26–33 | SPEC-01 §7 specifies pre-schema parsing, uniform Step 8 schema refusal, the Step 9a feature gate and ordered semantic/cryptographic passes. |
| 014 · 27–31 | SPEC-00 §5.1 and the tree identify ten registries, fifteen primary schemas and two conformance schemas. Draft profile data has a separate directory. |
| 015 · 28–32 | All seven predicates appear in the constraint registry. SPEC-01 §6 specifies hashing of UTF-8 argument bytes for hash_eq and exact integer bounds. |
| 016 · 28–33 | SPEC-03 §3.1 agrees on the four leaf types, depths 16/16/20/34, subtree masks and the keyed slot calculation. |
| 017 · 27–30 | SPEC-03 §1.2 and GUIDE-01 describe the 520-byte name-value budget and stable owner policy on routine renewals. GUIDE-01 line 40 resolves to this ADR's consequences heading. |
| 018 · 27–33 | SPEC-06 locates named-recipient authentication in manifest.sets.auth. The top-level nostr field grants no authority. |
| 019 · 26–30 | SPEC-04 gives core guardianship, a one-way ward-to-autonomous transition and bounded slot and policy counts. |
| 020 · 28–33 | SPEC-04 §§2–5 distinguishes staged appointment, activation and roster change, with registration-bound authority and durable per-outpoint halt. |
| 021 · 29–38 | The 82-byte rebind and 78-byte recovery frames agree with the registry. Line 38 conflates a non-UTF-8 name value with an unsupported script. SPEC-02 lines 69 and 137–138 classify owner policy by trailing script and handle value bytes separately. |
| 022 · 28–32 | SPEC-03 §§3.1, 6 and the manifest schema distinguish foreign verifiers, controller authorization, private profile commitments and statement sequence scope. |
| 023 · 27–32 | Decision 1 makes post-break cutoffs below the custody boundary inert. Decision 2 requires refusal outside the registration-height range. The overlap also occurs in normative text and needs an explicit order. See [normative.md](normative.md). |
| 024 · 27–30 | The object and action registries distinguish credential, notary and release. SPEC-05 treats a contract ruling as evidence and reserves seal spending for termination. |
| 025 · 25–28 | SPEC-05 §2 ties termination and historical assent to their respective chain anchors, party authorization and the chain profile's MTP lag allowance. |
| 026 · 27–35 | SPEC-05 §6 and the log schema agree on three roots, three fraud modes, a terminal checkpoint at sequence 4096, and local trusted epoch anchors. The scope of the anchor for an earlier included item is discussed in the independent-port comparison. |
| 027 · 28–32 | PROFILE-artifact §3 and SPEC-02 §1.1 distinguish non-regtest checkpoints, cold rotation and the pruned-node sidecar. The undecided cutoff overlap in ADR-023 affects Tier 2. |
| 028 · 27–30 | The artifact registry defines five standard schemes. PROFILE-artifact §§1–2 distinguishes standard and hardened Gatekeeper policies and their notary requirements. |
| 029 · 27–33 | SPEC-06 §§1–3 limits delegation to root and child, defines row/stop coins, quota attenuation and a 432-block recency bound. |
| 030 · 28–34 | SPEC-06 §§1.4, 4 and 6 specify reservation, signed settlement, durable retry and the 12-block limit for root window-only grants. |
| 031 · 27–34 | SPEC-06 §6 agrees on separate journal-init and journal-step hash domains and external CAS state. The runner's default journal examples have inconsistent hash prefixes. |
| 032 · 27–34 | SPEC-07 §2 describes cooperative staged migration, four activation proofs, label binding and both receipt-key signatures. |
| 033 · 26–29 | SPEC-06 §5 explicitly requires bearer-use payload bindings. The expected admission for a session step missing tool input conflicts with that obligation if the step qualifies the host for execution. See the port comparison in the main report. |
| 034 · 27–32 | CONFORMANCE §1.1 and the file inventory distinguish five optional modules, three decided profiles and twelve draft profiles. |
| 035 · 27–32 | SPEC-02/04/05 give bounded ancestry, history and checkpoint walks, and distinguish warm stateful handover from stateless reconstruction. |
| 036 · 27–33 | common.schema.json distinguishes DeviceKeySpec and DeviceEntryKeySpec. OPEN-QUESTIONS §2 fixes the local clock, recency and delay parameters. |
| 037 · 27–31 | The signed dual-port requirement agrees with CONFORMANCE §4. Decision 3 still gives 110 live verdicts. Nine recorded per-trace counts sum to 111. |
| 038 · 27–34 | The release uses isolated tooling and distinct full/portable floors. The portable worker omits 85 direct trace checks that run in the ordinary portable CLI. Standalone speclint accepts an array as the floor document. See [mutation.md](mutation.md). |

## Local links

Pandoc 3.11 parsed every Git-tracked Markdown blob at the target commit as GitHub-flavored Markdown. The checker resolved local links against that same Git tree and checked rendered heading fragments, including intra-document references. Result: 75 Markdown documents, 417 local links, eight fragments and zero broken targets. Historic hosted HTTP links are checked separately in [live.md](live.md). Run `python3 audit-artifacts/draft23-cold-pre-rc1/check_links.py` from the repository. [Checker](check_links.py)
