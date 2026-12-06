# RC1 and final-promotion dry run

The fixture tests the release verifier at `20750efe02d677e7ec7922bb781577bebe9f4c81`. It uses a fresh local clone, three detached worktrees, two ephemeral Ed25519 keys, and the pinned validator from `tools/requirements-ci.txt`. Each non-draft worktree changes the draft label in the 41 normative files. Synthetic Go and Rust records sign independently serialized 11-field payloads with OpenSSH. All three use the draft’s genuine canonical NDJSON bytes. The raw normative tree, vector tree, per-suite hashes, live observation hash, and signatures are assembled separately from the CLI. The fixture explicitly obtains the normalized content digest from the pinned helper and independently tests that helper’s byte transformation.

For reproduction, run the following from the audit checkout using the hash-pinned Python environment. The script requires Git, OpenSSH, the pinned tag and locally available commit. The NDJSON may come from either strict speclint mode. Synthetic keys and records are confined to temporary directories.

```sh
a=audit-artifacts/draft22-cold-pre-rc1
python -I "$a/check_gate.py" --repo . --ndjson /tmp/full.ndjson
```

The completed run recorded **99/99 expected CLI outcomes**, including the 41 full signed-gate rejections and 41 independently localized promotion-only rejections. The restored positive control passed. The published attestation golden also verified. Each invocation’s exit code and diagnostic appears in [gate-results.log](gate-results.log).

## What each result proves

| Check | How the probe distinguishes the expected outcome |
| --- | --- |
| Draft exemption | Passes with the workflow’s `--skip-if-draft`. Explicit enforcement without a manifest rejects. |
| Both RC spellings and final | Reject missing evidence even with the skip flag, then verify each fixture’s two genuine OpenSSH signatures and the exact NDJSON count and digest. |
| Signer separation | Independently exercise one principal with one key, one principal with two keys, and two principals with one key. An isolated release allowlist authorizes one fixture key to exercise the cross-list exclusion. |
| Commit identifier | Independently sign malformed values for both a short string and a 40-character string containing non-hex characters. Check schema rejection. |
| Promotion | Run the full verifier with fresh final-tag signatures and the signed RC snapshot. Verify raw tree digests differ, normalized content/vectors/live hashes match, and isolated promotion comparison names 41 files. |
| Every changed path | Append precisely one LF to a single final file. The full gate must reject the raw normative tree digest. A separate promotion-only comparison must report that exact file as the only normalized-content difference. Restore the file’s original bytes on every iteration and run a final positive control. |
| Published example | Extract the payload, allowlist entry and signature from CONFORMANCE §4.1. Check the published hash and 11-field count, then verify the detached signature with stock OpenSSH. |

The tag contains neither a real independent-verification manifest nor an implementer signer roster. A positive synthetic test establishes that the verifier accepts correctly formed evidence. A real freeze requires passing Go and Rust implementations and authorized principals, as well as separate validation of the live regtest evidence after relabeling. The experiment preserves the draft vectors and observation verbatim.

## Findings from the promotion path

**Normalized content bytes differ across reasonable implementations.** CONFORMANCE §4 defines the metadata fields eligible for normalization. It does not give the placeholder bytes, sorted path/digest framing, or a real input/output tree-hash golden. Even when matching the Python helper’s placeholders and framing exactly, an independent byte substitution preserving all other bytes yields `11fa58f6294f31646901fc6037675288cfbda6a60d0ed0a354a2486cacf74acc`. The pinned helper yields `c69cebabaea0638ba5f2722631e7c247cf14bc2708322491e33777fdb7f5c7ca`. All 17 schemas differ. The regular-expression replacement at `tools/verify_rc1_gate.py:248` puts a literal backslash immediately before the closing quote of each root schema ID. Consequently those normalized schema bytes are invalid JSON. The helper compares RC and final with itself, so manual promotion parity can still pass. Specify the complete digest recipe, preserve the closing quote unchanged, and publish a small independently calculable golden before obtaining real signatures.

**Release and deployment lack a mandatory promotion comparison.** The non-draft invocations at `.github/workflows/release.yml:97` and `.github/workflows/deploy-site.yml:147` require current-tag attestations. Neither workflow invokes `--promoted-from` or otherwise selects an authenticated RC baseline. The helper also only checks prior canonical NDJSON fields when a regular RC manifest exists, and compares the fields of whichever recognized language entries are present (`tools/verify_rc1_gate.py:348–363`). Its comparison assumes a separately verified RC. A final-promotion procedure should resolve and verify the selected RC and its manifest and require this comparison in both publishing paths. This concern affects final-promotion enforcement independently of the mandatory Go/Rust gate for RC1.

**The blind-reader inventory has two descriptions.** OPEN-QUESTIONS.md line 21 lists just `chainview.schema.json` under conformance schemas and omits the normalized digest from its gate summary. CONFORMANCE.md lines 64–70 include the independent-verification schema and both digests. The gate actually covers the 17th schema and all 41 paths. Refer both descriptions to one corpus definition.
