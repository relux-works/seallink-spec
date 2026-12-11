#!/usr/bin/env python3
"""Independent computation of the 4 attestation digests strictly from CONFORMANCE.md §4.1 text.
No import of tools/*. Usage: digests_from_text_d27.py <repo_root> <tag>   (tag e.g. v1.0.0-draft.27)
"""
import hashlib, json, os, sys

root, tag = sys.argv[1], sys.argv[2]
assert tag.startswith("v")
bare = tag[1:]

NORMATIVE = sorted([
    "CONFORMANCE.md", "OPEN-QUESTIONS.md",
    "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
    "registry/actions.json", "registry/artifact-schemes.json", "registry/constraints.json",
    "registry/crypto-algorithms.json", "registry/key-roles.json", "registry/locator-schemes.json",
    "registry/object-types.json", "registry/opreturn-actions.json", "registry/refusal-codes.json",
    "registry/service-types.json",
    "schemas/card.schema.json", "schemas/common.schema.json", "schemas/contract.schema.json",
    "schemas/credential.schema.json", "schemas/grant.schema.json", "schemas/guardian.schema.json",
    "schemas/invocation.schema.json", "schemas/log.schema.json", "schemas/manifest.schema.json",
    "schemas/name-value.schema.json", "schemas/origin.schema.json", "schemas/profile-agent.schema.json",
    "schemas/profile-artifact.schema.json", "schemas/profile-mail.schema.json", "schemas/runner-contract.schema.json",
    "spec/SPEC-00-architecture.md", "spec/SPEC-01-wire-and-crypto.md", "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md", "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md", "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md", "vectors/RUNNERS.md",
])
VECTORS = sorted([
    "vectors/constraints-and-schemas.json", "vectors/ledger-scripts-and-opreturn.json",
    "vectors/refusal-coverage-matrix.json", "vectors/security-conformance-01-wire-identity-origin.json",
    "vectors/security-conformance-02-logs-contracts-spv.json", "vectors/security-conformance-03-grants-sessions-modules.json",
    "vectors/trace-01-mail-offline-revoke.json", "vectors/trace-02-guardian-succession-assent.json",
    "vectors/trace-03-delegation-pool-single-use.json", "vectors/trace-04-agent-guardian-intake.json",
    "vectors/wire-jcs-and-hashes.json",
])
assert len(NORMATIVE) == 41 and len(VECTORS) == 11
assert NORMATIVE == sorted(NORMATIVE, key=lambda s: s.encode("ascii"))

def h(b): return hashlib.sha256(b).hexdigest()

def tree(pairs):
    stream = "".join(f"{p}:{h(b)}\n" for p, b in pairs).encode("utf-8")
    return h(stream)

def read(p):
    full = os.path.join(root, p)
    assert os.path.isfile(full) and not os.path.islink(full), p
    return open(full, "rb").read()

def replace_once(text, old, new, p):
    n = text.count(old)
    if n != 1:
        raise SystemExit(f"normalization: expected exactly 1 occurrence in {p}, found {n}: {old!r}")
    return text.replace(old, new)

def normalize(p, b):
    t = b.decode("utf-8")  # strict
    if p == "vectors/RUNNERS.md":
        first, rest = t.split("\n", 1)
        old_h = f"(`v{bare}`)"
        assert first.endswith(old_h), first
        assert first.count(old_h) == 1
        first = first[: -len(old_h)] + "(`<RELEASE_TAG>`)"
        t = first + "\n" + rest
        t = replace_once(t, f"- **Version:** `{bare}`\n", "- **Version:** `<RELEASE_VERSION>`\n", p)
    elif p.endswith(".md"):
        t = replace_once(t, f"- **Version:** `{bare}`\n", "- **Version:** `<RELEASE_VERSION>`\n", p)
    elif p.startswith("registry/"):
        # single top-level "version": "<bare>" line
        lines = t.split("\n")
        idx = [i for i, l in enumerate(lines) if l.strip().rstrip(",") == f'"version": "{bare}"']
        if len(idx) != 1:
            raise SystemExit(f"registry version line count != 1 in {p}: {idx}")
        lines[idx[0]] = lines[idx[0]].replace(f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"')
        t = "\n".join(lines)
        json.loads(t)
    elif p.startswith("schemas/"):
        url = f"https://seallink.org/releases/v{bare}/{p}"
        new = f"https://seallink.org/releases/<RELEASE_TAG>/{p}"
        # root $id only (compact or pretty)
        cands = [f'"$id":"{url}"', f'"$id": "{url}"']
        n = sum(t.count(c) for c in cands)
        if n != 1:
            raise SystemExit(f"schema root $id count != 1 in {p}: {n}")
        for c in cands:
            t = t.replace(c, c.replace(url, new))
        assert "\\" not in t.replace("\\\\", "") or True
        json.loads(t)
    elif p.startswith("conformance/schemas/"):
        url = f"https://seallink.org/releases/v{bare}/{p}"
        new = f"https://seallink.org/releases/<RELEASE_TAG>/{p}"
        cands = [f'"$id":"{url}"', f'"$id": "{url}"']
        n = sum(t.count(c) for c in cands)
        if n != 1:
            raise SystemExit(f"conformance schema root $id count != 1 in {p}: {n}")
        for c in cands:
            t = t.replace(c, c.replace(url, new))
        pref = f'"https://seallink.org/releases/v{bare}/schemas/'
        k = t.count(pref)
        if k < 1:
            raise SystemExit(f"conformance schema $ref prefix count < 1 in {p}")
        t = t.replace(pref, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        normalize.ref_counts[p] = k
        json.loads(t)
    else:
        raise SystemExit(f"uncategorized normative file {p}")
    if f"v{bare}" in t or f"`{bare}`" in t:
        # residual release labels are allowed elsewhere in prose? report only
        normalize.residual[p] = t.count(bare)
    return t.encode("utf-8")
normalize.ref_counts = {}
normalize.residual = {}

raw = [(p, read(p)) for p in NORMATIVE]
out = {
    "tag": tag,
    "normative_tree_sha256": tree(raw),
    "normative_content_sha256": tree([(p, normalize(p, b)) for p, b in raw]),
    "vectors_tree_sha256": tree([(p, read(p)) for p in VECTORS]),
    "live_traces_sha256": h(read("conformance/traces-regtest/observed-traces.json")),
    "per_suite_sha256": {p: h(read(p)) for p in VECTORS},
    "conformance_schema_ref_counts": normalize.ref_counts,
    "residual_bare_label_mentions_after_normalization": normalize.residual,
}
sums = {}
for line in read("conformance/traces-regtest/SHA256SUMS").decode("ascii").splitlines():
    hx, name = line.split()
    sums[name] = hx
out["SHA256SUMS_observed_traces_match"] = sums.get("observed-traces.json") == out["live_traces_sha256"]

# Worked examples from §4.1
ex_schema = '{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'.encode()
ex_md = "- **Version:** `<RELEASE_VERSION>`\n".encode()
ex_runners = "# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n- **Version:** `<RELEASE_VERSION>`\n".encode()
payload = '{"canonical_ndjson_sha256":"1111111111111111111111111111111111111111111111111111111111111111","language":"go","live_traces_sha256":"2222222222222222222222222222222222222222222222222222222222222222","normative_content_sha256":"3333333333333333333333333333333333333333333333333333333333333333","normative_tree_sha256":"4444444444444444444444444444444444444444444444444444444444444444","repo_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"pass","tag":"v0.0.0-example.1","toolchain":"go1.24.0 linux/amd64","total_cases":3050,"vectors_tree_sha256":"5555555555555555555555555555555555555555555555555555555555555555"}\n'.encode()
out["worked_examples"] = {
    "schema_snippet_667bcef1": h(ex_schema),
    "md_header_0895f8d5": h(ex_md),
    "two_line_manifest_34687cd6": tree([("a.md", ex_md), ("b.json", ex_schema)]),
    "runners_heading_d9c2c214": h(ex_runners),
    "attestation_payload_4dda6b71": h(payload),
}
exp = {"schema_snippet_667bcef1": "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0",
       "md_header_0895f8d5": "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f",
       "two_line_manifest_34687cd6": "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a",
       "runners_heading_d9c2c214": "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2",
       "attestation_payload_4dda6b71": "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"}
out["worked_examples_match"] = {k: out["worked_examples"][k] == v for k, v in exp.items()}
print(json.dumps(out, indent=2, sort_keys=True))
