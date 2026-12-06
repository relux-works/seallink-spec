#!/usr/bin/env python3
"""Exercise the pinned gate with disposable SSH keys and temporary Git worktrees."""
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

DRAFT = "v1.0.0-draft.22"
BASE = "20750efe02d677e7ec7922bb781577bebe9f4c81"
TREE = "8beb5f0692f5962cecd31346692140f923200ea3"
TAG_OBJECT = "ff9ed4b92d6afa929c0629064a3082c93f57ca84"
NDJSON_SHA = "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"
NAMESPACE = "seallink-rc-attestation-v1"
TAGS = ("v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0")
LANGUAGES = ("go", "rust")
PRINCIPALS = ("go@test.invalid", "rust@test.invalid")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.decode() or result.stdout.decode())
    return result.stdout


def corpus(root):
    patterns = ["spec/*.md", "profiles/PROFILE-*.md", "schemas/*.schema.json",
                "registry/*.json", "conformance/schemas/*.schema.json"]
    paths = ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
    paths.extend(str(p.relative_to(root)) for pattern in patterns for p in root.glob(pattern))
    assert len(paths) == len(set(paths)) == 41
    return sorted(paths)


def digest_map(digests):
    return sha("".join(f"{p}:{h}\n" for p, h in sorted(digests.items())).encode())


def relabel(root, files, tag):
    """Replace draft metadata in an isolated worktree, preserving all line endings."""
    for rel in files:
        p = root / rel
        raw = p.read_bytes()
        old, new = DRAFT.encode(), tag.encode()
        if rel.endswith(".md"):
            before = b"- **Version:** `" + old[1:] + b"`"
            assert raw.count(before) == 1
            data = raw.replace(before, b"- **Version:** `" + new[1:] + b"`")
            if rel == "vectors/RUNNERS.md":
                line, rest = data.split(b"\n", 1)
                assert line.count(old) == 1
                data = line.replace(old, new) + b"\n" + rest
        elif rel.startswith("registry/"):
            before = b'"version": "' + old[1:] + b'"'
            assert raw.count(before) == 1
            data = raw.replace(before, b'"version": "' + new[1:] + b'"')
        else:
            before = b"https://seallink.org/releases/" + old + b"/"
            assert before in raw
            data = raw.replace(before, b"https://seallink.org/releases/" + new + b"/")
        assert data != raw and old[1:] not in data
        p.write_bytes(data)


def run(source, ndjson, tmp):
    assert version("jsonschema") == "4.23.0"
    nd = ndjson.read_bytes()
    assert len(nd.splitlines()) == 3148 and sha(nd) == NDJSON_SHA
    print(f"Python {sys.version.split()[0]}, jsonschema {version('jsonschema')}, NDJSON 3148 {sha(nd)}")
    base = tmp / "pinned"
    command("git", "clone", "--quiet", "--local", "--no-checkout", str(source), str(base))
    command("git", "-C", str(base), "checkout", "--quiet", "--detach", BASE)
    for ref, expected in [(DRAFT, TAG_OBJECT), ("HEAD", BASE), ("HEAD^{tree}", TREE)]:
        assert command("git", "-C", str(base), "rev-parse", ref).decode().strip() == expected
    files = corpus(base)
    gate_path = base / "tools/verify_rc1_gate.py"
    spec = importlib.util.spec_from_file_location("release_gate", gate_path)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    keys = [tmp / f"key-{lang}" for lang in LANGUAGES]
    for key in keys:
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(key))
    pub = [k.with_suffix(".pub").read_text().strip() for k in keys]
    roots = {}
    manifest_rel = "conformance/independent-verification.json"
    results = 0

    def check(label, root, tag, rc, fragment, *args):
        nonlocal results
        cmd = [sys.executable, "-I", str(gate_path), "--root", str(root), "--tag", tag,
               "--ndjson", str(ndjson), *[str(s) for s in args]]
        p = subprocess.run(cmd, capture_output=True, text=True)
        msg = (p.stderr + p.stdout).strip().replace(str(tmp), "<tmp>")
        print(f"{label}\texit={p.returncode}\t{msg}", flush=True)
        if p.returncode != rc or fragment not in msg:
            raise AssertionError(f"{label} expected exit {rc} and {fragment!r}")
        results += 1

    def manifest(root, tag, principals=PRINCIPALS, signing_keys=None, commits=(BASE, BASE)):
        signing_keys = keys if signing_keys is None else signing_keys
        suites = {p.name: sha(p.read_bytes()) for p in (root / "vectors").glob("*.json")}
        assert len(suites) == 9
        doc = {
            "tag": tag,
            "normative_tree_sha256": digest_map({f: sha((root / f).read_bytes()) for f in files}),
            # Obtain this one CLI-specific input from the pinned helper. The independent
            # normalization diagnostic below checks its output without using that helper.
            "normative_content_sha256": gate.compute_normative_content_sha256(root, tag),
            "vector_suite_sha256": suites,
            "vectors_tree_sha256": digest_map({f"vectors/{f}": h for f, h in suites.items()}),
            "live_traces_sha256": sha((root / "conformance/traces-regtest/observed-traces.json").read_bytes()),
        }
        entries = []
        for lang, principal, key, commit in zip(LANGUAGES, principals, signing_keys, commits):
            ent = dict(language=lang, status="pass", repo_commit=commit,
                       toolchain=f"synthetic fixture {lang}", total_cases=3148,
                       canonical_ndjson_sha256=NDJSON_SHA)
            payload = {k: v for k, v in doc.items() if k != "vector_suite_sha256"} | ent
            assert len(payload) == 11
            encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
            sig = command("ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NAMESPACE, data=encoded)
            entries.append(ent | {"attestation_principal": principal, "attestation_sig": sig.decode()})
        doc["implementations"] = entries
        (root / manifest_rel).write_text(json.dumps(doc))
        return doc

    def signers(root, principals=PRINCIPALS, pubkeys=None):
        pubkeys = pub if pubkeys is None else pubkeys
        (root / "conformance/implementer-signers").write_text(
            "".join(f"{p} {k}\n" for p, k in zip(principals, pubkeys)))

    check("draft workflow", base, DRAFT, 0, "gate skipped", "--skip-if-draft")
    check("draft explicit enforcement", base, DRAFT, 1, "requires")
    # Check the specification's independently published 11-field example and detached SSHSIG.
    import re
    text = (base / "CONFORMANCE.md").read_text()
    chunks = re.findall(r"^  ```(?:text|json)\n(.*?)^  ```", text[text.index("**Non-Release OpenSSH"):],
                        flags=re.MULTILINE | re.DOTALL)
    principal, payload, sig = [("\n".join(line.removeprefix("  ") for line in x.splitlines())+"\n").encode()
                               for x in chunks[:3]]
    assert len(json.loads(payload)) == 11
    assert sha(payload) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
    (tmp / "example-signers").write_bytes(principal)
    (tmp / "example-sig").write_bytes(sig)
    command("ssh-keygen", "-Y", "verify", "-f", str(tmp / "example-signers"), "-I",
            "example-go@test.invalid", "-n", NAMESPACE, "-s", str(tmp / "example-sig"), data=payload)
    print("published golden 11-field payload SHA-256 and OpenSSH signature verified")
    for i, tag in enumerate(TAGS):
        root = tmp / f"tree-{i}"
        command("git", "-C", str(base), "worktree", "add", "--quiet", "--detach", str(root), BASE)
        roots[tag] = root
        relabel(root, files, tag)
        check(f"{tag} missing evidence", root, tag, 1, "requires", "--skip-if-draft")
        signers(root)
        doc = manifest(root, tag)
        print("fixture", tag, json.dumps({k: v for k, v in doc.items() if k.endswith("_sha256")
                                          and isinstance(v, str)}, sort_keys=True))
        check(f"{tag} dual attestation", root, tag, 0, "gate passed", "--skip-if-draft")

    tag = TAGS[0]
    rc_root = roots[tag]
    manifest(rc_root, tag, principals=(PRINCIPALS[0], PRINCIPALS[0]), signing_keys=(keys[0], keys[0]))
    check("one key and one principal", rc_root, tag, 1, "MUST use distinct principals")
    manifest(rc_root, tag, principals=(PRINCIPALS[0], PRINCIPALS[0]))
    signers(rc_root, principals=(PRINCIPALS[0], PRINCIPALS[0]))
    check("one principal and two keys", rc_root, tag, 1, "MUST use distinct principals")
    manifest(rc_root, tag, signing_keys=(keys[0], keys[0]))
    signers(rc_root, pubkeys=(pub[0], pub[0]))
    check("one key and two principals", rc_root, tag, 1, "share an SSH public key")
    signers(rc_root)
    manifest(rc_root, tag)
    release = tmp / "fixture-release-signers"
    release.write_text((base / "ALLOWED_SIGNERS").read_text() + f"\nrelease@test.invalid {pub[0]}\n")
    check("key also authorized for release", rc_root, tag, 1, "MUST NOT reuse", "--release-signers", release)
    for bad in ("1234", "g" * 40):
        manifest(rc_root, tag, commits=(bad, BASE))
        check("invalid repo_commit " + bad, rc_root, tag, 1, "failed closed schema validation")
    restored = manifest(rc_root, tag)
    final = roots[TAGS[-1]]
    final_doc = json.loads((final / manifest_rel).read_text())
    assert restored["normative_tree_sha256"] != final_doc["normative_tree_sha256"]
    for k in ["normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256"]:
        assert restored[k] == final_doc[k]
    promotion = ("--promoted-from", rc_root)
    check("fully signed final promoted from RC", final, TAGS[-1], 0, "gate passed", *promotion)
    check("promotion-only positive", final, TAGS[-1], 0, "41 normative files", *promotion, "--promotion-only")
    for rel in files:
        path = final / rel
        raw = path.read_bytes()
        # One appended LF leaves JSON syntactically valid and changes no version label.
        path.write_bytes(raw + b"\n")
        try:
            check(f"raw {rel}", final, TAGS[-1], 1, "normative_tree_sha256 mismatch", *promotion)
            check(f"normalized {rel}", final, TAGS[-1], 1,
                  "Promotion diff detected outside exact release-label metadata fields "
                  f"({TAGS[0]} -> {TAGS[-1]}): ['{rel}']", *promotion, "--promotion-only")
        finally:
            path.write_bytes(raw)
    check("restored full promotion", final, TAGS[-1], 0, "gate passed", *promotion)
    print(f"{results} CLI expectations met; 41/41 raw and 41/41 per-file comparison rejections")

    # Independently apply only the specified label edits, using the helper's placeholder spellings.
    content = {}
    mismatching = []
    for rel in files:
        raw = (base / rel).read_bytes()
        keep = raw.replace(DRAFT.encode(), b"<RELEASE_TAG>").replace(DRAFT[1:].encode(), b"<RELEASE_VERSION>")
        content[rel] = sha(keep)
        actual = gate.normalize_normative_file(rel, raw, DRAFT)
        if actual != keep:
            mismatching.append(rel)
    computed = gate.compute_normative_content_sha256(base, DRAFT)
    print(f"label-only independent normalization {digest_map(content)}; pinned helper {computed}")
    print(f"normalization byte disagreements ({len(mismatching)}):", ", ".join(mismatching))
    for rel in mismatching[:1]:
        actual = gate.normalize_normative_file(rel, (base / rel).read_bytes(), DRAFT)
        print("first differing normalized $id line", next(line for line in actual.splitlines() if b'"$id"' in line))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="local repository containing pinned Git objects")
    parser.add_argument("--ndjson", type=Path, required=True, help="canonical 3148-line draft.22 output")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="seallink-gate-proof-") as tmp:
        run(args.repo.resolve(), args.ndjson.resolve(), Path(tmp))
