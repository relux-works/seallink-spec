"""Independent read-only checks using the CONFORMANCE §4.1 reader corpus.

Run from the audited repository root. Python 3.10+ and OpenSSL 3+ for the
challenge-isolation check. No SealLink tool is imported or executed.
"""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

TAG = "v1.0.0-draft.23"
ROOT = "https://seallink.org/releases/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tree(pairs):
    return sha("".join(f"{p}:{sha(v)}\n" for p, v in sorted(pairs)).encode())


def once(source, original, replacement):
    assert source.count(original) == 1, original
    return source.replace(original, replacement)


def normalized(name, data, tag):
    bare = tag[1:]
    source = data.decode("utf-8")
    if name.endswith(".md"):
        header = "- **Version:** " + chr(96)
        source, count = re.subn("^" + re.escape(header + bare + chr(96)) + "$",
                                 header + "<RELEASE_VERSION>" + chr(96), source, flags=re.M)
        assert count == 1
        if name == "vectors/RUNNERS.md":
            heading, sep, rest = source.partition("\n")
            suffix = "(" + chr(96) + tag + chr(96) + ")"
            assert heading.endswith(suffix)
            source = heading[:-len(suffix)] + suffix.replace(tag, "<RELEASE_TAG>") + sep + rest
    elif name.startswith("registry/"):
        assert json.loads(source)["version"] == bare
        source = once(source, f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"')
        assert json.loads(source)["version"] == "<RELEASE_VERSION>"
    else:
        root_id = ROOT + tag + "/" + name
        assert json.loads(source)["$id"] == root_id
        pattern = r'("\$id"\s*:\s*")' + re.escape(root_id) + '"'
        source, count = re.subn(pattern, lambda m: m[1] + root_id.replace(tag, "<RELEASE_TAG>") + '"', source)
        assert count == 1
        if name.startswith("conformance/"):
            source = source.replace('"$ref": "' + ROOT + tag + "/", '"$ref": "' + ROOT + "<RELEASE_TAG>/")
        assert json.loads(source)["$id"] == root_id.replace(tag, "<RELEASE_TAG>")
    return source.encode("utf-8")


def digest_checks():
    spec = Path("CONFORMANCE.md").read_text()
    normative, vectors = [re.findall(r"`([^`]+)`", spec.split("**Exact Pinned " + title)[1].splitlines()[1])
                          for title in ("41-File Normative Corpus", "9-File Vector Corpus")]
    assert len(normative) == len(set(normative)) == 41 and len(vectors) == len(set(vectors)) == 9
    for path in normative + vectors:
        p = Path(path)
        assert p.is_file() and not p.is_symlink() and p.stat().st_mode & 0o111 == 0
    assert vectors == sorted(str(p) for p in Path("vectors").glob("*.json"))
    example = "v0.0.0-example.1"
    path = "schemas/common.schema.json"
    raw = json.dumps({"$id": ROOT + example + "/" + path}, separators=(",", ":")) + "\n"
    schema_snippet = normalized(path, raw.encode(), example)
    raw = "- **Version:** " + chr(96) + example[1:] + chr(96) + "\n"
    header_snippet = normalized("a.md", raw.encode(), example)
    golden = tree([("a.md", header_snippet), ("b.json", schema_snippet)])
    for h in [sha(header_snippet), sha(schema_snippet), golden]:
        assert h in spec
    sums = Path("conformance/traces-regtest/SHA256SUMS").read_text().splitlines()
    live, = (line.split()[0] for line in sums if line.split()[1:] == ["observed-traces.json"])
    assert re.fullmatch("[a-f0-9]{64}", live)
    return {"normative_tree_sha256": tree((n, Path(n).read_bytes()) for n in normative),
            "normative_content_sha256": tree((n, normalized(n, Path(n).read_bytes(), TAG)) for n in normative),
            "vectors_tree_sha256": tree((n, Path(n).read_bytes()) for n in vectors),
            "live_traces_sha256_from_checksum": live, "mini_golden": golden}


def load(path):
    return json.loads(Path(path).read_bytes())


def attestation_golden():
    text = Path("CONFORMANCE.md").read_text().split("**Non-Release OpenSSH Verification Golden", 1)[1]
    blocks = re.findall(r"```(?:text|json)\n(.*?)\n  ```", text, re.S)
    signer, payload, signature = [b.strip() for b in blocks]
    payload_bytes = (payload + "\n").encode()
    assert sha(payload_bytes) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / "signers").write_text(signer + "\n")
        (tmp / "sig").write_text("\n".join(line.strip() for line in signature.splitlines()) + "\n")
        subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(tmp / "signers"), "-I", "example-go@test.invalid",
                        "-n", "seallink-rc-attestation-v1", "-s", str(tmp / "sig")], input=payload_bytes,
                       stdout=subprocess.PIPE, check=True)
    return sha(payload_bytes)


def runner_keys():
    md = Path("vectors/RUNNERS.md").read_text().split("## 4. Runner Execution Contracts")[1].split("## 5.")[0]
    docs = {m[1]: m.groups()[1:] for m in re.finditer(r"^\| `([^`]+)` \| (\w+) \| (.*?) \| (.*?) \|", md, re.M)}
    defs = load("schemas/runner-contract.schema.json")["$defs"]
    counts = {}
    for suite, filename in [("Matrix", "refusal-coverage-matrix"), ("Security", "security-conformance")]:
        branches = defs[suite + "Case"]["allOf"]
        inputs = {b["if"]["properties"]["runner"]["const"]: b["then"]["properties"]["inputs"]
                  for b in branches if "runner" in b.get("if", {}).get("properties", {})}
        assert set(inputs) == {r for r, (s, _, _) in docs.items() if s in {"Both", suite}}
        key_count = 0
        for r, spec in inputs.items():
            _, required, optional = docs[r]
            keys_in = lambda text: set(re.findall(r"`([a-z_0-9]+)`", text))
            if " or " in required:  # The two rows with disjoint per-suite input names
                req_keys = {"chain"} if r == "notary_act" else set()
                for part in required.split(" or "):
                    if f"*({suite})*" in part:
                        req_keys.update(keys_in(part))
            else:
                base, _, extra = required.partition("*(+ ")
                req_keys = keys_in(base)
                if f"in {suite})" in extra:
                    req_keys.update(keys_in(extra))
            assert req_keys == set(spec.get("required", [])), (suite, r, "required")
            assert req_keys | keys_in(optional) == set(spec["properties"]), (suite, r, "allowed")
            assert spec["additionalProperties"] is False
            key_count += len(spec["properties"])
        cases = load("vectors/" + filename + ".json")["cases"]
        for case in cases:
            s = inputs[case["runner"]]
            assert set(s.get("required", [])) <= set(case["inputs"]) <= set(s["properties"])
        counts[suite] = {"runners": len(inputs), "input_keys_across_branches": key_count, "cases": len(cases)}
        if suite == "Security":
            counts[suite]["raw_wire_max_bytes_override_users"] = sum(
                c["runner"] == "raw_wire" and "max_bytes_override" in c["inputs"] for c in cases)
            for r, label in [("auth_upgrade", "au-j"), ("session_lifecycle", "sl-j")]:
                counts[suite][r + "_omitted_journal"] = sum(c["runner"] == r and "journal" not in c["inputs"] for c in cases)
                counts[suite][r + "_derived_id"] = sha(label.encode())
    chain = load("conformance/schemas/chainview.schema.json")["$defs"]["ChainViewSnapshot"]
    cursor = load("schemas/profile-artifact.schema.json")["$defs"]["NameHistoryCursor"]
    assert cursor["properties"]["custody_broken"] == {"type": "boolean"} and "custody_broken" in cursor["required"]
    count_defs = {}
    for name, d in [("JournalSeed", defs["JournalSeed"]), ("LogCtx", defs["LogCtx"]), ("ChainViewSnapshot", chain), ("NameHistoryCursor", cursor)]:
        assert d["additionalProperties"] is False
        count_defs[name] = len(d["properties"])
    return counts, count_defs


def rfc9162(v):
    first, second = v["first"], v["second"]
    proof = v["hashes"]
    first_root, second_root = v["first_root"], v["second_root"]
    if not (0 < first <= second) or len(proof) > 64:
        return False
    if first == second:
        return not proof and first_root == second_root
    items = iter(proof)
    root = first_root if first & (first - 1) == 0 else next(items, None)
    if root is None:
        return False
    old = new = root
    f, s = first - 1, second - 1
    while f & 1:
        f, s = f >> 1, s >> 1
    tag = hashlib.sha256(b"seallink-log-ckpt-node/1").digest()

    def node(l, r):
        return sha(tag + tag + bytes.fromhex(l + r))

    for item in items:
        if s == 0:
            return False
        if f & 1 or f == s:
            old, new = node(item, old), node(item, new)
            while f and not (f & 1):
                f, s = f >> 1, s >> 1
        else:
            new = node(new, item)
        f, s = f >> 1, s >> 1
    return s == 0 and old == first_root and new == second_root


def signature_equation(obj, sig):
    """Evaluate the signature on the fixture bytes, including its wire wrapper."""
    from coincurve import PublicKeyXOnly
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

    payload = obj["payload"]
    policy = obj["signatures"]["policy"]
    algorithm = policy.get("alg", "bip340")
    canonical = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    tag = hashlib.sha256(payload["type"].encode()).digest()
    message = hashlib.sha256(tag + tag + canonical).digest()
    key, signature = bytes.fromhex(sig["pk"]), bytes.fromhex(sig["sig"])
    if algorithm == "bip340":
        return PublicKeyXOnly(key).verify(signature, message)
    if algorithm.startswith("fido2-"):
        client = bytes.fromhex(sig["client_data_hex"])
        auth = bytes.fromhex(sig["authenticator_data_hex"])
        assert json.loads(client)["challenge"] == base64.urlsafe_b64encode(message).rstrip(b"=").decode()
        assert auth[:32] == hashlib.sha256(policy["rp_id"].encode()).digest()
        message = auth + hashlib.sha256(client).digest()
    if algorithm == "ssh-ed25519":
        fields = [b"seallink-v1", b"", b"sha512", hashlib.sha512(message).digest()]
        message = b"SSHSIG" + b"".join(len(f).to_bytes(4, "big") + f for f in fields)
        assert len(message) == 103
    try:
        if algorithm in {"fido2-es256", "p256"}:
            n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
            r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            assert len(signature) == 64 and 0 < r < n and 0 < s <= n // 2
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
            h = hashes.SHA256() if algorithm == "fido2-es256" else utils.Prehashed(hashes.SHA256())
            pub.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(h))
        else:
            assert algorithm in {"ed25519", "ssh-ed25519", "fido2-eddsa"}
            ed25519.Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
    except InvalidSignature:
        return False
    return True


def crypto_cases(check_equations):
    wire = load("vectors/wire-jcs-and-hashes.json")
    consistency = wire["rfc9162_consistency_proofs"]
    assert all(rfc9162(c) == c["expected_valid"] for c in consistency)
    signatures = wire["three_hashes_and_signatureset"]
    positives = [signatures["envelope_2of3_subset_ab"], signatures["envelope_2of3_subset_ac"]]
    devices = wire["device_signature_algorithms"]
    positives.extend(v for v in devices.values() if isinstance(v, dict))
    algorithms = []
    for case in signatures["negative_signaturesets"]:
        if not case["id"].endswith("tampered-sig"):
            continue
        assert case["expected_refusal"] == "WIRE_SIGNATURE"
        obj = case["object"]
        damaged = obj["signatures"]["sigs"]
        for envelope in positives:
            matched = envelope["object"]
            baseline = matched["signatures"]["sigs"]
            if obj["payload"] != matched["payload"] or obj["signatures"]["policy"] != matched["signatures"]["policy"]:
                continue
            if len(baseline) != len(damaged):
                continue
            if any({k:v for k,v in s.items() if k != "sig"} != {k:v for k,v in b.items() if k != "sig"}
                   for s, b in zip(damaged, baseline)):
                continue
            assert sum(s["sig"] != b["sig"] for s,b in zip(damaged, baseline)) == 1
            if check_equations:
                assert all(signature_equation(matched, sig) for sig in baseline)
                assert sum(not signature_equation(obj, sig) for sig in damaged) == 1
            break
        else:
            raise ValueError("No corresponding positive envelope: " + case["id"])
        algorithms.append(obj["signatures"]["policy"].get("alg", "bip340"))
    assert len(set(algorithms)) == 6
    challenge = next(x for x in wire["fido2_wire_checks"] if x["id"] == "clientdata-wrong-challenge-refuse")
    client = bytes.fromhex(challenge["client_data_hex"])
    auth = bytes.fromhex(challenge["authenticator_data_hex"])
    assert auth[:32] == hashlib.sha256(challenge["rp_id"].encode()).digest()
    assert challenge["expected_valid"] is False and challenge["alg"] == "fido2-eddsa"
    expected = base64.urlsafe_b64encode(bytes.fromhex(challenge["digest_hex"])).rstrip(b"=").decode()
    supplied = json.loads(client)["challenge"]
    assert expected != supplied
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        # RFC 8410 Ed25519 SubjectPublicKeyInfo prefix, followed by the raw 32-byte public key.
        (tmp / "key").write_bytes(bytes.fromhex("302a300506032b6570032100" + challenge["pubkey_hex"]))
        (tmp / "sig").write_bytes(bytes.fromhex(challenge["sig_hex"]))
        (tmp / "msg").write_bytes(auth + hashlib.sha256(client).digest())
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(tmp / "key"),
                        "-keyform", "DER", "-in", str(tmp / "msg"), "-sigfile", str(tmp / "sig")],
                       check=True, stdout=subprocess.PIPE)
    return {"consistency_vectors": len(consistency), "signature_only_negative_algorithms": sorted(algorithms),
            "device_bad_sig_members": [k for k in devices if k.endswith("_bad_sig")],
            "equation_pairs_verified": len(algorithms) if check_equations else None,
            "challenge_signature_verified": True, "expected_challenge": expected, "supplied_challenge": supplied}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-signatures", action="store_true", help="requires coincurve and cryptography")
    args = parser.parse_args()
    runners, closures = runner_keys()
    print(json.dumps(dict(digest_checks(), runner_contracts=runners, closed_type_property_counts=closures,
                          crypto=crypto_cases(args.verify_signatures), attestation_example=attestation_golden()), indent=2))
