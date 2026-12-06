"""Review Markdown links and independently measure wire examples using public input data.

Invoke with Python 3 from the pinned repository root. OpenSSL 3 supplies Ed25519.
The fraud/ticket expansion is a byte-accounting model, not a mined proof.
"""
import base64
import copy
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path.cwd()
DIRECTORY = ROOT / "decisions"


def jcs(obj):
    # All size samples use ASCII keys and strings.
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("ascii")


def doc(name):
    return json.loads((ROOT / name).read_text())


def checked_links():
    files = sorted(DIRECTORY.glob("ADR-*.md"))
    index = DIRECTORY / "README.md"
    assert [f.name[:7] for f in files] == [f"ADR-{i:03d}" for i in range(1, 39)]
    index_text = index.read_text()
    for f in files:
        assert f"({f.name})" in index_text and f.read_text().count("\n## Decision\n") == 1
    docs = [*files, index, *sorted((ROOT / "guides").glob("GUIDE-01*.md"))]
    links = 0
    fragments = 0
    for f in docs:
        for number, line in enumerate(f.read_text().splitlines(), 1):
            for target in re.findall(r"\]\(([^\s)]+)\)", line):
                url = urlsplit(target)
                if url.scheme or url.netloc:
                    continue
                links += 1
                path = (f.parent / unquote(url.path)) if url.path else f
                assert path.exists(), (f.name, number, target)
                if url.fragment:
                    fragments += 1
                    lines = path.read_text().splitlines()
                    if re.fullmatch(r"L[1-9][0-9]*", url.fragment):
                        destination = int(url.fragment[1:])
                        assert destination <= len(lines)
                        if f.name.startswith("GUIDE-01") and number == 40:
                            assert "PQ trade-off" in lines[destination - 1]
                    else:
                        headings = [s.lstrip("# ").strip() for s in lines if s.startswith("#")]
                        slugs = [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings]
                        assert unquote(url.fragment) in slugs, (f.name, number, target)
    print(f"ADR index 38/38. {links} local inline links in {len(docs)} documents, {fragments} fragment destinations, 0 broken.")


def member():
    common = doc("schemas/common.schema.json")["$defs"]
    members = doc("schemas/manifest.schema.json")["$defs"]
    owners = common["OwnerScriptPolicy"]["oneOf"]
    mult = next(a["properties"]["pks"]["maxItems"] for a in owners if a.get("properties", {}).get("kind", {}).get("const") == "multisig")
    max_roles = members["MemberEntry"]["properties"]["roles"]["maxItems"]
    assert mult == 15 and max_roles == 16
    assert common["BranchKeySpec"]["oneOf"][1]["properties"]["pks"]["maxItems"] == 5
    # Even a 2-branch policy with both clauses at 5 keys uses < 15 keys.
    # A compressed-key field has a fixed 66-char length in every branch.
    keys = [f"02{i:064x}" for i in range(1, mult + 1)]
    policy = {"kind": "multisig", "m": mult, "pks": keys}
    outpoint = {"txid": "a" * 64, "vout": common["Vout"]["maximum"]}
    network = "a" * 31 + ":" + "b" * 32
    max_name = "a" * common["NameStr"]["maxLength"]
    entry = {"type": "seallink-member-entry/1", "network": network, "owner": max_name,
             "salt": "b" * 64, "name": max_name, "registration": outpoint, "owner_policy": policy,
             "roles": [f"{i:064d}" for i in range(max_roles)], "seal": dict(outpoint, script_policy=policy)}
    print(f"Max-length ASCII MemberEntry: {len(jcs(entry))} bytes including 2 full multisigs and 16 max-length roles.")


def run_openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout


def session_sizes(payload, temp):
    # Ed25519 PKCS#8 seed wrapper from RFC 8410. Deterministic public test keys.
    tag = hashlib.sha256(b"seallink-session-open/1").digest()
    digest = hashlib.sha256(tag + tag + jcs(payload)).digest()
    keys = []
    for i in range(32):
        priv = temp / f"k{i}.der"
        seed = hashlib.sha256(f"SealLink wire measurement {i}".encode()).digest()
        priv.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
        public = run_openssl("pkey", "-in", str(priv), "-inform", "DER", "-pubout", "-outform", "DER")
        pub = temp / f"p{i}.der"
        pub.write_bytes(public)
        keys.append((public[-32:].hex(), priv, pub))
    keys.sort()
    for rp, cross, extra in [("a.b", False, False), ("example.org", True, False), ("example.org", True, True)]:
        template = {"type": "webauthn.get", "challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="), "origin": "https://" + rp}
        if cross:
            template["crossOrigin"] = False
        if extra:
            # Same 75-byte value length as the optional Chromium serialization field.
            template["other_keys_can_be_added_here"] = "x" * 75
        client = jcs(template)
        auth = hashlib.sha256(rp.encode()).digest() + bytes.fromhex("0500000001")
        assertion = temp / "assertion"
        assertion.write_bytes(auth + hashlib.sha256(client).digest())
        sigs = []
        sizes = []
        for pk, priv, pub in keys:
            sig = run_openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-keyform", "DER", "-in", str(assertion))
            sigfile = temp / "sig"
            sigfile.write_bytes(sig)
            run_openssl("pkeyutl", "-verify", "-pubin", "-rawin", "-inkey", str(pub), "-keyform", "DER", "-sigfile", str(sigfile), "-in", str(assertion))
            sigs.append({"pk": pk, "sig": sig.hex(), "authenticator_data_hex": auth.hex(), "client_data_hex": client.hex()})
            policy = {"alg": "fido2-eddsa", "rp_id": rp, "m": len(sigs), "pks": [s["pk"] for s in sigs]}
            sizes.append(len(jcs({"payload": payload, "signatures": {"policy": policy, "sigs": sigs}})))
        count = sum(n <= 16384 for n in sizes)
        print(f"FIDO2 {rp} crossOrigin field={cross}, extra={extra}, {len(jcs(payload))} B payload, {len(client)} B clientDataJSON: {count} fit ({sizes[count-1]} B), {count+1} exceed ({sizes[count]} B).")


def expand_thresholds(value):
    if isinstance(value, dict):
        if set(value) == {"m", "pks"}:
            return {"m": 32, "pks": [f"{i:064x}" for i in range(32)]}
        if set(value) == {"policy", "sigs"}:
            policy = expand_thresholds(value["policy"])
            return {"policy": policy, "sigs": [{"pk": pk, "sig": "a" * 128} for pk in policy["pks"]]}
        return {k: expand_thresholds(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_thresholds(v) for v in value]
    return value


def proofs(cases):
    hop = expand_thresholds(cases["d14-b07-log-handover-2hop-iterative-admit"]["predecessor_chain"][0])
    fraud = expand_thresholds(cases["d11-fraud-mode2-revocation-omission-same-seq-admit"]["fraud"])
    fraud["predecessor_chain"] = [hop] * 64
    ticket = copy.deepcopy(cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]["ticket"])
    ticket.pop("absent_notary_proofs")
    entry = expand_thresholds(ticket["notarizations"][0])
    ticket["notarizations"] = [entry] * 24
    print(f"Byte models, 32-of-32 signers: single terminal checkpoint+txid {len(jcs(hop))} B, mode 2 + 64 such hops {len(jcs(fraud))} B, 24 notarizations + release with zero hops {len(jcs(ticket))} B.")


if __name__ == "__main__":
    checked_links()
    types = {t["type"]: t for t in doc("registry/object-types.json")["types"]}
    assert types["seallink-manifest/1"]["signed"] is False
    credential_break = doc("schemas/credential.schema.json")["$defs"]["CredentialBreak"]
    assert "log_id" not in credential_break["required"]
    assert "log_id" not in credential_break["allOf"][0]["then"].get("required", [])
    assert credential_break["allOf"][0]["then"]["not"]["required"] == ["compromised_policy"]
    caps = {t["type"]: t["max_bytes"] for t in doc("registry/object-types.json")["types"]}
    for name, size in [("member-entry", 8192), ("session-open", 16384), ("ticket", 1048576), ("log-fraud", 1048576), ("tier2-name-history", 4194304)]:
        assert caps[f"seallink-{name}/1"] == size
    print("Registry matches all five byte caps.")
    member()
    cases = {c["id"]: c["inputs"] for c in doc("vectors/security-conformance.json")["cases"] if c["expected_verdict"] == "ADMIT"}
    assert cases["d7-obj-session-open-full-lifecycle-admit"]["steps"][0]["bundle"]["grants"][0]["payload"]["recipient"]["mode"] == "key"
    payload = cases["d7-obj-session-open-full-lifecycle-admit"]["steps"][0]["session_open"]["payload"]
    with tempfile.TemporaryDirectory() as temp:
        session_sizes(payload, Path(temp))
    proofs(cases)
