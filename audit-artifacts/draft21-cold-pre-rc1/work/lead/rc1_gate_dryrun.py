#!/usr/bin/env python3
"""
RC1 gate dry-run harness for tools/verify_rc1_gate.py (SealLink v1.0.0-draft.21 cold pre-rc1 audit).

What it does (all inside a throwaway clone; the audited checkout is never modified):
  1. Clones the audited repo, detaches at the audited commit, and generates fresh ed25519 implementer keys (go, rust).
     A separate local "release" key is also generated, to simulate an ALLOWED_SIGNERS key during the reuse tests.
  2. Writes conformance/implementer-signers (namespaces="seallink-rc-attestation-v1") and commits it on a dry-run branch.
     Then creates unsigned annotated tags v1.0.0-rc1 and v1.0.0-rc.1. The gate does not check tag signatures;
     release.yml / deploy-site.yml do that separately.
  3. Computes normative_tree_sha256 / vectors_tree_sha256 / vector_suite_sha256 / live_traces_sha256 INDEPENDENTLY,
     re-implemented from the CONFORMANCE.md §4 description rather than imported from the tool.
     It cross-checks those values against the tool's own functions.
  4. Signs the canonical attestation payloads with `ssh-keygen -Y sign -n seallink-rc-attestation-v1`.
     It builds independent-verification.json and runs the REAL gate CLI (`python3 -I tools/verify_rc1_gate.py`)
     for both tags with valid inputs; the expected result is PASS.
  5. Runs single-field corruptions and a few structural attacks. Each one is expected to fail closed (exit != 0).
  6. Records a few "accepted but questionable" probes, where the gate PASSES. Those are reported as observations.

Usage: rc1_gate_dryrun.py <audited_repo> <canonical_ndjson> <workdir> <out_json>
Prints one line per scenario and a final RESULT line (exit 0 iff every expectation held).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(sys.argv[1]).resolve()
NDJSON = Path(sys.argv[2]).resolve()
WORK = Path(sys.argv[3]).resolve()
OUT = Path(sys.argv[4]).resolve()
PY = sys.executable
NS = "seallink-rc-attestation-v1"
AUDITED_COMMIT = "bd4e015af0be5502baa41aeaeeb1e22023d1cf54"


def run(cmd, cwd=None, inp=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed: {cmd}\n{p.stderr.decode(errors='replace')}")
    return p


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------- 1. throwaway clone ----------
if WORK.exists():
    shutil.rmtree(WORK)
WORK.mkdir(parents=True)
REPO = WORK / "repo"
run(["git", "clone", "--quiet", "--no-hardlinks", str(SRC), str(REPO)])
run(["git", "checkout", "--quiet", "--detach", AUDITED_COMMIT], cwd=REPO)
run(["git", "checkout", "--quiet", "-b", "rc1-dryrun"], cwd=REPO)
run(["git", "config", "user.email", "dryrun@invalid"], cwd=REPO)
run(["git", "config", "user.name", "rc1 dry-run"], cwd=REPO)
KEYS = WORK / "keys"
KEYS.mkdir()
for k in ("go", "rust", "rust2", "localrelease"):
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{k}-dryrun", "-f", str(KEYS / k)])


def pub(k):
    t, b, *_ = (KEYS / f"{k}.pub").read_text().split()
    return t, b


PRINC = {"go": "go-cleanroom@seallink.invalid", "rust": "rust-cleanroom@seallink.invalid"}
signers_lines = [
    f'{PRINC["go"]} namespaces="{NS}" {" ".join(pub("go"))}',
    f'{PRINC["rust"]} namespaces="{NS}" {" ".join(pub("rust"))}',
]
(REPO / "conformance" / "implementer-signers").write_text("\n".join(signers_lines) + "\n", encoding="utf-8")
run(["git", "add", "conformance/implementer-signers"], cwd=REPO)
run(["git", "commit", "--quiet", "-m", "dry-run: implementer-signers"], cwd=REPO)
for tag in ("v1.0.0-rc1", "v1.0.0-rc.1"):
    run(["git", "tag", "-a", "-m", f"dry-run {tag}", tag], cwd=REPO)

# local copy of the real release ALLOWED_SIGNERS + a simulated local release signers file
REAL_ALLOWED = REPO / "ALLOWED_SIGNERS"
LOCAL_ALLOWED = WORK / "ALLOWED_SIGNERS.localrelease"
LOCAL_ALLOWED.write_text(f'maintainer@seallink.invalid namespaces="git" {" ".join(pub("localrelease"))}\n', encoding="utf-8")


# ---------- 2. independent digests (CONFORMANCE.md §4 corpus) ----------
def ls_files(*paths):
    out = run(["git", "ls-files", "-z", *paths], cwd=REPO).stdout
    return [x.decode() for x in out.split(b"\0") if x]


def indep_normative_tree(root: Path) -> str:
    rels = []
    for rel in ls_files("spec/", "schemas/", "registry/", "profiles/", "conformance/schemas/chainview.schema.json",
                        "CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"):
        if rel.startswith("profiles/"):
            name = rel[len("profiles/"):]
            if "/" in name or not (name.startswith("PROFILE-") and name.endswith(".md")):
                continue
        if rel == "conformance/independent-verification.json":
            continue
        rels.append(rel)
    rels = sorted(set(rels))
    return sha("".join(f"{r}:{sha((root / r).read_bytes())}\n" for r in rels).encode()), rels


def indep_vectors(root: Path):
    suites = {p.name: sha(p.read_bytes()) for p in sorted((root / "vectors").glob("*.json"), key=lambda x: x.name)}
    return sha("".join(f"vectors/{n}:{h}\n" for n, h in suites.items()).encode()), suites


norm_sha, norm_files = indep_normative_tree(REPO)
vec_sha, suites = indep_vectors(REPO)
live_sha = sha((REPO / "conformance/traces-regtest/observed-traces.json").read_bytes())
nd_bytes = NDJSON.read_bytes()
nd_sha = sha(nd_bytes)
nd_total = len(nd_bytes.splitlines())

# cross-check vs the tool's own functions (import from the clone's tools/)
sys.path.insert(0, str(REPO / "tools"))
os.environ["SEALLINK_ROOT"] = str(REPO)
import verify_rc1_gate as G  # noqa: E402

tool_norm = G.compute_normative_tree_sha256(REPO)
tool_vec, tool_suites = G.compute_vectors_digests(REPO)
digest_xcheck = {
    "normative_tree_sha256_independent": norm_sha,
    "normative_tree_sha256_tool": tool_norm,
    "normative_files": len(norm_files),
    "vectors_tree_sha256_independent": vec_sha,
    "vectors_tree_sha256_tool": tool_vec,
    "vector_suites_equal": suites == tool_suites,
    "live_traces_sha256": live_sha,
    "canonical_ndjson_sha256": nd_sha,
    "total_cases": nd_total,
}
assert norm_sha == tool_norm and vec_sha == tool_vec and suites == tool_suites, digest_xcheck


def payload(tag, lang, repo_commit, toolchain, total, ndsha=None, norm=None, vec=None, live=None):
    obj = {
        "canonical_ndjson_sha256": ndsha or nd_sha, "language": lang, "live_traces_sha256": live or live_sha,
        "normative_tree_sha256": norm or norm_sha, "repo_commit": repo_commit, "status": "pass", "tag": tag,
        "toolchain": toolchain, "total_cases": total, "vectors_tree_sha256": vec or vec_sha,
    }
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def sign(keyname, data: bytes, ns=NS) -> str:
    msg = WORK / "msg.bin"
    msg.write_bytes(data)
    sig = WORK / "msg.bin.sig"
    if sig.exists():
        sig.unlink()
    run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(KEYS / keyname), "-n", ns, str(msg)])
    return sig.read_text()


def corrupt_sig(armored: str) -> str:
    """Flip the last byte of the SSHSIG blob (= last byte of the ed25519 signature) keeping the armor well-formed."""
    import base64
    lines = armored.strip().splitlines()
    body = base64.b64decode("".join(lines[1:-1]))
    body = body[:-1] + bytes([body[-1] ^ 0x01])
    b64 = base64.b64encode(body).decode()
    return "\n".join([lines[0]] + [b64[i:i + 70] for i in range(0, len(b64), 70)] + [lines[-1]]) + "\n"


IMPL_META = {
    "go": {"repo_commit": "0123456789abcdef0123456789abcdef01234567", "toolchain": "go1.23.4 linux/amd64"},
    "rust": {"repo_commit": "89abcdef0123456789abcdef0123456789abcdef", "toolchain": "rustc 1.83.0 (90b35a623 2024-11-26)"},
}


def build_doc(tag, sign_keys=None, ns=NS):
    sign_keys = sign_keys or {"go": "go", "rust": "rust"}
    impls = []
    for lang in ("go", "rust"):
        m = IMPL_META[lang]
        impls.append({
            "language": lang, "status": "pass", "repo_commit": m["repo_commit"], "toolchain": m["toolchain"],
            "total_cases": nd_total, "canonical_ndjson_sha256": nd_sha, "attestation_principal": PRINC[lang],
            "attestation_sig": sign(sign_keys[lang], payload(tag, lang, m["repo_commit"], m["toolchain"], nd_total), ns=ns),
        })
    return {
        "tag": tag, "normative_tree_sha256": norm_sha, "vectors_tree_sha256": vec_sha, "vector_suite_sha256": suites,
        "live_traces_sha256": live_sha, "implementations": impls,
    }


MANIFEST = REPO / "conformance" / "independent-verification.json"


def gate(tag, doc, *, ndjson=NDJSON, release_signers=REAL_ALLOWED, extra=()):
    MANIFEST.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    p = run([PY, "-I", "tools/verify_rc1_gate.py", "--tag", tag, "--ndjson", str(ndjson), "--root", ".",
             "--release-signers", str(release_signers), *extra], cwd=REPO, check=False)
    out = (p.stdout + p.stderr).decode(errors="replace").strip().splitlines()
    return p.returncode, (out[-1] if out else "")


results = []


def expect(name, tag, want_pass, rc, msg):
    ok = (rc == 0) == want_pass
    results.append({"scenario": name, "tag": tag, "expected": "PASS" if want_pass else "FAIL-CLOSED",
                    "exit": rc, "held": ok, "message": msg[:300]})
    print(f"[{'OK ' if ok else 'BAD'}] {tag:12s} {name:62s} exit={rc} :: {msg[:150]}")


import copy  # noqa: E402

for TAG in ("v1.0.0-rc1", "v1.0.0-rc.1"):
    base = build_doc(TAG)
    rc, msg = gate(TAG, base)
    expect("valid Go+Rust detached SSH attestations", TAG, True, rc, msg)

    # --- single-field corruptions of the manifest ---
    def mut(fn):
        d = copy.deepcopy(base)
        fn(d)
        return d

    flip = lambda h: ("0" if h[0] != "0" else "1") + h[1:]  # noqa: E731
    cases = [
        ("tampered vectors_tree_sha256", mut(lambda d: d.__setitem__("vectors_tree_sha256", flip(d["vectors_tree_sha256"])))),
        ("tampered normative_tree_sha256", mut(lambda d: d.__setitem__("normative_tree_sha256", flip(d["normative_tree_sha256"])))),
        ("tampered live_traces_sha256", mut(lambda d: d.__setitem__("live_traces_sha256", flip(d["live_traces_sha256"])))),
        ("tampered vector_suite_sha256[security]", mut(lambda d: d["vector_suite_sha256"].__setitem__("security-conformance.json", flip(d["vector_suite_sha256"]["security-conformance.json"])))),
        ("manifest tag mismatch (other rc spelling)", mut(lambda d: d.__setitem__("tag", "v1.0.0-rc.1" if TAG == "v1.0.0-rc1" else "v1.0.0-rc1"))),
        ("empty go toolchain", mut(lambda d: d["implementations"][0].__setitem__("toolchain", ""))),
        ("whitespace-only rust toolchain", mut(lambda d: d["implementations"][1].__setitem__("toolchain", "   "))),
        ("empty go repo_commit", mut(lambda d: d["implementations"][0].__setitem__("repo_commit", ""))),
        ("empty rust repo_commit", mut(lambda d: d["implementations"][1].__setitem__("repo_commit", ""))),
        ("rust status=fail", mut(lambda d: d["implementations"][1].__setitem__("status", "fail"))),
        ("missing rust entry", mut(lambda d: d.__setitem__("implementations", d["implementations"][:1]))),
        ("duplicate go entry", mut(lambda d: d["implementations"].append(copy.deepcopy(d["implementations"][0])))),
        ("go total_cases off by one", mut(lambda d: d["implementations"][0].__setitem__("total_cases", nd_total + 1))),
        ("go total_cases as JSON true", mut(lambda d: d["implementations"][0].__setitem__("total_cases", True))),
        ("rust canonical_ndjson_sha256 tampered", mut(lambda d: d["implementations"][1].__setitem__("canonical_ndjson_sha256", flip(nd_sha)))),
        ("bad signature (last ed25519 sig byte flipped, well-formed SSHSIG)", mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", corrupt_sig(d["implementations"][0]["attestation_sig"])))),
        ("go sig swapped into rust entry", mut(lambda d: d["implementations"][1].__setitem__("attestation_sig", d["implementations"][0]["attestation_sig"]))),
        ("principal not in implementer-signers", mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", "nobody@seallink.invalid"))),
        ("principal with whitespace", mut(lambda d: d["implementations"][0].__setitem__("attestation_principal", PRINC["go"] + " x"))),
        ("unarmored signature", mut(lambda d: d["implementations"][0].__setitem__("attestation_sig", "AAAA"))),
    ]
    for name, d in cases:
        rc, msg = gate(TAG, d)
        expect(name, TAG, False, rc, msg)

    # wrong namespace signature (git) — re-sign go with namespace "git"
    d = copy.deepcopy(base)
    m = IMPL_META["go"]
    d["implementations"][0]["attestation_sig"] = sign("go", payload(TAG, "go", m["repo_commit"], m["toolchain"], nd_total), ns="git")
    rc, msg = gate(TAG, d)
    expect("go attestation signed under namespace 'git'", TAG, False, rc, msg)

    # attestation signed over a different (stale) ndjson digest
    d = copy.deepcopy(base)
    d["implementations"][0]["attestation_sig"] = sign("go", payload(TAG, "go", m["repo_commit"], m["toolchain"], nd_total, ndsha=flip(nd_sha)))
    rc, msg = gate(TAG, d)
    expect("go attestation signed over stale ndjson digest", TAG, False, rc, msg)

    # attestation signed by a key NOT in implementer-signers (rust2)
    d = build_doc(TAG, sign_keys={"go": "go", "rust": "rust2"})
    rc, msg = gate(TAG, d)
    expect("rust attestation signed by unlisted key", TAG, False, rc, msg)

    # --- py_total == 0 / empty ndjson ---
    empty = WORK / "empty.ndjson"
    empty.write_bytes(b"")
    rc, msg = gate(TAG, base, ndjson=empty)
    expect("py_total == 0 (empty live Python NDJSON)", TAG, False, rc, msg)

    # --- tamper actual tree bytes (manifest unchanged) ---
    vf = REPO / "vectors" / "wire-jcs-and-hashes.json"
    orig = vf.read_bytes()
    vf.write_bytes(orig + b"\n")
    rc, msg = gate(TAG, base)
    vf.write_bytes(orig)
    expect("vectors/*.json byte tamper (trailing LF)", TAG, False, rc, msg)
    sf = REPO / "spec" / "SPEC-02-ledger-and-names.md"
    orig_s = sf.read_bytes()
    sf.write_bytes(orig_s.replace(b"MUST", b"SHOULD", 1))
    rc, msg = gate(TAG, base)
    sf.write_bytes(orig_s)
    expect("spec/ byte tamper (first MUST -> SHOULD)", TAG, False, rc, msg)
    rf = REPO / "vectors" / "RUNNERS.md"
    orig_r = rf.read_bytes()
    rf.write_bytes(orig_r + b" ")
    rc, msg = gate(TAG, base)
    rf.write_bytes(orig_r)
    expect("vectors/RUNNERS.md byte tamper", TAG, False, rc, msg)

    # --- reused release key ---
    imp = REPO / "conformance" / "implementer-signers"
    orig_imp = imp.read_bytes()
    real_rel_line = [ln for ln in REAL_ALLOWED.read_text().splitlines() if ln.strip() and not ln.startswith("#")][0]
    rel_key = " ".join(real_rel_line.split()[-2:])
    imp.write_bytes(orig_imp + f'extra@seallink.invalid namespaces="{NS}" {rel_key}\n'.encode())
    rc, msg = gate(TAG, base)
    imp.write_bytes(orig_imp)
    expect("implementer-signers reuses REAL release key (ALLOWED_SIGNERS)", TAG, False, rc, msg)
    # simulated: local release key used as the rust implementer key with a VALID signature
    imp.write_bytes((signers_lines[0] + "\n" + f'{PRINC["rust"]} namespaces="{NS}" {" ".join(pub("localrelease"))}\n').encode())
    d = build_doc(TAG, sign_keys={"go": "go", "rust": "localrelease"})
    rc, msg = gate(TAG, d, release_signers=LOCAL_ALLOWED)
    expect("release key reused as rust implementer key w/ VALID sig", TAG, False, rc, msg)
    imp.write_bytes(orig_imp)

    # --- symlink attacks ---
    tmp_imp = WORK / "implementer-signers.real"
    shutil.copy(imp, tmp_imp)
    imp.unlink()
    imp.symlink_to(tmp_imp)
    rc, msg = gate(TAG, base)
    imp.unlink()
    shutil.copy(tmp_imp, imp)
    expect("implementer-signers is a symlink", TAG, False, rc, msg)
    tmp_v = WORK / "wire.json"
    shutil.copy(vf, tmp_v)
    vf.unlink()
    vf.symlink_to(tmp_v)
    rc, msg = gate(TAG, base)
    vf.unlink()
    shutil.copy(tmp_v, vf)
    expect("vectors/wire-jcs-and-hashes.json is a symlink", TAG, False, rc, msg)

    # --- observations: accepted-but-questionable (expected PASS per current tool; reported, not asserted as bugs) ---
    # (o1) one implementer key signs BOTH go and rust attestations
    imp.write_bytes((f'{PRINC["go"]} namespaces="{NS}" {" ".join(pub("go"))}\n' + f'{PRINC["rust"]} namespaces="{NS}" {" ".join(pub("go"))}\n').encode())
    d = build_doc(TAG, sign_keys={"go": "go", "rust": "go"})
    rc, msg = gate(TAG, d)
    imp.write_bytes(orig_imp)
    results.append({"scenario": "OBS: same SSH key attests both go and rust", "tag": TAG, "expected": "observation", "exit": rc, "held": True, "message": msg[:300]})
    print(f"[OBS] {TAG:12s} {'same SSH key attests both go and rust':62s} exit={rc} :: {msg[:150]}")
    # (o2) Python NDJSON containing ok=false rows (gate does not inspect row content)
    bad_nd = WORK / "okfalse.ndjson"
    bad_nd.write_bytes(nd_bytes.replace(b'"ok":true', b'"ok":false', 1))
    bad_sha = sha(bad_nd.read_bytes())
    d = copy.deepcopy(base)
    for i, lang in enumerate(("go", "rust")):
        mm = IMPL_META[lang]
        d["implementations"][i]["canonical_ndjson_sha256"] = bad_sha
        d["implementations"][i]["attestation_sig"] = sign(lang, payload(TAG, lang, mm["repo_commit"], mm["toolchain"], nd_total, ndsha=bad_sha))
    rc, msg = gate(TAG, d, ndjson=bad_nd)
    results.append({"scenario": "OBS: live NDJSON with an ok=false row (attested consistently)", "tag": TAG, "expected": "observation", "exit": rc, "held": True, "message": msg[:300]})
    print(f"[OBS] {TAG:12s} {'live NDJSON with an ok=false row (attested consistently)':62s} exit={rc} :: {msg[:150]}")
    # (o3) arbitrary non-commit repo_commit string
    d = copy.deepcopy(base)
    mm = IMPL_META["go"]
    d["implementations"][0]["repo_commit"] = "not-a-commit"
    d["implementations"][0]["attestation_sig"] = sign("go", payload(TAG, "go", "not-a-commit", mm["toolchain"], nd_total))
    rc, msg = gate(TAG, d)
    results.append({"scenario": "OBS: repo_commit='not-a-commit' (signed)", "tag": TAG, "expected": "observation", "exit": rc, "held": True, "message": msg[:300]})
    print(f"[OBS] {TAG:12s} {'repo_commit=not-a-commit (signed)':62s} exit={rc} :: {msg[:150]}")

# draft tag handling
MANIFEST.unlink(missing_ok=True)
p = run([PY, "-I", "tools/verify_rc1_gate.py", "--skip-if-draft", "--tag", "v1.0.0-draft.21", "--ndjson", str(NDJSON), "--root", "."], cwd=REPO, check=False)
expect("draft tag with --skip-if-draft (no manifest)", "v1.0.0-draft.21", True, p.returncode, (p.stdout + p.stderr).decode().strip())
for t in ("v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0"):
    p = run([PY, "-I", "tools/verify_rc1_gate.py", "--skip-if-draft", "--tag", t, "--ndjson", str(NDJSON), "--root", "."], cwd=REPO, check=False)
    expect("non-draft tag with --skip-if-draft and NO manifest", t, False, p.returncode, (p.stdout + p.stderr).decode().strip().splitlines()[-1])
for t in ("v1.0.0-RC1", "v1.0.0-draft.21-rc1", "1.0.0-rc1"):
    p = run([PY, "-I", "tools/verify_rc1_gate.py", "--skip-if-draft", "--tag", t, "--ndjson", str(NDJSON), "--root", "."], cwd=REPO, check=False)
    expect("malformed/odd tag name", t, False, p.returncode, (p.stdout + p.stderr).decode().strip().splitlines()[-1])

held = all(r["held"] for r in results)
OUT.write_text(json.dumps({"audited_commit": AUDITED_COMMIT, "ssh_keygen": run(["ssh", "-V"], check=False).stderr.decode().strip(),
                           "digests": digest_xcheck, "scenarios": results}, indent=2) + "\n", encoding="utf-8")
n_exp = sum(1 for r in results if r["expected"] != "observation")
n_ok = sum(1 for r in results if r["expected"] != "observation" and r["held"])
print(f"RESULT: {'ALL-EXPECTATIONS-HELD' if held else 'EXPECTATION-VIOLATED'} ({n_ok}/{n_exp} asserted scenarios held; observations recorded)")
sys.exit(0 if held else 1)
