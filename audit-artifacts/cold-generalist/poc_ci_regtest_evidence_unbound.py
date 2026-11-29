#!/usr/bin/env python3
"""
PoC (CI/tooling slice): the recorded Namecoin regtest "live proof" is not bound to the code it is
claimed for, and no gate ever reads it.

Claims under test (README.md, CONFORMANCE.md, .github/workflows/release.yml release notes):
  "live 8-trace cold-observer end-to-end proof (conformance/traces-regtest/: 70 live Tier1Verifier
   verdicts, final_tip_height: 898, 907.67 s, ... with SHA256SUMS verified)"
  CI step "Run offline regtest trace runner AST, schema, and verifier self-check".

What this PoC shows (all on the pristine tree or on a temp COPY; nothing in the repo is modified):
  A. STALE AT HEAD: observed-traces.json records artifact_sha256 for the tools that produced the
     verdicts; at least one recorded digest no longer matches the file in the tree, and every gate is green.
  B. NO READER: no workflow step and no tool opens observed-traces.json / observed-result.json /
     SHA256SUMS (the release-notes phrase "with SHA256SUMS verified" is a static string).
  C. TAMPER: flip a recorded REFUSE verdict to ADMIT, delete a whole trace, forge the tip height,
     leave SHA256SUMS untouched -> every command of the ci.yml `validate` job still exits 0.
  D. SELF-REFERENTIAL CHECKSUMS: SHA256SUMS sits unsigned next to the data; regenerating it in the
     copy makes a manual `shasum -c` pass again.

Runtime: ~45 s (one full speclint run). Exit 0 + "RESULT: CONFIRMED" when B, C and D hold.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TR = "conformance/traces-regtest"
P2A = "conformance/p2a-regtest"
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def count_verdicts(doc: dict) -> int:
    """Count leaf verdict values the way the '70 live verdicts' claim does (multi-page entries count per page)."""
    n = 0
    for k, v in doc.items():
        if k.startswith("trace_") and isinstance(v, dict):
            for rec in v.get("verdicts", {}).values():
                if "verdict" in rec:
                    n += 1
                else:
                    n += sum(1 for x in rec.values() if isinstance(x, str) and x.split("_")[0] in ("ADMIT", "REFUSE", "UNCERTAIN"))
    return n


def check_sums(dirp: Path) -> list[str]:
    bad = []
    for line in (dirp / "SHA256SUMS").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        if sha(dirp / name.strip()) != digest:
            bad.append(name.strip())
    return bad


def main() -> int:
    ok = True
    print("=== A. Recorded provenance vs. the tree at HEAD (pristine repo, read-only) ===")
    obs = json.loads((ROOT / TR / "observed-traces.json").read_text())
    stale = []
    for rel, recorded in sorted(obs["artifact_sha256"].items()):
        actual = sha(ROOT / rel) if (ROOT / rel).is_file() else "<missing>"
        if actual != recorded:
            stale.append(rel)
            print(f"STALE  {rel}\n         recorded in observed-traces.json : {recorded}\n         actual file in tree              : {actual}")
    print(f"artifact_sha256 entries: {len(obs['artifact_sha256'])}, stale: {len(stale)} {stale}")
    print(f"recorded verdict leaves: {count_verdicts(obs)} (claim: 70), final_tip_height={obs['final_tip_height']}, elapsed={obs['elapsed_seconds']}")
    sc = subprocess.run([sys.executable, "-B", f"{TR}/run_traces_regtest.py", "--self-check"], cwd=ROOT, env=ENV, capture_output=True, text=True)
    print(f"pristine `run_traces_regtest.py --self-check` exit={sc.returncode}: {sc.stdout.strip()[:150]}")
    if stale and sc.returncode == 0:
        print("=> LIVE AT HEAD: the shipped '70 live verdicts' were produced by different tool bytes than the ones in this tree, and the CI self-check is green.")

    print("\n=== B. Who reads the evidence? ===")
    needles = ("observed-traces.json", "observed-result.json", "SHA256SUMS", "sha256sum", "shasum")
    readers = []
    for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
        in_notes = False
        for i, line in enumerate(wf.read_text().splitlines(), 1):
            if "--notes" in line:
                in_notes = True  # everything below is the release-notes heredoc (prose, not a command)
            if any(n in line for n in needles):
                kind = "release-notes prose" if in_notes else "COMMAND"
                print(f"  {wf.name}:{i} [{kind}] {line.strip()[:110]}")
                if not in_notes:
                    readers.append(f"{wf.name}:{i}")
    for py in sorted((ROOT / "tools").glob("*.py")) + [ROOT / TR / "run_traces_regtest.py", ROOT / P2A / "p2a_peer.py"]:
        for i, line in enumerate(py.read_text().splitlines(), 1):
            if any(n in line for n in needles[:3]) and re.search(r"read_text|read_bytes|open\(|json\.load", line):
                readers.append(f"{py.relative_to(ROOT)}:{i}")
                print(f"  reader: {py.relative_to(ROOT)}:{i} {line.strip()[:110]}")
    print(f"workflow commands / tool code that READ the evidence files or verify SHA256SUMS: {len(readers)}")
    ok &= len(readers) == 0

    print("\n=== C. Tamper with the evidence in a temp copy; run the ci.yml `validate` gate ===")
    tmp = Path(tempfile.mkdtemp(prefix="poc-ci-regtest-"))
    try:
        repo = tmp / "repo"
        shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp", "audit-artifacts", ".claude"))
        op = repo / TR / "observed-traces.json"
        d = json.loads(op.read_text())
        before = d["trace_01_mail_read_executor_ref_offline_revoke"]["verdicts"]["mempool_revocation"]
        d["trace_01_mail_read_executor_ref_offline_revoke"]["verdicts"]["mempool_revocation"] = {"outcome": "executed", "verdict": "ADMIT"}
        del d["trace_08_draft16_csv65535_cred0x14_sets_fido2_spv"]
        d["final_tip_height"] = 999999
        d["artifact_sha256"] = {k: "0" * 64 for k in d["artifact_sha256"]}
        op.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n")
        p2 = repo / P2A / "observed-result.json"
        p2.write_text(json.dumps({"forged": True}) + "\n")
        print(f"tampered: trace_01 mempool_revocation {before} -> ADMIT; trace_08 deleted; final_tip_height=999999; all artifact_sha256 zeroed; p2a observed-result.json replaced")
        print(f"verdict leaves now: {count_verdicts(d)}")

        ci_text = (ROOT / ".github/workflows/ci.yml").read_text()
        gate = [
            ("python3 tools/speclint.py --require-jsonschema", ["tools/speclint.py", "--require-jsonschema"]),
            ("python3 tools/nc_rpc_adapter.py", ["tools/nc_rpc_adapter.py"]),
            ("python3 conformance/traces-regtest/run_traces_regtest.py --self-check", [f"{TR}/run_traces_regtest.py", "--self-check"]),
            ('python3 tools/build_bundle.py --version "${GITHUB_SHA::7}" --check', ["tools/build_bundle.py", "--version", "abc1234", "--check"]),
            ('python3 tools/build_site.py --version "${GITHUB_SHA::7}" --archive-tags none --out /tmp/seallink-site-smoke',
             ["tools/build_site.py", "--version", "abc1234", "--archive-tags", "none", "--out", str(tmp / "site-smoke")]),
        ]
        all_green = True
        for ci_line, argv in gate:
            assert ci_line in ci_text, f"ci.yml no longer contains: {ci_line}"
            r = subprocess.run([sys.executable, "-B", *argv], cwd=repo, env=ENV, capture_output=True, text=True)
            last = (r.stdout + r.stderr).strip().splitlines()[-1][:120] if (r.stdout + r.stderr).strip() else ""
            print(f"  exit={r.returncode}  {ci_line[:78]:78s} | {last}")
            all_green &= r.returncode == 0
        print(f"ci.yml validate-job commands all green on tampered evidence: {all_green}")
        ok &= all_green

        print("\n=== D. SHA256SUMS: only a manual check notices, and it is trivially regenerated ===")
        bad_tr, bad_p2a = check_sums(repo / TR), check_sums(repo / P2A)
        print(f"manual shasum -c equivalent on tampered copy -> mismatches: traces={bad_tr} p2a={bad_p2a}")
        for dirp in (repo / TR, repo / P2A):
            lines = []
            for line in (dirp / "SHA256SUMS").read_text().splitlines():
                name = line.split(None, 1)[1].strip()
                lines.append(f"{sha(dirp / name)}  {name}")
            (dirp / "SHA256SUMS").write_text("\n".join(lines) + "\n")
        bad_after = check_sums(repo / TR) + check_sums(repo / P2A)
        print(f"after attacker regenerates the unsigned SHA256SUMS next to the data -> mismatches: {bad_after}")
        ok &= bool(bad_tr) and bool(bad_p2a) and not bad_after
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
