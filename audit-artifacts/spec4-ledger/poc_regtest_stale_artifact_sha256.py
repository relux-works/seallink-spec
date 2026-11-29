#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
observed-traces.json was produced by a different tools/seallink_ref.py than the one shipped in the release.

Claim under test
  * conformance/traces-regtest/README.md:14  "... pure-Python ... signing paired with repository `tools/seallink_ref.py`,
                                              `tools/seallink_verifier.py`, and `tools/nc_rpc_adapter.py`"
  * conformance/traces-regtest/README.md:39  "... from our reference run are recorded in observed-traces.json ... and
                                              integrity-pinned in SHA256SUMS"
  * run_traces_regtest.py:123-135            `_collect_artifact_hashes()` - "Record exact SHA-256 digests of reference tools and
                                              schemas for provenance in observed-traces.json"
Reality shown here
  * observed-traces.json -> artifact_sha256["tools/seallink_ref.py"] does not equal sha256(tools/seallink_ref.py) of this
    checkout (the tree tagged v1.0.0-draft.16). The run was recorded in commit 3c71ad1; the next commit (5a33f31, HEAD)
    edited tools/seallink_ref.py (p256_sign_low_s, _fido2_origin_matches_rp_id - both on the code path of the recorded
    Trace 08 `fido2_*` verdicts) and the live run was not repeated. SHA256SUMS does not cover tools/, and no gate compares
    artifact_sha256 with the tree, so the mismatch is silent.

Read-only: nothing is written except to stdout. `git` (read-only `log` / `show`) is used only for corroboration and is
optional. Exit status: 0 iff the stale provenance reproduces.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TR = ROOT / "conformance" / "traces-regtest"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def git(*args: str) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else None


def git_blob_sha256(rev: str, rel: str) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(ROOT), "show", f"{rev}:{rel}"], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return hashlib.sha256(p.stdout).hexdigest() if p.returncode == 0 else None


def main() -> int:
    print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.\n")
    obs = json.loads((TR / "observed-traces.json").read_text(encoding="utf-8"))
    rec = obs["artifact_sha256"]

    print("== 1. artifact_sha256 recorded in observed-traces.json vs. the files of this checkout ==")
    stale, fresh = [], []
    for rel, want in sorted(rec.items()):
        p = ROOT / rel
        got = sha(p) if p.is_file() else "MISSING"
        (fresh if got == want else stale).append((rel, want, got))
    print(f"   positive control: {len(fresh)} of {len(rec)} recorded artifacts match the checkout byte-for-byte")
    for rel, want, got in stale:
        print(f"   STALE  {rel}\n          recorded by the live run : {want}\n          shipped in this checkout  : {got}")
    c1 = any(rel == "tools/seallink_ref.py" for rel, _, _ in stale) and len(fresh) >= 1
    print(f"   [{'CONFIRMED' if c1 else 'NOT-REPRODUCED'}] the recorded run did not use the shipped tools/seallink_ref.py\n")

    print("== 2. SHA256SUMS ('integrity-pinned') does not cover the tools the verdicts were computed with ==")
    sums = [ln.split() for ln in (TR / "SHA256SUMS").read_text().splitlines() if ln.strip()]
    names = [n for _, n in sums]
    all_ok = all(sha(TR / n) == h for h, n in sums)
    print(f"   SHA256SUMS entries: {names}; all match: {all_ok}")
    c2 = all_ok and not any("seallink" in n or "nc_rpc" in n for n in names)
    print(f"   [{'CONFIRMED' if c2 else 'NOT-REPRODUCED'}] SHA256SUMS is green although a recorded artifact digest is stale "
          f"(it pins only the three files next to it)\n")

    print("== 3. No gate reads artifact_sha256 ==")
    readers = []
    for rel in ("tools/speclint.py", "tools/build_bundle.py", "tools/build_site.py", "tools/mutation_audit.py", "tools/nc_rpc_adapter.py",
                ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        if "artifact_sha256" in (ROOT / rel).read_text(encoding="utf-8"):
            readers.append(rel)
    runner_src = (TR / "run_traces_regtest.py").read_text(encoding="utf-8")
    uses = [i for i, ln in enumerate(runner_src.splitlines(), 1) if "artifact_sha256" in ln or "_collect_artifact_hashes" in ln]
    print(f"   files other than the runner that mention artifact_sha256: {readers or 'none'}")
    print(f"   runner lines mentioning it (definition + the single write into the report): {uses}")
    c3 = not readers
    print(f"   [{'CONFIRMED' if c3 else 'NOT-REPRODUCED'}] artifact_sha256 is write-only: recorded at run time, never compared afterwards\n")

    print("== 4. Corroboration from history (optional, read-only git) ==")
    ev_commit = (git("log", "-1", "--format=%H %ad %s", "--date=iso-strict", "--", "conformance/traces-regtest/observed-traces.json") or "").strip()
    ref_commit = (git("log", "-1", "--format=%H %ad %s", "--date=iso-strict", "--", "tools/seallink_ref.py") or "").strip()
    if not ev_commit or not ref_commit:
        print("   git history not available here - skipped (sections 1-3 stand on their own)")
    else:
        ev_h, ref_h = ev_commit.split()[0], ref_commit.split()[0]
        print(f"   last commit touching observed-traces.json : {ev_commit[:110]}")
        print(f"   last commit touching tools/seallink_ref.py : {ref_commit[:110]}")
        at_ev = git_blob_sha256(ev_h, "tools/seallink_ref.py")
        print(f"   sha256(tools/seallink_ref.py @ evidence commit) == recorded digest: {at_ev == rec['tools/seallink_ref.py']}")
        newer = git("merge-base", "--is-ancestor", ev_h, ref_h) is not None and ev_h != ref_h
        print(f"   tools/seallink_ref.py was modified AFTER the evidence was recorded: {newer}")
        stat = git("diff", "--stat", ev_h, ref_h, "--", "tools/seallink_ref.py", "tools/seallink_verifier.py", "tools/nc_rpc_adapter.py",
                   "conformance/traces-regtest")
        print("   diff --stat (evidence commit .. last seallink_ref.py commit), evidence-relevant paths:")
        for ln in (stat or "").strip().splitlines():
            print("     " + ln)
        hunks = git("diff", "-U0", ev_h, ref_h, "--", "tools/seallink_ref.py") or ""
        touched = sorted({ln.split("@@")[-1].strip() for ln in hunks.splitlines() if ln.startswith("@@") and "def " in ln})
        print(f"   functions touched by that later edit: {touched}")

    ok = c1 and c2 and c3
    print()
    print("RESULT:", "[CONFIRMED] observed-traces.json pins a tools/seallink_ref.py that is not the shipped one, and no gate notices"
          if ok else "[NOT-REPRODUCED]")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
