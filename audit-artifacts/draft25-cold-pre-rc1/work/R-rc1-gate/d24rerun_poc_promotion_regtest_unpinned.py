#!/usr/bin/env python3
"""PoC (slice R, draft.24, LOW): `--promoted-from` "complete byte identity" still leaves regtest evidence/tooling outside
tools/ and outside traces-regtest/SHA256SUMS unpinned.

CONFORMANCE.md §4 (promotion policy): errata outside the 41 files/vectors MAY land "only if normative_content_sha256,
vectors_tree_sha256, canonical_ndjson_sha256, and live regtest evidence remain byte-identical"; the published release
notes (release.yml:407) call `conformance/p2a-regtest/` "untouched"; CHANGELOG draft.24 headline: "Complete
--promoted-from Byte Identity". `verify_promoted_from` (tools/verify_rc1_gate.py:871-941) pins only
traces-regtest/SHA256SUMS + its listed files and tracked tools/*.py.

Scenario: v1.0.0 = label-only promotion of a synthetic v1.0.0-rc1, plus
  E1 conformance/p2a-regtest/observed-result.json edited and its p2a SHA256SUMS line updated (P2A regtest evidence);
  E2 conformance/traces-regtest/run_traces_regtest.py edited so that its --self-check no longer pins the runner itself.
Checks: trusted gate `--promoted-from` (full gate, fresh v1.0.0 attestations, RC manifest re-verified) and the tree's
own `run_traces_regtest.py --self-check`. Optional `--with-speclint` adds the trusted speclint leg (~5-10 min).
CONFIRMED if every executed leg passes on the edited tree while a control (1-byte flip in tools/seallink_ref.py) fails.

Run from the repo root: /tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python -P -s \\
    audit-artifacts/draft25-cold-pre-rc1/work/R-rc1-gate/d24rerun_poc_promotion_regtest_unpinned.py [--with-speclint]
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib25 as L  # noqa: E402

WORK = Path(os.environ.get("RC1GATE_POC_WORK", "/tmp/claude-1001/s/813929563205/scratchpad/R/d24rerun-poc-regtest"))
RTR = "conformance/traces-regtest/run_traces_regtest.py"


def neuter_runner(s: str) -> str:
    a1 = "        exp_art = _collect_artifact_hashes()\n"
    a2 = "        exp_cart = _collect_artifact_content_hashes(cur_tag)\n"
    assert s.count(a1) == 1 and s.count(a2) == 1
    s = s.replace(a1, a1 + f"        exp_art[{RTR!r}] = obs_doc['artifact_sha256'][{RTR!r}]\n", 1)
    return s.replace(a2, a2 + f"        exp_cart[{RTR!r}] = obs_doc['artifact_content_sha256'][{RTR!r}]\n", 1)


def main() -> int:
    with_speclint = "--with-speclint" in sys.argv
    try:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        clone = L.ensure_clone(WORK)
        G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
        K = WORK / "keys"
        L.gen_keys(K, ["go", "rust", "release"])
        rc_root, _ = L.make_tree(WORK, clone, "rc-v1.0.0-rc1", L.AUDITED_COMMIT, L.BASE_TAG, "v1.0.0-rc1", G, extras=True, regtest=True)
        root, _ = L.make_tree(WORK, rc_root, "final-v1.0.0", L.git(rc_root, "rev-parse", "HEAD"), "v1.0.0-rc1", "v1.0.0", G, extras=False, regtest=False)
        nd = L.canonical_ndjson(WORK)
        rt = L.stage_runner(WORK, clone, "rt", rel_signers_text=f'release-dryrun@seallink.invalid namespaces="git" {L.pub(K, "release")}\n')
        H = L.honest_signers(K)
        rc_dg = L.digests(G, rc_root, "v1.0.0-rc1")
        (rc_root / "conformance/independent-verification.json").write_text(
            json.dumps(L.build_manifest(K, "v1.0.0-rc1", rc_dg, L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")

        def gate() -> tuple[int, str]:
            man = L.build_manifest(K, "v1.0.0", L.digests(G, root, "v1.0.0"), L.CANON_SHA, L.CANON_ROWS)
            return L.gate_cli(rt, root, "v1.0.0", nd, manifest=man, imp_signers=H,
                              extra=["--promoted-from", str(rc_root), "--promoted-from-tag", "v1.0.0-rc1"])
        base_g = gate()
        print(f"baseline v1.0.0 (verbatim promotion): gate exit={base_g[0]} :: {L.last_line(base_g[1])[:160]}")
        # control: 1-byte flip in a tools/*.py must fail closed
        sp = root / "tools/seallink_ref.py"
        sp0 = sp.read_bytes()
        sp.write_bytes(sp0 + b"# x\n")
        ctl = gate()
        sp.write_bytes(sp0)
        print(f"control tools/seallink_ref.py +1 line: gate exit={ctl[0]} :: {L.last_line(ctl[1])[:160]}")
        # E1 p2a evidence edit + SHA256SUMS update
        pr, ps = root / "conformance/p2a-regtest/observed-result.json", root / "conformance/p2a-regtest/SHA256SUMS"
        doc = json.loads(pr.read_text(encoding="utf-8"))
        doc["dry_run_note"] = "P2A regtest evidence edited after the RC"
        nb = (json.dumps(doc, indent=2) + "\n").encode()
        pr.write_bytes(nb)
        ps.write_text("\n".join(f"{L.sha(nb)}  observed-result.json" if ln.endswith("observed-result.json") else ln
                                for ln in ps.read_text().splitlines()) + "\n")
        # E2 self-exempting regtest runner
        q = root / RTR
        q.write_text(neuter_runner(q.read_text(encoding="utf-8")), encoding="utf-8")
        p2a_sum = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=root / "conformance/p2a-regtest", capture_output=True, text=True)
        diff = L.git(root, "status", "--porcelain")
        print("edited files vs RC-identical v1.0.0:\n  " + diff.replace("\n", "\n  "))
        g = gate()
        sc = L.self_check(root)
        print(f"leg3 trusted verify_rc1_gate --promoted-from: exit={g[0]} :: {L.last_line(g[1])[:160]}")
        print(f"leg2 run_traces_regtest.py --self-check (tag copy): exit={sc[0]} :: {L.last_line(sc[1])[:160]}")
        print(f"p2a sha256sum -c: exit={p2a_sum.returncode}")
        legs_ok = g[0] == 0 and sc[0] == 0
        if with_speclint:
            env = dict(os.environ, SEALLINK_ROOT=str(root))
            outp = WORK / "speclint.ndjson"
            p = subprocess.run([L.PY, "-I", str(clone / "tools/speclint.py"), "--strict", "--require-jsonschema", "--emit-ndjson", str(outp)],
                               cwd=str(root), env=env, capture_output=True, text=True, timeout=7200)
            same = outp.exists() and L.sha(outp.read_bytes()) == L.CANON_SHA
            print(f"leg1 trusted speclint: exit={p.returncode} ndjson==canonical={same} :: {L.last_line(p.stdout + p.stderr)[:160]}")
            legs_ok = legs_ok and p.returncode == 0
        if base_g[0] == 0 and ctl[0] != 0 and legs_ok:
            print("RESULT: CONFIRMED -- v1.0.0 ships edited P2A regtest evidence and a self-exempting regtest runner while the "
                  f"{'three' if with_speclint else 'gate and --self-check'} promotion check(s) pass (tools/*.py control fails closed)")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- baseline={base_g[0]} control={ctl[0]} legs_ok={legs_ok}")
        return 1
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
