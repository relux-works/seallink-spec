#!/usr/bin/env python3
"""PoC (slice R, draft.23): the RC -> Final "triple check" (speclint --strict --require-jsonschema, run_traces_regtest.py
--self-check, verify_rc1_gate.py --promoted-from) pins only 4 Python files (artifact_sha256: run_traces_regtest.py,
seallink_ref.py, seallink_verifier.py, nc_rpc_adapter.py). The Python code that COMPUTES or JUDGES the release evidence -
tools/speclint.py (canonical NDJSON), build_security_suite.py, build_refusal_matrix.py, gen_vectors.py and the gate itself
tools/verify_rc1_gate.py - can change between the RC and v1.0.0 without any of the three checks noticing, although
CHANGELOG D23-FIX-15 claims the dual digests pass the release gates "while strictly forbidding Python script edits".
CONFORMANCE.md:70 only promises raw artifact_sha256 on "all 4 Python scripts" and allows "CI maintenance".

Each tool gets a semantically inert 1-byte flip inside a '#' comment in the promoted v1.0.0 tree; control: the same flip in
each artifact_sha256 script is caught by --self-check. With --with-speclint, the tree's own speclint also runs once on the
tree carrying all 5 tool flips (heavy).

Run from the repo root with the venv python. Final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402

WORK = Path(os.environ.get("POC_WORK", "/tmp/claude-1001/s/276296953222/scratchpad/R/poc-tools"))
TOOLS = ("tools/speclint.py", "tools/verify_rc1_gate.py", "tools/build_security_suite.py", "tools/build_refusal_matrix.py", "tools/gen_vectors.py")


def comment_flip(b: bytes) -> tuple[bytes, int]:
    lines = b.split(b"\n")
    off = 0
    for i, ln in enumerate(lines):
        s = ln.lstrip()
        if i > 40 and s.startswith(b"# ") and len(s) > 8:
            j = off + (len(ln) - len(s)) + 4
            nb = bytearray(b)
            nb[j] ^= 0x20 if (0x61 <= nb[j] <= 0x7A or 0x41 <= nb[j] <= 0x5A) else 0x01
            return bytes(nb), j
        off += len(ln) + 1
    raise RuntimeError("no comment")


def main() -> int:
    with_speclint = "--with-speclint" in sys.argv
    clone = L.shared_clone()
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    pair = L.release_pair(WORK, G)
    rc_root, fin, rc_tag, fin_tag = pair["rc_root"], pair["final_root"], pair["rc_tag"], pair["final_tag"]
    nd = L.canonical_ndjson(WORK)
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    kd = WORK / "keys"
    L.gen_keys(kd, ["go", "rust", "release"])
    H = L.honest_signers(kd)
    rel_text = f'release-dryrun@seallink.invalid namespaces="git" {L.pub(kd, "release")}\n'
    rc_man = L.build_manifest(kd, rc_tag, L.digests(G, rc_root, rc_tag), nsha, ntot)
    (rc_root / "conformance" / "independent-verification.json").write_text(json.dumps(rc_man, indent=2) + "\n")
    fin_man = L.build_manifest(kd, fin_tag, L.digests(G, fin, fin_tag), nsha, ntot)
    trt = WORK / "h" / "rt-tree-gate"
    trt.mkdir(parents=True, exist_ok=True)
    (trt / "ALLOWED_SIGNERS").write_text(rel_text)

    def checks(label):
        shutil.copyfile(fin / "tools" / "verify_rc1_gate.py", trt / "verify_rc1_gate.py")   # the promoted tree's OWN gate
        g = L.gate_cli(trt, fin, fin_tag, nd, manifest=fin_man, imp_signers=H, extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])
        s = L.self_check(fin)
        print(f"{label:52s} gate={g[0]} self-check={s[0]} :: {L.last_line(g[1])[:60]} | {L.last_line(s[1])[:60]}")
        return g[0], s[0]
    res = {"baseline": checks("baseline")}
    for rel in L.ARTIFACT_PY + TOOLS:
        p = fin / rel
        orig = p.read_bytes()
        nb, j = comment_flip(orig)
        p.write_bytes(nb)
        try:
            res[rel] = checks(f"comment flip @{j} in {rel}")
        finally:
            p.write_bytes(orig)
    sl = None
    if with_speclint:
        origs = {}
        for rel in TOOLS:
            origs[rel] = (fin / rel).read_bytes()
            (fin / rel).write_bytes(comment_flip(origs[rel])[0])
        try:
            p = L.run([L.PY, "-I", "tools/speclint.py", "--strict", "--require-jsonschema"], cwd=fin, check=False, timeout=7200)
            out = (p.stdout + p.stderr).decode(errors="replace")
            sl = p.returncode
            print(f"{'speclint --strict --require-jsonschema (all 5 tool flips)':52s} exit={sl} :: {L.last_line(out)[:140]}")
        finally:
            for rel, b in origs.items():
                (fin / rel).write_bytes(b)
    print(json.dumps({k: {"gate": v[0], "self_check": v[1]} for k, v in res.items()}))
    art_caught = all(res[r][1] != 0 for r in L.ARTIFACT_PY)
    tools_uncaught = all(res[r] == (0, 0) for r in TOOLS) and res["baseline"] == (0, 0)
    if art_caught and tools_uncaught and (sl in (None, 0)):
        print("RESULT: CONFIRMED -- 1-byte edits of speclint.py, verify_rc1_gate.py, build_security_suite.py, build_refusal_matrix.py and "
              "gen_vectors.py in the promoted v1.0.0 pass --promoted-from and --self-check" + (" and speclint" if sl == 0 else "")
              + "; only the 4 artifact_sha256 scripts are caught (by --self-check)")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- art_caught={art_caught} tools_uncaught={tools_uncaught} speclint={sl}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
