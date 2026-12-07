#!/usr/bin/env python3
"""PoC (slice R, draft.23): CONFORMANCE.md §4 requires conformance/traces-regtest/SHA256SUMS to carry over VERBATIM
byte-identical from the promoted RC to v1.0.0, and regtest evidence to stay byte-identical, but no release check pins
SHA256SUMS or the second evidence file it covers (trace-07-tier2-spv-fixture.json):
  * tools/verify_rc1_gate.py --promoted-from compares 41 normalized normative files, the 9 vectors, observed-traces.json
    and the RC manifest only (:730-796); it never reads SHA256SUMS or the fixture;
  * run_traces_regtest.py --self-check only checks that each SHA256SUMS line matches the file it names (:6634-6643);
  * speclint never reads conformance/traces-regtest/ (grep: no reference in tools/speclint.py, build_security_suite.py,
    build_refusal_matrix.py).
Variants on the promoted v1.0.0 tree (each alone): (T1) trace-07 fixture changed + its SHA256SUMS line updated,
(T2) SHA256SUMS lines reordered, (T3) SHA256SUMS gains a valid extra line, (T4) SHA256SUMS gains a '# comment' line,
(T5 control) fixture changed WITHOUT updating SHA256SUMS. With --with-speclint, speclint --strict --require-jsonschema
also runs once on a tree carrying T1+T3 together (heavy: ~550 MB, minutes).

Run from the repo root with the venv python. Synthetic keys only. Final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402

WORK = Path(os.environ.get("POC_WORK", "/tmp/claude-1001/s/276296953222/scratchpad/R/poc-sha256sums"))
FIX = "conformance/traces-regtest/trace-07-tier2-spv-fixture.json"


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
    rt = L.stage_runner(WORK, clone, "rt", rel_signers_text=f'release-dryrun@seallink.invalid namespaces="git" {L.pub(kd, "release")}\n')
    H = L.honest_signers(kd)
    rc_man = L.build_manifest(kd, rc_tag, L.digests(G, rc_root, rc_tag), nsha, ntot)
    (rc_root / "conformance" / "independent-verification.json").write_text(json.dumps(rc_man, indent=2) + "\n")
    fin_man = L.build_manifest(kd, fin_tag, L.digests(G, fin, fin_tag), nsha, ntot)

    def checks(label: str) -> dict:
        g = L.gate_cli(rt, fin, fin_tag, nd, manifest=fin_man, imp_signers=H, extra=["--promoted-from", str(rc_root), "--promoted-from-tag", rc_tag])
        s = L.self_check(fin)
        print(f"{label:58s} gate --promoted-from exit={g[0]} | --self-check exit={s[0]} :: {L.last_line(g[1])[:70]} | {L.last_line(s[1])[:70]}")
        return {"gate": g[0], "self_check": s[0]}

    sums_p, fix_p = fin / L.SUMS_REL, fin / FIX
    sums0, fix0 = sums_p.read_bytes(), fix_p.read_bytes()
    assert sums0 == (rc_root / L.SUMS_REL).read_bytes() and fix0 == (rc_root / FIX).read_bytes()
    res = {"baseline": checks("baseline (verbatim promotion)")}
    fdoc = json.loads(fix0)
    fdoc["dry_run_note"] = "trace-07 SPV evidence edited after the RC"            # any evidence edit
    fix1 = (json.dumps(fdoc, indent=2, sort_keys=True) + "\n").encode()

    def write_sums(lines: list[str]) -> None:
        sums_p.write_text("\n".join(lines) + "\n")
    lines0 = sums0.decode().splitlines()
    try:
        fix_p.write_bytes(fix1)
        write_sums([f"{L.sha(fix1)}  trace-07-tier2-spv-fixture.json" if ln.endswith("trace-07-tier2-spv-fixture.json") else ln for ln in lines0])
        res["T1"] = checks("T1 fixture edited + its SHA256SUMS line updated")
        fix_p.write_bytes(fix0)
        write_sums(list(reversed(lines0)))
        res["T2"] = checks("T2 SHA256SUMS lines reordered")
        write_sums(lines0 + [f"{L.sha((fin / 'conformance/traces-regtest/README.md').read_bytes())}  README.md"])
        res["T3"] = checks("T3 SHA256SUMS + valid extra line (README.md)")
        write_sums(["# regtest evidence digests"] + lines0)
        res["T4"] = checks("T4 SHA256SUMS + '# comment' line")
        sums_p.write_bytes(sums0)
        fix_p.write_bytes(fix1)
        res["T5"] = checks("T5 control: fixture edited, SHA256SUMS untouched")
        if with_speclint:
            write_sums([f"{L.sha(fix1)}  trace-07-tier2-spv-fixture.json" if ln.endswith("trace-07-tier2-spv-fixture.json") else ln
                        for ln in lines0] + [f"{L.sha((fin / 'conformance/traces-regtest/README.md').read_bytes())}  README.md"])
            p = L.run([L.PY, "-I", "tools/speclint.py", "--strict", "--require-jsonschema"], cwd=fin, check=False, timeout=7200)
            out = (p.stdout + p.stderr).decode(errors="replace")
            print(f"{'speclint --strict --require-jsonschema on T1+T3 tree':58s} exit={p.returncode} :: {L.last_line(out)[:150]}")
            res["speclint_T1_T3"] = p.returncode
    finally:
        sums_p.write_bytes(sums0)
        fix_p.write_bytes(fix0)
    passed = all(res[k] == {"gate": 0, "self_check": 0} for k in ("baseline", "T1", "T2", "T3"))
    ctl = res["T5"]["self_check"] != 0 and res["T5"]["gate"] == 0
    sl_ok = (not with_speclint) or res.get("speclint_T1_T3") == 0
    print(json.dumps(res))
    if passed and ctl and sl_ok:
        print("RESULT: CONFIRMED -- promoted v1.0.0 with an edited trace-07 SPV fixture (+ matching SHA256SUMS line), reordered or "
              "extended SHA256SUMS passes verify_rc1_gate --promoted-from and run_traces_regtest --self-check"
              + (" and speclint" if with_speclint else "") + "; SHA256SUMS bytes are never compared RC->Final")
        return 0
    print("RESULT: NOT-CONFIRMED -- see table above")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
