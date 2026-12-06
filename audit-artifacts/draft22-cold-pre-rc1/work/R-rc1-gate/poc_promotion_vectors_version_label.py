#!/usr/bin/env python3
"""PoC R-08: the zero-diff promotion contract (CONFORMANCE.md:70: v1.0.0 updates ONLY the release labels of the 41
normative files, with identical vectors_tree_sha256 and live_traces_sha256) conflicts with the release labels that
vectors/*.json and the regtest evidence carry.
 - all 9 vectors/*.json have a top-level "version": "1.0.0-draft.22", written by tools/gen_vectors.py:35 VERSION, and
   release.yml:121-127 regenerates the vectors and requires a zero git diff;
 - conformance/traces-regtest/observed-traces.json has "spec_version": "1.0.0-draft.22", and
   run_traces_regtest.py:6581 --self-check (release.yml:134) asserts that exact value.
The gate does not normalize these labels, so on a throw-away rc1 -> v1.0.0 pair, relabelling ONE suite's "version" to 1.0.0
makes `--promotion-only --promoted-from <rc1>` fail. A promotable v1.0.0 therefore has to ship vectors and regtest
evidence labelled with the rc version.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402


def main() -> int:
    work = L.DEFAULT_WORK / "poc" / "veclabel"
    if work.exists():
        shutil.rmtree(work)
    clone = L.ensure_clone(work)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    labels = {}
    for p in sorted((clone / "vectors").glob("*.json")):
        m = re.findall(rb'"version":\s*"(1\.0\.0-draft\.22)"', p.read_bytes())
        labels[p.name] = len(m)
    obs = json.loads((clone / L.OBS_REL).read_text())
    gen = re.search(r'^VERSION = "([^"]+)"', (clone / "tools/gen_vectors.py").read_text(), re.M).group(1)
    selfcheck = 'assert obs_doc.get("spec_version") == "1.0.0-draft.22"' in (clone / "conformance/traces-regtest/run_traces_regtest.py").read_text()
    print(f"vectors with a \"version\": \"1.0.0-draft.22\" label: {sum(1 for v in labels.values() if v)}/9 {labels}")
    print(f"observed-traces spec_version={obs.get('spec_version')!r}; gen_vectors VERSION={gen!r}; run_traces_regtest self-check pins it: {selfcheck}")
    rc_root, _ = L.make_tree(work, clone, "rc1", "v1.0.0-rc1", G)
    root, _ = L.make_tree(work, clone, "final", "v1.0.0", G)
    rt = L.stage_runner(work, clone)

    def promo():
        p = L.run([L.PY, "-I", rt / "verify_rc1_gate.py", "--tag", "v1.0.0", "--root", ".", "--promotion-only", "--promoted-from", rc_root],
                  cwd=root, check=False)
        return p.returncode, L.last_line((p.stdout + p.stderr).decode())
    a = promo()
    vp = root / "vectors" / "wire-jcs-and-hashes.json"
    vp.write_bytes(vp.read_bytes().replace(b'"version": "1.0.0-draft.22"', b'"version": "1.0.0"', 1))
    b = promo()
    print(f"labels-only promotion: exit={a[0]} :: {a[1][:110]}")
    print(f"+ vectors 'version' relabelled to 1.0.0: exit={b[0]} :: {b[1][:110]}")
    ok = all(v == 1 for v in labels.values()) and len(labels) == 9 and obs.get("spec_version") == "1.0.0-draft.22" and selfcheck \
        and a[0] == 0 and b[0] != 0 and "vectors_tree_sha256" in b[1]
    if ok:
        print("RESULT: CONFIRMED -- vectors/traces carry un-normalized release labels; relabelling them for v1.0.0 breaks --promoted-from, "
              "so a promotable v1.0.0 must ship rc-labelled vectors/evidence")
        return 0
    print("RESULT: NOT-CONFIRMED -- " + json.dumps({"labels": labels, "a": a[0], "b": b[0]}))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
