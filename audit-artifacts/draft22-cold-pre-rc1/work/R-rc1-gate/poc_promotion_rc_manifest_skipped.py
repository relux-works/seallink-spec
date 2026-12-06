#!/usr/bin/env python3
"""PoC R-05: `--promoted-from` proves less than CONFORMANCE.md:70 claims, and CI never runs it.

CONFORMANCE.md:70 says verify_rc1_gate.py --promoted-from <rc_root> "mechanically proves zero diff ... plus identical
normative_content_sha256, vectors_tree_sha256, canonical_ndjson_sha256, and live_traces_sha256".
verify_promoted_from() (verify_rc1_gate.py:348-363) only compares canonical_ndjson_sha256/total_cases against the RC
manifest `if rc_mp.is_file() and not rc_mp.is_symlink()`, and only when it is a JSON object with a list of entries. Otherwise
the comparison is skipped silently and the RC attestations are never re-verified.
On throw-away v1.0.0-rc1 / v1.0.0 clones (labels-only diff), with a valid fresh v1.0.0 manifest:
  control) RC manifest whose go canonical_ndjson_sha256 differs from the live NDJSON -> FAIL (check works)
  a) the SAME wrong RC manifest, provided as a symlink -> PASS
  b) RC root without any manifest -> PASS
  c) --promoted-from the never-qualified v1.0.0-draft.22 root -> PASS ("promotion verified" from a draft)
  d) release.yml / deploy-site.yml never pass --promoted-from, so a v1.0.0 tree with a 1-byte normative change vs rc1
     passes the CI-style invocation, given fresh attestations
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402


def main() -> int:
    work = L.DEFAULT_WORK / "poc" / "promotion"
    if work.exists():
        shutil.rmtree(work)
    clone = L.ensure_clone(work)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    K = work / "keys"
    L.gen_keys(K, ["go", "rust"])
    nd = L.canonical_ndjson(work)
    rc_root, _ = L.make_tree(work, clone, "rc1", "v1.0.0-rc1", G)
    root, _ = L.make_tree(work, clone, "final", "v1.0.0", G)
    draft, _ = L.make_tree(work, clone, "draft22", L.BASE_TAG, G)
    rt = L.stage_runner(work, clone)
    H = L.honest_signers(K)
    rc_man = L.build_manifest(K, "v1.0.0-rc1", L.digests(G, rc_root, "v1.0.0-rc1"), L.CANON_SHA, L.CANON_ROWS)
    bad = json.loads(json.dumps(rc_man))
    bad["implementations"][0]["canonical_ndjson_sha256"] = "0" * 64
    fin_man = L.build_manifest(K, "v1.0.0", L.digests(G, root, "v1.0.0"), L.CANON_SHA, L.CANON_ROWS)
    rc_mp = rc_root / "conformance" / "independent-verification.json"

    def gate(rcdir, man=fin_man):
        rc, out = L.gate_cli(rt, root, "v1.0.0", nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rcdir)])
        return rc, L.last_line(out)
    res = {}
    rc_mp.write_text(json.dumps(bad))
    res["control_wrong_rc_manifest"] = gate(rc_root)
    rc_mp.unlink()
    tgt = work / "rc-manifest.json"
    tgt.write_text(json.dumps(bad))
    rc_mp.symlink_to(tgt)
    res["a_wrong_rc_manifest_as_symlink"] = gate(rc_root)
    rc_mp.unlink()
    res["b_no_rc_manifest"] = gate(rc_root)
    res["c_promoted_from_draft_root"] = gate(draft)
    # d) CI never passes --promoted-from
    wf_hits = {p: ("--promoted-from" in (clone / p).read_text()) for p in (".github/workflows/release.yml", ".github/workflows/deploy-site.yml")}
    sp = root / "spec" / "SPEC-02-ledger-and-names.md"
    orig = sp.read_bytes()
    sp.write_bytes(orig.replace(b" MUST ", b" SHOULD ", 1))
    man2 = L.build_manifest(K, "v1.0.0", L.digests(G, root, "v1.0.0"), L.CANON_SHA, L.CANON_ROWS)
    rc_mp.write_text(json.dumps(rc_man))
    rc_ci, out_ci = L.gate_cli(rt, root, "v1.0.0", nd, manifest=man2, imp_signers=H)
    res["d_ci_invocation_normative_change"] = (rc_ci, L.last_line(out_ci))
    res["d_with_promoted_from"] = gate(rc_root, man2)
    sp.write_bytes(orig)
    for k, (rc, msg) in res.items():
        print(f"{k:36s} exit={rc} :: {msg[:140]}")
    print(f"workflows passing --promoted-from: {wf_hits}")
    ok = (res["control_wrong_rc_manifest"][0] != 0 and res["a_wrong_rc_manifest_as_symlink"][0] == 0 and res["b_no_rc_manifest"][0] == 0
          and res["c_promoted_from_draft_root"][0] == 0 and not any(wf_hits.values())
          and res["d_ci_invocation_normative_change"][0] == 0 and res["d_with_promoted_from"][0] != 0)
    if ok:
        print("RESULT: CONFIRMED -- RC-manifest parity checks are skipped for a symlinked/absent RC manifest and for a draft root; "
              "neither workflow invokes --promoted-from, so a v1.0.0 with a normative change vs rc1 passes the CI gate")
        return 0
    print("RESULT: NOT-CONFIRMED -- " + json.dumps({k: v[0] for k, v in res.items()}))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
