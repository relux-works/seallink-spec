#!/usr/bin/env python3
"""poc_chainview_abi_semantics.py - RUN-07: conformance/schemas/chainview.schema.json members whose meaning (or
precedence over an overlapping member) is defined only by the reference, yet published verdicts depend on them.

  (1) ChainViewPrevInput.witness_policy - named in no spec/profile/RUNNERS text; drives SL-LDGR-007 owner-authorship
      (tools/seallink_verifier.py `_owner_authorship_status`: compile(witness_policy) == compile(prev owner_policy),
      `unknown_unspent_spk` -> "unavailable"). Count cases + verdicts that change when it is dropped.
  (2) ChainViewSnapshot.manifests - a chain-side manifest store; the reference consults presented manifests by hash,
      then by NAME, then chain.manifests[hash]; no prose defines the member or the precedence.
  (3) ChainViewLineage.expired / expires_at_height and ChainViewTx.mempool - admitted by the closed schema, never read
      by the reference, no normative meaning; vector d20-fix11-0x0b-log-seal-survives-name-expired-refuse encodes
      "issuer name expired" only as `expired: true` while the SPEC-02 liveness rule (H < h + D) and the reference treat
      the name as live.

Usage: python3 -B poc_chainview_abi_semantics.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import copy
import glob
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root; pass --repo")


def chains(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "chain" and isinstance(v, dict):
                yield path + (k,), v
            else:
                yield from chains(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from chains(v, path + (i,))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_refusal_matrix as rm  # noqa: E402
    import build_security_suite as sec  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    prose = "".join(Path(p).read_text(encoding="utf-8") for p in sorted(glob.glob(str(repo / "spec" / "*.md")) + glob.glob(str(repo / "profiles" / "*.md")) + [str(repo / "vectors" / "RUNNERS.md")]))
    word = lambda k: re.search(r"(?<![A-Za-z0-9_])" + re.escape(k) + r"(?![A-Za-z0-9_])", prose) is not None  # noqa: E731
    ver = (repo / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
    for k in ("witness_policy", "expires_at_height", "expired", "mempool", "in_mempool"):
        reads = len(re.findall(r"""(get\(\s*["']%s["']|\[["']%s["']\])""" % (k, k), ver))
        print(f"member {k:18s} named in spec/profiles/RUNNERS: {word(k)!s:5s}  read by reference (get/[]): {reads}")
    vl = ver.splitlines()
    n_m = next(i for i, l in enumerate(vl, 1) if 'man = chain.raw.get("manifests", {}).get(target_h)' in l)
    print(f"tools/seallink_verifier.py:{n_m - 4}-{n_m}: " + " | ".join(x.strip() for x in vl[n_m - 5:n_m]))

    def run(kind, case):
        c = case
        if c.get("module") == "core" and "enabled_modules" not in c["inputs"]:
            c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
        try:
            if kind == "matrix":
                got = rm.execute_matrix_case(c, require_jsonschema=True)
                return ("REFUSE" if got else "ADMIT", got)
            return sec.execute_security_case(c, require_jsonschema=True)
        except Exception as exc:  # noqa: BLE001
            return ("EXC", type(exc).__name__)

    def strip_wp(ch):
        n = 0
        for lin in (ch.get("names") or {}).values():
            for u in (lin.get("updates") or []) if isinstance(lin, dict) else []:
                if isinstance(u, dict) and isinstance(u.get("prev_input"), dict) and "witness_policy" in u["prev_input"]:
                    del u["prev_input"]["witness_policy"]
                    n += 1
        return n

    def strip_man(ch):
        return 1 if ch.pop("manifests", None) is not None else 0

    stats = {"wp": [0, 0, []], "man": [0, 0, []]}
    for kind, fn in (("matrix", "refusal-coverage-matrix.json"), ("security", "security-conformance.json")):
        for case in json.loads((repo / "vectors" / fn).read_text(encoding="utf-8"))["cases"]:
            exp = (case.get("expected_verdict", "REFUSE"), case.get("expected_refusal"))
            for key, fn_strip in (("wp", strip_wp), ("man", strip_man)):
                c2 = copy.deepcopy(case)
                touched = sum(fn_strip(ch) for _, ch in chains(c2["inputs"]))
                if not touched:
                    continue
                stats[key][0] += 1
                if run(kind, c2) != exp:
                    stats[key][1] += 1
                    stats[key][2].append(case.get("id") or case["code"])
    print(f"\n(1) cases populating ChainViewPrevInput.witness_policy: {stats['wp'][0]}; verdicts that change when it is dropped: {stats['wp'][1]} e.g. {stats['wp'][2][:3]}")
    print(f"(2) cases populating ChainViewSnapshot.manifests: {stats['man'][0]}; verdicts that change when it is dropped: {stats['man'][1]} e.g. {stats['man'][2][:3]}")

    sc = {c["id"]: c for c in json.loads((repo / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]}
    c = sc["d20-fix11-0x0b-log-seal-survives-name-expired-refuse"]
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/d20-dec1-op"]
    last_h = lin["updates"][-1]["confirmed_height"]
    rec, err = sv.Tier1Verifier().resolve_name("id/d20-dec1-op", sv.ChainView(ch))
    c2 = copy.deepcopy(c)
    c2["inputs"]["chain"]["names"]["id/d20-dec1-op"]["expired"] = False
    print(f"\n(3) d20-fix11-0x0b-log-seal-survives-name-expired-refuse: note={c['note'][:110]!r}")
    print(f"    snapshot expired={lin.get('expired')}, last update h={last_h}, tip={ch['tip_height']} -> SPEC-02 'live iff H < h + D' (D=36000): "
          f"{ch['tip_height'] < last_h + 36000}; reference resolve_name error={err}; verdict with expired=false: {run('security', c2)} (expected {c['expected_refusal']})")

    ok = (not word("witness_policy")) and stats["wp"][1] > 0 and err is None and lin.get("expired") is True
    if ok:
        print(f"\nCONFIRMED: ChainView ABI members decide published verdicts without normative meaning: dropping the prose-less "
              f"`witness_policy` changes {stats['wp'][1]} verdicts, `snapshot.manifests` {stats['man'][1]}; `expired` is ignored "
              "by the reference, so the D20-FIX-11 'name expired' vector actually runs against a live name.")
        return 0
    print("\nNOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
