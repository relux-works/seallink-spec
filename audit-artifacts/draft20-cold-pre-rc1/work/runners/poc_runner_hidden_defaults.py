#!/usr/bin/env python3
"""poc_runner_hidden_defaults.py - RUN-04: runner defaults that RUNNERS.md states one way while published vectors
require another (so a document-faithful runner fails published cases).

(a) RUNNERS.md §2: `require_writer` default `true` ("Every case ... instantiates a fresh verifier with the following exact
    normative defaults unless overridden"). All 131 `tier2_name_history` cases omit the key; the reference runner uses
    `inp.get("require_writer", False)`. Applying the documented default flips published ADMIT vectors.
(b) RUNNERS.md §2.2 "Zero hidden default journal (D20-FIX-21): omitting inputs.journal passes journal = None verbatim
    ... (refusing JOURNAL_LOST on every entrypoint that mandates a journal — ... bearer_session ...)". The
    `session_lifecycle` runner substitutes a private journal when `journal` is omitted; the published cases that omit
    it expect ADMIT.
(c) `journal_cas_fence`: an ABSENT `external_witness` is replaced by a synthesized witness {pos 0, c(0), token 1}; an
    explicit null means "no witness". RUNNERS.md §4.6 does not distinguish absent from null.
(d) RUNNERS.md §2 risk_class row: Class 1 "for ... all other entrypoints"; the reference uses the action's
    registry/actions.json risk_class for invocations/bearer sessions and Class 2 inside verify_auth_challenge.

Usage: python3 -B poc_runner_hidden_defaults.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import copy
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


def line_of(path: Path, pat: str) -> tuple[int, str]:
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            return n, line[max(0, m.start() - 40): m.end() + 120].strip()
    return 0, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_security_suite as sec  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    runners = repo / "vectors" / "RUNNERS.md"
    bss = repo / "tools" / "build_security_suite.py"
    ver = repo / "tools" / "seallink_verifier.py"
    cases = json.loads((repo / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]

    def run(c):
        if c.get("module") == "core" and "enabled_modules" not in c["inputs"]:
            c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
        try:
            return sec.execute_security_case(c, require_jsonschema=True)
        except Exception as exc:  # noqa: BLE001
            return ("EXC", f"{type(exc).__name__}: {str(exc)[:80]}")

    exp = lambda c: (c["expected_verdict"], c["expected_refusal"])  # noqa: E731
    results = {}

    # (a)
    n1, q1 = line_of(runners, r"Name resolution writer check \| `require_writer` \| `true`")
    n2, q2 = line_of(bss, r'require_writer=inp\.get\("require_writer", False\)')
    t2 = [c for c in cases if c["runner"] == "tier2_name_history"]
    flips = []
    for c in t2:
        assert run(c) == exp(c), c["id"]
        c2 = copy.deepcopy(c)
        c2["inputs"]["require_writer"] = True
        g = run(c2)
        if g != exp(c):
            flips.append((c["id"], exp(c), g))
    print(f"(a) vectors/RUNNERS.md:{n1}: {q1}")
    print(f"    tools/build_security_suite.py:{n2}: {q2}")
    print(f"    tier2_name_history cases: {len(t2)}, omitting require_writer: {sum('require_writer' not in c['inputs'] for c in t2)}; "
          f"published verdicts that change under the documented default: {len(flips)}")
    for f in flips:
        print(f"      {f[0]}: expected {f[1]} -> with require_writer=true {f[2]}")
    results["a"] = len(flips)

    # (b)
    n3, q3 = line_of(runners, r"Zero hidden default journal")
    n4, q4 = line_of(bss, r'FencedJournal\.from_dict\(inp\.get\("journal", \{"journal_id": _h32\("sl-j"\)')
    hidden = [(n, l.strip()[:150]) for n, l in enumerate(bss.read_text(encoding="utf-8").splitlines(), 1)
              if re.search(r'inp\.get\("journal", \{"journal_id": _h32\(', l)]
    sl_cases = [c for c in cases if c["runner"] == "session_lifecycle" and "journal" not in c["inputs"]]
    print(f"\n(b) vectors/RUNNERS.md:{n3}: {q3[:170]}")
    print(f"    tools/build_security_suite.py:{n4}: {q4}")
    print(f"    all hidden default journals in the runner: {[n for n, _ in hidden]} (auth_challenge, auth_upgrade, session_lifecycle, "
          f"multi_step_journal); published cases relying on one: session_lifecycle x{len(sl_cases)}")
    bad = 0
    for c in sl_cases:
        inp = c["inputs"]
        st = inp["steps"][0]
        mods = inp.get("enabled_modules") or (["core", c["module"]] if c["module"] != "core" else ["core"])
        v = sv.Tier1Verifier(enabled_modules=mods, trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))
        try:
            r = v.verify_session_open(st["session_open"], st["bundle"], sv.ChainView(st["chain"]), None, inp["executor_cfg"],
                                      bearer_token=st.get("bearer_token"))
            got = (r.verdict, r.refusal_code)
        except Exception as exc:  # noqa: BLE001
            got = ("EXC", f"{type(exc).__name__}: {str(exc)[:70]}")
        want = (st["want_verdict"], st.get("want_refusal"))
        documented = ("REFUSE", "JOURNAL_LOST")
        bad += documented != want
        print(f"    {c['id']}: case expects {exp(c)}; step-1 wants {want}; documented journal=None -> {documented} "
              f"(reference verify_session_open(journal=None) -> {got})")
    results["b"] = bad

    # (c)
    cas = [c for c in cases if c["runner"] == "journal_cas_fence" and "external_witness" not in c["inputs"]]
    dep = []
    for c in cas:
        c2 = copy.deepcopy(c)
        c2["inputs"]["external_witness"] = None
        g = run(c2)
        if g != exp(c):
            dep.append((c["id"], exp(c), g))
    n5, q5 = line_of(bss, r'"commitment": sl\.journal_commit_init\(jid, net_e, gen_e\)')
    print(f"\n(c) journal_cas_fence cases with external_witness ABSENT: {len(cas)}; tools/build_security_suite.py:{n5} synthesizes a witness")
    for d in dep:
        print(f"    {d[0]}: expected {d[1]}; with absent treated as 'no witness' (null) -> {d[2]}")
    results["c"] = len(dep)

    # (d)
    n6, q6 = line_of(runners, r"Per-entrypoint default: \*\*`2`")
    n7, q7 = line_of(ver, r'obs_err = self\.check_chain_observation\(chain, risk_class=2\)')
    acts = json.loads((repo / "registry" / "actions.json").read_text(encoding="utf-8"))
    acts = acts.get("actions", acts) if isinstance(acts, dict) else acts
    items = acts.items() if isinstance(acts, dict) else [(x.get("action") or x.get("id"), x) for x in acts]
    rc = {k: v.get("risk_class") for k, v in items if isinstance(v, dict)}
    print(f"\n(d) vectors/RUNNERS.md:{n6}: {q6[:230]}")
    print(f"    registry/actions.json risk_class: {rc}")
    print(f"    tools/seallink_verifier.py:{n7} (inside verify_auth_challenge): {q7}")
    orig = sv.Tier1Verifier.check_chain_observation

    def forced(self, chain, risk_class=1):
        caller = sys._getframe(1).f_code.co_name
        if caller in ("admit_and_reserve", "verify_bearer_session", "verify_auth_challenge"):
            risk_class = 1
        return orig(self, chain, risk_class)

    rc_dep = []
    sv.Tier1Verifier.check_chain_observation = forced
    try:
        for c in cases:
            if c["runner"] in ("invocation", "session_lifecycle", "bearer_session", "auth_challenge", "two_phase_commit", "commit_edge"):
                g = run(c)
                if g != exp(c):
                    rc_dep.append((c["id"], exp(c), g))
    finally:
        sv.Tier1Verifier.check_chain_observation = orig
    for d in rc_dep:
        print(f"    with the RUNNERS §2 Class-1 default: {d[0]} expected {d[1]} -> {str(d[2])[:110]}")
    results["d"] = len(rc_dep)

    if results["a"] > 0 and results["b"] > 0:
        print(f"\nCONFIRMED: a runner that applies RUNNERS.md's documented defaults fails published vectors: {results['a']} tier2 ADMITs "
              f"(require_writer), {results['b']} session_lifecycle cases (zero-hidden-journal rule), {results['c']} CAS case (absent vs null witness), "
              f"{results['d']} risk-class cases (Class-1 row vs registry/actions.json).")
        return 0
    print("\nNOT REPRODUCED: " + json.dumps(results))
    return 1


if __name__ == "__main__":
    sys.exit(main())
