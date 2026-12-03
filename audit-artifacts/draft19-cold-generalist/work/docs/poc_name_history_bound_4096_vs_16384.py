#!/usr/bin/env python3
"""DOCS PoC: the "consensus" name-history bound `max_name_history_entries = 16384` is stated four different ways.

Claim
-----
draft.19 (D19-DEC-3D) declares `LedgerBindingProfile.max_name_history_entries = 16384` a *normative consensus
parameter - NOT an operator-divergent constructor knob* (spec/SPEC-02-ledger-and-names.md:38, :48, :49;
spec/SPEC-00-architecture.md:100; decisions/ADR-035:32).  The same release also says:

  * spec/SPEC-02-ledger-and-names.md:312 (§7): "Verifiers MUST enforce a *configurable* maximum step bound when
    walking a name's update chain" (the pre-draft.19 wording);
  * vectors/RUNNERS.md:40 (§2 "exact normative defaults"): default `16384`, input key
    `profile.max_name_history_entries` - a key no published case carries;
  * tools/build_security_suite.py:76 - the published oracle harness that executes all 2405
    `security-conformance.json` cases builds the verifier with `max_history_steps = inp.get("max_history_steps", 4096)`;
  * tools/seallink_verifier.py:1719 - `Tier1Verifier(max_history_steps=...)` IS an operator constructor knob;
  * registry/refusal-codes.json:38 - `NAME_HISTORY_UNAVAILABLE`: "history walk exceeded *operator step bound*".

No published vector has a lineage longer than 2 updates relative to the bound (the only case touching it is
`bnd-name-history-exact-max-steps-admit` with `max_history_steps = 2`), so nothing pins 16384.

Scenario
--------
Take the published case `bnd-name-history-exact-max-steps-admit`, drop its `max_history_steps` override, and extend
the confirmed owner-authored lineage of `id/alice` to 4097 updates (physically ordinary: one SIGHASH_ALL self-update
per block).  Evaluate the SAME ChainView with
  (a) the published oracle harness `execute_security_case` (default 4096),
  (b) a default-constructed `Tier1Verifier()` (profile value 16384, what RUNNERS.md §2 tells a clean-room runner),
  (c) an operator-"configured" verifier (SPEC-02 §7 wording) with max_history_steps = 1000.
Two verifiers that both pass 100% of the published vectors return different verdicts on a confirmed-chain fact.
"""
import argparse
import copy
import hashlib
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as sec  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def cite(rel: str, pattern: str, ctx: int = 110) -> None:
    rx = re.compile(pattern)
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = rx.search(line)
        if m:
            a, b = max(0, m.start() - ctx), min(len(line), m.end() + ctx)
            print(f"  {rel}:{n}: ...{line[a:b]}...")


print("== The four statements of the bound")
cite("spec/SPEC-02-ledger-and-names.md", r"normative consensus parameter `= 16384`")
cite("spec/SPEC-02-ledger-and-names.md", r"configurable maximum step bound")
cite("vectors/RUNNERS.md", r"Max name-history walk entries")
cite("tools/build_security_suite.py", r"max_history_steps=inp\.get")
cite("tools/seallink_verifier.py", r"^\s+max_history_steps: int \| None = None")
cite("spec/SPEC-03-identity-and-custody.md", r"bounded by consensus `profile\.max_name_history_entries = 16384`")
cite("registry/refusal-codes.json", r"Name transaction history walk exceeded operator step bound")

suite = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
cases = suite["cases"]
base = next(c for c in cases if c["id"] == "bnd-name-history-exact-max-steps-admit")
touching = [c["id"] for c in cases if "max_history_steps" in c["inputs"]]
print(f"\n== Published cases overriding the bound: {touching} (value {base['inputs']['max_history_steps']})")


def longest_lineage(case) -> int:
    best = 0
    stack = [case["inputs"]]
    while stack:
        o = stack.pop()
        if isinstance(o, dict):
            if isinstance(o.get("updates"), list) and "registration" in o:
                best = max(best, len(o["updates"]))
            stack.extend(o.values())
        elif isinstance(o, list):
            stack.extend(o)
    return best


print(f"== Longest confirmed lineage in any of the {len(cases)} published security cases: "
      f"{max(longest_lineage(c) for c in cases)} updates")


def extended_case(n_updates: int) -> dict:
    c = copy.deepcopy(base)
    c["id"] = f"poc-name-history-{n_updates}"
    c["inputs"].pop("max_history_steps", None)
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    ups = lin["updates"]
    tmpl = ups[-1]
    tip = ch["tip_height"]
    # heights strictly increasing, last one == tip - 1, all inside the 36000-block expiry window
    start_h = tip - 1 - (n_updates - len(ups))
    assert start_h > ups[-1]["confirmed_height"] - 10**9
    # re-seat the two original updates below the synthetic run so heights stay strictly increasing
    ups[0]["confirmed_height"] = start_h - 2
    ups[1]["confirmed_height"] = start_h - 1
    for u in ups:
        bh = hashlib.sha256(f"poc-blk-{u['confirmed_height']}".encode()).hexdigest()
        u["block_hash"] = bh
        ch["blocks"][bh] = u["confirmed_height"]
    prev = ups[-1]
    h = start_h
    while len(ups) < n_updates:
        u = copy.deepcopy(tmpl)
        u["txid"] = hashlib.sha256(f"poc-upd-{len(ups)}".encode()).hexdigest()
        u["confirmed_height"] = h
        bh = hashlib.sha256(f"poc-blk-{h}".encode()).hexdigest()
        u["block_hash"] = bh
        ch["blocks"][bh] = h
        u["prev_input"]["txid"] = prev["txid"]
        u["prev_input"]["vout"] = prev["vout"]
        ups.append(u)
        prev = u
        h += 1
    return c


def run_harness(case) -> tuple:
    return sec.execute_security_case(case)


def run_verifier(case, **kw) -> tuple:
    v = sv.Tier1Verifier(**kw)
    _, err = v.resolve_name(case["inputs"]["name"], sv.ChainView(case["inputs"]["chain"]))
    return ("REFUSE", err) if err else ("ADMIT", None)


print("\n== Sanity: published case unmodified ->", run_harness(base), "(expected",
      (base["expected_verdict"], base["expected_refusal"]), ")")
rows = []
for n in (4096, 4097, 16384, 16385):
    c = extended_case(n)
    r_h = run_harness(c)
    r_d = run_verifier(c)
    r_o = run_verifier(c, max_history_steps=1000)
    rows.append((n, r_h, r_d, r_o))
    print(f"   lineage of {n:5d} confirmed owner-authored updates: "
          f"oracle-harness(default 4096)={r_h}  Tier1Verifier()(profile 16384)={r_d}  operator-knob(1000)={r_o}")

ok = (
    rows[0][1] == ("ADMIT", None) and rows[0][2] == ("ADMIT", None)
    and rows[1][1] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE") and rows[1][2] == ("ADMIT", None)
    and rows[2][2] == ("ADMIT", None) and rows[3][2] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
    and rows[0][3] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
)
if ok:
    print("CONFIRMED: the 'consensus' bound max_name_history_entries=16384 (SPEC-02 §1.2/§2.1, RUNNERS.md §2) is 4096 in "
          "the published oracle harness, 'configurable' in SPEC-02 §7 and a live constructor knob in the reference; "
          "a 4097-update lineage is ADMIT under RUNNERS.md defaults and NAME_HISTORY_UNAVAILABLE under the oracle, "
          "and no published vector pins the value")
    sys.exit(0)
print("NOT REPRODUCED: verdicts did not diverge as expected")
sys.exit(1)
