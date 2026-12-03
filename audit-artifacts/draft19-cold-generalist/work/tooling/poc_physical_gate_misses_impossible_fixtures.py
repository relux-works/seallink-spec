#!/usr/bin/env python3
"""PoC (tooling): the speclint "Physical-Consistency Gate" (D19-DEC-10A) passes published POSITIVE fixtures
that cannot exist on any Namecoin chain.

Claim under test
  CHANGELOG.md:3-4 / :33  "upgrading every positive conformance fixture and sequential trace (trace-01..04) to a
  100% physically mineable single active Namecoin UTXO chain (enforced mechanically by tools/speclint.py)" ...
  "enforcing single-active-UTXO mineability, funding_h < spend_h, indexed outputs[], and consistent block MTPs".

Normative basis for the invariants checked here (all are consensus facts over data the ChainView itself carries)
  * spec/SPEC-02-ledger-and-names.md:68 and conformance/schemas/chainview.schema.json:103-106,126-129,211-214:
    every `block_time` / `block_times[h]` is BIP-113 MTP(11). MTP(11) is non-decreasing in height on any valid
    chain (each block time must exceed the previous MTP), so MTP(h1) > MTP(h2) with h1 < h2 is unmineable.
  * Namecoin: a NAME_UPDATE spends the previous name output (one linear name-coin chain) and is invalid once
    the name expired (36000 blocks without update).
  * A confirmed tx cannot be above the tip; an input cannot spend an output index its funding tx does not have.

What tools/speclint.py:1835-1998 actually checks: same-height MTP *conflicts* only (1887-1893, 1981-1986),
double spends only among `txs[*].inputs` (1919-1925), `funding_h > spend_h` (1930) — nothing about MTP order,
name-chain linearity, expiry gaps, or tip bounds.

Method: independent census over exactly the fixture set the gate itself treats as positive
(security-conformance ADMIT cases + ADMIT steps, and the four sequential traces incl. applied chain patches).
The unmodified tag passes speclint with 0 errors, so every violation printed here is a gate miss.
Exit 0 + CONFIRMED when at least one positive fixture is physically impossible.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


NAME_EXPIRY = 36000


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def census(ch: dict) -> dict[str, list[str]]:
    """Return {invariant: [evidence, ...]} for one ChainView dict."""
    out: dict[str, list[str]] = collections.defaultdict(list)
    txs = ch.get("txs") if isinstance(ch.get("txs"), dict) else {}
    tip_h = ch.get("tip_height")
    # ---- gather (height -> MTP) observations with provenance
    mtp: dict[int, list[tuple[int, str]]] = collections.defaultdict(list)
    for hk, hv in (ch.get("block_times") or {}).items():
        if _is_int(hv):
            try:
                mtp[int(hk)].append((hv, f"block_times[{hk}]"))
            except ValueError:
                pass
    for txid, tx in txs.items():
        if isinstance(tx, dict) and _is_int(tx.get("confirmed_height")) and _is_int(tx.get("block_time")):
            mtp[tx["confirmed_height"]].append((tx["block_time"], f"txs[{txid[:10]}]"))
    nrecs: list[tuple[str, dict]] = []
    for nm, nr in (ch.get("names") or {}).items():
        if isinstance(nr, dict):
            nrecs.append((nm, nr))
    for nm, lst in (ch.get("name_registrations") or {}).items():
        for nr in lst if isinstance(lst, list) else []:
            if isinstance(nr, dict):
                nrecs.append((nm, nr))
    for nm, nr in nrecs:
        for u in nr.get("updates") or []:
            if isinstance(u, dict) and _is_int(u.get("confirmed_height")) and _is_int(u.get("block_time")):
                mtp[u["confirmed_height"]].append((u["block_time"], f"names[{nm}].{u.get('op')}@{str(u.get('txid'))[:10]}"))
    if _is_int(tip_h) and _is_int(ch.get("tip_median_time_past")):
        mtp[tip_h].append((ch["tip_median_time_past"], "tip_median_time_past"))
    # I1: MTP(11) must be non-decreasing in height
    hs = sorted(mtp)
    run_max: tuple[int, int, str] | None = None  # (mtp, height, src) of the max seen at lower heights
    for h in hs:
        lo_v, lo_src = min(mtp[h])
        if run_max is not None and lo_v < run_max[0]:
            out["I1_mtp_decreases_with_height"].append(
                f"MTP({run_max[1]})={run_max[0]} [{run_max[2]}] > MTP({h})={lo_v} [{lo_src}]")
        hi_v, hi_src = max(mtp[h])
        if run_max is None or hi_v > run_max[0]:
            run_max = (hi_v, h, hi_src)
    # I2: nothing confirmed above the tip
    if _is_int(tip_h):
        for txid, tx in txs.items():
            if isinstance(tx, dict) and _is_int(tx.get("confirmed_height")) and tx["confirmed_height"] > tip_h:
                out["I2_confirmed_above_tip"].append(f"txs[{txid[:10]}] h={tx['confirmed_height']} > tip={tip_h}")
        for nm, nr in nrecs:
            for u in nr.get("updates") or []:
                if isinstance(u, dict) and _is_int(u.get("confirmed_height")) and u["confirmed_height"] > tip_h:
                    out["I2_confirmed_above_tip"].append(f"names[{nm}] update h={u['confirmed_height']} > tip={tip_h}")
    # I3/I4: one linear name-coin chain, no update after expiry
    for nm, nr in nrecs:
        ups = [u for u in (nr.get("updates") or []) if isinstance(u, dict) and _is_int(u.get("confirmed_height"))]
        for prev, cur in zip(ups, ups[1:]):
            if cur["confirmed_height"] < prev["confirmed_height"]:
                out["I3_name_chain_not_linear"].append(f"names[{nm}]: update heights go backwards {prev['confirmed_height']} -> {cur['confirmed_height']}")
            pi = cur.get("prev_input")
            if cur.get("op") == "NAME_UPDATE" and isinstance(pi, dict) and isinstance(pi.get("txid"), str):
                if (pi.get("txid"), pi.get("vout")) != (prev.get("txid"), prev.get("vout")):
                    out["I3_name_chain_not_linear"].append(
                        f"names[{nm}]: NAME_UPDATE@{cur['confirmed_height']} spends {pi.get('txid')[:10]}:{pi.get('vout')} "
                        f"but previous name output is {str(prev.get('txid'))[:10]}:{prev.get('vout')}")
            if cur["confirmed_height"] - prev["confirmed_height"] >= NAME_EXPIRY and cur.get("op") == "NAME_UPDATE":
                out["I4_update_after_expiry"].append(
                    f"names[{nm}]: NAME_UPDATE@{cur['confirmed_height']} is {cur['confirmed_height'] - prev['confirmed_height']} blocks after previous update (>= {NAME_EXPIRY})")
    # I5: an input cannot spend an output index its (present) funding tx does not have
    for txid, tx in txs.items():
        if not isinstance(tx, dict) or not _is_int(tx.get("confirmed_height")):
            continue
        for i, inp in enumerate(tx.get("inputs") or []):
            if not isinstance(inp, dict):
                continue
            p = txs.get(inp.get("prev_txid"))
            if isinstance(p, dict) and isinstance(p.get("outputs"), dict) and p["outputs"] and _is_int(inp.get("prev_vout")):
                if str(inp["prev_vout"]) not in p["outputs"]:
                    out["I5_spends_missing_output_index"].append(
                        f"txs[{txid[:10]}].in[{i}] spends {inp['prev_txid'][:10]}:{inp['prev_vout']} but funding tx lists outputs {sorted(p['outputs'])}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    args = ap.parse_args()
    repo = args.repo
    sys.path.insert(0, os.path.join(repo, "tools"))
    import seallink_verifier as sv  # noqa: E402  (only for ChainView.apply_patch on traces, as speclint does)

    fixtures: list[tuple[str, dict]] = []
    sec = json.load(open(os.path.join(repo, "vectors", "security-conformance.json"), encoding="utf-8"))
    for c in sec["cases"]:
        if not str(c.get("expected_verdict") or "").startswith("ADMIT"):
            continue
        inp = c.get("inputs", {})
        if isinstance(inp.get("chain"), dict):
            fixtures.append((f"sec[{c['id']}]", inp["chain"]))
        for lk in ("steps", "pre_restart_steps", "post_restart_steps"):
            for si, st in enumerate(inp.get(lk) if isinstance(inp.get(lk), list) else []):
                if isinstance(st, dict) and isinstance(st.get("chain"), dict) and str(st.get("want_verdict") or "ADMIT").startswith("ADMIT"):
                    fixtures.append((f"sec[{c['id']}].{lk}[{si}]", st["chain"]))
    for tn in ("trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
               "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json"):
        td = json.load(open(os.path.join(repo, "vectors", tn), encoding="utf-8"))
        for ck in ("initial_chain_state", "chain_state"):
            if isinstance(td.get(ck), dict):
                fixtures.append((f"{tn}.{ck}", td[ck]))
        if isinstance(td.get("initial_chain_state"), dict) and isinstance(td.get("steps"), list):
            sim = sv.ChainView(json.loads(json.dumps(td["initial_chain_state"])))
            for si, st in enumerate(td["steps"]):
                if isinstance(st, dict) and isinstance(st.get("chain_patch"), dict):
                    sim.apply_patch(st["chain_patch"])
                    fixtures.append((f"{tn}.step[{si}]", json.loads(json.dumps(sim.raw))))

    per_inv: dict[str, list[tuple[str, list[str]]]] = collections.defaultdict(list)
    bad_fixtures: set[str] = set()
    for label, ch in fixtures:
        res = census(ch)
        for inv, ev in res.items():
            per_inv[inv].append((label, ev))
            bad_fixtures.add(label)
    print(f"positive fixtures examined (same set the speclint gate treats as positive): {len(fixtures)}")
    for inv in sorted(per_inv):
        rows = per_inv[inv]
        print(f"\n{inv}: {len(rows)} positive fixtures violate it "
              f"({sum(1 for l, _ in rows if l.startswith('trace-'))} of them are sequential-trace states)")
        for label, ev in rows[:4]:
            print(f"  - {label}: {ev[0]}" + (f"  (+{len(ev) - 1} more)" if len(ev) > 1 else ""))
    print()
    if bad_fixtures:
        print(f"CONFIRMED: {len(bad_fixtures)}/{len(fixtures)} published positive fixtures are not mineable "
              f"(e.g. MTP(11) decreasing with height) yet `speclint` passes with 0 errors — the D19-DEC-10A gate does not enforce the property it is credited with")
        return 0
    print("NOT REPRODUCED: no physically impossible positive fixture found")
    return 1


if __name__ == "__main__":
    sys.exit(main())
