#!/usr/bin/env python3
"""
LEDGER-06 — ChainView ABI carries redundant representations of the same ledger fact and never says which one is
authoritative; the published vectors only pass with the reference's private precedence.

(1) SLNK frame of a transaction: `ChainViewTx.opreturns[]`, indexed `ChainViewTx.outputs{}` and the deprecated bare
    `ChainViewTx.opreturn_hex`.
      * spec/SPEC-02-ledger-and-names.md:68   "positive fixtures and adapters use indexed outputs[] as the
        authoritative output representation"
      * conformance/schemas/chainview.schema.json:220,227   outputs = "Authoritative indexed transaction outputs
        map"; opreturn_hex = "Deprecated bare OP_RETURN shortcut retained for negative malformed-frame test
        fixtures only"
      * vectors/RUNNERS.md   no precedence rule at all (the word `opreturns` appears once, in the merge-patch note)
      * tools/seallink_verifier.py:2165-2181  reference precedence: `opreturns[]` if present, else `6a…` entries of
        `outputs{}`, else `opreturn_hex` (used even when `outputs{}` is present and contains NO OP_RETURN).
    A clean-room verifier that takes `outputs{}` as THE outputs of the transaction sees no SLNK frame in those
    transactions.  This PoC replays the affected published cases with exactly that reading and counts how many
    published `(verdict, refusal_code)` expectations change.

(2) Owner of a name update: `ChainViewConfirmedNameUpdate.owner_policy` (label) vs the trailing scriptPubKey inside
    `output_script_hex`.
      * spec/SPEC-02-ledger-and-names.md:134  owner matching is "byte-for-byte equality with the trailing
        scriptPubKey extracted from the on-chain output"
      * tools/seallink_verifier.py:2774-2859  `_classify_name_update_authorship` uses only the label and never
        parses `output_script_hex` (only the target update is cross-checked, 2913)
    Two published ADMIT cases contain an update whose label disagrees with its own script (so they are not
    physically mineable, contrary to CHANGELOG.md:7 "100% physically mineable"); making the label agree with the
    script flips the expected outcome of both.
"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import sys
import time
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASES = json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]
ORIG = sv.Tier1Verifier._extract_slnk_bytes_strict


def outputs_authoritative(rec: dict):
    """SPEC-02 §2.2 / chainview.schema.json reading: when a tx record carries indexed outputs{}, they ARE its outputs."""
    outs = rec.get("outputs")
    if not isinstance(outs, dict):
        return ORIG(rec)                       # name-update records have no outputs{}: keep opreturns[] / opreturn_hex
    items = []
    for o in outs.values():
        if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str) and o["script_pubkey_hex"].lower().startswith("6a"):
            try:
                sb = bytes.fromhex(o["script_pubkey_hex"])
            except ValueError:
                return None, True
            if sl.is_slnk_opreturn(sb):
                items.append((o, sb))
    if len(items) > 1 or (len(items) == 1 and items[0][0].get("value_sat", 0) != 0):
        return None, True
    return (items[0][1], False) if items else (None, False)


def part1() -> bool:
    affected = []
    n_tx = 0
    for c in CASES:
        ch = c["inputs"].get("chain")
        if not isinstance(ch, dict):
            continue
        hit = False
        for tx in (ch.get("txs") or {}).values():
            if not isinstance(tx, dict) or not tx.get("opreturn_hex") or isinstance(tx.get("opreturns"), list):
                continue
            outs = tx.get("outputs")
            if isinstance(outs, dict) and not any(isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).lower().startswith("6a") for o in outs.values()):
                n_tx += 1
                hit = True
        if hit:
            affected.append(c)
    by_verdict = collections.Counter(c["expected_verdict"] for c in affected)
    print(f"[1] published security cases: {len(CASES)}; cases with a tx that has outputs{{}} WITHOUT any OP_RETURN but a bare opreturn_hex: {len(affected)} ({n_tx} tx records); expected verdicts: {dict(by_verdict)}")
    t0 = time.time()
    flips = collections.Counter()
    examples = []
    for c in affected:
        sv.Tier1Verifier._extract_slnk_bytes_strict = staticmethod(ORIG)
        ref = bss.execute_security_case(c)
        sv.Tier1Verifier._extract_slnk_bytes_strict = staticmethod(outputs_authoritative)
        try:
            alt = bss.execute_security_case(c)
        except Exception as e:  # noqa: BLE001
            alt = ("EXC", type(e).__name__)
        finally:
            sv.Tier1Verifier._extract_slnk_bytes_strict = staticmethod(ORIG)
        assert ref == (c["expected_verdict"], c["expected_refusal"]), c["id"]
        if alt != ref:
            flips[(ref[1], alt[1])] += 1
            if len(examples) < 4:
                examples.append((c["id"], ref, alt))
    n_flip = sum(flips.values())
    print(f"    replayed {len(affected)} cases under both readings in {time.time() - t0:.1f}s: published expectation changes in {n_flip} cases ({100.0 * n_flip / max(1, len(affected)):.1f}%)")
    for (a, b), n in flips.most_common(6):
        print(f"      {n:4d} x  expected {a}  ->  outputs-authoritative reading {b}")
    for e in examples:
        print("      e.g.", e)
    runners_md = (ROOT / "vectors" / "RUNNERS.md").read_text()
    print(f"    RUNNERS.md mentions: 'opreturn_hex' x{runners_md.count('opreturn_hex')}, 'opreturns' x{runners_md.count('opreturns')} (no precedence rule)")
    return len(affected) > 1000 and n_flip > 100 and runners_md.count("opreturn_hex") == 0


def part2() -> bool:
    by_id = {c["id"]: c for c in CASES}
    ok = True
    for cid in ("d11-bnd-b2-t-offer-changes-policy-rejected", "d17-mut-b2-offer-idx-owner-mismatch-refuse"):
        c = by_id[cid]
        c2 = copy.deepcopy(c)
        bad = []
        for nm, lin in c2["inputs"]["chain"]["names"].items():
            known = {sl.compile_script_policy(u["owner_policy"])[0].hex(): u["owner_policy"] for u in lin["updates"]}
            for i, u in enumerate(lin["updates"]):
                tr = sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))["trailing_script_pubkey"]
                lab = sl.compile_script_policy(u["owner_policy"])[0].hex()
                if lab != tr:
                    bad.append((nm, i, u["confirmed_height"], lab[:16], tr[:16]))
                    u["owner_policy"] = known.get(tr, {"kind": "unknown_unspent_spk", "spk_hex": tr})   # label := what the script really pays to
        ref, alt = bss.execute_security_case(c), bss.execute_security_case(c2)
        print(f"[2] {cid}: expected {(c['expected_verdict'], c['expected_refusal'])}")
        print(f"    updates whose owner_policy label != output_script_hex trailing script: {bad}")
        print(f"    reference on published fixture: {ref} | same fixture with label corrected to match its own script: {alt}")
        ok &= bool(bad) and ref == (c["expected_verdict"], c["expected_refusal"]) and alt != ref
    return ok


def main() -> int:
    p1, p2 = part1(), part2()
    if p1 and p2:
        print("CONFIRMED: >1000 published cases depend on an undocumented precedence between outputs{}/opreturns[]/opreturn_hex (hundreds change refusal code if outputs{} is taken as authoritative, as SPEC-02 §2.2 and the schema say), and 2 published ADMIT cases rely on an owner_policy label that contradicts the update's own output script")
        return 0
    print(f"NOT REPRODUCED: part1={p1} part2={p2}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
