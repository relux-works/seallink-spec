#!/usr/bin/env python3
"""CONTRACTS-01 PoC — D20-DEC-6's two new MUSTs are implemented by the reference but pinned by no published vector.

SPEC-05 §2.2 item 3 (D20-DEC-6): for ANY anchored contract EVERY party's assent (autonomous AND ward) MUST be committed by a
confirmed 0x01/0x02 at `h_assent <= h_anchor` ("CONTRACT_ASSENT_INVALID if absent or h_assent > h_anchor").

Part A drives the unmodified reference: a late assent anchor (h_assent = h_anchor + 10) and a named autonomous party without
any assent anchor are both refused, the honest control admits.
Part B builds two private mutants of tools/ and runs `speclint.py --vectors-only` (all 9 suites, all published vectors) against
the tag's own vectors/schemas:
  M1  drop the `h_assent <= h_anchor` bound (accept an assent anchor at ANY confirmed height);
  M2  exempt autonomous parties that carry `name_pin` from the anchoring MUST (the retired-key / 0x0b case DEC-6 was written for).
Part A is re-run under each mutant to show the mutant really changes verdicts (not an equivalent mutant).
If both mutants pass every published vector, a third-party verifier can omit either MUST and still be "conformant".
Usage: python3 -B poc_dec6_anchor_bound_unpinned.py [--repo PATH]
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _c20  # noqa: E402

V = "seallink_verifier.py"
M1 = [(V, "                if aa_h is not None and aa_h <= anchor_height:\n",
          "                if aa_h is not None:\n")]
M2 = [(V, "        aa_err_auto = _check_anchored_assent()\n",
          "        aa_err_auto = _check_anchored_assent() if \"name_pin\" not in party else None\n")]


def probe(tools_dir: str) -> dict:
    sl, sv, rm, _ = _c20.import_tools(tools_dir)
    G = rm.GENESIS_MAIN
    h32 = rm._h32

    def verifier():
        return sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)

    def anchor(ch, tag, h, action, commit):
        ch["txs"][h32(tag)] = {"confirmed_height": h, "opreturn_hex": sl.encode_opreturn(action, commit).hex(), "outputs": {}}
        return h32(tag)

    def assent(c, pid, role, sk, iat, exp, tag, name=None):
        p = {"expires_at": exp, "genesis": G, "issued_at": iat, "network": "main", "nonce": h32(tag), "party_id": pid,
             "party_role": role, "target_id": sl.object_id(c), "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
        if name:
            p["party_name"] = name
        return sl.sign_envelope(p, [sk])

    out = {}
    T0 = 1795220000
    # (a)/(b) key-only parties, 0x07 at 749520; assent anchors at 749510 (control) or 749530 (> h_anchor)
    for label, h_ass in (("control_h_assent_lt_h_anchor", 749510), ("late_h_assent_gt_h_anchor", 749530)):
        f = rm._contract_fx()
        ch, K = f["chain"], f["_keys"]
        c = copy.deepcopy(f["bundle"]["contract"])
        a1 = assent(c, "client-1", "client", K["alice_gr"]["sk"], T0 - 1000, T0 + 180000, f"{label}-a1")
        a2 = assent(c, "worker-1", "worker", K["agent_req"]["sk"], T0 - 1000, T0 + 180000, f"{label}-a2")
        t1 = anchor(ch, f"{label}-aa1", h_ass, 0x01, sl.content_addr(a1))
        t2 = anchor(ch, f"{label}-aa2", h_ass, 0x01, sl.content_addr(a2))
        c07 = anchor(ch, f"{label}-c07", 749520, 0x07, sl.object_id(c))
        rm.normalize_chain_fixture(ch)
        r = verifier().verify_contract_assents(c, [a1, a2], None, sv.ChainView(ch), contract_anchor_txid=c07,
                                               assent_anchors={"client-1": {"txid": t1}, "worker-1": {"txid": t2}})
        out[label] = [r.verdict, r.refusal_code]
    # (c) named autonomous party (name_pin id/alice), 0x07 at 749520, its assent NOT anchored at all (worker anchored)
    f = rm._contract_fx()
    ch, K = f["chain"], f["_keys"]
    val = {"link": {"grant": K["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(f["_alice_man"]), "s": 1}}
    ch["names"]["id/alice"] = sv.make_name_history("id/alice", f["_alice_reg"], f["_alice_owner_pol"], val, first_height=748000, update_height=749000)
    c = copy.deepcopy(f["bundle"]["contract"])
    c["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}
    a1 = assent(c, "client-1", "client", K["alice_gr"]["sk"], T0 - 1000, T0 + 180000, "named-a1", name="id/alice")
    a2 = assent(c, "worker-1", "worker", K["agent_req"]["sk"], T0 - 1000, T0 + 180000, "named-a2")
    t1 = anchor(ch, "named-aa1", 749510, 0x01, sl.content_addr(a1))
    t2 = anchor(ch, "named-aa2", 749510, 0x01, sl.content_addr(a2))
    c07 = anchor(ch, "named-c07", 749520, 0x07, sl.object_id(c))
    rm.normalize_chain_fixture(ch)
    r_ok = verifier().verify_contract_assents(c, [a1, a2], None, sv.ChainView(ch), contract_anchor_txid=c07,
                                              assent_anchors={"client-1": {"txid": t1}, "worker-1": {"txid": t2}})
    r_un = verifier().verify_contract_assents(c, [a1, a2], None, sv.ChainView(ch), contract_anchor_txid=c07,
                                              assent_anchors={"worker-1": {"txid": t2}})
    out["named_control_both_anchored"] = [r_ok.verdict, r_ok.refusal_code]
    out["named_party_assent_unanchored"] = [r_un.verdict, r_un.refusal_code]
    return out


def run_probe(tools_dir: str) -> dict:
    r = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "--probe", tools_dir, "--repo", _c20.REPO],
                       env=_c20.child_env(), capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise SystemExit(f"probe failed for {tools_dir}:\n{r.stderr[-3000:]}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def main() -> int:
    if "--probe" in sys.argv:
        print(json.dumps(probe(sys.argv[sys.argv.index("--probe") + 1])))
        return 0
    print("Normative text:")
    print("  " + _c20.quote("spec/SPEC-05-contracts-and-credentials.md", "EVERY party's"))
    print("  " + _c20.quote("spec/SPEC-05-contracts-and-credentials.md", "if absent or `h_assent > h_anchor`"))
    print("  " + _c20.quote("tools/seallink_verifier.py", "if aa_h is not None and aa_h <= anchor_height:"))
    ref = run_probe(os.path.join(_c20.REPO, "tools"))
    print("\nPart A — unmodified reference:")
    for k, v in ref.items():
        print(f"  {k:36s} -> {tuple(v)}")
    t1, t2 = _c20.make_mutant(M1, "m1"), _c20.make_mutant(M2, "m2")
    print("\nPart B — mutants vs ALL published vectors (speclint --vectors-only, 9 suites; ~1-2 min) ...", flush=True)
    p1, p2 = _c20.start_speclint(t1), _c20.start_speclint(t2)
    m1 = run_probe(t1)
    m2 = run_probe(t2)
    ok1, tail1 = _c20.finish_speclint(p1)
    ok2, tail2 = _c20.finish_speclint(p2)
    print(f"  M1 (no h_assent <= h_anchor bound): late anchor -> {tuple(m1['late_h_assent_gt_h_anchor'])}; speclint vectors-only: {'PASS' if ok1 else 'FAIL'}")
    print("     " + tail1.replace("\n", "\n     "))
    print(f"  M2 (named autonomous parties exempt): unanchored named assent -> {tuple(m2['named_party_assent_unanchored'])}; speclint vectors-only: {'PASS' if ok2 else 'FAIL'}")
    print("     " + tail2.replace("\n", "\n     "))
    ref_ok = (ref["control_h_assent_lt_h_anchor"] == ["ADMIT", None] and ref["late_h_assent_gt_h_anchor"] == ["REFUSE", "CONTRACT_ASSENT_INVALID"]
              and ref["named_control_both_anchored"] == ["ADMIT", None] and ref["named_party_assent_unanchored"] == ["REFUSE", "CONTRACT_ASSENT_INVALID"])
    mut_live = m1["late_h_assent_gt_h_anchor"] == ["ADMIT", None] and m2["named_party_assent_unanchored"] == ["ADMIT", None]
    if ref_ok and mut_live and ok1 and ok2:
        print("CONFIRMED: the reference enforces both D20-DEC-6 MUSTs (h_assent <= h_anchor; anchoring of named autonomous parties), "
              "but mutants dropping either one still pass all 9 published vector suites, so neither MUST is pinned by any vector")
        return 0
    print(f"NOT REPRODUCED: ref_ok={ref_ok} mutants_change_verdicts={mut_live} m1_passes_vectors={ok1} m2_passes_vectors={ok2}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
