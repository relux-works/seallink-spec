#!/usr/bin/env python3
"""poc_verdict_pinned_on_unmineable_chain.py - published POSITIVE vectors whose expected outcome is decided by a
confirmed transaction that Namecoin consensus cannot mine.

For each case below the PoC
  1. shows that the published ChainView contains a confirmed tx that is consensus-invalid on Namecoin
     (and, where the spec says so itself, cites the spec line);
  2. runs the real reference (`tools/build_security_suite.py::execute_security_case`) on the published case
     -> it reproduces the expected positive verdict with the asserted post-condition;
  3. repairs ONLY the impossible element so the chain becomes mineable, keeping everything else identical,
     and runs the reference again -> the asserted post-condition / verdict changes.

So on every chain that can actually exist, the code path these vectors pin is unreachable; the vectors fix an
outcome for data a correct adapter can never produce, and an implementation that is correct on all real chains
(e.g. derives liveness from the latest op per SPEC-02:51, or relies on Namecoin consensus for nVersion/scriptSig)
fails them.

Cases
  E1 d11-bnd-b2-update-exact-expiry-gap-rejected   B_2 NAME_UPDATE confirmed exactly D=36000 blocks after the
  E2 d17-mut-b2-exact-expiry-gap-refuse            previous op (SPEC-02:51: renewals MUST confirm <= h + D - 1;
                                                   Namecoin removes the expired name coin from the UTXO set)
  V1 d11-0x13-t-offer-bad-nversion-restores-b1     version-2 tx carries a NAME_UPDATE (Namecoin: only
  V2 d11-0x13-t-rebind-bad-nversion-restores-b1    (same, on the T_rebind side)
                                                   nVersion 0x7100 txs may have name inputs/outputs)
  W1 d19-mc3-v13-tx13-bad-witness-w-rejected       native P2WPKH input spent with a non-empty scriptSig
                                                   (consensus SCRIPT_ERR_WITNESS_MALLEATED)

Offline, read-only (in-memory copies only). Last line CONFIRMED (exit 0) / NOT REPRODUCED (exit 1).
"""
import copy
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402

D_MAIN = 36000
NAMECOIN_TX_VERSION = 0x7100


def by_prefix(d, p):
    hits = [k for k in d if k.startswith(p)]
    assert len(hits) == 1, (p, hits)
    return hits[0]


def main():
    repo = gh.find_repo()
    spec02 = open(os.path.join(repo, "spec", "SPEC-02-ledger-and-names.md"), encoding="utf-8").read().splitlines()
    l51 = next(i + 1 for i, s in enumerate(spec02) if "Operational renewals MUST confirm at or before height `h + D - 1`" in s)
    spec04 = open(os.path.join(repo, "spec", "SPEC-04-origin-and-guardianship.md"), encoding="utf-8").read().splitlines()
    l238 = next(i + 1 for i, s in enumerate(spec04) if "(`nVersion = 0x7100`) on `B_2.registration`" in s)
    print("SPEC-02:%d  '... Operational renewals MUST confirm at or before height `h + D - 1` ...'" % l51)
    print("SPEC-04:%d  'T_offer ... OP_NAME_UPDATE ... (`nVersion = 0x7100`) on `B_2.registration` ... B_2 ... MUST remain un-expired'" % l238)
    vec = gh.load_vectors(repo, only={"security-conformance.json"})["security-conformance.json"]
    cases = {c["id"]: c for c in vec["cases"]}
    results = []

    def run(case):
        return gh.run_reference(repo, case)

    # ---------------------------------------------------------------- E1/E2: update at exactly h_prev + D
    for tag, cid in (("E1", "d11-bnd-b2-update-exact-expiry-gap-rejected"), ("E2", "d17-mut-b2-exact-expiry-gap-refuse")):
        c = cases[cid]
        ch = c["inputs"]["chain"]
        ups = ch["names"]["id/alice-v2"]["updates"]
        gap = ups[1]["confirmed_height"] - ups[0]["confirmed_height"]
        print("\n[%s] %s  runner=%s expected=(%s, %s) asserts expect_rebind_outcome=%r" % (
            tag, cid, c["runner"], c["expected_verdict"], c["expected_refusal"], c["inputs"].get("expect_rebind_outcome")))
        print("     names[id/alice-v2]: %s@%d -> %s@%d  gap=%d (D=%d) => update confirmed in the block where the name expires: NOT MINEABLE" % (
            ups[0]["op"], ups[0]["confirmed_height"], ups[1]["op"], ups[1]["confirmed_height"], gap, D_MAIN))
        got = run(c)
        mut = copy.deepcopy(c)
        mch = mut["inputs"]["chain"]
        u1 = mch["names"]["id/alice-v2"]["updates"][1]
        new_h, new_bh = u1["confirmed_height"] - 1, "e1" * 32
        mch["blocks"][new_bh] = new_h
        tx = mch["txs"][u1["txid"]]
        tx["confirmed_height"], tx["block_hash"] = new_h, new_bh
        u1["confirmed_height"], u1["block_hash"] = new_h, new_bh
        got_m = run(mut)
        print("     reference on published fixture            : %s" % (got,))
        print("     reference with the update 1 block earlier : %s   (gap = D-1, mineable)" % (got_m,))
        results.append((tag, gap == D_MAIN and got == (c["expected_verdict"], c["expected_refusal"]) and got_m != got))

    # ---------------------------------------------------------------- V1/V2: nVersion 2 name transaction
    for tag, cid, pref in (("V1", "d11-0x13-t-offer-bad-nversion-restores-b1", "4f0935411ee3"),
                           ("V2", "d11-0x13-t-rebind-bad-nversion-restores-b1", "1ccbc33b529d")):
        c = cases[cid]
        ch = c["inputs"]["chain"]
        t = by_prefix(ch["txs"], pref)
        tx0 = ch["txs"][t]
        name_outs = [k for k, o in (tx0.get("outputs") or {}).items() if re.match(r"^5[23]", o["script_pubkey_hex"])]
        name_ins = []
        for i in tx0.get("inputs") or []:
            po = (ch["txs"].get(i["prev_txid"]) or {}).get("outputs", {}).get(str(i["prev_vout"]))
            if po and re.match(r"^5[23]", po["script_pubkey_hex"]):
                name_ins.append("%s:%d" % (i["prev_txid"][:12], i["prev_vout"]))
        print("\n[%s] %s  runner=%s expected=(%s, %s) asserts expect_rebind_outcome=%r" % (
            tag, cid, c["runner"], c["expected_verdict"], c["expected_refusal"], c["inputs"].get("expect_rebind_outcome")))
        print("     txs[%s] version=%d, confirmed_height=%d, name inputs %s, name outputs %s"
              " => Namecoin CheckNameTransaction rejects any non-0x7100 tx with name in/outputs: NOT MINEABLE" % (
                  t[:12], tx0["version"], tx0["confirmed_height"], name_ins, name_outs))
        got = run(c)
        mut = copy.deepcopy(c)
        mch = mut["inputs"]["chain"]
        mch["txs"][t]["version"] = NAMECOIN_TX_VERSION
        for nm, lin in mch["names"].items():
            for u in lin["updates"]:
                if u["txid"] == t and "version" in u:
                    u["version"] = NAMECOIN_TX_VERSION
        got_m = run(mut)
        print("     reference on published fixture       : %s" % (got,))
        print("     reference with nVersion = 0x7100     : %s" % (got_m,))
        results.append((tag, tx0["version"] != NAMECOIN_TX_VERSION and bool(name_outs or name_ins) and got == (c["expected_verdict"], c["expected_refusal"]) and got_m != got))

    # ---------------------------------------------------------------- W1: non-empty scriptSig on native P2WPKH
    cid = "d19-mc3-v13-tx13-bad-witness-w-rejected"
    c = cases[cid]
    ch = c["inputs"]["chain"]
    t = by_prefix(ch["txs"], "053644ccd7ee")
    inp = ch["txs"][t]["inputs"][0]
    pspk = ch["txs"][inp["prev_txid"]]["outputs"][str(inp["prev_vout"])]["script_pubkey_hex"] if inp["prev_txid"] in ch["txs"] else inp.get("prevout_script_pubkey_hex")
    print("\n[W1] %s  runner=%s expected=(%s, %s) asserts expect_rebind_outcome=%r" % (
        cid, c["runner"], c["expected_verdict"], c["expected_refusal"], c["inputs"].get("expect_rebind_outcome")))
    print("     txs[%s] (h=%d) in[0] spends prevout script %s... (native P2WPKH) with script_sig_hex=%r"
          " => consensus SCRIPT_ERR_WITNESS_MALLEATED: NOT MINEABLE" % (t[:12], ch["txs"][t]["confirmed_height"], (pspk or "?")[:16], inp.get("script_sig_hex")))
    got = run(c)
    mut = copy.deepcopy(c)
    mut["inputs"]["chain"]["txs"][t]["inputs"][0]["script_sig_hex"] = ""
    got_m = run(mut)
    print("     reference on published fixture       : %s" % (got,))
    print("     reference with empty scriptSig       : %s" % (got_m,))
    results.append(("W1", bool(pspk) and pspk.startswith("0014") and bool(inp.get("script_sig_hex")) and got == (c["expected_verdict"], c["expected_refusal"]) and got_m != got))

    print("\nper-case reproduction:", results)
    ok = [t for t, r in results if r]
    if ok:
        print("CONFIRMED: %d published positive vectors (%s) pin their expected outcome on a confirmed tx Namecoin cannot mine; "
              "making only that tx mineable changes the reference's outcome" % (len(ok), ", ".join(ok)))
        return 0
    print("NOT REPRODUCED: no published positive vector depends on an un-mineable element")
    return 1


if __name__ == "__main__":
    sys.exit(main())
