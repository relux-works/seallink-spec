#!/usr/bin/env python3
"""poc_firstupdate_flag_contradicts_tx.py - positive vectors assert `firstupdate_self_funded: true` on a NAME_FIRSTUPDATE whose
materialised transaction (same ChainView, `txs[...]`) spends a plain P2WPKH coin and no OP_NAME_NEW output; the expected
ADMIT of many of them depends on trusting the flag over the transaction.

  SPEC-02:143  "For OP_NAME_FIRSTUPDATE (updates[0]): it spent a native SegWit OP_NAME_NEW output whose trailing
               scriptPubKey equals compile(owner_policy) with strict SIGHASH_ALL (firstupdate_self_funded == true)"
  SPEC-04:62   "OP_NAME_FIRSTUPDATE (updates[0]) MUST be self-funded (firstupdate_self_funded == true, spending a native
               SegWit OP_NAME_NEW with identical trailing script and strict SIGHASH_ALL)"
  Namecoin consensus: every NAME_FIRSTUPDATE spends a NAME_NEW output, so the materialised tx is itself un-mineable.

For every published positive security case whose ChainView has such a FIRSTUPDATE (prevout script KNOWN from txs or
prevout_script_pubkey_hex, not OP_NAME_NEW, flag true) the PoC sets the flag to what the snapshot's own tx data says
(false) and re-runs the real reference (`execute_security_case`).

Offline, read-only (in-memory copies). Last line CONFIRMED (exit 0) / NOT REPRODUCED (exit 1).
"""
import collections
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402
import physical_audit as pa  # noqa: E402


def contradicted(ch):
    """[(name, txid, prevout_spk)] for FIRSTUPDATEs flagged self-funded whose known prevouts include no OP_NAME_NEW."""
    out = []
    for nm, lin in (ch.get("names") or {}).items():
        ups = lin.get("updates") or []
        u = ups[0] if ups else None
        if not u or u.get("op") != "NAME_FIRSTUPDATE" or u.get("firstupdate_self_funded") is not True or u.get("txid") not in ch["txs"]:
            continue
        ins = ch["txs"][u["txid"]].get("inputs") or []
        spks = []
        for i in ins:
            p = ch["txs"].get(i.get("prev_txid")) or {}
            o = (p.get("outputs") or {}).get(str(i.get("prev_vout"))) or {}
            spks.append(o.get("script_pubkey_hex") or i.get("prevout_script_pubkey_hex"))
        if ins and all(isinstance(s, str) for s in spks) and not any(pa.parse_name_new(s) for s in spks):
            out.append((nm, u["txid"], spks[0]))
    return out


def main():
    repo = gh.find_repo()
    vec = gh.load_vectors(repo, only={"security-conformance.json"})["security-conformance.json"]
    total, flips, by_runner, ex = 0, 0, collections.Counter(), []
    spk_seen = collections.Counter()
    for c in vec["cases"]:
        if not str(c.get("expected_verdict")).startswith("ADMIT") or not isinstance(c["inputs"].get("chain"), dict):
            continue
        hits = contradicted(c["inputs"]["chain"])
        if not hits:
            continue
        total += 1
        for _, _, s in hits:
            spk_seen[s[:16]] += 1
        m = copy.deepcopy(c)
        for nm, _, _ in hits:
            m["inputs"]["chain"]["names"][nm]["updates"][0]["firstupdate_self_funded"] = False
        got = gh.run_reference(repo, m)
        if got != (c["expected_verdict"], c["expected_refusal"]):
            flips += 1
            by_runner[c["runner"]] += 1
            if len(ex) < 6:
                ex.append("%s [%s] expected %s -> %s/%s (names %s)" % (c["id"], c["runner"], c["expected_verdict"], got[0], got[1], [h[0] for h in hits]))
    print("positive security cases with firstupdate_self_funded=true contradicted by the materialised FIRSTUPDATE tx: %d" % total)
    print("prevout scripts actually spent by those FIRSTUPDATE txs: %s" % dict(spk_seen))
    print("cases whose reference verdict changes when the flag follows the tx data: %d %s" % (flips, dict(by_runner)))
    for e in ex:
        print("   " + e)
    if total and flips:
        print("CONFIRMED: %d positive vectors assert a self-funded FIRSTUPDATE that their own tx data (and Namecoin consensus) contradict; "
              "%d of them only ADMIT because the verifier trusts the flag over the transaction" % (total, flips))
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
