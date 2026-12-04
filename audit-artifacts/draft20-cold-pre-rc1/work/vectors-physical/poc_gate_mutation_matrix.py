#!/usr/bin/env python3
"""poc_gate_mutation_matrix.py - which physically impossible ChainViews does the Physical-Consistency Gate let through?

Takes three published, physically clean POSITIVE fixtures
  A = `d10-m1-notary-0x0b-before-hc-admit`      (runner `notary_act`, full pipeline incl. SPEC-02 §4 observation; the
                                                  notary lineage `id/notary-x` is materialised in txs)
  B = `bnd-name-history-exact-max-steps-admit`  (runner `name_resolve`; the resolved lineage `id/alice` is NOT in txs)
  C = `bnd-chain-obs-now-eq-watermark-admit`    (runner `chain_obs`; speclint.py:2432 sets allow_bad_blocks for every chain_obs case)
injects exactly one impossibility per invariant, and for every mutant reports

  gate      - result of the repository's own gate (`tools/speclint.py::_audit_chainview_integrity`, D20-FIX-19),
              executed through the repository's own dispatch loop (so positive/waiver classification is the real one);
  audit     - rule raised by the independent checker in this directory (physical_audit.py);
  reference - verdict of the real reference verifier on the mutated case (`execute_security_case`).

A mutant that is MISSED by the gate while the reference still answers ADMIT is an impossible chain that could be
published as a positive vector without any tool noticing.

Offline, read-only. Last line: `CONFIRMED: ...` (exit 0) or `NOT REPRODUCED: ...` (exit 1).
"""
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_harness as gh  # noqa: E402
import physical_audit as pa  # noqa: E402

BASE_ID = "d10-m1-notary-0x0b-before-hc-admit"
BASE_B_ID = "bnd-name-history-exact-max-steps-admit"
BASE_C_ID = "bnd-chain-obs-now-eq-watermark-admit"     # positive `chain_obs` case: speclint.py:2432 waives block checks
H1 = "aa" * 32
H2 = "bb" * 32
H3 = "cc" * 32
T1 = "d1" * 32
T2 = "d2" * 32


def extra_rules(cv):
    th = cv.get("tip_height")
    bt = cv.get("block_times") if isinstance(cv.get("block_times"), dict) else {}
    return {"MTP-ABOVE-TIP-HEIGHT"} if isinstance(th, int) and any(k.isdigit() and int(k) > th for k in bt) else set()


def main():
    repo = gh.find_repo()
    gate, dispatch, lines = gh.load_gate(repo)
    vectors = gh.load_vectors(repo, only={"security-conformance.json"})
    base = next(c for c in vectors["security-conformance.json"]["cases"] if c["id"] == BASE_ID)
    base_b = next(c for c in vectors["security-conformance.json"]["cases"] if c["id"] == BASE_B_ID)
    base_c = next(c for c in vectors["security-conformance.json"]["cases"] if c["id"] == BASE_C_ID)
    cv0 = base["inputs"]["chain"]
    tx = lambda p: gh.tx_by_prefix(cv0, p)  # noqa: E731
    A, B = tx("13ba8c1099dc"), tx("33425504179e")          # A:1 is spent by B (confirmed 749995 -> 749998)
    F, G = tx("87ec2916c5a4"), tx("47e42d9669fc")          # F:0 is spent by G (749981 -> 749991)
    E = tx("ee28aaff80dc")                                  # second tx at height 749981
    FU, U1, U2 = tx("244b3fc69a5d"), tx("7ea703b6435c"), tx("7294f79d2435")  # id/notary-x name txs
    tip_h, tip_hash, tip_mtp = cv0["tip_height"], cv0["tip_hash"], cv0["tip_median_time_past"]
    blk = {h: b for b, h in cv0["blocks"].items()}

    def newtx(cv, txid, h, bh, ins=None, outs=None, **extra):
        t = {"confirmed_height": h, "block_hash": bh, "block_time": tip_mtp if h == tip_h else cv["txs"][B]["block_time"]}
        if ins is not None:
            t["inputs"] = [{"prev_txid": p, "prev_vout": v, "script_sig_hex": "", "witness": copy.deepcopy(cv["txs"][G]["inputs"][0]["witness"])} for p, v in ins]
        t["outputs"] = outs if outs is not None else {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 1000}}
        t.update(extra)
        cv["txs"][txid] = t

    def unconfirm(cv, txid, **flags):
        for k in ("confirmed_height", "block_hash", "block_time"):
            cv["txs"][txid].pop(k, None)
        cv["txs"][txid].update(flags)

    M = []

    def mut(mid, title, rules, which="A"):
        def deco(fn):
            M.append((mid, title, rules, fn, which))
            return fn
        return deco

    # ---- blocks / tip -------------------------------------------------------------------------------------------
    @mut("B1", "two block hashes at one height", {"BLK-HEIGHT-DUP"})
    def _(cv): cv["blocks"][H1] = 749995
    @mut("B2", "block above the tip", {"BLK-ABOVE-TIP"})
    def _(cv): cv["blocks"][H1] = tip_h + 1
    @mut("B3", "blocks[tip_hash] != tip_height", {"BLK-TIP-MISMATCH"})
    def _(cv): cv["blocks"][tip_hash] = tip_h - 1
    @mut("B4", "genesis hash listed at height 700000", {"BLK-GENESIS"})
    def _(cv): cv["blocks"][cv["genesis"]] = 700000
    @mut("B5", "best_header_height below tip_height", {"BLK-HEADER-BELOW-TIP"})
    def _(cv): cv["best_header_height"] = tip_h - 5
    # ---- observation --------------------------------------------------------------------------------------------
    @mut("O1", "bracket start != tip", {"OBS-BRACKET"})
    def _(cv): cv["observation_bracket"]["start"]["height"] = tip_h - 1
    @mut("O2", "bracket consistent=false", {"OBS-BRACKET"})
    def _(cv): cv["observation_bracket"]["consistent"] = False
    @mut("O3", "healthy peer on another hash", {"OBS-PEER"})
    def _(cv): cv["comparison_peers"][0]["hash_at_tip"] = blk[749998]
    @mut("O4", "healthy peer 3 blocks behind yet holds the tip hash", {"OBS-PEER-BEHIND"})
    def _(cv): cv["comparison_peers"][0]["height"] = tip_h - 3
    @mut("O5", "header lag 5 > LAG", {"OBS-HEALTH"})
    def _(cv): cv["best_header_height"] = tip_h + 5
    @mut("O6", "tip first seen in the future", {"CLK-FIRSTSIGHT"})
    def _(cv): cv["tip_first_sight"] = cv["now"] + 30
    # ---- median time past ----------------------------------------------------------------------------------------
    @mut("T1", "tip MTP 3600 s after the tip's own header time", {"MTP-TIP-GT-HEADER"})
    def _(cv): cv["tip_median_time_past"] = cv["tip_header_time"] + 3600
    @mut("T2", "MTP decreases with height", {"MTP-DECREASING"})
    def _(cv):
        cv["txs"][F]["block_time"] = cv["txs"][E]["block_time"] = cv["txs"][U2]["block_time"] - 1000
    @mut("T3", "block MTP above tip MTP", {"MTP-ABOVE-TIP", "MTP-DECREASING"})
    def _(cv): cv["txs"][B]["block_time"] = tip_mtp + 100
    @mut("T4", "two MTP values for one height", {"MTP-CONFLICT"})
    def _(cv): cv["txs"][F]["block_time"] = cv["txs"][E]["block_time"] - 7
    @mut("T6", "block_times carries an MTP for a height above the tip", {"MTP-ABOVE-TIP-HEIGHT"})
    def _(cv):
        cv.setdefault("block_times", {})[str(tip_h + 46)] = tip_mtp
    @mut("C1", "positive chain_obs case: active block above the tip (waived: allow_bad_blocks)", {"BLK-ABOVE-TIP"}, which="C")
    def _(cv): cv["blocks"][H1] = cv["tip_height"] + 1
    @mut("C2", "positive chain_obs case: confirmed tx above the tip (waived: allow_bad_blocks)", {"TX-ABOVE-TIP"}, which="C")
    def _(cv):
        cv["blocks"][H2] = cv["tip_height"] + 2
        cv["txs"][T1] = {"confirmed_height": cv["tip_height"] + 2, "block_hash": H2, "block_time": cv.get("tip_median_time_past", 0),
                         "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 1000}}}
    @mut("T5", "ancestor MTP above the tip header time (tip MTP moved with it)", {"MTP-GT-TIP-HEADER", "MTP-TIP-GT-HEADER"})
    def _(cv):
        cv["txs"][B]["block_time"] = cv["tip_header_time"] + 50
        cv["tip_median_time_past"] = cv["tip_header_time"] + 60
    # ---- transactions -------------------------------------------------------------------------------------------
    @mut("X1", "confirmed_height above tip", {"TX-ABOVE-TIP"})
    def _(cv): cv["txs"][B]["confirmed_height"] = tip_h + 1
    @mut("X2", "block_hash not on the active chain", {"TX-BLOCK-UNBOUND"})
    def _(cv): cv["txs"][B]["block_hash"] = H1
    @mut("X3", "confirmed tx also flagged in_mempool", {"TX-STATE"})
    def _(cv): cv["txs"][B]["in_mempool"] = True
    @mut("X4", "confirmed txid also listed in absent_txids", {"TX-ABSENT-PRESENT"})
    def _(cv): cv["absent_txids"] = [B]
    @mut("X5", "tx with an explicitly empty inputs[]", {"TX-EMPTY-INPUTS"})
    def _(cv): cv["txs"][G]["inputs"] = []
    # ---- spends -------------------------------------------------------------------------------------------------
    @mut("S1", "spender confirmed below the output it spends", {"SPEND-BEFORE-OUTPUT"})
    def _(cv):
        cv["blocks"][H1] = 749999
        cv["txs"][A]["confirmed_height"], cv["txs"][A]["block_hash"] = 749999, H1
    @mut("S2", "confirmed tx spends parent flagged in_mempool:true", {"SPEND-CONF-OF-UNCONF"})
    def _(cv): unconfirm(cv, A, in_mempool=True)
    @mut("S3", "confirmed tx spends unconfirmed parent (no flag)", {"SPEND-CONF-OF-UNCONF"})
    def _(cv): unconfirm(cv, A)
    @mut("S4", "confirmed tx spends parent flagged mempool:true", {"SPEND-CONF-OF-UNCONF"})
    def _(cv): unconfirm(cv, A, mempool=True)
    @mut("S5", "spent_by_txid names a tx that has no such input", {"SPEND-NO-INPUT"})
    def _(cv): cv["txs"][A]["outputs"]["0"]["spent_by_txid"] = G
    @mut("S6", "spent_by_txid names a txid that is in absent_txids", {"SPEND-OF-ABSENT"})
    def _(cv):
        cv["txs"][A]["outputs"]["0"]["spent_by_txid"] = T1
        cv["absent_txids"] = [T1]
    @mut("S8", "consumed output not marked spent (unspent and spent at once)", {"SPEND-REVERSE-MISSING"})
    def _(cv): del cv["txs"][A]["outputs"]["1"]["spent_by_txid"]
    @mut("S9", "second CONFIRMED spender of one outpoint", {"SPEND-DOUBLE"})
    def _(cv): newtx(cv, T1, 749998, blk[749998], ins=[(A, 1)])
    @mut("S10", "second, UNCONFIRMED spender of an outpoint already spent in a block", {"SPEND-DOUBLE"})
    def _(cv):
        newtx(cv, T1, 749998, blk[749998], ins=[(A, 1)])
        unconfirm(cv, T1, in_mempool=True)
    @mut("S11", "confirmed tx spends an OP_RETURN output", {"SPEND-OPRETURN"})
    def _(cv):
        newtx(cv, T1, tip_h, tip_hash, ins=[(B, 0)])
        cv["txs"][B]["outputs"]["0"]["spent_by_txid"] = T1
    @mut("S12", "confirmed tx spends an output of a txid proven absent", {"SPEND-OF-ABSENT"})
    def _(cv):
        newtx(cv, T1, tip_h, tip_hash, ins=[(T2, 0)])
        cv["absent_txids"] = [T2]
    @mut("S13", "tx lists the same outpoint twice", {"SPEND-DUP-INPUT"})
    def _(cv): cv["txs"][B]["inputs"].append(copy.deepcopy(cv["txs"][B]["inputs"][0]))
    @mut("S14", "tx spends its own output", {"SPEND-CYCLE"})
    def _(cv):
        cv["txs"][G]["inputs"][0]["prev_txid"], cv["txs"][G]["inputs"][0]["prev_vout"] = G, 0
        cv["txs"][G]["outputs"]["0"]["spent_by_txid"] = G
        del cv["txs"][F]["outputs"]["0"]["spent_by_txid"]
    @mut("S15", "P2WPKH spend whose witness key does not hash to the prevout program", {"WIT-PROGRAM-MISMATCH"})
    def _(cv): cv["txs"][G]["inputs"][0]["witness"][1] = "02" + "5a" * 32
    @mut("S16", "version-2 tx, relative-locktime input (sequence=144) confirmed 10 blocks after its prevout", {"BIP68-IMMATURE"})
    def _(cv):
        cv["txs"][G]["inputs"][0]["sequence"] = 144
        cv["txs"][G]["version"] = 2
    @mut("S17", "outputs worth more than the inputs", {"VALUE-INFLATION"})
    def _(cv):
        cv["txs"][F]["outputs"]["0"]["value_sat"] = 1000
        cv["txs"][G]["outputs"]["0"]["value_sat"] = 5000000
    # ---- name histories ------------------------------------------------------------------------------------------
    @mut("N1", "resolved name: update confirmed BEFORE the registration it spends", {"NAME-ORDER"}, which="B")
    def _(cv):
        cv["blocks"][H1] = 747000
        u = cv["names"]["id/alice"]["updates"][1]
        u["confirmed_height"], u["block_hash"] = 747000, H1
    @mut("N2", "resolved name: prev_input does not spend the previous name output", {"NAME-LINEAR"}, which="B")
    def _(cv): cv["names"]["id/alice"]["updates"][1]["prev_input"]["txid"] = T1
    @mut("N3", "resolved name: NAME_UPDATE exactly D=36000 blocks after previous update (expired)", {"NAME-EXPIRED-GAP"}, which="B")
    def _(cv):
        cv["blocks"][H1] = 713000
        u = cv["names"]["id/alice"]["updates"][0]
        u["confirmed_height"], u["block_hash"] = 713000, H1
    @mut("N4", "resolved name: update above the tip", {"NAME-ABOVE-TIP"}, which="B")
    def _(cv): cv["names"]["id/alice"]["updates"][1]["confirmed_height"] = tip_h + 1
    @mut("N5", "resolved name: update block_hash not on the active chain", {"NAME-BLOCK-UNBOUND"}, which="B")
    def _(cv): cv["names"]["id/alice"]["updates"][1]["block_hash"] = H1
    @mut("N6", "resolved name: registration outpoint != updates[0]", {"NAME-REG"}, which="B")
    def _(cv): cv["names"]["id/alice"]["registration"]["txid"] = T1
    @mut("N7", "resolved name: lineage starts with NAME_UPDATE", {"NAME-FIRSTOP", "NAME-SCRIPT"}, which="B")
    def _(cv): cv["names"]["id/alice"]["updates"][0]["op"] = "NAME_UPDATE"
    @mut("N8", "superseded name output still listed unspent (next update tx not materialised)", {"NAME-COIN-UNSPENT"})
    def _(cv):
        del cv["txs"][U1]
        del cv["txs"][FU]["outputs"]["0"]["spent_by_txid"]
    @mut("N9", "active name output spent by a confirmed NON-name tx", {"NAME-COIN-SPENT"})
    def _(cv):
        newtx(cv, T1, tip_h, tip_hash, ins=[(U2, 0)])
        cv["txs"][T1]["inputs"][0]["witness"] = copy.deepcopy(cv["txs"][U2]["inputs"][0]["witness"])
        cv["txs"][U2]["outputs"]["0"]["spent_by_txid"] = T1
    @mut("N10", "name history and txs disagree on the confirming height", {"NAME-TX-MISMATCH"})
    def _(cv): cv["names"]["id/notary-x"]["updates"][2]["confirmed_height"] = 749504
    @mut("N11", "materialised NAME_FIRSTUPDATE spends a bare P2WPKH coin, no OP_NAME_NEW", {"NAME-FIRSTUPDATE-NO-NAMENEW"})
    def _(cv):
        cv["txs"][FU]["inputs"] = [{"prev_txid": T2, "prev_vout": 0, "prevout_script_pubkey_hex": "0014339643d337f9ead7b2cd3a9ea6c0030cfd2ea2c3",
                                    "script_sig_hex": "", "witness": copy.deepcopy(cv["txs"][G]["inputs"][0]["witness"])}]
    @mut("N12", "version-2 (non-Namecoin) tx creates and spends name outputs", {"NAME-TX-VERSION"})
    def _(cv): cv["txs"][U1]["version"] = 2
    @mut("N13", "name output locks 0 base units (< 0.01 NMC)", {"NAME-GREEDY"})
    def _(cv): cv["txs"][U1]["outputs"]["0"]["value_sat"] = 0

    # ---- baseline -----------------------------------------------------------------------------------------------
    soft = pa.SECOND_ORDER | pa.INFO_RULES
    print("repository gate: tools/speclint.py lines %d-%d, dispatch lines %d-%d" % lines)
    bases = {"A": base, "B": base_b, "C": base_c}
    for k, bc in bases.items():
        b_rules = (set(r for r, _ in pa.audit_chainview(bc["inputs"]["chain"])) | extra_rules(bc["inputs"]["chain"])) - soft
        b_gate = dispatch({"security-conformance.json": {"cases": [bc]}})
        b_ref = gh.run_reference(repo, bc)
        print("base %s: %-46s runner=%-12s expected=%s | gate errors=%d audit hard rules=%s reference=%s" % (
            k, bc["id"], bc["runner"], bc["expected_verdict"], len(b_gate), sorted(b_rules), b_ref))
        if b_gate or b_rules or b_ref[0] != "ADMIT":
            print("NOT REPRODUCED: base fixture %s is not clean, mutation matrix would be meaningless" % k)
            return 1

    print()
    print("%-4s %-4s %-80s %-7s %-34s %s" % ("id", "base", "injected impossibility", "gate", "audit rule(s)", "reference verdict on mutant"))
    print("-" * 160)
    missed, missed_admit, caught, not_seen = [], [], [], []
    for mid, title, rules, fn, which in M:
        case = copy.deepcopy(bases[which])
        fn(case["inputs"]["chain"])
        got_rules = (set(r for r, _ in pa.audit_chainview(case["inputs"]["chain"])) | extra_rules(case["inputs"]["chain"])) - soft
        errs = dispatch({"security-conformance.json": {"cases": [case]}})
        ref = gh.run_reference(repo, case)
        seen = bool(got_rules & rules)
        if not seen:
            not_seen.append(mid)
        g = "CAUGHT" if errs else "MISSED"
        (caught if errs else missed).append(mid)
        if not errs and ref[0] == "ADMIT":
            missed_admit.append(mid)
        print("%-4s %-4s %-80s %-7s %-34s %s" % (mid, which, title[:80], g, ",".join(sorted(got_rules & rules)) or "(not flagged: %s)" % sorted(got_rules),
                                                 ref[0] + ("/" + str(ref[1]) if ref[1] else "")))
    print("-" * 160)
    print("mutants: %d   gate CAUGHT: %d   gate MISSED: %d   MISSED and reference still ADMITs: %d" % (len(M), len(caught), len(missed), len(missed_admit)))
    print("gate MISSED                 : %s" % " ".join(missed))
    print("MISSED + reference ADMIT    : %s" % " ".join(missed_admit))
    if not_seen:
        print("WARNING: independent audit did not flag: %s" % not_seen)
    if missed:
        print("CONFIRMED: %d/%d single-fault physically impossible mutants of a published positive fixture pass the D20-FIX-19 gate with 0 errors "
              "(%d of them are still ADMITted by the reference verifier)" % (len(missed), len(M), len(missed_admit)))
        return 0
    print("NOT REPRODUCED: every injected impossibility was rejected by the repository gate")
    return 1


if __name__ == "__main__":
    sys.exit(main())
