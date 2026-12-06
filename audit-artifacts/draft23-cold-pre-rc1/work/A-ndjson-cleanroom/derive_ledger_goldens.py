#!/usr/bin/env python3
"""Task 2 (ledger suite): re-derive every ledger-scripts-and-opreturn.json row outcome from SPEC/registry text
(SPEC-02 §3.1/§3.2/§3.4/§5.2/§5.3/§6.3, PROFILE-artifact §3.1, registry/opreturn-actions.json), not from the vector's
expected fields, then compare with the vector-declared outcome.

For namecoin_prefix_scripts the parse mode of positive[]/negative[] is not stated by RUNNERS §5.2 (:306); both
candidate readings are run:  S = SPEC-02 §3.2 'SealLink-authored ... standard wallet drop forms' strict profile,
C = SPEC-02 §3.2 consensus CNameScript grammar + rule 3 ('alternative consensus drop forms ... remain valid') as
RUNNERS §1 (:17, 'Namecoin prefix scripts (+/-, consensus CNameScript)') describes the section.
Writes derive_ledger_goldens.json; exit 0 if every row reproduces under the primary reading, 1 otherwise.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ledger as LG  # noqa: E402
import cl23_pipeline as PL  # noqa: E402

ROWS = []


def row(rid, derived, expected, basis, note="", alt=None):
    ROWS.append({"id": rid, "derived": list(derived), "expected": list(expected), "match": tuple(derived) == tuple(expected),
                 "basis": basis, "note": note, "alt": alt})


PASS = ("PASS", "")


def REF(c):
    return ("REFUSE", c)


def hx(n):
    return "0x%02x" % n


def frame_as_vector_dict(fr):
    out = {}
    for k, v in fr.items():
        if k in ("action", "loc_type"):
            out[k] = hx(v)
        else:
            out[k] = v
    return out


def main():
    d = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    for it in d["bip68_csv_golden"]:
        ws, spk = LG.compile_policy(it["policy"])
        ok = (LG.push_csv(it["delay_blocks"]).hex() == it["script_int_hex"] and ws.hex() == it["witness_script_hex"]
              and spk.hex() == it["script_pubkey_hex"] and it["policy"]["delay_blocks"] == it["delay_blocks"])
        row("bip68_csv_golden#" + it["id"], PASS if ok else ("FAIL-DERIVE", "csv"), PASS, "SPEC-02:84 CScriptNum + §3.1 guardian_slot_pending")
    for it in d["cast_to_bool_checks"]:
        ok = LG.cast_to_bool(bytes.fromhex(it["item_hex"])) == it["expected_bool"]
        row("cast_to_bool_checks#" + it["id"], PASS if ok else ("FAIL-DERIVE", "ctb"), PASS, "consensus CastToBool (SPEC-02 §5.1)")
    ca = d["cpfp_anchor"]
    cpfp_ok = (ca["p2a_script_pubkey_hex"] == "51024e73" and ca["p2a_bytes"] == 4 and ca["p2a_dust_floor_base_units"] == 240
               and ca["truc_version"] == 3)
    mb = d["merkle_batch_0x02"]
    ds, root = LG.merkle_batch_root([bytes.fromhex(x) for x in mb["unsorted_input_digests"]])
    fr = LG.decode_opreturn(bytes.fromhex(mb["opreturn_hex"]))
    ok = root.hex() == mb["merkle_root"] and [x.hex() for x in ds] == mb["sorted_digests"] and fr["action"] == 2 and fr["commitment"] == root.hex()
    row("merkle_batch_0x02#root", PASS if ok else ("FAIL-DERIVE", "root"), PASS, "SPEC-02 §5.3 items 1-4")
    for i, p in enumerate(mb["proofs"]):
        row("merkle_batch_0x02#proof-%d" % i, PASS if LG.merkle_proof_ok(p, fr["commitment"]) else REF("CHAIN_FRAME_INVALID"), PASS,
            "SPEC-02 §5.3 item 5")
    row("merkle_batch_0x02#negative_tampered_proof",
        PASS if LG.merkle_proof_ok(mb["negative_tampered_proof"], fr["commitment"]) else REF("CHAIN_FRAME_INVALID"),
        REF("CHAIN_FRAME_INVALID"), "SPEC-02 §5.3 item 5 (CHAIN_FRAME_INVALID on mismatch)")
    for it in d["namecoin_consensus_retargets"]["mainnet_archival"]:
        nb = LG.retarget(it["prev_bits_hex"], it["prev_block_time"], it["epoch_start_time"])
        ok = nb == it["expected_next_bits_hex"] and it["ancestor_height"] == it["height"] - 2017 and it["height"] % 2016 == 0
        row("namecoin_consensus_retargets#%d" % it["height"], PASS if ok else ("FAIL-DERIVE", nb), PASS,
            "PROFILE-artifact §3.1 retarget (nHeightFirst = H - 2017)")
    nps = d["namecoin_prefix_scripts"]

    def strict(s):
        why = LG.sealink_authored_check(s)
        return (REF("CHAIN_SCRIPT_UNSUPPORTED"), why) if why else (PASS, "")

    def consensus(s):
        p = LG.cnamescript_parse(s)
        if p is None:
            return REF("CHAIN_SCRIPT_UNSUPPORTED"), "not a CNameScript"
        t = p["trailing"]
        segwit = (len(t) == 22 and t[:2] == b"\x00\x14") or (len(t) == 34 and t[:2] == b"\x00\x20")
        if not segwit:
            return REF("CHAIN_SCRIPT_UNSUPPORTED"), "unsupported_script tail (live resolution refuses CHAIN_SCRIPT_UNSUPPORTED)"
        if any(not LG.minimal_push(rp, x) for rp, x in zip(p["pushes"], p["args"])):
            return REF("CHAIN_SCRIPT_UNSUPPORTED"), "non-minimal push (owner-authored rule 3)"
        return PASS, "consensus-valid; rule 3: alternative drop forms with minimal pushes + SegWit tail remain valid"
    for it in nps["positive"]:
        s = bytes.fromhex(it["script_hex"])
        der, why = strict(s)
        p = LG.cnamescript_parse(s)
        exp_fields = it["parsed"]
        got = {"op": p["op"], "trailing_script_pubkey": p["trailing"].hex()}
        if p["op"] == "NAME_NEW":
            got["hash20"] = p["args"][0].hex()
        elif p["op"] == "NAME_FIRSTUPDATE":
            got.update(name=p["args"][0].decode(), rand=p["args"][1].hex(), value=p["args"][2].decode())
        else:
            got.update(name=p["args"][0].decode(), value=p["args"][1].decode())
        if got != exp_fields:
            der = ("FAIL-DERIVE", "parsed fields")
        cder, cwhy = consensus(s)
        row("namecoin_prefix_scripts.positive#" + it["id"], der, PASS, "S: SPEC-02 §3.2 SealLink-authored profile", why,
            alt={"C": list(cder), "C_note": cwhy})
    for it in nps["negative"]:
        s = bytes.fromhex(it["script_hex"])
        der, why = strict(s)
        cder, cwhy = consensus(s)
        row("namecoin_prefix_scripts.negative#" + it["id"], der, REF(it["expected_refusal"]), "S: SPEC-02 §3.2 SealLink-authored profile",
            why, alt={"C": list(cder), "C_note": cwhy})
    for it in nps["consensus_raw_positive"]:
        s = bytes.fromhex(it["script_hex"])
        p = LG.cnamescript_parse(s)
        ok = (p is not None and p["op"] == it["expected_op"] and p["args"][0].hex() == it["expected_name_hex"]
              and p["args"][-1].hex() == it["expected_value_hex"] and p["trailing"].hex() == it["expected_trailing_spk_hex"])
        sder, swhy = strict(s)
        row("namecoin_prefix_scripts.consensus_raw_positive#" + it["id"], PASS if ok else ("FAIL-DERIVE", "parse"), PASS,
            "SPEC-02 §3.2 consensus CNameScript grammar (binary-safe)", "", alt={"S": list(sder), "S_note": swhy})
    for it in d["opreturn_criticality"]:
        try:
            fr = LG.decode_opreturn(bytes.fromhex(it["script_hex"]))
            got = frame_as_vector_dict(fr)
            der = PASS if got == it["decoded"] else ("FAIL-DERIVE", "decoded %s" % got)
        except LG.FrameErr as e:
            der, got = REF("CHAIN_FRAME_INVALID"), str(e)
        row("opreturn_criticality#" + it["id"], der, PASS, "SPEC-02 §5.2 steps 1,3,4 + registry ranges",
            "decoded keys asserted by the vector: %s" % sorted(it["decoded"]))
    for it in d["opreturn_frames"]:
        try:
            fr = LG.decode_opreturn(bytes.fromhex(it["script_hex"]))
            got = frame_as_vector_dict(fr)
            ok = got == it["decoded"] and it["script_bytes"] == len(bytes.fromhex(it["script_hex"])) and it["action"] == got["action"]
            der = PASS if ok else ("FAIL-DERIVE", "decoded %s vs %s" % (got, it["decoded"]))
        except LG.FrameErr as e:
            der = REF("CHAIN_FRAME_INVALID")
        row("opreturn_frames#" + it["id"], der, PASS, "SPEC-02 §5.2 + registry/opreturn-actions.json")
    for it in d["opreturn_ignored"]:
        fr = LG.decode_opreturn(bytes.fromhex(it["script_hex"]))
        row("opreturn_ignored#" + it["id"], PASS if fr is None else ("FAIL-DERIVE", "not ignored"), PASS, "SPEC-02 §5.2 SLSC MUST be ignored")
    for it in d["opreturn_negative"]:
        try:
            LG.decode_opreturn(bytes.fromhex(it["script_hex"]))
            der, why = PASS, ""
        except LG.FrameErr as e:
            der, why = REF("CHAIN_FRAME_INVALID"), str(e)
        row("opreturn_negative#" + it["id"], der, REF(it["expected_refusal"]), "SPEC-02 §5.2 steps 1-5", why)
    for it in d["script_policies"]:
        ws, spk = LG.compile_policy(it["policy"])
        why = PL.check_script_policy(it["policy"])
        ok = spk.hex() == it["script_pubkey_hex"] and len(spk) == it["script_pubkey_bytes"] and ((it.get("witness_script_hex") or "") == (ws.hex() if ws else "")) and not why
        row("script_policies#" + it["id"], PASS if ok else ("FAIL-DERIVE", why or "compile"), PASS, "SPEC-02 §3.1 compilation table")
    for it in d["script_policies_negative"]:
        why = PL.check_script_policy(it["policy"])
        row("script_policies_negative#" + it["id"], REF("CHAIN_SCRIPT_UNSUPPORTED") if why else PASS, REF(it["expected_refusal"]),
            "SPEC-02 §3.1 / SPEC-01 Step 9b.6", why or "")
    out = os.path.join(HERE, "derive_ledger_goldens.json")
    json.dump({"rows": ROWS, "cpfp_anchor_constants_match_spec": cpfp_ok}, open(out, "w"), indent=1)
    bad = [r for r in ROWS if not r["match"]]
    for r in ROWS:
        alt = ""
        if r["alt"]:
            alt = " | alt " + json.dumps(r["alt"])
        print("%-4s %-75s derived=%-32s expected=%-32s %s%s" % ("OK" if r["match"] else "DIFF", r["id"][:75], "/".join(r["derived"])[:32],
                                                           "/".join(r["expected"]), (r["note"] or "")[:100], alt[:220]))
    c_diff = [r["id"] for r in ROWS if r["alt"] and "C" in r["alt"] and tuple(r["alt"]["C"]) != tuple(r["expected"])]
    s_diff = [r["id"] for r in ROWS if r["alt"] and "S" in r["alt"] and tuple(r["alt"]["S"]) != tuple(r["expected"])]
    print("\nledger suite: %d/%d rows reproduced from SPEC/registry text (primary readings); cpfp_anchor constants match SPEC-02: %s"
          % (len(ROWS) - len(bad), len(ROWS), cpfp_ok))
    print("namecoin_prefix_scripts positive/negative under consensus reading C (RUNNERS §1 + SPEC-02 rule 3): %d row(s) flip: %s" % (len(c_diff), c_diff))
    print("namecoin_prefix_scripts consensus_raw_positive under strict reading S: %d row(s) flip: %s" % (len(s_diff), s_diff))
    for r in bad:
        print("  NOT REPRODUCED: %s derived %s expected %s note=%s" % (r["id"], r["derived"], r["expected"], r["note"]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
