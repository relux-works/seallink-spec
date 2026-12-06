#!/usr/bin/env python3
"""Digest impact of plausible alternative readings of draft.23 RUNNERS/SPEC text (slice A).

Starts from the clean-room derived.ndjson (== canonical, 3,261 rows) and applies one reading at a time.  For readings
under which an implementation observes a different outcome than the vector expects, the row is re-emitted with
ok=false and the OBSERVED verdict/code (RUNNERS §7.1 :375 does not say which verdict an ok=false row carries; any
choice changes the digest).  Prints rows changed and the resulting sha256 per variant.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ledger as LG  # noqa: E402
import rfc9162_lib as R  # noqa: E402
from derive_ndjson import jcs  # noqa: E402

BASE = [json.loads(l) for l in open(os.path.join(HERE, "derived.ndjson"), encoding="utf-8")]


def digest(rows):
    return hashlib.sha256("".join(jcs(r) + "\n" for r in rows).encode()).hexdigest()


def with_changes(changes):
    rows = [dict(r) for r in BASE]
    idx = {(r["suite"], r["id"]): i for i, r in enumerate(rows)}
    for (suite, rid), (verdict, code) in changes.items():
        i = idx[(suite, rid)]
        rows[i].update(ok=False, verdict=verdict, refusal_code=code)
    return rows


def main():
    base = digest(BASE)
    out = [("V0 clean-room derivation (canonical)", 0, base)]
    W = "wire-jcs-and-hashes.json"
    L = "ledger-scripts-and-opreturn.json"
    d = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    led = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    # V1: RUNNERS:277 read as requiring *_bad_sig negatives per algorithm (synthesized REFUSE rows)
    extra = [{"id": "device_signature_algorithms#%s_bad_sig" % k, "ok": True, "refusal_code": "WIRE_SIGNATURE", "suite": W, "verdict": "REFUSE"}
             for k in d["device_signature_algorithms"] if k != "rule"]
    rows = [dict(r) for r in BASE]
    pos = max(i for i, r in enumerate(rows) if r["id"].startswith("device_signature_algorithms#"))
    merged = [r for r in rows[:pos + 1] if not r["id"].startswith("device_signature_algorithms#")] + sorted(
        extra + [r for r in rows if r["id"].startswith("device_signature_algorithms#")], key=lambda r: r["id"]) + rows[pos + 1:]
    out.append(("V1 RUNNERS:277 '*_bad_sig negatives' synthesized as 5 extra rows", 5, digest(merged)))
    # V2: §7.2 :395 dict-section rule applied to merkle_batch_0x02 (sorted member keys) instead of :304 fixed order
    rows = [dict(r) for r in BASE]
    mb = [i for i, r in enumerate(rows) if r["id"].startswith("merkle_batch_0x02#")]
    blk = [rows[i] for i in mb]
    order = {"merkle_root": 0, "negative_tampered_proof": 1, "proofs": 2}
    blk2 = sorted(blk, key=lambda r: (order["merkle_root"] if r["id"].endswith("#root") else order["negative_tampered_proof"]
                                      if r["id"].endswith("negative_tampered_proof") else order["proofs"], blk.index(r)))
    for j, i in enumerate(mb):
        rows[i] = blk2[j]
    out.append(("V2 :395 dict rule on merkle_batch_0x02 (overridden by :304 'exact fixed order')", sum(1 for a, b in zip(blk, blk2) if a != b), digest(rows)))
    # V3: RUNNERS:308 literal 'reg_txid/reg_vout [on 0x0c/0x13]' asserted on decoded 0x13 frames -> assertion fails
    ch = {}
    for it in led["opreturn_frames"]:
        if it["action"] == "0x13" and ("reg_txid" not in it["decoded"] or "reg_vout" not in it["decoded"]):
            ch[(L, "opreturn_frames#" + it["id"])] = ("PASS", "")
    out.append(("V3 :308 'reg_txid/reg_vout on 0x13' asserted literally (vector uses b2_reg_*)", len(ch), digest(with_changes(ch))))
    # V4: :307 'asserts expected_action/expected_criticality/expected_loc_type' -> fields absent -> assertion cannot pass
    ch = {(L, "opreturn_criticality#" + it["id"]): ("PASS", "") for it in led["opreturn_criticality"]
          if not {"expected_action", "expected_criticality"} <= set(it)}
    out.append(("V4 :307 expected_action/expected_criticality/expected_loc_type asserted literally (absent)", len(ch), digest(with_changes(ch))))
    # V5: namecoin_prefix_scripts positive/negative under consensus reading (RUNNERS §1 :17 + SPEC-02 §3.2 rule 3)
    ch = {}
    for it in led["namecoin_prefix_scripts"]["negative"]:
        s = bytes.fromhex(it["script_hex"])
        p = LG.cnamescript_parse(s)
        t = p["trailing"] if p else b""
        segwit = p is not None and ((len(t) == 22 and t[:2] == b"\x00\x14") or (len(t) == 34 and t[:2] == b"\x00\x20"))
        minimal = p is not None and all(LG.minimal_push(rp, x) for rp, x in zip(p["pushes"], p["args"]))
        if p is not None and segwit and minimal:
            ch[(L, "namecoin_prefix_scripts.negative#" + it["id"])] = ("PASS", "")
    out.append(("V5 namecoin_prefix_scripts.negative[] parsed as consensus CNameScript (RUNNERS:17 + SPEC-02 rule 3)", len(ch), digest(with_changes(ch))))
    # V6: SPEC-05:195 '(fn = m-1, sn = n-1, shifting right while fn & 1' read as shifting fn only
    ch = {}
    for it in d["rfc9162_consistency_proofs"]:
        a = (it["first"], it["second"], bytes.fromhex(it["first_root"]), bytes.fromhex(it["second_root"]), [bytes.fromhex(h) for h in it["hashes"]])
        if R.verify_consistency_spec05_literal(*a, shift_sn=False) != it["expected_valid"]:
            ch[(W, "rfc9162_consistency_proofs#" + it["id"])] = ("REFUSE", "CHAIN_FRAME_INVALID") if it["expected_valid"] else ("PASS", "")
    out.append(("V6 SPEC-05:195 'shifting right while fn & 1' shifts fn only (not sn)", len(ch), digest(with_changes(ch))))
    # V7: draft.22 SPEC-05:195 wording (regression baseline for prior H-1)
    ch = {}
    for it in d["rfc9162_consistency_proofs"]:
        a = (it["first"], it["second"], bytes.fromhex(it["first_root"]), bytes.fromhex(it["second_root"]), [bytes.fromhex(h) for h in it["hashes"]])
        if R.verify_consistency_d22_text(*a) != it["expected_valid"]:
            ch[(W, "rfc9162_consistency_proofs#" + it["id"])] = ("REFUSE", "CHAIN_FRAME_INVALID")
    out.append(("V7 draft.22 SPEC-05:195 wording (prior H-1) for reference", len(ch), digest(with_changes(ch))))
    # V8: identity-point Ed25519 pk coded per SPEC-01:63 (WIRE_KEY) instead of RUNNERS:278 (WIRE_SIGNATURE)
    ch = {(W, "ed25519_speccheck#ed25519-small-order-identity-pk"): ("REFUSE", "WIRE_KEY")}
    out.append(("V8 ed25519_speccheck identity-pk coded WIRE_KEY (SPEC-01:63) -- now excluded by RUNNERS:278", 1, digest(with_changes(ch))))
    print("%-104s %5s  %s" % ("reading", "rows", "sha256"))
    for name, n, h in out:
        print("%-104s %5d  %s%s" % (name, n, h, "  (== canonical)" if h == base else ""))
    json.dump(out, open(os.path.join(HERE, "alt_readings.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
