#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room): two POSITIVE vectors whose expected outcome rests on lineage
`prev_input.sighash_bytes` metadata that contradicts the materialized transaction's own witness.

Normative anchors:
  vectors/RUNNERS.md:124  "When inputs[i].witness ... is present, verifiers MUST parse raw witness stack items directly
                           ... to evaluate Witness Profile W, consensus CastToBool, and signature-position-only
                           sighash_bytes extraction."
  spec/SPEC-02:203-204    Witness Profile W on ALL anchoring txs incl. 0x13; P2WPKH sig "ending with 0x01 (SIGHASH_ALL)"
  spec/SPEC-02:147        owner-authored iff "every authorizing ECDSA signature in that input's witness ... ending with
                           sighash byte 0x01"
  spec/SPEC-04:241-247    0x13 inertness filter (i)-(v) and "unconditionally promote" at H == h_13 + delay_blocks

For each case the script (1) shows lineage sighash_bytes != DER sighash byte in the witness of the same input, (2) checks
Witness Profile W (P2WPKH shape, HASH160(pk) == trailing script, empty scriptSig, DER sig ending 0x01) on every input of
tx13 and T_offer, (3) walks every SPEC-04:244 (i)-(v) condition with the witness-derived sighash and the maturity rule,
and (4) reports whether the text-derived outcome (B_2 promoted, or 0x13 not "rejected") contradicts the expected
post-conditions (expect_active_name / expect_rebind_outcome). Run from repo root with the venv python.
Prints exactly one RESULT line; exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P  # noqa: E402
from physical_checker import der_sighash_bytes  # noqa: E402

CASES = ("d12-h1-non-sighash-all-0x13-inert-admit", "d19-mc3-v13-t-offer-non-owner-authored-rejected")
D_MAIN = 36000


def jcs(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def prev_spk(txs, lin_out, i):
    ptx = txs.get(i["prev_txid"])
    if isinstance(ptx, dict):
        o = (ptx.get("outputs") or {}).get(str(i["prev_vout"]))
        if isinstance(o, dict):
            return o["script_pubkey_hex"]
    return lin_out.get((i["prev_txid"], i["prev_vout"])) or i.get("prevout_script_pubkey_hex")


def w_ok(txs, lin_out, tx):
    """SPEC-02 §5.1 Witness Profile W for P2WPKH-trailing prevouts (all inputs here are P2WPKH)."""
    for i in tx.get("inputs") or []:
        spk = prev_spk(txs, lin_out, i)
        pn = P.parse_name_script(spk or "")
        tr = pn["trailing"] if pn else bytes.fromhex(spk or "")
        w = i.get("witness") or []
        if i.get("script_sig_hex", "") != "" or len(w) != 2 or len(tr) != 22 or tr[:2] != b"\x00\x14":
            return False
        if P.hash160(bytes.fromhex(w[-1])) != tr[2:]:
            return False
        if der_sighash_bytes(w[:1]) != [0x01]:
            return False
    return True


def main() -> int:
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    by_id = {c["id"]: c for c in sec["cases"]}
    confirmed = []
    for cid in CASES:
        c = by_id[cid]
        inp = c["inputs"]; ch = inp["chain"]; txs = ch["txs"]; tip = ch["tip_height"]
        lin_out = {}
        upd = {}
        for nm, rec in ch["names"].items():
            for u in rec["updates"]:
                lin_out[(u["txid"], u["vout"])] = u["output_script_hex"]
                upd[u["txid"]] = (nm, rec, u)
        # locate the 0x13 frame
        t13 = fr = None
        for t, tx in txs.items():
            for vk, o in (tx.get("outputs") or {}).items():
                if o["script_pubkey_hex"].startswith("6a05534c4e4b13"):
                    t13, b = t, bytes.fromhex(o["script_pubkey_hex"])
                    p = b[8:8 + b[7]]
                    fr = dict(cand=p[1:33].hex(), b2=p[33:65].hex(), b2v=int.from_bytes(p[65:69], "little"),
                              delay=int.from_bytes(p[69:73], "little"))
        tx13 = txs[t13]; h13 = tx13["confirmed_height"]
        b1_name, b1_rec, u13 = upd[t13]
        b2_name = next(nm for nm, rec in ch["names"].items() if rec["registration"]["txid"] == fr["b2"])
        b2_rec = ch["names"][b2_name]
        print(f"== {cid} (expected {c['expected_verdict']}; expect_active_name={inp.get('expect_active_name')}, "
              f"expect_rebind_outcome={inp.get('expect_rebind_outcome')})")
        print(f"   0x13 in {t13[:12]}@{h13}: cand={fr['cand'][:12]} b2_reg={fr['b2'][:12]}:{fr['b2v']} ({b2_name}) delay={fr['delay']}")
        # (1) contradiction: lineage sighash_bytes vs witness, for every update with prev_input
        contra = []
        for txid, (nm, rec, u) in upd.items():
            pi = u.get("prev_input")
            tx = txs.get(txid)
            if not (isinstance(pi, dict) and isinstance(tx, dict)):
                continue
            i = next((x for x in tx.get("inputs") or [] if (x["prev_txid"], x["prev_vout"]) == (pi["txid"], pi["vout"])), None)
            if i is None or "witness" not in i:
                continue
            ws = sorted(set(der_sighash_bytes(i["witness"])))
            if ws != sorted(set(pi["sighash_bytes"])):
                contra.append((nm, txid, pi["sighash_bytes"], ws))
                print(f"   CONTRADICTION {nm} update {txid[:12]}@{u['confirmed_height']}: lineage prev_input.sighash_bytes="
                      f"{pi['sighash_bytes']} but witness DER sighash={ws} (RUNNERS.md:124: witness is parsed directly)")
        # (2)+(3) walk SPEC-04:244 with witness-derived sighash
        origin = inp["origin_bundle"]["origin"]; op = origin.get("payload", origin)
        origin_id = hashlib.sha256(jcs(op)).hexdigest()
        nr = op.get("name_recovery") or {}
        min_d = 144 if nr.get("mode") == "none" else max(144, nr.get("delay_blocks", 0))
        val13 = P.parse_name_script(u13["output_script_hex"])["pushes"][-1]
        prev13 = b1_rec["updates"][b1_rec["updates"].index(u13) - 1]
        consent = [i for i in tx13["inputs"] if (i["prev_txid"], i["prev_vout"]) != (prev13["txid"], prev13["vout"])
                   and not P.parse_name_script(prev_spk(txs, lin_out, i) or "")]
        b2_tr = P.parse_name_script(b2_rec["updates"][0]["output_script_hex"])["trailing"].hex()
        qual = []
        for i in consent:
            ptx = txs.get(i["prev_txid"])
            if not isinstance(ptx, dict) or i["prev_txid"] not in upd:
                continue
            nm, rec, u = upd[i["prev_txid"]]
            if rec is not b2_rec:
                continue
            k = rec["updates"].index(u)
            prev = rec["updates"][k - 1]
            spends_prev = any((x["prev_txid"], x["prev_vout"]) == (prev["txid"], prev["vout"]) for x in ptx["inputs"])
            self_update = P.parse_name_script(u["output_script_hex"])["trailing"].hex() == P.parse_name_script(prev["output_script_hex"])["trailing"].hex()
            out_spk = ptx["outputs"][str(i["prev_vout"])]["script_pubkey_hex"]
            if (ptx.get("version") == P.NAMECOIN_TX_VERSION and u["confirmed_height"] < h13 and spends_prev and self_update
                    and w_ok(txs, lin_out, ptx) and out_spk == b2_tr):
                qual.append(i["prev_txid"])
        b2_fu = b2_rec["updates"][0]
        checks = {
            "(i) tx13 nVersion == 0x7100": tx13.get("version") == P.NAMECOIN_TX_VERSION,
            "(i) tx13 writes canonical {} / OP_0": val13 in (b"{}", b""),
            "(i) tx13 passes Witness Profile W on every input (witness sighash 0x01)": w_ok(txs, lin_out, tx13),
            "(i) tx13 non-transfer (new_spk == prev_spk)": P.parse_name_script(u13["output_script_hex"])["trailing"] == P.parse_name_script(prev13["output_script_hex"])["trailing"],
            f"(ii) delay {fr['delay']} in [{min_d}, 35000]": min_d <= fr["delay"] <= 35000,
            "(iii) exactly one qualifying T_offer consent input (W, SIGHASH_ALL, 0x7100, h_offer<h_13, on b2_reg, spk==B_2 trailing)": len(qual) == 1,
            "(iv) b2 name UTF-8": True if b2_name.encode().decode("utf-8") else False,
            "(v) b2_reg is a confirmed FIRSTUPDATE at h_fu <= h_13, unexpired, != B_1 registration": (
                b2_fu["op"] == "NAME_FIRSTUPDATE" and b2_fu["confirmed_height"] <= h13 and h13 < b2_fu["confirmed_height"] + D_MAIN
                and fr["b2"] != b1_rec["registration"]["txid"]),
            f"maturity H = h_13 + delay = {h13 + fr['delay']} <= tip {tip}": h13 + fr["delay"] <= tip,
            "no 0x10 / 0x0c frame confirmed after h_13 on B_1 or b2_reg": not any(
                o["script_pubkey_hex"][:14] in ("6a05534c4e4b10", "6a05534c4e4b0c") and txs[t].get("confirmed_height", 0) >= h13
                for t in txs for o in (txs[t].get("outputs") or {}).values()),
            "B_2 owner script unchanged over [h_offer, H]": len({P.parse_name_script(u["output_script_hex"])["trailing"].hex()
                                                                 for u in b2_rec["updates"] if u["confirmed_height"] <= h13 + fr["delay"]}) == 1,
        }
        alien = []
        for u in b2_rec["updates"]:
            v = P.parse_name_script(u["output_script_hex"])["pushes"][-1]
            try:
                lo = (json.loads(v.decode()) if v else {}).get("link", {}).get("origin")
            except ValueError:
                lo = None
            if lo is not None and (lo != origin_id or u["confirmed_height"] < h13 + fr["delay"]):
                alien.append((u["txid"][:12], u["confirmed_height"], lo[:12]))
            if lo == origin_id and u["confirmed_height"] >= h13 + fr["delay"]:
                print(f"   B_2 Step-3 activation candidate {u['txid'][:12]}@{u['confirmed_height']} writes link.origin == origin_id")
        checks["B_2 wrote no alien link.origin before maturity"] = not alien
        for k, v in checks.items():
            print(f"   [{'ok' if v else 'FAIL'}] {k}")
        promotes = all(checks.values())
        exp_active = inp.get("expect_active_name")
        exp_rebind = inp.get("expect_rebind_outcome")
        derived_active = b2_name if promotes else b1_name
        derived_rebind = "promoted" if promotes else "rejected"
        mism = (exp_active is not None and exp_active != derived_active) or (exp_rebind is not None and exp_rebind != derived_rebind)
        print(f"   text-derived (witness sighash): 0x13 {'passes the inertness filter -> B_2 unconditionally promoted (SPEC-04:247)' if promotes else 'inert'}"
              f"; derived active name={derived_active}, rebind outcome={derived_rebind}; expected active={exp_active}, rebind={exp_rebind}")
        bad_spk_rule = [x for x in contra if x[2] != [1]]
        if contra and promotes and mism and bad_spk_rule:
            confirmed.append(cid)
    if len(confirmed) == len(CASES):
        print(f"RESULT: CONFIRMED {len(confirmed)} positive vectors ({', '.join(confirmed)}) expect a non-SIGHASH_ALL outcome that exists only in "
              f"lineage prev_input.sighash_bytes; the materialized witness (which RUNNERS.md:124 says MUST be parsed) is SIGHASH_ALL and every "
              f"other SPEC-04:244 condition passes, so the text-derived outcome promotes B_2 instead")
        return 0
    print(f"RESULT: NOT-CONFIRMED only {len(confirmed)}/{len(CASES)} cases show a load-bearing lineage-vs-witness sighash contradiction")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
