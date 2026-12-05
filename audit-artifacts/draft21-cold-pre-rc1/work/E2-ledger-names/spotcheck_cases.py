#!/usr/bin/env python3
"""Task 3/4 spot-check: derive, from SPEC-02/SPEC-04/PROFILE-artifact text only, the decisive outcome of 16
security-conformance cases touching 0x13 / 0x0c / CNameScript / tip_value_validated, and compare with the vector.

The derivation is targeted: it mechanically extracts the facts the tested rule depends on (frames, heights, consent
inputs, b2_reg presence/absence evidence, lineage authorship flags, values) and applies the clause named in the
'rule' column; the rest of each fixture is assumed valid (that assumption is stated per row)."""
import json, os, struct, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C

MAXD = 35000


def frames_of(u, txs):
    out = []
    srcs = [u.get("opreturn_hex") or ""] + [x.get("script_pubkey_hex", "") for x in (u.get("opreturns") or [])]
    tx = txs.get(u.get("txid")) or {}
    srcs += [o.get("script_pubkey_hex", "") for o in (tx.get("outputs") or {}).values()]
    for s in srcs:
        if s.startswith("6a05534c4e4b"):
            try:
                d = C.decode_slnk(bytes.fromhex(s))
                if d not in out:
                    out.append(d)
            except C.Refuse as e:
                out.append({"bad": e.why})
    return out


def registration_of(txid, txs, names, depth=0):
    for l in names.values():
        for u in l.get("updates") or []:
            if u.get("txid") == txid:
                r = l.get("registration")
                return (r["txid"], r["vout"]) if r else None
    return None


def x13(c):
    inp = c["inputs"]; ch = inp["chain"]; txs = ch.get("txs") or {}; names = ch.get("names") or {}
    ob = inp["origin_bundle"]; nr = ob["origin"]["payload"].get("name_recovery") or {}
    b1 = ob.get("name_binding", {}).get("name")
    eval_h = inp.get("at_height", ch.get("tip_height"))
    res = []
    for n, l in names.items():
        ups = l.get("updates") or []
        for i, u in enumerate(ups):
            for d in frames_of(u, txs):
                if d.get("action") != 0x13:
                    continue
                h13 = u["confirmed_height"]
                prev = ups[i - 1] if i else None
                facts = {"name": n, "h13": h13, "delay": d["delay_blocks"], "b2_reg": d["b2_reg_txid"][:10] + ":%d" % d["b2_reg_vout"]}
                sig_all = (u.get("prev_input") or {}).get("sighash_bytes") == [1]
                same_spk = prev is not None and prev.get("output_script_hex", "")[-44:] == u.get("output_script_hex", "")[-44:]
                lo = max(144, nr.get("delay_blocks") or 144) if nr.get("mode") == "dual_party_delayed" else 144
                q = []
                for inn in (txs.get(u["txid"]) or {}).get("inputs") or []:
                    ptx = txs.get(inn.get("prev_txid"))
                    if not ptx or ptx.get("version") != 0x7100:
                        continue
                    o = (ptx.get("outputs") or {}).get(str(inn.get("prev_vout")))
                    if not o or C.parse_cnamescript(bytes.fromhex(o["script_pubkey_hex"])):
                        continue
                    reg = registration_of(inn["prev_txid"], txs, names)
                    if reg == (d["b2_reg_txid"], d["b2_reg_vout"]) and (ptx.get("confirmed_height") or 1 << 60) < h13:
                        q.append(inn["prev_txid"][:10])
                b2tx = txs.get(d["b2_reg_txid"])
                facts.update({"sighash_all": sig_all, "non_transfer": same_spk, "delay_ok": lo <= d["delay_blocks"] <= MAXD,
                              "lo": lo, "qualifying_offers": q, "b2_in_txs": b2tx is not None,
                              "b2_absent_evidence": d["b2_reg_txid"] in (ch.get("absent_txids") or []) and ch.get("txindex") is True})
                if not (sig_all and same_spk):
                    st = "inert(i)"
                elif not facts["delay_ok"]:
                    st = "inert(ii)"
                elif len(q) != 1:
                    st = "inert(iii)"
                elif not b2tx:
                    st = "inert(v)" if facts["b2_absent_evidence"] else "INCOMPLETE(v)"
                else:
                    st = "opened"
                facts["state"] = st
                res.append(facts)
    states = [r["state"] for r in res]
    if any(s == "INCOMPLETE(v)" for s in states):
        derived = ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    elif all(s.startswith("inert") for s in states):
        derived = ("ADMIT_*", "B_1 survives")
    else:
        opened = [r for r in res if r["state"] == "opened"][0]
        derived = ("REFUSE", "RECOVERY_FORBIDDEN") if eval_h < opened["h13"] + opened["delay"] else ("ADMIT_*", "promote b2_reg (B_2 invariants/Step-3 assumed)")
    return res, derived, b1


def match_x13(c, derived, b1):
    ev, er = c["expected_verdict"], c["expected_refusal"]
    if derived[0] == "ADMIT_*":
        ok = ev.startswith("ADMIT")
        exp_name = c["inputs"].get("expect_active_name")
        if derived[1] == "B_1 survives" and exp_name not in (None, b1):
            ok = False
        return ok
    return (ev, er) == derived


def x0c(c):
    inp = c["inputs"]; ch = inp["chain"]; txs = ch.get("txs") or {}; names = ch.get("names") or {}
    out = []
    for txid, tx in txs.items():
        for o in (tx.get("outputs") or {}).values():
            s = o.get("script_pubkey_hex", "")
            if s.startswith("6a05534c4e4b0c"):
                d = C.decode_slnk(bytes.fromhex(s))
                tgt = (d["target_reg_txid"], d["target_reg_vout"])
                lin = next((l for l in names.values() if l.get("registration") and (l["registration"]["txid"], l["registration"]["vout"]) == tgt), None)
                fu = (lin or {}).get("updates", [None])[0]
                val = None
                if fu:
                    p = C.parse_cnamescript(bytes.fromhex(fu["output_script_hex"]))
                    val = json.loads(p["args"][2].decode()) if p else None
                out.append({"h": tx.get("confirmed_height"), "target": tgt[0][:10], "target_tx_in_txs": tgt[0] in txs,
                            "target_absent_evidence": tgt[0] in (ch.get("absent_txids") or []),
                            "lineage": bool(lin), "fu_self_funded": (fu or {}).get("firstupdate_self_funded"),
                            "owner_policy_kind": ((fu or {}).get("owner_policy") or {}).get("kind"),
                            "link": (val or {}).get("link")})
    rec = sorted(out, key=lambda r: r["h"])[-1]  # latest 0x0c = recovery T_rec
    origin_id = (inp["origin_bundle"].get("recovery_bindings") or [{}])[0].get("origin_id")
    if not rec["target_tx_in_txs"] and not rec["target_absent_evidence"]:
        derived = ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")  # SPEC-04:209 positive-absence rule
        rule = "SPEC-04:209 missing target evidence -> ORIGIN_STATUS_INCOMPLETE"
    elif rec["fu_self_funded"] and (rec["link"] or {}).get("origin") == origin_id:
        derived = ("ADMIT_*", "promote target (D21-FIX-13: unknown_unspent_spk never aborts)")
        rule = "SPEC-04:209-211 invariants hold; D21-FIX-13"
    else:
        derived = ("ADMIT_*", "aborted_rec_invalid -> B_k")
        rule = "SPEC-04:210"
    return out, derived, rule


def nr13(c):
    inp = c["inputs"]; ch = inp["chain"]; txs = ch.get("txs") or {}
    l = ch["names"][inp["name"]]
    at = inp.get("at_height")
    hits = []
    for i, u in enumerate(l["updates"]):
        for d in frames_of(u, txs):
            if d.get("action") == 0x13 and (u.get("prev_input") or {}).get("sighash_bytes") == [1]:
                hits.append(u["confirmed_height"])
    live_or_after = [h for h in hits if at is None or at >= h]
    derived = ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") if live_or_after and not inp.get("origin_bundle") else ("ADMIT", None)
    return {"owner_authored_0x13_heights": hits, "at_height": at}, derived, "SPEC-02:268 0x13 forward-only"


def nr_u2u(c):
    l = c["inputs"]["chain"]["names"][c["inputs"]["name"]]
    u0, u1 = l["updates"][0], l["updates"][1]
    facts = {"u0_owner_policy": u0["owner_policy"]["kind"], "u0_self_funded": u0.get("firstupdate_self_funded"),
             "u1_owner_policy": u1["owner_policy"]["kind"], "prev_policy_unknown_unspent": u0["owner_policy"]["kind"] == "unknown_unspent_spk",
             "require_writer": c["inputs"].get("require_writer")}
    # SPEC-02:149-151: registrar/omitted fsf FIRSTUPDATE -> non-owner; update from unsupported_script cannot satisfy
    # compile(prev_owner_policy) -> non-owner transfer, inert; unknown_unspent_spk only fails closed as a PREVIOUS policy.
    derived = ("ADMIT", None) if not facts["prev_policy_unknown_unspent"] and facts["require_writer"] is False else ("REFUSE", "?")
    return facts, derived, "SPEC-02:149-151 + :138 inert non-owner values"


def t2(c, kind):
    inp = c["inputs"]; pg = inp["page"]
    if kind == "t2_empty":
        ec = inp["expected_cursor"]
        derived = ("REFUSE", "TICKET_PROOF_INVALID") if (not pg["updates"] and not pg["has_more"] and ec["writer_verified"] and not ec["tip_value_validated"]) else None
        return {"writer_verified": ec["writer_verified"], "tip_value_validated": ec["tip_value_validated"]}, derived, "PROFILE-artifact-v1:68,70"
    if kind == "t2_spoof":
        nc = pg["next_cursor"]
        raw = bytes.fromhex(pg["updates"][-1]["tx_hex"])
        val = None
        for spk in _outs(raw):
            p = C.parse_cnamescript(spk)
            if p:
                val = p["args"][-1]
        v = json.loads(val)
        link_ok = isinstance(v.get("link"), dict)  # name-value.schema.json: link is an object
        derived = ("REFUSE", "TICKET_PROOF_INVALID") if (nc["tip_value_validated"] is True and not link_ok) else ("ADMIT", None)
        return {"tip_value": val.decode(), "schema_ok": link_ok, "next_cursor.tip_value_validated": nc["tip_value_validated"]}, derived, "PROFILE-artifact-v1:68 exact equality"
    if kind == "t2_inert":
        info = []
        prev_trailing = None
        for u in pg["updates"]:
            for spk in _outs(bytes.fromhex(u["tx_hex"])):
                p = C.parse_cnamescript(spk)
                if p:
                    try:
                        p["args"][-1].decode("utf-8"); u8 = True
                    except UnicodeDecodeError:
                        u8 = False
                    transfer = prev_trailing is not None and p["trailing"] != prev_trailing
                    info.append({"op": p["op"], "transfer": transfer, "utf8_value": u8})
                    prev_trailing = p["trailing"]
        bad = [i for i in info if not i["utf8_value"] and not i["transfer"]]
        derived = ("ADMIT", None) if not bad else ("REFUSE", "TICKET_PROOF_INVALID")
        return info, derived, "SPEC-02:138,151 / PROFILE-artifact-v1:71 non-owner inert"


def _outs(b):
    def vi(pc):
        v = b[pc]
        if v < 0xFD: return v, pc + 1
        if v == 0xFD: return struct.unpack_from("<H", b, pc + 1)[0], pc + 3
        return struct.unpack_from("<I", b, pc + 1)[0], pc + 5
    pc = 6 if (b[4] == 0 and b[5] == 1) else 4
    n, pc = vi(pc)
    for _ in range(n):
        pc += 36; sl, pc = vi(pc); pc += sl + 4
    n, pc = vi(pc); res = []
    for _ in range(n):
        pc += 8; sl, pc = vi(pc); res.append(b[pc:pc + sl]); pc += sl
    return res


CASES = [
    ("d21-fix12-unconsented-0x13-truncated-b2-inert-admit", "x13"),
    ("d16-h12-voluntary-rebind-delay-35001-namecoin-profile-refuse", "x13"),
    ("d14-m05-unknown-preimage-delay-over-35000-rejected", "x13"),
    ("d17-mut-0x13-delay-min-144-promotes", "x13"),
    ("d11-bnd-b2-t-offer-at-exact-h13-rejected", "x13"),
    ("d18-dec2-0x13-unconsented-t-offer-rejected", "x13"),
    ("d17-dec2-0x13-unregistered-b2-reg-inert-b1-survives", "x13"),
    ("d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete", "x13"),
    ("d11-0x13-delay-window-exact-minus1-refuse", "x13"),
    ("d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit", "x0c"),
    ("d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse", "x0c"),
    ("d10-f3-name-history-0x13-critical-reserved-incomplete", "nr13"),
    ("d11-0x13-resolve-name-before-h13-with-later-feh-admit", "nr13"),
    ("d21-fix08-t1-unsupported-prev-to-segwit-unknown-unspent-inert-admit", "nr_u2u"),
    ("d21-fix08-t2-non-owner-non-utf8-update-inert-admit", "t2_inert"),
    ("d21-fix09-t2-spoofed-tip-value-validated-true-refuse", "t2_spoof"),
    ("d21-fix09-t2-empty-tail-unvalidated-tip-refuse", "t2_empty"),
]


def main():
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    byid = {c["id"]: c for c in doc["cases"]}
    nmatch = 0
    for cid, kind in CASES:
        c = byid[cid]
        exp = (c["expected_verdict"], c["expected_refusal"])
        if kind == "x13":
            facts, derived, b1 = x13(c); ok = match_x13(c, derived, b1); rule = "SPEC-04:241-246 (i)-(v), :255"
        elif kind == "x0c":
            facts, derived, rule = x0c(c); ok = (derived[0] == "ADMIT_*" and exp[0].startswith("ADMIT")) or derived == exp
        elif kind == "nr13":
            facts, derived, rule = nr13(c); ok = derived == exp
        elif kind == "nr_u2u":
            facts, derived, rule = nr_u2u(c); ok = derived == exp
        else:
            facts, derived, rule = t2(c, kind); ok = derived == exp
        nmatch += ok
        print("%-5s %-72s exp=%s derived=%s\n      rule: %s\n      facts: %s" % ("MATCH" if ok else "DIFF", cid, exp, derived, rule, json.dumps(facts, default=str)[:900]))
    print("SUMMARY %d/%d spot-checked vectors match the text-derived outcome" % (nmatch, len(CASES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
