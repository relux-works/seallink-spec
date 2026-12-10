#!/usr/bin/env python3
"""Regression of draft.23 slice-D D-02 / REPORT M-15 (positives holding consensus-impossible Namecoin name txs).
Clean-room re-implementation (no prior checker code): for every POSITIVE/UNCERTAIN snapshot check
 (a) materialized FU/UPDATE tx whose inputs carry no NAME_NEW (FU) / no same-name name input (UPDATE);
 (b) name tx nVersion != 0x7100 when version is present (SPEC-02:51, SPEC-04:234);
 (c) two FIRSTUPDATEs of one name where the earlier registration is still live at the later FU height (SPEC-02:51);
 (d) lineage registration outpoint whose materialized output is not a FIRSTUPDATE of that name;
 (e) >1 name outputs or >1 name inputs in one tx (SPEC-04:234).
Prints RESULT: CONFIRMED if any positive still holds such a tx (M-15 not fixed), else NOT-CONFIRMED."""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P
D = {"main": 36000, "regtest": 30}
PRIOR = ["d19-mc3-b2inv-idx0-authorship-guard-rejected", "d19-mc3-v13-missing-b2nrec-same-height-fu-incomplete",
         "d19-mc3-v13-u13-version2-rejected", "d22-fix03-0x13-uoffer-non-name-version-rejected-admit"]
snaps, meta = L.load_all(os.getcwd(), {"security-conformance.json"})
bad = collections.defaultdict(list); prior_seen = {}
for s in snaps:
    if s.scope not in ("positive", "uncertain"): continue
    ch = s.chain; txs = ch.get("txs") or {}
    def spk_of(txid, v, inp=None):
        t = txs.get(txid)
        if t:
            o = (t.get("outputs") or {}).get(str(v))
            if o and o.get("script_pubkey_hex") is not None: return bytes.fromhex(o["script_pubkey_hex"])
        if inp and inp.get("prevout_script_pubkey_hex") is not None: return bytes.fromhex(inp["prevout_script_pubkey_hex"])
        return None
    for txid, t in txs.items():
        outs = [(k, P.parse_cnamescript(bytes.fromhex(o.get("script_pubkey_hex", "")))) for k, o in (t.get("outputs") or {}).items()]
        nouts = [(k, p) for k, p in outs if p and p["op"] in (P.OP_NAME_FIRSTUPDATE, P.OP_NAME_UPDATE)]
        ins = t.get("inputs")
        if nouts and ins:
            pps = [P.parse_cnamescript(spk_of(i["prev_txid"], i["prev_vout"], i) or b"") for i in ins]
            if all(spk_of(i["prev_txid"], i["prev_vout"], i) is not None for i in ins):
                for k, p in nouts:
                    if p["op"] == P.OP_NAME_FIRSTUPDATE and not any(q and q["op"] == P.OP_NAME_NEW for q in pps):
                        bad[s.case_id].append(("a", txid[:10], "FU without NAME_NEW input"))
                    if p["op"] == P.OP_NAME_UPDATE and not any(q and q["op"] in (P.OP_NAME_FIRSTUPDATE, P.OP_NAME_UPDATE) and q["pushes"][0] == p["pushes"][0] for q in pps):
                        bad[s.case_id].append(("a", txid[:10], "UPDATE without same-name name input"))
            if sum(1 for q in pps if q) > 1:
                bad[s.case_id].append(("e", txid[:10], ">1 name inputs"))
        if len(nouts) > 1:
            bad[s.case_id].append(("e", txid[:10], ">1 name outputs"))
        if (nouts or any(P.parse_cnamescript(spk_of(i["prev_txid"], i["prev_vout"], i) or b"") for i in (ins or []))) and isinstance(t.get("version"), int) and t["version"] != 0x7100:
            bad[s.case_id].append(("b", txid[:10], "version %d" % t["version"]))
    # (c) second live FIRSTUPDATE, (d) registration vs materialized tx
    fus = collections.defaultdict(list)
    lins = [(n, l) for n, l in (ch.get("names") or {}).items()] + [(n, l) for n, arr in (ch.get("name_registrations") or {}).items() for l in arr]
    for n, lin in lins:
        ups = lin.get("updates") or []
        if ups and ups[0].get("op") == "NAME_FIRSTUPDATE":
            hs = [u.get("confirmed_height") for u in ups if isinstance(u.get("confirmed_height"), int)]
            fus[n].append((ups[0].get("txid"), min(hs) if hs else None, max(hs) if hs else None))
        reg = lin.get("registration") or {}
        sp = spk_of(reg.get("txid"), reg.get("vout"))
        if sp is not None:
            p = P.parse_cnamescript(sp)
            if not p or p["op"] != P.OP_NAME_FIRSTUPDATE or p["pushes"][0] != n.encode():
                bad[s.case_id].append(("d", (reg.get("txid") or "")[:10], "registration output is not a FIRSTUPDATE of %s" % n))
    d_exp = D.get(ch.get("network"), 36000)
    for n, arr in fus.items():
        arr = sorted(set(arr), key=lambda x: (x[1] or 0))
        for a, b in zip(arr, arr[1:]):
            if a[0] != b[0] and a[2] is not None and b[1] is not None and b[1] < a[2] + d_exp:
                bad[s.case_id].append(("c", b[0][:10], "second FIRSTUPDATE of live name %s" % n))
    if s.case_id in PRIOR or s.case_id.startswith(("d22-fix03-", "d23-fix02-")):
        prior_seen[s.case_id] = len(bad.get(s.case_id, []))
print("positive snapshots with consensus-impossible name txs:", len(bad))
for k, v in sorted(bad.items()):
    print("  ", k, sorted(set(v))[:4])
print("prior M-15 case family status (violations per case):", dict(sorted(prior_seen.items())))
if bad:
    print("RESULT: CONFIRMED %d positive fixtures still hold consensus-impossible name txs" % len(bad)); sys.exit(0)
print("RESULT: NOT-CONFIRMED 0 positive/UNCERTAIN fixtures hold name txs violating (a)-(e); draft.23 M-15 family repaired (%d family cases re-checked)" % len(prior_seen)); sys.exit(1)
