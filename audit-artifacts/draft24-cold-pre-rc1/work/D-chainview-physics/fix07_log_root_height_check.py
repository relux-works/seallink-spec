#!/usr/bin/env python3
"""D24-FIX-07 arithmetic, recomputed from fixture data only:
 h_cp1 = confirmed height of the 0x14 tx spending the root genesis_seal (SPEC-05:110 'log_root_height = h_cp1');
 custody breaks (SPEC-02 §3.3 item 5) from the issuer lineage (non-owner-authored owner_policy change);
 0x0b(log_seal) frames: h_c (LE64) and confirmed height; compares with notes, TEA.log_root_height, log_heads."""
import sys, os, json, struct, hashlib, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P
def jcs(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
cases = [json.loads(l) for l in open(sys.argv[1])]
for c in cases:
    if not c["id"].startswith(("d24-fix07", "d24-fix02", "d24-fix05-cold")): continue
    inp = c["inputs"]; ch = inp.get("chain") or {}
    txs = ch.get("txs") or {}
    # all checkpoint envelopes in inputs
    cps = []
    def walk(o):
        if isinstance(o, dict):
            pl = o.get("payload")
            if isinstance(pl, dict) and pl.get("type") == "seallink-log-checkpoint/1":
                cps.append(o)
            for k, v in o.items():
                if k != "chain": walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
    walk(inp)
    ca = {hashlib.sha256(jcs(e)).hexdigest(): e for e in cps}
    # 0x14 txs and their commitments
    rows = []
    for txid, t in txs.items():
        for vk, o in (t.get("outputs") or {}).items():
            spk = bytes.fromhex(o.get("script_pubkey_hex", ""))
            dec = P.slnk_decode_outer(spk)
            if dec and dec[0] == 0x14:
                com = dec[1][1:33].hex()
                e = ca.get(com)
                rows.append((t.get("confirmed_height"), txid, com, e["payload"].get("seq") if e else None, e["payload"].get("log_id", "")[:10] if e else None,
                             [(i["prev_txid"][:8], i["prev_vout"]) for i in t.get("inputs") or []]))
    rows.sort(key=lambda r: (r[0] or 0))
    gs = inp.get("genesis_seal") or (inp.get("checkpoint") or {}).get("payload", {}).get("genesis_seal_outpoint")
    h_cp1 = None
    for h, txid, com, seq, lid, ins in rows:
        if gs and (gs.get("txid")[:8], gs.get("vout")) in ins:
            h_cp1 = h
    # 0x0b frames + custody breaks on lineages
    breaks = []; zb = []
    for n, lin in (ch.get("names") or {}).items():
        ups = lin.get("updates") or []
        for i, u in enumerate(ups):
            for spkh in [x.get("script_pubkey_hex") for x in (u.get("opreturns") or [])] + ([u["opreturn_hex"]] if u.get("opreturn_hex") else []):
                d = P.slnk_decode_outer(bytes.fromhex(spkh))
                if d and d[0] == 0x0b and len(d[1]) == 42:
                    zb.append((n, u.get("confirmed_height"), struct.unpack("<Q", d[1][33:41])[0]))
            t = txs.get(u.get("txid"))
            if t:
                for vk, o in (t.get("outputs") or {}).items():
                    d = P.slnk_decode_outer(bytes.fromhex(o.get("script_pubkey_hex", "")))
                    if d and d[0] == 0x0b and len(d[1]) == 42:
                        zb.append((n, u.get("confirmed_height"), struct.unpack("<Q", d[1][33:41])[0]))
            if i >= 1:
                prev_spk = P.compile_policy(ups[i - 1].get("owner_policy")); new_spk = P.compile_policy(u.get("owner_policy"))
                pi = u.get("prev_input") or {}
                if prev_spk != new_spk:
                    sh = pi.get("sighash_bytes"); wp = P.compile_policy(pi.get("witness_policy"))
                    owner_auth = (sh is not None and set(sh) == {1} and wp == prev_spk)
                    breaks.append((n, u.get("confirmed_height"), "owner-authored transfer" if owner_auth else "CUSTODY BREAK"))
    tea = inp.get("trusted_epoch_anchor") or {}
    print("==", c["id"], c["expected_verdict"], c["expected_refusal"])
    print("   note:", c["note"][:200])
    for r in rows: print("   0x14 h=%s tx=%s seq=%s log=%s ins=%s" % (r[0], r[1][:8], r[3], r[4], r[5]))
    print("   genesis_seal:", gs and (gs["txid"][:8], gs["vout"]), " => recomputed h_cp1 =", h_cp1, "| TEA.log_root_height =", tea.get("log_root_height"))
    print("   transfers:", breaks)
    print("   0x0b frames (name, confirmed_h, h_c):", sorted(set(zb)))
    nums = re.findall(r"(log_root_height|h_seg|h_c)=(\d+)", c["note"])
    print("   note claims:", nums)
