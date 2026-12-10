#!/usr/bin/env python3
"""Independent Tier-2 raw-byte consistency check of every tier2_name_history page (clean-room; PROFILE-artifact-v1 §3,
SPEC-02 §3.3 item 5 'updates[i].block_header_hex MUST equal headers[updates[i].block_height].header_hex and
reverse(SHA256d(updates[i].block_header_hex)) == updates[i].block_hash').
For every update recompute: T1 header_hex binding, T2 header hash, T3 header-chain prev linkage, T4 txid Merkle fold,
T5 coinbase fold at index 0 + equal depth, T6 tx nVersion 0x7100, T7 prevout_tx txid spent by tx, T8 NAME_NEW
HASH160(rand||name) (FU) / name continuity (UPDATE), T9 registration==updates[0], T10 chained updates,
T11 64-byte guard, T12 BIP-141 witness commitment (SegWit proofs).
Positives must pass all; negatives are reported with the set of failing checks (to verify the tested defect is the only one)."""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_prims as P

def check_page(page):
    fails = collections.OrderedDict()
    def f(k, msg):
        fails.setdefault(k, []).append(msg)
    hdrs = {}
    for h in page.get("headers") or []:
        try:
            hdrs[h["height"]] = bytes.fromhex(h["header_hex"])
        except Exception:
            f("T0", "bad header hex")
    hs = sorted(hdrs)
    for a, b in zip(hs, hs[1:]):
        if b == a + 1 and hdrs[b][4:36] != P.sha256d(hdrs[a]):
            f("T3", "header %d prev != hash(%d)" % (b, a))
    ups = page.get("updates") or []
    prev = None
    for i, u in enumerate(ups):
        try:
            bh = bytes.fromhex(u["block_header_hex"])
        except Exception:
            f("T0", "bad block_header_hex"); continue
        H = u.get("block_height")
        if H not in hdrs or hdrs[H] != bh:
            f("T1", "u%d block_header_hex != headers[%s].header_hex" % (i, H))
        if P.header_hash(bh) != u.get("block_hash"):
            f("T2", "u%d reverse(SHA256d(block_header_hex)) != block_hash" % i)
        if H in hdrs and P.header_hash(hdrs[H]) != u.get("block_hash"):
            f("T2b", "u%d block_hash != hash(headers[H])" % i)
        try:
            tx = P.parse_tx(bytes.fromhex(u["tx_hex"])); ptx = P.parse_tx(bytes.fromhex(u["prevout_tx_hex"]))
            cb = P.parse_tx(bytes.fromhex(u["coinbase_tx_hex"]))
        except Exception as e:
            f("T0", "u%d tx parse %s" % (i, e)); continue
        root = bh[36:68][::-1].hex()
        txi = u.get("tx_index")
        if P.merkle_fold(tx["txid"], u.get("txid_branch") or [], txi) != root:
            f("T4", "u%d txid branch fold != header merkle root" % i)
        if P.merkle_fold(cb["txid"], u.get("coinbase_merkle_branch") or [], 0) != root:
            f("T5", "u%d coinbase fold != merkle root" % i)
        if len(u.get("coinbase_merkle_branch") or []) != len(u.get("txid_branch") or []):
            f("T5", "u%d branch depth mismatch" % i)
        if not (1 <= (txi or 0) < (1 << len(u.get("txid_branch") or []))):
            f("T5", "u%d tx_index out of range" % i)
        if tx["version"] != 0x7100:
            f("T6", "u%d tx nVersion %#x" % (i, tx["version"]))
        for nm, t in (("tx", tx), ("prevout_tx", ptx), ("coinbase", cb)):
            if t["nw_len"] == 64:
                f("T11", "u%d %s non-witness len 64" % (i, nm))
        if tx["raw_len"] == 64:
            f("T11", "u%d tx raw len 64" % i)
        # name output of tx and spent name input
        name_outs = [(k, P.parse_cnamescript(o["spk"])) for k, o in enumerate(tx["vout"])]
        name_outs = [(k, p) for k, p in name_outs if p]
        if len(name_outs) != 1:
            f("T8", "u%d tx has %d name outputs" % (i, len(name_outs))); continue
        nv, npar = name_outs[0]
        spent = [x for x in tx["vin"] if x["prev_txid"] == ptx["txid"]]
        if not spent:
            f("T7", "u%d tx does not spend prevout_tx" % i); continue
        pv = spent[0]["prev_vout"]
        pout = ptx["vout"][pv] if pv < len(ptx["vout"]) else None
        pp = P.parse_cnamescript(pout["spk"]) if pout else None
        op = npar["op_name"]
        if op == "NAME_FIRSTUPDATE":
            if not pp or pp["op_name"] != "NAME_NEW":
                f("T8", "u%d FU prevout is not NAME_NEW" % i)
            else:
                nmb, rand = npar["pushes"][0], npar["pushes"][1]
                if P.hash160(rand + nmb) != pp["pushes"][0]:
                    f("T8", "u%d HASH160(rand||name) != NAME_NEW hash20" % i)
            reg = page.get("registration") or {}
            if i == 0 and (reg.get("txid"), reg.get("vout")) != (tx["txid"], nv):
                f("T9", "registration != updates[0] outpoint")
        else:
            if not pp or pp["op_name"] not in ("NAME_FIRSTUPDATE", "NAME_UPDATE") or pp["pushes"][0] != npar["pushes"][0]:
                f("T8", "u%d UPDATE prevout not a name output of the same name" % i)
        if npar["pushes"][0] != (page.get("name") or "").encode("utf-8", "surrogatepass"):
            f("T8", "u%d name push != page.name" % i)
        if prev is not None and (spent[0]["prev_txid"], pv) != prev:
            f("T10", "u%d does not spend previous update" % i)
        prev = (tx["txid"], nv)
        # witness commitment
        if tx["segwit"]:
            com = None
            for o in cb["vout"]:
                if o["spk"][:6] == bytes.fromhex("6a24aa21a9ed") and len(o["spk"]) >= 38:
                    com = o["spk"][6:38]
            res = cb["vin"][0]["witness"] if cb["vin"] else []
            if com is None or len(res) != 1 or len(res[0]) != 32:
                f("T12", "u%d missing coinbase witness commitment/reserved value" % i)
            else:
                wroot = P.merkle_fold(tx["wtxid"], u.get("wtxid_branch") or [], txi)
                wroot2 = P.merkle_fold("00" * 32, u.get("wtxid_coinbase_branch") or [], 0)
                if wroot != wroot2:
                    f("T12", "u%d wtxid roots differ" % i)
                elif P.sha256d(bytes.fromhex(wroot)[::-1] + res[0]) != com:
                    f("T12", "u%d witness commitment mismatch" % i)
    return fails

def main():
    d = json.load(open("vectors/security-conformance.json"))
    tot = collections.Counter(); neg_profile = collections.Counter(); pos_bad = []
    focus = {}
    for c in d["cases"]:
        if c["runner"] != "tier2_name_history":
            continue
        page = c["inputs"].get("page")
        if not isinstance(page, dict):
            tot["page_not_object"] += 1; continue
        fails = check_page(page)
        pos = c["expected_verdict"] in ("ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS")
        tot["pos" if pos else "neg"] += 1
        tot["updates"] += len(page.get("updates") or [])
        if pos and fails:
            pos_bad.append((c["id"], dict(fails)))
        if not pos:
            neg_profile[tuple(fails)] += 1
        if c["id"].startswith("d24-fix10"):
            focus[c["id"]] = (c["expected_verdict"], c["expected_refusal"], dict(fails))
    print("tier2 cases:", dict(tot))
    print("positive pages failing any raw check:", len(pos_bad))
    for x in pos_bad[:20]: print("   ", x)
    print("negative pages by failing-check set:", {",".join(k) if k else "(none)": v for k, v in neg_profile.items()})
    for k, v in focus.items(): print("D24-FIX-10 case", k, v)

if __name__ == "__main__":
    main()
