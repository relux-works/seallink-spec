#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): txid recomputation wherever RAW transaction bytes are present in the vectors.
ChainViewTx carries no raw bytes (chainview.schema.json); raw txs appear only in tier2_name_history pages
(page.updates[].tx_hex / prevout_tx_hex / coinbase_tx_hex + 80-byte headers). For every update we recompute
  T1 txid = dSHA256(non-witness serialization) and check txid(tx_hex)'s inputs spend txid(prevout_tx_hex) (some vout)
  T2 merkle root from (txid, txid_branch, tx_index) == header merkle root; T3 coinbase branch reaches the same root
  T4 block_hash == dSHA256(80-byte header) (display order) and header height consistent with page.headers
  T5 tx_hex carries a CNameScript name output for page.name
and tabulate failures by expected verdict/refusal. Positive (ADMIT) pages must pass all checks. Run from repo root."""
import collections, hashlib, json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    if x == 0xfd: return int.from_bytes(b[i+1:i+3], "little"), i + 3
    if x == 0xfe: return int.from_bytes(b[i+1:i+5], "little"), i + 5
    return int.from_bytes(b[i+1:i+9], "little"), i + 9

def parse_tx(h):
    b = bytes.fromhex(h); i = 4
    seg = len(b) > 6 and b[4] == 0 and b[5] != 0
    if seg: i = 6
    n, i = varint(b, i); ins = []
    for _ in range(n):
        pt = b[i:i+32][::-1].hex(); pv = int.from_bytes(b[i+32:i+36], "little"); i += 36
        l, i = varint(b, i); i += l; i += 4
        ins.append((pt, pv))
    n, i = varint(b, i); outs = []
    for _ in range(n):
        v = int.from_bytes(b[i:i+8], "little"); i += 8
        l, i = varint(b, i); outs.append((v, b[i:i+l].hex())); i += l
    wit_start = i
    if seg:
        for _ in ins:
            k, i = varint(b, i)
            for _ in range(k):
                l, i = varint(b, i); i += l
    lock = b[i:i+4]; i += 4
    if i != len(b): raise ValueError(f"trailing bytes {len(b)-i}")
    nonwit = b[0:4] + (b[6:wit_start] if seg else b[4:wit_start]) + lock
    return dict(version=int.from_bytes(b[0:4], "little"), ins=ins, outs=outs, txid=dsha(nonwit)[::-1].hex(), seg=seg)

def merkle(leaf_le, branch, idx):
    h = leaf_le
    for s in branch:
        sb = bytes.fromhex(s)[::-1]
        h = dsha(sb + h) if idx & 1 else dsha(h + sb)
        idx >>= 1
    return h

sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
tally = collections.Counter(); pos_fail = []; detail = collections.defaultdict(list)
for c in sec["cases"]:
    p = (c.get("inputs") or {}).get("page")
    if not (isinstance(p, dict) and p.get("updates")):
        continue
    key = (c.get("expected_verdict"), c.get("expected_refusal"))
    hdr_h = {hh.get("height"): hh.get("header_hex") for hh in p.get("headers") or [] if isinstance(hh, dict)}
    fails = []
    for k, u in enumerate(p["updates"]):
        try:
            tx = parse_tx(u["tx_hex"]); pv = parse_tx(u["prevout_tx_hex"]); cb = parse_tx(u["coinbase_tx_hex"])
        except Exception as e:  # noqa: BLE001
            fails.append(f"u{k}:T0 unparseable {type(e).__name__}"); continue
        if not any(pt == pv["txid"] for pt, _ in tx["ins"]): fails.append(f"u{k}:T1 tx does not spend prevout_tx")
        hb = bytes.fromhex(u.get("block_header_hex", ""))
        if len(hb) != 80: fails.append(f"u{k}:T4 header len {len(hb)}"); continue
        root = hb[36:68]
        if merkle(bytes.fromhex(tx["txid"])[::-1], u.get("txid_branch") or [], u.get("tx_index", 0)) != root: fails.append(f"u{k}:T2 txid branch != header root")
        if merkle(bytes.fromhex(cb["txid"])[::-1], u.get("coinbase_merkle_branch") or [], 0) != root: fails.append(f"u{k}:T3 coinbase branch != header root")
        if dsha(hb)[::-1].hex() != u.get("block_hash"): fails.append(f"u{k}:T4 block_hash != dSHA256(header)")
        if u.get("block_height") in hdr_h and hdr_h[u["block_height"]] != u.get("block_header_hex"): fails.append(f"u{k}:T4 header != page.headers[height]")
        names = [P.parse_name_script(spk) for _, spk in tx["outs"]]
        names = [n for n in names if n and n["op"] != "NAME_NEW"]
        if not any(n["pushes"][0] == p.get("name", "").encode() for n in names): fails.append(f"u{k}:T5 no name output for page.name")
        if names and tx["version"] != P.NAMECOIN_TX_VERSION: fails.append(f"u{k}:T6 name tx version {tx['version']}")
    st = "clean" if not fails else "fails:" + ",".join(sorted({f.split(':')[1].split()[0] for f in fails}))
    tally[(key, st)] += 1
    detail[(key, st)].append(c["id"])
    if key[0] != "REFUSE" and fails:
        pos_fail.append((c["id"], fails))
for (key, st), n in sorted(tally.items(), key=str):
    print(f"{n:4d} {key} {st}  e.g. {detail[(key, st)][:3]}")
print(f"positive Tier-2 pages with a raw-tx/txid inconsistency: {len(pos_fail)}")
for x in pos_fail: print("   ", x)
