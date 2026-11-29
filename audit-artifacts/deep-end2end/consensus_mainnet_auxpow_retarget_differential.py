"""Validate seallink_ref AuxPoW + retarget + header-PoW code against REAL Namecoin mainnet (local nc28.0 node, read-only RPC).
usage: python3 -I mainnet_auxpow_retarget.py <seallink-spec checkout> [n_auxpow_samples]"""
import sys, json, subprocess, struct, random
sys.path.insert(0, sys.argv[1] + "/tools")
import seallink_ref as sl
CLI = [__import__("os").path.expanduser("~/.local/bin/namecoin-cli")]
def rpc(*a):
    return subprocess.run(CLI + [str(x) for x in a], capture_output=True, text=True, check=True).stdout.strip()
def rv(b, o):
    x = b[o]
    if x < 0xfd: return x, o + 1
    if x == 0xfd: return struct.unpack("<H", b[o+1:o+3])[0], o + 3
    if x == 0xfe: return struct.unpack("<I", b[o+1:o+5])[0], o + 5
    return struct.unpack("<Q", b[o+1:o+9])[0], o + 9
def tx_len(b, o):
    s = o; o += 4; wit = False
    if b[o] == 0 and b[o+1] == 1: wit = True; o += 2
    n, o = rv(b, o)
    for _ in range(n):
        o += 36; l, o = rv(b, o); o += l + 4
    n2, o = rv(b, o)
    for _ in range(n2):
        o += 8; l, o = rv(b, o); o += l
    if wit:
        for _ in range(n):
            k, o = rv(b, o)
            for _ in range(k):
                l, o = rv(b, o); o += l
    o += 4
    return o - s
def parse_auxpow(raw):
    hdr = raw[:80]; o = 80
    L = tx_len(raw, o); cb = raw[o:o+L]; o += L
    o += 32  # hashBlock
    n, o = rv(raw, o); mb = [raw[o+32*i:o+32*i+32][::-1].hex() for i in range(n)]; o += 32*n
    nidx = struct.unpack("<i", raw[o:o+4])[0]; o += 4
    n, o = rv(raw, o); cbr = [raw[o+32*i:o+32*i+32][::-1].hex() for i in range(n)]; o += 32*n
    cidx = struct.unpack("<i", raw[o:o+4])[0]; o += 4
    parent = raw[o:o+80]; o += 80
    return hdr, {"parent_header_hex": parent.hex(), "parent_coinbase_hex": cb.hex(), "coinbase_branch": mb, "chain_branch": cbr}, nidx, cidx, o
def read_size_nonce(cb_hex, hdr, chain_branch, cidx):
    cbt = sl.parse_raw_tx(bytes.fromhex(cb_hex), allow_empty_vout=True)
    ss = cbt["vin"][0]["script_sig"]
    cur = sl.dsha256(hdr); idx = cidx
    for h in chain_branch:
        s = bytes.fromhex(h)[::-1]; cur = sl.dsha256(s + cur) if idx & 1 else sl.dsha256(cur + s); idx >>= 1
    root_be = cur[::-1]; pc = ss.find(root_be)
    if pc < 0 or len(ss) < pc + 40: return None
    return struct.unpack("<II", ss[pc+32:pc+40]), ss, cbt
tip = int(rpc("getblockcount"))
# ---- 1) every mainnet retarget boundary vs compute_namecoin_next_bits ----
hdrs = {}
def hdr(h):
    if h not in hdrs:
        d = json.loads(rpc("getblockheader", rpc("getblockhash", h)))
        hdrs[h] = d
    return hdrs[h]
bad_rt = []; n_rt = 0
for H in range(2016, tip + 1, 2016):
    anc = sl.namecoin_retarget_ancestor_height(H, network="main")
    exp = sl.compute_namecoin_next_bits(int(hdr(H-1)["bits"], 16), hdr(anc)["time"], hdr(H-1)["time"], network="main")
    n_rt += 1
    if exp != int(hdr(H)["bits"], 16): bad_rt.append((H, hex(exp), hdr(H)["bits"]))
print(f"[retarget] {n_rt} mainnet boundaries 2016..{tip}: mismatches={len(bad_rt)} {bad_rt[:5]}")
# H-2016 (Bitcoin formula) for comparison on post-auxpow epochs
alt_bad = sum(1 for H in range(20160, tip+1, 2016) if sl.compute_namecoin_next_bits(int(hdr(H-1)["bits"],16), json.loads(rpc("getblockheader", rpc("getblockhash", H-2016)))["time"], hdr(H-1)["time"], network="main") != int(hdr(H)["bits"],16))
print(f"[retarget] same boundaries with Bitcoin H-2016 ancestor: mismatches={alt_bad}")
# ---- 2) AuxPoW on sampled real mainnet blocks ----
random.seed(7)
ns = int(sys.argv[2]) if len(sys.argv) > 2 else 120
heights = sorted(set([19200, 19201, 100000, 250000, 335000, 475000, 733824, tip, tip-1] + random.sample(range(19200, tip), ns)))
stats = {"ok": 0, "fail": [], "fabe": 0, "nofabe": 0, "branch>0": 0, "cb_vin!=1": 0, "cb_has_witness": 0, "nonauxpow": 0}
for h in heights:
    bh = rpc("getblockhash", h); raw = bytes.fromhex(rpc("getblock", bh, 0))
    ver = struct.unpack("<I", raw[:4])[0]
    if not ver & 0x100:
        stats["nonauxpow"] += 1
        if not sl.verify_namecoin_header_pow(raw[:80].hex(), network="main", height=h): stats["fail"].append((h, "nonaux-pow"))
        else: stats["ok"] += 1
        continue
    hdr80, ax, nidx, cidx, _ = parse_auxpow(raw)
    r = read_size_nonce(ax["parent_coinbase_hex"], hdr80, ax["chain_branch"], cidx)
    if r is None: stats["fail"].append((h, "no-root")); continue
    (sz, nonce), ss, cbt = r
    ax["chain_merkle_size"] = sz; ax["chain_merkle_nonce"] = nonce
    stats["fabe" if b"\xfa\xbe\x6d\x6d" in ss else "nofabe"] += 1
    if ax["chain_branch"]: stats["branch>0"] += 1
    if len(cbt["vin"]) != 1: stats["cb_vin!=1"] += 1
    if cbt["has_witness"]: stats["cb_has_witness"] += 1
    ok = sl.verify_namecoin_auxpow(hdr80.hex(), ax, network="main", height=h)
    if ok: stats["ok"] += 1
    else: stats["fail"].append((h, "auxpow"))
print(f"[auxpow] sampled {len(heights)} real mainnet blocks:", json.dumps(stats))
