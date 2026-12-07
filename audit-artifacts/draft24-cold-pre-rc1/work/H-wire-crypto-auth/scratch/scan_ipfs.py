import json, re, glob, base64
ROOT = "/home/agent/seallink-spec-d24-cold-7a6ae2d2"
pat = re.compile(r'ipfs://[^"\\]+')
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58dec(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    out = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + out
def varint(b, i):
    x = 0; sh = 0
    while True:
        if i >= len(b): return None, i
        c = b[i]; i += 1
        x |= (c & 0x7F) << sh; sh += 7
        if not c & 0x80: return x, i
def cid_ok(cid):
    try:
        if cid[0] == "b":
            s = cid[1:].upper(); s += "=" * ((8 - len(s) % 8) % 8)
            raw = base64.b32decode(s)
        elif cid[0] == "z":
            raw = b58dec(cid[1:])
        elif cid[0] == "f":
            raw = bytes.fromhex(cid[1:])
        else:
            return "bad-multibase"
    except Exception as e:
        return "decode-fail"
    ver, i = varint(raw, 0)
    if ver != 1: return f"version={ver}"
    codec, i = varint(raw, i)
    if codec is None: return "no-codec"
    mh_code, i = varint(raw, i)
    mh_len, i = varint(raw, i)
    if mh_code is None or mh_len is None: return "no-multihash"
    if len(raw) - i != mh_len: return f"mh-len {mh_len} vs {len(raw)-i}"
    return "valid"
seen = {}
for f in sorted(glob.glob(ROOT + "/vectors/*.json")):
    txt = open(f, encoding="utf-8").read()
    for m in pat.finditer(txt):
        u = m.group(0)
        seen.setdefault(u, set()).add(f.split("/")[-1])
for u, fs in sorted(seen.items()):
    cid = u[7:].split("/")[0]
    print(cid_ok(cid).ljust(16), u[:100], sorted(fs))
