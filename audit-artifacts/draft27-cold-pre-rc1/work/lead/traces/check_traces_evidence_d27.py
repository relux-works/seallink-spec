#!/usr/bin/env python3
"""Independent check of conformance/traces-regtest evidence (no tools/ imports).
Usage: check_traces_evidence_d27.py <repo_root> <tag>"""
import hashlib, json, os, sys, re
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "digests"))
root, tag = sys.argv[1], sys.argv[2]
bare = tag[1:]
J = lambda p: json.load(open(os.path.join(root, p)))
d = J("conformance/traces-regtest/observed-traces.json")
H = lambda b: hashlib.sha256(b).hexdigest()
dsha = lambda b: hashlib.sha256(hashlib.sha256(b).digest()).digest()
res = {}
res["spec_version"] = d.get("spec_version")
res["final_tip_height"] = d.get("final_tip_height")
res["elapsed_seconds"] = d.get("elapsed_seconds")
res["stopped_all_owned_processes"] = d.get("stopped_all_owned_processes")
res["node_meta"] = d.get("node_meta")

# --- artifact hashes ---------------------------------------------------------
def normalize(p, b):
    t = b.decode("utf-8")
    if p.startswith("registry/"):
        lines = t.split("\n")
        idx = [i for i, l in enumerate(lines) if l.strip().rstrip(",") == f'"version": "{bare}"']
        assert len(idx) == 1, p
        lines[idx[0]] = lines[idx[0]].replace(f'"version": "{bare}"', '"version": "<RELEASE_VERSION>"')
        t = "\n".join(lines)
    elif p.startswith("schemas/") or p.startswith("conformance/schemas/"):
        url = f"https://seallink.org/releases/v{bare}/{p}"
        new = f"https://seallink.org/releases/<RELEASE_TAG>/{p}"
        n = t.count(f'"$id":"{url}"') + t.count(f'"$id": "{url}"')
        assert n == 1, p
        t = t.replace(f'"$id":"{url}"', f'"$id":"{new}"').replace(f'"$id": "{url}"', f'"$id": "{new}"')
        if p.startswith("conformance/schemas/"):
            pref = f'"https://seallink.org/releases/v{bare}/schemas/'
            assert t.count(pref) >= 1
            t = t.replace(pref, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
    else:
        raise AssertionError(p)
    json.loads(t)
    return t.encode()

raw_ok, cont_ok, raw_bad, cont_bad = 0, 0, [], []
for p, hx in sorted(d["artifact_sha256"].items()):
    b = open(os.path.join(root, p), "rb").read()
    if H(b) == hx: raw_ok += 1
    else: raw_bad.append(p)
for p, hx in sorted(d["artifact_content_sha256"].items()):
    b = open(os.path.join(root, p), "rb").read()
    hv = H(b) if p.endswith(".py") else H(normalize(p, b))
    if hv == hx: cont_ok += 1
    else: cont_bad.append(p)
res["artifact_sha256"] = f"{raw_ok}/{len(d['artifact_sha256'])}"
res["artifact_sha256_mismatches"] = raw_bad
res["artifact_content_sha256"] = f"{cont_ok}/{len(d['artifact_content_sha256'])}"
res["artifact_content_sha256_mismatches"] = cont_bad
res["artifact_files"] = sorted(d["artifact_sha256"])

# --- raw tx provenance -------------------------------------------------------
def rd_varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    if x == 0xfd: return int.from_bytes(b[i+1:i+3], "little"), i + 3
    if x == 0xfe: return int.from_bytes(b[i+1:i+5], "little"), i + 5
    return int.from_bytes(b[i+1:i+9], "little"), i + 9

def parse_tx(b):
    i = 0
    ver = b[i:i+4]; i += 4
    segwit = b[i] == 0 and b[i+1] == 1
    if segwit: i += 2
    start_in = i
    nin, i = rd_varint(b, i)
    ins = []
    for _ in range(nin):
        prev = b[i:i+36]; i += 36
        sl, i = rd_varint(b, i); i += sl; i += 4
        ins.append(prev)
    nout, i = rd_varint(b, i)
    outs = []
    for _ in range(nout):
        val = int.from_bytes(b[i:i+8], "little"); i += 8
        sl, i = rd_varint(b, i); spk = b[i:i+sl]; i += sl
        outs.append((val, spk))
    end_out = i
    if segwit:
        for _ in range(nin):
            n, i = rd_varint(b, i)
            for _ in range(n):
                l, i = rd_varint(b, i); i += l
    lock = b[i:i+4]; i += 4
    assert i == len(b), "trailing bytes"
    stripped = ver + b[start_in:end_out] + lock
    return {"txid": dsha(stripped)[::-1].hex(), "outs": outs, "segwit": segwit}

def slnk_action(spk):
    # OP_RETURN <push 'SLNK' + version> <push action||payload>
    if not spk or spk[0] != 0x6a: return None
    i = 1; pushes = []
    while i < len(spk):
        op = spk[i]; i += 1
        if 1 <= op <= 75: n = op
        elif op == 0x4c: n = spk[i]; i += 1
        elif op == 0x4d: n = int.from_bytes(spk[i:i+2], "little"); i += 2
        else: return None
        pushes.append(spk[i:i+n]); i += n
    # SPEC-02 §5.2: OP_RETURN PUSH5 "SLNK" <action:1B> <PUSH_N> <payload: version(0x01) || ...>
    if len(pushes) == 2 and len(pushes[0]) == 5 and pushes[0][:4] == b"SLNK":
        return pushes[0][4], pushes[1][0]
    return None

prov = d["live_opreturn_provenance"]
ok, bad = 0, []
for ab, rec in sorted(prov.items()):
    tx = parse_tx(bytes.fromhex(rec["raw_tx_hex"]))
    val, spk = tx["outs"][rec["vout"]]
    a = slnk_action(spk)
    good = tx["txid"] == rec["txid"] and a is not None and a[0] == int(ab, 16) and a[1] == 0x01 and val == 0 and rec.get("observation") == "confirmed"
    ok += good
    if not good: bad.append((ab, tx["txid"] == rec["txid"], a, val, rec.get("observation")))
res["opreturn_provenance_raw_tx_verified"] = f"{ok}/{len(prov)}"
res["opreturn_provenance_failures"] = bad
res["action_bytes"] = sorted(prov)
res["expected_action_bytes_0x01_0x14_excl_0x06"] = sorted(prov) == [f"0x{i:02x}" for i in range(1, 0x15) if i != 6]
res["live_opreturn_action_counts_sum"] = sum(d["live_opreturn_action_counts"].values())

# --- op_nop raw tx ------------------------------------------------------------
nop = None
def walk(o):
    global nop
    if isinstance(o, dict):
        if "op_nop_raw_tx_hex" in o: nop = o
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(d)
if nop:
    tx = parse_tx(bytes.fromhex(nop["op_nop_raw_tx_hex"]))
    res["op_nop_raw_tx_txid_match"] = tx["txid"] == nop.get("op_nop_txid")
    has_nop = any((0x61 in spk) and spk[:1] in (b"\x53", b"\x52", b"\x51") for _, spk in tx["outs"])
    res["op_nop_name_output_contains_0x61"] = any(0x61 in spk for _, spk in tx["outs"])
else:
    res["op_nop_raw_tx_txid_match"] = None

# --- verdict counts -----------------------------------------------------------
live, offline = 0, 0
def count(o, in_off=False, path=""):
    global live, offline
    if isinstance(o, dict):
        if "verdict" in o and isinstance(o["verdict"], str):
            if in_off: offline += 1
            else: live += 1
        for k, v in o.items():
            count(v, in_off or k == "offline_supplementary_checks", path + "/" + k)
    elif isinstance(o, list):
        for v in o: count(v, in_off, path)
count({k: v for k, v in d.items() if k.startswith("trace_")})
res["verdict_dicts_live_generic_walk"] = live
res["verdict_dicts_offline_generic_walk"] = offline
per = {k: len(v.get("verdicts", {})) for k, v in d.items() if k.startswith("trace_")}
res["live_verdicts_per_trace"] = per
res["live_verdicts_total"] = sum(per.values())
offl = []
def find_off(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "offline_supplementary_checks": offl.append(len(v))
            find_off(v)
    elif isinstance(o, list):
        for v in o: find_off(v)
find_off(d)
res["offline_supplementary_checks_total"] = sum(offl)
res["verdict_value_kinds"] = sorted({str(vv.get("verdict")) if isinstance(vv, dict) else type(vv).__name__ for t in d.values() if isinstance(t, dict) for vv in t.get("verdicts", {}).values()})
# SHA256SUMS
sums = {}
for line in open(os.path.join(root, "conformance/traces-regtest/SHA256SUMS")).read().splitlines():
    hx, name = line.split(); sums[name] = hx
res["SHA256SUMS"] = {n: H(open(os.path.join(root, "conformance/traces-regtest", n), "rb").read()) == hx for n, hx in sums.items()}
print(json.dumps(res, indent=2))
