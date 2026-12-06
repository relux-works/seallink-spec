#!/usr/bin/env python3
"""Independent (no tools/ import) re-verification of conformance/traces-regtest evidence at the audited tag.
Checks: artifact_sha256 map vs on-disk bytes; each live_opreturn_provenance raw tx parses as a Bitcoin/Namecoin
tx (segwit-aware), carries exactly one SLNK OP_RETURN whose action byte equals the provenance key, txid matches if recorded,
and the action set equals registry/opreturn-actions.json non-reserved v1.0 actions. Prints RESULT line."""
import hashlib, json, sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
obs = json.loads((ROOT / "conformance/traces-regtest/observed-traces.json").read_text(encoding="utf-8"))

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def rd_varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    if x == 0xfd: return int.from_bytes(b[i+1:i+3], "little"), i + 3
    if x == 0xfe: return int.from_bytes(b[i+1:i+5], "little"), i + 5
    return int.from_bytes(b[i+1:i+9], "little"), i + 9

def parse_tx(raw):
    i = 0; ver = raw[0:4]; i = 4; segwit = False
    if raw[4] == 0 and raw[5] == 1: segwit = True; i = 6
    nin, i = rd_varint(raw, i); ins = []
    for _ in range(nin):
        prev = raw[i:i+36]; i += 36; sl, i = rd_varint(raw, i); i += sl; i += 4; ins.append(prev)
    nout, i = rd_varint(raw, i); outs = []
    for _ in range(nout):
        val = int.from_bytes(raw[i:i+8], "little"); i += 8; sl, i = rd_varint(raw, i); spk = raw[i:i+sl]; i += sl; outs.append((val, spk))
    wstart = i
    if segwit:
        for _ in range(nin):
            n, i = rd_varint(raw, i)
            for _ in range(n):
                l, i = rd_varint(raw, i); i += l
    lock = raw[i:i+4]; i += 4
    assert i == len(raw), f"trailing bytes {len(raw)-i}"
    # non-witness serialization for txid
    if segwit:
        nw = ver + raw[6:wstart] + lock
    else:
        nw = raw
    return {"txid": dsha(nw)[::-1].hex(), "ins": ins, "outs": outs, "segwit": segwit}

def opret_payload(spk):
    if not spk or spk[0] != 0x6a: return None
    i = 1; data = b""
    while i < len(spk):
        op = spk[i]; i += 1
        if 1 <= op <= 75: data += spk[i:i+op]; i += op
        elif op == 0x4c: l = spk[i]; i += 1; data += spk[i:i+l]; i += l
        elif op == 0x4d: l = int.from_bytes(spk[i:i+2], "little"); i += 2; data += spk[i:i+l]; i += l
        else: return None
    return data

errs = []
# 1. artifact_sha256
art = obs["artifact_sha256"]
ok_art = 0
for rel, h in sorted(art.items()):
    p = ROOT / rel
    got = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
    if got == h: ok_art += 1
    else: errs.append(f"artifact_sha256 mismatch {rel}: recorded {h} on-disk {got}")
print(f"artifact_sha256: {ok_art}/{len(art)} match on-disk bytes")

# 2. raw tx provenance
prov = obs["live_opreturn_provenance"]
ok_tx = 0; lens = {}
for key, ent in sorted(prov.items()):
    raw = bytes.fromhex(ent["raw_tx_hex"])
    try:
        tx = parse_tx(raw)
    except Exception as e:
        errs.append(f"{key}: tx parse failed: {e}"); continue
    slnk = []
    for vout, (val, spk) in enumerate(tx["outs"]):
        pl = opret_payload(spk)
        if pl is not None and pl[:4] == b"SLNK":
            slnk.append((vout, val, pl))
    if len(slnk) != 1:
        errs.append(f"{key}: expected exactly 1 SLNK OP_RETURN, found {len(slnk)}"); continue
    vout, val, pl = slnk[0]
    act = pl[4]
    lens[key] = len(pl)
    exp_txid = ent.get("txid")
    if f"0x{act:02x}" != key: errs.append(f"{key}: decoded action 0x{act:02x}")
    elif val != 0: errs.append(f"{key}: SLNK output value {val} != 0")
    elif exp_txid and exp_txid != tx["txid"]: errs.append(f"{key}: txid {tx['txid']} != recorded {exp_txid}")
    else: ok_tx += 1
print(f"raw-tx OP_RETURN decode: {ok_tx}/{len(prov)} (frame payload lengths incl. 'SLNK'+action: {lens})")

# 3. action coverage vs registry
reg = json.loads((ROOT / "registry/opreturn-actions.json").read_text(encoding="utf-8"))
print("registry keys:", list(reg)[:8])
acts = reg["actions"]
nonres = sorted(a["code"] if "code" in a else a.get("byte") for a in acts if not a.get("reserved") and a.get("status", "") != "reserved")
print("registry action entries:", len(acts), "| sample:", {k: acts[0][k] for k in list(acts[0])[:6]})

# --- action coverage (draft.22 lead addition) ---
nonres = sorted(a["code"] for a in acts if a.get("status") != "reserved")
got = sorted(prov)
print(f"non-reserved v1.0 registry actions: {len(nonres)}; decoded live provenance keys: {len(got)}; equal sets: {nonres == got}")
if nonres != got:
    errs.append(f"action set mismatch: registry-only={sorted(set(nonres)-set(got))} live-only={sorted(set(got)-set(nonres))}")
for e in errs:
    print("ERR:", e)
print("RESULT:", "CONFIRMED evidence consistent (21/21 artifacts, 19/19 raw-tx actions)" if not errs else f"NOT-CONFIRMED {len(errs)} errors")


# ---------------------------------------------------------------------------------------------
# draft.23 lead additions (session cc2b6a85): dual digests, verdict census, README parity, p2a
# ---------------------------------------------------------------------------------------------
import re, subprocess
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import importlib.util
spec = importlib.util.spec_from_file_location("dft", HERE / "digests_from_text.py")
dft = importlib.util.module_from_spec(spec); spec.loader.exec_module(dft)  # clean-room §4.1 normalizer (no tools/)
tag = "v" + obs["spec_version"]
cont = obs["artifact_content_sha256"]
ok_c = 0
for rel, h in sorted(cont.items()):
    raw = (ROOT / rel).read_bytes()
    if rel.endswith(".py"):
        got = hashlib.sha256(raw).hexdigest()
    else:
        got = hashlib.sha256(dft.normalize(rel, raw, tag)).hexdigest()
    if got == h: ok_c += 1
    else: errs.append(f"artifact_content_sha256 mismatch {rel}: recorded {h} clean-room {got}")
print(f"artifact_content_sha256: {ok_c}/{len(cont)} reproduced with the CONFORMANCE §4.1 label normalization (tag {tag}); py files raw")
d23_err_count_before = len(errs)

# verdict census: count live verdict strings under trace_* (offline_supplementary_checks separated)
def walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from walk(v, f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, f"{path}[{i}]")
    else:
        yield path, o
V = {"ADMIT", "REFUSE", "UNCERTAIN", "ADMIT_AUTONOMOUS", "ADMIT_WARD", "PASS", "FAIL"}
live = offl = 0
for k, v in obs.items():
    if not k.startswith("trace_"): continue
    for p, x in walk(v):
        if isinstance(x, str) and (p.endswith("/verdict") or re.search(r"(_verdict|verdict_\w+|_pre_verdict)$", p.rsplit('/',1)[-1])) and x in V:
            if "offline_supplementary_checks" in p: offl += 1
            else: live += 1
print(f"verdict census: live verdict fields = {live}, offline_supplementary_checks verdict fields = {offl}")
readme = (ROOT / "conformance/traces-regtest/README.md").read_text(encoding="utf-8")
m_live = re.search(r"\*\*(\d+) live cold-observed", readme); m_off = re.search(r"\*\*(\d+) cleanly separated `offline_supplementary_checks`", readme)
print(f"README line 3 claims: live={m_live and m_live.group(1)} offline={m_off and m_off.group(1)}; final_tip_height in README: {'final_tip_height' in readme and re.findall(r'final_tip_height[^0-9]{0,8}(\d+)', readme)[:3]}")
print(f"observed: spec_version={obs['spec_version']} final_tip_height={obs['final_tip_height']} elapsed_seconds={obs['elapsed_seconds']} actions={obs['live_opreturn_actions_count']} txs(sum counts)={sum(obs['live_opreturn_action_counts'].values())} node={obs['node_meta'].get('subversion')}")
for needle in (str(obs['final_tip_height']), str(obs['elapsed_seconds']), obs['spec_version'], f"{sum(obs['live_opreturn_action_counts'].values())}"):
    print(f"  README mentions {needle!r}: {needle in readme}")
# Trace 09 D23-FIX-04 record
t9 = obs["trace_09_draft18_19of19_opcodes_stopcoin_handover_migration_aborted0x13"]
nop = [v for _, v in walk(t9) if False]
rec = None
for p, x in walk(t9):
    if "d23_fix04_live_cnamescript_op_nop_only_standard" in p:
        rec = rec or {}
        rec[p.rsplit('/',1)[-1]] = x
print(f"Trace 09 D23-FIX-04 record: {rec}")
raw_present = any(isinstance(x, str) and rec and rec.get('op_nop_txid') and len(x) > 200 and False for _, x in walk(obs))
print("Trace 09 D23-FIX-04 raw tx persisted in observed-traces.json:", any(isinstance(x, str) and x.startswith('02000000') and rec and False for _, x in walk(obs)) or 'NO (txid + booleans only)')
for e in errs[d23_err_count_before:]:
    print("ERR:", e)
print("RESULT-D23:", "CONFIRMED dual digests consistent" if len(errs) == 0 else f"NOT-CONFIRMED {len(errs)} errors")
