#!/usr/bin/env python3
"""PoC (TOOL-03): the frozen live-regtest evidence's "19/19 OP_RETURN action bytes" figure is a
hard-coded literal in the runner, and the evidence file carries raw transactions for only a
subset of the 19 actions.

Run from repo root:  python3 audit-artifacts/draft18-cold-generalist/poc_regtest_19of19_hardcoded.py
Exit 0 + "CONFIRMED" when the defect reproduces.
"""
import ast, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "conformance/traces-regtest/run_traces_regtest.py"
EVID = ROOT / "conformance/traces-regtest/observed-traces.json"

# --- 1. Where does live_actions_covered come from? ---------------------------------------
tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
literal_only = None
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "live_actions_covered" for t in node.targets):
        call = node.value  # sorted({...})
        arg = call.args[0] if isinstance(call, ast.Call) and call.args else call
        consts = [e for e in ast.walk(arg) if isinstance(e, ast.Constant)]
        names = [e for e in ast.walk(arg) if isinstance(e, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))]
        literal_only = isinstance(arg, ast.Set) and len(names) == 0
        print(f"run_traces_regtest.py:{node.lineno}: live_actions_covered = sorted(<{type(arg).__name__} of {len(consts)} string constants>), "
              f"references to trace results/observer: {len(names)}")
if literal_only is None:
    print("NOT REPRODUCED: assignment not found"); sys.exit(1)

# --- 2. What does the frozen evidence actually contain, byte-wise? -------------------------
def read_varint(b, o):
    n = b[o]; o += 1
    if n < 0xfd: return n, o
    if n == 0xfd: return int.from_bytes(b[o:o+2], "little"), o + 2
    if n == 0xfe: return int.from_bytes(b[o:o+4], "little"), o + 4
    return int.from_bytes(b[o:o+8], "little"), o + 8

def tx_outputs(raw):
    o = 4
    segwit = raw[o] == 0 and raw[o+1] == 1
    if segwit: o += 2
    n_in, o = read_varint(raw, o)
    for _ in range(n_in):
        o += 36
        sl_, o = read_varint(raw, o); o += sl_ + 4
    n_out, o = read_varint(raw, o)
    outs = []
    for _ in range(n_out):
        val = int.from_bytes(raw[o:o+8], "little"); o += 8
        sl_, o = read_varint(raw, o)
        outs.append((val, raw[o:o+sl_])); o += sl_
    return outs

doc = json.loads(EVID.read_text(encoding="utf-8"))
raw_actions, raw_tx_count, txid_only_fields = {}, 0, 0
p2a_vals = []
def walk(node, path):
    global raw_tx_count, txid_only_fields
    if isinstance(node, dict):
        for k, v in node.items(): walk(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node): walk(v, f"{path}[{i}]")
    elif isinstance(node, str):
        leaf = path.rsplit(".", 1)[-1]
        if leaf.endswith("raw_hex"):
            try:
                outs = tx_outputs(bytes.fromhex(node))
            except Exception as exc:
                print(f"  (unparseable raw hex at {path}: {exc})"); return
            raw_tx_count += 1
            for val, spk in outs:
                if spk == bytes.fromhex("51024e73"): p2a_vals.append((path, val))
                # OP_RETURN <push> 'SLNK' <action> ...
                if len(spk) > 7 and spk[0] == 0x6a:
                    body = spk[2:] if spk[1] <= 75 else spk[3:]
                    if body[:4] == b"SLNK":
                        raw_actions.setdefault(f"0x{body[4]:02x}", []).append(path)
        elif leaf.endswith("txid") and len(node) == 64:
            txid_only_fields += 1
walk(doc, "$")

claimed = doc["live_opreturn_actions_covered"]
evidenced = sorted(raw_actions)
missing = [a for a in claimed if a not in raw_actions]
print(f"\nobserved-traces.json claims live_opreturn_actions_count = {doc['live_opreturn_actions_count']}")
print(f"raw transactions embedded in the evidence file: {raw_tx_count} (vs {txid_only_fields} bare txid fields)")
print(f"action bytes actually witnessed by embedded raw SLNK frames ({len(evidenced)}): {evidenced}")
print(f"claimed actions with NO raw transaction in the evidence ({len(missing)}): {missing}")
print(f"P2A (51024e73) outputs found in embedded raw txs: {p2a_vals}")

if literal_only and missing:
    print(f"\nCONFIRMED: '19/19 live OP_RETURN actions' is a hard-coded set literal (not derived from observed chain data), "
          f"and {len(missing)}/19 claimed action bytes have no raw-transaction evidence in observed-traces.json")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
