#!/usr/bin/env python3
"""Lead probe: the 5 canonical rows the draft.24 Go/Rust clean-room peers dispute, driven through the reference.

For each disputed case: run the tagged input, then the peer's single-field "correction" (the input the text
would need for the canonical verdict), and a few neighbouring controls. If the reference returns the same
verdict whether or not the field is consistent, the canonical row rests on a check the reference does NOT do
(but the normative text requires), i.e. the row is not derivable from the corpus.

Run from the repo root with the venv python (-P -s). Prints a table and one RESULT line per row.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

sc = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
C = {c["id"]: c for c in sc["cases"]}


def run(c):
    return bss.execute_security_case(copy.deepcopy(c))


def show(label, c):
    v = run(c)
    print(f"   {label:70s} -> {v}")
    return v


def find_paths(o, pred, p=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from find_paths(v, pred, p + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from find_paths(v, pred, p + (i,))
    if pred(p, o):
        yield p, o


def get(o, p):
    for k in p:
        o = o[k]
    return o


def setp(o, p, v):
    for k in p[:-1]:
        o = o[k]
    o[p[-1]] = v


out = {}

# ---- row 2524: d19-mc5-fraud-target-sid-journal-head-admit (Go+Rust: CHAIN_FRAME_INVALID)
cid = "d19-mc5-fraud-target-sid-journal-head-admit"
c = C[cid]
print(f"== {cid} runner={c['runner']} expected={c['expected_verdict']} {c['expected_refusal']}")
ents = c["inputs"]["journal"]["initial_entries"]
for i, e in enumerate(ents):
    b = e.get("body", {})
    print(f"   journal.initial_entries[{i}] kind={e.get('kind')} log_id={str(b.get('log_id'))[:12]} root_log_id={str(b.get('root_log_id'))[:12]} "
          f"pred={str(b.get('predecessor_log_id'))[:12]} max_seq={b.get('max_seq')} terminal={b.get('terminal')} log_root_height={b.get('log_root_height')}")
t = show("tagged", c)
c2 = copy.deepcopy(c)
c2["inputs"]["journal"]["initial_entries"][1]["body"]["log_root_height"] = 749200
f1 = show("entries[1].log_root_height 749220 -> 749200 (peer correction)", c2)
c3 = copy.deepcopy(c)
c3["inputs"]["journal"]["initial_entries"][1]["body"]["log_root_height"] = 1
f2 = show("entries[1].log_root_height -> 1 (absurd)", c3)
c4 = copy.deepcopy(c)
c4["inputs"]["journal"]["initial_entries"][0]["body"]["log_root_height"] = 749999
f3 = show("entries[0].log_root_height 749200 -> 749999 (root head lies)", c4)
insensitive = t == f1 == f2
out[cid] = insensitive
print(f"   RESULT-2524: {'CONFIRMED' if insensitive else 'NOT-CONFIRMED'} reference ignores a mismatched persisted interior-head log_root_height (text SPEC-05:157/186/189 requires propagation and CHAIN_FRAME_INVALID on mismatch)")

# ---- row 2477: d19-mc5-sri-cross-handover-tea-admit (Go: CHAIN_FRAME_INVALID; Rust: ADMIT)
cid = "d19-mc5-sri-cross-handover-tea-admit"
c = C[cid]
print(f"== {cid} runner={c['runner']} expected={c['expected_verdict']} {c['expected_refusal']}")
teas = list(find_paths(c["inputs"], lambda p, o: isinstance(o, dict) and "checkpoints_root" in o and "log_root_height" in o and "checkpoint_txid" in o))
for p, tea in teas:
    txh = None
    txs = c["inputs"].get("chain", {}).get("txs", {}) if isinstance(c["inputs"].get("chain"), dict) else {}
    if tea.get("checkpoint_txid") in txs:
        txh = txs[tea["checkpoint_txid"]].get("confirmed_height")
    print(f"   TEA at {'/'.join(map(str, p))}: seq={tea.get('seq')} log_id==root:{tea.get('log_id') == tea.get('root_log_id')} log_root_height={tea.get('log_root_height')} anchor-tx confirmed_height={txh}")
t = show("tagged", c)
if teas:
    p, tea = teas[0]
    c2 = copy.deepcopy(c)
    get(c2["inputs"], p)["log_root_height"] = 749200
    f1 = show("TEA.log_root_height -> 749200 (= anchor tx height, peer correction)", c2)
    c3 = copy.deepcopy(c)
    get(c3["inputs"], p)["log_root_height"] = 1
    f2 = show("TEA.log_root_height -> 1", c3)
    out[cid] = t == f1 == f2
    print(f"   RESULT-2477: {'CONFIRMED' if out[cid] else 'NOT-CONFIRMED'} reference does not bind a seq==1 root TEA's log_root_height to its own anchor tx height")

# ---- row 2516: d19-mc5-fraud-authcp-exf-eq-seq-admit (Rust: LOG_COMPROMISED; Go: ADMIT)
cid = "d19-mc5-fraud-authcp-exf-eq-seq-admit"
c = C[cid]
print(f"== {cid} runner={c['runner']} expected={c['expected_verdict']} {c['expected_refusal']}")
heads = c["inputs"].get("journal", {}).get("log_heads", {})
for lid, h in heads.items():
    print(f"   journal.log_heads[{lid[:12]}] max_seq={h.get('max_seq')} state_id={str(h.get('checkpoint_state_id'))[:16]} txid={str(h.get('checkpoint_txid'))[:12]} height={h.get('confirmed_height')} log_root_height={h.get('log_root_height')}")
ents = c["inputs"].get("journal", {}).get("initial_entries", [])
for i, e in enumerate(ents):
    b = e.get("body", {})
    print(f"   journal.initial_entries[{i}] kind={e.get('kind')} max_seq={b.get('max_seq')} state_id={str(b.get('checkpoint_state_id'))[:16]} height={b.get('confirmed_height')}")
t = show("tagged", c)
out[cid] = t[0] == "ADMIT"

# ---- row 2295: d19-mc3-b2inv-idx0-authorship-guard-rejected (Rust: ORIGIN_STATUS_INCOMPLETE; Go: ADMIT_AUTONOMOUS)
cid = "d19-mc3-b2inv-idx0-authorship-guard-rejected"
c = C[cid]
print(f"== {cid} runner={c['runner']} expected={c['expected_verdict']} {c['expected_refusal']}")
print(f"   note: {c['note'][:300]}")
t = show("tagged", c)
out[cid] = t[0] == c["expected_verdict"]

print()
print("SUMMARY", json.dumps(out))
