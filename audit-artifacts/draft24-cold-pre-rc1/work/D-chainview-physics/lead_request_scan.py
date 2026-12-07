#!/usr/bin/env python3
"""Lead request (slice D): independently verify parallel-audit claims
 (a) M5 d17-logic-log-cp-* SLNK 0x14 outputs without value_sat,
 (b) value-conservation deficits (known outputs > all listed inputs, every prevout amount materialized),
 (c) snapshot / exemption / ABI-invalid counts, reconciled by enclosing-case verdict.
Clean-room: uses only d_load/d_prims (own code) + vectors/*.json."""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P

snaps, meta = L.load_all(os.getcwd())
POS = L.POSITIVE

# ---------------- (c) counts
cnt = collections.Counter()
trace_states = collections.defaultdict(set)
for s in snaps:
    if s.scope == "schema-negative":
        cnt["abi_invalid"] += 1; continue
    if s.exempt:
        cnt["exempt"] += 1
        cnt["exempt_case_verdict:" + str(s.case_verdict)] += 1
        continue
    if s.runner == "trace":
        trace_states[s.file].add(json.dumps(s.chain, sort_keys=True))
        cnt["trace_step_evals"] += 1
        continue
    cv = s.case_verdict
    cls = "positive" if cv in POS else ("uncertain" if cv == "UNCERTAIN" else "negative")
    cnt["enclosing:" + cls] += 1
    sv = s.verdict
    scls = "positive" if sv in POS else ("uncertain" if sv == "UNCERTAIN" else "negative")
    cnt["own_step_verdict:" + scls] += 1
n_trace_states = sum(len(v) for v in trace_states.values())
print("(c) counts:", dict(sorted(cnt.items())))
print("    distinct trace states:", {k: len(v) for k, v in trace_states.items()}, "total", n_trace_states)
ordinary = cnt["enclosing:positive"] + cnt["enclosing:uncertain"] + cnt["enclosing:negative"] + n_trace_states
print("    ordinary snapshots (security+matrix by enclosing case + distinct trace states) = %d" % ordinary)

# ---------------- (a) SLNK outputs without value_sat
missing = collections.Counter(); examples = collections.defaultdict(list)
for s in snaps:
    if s.scope == "schema-negative":
        continue
    txs = s.chain.get("txs") or {}
    for txid, tx in txs.items():
        for vk, o in (tx.get("outputs") or {}).items():
            spk = P.hx(o.get("script_pubkey_hex")) if hasattr(P, "hx") else bytes.fromhex(o.get("script_pubkey_hex", ""))
            if spk and P.is_slnk(spk) and "value_sat" not in o:
                key = ("exempt" if s.exempt else s.scope)
                missing[key] += 1
                examples[key].append((s.case_id, s.locator, txid[:16], vk, spk[6]))
print("\n(a) SLNK indexed outputs WITHOUT value_sat, by snapshot scope:", dict(missing))
for k, ex in examples.items():
    cases = collections.Counter(e[0] for e in ex)
    print("   ", k, "cases:", dict(cases))
    for e in ex[:12]:
        print("       ", e[0], e[1], e[2], "vout", e[3], "action 0x%02x" % e[4])

# ---------------- (b) value conservation
def val(tx, v):
    o = (tx.get("outputs") or {}).get(str(v))
    return o.get("value_sat") if isinstance(o, dict) else None
deficit_snaps = []
by_encl = collections.Counter()
for s in snaps:
    if s.scope == "schema-negative" or s.exempt:
        continue
    txs = s.chain.get("txs") or {}
    hits = []
    for txid, tx in txs.items():
        if not isinstance(tx.get("confirmed_height"), int):
            continue
        ins = tx.get("inputs") or []
        if not ins:
            continue
        invals = []
        ok = True
        for i in ins:
            pt = txs.get(i.get("prev_txid"))
            v = val(pt, i.get("prev_vout")) if isinstance(pt, dict) else None
            if not isinstance(v, int):
                ok = False; break
            invals.append(v)
        if not ok:
            continue
        outvals = [o.get("value_sat") for o in (tx.get("outputs") or {}).values() if isinstance(o, dict) and isinstance(o.get("value_sat"), int)]
        if sum(outvals) > sum(invals):
            hits.append((txid, sum(invals), sum(outvals)))
    if hits:
        deficit_snaps.append((s, hits))
        cv = s.case_verdict
        by_encl["positive" if cv in POS else ("uncertain" if cv == "UNCERTAIN" else "negative")] += 1
        by_encl["file:" + s.file] += 1
        by_encl["own_step:" + ("positive" if s.verdict in POS else "negative")] += 1
print("\n(b) non-exempt snapshots with a confirmed tx whose known outputs exceed ALL listed inputs (every prevout amount materialized): %d" % len(deficit_snaps))
print("    by enclosing case / file / own verdict:", dict(by_encl))
ids = collections.Counter(s.case_id for s, h in deficit_snaps)
print("    distinct cases: %d" % len(ids))
for s, h in deficit_snaps:
    if s.case_id == "accept-0x0b-retired-key-a-at-cutoff-refuse":
        print("    example", s.case_id, s.locator, [(t[:16], a, b) for t, a, b in h])
pos_cases = sorted(set(s.case_id for s, h in deficit_snaps if s.case_verdict in POS))
print("    enclosing-positive cases:", pos_cases)
for s, h in deficit_snaps:
    if s.case_verdict in POS:
        print("      ", s.case_id, s.locator, "step verdict", s.verdict, s.refusal, [(t[:16], a, b) for t, a, b in h][:3])
