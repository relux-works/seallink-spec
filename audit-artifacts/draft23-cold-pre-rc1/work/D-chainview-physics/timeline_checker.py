#!/usr/bin/env python3
"""Slice D (draft.23, clean-room; adapted from the draft.22 slice-D timeline checker): sequential-observation coherence of
ChainView timelines.

Timelines checked (consecutive snapshots observed by ONE stateful verifier, RUNNERS.md §4 step-array runners and §6 traces):
  * security-conformance.json  inputs.steps[] / pre_restart_steps[] + post_restart_steps[] (only steps carrying a chain)
  * trace-01..04               states after each RFC 7396 chain_patch (RUNNERS.md §6)
Rules (SPEC-02 §2.2: blocks 1-to-1 active chain, every confirmed tx satisfies blocks[block_hash] == confirmed_height;
SPEC-02 §4 snapshot bracket): between snapshot A and the next snapshot B
  R1 same block hash must keep the same height (a block hash commits to its height)
  R2 at an UNCHANGED tip (same tip_hash & tip_height) the active chain is identical, so a confirmed tx of A must keep
     (confirmed_height, block_hash) and a tx that A reported in mempool cannot be confirmed at height <= tip in B
  R3 without a reorg (B contains A's tip block at the same height) a confirmed tx of A keeps (height, block_hash),
     and a tx A reported in mempool can only confirm at height > A.tip_height
  R4 without a reorg a name lineage confirmed update of B at height <= A.tip_height must already be in A's lineage
     for the same registration (lineage records are complete histories, RUNNERS.md §2.3 "authoritative")
  R5 output scripts of the same (txid, vout) cannot change between snapshots
  R6 now / clock_watermark must not regress between sequential snapshots of one verifier (SPEC-02 §4.3) [info]
  R7 (draft.23 add) without a reorg, MTP of a height <= A.tip (block_times / tx.block_time) must not change
     (SPEC-02:68 "BIP-113 MTP(11) lock everywhere"; MTP is a deterministic function of the active chain)
  R8 (draft.23 add) same tip_hash => same tip_header_time (a header field) and same tip_median_time_past
  R9 (draft.23 add) same tip_hash => tip_first_sight unchanged (SPEC-02 §4.3: durable first_sight per block hash,
     atomic min-merge; a later snapshot cannot report a different first observation of an already-seen tip)
Run from repo root."""
from __future__ import annotations

import collections
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pc_prims import merge_patch  # noqa: E402


def _conf(tx):
    return isinstance(tx, dict) and "confirmed_height" in tx and not tx.get("in_mempool") and not tx.get("mempool")


def lineages(ch):
    out = {}
    for nm, rec in (ch.get("names") or {}).items():
        if isinstance(rec, dict):
            r = rec.get("registration") or {}
            out[(nm, r.get("txid"), r.get("vout"))] = rec
    for nm, lst in (ch.get("name_registrations") or {}).items():
        for rec in lst or []:
            if isinstance(rec, dict):
                r = rec.get("registration") or {}
                out.setdefault((nm, r.get("txid"), r.get("vout")), rec)
    return out


def compare(a, b):
    v = []
    ba, bb = a.get("blocks") or {}, b.get("blocks") or {}
    for h, x in ba.items():
        if h in bb and bb[h] != x:
            v.append(("R1", f"block {h[:12]} height {x} -> {bb[h]}"))
    same_tip = a.get("tip_hash") == b.get("tip_hash") and a.get("tip_height") == b.get("tip_height")
    no_reorg = bb.get(a.get("tip_hash")) == a.get("tip_height") or same_tip
    ta, tb = a.get("txs") or {}, b.get("txs") or {}
    for t, x in ta.items():
        y = tb.get(t)
        if not isinstance(y, dict) or not isinstance(x, dict):
            continue
        if _conf(x) and _conf(y) and (x["confirmed_height"], x.get("block_hash")) != (y["confirmed_height"], y.get("block_hash")):
            if same_tip:
                v.append(("R2", f"tx {t[:12]} moved {x['confirmed_height']}->{y['confirmed_height']} at unchanged tip"))
            elif no_reorg:
                v.append(("R3", f"tx {t[:12]} moved {x['confirmed_height']}->{y['confirmed_height']} without reorg"))
        if not _conf(x) and _conf(y) and isinstance(a.get("tip_height"), int) and y["confirmed_height"] <= a["tip_height"]:
            v.append(("R2" if same_tip else "R3", f"tx {t[:12]} mempool in A confirmed at h={y['confirmed_height']} <= A.tip {a['tip_height']}"
                      + (" (unchanged tip)" if same_tip else (" (no reorg)" if no_reorg else " (reorg)"))))
        for vk, o in (x.get("outputs") or {}).items():
            o2 = (y.get("outputs") or {}).get(vk)
            if isinstance(o, dict) and isinstance(o2, dict) and o.get("script_pubkey_hex") != o2.get("script_pubkey_hex"):
                v.append(("R5", f"output {t[:12]}:{vk} script changed"))
    if no_reorg and isinstance(a.get("tip_height"), int):
        la, lb = lineages(a), lineages(b)
        for key, rb in lb.items():
            ra = la.get(key)
            if ra is None:
                continue
            seen = {(u.get("txid"), u.get("vout")) for u in ra.get("updates") or [] if isinstance(u, dict)}
            for u in rb.get("updates") or []:
                if isinstance(u, dict) and isinstance(u.get("confirmed_height"), int) and u["confirmed_height"] <= a["tip_height"] \
                        and (u.get("txid"), u.get("vout")) not in seen and not ra.get("history_truncated"):
                    v.append(("R4", f"{key[0]} update {str(u.get('txid'))[:12]}@{u['confirmed_height']} retroactively added (A.tip {a['tip_height']})"
                              + (" at unchanged tip" if same_tip else "")))
    if isinstance(a.get("now"), int) and isinstance(b.get("now"), int) and b["now"] < a["now"]:
        v.append(("R6", f"now regressed {a['now']} -> {b['now']}"))
    if no_reorg and isinstance(a.get("tip_height"), int):
        ma, mb = mtp_map(a), mtp_map(b)
        for h, x in ma.items():
            if h <= a["tip_height"] and h in mb and mb[h] != x:
                v.append(("R7", f"MTP({h}) {sorted(x)} -> {sorted(mb[h])}" + (" at unchanged tip" if same_tip else "")))
    if a.get("tip_hash") == b.get("tip_hash"):
        for k in ("tip_header_time", "tip_median_time_past"):
            if k in a and k in b and a[k] != b[k]:
                v.append(("R8", f"same tip {str(a.get('tip_hash'))[:12]}: {k} {a[k]} -> {b[k]}"))
        if "tip_first_sight" in a and "tip_first_sight" in b and a["tip_first_sight"] != b["tip_first_sight"]:
            v.append(("R9", f"same tip {str(a.get('tip_hash'))[:12]}: tip_first_sight {a['tip_first_sight']} -> {b['tip_first_sight']}"))
    return v, same_tip, no_reorg


def mtp_map(ch):
    m = collections.defaultdict(set)
    for hk, bt in (ch.get("block_times") or {}).items():
        try:
            m[int(hk)].add(bt)
        except ValueError:
            pass
    for t, tx in (ch.get("txs") or {}).items():
        if _conf(tx) and "block_time" in tx:
            m[tx["confirmed_height"]].add(tx["block_time"])
    return m


def timelines(docs):
    sec = docs["security-conformance.json"]
    for c in sec["cases"]:
        inp = c.get("inputs") or {}
        seq = []
        for sk in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, st in enumerate(inp.get(sk) or []):
                if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                    seq.append((f"{sk}[{i}]", st["chain"], st.get("want_verdict")))
        if len(seq) >= 2:
            yield "security-conformance.json", c["id"], c.get("expected_verdict"), bool(c.get("allow_malformed_chain")), seq
    t1 = docs["trace-01-mail-offline-revoke.json"]
    st = t1["initial_chain_state"]
    seq = [("initial", st, None)]
    for s in t1["steps"]:
        if isinstance(s.get("chain_patch"), dict):
            st = merge_patch(st, s["chain_patch"])
            seq.append((f"step-{s['step']}", st, s.get("expected_verdict")))
    yield "trace-01-mail-offline-revoke.json", "trace-01", None, False, seq
    t3 = docs["trace-03-delegation-pool-single-use.json"]
    s0 = t3["initial_chain_state"]
    s1 = merge_patch(s0, t3["confirm_use_tx_patch"])
    fp = (t3["child_1_trace"].get("step_f_new_nonce_replay") or {}).get("chain_patch")
    s2 = merge_patch(s1, fp) if isinstance(fp, dict) else s1
    yield "trace-03-delegation-pool-single-use.json", "trace-03", None, False, [("initial", s0, None), ("confirm_use_tx_patch", s1, None), ("step_f.chain_patch", s2, None)]
    t4 = docs["trace-04-agent-guardian-intake.json"]
    st = t4["initial_chain_state"]
    seq = [("initial", st, None)]
    for s in t4["steps"]:
        if isinstance(s.get("chain_patch"), dict):
            st = merge_patch(st, s["chain_patch"])
            seq.append((f"step-{s['step']}", st, s.get("expected_verdict")))
    yield "trace-04-agent-guardian-intake.json", "trace-04", None, False, seq


def main():
    docs = {p.name: json.loads(p.read_bytes()) for p in sorted(pathlib.Path("vectors").glob("*.json"))}
    tally = collections.Counter()
    cases = collections.defaultdict(list)
    n_tl = 0
    for suite, cid, ev, amc, seq in timelines(docs):
        n_tl += 1
        for (la, a, _), (lb, b, wv) in zip(seq, seq[1:]):
            vs, same_tip, no_reorg = compare(a, b)
            for rule, d in vs:
                tally[(rule, suite)] += 1
                cases[(suite, cid, ev, amc)].append((f"{la}->{lb}", rule, d))
    print(f"timelines with >=2 chain snapshots: {n_tl}")
    for (rule, suite), n in sorted(tally.items()):
        print(f"  {rule} {suite}: {n} transitions")
    HARD = ("R1", "R2", "R3", "R4", "R5", "R7", "R8", "R9")
    hard = {k: v for k, v in cases.items() if any(r in HARD for _, r, _ in v)}
    old5 = {k: v for k, v in cases.items() if any(r in ("R1", "R2", "R3", "R4", "R5") for _, r, _ in v)}
    print(f"cases with draft.22-rule rewrite (R1-R5): {len(old5)}; transitions: {len({(k, x[0]) for k, v in old5.items() for x in v if x[1] in ('R1','R2','R3','R4','R5')})}")
    print(f"cases with any hard rewrite (R1-R5,R7-R9): {len(hard)}; transitions: {len({(k, x[0]) for k, v in hard.items() for x in v if x[1] in HARD})}")
    for (suite, cid, ev, amc), v in sorted(hard.items()):
        print(f"- {suite[:9]} {cid} (case verdict {ev}, allow_malformed_chain={amc})")
        for tr, r, d in v[:8]:
            print(f"     {tr:32s} {r} {d}")
        if len(v) > 8:
            print(f"     ... +{len(v) - 8}")
    r6 = {k for k, v in cases.items() if any(r == "R6" for _, r, _ in v)}
    print(f"cases with now regression (R6, info): {len(r6)}")
    return hard


if __name__ == "__main__":
    main()
