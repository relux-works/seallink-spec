#!/usr/bin/env python3
"""Slice D -- independent Physical-Consistency checker for SealLink v1.0.0-draft.21 vector ChainView snapshots.

Independent of tools/ (imports only pc_primitives.py from this directory). Rules are taken from:
  R-OUT  vectors/RUNNERS.md:115 (§2.3, D21-FIX-17) -- every valid or prerequisite tx carrying an SLNK OP_RETURN MUST
         materialize outputs["0"] = {value_sat: 0, script_pubkey_hex: <opreturn_hex>}; opreturn_hex + empty outputs{}
         is reserved strictly for malformed-frame negative fixtures.
  R-MTP  spec/SPEC-02:68 -- block_times / block_time are BIP-113 MTP(11), non-decreasing, MTP(h) <= tip_median_time_past.
         Consensus corollary (each header time > MTP of the previous 11 => MTP(a+6) >= MTP(a)+1):
         MTP(b) - MTP(a) >= floor((b-a)/6) for a < b  (CHANGELOG.md:14 "MTP(11) floor((b-a)/6) spacing", D21-FIX-20).
  R-NN   spec/SPEC-02:149 -- firstupdate_self_funded == true means updates[0] "spent a native SegWit OP_NAME_NEW output
         whose trailing scriptPubKey equals compile(owner_policy)"; SPEC-02:51 FIRSTUPDATE ">= 12 blocks" after NAME_NEW.
  R-ACT  spec/SPEC-02:68 + RUNNERS.md:119 -- blocks 1-to-1 hash->height <= tip_height; every confirmed tx/name update has
         blocks[block_hash] == confirmed_height <= tip_height; h_spender >= h_output; never spend an in_mempool parent.
  R-EXP  RUNNERS.md:118 / SPEC-02:51 -- expired iff tip_height >= last_confirmed_update_height + D (D=36000 main, 30 regtest).
Usage: python physical_checker.py [--root REPO] [--out results.json]
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pc_primitives import (decode_slnk, hash160, is_int, is_segwit_v0, is_slnk, merge_patch,  # noqa: E402
                           parse_name_script)

POS_VERDICTS = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "PASS"}
MIN_FIRSTUPDATE_DEPTH = 12
COINBASE_MATURITY = 100
NAMECOIN_TX_VERSION = 0x7100
S_FUTURE = 600
ZERO32 = "0" * 64


def d_for(ch: dict) -> int:
    return 30 if ch.get("network") == "regtest" else 36000


# =============================================================== enumeration of every ChainView instance
def enumerate_instances(root: pathlib.Path) -> tuple[list[dict], dict]:
    inst: list[dict] = []
    meta: dict[str, Any] = {"sec_cases": {}, "mat_cases": {}}
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    for c in sec["cases"]:
        meta["sec_cases"][c["id"]] = {k: c.get(k) for k in ("runner", "module", "expected_verdict", "expected_refusal", "note")}
        meta["sec_cases"][c["id"]]["input_keys"] = sorted(c.get("inputs", {}).keys())
        base = {"suite": "security-conformance.json", "cid": c["id"], "runner": c["runner"], "module": c["module"],
                "ev": c["expected_verdict"], "er": c.get("expected_refusal")}
        inp = c.get("inputs", {})
        if isinstance(inp.get("chain"), dict):
            inst.append({**base, "path": "inputs.chain", "want_v": c["expected_verdict"], "want_r": c.get("expected_refusal"),
                         "chain": inp["chain"]})
        for lk in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, st in enumerate(inp.get(lk) or []):
                if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                    inst.append({**base, "path": f"inputs.{lk}[{i}].chain", "want_v": st.get("want_verdict") or c["expected_verdict"],
                                 "want_r": st.get("want_refusal"), "chain": st["chain"]})
    del sec
    mat = json.loads((root / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))
    for c in mat["cases"]:
        meta["mat_cases"][c["code"]] = {"runner": c["runner"], "module": c["module"], "expected_refusal": c["expected_refusal"]}
        if isinstance(c.get("inputs", {}).get("chain"), dict):
            inst.append({"suite": "refusal-coverage-matrix.json", "cid": c["code"], "runner": c["runner"], "module": c["module"],
                         "ev": "REFUSE", "er": c["expected_refusal"], "path": "inputs.chain", "want_v": "REFUSE",
                         "want_r": c["expected_refusal"], "chain": c["inputs"]["chain"]})
    # ---- traces (RUNNERS §6): initial state + RFC 7396 chain_patch per step
    def tr(suite: str, label: str, chain: dict, steps: str, want: str) -> None:
        inst.append({"suite": suite, "cid": label, "runner": "trace", "module": "core", "ev": want, "er": None,
                     "path": label, "want_v": want, "want_r": None, "chain": chain, "trace_steps": steps})
    t1 = json.loads((root / "vectors/trace-01-mail-offline-revoke.json").read_text(encoding="utf-8"))
    s = t1["initial_chain_state"]
    states = [("trace-01#S0(initial)", s, "step-1")]
    for i, st in enumerate(t1["steps"], 1):
        if "chain_patch" in st:
            s = merge_patch(s, st["chain_patch"])
            states.append((f"trace-01#S{i - 1}(after step-{i} patch)", s, f"step-{i}"))
    for lbl, ch, stp in states:
        tr("trace-01-mail-offline-revoke.json", lbl, ch, stp, "TRACE")
    t2 = json.loads((root / "vectors/trace-02-guardian-succession-assent.json").read_text(encoding="utf-8"))
    tr("trace-02-guardian-succession-assent.json", "trace-02#chain_state", t2["chain_state"], "step-1..4", "TRACE")
    for bk, stp in (("branch_a_timely_0x10_cancel_restores_b1", "step-5..6"), ("branch_b_post_delay_recovery_promotes_b3", "step-7..8")):
        tr("trace-02-guardian-succession-assent.json", f"trace-02#{bk}.chain_state", t2["name_recovery_positive_traces"][bk]["chain_state"], stp, "TRACE")
    t3 = json.loads((root / "vectors/trace-03-delegation-pool-single-use.json").read_text(encoding="utf-8"))
    s0 = t3["initial_chain_state"]
    s1 = merge_patch(s0, t3["confirm_use_tx_patch"])
    tr("trace-03-delegation-pool-single-use.json", "trace-03#S0(initial)", s0, "step-1,7..9 (fresh ChainView(initial))", "TRACE")
    tr("trace-03-delegation-pool-single-use.json", "trace-03#S1(after confirm_use_tx_patch)", s1, "step-2..5", "TRACE")
    pf = t3["child_1_trace"]["step_f_new_nonce_replay"].get("chain_patch")
    if isinstance(pf, dict):
        tr("trace-03-delegation-pool-single-use.json", "trace-03#S2(after step_f chain_patch)", merge_patch(s1, pf), "step-6", "TRACE")
    t4 = json.loads((root / "vectors/trace-04-agent-guardian-intake.json").read_text(encoding="utf-8"))
    s = t4["initial_chain_state"]
    states = [("trace-04#S0(initial)", s, "step-1..2")]
    for i, st in enumerate(t4["steps"], 1):
        if "chain_patch" in st:
            s = merge_patch(s, st["chain_patch"])
            states.append((f"trace-04#S{len(states)}(after step-{i} patch)", s, f"step-{i}.."))
    for lbl, ch, stp in states:
        tr("trace-04-agent-guardian-intake.json", lbl, ch, stp, "TRACE")
    cs = json.loads((root / "vectors/constraints-and-schemas.json").read_text(encoding="utf-8"))
    for it in cs.get("negative_chainview_schema_fixtures", []):
        if isinstance(it.get("object"), dict):
            inst.append({"suite": "constraints-and-schemas.json", "cid": f"negative_chainview_schema_fixtures#{it.get('id')}",
                         "runner": "schema", "module": "core", "ev": "REFUSE", "er": it.get("expected_refusal"),
                         "path": "object", "want_v": "REFUSE", "want_r": it.get("expected_refusal"), "chain": it["object"]})
    for i in inst:
        if i["want_v"] == "TRACE":
            i["cls"] = "trace"
        elif i["suite"] == "constraints-and-schemas.json":
            i["cls"] = "schema_negative"
        elif i["want_v"] in POS_VERDICTS:
            i["cls"] = "positive"
        else:
            i["cls"] = "refuse"
    return inst, meta


# =============================================================== helpers
def lineages(ch: dict) -> list[tuple[str, int | None, dict]]:
    out = []
    for nm, lin in (ch.get("names") or {}).items():
        if isinstance(lin, dict):
            out.append((nm, None, lin))
    for nm, lins in (ch.get("name_registrations") or {}).items():
        if isinstance(lins, list):
            for k, lin in enumerate(lins):
                if isinstance(lin, dict):
                    out.append((nm, k, lin))
    return out


def prevout_spk(ch: dict, inp: dict) -> str | None:
    p = inp.get("prevout_script_pubkey_hex")
    if isinstance(p, str):
        return p
    ptx = (ch.get("txs") or {}).get(inp.get("prev_txid"))
    if isinstance(ptx, dict):
        o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
        if isinstance(o, dict):
            return o.get("script_pubkey_hex")
    return None


def tx_conf(tx: dict) -> int | None:
    h = tx.get("confirmed_height")
    return h if is_int(h) else None


# =============================================================== (a) opreturn_hex / outputs["0"]  (R-OUT)
def check_opreturn(ch: dict) -> list[dict]:
    v = []
    txs = ch.get("txs") or {}
    for tid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs") if isinstance(tx.get("outputs"), dict) else None
        if "opreturn_hex" in tx:
            oh = tx["opreturn_hex"]
            fr = decode_slnk(oh) if is_slnk(oh) else {"ok": False, "reason": "not_slnk"}
            o0 = (outs or {}).get("0")
            exact = isinstance(o0, dict) and o0.get("script_pubkey_hex") == oh and o0.get("value_sat") == 0
            elsewhere = [k for k, o in (outs or {}).items() if isinstance(o, dict) and o.get("script_pubkey_hex") == oh and o.get("value_sat") == 0]
            if not exact:
                kind = ("outputs_missing" if outs is None else "outputs_empty" if not outs else
                        "outputs0_conflicting_script" if isinstance(o0, dict) and o0.get("script_pubkey_hex") != oh else
                        "outputs0_value_not_zero" if isinstance(o0, dict) else
                        f"materialized_at_vout_{elsewhere[0]}" if elsewhere else "outputs0_absent")
                v.append({"check": "a", "sub": kind, "txid": tid, "frame_ok": fr.get("ok"), "frame_reason": fr.get("reason"),
                          "frame_action": fr.get("action"), "confirmed": tx_conf(tx) is not None,
                          "detail": f"opreturn_hex={oh[:24]}.. outputs0={json.dumps(o0)[:90] if o0 is not None else None}"})
        # opreturns[] entries must agree with indexed outputs (precedence opreturns[] > outputs{} > opreturn_hex)
        for e in tx.get("opreturns") or []:
            if not isinstance(e, dict):
                continue
            vo = e.get("vout")
            o = (outs or {}).get(str(vo)) if vo is not None else None
            if outs and vo is not None and isinstance(o, dict) and o.get("script_pubkey_hex") != e.get("script_pubkey_hex"):
                v.append({"check": "a2", "sub": "opreturns_entry_contradicts_outputs", "txid": tid,
                          "detail": f"opreturns[vout={vo}]={str(e.get('script_pubkey_hex'))[:20]}.. but outputs[{vo}]={str(o.get('script_pubkey_hex'))[:20]}.."})
            elif not outs:
                v.append({"check": "a2", "sub": "opreturns_without_indexed_outputs", "txid": tid,
                          "frame_ok": decode_slnk(e.get("script_pubkey_hex", "")).get("ok"),
                          "detail": f"opreturns[vout={vo}] with empty/missing outputs{{}}"})
        # every SLNK output must be zero-value (SPEC-02 §5.2 / RUNNERS:115)
        for k, o in (outs or {}).items():
            if isinstance(o, dict) and is_slnk(o.get("script_pubkey_hex")) and o.get("value_sat", 0) != 0:
                v.append({"check": "a3", "sub": "slnk_output_nonzero_value", "txid": tid, "detail": f"vout {k} value_sat={o.get('value_sat')}"})
    # name-update opreturn_hex must be materialized in txs with an indexed zero-value output
    for nm, k, lin in lineages(ch):
        for ui, u in enumerate(lin.get("updates") or []):
            if not isinstance(u, dict):
                continue
            oh = u.get("opreturn_hex")
            if isinstance(oh, str) and oh:
                tx = txs.get(u.get("txid"))
                if not isinstance(tx, dict):
                    v.append({"check": "a4", "sub": "name_update_opreturn_tx_not_materialized", "txid": u.get("txid"), "name": nm,
                              "frame_ok": decode_slnk(oh).get("ok"), "detail": f"{nm}.updates[{ui}] opreturn_hex but txid not in txs"})
                else:
                    outs = tx.get("outputs") or {}
                    if not any(isinstance(o, dict) and o.get("script_pubkey_hex") == oh and o.get("value_sat") == 0 for o in outs.values()):
                        v.append({"check": "a4", "sub": "name_update_opreturn_not_indexed", "txid": u.get("txid"), "name": nm,
                                  "frame_ok": decode_slnk(oh).get("ok"), "detail": f"{nm}.updates[{ui}] opreturn_hex not in txs outputs"})
    return v


# =============================================================== (b) MTP(11) observations, monotonicity, floor((b-a)/6)
def mtp_observations(ch: dict) -> tuple[dict[int, set[int]], list[tuple[int, int, str]]]:
    obs: dict[int, set[int]] = collections.defaultdict(set)
    src: list[tuple[int, int, str]] = []
    th = ch.get("tip_height")

    def add(h: Any, t: Any, where: str) -> None:
        if is_int(h) and is_int(t):
            obs[h].add(t)
            src.append((h, t, where))
    for hk, t in (ch.get("block_times") or {}).items():
        try:
            add(int(hk), t, f"block_times[{hk}]")
        except ValueError:
            pass
    for tid, tx in (ch.get("txs") or {}).items():
        if isinstance(tx, dict) and tx_conf(tx) is not None:
            add(tx["confirmed_height"], tx.get("block_time"), f"txs[{tid[:12]}].block_time")
    for nm, k, lin in lineages(ch):
        for ui, u in enumerate(lin.get("updates") or []):
            if isinstance(u, dict):
                add(u.get("confirmed_height"), u.get("block_time"), f"{nm}.updates[{ui}].block_time")
    if is_int(th):
        add(th, ch.get("tip_median_time_past"), "tip_median_time_past")
    return obs, src


def check_mtp(ch: dict) -> list[dict]:
    v = []
    obs, _ = mtp_observations(ch)
    th = ch.get("tip_height")
    for h, ts in sorted(obs.items()):
        if len(ts) > 1:
            v.append({"check": "b", "sub": "conflicting_mtp_same_height", "detail": f"h={h} values={sorted(ts)}"})
        if is_int(th) and h > th:
            v.append({"check": "b", "sub": "mtp_above_tip", "detail": f"h={h} > tip_height={th}"})
    hs = sorted(obs)
    worst = None
    n_pairs = 0
    for i, a in enumerate(hs):
        ta = min(obs[a])
        for b in hs[i + 1:]:
            tb = max(obs[b])  # most lenient pairing
            need = (b - a) // 6
            if tb - ta < need:
                n_pairs += 1
                deficit = need - (tb - ta)
                kind = "non_monotonic" if tb < ta else "floor_spacing_stall"
                if worst is None or deficit > worst[0]:
                    worst = (deficit, a, b, ta, tb, need, kind)
    if worst:
        d, a, b, ta, tb, need, kind = worst
        v.append({"check": "b", "sub": "stall_or_nonmonotonic", "kind": kind, "pairs": n_pairs, "worst": [a, b, ta, tb, need],
                  "detail": f"worst pair h={a}->{b}: dMTP={tb - ta} < floor(({b}-{a})/6)={need} ({kind}); {n_pairs} violating pairs"})
    # header-time plausibility: MTP(h) <= header_time(tip) (consensus: MTP(tip) <= header(tip); MTP(h<tip) < header(tip))
    tht = ch.get("tip_header_time")
    if is_int(tht):
        for h in hs:
            m = max(obs[h])
            if (is_int(th) and h < th and m >= tht) or m > tht:
                v.append({"check": "b", "sub": "mtp_not_below_tip_header_time", "detail": f"MTP(h={h})={m} vs tip_header_time={tht} (tip={th})"})
                break
    tmtp = ch.get("tip_median_time_past")
    if is_int(tmtp) and is_int(th):
        for h in hs:
            if h <= th and max(obs[h]) > tmtp:
                v.append({"check": "b", "sub": "mtp_exceeds_tip_mtp", "detail": f"MTP(h={h})={max(obs[h])} > tip_median_time_past={tmtp}"})
                break
    return v


# =============================================================== (c) firstupdate_self_funded => spent OP_NAME_NEW input (R-NN)
def check_selffunded(ch: dict) -> list[dict]:
    v = []
    txs = ch.get("txs") or {}
    for nm, k, lin in lineages(ch):
        ups = lin.get("updates") or []
        for ui, u in enumerate(ups):
            if not (isinstance(u, dict) and u.get("op") == "NAME_FIRSTUPDATE" and u.get("firstupdate_self_funded") is True):
                continue
            tid = u.get("txid")
            tx = txs.get(tid)
            base = {"check": "c", "txid": tid, "name": nm, "reg_idx": k, "upd_idx": ui}
            if not isinstance(tx, dict):
                v.append({**base, "sub": "firstupdate_tx_not_materialized", "pi": isinstance(u.get("prev_input"), dict),
                          "detail": f"{nm}.updates[{ui}] self_funded=true but txid not in txs (no spent-input evidence)"})
                continue
            nn_inputs = []
            for inp in tx.get("inputs") or []:
                if not isinstance(inp, dict):
                    continue
                pspk = prevout_spk(ch, inp)
                pn = parse_name_script(pspk) if isinstance(pspk, str) else None
                if pn and pn["op"] == "NAME_NEW":
                    nn_inputs.append((inp, pn))
            if not nn_inputs:
                v.append({**base, "sub": "no_name_new_input", "n_inputs": len(tx.get("inputs") or []),
                          "detail": f"{nm}.updates[{ui}] self_funded=true; tx inputs spend no OP_NAME_NEW prevout"})
                continue
            fu = parse_name_script(u.get("output_script_hex") or "")
            inp, pn = nn_inputs[0]
            if fu is not None:
                if pn["trailing_hex"] != fu["trailing_hex"]:
                    v.append({**base, "sub": "name_new_trailing_ne_firstupdate_trailing",
                              "detail": f"NAME_NEW trailing {pn['trailing_hex'][:16]} != FIRSTUPDATE trailing {fu['trailing_hex'][:16]}"})
                nm_b, rand_b = fu["args"][0], fu["args"][1]
                if hash160(rand_b + nm_b) != pn["args"][0]:
                    v.append({**base, "sub": "name_new_commitment_mismatch",
                              "detail": f"HASH160(rand||name)={hash160(rand_b + nm_b).hex()[:16]} != NAME_NEW hash20 {pn['args'][0].hex()[:16]}"})
            ptx = txs.get(inp.get("prev_txid"))
            hp = tx_conf(ptx) if isinstance(ptx, dict) else None
            hu = u.get("confirmed_height")
            if hp is not None and is_int(hu) and hu - hp < MIN_FIRSTUPDATE_DEPTH:
                v.append({**base, "check": "e", "sub": "firstupdate_lt_12_after_name_new", "detail": f"NAME_NEW h={hp} FIRSTUPDATE h={hu}"})
            if not isinstance(ptx, dict):
                v.append({**base, "check": "c_info", "sub": "name_new_tx_not_materialized", "detail": "NAME_NEW prevout given only via prevout_script_pubkey_hex"})
    return v


# =============================================================== (e) unmineable txs + chain-level invariants
def check_physics(ch: dict, cls: str) -> list[dict]:
    v = []
    txs = ch.get("txs") or {}
    blocks = ch.get("blocks") if isinstance(ch.get("blocks"), dict) else {}
    th, thash = ch.get("tip_height"), ch.get("tip_hash")
    D = d_for(ch)
    absent = set(ch.get("absent_txids") or [])
    # ---- blocks map (1-to-1, <= tip)
    by_h = collections.defaultdict(list)
    for bh, h in blocks.items():
        by_h[h].append(bh)
        if is_int(th) and is_int(h) and h > th:
            v.append({"check": "inv", "sub": "block_above_tip", "detail": f"blocks[{bh[:12]}]={h} > tip_height={th}"})
    for h, hl in by_h.items():
        if len(hl) > 1:
            v.append({"check": "inv", "sub": "two_hashes_same_height", "detail": f"h={h}: {[x[:12] for x in hl]}"})
    if isinstance(thash, str) and thash in blocks and blocks[thash] != th:
        v.append({"check": "inv", "sub": "blocks_tip_hash_height_mismatch", "detail": f"blocks[tip_hash]={blocks[thash]} != tip_height={th}"})
    if isinstance(thash, str) and is_int(th) and th in by_h and thash not in blocks:
        v.append({"check": "inv", "sub": "tip_height_has_other_hash", "detail": f"blocks maps h={th} to {by_h[th][0][:12]} != tip_hash {thash[:12]}"})
    # ---- tip / observation consistency (only meaningful for non-refusing snapshots)
    if cls in ("positive", "trace"):
        ob = ch.get("observation_bracket") or {}
        for kk in ("start", "end"):
            e = ob.get(kk) or {}
            if (e.get("hash"), e.get("height")) != (thash, th):
                v.append({"check": "inv", "sub": "bracket_ne_tip", "detail": f"observation_bracket.{kk} != tip"})
        if ob.get("consistent") is not True:
            v.append({"check": "inv", "sub": "bracket_inconsistent", "detail": "observation_bracket.consistent != true"})
        for p in ch.get("comparison_peers") or []:
            if isinstance(p, dict) and p.get("healthy") is True and (p.get("height") != th or p.get("hash_at_tip") != thash):
                v.append({"check": "inv", "sub": "healthy_peer_disagrees", "detail": f"peer {p.get('id')} {p.get('height')}/{str(p.get('hash_at_tip'))[:12]}"})
        bhh = ch.get("best_header_height")
        if is_int(bhh) and is_int(th) and not (0 <= bhh - th <= 1):
            v.append({"check": "inv", "sub": "best_header_lag", "detail": f"best_header_height-tip={bhh - th}"})
        now, wm, ht, fs = ch.get("now"), ch.get("clock_watermark"), ch.get("tip_header_time"), ch.get("tip_first_sight")
        if is_int(now) and is_int(ht) and ht - now > S_FUTURE:
            v.append({"check": "inv", "sub": "header_time_future", "detail": f"tip_header_time-now={ht - now}"})
        if is_int(now) and is_int(wm) and now < wm:
            v.append({"check": "inv", "sub": "now_lt_watermark", "detail": f"now-watermark={now - wm}"})
        if is_int(now) and is_int(fs) and fs > now:
            v.append({"check": "inv", "sub": "first_sight_after_now", "detail": f"tip_first_sight-now={fs - now}"})
        tm = ch.get("tip_median_time_past")
        if is_int(tm) and is_int(ht) and tm > ht:
            v.append({"check": "inv", "sub": "tip_mtp_gt_header", "detail": f"tip_mtp={tm} > tip_header_time={ht}"})
        if not is_int(tm):
            v.append({"check": "inv", "sub": "tip_mtp_missing", "detail": "tip_median_time_past absent"})
    # ---- confirmed txs: height <= tip, block binding
    loc: dict[str, tuple] = {}
    for tid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        h = tx_conf(tx)
        if h is None:
            if "confirmed_height" in tx:
                v.append({"check": "e", "sub": "non_int_confirmed_height", "txid": tid, "detail": repr(tx.get("confirmed_height"))})
            continue
        if tx.get("in_mempool") is True or tx.get("mempool") is True:
            v.append({"check": "e", "sub": "confirmed_and_mempool_flag", "txid": tid, "detail": f"confirmed_height={h} with mempool flag"})
        if is_int(th) and h > th:
            v.append({"check": "e", "sub": "confirmed_above_tip", "txid": tid, "detail": f"confirmed_height={h} > tip_height={th}"})
        bh = tx.get("block_hash")
        if not isinstance(bh, str):
            v.append({"check": "e", "sub": "confirmed_without_block_hash", "txid": tid, "detail": f"h={h}"})
        elif bh not in blocks:
            v.append({"check": "e", "sub": "block_hash_not_in_blocks", "txid": tid, "detail": f"h={h} block_hash={bh[:12]}"})
        elif blocks[bh] != h:
            v.append({"check": "e", "sub": "block_hash_height_mismatch", "txid": tid, "detail": f"h={h} blocks[bh]={blocks[bh]}"})
        loc[tid] = (h, bh)
    # ---- name updates: height <= tip, block binding, txs agreement, ordering, expiry, linearity
    for nm, k, lin in lineages(ch):
        ups = [u for u in (lin.get("updates") or []) if isinstance(u, dict)]
        reg = lin.get("registration") or {}
        if ups:
            u0 = ups[0]
            if u0.get("op") != "NAME_FIRSTUPDATE":
                v.append({"check": "inv", "sub": "updates0_not_firstupdate", "name": nm, "detail": f"{nm}: updates[0].op={u0.get('op')}"})
            if (reg.get("txid"), reg.get("vout")) != (u0.get("txid"), u0.get("vout")):
                v.append({"check": "inv", "sub": "registration_ne_updates0", "name": nm, "detail": f"{nm}: registration != updates[0] outpoint"})
        prev = None
        last_h = None
        for ui, u in enumerate(ups):
            uh, ubh, utx = u.get("confirmed_height"), u.get("block_hash"), u.get("txid")
            if ui >= 1 and u.get("op") == "NAME_FIRSTUPDATE":
                v.append({"check": "inv", "sub": "firstupdate_not_first", "name": nm, "detail": f"{nm}.updates[{ui}] is NAME_FIRSTUPDATE"})
            pn = parse_name_script(u.get("output_script_hex") or "")
            if pn is None:
                v.append({"check": "e", "sub": "update_output_not_cnamescript", "name": nm, "txid": utx, "detail": f"{nm}.updates[{ui}]"})
            else:
                if pn["op"] != u.get("op"):
                    v.append({"check": "e", "sub": "update_op_ne_script_op", "name": nm, "txid": utx, "detail": f"op={u.get('op')} script={pn['op']}"})
                try:
                    nm_s = pn["args"][0].decode("utf-8")
                except UnicodeDecodeError:
                    nm_s = None
                if nm_s is not None and nm_s != nm:
                    v.append({"check": "inv", "sub": "update_name_ne_lineage_key", "name": nm, "txid": utx, "detail": f"script name {nm_s!r} != key {nm!r}"})
            if is_int(uh):
                if is_int(th) and uh > th:
                    v.append({"check": "e", "sub": "name_update_above_tip", "name": nm, "txid": utx, "detail": f"{nm}.updates[{ui}] h={uh} > tip={th}"})
                if not isinstance(ubh, str) or ubh not in blocks:
                    v.append({"check": "e", "sub": "name_update_block_not_in_blocks", "name": nm, "txid": utx, "detail": f"{nm}.updates[{ui}] h={uh}"})
                elif blocks[ubh] != uh:
                    v.append({"check": "e", "sub": "name_update_block_height_mismatch", "name": nm, "txid": utx, "detail": f"{nm}.updates[{ui}] h={uh} blocks={blocks[ubh]}"})
                if isinstance(utx, str):
                    if utx in loc and loc[utx] != (uh, ubh):
                        v.append({"check": "e", "sub": "txid_two_blocks", "name": nm, "txid": utx, "detail": f"txs says {loc[utx][0]} names says {uh}"})
                    loc.setdefault(utx, (uh, ubh))
                if last_h is not None and uh < last_h:
                    v.append({"check": "inv", "sub": "updates_not_height_ordered", "name": nm, "detail": f"{nm}.updates[{ui}] h={uh} < previous {last_h}"})
                if last_h is not None and u.get("op") == "NAME_UPDATE" and uh >= last_h + D:
                    v.append({"check": "e", "sub": "update_of_expired_name", "name": nm, "txid": utx,
                              "detail": f"{nm}.updates[{ui}] h={uh} >= prev {last_h} + D({D})"})
                last_h = uh
            # name output script vs txs output script
            tx = txs.get(utx) if isinstance(utx, str) else None
            if isinstance(tx, dict):
                o = (tx.get("outputs") or {}).get(str(u.get("vout")))
                if isinstance(o, dict) and o.get("script_pubkey_hex") != u.get("output_script_hex"):
                    v.append({"check": "e", "sub": "name_output_spk_differs_from_txs", "name": nm, "txid": utx, "detail": f"vout {u.get('vout')}"})
                ver = tx.get("version")
                if is_int(ver) and ver != NAMECOIN_TX_VERSION:
                    v.append({"check": "e", "sub": "name_tx_version_not_0x7100", "name": nm, "txid": utx, "detail": f"version={ver}"})
            if isinstance(tx, dict) and is_int(u.get("version")) and is_int(tx.get("version")) and u["version"] != tx["version"]:
                v.append({"check": "e", "sub": "txid_conflicting_version_names_vs_txs", "name": nm, "txid": utx,
                          "detail": f"{nm}.updates[{ui}].version={u['version']} vs txs[{str(utx)[:12]}].version={tx['version']}"})
            if is_int(u.get("version")) and u.get("version") != NAMECOIN_TX_VERSION:
                v.append({"check": "e", "sub": "name_update_version_not_0x7100", "name": nm, "txid": utx, "detail": f"version={u.get('version')}"})
            # linearity: NAME_UPDATE must spend the previous name output
            pi = u.get("prev_input")
            if u.get("op") == "NAME_UPDATE" and prev is not None and isinstance(pi, dict):
                if (pi.get("txid"), pi.get("vout")) != (prev.get("txid"), prev.get("vout")):
                    v.append({"check": "e", "sub": "name_update_not_spending_prev_name_output", "name": nm, "txid": utx,
                              "detail": f"{nm}.updates[{ui}] prev_input {str(pi.get('txid'))[:12]}:{pi.get('vout')} != prev {str(prev.get('txid'))[:12]}:{prev.get('vout')}"})
            if isinstance(tx, dict) and isinstance(pi, dict) and tx.get("inputs"):
                if not any(isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) == (pi.get("txid"), pi.get("vout")) for i in tx["inputs"]):
                    v.append({"check": "e", "sub": "prev_input_not_in_tx_inputs", "name": nm, "txid": utx, "detail": f"{nm}.updates[{ui}]"})
            prev = u
        # expiry flag (R-EXP)
        if ups and is_int(th) and is_int(ups[-1].get("confirmed_height")):
            lh = ups[-1]["confirmed_height"]
            exp_calc = th >= lh + D
            if "expired" in lin and bool(lin["expired"]) != exp_calc:
                v.append({"check": "inv", "sub": "expired_flag_wrong", "name": nm, "detail": f"{nm}: expired={lin['expired']} but tip {th} vs last {lh}+D({D})={lh + D}"})
            if "expires_at_height" in lin and lin["expires_at_height"] != lh + D:
                v.append({"check": "inv", "sub": "expires_at_height_wrong", "name": nm, "detail": f"{nm}: expires_at_height={lin['expires_at_height']} != {lh + D}"})
            if exp_calc and cls in ("positive", "trace") and k is None and "expired" not in lin:
                v.append({"check": "inv_info", "sub": "lineage_expired_at_tip_unflagged", "name": nm, "detail": f"{nm}: tip {th} >= last {lh}+{D}"})
    # re-registration ordering (name_registrations): a FIRSTUPDATE of a name whose previous registration is still live is invalid
    for nm, lins in (ch.get("name_registrations") or {}).items():
        if not isinstance(lins, list):
            continue
        prev_last = None
        for k, lin in enumerate(lins):
            ups = [u for u in (lin.get("updates") or []) if isinstance(u, dict) and is_int(u.get("confirmed_height"))]
            if not ups:
                continue
            if prev_last is not None and ups[0]["confirmed_height"] < prev_last + D:
                v.append({"check": "e", "sub": "reregistration_before_expiry", "name": nm,
                          "detail": f"{nm} reg[{k}] FIRSTUPDATE h={ups[0]['confirmed_height']} < prev last {prev_last} + D({D})"})
            prev_last = ups[-1]["confirmed_height"]
    # ---- spends: existence, double spends, ordering, mempool parents, OP_RETURN spends, value creation, coinbase maturity
    spenders: dict[tuple, list] = collections.defaultdict(list)
    for tid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        h = tx_conf(tx)
        ins = tx.get("inputs") or []
        in_vals = []
        for ii, inp in enumerate(ins):
            if not isinstance(inp, dict):
                continue
            pt, pv = inp.get("prev_txid"), inp.get("prev_vout")
            spenders[(pt, pv)].append((tid, h, "txs"))
            if pt == ZERO32:
                continue  # coinbase input
            if pt in absent and pt not in txs:
                v.append({"check": "e", "sub": "spends_absent_txid", "txid": tid, "detail": f"in[{ii}] spends {pt[:12]}:{pv} listed in absent_txids"})
            ptx = txs.get(pt)
            if not isinstance(ptx, dict):
                in_vals.append(None)
                continue
            pouts = ptx.get("outputs") or {}
            po = pouts.get(str(pv))
            if pouts and po is None:
                v.append({"check": "e_soft", "sub": "spends_unlisted_vout_of_known_tx", "txid": tid, "detail": f"in[{ii}] {pt[:12]}:{pv} not in outputs{sorted(pouts)}"})
            if isinstance(po, dict):
                if isinstance(po.get("script_pubkey_hex"), str) and po["script_pubkey_hex"].startswith("6a"):
                    v.append({"check": "e", "sub": "spends_op_return_output", "txid": tid, "detail": f"in[{ii}] {pt[:12]}:{pv}"})
                ps = inp.get("prevout_script_pubkey_hex")
                if isinstance(ps, str) and ps != po.get("script_pubkey_hex"):
                    v.append({"check": "e", "sub": "prevout_spk_mismatch", "txid": tid, "detail": f"in[{ii}] {pt[:12]}:{pv}"})
                in_vals.append(po.get("value_sat") if is_int(po.get("value_sat")) else None)
                sb = po.get("spent_by_txid")
                if h is not None and isinstance(sb, str) and sb != tid:
                    v.append({"check": "e", "sub": "spent_by_txid_names_other_spender", "txid": tid, "detail": f"{pt[:12]}:{pv} spent_by={sb[:12]}"})
            else:
                in_vals.append(None)
            ph = tx_conf(ptx)
            if h is not None:
                if ph is None and (ptx.get("in_mempool") is True or ptx.get("mempool") is True):
                    v.append({"check": "e", "sub": "confirmed_spends_mempool_parent", "txid": tid, "detail": f"in[{ii}] parent {pt[:12]} in mempool"})
                elif ph is not None and ph > h:
                    v.append({"check": "e", "sub": "confirmed_before_parent", "txid": tid, "detail": f"spend h={h} < parent h={ph} ({pt[:12]})"})
                if ph is not None and not ptx.get("inputs") is None and any(isinstance(x, dict) and x.get("prev_txid") == ZERO32 for x in ptx.get("inputs") or []):
                    if h - ph < COINBASE_MATURITY:
                        v.append({"check": "e", "sub": "coinbase_spent_immature", "txid": tid, "detail": f"coinbase h={ph} spent at h={h}"})
        # value creation when all values known
        outs = tx.get("outputs") or {}
        if ins and in_vals and all(is_int(x) for x in in_vals) and outs and all(isinstance(o, dict) and is_int(o.get("value_sat")) for o in outs.values()):
            if sum(o["value_sat"] for o in outs.values()) > sum(in_vals):
                v.append({"check": "e", "sub": "value_creation", "txid": tid, "detail": f"out {sum(o['value_sat'] for o in outs.values())} > in {sum(in_vals)}"})
        # spent_by_txid references (bidirectional)
        for vk, o in outs.items():
            if isinstance(o, dict) and isinstance(o.get("spent_by_txid"), str):
                sp = txs.get(o["spent_by_txid"])
                if isinstance(sp, dict) and sp.get("inputs") and not any(
                        isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) == (tid, int(vk) if vk.isdigit() else vk) for i in sp["inputs"]):
                    v.append({"check": "e", "sub": "spent_by_txid_without_matching_input", "txid": tid, "detail": f"vout {vk} spent_by {o['spent_by_txid'][:12]}"})
                if isinstance(sp, dict) and h is not None and tx_conf(sp) is not None and tx_conf(sp) < h:
                    v.append({"check": "e", "sub": "spent_by_before_output", "txid": tid, "detail": f"vout {vk} spender h={tx_conf(sp)} < {h}"})
    # name-update prev_input spends participate in double-spend accounting
    for nm, k, lin in lineages(ch):
        for u in lin.get("updates") or []:
            if isinstance(u, dict) and isinstance(u.get("prev_input"), dict) and isinstance(u.get("txid"), str):
                pi = u["prev_input"]
                key = (pi.get("txid"), pi.get("vout"))
                if not any(s[0] == u["txid"] for s in spenders[key]):
                    spenders[key].append((u["txid"], u.get("confirmed_height") if is_int(u.get("confirmed_height")) else None, f"names[{nm}]"))
    for key, sl in spenders.items():
        conf = {s[0] for s in sl if s[1] is not None}
        if len(conf) > 1:
            v.append({"check": "e", "sub": "confirmed_double_spend", "txid": sorted(conf)[0], "detail": f"{str(key[0])[:12]}:{key[1]} spent by {sorted(x[:12] for x in conf)}"})
        mem = {s[0] for s in sl if s[1] is None and isinstance(txs.get(s[0]), dict)}
        if conf and mem - conf:
            v.append({"check": "e_soft", "sub": "mempool_conflicts_confirmed", "txid": sorted(mem - conf)[0], "detail": f"{str(key[0])[:12]}:{key[1]}"})
    # same-height cyclic dependency
    dep = collections.defaultdict(set)
    for tid, tx in txs.items():
        if isinstance(tx, dict) and tx_conf(tx) is not None:
            for inp in tx.get("inputs") or []:
                ptx = txs.get(inp.get("prev_txid")) if isinstance(inp, dict) else None
                if isinstance(ptx, dict) and tx_conf(ptx) == tx_conf(tx):
                    dep[tid].add(inp["prev_txid"])
    state: dict[str, int] = {}

    def cyc(n: str) -> bool:
        state[n] = 1
        for m in dep.get(n, ()):
            if state.get(m) == 1 or (state.get(m, 0) == 0 and cyc(m)):
                return True
        state[n] = 2
        return False
    for n in sorted(dep):
        if state.get(n, 0) == 0 and cyc(n):
            v.append({"check": "e", "sub": "same_block_cycle", "txid": n, "detail": "cyclic same-height dependency"})
    return v


# REFUSE vectors whose published refusal is *about* the physical defect (note text names it) -- manual review, slice D.
BY_DESIGN = {
    "d17-bs4-orphan-issuance-block-hash-refuse", "d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse",
    "d19-mc1-tx-confirmed-height-gt-tip-refuse", "d19-mc1-tx-outputs-and-opreturn-hex-depth-refuse",
    "d8-mk-h6-linkage-future-block-refuse", "d19-mc6-ial-linkage-after-anchor-height-refuse",
    "d19-mc2-name-orphan-update-block", "d21-fix28-orig-b1-missing-block-hash-refuse", "d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse",
    "branch-name-first-update-reg-mismatch", "branch-name-broken-update-chain", "d19-mc2-auth-prev-vout-mismatch",
    "d21-fix28-bnd-orig-auto-exact-expiry-gap-refuse", "d19-mc5-utxo-cycle-path-txids-refuse", "d11-bnd-b2-step3-exact-expiry-gap-refuse",
    "d19-mc3-s3-post-mat-expired-gap-refuse", "d8-mk-resolve-name-corrupt-hist-script", "d11-bnd-resolve-name-at-height-eq-feh-unavailable",
    "d11-bnd-resolve-name-truncated-at-height-lt-feh-unavailable", "d19-mc5-fraud-anc-exact-budget-zero-refuse",
    "d14-b12-0x14-opreturn-at-vout1-refuse", "d8-cov-duplicate-opreturn-outputs-refuse", "d17-mut-chain-obs-tip-blocks-height-mismatch-refuse",
    "branch-name-registration-mismatch-u0", "branch-name-script-wrong-name", "d19-mc2-name-u0-not-firstupdate",
}


# =============================================================== (d) chain_obs waivers
WAIVER_KEYS = ("require_observation_bracket", "rebracket", "is_head", "skip", "waive", "allow_bad_blocks", "allow_stale")


def chain_obs_waivers(root: pathlib.Path) -> list[dict]:
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    rows = []
    for c in sec["cases"]:
        if c["runner"] != "chain_obs":
            continue
        inp = c["inputs"]
        ch = inp.get("chain") or {}
        w = {}
        if inp.get("require_observation_bracket") is False:
            w["require_observation_bracket"] = False
        if inp.get("rebracket") is True:
            w["rebracket"] = True
        for k in inp:
            if k not in ("chain", "rebracket", "require_observation_bracket", "risk_class"):
                w[f"extra_input:{k}"] = inp[k]
        if inp.get("risk_class") not in (None, 1):
            w["risk_class_relaxed"] = inp.get("risk_class")
        rows.append({"cid": c["id"], "ev": c["expected_verdict"], "er": c.get("expected_refusal"), "flags": w,
                     "rebracket_tip": ch.get("rebracket_tip")})
    return rows


# =============================================================== cross-snapshot (trace / step) consistency
def cross_snapshot(a: dict, b: dict) -> list[str]:
    out = []
    ba, bb = a.get("blocks") or {}, b.get("blocks") or {}
    ha = {h: x for x, h in ba.items()}
    hb = {h: x for x, h in bb.items()}
    tip_a, tip_b = a.get("tip_height"), b.get("tip_height")
    same_tip = a.get("tip_hash") == b.get("tip_hash")
    for h in set(ha) & set(hb):
        if ha[h] != hb[h]:
            out.append(f"height {h} hash changed {ha[h][:12]}->{hb[h][:12]} (tips {tip_a}->{tip_b}, tip_hash {'UNCHANGED' if same_tip else 'changed'})")
    for bh in set(ba) & set(bb):
        if ba[bh] != bb[bh]:
            out.append(f"block hash {bh[:12]} at height {ba[bh]} in one snapshot and {bb[bh]} in the next")
    ta, tb = a.get("txs") or {}, b.get("txs") or {}
    for tid in set(ta) & set(tb):
        xa, xb = ta[tid], tb[tid]
        if not (isinstance(xa, dict) and isinstance(xb, dict)):
            continue
        la, lb = (tx_conf(xa), xa.get("block_hash")), (tx_conf(xb), xb.get("block_hash"))
        if la[0] is not None and lb[0] is not None and la != lb:
            out.append(f"tx {tid[:12]} moved blocks {la[0]}->{lb[0]} (tip_hash {'UNCHANGED' if same_tip else 'changed'})")
        if la[0] is None and lb[0] is not None and is_int(tip_a) and lb[0] <= tip_a and xb.get("block_hash") in (a.get("blocks") or {}):
            out.append(f"tx {tid[:12]} was unconfirmed at tip {tip_a} but later confirmed in already-observed block h={lb[0]} {str(xb.get('block_hash'))[:12]}")
        for vk, oa in (xa.get("outputs") or {}).items():
            ob = (xb.get("outputs") or {}).get(vk)
            if isinstance(oa, dict) and isinstance(ob, dict) and oa.get("script_pubkey_hex") != ob.get("script_pubkey_hex"):
                out.append(f"tx {tid[:12]}:{vk} script changed")
    for tid, xb in tb.items():
        if tid in ta or not isinstance(xb, dict):
            continue
        hb_ = tx_conf(xb)
        if hb_ is not None and is_int(tip_a) and hb_ <= tip_a and xb.get("block_hash") in (a.get("blocks") or {}) and (a.get("blocks") or {}).get(xb.get("block_hash")) == hb_:
            pass  # a snapshot may omit unrelated txs; adding a tx into an already-known block is not by itself a contradiction
    for tid, xa in ta.items():
        if isinstance(xa, dict):
            for vk, oa in (xa.get("outputs") or {}).items():
                ob = ((tb.get(tid) or {}).get("outputs") or {}).get(vk) if isinstance(tb.get(tid), dict) else None
                if isinstance(oa, dict) and isinstance(ob, dict) and oa.get("spent_by_txid") is None and isinstance(ob.get("spent_by_txid"), str):
                    sp = tb.get(ob["spent_by_txid"])
                    hs = tx_conf(sp) if isinstance(sp, dict) else None
                    if hs is not None and is_int(tip_a) and hs <= tip_a and tip_a == tip_b:
                        out.append(f"output {tid[:12]}:{vk} unspent at tip {tip_a} but later spent by tx confirmed at h={hs} <= same tip (no reorg)")
    return out


# =============================================================== main
def run(root: pathlib.Path) -> dict:
    inst, meta = enumerate_instances(root)
    results = []
    for i in inst:
        ch = i["chain"]
        vs = check_opreturn(ch) + check_mtp(ch) + check_selffunded(ch) + check_physics(ch, i["cls"])
        results.append({k: i[k] for k in ("suite", "cid", "runner", "module", "ev", "er", "path", "want_v", "want_r", "cls")} | {"violations": vs})
    # cross-snapshot consistency for traces and step-array cases
    xs = []
    by_trace = collections.defaultdict(list)
    for i in inst:
        if i["cls"] == "trace":
            by_trace[i["suite"]].append(i)
    for suite, lst in by_trace.items():
        seq = [x for x in lst if "branch_" not in x["cid"]]
        for a, b in zip(seq, seq[1:]):
            for m in cross_snapshot(a["chain"], b["chain"]):
                xs.append({"suite": suite, "from": a["cid"], "to": b["cid"], "detail": m})
    by_case = collections.defaultdict(list)
    for i in inst:
        if i["suite"] == "security-conformance.json" and i["path"] != "inputs.chain":
            by_case[i["cid"]].append(i)
    for cid, lst in by_case.items():
        for a, b in zip(lst, lst[1:]):
            for m in cross_snapshot(a["chain"], b["chain"]):
                xs.append({"suite": "security-conformance.json", "from": f"{cid}:{a['path']}", "to": f"{cid}:{b['path']}", "detail": m})
    waivers = chain_obs_waivers(root)
    return {"instances": results, "cross_snapshot": xs, "chain_obs": waivers,
            "instance_counts": dict(collections.Counter((r["suite"], r["cls"]) for r in results).most_common())}


def summarize(res: dict) -> dict:
    summ: dict[str, Any] = {}
    inst = res["instances"]
    summ["n_instances"] = len(inst)
    summ["n_instances_by_cls"] = dict(collections.Counter(r["cls"] for r in inst))
    agg = collections.Counter()
    ex = collections.defaultdict(list)
    for r in inst:
        seen = set()
        for v in r["violations"]:
            key = (v["check"], v["sub"], r["cls"])
            agg[key] += 1
            if key not in seen and len(ex[key]) < 6:
                ex[key].append(f"{r['suite'].split('.')[0]}:{r['cid']}@{r['path']}")
                seen.add(key)
    summ["violation_counts"] = [{"check": k[0], "sub": k[1], "cls": k[2], "count": n, "examples": ex[k]} for k, n in sorted(agg.items())]
    # instance-level counts per claim
    def inst_count(pred, cls_set):
        return sum(1 for r in inst if r["cls"] in cls_set and any(pred(v) for v in r["violations"]))
    P = {"positive", "trace"}
    summ["claims"] = {
        "1_opreturn_hex_missing_outputs0__positive_txs": sum(1 for r in inst if r["cls"] in P for v in r["violations"] if v["check"] == "a"),
        "1_opreturn_hex_missing_outputs0__refuse_wellformed_frame_txs": sum(1 for r in inst if r["cls"] == "refuse" for v in r["violations"] if v["check"] == "a" and v.get("frame_ok")),
        "1_opreturn_hex_missing_outputs0__refuse_malformed_frame_txs": sum(1 for r in inst if r["cls"] == "refuse" for v in r["violations"] if v["check"] == "a" and not v.get("frame_ok")),
        "2_mtp_stall_instances__positive": inst_count(lambda v: v["check"] == "b" and v["sub"] == "stall_or_nonmonotonic", P),
        "2_mtp_stall_instances__refuse": inst_count(lambda v: v["check"] == "b" and v["sub"] == "stall_or_nonmonotonic", {"refuse"}),
        "2_mtp_any_b_violation_instances__positive": inst_count(lambda v: v["check"] == "b", P),
        "3_selffunded_missing_name_new__positive_updates": sum(1 for r in inst if r["cls"] in P for v in r["violations"] if v["check"] == "c"),
        "3_selffunded_missing_name_new__refuse_updates": sum(1 for r in inst if r["cls"] == "refuse" for v in r["violations"] if v["check"] == "c"),
        "4_chain_obs_positive_with_waiver_flag": sum(1 for w in res["chain_obs"] if w["ev"] != "REFUSE" and any(k in ("require_observation_bracket",) or k.startswith("extra_input") for k in w["flags"])),
        "4_chain_obs_positive_rebracket_path": sum(1 for w in res["chain_obs"] if w["ev"] != "REFUSE" and w["flags"].get("rebracket")),
        "5_unmineable_hard__positive_instances": inst_count(lambda v: v["check"] == "e", P),
        "5_unmineable_hard__refuse_instances": inst_count(lambda v: v["check"] == "e", {"refuse"}),
        "5_unmineable_hard__refuse_instances_by_design": sum(1 for r in inst if r["cls"] == "refuse" and r["cid"] in BY_DESIGN and any(v["check"] == "e" for v in r["violations"])),
        "5_unmineable_hard__refuse_instances_incidental": sum(1 for r in inst if r["cls"] == "refuse" and r["cid"] not in BY_DESIGN and any(v["check"] == "e" for v in r["violations"])),
        "3_selffunded_registrar_namenew__positive_updates": sum(1 for r in inst if r["cls"] in P for v in r["violations"] if v["sub"] == "name_new_trailing_ne_firstupdate_trailing"),
        "2_spec02_68_must_violation_instances__refuse": inst_count(lambda v: v["check"] == "b" and (v["sub"] in ("conflicting_mtp_same_height", "mtp_exceeds_tip_mtp", "mtp_above_tip") or v.get("kind") == "non_monotonic"), {"refuse"}),
        "2_spec02_68_must_violation_instances__positive": inst_count(lambda v: v["check"] == "b" and (v["sub"] in ("conflicting_mtp_same_height", "mtp_exceeds_tip_mtp", "mtp_above_tip") or v.get("kind") == "non_monotonic"), P),
        "inv__positive_instances": inst_count(lambda v: v["check"] == "inv", P),
        "cross_snapshot_items": len(res["cross_snapshot"]),
    }
    return summ


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", default=str(HERE / "physical_checker_results.json"))
    a = ap.parse_args()
    root = pathlib.Path(a.root).resolve()
    res = run(root)
    summ = summarize(res)
    pos_detail = [r for r in res["instances"] if r["violations"] and r["cls"] in ("positive", "trace")]
    ref_index = {f"{r['suite']}|{r['cid']}|{r['path']}": dict(collections.Counter(f"{v['check']}:{v['sub']}" for v in r["violations"]))
                 for r in res["instances"] if r["violations"] and r["cls"] not in ("positive", "trace")}
    pathlib.Path(a.out).write_text(json.dumps({"summary": summ, "chain_obs": res["chain_obs"], "cross_snapshot": res["cross_snapshot"],
                                               "positive_scope_violations": pos_detail, "refuse_and_schema_scope_index": ref_index},
                                              sort_keys=True, separators=(",", ":")), encoding="utf-8")
    print(json.dumps(summ["claims"], indent=1))
    print("instances:", summ["n_instances"], summ["n_instances_by_cls"])
    for row in summ["violation_counts"]:
        print(f"  {row['check']:7s} {row['sub']:48s} {row['cls']:15s} {row['count']:6d}  e.g. {row['examples'][:2]}")
    print("cross-snapshot:", len(res["cross_snapshot"]))
    for x in res["cross_snapshot"][:40]:
        print("  ", x)
    return 0


if __name__ == "__main__":
    sys.exit(main())
