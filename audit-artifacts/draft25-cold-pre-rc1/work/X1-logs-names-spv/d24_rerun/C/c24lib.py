#!/usr/bin/env python3
"""Slice C (draft.24) helper library: builds physically coherent multi-epoch 0x14 log lineages with the
reference's own fixture primitives (tools/build_refusal_matrix.py, tools/build_draft22_suite.py conventions)
and drives the reference through tools/build_security_suite.execute_security_case.

Import from a PoC that runs from the repo root with the venv python (-P -s)."""
from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any, Callable

REPO = os.environ.get("X1_REPO") or (sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(os.path.join(sys.argv[1], "tools")) else "/home/agent/seallink-spec-d25-cold-1fd89b-x1")  # X1 rerun: checkout from env/argv[1]
if os.path.join(REPO, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "tools"))
os.chdir(REPO)

import build_security_suite as bss  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import speclint  # noqa: F401,E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = rm.GENESIS_MAIN
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex
P2A_SPK_HEX = "51024e73"
LOG_CASES = os.path.join(os.environ.get("X1_SCRATCH", "/tmp/claude-1001/s/813929563205/scratchpad/X1-logs-names-spv"), "d25_log_cases.json")  # X1 rerun


def run(case: dict[str, Any]) -> tuple[str, str | None]:
    """Drive the reference exactly as the canonical suite does (never reads expected_*)."""
    c = copy.deepcopy(case)
    if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):  # X1 rerun: as speclint does
        c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
    try:
        return bss.execute_security_case(c)
    except AssertionError as e:  # surface reference assertion crashes as an observable outcome
        return "EXCEPTION", f"AssertionError:{e}"


def normalize(inputs: dict[str, Any], *, admit: bool = True) -> dict[str, Any]:
    """Apply the same physical-chain normalization the canonical `add()` applies to ADMIT fixtures."""
    clean = rm._strip_private(inputs)
    if isinstance(clean.get("chain"), dict):
        rm.normalize_chain_fixture(
            clean["chain"], wire_context=clean, upgrade_witness_w=True, strip_bare_opreturn=admit,
        )
    return clean


def mk_case(cid: str, runner: str, inputs: dict[str, Any], *, module: str = "core", admit: bool = True) -> dict[str, Any]:
    return {"id": cid, "module": module, "rules": ["SL-CONT-012"], "runner": runner, "inputs": normalize(inputs, admit=admit)}


def load_case(cid: str) -> dict[str, Any]:
    if not os.path.exists(LOG_CASES):
        sel = []
        cases = []  # X1 rerun: draft.25 splits the suite into 3 shards
        for _sh in ("security-conformance-01-wire-identity-origin.json", "security-conformance-02-logs-contracts-spv.json", "security-conformance-03-grants-sessions-modules.json"):
            cases.extend(json.load(open(os.path.join("vectors", _sh)))["cases"])
        for c in cases:
            s = json.dumps(c["inputs"], sort_keys=True)
            if c["runner"] in ("log_checkpoint", "log_fraud") or ("log_ctx" in s) or ("trusted_epoch_anchor" in s) or ("seallink-log-checkpoint/1" in s):
                sel.append(c)
        os.makedirs(os.path.dirname(LOG_CASES), exist_ok=True)
        json.dump(sel, open(LOG_CASES, "w"))
    for c in json.load(open(LOG_CASES)):
        if c["id"] == cid:
            return copy.deepcopy(c)
    raise KeyError(cid)


def flip64(h: str) -> str:
    return ("0" if h[0] != "0" else "1") + h[1:]


def mk_notary_act(log_id: str, iss_role_pin: dict[str, Any], sk: bytes, tag: str, chain: dict[str, Any]) -> dict[str, Any]:
    art = {"digest": _h32(f"{tag}-art"), "scheme": "sha256"}
    p = {
        "act_kind": "artifact-notarization",
        "attested_at": 1795219000,
        "details": {"artifact_identity": art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN,
        "lifecycle": "log_tracked",
        "log_id": log_id,
        "network": "main",
        "notary": copy.deepcopy(iss_role_pin),
        "target_sha256": sl.artifact_target_id(art),
        "tip_hash": chain["tip_hash"],
        "tip_height": chain["tip_height"],
        "type": "seallink-notary/1",
    }
    return sl.sign_envelope(p, [sk])


def build_lineage(
    label: str,
    seqs_per_epoch: list[int],
    *,
    role: str = "notary",
    items: Callable[[int, int, str, dict[str, Any], bytes, dict[str, Any]], list[dict[str, Any]]] | None = None,
    start_h: int = 749700,
    step_h: int = 5,
    last_terminal: bool = False,
    last_handover: bool = False,
) -> dict[str, Any]:
    """Build L0 -> L1 -> ... with seqs_per_epoch[k] checkpoints in epoch k.  Every epoch but the last ends
    with a handover-terminal checkpoint; the last epoch is non-terminal unless last_terminal/last_handover.
    items(epoch, seq, log_id, iss_role_pin, role_sk, chain) -> list of item envelopes to batch at that checkpoint."""
    fx = rm._base_invocation_fixture()
    ch = copy.deepcopy(fx["chain"])
    iss_own = _kp(f"{label}-own")
    iss_role = _kp(f"{label}-role")
    seal_k = _kp(f"{label}-seal")
    iss_pol = {"kind": "key", "pk": iss_own["comp"]}
    seal_pol = {"kind": "key", "pk": seal_k["comp"]}
    seal_spk = _spk_hex(seal_pol)
    iss_name = f"id/{label}"
    iss_reg = {"txid": _h32(f"{label}-reg"), "vout": 0}
    iss_pin = {"name": iss_name, "owner_policy": iss_pol, "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [iss_role["xonly"]]}}
    ch["names"][iss_name] = sv.make_name_history(
        iss_name, iss_reg, iss_pol, {"link": {role: iss_role["xonly"]}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True,
    )
    gen0_tx = _h32(f"{label}-l0-gen")
    ch["txs"][gen0_tx] = {"confirmed_height": start_h - 10, "outputs": {"0": {"script_pubkey_hex": seal_spk, "value_sat": 10000}}}
    h = start_h
    epochs: list[dict[str, Any]] = []
    prev_out = {"txid": gen0_tx, "vout": 0}
    prev_lid: str | None = None
    prev_dr: str | None = None
    root_lid: str | None = None
    for ei, nseq in enumerate(seqs_per_epoch):
        gen_op = copy.deepcopy(prev_out)
        lid = sl.compute_log_id("main", GENESIS_MAIN, role, iss_name, iss_reg, gen_op,
                                predecessor_log_id=prev_lid, predecessor_terminal_denials_root=prev_dr)
        if root_lid is None:
            root_lid = lid
        is_last_epoch = ei == len(seqs_per_epoch) - 1
        cps, txs, sids, leaves, hs, item_map, batch_pfs = [], [], [], [], [], {}, {}
        cum = 0
        for s in range(1, nseq + 1):
            its = items(ei, s, lid, iss_role_pin, iss_role["sk"], ch) if items else []
            if its:
                lvs = [sl.log_entry_digest(0x01, sl.content_addr(it)) for it in its]
                b_root, b_pfs = sl.build_log_batch_root(lvs)
                for it, lv in zip(its, lvs):
                    item_map[sl.object_id(it["payload"])] = (s, it, b_pfs[lv])
            else:
                b_root = sl.EMPTY_BATCH_ROOT
            cum += len(its)
            prev_op = gen_op if s == 1 else {"txid": txs[-1], "vout": 1}
            is_term = s == nseq and ((not is_last_epoch) or last_terminal or last_handover)
            is_ho = is_term and ((not is_last_epoch) or last_handover)
            p: dict[str, Any] = {
                "batch_count": len(its),
                "batch_root": b_root,
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT if s == 1 else sl.rfc9162_mth(leaves).hex(),
                "cumulative_entries_count": cum,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": gen_op,
                "issuer": iss_role_pin,
                "log_id": lid,
                "network": "main",
                "prev_log_outpoint": prev_op,
                "role": role,
                "seq": s,
                "terminal": is_term,
                "type": "seallink-log-checkpoint/1",
            }
            if s > 1:
                p["prev_checkpoint_id"] = sids[-1]
            if prev_lid is not None:
                p["predecessor_log_id"] = prev_lid
                if s == 1:
                    p["predecessor_terminal_denials_root"] = prev_dr
            if not is_term:
                p["next_log_policy"] = seal_pol
                p["next_log_vout"] = 1
            elif is_ho:
                p["handover_next_policy"] = seal_pol
                p["handover_next_vout"] = 1
            env = sl.sign_envelope(p, [iss_role["sk"]])
            sid = sl.checkpoint_state_id(p)
            tx = _h32(f"{label}-l{ei}-cp{s}")
            blk = _h32(f"{label}-blk-{h}")
            ch["blocks"][blk] = h
            src = ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]
            src["spent_by_txid"] = tx
            outs: dict[str, Any] = {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0}}
            if (not is_term) or is_ho:
                outs["1"] = {"script_pubkey_hex": seal_spk, "value_sat": 10000}
            ch["txs"][tx] = {
                "block_hash": blk, "confirmed_height": h,
                "inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], seal_pol)],
                "outputs": outs,
            }
            cps.append(env)
            txs.append(tx)
            sids.append(sid)
            hs.append(h)
            leaves.append(sl.ckpt_leaf(s, sid))
            h += step_h
        epochs.append({
            "cps": cps, "txs": txs, "sids": sids, "hs": hs, "leaves": leaves, "gen_op": gen_op, "log_id": lid,
            "pred_lid": prev_lid, "pred_dr": prev_dr, "items": item_map,
        })
        prev_out = {"txid": txs[-1], "vout": 1}
        prev_lid = lid
        prev_dr = sl.SMT_EMPTY_ROOT
    import build_draft22_suite as bd22
    bd22._populate_blocks(ch)
    return {
        "chain": ch, "epochs": epochs, "iss_name": iss_name, "iss_pin": iss_pin, "iss_pol": iss_pol, "iss_reg": iss_reg,
        "iss_role": iss_role, "iss_role_pin": iss_role_pin, "seal_pol": seal_pol, "seal_spk": seal_spk, "seal_k": seal_k,
        "root_log_id": root_lid, "role": role, "next_h": h,
    }


def tea_for(lin: dict[str, Any], ei: int, si: int) -> dict[str, Any]:
    """Build a correct TrustedEpochAnchor for epoch ei, checkpoint index si (0-based) of a build_lineage result."""
    ep = lin["epochs"][ei]
    p = ep["cps"][si]["payload"]
    tea: dict[str, Any] = {
        "checkpoint_state_id": sl.checkpoint_state_id(p),
        "checkpoint_txid": ep["txs"][si],
        "checkpoints_root": p["checkpoints_root"],
        "denials_root": p["denials_root"],
        "genesis_seal_outpoint": copy.deepcopy(ep["gen_op"]),
        "issuer_name": lin["iss_name"],
        "issuer_registration": copy.deepcopy(lin["iss_reg"]),
        "log_id": ep["log_id"],
        "log_root_height": int(lin["epochs"][0]["hs"][0]),
        "root_log_id": lin["root_log_id"],
        "seq": int(p["seq"]),
        "terminal": bool(p["terminal"]),
    }
    if p["terminal"]:
        if "handover_next_policy" in p:
            tea["handover_next_policy"] = copy.deepcopy(p["handover_next_policy"])
            tea["handover_next_vout"] = 1
    else:
        tea["next_log_policy"] = copy.deepcopy(p["next_log_policy"])
        tea["next_log_vout"] = 1
    if ep["pred_lid"] is not None:
        tea["predecessor_log_id"] = ep["pred_lid"]
        tea["predecessor_terminal_denials_root"] = ep["pred_dr"]
        if ep["pred_lid"] != lin["root_log_id"]:
            tea["ancestor_log_ids"] = [e["log_id"] for e in lin["epochs"][:ei]]
    return tea


def pred_chain_for(lin: dict[str, Any], ei: int, down_to: int = 0) -> list[dict[str, Any]]:
    """Cold predecessor_chain (newest-to-oldest) of terminal checkpoints for epochs ei-1 .. down_to."""
    out = []
    for k in range(ei - 1, down_to - 1, -1):
        ep = lin["epochs"][k]
        out.append({"checkpoint": ep["cps"][-1], "checkpoint_txid": ep["txs"][-1]})
    return out


def inc_proof(lin: dict[str, Any], ei: int, item_seq: int, head_seq: int) -> dict[str, Any]:
    leaves = lin["epochs"][ei]["leaves"]
    return sl.rfc9162_inclusion_proof(leaves[: head_seq - 1], item_seq - 1)
