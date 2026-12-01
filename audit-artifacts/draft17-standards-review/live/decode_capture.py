#!/usr/bin/env python3
"""Independent decoding of the transactions broadcast during a live run of the nc28.0 regtest trace harness.

Input is the RPC log written by run_traces_capture.py. Every accepted raw transaction is decoded three ways —
the txid returned by the node, Namecoin Core's own offline decoder (`namecoin-tx -json`), and this audit's
parser (nc28_mainnet.parse_tx) — and every SLNK frame is decoded from the raw script bytes per SPEC-02 §5.2.
The live verdict record is compared field-by-field with the published conformance/traces-regtest/observed-traces.json.

    python3 decode_capture.py --capture rpc-capture.json --live observed-traces.live.json \
        --recorded <repo>/conformance/traces-regtest/observed-traces.json --bin-dir <nc28.0 bin> \
        --out live-regtest.json --evidence-out regtest-broadcasts.json
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nc28_mainnet import parse_name_script, parse_tx  # noqa: E402

SLNK = bytes.fromhex("6a05534c4e4b")
VOLATILE_KEY = re.compile(r"elapsed|seconds|time|_ts$|^now$|clock|first_sight|watermark")


def core_decode(bin_dir: Path, hx: str) -> dict:
    p = subprocess.run([str(bin_dir / "namecoin-tx"), "-regtest", "-json", hx], capture_output=True, text=True, timeout=30)
    if p.returncode:
        raise RuntimeError(p.stderr)
    return json.loads(p.stdout)


def slnk_frames(tx: dict) -> list[dict]:
    out = []
    for n, o in enumerate(tx["vout"]):
        s = o["spk"]
        if not s.startswith(SLNK):
            continue
        action, push, payload = s[6], s[7], s[8:]
        f = {"vout": n, "action": f"0x{action:02x}", "script_len": len(s), "push": push, "payload_len": len(payload),
             "value": o["value"], "push_matches": push == len(payload)}
        if action == 0x13 and len(payload) == 72:
            f.update(version=payload[0], cand_id=payload[1:33].hex(), b2_reg_txid=payload[33:65].hex(),
                     b2_reg_vout=struct.unpack_from("<H", payload, 65)[0], delay_blocks=struct.unpack_from("<I", payload, 67)[0],
                     loc_type=payload[71])
        elif action == 0x0B and len(payload) == 42:
            f.update(version=payload[0], typed_digest=payload[1:33].hex(), h_c=struct.unpack_from("<Q", payload, 33)[0],
                     loc_type=payload[41])
        elif len(payload) in (34, 66):
            f.update(version=payload[0], commitment=payload[1:33].hex(), loc_type=payload[33])
        out.append(f)
    return out


def flatten(x, path=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from flatten(v, f"{path}.{k}" if path else str(k))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from flatten(v, f"{path}[{i}]")
    else:
        yield path, x


def norm(path: str, v):
    leaf = path.rsplit(".", 1)[-1]
    if VOLATILE_KEY.search(leaf):
        return "<volatile>"
    if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v):
        return "<h32>"
    if isinstance(v, str) and len(v) > 64 and re.fullmatch(r"[0-9a-f]+", v):
        return "<hex>"
    if isinstance(v, str):
        return re.sub(r"[0-9a-f]{64}", "<h32>", v)
    return v


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for a in ("--capture", "--live", "--recorded", "--bin-dir", "--out", "--evidence-out"):
        ap.add_argument(a, type=Path, required=True)
    a = ap.parse_args()
    cap = json.loads(a.capture.read_text())
    calls = cap["calls"]

    accepted: list[tuple[str, str | None, str]] = []  # (hex, txid returned by node, via)
    rejected = []
    for c in calls:
        if c.get("method") == "sendrawtransaction":
            if c["rc"] == 0:
                accepted.append((c["params"][0], c["stdout"].strip(), "sendrawtransaction"))
            else:
                rejected.append({"via": "sendrawtransaction", "reason": (c["stderr"] or "").strip()[:160]})
        elif c.get("method") == "submitpackage" and c["rc"] == 0:
            res = json.loads(c["stdout"])
            for hx in json.loads(c["params"][0]):
                t = parse_tx(bytes.fromhex(hx))
                ok = any(r.get("txid") == t["txid"] for r in res.get("tx-results", {}).values())
                accepted.append((hx, t["txid"] if ok else None, "submitpackage"))
    tmpl = []
    for c in calls:
        if c.get("method") == "testmempoolaccept" and c["rc"] == 0:
            for r in json.loads(c["stdout"]):
                tmpl.append({"allowed": r.get("allowed"), "reject_reason": r.get("reject-reason")})

    # confirmation heights seen by the cold observer
    tx_block: dict[str, str] = {}
    blk_h: dict[str, int] = {}
    hist: dict[str, list] = {}
    for c in calls:
        if c.get("rc") != 0 or not c.get("stdout"):
            continue
        try:
            o = json.loads(c["stdout"])
        except ValueError:
            continue
        if c["method"] == "getrawtransaction" and isinstance(o, dict) and o.get("blockhash"):
            tx_block[o["txid"]] = o["blockhash"]
        elif c["method"] == "getblockheader" and isinstance(o, dict) and "height" in o:
            blk_h[o["hash"]] = int(o["height"])
        elif c["method"] == "name_history" and isinstance(o, list) and c["params"]:
            hist[c["params"][0]] = o

    decoded, txid_mismatch, frames, ops, versions = {}, [], [], Counter(), Counter()
    evidence = []
    for hx, rpc_txid, via in accepted:
        mine = parse_tx(bytes.fromhex(hx))
        core = core_decode(a.bin_dir, hx)
        if not (mine["txid"] == core["txid"] and (rpc_txid is None or rpc_txid == mine["txid"])):
            txid_mismatch.append(mine["txid"])
        names = []
        for vo, cv in zip(mine["vout"], core["vout"]):
            p = parse_name_script(vo["spk"])
            cop = cv["scriptPubKey"].get("nameOp")
            if p or cop:
                ops[(p or {}).get("op"), (cop or {}).get("op")] += 1
                names.append({"op": p["op"] if p else None, "core_op": cop.get("op") if cop else None,
                              "name": (cop or {}).get("name"), "value": (cop or {}).get("value"), "spk_addr": p["address_spk"] if p else None})
        versions[core["version"]] += 1
        fr = slnk_frames(mine)
        for f in fr:
            f["core_type"] = core["vout"][f["vout"]]["scriptPubKey"].get("type")
            f["txid"] = mine["txid"]
            f["tx_version"] = core["version"]
            f["name_ops_in_tx"] = names
        frames.extend(fr)
        decoded[mine["txid"]] = {"mine": mine, "core": core, "names": names}
        evidence.append({"txid": mine["txid"], "via": via, "hex": hx})

    def height_of(txid: str) -> int | None:
        bh = tx_block.get(txid)
        return blk_h.get(bh) if bh else None

    # 0x13: self-describing rebind frame — cross-check against the B_2 registration actually broadcast
    f13 = []
    for f in (x for x in frames if x["action"] == "0x13"):
        b2 = decoded.get(f.get("b2_reg_txid", ""))
        b2_ok = bool(b2) and any(n["core_op"] == "name_firstupdate" for n in b2["names"]) and \
            parse_name_script(b2["mine"]["vout"][f["b2_reg_vout"]]["spk"]) is not None and \
            parse_name_script(b2["mine"]["vout"][f["b2_reg_vout"]]["spk"])["op"] == "NAME_FIRSTUPDATE"
        upd = [n for n in f["name_ops_in_tx"] if n["core_op"] == "name_update"]
        f13.append({"txid": f["txid"], "script_len": f["script_len"], "core_type": f["core_type"], "tx_version": hex(f["tx_version"]),
                    "version": f.get("version"), "loc_type": f.get("loc_type"), "delay_blocks": f.get("delay_blocks"),
                    "b2_reg_txid_is_broadcast_firstupdate_at_vout": b2_ok,
                    "b2_name": next((n["name"] for n in b2["names"] if n["core_op"] == "name_firstupdate"), None) if b2 else None,
                    "updates_B1": [(n["name"], n["value"]) for n in upd], "value": f["value"],
                    "confirmed_height": height_of(f["txid"])})
    # 0x0b: compromise break inside an owner OP_NAME_UPDATE
    f0b = []
    for f in (x for x in frames if x["action"] == "0x0b"):
        d = decoded[f["txid"]]
        upd = [n for n in d["names"] if n["core_op"] == "name_update"]
        name = upd[0]["name"] if upd else None
        name_in, prev_spk = None, None
        for vin in d["mine"]["vin"]:
            prev = decoded.get(vin["prev_txid"])
            if prev:
                ps = parse_name_script(prev["mine"]["vout"][vin["prev_vout"]]["spk"])
                if ps and ps["name"] == name:
                    name_in, prev_spk = vin, ps["address_spk"]
        reg = [t for t, x in decoded.items() if any(n["core_op"] == "name_firstupdate" and n["name"] == name for n in x["names"])]
        reg_h = min((height_of(t) for t in reg if height_of(t) is not None), default=None)
        h_conf = height_of(f["txid"])
        f0b.append({"txid": f["txid"], "name": name, "script_len": f["script_len"], "core_type": f["core_type"],
                    "tx_version": hex(f["tx_version"]), "version": f.get("version"), "loc_type": f.get("loc_type"),
                    "h_c": f.get("h_c"), "registration_height": reg_h, "confirmed_height": h_conf,
                    "reg_h_le_h_c_le_confirmed": None if None in (reg_h, h_conf) else reg_h <= f["h_c"] <= h_conf,
                    "name_input_sighash": hex(name_in["witness"][0][-1]) if name_in and name_in["witness"] else None,
                    "non_transfer_new_spk_eq_prev": bool(upd) and prev_spk == upd[0]["spk_addr"],
                    "value": f["value"]})

    live = json.loads(a.live.read_text())
    rec = json.loads(a.recorded.read_text())
    lf, rf = dict(flatten(live)), dict(flatten(rec))
    same_paths = set(lf) == set(rf)
    diff = [p for p in sorted(set(lf) | set(rf)) if norm(p, lf.get(p, "<missing>")) != norm(p, rf.get(p, "<missing>"))]
    verdict_like = [p for p in lf if re.search(r"verdict|refusal|code$|admit|reason", p.rsplit(".", 1)[-1])]
    verdict_diff = [p for p in verdict_like if lf.get(p) != rf.get(p)]

    out = {
        "harness": {"rc": cap["harness_rc"], "wall_seconds": cap["wall_seconds"], "pass_line_elapsed": live.get("elapsed_seconds"),
                    "final_tip_height_live": live.get("final_tip_height"), "final_tip_height_recorded": rec.get("final_tip_height"),
                    "node": live.get("node_meta"), "stopped_all_owned_processes": live.get("stopped_all_owned_processes")},
        "broadcasts": {"accepted": len(accepted), "rejected_as_expected_by_harness": len(rejected),
                       "rejected_reasons": dict(Counter(r["reason"].split(":")[-1].strip()[:80] for r in rejected)),
                       "testmempoolaccept": tmpl},
        "txid_threeway_mismatches": txid_mismatch,
        "tx_versions": {hex(k): v for k, v in versions.items()},
        "name_ops_independent_vs_core": {f"{k[0]}|{k[1]}": v for k, v in ops.items()},
        "slnk_frames": {"total": len(frames), "by_action": dict(Counter(f["action"] for f in frames)),
                        "script_lengths": dict(Counter(f"{f['action']}:{f['script_len']}" for f in frames)),
                        "all_core_nulldata": all(f["core_type"] == "nulldata" for f in frames),
                        "all_zero_value": all(f["value"] == 0 for f in frames),
                        "all_push_len_match": all(f["push_matches"] for f in frames)},
        "frame_0x13": f13,
        "frame_0x0b_in_name_update": f0b,
        "verdicts_vs_recorded": {"leaf_paths_live": len(lf), "leaf_paths_recorded": len(rf), "same_path_set": same_paths,
                                 "differing_after_normalisation": diff[:40], "n_differing": len(diff),
                                 "verdict_like_leaves": len(verdict_like), "verdict_like_differences": verdict_diff},
    }
    a.out.write_text(json.dumps(out, indent=2, sort_keys=True, default=str) + "\n")
    a.evidence_out.write_text(json.dumps({"note": "raw transactions accepted by nc28.0 regtest node A during one live run of "
                                          "run_traces_regtest.py (captured by run_traces_capture.py); regtest only",
                                          "txs": evidence}, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("txid_threeway_mismatches", "tx_versions", "slnk_frames")}, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
