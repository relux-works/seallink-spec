#!/usr/bin/env python3
"""B2 (journal chain binding on restart), chain-bound c(0) definitions, and draft.17 wire mechanisms.

Offline, deterministic. Every scenario uses ordinary authorized inputs; nothing is
submitted anywhere. Independent primitives come from probes/_common.py.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from _common import GENESIS_MAIN, Repo, h32, main_for, sha, tag

REGTEST_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
JID = h32("draft17-review-journal")
NONCE_BODY = {"scope": "auth", "nonce": "3a" * 32, "invocation_id": "4b" * 32, "expires_at": 1800000000}


# ----------------------------------------------------------------------------
# B2 — FencedJournal restart keeps (network, genesis); foreign / unbound refuse
# ----------------------------------------------------------------------------
def _state(j) -> dict:
    return {
        "chain_scope": list(j.chain_scope) if j.chain_scope else None,
        "pos": j.pos,
        "entries": len(j.entries),
        "nonces": len(j.nonces),
        "continuity": j.check_continuity(),
    }


def _try_append(j) -> str:
    try:
        j.append("nonce", dict(NONCE_BODY, nonce="5c" * 32, invocation_id="6d" * 32))
        return "APPENDED"
    except Exception as exc:  # noqa: BLE001 - we record the refusal string
        return f"{type(exc).__name__}:{exc}"


def b2_restart(r: Repo) -> dict:
    sv = r.sv
    witness: dict[str, Any] = {}
    j = sv.FencedJournal(JID, external_witness=witness)
    bind = j.bind_chain("main", GENESIS_MAIN)
    j.append("nonce", dict(NONCE_BODY))
    persisted = copy.deepcopy(j.entries)
    live = {"bind": bind, **_state(j), "witness": {k: witness.get(k) for k in sorted(witness)}}

    def replay(**kw):
        return sv.FencedJournal.replay_persisted_entries(JID, copy.deepcopy(persisted), **kw)

    out: dict[str, Any] = {"live": live}
    # 1. Correct restart: the external witness carries (network, genesis, pos, commitment, token).
    a = replay(external_witness=copy.deepcopy(witness))
    out["restart_external_witness"] = {**_state(a), "commitment_equal": a.commitment == j.commitment,
                                       "nonces_equal": a.nonces == j.nonces}
    # 1b. Explicit scope + bare witness head (the draft.16 call shape plus the now-required scope).
    b = replay(chain_scope=("main", GENESIS_MAIN), witness_pos=j.witness_pos, witness_commitment=j.witness_commitment)
    out["restart_explicit_scope"] = {**_state(b), "commitment_equal": b.commitment == j.commitment}
    # 1c. Verifier entry point accepts the restarted journal on the same chain, refuses a regtest-pinned verifier.
    out["verifier_main_check_journal"] = sv.Tier1Verifier()._check_journal(a)
    a2 = replay(external_witness=copy.deepcopy(witness))
    out["verifier_regtest_check_journal"] = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=REGTEST_GENESIS)._check_journal(a2)
    # 2. Foreign network supplied by the restarting caller (mainnet entries, regtest scope).
    f = replay(chain_scope=("regtest", REGTEST_GENESIS), witness_pos=j.witness_pos, witness_commitment=j.witness_commitment)
    out["foreign_scope_param"] = {**_state(f), "append_after": _try_append(f)}
    # 2b. Foreign network asserted by the witness record itself.
    w_foreign = dict(copy.deepcopy(witness), network="regtest", genesis=REGTEST_GENESIS)
    g = replay(external_witness=w_foreign)
    out["foreign_witness"] = {**_state(g), "append_after": _try_append(g)}
    # 2c. Caller scope says main, witness says regtest.
    h = replay(chain_scope=("main", GENESIS_MAIN), external_witness=dict(copy.deepcopy(witness), network="regtest", genesis=REGTEST_GENESIS))
    out["scope_vs_witness_conflict"] = _state(h)
    # 3. No binding at all (exact draft.16 call shape).
    n = replay(witness_pos=j.witness_pos, witness_commitment=j.witness_commitment)
    out["unbound_draft16_shape"] = {**_state(n), "bind_after": n.bind_chain("main", GENESIS_MAIN), "append_after": _try_append(n)}
    # 3b. Witness record without (network, genesis).
    w_nb = {k: v for k, v in copy.deepcopy(witness).items() if k not in ("network", "genesis")}
    m = replay(external_witness=w_nb)
    out["unbound_witness_without_scope"] = {**_state(m), "bind_after": m.bind_chain("main", GENESIS_MAIN), "append_after": _try_append(m)}
    # 4. An empty (pos 0) journal: a wrong caller scope must not silently start a new partition.
    e_w: dict[str, Any] = {}
    e = sv.FencedJournal(h32("empty-journal"), external_witness=e_w)
    e.bind_chain("main", GENESIS_MAIN)
    e2 = sv.FencedJournal.replay_persisted_entries(e.journal_id, [], chain_scope=("regtest", REGTEST_GENESIS),
                                                    witness_pos=e.witness_pos, witness_commitment=e.witness_commitment)
    out["empty_journal_wrong_scope"] = _state(e2)
    return out


# ----------------------------------------------------------------------------
# c(0): normative prose vs reference code vs published vector vs runner docs
# ----------------------------------------------------------------------------
def c0_definitions(r: Repo) -> dict:
    v = r.vectors("wire-jcs-and-hashes.json")["journal_commit_vectors"]
    jid, gen, net = bytes.fromhex(v["journal_id"]), bytes.fromhex(v["genesis"]), v["network"].encode()
    cands = {
        "spec06_s6_line199": tag("seallink-journal/1", jid + net + b"\x00" + gen).hex(),
        "runners_md_line70_210_and_changelog": sha(b"seallink/journal-init/v1" + jid + net + gen).hex(),
        "reference_code_seallink_ref_171": tag("seallink-journal/1", jid + gen + net).hex(),
    }
    ref_value = r.sl.journal_commit_init(v["journal_id"], v["network"], v["genesis"])
    # Chain the two published steps with each candidate c(0) to see which reproduces c(n).
    steps_ok = {}
    for k, c0 in cands.items():
        c = c0
        ok = True
        for st in v["steps"]:
            c = tag("seallink-journal/1", bytes.fromhex(c) + json.dumps(st["entry"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hex()
            ok &= c == st["c_after"]
        steps_ok[k] = ok
    spec = (r.root / "spec/SPEC-06-grants-and-delegation.md").read_text().splitlines()
    runners = (r.root / "vectors/RUNNERS.md").read_text().splitlines()
    return {
        "vector_c0": v["c0"],
        "reference_journal_commit_init": ref_value,
        "candidates": {k: {"value": c, "matches_vector": c == v["c0"], "reproduces_steps": steps_ok[k]} for k, c in cands.items()},
        "spec06_line199_text": spec[198].strip(),
        "runners_line210_text": runners[209].strip(),
    }


# ----------------------------------------------------------------------------
# 0x13: independent 80-byte encoder/decoder vs reference and all published frames
# ----------------------------------------------------------------------------
def _enc13(cand: str, b2_txid: str, vout: int, delay: int) -> bytes:
    payload = b"\x01" + bytes.fromhex(cand) + bytes.fromhex(b2_txid) + vout.to_bytes(2, "little") + delay.to_bytes(4, "little") + b"\x00"
    assert len(payload) == 72
    return b"\x6a\x05SLNK\x13\x48" + payload


def _dec13(s: bytes) -> dict | None:
    if len(s) != 80 or s[:7] != b"\x6a\x05SLNK\x13" or s[7] != 0x48 or s[8] != 0x01 or s[79] != 0x00:
        return None
    return {"commitment": s[9:41].hex(), "b2_reg_txid": s[41:73].hex(),
            "b2_reg_vout": int.from_bytes(s[73:75], "little"), "delay_blocks": int.from_bytes(s[75:79], "little")}


def _walk_hex_scripts(o: Any, acc: list[str]) -> None:
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str) and re.fullmatch(r"6a05534c4e4b13[0-9a-f]*", v):
                acc.append(v)
            else:
                _walk_hex_scripts(v, acc)
    elif isinstance(o, list):
        for v in o:
            _walk_hex_scripts(v, acc)
    elif isinstance(o, str) and re.fullmatch(r"6a05534c4e4b13[0-9a-f]*", o):
        acc.append(o)


def frame_0x13(r: Repo) -> dict:
    sl = r.sl
    cand, b2 = h32("cand"), h32("b2reg")
    cases = [(0, 0), (2, 144), (0xFFFF, 0xFFFFFFFF)]
    enc = []
    for vout, d in cases:
        mine = _enc13(cand, b2, vout, d)
        ref = sl.encode_opreturn(0x13, cand, b2_reg_txid_hex=b2, b2_reg_vout=vout, delay_blocks=d)
        dec = sl.decode_opreturn(mine)
        enc.append({"vout": vout, "delay": d, "len": len(mine), "byte_equal": mine == ref,
                    "ref_decode_equal": dec["b2_reg_txid"] == b2 and dec["b2_reg_vout"] == vout and dec["delay_blocks"] == d})
    # Negative frames that a strict decoder must refuse.
    good = _enc13(cand, b2, 2, 144)
    negatives = {
        "legacy_34B_payload": b"\x6a\x05SLNK\x13\x22\x01" + bytes.fromhex(cand) + b"\x00",
        "loc_type_01": good[:-1] + b"\x01",
        "version_02": good[:8] + b"\x02" + good[9:],
        "pushdata1_instead_of_direct_push": b"\x6a\x05SLNK\x13\x4c\x48" + good[8:],
        "trailing_byte_81B": good + b"\x00",
        "truncated_79B": good[:-1],
        "payload_73B_push_0x49": b"\x6a\x05SLNK\x13\x49" + good[8:] + b"\x00",
    }
    neg = {}
    for k, s in negatives.items():
        try:
            sl.decode_opreturn(s)
            res = "DECODED"
        except ValueError as exc:
            res = str(exc)
        try:
            sl.decode_opreturn_with_criticality(s)
            res2 = "DECODED"
        except ValueError as exc:
            res2 = str(exc)
        neg[k] = {"decode_opreturn": res, "with_criticality": res2}
    # Every 0x13 frame published in the vectors decodes identically under both decoders.
    published: list[str] = []
    for f in sorted((r.root / "vectors").glob("*.json")):
        _walk_hex_scripts(json.loads(f.read_text()), published)
    for f in sorted((r.root / "conformance/traces-regtest").glob("*.json")):
        _walk_hex_scripts(json.loads(f.read_text()), published)
    uniq = sorted(set(published))
    pub = {"distinct_frames": len(uniq), "len_histogram": {}, "independent_vs_reference_disagree": []}
    for h in uniq:
        s = bytes.fromhex(h)
        pub["len_histogram"][str(len(s))] = pub["len_histogram"].get(str(len(s)), 0) + 1
        mine = _dec13(s)
        try:
            ref = sl.decode_opreturn(s)
            ref = {k: ref[k] for k in ("commitment", "b2_reg_txid", "b2_reg_vout", "delay_blocks")}
        except ValueError:
            ref = None
        if mine != ref:
            pub["independent_vs_reference_disagree"].append(h)
    reg = json.loads((r.root / "registry/opreturn-actions.json").read_text())
    reg13 = next(a for a in reg["actions"] if a["code"] == "0x13")
    return {"encode": enc, "negatives": neg, "published": pub,
            "registry": {"script_bytes": reg13["script_bytes"], "allowed_locators": reg13["allowed_locators"],
                         "max_relay_script_bytes": reg["max_relay_script_bytes"]}}


# ----------------------------------------------------------------------------
# Recorded nc28.0 regtest evidence: independent tx parser (txid, SLNK frames, name ops)
# ----------------------------------------------------------------------------
def _varint(b: bytes, i: int) -> tuple[int, int]:
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    if n == 0xFD:
        return int.from_bytes(b[i + 1:i + 3], "little"), i + 3
    if n == 0xFE:
        return int.from_bytes(b[i + 1:i + 5], "little"), i + 5
    return int.from_bytes(b[i + 1:i + 9], "little"), i + 9


def parse_tx(raw: bytes) -> dict:
    i = 0
    version = int.from_bytes(raw[0:4], "little")
    i = 4
    segwit = raw[i] == 0 and raw[i + 1] == 1
    if segwit:
        i += 2
    start_in = i
    n_in, i = _varint(raw, i)
    vin = []
    for _ in range(n_in):
        prev = raw[i:i + 32][::-1].hex(); vout = int.from_bytes(raw[i + 32:i + 36], "little"); i += 36
        sl_, i = _varint(raw, i); script = raw[i:i + sl_]; i += sl_
        seq = int.from_bytes(raw[i:i + 4], "little"); i += 4
        vin.append({"prev_txid": prev, "prev_vout": vout, "script_sig": script.hex(), "sequence": seq})
    n_out, i = _varint(raw, i)
    vout_l = []
    for _ in range(n_out):
        val = int.from_bytes(raw[i:i + 8], "little"); i += 8
        sl_, i = _varint(raw, i); spk = raw[i:i + sl_]; i += sl_
        vout_l.append({"value": val, "spk": spk})
    end_out = i
    wit = []
    if segwit:
        for _ in range(n_in):
            n_items, i = _varint(raw, i)
            items = []
            for _ in range(n_items):
                ln, i = _varint(raw, i); items.append(raw[i:i + ln].hex()); i += ln
            wit.append(items)
    locktime = int.from_bytes(raw[i:i + 4], "little"); i += 4
    assert i == len(raw), "trailing bytes"
    stripped = raw[0:4] + raw[start_in:end_out] + raw[i - 4:i]
    txid = sha(sha(stripped))[::-1].hex()
    return {"version": version, "segwit": segwit, "vin": vin, "vout": vout_l, "witness": wit, "locktime": locktime, "txid": txid}


def _read_push(s: bytes, i: int) -> tuple[bytes, int]:
    op = s[i]
    if 1 <= op <= 75:
        return s[i + 1:i + 1 + op], i + 1 + op
    if op == 0x4C:
        n = s[i + 1]; return s[i + 2:i + 2 + n], i + 2 + n
    if op == 0x4D:
        n = int.from_bytes(s[i + 1:i + 3], "little"); return s[i + 3:i + 3 + n], i + 3 + n
    if op == 0x00:
        return b"", i + 1
    raise ValueError(f"not a push: {op:#x}")


def _name_op(spk: bytes) -> dict | None:
    """Namecoin name prefix: OP_NAME_NEW(0x51) | OP_NAME_FIRSTUPDATE(0x52) | OP_NAME_UPDATE(0x53) ... OP_2DROP OP_DROP|OP_2DROP <address script>."""
    if not spk or spk[0] not in (0x51, 0x52, 0x53) or spk == bytes.fromhex("51024e73"):  # P2A is OP_1 <4e73>, not a name op
        return None
    op = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}[spk[0]]
    args, i = [], 1
    try:
        while spk[i] not in (0x6D, 0x75):
            a, i = _read_push(spk, i); args.append(a)
    except (ValueError, IndexError):
        return {"op": op, "malformed": True}
    while i < len(spk) and spk[i] in (0x6D, 0x75):
        i += 1
    tail = spk[i:]
    kind = ("p2wpkh" if len(tail) == 22 and tail[:2] == b"\x00\x14" else
            "p2wsh" if len(tail) == 34 and tail[:2] == b"\x00\x20" else
            "p2pkh" if len(tail) == 25 and tail[:3] == b"\x76\xa9\x14" else "other")
    out = {"op": op, "address_kind": kind}
    if op != "NAME_NEW":
        out["name"] = args[0].decode("utf-8", "replace")
        out["value"] = args[-1].decode("utf-8", "replace")
    return out


def regtest_evidence(r: Repo) -> dict:
    sl = r.sl
    d = json.loads((r.root / "conformance/traces-regtest/observed-traces.json").read_text())
    rows = []

    def walk(o: Any, path: str) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if k.endswith("raw_hex") and isinstance(v, str):
                    tk = k[: -len("raw_hex")] + "txid"
                    tx = parse_tx(bytes.fromhex(v))
                    frames, names = [], []
                    for n, o_ in enumerate(tx["vout"]):
                        s = o_["spk"]
                        if s[:6] == b"\x6a\x05SLNK":
                            try:
                                dec = sl.decode_opreturn_with_criticality(s)
                                frames.append({"vout": n, "action": dec.get("action"), "script_bytes": len(s), "value": o_["value"]})
                            except ValueError as exc:
                                frames.append({"vout": n, "error": str(exc)})
                        nm = _name_op(s)
                        if nm:
                            names.append({"vout": n, **nm})
                    rows.append({"key": f"{path}/{k}", "txid_recomputed_matches": tx["txid"] == o.get(tk),
                                 "nversion_hex": f"{tx['version']:#x}", "segwit": tx["segwit"],
                                 "slnk_frames": frames, "name_ops": names})
                walk(v, f"{path}/{k}")
    walk(d, "")
    rebind = next(x for x in rows if x["key"].endswith("t_rebind_raw_hex"))
    return {"rows": rows, "all_txids_match": all(x["txid_recomputed_matches"] for x in rows), "count": len(rows),
            "t_rebind": rebind,
            "trace08_0x0b_raw_hex_recorded": any("0x0b" in json.dumps(x["slnk_frames"]) for x in rows),
            "trace08_keys": sorted(d["trace_08_draft17_csv65535_cred0x14_0x0b_sets_fido2_spv"].keys())}


# ----------------------------------------------------------------------------
# Witness Profile W: prose (SPEC-02 §5.1) vs reference on extra non-DER stack items
# ----------------------------------------------------------------------------
_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def _prose_w_scan(wit: list[str], parse_der) -> bool:
    """SPEC-02 §5.1 text: every element of witness[:-1] other than "" and "01" MUST be strict DER ending 0x01."""
    saw = False
    for item in wit[:-1]:
        if item in ("", "01"):
            continue
        p = parse_der(bytes.fromhex(item))
        if p is None or p[2] != 0x01:
            return False
        saw = True
    return saw


def witness_w(r: Repo) -> dict:
    sl, sv = r.sl, r.sv
    rm = r.mod("build_refusal_matrix")
    pks = sorted([sl.compressed_pubkey(bytes([i]) * 32) for i in (3, 4)])
    spk, ws = sl.compile_script_policy({"kind": "multisig", "m": 2, "pks": pks})
    v = sv.Tier1Verifier()
    variants = {
        "baseline": [],
        "extra_02": ["02"],
        "extra_32B_preimage": ["aa" * 32],
        "extra_33B_pubkey": [pks[0]],
        "extra_DER_sighash_02": [_SIG[:-2] + "02"],
        "extra_malformed_0x30": ["3000"],
    }
    unit = {}
    for k, extra in variants.items():
        wit = ["", _SIG, _SIG] + extra + [ws.hex()]
        tx = {"inputs": [{"prev_txid": "ab" * 32, "prev_vout": 0, "script_sig_hex": "",
                          "prevout_script_pubkey_hex": spk.hex(), "witness": wit}]}
        unit[k] = {"reference_accepts": v._tx_satisfies_witness_w(tx, None),
                   "prose_accepts": _prose_w_scan(wit, sl.parse_bip66_der_sig)}
    # Full admission pipeline: re-point the anchor's linkage prevout to P2WSH(ws) and vary its witness.
    pipeline = {}
    for k in ("baseline", "extra_02", "extra_32B_preimage", "extra_DER_sighash_02"):
        fx = rm._base_invocation_fixture()
        txs = fx["chain"]["txs"]
        a = next(t for t, x in txs.items() if (x.get("opreturn_hex") or "").startswith("6a05534c4e4b01"))
        inp = txs[a]["inputs"][0]
        txs[inp["prev_txid"]]["outputs"][str(inp["prev_vout"])]["script_pubkey_hex"] = spk.hex()
        inp["prevout_script_pubkey_hex"] = spk.hex()
        inp["witness"] = ["", _SIG, _SIG] + variants[k] + [ws.hex()]
        j = sv.FencedJournal.from_dict(fx["journal"])
        res = sv.Tier1Verifier().admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j,
                                                   fx["executor_cfg"], actual_message_meta=fx.get("actual_message_meta"))
        pipeline[k] = {"verdict": res.verdict, "code": res.refusal_code, "journal_writes": len(j.entries),
                       "prose_requires": "ADMIT" if unit[k]["prose_accepts"] else "REFUSE CHAIN_TX_CONSTRUCTION"}
    spec = (r.root / "spec/SPEC-02-ledger-and-names.md").read_text().splitlines()
    return {"unit": unit, "admit_and_reserve": pipeline, "spec02_line192_excerpt": spec[191][:420]}


# ----------------------------------------------------------------------------
# Vectors: blocks[block_hash] == confirmed_height and ChainView ABI conformance
# ----------------------------------------------------------------------------
def _chains(o: Any, path: str = ""):
    if isinstance(o, dict):
        if isinstance(o.get("txs"), dict) and isinstance(o.get("blocks"), dict):
            yield path, o
            return
        for k, v in o.items():
            yield from _chains(v, f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _chains(v, f"{path}[{i}]")


def vector_chainviews(r: Repo) -> dict:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    reg = Registry()
    for p in sorted((r.root / "schemas").glob("*.json")) + [r.root / "conformance/schemas/chainview.schema.json"]:
        s = json.loads(p.read_text())
        reg = reg.with_resource(s["$id"], Resource.from_contents(s))
    cv = json.loads((r.root / "conformance/schemas/chainview.schema.json").read_text())
    full_v = Draft202012Validator(cv, registry=reg)
    tx_v = Draft202012Validator({"$ref": cv["$id"] + "#/$defs/ChainViewTx"}, registry=reg)
    out: dict[str, Any] = {"confirmed_txs": 0, "block_hash_violations": [], "abi_invalid": [], "chainviews": 0}
    for f in sorted((r.root / "vectors").glob("*.json")):
        d = json.loads(f.read_text())
        items = ([(c.get("id") or f"matrix:{c.get('code')}", c.get("expected_verdict") or ("REFUSE" if c.get("expected_refusal") else None),
                   c.get("expected_refusal"), c["inputs"]) for c in d["cases"]]
                 if isinstance(d, dict) and "cases" in d else [(f.name, None, None, d)])
        for cid, verdict, code, inp in items:
            for p, ch in _chains(inp):
                out["chainviews"] += 1
                full = "network" in ch or "tip_height" in ch  # snapshots; RFC 7396 chain_patch fragments are checked per tx
                for txid, tx in ch["txs"].items():
                    if isinstance(tx, dict) and "confirmed_height" in tx:
                        out["confirmed_txs"] += 1
                        bh = tx.get("block_hash")
                        if not (bh is not None and ch["blocks"].get(bh) == tx["confirmed_height"]):
                            out["block_hash_violations"].append({"case": cid, "verdict": verdict, "code": code, "txid": txid,
                                                                 "confirmed_height": tx["confirmed_height"], "block_hash_present": bh is not None,
                                                                 "kind": "snapshot" if full else "merge_patch_fragment"})
                errs = list(full_v.iter_errors(ch)) if full else [e for t in ch["txs"].values() for e in tx_v.iter_errors(t)]
                if errs:
                    e = errs[0]
                    out["abi_invalid"].append({"file": f.name, "case": cid, "verdict": verdict, "code": code,
                                               "kind": "snapshot" if full else "patch",
                                               "first_error": f"{e.validator} at /{'/'.join(map(str, list(e.absolute_path)[:2]))}"})
    out["abi_invalid_count"] = len(out["abi_invalid"])
    out["abi_invalid_non_refuse"] = [x for x in out["abi_invalid"] if x["verdict"] != "REFUSE"]
    cases = {c["id"]: c for c in r.vectors("security-conformance.json")["cases"]}
    c = cases["d12-mut-cp-missing-block-hash-chain-unhealthy"]
    spec05 = (r.root / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    m = re.search(r"\(missing `block_hash` refuses `([A-Z_]+)`\)", spec05[161])
    out["missing_block_hash_rule"] = {"spec05_line162_code": m.group(1) if m else None,
                                      "vector_case": c["id"], "vector_expected": c["expected_refusal"]}
    return out


# ----------------------------------------------------------------------------
# SPEC-01 §7 wire precedence, clientDataJSON I-JSON, deterministic CBOR boundaries
# ----------------------------------------------------------------------------
def wire_precedence(r: Repo) -> dict:
    sl = r.sl
    deep = lambda n: '{"a":' + "[" * (n - 1) + "1" + "]" * (n - 1) + "}"
    # expected: derived from the text of SPEC-01 §7 Steps 1-5 (first failure wins)
    cases = [
        ("malformed_number", b'{"a":01}', "WIRE_NUMBER"),
        ("malformed_number_plus_null", b'{"a":01,"b":null}', "WIRE_VALUE"),
        ("malformed_number_plus_dup", b'{"a":01,"a":1}', "WIRE_DUPLICATE"),
        ("dup_plus_null", b'{"a":null,"a":1}', "WIRE_DUPLICATE"),
        ("NaN_plus_dup", b'{"a":NaN,"a":1}', "WIRE_JSON"),
        ("float_plus_null", b'{"a":1.5,"b":null}', "WIRE_VALUE"),
        ("tab_plus_null", b'{"a":"\\t","b":null}', "WIRE_VALUE"),
        ("negative_int", b'{"a":-1}', "WIRE_NUMBER"),
        ("2^53", b'{"a":9007199254740992}', "WIRE_NUMBER"),
        ("17_digits", b'{"a":12345678901234567}', "WIRE_NUMBER"),
        ("1E400", b'{"a":1E400}', "WIRE_NUMBER"),
        ("arabic_indic_digit", '{"a":0١}'.encode(), "WIRE_JSON"),
        ("depth16", deep(16).encode(), None),
        ("depth17", deep(17).encode(), "WIRE_SIZE"),
        ("lone_surrogate_escape", b'{"a":"\\ud800"}', "WIRE_STRING"),
        ("lone_surrogate_plus_null", b'{"a":"\\ud800","b":null}', "WIRE_VALUE"),
        ("U+007F", '{"a":"\x7f"}'.encode(), "WIRE_STRING"),
        ("U+FDD0_noncharacter_allowed_by_step4d", '{"a":"﷐"}'.encode(), None),
        ("trailing_space", b'{"a":1} ', "WIRE_JSON"),
        ("BOM", b'\xef\xbb\xbf{"a":1}', "WIRE_JSON"),
        ("unsorted", b'{"b":1,"a":2}', "WIRE_NOT_CANONICAL"),
        ("escaped_A", b'{"a":"\\u0041"}', "WIRE_NOT_CANONICAL"),
    ]
    rows = {}
    for name, raw, exp in cases:
        ok, res = sl.jcs_validate(raw)
        got = None if ok else res
        rows[name] = {"expected_from_prose": exp, "reference": got, "agree": exp == got}
    # Order ambiguity inside Step 2 (depth vs. WIRE_JSON conditions), recorded not judged:
    amb = {}
    for name, raw in (("depth17_plus_NaN", ('{"z":NaN,"a":' + "[" * 16 + "1" + "]" * 16 + "}").encode()),
                      ("depth17_unclosed", ('{"a":' + "[" * 16).encode())):
        ok, res = sl.jcs_validate(raw)
        amb[name] = None if ok else res
    return {"matrix": rows, "all_agree": all(x["agree"] for x in rows.values()), "step2_internal_order": amb}


def ijson_client_data(r: Repo) -> dict:
    P = r.sl._parse_fido2_client_data
    base = '"type":"webauthn.get","challenge":"x","origin":"https://a.example"'
    nest = lambda n: "{" + base + ',"x":' + "[" * (n - 1) + "1" + "]" * (n - 1) + "}"
    cases = {
        "ok": ("{" + base + "}", True), "depth16": (nest(16), True), "depth17": (nest(17), False),
        "dup_nested": ("{" + base + ',"x":{"k":1,"k":2}}', False), "dup_escaped": ("{" + base + ',"x":{"k":1,"\\u006b":2}}', False),
        "NaN": ("{" + base + ',"x":NaN}', False), "1e9999": ("{" + base + ',"x":1e9999}', False),
        "lone_surrogate": ("{" + base + ',"x":"\\udc00"}', False), "nonchar_FDD0": ("{" + base + ',"x":"﷐"}', False),
        "nonchar_FFFF_escaped": ("{" + base + ',"x":"\\uffff"}', False), "nonchar_10FFFE": ("{" + base + ',"x":"\U0010fffe"}', False),
        "nonchar_in_key": ("{" + base + ',"﷯":1}', False), "array_root": ("[1]", False),
    }
    rows = {k: {"expected": e, "parsed": P(t.encode("utf-8", "surrogatepass")) is not None} for k, (t, e) in cases.items()}
    rows["BOM"] = {"expected": False, "parsed": P(b"\xef\xbb\xbf" + cases["ok"][0].encode()) is not None}
    return {"rows": rows, "all_agree": all(x["expected"] == x["parsed"] for x in rows.values())}


def cbor_boundaries(r: Repo) -> dict:
    V = r.sl._is_valid_cbor_map
    maps = lambda n: b"\xa1\x01" * (n - 1) + b"\xa0"
    arrs = lambda n: b"\xa1\x01" + b"\x81" * (n - 2) + b"\x80"
    tags = lambda n: b"\xa1\x01" + b"\xc0" * (n - 1) + b"\x60"
    # expected per SPEC-01:81 + RFC 8949 §4.2.1 (preferred serialization incl. §3.4.3 bignums)
    cases = {
        "16_maps": (maps(16), True), "17_maps": (maps(17), False), "16_map_arrays": (arrs(16), True),
        "17_map_arrays": (arrs(17), False), "map_15_tags": (tags(16), True), "map_16_tags": (tags(17), False),
        "dup_0_vs_0.0": (b"\xa2\x00\x01\xf9\x00\x00\x02", False), "dup_0_vs_-0.0": (b"\xa2\x00\x01\xf9\x80\x00\x02", False),
        "dup_-1_vs_-1.0": (b"\xa2\x20\x01\xf9\xbc\x00\x02", False), "dup_23_vs_23.0": (b"\xa2\x17\x01\xf9\x4d\xc0\x02", False),
        "1_and_1.5": (b"\xa2\x01\x01\xf9\x3e\x00\x02", True), "same_key_twice": (b"\xa2\x01\x01\x01\x02", False),
        "unsorted": (b"\xa2\x02\x01\x01\x02", False), "len_first_order_rfc7049": (b"\xa2\x62bb\x01\x61a\x02", False),
        "bytewise_order_rfc8949": (b"\xa2\x61a\x02\x62bb\x01", True), "non_shortest_head": (b"\xa1\x01\x18\x01", False),
        "indefinite_map": (b"\xbf\x01\x02\xff", False), "f32_fits_f16": (b"\xa1\x01\xfa\x3f\x80\x00\x00", False),
        "f64_needed": (b"\xa1\x01\xfb\x3f\xf1\x99\x99\x99\x99\x99\x9a", True), "f16_nan_canonical": (b"\xa1\x01\xf9\x7e\x00", True),
        "f16_nan_payload": (b"\xa1\x01\xf9\x7e\x01", False), "simple_24_via_ai24": (b"\xa1\x01\xf8\x18", False),
        "invalid_utf8": (b"\xa1\x01\x62\xc3\x28", False), "trailing_byte": (b"\xa0\x00", False),
        "bignum_1_value_rfc8949_3.4.3": (b"\xa1\x01\xc2\x41\x01", False),
        "bignum_leading_zero_rfc8949_3.4.3": (b"\xa1\x01\xc2\x42\x00\x01", False),
        "dup_key_1_vs_bignum_1": (b"\xa2\x01\x01\xc2\x41\x01\x02", False),
    }
    rows = {k: {"expected": e, "reference_valid": V(b)} for k, (b, e) in cases.items()}
    return {"rows": rows, "disagree": sorted(k for k, x in rows.items() if x["expected"] != x["reference_valid"])}


# ----------------------------------------------------------------------------
# SSHSIG: stock OpenSSH verifies the published ssh-ed25519 vectors (and rejects a 1-bit flip)
# ----------------------------------------------------------------------------
def sshsig_openssh(r: Repo) -> dict:
    sl = r.sl
    path = shutil.which("ssh-keygen")
    ver = subprocess.run(["ssh", "-V"], capture_output=True, text=True).stderr.strip() if shutil.which("ssh") else None
    w = r.vectors("wire-jcs-and-hashes.json")
    found = []

    def walk(o: Any, p: str) -> None:
        if isinstance(o, dict):
            if o.get("alg") == "ssh-ed25519" and isinstance(o.get("pk"), str) and isinstance(o.get("sig"), str):
                found.append((p, o))
            for k, v in o.items():
                walk(v, f"{p}/{k}")
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{p}[{i}]")
    walk(w, "")
    sec = r.case_inputs("d15-hw-auth-challenge-ssh-ed25519-admit")["challenge"]
    res: dict[str, Any] = {"ssh_keygen": path, "openssh_version": ver, "checked": []}
    targets = [("d15-hw-auth-challenge-ssh-ed25519-admit", sec["signatures"]["sigs"][0], sl.signing_digest(sec["payload"]))]
    oc = w["device_signature_algorithms"]["owner_command_ssh_ed25519"]["object"]
    targets.append(("wire/device_signature_algorithms/owner_command_ssh_ed25519", oc["signatures"]["sigs"][0], sl.signing_digest(oc["payload"])))
    # The stock-keygen armored signature published in the vectors, verified as-is by OpenSSH.
    rk = w["artifact_and_log_primitives"]["sshsig_real_keygen"]
    if path:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pkb = (struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes.fromhex(rk["pubkey_hex"]))
            (t / "signers").write_text("fixture ssh-ed25519 " + base64.b64encode(pkb).decode() + "\n")
            (t / "sig").write_text(rk["armored_sig"])
            pr = subprocess.run([path, "-Y", "verify", "-f", str(t / "signers"), "-I", "fixture", "-n", "seallink-v1", "-s", str(t / "sig")],
                                input=bytes.fromhex(rk["digest_hex"]), capture_output=True, timeout=20)
            pr2 = subprocess.run([path, "-Y", "verify", "-f", str(t / "signers"), "-I", "fixture", "-n", "seallink-v1", "-s", str(t / "sig")],
                                 input=bytes.fromhex(rk["digest_hex"])[::-1], capture_output=True, timeout=20)
        res["real_keygen_vector"] = {"openssh_exit": pr.returncode, "openssh_exit_wrong_message": pr2.returncode,
                                     "preimage_equals_reference": bytes.fromhex(rk["preimage_hex"]) == sl.sshsig_preimage(bytes.fromhex(rk["digest_hex"]))}
    for name, z, digest in targets:
        pk, sig = bytes.fromhex(z["pk"]), bytes.fromhex(z["sig"])
        field = lambda x: struct.pack(">I", len(x)) + x
        pk_blob, sig_blob = field(b"ssh-ed25519") + field(pk), field(b"ssh-ed25519") + field(sig)
        pre = b"SSHSIG" + field(b"seallink-v1") + field(b"") + field(b"sha512") + field(hashlib.sha512(digest).digest())
        row = {"case": name, "preimage_bytes": len(pre), "preimage_equals_reference": pre == sl.sshsig_preimage(digest)}
        if path:
            for label, sb in (("genuine", sig_blob), ("bitflip", sig_blob[:-1] + bytes([sig_blob[-1] ^ 1]))):
                with tempfile.TemporaryDirectory() as tmp:
                    t = Path(tmp)
                    (t / "signers").write_text("fixture ssh-ed25519 " + base64.b64encode(pk_blob).decode() + "\n")
                    wrapper = b"SSHSIG" + struct.pack(">I", 1) + field(pk_blob) + field(b"seallink-v1") + field(b"") + field(b"sha512") + field(sb)
                    enc = base64.b64encode(wrapper).decode()
                    (t / "sig").write_text("-----BEGIN SSH SIGNATURE-----\n" + "\n".join(enc[i:i + 70] for i in range(0, len(enc), 70)) + "\n-----END SSH SIGNATURE-----\n")
                    pr = subprocess.run([path, "-Y", "verify", "-f", str(t / "signers"), "-I", "fixture", "-n", "seallink-v1", "-s", str(t / "sig")],
                                        input=digest, capture_output=True, timeout=20)
                    row[f"openssh_{label}_exit"] = pr.returncode
        res["checked"].append(row)
    return res


PROBES = {"b2_restart": b2_restart, "c0_definitions": c0_definitions, "frame_0x13": frame_0x13,
          "regtest_evidence": regtest_evidence, "witness_w": witness_w, "vector_chainviews": vector_chainviews,
          "wire_precedence": wire_precedence, "ijson_client_data": ijson_client_data,
          "cbor_boundaries": cbor_boundaries, "sshsig_openssh": sshsig_openssh}

if __name__ == "__main__":
    main_for(PROBES, __doc__)
