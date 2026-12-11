"""Shared helpers for surface-C PoCs (draft.27 cold red-team, Phase 2).

Read-only use of the reference implementation in tools/: fixtures are built with the
repository's own builders (build_draft11_suite._build_log_ecosystem, sv.make_name_history,
build_refusal_matrix helpers) and normalised with the SAME chain normalisation that
build_security_suite.add() applies to every published vector, then executed through the
unmodified Tier1Verifier via _harness.run (strict Draft 2020-12 schema validation).
"""
from __future__ import annotations

import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.dirname(HERE)
if POCS not in sys.path:
    sys.path.insert(0, POCS)

import _harness as H  # noqa: E402

sl, sv, bss = H.sl, H.sv, H.bss
import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

GEN = rm.GENESIS_MAIN
h32 = rm._h32
kp = rm._kp
spk_hex = rm._spk_hex


def finalize(inputs: dict, *, positive: bool = True) -> dict:
    """Apply build_security_suite.add()'s physical-chain normalisation (positive-fixture mode by default)."""
    rm.normalize_chain_fixture(
        inputs["chain"],
        wire_context=inputs,
        upgrade_witness_w=True,
        strip_bare_opreturn=positive,
    )
    return inputs


def run(runner: str, inputs: dict, cid: str = "poc") -> tuple:
    return H.run({"id": cid, "runner": runner, "inputs": copy.deepcopy(inputs)})


def log_eco(label: str, role: str = "notary") -> dict:
    """Reference builder: verified 0x14 log cp1 (item batched) -> cp2 (heartbeat) for one issuer name."""
    return bd11._build_log_ecosystem(label, role=role, with_4_checkpoints=False)


def issuer_history(eco: dict, role: str, extra_updates: list | None) -> dict:
    """Issuer name history identical to the builder's (FIRSTUPDATE@749000, UPDATE@749100) plus extra updates."""
    return sv.make_name_history(
        eco["iss_name"], eco["iss_reg"], eco["iss_pol"], {"link": {role: eco["iss_role"]["xonly"]}},
        first_height=749000, update_height=749100, extra_updates=extra_updates,
    )


def mode4_raw_fraud(eco: dict, role: str, cp_prev_env: dict, cp_prev_tx: str, cp_next_env: dict, cp_next_tx: str) -> dict:
    return {
        "cp_next_raw_hex": sl.jcs_encode(cp_next_env).hex(),
        "cp_next_txid": cp_next_tx,
        "cp_prev": cp_prev_env,
        "cp_prev_txid": cp_prev_tx,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": eco["gen_op"],
        "log_id": eco["log_id"],
        "network": "main",
        "role": role,
        "type": "seallink-log-fraud/1",
    }


def next_checkpoint(eco: dict, prev_env: dict, prev_tx: str, leaves: list, signer_sk: bytes, issuer_pin: dict, **over) -> tuple:
    """Lawful empty-batch continuation of prev_env (seq+1). Returns (env, payload, state_id)."""
    pp = prev_env["payload"]
    p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.rfc9162_mth(leaves).hex(),
        "cumulative_entries_count": pp["cumulative_entries_count"],
        "denials_root": pp["denials_root"],
        "genesis": GEN,
        "genesis_seal_outpoint": pp["genesis_seal_outpoint"],
        "issuer": issuer_pin,
        "log_id": pp["log_id"],
        "network": "main",
        "next_log_policy": pp["next_log_policy"],
        "next_log_vout": 1,
        "prev_checkpoint_id": sl.checkpoint_state_id(pp),
        "prev_log_outpoint": {"txid": prev_tx, "vout": 1},
        "role": pp["role"],
        "seq": pp["seq"] + 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    p.update(over)
    env = sl.sign_envelope(p, [signer_sk])
    return env, p, sl.checkpoint_state_id(p)


def add_cp_tx(chain: dict, eco: dict, prev_tx: str, tx: str, env: dict, height: int) -> None:
    """Confirm a checkpoint tx spending (prev_tx, 1) with the canonical 0x14 layout."""
    seal_pol = eco["seal_pol"] if "seal_pol" in eco else eco["gen_seal"]["script_policy"]
    chain["txs"][prev_tx].setdefault("outputs", {}).setdefault("1", {"script_pubkey_hex": spk_hex(seal_pol)})
    chain["txs"][prev_tx]["outputs"]["1"]["spent_by_txid"] = tx
    chain["txs"][tx] = {
        "block_hash": h32(f"blk-{tx}"),
        "confirmed_height": height,
        "inputs": [rm.make_policy_input(prev_tx, 1, seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": spk_hex(seal_pol)}},
    }


def verifier(inp: dict | None = None):
    """Tier1Verifier constructed exactly like build_security_suite.execute_security_case (module 'core')."""
    inp = inp or {}
    return sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"),
        pinned_genesis=inp.get("pinned_genesis", GEN),
        operator_min_depth=inp.get("operator_min_depth", 1),
        allow_window_only=inp.get("allow_window_only", False),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=inp.get("max_history_steps", 16384),
        max_automaton_steps=inp.get("max_automaton_steps", 1024),
        max_total_0x14_steps=inp.get("max_total_0x14_steps", 16384),
        require_observation_bracket=inp.get("require_observation_bracket", True),
        enabled_modules=inp.get("enabled_modules"),
    )


def journal(v, seed: dict):
    """FencedJournal from a JournalSeed exactly as the runner does (_from_j)."""
    return sv.FencedJournal.from_dict(copy.deepcopy(seed), default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)


def norm_chain(chain: dict, ctx: dict, *, positive: bool = True) -> dict:
    """Normalise a stand-alone chain for multi-step flows (ctx = every object the flow will present)."""
    holder = {"chain": chain, **ctx}
    finalize(holder, positive=positive)
    return holder["chain"]


def vr(res) -> tuple:
    return (res.verdict, res.refusal_code)


def add_owner_update(chain: dict, name: str, *, height: int, txid: str, opreturn_hex: str | None = None, value=None) -> dict:
    """Append an owner-authored SIGHASH_ALL self-update (same owner_policy) to a name history, optionally carrying an SLNK frame."""
    us = chain["names"][name]["updates"]
    pu = us[-1]
    out_hex = pu["output_script_hex"]
    if value is not None:
        out_hex = sl.encode_name_output(
            "NAME_UPDATE", bytes.fromhex(spk_hex(pu["owner_policy"])), name=name.encode("utf-8"),
            value=(value.encode("utf-8") if isinstance(value, str) else sl.jcs_encode(value)),
        ).hex()
    u = {
        "confirmed_height": height, "op": "NAME_UPDATE",
        "output_script_hex": out_hex, "owner_policy": pu["owner_policy"],
        "prev_input": {"sighash_bytes": [1], "txid": pu["txid"], "vout": pu["vout"], "witness_policy": pu["owner_policy"]},
        "txid": txid, "vout": 0,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    us.append(u)
    return u


def log_seal_break(chain: dict, eco: dict, *, h_c: int, at_height: int, txid: str, log_id: str | None = None) -> dict:
    """Owner-authored 0x0b(role='log_seal', h_c[, log_id]) on the issuer's name (same construction as the reference builders)."""
    pu = chain["names"][eco["iss_name"]]["updates"][-1]
    brk = {
        "genesis": GEN, "h_c": h_c,
        "issuer": {"name": eco["iss_name"], "registration": eco["iss_reg"]},
        "name_input": {"txid": pu["txid"], "vout": pu["vout"]},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    if log_id is not None:
        brk["log_id"] = log_id
    return add_owner_update(
        chain, eco["iss_name"], height=at_height, txid=txid,
        opreturn_hex=sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex(),
    )
