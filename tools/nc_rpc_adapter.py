#!/usr/bin/env python3
"""
Cold-Observer Namecoin Core (nc28.0) RPC-to-ChainView Adapter for SealLink Tier 1 Verifiers.

Populates a `tools/seallink_verifier.py` `ChainView` strictly from an independent read-only
Namecoin Core full node (`-txindex=1 -namehistory=1 -disablewallet=1`) cross-checked against
at least one independent comparison node (`SPEC-02 §1.1`, `SL-LDGR-002`, `SL-LDGR-008`), with
ZERO reliance on writer-side state, writer-maintained name histories, or caller-supplied spend maps.

Key Tier 1 guarantees enforced here (v1.0.0-draft.8):
  1. Complete `SPEC-02 §4` observation bracket: reads `(hash_0, height_0)` BEFORE all ledger
     queries and `(hash_1, height_1)` AFTER all queries, populating `rebracket_tip` and
     `observation_bracket` (optionally discarding & retrying on mid-read tip transition via
     `retry_on_tip_change`). Never labels an unmeasured bracket as consistent.
  2. Active-chain verification (`A-2`, `A-10`): every confirmed transaction and `recent_block`
     is verified against the active chain (`confirmations >= 1` and `getblockhash(height) == blockhash`);
     presenter-supplied hints never populate `spent_map` unless confirmed on the active chain or
     present in the node's live `getrawmempool`.
  3. Cross-call tip-change cache invalidation (`A-3`): block, tx, header, and active-hash caches
     are invalidated whenever `(tip_height, tip_hash)` changes across calls.
  4. Fail-closed UTXO absence (`A-1`): whenever `gettxout(..., include_mempool=True)` returns `None`
     and no spender transaction is found in mempool or active blocks, the output is explicitly marked
     `absent_from_utxo = True` so `Tier1Verifier` refuses `SEAL_SPENT` / `contested_burned`.
  5. Complete name lineage + mempool visibility (`A-4`, `A-5`): unparseable or unfetched `name_history`
     entries mark `history_truncated = True` (never silently skipped), and live mempool `OP_NAME_UPDATE`s
     spending the lineage tip are attached as `mempool_updates`.
  6. Closed-bracket `pre_effect_recheck` (`A-6`, `R1-B`): updates the unified decision clock (`now`,
     `clock_watermark`, `in_ibd`, `best_header_height`, `tip_median_time_past`, `comparison_peers`,
     `txindex`), re-queries live mempool, `gettxout(..., include_mempool=True)` for active seals,
     and mempool `OP_NAME_UPDATE`s for tracked names, and closes the bracket AFTER all reads.
  7. Transactional state persistence & mainnet clock guard (`R1-B`, `A-9`): `state_path` uses
     file-locked atomic read-modify-write merging `max(clock_watermark)` and `min(first_sight_by_hash)`;
     `clock_mode="regtest_deterministic"` is forbidden on `network="main"`.
  8. Strict `OP_RETURN` & `nSequence` extraction (`H-23`, `R3 H4`): collects all `OP_RETURN` outputs
     with `value_sat` into `opreturns[]` (omitted above the schema's 64 items; `outputs` stays complete)
     and preserves input `sequence` for BIP-68 CSV checks.
  9. Real `txindex` & comparison-peer `getblockhash(tip_height)` verification (`A-11`) and bounded
     presenter hint budgets (`A-12`).
"""

from __future__ import annotations

from collections import OrderedDict
import copy
import decimal
from decimal import Decimal
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

RpcFn = Callable[..., Any]


def make_cli_rpc(
    bin_dir: Path,
    datadir: Path,
    rpcport: int,
    *,
    regtest: bool = True,
    rpcuser: str | None = None,
    rpcpassword: str | None = None,
) -> RpcFn:
    """Create a `namecoin-cli` RPC callable for a Namecoin Core node (supports dedicated rpcwhitelist credentials, A-13/A-14).

    The password travels as the first stdin line (`-stdinrpcpass`), never in the process argv
    (NB-S6-07, R19-3). JSON numbers parse as `Decimal`, so amounts never pass through binary floats (H-S6-14).
    """
    cli = str(bin_dir / "namecoin-cli")
    base = [cli] + (["-regtest"] if regtest else []) + [
        f"-datadir={datadir}",
        f"-rpcport={rpcport}",
        "-rpcconnect=127.0.0.1",
        "-stdin",
    ]
    if rpcuser is not None:
        base.append(f"-rpcuser={rpcuser}")
    secret_lines: list[str] = []
    if rpcpassword is not None:
        if "\n" in rpcpassword or "\r" in rpcpassword:
            raise ValueError("rpcpassword must be a single line for -stdinrpcpass")
        base.append("-stdinrpcpass")
        secret_lines.append(rpcpassword)

    def _call(method: str, *args: Any, wait: bool = False) -> Any:
        cmd = list(base)
        if wait:
            cmd.extend(["-rpcwait", "-rpcwaittimeout=25"])
        cmd.append(method)
        vals = secret_lines + [v if isinstance(v, str) else json.dumps(v, separators=(",", ":")) for v in args]
        try:
            p = subprocess.run(
                cmd,
                input="\n".join(vals) + ("\n" if vals else ""),
                text=True,
                capture_output=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"namecoin-cli {method} timed out") from exc
        if p.returncode != 0:
            raise RuntimeError(f"namecoin-cli {method} failed: {p.stderr.strip()[:400]}")
        out = p.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out, parse_float=Decimal, parse_constant=Decimal)
        except ValueError:
            return out

    # H-S6-15: lets an observer recognise two handles on one node (see `_same_rpc_endpoint`).
    _call.rpc_endpoint = ("127.0.0.1", int(rpcport))  # type: ignore[attr-defined]
    return _call


# H-S6-14: exact decimal arithmetic for NMC -> satoshi. Inexact, overflowing and invalid operations raise,
# and the small exponent range keeps a hostile `1E+999990` from becoming a million-digit integer.
_SAT_CONTEXT = decimal.Context(prec=60, Emax=60, Emin=-60, traps=[decimal.Inexact, decimal.Overflow, decimal.InvalidOperation])


def _vout_value_sat(vout: dict[str, Any]) -> int | None:
    """Return the exact satoshi amount an RPC output reports, or None when it reports none (H-S6-14).

    `value_sat` must be an integer. `value` is NMC as a `Decimal` (`make_cli_rpc` parses JSON numbers
    that way) or an integer; a float from another transport converts through its shortest repr, never
    through binary arithmetic. NaN, infinities, booleans, sub-satoshi, negative and above-`2**53 - 1`
    amounts raise ValueError, so callers fail closed.
    """
    if "value_sat" in vout:
        sat: Any = vout["value_sat"]
    elif "value" in vout:
        raw = vout["value"]
        sat = None
        if isinstance(raw, (int, float, Decimal)) and not isinstance(raw, bool):
            try:
                sat_dec = _SAT_CONTEXT.multiply(Decimal(repr(raw)) if isinstance(raw, float) else Decimal(raw), 100_000_000)
                sat = int(sat_dec)
            except (ArithmeticError, ValueError):
                sat = None
            else:
                if sat != sat_dec:
                    sat = None
    else:
        return None
    if isinstance(sat, bool) or not isinstance(sat, int) or not 0 <= sat <= sl.MAX_UINT53:
        raise ValueError("RPC output amount is not an exact satoshi count")
    return sat


def _extract_opreturns(vouts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collect ALL OP_RETURN outputs with integer satoshi values (`SPEC-02 §5.2`, `H-23`)."""
    out: list[dict[str, Any]] = []
    for vout in vouts:
        spk_hex = vout.get("scriptPubKey", {}).get("hex", "")
        if isinstance(spk_hex, str) and spk_hex.startswith("6a"):
            try:
                val_sat = _vout_value_sat(vout)
            except ValueError:
                # H-S6-14: an inexact amount is never a zero-value frame; `_txd_to_view` fails the view closed.
                continue
            out.append({
                "script_pubkey_hex": spk_hex,
                "value_sat": 0 if val_sat is None else val_sat,
                "vout": int(vout.get("n", 0)),
            })
    return out


def _chainview_opreturns(vouts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the optional `opreturns[]`, or [] when it would exceed the schema's `maxItems: 64`.

    The transaction's indexed `outputs` still record every OP_RETURN, so omitting the redundant list loses nothing.
    """
    oprets = _extract_opreturns(vouts)
    return oprets if len(oprets) <= 64 else []


def _extract_slnk_opreturn_hex(vouts: list[dict[str, Any]]) -> str | None:
    """Extract the unique zero-value SLNK OP_RETURN scriptPubKey hex using strict canonical push check, or None if 0, >1, or non-zero value (`H-23`, `D14-B12`)."""
    slnk_frames: list[dict[str, Any]] = []
    for item in _extract_opreturns(vouts):
        spk_hex = item["script_pubkey_hex"]
        if len(spk_hex) >= 12:
            try:
                spk_b = bytes.fromhex(spk_hex)
            except ValueError:
                continue
            if sl.is_slnk_opreturn(spk_b):
                slnk_frames.append(item)
    if len(slnk_frames) != 1 or slnk_frames[0]["value_sat"] != 0:
        return None
    return slnk_frames[0]["script_pubkey_hex"]


def _extract_sighash_bytes(txinwitness: list[str], *, prevout_spk_hex: str | None = None) -> list[int]:
    """Extract trailing sighash bytes strictly from template-position BIP-66 DER ECDSA signatures (`L4-18`, `D20-DEC-4`)."""
    sig_items = sl.extract_witness_signature_items(txinwitness, prevout_spk_hex=prevout_spk_hex)
    if not sig_items:
        return []
    out: list[int] = []
    for raw in sig_items:
        parsed = sl.parse_bip66_der_sig(raw)
        if parsed is None:
            return []
        out.append(parsed[2])
    return out


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(sl.HEX64_RE.fullmatch(val))


def _is_uint32(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 0xFFFFFFFF


_RPC_TRANSPORT_ERR_TOKENS = (
    "method not found",
    "timeout",
    "timed out",
    "connection",
    "broken pipe",
    "eof",
    "reset",
    "401",
    "403",
    "429",
    "500",
    "502",
    "503",
    "504",
)


def _is_p2wpkh_hex(spk_hex: str) -> bool:
    return len(spk_hex) == 44 and spk_hex.startswith("0014")


def _is_p2wsh_hex(spk_hex: str) -> bool:
    return len(spk_hex) == 68 and spk_hex.startswith("0020")


def _is_sw_v0_hex(spk_hex: str) -> bool:
    return _is_p2wpkh_hex(spk_hex) or _is_p2wsh_hex(spk_hex)


# H-S6-11: frames whose outputs carry the next state, so a spend must be read from its spending transaction.
_STATE_SEAL_ACTIONS = frozenset({"0x09", "0x0c", "0x0d", "0x0e", "0x0f", "0x12", "0x14"})
# NB-S6-03: state-continuation frames whose spender may return a seal to a known policy without a declared vout.
_STATE_CONTINUATION_ACTIONS = frozenset({"0x0d", "0x0e", "0x0f", "0x12", "0x14"})
# NB-S2-01: OwnerScriptPolicy branch templates; single_use_1_of_2 and guardian_slot_pending never own a name.
_OWNER_BRANCH_TEMPLATES = frozenset({"either_of_2", "both_of_2", "arbiter_or_both"})


def _owner_policy(pol: Any) -> dict[str, Any] | None:
    """Return `pol` only when it is an OwnerScriptPolicy: `key`, `multisig`, or an `either_of_2`,
    `both_of_2` or `arbiter_or_both` branch. A seal template harvested from unrelated wire objects
    never becomes a name's `owner_policy` (NB-S2-01)."""
    if not isinstance(pol, dict):
        return None
    if pol.get("kind") in ("key", "multisig"):
        return pol
    if pol.get("kind") == "branch" and pol.get("template") in _OWNER_BRANCH_TEMPLATES:
        return pol
    return None


def _slnk_action(opret_hex: str | None) -> str | None:
    """Return the action (for example `0x14`) of a strict SLNK OP_RETURN frame, or None."""
    if opret_hex is None:
        return None
    try:
        return str(sl.decode_opreturn(bytes.fromhex(opret_hex))["action"])
    except (ValueError, KeyError, TypeError):
        return None


def _needs_spend_body(spk_hex: Any, policy: Any, creator_action: str | None) -> bool:
    """Return True when a spend of this seal output must be read from its spending transaction (H-S6-11).

    That holds for outputs of state-carrying frames (the spender carries the next state), for
    `single_use_1_of_2` (the spending branch decides revocation versus use), and for a P2WSH output
    whose policy is unknown, since it may be `single_use_1_of_2`. A simple seal may close on a proven
    UTXO absence alone.
    """
    if creator_action in _STATE_SEAL_ACTIONS:
        return True
    if isinstance(policy, dict):
        return policy.get("template") == "single_use_1_of_2"
    return isinstance(spk_hex, str) and _is_p2wsh_hex(spk_hex)


def _same_rpc_endpoint(a: RpcFn, b: RpcFn) -> bool:
    """Return True when two RPC callables are one object or `make_cli_rpc` handles on one endpoint (H-S6-15)."""
    if a is b:
        return True
    ep_a = getattr(a, "rpc_endpoint", None)
    return ep_a is not None and ep_a == getattr(b, "rpc_endpoint", None)


_RPC_MINUS5_RE = re.compile(r'(?:error code:?\s*-5|"code"\s*:\s*-5)(?![0-9])')
_RPC_MINUS8_RE = re.compile(r'(?:error code:?\s*-8|"code"\s*:\s*-8)(?![0-9])')

_CONTINUATION_SEAL_KEYS = frozenset({
    "binding_seal",
    "status_seal",
    "recovery_seal",
    "roster_seal",
    "slot_seal",
    "active_seal",
    "pending_seal",
    "vacant_seal",
    "active_outpoint",
    "vacant_outpoint",
    "vacant_utxo",
    "status_prev_outpoint",
    "prev_roster_outpoint",
    "prev_outpoint",
    "slots",
    "consent_outpoint",
})

_SUPPRESS_LOG_ENQUEUE_KEYS = frozenset({
    "state_record_inclusion",
    "release_state_inclusion",
    "act_state_inclusion",
    "target_state_inclusion",
    "rec_b_inclusion",
    "predecessor_chain",
    "release_predecessor_chain",
    "predecessor_terminal_checkpoint",
    "reorg_prev_checkpoint",
    "release_reorg_prev_checkpoint",
})


def _is_rpc_not_found(exc: Exception) -> bool:
    """Return True strictly for deterministic Namecoin/Bitcoin JSON-RPC -5 object-not-found errors.

    D19-FIX-04 #6 / D20-FIX-09 #5 / D21-FIX-27(c): Bare HTTP 404, bare '-5:' timestamps/hostnames,
    '-txindex=0' ('no such mempool transaction' / '-txindex' / 'provide a block hash' EVEN WITH
    RPC error code -5!), non-'-5' codes like '-50', and all transport/auth/proxy/method errors
    MUST return False so they fail closed as node_reachable=False.
    """
    msg = str(exc).lower()
    if any(tok in msg for tok in _RPC_TRANSPORT_ERR_TOKENS):
        return False
    if any(tok in msg for tok in ("txindex", "provide a block hash", "no such mempool transaction")):
        return False
    has_rpc_minus5 = _RPC_MINUS5_RE.search(msg) is not None
    if "404" in msg and not has_rpc_minus5:
        return False
    return (
        has_rpc_minus5
        or "block not found" in msg
        or "no such mempool or blockchain transaction" in msg
    )


def _collect_wire_hints(
    obj: Any,
    *,
    names: set[str],
    policies_by_spk: dict[str, dict[str, Any]],
    outpoints: set[tuple[str, int]],
    txids: set[str],
    block_hashes: set[str],
    continuation_vouts_by_frame: dict[tuple[str, str], set[int]],
    log_outpoints: set[tuple[str, int]] | None = None,
    log_genesis_outpoints: set[tuple[str, int]] | None = None,
    log_genesis_by_txid: dict[str, tuple[str, int]] | None = None,
    active_log_txids: set[str] | None = None,
    passive_log_txids: set[str] | None = None,
    log_backwalk_bridge_ops: set[tuple[str, int]] | None = None,
    recovery_delays: set[int] | None = None,
    used_parent_ordinals: dict[str, set[int]] | None = None,
    delegate_ranges_by_grant: dict[str, list[dict[str, Any]]] | None = None,
    standalone_ranges: list[dict[str, Any]] | None = None,
    continuation_outpoints: set[tuple[str, int]] | None = None,
    _suppress_log_enqueue: bool = False,
    _in_continuation: bool = False,
    _depth: int = 0,
    max_depth: int = 32,
) -> None:
    """Walk untrusted SealLink wire bundle objects solely to extract lookup targets, ScriptPolicy
    preimages, and signed continuation output indices (`pending_vout`, `active_vout`, etc.).

    Every ScriptPolicy preimage is indexed strictly by its compiled `scriptPubKey` hex and verified
    against the actual on-chain output script returned by the read-only Namecoin node; every
    continuation output index is indexed strictly by the object's cryptographic commitment (`content_addr`
    or `object_id`) matched against the on-chain `SLNK` `OP_RETURN` frame of the discovered transaction.
    """
    if _depth > max_depth:
        return
    if isinstance(obj, list):
        for item in obj:
            _collect_wire_hints(
                item,
                names=names,
                policies_by_spk=policies_by_spk,
                outpoints=outpoints,
                txids=txids,
                block_hashes=block_hashes,
                continuation_vouts_by_frame=continuation_vouts_by_frame,
                log_outpoints=log_outpoints,
                log_genesis_outpoints=log_genesis_outpoints,
                log_genesis_by_txid=log_genesis_by_txid,
                active_log_txids=active_log_txids,
                passive_log_txids=passive_log_txids,
                log_backwalk_bridge_ops=log_backwalk_bridge_ops,
                recovery_delays=recovery_delays,
                used_parent_ordinals=used_parent_ordinals,
                delegate_ranges_by_grant=delegate_ranges_by_grant,
                standalone_ranges=standalone_ranges,
                continuation_outpoints=continuation_outpoints,
                _suppress_log_enqueue=_suppress_log_enqueue,
                _in_continuation=_in_continuation,
                _depth=_depth + 1,
                max_depth=max_depth,
            )
        return
    if not isinstance(obj, dict):
        return

    # Record dual_party_delayed / voluntary rebind delay_blocks (bounded <= 64 distinct values, L4-17)
    if (
        recovery_delays is not None
        and len(recovery_delays) < 64
        and (
            obj.get("mode") == "dual_party_delayed"
            or (obj.get("type") == "seallink-name-binding/1" and obj.get("binding_mode") == "voluntary")
        )
        and isinstance(obj.get("delay_blocks"), int)
        and not isinstance(obj.get("delay_blocks"), bool)
        and 0 <= obj["delay_blocks"] <= 525600
    ):
        recovery_delays.add(obj["delay_blocks"])

    # Index signed/unsigned continuation output indices strictly by cryptographic frame commitment!
    payload = obj.get("payload")
    if isinstance(payload, dict) and isinstance(payload.get("type"), str):
        ptype = payload["type"]
        try:
            ca = sl.content_addr(obj)
        except Exception:
            ca = None
        if ca is not None:
            if ptype == "seallink-guardian/1":
                if payload.get("activation_mode") == "appointed" and _is_uint32(payload.get("pending_vout")):
                    continuation_vouts_by_frame.setdefault(("0x0d", ca), set()).add(payload["pending_vout"])
                elif payload.get("activation_mode") == "initial" and _is_uint32(payload.get("active_vout")):
                    continuation_vouts_by_frame.setdefault(("0x12", ca), set()).add(payload["active_vout"])
            elif ptype == "seallink-guardian-roster/1":
                vset = continuation_vouts_by_frame.setdefault(("0x0f", ca), set())
                if _is_uint32(payload.get("next_roster_vout")):
                    vset.add(payload["next_roster_vout"])
                slots_raw = payload.get("slots")
                if isinstance(slots_raw, list):
                    for s_item in slots_raw:
                        if isinstance(s_item, dict) and s_item.get("action") == "new_vacant" and _is_uint32(s_item.get("new_vacant_vout")):
                            vset.add(s_item["new_vacant_vout"])
            elif ptype == "seallink-capacity/1" and _is_uint32(payload.get("next_status_vout")):
                continuation_vouts_by_frame.setdefault(("0x09", ca), set()).add(payload["next_status_vout"])
            elif ptype == "seallink-log-checkpoint/1":
                if payload.get("terminal") is False and _is_uint32(payload.get("next_log_vout")):
                    continuation_vouts_by_frame.setdefault(("0x14", ca), set()).add(payload["next_log_vout"])
                elif payload.get("terminal") is True and _is_uint32(payload.get("handover_next_vout")):
                    if isinstance(payload.get("handover_next_vout"), int):
                        continuation_vouts_by_frame.setdefault(("0x14", ca), set()).add(payload["handover_next_vout"])
        # L4-19: Track delegated grant parent ordinals & ranges for lazy per-ordinal outpoint expansion
        if ptype == "seallink-grant/1":
            par_obj = payload.get("parent")
            if (
                used_parent_ordinals is not None
                and isinstance(par_obj, dict)
                and _is_hex64(par_obj.get("grant_id"))
                and _is_uint32(par_obj.get("ordinal"))
            ):
                used_parent_ordinals.setdefault(par_obj["grant_id"], set()).add(int(par_obj["ordinal"]))
            del_obj = payload.get("delegate")
            if (
                delegate_ranges_by_grant is not None
                and isinstance(del_obj, dict)
                and isinstance(del_obj.get("groups"), list)
            ):
                try:
                    gid = sl.object_id(payload)
                except Exception:
                    gid = None
                if gid is not None:
                    flat_ranges: list[dict[str, Any]] = []
                    for grp in del_obj["groups"]:
                        if isinstance(grp, dict) and isinstance(grp.get("ranges"), list):
                            flat_ranges.extend(r for r in grp["ranges"] if isinstance(r, dict))
                    if flat_ranges:
                        delegate_ranges_by_grant[gid] = flat_ranges
    elif obj.get("type") == "seallink-name-binding/1" and _is_uint32(obj.get("next_recovery_vout")):
        try:
            bid = sl.object_id(obj)
            continuation_vouts_by_frame.setdefault(("0x0c", bid), set()).add(obj["next_recovery_vout"])
        except Exception:
            pass

    # ScriptPolicy preimage candidate?
    if obj.get("kind") in ("key", "multisig", "branch"):
        try:
            spk, _ = sl.compile_script_policy(obj)
            policies_by_spk[spk.hex()] = obj
        except (ValueError, KeyError, TypeError):
            pass

    # Name references
    for nk in ("name", "ward_name", "guardian_name", "party_name", "provider_of", "owner", "subject_ward_name", "intended_name"):
        nv = obj.get(nk)
        if isinstance(nv, str) and sv._NAME_STR_RE.fullmatch(nv):
            names.add(nv)
    # Outpoints
    if _is_hex64(obj.get("txid")) and _is_uint32(obj.get("vout")):
        outpoints.add((obj["txid"], obj["vout"]))
        sp_o = obj.get("script_policy")
        is_su_seal = isinstance(sp_o, dict) and sp_o.get("template") == "single_use_1_of_2"
        if (_in_continuation or is_su_seal) and continuation_outpoints is not None:
            continuation_outpoints.add((obj["txid"], obj["vout"]))
        txids.add(obj["txid"])
    # Delegate ranges (L4-19: record txids immediately; expand outpoints lazily for invoked ordinals!)
    if (
        _is_hex64(obj.get("txid"))
        and _is_uint32(obj.get("first"))
        and isinstance(obj.get("count"), int)
        and not isinstance(obj.get("count"), bool)
        and 0 < obj["count"] <= 2048
    ):
        txids.add(obj["txid"])
        if _is_hex64(obj.get("stop_txid")) and _is_uint32(obj.get("stop_first")):
            txids.add(obj["stop_txid"])
        if standalone_ranges is not None:
            standalone_ranges.append(obj)
    # Explicitly track head next_log_vout / handover_next_vout UTXO liveness on presented 0x14 checkpoints
    # D19-FIX-04 #1 / D20-FIX-09 #3 / D21-FIX-27(b):
    # - Route 0x14 log chain outpoints into the dedicated 4096-hop log walk, NEVER into generic 257-hop seal BFS.
    # - Track handover_next_vout when terminal is True.
    # - Only enqueue historical `checkpoint`/`release_checkpoint` when NOT suppressed (`StateRecordInclusion`,
    #   `PredecessorTerminalCheckpoint`, `reorg_prev_checkpoint`) and when sibling `head_checkpoint` is absent,
    #   so >256-block-old historical inclusion/predecessor checkpoints NEVER trigger SPENDER_SCAN_LIMIT_EXCEEDED!
    # - Map each checkpoint txid -> genesis_seal_outpoint for per-log `trusted_log_heads` scoping.
    # - Discover `reorg_prev_checkpoint_txid` & `release_reorg_prev_checkpoint_txid` into `txids`.
    is_standalone_sri = "batch_proof" in obj and not any(
        k in obj for k in ("head_checkpoint", "smt_proof", "act_smt_proof", "notary_act")
    )
    eff_suppress = _suppress_log_enqueue or is_standalone_sri
    for cp_k, tx_k, head_k in (
        ("head_checkpoint", "head_checkpoint_txid", None),
        ("release_head_checkpoint", "release_head_checkpoint_txid", None),
        ("checkpoint", "checkpoint_txid", "head_checkpoint"),
        ("release_checkpoint", "release_checkpoint_txid", "release_head_checkpoint"),
        ("reorg_prev_checkpoint", "reorg_prev_checkpoint_txid", "__no_enqueue__"),
        ("release_reorg_prev_checkpoint", "release_reorg_prev_checkpoint_txid", "__no_enqueue__"),
        ("cp_a", "cp_a_txid", "__no_enqueue__"),
        ("cp_b", "cp_b_txid", "__no_enqueue__"),
        ("cp_next", "cp_next_txid", "__no_enqueue__"),
        ("cp_prev", "cp_prev_txid", "__no_enqueue__"),
    ):
        cp_o = obj.get(cp_k)
        tx_o = obj.get(tx_k)
        if not (isinstance(cp_o, dict) and isinstance(cp_o.get("payload"), dict) and _is_hex64(tx_o)):
            continue
        cp_pl = cp_o["payload"]
        txids.add(tx_o)
        g_op = cp_pl.get("genesis_seal_outpoint")
        if (
            log_genesis_by_txid is not None
            and isinstance(g_op, dict)
            and _is_hex64(g_op.get("txid"))
            and _is_uint32(g_op.get("vout"))
        ):
            log_genesis_by_txid[tx_o] = (g_op["txid"], int(g_op["vout"]))
        cont_v: Any = None
        nlv = cp_pl.get("next_log_vout")
        hnv = cp_pl.get("handover_next_vout")
        if cp_pl.get("terminal") is False and _is_uint32(nlv):
            cont_v = nlv
        elif cp_pl.get("terminal") is True and _is_uint32(hnv):
            cont_v = hnv
        if cont_v is not None and log_backwalk_bridge_ops is not None:
            log_backwalk_bridge_ops.add((tx_o, cont_v))
        if eff_suppress or head_k == "__no_enqueue__" or (head_k is not None and obj.get(head_k) is not None):
            if cp_k in ("cp_a", "cp_b", "cp_next", "cp_prev"):
                if active_log_txids is not None:
                    active_log_txids.add(tx_o)
            elif passive_log_txids is not None:
                passive_log_txids.add(tx_o)
            continue
        if active_log_txids is not None:
            active_log_txids.add(tx_o)
        if cont_v is not None:
            if log_outpoints is not None:
                log_outpoints.add((tx_o, cont_v))
            else:
                outpoints.add((tx_o, cont_v))
    # Also map TrustedEpochAnchor checkpoint_txid -> genesis_seal_outpoint
    if (
        log_genesis_by_txid is not None
        and _is_hex64(obj.get("checkpoint_txid"))
        and isinstance(obj.get("genesis_seal_outpoint"), dict)
        and _is_hex64(obj["genesis_seal_outpoint"].get("txid"))
        and _is_uint32(obj["genesis_seal_outpoint"].get("vout"))
    ):
        log_genesis_by_txid[obj["checkpoint_txid"]] = (
            obj["genesis_seal_outpoint"]["txid"],
            int(obj["genesis_seal_outpoint"]["vout"]),
        )

    # Explicit txid references in proof_path / origin_bundle / log checkpoints & fraud proofs
    for tk in (
        "issuance_txid", "origin_anchor_txid", "name_binding_txid", "anchor_txid", "use_txid",
        "cp_a_txid", "cp_b_txid", "cp_next_txid", "cp_prev_txid",
        "checkpoint_txid", "head_checkpoint_txid", "reorg_prev_checkpoint_txid",
        "release_anchor_txid", "release_checkpoint_txid", "release_head_checkpoint_txid", "release_reorg_prev_checkpoint_txid",
    ):
        tv = obj.get(tk)
        if _is_hex64(tv):
            txids.add(tv)
            if tk in ("head_checkpoint_txid", "release_head_checkpoint_txid", "cp_a_txid", "cp_b_txid", "cp_next_txid", "cp_prev_txid"):
                if active_log_txids is not None:
                    active_log_txids.add(tv)
            elif tk in ("reorg_prev_checkpoint_txid", "release_reorg_prev_checkpoint_txid"):
                if passive_log_txids is not None:
                    passive_log_txids.add(tv)
            elif tk == "checkpoint_txid":
                if eff_suppress or obj.get("head_checkpoint") is not None:
                    if passive_log_txids is not None:
                        passive_log_txids.add(tv)
                elif active_log_txids is not None:
                    active_log_txids.add(tv)
            elif tk == "release_checkpoint_txid":
                if eff_suppress or obj.get("release_head_checkpoint") is not None:
                    if passive_log_txids is not None:
                        passive_log_txids.add(tv)
                elif active_log_txids is not None:
                    active_log_txids.add(tv)
    if _is_hex64(obj.get("recent_block")):
        block_hashes.add(obj["recent_block"])
    # D26-FORK-5 (H-XM-08): Harvest 0x01/0x02 anchor txids from guardian_assent_anchors / assent_anchors / framework_assent_anchors maps!
    for anc_map_k in ("guardian_assent_anchors", "assent_anchors", "framework_assent_anchors"):
        anc_m = obj.get(anc_map_k)
        if isinstance(anc_m, dict):
            for anc_v in anc_m.values():
                if _is_hex64(anc_v):
                    txids.add(anc_v)
                elif isinstance(anc_v, dict) and _is_hex64(anc_v.get("txid")):
                    txids.add(anc_v["txid"])

    for k, v in obj.items():
        if k == "genesis_seal_outpoint" and isinstance(v, dict) and _is_hex64(v.get("txid")) and _is_uint32(v.get("vout")):
            txids.add(v["txid"])
            if log_backwalk_bridge_ops is not None:
                log_backwalk_bridge_ops.add((v["txid"], int(v["vout"])))
            if eff_suppress:
                if passive_log_txids is not None:
                    passive_log_txids.add(v["txid"])
                continue
            if log_genesis_outpoints is not None:
                log_genesis_outpoints.add((v["txid"], int(v["vout"])))
            elif log_outpoints is not None:
                log_outpoints.add((v["txid"], int(v["vout"])))
            else:
                outpoints.add((v["txid"], int(v["vout"])))
            continue
        if k == "prev_log_outpoint" and isinstance(v, dict) and _is_hex64(v.get("txid")) and _is_uint32(v.get("vout")):
            txids.add(v["txid"])
            if log_backwalk_bridge_ops is not None:
                log_backwalk_bridge_ops.add((v["txid"], int(v["vout"])))
            if passive_log_txids is not None:
                passive_log_txids.add(v["txid"])
            continue
        _collect_wire_hints(
            v,
            names=names,
            policies_by_spk=policies_by_spk,
            outpoints=outpoints,
            txids=txids,
            block_hashes=block_hashes,
            continuation_vouts_by_frame=continuation_vouts_by_frame,
            log_outpoints=log_outpoints,
            log_genesis_outpoints=log_genesis_outpoints,
            log_genesis_by_txid=log_genesis_by_txid,
            active_log_txids=active_log_txids,
            passive_log_txids=passive_log_txids,
            log_backwalk_bridge_ops=log_backwalk_bridge_ops,
            recovery_delays=recovery_delays,
            used_parent_ordinals=used_parent_ordinals,
            delegate_ranges_by_grant=delegate_ranges_by_grant,
            standalone_ranges=standalone_ranges,
            continuation_outpoints=continuation_outpoints,
            _suppress_log_enqueue=(eff_suppress or (k in _SUPPRESS_LOG_ENQUEUE_KEYS)),
            _in_continuation=(_in_continuation or (k in _CONTINUATION_SEAL_KEYS)),
            _depth=_depth + 1,
            max_depth=max_depth,
        )


def _scope_ticket_notaries(
    wire_objects: list[Any],
    gatekeeper_policy: dict[str, Any] | None,
) -> tuple[list[Any], list[tuple[str, dict[str, Any], set[str], bool]]]:
    """Lift ticket entries out of top-level `seallink-ticket/1` wire objects (H-S2-06 Part 1).

    Returns the wire objects without `notarizations[]` and `absent_notary_proofs[]`, plus
    `(actor_key, entry, log_ids, is_notarization)` per entry, so that each entry's log chain is
    observed on its own. With a Gatekeeper policy only entries whose actor `(name, registration)`
    matches a `trusted_notaries[]` pin are kept: the Gatekeeper skips the others before it reads
    the chain, so they are never scanned.
    """
    pins = None if gatekeeper_policy is None else [tn for tn in (gatekeeper_policy.get("trusted_notaries") or []) if isinstance(tn, dict)]
    scoped: list[Any] = []
    entries: list[tuple[str, dict[str, Any], set[str], bool]] = []
    for wo in wire_objects:
        if not (isinstance(wo, dict) and wo.get("type") == "seallink-ticket/1"):
            scoped.append(wo)
            continue
        scoped.append({k: v for k, v in wo.items() if k not in ("notarizations", "absent_notary_proofs")})
        for list_k, env_k, actor_k in (("notarizations", "notary_act", "notary"), ("absent_notary_proofs", "head_checkpoint", "issuer")):
            items = wo.get(list_k)
            for ent in (items if isinstance(items, list) else []):
                env = ent.get(env_k) if isinstance(ent, dict) else None
                pl = env.get("payload") if isinstance(env, dict) else None
                actor = pl.get(actor_k) if isinstance(pl, dict) else None
                if pins is None:
                    pin: dict[str, Any] | None = {}
                else:
                    pin = next((tn for tn in pins if sv._same_actor_reg(actor, tn.get("notary_pin"))), None)
                if pin is None or not isinstance(ent, dict):
                    continue
                pl_d = pl if isinstance(pl, dict) else {}
                actor_d = actor if isinstance(actor, dict) else {}
                lids_raw: list[Any] = [pl_d.get("log_id"), pin.get("log_id"), ent.get("log_id")]
                for cp_k in ("checkpoint", "head_checkpoint"):
                    cp_env = ent.get(cp_k)
                    cp_pl = cp_env.get("payload") if isinstance(cp_env, dict) else None
                    if isinstance(cp_pl, dict):
                        lids_raw.append(cp_pl.get("log_id"))
                actor_key = json.dumps([actor_d.get("name"), actor_d.get("registration")], sort_keys=True)
                entries.append((actor_key, ent, {x for x in lids_raw if isinstance(x, str)}, list_k == "notarizations"))
    return scoped, entries


def _expand_delegate_range_outpoints(
    *,
    delegate_ranges_by_grant: dict[str, list[dict[str, Any]]],
    used_parent_ordinals: dict[str, set[int]],
    standalone_ranges: list[dict[str, Any]],
    outpoints: set[tuple[str, int]],
    txids: set[str],
) -> None:
    """Lazily expand delegated seal range outpoints strictly for invoked child ordinals (`L4-19`)."""
    handled_range_ids: set[int] = set()
    for gid, ranges in delegate_ranges_by_grant.items():
        ordinals = used_parent_ordinals.get(gid)
        for r in ranges:
            handled_range_ids.add(id(r))
        if not ordinals:
            continue
        base_ord = 0
        for r in ranges:
            cnt = r.get("count")
            first = r.get("first")
            txid = r.get("txid")
            if not (_is_hex64(txid) and _is_uint32(first) and isinstance(cnt, int) and not isinstance(cnt, bool) and 1 <= cnt <= 2048):
                continue
            stop_txid = r.get("stop_txid")
            stop_first = r.get("stop_first")
            has_stop = _is_hex64(stop_txid) and _is_uint32(stop_first)
            for ord_i in ordinals:
                if base_ord + 1 <= ord_i <= base_ord + cnt:
                    off = ord_i - base_ord - 1
                    txids.add(txid)
                    outpoints.add((txid, first + off))
                    if has_stop:
                        txids.add(stop_txid)
                        outpoints.add((stop_txid, stop_first + off))
            base_ord += cnt
    # Small standalone ranges (count <= 16) passed outside a grant envelope remain supported
    for r in standalone_ranges:
        if id(r) in handled_range_ids:
            continue
        cnt = r.get("count")
        first = r.get("first")
        txid = r.get("txid")
        if _is_hex64(txid) and _is_uint32(first) and isinstance(cnt, int) and not isinstance(cnt, bool) and 0 < cnt <= 16:
            txids.add(txid)
            for v in range(first, first + cnt):
                outpoints.add((txid, v))
            if _is_hex64(r.get("stop_txid")) and _is_uint32(r.get("stop_first")):
                txids.add(r["stop_txid"])
                for v in range(r["stop_first"], r["stop_first"] + cnt):
                    outpoints.add((r["stop_txid"], v))


class ColdNamecoinObserver:
    """Cold-start Namecoin Core Tier 1 RPC observer building bracket-verified `ChainView` snapshots."""

    def __init__(
        self,
        read_rpc: RpcFn,
        compare_rpcs: list[tuple[str, RpcFn]],
        *,
        network: str = "regtest",
        clock_mode: str = "operational",
        clock_now_fn: Callable[[], int] | None = None,
        regtest_clock_offset_s: int = 30,
        state_path: Path | None = None,
        allow_local_clock_for_testing: bool = False,
        credible_utc_interval_fn: Callable[[], tuple[int, int]] | None = None,
    ) -> None:
        if clock_mode not in ("operational", "regtest_deterministic"):
            raise ValueError(f"Unsupported clock_mode: {clock_mode}")
        prof = sv.DEFAULT_BINDING_PROFILES.get(network)
        is_regtest_net = bool(prof.is_regtest) if prof is not None else False
        if not is_regtest_net and clock_mode != "operational":
            raise ValueError(f"clock_mode='regtest_deterministic' is forbidden on non-regtest network={network!r} (A-9 / L4-13)")
        if allow_local_clock_for_testing and not is_regtest_net:
            raise ValueError(f"allow_local_clock_for_testing=True is forbidden on non-regtest network={network!r} (D18-H13)")
        self.read_rpc = read_rpc
        self.compare_rpcs = list(compare_rpcs)
        # H-S6-15: every comparison peer needs its own id and must be a node other than the reading node.
        peer_ids = [peer_id for peer_id, _ in self.compare_rpcs]
        if len(set(peer_ids)) != len(peer_ids):
            raise ValueError("comparison peer ids must be unique (H-S6-15)")
        if any(_same_rpc_endpoint(crpc, read_rpc) for _, crpc in self.compare_rpcs):
            raise ValueError("a comparison peer must not alias read_rpc (H-S6-15)")
        # A qualified network explicitly requests a v2 snapshot. Node RPCs
        # speak the native chain name on both the reader and comparison peer.
        self.network = network
        self.rpc_network = sl.NAMECOIN_V2_NETWORKS.get(network, network)
        self.clock_mode = clock_mode
        self.clock_now_fn = clock_now_fn or (lambda: int(time.time()))
        self.regtest_clock_offset_s = int(regtest_clock_offset_s)
        self.state_path = Path(state_path) if state_path is not None else None
        self.allow_local_clock_for_testing = bool(allow_local_clock_for_testing)
        self.credible_utc_interval_fn = credible_utc_interval_fn
        self._tx_rpc_failed = False
        # H-S6-11: at least twice max_spender_scan_blocks, so one 256-block spend scan never evicts itself.
        self._max_block_cache = 512
        self._block_cache: OrderedDict[int, dict[str, Any]] = OrderedDict()
        self._tx_cache: dict[str, dict[str, Any]] = {}
        self._hdr_cache: dict[str, dict[str, Any]] = {}
        self._active_hash_by_height: dict[int, str] = {}
        self._last_tip: tuple[int, str] | None = None
        self._genesis_hash: str | None = None
        self._clock_watermark: int = 0
        self._first_sight_by_hash: dict[str, int] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load_state()

    def _resolve_credible_utc_interval(
        self,
        supplied: tuple[int, int] | list[int] | None,
        decision_now: int,
    ) -> list[int]:
        """Require caller-supplied or provider-attested credible_utc_interval unless allow_local_clock_for_testing=True (D18-H13).

        BUG-007: WONTFIX (INTENTIONAL BY D18-H13). The schema makes the interval optional for non-ward
        snapshots, but this observer requires it to guard against local clock drift. Do not relax.
        """
        raw = supplied
        if raw is None and self.credible_utc_interval_fn is not None:
            raw = self.credible_utc_interval_fn()
        if raw is not None:
            if (
                not isinstance(raw, (list, tuple))
                or len(raw) != 2
                or any(isinstance(x, bool) or not isinstance(x, int) for x in raw)
                or raw[0] < 0
                or raw[0] > raw[1]
                or raw[1] > sl.MAX_UINT53
            ):
                raise ValueError("invalid credible_utc_interval: expected [min_unix, max_unix] with 0 <= min <= max <= 2**53 - 1")
            return [int(raw[0]), int(raw[1])]
        if self.allow_local_clock_for_testing:
            return [max(0, decision_now - 60), decision_now + 60]
        raise ValueError(
            "credible_utc_interval is required (pass credible_utc_interval / credible_utc_interval_fn or set allow_local_clock_for_testing=True for local regtest)"
        )

    def _invalidate_caches(self) -> None:
        self._block_cache.clear()
        self._tx_cache.clear()
        self._hdr_cache.clear()
        self._active_hash_by_height.clear()

    def _read_disk_state_unlocked(self) -> tuple[int, dict[str, int]]:
        if self.state_path is None or not self.state_path.exists():
            return 0, {}
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        wm = int(raw.get("clock_watermark", 0))
        fs = {str(k): int(v) for k, v in raw.get("first_sight_by_hash", {}).items()}
        return wm, fs

    def _load_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_path.with_suffix(self.state_path.suffix + ".lock")
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
            try:
                disk_wm, disk_fs = self._read_disk_state_unlocked()
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        self._clock_watermark = max(self._clock_watermark, disk_wm)
        for h, ts in disk_fs.items():
            if h in self._first_sight_by_hash:
                self._first_sight_by_hash[h] = min(self._first_sight_by_hash[h], ts)
            else:
                self._first_sight_by_hash[h] = ts

    def _transactional_update_state(
        self,
        *,
        tip_hash: str,
        now_ts: int,
        candidate_first_sight: int,
        operational: bool,
        hdr_time: int,
    ) -> tuple[int, int]:
        """Atomically merge persisted watermark + earliest first-sight across concurrent observers (`R1-B`).

        Returns `(effective_watermark, first_sight)` for the sampled tip.
        """
        if self.state_path is None:
            prev_wm = self._clock_watermark
            if now_ts >= prev_wm:
                self._clock_watermark = now_ts
                effective_wm = prev_wm if operational else (min(prev_wm, now_ts) if prev_wm > 0 else hdr_time - 60)
            else:
                effective_wm = prev_wm
            if tip_hash not in self._first_sight_by_hash:
                self._first_sight_by_hash[tip_hash] = candidate_first_sight
            return effective_wm, self._first_sight_by_hash[tip_hash]

        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.state_path.with_suffix(self.state_path.suffix + ".lock")
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                disk_wm, disk_fs = self._read_disk_state_unlocked()
                prev_wm = max(self._clock_watermark, disk_wm)
                merged_fs = dict(disk_fs)
                for h, ts in self._first_sight_by_hash.items():
                    merged_fs[h] = min(merged_fs[h], ts) if h in merged_fs else ts
                if tip_hash not in merged_fs:
                    merged_fs[tip_hash] = candidate_first_sight
                first_sight = merged_fs[tip_hash]
                if now_ts >= prev_wm:
                    new_wm = now_ts
                    effective_wm = prev_wm if operational else (min(prev_wm, now_ts) if prev_wm > 0 else hdr_time - 60)
                else:
                    # Preserve higher persisted watermark so Tier1Verifier detects regression (CHAIN_CLOCK_ERROR)
                    new_wm = prev_wm
                    effective_wm = prev_wm
                self._clock_watermark = new_wm
                self._first_sight_by_hash = merged_fs
                payload = json.dumps(
                    {
                        "clock_watermark": new_wm,
                        "first_sight_by_hash": merged_fs,
                    },
                    indent=2,
                    sort_keys=True,
                ) + "\n"
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{self.state_path.name}.",
                    suffix=f".{os.getpid()}.tmp",
                    dir=str(self.state_path.parent),
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as tf:
                        tf.write(payload)
                        tf.flush()
                        os.fsync(tf.fileno())
                    os.replace(tmp_name, self.state_path)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        return effective_wm, first_sight

    def _sample_tip(self) -> dict[str, Any]:
        """Read current tip from the reading node, invalidate caches on tip change (`A-3`), and update watermark."""
        b_info = self.read_rpc("getblockchaininfo")
        tip_h = int(b_info["blocks"])
        tip_hash = str(b_info["bestblockhash"])
        if self._last_tip is not None and self._last_tip != (tip_h, tip_hash):
            prev_h, prev_hash = self._last_tip
            linear_ext = False
            if tip_h > prev_h:
                try:
                    linear_ext = str(self.read_rpc("getblockhash", prev_h)) == prev_hash
                except RuntimeError:
                    linear_ext = False
            if linear_ext:
                # M-6 / F-11a / L4-21: Linear tip advance (no reorg at prev_h) preserves immutable confirmed caches
                # at <= prev_h while flushing unconfirmed mempool entries AND any stale entries at > prev_h.
                for h_k in [h for h in self._active_hash_by_height if h > prev_h]:
                    self._active_hash_by_height.pop(h_k, None)
                for h_k in [h for h in self._block_cache if h > prev_h]:
                    self._block_cache.pop(h_k, None)
                stale_hdrs = {
                    bh
                    for bh, hd in self._hdr_cache.items()
                    if isinstance(hd.get("height"), int) and hd["height"] > prev_h
                }
                for bh in stale_hdrs:
                    self._hdr_cache.pop(bh, None)
                for tid_k in [
                    k
                    for k, v in self._tx_cache.items()
                    if "blockhash" not in v or v.get("blockhash") in stale_hdrs
                ]:
                    self._tx_cache.pop(tid_k, None)
            else:
                self._invalidate_caches()
        self._last_tip = (tip_h, tip_hash)
        self._active_hash_by_height[tip_h] = tip_hash

        tip_hdr = self._get_header(tip_hash)
        hdr_time = int(tip_hdr["time"])
        raw_mtp = b_info.get("mediantime")
        if not (isinstance(raw_mtp, int) and not isinstance(raw_mtp, bool) and raw_mtp > 0):
            raw_mtp = tip_hdr.get("mediantime")
        mtp: int | None = (
            raw_mtp
            if (isinstance(raw_mtp, int) and not isinstance(raw_mtp, bool) and raw_mtp > 0)
            else None
        )

        if self.clock_mode == "operational":
            now_ts = int(self.clock_now_fn())
            effective_wm, first_sight = self._transactional_update_state(
                tip_hash=tip_hash,
                now_ts=now_ts,
                candidate_first_sight=now_ts,
                operational=True,
                hdr_time=hdr_time,
            )
            clock_src = "operational_persisted" if self.state_path is not None else "operational_memory"
        else:
            now_ts = hdr_time + self.regtest_clock_offset_s
            effective_wm, first_sight = self._transactional_update_state(
                tip_hash=tip_hash,
                now_ts=now_ts,
                candidate_first_sight=hdr_time,
                operational=False,
                hdr_time=hdr_time,
            )
            clock_src = "regtest_deterministic"

        return {
            "b_info": b_info,
            "chain_match": (str(b_info.get("chain", "")) == self.rpc_network),
            "height": tip_h,
            "hash": tip_hash,
            "header_time": hdr_time,
            "mediantime": mtp,
            "first_sight": first_sight,
            "now": now_ts,
            "clock_watermark": effective_wm,
            "clock_source": clock_src,
        }

    def _check_txindex(self, tip_height: int | None = None) -> bool:
        """Query `getindexinfo` to verify `-txindex=1` is enabled, synced, and caught up to `tip_height` (`A-11`, `D20-FIX-09 #6`)."""
        try:
            idx_info = self.read_rpc("getindexinfo")
        except Exception:
            return False
        if not isinstance(idx_info, dict):
            return False
        txi = idx_info.get("txindex")
        if not isinstance(txi, dict) or not bool(txi.get("synced", False)):
            return False
        if tip_height is not None:
            bbh = txi.get("best_block_height")
            if isinstance(bbh, bool) or not isinstance(bbh, int) or bbh < tip_height:
                return False
        return True

    def _poll_comparison_peers(self, tip_height: int) -> list[dict[str, Any]]:
        """Poll each comparison peer and verify its active block hash at `tip_height` (`A-11`).

        A peer on another network, or with another genesis block, attests nothing (H-S6-15).
        """
        comp_peers: list[dict[str, Any]] = []
        for peer_id, crpc in self.compare_rpcs:
            try:
                c_info = crpc("getblockchaininfo")
                p_h = int(c_info["blocks"])
                if c_info.get("chain") != self.rpc_network or crpc("getblockhash", 0) != self.genesis_hash:
                    comp_peers.append({"healthy": False, "id": peer_id})
                    continue
                # A peer below `tip_height` has no block there, so it cannot attest the tip hash.
                at_tip = p_h >= tip_height
                healthy = at_tip and not bool(c_info.get("initialblockdownload", False))
                peer: dict[str, Any] = {"healthy": healthy, "height": p_h, "id": peer_id}
                if at_tip:
                    peer["hash_at_tip"] = str(crpc("getblockhash", tip_height))
                comp_peers.append(peer)
            except Exception:
                comp_peers.append({"healthy": False, "id": peer_id})
        return comp_peers

    @property
    def genesis_hash(self) -> str:
        if self._genesis_hash is None:
            self._genesis_hash = self.read_rpc("getblockhash", 0)
        return self._genesis_hash

    def _get_active_blockhash(self, height: int) -> str | None:
        if height < 0:
            return None
        if height not in self._active_hash_by_height:
            try:
                self._active_hash_by_height[height] = str(self.read_rpc("getblockhash", height))
            except RuntimeError as exc:
                msg = str(exc).lower()
                # D19-FIX-04 #6 / D20-FIX-09 #5 / D21-FIX-27(c): Only treat deterministic out-of-range height (-8)
                # as non-fatal None; reject transport/HTTP/timeout errors, bare '-8:' tokens, and '-80' collisions ->
                # _hdr_rpc_failed -> node_reachable=False!
                is_transport_err = any(tok in msg for tok in _RPC_TRANSPORT_ERR_TOKENS)
                has_rpc_minus8 = _RPC_MINUS8_RE.search(msg) is not None
                if is_transport_err or ("404" in msg and not has_rpc_minus8) or not ("block height out of range" in msg or has_rpc_minus8):
                    self._hdr_rpc_failed = True
                return None
        return self._active_hash_by_height[height]

    def _active_hashes_unchanged(self) -> bool:
        """Re-read every sampled height before closing the tip bracket, bypassing the cache."""
        try:
            return all(self.read_rpc("getblockhash", height) == expected
                       for height, expected in self._active_hash_by_height.items())
        except RuntimeError:
            self._hdr_rpc_failed = True
            return False

    def _get_header(self, blockhash: str) -> dict[str, Any]:
        if blockhash not in self._hdr_cache:
            self._hdr_cache[blockhash] = self.read_rpc("getblockheader", blockhash)
        return self._hdr_cache[blockhash]

    def _active_confirmed_height(
        self,
        blockhash: str,
        confirmations: int | None = None,
        *,
        allow_not_found: bool = False,
    ) -> tuple[int, int | None] | None:
        """Verify `blockhash` is on the reading node's active chain (`A-2`, `A-13`, `L-7`, `L4-22`). Returns `(height, mediantime_or_None)` or `None`."""
        if confirmations is not None and int(confirmations) <= 0:
            return None
        try:
            hdr = self._get_header(blockhash)
        except RuntimeError as exc:
            if not (allow_not_found and _is_rpc_not_found(exc)):
                self._hdr_rpc_failed = True
            return None
        if "confirmations" in hdr and int(hdr["confirmations"]) <= 0:
            return None
        h = int(hdr["height"])
        active_h = self._get_active_blockhash(h)
        if active_h != blockhash:
            return None
        raw_mt = hdr.get("mediantime")
        if isinstance(raw_mt, int) and not isinstance(raw_mt, bool) and raw_mt > 0:
            return h, raw_mt
        return h, None

    def _get_block_by_height(self, height: int) -> dict[str, Any]:
        if height in self._block_cache:
            self._block_cache.move_to_end(height)
            return self._block_cache[height]
        bh = self._get_active_blockhash(height)
        if bh is None:
            raise RuntimeError(f"No active block at height {height}")
        blk = self.read_rpc("getblock", bh, 2)
        if blk.get("hash") != bh:
            raise RuntimeError("Block hash changed during observation")
        self._block_cache[height] = blk
        while len(self._block_cache) > self._max_block_cache:
            self._block_cache.popitem(last=False)
        return blk

    def _get_raw_tx(
        self,
        txid: str,
        *,
        allow_mempool: bool = True,
        mempool_set: set[str] | None = None,
        raise_on_rpc_error: bool = False,
        absent_txids_out: set[str] | None = None,
    ) -> dict[str, Any] | None:
        """Fetch tx from reading node and verify active-chain confirmation or live mempool membership (`A-2`, `A-10`, `D18-B03`, `D19-DEC-2C`)."""
        cached = self._tx_cache.get(txid)
        if cached is not None and cached.get("blockhash"):
            if self._active_confirmed_height(cached["blockhash"], cached.get("confirmations")) is not None:
                return cached
            self._tx_cache.pop(txid, None)
        try:
            txd = self.read_rpc("getrawtransaction", txid, True)
        except RuntimeError as exc:
            if _is_rpc_not_found(exc):
                if absent_txids_out is not None and _is_hex64(txid):
                    absent_txids_out.add(txid)
            else:
                self._tx_rpc_failed = True
                if raise_on_rpc_error:
                    raise
            return None
        if not isinstance(txd, dict):
            return None
        if "blockhash" in txd:
            act = self._active_confirmed_height(txd["blockhash"], txd.get("confirmations"))
            if act is not None:
                self._tx_cache[txid] = txd
                return txd
            # Orphaned / reorged-out block! Only keep if it returned to the live mempool.
            if allow_mempool and mempool_set is not None and txid in mempool_set:
                cleaned = dict(txd)
                cleaned.pop("blockhash", None)
                cleaned.pop("confirmations", None)
                self._tx_cache[txid] = cleaned
                return cleaned
            if (absent_txids_out is not None and _is_hex64(txid)
                    and type(txd.get("confirmations")) is int and txd["confirmations"] < 0
                    and mempool_set is not None and txid not in mempool_set):
                absent_txids_out.add(txid)
            return None
        # Unconfirmed transaction
        if not allow_mempool:
            return None
        if mempool_set is not None and txid not in mempool_set:
            return None
        self._tx_cache[txid] = txd
        return txd

    def _find_spender_cold(
        self,
        txid: str,
        vout: int,
        created_height: int,
        tip_height: int,
        mempool_txs: dict[str, dict[str, Any]],
        *,
        mempool_set: set[str] | None = None,
        spend_txid_hint: str | None = None,
        max_spender_scan_blocks: int = 256,
        require_spender_tx: bool = False,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Discover the spending transaction of `(txid, vout)` strictly from the reading node.

        Returns `(spender_txd_or_None, absent_from_utxo)`:
          - `(None, False)`: `gettxout(..., True)` proved the output is currently UNSPENT (or provably unspendable `OP_RETURN`/missing vout).
          - `(spender, False)`: spender located via verified `spend_txid_hint`, live mempool (including late arrival recheck, `D17-H25`), or active confirmed blocks.
          - `(None, True)`: output is ABSENT from the UTXO set and no spender was found within the live mempool or active confirmed blocks (`A-1`, fail closed!).
        """
        # 1. Fast check: is it STILL unspent in the node's UTXO set + mempool? (A-13, D8-M2 strict fail-closed!)
        def _check_utxo_unspent(*, include_mempool: bool = True) -> bool:
            try:
                utxo_q = self.read_rpc("gettxout", txid, vout, include_mempool)
            except RuntimeError as exc:
                raise RuntimeError(f"RPC_GETTXOUT_UNAVAILABLE: {exc}") from exc
            if utxo_q is None:
                return False
            spk_obj = utxo_q.get("scriptPubKey") if isinstance(utxo_q, dict) else None
            spk_hex = spk_obj.get("hex") if isinstance(spk_obj, dict) else None
            confs = utxo_q.get("confirmations") if isinstance(utxo_q, dict) else None
            spk_valid = isinstance(spk_hex, str) and len(spk_hex) >= 2 and len(spk_hex) % 2 == 0
            if spk_valid:
                try:
                    bytes.fromhex(spk_hex)
                except ValueError:
                    spk_valid = False
            if (
                isinstance(utxo_q, dict)
                and spk_valid
                and isinstance(confs, int)
                and not isinstance(confs, bool)
                and confs >= 0
            ):
                return True
            # Malformed non-None gettxout response -> transient node error (CHAIN_UNHEALTHY, 0 closures!), NEVER absent_from_utxo!
            raise RuntimeError("RPC_GETTXOUT_MALFORMED")

        if _check_utxo_unspent(include_mempool=True):
            return None, False

        # 1b. L4-17: Never scan blocks or mark absent_from_utxo for provably unspendable OP_RETURN or non-existent vout!
        parent_tx = self._tx_cache.get(txid)
        if isinstance(parent_tx, dict):
            pvout = next((o for o in parent_tx.get("vout", []) if int(o.get("n", -1)) == vout), None)
            if pvout is None:
                return None, False
            pspk = pvout.get("scriptPubKey", {}).get("hex", "")
            if isinstance(pspk, str) and pspk.startswith("6a"):
                return None, False

        def _matches_vin(tx_obj: dict[str, Any]) -> bool:
            return any(
                vin.get("txid") == txid and int(vin.get("vout", -1)) == vout
                for vin in tx_obj.get("vin", [])
            )

        # 2. Check snapshot mempool first (mempool spend before mining!)
        for mtx in mempool_txs.values():
            if _matches_vin(mtx):
                return mtx, False

        # 2b. O(1) verified presenter spend_txid hint (active chain OR live mempool, M-6 / L4-15)
        if _is_hex64(spend_txid_hint):
            htx = self._get_raw_tx(
                spend_txid_hint, allow_mempool=True, mempool_set=set(mempool_txs.keys()), raise_on_rpc_error=True
            )
            if htx is not None and _matches_vin(htx):
                return htx, False

        # 2c. D17-H25 / L4-15 / D18-B10 / D19-FIX-04 #4: Live mempool recheck BEFORE scanning blocks or emitting absent_from_utxo=True!
        # Track mempool RBF/eviction races (RPC -5 while inspecting mempool spenders) so we NEVER emit false absent_from_utxo=True!
        live_recheck_used = False
        mempool_raced = False
        try:
            sp_res = self.read_rpc("gettxspendingprevout", [{"txid": txid, "vout": vout}])
            live_recheck_used = True
        except RuntimeError:
            sp_res = None
        if isinstance(sp_res, list):
            for entry in sp_res:
                stxid = entry.get("spendingtxid") if isinstance(entry, dict) else None
                if _is_hex64(stxid):
                    try:
                        stx = self.read_rpc("getrawtransaction", stxid, True)
                    except RuntimeError as exc:
                        if not _is_rpc_not_found(exc):
                            self._tx_rpc_failed = True
                            raise
                        # Mempool spender vanished mid-lookup (RBF replacement / eviction)!
                        mempool_raced = True
                        stx = None
                    if stx is None:
                        mempool_raced = True
                    elif isinstance(stx, dict) and _matches_vin(stx):
                        if "blockhash" not in stx:
                            mempool_txs[stxid] = stx
                            if mempool_set is not None:
                                mempool_set.add(stxid)
                            self._tx_cache[stxid] = stx
                            return stx, False
                        if self._active_confirmed_height(stx["blockhash"], stx.get("confirmations")) is not None:
                            self._tx_cache[stxid] = stx
                            return stx, False
        if not live_recheck_used:
            fresh_mids = list(self.read_rpc("getrawmempool"))
            fresh_mset = set(fresh_mids)
            if _is_hex64(spend_txid_hint) and spend_txid_hint in fresh_mset:
                fresh_mids = [spend_txid_hint] + [m for m in fresh_mids if m != spend_txid_hint]
            for mid in fresh_mids:
                if mid in mempool_txs:
                    continue
                mtx_live = self._get_raw_tx(mid, allow_mempool=True, mempool_set=fresh_mset, raise_on_rpc_error=True)
                if mtx_live is None:
                    mempool_raced = True
                    continue
                if "blockhash" not in mtx_live:
                    mempool_txs[mid] = mtx_live
                    if mempool_set is not None:
                        mempool_set.add(mid)
                if _matches_vin(mtx_live):
                    return mtx_live, False

        # For a continuation, also check previously observed spend bodies, always
        # revalidating their active-chain membership before using them.
        if require_spender_tx:
            for candidate in self._tx_cache.values():
                if candidate.get("blockhash") and _matches_vin(candidate):
                    if self._active_confirmed_height(candidate["blockhash"], candidate.get("confirmations")) is not None:
                        return candidate, False
        # 3. Scan active confirmed blocks from created_height..tip_height (bounded <= max_spender_scan_blocks, L4-17!)
        start_h = max(1, created_height)
        if tip_height >= start_h:
            scan_end = min(tip_height, start_h + max(1, int(max_spender_scan_blocks)) - 1)
            for h in range(start_h, scan_end + 1):
                blk = self._get_block_by_height(h)
                for btx in blk.get("tx", []):
                    if _matches_vin(btx):
                        btx_copy = dict(btx)
                        btx_copy["blockhash"] = blk["hash"]
                        btx_copy["confirmations"] = max(1, tip_height - h + 1)
                        self._tx_cache[btx["txid"]] = btx_copy
                        return btx_copy, False
            # A partial scan cannot establish which branch spent the seal.
            # Only simple revocations may rely on the final UTXO recheck.
            if require_spender_tx and scan_end < tip_height:
                raise RuntimeError(f"SPENDER_SCAN_LIMIT_EXCEEDED {txid}:{vout}")
        # 4. D18-B10 & D19-FIX-04 #4: Final gettxout re-check (both include_mempool=True AND include_mempool=False)
        # before emitting absent_from_utxo=True! If the UTXO is still present in confirmed chainstate
        # (include_mempool=False -> non-None) or a mempool RBF race occurred, fail closed with retryable
        # CHAIN_UNHEALTHY (node_reachable=False), NEVER emitting false absent_from_utxo=True!
        if _check_utxo_unspent(include_mempool=True):
            return None, False
        if mempool_raced or _check_utxo_unspent(include_mempool=False):
            raise RuntimeError("MEMPOOL_RBF_RACE: output still confirmed or mempool spender raced")
        return None, True

    def _txd_to_view(
        self,
        txd: dict[str, Any],
        mempool_set: set[str],
        spent_map: dict[tuple[str, int], str],
        absent_outpoints: set[tuple[str, int]],
        *,
        known_txids: set[str] | None = None,
        known_txs: dict[str, dict[str, Any]] | None = None,
        funding_prevouts_out: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        txid = txd["txid"]
        conf_h: int | None = None
        block_time: int | None = None
        block_hash: str | None = None
        if "blockhash" in txd:
            act = self._active_confirmed_height(txd["blockhash"], txd.get("confirmations"))
            if act is not None:
                conf_h, block_time = act
                block_hash = txd["blockhash"]
        inputs_v: list[dict[str, Any]] = []
        for vin in txd.get("vin", []):
            if "txid" in vin:
                prev_txid = vin["txid"]
                prev_vout = int(vin["vout"])
                wit_list = list(vin.get("txinwitness", []))
                inp_ent: dict[str, Any] = {
                    "prev_txid": prev_txid,
                    "prev_vout": prev_vout,
                    "script_sig_hex": vin.get("scriptSig", {}).get("hex", ""),
                    "witness": wit_list,
                }
                if "sequence" in vin:
                    inp_ent["sequence"] = int(vin["sequence"])
                # D19-FIX-04 #5: Verify (prev_txid, str(prev_vout)) actually exists in known_txs["outputs"] before skipping resolution!
                if known_txs is not None:
                    prev_known_tx = known_txs.get(prev_txid)
                    prev_out_present = (
                        isinstance(prev_known_tx, dict)
                        and isinstance(prev_known_tx.get("outputs"), dict)
                        and str(prev_vout) in prev_known_tx["outputs"]
                    )
                else:
                    prev_out_present = known_txids is not None and prev_txid in known_txids
                if wit_list and not prev_out_present:
                    ptx_prev = self._get_raw_tx(prev_txid, allow_mempool=True, mempool_set=mempool_set)
                    if isinstance(ptx_prev, dict):
                        pout_prev = next(
                            (o for o in ptx_prev.get("vout", []) if int(o.get("n", -1)) == prev_vout),
                            None,
                        )
                        pspk_prev = pout_prev.get("scriptPubKey", {}).get("hex") if isinstance(pout_prev, dict) else None
                        # Do not bypass max_log_chain_hops by materializing unwalked 0x14 vout-1 chain predecessors as funding stubs
                        prev_op_h = _extract_slnk_opreturn_hex(ptx_prev.get("vout", []))
                        is_unwalked_0x14_pred = False
                        if prev_vout == 1 and prev_op_h is not None:
                            try:
                                is_unwalked_0x14_pred = sl.decode_opreturn(bytes.fromhex(prev_op_h)).get("action") == "0x14"
                            except ValueError:
                                is_unwalked_0x14_pred = False
                        if funding_prevouts_out is not None and not is_unwalked_0x14_pred:
                            stub = funding_prevouts_out.get(prev_txid)
                            if stub is None:
                                stub = {"in_mempool": prev_txid in mempool_set, "outputs": {}}
                                ptx_ver = ptx_prev.get("version")
                                if isinstance(ptx_ver, int) and not isinstance(ptx_ver, bool):
                                    stub["version"] = int(ptx_ver)
                                if "blockhash" in ptx_prev:
                                    pact = self._active_confirmed_height(ptx_prev["blockhash"], ptx_prev.get("confirmations"))
                                    if pact is not None:
                                        stub["confirmed_height"] = pact[0]
                                        stub["block_hash"] = ptx_prev["blockhash"]
                                        if pact[1] is not None:
                                            stub["block_time"] = pact[1]
                                funding_prevouts_out[prev_txid] = stub
                            # D19-FIX-04 #5: Populate ALL outputs of ptx_prev on the funding stub so later change spends in pre_effect_recheck never miss their prevout!
                            for po in ptx_prev.get("vout", []):
                                po_n = po.get("n")
                                po_spk = po.get("scriptPubKey", {}).get("hex") if isinstance(po, dict) else None
                                if isinstance(po_n, int) and not isinstance(po_n, bool) and isinstance(po_spk, str) and po_spk:
                                    p_ent: dict[str, Any] = {"script_pubkey_hex": po_spk}
                                    try:
                                        po_sat = _vout_value_sat(po)
                                    except ValueError:
                                        # H-S6-14: an inexact amount fails the observation closed.
                                        po_sat = None
                                        self._tx_rpc_failed = True
                                    if po_sat is not None:
                                        p_ent["value_sat"] = po_sat
                                    stub["outputs"].setdefault(str(po_n), p_ent)
                        elif isinstance(pspk_prev, str) and pspk_prev:
                            inp_ent["prevout_script_pubkey_hex"] = pspk_prev
                inputs_v.append(inp_ent)
        outputs_v: dict[str, Any] = {}
        for vout in txd.get("vout", []):
            n = int(vout["n"])
            spk_hex = vout["scriptPubKey"]["hex"]
            o_ent: dict[str, Any] = {"script_pubkey_hex": spk_hex}
            try:
                v_sat = _vout_value_sat(vout)
            except ValueError:
                # H-S6-14: NaN, infinite, sub-satoshi or out-of-range amounts fail the observation closed.
                v_sat = None
                self._tx_rpc_failed = True
            if v_sat is not None:
                o_ent["value_sat"] = v_sat
            if (txid, n) in spent_map:
                o_ent["spent_by_txid"] = spent_map[(txid, n)]
            elif (txid, n) in absent_outpoints:
                o_ent["absent_from_utxo"] = True
            outputs_v[str(n)] = o_ent
        obj: dict[str, Any] = {
            "in_mempool": txid in mempool_set,
            "inputs": inputs_v,
            "outputs": outputs_v,
        }
        if conf_h is not None:
            obj["confirmed_height"] = conf_h
        raw_ver = txd.get("version")
        if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
            obj["version"] = raw_ver
        if block_hash is not None:
            obj["block_hash"] = block_hash
        if block_time is not None:
            obj["block_time"] = block_time
        oprets = _chainview_opreturns(txd.get("vout", []))
        if oprets:
            obj["opreturns"] = oprets
        opret_hex = _extract_slnk_opreturn_hex(txd.get("vout", []))
        if opret_hex is not None:
            obj["opreturn_hex"] = opret_hex
        return obj

    def _discover_mempool_name_updates(
        self,
        name: str,
        last_confirmed: dict[str, Any],
        policies_by_spk: dict[str, dict[str, Any]],
        mempool_txs: dict[str, dict[str, Any]],
        collected_txs: dict[str, dict[str, Any]] | None = None,
        *,
        missing_mempool_txs: bool = False,
        max_chain_depth: int = 25,
    ) -> list[dict[str, Any]]:
        """Scan live mempool for unconfirmed `OP_NAME_UPDATE`s chained from `last_confirmed` (`A-5`, `R2-A-03`, `L4-16`, `D17-B15`).

        Follows chained mempool descendants `M1 -> M2 -> ...` via iterative BFS (up to `max_chain_depth`),
        recovers P2WPKH / P2WSH `multisig` & `branch` `OwnerScriptPolicy` from `wit[-1]`, and surfaces
        unparseable name outputs, unfetchable spends, or truncated chains as fail-closed
        `{"unparseable": True}` entries so `Tier1Verifier` refuses `NAME_HISTORY_UNAVAILABLE`.
        """
        root_txid = last_confirmed.get("txid")
        root_vout = last_confirmed.get("vout")
        if not root_txid or root_vout is None:
            return []
        out_list: list[dict[str, Any]] = []
        queue: list[tuple[dict[str, Any], int]] = [(last_confirmed, 0)]
        visited_parent_ops: set[tuple[str, int]] = set()
        found_root_spender = False

        while queue:
            parent_rec, depth = queue.pop(0)
            p_txid = parent_rec.get("txid")
            p_vout = parent_rec.get("vout")
            if not isinstance(p_txid, str) or not isinstance(p_vout, int):
                continue
            if (p_txid, p_vout) in visited_parent_ops:
                continue
            visited_parent_ops.add((p_txid, p_vout))

            found_child_for_parent = False
            for mtx in mempool_txs.values():
                spent_vin = next(
                    (v for v in mtx.get("vin", []) if v.get("txid") == p_txid and int(v.get("vout", -1)) == p_vout),
                    None,
                )
                if spent_vin is None:
                    continue
                if depth >= max_chain_depth:
                    out_list.append({"txid": mtx["txid"], "unparseable": True})
                    continue
                found_child_for_parent = True
                if depth == 0:
                    found_root_spender = True
                # Derive witness_policy (P2WPKH or P2WSH multisig/branch, M-6 / D17-B15 / D20-DEC-5 / D20-FIX-09 #4) if parent had unknown_unspent_spk
                wit_pol = parent_rec.get("owner_policy")
                wit = spent_vin.get("txinwitness", [])
                parent_spk_hex: str | None = None
                if isinstance(wit_pol, dict) and wit_pol.get("kind") == "unknown_unspent_spk" and isinstance(wit_pol.get("spk_hex"), str):
                    parent_spk_hex = wit_pol["spk_hex"]
                    is_p_p2wpkh = _is_p2wpkh_hex(parent_spk_hex)
                    is_p_p2wsh = _is_p2wsh_hex(parent_spk_hex)
                    resolved_pol: dict[str, Any] | None = None
                    if is_p_p2wpkh and isinstance(wit, list) and len(wit) == 2 and isinstance(wit[1], str) and len(wit[1]) == 66 and sl.is_valid_compressed_pubkey(wit[1]):
                        cand = {"kind": "key", "pk": wit[1]}
                        cand_spk_hex = sl.compile_script_policy(cand)[0].hex()
                        if cand_spk_hex == parent_spk_hex:
                            resolved_pol = cand
                            policies_by_spk.setdefault(cand_spk_hex, cand)
                    elif is_p_p2wsh and isinstance(wit, list) and len(wit) >= 1 and isinstance(wit[-1], str):
                        try:
                            cand_pol = sl.parse_p2wsh_owner_policy(bytes.fromhex(wit[-1]))
                            if isinstance(cand_pol, dict):
                                cand_pol_spk = sl.compile_script_policy(cand_pol)[0].hex()
                                if cand_pol_spk == parent_spk_hex:
                                    resolved_pol = cand_pol
                                    policies_by_spk.setdefault(cand_pol_spk, cand_pol)
                        except ValueError:
                            pass
                    if resolved_pol is not None:
                        wit_pol = resolved_pol
                        parent_rec["owner_policy"] = resolved_pol
                    elif (not is_p_p2wpkh and not is_p_p2wsh) or (isinstance(wit, list) and len(wit) >= 1):
                        # D20-FIX-09 #4: Spent non-SealLink P2WSH (e.g. P2WSH(OP_TRUE)) or non-SegWit MUST be unsupported_script!
                        wit_pol = {"kind": "unsupported_script", "spk_hex": parent_spk_hex}
                        parent_rec["owner_policy"] = wit_pol
                elif isinstance(wit_pol, dict) and wit_pol.get("kind") in ("key", "multisig", "branch"):
                    try:
                        parent_spk_hex = sl.compile_script_policy(wit_pol)[0].hex()
                    except (ValueError, KeyError, TypeError):
                        parent_spk_hex = None

                parsed_any_for_name = False
                saw_unparseable_name_out = False
                name_b_exp = name.encode("utf-8")
                for vo in mtx.get("vout", []):
                    m_spk_hex = vo.get("scriptPubKey", {}).get("hex", "")
                    if not m_spk_hex:
                        continue
                    try:
                        m_spk_b = bytes.fromhex(m_spk_hex)
                    except ValueError:
                        continue
                    # H-4 / R12-M2 / D20-FIX-17: Skip witness programs & bare multisig using exact Namecoin CNameScript parser!
                    if sl.is_witness_program_script(m_spk_b):
                        continue
                    parsed_m = sl.parse_name_output_raw(m_spk_b)
                    if parsed_m is None:
                        continue
                    if parsed_m.get("op") != "NAME_UPDATE" or parsed_m.get("name_bytes") != name_b_exp:
                        continue
                    parsed_any_for_name = True
                    t_spk_hex = parsed_m["trailing_script_pubkey"]
                    if not _is_sw_v0_hex(t_spk_hex):
                        m_owner_pol: dict[str, Any] = {"kind": "unsupported_script", "spk_hex": t_spk_hex}
                    else:
                        # NB-S2-01: only an OwnerScriptPolicy template may own a name.
                        m_owner_pol = _owner_policy(policies_by_spk.get(t_spk_hex)) or {"kind": "unknown_unspent_spk", "spk_hex": t_spk_hex}
                    mu: dict[str, Any] = {
                        "op": "NAME_UPDATE",
                        "output_script_hex": m_spk_hex,
                        "owner_policy": m_owner_pol,
                        "prev_input": {
                            "sighash_bytes": _extract_sighash_bytes(wit, prevout_spk_hex=parent_spk_hex),
                            "txid": p_txid,
                            "vout": p_vout,
                            "witness_policy": wit_pol,
                        },
                        "txid": mtx["txid"],
                        "vout": int(vo["n"]),
                    }
                    raw_mver = mtx.get("version")
                    if isinstance(raw_mver, int) and not isinstance(raw_mver, bool):
                        mu["version"] = raw_mver
                    oprets = _chainview_opreturns(mtx.get("vout", []))
                    if oprets:
                        mu["opreturns"] = oprets
                    opret_hex = _extract_slnk_opreturn_hex(mtx.get("vout", []))
                    if opret_hex is not None:
                        mu["opreturn_hex"] = opret_hex
                    out_list.append(mu)
                    if collected_txs is not None:
                        collected_txs[mtx["txid"]] = mtx
                    queue.append((mu, depth + 1))
                if saw_unparseable_name_out or not parsed_any_for_name:
                    out_list.append({"txid": mtx["txid"], "unparseable": True})

            # R2-A-03: If any mempool tx failed to fetch AND this frontier outpoint is no longer unspent in UTXO+mempool, fail closed!
            if missing_mempool_txs and not found_child_for_parent:
                try:
                    u_chk = self.read_rpc("gettxout", p_txid, p_vout, True)
                except RuntimeError:
                    u_chk = None
                if not (isinstance(u_chk, dict) and isinstance(u_chk.get("scriptPubKey"), dict)):
                    out_list.append({"txid": p_txid, "unparseable": True})
        return out_list

    def _discover_name_lineages(
        self,
        name: str,
        policies_by_spk: dict[str, dict[str, Any]],
        collected_txs: dict[str, dict[str, Any]],
        mempool_txs: dict[str, dict[str, Any]],
        *,
        missing_mempool_txs: bool = False,
    ) -> list[dict[str, Any]]:
        """Discover ALL historical registration lineages for `name` via `name_history` (`A-4`, `A-5`, `R2-A-01`, `R2-A-02`).

        - R2-A-01: Distinguishes legitimate `name not found` from transient/malformed `name_history` RPC errors
          (failing closed with `history_truncated = True` on RPC errors so hidden `0x10` cancels cannot be skipped).
        - R2-A-02: Scopes `history_truncated` per registration lineage so a corrupt newer registration never
          taints an unrelated clean historical registration of an expired name.
        """
        try:
            raw_hist = self.read_rpc("name_history", name)
        except RuntimeError as exc:
            msg = str(exc).lower()
            if (
                ("name not found" in msg or "name never existed" in msg)
                and "method not found" not in msg
                and "not enabled" not in msg
                and "403" not in msg
                and "forbidden" not in msg
            ):
                return []
            # R2-A-01 / D8-M2 / R12-L3: Transient/RPC failure, -1 -namehistory disabled, HTTP 403, or -32601 MUST fail closed!
            return [{
                "first_error_height": 0,
                "history_truncated": True,
                "registration": {"txid": "0" * 64, "vout": 0},
                "updates": [],
            }]
        if not isinstance(raw_hist, list):
            return [{
                "first_error_height": 0,
                "history_truncated": True,
                "registration": {"txid": "0" * 64, "vout": 0},
                "updates": [],
            }]
        if not raw_hist:
            return []

        mempool_set = set(mempool_txs.keys())
        # R2-A-02 / P0-4: Track parse/fetch errors & first_error_height per registration lineage!
        raw_lineages: list[list[tuple[int, int, dict[str, Any], int, dict[str, Any]]]] = []
        lin_truncated: list[bool] = []
        lin_first_err: list[int | None] = []
        pre_lineage_error = False
        pre_lineage_err_h: int | None = None

        def _min_h(cur: int | None, cand: int) -> int:
            eff = max(0, cand) if cand < 10**12 else 0
            return eff if cur is None else min(cur, eff)

        # Sort raw_hist deterministically by (height if int else tip+1, original idx) while keeping unparseables in place
        indexed_items = list(enumerate(raw_hist))
        enriched: list[tuple[int, int, int | None, dict[str, Any] | None, int, dict[str, Any] | None, bool, bool]] = []
        for idx, item in indexed_items:
            if not isinstance(item, dict):
                enriched.append((10**12, idx, None, None, 0, None, True, False))
                continue
            txid = item.get("txid")
            vout_n = item.get("vout")
            raw_h = item.get("height")
            hint_h = int(raw_h) if isinstance(raw_h, int) and not isinstance(raw_h, bool) else 10**12
            if not isinstance(txid, str) or not isinstance(vout_n, int):
                enriched.append((hint_h, idx, None, None, 0, None, True, False))
                continue
            txd = self._get_raw_tx(txid, allow_mempool=True, mempool_set=mempool_set)
            if txd is None:
                enriched.append((hint_h, idx, None, None, 0, None, True, False))
                continue
            if "blockhash" not in txd:
                if txid in mempool_txs:
                    continue
                enriched.append((hint_h, idx, None, None, 0, None, True, False))
                continue
            act = self._active_confirmed_height(txd["blockhash"], txd.get("confirmations"))
            if act is None:
                enriched.append((hint_h, idx, None, None, 0, None, True, False))
                continue
            h_conf, b_time = act
            collected_txs[txid] = txd
            out_obj = next((o for o in txd.get("vout", []) if int(o["n"]) == vout_n), None)
            if out_obj is None:
                enriched.append((h_conf, idx, b_time, None, 0, None, True, False))
                continue
            spk_hex = out_obj.get("scriptPubKey", {}).get("hex", "")
            is_firstupdate_prefix = False
            try:
                spk_b = bytes.fromhex(spk_hex)
                is_firstupdate_prefix = spk_b.startswith(b"\x52")
                # D20-DEC-5 / D20-FIX-09 #4: Binary-safe parse separates consensus-valid legacy/non-UTF-8
                # name outputs (owner_policy={"kind": "unsupported_script", "spk_hex": ...}, history_truncated=False) from
                # genuine RPC/corrupt history truncation!
                parsed = sl.parse_name_output_raw(spk_b)
            except ValueError:
                parsed = None
            if (
                parsed is None
                or parsed.get("op") not in ("NAME_FIRSTUPDATE", "NAME_UPDATE")
                or parsed.get("name_bytes") != name.encode("utf-8")
            ):
                enriched.append((h_conf, idx, b_time, txd, vout_n, None, True, is_firstupdate_prefix))
                continue
            enriched.append((h_conf, idx, b_time, txd, vout_n, parsed, False, False))
        enriched.sort(key=lambda t: (t[0], t[1]))

        for h_conf, _idx, b_time, txd, vout_n, parsed, is_err, is_fu_err in enriched:
            if is_err or txd is None or parsed is None:
                if is_fu_err and txd is not None:
                    # A non-SegWit (e.g. P2PKH) OP_NAME_FIRSTUPDATE starts a NEW truncated lineage, never poisoning an expired prior lineage!
                    raw_lineages.append([])
                    lin_truncated.append(True)
                    lin_first_err.append(_min_h(None, h_conf))
                elif raw_lineages:
                    lin_truncated[-1] = True
                    lin_first_err[-1] = _min_h(lin_first_err[-1], h_conf)
                else:
                    pre_lineage_error = True
                    pre_lineage_err_h = _min_h(pre_lineage_err_h, h_conf)
                continue
            if parsed["op"] == "NAME_FIRSTUPDATE":
                raw_lineages.append([(h_conf, b_time, txd, vout_n, parsed)])
                has_pre = pre_lineage_error and len(raw_lineages) == 1
                lin_truncated.append(has_pre)
                lin_first_err.append(pre_lineage_err_h if has_pre else None)
            elif parsed["op"] == "NAME_UPDATE" and raw_lineages:
                in_ops = {(v.get("txid"), int(v.get("vout", -1))) for v in txd.get("vin", []) if "txid" in v}
                attached = False
                for l_idx in range(len(raw_lineages) - 1, -1, -1):
                    lin = raw_lineages[l_idx]
                    if not lin:
                        continue
                    last_txid, last_vout = lin[-1][2]["txid"], lin[-1][3]
                    if (last_txid, last_vout) in in_ops:
                        lin.append((h_conf, b_time, txd, vout_n, parsed))
                        attached = True
                        break
                if not attached:
                    lin_truncated[-1] = True
                    lin_first_err[-1] = _min_h(lin_first_err[-1], h_conf)
                    if raw_lineages[-1]:
                        raw_lineages[-1].append((h_conf, b_time, txd, vout_n, parsed))
            else:
                if raw_lineages:
                    lin_truncated[-1] = True
                    lin_first_err[-1] = _min_h(lin_first_err[-1], h_conf)
                else:
                    pre_lineage_error = True
                    pre_lineage_err_h = _min_h(pre_lineage_err_h, h_conf)

        lineages_out: list[dict[str, Any]] = []
        for l_idx, lin in enumerate(raw_lineages):
            derived_pols: dict[int, dict[str, Any]] = {}
            for pos in range(len(lin) - 1):
                _h0, _bt0, prev_txd, prev_vout, prev_parsed = lin[pos]
                _h1, _bt1, next_txd, _nv, _np = lin[pos + 1]
                t_spk_hex = prev_parsed["trailing_script_pubkey"]
                if not _is_sw_v0_hex(t_spk_hex):
                    derived_pols[pos] = {"kind": "unsupported_script", "spk_hex": t_spk_hex}
                    continue
                spent_vin = next(
                    (v for v in next_txd.get("vin", []) if v.get("txid") == prev_txd["txid"] and int(v.get("vout", -1)) == prev_vout),
                    None,
                )
                if spent_vin:
                    wit = spent_vin.get("txinwitness", [])
                    is_p2wpkh_p = _is_p2wpkh_hex(t_spk_hex)
                    is_p2wsh_p = _is_p2wsh_hex(t_spk_hex)
                    resolved_p: dict[str, Any] | None = None
                    if is_p2wpkh_p and isinstance(wit, list) and len(wit) == 2 and isinstance(wit[1], str) and len(wit[1]) == 66 and sl.is_valid_compressed_pubkey(wit[1]):
                        cand = {"kind": "key", "pk": wit[1]}
                        if sl.compile_script_policy(cand)[0].hex() == t_spk_hex:
                            resolved_p = cand
                            policies_by_spk.setdefault(t_spk_hex, cand)
                    elif is_p2wsh_p and isinstance(wit, list) and len(wit) >= 1 and isinstance(wit[-1], str):
                        try:
                            cand_pol = sl.parse_p2wsh_owner_policy(bytes.fromhex(wit[-1]))
                            if isinstance(cand_pol, dict) and sl.compile_script_policy(cand_pol)[0].hex() == t_spk_hex:
                                resolved_p = cand_pol
                                policies_by_spk.setdefault(t_spk_hex, cand_pol)
                        except ValueError:
                            pass
                    if resolved_p is not None:
                        derived_pols[pos] = resolved_p
                    elif isinstance(wit, list) and len(wit) >= 1:
                        # D20-DEC-5 / D20-FIX-09 #4: Spent non-SealLink P2WSH (e.g. P2WSH(OP_TRUE)) MUST be unsupported_script!
                        derived_pols[pos] = {"kind": "unsupported_script", "spk_hex": t_spk_hex}

            updates_v: list[dict[str, Any]] = []
            for pos, (h_conf, b_time, txd, vout_n, parsed) in enumerate(lin):
                out_spk_hex = next(o["scriptPubKey"]["hex"] for o in txd["vout"] if int(o["n"]) == vout_n)
                t_spk_hex = parsed["trailing_script_pubkey"]
                is_sw_v0_u = _is_sw_v0_hex(t_spk_hex)
                if not is_sw_v0_u:
                    # SPEC-02 §3.2: keep the observed trailing script, even an empty one.
                    owner_pol: dict[str, Any] = {"kind": "unsupported_script", "spk_hex": t_spk_hex}
                else:
                    # NB-S2-01: a harvested single_use_1_of_2 or guardian_slot_pending template never owns a name.
                    owner_pol = derived_pols.get(pos) or _owner_policy(policies_by_spk.get(t_spk_hex)) or {"kind": "unknown_unspent_spk", "spk_hex": t_spk_hex}
                u_obj: dict[str, Any] = {
                    "confirmed_height": h_conf,
                    "op": parsed["op"],
                    "output_script_hex": out_spk_hex,
                    "owner_policy": owner_pol,
                    "txid": txd["txid"],
                    "vout": vout_n,
                }
                if isinstance(txd.get("blockhash"), str):
                    u_obj["block_hash"] = txd["blockhash"]
                if pos == 0:
                    # H-11 + D24-FIX-09 (F-13): Check whether OP_NAME_FIRSTUPDATE spent its matching SegWit NAME_NEW
                    # (hash20 == HASH160(rand || name)) with matching trailing_script_pubkey and SIGHASH_ALL (0x01)!
                    fu_self = False
                    exp_h20_fu = (
                        sl.hash160(parsed["rand_bytes"] + parsed["name_bytes"]).hex()
                        if parsed.get("op") == "NAME_FIRSTUPDATE"
                        else None
                    )
                    for vin_f in txd.get("vin", []):
                        pt_id = vin_f.get("txid")
                        pt_v = vin_f.get("vout")
                        if not isinstance(pt_id, str) or not isinstance(pt_v, int):
                            continue
                        if vin_f.get("scriptSig", {}).get("hex", "") != "":
                            continue
                        ptx_f = collected_txs.get(pt_id) or self._get_raw_tx(pt_id, allow_mempool=False)
                        if ptx_f is None:
                            continue
                        pout_f = next((o for o in ptx_f.get("vout", []) if int(o["n"]) == pt_v), None)
                        if pout_f is None:
                            continue
                        pspk_h = pout_f.get("scriptPubKey", {}).get("hex", "")
                        try:
                            pspk_b = bytes.fromhex(pspk_h)
                        except ValueError:
                            continue
                        p_new = sl.parse_name_output_raw(pspk_b)
                        if (
                            p_new is not None
                            and p_new.get("op") == "NAME_NEW"
                            and exp_h20_fu is not None
                            and p_new.get("hash20") == exp_h20_fu
                            and p_new.get("trailing_script_pubkey") == t_spk_hex
                            and is_sw_v0_u
                        ):
                            wit_f = vin_f.get("txinwitness", [])
                            sh_f = _extract_sighash_bytes(wit_f, prevout_spk_hex=t_spk_hex)
                            if sh_f and all(b == 0x01 for b in sh_f):
                                fu_self = True
                            # D21-FIX-13 (R20-6 B-07): Derive concrete owner_policy directly from self-funded NAME_NEW witness
                            # so unspent self-funded OP_NAME_FIRSTUPDATE NEVER emits unknown_unspent_spk!
                            if isinstance(u_obj.get("owner_policy"), dict) and u_obj["owner_policy"].get("kind") == "unknown_unspent_spk":
                                resolved_fu: dict[str, Any] | None = None
                                if (
                                    _is_p2wpkh_hex(t_spk_hex)
                                    and isinstance(wit_f, list)
                                    and len(wit_f) == 2
                                    and isinstance(wit_f[1], str)
                                    and len(wit_f[1]) == 66
                                    and sl.is_valid_compressed_pubkey(wit_f[1])
                                ):
                                    cand_fu = {"kind": "key", "pk": wit_f[1]}
                                    if sl.compile_script_policy(cand_fu)[0].hex() == t_spk_hex:
                                        resolved_fu = cand_fu
                                elif _is_p2wsh_hex(t_spk_hex) and isinstance(wit_f, list) and bool(wit_f) and isinstance(wit_f[-1], str):
                                    try:
                                        cand_fu_w = sl.parse_p2wsh_owner_policy(bytes.fromhex(wit_f[-1]))
                                        if isinstance(cand_fu_w, dict) and sl.compile_script_policy(cand_fu_w)[0].hex() == t_spk_hex:
                                            resolved_fu = cand_fu_w
                                    except ValueError:
                                        pass
                                if resolved_fu is not None:
                                    u_obj["owner_policy"] = resolved_fu
                                    policies_by_spk.setdefault(t_spk_hex, resolved_fu)
                                elif _is_p2wsh_hex(t_spk_hex) and isinstance(wit_f, list) and bool(wit_f):
                                    u_obj["owner_policy"] = {"kind": "unsupported_script", "spk_hex": t_spk_hex}
                            # D26-FIX-11 (H-S2-13): Attach prev_input pointing to spent OP_NAME_NEW outpoint on self-funded NAME_FIRSTUPDATE updates[0]
                            # so 0x0b KEY_COMPROMISE_BREAK on updates[0] reconstructs exact name_input instead of cyclic u["txid"]!
                            if fu_self:
                                u_obj["prev_input"] = {
                                    "sighash_bytes": sh_f,
                                    "txid": pt_id,
                                    "vout": pt_v,
                                    "witness_policy": u_obj["owner_policy"],
                                }
                            break
                    u_obj["firstupdate_self_funded"] = fu_self
                raw_uver = txd.get("version")
                if isinstance(raw_uver, int) and not isinstance(raw_uver, bool):
                    u_obj["version"] = raw_uver
                if b_time is not None:
                    u_obj["block_time"] = b_time
                if updates_v:
                    prev_u = updates_v[-1]
                    prev_t_spk_hex = lin[pos - 1][4]["trailing_script_pubkey"]
                    spent_vin = next(
                        (v for v in txd.get("vin", []) if v.get("txid") == prev_u["txid"] and int(v.get("vout", -1)) == prev_u["vout"]),
                        None,
                    )
                    if spent_vin is not None:
                        u_obj["prev_input"] = {
                            "sighash_bytes": _extract_sighash_bytes(spent_vin.get("txinwitness", []), prevout_spk_hex=prev_t_spk_hex),
                            "txid": prev_u["txid"],
                            "vout": prev_u["vout"],
                            "witness_policy": prev_u["owner_policy"],
                        }
                oprets = _chainview_opreturns(txd.get("vout", []))
                if oprets:
                    u_obj["opreturns"] = oprets
                opret_hex = _extract_slnk_opreturn_hex(txd.get("vout", []))
                if opret_hex is not None:
                    u_obj["opreturn_hex"] = opret_hex
                updates_v.append(u_obj)

            if updates_v:
                mem_updates = self._discover_mempool_name_updates(
                    name,
                    updates_v[-1],
                    policies_by_spk,
                    mempool_txs,
                    collected_txs,
                    missing_mempool_txs=missing_mempool_txs,
                )
                lin_rec: dict[str, Any] = {
                    "registration": {"txid": updates_v[0]["txid"], "vout": updates_v[0]["vout"]},
                    "updates": updates_v,
                }
                if mem_updates:
                    lin_rec["mempool_updates"] = mem_updates
                if lin_truncated[l_idx]:
                    lin_rec["history_truncated"] = True
                    lin_rec["first_error_height"] = lin_first_err[l_idx] if lin_first_err[l_idx] is not None else 0
                lineages_out.append(lin_rec)
            elif lin_truncated[l_idx]:
                lineages_out.append({
                    "first_error_height": lin_first_err[l_idx] if lin_first_err[l_idx] is not None else 0,
                    "history_truncated": True,
                    "registration": {"txid": "0" * 64, "vout": 0},
                    "updates": [],
                })

        if not lineages_out and pre_lineage_error:
            first_it = raw_hist[0] if isinstance(raw_hist[0], dict) else {}
            raw_ftx = first_it.get("txid")
            raw_fv = first_it.get("vout", 0)
            safe_ftx = raw_ftx if _is_hex64(raw_ftx) else ("0" * 64)
            safe_fv = int(raw_fv) if _is_uint32(raw_fv) else 0
            lineages_out.append({
                "first_error_height": pre_lineage_err_h if pre_lineage_err_h is not None else 0,
                "history_truncated": True,
                "registration": {"txid": safe_ftx, "vout": safe_fv},
                "updates": [],
            })
        return lineages_out

    def _continuation_vouts_for_spender(
        self,
        spender: dict[str, Any],
        continuation_vouts_by_frame: dict[tuple[str, str], set[int]],
        policies_by_spk: dict[str, dict[str, Any]],
        *,
        spends_state_seal: bool = False,
    ) -> list[int]:
        """Derive continuation outputs strictly from the spender's SLNK frame + verified record vout
        fields (pending_vout, active_vout, next_roster_vout, new_vacant_vout, next_status_vout,
        next_recovery_vout, fixed 0x0e vout 0) or known-seal-policy matches (D20-FIX-09 #7).

        Known-seal-policy matches count only when the spender carries a state-continuation frame or
        `spends_state_seal` says it spends a declared state-carrying seal (NB-S6-03).
        """
        vouts = spender.get("vout", [])
        out_by_n = {int(o["n"]): o.get("scriptPubKey", {}).get("hex", "") for o in vouts}
        selected: set[int] = set()

        dec: dict[str, Any] | None = None
        opret_hex = _extract_slnk_opreturn_hex(vouts)
        if opret_hex is not None:
            try:
                dec = sl.decode_opreturn(bytes.fromhex(opret_hex))
            except ValueError:
                dec = None
            if dec is not None:
                selected |= continuation_vouts_by_frame.get((dec["action"], dec["commitment"]), set())
                if dec["action"] == "0x0e":
                    selected.add(0)
                elif dec["action"] == "0x14" and 1 in out_by_n and out_by_n[1] != sl.P2A_SCRIPTPUBKEY.hex():
                    # BLK-2 / D14-B12: Non-terminal or handover 0x14 checkpoint places continuation at vout=1 (reject P2A EOL sentinel as continuation)!
                    selected.add(1)

        # D19-FIX-04 #2 / D20-FIX-09 #7: Follow outputs whose on-chain scriptPubKey matches a known seal ScriptPolicy
        # (covering guardian vacant_seal frameless returns WITHOUT chasing arbitrary wallet change outputs!).
        # NB-S6-03: only inside a state continuation; change after a simple seal spend is never walked.
        p2a_hex = sl.P2A_SCRIPTPUBKEY.hex()
        state_frame = isinstance(dec, dict) and dec.get("action") in _STATE_CONTINUATION_ACTIONS
        if spends_state_seal or state_frame:
            for n, spk_hex in out_by_n.items():
                if spk_hex != p2a_hex and spk_hex in policies_by_spk:
                    selected.add(n)

        def _is_non_continuation_spk(h: str) -> bool:
            if h.startswith("6a") or h == p2a_hex:
                return True
            try:
                b = bytes.fromhex(h)
            except ValueError:
                return False
            return sl.is_name_op_script(b)

        return [
            n
            for n in sorted(selected)
            if n in out_by_n and not _is_non_continuation_spk(out_by_n[n])
        ]

    def build_chain_view(
        self,
        *,
        wire_objects: list[Any] | None = None,
        extra_names: list[str] | None = None,
        extra_outpoints: list[tuple[str, int]] | None = None,
        extra_txids: list[str] | None = None,
        extra_block_hashes: list[str] | None = None,
        extra_block_heights: list[int] | set[int] | None = None,
        extra_policies: list[dict[str, Any]] | None = None,
        extra_spend_hints: dict[tuple[str, int], str] | None = None,
        manifests: dict[str, Any] | None = None,
        max_spend_hops: int = 257,
        max_log_chain_hops: int = 4096,
        max_mempool_log_seeds: int = 64,
        max_spender_scan_blocks: int = 256,
        retry_on_tip_change: int = 0,
        max_hint_names: int = 64,
        max_hint_txids: int = 1024,
        max_hint_outpoints: int = 4096,
        max_hint_blocks: int = 64,
        credible_utc_interval: tuple[int, int] | list[int] | None = None,
        trusted_log_heads: list[str] | set[str] | None = None,
        gatekeeper_policy: dict[str, Any] | None = None,
        journal: Any = None,
    ) -> dict[str, Any]:
        """Build a bracket-verified SealLink `ChainView` strictly from read-only Node B + comparison peers.

        Reads tip `(hash_0, height_0)` before all queries and `(hash_1, height_1)` after all queries
        (`SPEC-02 §4`). If the tip changes mid-read and `retry_on_tip_change > 0`, discards the
        inconsistent snapshot and retries on the new tip; otherwise returns the snapshot with its
        true mismatched `rebracket_tip` so `Tier1Verifier` fails closed with `CHAIN_OBSERVATION_VOID`.

        Each entry of a top-level `seallink-ticket/1` is observed on its own (H-S2-06 Part 1). When the
        spend of an entry's log head lies beyond the spend-scan window, that output reads
        `absent_from_utxo`, so the Gatekeeper refuses that entry alone. With `gatekeeper_policy` (a
        PROFILE-artifact-v1 `GatekeeperPolicy`), entries of notaries outside `trusted_notaries[]` are
        never scanned, and the node is reported unreachable when the failed notaries are needed:
        `hardened` mode, or fewer than `quorum_m` other presented trusted notaries, unless `journal`
        holds a durable closure for a presented trusted notary log, which the Gatekeeper refuses as
        `LOG_COMPROMISED` before any proof error.
        """
        target_names: set[str] = set(extra_names or [])
        policies_by_spk: dict[str, dict[str, Any]] = {}
        target_outpoints: set[tuple[str, int]] = set()
        continuation_outpoints: set[tuple[str, int]] = set()
        log_outpoints: set[tuple[str, int]] = set()
        log_genesis_outpoints: set[tuple[str, int]] = set()
        log_genesis_by_txid: dict[str, tuple[str, int]] = {}
        trusted_log_head_set: set[str] = {t for t in (trusted_log_heads or []) if _is_hex64(t)}
        target_txids: set[str] = set(extra_txids or [])
        active_log_txids: set[str] = set(target_txids) | set(trusted_log_head_set)
        passive_log_txids: set[str] = set()
        log_backwalk_bridge_ops: set[tuple[str, int]] = set()
        target_blocks: set[str] = set(extra_block_hashes or [])
        continuation_vouts_by_frame: dict[tuple[str, str], set[int]] = {}
        recovery_delays: set[int] = set()
        used_parent_ordinals: dict[str, set[int]] = {}
        delegate_ranges_by_grant: dict[str, list[dict[str, Any]]] = {}
        standalone_ranges: list[dict[str, Any]] = []

        for pol in (extra_policies or []):
            try:
                policies_by_spk[sl.compile_script_policy(pol)[0].hex()] = pol
            except (ValueError, KeyError, TypeError):
                pass
        wire_items, notary_entries = _scope_ticket_notaries(list(wire_objects or []), gatekeeper_policy)
        for wo in wire_items:
            _collect_wire_hints(
                wo,
                names=target_names,
                policies_by_spk=policies_by_spk,
                outpoints=target_outpoints,
                txids=target_txids,
                block_hashes=target_blocks,
                continuation_vouts_by_frame=continuation_vouts_by_frame,
                log_outpoints=log_outpoints,
                log_genesis_outpoints=log_genesis_outpoints,
                log_genesis_by_txid=log_genesis_by_txid,
                active_log_txids=active_log_txids,
                passive_log_txids=passive_log_txids,
                log_backwalk_bridge_ops=log_backwalk_bridge_ops,
                recovery_delays=recovery_delays,
                used_parent_ordinals=used_parent_ordinals,
                delegate_ranges_by_grant=delegate_ranges_by_grant,
                standalone_ranges=standalone_ranges,
                continuation_outpoints=continuation_outpoints,
            )
        if manifests:
            _collect_wire_hints(
                list(manifests.values()),
                names=target_names,
                policies_by_spk=policies_by_spk,
                outpoints=target_outpoints,
                txids=target_txids,
                block_hashes=target_blocks,
                continuation_vouts_by_frame=continuation_vouts_by_frame,
                log_outpoints=log_outpoints,
                log_genesis_outpoints=log_genesis_outpoints,
                log_genesis_by_txid=log_genesis_by_txid,
                active_log_txids=active_log_txids,
                passive_log_txids=passive_log_txids,
                log_backwalk_bridge_ops=log_backwalk_bridge_ops,
                recovery_delays=recovery_delays,
                used_parent_ordinals=used_parent_ordinals,
                delegate_ranges_by_grant=delegate_ranges_by_grant,
                standalone_ranges=standalone_ranges,
                continuation_outpoints=continuation_outpoints,
            )
        # H-S2-06 Part 1: collect each trusted notary entry on its own, tagging its outpoints with the notary.
        notary_of_op: dict[tuple[str, int], str] = {}
        for n_key, n_ent, _n_lids, _n_counts in notary_entries:
            n_ops: set[tuple[str, int]] = set()
            n_log_ops: set[tuple[str, int]] = set()
            n_gen_ops: set[tuple[str, int]] = set()
            _collect_wire_hints(
                n_ent,
                names=target_names,
                policies_by_spk=policies_by_spk,
                outpoints=n_ops,
                txids=target_txids,
                block_hashes=target_blocks,
                continuation_vouts_by_frame=continuation_vouts_by_frame,
                log_outpoints=n_log_ops,
                log_genesis_outpoints=n_gen_ops,
                log_genesis_by_txid=log_genesis_by_txid,
                active_log_txids=active_log_txids,
                passive_log_txids=passive_log_txids,
                log_backwalk_bridge_ops=log_backwalk_bridge_ops,
                recovery_delays=recovery_delays,
                used_parent_ordinals=used_parent_ordinals,
                delegate_ranges_by_grant=delegate_ranges_by_grant,
                standalone_ranges=standalone_ranges,
                continuation_outpoints=continuation_outpoints,
                _depth=2,
            )
            for n_op in n_ops | n_log_ops | n_gen_ops:
                notary_of_op.setdefault(n_op, n_key)
            target_outpoints |= n_ops
            log_outpoints |= n_log_ops
            log_genesis_outpoints |= n_gen_ops
        presented_notaries = {n_key for n_key, _e, _l, n_counts in notary_entries if n_counts}
        # "Check LOG_COMPROMISED closures before the health gate": a durable closure on any presented
        # trusted notary log decides the ticket, so no scan limit on another notary may mask it.
        closed_notary_log = journal is not None and any(
            journal.lookup_closure({"log_id": lid, "role": "notary", "subject_kind": "log"}) is not None
            for _k, _e, n_lids, _c in notary_entries
            for lid in sorted(n_lids)
        )
        _expand_delegate_range_outpoints(
            delegate_ranges_by_grant=delegate_ranges_by_grant,
            used_parent_ordinals=used_parent_ordinals,
            standalone_ranges=standalone_ranges,
            outpoints=target_outpoints,
            txids=target_txids,
        )
        # H-S6-11: outpoints that wire objects describe, unlike caller-supplied `extra_outpoints`.
        wire_outpoints = set(target_outpoints)
        target_outpoints |= set(extra_outpoints or [])

        # Bound presenter hint expansion (A-12 / L4-19)
        all_hint_outpoints = target_outpoints | log_outpoints | log_genesis_outpoints
        if (
            len(target_names) > max_hint_names
            or len(target_txids) > max_hint_txids
            or len(all_hint_outpoints) > max_hint_outpoints
            or len(target_blocks) > max_hint_blocks
        ):
            raise ValueError("Presenter hint budget exceeded (A-12)")

        max_attempts = max(1, int(retry_on_tip_change) + 1)
        last_view: dict[str, Any] = {}
        for attempt in range(1, max_attempts + 1):
            self._hdr_rpc_failed = False
            self._tx_rpc_failed = False
            absent_txids: set[str] = set()
            # Opening tip bracket (hash_0, height_0)
            start_s = self._sample_tip()
            b_info = start_s["b_info"]
            tip_h = start_s["height"]
            tip_hash = start_s["hash"]
            tip_time = start_s["header_time"]
            now_ts = start_s["now"]
            # Read the genesis hash inside the bracket, before the closing tip sample.
            genesis = self.genesis_hash
            comp_peers = self._poll_comparison_peers(tip_h)
            txindex_ok = self._check_txindex(tip_h)
            absent_sink = absent_txids if txindex_ok else None

            mempool_ids = list(self.read_rpc("getrawmempool"))
            mempool_set = set(mempool_ids)
            mempool_txs: dict[str, dict[str, Any]] = {}
            missing_mempool_txs = False
            for mid in mempool_ids:
                mtx = self._get_raw_tx(mid, allow_mempool=True, mempool_set=mempool_set)
                if mtx is not None:
                    mempool_txs[mid] = mtx
                else:
                    missing_mempool_txs = True

            collected_txs: dict[str, dict[str, Any]] = dict(mempool_txs)

            # 1. Cold-discover ALL historical registration lineages + mempool updates via `name_history`
            names_view: dict[str, Any] = {}
            name_regs_view: dict[str, list[dict[str, Any]]] = {}
            for nm in sorted(target_names):
                lineages = self._discover_name_lineages(
                    nm, policies_by_spk, collected_txs, mempool_txs, missing_mempool_txs=missing_mempool_txs
                )
                if lineages:
                    names_view[nm] = lineages[-1]
                    name_regs_view[nm] = lineages

            # 2. Fetch explicitly referenced txids ONLY if active-chain confirmed or in live mempool (A-2, A-10, D19-DEC-2C)
            for tid in sorted(target_txids | trusted_log_head_set):
                txd = self._get_raw_tx(tid, allow_mempool=True, mempool_set=mempool_set, absent_txids_out=absent_sink)
                if txd is not None:
                    collected_txs[tid] = txd

            # 2b. BLK-2 / D14-B12 / D19-FIX-04 #1: Backward 0x14 single-use-seal chain walk along canonical vout==1
            # (dedicated max_log_chain_hops=4096 budget, stopping early at any persisted trusted_log_head!)
            def _is_0x14_tx(t_obj: dict[str, Any]) -> bool:
                op_h = _extract_slnk_opreturn_hex(t_obj.get("vout", []))
                if op_h is None:
                    return False
                try:
                    dec = sl.decode_opreturn(bytes.fromhex(op_h))
                except ValueError:
                    dec = None
                return isinstance(dec, dict) and dec.get("action") == "0x14"

            all_log_ops = log_outpoints | log_genesis_outpoints | log_backwalk_bridge_ops
            target_op_txids = {tx_id for tx_id, _ in (target_outpoints | log_outpoints | log_genesis_outpoints)}
            seed_ref_txids = active_log_txids | target_op_txids | trusted_log_head_set
            p2a_hex_s2b = sl.P2A_SCRIPTPUBKEY.hex()

            def _vin_spends_non_p2a_log_slot(vin_obj: dict[str, Any]) -> bool:
                v_tx = vin_obj.get("txid")
                v_n = vin_obj.get("vout", -1)
                if not isinstance(v_tx, str) or isinstance(v_n, bool) or not isinstance(v_n, int):
                    return False
                if v_tx not in seed_ref_txids:
                    return False
                if v_n != 1 and (v_tx, v_n) not in all_log_ops:
                    return False
                ref_tx = collected_txs.get(v_tx)
                if isinstance(ref_tx, dict):
                    ref_out = next((o for o in ref_tx.get("vout", []) if int(o.get("n", -1)) == v_n), None)
                    if isinstance(ref_out, dict) and ref_out.get("scriptPubKey", {}).get("hex") == p2a_hex_s2b:
                        return False
                return True

            log_back_q: list[tuple[dict[str, Any], int, str]] = []
            mempool_log_seeds = 0
            for tid_c, txd in collected_txs.items():
                if not _is_0x14_tx(txd):
                    continue
                # D21-FIX-27(b) (R20-6 H-08 Part C): Do not re-walk full history from passive-only txids
                # (prev_log_outpoint, suppressed StateRecordInclusion / PredecessorTerminalCheckpoint, or
                # historical checkpoint paired with a head_checkpoint) when already synced to trusted_log_heads!
                if tid_c in passive_log_txids and tid_c not in active_log_txids:
                    continue
                if tid_c not in mempool_set or tid_c in seed_ref_txids:
                    log_back_q.append((txd, 0, tid_c))
                elif mempool_log_seeds < max_mempool_log_seeds and any(
                    _vin_spends_non_p2a_log_slot(vin) for vin in txd.get("vin", [])
                ):
                    log_back_q.append((txd, 0, tid_c))
                    mempool_log_seeds += 1
            seen_log_back: set[str] = {txd["txid"] for txd, _, _ in log_back_q}
            reached_trusted_seeds: set[str] = set()
            while log_back_q:
                cur_ltx, lhop, seed_tid = log_back_q.pop(0)
                if cur_ltx.get("txid") in trusted_log_head_set:
                    reached_trusted_seeds.add(seed_tid)
                    continue
                if lhop >= max_log_chain_hops:
                    continue
                for vin in cur_ltx.get("vin", []):
                    ptx_id = vin.get("txid")
                    pv = int(vin.get("vout", -1))
                    if not isinstance(ptx_id, str) or len(ptx_id) != 64:
                        continue
                    if pv != 1 and (ptx_id, pv) not in target_outpoints and (ptx_id, pv) not in all_log_ops:
                        continue
                    if ptx_id in trusted_log_head_set:
                        reached_trusted_seeds.add(seed_tid)
                    if ptx_id in seen_log_back:
                        continue
                    ptx_obj = collected_txs.get(ptx_id) or self._get_raw_tx(
                        ptx_id, allow_mempool=True, mempool_set=mempool_set
                    )
                    if ptx_obj is None:
                        continue
                    if _is_0x14_tx(ptx_obj):
                        collected_txs[ptx_id] = ptx_obj
                        seen_log_back.add(ptx_id)
                        if ptx_id not in trusted_log_head_set:
                            log_back_q.append((ptx_obj, lhop + 1, seed_tid))

            # D20-FIX-09 #3: Per-log scoping for trusted_log_heads — only suppress genesis_seal_outpoints
            # belonging to logs actually covered by trusted_log_heads, NEVER blinding unrelated logs!
            covered_log_genesis_ops: set[tuple[str, int]] = set()
            for cov_tid in reached_trusted_seeds | trusted_log_head_set:
                g_cov = log_genesis_by_txid.get(cov_tid)
                if g_cov is not None:
                    covered_log_genesis_ops.add(g_cov)
            for tlh_id in trusted_log_head_set:
                tlh_obj = collected_txs.get(tlh_id)
                if isinstance(tlh_obj, dict):
                    for vin_t in tlh_obj.get("vin", []):
                        v_op = (vin_t.get("txid"), int(vin_t.get("vout", -1)))
                        if v_op in log_genesis_outpoints:
                            covered_log_genesis_ops.add(v_op)

            # 3. Build initial spent_map strictly from verified active-chain txs & live mempool (A-10)
            spent_map: dict[tuple[str, int], str] = {}
            absent_outpoints: set[tuple[str, int]] = set()
            for txd in list(collected_txs.values()):
                if txd["txid"] not in mempool_set:
                    if "blockhash" not in txd or self._active_confirmed_height(txd["blockhash"], txd.get("confirmations")) is None:
                        continue
                for vin in txd.get("vin", []):
                    if "txid" in vin:
                        spent_map[(vin["txid"], int(vin["vout"]))] = txd["txid"]

            # 4. Cold-discover spend chains following exact signed continuation output indices
            # D19-FIX-04 #1 & #2 / D20-FIX-09 #3: Generic seals use max_spend_hops (257); 0x14 log chains use
            # dedicated max_log_chain_hops (4096), per-log trusted_log_heads scoping, and NEVER enqueue P2A!
            p2a_hex_s4 = sl.P2A_SCRIPTPUBKEY.hex()
            queue: list[tuple[str, int, int, bool]] = [(txid, vout, 0, False) for txid, vout in sorted(target_outpoints)]
            for txid, vout in sorted(log_outpoints):
                queue.append((txid, vout, 0, True))
            for txid, vout in sorted(log_genesis_outpoints):
                if (txid, vout) not in covered_log_genesis_ops:
                    queue.append((txid, vout, 0, True))
            for tlh_txid in sorted(trusted_log_head_set):
                tlh_tx = collected_txs.get(tlh_txid)
                if isinstance(tlh_tx, dict) and _is_0x14_tx(tlh_tx):
                    v1_tlh = next((o for o in tlh_tx.get("vout", []) if int(o.get("n", -1)) == 1), None)
                    if isinstance(v1_tlh, dict) and v1_tlh.get("scriptPubKey", {}).get("hex") != p2a_hex_s4:
                        queue.append((tlh_txid, 1, 0, True))
            visited_ops: set[tuple[str, int]] = set()
            step4_discovered_txids: set[str] = set()
            utxo_rpc_failed = False
            op_notary = dict(notary_of_op)
            failed_notary_ops: dict[tuple[str, int], str] = {}
            spend_hints_map = dict(extra_spend_hints or {})
            # D26-FORK-8(3) (H-XM-07): Harvest optional predecessor_seal_spend_hints from MigrationExportBundle wire objects for O(1) cold-node lookup!
            def _harvest_pred_hints(node: Any, depth: int = 0) -> None:
                if depth > 8:
                    return
                if isinstance(node, dict):
                    psh = node.get("predecessor_seal_spend_hints")
                    if isinstance(psh, dict):
                        for op_k, sp_txid in psh.items():
                            if isinstance(op_k, str) and ":" in op_k and _is_hex64(sp_txid):
                                t_p, v_p = op_k.rsplit(":", 1)
                                if not _is_hex64(t_p):
                                    continue
                                # NB-S6-04: str.isdigit() also admits U+00B2, which int() rejects; take 1-10 ASCII digits.
                                if not v_p.isascii():
                                    continue
                                if not v_p.isdigit():
                                    continue
                                if len(v_p) > 10:
                                    continue
                                spend_hints_map.setdefault((t_p, int(v_p)), sp_txid)
                    for val in node.values():
                        if isinstance(val, (dict, list)):
                            _harvest_pred_hints(val, depth + 1)
                elif isinstance(node, list):
                    for item in node:
                        if isinstance(item, (dict, list)):
                            _harvest_pred_hints(item, depth + 1)
            for wo_h in (wire_objects or []):
                _harvest_pred_hints(wo_h)
            while queue:
                op_txid, op_vout, hop, is_log_chain = queue.pop(0)
                if (op_txid, op_vout) in visited_ops:
                    continue
                hop_limit = max_log_chain_hops if is_log_chain else max_spend_hops
                if hop > hop_limit:
                    # D17-H24 / L4-14: Never emit an uninspected output beyond hop_limit as silently unspent!
                    # Verify via live gettxout; if not provably unspent, fail closed CHAIN_UNHEALTHY.
                    visited_ops.add((op_txid, op_vout))
                    try:
                        u_trunc = self.read_rpc("gettxout", op_txid, op_vout, True)
                    except RuntimeError:
                        u_trunc = None
                    if not (
                        isinstance(u_trunc, dict)
                        and isinstance(u_trunc.get("scriptPubKey"), dict)
                        and isinstance(u_trunc.get("confirmations"), int)
                        and not isinstance(u_trunc.get("confirmations"), bool)
                        and u_trunc["confirmations"] >= 0
                    ):
                        utxo_rpc_failed = True
                    continue
                visited_ops.add((op_txid, op_vout))
                txd = self._get_raw_tx(op_txid, allow_mempool=True, mempool_set=mempool_set, absent_txids_out=absent_sink)
                if txd is None:
                    continue
                collected_txs[op_txid] = txd
                act_cr = self._active_confirmed_height(txd["blockhash"], txd.get("confirmations")) if "blockhash" in txd else None
                created_h = act_cr[0] if act_cr is not None else tip_h
                out_match = next((o for o in txd.get("vout", []) if int(o["n"]) == op_vout), None)
                om_hex = ""
                if out_match:
                    om_hex = out_match.get("scriptPubKey", {}).get("hex", "")
                    if om_hex == p2a_hex_s4:
                        continue
                    try:
                        om_b = bytes.fromhex(om_hex)
                    except ValueError:
                        om_b = b""
                    if sl.is_name_op_script(om_b):
                        continue
                is_su_spk = isinstance(policies_by_spk.get(om_hex), dict) and policies_by_spk[om_hex].get("template") == "single_use_1_of_2"
                # H-S6-11: an outpoint no wire object describes may still be a single-use or state-carrying seal.
                unhinted_body = False
                if (op_txid, op_vout) not in wire_outpoints:
                    unhinted_body = _needs_spend_body(om_hex, policies_by_spk.get(om_hex), _slnk_action(_extract_slnk_opreturn_hex(txd.get("vout", []))))
                if (op_txid, op_vout) in spent_map:
                    spender = collected_txs.get(spent_map[(op_txid, op_vout)])
                    absent = False
                else:
                    try:
                        spender, absent = self._find_spender_cold(
                            op_txid,
                            op_vout,
                            created_h,
                            tip_height=tip_h,
                            mempool_txs=mempool_txs,
                            mempool_set=mempool_set,
                            spend_txid_hint=spend_hints_map.get((op_txid, op_vout)),
                            max_spender_scan_blocks=max_spender_scan_blocks,
                            require_spender_tx=(is_log_chain or hop > 0 or is_su_spk or ((op_txid, op_vout) in continuation_outpoints) or unhinted_body),
                        )
                    except RuntimeError as exc:
                        n_key_f = op_notary.get((op_txid, op_vout))
                        if n_key_f is not None and str(exc).startswith("SPENDER_SCAN_LIMIT_EXCEEDED"):
                            # H-S2-06 Part 1: a trusted notary log spent beyond the scan window, decided after the walk.
                            failed_notary_ops[(op_txid, op_vout)] = n_key_f
                        else:
                            utxo_rpc_failed = True
                        spender, absent = None, False
                if spender is not None:
                    stxid = spender["txid"]
                    collected_txs[stxid] = spender
                    step4_discovered_txids.add(stxid)
                    spent_map[(op_txid, op_vout)] = stxid
                    child_is_log = is_log_chain or _is_0x14_tx(spender)
                    for next_vout in self._continuation_vouts_for_spender(
                        spender,
                        continuation_vouts_by_frame,
                        policies_by_spk,
                        spends_state_seal=(is_log_chain or hop > 0 or ((op_txid, op_vout) in continuation_outpoints and not is_su_spk)),
                    ):
                        queue.append((stxid, next_vout, hop + 1, child_is_log))
                        if (op_txid, op_vout) in op_notary:
                            op_notary.setdefault((stxid, next_vout), op_notary[(op_txid, op_vout)])
                elif absent:
                    absent_outpoints.add((op_txid, op_vout))
            if failed_notary_ops:
                # H-S2-06 Part 1: a spent head proves nothing, so the failed notaries' outputs read absent and the
                # Gatekeeper refuses only their entries. The observation fails closed only when the policy needs
                # them: hardened mode, or fewer than quorum_m other presented trusted notaries, and no presented
                # trusted log under a durable closure (which the Gatekeeper refuses first as LOG_COMPROMISED).
                healthy_n = len(presented_notaries - set(failed_notary_ops.values()))
                q_m = (gatekeeper_policy or {}).get("quorum_m")
                quorum_spare = isinstance(q_m, int) and (gatekeeper_policy or {}).get("mode") == "standard" and healthy_n >= q_m
                if gatekeeper_policy is None or closed_notary_log or quorum_spare:
                    absent_outpoints.update(failed_notary_ops)
                else:
                    utxo_rpc_failed = True

            # 4b. D17-B01 (#2) + D18-B03 + D19-DEC-2A/2C + D19-FIX-04 #3 + D20-DEC-8 + D20-FIX-09 #1/#2 + D21-FIX-27(a) + D26-FIX-09 (P2-S3-03):
            # Bounded fixed-point cold discovery of self-describing 82B 0x13 (strictly ACTIONABLE confirmed
            # tracked NAME_UPDATE lineages carrying a verified SPEC-04 §6.1 T_offer consent input + explicit
            # target_txids) and 78B 0x0c (from Step 4 tracked recovery/binding seal spends + explicit target_txids)
            # even when off-chain B_k JSON is withheld.
            # P2-S3-03: NEVER scan 0x13 on dead superseded B_1 (after matured 0x0c), unemancipated wards, or past 16,384 updates;
            # apply F-18 (ignore overlapping same-window 0x13s & cap at 16 distinct attempts per registration) BEFORE max_hint_names;
            # NEVER flip global node_reachable=False for inert post-supersession dead-binding spam!
            seen_rebind_txids: set[str] = set()
            rebind_budget_exhausted = False
            max_reb_passes = max(1, int(max_hint_names))
            max_history_cap_4b = 16384

            # Extract origin supersession cutoffs (matured 0x0c) & unemancipated ward bindings from wire_objects!
            superseded_cutoffs_by_reg: dict[tuple[str, int], int] = {}
            superseded_cutoffs_by_name: dict[str, int] = {}
            unemancipated_ward_names: set[str] = set()
            unemancipated_ward_regs: set[tuple[str, int]] = set()

            history_verifier = sv.Tier1Verifier(pinned_network=self.network, pinned_genesis=genesis)

            def _promotable_target(frame: dict[str, Any], op: dict[str, Any], start: int, maturity: int) -> str | None:
                """Prune the old binding only after checking the actual target through maturity."""
                tid, vo = frame["reg_txid"], frame["reg_vout"]
                target = collected_txs.get(tid) or self._get_raw_tx(
                    tid, allow_mempool=False, mempool_set=mempool_set, absent_txids_out=absent_sink
                )
                if not target or target.get("version") != 0x7100 or "blockhash" not in target:
                    return None
                collected_txs[tid] = target
                out = next((o for o in target["vout"] if o.get("n") == vo), None)
                try:
                    first = sl.parse_name_output_raw(bytes.fromhex(out["scriptPubKey"]["hex"])) if out else None
                    if not first or first["op"] != "NAME_FIRSTUPDATE":
                        return None
                    name = first["name_bytes"].decode("ascii")
                    oid = sl.object_id(op)
                except (ValueError, KeyError, TypeError):
                    return None
                if not sv._NAME_STR_RE.fullmatch(name):
                    return None
                if name not in name_regs_view:
                    if len(name_regs_view) >= max_hint_names:
                        return None
                    lines = self._discover_name_lineages(
                        name, policies_by_spk, collected_txs, mempool_txs, missing_mempool_txs=missing_mempool_txs
                    )
                    if not lines:
                        return None
                    names_view[name], name_regs_view[name] = lines[-1], lines
                reg = {"txid": tid, "vout": vo}
                lineage = next((r for r in name_regs_view[name] if r.get("registration") == reg), None)
                if not lineage or lineage.get("history_truncated"):
                    return None
                updates = [u for u in lineage["updates"] if u["confirmed_height"] <= maturity]
                if not updates or len(updates) > max_history_cap_4b or updates[0]["confirmed_height"] > start:
                    return None
                if maturity >= updates[-1]["confirmed_height"] + history_verifier.binding_profile.name_expiry_blocks:
                    return None
                for idx, update in enumerate(updates):
                    auth = history_verifier._classify_name_update_authorship(updates, idx)
                    if auth["status"] != "ok" or auth["custody_broken"]:
                        return None
                    if not auth["owner_authored"]:
                        if idx == 0:
                            return None
                        continue
                    parse = (history_verifier._parse_update_value if idx == len(updates) - 1
                             else history_verifier._parse_update_value_jcs_only)
                    value, err = parse(update, name)
                    link = (value or {}).get("link", {})
                    if err or not isinstance(link, dict) or link.get("origin") != oid:
                        return None
                return name

            def _scan_origins_for_step4b(obj_w: Any) -> None:
                if isinstance(obj_w, list):
                    for it_w in obj_w:
                        _scan_origins_for_step4b(it_w)
                    return
                if not isinstance(obj_w, dict):
                    return
                # Check both origin_bundle dicts and standalone seallink-origin/1 envelopes
                orig_env = obj_w.get("origin") if isinstance(obj_w.get("origin"), dict) else (obj_w if isinstance(obj_w.get("payload"), dict) and obj_w["payload"].get("type") == "seallink-origin/1" else None)
                if isinstance(orig_env, dict) and isinstance(orig_env.get("payload"), dict) and orig_env["payload"].get("type") == "seallink-origin/1":
                    op_w = orig_env["payload"]
                    b1_nm_w = (op_w.get("claims") or {}).get("intended_name")
                    b1_reg_w: tuple[str, int] | None = None
                    nb_w = obj_w.get("name_binding")
                    if isinstance(nb_w, dict) and isinstance(nb_w.get("registration"), dict):
                        if _is_hex64(nb_w["registration"].get("txid")) and _is_uint32(nb_w["registration"].get("vout")):
                            b1_reg_w = (nb_w["registration"]["txid"], int(nb_w["registration"]["vout"]))
                        if isinstance(nb_w.get("name"), str):
                            b1_nm_w = nb_w["name"]
                    # Check if unemancipated ward (has guardian_policy and neither capacity/1 nor opened_majority_unix emancipation)
                    if "guardian_policy" in op_w:
                        has_cap_or_maj = (
                            obj_w.get("capacity_record") is not None
                            or obj_w.get("opened_majority_unix") is not None
                        )
                        if not has_cap_or_maj:
                            # Also verify status_seal wasn't spent on chain with capacity/1
                            ss_w = op_w.get("status_seal")
                            ss_spent = isinstance(ss_w, dict) and _is_hex64(ss_w.get("txid")) and _is_uint32(ss_w.get("vout")) and (ss_w["txid"], int(ss_w["vout"])) in spent_map
                            if not ss_spent:
                                if b1_reg_w is not None:
                                    unemancipated_ward_regs.add(b1_reg_w)
                                elif isinstance(b1_nm_w, str):
                                    unemancipated_ward_names.add(b1_nm_w)
                    # Walk recovery_seal chain for matured superseding 0x0c!
                    nr_w = op_w.get("name_recovery")
                    if isinstance(nr_w, dict) and nr_w.get("mode") == "dual_party_delayed" and isinstance(nr_w.get("recovery_seal"), dict):
                        rs_cur = nr_w["recovery_seal"]
                        d_rec = int(nr_w.get("delay_blocks", 0))
                        cur_b_reg = b1_reg_w
                        cur_b_nm = b1_nm_w if isinstance(b1_nm_w, str) else None
                        seen_rs_4b: set[tuple[str, int]] = set()
                        if _is_hex64(rs_cur.get("txid")):
                            if _is_uint32(rs_cur.get("vout")):
                                rs_op_k = (rs_cur["txid"], int(rs_cur["vout"]))
                            else:
                                rs_op_k = None
                        else:
                            rs_op_k = None
                        if rs_op_k is not None:
                            for _hop_r in range(32):
                                if rs_op_k in seen_rs_4b:
                                    break
                                seen_rs_4b.add(rs_op_k)
                                sp_id = spent_map.get(rs_op_k)
                                if not sp_id:
                                    break
                                sp_tx = collected_txs.get(sp_id)
                                if not isinstance(sp_tx, dict) or "blockhash" not in sp_tx:
                                    break
                                sp_act = self._active_confirmed_height(sp_tx["blockhash"], sp_tx.get("confirmations"))
                                if sp_act is None:
                                    break
                                h_0c = sp_act[0]
                                opret_0c = _extract_slnk_opreturn_hex(sp_tx.get("vout", []))
                                if opret_0c is None:
                                    break
                                try:
                                    dec_0c = sl.decode_opreturn(bytes.fromhex(opret_0c))
                                except ValueError:
                                    break
                                if dec_0c.get("action") != "0x0c":
                                    break
                                mat_h_0c = h_0c + d_rec
                                # Check if cancelled by pre-cap 0x10 on cur_b_nm inside [h_0c, mat_h_0c)
                                cancelled_0c = False
                                cand_id_0c = dec_0c.get("commitment")
                                if cur_b_nm and cur_b_nm in name_regs_view and isinstance(cand_id_0c, str):
                                    for lin_c in name_regs_view[cur_b_nm]:
                                        lin_reg_c = lin_c.get("registration") or {}
                                        if cur_b_reg is not None and (lin_reg_c.get("txid"), lin_reg_c.get("vout")) != cur_b_reg:
                                            continue
                                        for u_idx_c, u_c in enumerate(lin_c.get("updates", [])[:max_history_cap_4b]):
                                            uh_c = u_c.get("confirmed_height")
                                            if uh_c is None or not (h_0c <= int(uh_c) < mat_h_0c):
                                                continue
                                            tx_c_obj = collected_txs.get(u_c.get("txid", ""))
                                            op_10 = _extract_slnk_opreturn_hex(tx_c_obj.get("vout", [])) if isinstance(tx_c_obj, dict) else None
                                            if op_10:
                                                try:
                                                    d10 = sl.decode_opreturn(bytes.fromhex(op_10))
                                                    if d10.get("action") == "0x10" and d10.get("commitment") == cand_id_0c:
                                                        cancelled_0c = True
                                                        break
                                                except ValueError:
                                                    pass
                                        if cancelled_0c:
                                            break
                                target_name = None
                                if not cancelled_0c and mat_h_0c <= tip_h:
                                    target_name = _promotable_target(dec_0c, op_w, h_0c, mat_h_0c)
                                if target_name is not None:
                                    if cur_b_reg is not None:
                                        prev_cut = superseded_cutoffs_by_reg.get(cur_b_reg)
                                        superseded_cutoffs_by_reg[cur_b_reg] = mat_h_0c if prev_cut is None else min(prev_cut, mat_h_0c)
                                    elif cur_b_nm is not None:
                                        prev_cut_n = superseded_cutoffs_by_name.get(cur_b_nm)
                                        superseded_cutoffs_by_name[cur_b_nm] = mat_h_0c if prev_cut_n is None else min(prev_cut_n, mat_h_0c)
                                    cur_b_reg = (dec_0c["reg_txid"], int(dec_0c["reg_vout"]))
                                    cur_b_nm = target_name
                                # Advance to continuation recovery_seal output if present
                                next_rs_v = None
                                rs_spk_exp = None
                                try:
                                    rs_spk_exp = sl.compile_script_policy(rs_cur["script_policy"])[0].hex()
                                except Exception:
                                    pass
                                if rs_spk_exp:
                                    for vo_r in sp_tx.get("vout", []):
                                        if vo_r.get("scriptPubKey", {}).get("hex") == rs_spk_exp:
                                            next_rs_v = int(vo_r["n"])
                                            break
                                if next_rs_v is None:
                                    break
                                rs_op_k = (sp_id, next_rs_v)
                for _k_w, _v_w in obj_w.items():
                    if isinstance(_v_w, (dict, list)) and _k_w != "origin":
                        _scan_origins_for_step4b(_v_w)

            _scan_origins_for_step4b(list(wire_objects or []))

            # F-18 per-registration window & 16-attempt tracker (applied BEFORE max_hint_names!)
            reb_window_end_by_reg: dict[tuple[str, str, int], int] = {}
            reb_attempts_by_reg: dict[tuple[str, str, int], int] = {}
            pending_commitments: dict[tuple[str, str, int], str] = {}

            def _harvest_step4b_vin_policies(tx_obj: dict[str, Any]) -> None:
                for vin13 in tx_obj.get("vin", []):
                    wit13 = vin13.get("txinwitness", [])
                    if len(wit13) == 2 and isinstance(wit13[1], str) and len(wit13[1]) == 66 and sl.is_valid_compressed_pubkey(wit13[1]):
                        c13 = {"kind": "key", "pk": wit13[1]}
                        try:
                            policies_by_spk.setdefault(sl.compile_script_policy(c13)[0].hex(), c13)
                        except ValueError:
                            pass
                    elif len(wit13) >= 3 and isinstance(wit13[-1], str):
                        try:
                            c13_w = sl.parse_p2wsh_owner_policy(bytes.fromhex(wit13[-1]))
                            if isinstance(c13_w, dict):
                                policies_by_spk.setdefault(sl.compile_script_policy(c13_w)[0].hex(), c13_w)
                        except ValueError:
                            pass

            def _resolve_actionable_tracked_0x13(
                src_name: str,
                u_ent: dict[str, Any],
                txd_13: dict[str, Any],
                dec_13: dict[str, Any],
            ) -> str | None:
                """Return target `b2_nm_str` iff tracked-lineage `0x13` satisfies SPEC-04 §6.1 actionable preconditions
                (version 0x7100, owner-authored SIGHASH_ALL B_1 spend, confirmed valid-UTF-8 distinct SegWit b2_reg,
                mainnet delay range, AND a confirmed T_offer consent input from a b2_name update tx with matching
                trailing SegWit SPK & SIGHASH_ALL). Returns `None` with zero name_history calls for inert frames."""
                raw_v13 = txd_13.get("version")
                if isinstance(raw_v13, int) and not isinstance(raw_v13, bool) and raw_v13 != 0x7100:
                    return None
                pi_13 = u_ent.get("prev_input")
                if not isinstance(pi_13, dict):
                    return None
                sh_b1 = pi_13.get("sighash_bytes")
                if not sh_b1 or any(b != 0x01 for b in sh_b1):
                    return None
                b1_prev_op = (pi_13.get("txid"), int(pi_13.get("vout", -1)))
                non_b1_vins: list[dict[str, Any]] = []
                for vin_c in txd_13.get("vin", []):
                    if not isinstance(vin_c, dict):
                        continue
                    v_tx = vin_c.get("txid")
                    v_n = vin_c.get("vout", -1)
                    if not isinstance(v_tx, str) or isinstance(v_n, bool) or not isinstance(v_n, int):
                        continue
                    if (v_tx, v_n) == b1_prev_op:
                        continue
                    if vin_c.get("scriptSig", {}).get("hex", "") != "":
                        continue
                    wit_c = vin_c.get("txinwitness")
                    if isinstance(wit_c, list) and bool(wit_c):
                        non_b1_vins.append(vin_c)
                if not non_b1_vins:
                    return None
                if self.rpc_network == "main":
                    d_blk = int(dec_13.get("delay_blocks", -1))
                    if d_blk < 144 or d_blk > 35000:
                        return None
                b2_tid = dec_13["b2_reg_txid"]
                b2_v = int(dec_13["b2_reg_vout"])
                b2_txd = collected_txs.get(b2_tid) or self._get_raw_tx(
                    b2_tid, allow_mempool=False, absent_txids_out=absent_sink
                )
                if b2_txd is None or "blockhash" not in b2_txd:
                    return None
                h_13_conf = u_ent.get("confirmed_height")
                src_nm_bytes = src_name.encode("utf-8")

                # D23-FIX-02 (R22-3 B-01): Inspect non-B_1 confirmed 0x7100 prevouts once; whenever ANY non-B_1 input
                # spends a matching-SPK output of a foreign-name (!= src_name) 0x7100 tx and b2_txd was already fetched
                # (proven unconsented or non-NAME_FIRSTUPDATE), materialize collected_txs[b2_tid] = b2_txd so Tier1Verifier
                # deterministically marks 0x13 inert instead of ORIGIN_STATUS_INCOMPLETE (1 tx, 0 extra name_history calls)!
                offer_cands: list[tuple[dict[str, Any], dict[str, Any], bytes, str]] = []
                for vin_c in non_b1_vins:
                    ptx_id = vin_c["txid"]
                    pv = int(vin_c["vout"])
                    offer_tx = collected_txs.get(ptx_id) or self._get_raw_tx(ptx_id, allow_mempool=False)
                    if offer_tx is None or "blockhash" not in offer_tx:
                        continue
                    off_ver = offer_tx.get("version")
                    if isinstance(off_ver, int) and not isinstance(off_ver, bool) and off_ver != 0x7100:
                        continue
                    if isinstance(h_13_conf, int):
                        off_act = self._active_confirmed_height(offer_tx["blockhash"], offer_tx.get("confirmations"))
                        if off_act is None or off_act[0] >= h_13_conf:
                            continue
                    consent_out = next((o for o in offer_tx.get("vout", []) if int(o.get("n", -1)) == pv), None)
                    c_spk = consent_out.get("scriptPubKey", {}).get("hex", "") if isinstance(consent_out, dict) else ""
                    if not c_spk:
                        continue
                    for ov in offer_tx.get("vout", []):
                        ov_hex = ov.get("scriptPubKey", {}).get("hex", "")
                        if not ov_hex:
                            continue
                        try:
                            ov_p = sl.parse_name_output_raw(bytes.fromhex(ov_hex))
                        except ValueError:
                            ov_p = None
                        if (
                            ov_p is not None
                            and ov_p.get("op") in ("NAME_FIRSTUPDATE", "NAME_UPDATE")
                            and ov_p.get("name_bytes") != src_nm_bytes
                            and ov_p.get("trailing_script_pubkey") == c_spk
                        ):
                            offer_cands.append((vin_c, offer_tx, ov_p["name_bytes"], c_spk))
                            break
                if not offer_cands:
                    return None

                b2_out = next((o for o in b2_txd.get("vout", []) if int(o.get("n", -1)) == b2_v), None)
                if b2_out is None:
                    collected_txs[b2_tid] = b2_txd
                    return None
                b2_spk_hex = b2_out.get("scriptPubKey", {}).get("hex", "")
                try:
                    b2_spk_b = bytes.fromhex(b2_spk_hex)
                except ValueError:
                    collected_txs[b2_tid] = b2_txd
                    return None
                b2_parsed = sl.parse_name_output_raw(b2_spk_b)
                if b2_parsed is None or b2_parsed.get("op") != "NAME_FIRSTUPDATE":
                    collected_txs[b2_tid] = b2_txd
                    return None
                if not _is_sw_v0_hex(b2_parsed.get("trailing_script_pubkey", "")):
                    collected_txs[b2_tid] = b2_txd
                    return None
                try:
                    b2_name_bytes = b2_parsed["name_bytes"]
                    b2_nm_str = b2_name_bytes.decode("utf-8")
                except (UnicodeDecodeError, KeyError):
                    collected_txs[b2_tid] = b2_txd
                    return None
                if not b2_nm_str or b2_nm_str == src_name:
                    collected_txs[b2_tid] = b2_txd
                    return None
                matched_offer_tx: dict[str, Any] | None = None
                for vin_c, offer_tx, off_nm_b, offer_t_spk in offer_cands:
                    if off_nm_b != b2_name_bytes or not _is_sw_v0_hex(offer_t_spk):
                        continue
                    sh_c = _extract_sighash_bytes(vin_c.get("txinwitness", []), prevout_spk_hex=offer_t_spk)
                    if sh_c and all(b == 0x01 for b in sh_c):
                        matched_offer_tx = offer_tx
                        break
                if matched_offer_tx is None:
                    collected_txs[b2_tid] = b2_txd
                    return None
                collected_txs[b2_tid] = b2_txd
                collected_txs[matched_offer_tx["txid"]] = matched_offer_tx
                return b2_nm_str

            def _iter_step4b_candidates() -> list[tuple[str, dict[str, Any], set[str], str | None, dict[str, Any] | None, tuple[str, str, int] | None]]:
                cands: list[tuple[str, dict[str, Any], set[str], str | None, dict[str, Any] | None, tuple[str, str, int] | None]] = []
                cand_seen: set[str] = set(seen_rebind_txids)
                # (a) Confirmed NAME_UPDATE txs inside tracked lineages (0x13 voluntary rebinds; P2-S3-03 filters dead B_1, wards, >16384!)
                for src_nm, lins in name_regs_view.items():
                    for lin in lins:
                        lreg = lin.get("registration") or {}
                        lreg_tx = lreg.get("txid", "")
                        lreg_v = int(lreg.get("vout", 0)) if isinstance(lreg.get("vout"), int) else 0
                        reg_key_pair = (lreg_tx, lreg_v)
                        if reg_key_pair in unemancipated_ward_regs or src_nm in unemancipated_ward_names:
                            continue
                        sup_cut = superseded_cutoffs_by_reg.get(reg_key_pair)
                        if sup_cut is None:
                            sup_cut = superseded_cutoffs_by_name.get(src_nm)
                        reg_tkey = (src_nm, lreg_tx, lreg_v)
                        for u_idx_4b, u_ent in enumerate(lin.get("updates", [])[:max_history_cap_4b]):
                            if u_ent.get("op") != "NAME_UPDATE":
                                continue
                            uh_4b = u_ent.get("confirmed_height")
                            if sup_cut is not None and isinstance(uh_4b, int) and uh_4b >= sup_cut:
                                continue
                            utx = u_ent.get("txid")
                            if isinstance(utx, str) and utx not in cand_seen:
                                t_obj = collected_txs.get(utx)
                                if isinstance(t_obj, dict) and "blockhash" in t_obj:
                                    acts = {"0x13"}
                                    if history_verifier._classify_name_update_authorship(lin["updates"], u_idx_4b)["owner_authored"]:
                                        acts.add("0x10")
                                    cands.append((utx, t_obj, acts, src_nm, u_ent, reg_tkey))
                                    cand_seen.add(utx)
                # (b) Confirmed Step 4 tracked seal spenders & explicit target_txids (0x0c recovery/binding + explicit 0x13)
                for stx_id in sorted(step4_discovered_txids | target_txids):
                    if stx_id in cand_seen:
                        continue
                    t_obj = collected_txs.get(stx_id)
                    if isinstance(t_obj, dict) and "blockhash" in t_obj:
                        cands.append((stx_id, t_obj, {"0x0c", "0x13"}, None, None, None))
                        cand_seen.add(stx_id)
                return cands

            for _reb_pass in range(max_reb_passes):
                rebind_b2_names_to_discover: set[str] = set()
                for t13_id, txd_13, allowed_acts, src_nm_13, u_ent_13, reg_tkey_13 in _iter_step4b_candidates():
                    opret_13 = _extract_slnk_opreturn_hex(txd_13.get("vout", []))
                    if opret_13 is None:
                        continue
                    try:
                        dec_13 = sl.decode_opreturn(bytes.fromhex(opret_13))
                    except ValueError:
                        continue
                    act_13 = dec_13.get("action")
                    if act_13 not in allowed_acts:
                        continue
                    seen_rebind_txids.add(t13_id)
                    if act_13 == "0x10":
                        # Candidates follow name-spend order, including within a block.
                        if reg_tkey_13 is not None and pending_commitments.get(reg_tkey_13) == dec_13["commitment"]:
                            reb_window_end_by_reg.pop(reg_tkey_13, None)
                            pending_commitments.pop(reg_tkey_13, None)
                        continue
                    if act_13 == "0x13" and src_nm_13 is not None and u_ent_13 is not None and t13_id not in target_txids:
                        # P2-S3-03 + F-18: Enforce overlapping-window skip & 16-attempt per-registration cap BEFORE max_hint_names!
                        uh_13_c = u_ent_13.get("confirmed_height")
                        if reg_tkey_13 is not None:
                            if reb_attempts_by_reg.get(reg_tkey_13, 0) >= 16:
                                continue
                            win_end_prev = reb_window_end_by_reg.get(reg_tkey_13, -1)
                            if isinstance(uh_13_c, int) and uh_13_c < win_end_prev:
                                continue
                        b2_nm_act = _resolve_actionable_tracked_0x13(src_nm_13, u_ent_13, txd_13, dec_13)
                        if b2_nm_act is None:
                            continue
                        if reg_tkey_13 is not None:
                            reb_attempts_by_reg[reg_tkey_13] = reb_attempts_by_reg.get(reg_tkey_13, 0) + 1
                            if isinstance(uh_13_c, int):
                                reb_window_end_by_reg[reg_tkey_13] = uh_13_c + int(dec_13.get("delay_blocks", 0))
                                pending_commitments[reg_tkey_13] = dec_13["commitment"]
                        _harvest_step4b_vin_policies(txd_13)
                        if b2_nm_act not in name_regs_view:
                            rebind_b2_names_to_discover.add(b2_nm_act)
                        continue
                    _harvest_step4b_vin_policies(txd_13)
                    if act_13 == "0x13":
                        b2_tid = dec_13["b2_reg_txid"]
                        b2_v = int(dec_13["b2_reg_vout"])
                    else:
                        b2_tid = dec_13["reg_txid"]
                        b2_v = int(dec_13["reg_vout"])
                    b2_txd = collected_txs.get(b2_tid) or self._get_raw_tx(
                        b2_tid, allow_mempool=True, mempool_set=mempool_set, absent_txids_out=absent_sink
                    )
                    if b2_txd is None:
                        continue
                    collected_txs[b2_tid] = b2_txd
                    b2_out = next((o for o in b2_txd.get("vout", []) if int(o.get("n", -1)) == b2_v), None)
                    if b2_out is not None:
                        b2_spk_hex = b2_out.get("scriptPubKey", {}).get("hex", "")
                        try:
                            b2_spk_b = bytes.fromhex(b2_spk_hex)
                        except ValueError:
                            b2_spk_b = b""
                        b2_parsed = sl.parse_name_output_raw(b2_spk_b)
                        if b2_parsed is not None and b2_parsed.get("op") == "NAME_FIRSTUPDATE":
                            try:
                                b2_nm_str = b2_parsed["name_bytes"].decode("utf-8")
                            except (UnicodeDecodeError, KeyError):
                                b2_nm_str = ""
                            if b2_nm_str and b2_nm_str not in name_regs_view:
                                rebind_b2_names_to_discover.add(b2_nm_str)
                if not rebind_b2_names_to_discover:
                    break
                for b2_nm in sorted(rebind_b2_names_to_discover):
                    if len(name_regs_view) >= max_hint_names:
                        rebind_budget_exhausted = True
                        break
                    lineages_b2 = self._discover_name_lineages(
                        b2_nm, policies_by_spk, collected_txs, mempool_txs, missing_mempool_txs=missing_mempool_txs
                    )
                    if lineages_b2:
                        names_view[b2_nm] = lineages_b2[-1]
                        name_regs_view[b2_nm] = lineages_b2
                if rebind_budget_exhausted:
                    break
            else:
                # Pass limit reached: verify whether any newly discovered actionable confirmed 0x13/0x0c still remains!
                for _t13_id, txd_13, allowed_acts, src_nm_13, u_ent_13, reg_tkey_13 in _iter_step4b_candidates():
                    opret_13 = _extract_slnk_opreturn_hex(txd_13.get("vout", []))
                    if opret_13 is None:
                        continue
                    try:
                        dec_13 = sl.decode_opreturn(bytes.fromhex(opret_13))
                    except ValueError:
                        continue
                    act_rem = dec_13.get("action")
                    if act_rem == "0x10" or act_rem not in allowed_acts:
                        continue
                    if act_rem == "0x13" and src_nm_13 is not None and u_ent_13 is not None and _t13_id not in target_txids:
                        b2_rem = _resolve_actionable_tracked_0x13(src_nm_13, u_ent_13, txd_13, dec_13)
                        if b2_rem is not None and b2_rem not in name_regs_view:
                            rebind_budget_exhausted = True
                            break
                        continue
                    rebind_budget_exhausted = True
                    break

            # D20-FIX-09 #2: Backfill any unknown_unspent_spk policies in already-discovered lineages using
            # owner_policy preimages harvested during Step 4b!
            if policies_by_spk:
                for lins in name_regs_view.values():
                    for lin in lins:
                        for lst_k in ("updates", "mempool_updates"):
                            for u_bf in lin.get(lst_k, []):
                                if not isinstance(u_bf, dict):
                                    continue
                                op_bf = u_bf.get("owner_policy")
                                if isinstance(op_bf, dict) and op_bf.get("kind") == "unknown_unspent_spk":
                                    spk_bf = op_bf.get("spk_hex")
                                    if isinstance(spk_bf, str) and spk_bf in policies_by_spk:
                                        u_bf["owner_policy"] = _owner_policy(policies_by_spk[spk_bf]) or op_bf
                                pi_bf = u_bf.get("prev_input")
                                if isinstance(pi_bf, dict):
                                    wp_bf = pi_bf.get("witness_policy")
                                    if isinstance(wp_bf, dict) and wp_bf.get("kind") == "unknown_unspent_spk":
                                        wspk_bf = wp_bf.get("spk_hex")
                                        if isinstance(wspk_bf, str) and wspk_bf in policies_by_spk:
                                            pi_bf["witness_policy"] = _owner_policy(policies_by_spk[wspk_bf]) or wp_bf

            known_txids = set(collected_txs.keys())
            funding_prevouts: dict[str, dict[str, Any]] = {}
            txs_view = {
                txid: self._txd_to_view(
                    txd,
                    mempool_set,
                    spent_map,
                    absent_outpoints,
                    known_txids=known_txids,
                    funding_prevouts_out=funding_prevouts,
                )
                for txid, txd in collected_txs.items()
            }
            for f_tid, f_stub in funding_prevouts.items():
                if f_tid not in txs_view:
                    txs_view[f_tid] = f_stub

            # Verify every target_block (recent_block) is on the active chain (A-2, L4-22: presenter unknown recent_block
            # MUST NOT poison node_reachable!), populate blocks[block_hash] for ALL confirmed txs (M06), and collect
            # confirmed block_times (verified MTP ONLY, never header.time)!
            blocks_view: dict[str, int] = {tip_hash: tip_h}
            block_times_view: dict[str, int] = {}
            for bh in sorted(target_blocks):
                act_b = self._active_confirmed_height(bh, allow_not_found=True)
                if act_b is not None:
                    blocks_view[bh] = act_b[0]
                    if act_b[1] is not None:
                        block_times_view[str(act_b[0])] = act_b[1]
            for tv in txs_view.values():
                if tv.get("confirmed_height") is not None:
                    if isinstance(tv.get("block_hash"), str):
                        blocks_view[tv["block_hash"]] = int(tv["confirmed_height"])
                    if tv.get("block_time") is not None:
                        block_times_view[str(tv["confirmed_height"])] = int(tv["block_time"])
            for lins in name_regs_view.values():
                for lin in lins:
                    for u in lin.get("updates", []):
                        if u.get("confirmed_height") is not None:
                            if isinstance(u.get("block_hash"), str):
                                blocks_view[u["block_hash"]] = int(u["confirmed_height"])
                            if u.get("block_time") is not None:
                                block_times_view[str(u["confirmed_height"])] = int(u["block_time"])

            # SPEC-02 §4 / SPEC-04 §6: Populate verified active-chain MTP for tip_h, quiet recovery maturity heights (h_rec + delay_blocks)
            # (reading self-describing 0x13 delay_blocks directly from on-chain OP_RETURN, #2!)
            # and any caller-requested extra_block_heights inside the SAME observation bracket!
            maturity_heights: set[int] = {tip_h} | {
                int(h) for h in (extra_block_heights or [])
                if isinstance(h, int) and not isinstance(h, bool)
            }
            for tv in txs_view.values():
                h_tx = tv.get("confirmed_height")
                opret_h = tv.get("opreturn_hex")
                if h_tx is None or not isinstance(opret_h, str):
                    continue
                try:
                    dec_m = sl.decode_opreturn(bytes.fromhex(opret_h))
                except ValueError:
                    continue
                if dec_m["action"] == "0x13":
                    d_onchain = dec_m.get("delay_blocks")
                    if isinstance(d_onchain, int) and 1 <= d_onchain <= 525600:
                        maturity_heights.add(int(h_tx) + d_onchain)
                if dec_m["action"] in ("0x0c", "0x13") and recovery_delays:
                    for d_blk in recovery_delays:
                        if 1 <= d_blk <= 525600:
                            maturity_heights.add(int(h_tx) + d_blk)
            for mh in sorted(maturity_heights):
                if not (0 <= mh <= tip_h) or str(mh) in block_times_view:
                    continue
                mbh = self._get_active_blockhash(mh)
                if mbh is not None:
                    act_m = self._active_confirmed_height(mbh)
                    if act_m is not None and act_m[1] is not None:
                        block_times_view[str(act_m[0])] = act_m[1]

            # Closing tip bracket (hash_1, height_1) AFTER all queries (`SPEC-02 §4` item 1)
            hashes_stable = self._active_hashes_unchanged()
            end_s = self._sample_tip()
            consistent = hashes_stable and start_s["hash"] == end_s["hash"] and start_s["height"] == end_s["height"]
            decision_now = end_s["now"]
            decision_wm = end_s["clock_watermark"]
            cred_utc = self._resolve_credible_utc_interval(credible_utc_interval, decision_now)

            last_view = {
                "best_header_height": int(b_info["headers"]),
                "block_times": block_times_view,
                "blocks": blocks_view,
                "clock_source": end_s["clock_source"],
                "clock_watermark": decision_wm,
                "comparison_peers": comp_peers,
                "credible_utc_interval": cred_utc,
                "genesis": genesis,
                "in_ibd": bool(b_info["initialblockdownload"]),
                "manifests": copy.deepcopy(manifests) if manifests else {},
                "name_registrations": name_regs_view,
                "names": names_view,
                "network": self.network,
                "node_reachable": bool(
                    start_s["chain_match"]
                    and end_s["chain_match"]
                    and not utxo_rpc_failed
                    and not rebind_budget_exhausted
                    and not getattr(self, "_hdr_rpc_failed", False)
                    and not getattr(self, "_tx_rpc_failed", False)
                ),
                "now": decision_now,
                "observation_bracket": {
                    "attempts": attempt,
                    "consistent": consistent,
                    "end": {"hash": end_s["hash"], "height": end_s["height"], "now": end_s["now"]},
                    "pre_effect_rechecked": False,
                    "start": {"hash": start_s["hash"], "height": start_s["height"], "now": start_s["now"]},
                },
                "rebracket_tip": {
                    "first_sight": end_s["first_sight"],
                    "hash": end_s["hash"],
                    "header_time": end_s["header_time"],
                    "height": end_s["height"],
                    "now": end_s["now"],
                },
                "tip_first_sight": start_s["first_sight"],
                "tip_hash": tip_hash,
                "tip_header_time": tip_time,
                "tip_height": tip_h,
                "txindex": txindex_ok,
                "txs": txs_view,
            }
            if absent_txids:
                last_view["absent_txids"] = sorted(absent_txids)
            if start_s["mediantime"] is not None:
                last_view["tip_median_time_past"] = start_s["mediantime"]
            if consistent:
                return last_view
            # Inconsistent mid-read tip transition: invalidate caches before retrying on new tip!
            self._invalidate_caches()
        return last_view

    def pre_effect_recheck(
        self,
        chain_view: dict[str, Any],
        seal_outpoints: list[tuple[str, int]],
        *,
        extra_names: list[str] | None = None,
        extra_policies: list[dict[str, Any]] | None = None,
        extra_spend_hints: dict[tuple[str, int], str] | None = None,
        credible_utc_interval: tuple[int, int] | list[int] | None = None,
    ) -> dict[str, Any]:
        """Fresh closed-bracket pre-effect recheck (`SPEC-02 §4` item 5, `A-6`, `R1-B`, `L4-20`, `L4-21`).

        Re-samples opening tip, health (`txindex`, `in_ibd`, `best_header_height`, `comparison_peers`),
        live mempool, `gettxout(..., include_mempool=True)` for active seals, and live mempool
        `OP_NAME_UPDATE`s for tracked & newly supplied names, then closes the bracket AFTER all reads
        and updates the unified decision clock (`now`, `clock_watermark`, `rebracket_tip`).
        """
        self._hdr_rpc_failed = False
        self._tx_rpc_failed = False
        fresh = copy.deepcopy(chain_view)
        ob = fresh.setdefault("observation_bracket", {})
        if "initial_snapshot" not in ob:
            ob["initial_snapshot"] = {
                "end": copy.deepcopy(ob.get("end")),
                "start": copy.deepcopy(ob.get("start")),
                "tip_hash": fresh.get("tip_hash"),
                "tip_height": fresh.get("tip_height"),
            }

        # Opening recheck bracket
        re_start = self._sample_tip()
        b_info = re_start["b_info"]
        fresh["in_ibd"] = bool(b_info["initialblockdownload"])
        fresh["best_header_height"] = int(b_info["headers"])
        if re_start["mediantime"] is not None:
            fresh["tip_median_time_past"] = re_start["mediantime"]
        else:
            fresh.pop("tip_median_time_past", None)
        fresh["txindex"] = self._check_txindex(re_start["height"])
        fresh["comparison_peers"] = self._poll_comparison_peers(re_start["height"])

        mempool_ids = list(self.read_rpc("getrawmempool"))
        mempool_set = set(mempool_ids)
        mempool_txs: dict[str, dict[str, Any]] = {}
        missing_mempool_txs = False
        for mid in mempool_ids:
            mtx = self._get_raw_tx(mid, allow_mempool=True, mempool_set=mempool_set)
            if mtx is not None:
                mempool_txs[mid] = mtx
            else:
                missing_mempool_txs = True

        spent_map: dict[tuple[str, int], str] = {}
        absent_outpoints: set[tuple[str, int]] = set()
        for mtx in mempool_txs.values():
            for vin in mtx.get("vin", []):
                if "txid" in vin:
                    spent_map[(vin["txid"], int(vin["vout"]))] = mtx["txid"]

        utxo_rpc_failed = False
        recheck_funding_prevouts: dict[str, dict[str, Any]] = {}
        blocks_map = fresh.setdefault("blocks", {})
        block_times_map = fresh.setdefault("block_times", {})
        recheck_hints_map = dict(extra_spend_hints or {})
        recheck_pols: dict[str, Any] = {}
        for policy in extra_policies or []:
            try:
                recheck_pols[sl.compile_script_policy(policy)[0].hex()] = policy
            except (ValueError, KeyError, TypeError):
                pass
        for op_txid, op_vout in seal_outpoints:
            tx_entry = fresh["txs"].get(op_txid)
            created_h = (
                int(tx_entry["confirmed_height"])
                if tx_entry and tx_entry.get("confirmed_height") is not None
                else re_start["height"]
            )
            # Require a spend body for single-use policies, but allow a simple
            # revocable seal to close on a proven UTXO absence alone.
            previous_output = (tx_entry or {}).get("outputs", {}).get(str(op_vout), {})
            # H-S6-11: without extra_policies a P2WSH seal may be single_use_1_of_2, and a state frame on the
            # creating transaction marks a state seal; an absence the snapshot already proved stays a simple seal.
            prev_spk = previous_output.get("script_pubkey_hex")
            body_required = _needs_spend_body(prev_spk, recheck_pols.get(prev_spk), _slnk_action((tx_entry or {}).get("opreturn_hex")))
            if previous_output.get("absent_from_utxo") is True:
                body_required = False
            existing_hint = recheck_hints_map.get((op_txid, op_vout))
            if existing_hint is None and isinstance(tx_entry, dict):
                ex_o = (tx_entry.get("outputs") or {}).get(str(op_vout))
                if isinstance(ex_o, dict) and _is_hex64(ex_o.get("spent_by_txid")):
                    existing_hint = ex_o["spent_by_txid"]
            try:
                spender, absent = self._find_spender_cold(
                    op_txid,
                    op_vout,
                    created_h,
                    tip_height=re_start["height"],
                    mempool_txs=mempool_txs,
                    mempool_set=mempool_set,
                    spend_txid_hint=existing_hint,
                    require_spender_tx=body_required,
                )
            except RuntimeError:
                utxo_rpc_failed = True
                spender, absent = None, False
            if spender is not None:
                stxid = spender["txid"]
                spent_map[(op_txid, op_vout)] = stxid
                sp_tv = self._txd_to_view(
                    spender,
                    mempool_set,
                    spent_map,
                    absent_outpoints,
                    known_txids=set(fresh["txs"].keys()),
                    known_txs=fresh["txs"],
                    funding_prevouts_out=recheck_funding_prevouts,
                )
                fresh["txs"][stxid] = sp_tv
                if sp_tv.get("confirmed_height") is not None:
                    if isinstance(sp_tv.get("block_hash"), str):
                        blocks_map[sp_tv["block_hash"]] = int(sp_tv["confirmed_height"])
                    if sp_tv.get("block_time") is not None:
                        block_times_map[str(sp_tv["confirmed_height"])] = int(sp_tv["block_time"])
                if tx_entry and str(op_vout) in tx_entry.get("outputs", {}):
                    tx_entry["outputs"][str(op_vout)].pop("absent_from_utxo", None)
                    tx_entry["outputs"][str(op_vout)]["spent_by_txid"] = stxid
            elif absent:
                absent_outpoints.add((op_txid, op_vout))
                if tx_entry and str(op_vout) in tx_entry.get("outputs", {}):
                    tx_entry["outputs"][str(op_vout)].pop("spent_by_txid", None)
                    tx_entry["outputs"][str(op_vout)]["absent_from_utxo"] = True

        # Re-check mempool OP_NAME_UPDATEs on all tracked names AND cold-discover unseen extra_names (A-5, A-6, R2-A-03, L4-20)
        policies_by_spk: dict[str, dict[str, Any]] = {}
        for pol in (extra_policies or []):
            try:
                policies_by_spk[sl.compile_script_policy(pol)[0].hex()] = pol
            except (ValueError, KeyError, TypeError):
                pass
        recheck_collected_txs: dict[str, dict[str, Any]] = {}
        names_map = fresh.setdefault("names", {})
        regs_map = fresh.setdefault("name_registrations", {})
        names_to_check = set(names_map.keys()) | set(extra_names or [])
        for nm in sorted(names_to_check):
            nrec = names_map.get(nm)
            if isinstance(nrec, dict) and nrec.get("updates"):
                mem_u = self._discover_mempool_name_updates(
                    nm,
                    nrec["updates"][-1],
                    policies_by_spk,
                    mempool_txs,
                    recheck_collected_txs,
                    missing_mempool_txs=missing_mempool_txs,
                )
                if mem_u:
                    nrec["mempool_updates"] = mem_u
                else:
                    nrec.pop("mempool_updates", None)
                # Keep name_registrations[nm][-1] strictly in sync with names[nm] (`L4-20`)!
                nm_lins = regs_map.get(nm)
                if isinstance(nm_lins, list) and nm_lins and isinstance(nm_lins[-1], dict):
                    if nm_lins[-1].get("registration") == nrec.get("registration"):
                        if mem_u:
                            nm_lins[-1]["mempool_updates"] = copy.deepcopy(mem_u)
                        else:
                            nm_lins[-1].pop("mempool_updates", None)
            elif nm not in names_map:
                lineages = self._discover_name_lineages(
                    nm,
                    policies_by_spk,
                    recheck_collected_txs,
                    mempool_txs,
                    missing_mempool_txs=missing_mempool_txs,
                )
                if lineages:
                    names_map[nm] = lineages[-1]
                    regs_map[nm] = lineages
        for r_tid, r_txd in recheck_collected_txs.items():
            tv_r = self._txd_to_view(
                r_txd,
                mempool_set,
                spent_map,
                absent_outpoints,
                known_txids=set(fresh["txs"].keys()),
                known_txs=fresh["txs"],
                funding_prevouts_out=recheck_funding_prevouts,
            )
            fresh["txs"][r_tid] = tv_r
            if tv_r.get("confirmed_height") is not None:
                if isinstance(tv_r.get("block_hash"), str):
                    blocks_map[tv_r["block_hash"]] = int(tv_r["confirmed_height"])
                if tv_r.get("block_time") is not None:
                    block_times_map[str(tv_r["confirmed_height"])] = int(tv_r["block_time"])
        for f_tid, f_stub in recheck_funding_prevouts.items():
            if f_tid not in fresh["txs"]:
                fresh["txs"][f_tid] = f_stub
            else:
                # D19-FIX-04 #5: Merge any newly discovered outputs into an existing partial funding stub!
                ex_outs = fresh["txs"][f_tid].setdefault("outputs", {})
                for ok_n, ov_ent in f_stub.get("outputs", {}).items():
                    ex_outs.setdefault(ok_n, ov_ent)
            if f_stub.get("confirmed_height") is not None:
                if isinstance(f_stub.get("block_hash"), str):
                    blocks_map[f_stub["block_hash"]] = int(f_stub["confirmed_height"])
                if f_stub.get("block_time") is not None:
                    block_times_map[str(f_stub["confirmed_height"])] = int(f_stub["block_time"])

        # Closing recheck bracket AFTER all refreshed reads (R1-B, A-6, R3 High #1, L4-20)
        hashes_stable = self._active_hashes_unchanged()
        re_end = self._sample_tip()
        decision_now = re_end["now"]
        cred_utc = self._resolve_credible_utc_interval(credible_utc_interval, decision_now)
        fresh["node_reachable"] = bool(
            fresh.get("node_reachable", True)
            and re_start["chain_match"]
            and re_end["chain_match"]
            and not utxo_rpc_failed
            and not getattr(self, "_hdr_rpc_failed", False)
            and not getattr(self, "_tx_rpc_failed", False)
        )
        fresh["now"] = decision_now
        fresh["clock_watermark"] = re_end["clock_watermark"]
        fresh["clock_source"] = re_end["clock_source"]
        fresh["credible_utc_interval"] = cred_utc
        fresh["rebracket_tip"] = {
            "first_sight": re_end["first_sight"],
            "hash": re_end["hash"],
            "header_time": re_end["header_time"],
            "height": re_end["height"],
            "now": re_end["now"],
        }
        recheck_consistent = (
            hashes_stable
            and re_start["hash"] == re_end["hash"]
            and re_start["height"] == re_end["height"]
            and re_end["hash"] == fresh.get("tip_hash")
            and re_end["height"] == fresh.get("tip_height")
        )
        # L4-20: NEVER default missing `observation_bracket.consistent` to True!
        prev_consistent = ob.get("consistent") is True
        ob["pre_effect_rechecked"] = True
        ob["pre_effect_start"] = {"hash": re_start["hash"], "height": re_start["height"], "now": re_start["now"]}
        ob["pre_effect_end"] = {"hash": re_end["hash"], "height": re_end["height"], "now": re_end["now"]}
        ob["pre_effect_tip"] = {"hash": re_end["hash"], "height": re_end["height"], "now": re_end["now"]}
        # R3 High #1: NEVER resurrect an already-voided observation snapshot!
        ob["consistent"] = bool(prev_consistent) and recheck_consistent
        if not recheck_consistent:
            # L4-21: Wipe caches whenever a tip transition/reorg occurs during pre_effect_recheck!
            self._invalidate_caches()
        return fresh


def self_test() -> None:
    """Deterministic offline unit test covering all draft.7 ColdNamecoinObserver guarantees:
      1. Multi-registration `name_history` + cold mempool spend discovery.
      2. Arbitrary signed `pending_vout = 2` continuation traversal (`0x0d` -> `0x0e` at vout 0).
      3. Complete observation bracket: mid-read tip transition -> `CHAIN_OBSERVATION_VOID`,
         then `retry_on_tip_change=1` -> consistent bracket -> `ADMIT`.
      4. Operational persisted `clock_watermark` & `first_sight_by_hash` transactional merge + rollback refusal (`R1-B`).
      5. Fresh closed-bracket `pre_effect_recheck`: advancing clock (`R1-B`), mid-recheck tip transition -> `CHAIN_OBSERVATION_VOID`,
         last-instant mempool seal spend -> `SEAL_SPENT`, and mempool `OP_NAME_UPDATE` transfer -> `NAME_OWNER_MISMATCH` (`A-5`, `A-6`).
      6. Fail-closed `absent_from_utxo` when UTXO is missing with no spender (`A-1`).
      7. Orphaned block / reorged-out tx rejection (`A-2`) and cross-call cache invalidation on tip change (`A-3`).
      8. Unparseable `name_history` entry -> `history_truncated=True` -> `NAME_HISTORY_UNAVAILABLE` (`A-4`).
      9. Mainnet `regtest_deterministic` clock refusal (`A-9`), `txindex=False` detection (`A-11`), and duplicate `SLNK` `OP_RETURN` rejection (`H-23`).
    """
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    # 0. Early _collect_wire_hints StateRecordInclusion guard (kills L423 as semantic_fail before downstream KeyError!)
    _sri_cp_tx0 = hashlib.sha256(b"d21-sri-cp-tx0").hexdigest()
    _sri_gen_tx0 = hashlib.sha256(b"d21-sri-gen-tx0").hexdigest()
    _sri_cp_obj0 = {"payload": {"genesis_seal_outpoint": {"txid": _sri_gen_tx0, "vout": 0}, "next_log_vout": 1, "terminal": False}}
    _sri_base0 = {"batch_proof": {}, "checkpoint": _sri_cp_obj0, "checkpoint_txid": _sri_cp_tx0}
    _lop_s0: set[tuple[str, int]] = set()
    _collect_wire_hints(_sri_base0, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), log_outpoints=_lop_s0, log_genesis_outpoints=set(), log_genesis_by_txid={}, continuation_vouts_by_frame={})
    assert (_sri_cp_tx0, 1) not in _lop_s0
    for _non_sri_k0 in ("smt_proof", "act_smt_proof", "notary_act"):
        _lop_ns0: set[tuple[str, int]] = set()
        _collect_wire_hints({**_sri_base0, _non_sri_k0: {}}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), log_outpoints=_lop_ns0, log_genesis_outpoints=set(), log_genesis_by_txid={}, continuation_vouts_by_frame={})
        assert (_sri_cp_tx0, 1) in _lop_ns0
    _lop_plain0: set[tuple[str, int]] = set()
    _collect_wire_hints({"checkpoint": _sri_cp_obj0, "checkpoint_txid": _sri_cp_tx0}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), log_outpoints=_lop_plain0, log_genesis_outpoints=set(), log_genesis_by_txid={}, continuation_vouts_by_frame={})
    assert (_sri_cp_tx0, 1) in _lop_plain0

    def _assert_raises(exc_cls: type[BaseException], fn: Callable[..., Any], *a: Any, **kw: Any) -> BaseException:
        try:
            fn(*a, **kw)
        except Exception as exc:
            assert isinstance(exc, exc_cls), f"Expected {exc_cls.__name__}, got {type(exc).__name__}: {exc}"
            return exc
        raise AssertionError(f"Expected {exc_cls.__name__} to be raised")

    def _assert_ok(fn: Callable[..., Any], *a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except Exception as exc:
            raise AssertionError(f"Unexpected {type(exc).__name__}: {exc}") from exc

    # 0. Direct fast-kill unit guards (D18-M15 strict-semantic coverage for helpers, caps, clock, and RPC error contracts)
    assert _is_hex64("a" * 64) is True and _is_hex64("z" * 64) is False and _is_hex64("a" * 63) is False
    assert _is_uint32(0) is True and _is_uint32(0xFFFFFFFF) is True and _is_uint32(-1) is False and _is_uint32(0x100000000) is False
    op09_hex = sl.encode_opreturn(0x09, "11" * 32).hex()
    assert _extract_slnk_opreturn_hex([{"n": 0, "value_sat": 1, "scriptPubKey": {"hex": op09_hex}}]) is None
    assert _extract_slnk_opreturn_hex([{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": op09_hex}}]) == op09_hex
    # _collect_wire_hints strict type/field conjunctions (L276, L287, L301, L321, L342)
    _hn, _hp, _ho, _ht, _hb = set(), {}, set(), set(), set()
    _hc: dict[tuple[str, str], set[int]] = {}
    _hord: dict[str, set[int]] = {}
    _collect_wire_hints(
        [
            {"payload": {"type": "seallink-guardian/1", "activation_mode": "appointed", "pending_vout": 0x100000000, "active_vout": 0}, "signatures": {"sigs": []}},
            {"payload": {"type": "seallink-grant/1", "next_status_vout": 1, "parent": {"grant_id": "22" * 32, "ordinal": 0x100000000}}, "signatures": {"sigs": []}},
            {"payload": {"type": "seallink-log-checkpoint/1", "terminal": "invalid", "handover_next_vout": 7}, "signatures": {"sigs": []}},
            {"type": "seallink-other/1", "next_recovery_vout": 2},
            {"txid": "not-hex", "vout": 0},
        ],
        names=_hn, policies_by_spk=_hp, outpoints=_ho, txids=_ht, block_hashes=_hb,
        continuation_vouts_by_frame=_hc, used_parent_ordinals=_hord,
    )
    assert not _hc and not _ho and not _hord, f"Unexpected hints collected from mismatched types: {(_hc, _ho, _hord)}"
    # make_cli_rpc TimeoutExpired -> RuntimeError & empty stdout -> None contracts (L102, L107)
    orig_sub_run = subprocess.run
    try:
        def _fake_timeout(*_a: Any, **_kw: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd="namecoin-cli", timeout=1)
        subprocess.run = _fake_timeout  # type: ignore[assignment]
        _assert_raises(RuntimeError, make_cli_rpc(Path("/bin"), Path("/tmp"), 18332), "getblockchaininfo")
        def _fake_empty(*_a: Any, **_kw: Any) -> Any:
            return subprocess.CompletedProcess(args=["namecoin-cli"], returncode=0, stdout="   \n", stderr="")
        subprocess.run = _fake_empty  # type: ignore[assignment]
        assert make_cli_rpc(Path("/bin"), Path("/tmp"), 18332)("gettxout", "00" * 32, 0) is None
    finally:
        subprocess.run = orig_sub_run  # type: ignore[assignment]
    # ColdNamecoinObserver clock_mode / credible_utc_interval / regtest local-clock boundary checks (L477, L519, L520, L521)
    _noop_rpc = lambda m, *a: {}
    def _as_peer(fn: RpcFn) -> RpcFn:
        """A comparison-peer handle distinct from the read handle over one mock node (H-S6-15 forbids aliasing)."""
        return lambda m, *a: fn(m, *a)
    _assert_ok(ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _assert_raises(ValueError, ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="mainnet", allow_local_clock_for_testing=True)
    _assert_raises(ValueError, ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", clock_mode="invalid", allow_local_clock_for_testing=True)
    _obs_utc0 = _assert_ok(ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", clock_mode="regtest_deterministic", credible_utc_interval_fn=lambda: (0, 0))
    assert _assert_ok(_obs_utc0._resolve_credible_utc_interval, None, 100) == [0, 0]
    _obs_utc_neg = _assert_ok(ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", clock_mode="regtest_deterministic", credible_utc_interval_fn=lambda: (-1, 10))
    _assert_raises(ValueError, _obs_utc_neg._resolve_credible_utc_interval, None, 100)
    _obs_utc_inv = _assert_ok(ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", clock_mode="regtest_deterministic", credible_utc_interval_fn=lambda: (10, 9))
    _assert_raises(ValueError, _obs_utc_inv._resolve_credible_utc_interval, None, 100)
    # BUG-007 stays WONTFIX (D18-H13): no interval, provider or regtest local clock still refuses.
    _obs_utc_req = _assert_ok(ColdNamecoinObserver, _noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", clock_mode="regtest_deterministic")
    _assert_raises(ValueError, _obs_utc_req._resolve_credible_utc_interval, None, 100)
    # BUG-017: the interval must fit uint53; the exact maximum is accepted.
    assert _assert_ok(_obs_utc_req._resolve_credible_utc_interval, (0, 9007199254740991), 100) == [0, 9007199254740991]
    _assert_raises(ValueError, _obs_utc_req._resolve_credible_utc_interval, (0, 9007199254740992), 100)
    _assert_raises(ValueError, _obs_utc_req._resolve_credible_utc_interval, [9007199254740992, 9007199254740992], 100)
    # _active_confirmed_height orphan hash check (L796) and _get_block_by_height missing block (L808)
    _bh_active = "aa" * 32
    _bh_orphan = "bb" * 32
    def _mock_active_chk(m: str, *a: Any) -> Any:
        if m == "getblockheader":
            return {"height": 50, "confirmations": 3, "mediantime": 1700000000}
        if m == "getblockhash":
            return _bh_active if a[0] == 50 else None
        if m == "getblock":
            return None
        return None
    _obs_act = ColdNamecoinObserver(_mock_active_chk, [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    assert _obs_act._active_confirmed_height(_bh_orphan) is None
    assert _obs_act._active_confirmed_height(_bh_active) == (50, 1700000000)
    _assert_raises(RuntimeError, _obs_act._get_block_by_height, -1)
    # _find_spender_cold: gettxout error (L884), None->spent (L886), len(spk)==2 + confs==0 valid (L890, L901), spend_txid_hint live mempool (L971)
    _tx_u = "cc" * 32
    _tx_sp_h = "dd" * 32
    def _mk_utxo_obs(ret_val: Any = None, err: bool = False, fresh_mp: list[str] | None = None, sp_tx: dict[str, Any] | None = None) -> ColdNamecoinObserver:
        def _mr(m: str, *a: Any) -> Any:
            if m == "gettxout":
                if err:
                    raise RuntimeError("node down")
                return ret_val
            if m == "gettxspendingprevout":
                raise RuntimeError("method not found")
            if m == "getrawmempool":
                return list(fresh_mp or [])
            if m == "getrawtransaction" and sp_tx is not None and a[0] == sp_tx["txid"]:
                return sp_tx
            raise RuntimeError("error code: -5")
        return ColdNamecoinObserver(_mr, [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _assert_raises(RuntimeError, _mk_utxo_obs(err=True)._find_spender_cold, _tx_u, 0, 10, tip_height=10, mempool_txs={})
    assert _assert_ok(_mk_utxo_obs(ret_val={"scriptPubKey": {"hex": "00"}, "confirmations": 0})._find_spender_cold, _tx_u, 0, 10, tip_height=10, mempool_txs={}) == (None, False)
    assert _assert_ok(_mk_utxo_obs(ret_val=None)._find_spender_cold, _tx_u, 0, 10, tip_height=9, mempool_txs={}) == (None, True)
    _sp_tx_obj = {"txid": _tx_sp_h, "vin": [{"txid": _tx_u, "vout": 0}], "vout": []}
    # When spend_txid_hint is NOT in fresh_mset, fast hint path skipped cleanly; when IN fresh_mset & NOT in mempool_txs, returns spender!
    assert _assert_ok(_mk_utxo_obs(ret_val=None, fresh_mp=[_tx_sp_h], sp_tx=_sp_tx_obj)._find_spender_cold, _tx_u, 0, 10, tip_height=9, mempool_txs={}, spend_txid_hint=_tx_sp_h) == (_sp_tx_obj, False)
    _mp_pre = {_tx_sp_h: {"txid": _tx_sp_h, "vin": [], "vout": []}}
    assert _assert_ok(_mk_utxo_obs(ret_val=None, fresh_mp=[_tx_sp_h], sp_tx=_mp_pre[_tx_sp_h])._find_spender_cold, _tx_u, 0, 10, tip_height=9, mempool_txs=_mp_pre, spend_txid_hint=_tx_sp_h) == (None, True)
    # _continuation_vouts_for_spender: non-0x14 with vout 1 must NOT select vout 1; 0x14 with P2A vout 1 must NOT select vout 1 (L1568)
    _obs_c = ColdNamecoinObserver(_noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _v_09 = [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": op09_hex}}, {"n": 1, "value_sat": 500000, "scriptPubKey": {"hex": "0014" + "11" * 20}}]
    assert _obs_c._continuation_vouts_for_spender({"vout": _v_09}, {}, {}) == []
    _op14_hex = sl.encode_opreturn(0x14, "33" * 32).hex()
    _v_14_p2a = [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op14_hex}}, {"n": 1, "value_sat": 240, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}]
    assert _obs_c._continuation_vouts_for_spender({"vout": _v_14_p2a}, {}, {}) == []  # D19-FIX-04 #2: NEVER enqueue P2A into spend BFS!
    _v_14_nov1 = [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op14_hex}}]
    assert _obs_c._continuation_vouts_for_spender({"vout": _v_14_nov1}, {}, {}) == []
    _v_14_v1 = [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op14_hex}}, {"n": 1, "value_sat": 500000, "scriptPubKey": {"hex": "0014" + "11" * 20}}]
    assert _obs_c._continuation_vouts_for_spender({"vout": _v_14_v1}, {}, {}) == [1]
    sk1 = sl.deterministic_privkey("nc-adapter-test-own1")
    sk2 = sl.deterministic_privkey("nc-adapter-test-own2")
    sk3 = sl.deterministic_privkey("nc-adapter-test-own3")
    pk1, pk2, pk3 = sl.compressed_pubkey(sk1), sl.compressed_pubkey(sk2), sl.compressed_pubkey(sk3)
    pol1, pol2, pol3 = {"kind": "key", "pk": pk1}, {"kind": "key", "pk": pk2}, {"kind": "key", "pk": pk3}
    spk1, _ = sl.compile_script_policy(pol1)
    spk2, _ = sl.compile_script_policy(pol2)
    spk3, _ = sl.compile_script_policy(pol3)
    cred1 = sl.xonly_pubkey(sl.deterministic_privkey("nc-adapter-test-cred1"))
    cred2 = sl.xonly_pubkey(sl.deterministic_privkey("nc-adapter-test-cred2"))

    fu1_txid = hashlib.sha256(b"fu1").hexdigest()
    u1_txid = hashlib.sha256(b"u1").hexdigest()
    fu2_txid = hashlib.sha256(b"fu2").hexdigest()
    u2_txid = hashlib.sha256(b"u2").hexdigest()
    mem_xfer_txid = hashlib.sha256(b"mem-xfer").hexdigest()
    seal_txid = hashlib.sha256(b"seal").hexdigest()
    ghost_seal_txid = hashlib.sha256(b"ghost-seal").hexdigest()
    rev_txid = hashlib.sha256(b"rev-mempool").hexdigest()
    orphan_txid = hashlib.sha256(b"orphan-tx").hexdigest()
    dup_opret_txid = hashlib.sha256(b"dup-opret").hexdigest()
    bad_name_txid = hashlib.sha256(b"bad-name-op").hexdigest()

    # Pending appointment at vout=2 (non-continuation change at vout=1, OP_RETURN at vout=0!)
    disp_pk = sl.compressed_pubkey(sl.deterministic_privkey("nc-t-disp"))
    arb_pk = sl.compressed_pubkey(sl.deterministic_privkey("nc-t-arb"))
    chal_pk = sl.compressed_pubkey(sl.deterministic_privkey("nc-t-chal"))
    g_pk = sl.compressed_pubkey(sl.deterministic_privkey("nc-t-guard"))
    reg_sk = sl.deterministic_privkey("nc-t-reg")
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp_pk, arb_pk)}
    pend_pol = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 3, "keys": {"challenger": chal_pk, "disposer": disp_pk, "guardian": g_pk}}
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp_pk, g_pk)}
    vac_spk, _ = sl.compile_script_policy(vac_pol)
    pend_spk, _ = sl.compile_script_policy(pend_pol)
    act_spk, _ = sl.compile_script_policy(act_pol)
    other_spk = b"\x00\x14" + (b"\x99" * 20)

    vac_txid = hashlib.sha256(b"vac-tx").hexdigest()
    g_rec_p = {
        "activation_mode": "appointed", "active_policy": act_pol, "effective_delay_blocks": 3,
        "genesis": gen, "guardian": {"name": "id/g2", "owner_policy": pol2, "registration": {"txid": fu2_txid, "vout": 0}},
        "issuer": {"name": "id/school", "owner_policy": pol2, "registration": {"txid": fu2_txid, "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(reg_sk)]}},
        "network": "regtest", "origin_id": hashlib.sha256(b"orig").hexdigest(), "pending_policy": pend_pol,
        "pending_vout": 2, "prev_outpoint": {"txid": vac_txid, "vout": 0}, "revision": 2, "slot": 1, "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g_rec = sl.sign_envelope(g_rec_p, [reg_sk])
    pend_txid = hashlib.sha256(b"pend-vout2-tx").hexdigest()
    act_txid = hashlib.sha256(b"act-0x0e-tx").hexdigest()

    b150 = hashlib.sha256(b"blk150").hexdigest()
    b151 = hashlib.sha256(b"blk151").hexdigest()
    b200 = hashlib.sha256(b"blk200").hexdigest()
    b204 = hashlib.sha256(b"blk204").hexdigest()
    b205 = hashlib.sha256(b"blk205").hexdigest()
    b204_orphan = hashlib.sha256(b"blk204-orphan").hexdigest()

    v1_b = sl.jcs_encode({"link": {"cred": cred1}})
    v2_b = sl.jcs_encode({"link": {"cred": cred2}})
    fake_sig = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"

    fund_base_txid = hashlib.sha256(b"fund-base-150").hexdigest()
    txs: dict[str, dict[str, Any]] = {
        fund_base_txid: {"txid": fund_base_txid, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 5_000_000, "scriptPubKey": {"hex": spk1.hex()}}]},
        fu1_txid: {"txid": fu1_txid, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/school", rand=b"\x01" * 20, value=v1_b).hex()}}]},
        u1_txid: {"txid": u1_txid, "blockhash": b151, "confirmations": 54, "vin": [{"txid": fu1_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/school", value=v1_b).hex()}}]},
        fu2_txid: {"txid": fu2_txid, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/school", rand=b"\x02" * 20, value=v2_b).hex()}}]},
        u2_txid: {"txid": u2_txid, "blockhash": b204, "confirmations": 1, "vin": [{"txid": fu2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/school", value=v2_b).hex()}}]},
        mem_xfer_txid: {"txid": mem_xfer_txid, "vin": [{"txid": u2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk3, name=b"id/school", value=v2_b).hex()}}]},
        seal_txid: {"txid": seal_txid, "blockhash": b200, "confirmations": 5, "vin": [{"txid": fund_base_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]},
        ghost_seal_txid: {"txid": ghost_seal_txid, "blockhash": b200, "confirmations": 5, "vin": [{"txid": fund_base_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]},
        rev_txid: {"txid": rev_txid, "vin": [{"txid": seal_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": spk2.hex()}}]},
        orphan_txid: {"txid": orphan_txid, "blockhash": b204_orphan, "confirmations": -1, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]},
        dup_opret_txid: {
            "txid": dup_opret_txid, "blockhash": b204, "confirmations": 1, "vin": [],
            "vout": [
                {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x01, "11" * 32).hex()}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x01, "22" * 32).hex()}},
            ],
        },
        bad_name_txid: {"txid": bad_name_txid, "blockhash": b204, "confirmations": 1, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": "ff00deadbeef"}}]},
        vac_txid: {"txid": vac_txid, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": vac_spk.hex()}}]},
        pend_txid: {
            "txid": pend_txid, "blockhash": b200, "confirmations": 5,
            "vin": [{"txid": vac_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig]}],
            "vout": [
                {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0D, sl.content_addr(g_rec)).hex()}},
                {"n": 1, "scriptPubKey": {"hex": other_spk.hex()}},
                {"n": 2, "scriptPubKey": {"hex": pend_spk.hex()}},
            ],
        },
        act_txid: {
            "txid": act_txid, "blockhash": b204, "confirmations": 1,
            "vin": [{"txid": pend_txid, "vout": 2, "sequence": 3, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig]}],
            "vout": [
                {"n": 0, "scriptPubKey": {"hex": act_spk.hex()}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0E, sl.object_id(g_rec_p)).hex()}},
            ],
        },
    }
    b203 = hashlib.sha256(b"blk-203-quiet").hexdigest()
    rec0c_txid = hashlib.sha256(b"rec-0c-tx").hexdigest()
    txs[rec0c_txid] = {
        "txid": rec0c_txid,
        "blockhash": b200,
        "confirmations": 5,
        "vin": [],
        "vout": [
            {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, "33" * 32, reg_txid_hex=fu2_txid, reg_vout=0).hex()}},
        ],
    }
    hdrs = {
        b150: {"hash": b150, "height": 150, "time": 1795200000, "mediantime": 1795199900, "confirmations": 55},
        b151: {"hash": b151, "height": 151, "time": 1795200600, "mediantime": 1795200500, "confirmations": 54},
        b200: {"hash": b200, "height": 200, "time": 1795210000, "mediantime": 1795209900, "confirmations": 5},
        b203: {"hash": b203, "height": 203, "time": 1795219000, "mediantime": 1795218777, "confirmations": 2},
        b204: {"hash": b204, "height": 204, "time": 1795220000, "mediantime": 1795219900, "confirmations": 1},
        b205: {"hash": b205, "height": 205, "time": 1795220020, "mediantime": 1795219950, "confirmations": 1},
        b204_orphan: {"hash": b204_orphan, "height": 204, "time": 1795219999, "mediantime": 1795219800, "confirmations": -1},
    }
    blocks_by_h = {
        200: {"hash": b200, "tx": [txs[vac_txid], txs[pend_txid]]},
        203: {"hash": b203, "tx": []},
        204: {"hash": b204, "tx": [txs[act_txid]]},
        205: {"hash": b205, "tx": []},
    }
    active_hashes = {0: gen, 150: b150, 151: b151, 200: b200, 203: b203, 204: b204, 205: b205}
    state: dict[str, Any] = {
        "tip_h": 204,
        "tip_hash": b204,
        "mempool": [],
        "seal_spent": False,
        "gbi_calls": 0,
        "flip_on_gbi_call": None,
        "txindex_synced": True,
        "bad_name_hist": False,
        "chain_name": "regtest",
        "bad_gettxout": False,
        "gettxout_rpc_err": False,
        "name_hist_rpc_err": False,
        "corrupt_second_reg": False,
        "strip_mediantime": False,
    }
    bad_mem_name_txid = hashlib.sha256(b"bad-mem-name").hexdigest()
    txs[bad_mem_name_txid] = {
        "txid": bad_mem_name_txid,
        "vin": [{"txid": u2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": "53ff"}}],
    }

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockhash":
            h = args[0]
            if h in active_hashes:
                return active_hashes[h]
            return b200
        if method == "getblock":
            bh = args[0]
            return blocks_by_h.get(hdrs[bh]["height"], {"hash": bh, "tx": []})
        if method == "getblockchaininfo":
            state["gbi_calls"] += 1
            if state["flip_on_gbi_call"] is not None and state["gbi_calls"] == state["flip_on_gbi_call"]:
                state["tip_h"] = 205
                state["tip_hash"] = b205
            gbi_out: dict[str, Any] = {
                "chain": state["chain_name"],
                "blocks": state["tip_h"],
                "headers": state["tip_h"],
                "bestblockhash": state["tip_hash"],
                "initialblockdownload": False,
            }
            if not state["strip_mediantime"]:
                gbi_out["mediantime"] = hdrs[state["tip_hash"]]["mediantime"]
            return gbi_out
        if method == "getindexinfo":
            return {"txindex": {"synced": state["txindex_synced"], "best_block_height": state["tip_h"]}} if state["txindex_synced"] else {}
        if method == "getblockheader":
            h_res = dict(hdrs[args[0]])
            if state["strip_mediantime"]:
                h_res.pop("mediantime", None)
            return h_res
        if method == "getrawmempool":
            return list(state["mempool"])
        if method == "getrawtransaction":
            return txs[args[0]]
        if method == "gettxout":
            txid_q, vout_q = args[0], args[1]
            if state["gettxout_rpc_err"]:
                raise RuntimeError("namecoin-cli gettxout failed: RPC timeout")
            if state["bad_gettxout"]:
                return {}
            if (txid_q, vout_q) in state.get("spent_utxos", set()):
                return None
            if txid_q == vac_txid and vout_q == 0:
                return None
            if txid_q == pend_txid and vout_q == 2:
                return None
            if txid_q == ghost_seal_txid and vout_q == 0:
                return None  # A-1: missing from UTXO set with NO spender anywhere!
            if txid_q == seal_txid and vout_q == 0 and state["seal_spent"]:
                return None
            return {"confirmations": 1, "scriptPubKey": {"hex": spk1.hex()}}
        if method == "name_history":
            nm_q = args[0]
            if nm_q == "id/rpc-err" and state["name_hist_rpc_err"]:
                raise RuntimeError("namecoin-cli name_history failed: connection reset by peer")
            if nm_q == "id/no-method" and state["name_hist_rpc_err"]:
                raise RuntimeError("namecoin-cli name_history failed: error code -32601: Method not found")
            if nm_q == "id/no-history-flag" and state["name_hist_rpc_err"]:
                raise RuntimeError("namecoin-cli name_history failed: error code -1: -namehistory is not enabled")
            if nm_q == "id/missing":
                raise RuntimeError("namecoin-cli name_history failed: error code -4: name not found")
            if nm_q == "id/corrupt" and state["bad_name_hist"]:
                return [{"txid": bad_name_txid, "vout": 0, "height": 204}]
            if nm_q == "id/school":
                items = [
                    {"txid": fu1_txid, "vout": 0, "height": 150},
                    {"txid": u1_txid, "vout": 0, "height": 151},
                    {"txid": fu2_txid, "vout": 0, "height": 200},
                    {"txid": u2_txid, "vout": 0, "height": 204},
                ]
                if state["corrupt_second_reg"]:
                    items.append({"txid": bad_name_txid, "vout": 0, "height": 204})
                return items
            return []
        raise RuntimeError(f"Unexpected mock RPC: {method}")

    def mock_compare_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": state["tip_h"], "headers": state["tip_h"], "bestblockhash": state["tip_hash"], "initialblockdownload": False}
        if method == "getblockhash":
            return active_hashes[args[0]]
        raise RuntimeError(f"Unexpected mock compare RPC: {method}")

    # A qualified regtest snapshot still checks both nodes' native chain IDs.
    qualified = ColdNamecoinObserver(mock_rpc, [("peer", mock_compare_rpc)], network="namecoin:regtest",
                                     allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    snapshot = qualified.build_chain_view()
    assert snapshot["network"] == "namecoin:regtest" and snapshot["node_reachable"]
    assert snapshot["comparison_peers"][0]["healthy"]
    assert sv.ChainView(snapshot).name_expiry_blocks == 30
    _assert_raises(ValueError, ColdNamecoinObserver, mock_rpc, [("peer", mock_compare_rpc)],
                   network="namecoin:main", clock_mode="regtest_deterministic")
    state["gbi_calls"] = 0

    # Test 0 (A-9): regtest_deterministic clock MUST be rejected on mainnet!
    try:
        ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="main", clock_mode="regtest_deterministic")
        raise AssertionError("Expected ValueError for regtest_deterministic on main")
    except ValueError:
        pass

    # Test 1 + 2: Multi-registration name_history + pending_vout=2 traversal + sequence + block_time + closed bracket!
    obs = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    # A synced txindex at the opening tip is sufficient without a further block.
    assert obs._check_txindex(state["tip_h"]) is True
    assert obs._check_txindex(state["tip_h"] + 1) is False
    cv_dict = obs.build_chain_view(
        wire_objects=[g_rec],
        extra_names=["id/school"],
        extra_outpoints=[(seal_txid, 0), (ghost_seal_txid, 0)],
        extra_txids=[orphan_txid, dup_opret_txid],
        extra_block_hashes=[b204_orphan],
        extra_policies=[pol1, pol2],
    )
    assert state["gbi_calls"] == 2 and cv_dict["observation_bracket"]["consistent"] is True
    assert cv_dict["clock_source"] == "regtest_deterministic"
    assert cv_dict["tip_median_time_past"] == hdrs[b204]["mediantime"]
    assert cv_dict["txs"][vac_txid]["outputs"]["0"]["spent_by_txid"] == pend_txid
    assert cv_dict["txs"][pend_txid]["outputs"]["2"]["spent_by_txid"] == act_txid
    assert cv_dict["txs"][act_txid]["inputs"][0]["sequence"] == 3
    assert cv_dict["txs"][act_txid]["block_time"] == hdrs[b204]["mediantime"]
    assert cv_dict["txs"][act_txid]["block_hash"] == b204
    # A-1: ghost_seal_txid:0 MUST be marked absent_from_utxo=True!
    assert cv_dict["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is True
    # A-2: orphaned tx & orphaned block MUST NOT enter active chain view!
    assert orphan_txid not in cv_dict["txs"]
    assert orphan_txid in cv_dict["absent_txids"]
    # A changed intermediate hash voids a sample even when the tip is unchanged.
    assert obs._active_hashes_unchanged()
    obs._active_hash_by_height[200] = b204_orphan
    assert not obs._active_hashes_unchanged()
    obs._active_hash_by_height[200] = b200
    assert obs._active_hashes_unchanged()
    assert b204_orphan not in cv_dict["blocks"]

    # A failed closing read invalidates the bracket. A block body received for
    # a different hash cannot populate the cache or preclude a clean retry.
    def _unstable_read(method: str, *args: Any) -> Any:
        if method == "getblockhash" and args[0] == 200:
            raise RuntimeError("block hash read unavailable")
        if method == "getblock" and args[0] == b204:
            return {"hash": b204_orphan, "tx": []}
        return mock_rpc(method, *args)

    unstable = ColdNamecoinObserver(_unstable_read, [("peer-a", mock_compare_rpc)], network="regtest",
                                    allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    unstable._active_hash_by_height[200] = active_hashes[200]
    assert unstable._active_hashes_unchanged() is False and unstable._hdr_rpc_failed
    err_block = _assert_raises(RuntimeError, unstable._get_block_by_height, 204)
    assert "Block hash changed" in str(err_block) and 204 not in unstable._block_cache
    unstable.read_rpc = mock_rpc
    assert unstable._get_block_by_height(204)["hash"] == b204
    # H-23: duplicate SLNK OP_RETURN tx MUST carry both in opreturns[] and decode to None!
    assert len(cv_dict["txs"][dup_opret_txid]["opreturns"]) == 2
    assert "opreturn_hex" not in cv_dict["txs"][dup_opret_txid]

    ch = sv.ChainView(cv_dict)
    v_strict = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, require_jsonschema=True, require_observation_bracket=True)
    assert v_strict.check_chain_observation(ch) is None
    assert v_strict._decode_opreturn_tx(ch.get_tx(dup_opret_txid)) is None
    st_ghost, err_ghost, _ = v_strict.evaluate_seal({"txid": ghost_seal_txid, "vout": 0, "script_policy": pol1}, ch)
    assert st_ghost == "revoked" and err_ghost == "SEAL_SPENT"
    cur_rec, cur_err = v_strict.resolve_name("id/school", ch, expected_owner_policy=pol2, expected_registration={"txid": fu2_txid, "vout": 0})
    assert cur_err is None and cur_rec is not None and cur_rec["_value_obj"]["link"]["cred"] == cred2
    old_rec, old_err = v_strict.resolve_name("id/school", ch, expected_owner_policy=pol1, expected_registration={"txid": fu1_txid, "vout": 0}, at_height=157)
    assert old_err is None and old_rec is not None and old_rec["_value_obj"]["link"]["cred"] == cred1

    # Test 3: Mid-read tip transition -> without retry MUST refuse CHAIN_OBSERVATION_VOID; with retry=1 -> ADMIT!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, 2
    cv_void = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").build_chain_view(extra_names=["id/school"], retry_on_tip_change=0)
    assert cv_void["observation_bracket"]["consistent"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_void)) == "CHAIN_OBSERVATION_VOID"

    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, 2
    cv_retried = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").build_chain_view(extra_names=["id/school"], retry_on_tip_change=1)
    assert cv_retried["observation_bracket"]["consistent"] is True and cv_retried["observation_bracket"]["attempts"] == 2
    assert v_strict.check_chain_observation(sv.ChainView(cv_retried)) is None

    # Test 4 (R1-B): Transactional persisted clock_watermark & earliest first_sight_by_hash + rollback detection!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, None
    with tempfile.TemporaryDirectory(prefix="seallink-obs-state-") as td:
        sp = Path(td) / "obs-state.json"
        now_box = [1795220100]
        obs_op1 = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="operational", clock_now_fn=lambda: now_box[0], state_path=sp)
        cv_op1 = obs_op1.build_chain_view(extra_names=["id/school"])
        assert cv_op1["clock_source"] == "operational_persisted" and cv_op1["tip_first_sight"] == 1795220100
        assert v_strict.check_chain_observation(sv.ChainView(cv_op1)) is None
        # Sibling observer advances clock on disk; obs_op1 re-reads & preserves earliest first_sight!
        obs_op_fast = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="operational", clock_now_fn=lambda: 1795220200, state_path=sp)
        cv_fast = obs_op_fast.build_chain_view(extra_names=["id/school"])
        assert cv_fast["tip_first_sight"] == 1795220100
        # Fresh instance with clock rollback (1795220150 < persisted 1795220200) -> CHAIN_CLOCK_ERROR!
        obs_op2 = ColdNamecoinObserver(mock_rpc, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="operational", clock_now_fn=lambda: 1795220150, state_path=sp)
        cv_op2 = obs_op2.build_chain_view(extra_names=["id/school"])
        assert v_strict.check_chain_observation(sv.ChainView(cv_op2)) == "CHAIN_CLOCK_ERROR"
        # R1-B: pre_effect_recheck updates unified `now` as wall clock advances & detects stale tip!
        now_box[0] = 1795224000  # > 3600s after tip_first_sight 1795220100
        cv_stale = obs_op1.pre_effect_recheck(cv_op1, [(seal_txid, 0)])
        assert cv_stale["now"] == 1795224000
        assert v_strict.check_chain_observation(sv.ChainView(cv_stale), risk_class=1) == "CHAIN_TIP_STALE"

    # Test 5 (A-5, A-6, R1-B): pre_effect_recheck catches mempool seal spend + mempool OP_NAME_UPDATE + mid-recheck tip move!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, None
    state["mempool"] = [rev_txid, mem_xfer_txid]
    state["seal_spent"] = True
    cv_pre = obs.pre_effect_recheck(cv_dict, [(seal_txid, 0)])
    assert cv_pre["observation_bracket"]["pre_effect_rechecked"] is True
    assert cv_pre["observation_bracket"]["consistent"] is True
    assert cv_pre["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] == rev_txid
    assert cv_pre["txs"][rev_txid]["in_mempool"] is True
    # A-5: mempool transfer to unseen spk3 MUST trigger NAME_OWNER_MISMATCH in resolve_role_policy!
    ch_pre = sv.ChainView(cv_pre)
    nrec_pre, nerr_pre = v_strict.resolve_name("id/school", ch_pre, expected_owner_policy=pol2, expected_registration={"txid": fu2_txid, "vout": 0})
    assert nerr_pre is None and nrec_pre is not None
    _, rerr_pre = v_strict.resolve_role_policy(nrec_pre, "cred", recent_block_height=204)
    assert rerr_pre == "NAME_OWNER_MISMATCH"

    # Mid-recheck tip transition (between re_start and re_end) MUST fail closed CHAIN_OBSERVATION_VOID!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, 2
    cv_pre_void = obs.pre_effect_recheck(cv_dict, [(seal_txid, 0)])
    assert cv_pre_void["observation_bracket"]["consistent"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_pre_void)) == "CHAIN_OBSERVATION_VOID"

    # Test 6 (A-4): Unparseable name_history entry -> history_truncated=True -> NAME_HISTORY_UNAVAILABLE!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, None
    state["mempool"] = []
    state["bad_name_hist"] = True
    cv_bad_nm = obs.build_chain_view(extra_names=["id/corrupt"])
    assert cv_bad_nm["names"]["id/corrupt"].get("history_truncated") is True
    _, bad_err = v_strict.resolve_name("id/corrupt", sv.ChainView(cv_bad_nm))
    assert bad_err == "NAME_HISTORY_UNAVAILABLE"

    # Test 7 (A-11): Unsynced/missing txindex -> txindex=False -> CHAIN_UNHEALTHY!
    state["txindex_synced"] = False
    cv_notx = obs.build_chain_view(extra_names=["id/school"])
    assert cv_notx["txindex"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_notx)) == "CHAIN_UNHEALTHY"
    state["txindex_synced"] = True

    # Test 8 (R3 High #1): pre_effect_recheck MUST NOT resurrect a voided snapshot (`consistent=False`)!
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, None
    cv_resurrect = obs.pre_effect_recheck(cv_void, [(seal_txid, 0)])
    assert cv_resurrect["observation_bracket"]["consistent"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_resurrect)) == "CHAIN_OBSERVATION_VOID"

    # Test 9 (A-11): Chain network mismatch in getblockchaininfo -> node_reachable=False -> CHAIN_UNHEALTHY!
    state["chain_name"] = "main"
    cv_bad_chain = obs.build_chain_view(extra_names=["id/school"])
    assert cv_bad_chain["node_reachable"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_bad_chain)) == "CHAIN_UNHEALTHY"
    state["chain_name"] = "regtest"

    # Test 10 (A-13 / D8-M2): Malformed gettxout ({}) OR transient gettxout RPC timeout -> node_reachable=False -> CHAIN_UNHEALTHY (ZERO permanent closures!)
    state["bad_gettxout"] = True
    state["seal_spent"] = False
    cv_bad_utxo = obs.build_chain_view(extra_outpoints=[(seal_txid, 0)])
    assert cv_bad_utxo["node_reachable"] is False
    assert cv_bad_utxo["txs"][seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True
    assert v_strict.check_chain_observation(sv.ChainView(cv_bad_utxo)) == "CHAIN_UNHEALTHY"
    state["bad_gettxout"] = False

    state["gettxout_rpc_err"] = True
    cv_rpc_utxo = obs.build_chain_view(extra_outpoints=[(seal_txid, 0)])
    assert cv_rpc_utxo["node_reachable"] is False
    assert cv_rpc_utxo["txs"][seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True
    assert v_strict.check_chain_observation(sv.ChainView(cv_rpc_utxo)) == "CHAIN_UNHEALTHY"
    cv_pre_rpc_utxo = obs.pre_effect_recheck(cv_dict, [(seal_txid, 0)])
    assert cv_pre_rpc_utxo["node_reachable"] is False
    assert v_strict.check_chain_observation(sv.ChainView(cv_pre_rpc_utxo)) == "CHAIN_UNHEALTHY"
    state["gettxout_rpc_err"] = False

    # Test 11 (R2-A-01 / R2-A-02 / D8-M2 / L-4): Transient name_history RPC error, -1 -namehistory disabled, & -32601 Method not found -> history_truncated=True; corrupt 2nd reg does NOT taint clean 1st reg!
    state["name_hist_rpc_err"] = True
    state["corrupt_second_reg"] = True
    cv_nh = obs.build_chain_view(extra_names=["id/rpc-err", "id/no-method", "id/no-history-flag", "id/missing", "id/school"], extra_policies=[pol1, pol2])
    assert "id/rpc-err" in cv_nh["names"] and cv_nh["names"]["id/rpc-err"].get("history_truncated") is True
    assert "id/no-method" in cv_nh["names"] and cv_nh["names"]["id/no-method"].get("history_truncated") is True
    assert "id/no-history-flag" in cv_nh["names"] and cv_nh["names"]["id/no-history-flag"].get("history_truncated") is True
    assert "id/missing" not in cv_nh["names"]
    assert v_strict.resolve_name("id/rpc-err", sv.ChainView(cv_nh))[1] == "NAME_HISTORY_UNAVAILABLE"
    assert v_strict.resolve_name("id/no-method", sv.ChainView(cv_nh))[1] == "NAME_HISTORY_UNAVAILABLE"
    assert v_strict.resolve_name("id/no-history-flag", sv.ChainView(cv_nh))[1] == "NAME_HISTORY_UNAVAILABLE"
    # Even WITH an expected_registration pin, truncated history MUST return NAME_HISTORY_UNAVAILABLE (not NAME_OWNER_MISMATCH / NAME_NOT_FOUND)!
    assert v_strict.resolve_name("id/no-history-flag", sv.ChainView(cv_nh), expected_registration={"txid": fu1_txid, "vout": 0})[1] == "NAME_HISTORY_UNAVAILABLE"
    assert v_strict.resolve_name("id/missing", sv.ChainView(cv_nh))[1] == "NAME_NOT_FOUND"
    # Second reg is tainted, while clean historical first reg still resolves at height 157!
    assert cv_nh["names"]["id/school"].get("history_truncated") is True
    hist_rec, hist_err = v_strict.resolve_name(
        "id/school", sv.ChainView(cv_nh), expected_owner_policy=pol1, expected_registration={"txid": fu1_txid, "vout": 0}, at_height=157
    )
    assert hist_err is None and hist_rec is not None and hist_rec["_value_obj"]["link"]["cred"] == cred1
    state["name_hist_rpc_err"] = False
    state["corrupt_second_reg"] = False

    # Test 12 (R2-A-03): Unparseable mempool OP_NAME_UPDATE spending watched name -> fail closed NAME_HISTORY_UNAVAILABLE!
    state["mempool"] = [bad_mem_name_txid]
    cv_bad_mem = obs.build_chain_view(extra_names=["id/school"], extra_policies=[pol1, pol2])
    ch_bm = sv.ChainView(cv_bad_mem)
    nrec_bm, nerr_bm = v_strict.resolve_name("id/school", ch_bm, expected_owner_policy=pol2, expected_registration={"txid": fu2_txid, "vout": 0})
    assert nerr_bm is None and nrec_bm is not None
    _, rerr_bm = v_strict.resolve_role_policy(nrec_bm, "cred", recent_block_height=204)
    assert rerr_bm == "NAME_HISTORY_UNAVAILABLE"
    state["mempool"] = []

    # Test 13 (SPEC-02 §4 / SPEC-04 §6): Quiet recovery maturity block (h_rec=200 + delay_blocks=3 -> 203, zero txs) gets verified MTP automatically!
    mock_origin_hint = {"payload": {"name_recovery": {"mode": "dual_party_delayed", "delay_blocks": 3}}}
    cv_quiet = obs.build_chain_view(wire_objects=[mock_origin_hint], extra_txids=[rec0c_txid])
    assert cv_quiet["block_times"].get("203") == 1795218777, f"Expected quiet maturity MTP 1795218777, got {cv_quiet['block_times']}"

    # Test 14 (SPEC-02 §4): Missing mediantime in RPC header MUST NOT fall back to header.time (fails closed -> None/omitted)!
    obs._invalidate_caches()
    state["strip_mediantime"] = True
    cv_nomtp = obs.build_chain_view(wire_objects=[mock_origin_hint], extra_txids=[rec0c_txid])
    assert "tip_median_time_past" not in cv_nomtp
    assert "203" not in cv_nomtp["block_times"]
    assert "204" not in cv_nomtp["block_times"]
    assert "block_time" not in cv_nomtp["txs"][rec0c_txid]
    state["strip_mediantime"] = False
    obs._invalidate_caches()

    # Test 15 (draft.11 / draft.13 BLK-2 + M-6 + H-4 + H-11):
    # Canonical 0x14 next_log_vout=1 + 20-hop backward walk (>16-hop limit) + 0x13 quiet maturity MTP + nVersion +
    # blocks_view referential integrity (M06) + P2A mempool non-collision (H-4) + P2WSH multisig recovery + firstupdate_self_funded (H-11)!
    log_gen_txid = hashlib.sha256(b"log-gen-tx").hexdigest()
    log_cp1_txid = hashlib.sha256(b"log-cp1-tx").hexdigest()
    log_cp2_txid = hashlib.sha256(b"log-cp2-tx").hexdigest()
    reb13_txid = hashlib.sha256(b"reb-13-tx").hexdigest()
    log_id_t = sl.compute_log_id("regtest", gen, "notary", "id/school", {"txid": fu2_txid, "vout": 0}, {"txid": log_gen_txid, "vout": 0})
    cp1_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": gen,
        "genesis_seal_outpoint": {"txid": log_gen_txid, "vout": 0},
        "issuer": {"name": "id/school", "owner_policy": pol2, "registration": {"txid": fu2_txid, "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(reg_sk)]}},
        "log_id": log_id_t,
        "network": "regtest",
        "next_log_policy": pol2,
        "next_log_vout": 1,
        "prev_log_outpoint": {"txid": log_gen_txid, "vout": 0},
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [reg_sk])
    cp1_sid = sl.checkpoint_state_id(cp1_p)
    cp2_p = dict(cp1_p, seq=2, prev_checkpoint_id=cp1_sid, prev_log_outpoint={"txid": log_cp1_txid, "vout": 1}, terminal=True, checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_sid)]).hex())
    cp2_p.pop("next_log_vout")
    cp2_p.pop("next_log_policy")
    cp2_env = sl.sign_envelope(cp2_p, [reg_sk])
    txs[log_gen_txid] = {"txid": log_gen_txid, "version": 2, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    txs[log_cp1_txid] = {
        "txid": log_cp1_txid, "version": 2, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": log_gen_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [
            {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex()}},
            {"n": 1, "scriptPubKey": {"hex": spk2.hex()}},
            {"n": 2, "scriptPubKey": {"hex": other_spk.hex()}},
        ],
    }
    txs[log_cp2_txid] = {
        "txid": log_cp2_txid, "version": 2, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": log_cp1_txid, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex()}}],
    }
    txs[reb13_txid] = {
        "txid": reb13_txid, "version": 0x7100, "blockhash": b200, "confirmations": 5,
        "vin": [], "vout": [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "44" * 32, b2_reg_txid_hex=fu2_txid, b2_reg_vout=0, delay_blocks=3).hex()}}],
    }
    blocks_by_h[200]["tx"].extend([txs[log_gen_txid], txs[log_cp1_txid]])
    blocks_by_h[204]["tx"].append(txs[log_cp2_txid])
    state["spent_utxos"] = {(log_gen_txid, 0), (log_cp1_txid, 1)}
    txs[u2_txid]["version"] = 0x7100
    state["corrupt_second_reg"] = True
    # Notice: NO reb_hint passed — 80B self-describing 0x13 delay_blocks=3 + b2_reg_txid=fu2_txid discovered cold!
    cv_d11 = obs.build_chain_view(
        wire_objects=[cp1_env, cp2_env],
        extra_txids=[reb13_txid],
        extra_policies=[pol1, pol2],
    )
    assert cv_d11["txs"][log_gen_txid]["outputs"]["0"]["spent_by_txid"] == log_cp1_txid
    assert cv_d11["txs"][log_cp1_txid]["outputs"]["1"]["spent_by_txid"] == log_cp2_txid
    assert cv_d11["txs"][reb13_txid]["version"] == 0x7100
    assert cv_d11["block_times"].get("203") == 1795218777
    assert cv_d11["names"]["id/school"]["first_error_height"] == 204
    assert cv_d11["names"]["id/school"]["updates"][-1]["version"] == 0x7100
    # M06: Every confirmed tx's block_hash MUST exist in cv["blocks"] with matching confirmed_height!
    for tid_m6, tv_m6 in cv_d11["txs"].items():
        if tv_m6.get("confirmed_height") is not None:
            assert tv_m6.get("block_hash") in cv_d11["blocks"], f"Missing block_hash in blocks for {tid_m6}"
            assert cv_d11["blocks"][tv_m6["block_hash"]] == tv_m6["confirmed_height"]
    state["corrupt_second_reg"] = False

    # Test 16 (BLK-2): 20-hop 0x14 backward walk presenting ONLY the head txid (exceeds max_spend_hops=16!)
    chain_gen_txid = hashlib.sha256(b"log20-gen").hexdigest()
    txs[chain_gen_txid] = {"txid": chain_gen_txid, "version": 2, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    prev_tid_20, prev_v_20 = chain_gen_txid, 0
    chain20_txids: list[str] = []
    for step_i in range(1, 21):
        st_txid = hashlib.sha256(f"log20-hop-{step_i}".encode()).hexdigest()
        vouts_20: list[dict[str, Any]] = [
            {"n": 0, "value": 0.0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, f"{step_i:064x}").hex()}},
        ]
        if step_i < 20:
            vouts_20.append({"n": 1, "scriptPubKey": {"hex": spk2.hex()}})
        txs[st_txid] = {
            "txid": st_txid, "version": 2, "blockhash": b200, "confirmations": 5,
            "vin": [{"txid": prev_tid_20, "vout": prev_v_20, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
            "vout": vouts_20,
        }
        chain20_txids.append(st_txid)
        prev_tid_20, prev_v_20 = st_txid, 1
    cv_20 = obs.build_chain_view(extra_txids=[chain20_txids[-1]], extra_outpoints=[(chain_gen_txid, 0)])
    assert all(t in cv_20["txs"] for t in chain20_txids), "Backward 0x14 walk MUST fetch all 20 hops!"
    assert cv_20["txs"][chain_gen_txid]["outputs"]["0"]["spent_by_txid"] == chain20_txids[0]
    assert cv_20["txs"][chain20_txids[18]]["outputs"]["1"]["spent_by_txid"] == chain20_txids[19]

    # Test 17 (H-4 / R12-M2): Mempool OP_NAME_UPDATE carrying P2A output (51024e73) MUST NOT trigger unparseable=True!
    p2a_mem_txid = hashlib.sha256(b"p2a-mem-name").hexdigest()
    txs[p2a_mem_txid] = {
        "txid": p2a_mem_txid,
        "vin": [{"txid": u2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [
            {"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/school", value=v2_b).hex()}},
            {"n": 1, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}},
        ],
    }
    state["mempool"] = [p2a_mem_txid]
    cv_p2a = obs.build_chain_view(extra_names=["id/school"], extra_policies=[pol1, pol2])
    mem_us_p2a = cv_p2a["names"]["id/school"].get("mempool_updates", [])
    assert len(mem_us_p2a) == 1 and not mem_us_p2a[0].get("unparseable"), f"P2A falsely triggered unparseable: {mem_us_p2a}"
    state["mempool"] = []

    # Test 18 (M-6 + H-11): P2WSH 2-of-2 recovery from wit[-1], firstupdate_self_funded=True, spend_txid hint O(1), & linear tip advance cache retention!
    ms_pks = sorted([pk1, pk2])
    ms_pol = {"kind": "multisig", "m": 2, "pks": ms_pks}
    ms_spk, ms_ws = sl.compile_script_policy(ms_pol)
    assert ms_ws is not None
    nn_self_txid = hashlib.sha256(b"nn-self").hexdigest()
    fu_ms_txid = hashlib.sha256(b"fu-ms").hexdigest()
    u_ms_txid = hashlib.sha256(b"u-ms").hexdigest()
    txs[nn_self_txid] = {
        "txid": nn_self_txid, "blockhash": b200, "confirmations": 5, "vin": [],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", ms_spk, hash20=sl.hash160(b"\x07" * 20 + b"id/ms")).hex()}}],
    }
    txs[fu_ms_txid] = {
        "txid": fu_ms_txid, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": nn_self_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig, fake_sig, ms_ws.hex()]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", ms_spk, name=b"id/ms", rand=b"\x07" * 20, value=v2_b).hex()}}],
    }
    txs[u_ms_txid] = {
        "txid": u_ms_txid, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": fu_ms_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig, fake_sig, ms_ws.hex()]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/ms", value=v2_b).hex()}}],
    }
    orig_nh = mock_rpc

    def mock_rpc_ext(method: str, *args: Any) -> Any:
        if method == "name_history" and args[0] == "id/ms":
            return [{"txid": fu_ms_txid, "vout": 0, "height": 200}, {"txid": u_ms_txid, "vout": 0, "height": 204}]
        if method == "name_history" and args[0] == "id/forbidden403":
            raise RuntimeError("namecoin-cli name_history failed: error: HTTP 403 Forbidden")
        return orig_nh(method, *args)

    obs_ext = ColdNamecoinObserver(mock_rpc_ext, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    # Notice: NO extra_policies passed for ms_pol — derived purely from P2WSH wit[-1]!
    cv_ms = obs_ext.build_chain_view(extra_names=["id/ms", "id/forbidden403"])
    ms_us = cv_ms["names"]["id/ms"]["updates"]
    assert ms_us[0]["owner_policy"] == ms_pol, f"Expected P2WSH multisig derived from wit[-1], got {ms_us[0]['owner_policy']}"
    assert ms_us[0]["firstupdate_self_funded"] is True
    assert cv_ms["names"]["id/forbidden403"].get("history_truncated") is True
    # Linear tip advance 204 -> 205 keeps confirmed block 200 cached!
    obs_ext._get_block_by_height(200)
    assert 200 in obs_ext._block_cache
    state["tip_h"], state["tip_hash"] = 205, b205
    obs_ext._sample_tip()
    assert 200 in obs_ext._block_cache, "Linear tip advance MUST preserve immutable confirmed block cache!"
    # Reorg at same height 205 -> b204_orphan MUST still wipe caches (A-3)!
    state["tip_hash"] = b204_orphan
    obs_ext._sample_tip()
    assert 200 not in obs_ext._block_cache, "Reorg MUST invalidate caches (A-3)!"
    state["tip_h"], state["tip_hash"] = 204, b204

    # Test 19 (D17-B15 / L5-B07): P2WSH branch OwnerScriptPolicy (`either_of_2` OP_IF/OP_ELSE & `arbiter_or_both`) cold recovery from wit[-1]!
    pk4 = sl.compressed_pubkey(sl.deterministic_privkey("nc-adapter-test-own4"))
    br_sub = {"m": 2, "pks": sorted([pk1, pk4])}
    br_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(pk2, br_sub)}
    br_spk, br_ws = sl.compile_script_policy(br_pol)
    assert br_ws is not None
    p_a, p_b = sorted([pk1, pk2])
    arb_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": p_a, "arbiter": pk3, "b": p_b}}
    arb_spk, arb_ws = sl.compile_script_policy(arb_pol)
    assert arb_ws is not None
    fu_br_txid = hashlib.sha256(b"fu-branch").hexdigest()
    u_br_txid = hashlib.sha256(b"u-branch").hexdigest()
    u_br2_txid = hashlib.sha256(b"u-branch2").hexdigest()
    txs[fu_br_txid] = {
        "txid": fu_br_txid, "blockhash": b200, "confirmations": 5, "vin": [],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", br_spk, name=b"id/br", rand=b"\x08" * 20, value=v1_b).hex()}}],
    }
    txs[u_br_txid] = {
        "txid": u_br_txid, "blockhash": b203, "confirmations": 2,
        "vin": [{"txid": fu_br_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, "01", br_ws.hex()]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", arb_spk, name=b"id/br", value=v2_b).hex()}}],
    }
    txs[u_br2_txid] = {
        "txid": u_br2_txid, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": u_br_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, "01", arb_ws.hex()]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/br", value=v2_b).hex()}}],
    }

    def mock_rpc_d17(method: str, *args: Any) -> Any:
        if method == "name_history" and args[0] == "id/br":
            return [
                {"txid": fu_br_txid, "vout": 0, "height": 200},
                {"txid": u_br_txid, "vout": 0, "height": 203},
                {"txid": u_br2_txid, "vout": 0, "height": 204},
            ]
        if method == "getblockheader" and args[0] == "ff" * 32:
            raise RuntimeError("namecoin-cli getblockheader failed: error code: -5\nerror message:\nBlock not found")
        if method == "gettxspendingprevout":
            raise RuntimeError("error code: -32601: Method not found")
        return mock_rpc_ext(method, *args)

    obs_d17 = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv_br = obs_d17.build_chain_view(extra_names=["id/br"])
    br_us = cv_br["names"]["id/br"]["updates"]
    assert br_us[0]["owner_policy"] == br_pol, f"Expected either_of_2 branch policy, got {br_us[0]['owner_policy']}"
    assert br_us[1]["owner_policy"] == arb_pol, f"Expected arbiter_or_both branch policy, got {br_us[1]['owner_policy']}"

    # Test 20 (D17-H24 / L4-14): Spend-chain truncation beyond max_spend_hops MUST fail closed CHAIN_UNHEALTHY when leaf is spent!
    hop_root_txid = hashlib.sha256(b"hop-root").hexdigest()
    hop1_txid = hashlib.sha256(b"hop-1").hexdigest()
    hop2_txid = hashlib.sha256(b"hop-2").hexdigest()
    txs[hop_root_txid] = {"txid": hop_root_txid, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    txs[hop1_txid] = {
        "txid": hop1_txid, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": hop_root_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}],
    }
    txs[hop2_txid] = {
        "txid": hop2_txid, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": hop1_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    blocks_by_h[200]["tx"].extend([txs[hop_root_txid], txs[hop1_txid]])
    blocks_by_h[204]["tx"].append(txs[hop2_txid])
    state["spent_utxos"] = {(hop_root_txid, 0), (hop1_txid, 0)}
    # With max_spend_hops=0, hop1_txid:0 is queued at hop=1 (>0) and gettxout returns None -> node_reachable=False!
    # NB-S6-03: only a declared state-carrying seal (here a status_seal) walks a frameless spend into its known-policy output.
    _hop_wire = [{"status_seal": {"txid": hop_root_txid, "vout": 0}}]
    cv_trunc = obs_d17.build_chain_view(wire_objects=_hop_wire, extra_policies=[pol1], max_spend_hops=0)
    assert cv_trunc["node_reachable"] is False, "Truncated spent chain beyond max_spend_hops MUST fail closed!"
    assert v_strict.check_chain_observation(sv.ChainView(cv_trunc)) == "CHAIN_UNHEALTHY"
    # With default max_spend_hops=257, hop2_txid:0 is unspent -> node_reachable=True!
    cv_full_hop = obs_d17.build_chain_view(wire_objects=_hop_wire, extra_policies=[pol1])
    assert cv_full_hop["node_reachable"] is True
    assert cv_full_hop["txs"][hop1_txid]["outputs"]["0"]["spent_by_txid"] == hop2_txid
    state["spent_utxos"] = set()

    # Test 21 (D17-H25 / L4-15): Mempool race (tx arrives AFTER initial getrawmempool, BEFORE gettxout) MUST NOT set absent_from_utxo=True!
    race_seal_txid = hashlib.sha256(b"race-seal").hexdigest()
    race_spend_txid = hashlib.sha256(b"race-mempool-spend").hexdigest()
    txs[race_seal_txid] = {"txid": race_seal_txid, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    txs[race_spend_txid] = {
        "txid": race_spend_txid,
        "vin": [{"txid": race_seal_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    race_calls = {"grm": 0}

    def mock_rpc_race(method: str, *args: Any) -> Any:
        if method == "getrawmempool":
            race_calls["grm"] += 1
            return [] if race_calls["grm"] == 1 else [race_spend_txid]
        if method == "gettxout" and args[0] == race_seal_txid and args[1] == 0:
            return None  # Spent in mempool right after initial getrawmempool!
        return mock_rpc_d17(method, *args)

    obs_race = ColdNamecoinObserver(mock_rpc_race, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv_race = obs_race.build_chain_view(extra_outpoints=[(race_seal_txid, 0)])
    assert cv_race["txs"][race_seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True, "Mempool race falsely marked absent_from_utxo!"
    assert cv_race["txs"][race_seal_txid]["outputs"]["0"].get("spent_by_txid") == race_spend_txid
    assert cv_race["txs"][race_spend_txid]["in_mempool"] is True

    # Test 22 (L4-16 / L5-M16): Chained mempool OP_NAME_UPDATEs M1 -> M2 MUST both be discovered with chained prev_input!
    mem_m1_txid = hashlib.sha256(b"mem-m1").hexdigest()
    mem_m2_txid = hashlib.sha256(b"mem-m2").hexdigest()
    txs[mem_m1_txid] = {
        "txid": mem_m1_txid,
        "vin": [{"txid": u2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/school", value=v2_b).hex()}}],
    }
    txs[mem_m2_txid] = {
        "txid": mem_m2_txid,
        "vin": [{"txid": mem_m1_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk3, name=b"id/school", value=v2_b).hex()}}],
    }
    state["mempool"] = [mem_m1_txid, mem_m2_txid]
    cv_chain_mem = obs_d17.build_chain_view(extra_names=["id/school"], extra_policies=[pol1, pol2])
    m_list = cv_chain_mem["names"]["id/school"].get("mempool_updates", [])
    assert len(m_list) == 2, f"Expected 2 chained mempool updates, got {m_list}"
    assert m_list[0]["txid"] == mem_m1_txid and m_list[0]["prev_input"]["txid"] == u2_txid
    assert m_list[1]["txid"] == mem_m2_txid and m_list[1]["prev_input"]["txid"] == mem_m1_txid
    # Chained mempool transfer to unseen spk3 in M2 MUST trigger NAME_OWNER_MISMATCH!
    nrec_cm, nerr_cm = v_strict.resolve_name("id/school", sv.ChainView(cv_chain_mem), expected_owner_policy=pol2, expected_registration={"txid": fu2_txid, "vout": 0})
    assert nerr_cm is None and nrec_cm is not None
    assert v_strict.resolve_role_policy(nrec_cm, "cred", recent_block_height=204)[1] == "NAME_OWNER_MISMATCH"
    state["mempool"] = []

    # Test 23 (L4-18, L4-19, L4-17, D18-B10): Strict BIP-66 DER sighash parser + schema-valid delegated grant groups[*].ranges 1-based ordinal lazy expansion + end-to-end stop-coin revocation + scan bound!
    fake_non_der = "30deadbeefdeadbeefdeadbeef01"
    assert _extract_sighash_bytes([fake_sig]) == []  # < 2 elements -> no trailing script/pubkey
    assert _extract_sighash_bytes([fake_non_der, pk1]) == []  # non-DER starting with 0x30 rejected!
    assert _extract_sighash_bytes([fake_sig, pk1]) == [0x01]  # valid P2WPKH witness
    assert _extract_sighash_bytes([fake_sig, fake_sig]) == []  # D20-DEC-4: trailing element is not a pubkey or SealLink P2WSH template
    _su_d20_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"grantee": pk1, "issuer": pk2}}
    _su_d20_ws = sl.compile_script_policy(_su_d20_pol)[1]
    assert _su_d20_ws is not None
    _der_sel_81 = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "81"
    assert _extract_sighash_bytes([fake_sig, _der_sel_81, _su_d20_ws.hex()]) == [0x01]  # DER-shaped truthy selector ignored!
    # Schema-valid delegated parent grant using delegate.groups[*].ranges with 1-based ordinals!
    big_range_txid = hashlib.sha256(b"big-range").hexdigest()
    big_stop_txid = hashlib.sha256(b"big-stop").hexdigest()
    del_key_sk = sl.deterministic_privkey("d18-b10-del-key")
    del_key_x = sl.xonly_pubkey(del_key_sk)
    cseal_sk = sl.deterministic_privkey("d18-b10-cseal")
    cseal_pk = sl.compressed_pubkey(cseal_sk)
    cseal_pol = {"kind": "key", "pk": cseal_pk}
    stop_sk = sl.deterministic_privkey("d18-b10-stop")
    stop_pk = sl.compressed_pubkey(stop_sk)
    stop_pol = {"kind": "key", "pk": stop_pk}
    stop_spk = sl.compile_script_policy(stop_pol)[0]
    exec_sk_b10 = sl.deterministic_privkey("d18-b10-exec")
    exec_x_b10 = sl.xonly_pubkey(exec_sk_b10)
    iss_grant_sk = sl.deterministic_privkey("d18-b10-iss-grant")
    iss_grant_x = sl.xonly_pubkey(iss_grant_sk)
    rcpt_sk_b10 = sl.deterministic_privkey("d18-b10-rcpt")
    rcpt_x_b10 = sl.xonly_pubkey(rcpt_sk_b10)
    b10_cap = {
        "action": "mail/read",
        "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/school:inbox", "unit": "calls", "window": "term"}],
        "target": "mailbox:id/school:inbox",
        "where": {"folder": {"eq": "inbox"}},
    }
    b10_grp_cap = {
        "action": "mail/read",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/school:inbox", "unit": "calls", "window": "term"}],
        "target": "mailbox:id/school:inbox",
        "where": {"folder": {"eq": "inbox"}},
    }
    b10_notary_pin = {"name": "id/school", "owner_policy": pol2, "registration": {"txid": fu2_txid, "vout": 0}}
    big_parent_p = {
        "capabilities": [b10_cap],
        "delegate": {
            "child_seal_key": cseal_pk,
            "groups": [
                {
                    "ranges": [{
                        "count": 2048,
                        "first": 10,
                        "script_policy": cseal_pol,
                        "stop_first": 20,
                        "stop_script_policy": stop_pol,
                        "stop_txid": big_stop_txid,
                        "txid": big_range_txid,
                    }],
                    "template": {
                        "capabilities": [b10_grp_cap],
                        "executor": {"key": exec_x_b10, "name": "id/exec"},
                        "notary_mode": "optional_stop",
                        "notary_name": "id/school",
                        "recipient_rule": {"key": rcpt_x_b10, "mode": "exact_key"},
                    },
                }
            ],
            "key": del_key_x,
            "notaries": [b10_notary_pin],
            "pools": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/school:inbox", "unit": "calls", "window": "term"}],
        },
        "executor": {"key": exec_x_b10, "name": "id/exec"},
        "genesis": gen,
        "issuer": {"name": "id/school", "owner_policy": pol2, "registration": {"txid": fu2_txid, "vout": 0}, "role_policy": {"m": 1, "pks": [iss_grant_x]}},
        "network": "regtest",
        "not_after_height": 250,
        "not_before_height": 200,
        "recent_block": b200,
        "recipient": {"key": del_key_x, "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": pol1, "txid": seal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    big_parent_env = sl.sign_envelope(big_parent_p, [iss_grant_sk])
    if sv.jsonschema_available():
        assert sv.validate_against_schema("schemas/grant.schema.json", big_parent_env, require_jsonschema=True) is None
    big_parent_gid = sl.object_id(big_parent_p)
    big_child_p = {
        "capabilities": [b10_grp_cap],
        "executor": {"key": exec_x_b10, "name": "id/exec"},
        "genesis": gen,
        "network": "regtest",
        "not_after_height": 250,
        "not_before_height": 200,
        "parent": {"grant_id": big_parent_gid, "ordinal": 42},
        "recent_block": b200,
        "recipient": {"key": rcpt_x_b10, "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": cseal_pol, "txid": seal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    big_child_env = sl.sign_envelope(big_child_p, [del_key_sk])
    if sv.jsonschema_available():
        assert sv.validate_against_schema("schemas/grant.schema.json", big_child_env, require_jsonschema=True) is None
    # 3 huge parent grants (3 * 4096 = 12288 > max_hint_outpoints=4096 if eagerly expanded!), only 1-based ordinal=42 invoked -> offset 41 -> (10+41=51, 20+41=61)!
    out_test: set[tuple[str, int]] = set()
    tx_test: set[str] = set()
    upo_t: dict[str, set[int]] = {}
    dr_t: dict[str, list[dict[str, Any]]] = {}
    sr_t: list[dict[str, Any]] = []
    other_p2 = copy.deepcopy(big_parent_p)
    other_p2["delegate"]["groups"][0]["ranges"][0]["txid"] = hashlib.sha256(b"r2").hexdigest()
    other_p2["delegate"]["groups"][0]["ranges"][0]["stop_txid"] = hashlib.sha256(b"s2").hexdigest()
    other_p3 = copy.deepcopy(big_parent_p)
    other_p3["delegate"]["groups"][0]["ranges"][0]["txid"] = hashlib.sha256(b"r3").hexdigest()
    other_p3["delegate"]["groups"][0]["ranges"][0]["stop_txid"] = hashlib.sha256(b"s3").hexdigest()
    for wo_t in (big_parent_env, big_child_env, {"payload": other_p2}, {"payload": other_p3}):
        _collect_wire_hints(wo_t, names=set(), policies_by_spk={}, outpoints=out_test, txids=tx_test, block_hashes=set(), continuation_vouts_by_frame={}, used_parent_ordinals=upo_t, delegate_ranges_by_grant=dr_t, standalone_ranges=sr_t)
    _expand_delegate_range_outpoints(delegate_ranges_by_grant=dr_t, used_parent_ordinals=upo_t, standalone_ranges=sr_t, outpoints=out_test, txids=tx_test)
    # 1-based ordinal 42 -> offset 41 => big_range_txid:(10+41=51) and big_stop_txid:(20+41=61) (plus seal_txid:0 & fu2_txid:0 from envelopes)
    assert (big_range_txid, 51) in out_test and (big_stop_txid, 61) in out_test, f"Expected 1-based offset 41 outpoints, got {out_test}"
    assert (big_range_txid, 52) not in out_test and (big_stop_txid, 62) not in out_test
    # End-to-end stop-coin revocation via ColdNamecoinObserver -> Tier1Verifier.evaluate_seal!
    stop_spend_txid = hashlib.sha256(b"b10-stop-spend").hexdigest()
    txs[big_range_txid] = {
        "txid": big_range_txid, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": fund_base_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 51, "value_sat": 1000, "scriptPubKey": {"hex": sl.compile_script_policy(cseal_pol)[0].hex()}}],
    }
    txs[big_stop_txid] = {
        "txid": big_stop_txid, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": fund_base_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 61, "value_sat": 1000, "scriptPubKey": {"hex": stop_spk.hex()}}],
    }
    txs[stop_spend_txid] = {
        "txid": stop_spend_txid, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": big_stop_txid, "vout": 61, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, stop_pk]}],
        "vout": [{"n": 0, "value_sat": 500, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    blocks_by_h[204]["tx"].append(txs[stop_spend_txid])
    state["spent_utxos"] = {(big_stop_txid, 61)}
    cv_b10_stop = obs_d17.build_chain_view(wire_objects=[big_parent_env, big_child_env])
    assert cv_b10_stop["txs"][big_stop_txid]["outputs"]["61"].get("spent_by_txid") == stop_spend_txid, "Cold observer MUST discover spent 1-based stop-coin via delegate.groups[*].ranges!"
    st_stop_v, err_stop_v, _ = v_strict.evaluate_seal({"txid": big_stop_txid, "vout": 61, "script_policy": stop_pol}, sv.ChainView(cv_b10_stop))
    assert (st_stop_v, err_stop_v) == ("revoked", "SEAL_SPENT")
    blocks_by_h[204]["tx"].pop()
    state["spent_utxos"] = set()
    # D24-FIX-09 (F-12): Spender scan bound:
    # (a) Simple revocable seals (> max_spender_scan_blocks) emit absent_from_utxo=True (SL-LDGR-011 -> SEAL_SPENT) with node_reachable=True!
    cv_scan_simple = obs_d17.build_chain_view(extra_outpoints=[(ghost_seal_txid, 0)], max_spender_scan_blocks=2)
    assert cv_scan_simple["node_reachable"] is True
    assert cv_scan_simple["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is True
    # Continuations need the actual spend. Exceeding the scan window is
    # retryable and cannot be reported as a confirmed simple revocation.
    cv_scan_cap = obs_d17.build_chain_view(wire_objects=[{"status_seal": {"txid": ghost_seal_txid, "vout": 0}}], max_spender_scan_blocks=2)
    assert cv_scan_cap["node_reachable"] is False
    assert not cv_scan_cap["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo")

    # Test 24 (L4-22, L4-20, L4-21, L4-13):
    # (a) L4-22: Unknown presenter recent_block (-5 Block not found) MUST NOT set node_reachable=False!
    cv_unk_blk = obs_d17.build_chain_view(extra_block_hashes=["ff" * 32])
    assert cv_unk_blk["node_reachable"] is True
    assert ("ff" * 32) not in cv_unk_blk["blocks"]
    # (b) L4-20: pre_effect_recheck fails closed when observation_bracket.consistent is missing, syncs name_registrations, and discovers unseen extra_names!
    cv_missing_ob = copy.deepcopy(cv_dict)
    cv_missing_ob.pop("observation_bracket", None)
    cv_re_miss = obs_d17.pre_effect_recheck(cv_missing_ob, [], extra_names=["id/br"])
    assert cv_re_miss["observation_bracket"]["consistent"] is False
    assert "id/br" in cv_re_miss["names"] and "id/br" in cv_re_miss["name_registrations"]
    state["mempool"] = [mem_xfer_txid]
    cv_re_sync = obs_d17.pre_effect_recheck(cv_dict, [])
    assert len(cv_re_sync["names"]["id/school"].get("mempool_updates", [])) == 1
    assert len(cv_re_sync["name_registrations"]["id/school"][-1].get("mempool_updates", [])) == 1
    state["mempool"] = []
    # (c) L4-21: pre_effect_recheck tip transition MUST wipe caches!
    obs_d17._get_block_by_height(200)
    assert 200 in obs_d17._block_cache
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, 2
    obs_d17.pre_effect_recheck(cv_dict, [])
    assert 200 not in obs_d17._block_cache, "pre_effect_recheck tip transition MUST wipe caches (L4-21)!"
    state["tip_h"], state["tip_hash"], state["gbi_calls"], state["flip_on_gbi_call"] = 204, b204, 0, None
    # (d) L4-13: regtest_deterministic clock MUST be rejected on non-regtest custom/testnet networks too!
    try:
        ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="testnet", clock_mode="regtest_deterministic")
        raise AssertionError("Expected ValueError for regtest_deterministic on non-regtest network")
    except ValueError:
        pass

    # Test 25 (D17-H27): Exhaustive refusal-return & exact boundary coverage across all adapter helpers!
    # 25a. make_cli_rpc timeout & non-zero exit error paths
    cli_fail = make_cli_rpc(Path("/nonexistent"), Path("/tmp"), 18443)
    orig_subproc_run = subprocess.run
    try:
        subprocess.run = lambda *_a, **_kw: subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="err")  # type: ignore[assignment]
        try:
            cli_fail("getblockcount")
            raise AssertionError("Expected RuntimeError on non-zero exit")
        except RuntimeError:
            pass
        def _raise_timeout(*_a: Any, **_kw: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd="namecoin-cli", timeout=30)
        subprocess.run = _raise_timeout  # type: ignore[assignment]
        try:
            cli_fail("getblockcount")
            raise AssertionError("Expected RuntimeError on timeout")
        except RuntimeError:
            pass
    finally:
        subprocess.run = orig_subproc_run

    # 25b. Low-level helpers exact boundaries & refusals
    assert _extract_slnk_opreturn_hex([{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": "6a05534c4e4b"}}]) == "6a05534c4e4b"
    assert _extract_sighash_bytes(["300602010102010101", pk1]) == [0x01]
    assert not _is_hex64("g" * 64)
    assert _is_uint32(0) and _is_uint32(0xFFFFFFFF) and not _is_uint32(-1) and not _is_uint32(0x100000000)

    # 25c. _collect_wire_hints & _expand_delegate_range_outpoints exact boundaries
    n_h25: set[str] = set()
    _collect_wire_hints({"a": {"b": {"name": "id/depth-ok"}}}, names=n_h25, policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, max_depth=2)
    assert "id/depth-ok" in n_h25
    rd_h25: set[int] = set()
    _collect_wire_hints([{"mode": "dual_party_delayed", "delay_blocks": d} for d in range(66)], names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, recovery_delays=rd_h25)
    assert len(rd_h25) == 64 and 0 in rd_h25
    rd_max: set[int] = set()
    _collect_wire_hints({"mode": "dual_party_delayed", "delay_blocks": 525600}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, recovery_delays=rd_max)
    assert 525600 in rd_max
    sr_zero: list[dict[str, Any]] = []
    sr_2048: list[dict[str, Any]] = []
    _collect_wire_hints({"txid": fu1_txid, "first": 0, "count": 0}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, standalone_ranges=sr_zero)
    _collect_wire_hints({"txid": fu1_txid, "first": 0, "count": 2048}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, standalone_ranges=sr_2048)
    assert len(sr_zero) == 0 and len(sr_2048) == 1
    op_exp: set[tuple[str, int]] = set()
    tx_exp: set[str] = set()
    _expand_delegate_range_outpoints(
        delegate_ranges_by_grant={"g1": [{"txid": fu1_txid, "first": 0, "count": 0}, {"txid": fu1_txid, "first": 5, "count": 1}]},
        used_parent_ordinals={"g1": {1, 2}},
        standalone_ranges=[{"txid": orphan_txid, "first": 0, "count": 0}, {"txid": fu2_txid, "first": 0, "count": 16}],
        outpoints=op_exp,
        txids=tx_exp,
    )
    assert (fu1_txid, 5) in op_exp and (fu1_txid, 6) not in op_exp and (fu2_txid, 15) in op_exp and len(op_exp) == 17
    assert orphan_txid not in tx_exp and fu2_txid in tx_exp

    # 25d. Watermark / persisted state / linear cache / comparison peer / active height / txindex / block cache boundaries
    obs_wm0 = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    assert obs_wm0._transactional_update_state(tip_hash=b204, now_ts=0, candidate_first_sight=0, hdr_time=1000, operational=False)[0] == 940
    obs_wm1 = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    assert obs_wm1._transactional_update_state(tip_hash=b204, now_ts=1000, candidate_first_sight=1000, hdr_time=1000, operational=False)[0] == 940
    with tempfile.TemporaryDirectory(prefix="seallink-obs-wm25-") as td25:
        obs_wmp = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic", state_path=Path(td25) / "st.json")
        assert obs_wmp._transactional_update_state(tip_hash=b204, now_ts=0, candidate_first_sight=0, hdr_time=1000, operational=False)[0] == 940
        obs_wmp2 = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic", state_path=Path(td25) / "st2.json")
        assert obs_wmp2._transactional_update_state(tip_hash=b204, now_ts=1000, candidate_first_sight=1000, hdr_time=1000, operational=False)[0] == 940

    # Linear advance 204 -> 205 keeps exact prev_h=204 in all three caches!
    obs_lin = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    state["tip_h"], state["tip_hash"] = 204, b204
    obs_lin._sample_tip()
    obs_lin._get_block_by_height(204)
    assert 204 in obs_lin._active_hash_by_height and 204 in obs_lin._block_cache and b204 in obs_lin._hdr_cache
    state["tip_h"], state["tip_hash"] = 205, b205
    obs_lin._sample_tip()
    assert 204 in obs_lin._active_hash_by_height and 204 in obs_lin._block_cache and b204 in obs_lin._hdr_cache
    state["tip_h"], state["tip_hash"] = 204, b204

    # _sample_tip mediantime == 0 fallback & rejection + _active_confirmed_height conf==0 & mediantime==0
    def _mock_zero_mtp(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 204, "headers": 204, "bestblockhash": b204, "initialblockdownload": False, "mediantime": 0}
        if method == "getindexinfo":
            raise RuntimeError("index err")
        return mock_rpc_d17(method, *args)

    obs_zmtp = ColdNamecoinObserver(_mock_zero_mtp, [("peer-eq", lambda m, *a: {"chain": "regtest", "blocks": 204, "bestblockhash": "ee" * 32, "initialblockdownload": False} if m == "getblockchaininfo" else (gen if a == (0,) else b204))], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    assert obs_zmtp._sample_tip()["mediantime"] == hdrs[b204]["mediantime"]
    assert obs_zmtp._check_txindex() is False
    assert obs_zmtp._poll_comparison_peers(204)[0]["hash_at_tip"] == b204
    obs_bad_idx = ColdNamecoinObserver(lambda m, *a: [] if m == "getindexinfo" else mock_rpc_d17(m, *a), [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    assert obs_bad_idx._check_txindex() is False

    def _mock_both_zmtp(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 204, "headers": 204, "bestblockhash": b204, "initialblockdownload": False, "mediantime": 0}
        if method == "getblockheader":
            h_z = dict(hdrs[args[0]])
            h_z["mediantime"] = 0
            if args[0] == b203:
                h_z["confirmations"] = 0
            return h_z
        return mock_rpc_d17(method, *args)

    obs_bz = ColdNamecoinObserver(_mock_both_zmtp, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    assert obs_bz._sample_tip()["mediantime"] is None
    assert obs_bz._active_confirmed_height(b204, confirmations=0) is None
    assert obs_bz._active_confirmed_height(b203) is None
    assert obs_bz._active_confirmed_height(b204) == (204, None)
    assert obs_bz._get_active_blockhash(0) == gen
    try:
        obs_bz._get_block_by_height(-1)
        raise AssertionError("Expected RuntimeError on negative block height")
    except RuntimeError:
        pass
    obs_bz._max_block_cache = 2
    obs_bz._get_block_by_height(200)
    obs_bz._get_block_by_height(203)
    assert len(obs_bz._block_cache) == 2

    # 25e. _find_spender_cold exact boundaries (spk len 2, confs=0, created==tip, total_span==max_spender_scan_blocks)
    obs_utxo0 = ColdNamecoinObserver(
        lambda m, *a: {"confirmations": 0, "scriptPubKey": {"hex": "51"}} if m == "gettxout" else mock_rpc_d17(m, *a),
        [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
    )
    assert obs_utxo0._find_spender_cold(seal_txid, 0, 200, tip_height=204, mempool_txs={}) == (None, False)
    tx_at_tip = hashlib.sha256(b"tx-at-tip").hexdigest()
    tx_sp_tip = hashlib.sha256(b"tx-sp-tip").hexdigest()
    txs[tx_at_tip] = {"txid": tx_at_tip, "blockhash": b204, "confirmations": 1, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    txs[tx_sp_tip] = {"txid": tx_sp_tip, "blockhash": b204, "confirmations": 1, "vin": [{"txid": tx_at_tip, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": spk2.hex()}}]}
    blocks_by_h[204]["tx"].append(txs[tx_sp_tip])
    state["spent_utxos"] = {(tx_at_tip, 0)}
    sp_tip_res, abs_tip_res = obs_d17._find_spender_cold(tx_at_tip, 0, 204, tip_height=204, mempool_txs={})
    assert sp_tip_res is not None and sp_tip_res["txid"] == tx_sp_tip and abs_tip_res is False
    state["spent_utxos"] = set()
    cv_scan_eq = obs_d17.build_chain_view(extra_outpoints=[(ghost_seal_txid, 0)], max_spender_scan_blocks=5)
    assert cv_scan_eq["node_reachable"] is True and cv_scan_eq["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is True

    # 25f. _discover_mempool_name_updates depth==max_chain_depth + 3-elem P2WSH branch witness derivation + missing-height first_error_height==0 + bad hex + bad 0x14 mempool + hint caps + log hop/seed/spend hop/maturity boundaries!
    m_dep = obs_d17._discover_mempool_name_updates("id/school", {"txid": u2_txid, "vout": 0, "owner_policy": pol2}, {pol2["pk"]: pol2}, {mem_m1_txid: txs[mem_m1_txid], mem_m2_txid: txs[mem_m2_txid]}, max_chain_depth=1)
    assert any(x.get("unparseable") for x in m_dep)
    mem_br_txid = hashlib.sha256(b"mem-br-3elem").hexdigest()
    txs[mem_br_txid] = {
        "txid": mem_br_txid,
        "vin": [{"txid": fu_br_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, "01", br_ws.hex()]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/br", value=v1_b).hex()}}],
    }
    p_br_rec = {"txid": fu_br_txid, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": br_spk.hex()}}
    m_br_res = obs_d17._discover_mempool_name_updates("id/br", p_br_rec, {}, {mem_br_txid: txs[mem_br_txid]})
    assert len(m_br_res) == 1 and m_br_res[0]["prev_input"]["witness_policy"] == br_pol
    obs_no_h = ColdNamecoinObserver(lambda m, *a: ["bad-entry"] if (m == "name_history" and a[0] == "id/no-h") else mock_rpc_d17(m, *a), [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv_noh = obs_no_h.build_chain_view(extra_names=["id/no-h"])
    assert cv_noh["names"]["id/no-h"]["first_error_height"] == 0
    assert obs_d17._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": "zz"}}]}, {}, {}) == []

    # Verify non-0x14 tx (op_h is None) MUST NOT trigger backward 0x14 walk along vout=1!
    non14_parent = hashlib.sha256(b"non14-parent").hexdigest()
    non14_child = hashlib.sha256(b"non14-child").hexdigest()
    txs[non14_parent] = {"txid": non14_parent, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}, {"n": 1, "scriptPubKey": {"hex": spk2.hex()}}]}
    txs[non14_child] = {"txid": non14_child, "blockhash": b204, "confirmations": 1, "vin": [{"txid": non14_parent, "vout": 1}], "vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}
    cv_non14 = obs_d17.build_chain_view(extra_txids=[non14_child])
    assert non14_parent not in cv_non14["txs"]

    # Exact presenter hint caps (== allowed, > rejected)
    cv_cap_ok = _assert_ok(obs_d17.build_chain_view, extra_names=["id/school"], extra_txids=[seal_txid], extra_outpoints=[(seal_txid, 0)], extra_block_hashes=[b204], max_hint_names=1, max_hint_txids=1, max_hint_outpoints=1, max_hint_blocks=1)
    assert cv_cap_ok["observation_bracket"]["consistent"] is True

    # Mempool bad 0x14 + mempool 0x14 seed cap (0 vs 1) + exact max_log_chain_hops
    bad_14_txid = hashlib.sha256(b"bad-14-mem").hexdigest()
    mem_14_txid = hashlib.sha256(b"good-14-mem").hexdigest()
    mem_14_parent = hashlib.sha256(b"good-14-mem-parent").hexdigest()
    txs[bad_14_txid] = {"txid": bad_14_txid, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": "6a05534c4e4b140100"}}]}
    txs[mem_14_parent] = {"txid": mem_14_parent, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "54" * 32).hex()}}, {"n": 1, "scriptPubKey": {"hex": spk1.hex()}}]}
    txs[mem_14_txid] = {"txid": mem_14_txid, "vin": [{"txid": mem_14_parent, "vout": 1}, {"txid": seal_txid, "vout": 1}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "55" * 32).hex()}}]}
    state["mempool"] = [bad_14_txid, mem_14_txid]
    cv_m14_0 = obs_d17.build_chain_view(extra_txids=[seal_txid], max_mempool_log_seeds=0, max_log_chain_hops=1)
    assert mem_14_parent not in cv_m14_0["txs"]
    cv_m14_1 = obs_d17.build_chain_view(extra_txids=[seal_txid], max_mempool_log_seeds=1, max_log_chain_hops=1)
    assert mem_14_parent in cv_m14_1["txs"]
    cv_m14_h = obs_d17.build_chain_view(extra_txids=[chain20_txids[-1]], max_log_chain_hops=1)
    assert chain20_txids[-2] in cv_m14_h["txs"] and chain20_txids[-3] not in cv_m14_h["txs"]
    state["mempool"] = []

    # max_spend_hops exact boundary (hop == max_spend_hops still resolves!) + truncated confs == 0 -> unspent OK
    state["spent_utxos"] = {(hop_root_txid, 0), (hop1_txid, 0)}
    cv_hop1 = obs_d17.build_chain_view(wire_objects=_hop_wire, extra_policies=[pol1], max_spend_hops=1)
    assert hop1_txid in cv_hop1["txs"] and cv_hop1["txs"][hop1_txid]["outputs"]["0"].get("spent_by_txid") == hop2_txid
    obs_trunc0 = ColdNamecoinObserver(
        lambda m, *a: (None if (m == "gettxout" and a[0] == hop_root_txid) else ({"confirmations": 0, "scriptPubKey": {"hex": spk1.hex()}} if (m == "gettxout" and a[0] == hop1_txid) else mock_rpc_d17(m, *a))),
        [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
    )
    cv_tr0 = obs_trunc0.build_chain_view(wire_objects=_hop_wire, extra_policies=[pol1], max_spend_hops=0)
    assert cv_tr0["node_reachable"] is True
    state["spent_utxos"] = set()

    # extra_block_heights & 0x13/0x0c maturity exact boundaries (0, 1, 525600, < tip_h)
    b0_hdr = {"hash": gen, "height": 0, "time": 1795000000, "mediantime": 1795000000, "confirmations": 205}
    b201 = hashlib.sha256(b"blk-201-quiet").hexdigest()
    b525600 = hashlib.sha256(b"blk-525600").hexdigest()
    b525601 = hashlib.sha256(b"blk-525601").hexdigest()
    hdrs[gen] = b0_hdr
    hdrs[b201] = {"hash": b201, "height": 201, "time": 1795211000, "mediantime": 1795210555, "confirmations": 4}
    hdrs[b525600] = {"hash": b525600, "height": 525600, "time": 1799990000, "mediantime": 1799989999, "confirmations": 2}
    hdrs[b525601] = {"hash": b525601, "height": 525601, "time": 1799991000, "mediantime": 1799990500, "confirmations": 1}
    active_hashes[201] = b201
    active_hashes[525600] = b525600
    active_hashes[525601] = b525601
    reb13_d1 = hashlib.sha256(b"reb-13-d1").hexdigest()
    reb13_dmax = hashlib.sha256(b"reb-13-dmax").hexdigest()
    tx_0c_h0 = hashlib.sha256(b"tx-0c-h0").hexdigest()
    txs[reb13_d1] = {"txid": reb13_d1, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "66" * 32, b2_reg_txid_hex=fu2_txid, b2_reg_vout=0, delay_blocks=1).hex()}}]}
    txs[reb13_dmax] = {"txid": reb13_dmax, "blockhash": gen, "confirmations": 525602, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "77" * 32, b2_reg_txid_hex=fu2_txid, b2_reg_vout=0, delay_blocks=525600).hex()}}]}
    txs[tx_0c_h0] = {"txid": tx_0c_h0, "blockhash": gen, "confirmations": 525602, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, "88" * 32, reg_txid_hex=fu2_txid, reg_vout=0).hex()}}]}
    # Quiet height 0 via extra_block_heights=[0], tip_h=204 via unified maturity loop, quiet height 201 via 0x13/0x0c delay_blocks=1
    obs_d17._invalidate_caches()
    cv_eb0 = obs_d17.build_chain_view(extra_block_heights=[0])
    assert cv_eb0["block_times"].get("0") == 1795000000 and cv_eb0["block_times"].get("204") == hdrs[b204]["mediantime"]
    cv_d1_13 = obs_d17.build_chain_view(extra_txids=[reb13_d1])
    assert cv_d1_13["block_times"].get("201") == 1795210555
    cv_d1_0c = obs_d17.build_chain_view(wire_objects=[{"mode": "dual_party_delayed", "delay_blocks": 1}], extra_txids=[rec0c_txid])
    assert cv_d1_0c["block_times"].get("201") == 1795210555
    # Verify exact delay_blocks == 525600 (both 0x13 and 0x0c) at tip_h == 525601!
    state["tip_h"], state["tip_hash"] = 525601, b525601
    cv_525k_13 = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").build_chain_view(extra_txids=[reb13_dmax])
    assert cv_525k_13["block_times"].get("525600") == 1799989999
    cv_525k_0c = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").build_chain_view(wire_objects=[{"mode": "dual_party_delayed", "delay_blocks": 525600}], extra_txids=[tx_0c_h0])
    assert cv_525k_0c["block_times"].get("525600") == 1799989999
    state["tip_h"], state["tip_hash"] = 204, b204

    # Test 26 (Wave 5.3 logic audit): Same-height reorg brackets, hint caps, RPC error guards, wire hints, continuation & mempool filters!
    # 26a. Same-height 1-block reorg (hash changes at identical height 204!) MUST void BOTH build_chain_view AND pre_effect_recheck!
    b204_reorg = hashlib.sha256(b"blk204-reorg-same-h").hexdigest()
    hdrs[b204_reorg] = {"hash": b204_reorg, "height": 204, "time": 1795220005, "mediantime": 1795219905, "confirmations": 1}
    reorg_ctr = {"n": 0}

    def _mock_same_h_reorg(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            reorg_ctr["n"] += 1
            bh_use = b204 if reorg_ctr["n"] == 1 else b204_reorg
            return {"chain": "regtest", "blocks": 204, "headers": 204, "bestblockhash": bh_use, "initialblockdownload": False, "mediantime": hdrs[bh_use]["mediantime"]}
        if method == "getblockhash" and args[0] == 204:
            return b204 if reorg_ctr["n"] <= 1 else b204_reorg
        return mock_rpc_d17(method, *args)

    obs_shr = ColdNamecoinObserver(_mock_same_h_reorg, [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
    cv_shr = obs_shr.build_chain_view(extra_names=["id/school"], retry_on_tip_change=0)
    assert cv_shr["observation_bracket"]["consistent"] is False, "Same-height reorg MUST void build_chain_view bracket!"
    reorg_ctr["n"] = 0
    cv_shr_pre = obs_shr.pre_effect_recheck(cv_dict, [])
    assert cv_shr_pre["observation_bracket"]["consistent"] is False, "Same-height reorg MUST void pre_effect_recheck bracket!"

    # pre_effect_recheck where re_start==re_end (stable at new tip) differs from snapshot tip (same height diff hash OR diff height)!
    def _mock_static_tip(bh_s: str, h_s: int):
        def _fn(method: str, *args: Any) -> Any:
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": h_s, "headers": h_s, "bestblockhash": bh_s, "initialblockdownload": False, "mediantime": hdrs[bh_s]["mediantime"]}
            if method == "getblockhash" and args[0] == h_s:
                return bh_s
            return mock_rpc_d17(method, *args)
        return _fn

    cv_pre_diff_hash = ColdNamecoinObserver(_mock_static_tip(b204_reorg, 204), [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").pre_effect_recheck(cv_dict, [])
    assert cv_pre_diff_hash["observation_bracket"]["consistent"] is False
    cv_pre_diff_h = ColdNamecoinObserver(_mock_static_tip(b205, 205), [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic").pre_effect_recheck(cv_dict, [])
    assert cv_pre_diff_h["observation_bracket"]["consistent"] is False

    # 26b. Individual presenter hint caps (txids, outpoints, blocks)
    for kw_cap in (
        {"extra_txids": [seal_txid, vac_txid], "max_hint_txids": 1},
        {"extra_outpoints": [(seal_txid, 0), (vac_txid, 0)], "max_hint_outpoints": 1},
        {"extra_block_hashes": [b200, b204], "max_hint_blocks": 1},
    ):
        try:
            obs_d17.build_chain_view(**kw_cap)
            raise AssertionError(f"Expected hint cap ValueError for {kw_cap}")
        except ValueError:
            pass

    # 26c. _active_confirmed_height error classification (transient/auth errors MUST set _hdr_rpc_failed even with 'not found'!)
    for bad_err_msg in (
        "error code -32601: Method not found",
        "block not found: rpc timeout",
        "not found due to connection refused",
        "HTTP 403 Forbidden: block not found",
        "HTTP 503 Service Unavailable: not found",
    ):
        obs_err_t = ColdNamecoinObserver(
            lambda m, *a, _em=bad_err_msg: (_ for _ in ()).throw(RuntimeError(_em)) if m == "getblockheader" else mock_rpc_d17(m, *a),
            [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
        )
        obs_err_t._hdr_rpc_failed = False
        assert obs_err_t._active_confirmed_height("ee" * 32, allow_not_found=True) is None
        assert obs_err_t._hdr_rpc_failed is True, f"Error {bad_err_msg!r} MUST fail closed!"
    # Pure -5 / not found with allow_not_found=False MUST still set _hdr_rpc_failed=True!
    obs_d17._hdr_rpc_failed = False
    assert obs_d17._active_confirmed_height("ff" * 32, allow_not_found=False) is None
    assert obs_d17._hdr_rpc_failed is True
    obs_d17._hdr_rpc_failed = False
    for nf_msg in ("error code -5: missing", '{"code":-5,"message":"missing"}', "block not found", "no such mempool or blockchain transaction"):
        obs_nf = ColdNamecoinObserver(
            lambda m, *a, _em=nf_msg: (_ for _ in ()).throw(RuntimeError(_em)) if m == "getblockheader" else mock_rpc_d17(m, *a),
            [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
        )
        obs_nf._hdr_rpc_failed = False
        assert obs_nf._active_confirmed_height("ee" * 32, allow_not_found=True) is None
        assert obs_nf._hdr_rpc_failed is False
    # D19-FIX-04 #6 / D20-FIX-09 #5: Generic HTTP 404, bare '-5:', & '-txindex=0' 'no such mempool transaction' MUST fail closed!
    for bad404 in ("HTTP 404 Not Found", "item not found", "rpc-5: broken pipe", "12:00:00-5:00", "no such mempool transaction"):
        obs_b404 = ColdNamecoinObserver(
            lambda m, *a, _em=bad404: (_ for _ in ()).throw(RuntimeError(_em)) if m == "getblockheader" else mock_rpc_d17(m, *a),
            [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
        )
        obs_b404._hdr_rpc_failed = False
        assert obs_b404._active_confirmed_height("ee" * 32, allow_not_found=True) is None
        assert obs_b404._hdr_rpc_failed is True

    # 26d. _extract_opreturns, _extract_sighash_bytes, _collect_wire_hints, _expand_delegate_range_outpoints
    assert _extract_opreturns([{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}, {"n": 1, "scriptPubKey": {"hex": 123}}]) == []
    assert _extract_sighash_bytes("not-a-list") == []  # type: ignore[arg-type]
    assert _extract_sighash_bytes([123, "30", "301", fake_sig, pk1]) == []  # type: ignore[list-item]
    cv_f26: dict[tuple[str, str], set[int]] = {}
    rd_26: set[int] = set()
    ops_26: set[tuple[str, int]] = set()
    txs_26: set[str] = set()
    _g_init = {"payload": {"type": "seallink-guardian/1", "activation_mode": "initial", "active_vout": 3}}
    _g_app_bad = {"payload": {"type": "seallink-guardian/1", "activation_mode": "appointed", "pending_vout": 0x100000000}}
    _rost_26 = {"payload": {"type": "seallink-guardian-roster/1", "next_roster_vout": 0, "slots": [{"action": "new_vacant", "new_vacant_vout": 4}, {"action": "keep", "new_vacant_vout": 5}]}}
    _cap_26 = {"payload": {"type": "seallink-capacity/1", "next_status_vout": 2}}
    _cp_t_26 = {"payload": {"type": "seallink-log-checkpoint/1", "terminal": True, "next_log_vout": 7}}
    _nb_rec_26 = {"type": "seallink-name-binding/1", "binding_mode": "recovery", "next_recovery_vout": 6, "delay_blocks": 99}
    _nb_vol_26 = {"type": "seallink-name-binding/1", "binding_mode": "voluntary", "delay_blocks": 77}
    _nb_non = {"type": "other/1", "binding_mode": "voluntary", "delay_blocks": 88}
    _collect_wire_hints(
        [_g_init, _g_app_bad, _rost_26, _cap_26, _cp_t_26, _nb_rec_26, _nb_vol_26, _nb_non,
         {"checkpoint": {"payload": {"terminal": False, "next_log_vout": 1}}, "checkpoint_txid": "bad"},
         {"txid": fu1_txid, "first": 0, "count": 2, "stop_txid": fu2_txid, "stop_first": -1}],
        names=set(), policies_by_spk={}, outpoints=ops_26, txids=txs_26, block_hashes=set(),
        continuation_vouts_by_frame=cv_f26, recovery_delays=rd_26,
    )
    assert rd_26 == {77}, f"Expected only voluntary delay_blocks 77, got {rd_26}"
    assert 3 in cv_f26[("0x12", sl.content_addr(_g_init))]
    assert ("0x0d", sl.content_addr(_g_app_bad)) not in cv_f26
    assert cv_f26[("0x0f", sl.content_addr(_rost_26))] == {0, 4}
    assert cv_f26[("0x09", sl.content_addr(_cap_26))] == {2}
    assert ("0x14", sl.content_addr(_cp_t_26)) not in cv_f26
    assert cv_f26[("0x0c", sl.object_id(_nb_rec_26))] == {6}
    assert not ops_26 and fu2_txid not in txs_26
    op_e26: set[tuple[str, int]] = set()
    tx_e26: set[str] = set()
    _expand_delegate_range_outpoints(
        delegate_ranges_by_grant={"g1": [
            {"txid": "bad", "first": 0, "count": 1},
            {"txid": fu1_txid, "first": -1, "count": 1},
            {"txid": fu1_txid, "first": 0, "count": True},
            {"txid": fu1_txid, "first": 0, "count": 2, "stop_txid": fu2_txid, "stop_first": -1},
        ]},
        used_parent_ordinals={"g1": {1}},
        standalone_ranges=[{"txid": vac_txid, "first": 0, "count": 1, "stop_txid": fu2_txid, "stop_first": -1}],
        outpoints=op_e26,
        txids=tx_e26,
    )
    assert op_e26 == {(fu1_txid, 0), (vac_txid, 0)} and fu2_txid not in tx_e26

    # 26e. _continuation_vouts_for_spender (0x14 with P2A at vout=1, witness v2 5220.. vs NAME_UPDATE 53..)
    wit_v2_hex = "5220" + ("aa" * 32)
    name_out_hex = sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/school", value=v1_b).hex()
    assert obs_d17._continuation_vouts_for_spender(
        {"vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "11" * 32).hex()}}, {"n": 1, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}, {"n": 2, "scriptPubKey": {"hex": other_spk.hex()}}]},
        {}, {},
    ) == []
    assert obs_d17._continuation_vouts_for_spender(
        {"vout": [{"n": 0, "scriptPubKey": {"hex": wit_v2_hex}}, {"n": 1, "scriptPubKey": {"hex": name_out_hex}}]},
        {}, {wit_v2_hex: pol1, name_out_hex: pol1}, spends_state_seal=True,
    ) == [0]

    # 26f. _discover_mempool_name_updates: wrong-name mempool spend -> unparseable, P2WPKH unknown_unspent_spk recovery, missing_mempool_txs spent frontier -> unparseable!
    mem_wrong_nm = hashlib.sha256(b"mem-wrong-nm").hexdigest()
    txs[mem_wrong_nm] = {
        "txid": mem_wrong_nm,
        "vin": [{"txid": u2_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/other", value=v2_b).hex()}}],
    }
    p_unk_pkh = {"txid": u2_txid, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk2.hex()}}
    m_wn = obs_d17._discover_mempool_name_updates("id/school", p_unk_pkh, {}, {mem_wrong_nm: txs[mem_wrong_nm]})
    assert p_unk_pkh["owner_policy"] == pol2 and any(x.get("unparseable") for x in m_wn)
    state["spent_utxos"] = {(u2_txid, 0)}
    m_miss = obs_d17._discover_mempool_name_updates("id/school", {"txid": u2_txid, "vout": 0, "owner_policy": pol2}, {}, {}, missing_mempool_txs=True)
    assert any(x.get("unparseable") for x in m_miss)
    state["spent_utxos"] = set()
    m_unsp = obs_d17._discover_mempool_name_updates("id/school", {"txid": u2_txid, "vout": 0, "owner_policy": pol2}, {}, {}, missing_mempool_txs=True)
    assert not m_unsp

    # 26g. _find_spender_cold: non-matching spend_txid_hint ignored + gettxspendingprevout mempool discovery!
    state["spent_utxos"] = {(seal_txid, 0)}
    obs_gtsp = ColdNamecoinObserver(
        lambda m, *a: ([{"spendingtxid": rev_txid}] if m == "gettxspendingprevout" else mock_rpc_d17(m, *a)),
        [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
    )
    sp_g, abs_g = obs_gtsp._find_spender_cold(seal_txid, 0, 200, tip_height=204, mempool_txs={}, spend_txid_hint=fu1_txid)
    assert sp_g is not None and sp_g["txid"] == rev_txid and abs_g is False
    state["spent_utxos"] = set()

    # 26h. 0x13 b2_reg pointing to NAME_UPDATE (not NAME_FIRSTUPDATE) MUST NOT discover name; delay=0 / out-of-range maturity ignored
    reb13_non_fu = hashlib.sha256(b"reb-13-non-fu").hexdigest()
    txs[reb13_non_fu] = {"txid": reb13_non_fu, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "99" * 32, b2_reg_txid_hex=u2_txid, b2_reg_vout=0, delay_blocks=525600).hex()}}]}
    cv_nfu = obs_d17.build_chain_view(extra_txids=[reb13_non_fu])
    assert "id/school" not in cv_nfu["names"] and "525800" not in cv_nfu["block_times"]
    # 26i. firstupdate_self_funded MUST stay False when NAME_NEW has different trailing_spk OR non-0x01 sighash (L1376/L1378)!
    fake_sig_02 = fake_sig[:-2] + "02"
    nn_diff_txid = hashlib.sha256(b"nn-diff-spk").hexdigest()
    fu_diff_txid = hashlib.sha256(b"fu-diff-spk").hexdigest()
    fu_sh02_txid = hashlib.sha256(b"fu-sh02").hexdigest()
    txs[nn_diff_txid] = {"txid": nn_diff_txid, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk2, hash20=sl.hash160(b"\x09" * 20 + b"id/sf1")).hex()}}]}
    txs[fu_diff_txid] = {"txid": fu_diff_txid, "blockhash": b200, "confirmations": 5, "vin": [{"txid": nn_diff_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/sf1", rand=b"\x09" * 20, value=v1_b).hex()}}]}
    txs[fu_sh02_txid] = {"txid": fu_sh02_txid, "blockhash": b200, "confirmations": 5, "vin": [{"txid": nn_self_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig_02, fake_sig, ms_ws.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", ms_spk, name=b"id/sf2", rand=b"\x07" * 20, value=v2_b).hex()}}]}
    obs_sf = ColdNamecoinObserver(
        lambda m, *a: (
            [{"txid": fu_diff_txid, "vout": 0, "height": 200}] if (m == "name_history" and a[0] == "id/sf1")
            else [{"txid": fu_sh02_txid, "vout": 0, "height": 200}] if (m == "name_history" and a[0] == "id/sf2")
            else mock_rpc_d17(m, *a)
        ),
        [("peer-a", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic",
    )
    cv_sf = obs_sf.build_chain_view(extra_names=["id/sf1", "id/sf2"])
    assert not cv_sf["names"]["id/sf1"]["updates"][0].get("firstupdate_self_funded")
    assert not cv_sf["names"]["id/sf2"]["updates"][0].get("firstupdate_self_funded")
    # 26j. Mempool update with known owner_policy (L1122) + non-0x0c/0x13 tx MUST NOT pull recovery_delays maturity MTP (L1854)!
    m_known = obs_d17._discover_mempool_name_updates("id/school", {"txid": u2_txid, "vout": 0, "owner_policy": pol2}, {spk3.hex(): pol3}, {mem_xfer_txid: txs[mem_xfer_txid]})
    assert len(m_known) == 1 and m_known[0]["owner_policy"] == pol3
    tx_01_b200 = hashlib.sha256(b"tx-01-b200").hexdigest()
    txs[tx_01_b200] = {"txid": tx_01_b200, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x01, "aa" * 32).hex()}}]}
    cv_no_m01 = obs_d17.build_chain_view(wire_objects=[{"mode": "dual_party_delayed", "delay_blocks": 3}], extra_txids=[tx_01_b200])
    assert "203" not in cv_no_m01["block_times"]
    # 26k. pre_effect_recheck with non-existent op_vout safely skipped (L1998)
    cv_pre_nov = obs_d17.pre_effect_recheck(cv_dict, [(seal_txid, 99)])
    assert "99" not in cv_pre_nov["txs"][seal_txid]["outputs"]

    # 27. D18-DEC-4 / Blind Spot #1: Funding prevouts of Profile-W txs materialized with confirmed_height + block_hash + blocks[] + outputs!
    fund_ext_txid = hashlib.sha256(b"fund-ext-tx").hexdigest()
    seal_ext_txid = hashlib.sha256(b"seal-ext-tx").hexdigest()
    txs[fund_ext_txid] = {
        "txid": fund_ext_txid, "blockhash": b150, "confirmations": 55,
        "vin": [], "vout": [{"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": spk1.hex()}}],
    }
    txs[seal_ext_txid] = {
        "txid": seal_ext_txid, "blockhash": b200, "confirmations": 5,
        "vin": [{"txid": fund_ext_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "value_sat": 500_000, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    cv_ext = obs_d17.build_chain_view(extra_txids=[seal_ext_txid])
    assert fund_ext_txid in cv_ext["txs"] and cv_ext["txs"][fund_ext_txid]["confirmed_height"] == 150
    assert cv_ext["txs"][fund_ext_txid]["block_hash"] == b150 and cv_ext["blocks"][b150] == 150
    assert cv_ext["txs"][fund_ext_txid]["outputs"]["0"]["script_pubkey_hex"] == spk1.hex()
    assert "prevout_script_pubkey_hex" not in cv_ext["txs"][seal_ext_txid]["inputs"][0]
    # Direct _txd_to_view without funding_prevouts_out still populates inline prevout_script_pubkey_hex fallback
    tv_inline = obs_d17._txd_to_view(txs[seal_ext_txid], set(), {}, set(), known_txids={seal_ext_txid})
    assert tv_inline["inputs"][0].get("prevout_script_pubkey_hex") == spk1.hex()

    # 28. Wave 3 (D18-B10, D18-B03, D18-H13, closed ChainView schema validation):
    # 28a. D18-H13: Default refuses without credible_utc_interval; caller-supplied interval preserved; allow_local_clock_for_testing forbidden on main!
    obs_no_utc = ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic")
    try:
        obs_no_utc.build_chain_view()
        raise AssertionError("Expected ValueError when credible_utc_interval omitted without allow_local_clock_for_testing")
    except ValueError:
        pass
    try:
        obs_no_utc.pre_effect_recheck(cv_dict, [])
        raise AssertionError("Expected ValueError on pre_effect_recheck without credible_utc_interval")
    except ValueError:
        pass
    try:
        obs_no_utc.build_chain_view(credible_utc_interval=(-1, 0))
        raise AssertionError("Expected ValueError on negative credible_utc_interval")
    except ValueError:
        pass
    assert obs_no_utc.build_chain_view(credible_utc_interval=(0, 0))["credible_utc_interval"] == [0, 0]
    try:
        obs_no_utc.build_chain_view(credible_utc_interval=(2000, 1000))
        raise AssertionError("Expected ValueError on inverted credible_utc_interval")
    except ValueError:
        pass
    try:
        ColdNamecoinObserver(mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="main", clock_mode="operational", allow_local_clock_for_testing=True)
        raise AssertionError("Expected ValueError for allow_local_clock_for_testing=True on main")
    except ValueError:
        pass
    cv_utc_exp = obs_no_utc.build_chain_view(credible_utc_interval=(1795219990, 1795220050))
    assert cv_utc_exp["credible_utc_interval"] == [1795219990, 1795220050]
    obs_utc_fn = ColdNamecoinObserver(
        mock_rpc_d17, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic",
        credible_utc_interval_fn=lambda: (1795219995, 1795220045),
    )
    assert obs_utc_fn.build_chain_view()["credible_utc_interval"] == [1795219995, 1795220045]

    # 28b. D18-B10: pre_effect_recheck populates fresh["blocks"] & fresh["block_times"] for newly discovered confirmed spender!
    sp_b203_txid = hashlib.sha256(b"pre-recheck-sp-203").hexdigest()
    txs[sp_b203_txid] = {
        "txid": sp_b203_txid, "blockhash": b203, "confirmations": 2,
        "vin": [{"txid": seal_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    blocks_by_h[203]["tx"].append(txs[sp_b203_txid])
    state["seal_spent"] = True
    cv_pre_seed = copy.deepcopy(cv_dict)
    cv_pre_seed["blocks"].pop(b203, None)
    cv_pre_seed["block_times"].pop("203", None)
    cv_pre_b10 = obs_d17.pre_effect_recheck(cv_pre_seed, [(seal_txid, 0)])
    assert cv_pre_b10["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] == sp_b203_txid
    assert cv_pre_b10["blocks"].get(b203) == 203 and cv_pre_b10["block_times"].get("203") == 1795218777
    blocks_by_h[203]["tx"].pop()
    state["seal_spent"] = False

    # 28c. D18-B10: _find_spender_cold propagates getrawmempool / getrawtransaction RPC errors (CHAIN_UNHEALTHY, 0 absent_from_utxo)
    # AND re-checks gettxout(txid, vout, True) before emitting absent_from_utxo=True!
    def _mock_mempool_err_on_recheck(method: str, *args: Any) -> Any:
        if method == "gettxspendingprevout":
            raise RuntimeError("error code -32601: Method not found")
        if method == "getrawmempool":
            _mock_mempool_err_on_recheck.calls += 1  # type: ignore[attr-defined]
            if _mock_mempool_err_on_recheck.calls >= 2:  # type: ignore[attr-defined]
                raise RuntimeError("RPC timeout on getrawmempool")
            return []
        return mock_rpc_d17(method, *args)
    _mock_mempool_err_on_recheck.calls = 0  # type: ignore[attr-defined]
    obs_mp_err = ColdNamecoinObserver(_mock_mempool_err_on_recheck, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_mp_err = obs_mp_err.build_chain_view(extra_outpoints=[(ghost_seal_txid, 0)])
    assert cv_mp_err["node_reachable"] is False and cv_mp_err["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True

    # Final gettxout re-check: first gettxout returns None (mempool race), no spender found, second gettxout returns unspent -> (None, False)!
    gt_race_calls = {"n": 0}
    def _mock_utxo_reappear(method: str, *args: Any) -> Any:
        if method == "gettxout" and args[0] == ghost_seal_txid and args[1] == 0:
            gt_race_calls["n"] += 1
            return None if gt_race_calls["n"] == 1 else {"confirmations": 5, "scriptPubKey": {"hex": spk1.hex()}}
        return mock_rpc_d17(method, *args)
    obs_reapp = ColdNamecoinObserver(_mock_utxo_reappear, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_reapp = obs_reapp.build_chain_view(extra_outpoints=[(ghost_seal_txid, 0)])
    assert cv_reapp["node_reachable"] is True and cv_reapp["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True

    # 28d. D18-B03: _get_raw_tx non--5 RPC error sets node_reachable=False (while -5 leaves node_reachable=True!)
    missing_tx_5 = hashlib.sha256(b"missing-tx-5").hexdigest()
    err_tx_503 = hashlib.sha256(b"err-tx-503").hexdigest()
    def _mock_tx_errs(method: str, *args: Any) -> Any:
        if method == "getrawtransaction" and args[0] == missing_tx_5:
            raise RuntimeError("error code: -5: No such mempool or blockchain transaction")
        if method == "getrawtransaction" and args[0] == err_tx_503:
            raise RuntimeError("HTTP 503 Service Unavailable")
        return mock_rpc_d17(method, *args)
    obs_txerr = ColdNamecoinObserver(_mock_tx_errs, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    assert obs_txerr.build_chain_view(extra_txids=[missing_tx_5])["node_reachable"] is True
    assert obs_txerr.build_chain_view(extra_txids=[err_tx_503])["node_reachable"] is False

    # 28e. D18-B03 / D21-FIX-27(a): Fixed-point Step 4b cold-discovers multi-hop consented 0x13 chain (id/reb-a -> id/reb-b -> id/reb-c) with ZERO off-chain B2/B3 hints!
    fu_ra, fu_rb, fu_rc = hashlib.sha256(b"fu-ra").hexdigest(), hashlib.sha256(b"fu-rb").hexdigest(), hashlib.sha256(b"fu-rc").hexdigest()
    tx13_ab, tx13_bc = hashlib.sha256(b"tx13-ab").hexdigest(), hashlib.sha256(b"tx13-bc").hexdigest()
    txs[fu_ra] = {"txid": fu_ra, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/reb-a", rand=b"\x11" * 20, value=v1_b).hex()}}]}
    txs[fu_rb] = {"txid": fu_rb, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/reb-b", rand=b"\x12" * 20, value=v1_b).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}}]}
    txs[fu_rc] = {"txid": fu_rc, "version": 0x7100, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk3, name=b"id/reb-c", rand=b"\x13" * 20, value=v1_b).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk3.hex()}}]}
    txs[tx13_ab] = {
        "txid": tx13_ab, "version": 0x7100, "blockhash": b200, "confirmations": 5,
        "vin": [
            {"txid": fu_ra, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]},
            {"txid": fu_rb, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]},
        ],
        "vout": [
            {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "aa" * 32, b2_reg_txid_hex=fu_rb, b2_reg_vout=0, delay_blocks=3).hex()}},
            {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/reb-a", value=v1_b).hex()}},
        ],
    }
    txs[tx13_bc] = {
        "txid": tx13_bc, "version": 0x7100, "blockhash": b204, "confirmations": 1,
        "vin": [
            {"txid": fu_rb, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]},
            {"txid": fu_rc, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk3]},
        ],
        "vout": [
            {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "bb" * 32, b2_reg_txid_hex=fu_rc, b2_reg_vout=0, delay_blocks=3).hex()}},
            {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/reb-b", value=v1_b).hex()}},
        ],
    }
    def _mock_multihop_13(method: str, *args: Any) -> Any:
        if method == "name_history" and args[0] == "id/reb-a":
            return [{"txid": fu_ra, "vout": 0, "height": 150}, {"txid": tx13_ab, "vout": 1, "height": 200}]
        if method == "name_history" and args[0] == "id/reb-b":
            return [{"txid": fu_rb, "vout": 0, "height": 151}, {"txid": tx13_bc, "vout": 1, "height": 204}]
        if method == "name_history" and args[0] == "id/reb-c":
            return [{"txid": fu_rc, "vout": 0, "height": 200}]
        return mock_rpc_d17(method, *args)
    obs_mh13 = ColdNamecoinObserver(_mock_multihop_13, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_mh13 = obs_mh13.build_chain_view(extra_names=["id/reb-a"])
    assert "id/reb-a" in cv_mh13["names"] and "id/reb-b" in cv_mh13["names"] and "id/reb-c" in cv_mh13["names"], f"Multi-hop 0x13 discovery incomplete: {list(cv_mh13['names'].keys())}"
    cv_mh13_cap = obs_mh13.build_chain_view(extra_names=["id/reb-a"], max_hint_names=2)
    assert len(cv_mh13_cap["name_registrations"]) == 2 and "id/reb-c" not in cv_mh13_cap["names"]
    assert cv_mh13_cap["node_reachable"] is False, "D19-FIX-04 #3: max_hint_names exhaustion MUST fail closed node_reachable=False!"

    # Reaching the final discovery pass is safe if a remaining target has
    # an unrelated frame. A further consented registration remains actionable.
    def _one_hop(method: str, *args: Any) -> Any:
        if method == "name_history" and args[0] == "id/reb-b":
            return [{"txid": fu_rb, "vout": 0, "height": 151}]
        return _mock_multihop_13(method, *args)

    one_hop = ColdNamecoinObserver(_one_hop, [("peer-a", mock_compare_rpc)], network="regtest",
                                    clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    final_pass = one_hop.build_chain_view(extra_txids=[tx13_ab, pend_txid], max_hint_names=1)
    assert "id/reb-b" in final_pass["names"] and final_pass["node_reachable"]
    pending_pass = obs_mh13.build_chain_view(extra_txids=[tx13_ab], max_hint_names=1)
    assert "id/reb-b" in pending_pass["names"] and not pending_pass["node_reachable"]

    # 28f. Closed ChainViewSnapshot JSON Schema validation on adapter outputs!
    if sv.jsonschema_available():
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
        root_dir = Path(__file__).resolve().parent.parent
        s_resources = []
        cv_doc = None
        for sp in list((root_dir / "schemas").glob("*.schema.json")) + [root_dir / "conformance" / "schemas" / "chainview.schema.json"]:
            sdoc = json.loads(sp.read_text(encoding="utf-8"))
            if sp.name == "chainview.schema.json":
                cv_doc = sdoc
            s_resources.append((sdoc["$id"], Resource.from_contents(sdoc, default_specification=DRAFT202012)))
        assert cv_doc is not None
        cv_val = Draft202012Validator(cv_doc, registry=Registry().with_resources(s_resources))
        for snap_lbl, snap_obj in (("cv_dict", cv_dict), ("cv_b10_stop", cv_b10_stop), ("cv_pre_b10", cv_pre_b10), ("cv_mh13", cv_mh13)):
            s_errs = list(cv_val.iter_errors(snap_obj))
            assert not s_errs, f"{snap_lbl} failed closed ChainViewSnapshot schema: {s_errs[0].message} at {list(s_errs[0].path)}"


    # 28g. D18-M15 strict-semantic boundary & logic closure (hint caps, spend hops, _txd_to_view 0x14 vout!=1, orphaned NAME_UPDATE, multi-input name prevout, witness v2, maturity height filter)
    # Exact hint-cap boundary: len == max_hint_* succeeds, len == max_hint_* + 1 raises ValueError!
    _assert_ok(obs_d17.build_chain_view, extra_names=["id/a"], max_hint_names=1)
    _assert_raises(ValueError, obs_d17.build_chain_view, extra_names=["id/a", "id/b"], max_hint_names=1)
    _assert_ok(obs_d17.build_chain_view, extra_txids=[rec0c_txid], max_hint_txids=1)
    _assert_raises(ValueError, obs_d17.build_chain_view, extra_txids=[rec0c_txid, "22" * 32], max_hint_txids=1)
    _assert_ok(obs_d17.build_chain_view, extra_outpoints=[(rec0c_txid, 0)], max_hint_outpoints=1)
    _assert_raises(ValueError, obs_d17.build_chain_view, extra_outpoints=[(rec0c_txid, 0), ("22" * 32, 0)], max_hint_outpoints=1)
    _assert_ok(obs_d17.build_chain_view, extra_block_hashes=[b204], max_hint_blocks=1)
    _assert_raises(ValueError, obs_d17.build_chain_view, extra_block_hashes=[b204, b200], max_hint_blocks=1)
    # Exact spend-hop boundary (L1804): 0 hops with max_spend_hops=0 succeeds cleanly!
    _assert_ok(obs_d17.build_chain_view, extra_outpoints=[(rec0c_txid, 0)], max_spend_hops=0)
    # _txd_to_view L1060: spending vout=0 of a 0x14 tx MUST still materialize funding stub (only vout=1 of 0x14 is skipped!)
    _t14_p = hashlib.sha256(b"t14-pred-v0").hexdigest()
    _t14_c = hashlib.sha256(b"t14-child-v0").hexdigest()
    txs[_t14_p] = {
        "txid": _t14_p, "blockhash": b200, "confirmations": 5, "vin": [],
        "vout": [
            {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "44" * 32).hex()}},
            {"n": 1, "value_sat": 500000, "scriptPubKey": {"hex": spk1.hex()}},
            {"n": 2, "value_sat": 500000, "scriptPubKey": {"hex": spk2.hex()}},
        ],
    }
    txs[_t14_c] = {
        "txid": _t14_c, "blockhash": b204, "confirmations": 1,
        "vin": [{"txid": _t14_p, "vout": 2, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
        "vout": [{"n": 0, "value_sat": 400000, "scriptPubKey": {"hex": spk2.hex()}}],
    }
    _fp_out: dict[str, dict[str, Any]] = {}
    obs_d17._txd_to_view(txs[_t14_c], set(), {}, set(), known_txids={_t14_c}, funding_prevouts_out=_fp_out)
    assert _t14_p in _fp_out and "2" in _fp_out[_t14_p]["outputs"]
    # L1383: NAME_UPDATE before any NAME_FIRSTUPDATE triggers pre_lineage_error -> history_truncated=True!
    _orphan_u = hashlib.sha256(b"orphan-upd").hexdigest()
    txs[_orphan_u] = {"txid": _orphan_u, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/orph", value=v1_b).hex()}}]}
    def _mock_orph(m: str, *a: Any) -> Any:
        if m == "name_history" and a[0] == "id/orph":
            return [{"txid": _orphan_u, "vout": 0, "height": 150}, {"txid": fu_ra, "vout": 0, "height": 150}]
        return mock_rpc_d17(m, *a)
    _cv_orph = _assert_ok(ColdNamecoinObserver(_mock_orph, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view, extra_names=["id/orph"])
    assert _cv_orph["names"]["id/orph"].get("history_truncated") is True
    # L1416/L1487/L1490: Name update tx with 2 inputs from same prev txid (vout 1 fee FIRST, vout 0 name SECOND) + 1-update lineage has no prev_input!
    _fu_2in = hashlib.sha256(b"fu-2in").hexdigest()
    _upd_2in = hashlib.sha256(b"upd-2in").hexdigest()
    txs[_fu_2in] = {
        "txid": _fu_2in, "blockhash": b150, "confirmations": 55, "vin": [],
        "vout": [
            {"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/twoin", rand=b"\x33" * 20, value=v1_b).hex()}},
            {"n": 1, "scriptPubKey": {"hex": spk2.hex()}},
        ],
    }
    txs[_upd_2in] = {
        "txid": _upd_2in, "blockhash": b200, "confirmations": 5,
        "vin": [
            {"txid": _fu_2in, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig[:-2] + "81", pk2]},
            {"txid": _fu_2in, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]},
        ],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/twoin", value=v1_b).hex()}}],
    }
    def _mock_2in(m: str, *a: Any) -> Any:
        if m == "name_history" and a[0] == "id/twoin":
            return [{"txid": _fu_2in, "vout": 0, "height": 150}, {"txid": _upd_2in, "vout": 0, "height": 200}]
        return mock_rpc_d17(m, *a)
    _cv_2in = _assert_ok(ColdNamecoinObserver(_mock_2in, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view, extra_names=["id/twoin"])
    assert _cv_2in["names"]["id/twoin"]["updates"][0]["owner_policy"] == pol1 and "prev_input" not in _cv_2in["names"]["id/twoin"]["updates"][0]
    assert _cv_2in["names"]["id/twoin"]["updates"][1]["prev_input"]["vout"] == 0
    assert _cv_2in["names"]["id/twoin"]["updates"][1]["prev_input"]["sighash_bytes"] == [1]
    # L971: _find_spender_cold fresh_mids prioritizes valid spend_txid_hint in fresh_mset and ignores non-member hints!
    _mp_decoy = hashlib.sha256(b"mp-decoy-971").hexdigest()
    _mp_real = hashlib.sha256(b"mp-real-971").hexdigest()
    _mp_absent = hashlib.sha256(b"mp-absent-971").hexdigest()
    _mp_parent = hashlib.sha256(b"mp-parent-971").hexdigest()
    _mp_txs_971 = {
        _mp_decoy: {"txid": _mp_decoy, "vin": [], "vout": []},
        _mp_real: {"txid": _mp_real, "vin": [{"txid": _mp_parent, "vout": 0}], "vout": []},
    }
    _rawtx_order: list[str] = []
    def _mock_971(m: str, *a: Any) -> Any:
        if m == "gettxout":
            return None
        if m == "gettxspendingprevout":
            raise RuntimeError("error code -32601: Method not found")
        if m == "getrawmempool":
            return [_mp_decoy, _mp_real]
        if m == "getrawtransaction":
            _rawtx_order.append(str(a[0]))
            return _mp_txs_971.get(a[0])
        return mock_rpc_d17(m, *a)
    _obs_971 = ColdNamecoinObserver(_mock_971, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _sp971, _ab971 = _obs_971._find_spender_cold(_mp_parent, 0, 204, tip_height=204, mempool_txs={}, mempool_set=set(), spend_txid_hint=_mp_real)
    assert _sp971 is not None and _sp971["txid"] == _mp_real and not _ab971 and _mp_decoy not in _rawtx_order
    _rawtx_order.clear()
    _obs_971._tx_cache.clear()
    _sp971b, _ab971b = _obs_971._find_spender_cold(_mp_parent, 0, 204, tip_height=204, mempool_txs={}, mempool_set=set(), spend_txid_hint=_mp_absent)
    assert _sp971b is not None and _sp971b["txid"] == _mp_real and _rawtx_order.count(_mp_absent) == 1
    # L1835: Witness v2 program starting with 0x52 (`5214...`) MUST NOT be skipped as OP_NAME_FIRSTUPDATE, while real OP_NAME_UPDATE (`53...`) IS skipped!
    _w2_tx = hashlib.sha256(b"wit-v2-52").hexdigest()
    txs[_w2_tx] = {"txid": _w2_tx, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 500000, "scriptPubKey": {"hex": "5214" + "99" * 20}}]}
    _nu_skip_tx = hashlib.sha256(b"nu-skip-53").hexdigest()
    txs[_nu_skip_tx] = {"txid": _nu_skip_tx, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 500000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/skip", value=v1_b).hex()}}]}
    state["spent_utxos"].add((_w2_tx, 0))
    state["spent_utxos"].add((_nu_skip_tx, 0))
    try:
        _cv_w2 = _assert_ok(obs_d17.build_chain_view, extra_outpoints=[(_w2_tx, 0), (_nu_skip_tx, 0)])
        assert _cv_w2["txs"][_w2_tx]["outputs"]["0"].get("absent_from_utxo") is True
        assert not _cv_w2["txs"][_nu_skip_tx]["outputs"]["0"].get("absent_from_utxo")
    finally:
        state["spent_utxos"].discard((_w2_tx, 0))
        state["spent_utxos"].discard((_nu_skip_tx, 0))
    # L1983: extra_block_heights=[tip_h, tip_h + 100] skips already-cached tip_h and out-of-range tip_h+100 without RPC error!
    _gbh_calls: list[int] = []
    def _mock_ebh(m: str, *a: Any) -> Any:
        if m == "getblockhash":
            _gbh_calls.append(int(a[0]))
        return mock_rpc_d17(m, *a)
    _cv_ebh = _assert_ok(ColdNamecoinObserver(_mock_ebh, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view, extra_block_heights=[204, 999])
    assert "204" in _cv_ebh["block_times"] and "999" not in _cv_ebh["block_times"] and 999 not in _gbh_calls

    # 29. D19-FIX-04 (#1..#6) + D19-DEC-2A/2C regression tests
    # 29a. D19-FIX-04 #1: 300-hop 0x14 log chain with genesis_seal_outpoint in wire_objects (> max_spend_hops=257) succeeds cleanly!
    _l300_gen = hashlib.sha256(b"d19-log300-gen").hexdigest()
    _l300_txs: dict[str, dict[str, Any]] = {
        _l300_gen: {"txid": _l300_gen, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]}
    }
    _prev_l300_t, _prev_l300_v = _l300_gen, 0
    _l300_ids: list[str] = []
    for _si in range(1, 301):
        _tid_s = hashlib.sha256(f"d19-log300-{_si}".encode()).hexdigest()
        _l300_txs[_tid_s] = {
            "txid": _tid_s,
            "blockhash": b200,
            "confirmations": 5,
            "vin": [{"txid": _prev_l300_t, "vout": _prev_l300_v, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, hashlib.sha256(f"cp300-{_si}".encode()).hexdigest()).hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}},
            ],
        }
        _l300_ids.append(_tid_s)
        _prev_l300_t, _prev_l300_v = _tid_s, 1
    def _mock_l300(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _l300_txs:
            return _l300_txs[a[0]]
        if m == "gettxout" and a[0] == _l300_ids[-1] and a[1] == 1:
            return {"confirmations": 5, "scriptPubKey": {"hex": spk1.hex()}}
        if m == "gettxout" and a[0] in _l300_txs:
            return None
        return mock_rpc_d17(m, *a)
    _obs_l300 = ColdNamecoinObserver(_mock_l300, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _l300_wo = [{"head_checkpoint_txid": _l300_ids[-1], "head_checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _l300_gen, "vout": 0}, "next_log_vout": 1, "terminal": False}}}]
    _cv_l300 = _obs_l300.build_chain_view(wire_objects=_l300_wo, max_spend_hops=257)
    assert _cv_l300["node_reachable"] is True and len(_l300_ids) == 300 and _l300_gen in _cv_l300["txs"] and _l300_ids[-1] in _cv_l300["txs"]
    # Also verify trusted_log_heads early stop anchors cleanly at seq=290 without walking back to seq=1
    _cv_l300_anc = _obs_l300.build_chain_view(wire_objects=_l300_wo, trusted_log_heads=[_l300_ids[289]], max_log_chain_hops=20)
    assert _cv_l300_anc["node_reachable"] is True and _l300_ids[289] in _cv_l300_anc["txs"] and _l300_ids[0] not in _cv_l300_anc["txs"]

    # 29b. D19-FIX-04 #2: Swept third-party P2A (51024e73) output on EOL 0x14 MUST NEVER enter spend BFS!
    _p2a_eol_tx = hashlib.sha256(b"d19-p2a-eol").hexdigest()
    _p2a_sweeper_tx = hashlib.sha256(b"d19-p2a-sweeper").hexdigest()
    _p2a_eol_gen = hashlib.sha256(b"d19-p2a-gen").hexdigest()
    _p2a_txs: dict[str, dict[str, Any]] = {
        _p2a_eol_gen: {"txid": _p2a_eol_gen, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _p2a_eol_tx: {
            "txid": _p2a_eol_tx, "blockhash": b200, "confirmations": 5,
            "vin": [{"txid": _p2a_eol_gen, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "55" * 32).hex()}},
                {"n": 1, "value_sat": 240, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}},
            ],
        },
        _p2a_sweeper_tx: {
            "txid": _p2a_sweeper_tx, "blockhash": b204, "confirmations": 1,
            "vin": [{"txid": _p2a_eol_tx, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value_sat": 240, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}],
        },
    }
    def _mock_p2a_sweep(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _p2a_txs:
            return _p2a_txs[a[0]]
        if m == "gettxout" and a[0] == _p2a_eol_tx and a[1] == 1:
            raise AssertionError("P2A output must NEVER be queried by spend BFS!")
        if m == "gettxout" and a[0] == _p2a_eol_gen:
            return None
        return mock_rpc_d17(m, *a)
    _obs_p2a = ColdNamecoinObserver(_mock_p2a_sweep, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _cv_p2a_s = _obs_p2a.build_chain_view(extra_outpoints=[(_p2a_eol_gen, 0)], extra_txids=[_p2a_eol_tx], extra_spend_hints={(_p2a_eol_gen, 0): _p2a_eol_tx})
    assert _cv_p2a_s["node_reachable"] is True and _p2a_sweeper_tx not in _cv_p2a_s["txs"]

    # 29c. D19-DEC-2C: absent_txids populated strictly on txindex=1 RPC -5 (never when txindex=False!)
    _abs_tid = hashlib.sha256(b"d19-absent-tx").hexdigest()
    def _mock_abs(m: str, *a: Any, txi_ok: bool = True) -> Any:
        if m == "getindexinfo":
            return {"txindex": {"synced": txi_ok, "best_block_height": 204}}
        if m == "getrawtransaction" and a[0] == _abs_tid:
            raise RuntimeError("error code: -5: No such mempool or blockchain transaction")
        return mock_rpc_d17(m, *a)
    _cv_abs1 = ColdNamecoinObserver(lambda m, *a: _mock_abs(m, *a, txi_ok=True), [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_abs_tid])
    assert _abs_tid in _cv_abs1.get("absent_txids", []) and _cv_abs1["node_reachable"] is True
    _cv_abs0 = ColdNamecoinObserver(lambda m, *a: _mock_abs(m, *a, txi_ok=False), [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_abs_tid])
    assert _abs_tid not in _cv_abs0.get("absent_txids", [])

    # 29d. D19-FIX-04 #4: Mempool RBF race (-5 on spendingtxid while gettxout(..., False) still sees confirmed UTXO) -> node_reachable=False, NEVER absent_from_utxo=True!
    _rbf_m1 = hashlib.sha256(b"d19-rbf-m1").hexdigest()
    def _mock_rbf(m: str, *a: Any) -> Any:
        if m == "gettxout" and a[0] == ghost_seal_txid and a[1] == 0:
            include_mp = bool(a[2]) if len(a) >= 3 else True
            return None if include_mp else {"confirmations": 5, "scriptPubKey": {"hex": spk1.hex()}}
        if m == "gettxspendingprevout":
            return [{"txid": ghost_seal_txid, "vout": 0, "spendingtxid": _rbf_m1}]
        if m == "getrawtransaction" and a[0] == _rbf_m1:
            raise RuntimeError("error code: -5: No such mempool or blockchain transaction")
        return mock_rpc_d17(m, *a)
    _cv_rbf = ColdNamecoinObserver(_mock_rbf, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_outpoints=[(ghost_seal_txid, 0)])
    assert _cv_rbf["node_reachable"] is False and _cv_rbf["txs"][ghost_seal_txid]["outputs"]["0"].get("absent_from_utxo") is not True

    # 29e. D19-FIX-04 #5: pre_effect_recheck change prevout resolved even when funding tx was already a partial stub (only vout "0")!
    _f_chg_tx = hashlib.sha256(b"d19-f-chg").hexdigest()
    _sp_chg_tx = hashlib.sha256(b"d19-sp-chg").hexdigest()
    _txs_chg = {
        _f_chg_tx: {
            "txid": _f_chg_tx, "blockhash": b150, "confirmations": 55, "vin": [],
            "vout": [
                {"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}},
                {"n": 1, "value_sat": 2000, "scriptPubKey": {"hex": spk2.hex()}},
            ],
        },
        _sp_chg_tx: {
            "txid": _sp_chg_tx,
            "vin": [
                {"txid": seal_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]},
                {"txid": _f_chg_tx, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]},
            ],
            "vout": [{"n": 0, "value_sat": 2500, "scriptPubKey": {"hex": spk2.hex()}}],
        },
    }
    def _mock_chg(m: str, *a: Any) -> Any:
        if m == "getrawmempool":
            return [_sp_chg_tx]
        if m == "getrawtransaction" and a[0] in _txs_chg:
            return _txs_chg[a[0]]
        if m == "gettxout" and a[0] == seal_txid and a[1] == 0:
            return None
        return mock_rpc_d17(m, *a)
    _obs_chg = ColdNamecoinObserver(_mock_chg, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _cv_partial = copy.deepcopy(cv_dict)
    _cv_partial["txs"][_f_chg_tx] = {"in_mempool": False, "confirmed_height": 150, "block_hash": b150, "outputs": {"0": {"script_pubkey_hex": spk1.hex(), "value_sat": 1000}}}
    _cv_re_chg = _obs_chg.pre_effect_recheck(_cv_partial, [(seal_txid, 0)])
    assert _cv_re_chg["node_reachable"] is True and "1" in _cv_re_chg["txs"][_f_chg_tx]["outputs"]
    assert _cv_re_chg["txs"][_f_chg_tx]["outputs"]["1"]["script_pubkey_hex"] == spk2.hex()

    # 29f. D19-FIX-04 #6: _get_active_blockhash timeout -> node_reachable=False & bare HTTP 404 (without JSON-RPC -5) -> fatal!
    assert _is_rpc_not_found(RuntimeError("HTTP Error 404: Not Found")) is False
    assert _is_rpc_not_found(RuntimeError('HTTP 404: {"error":{"code":-5,"message":"No such mempool or blockchain transaction"}}')) is True
    def _mock_gbh_to(m: str, *a: Any) -> Any:
        if m == "getblockhash" and a[0] == 180:
            raise RuntimeError("namecoin-cli getblockhash timed out")
        return mock_rpc_d17(m, *a)
    _cv_gbh_to = ColdNamecoinObserver(_mock_gbh_to, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_block_heights=[180])
    assert _cv_gbh_to["node_reachable"] is False
    def _mock_http404(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] == _abs_tid:
            raise RuntimeError("HTTP Error 404: Not Found")
        return mock_rpc_d17(m, *a)
    _cv_404 = ColdNamecoinObserver(_mock_http404, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_abs_tid])
    assert _cv_404["node_reachable"] is False and _abs_tid not in _cv_404.get("absent_txids", [])

    # 29g. D19-DEC-2A / D21-FIX-27(a): 82B consented 0x13 with b2_reg_vout = 70000 (> 65535, uint32 LE) cold-discovered cleanly!
    _fu_v70k = hashlib.sha256(b"d19-fu-v70k").hexdigest()
    _tx13_v70k = hashlib.sha256(b"d19-tx13-v70k").hexdigest()
    _fu_s70k = hashlib.sha256(b"d19-fu-s70k").hexdigest()
    _txs_70k = {
        _fu_s70k: {"txid": _fu_s70k, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/s70k", rand=b"\x41" * 20, value=v1_b).hex()}}]},
        _fu_v70k: {"txid": _fu_v70k, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [], "vout": [{"n": 70000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/b70k", rand=b"\x42" * 20, value=v1_b).hex()}}, {"n": 70001, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}}]},
        _tx13_v70k: {
            "txid": _tx13_v70k, "version": 0x7100, "blockhash": b200, "confirmations": 5,
            "vin": [
                {"txid": _fu_s70k, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]},
                {"txid": _fu_v70k, "vout": 70001, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]},
            ],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "77" * 32, b2_reg_txid_hex=_fu_v70k, b2_reg_vout=70000, delay_blocks=3).hex()}},
                {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/s70k", value=v1_b).hex()}},
            ],
        },
    }
    def _mock_70k(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs_70k:
            return _txs_70k[a[0]]
        if m == "name_history" and a[0] == "id/s70k":
            return [{"txid": _fu_s70k, "vout": 0, "height": 150}, {"txid": _tx13_v70k, "vout": 1, "height": 200}]
        if m == "name_history" and a[0] == "id/b70k":
            return [{"txid": _fu_v70k, "vout": 70000, "height": 151}]
        return mock_rpc_d17(m, *a)
    _cv_70k = ColdNamecoinObserver(_mock_70k, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/s70k"])
    assert _cv_70k["node_reachable"] is True and "id/b70k" in _cv_70k["names"] and _cv_70k["names"]["id/b70k"]["registration"]["vout"] == 70000

    # 29h. Targeted D19-DEC-10B mutation-audit coverage for adapter transport, cache, mempool, lineage & P2WSH-0x13 edge cases
    # (i) _is_rpc_not_found transport/auth/gateway error masks even alongside -5 text
    for _bad_tok in ("connection", "401", "502", "503", "504"):
        assert _is_rpc_not_found(RuntimeError(f"error code: -5 {_bad_tok} reset")) is False

    # (ii) _sample_tip shallow reorg evicts BOTH unconfirmed tx (no blockhash) AND stale-block tx from _tx_cache
    _bh_reorg_a = hashlib.sha256(b"reorg-bh-a").hexdigest()
    _bh_reorg_b = hashlib.sha256(b"reorg-bh-b").hexdigest()
    _bh_reorg_206 = hashlib.sha256(b"reorg-bh-206").hexdigest()
    _reorg_stage = {"step": 0}
    def _mock_reorg_evict(m: str, *a: Any) -> Any:
        if m == "getblockchaininfo":
            if _reorg_stage["step"] == 0:
                return {"chain": "regtest", "blocks": 205, "bestblockhash": _bh_reorg_a, "mediantime": 1700001000, "initialblockdownload": False}
            return {"chain": "regtest", "blocks": 206, "bestblockhash": _bh_reorg_206, "mediantime": 1700001600, "initialblockdownload": False}
        if m == "getblockhash" and a[0] == 205:
            return _bh_reorg_a
        if m == "getblockheader":
            bh_q = a[0]
            if bh_q == _bh_reorg_a:
                return {"height": 205, "time": 1700001000, "mediantime": 1700001000, "confirmations": 1, "previousblockhash": b200}
            if bh_q == _bh_reorg_206:
                return {"height": 206, "time": 1700001600, "mediantime": 1700001600, "confirmations": 1, "previousblockhash": _bh_reorg_a}
            if bh_q == _bh_reorg_b:
                return {"height": 206, "time": 1700001600, "mediantime": 1700001600, "confirmations": -1, "previousblockhash": _bh_reorg_a}
        return mock_rpc_d17(m, *a)
    _obs_ev = ColdNamecoinObserver(_mock_reorg_evict, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _obs_ev._sample_tip()
    _obs_ev._hdr_cache[_bh_reorg_b] = {"height": 206, "time": 1700001600}
    _obs_ev._tx_cache["mem_tx"] = {"txid": "mem_tx"}
    _obs_ev._tx_cache["stale_tx"] = {"txid": "stale_tx", "blockhash": _bh_reorg_b}
    _obs_ev._tx_cache["kept_tx"] = {"txid": "kept_tx", "blockhash": b150}
    _reorg_stage["step"] = 1
    _obs_ev._sample_tip()
    assert "mem_tx" not in _obs_ev._tx_cache and "stale_tx" not in _obs_ev._tx_cache and "kept_tx" in _obs_ev._tx_cache

    # (iii) _get_active_blockhash deterministic -8 error variants leave _hdr_rpc_failed=False (D20-FIX-09 #5: bare '-8:' fails closed!)
    for _err8 in ("block height out of range", "error code: -8", "error code -8", '{"code":-8,"message":"bad height"}'):
        def _mk_err8(msg8: str) -> RpcFn:
            def _fn(m: str, *a: Any) -> Any:
                if m == "getblockhash":
                    raise RuntimeError(msg8)
                return mock_rpc_d17(m, *a)
            return _fn
        _obs_e8 = ColdNamecoinObserver(_mk_err8(_err8), [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
        _obs_e8._hdr_rpc_failed = False
        assert _obs_e8._get_active_blockhash(999999) is None and _obs_e8._hdr_rpc_failed is False
    _obs_e8_bad = ColdNamecoinObserver(
        lambda m, *a: (_ for _ in ()).throw(RuntimeError("HTTP 404 from rpc-8: timed out")) if m == "getblockhash" else mock_rpc_d17(m, *a),
        [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True,
    )
    _obs_e8_bad._hdr_rpc_failed = False
    assert _obs_e8_bad._get_active_blockhash(999999) is None and _obs_e8_bad._hdr_rpc_failed is True

    # (iv) _get_raw_tx orphaned-block and unconfirmed allow_mempool/mempool_set guards (L897, L900, L902)
    _orph_tid = hashlib.sha256(b"d19-orph-tid").hexdigest()
    _unconf_tid = hashlib.sha256(b"d19-unconf-tid").hexdigest()
    _zero_tid = hashlib.sha256(b"d28-zero-confirmations").hexdigest()
    def _mock_raw_g(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] == _zero_tid:
            return {"txid": _zero_tid, "blockhash": _bh_reorg_b, "confirmations": 0, "vin": [], "vout": []}
        if m == "getrawtransaction" and a[0] == _orph_tid:
            return {"txid": _orph_tid, "blockhash": _bh_reorg_b, "confirmations": -1, "vin": [], "vout": []}
        if m == "getrawtransaction" and a[0] == _unconf_tid:
            return {"txid": _unconf_tid, "vin": [], "vout": []}
        if m == "getblockheader" and a[0] == _bh_reorg_b:
            return {"height": 206, "confirmations": -1, "time": 1700001600, "mediantime": 1700001600}
        return mock_rpc_d17(m, *a)
    _obs_rg = ColdNamecoinObserver(_mock_raw_g, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    assert _obs_rg._get_raw_tx(_orph_tid, allow_mempool=True, mempool_set=None) is None
    # Only negative confirmations prove orphaning outside a known mempool.
    absent_raw: set[str] = set()
    for tid_raw in (_orph_tid, _zero_tid):
        assert _obs_rg._get_raw_tx(tid_raw, mempool_set=set(), absent_txids_out=absent_raw) is None
    assert absent_raw == {_orph_tid}
    assert _obs_rg._get_raw_tx(_unconf_tid, allow_mempool=False, mempool_set={_unconf_tid}) is None
    assert _obs_rg._get_raw_tx(_unconf_tid, allow_mempool=True, mempool_set=set()) is None

    # (v) _find_spender_cold L1061: both branches of `mempool_raced or _check_utxo_unspent(include_mempool=False)`
    def _mock_rbf_only_confirmed(m: str, *a: Any) -> Any:
        if m == "gettxout" and a[0] == ghost_seal_txid and a[1] == 0:
            include_mp = bool(a[2]) if len(a) >= 3 else True
            return None if include_mp else {"confirmations": 5, "scriptPubKey": {"hex": spk1.hex()}}
        if m == "gettxspendingprevout":
            return []
        return mock_rpc_d17(m, *a)
    _obs_rbf_c = ColdNamecoinObserver(_mock_rbf_only_confirmed, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _assert_raises(RuntimeError, _obs_rbf_c._find_spender_cold, ghost_seal_txid, 0, 204, 204, {}, mempool_set=set())
    def _mock_rbf_only_race(m: str, *a: Any) -> Any:
        if m == "gettxout" and a[0] == ghost_seal_txid and a[1] == 0:
            return None
        if m == "gettxspendingprevout":
            return [{"txid": ghost_seal_txid, "vout": 0, "spendingtxid": _rbf_m1}]
        if m == "getrawtransaction" and a[0] == _rbf_m1:
            raise RuntimeError("error code: -5: No such mempool or blockchain transaction")
        return mock_rpc_d17(m, *a)
    _obs_rbf_r = ColdNamecoinObserver(_mock_rbf_only_race, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _assert_raises(RuntimeError, _obs_rbf_r._find_spender_cold, ghost_seal_txid, 0, 204, 204, {}, mempool_set=set())

    # (vi) _discover_mempool_name_updates L1316: when a valid mempool child spends frontier AND an unrelated mempool tx failed to fetch, do NOT emit spurious unparseable=True!
    _mp_child_tid = hashlib.sha256(b"d19-mp-child").hexdigest()
    _mp_child_tx = {
        "txid": _mp_child_tid,
        "version": 0x7100,
        "vin": [{"txid": _fu_s70k, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
        "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/s70k", value=v1_b).hex()}}],
    }
    def _mock_mp_child(m: str, *a: Any) -> Any:
        if m == "gettxout" and a[0] == _fu_s70k and a[1] == 0:
            return None  # spent in mempool by _mp_child_tx
        if m == "gettxout" and a[0] == _mp_child_tid and a[1] == 0:
            return {"confirmations": 0, "scriptPubKey": {"hex": spk1.hex()}}
        return _mock_70k(m, *a)
    _obs_mpc = ColdNamecoinObserver(_mock_mp_child, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _mp_res = _obs_mpc._discover_mempool_name_updates("id/s70k", {"txid": _fu_s70k, "vout": 0}, {spk1.hex(): pol1}, {_mp_child_tid: _mp_child_tx}, missing_mempool_txs=True)
    assert len(_mp_res) == 1 and _mp_res[0]["txid"] == _mp_child_tid and not any(x.get("unparseable") for x in _mp_res)

    # (vii) _discover_name_lineages L1347-1350 (name not found combined with method/not-enabled/403/forbidden) & L1598 (pre_lineage_error followed by valid lineage)
    for _nh_err in ("name not found: method not found", "name not found: not enabled", "name not found: HTTP 403", "name not found: forbidden"):
        def _mk_nh_err(em: str) -> RpcFn:
            def _fn(m: str, *a: Any) -> Any:
                if m == "name_history":
                    raise RuntimeError(em)
                return mock_rpc_d17(m, *a)
            return _fn
        _obs_nhe = ColdNamecoinObserver(_mk_nh_err(_nh_err), [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
        _nh_lins = _obs_nhe._discover_name_lineages("id/err-mask", {}, {}, {})
        assert len(_nh_lins) == 1 and _nh_lins[0].get("history_truncated") is True
    def _mock_pre_err(m: str, *a: Any) -> Any:
        if m == "name_history" and a[0] == "id/s70k":
            return [{"txid": "not-found", "vout": 0, "height": 140}, {"txid": _fu_s70k, "vout": 0, "height": 150}]
        if m == "getrawtransaction" and a[0] == "not-found":
            raise RuntimeError("error code: -5: No such mempool or blockchain transaction")
        return _mock_70k(m, *a)
    _obs_pe = ColdNamecoinObserver(_mock_pre_err, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _pe_lins = _obs_pe._discover_name_lineages("id/s70k", {spk1.hex(): pol1}, {}, {})
    assert len(_pe_lins) == 1 and _pe_lins[0].get("history_truncated") is True and _pe_lins[0]["registration"]["txid"] == _fu_s70k

    # (viii) _continuation_vouts_for_spender / _is_non_continuation_spk L1647 (both OP_RETURN 6a* and P2A 51024e73 excluded)
    assert _obs_pe._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": "6a04deadbeef"}}]}, {}, {}) == []
    assert _obs_pe._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}]}, {}, {}) == []

    # (ix) build_chain_view step 2b L1828: unconfirmed 0x14 tx passed via extra_txids walks back to its confirmed 0x14 parent
    _l14_par = hashlib.sha256(b"d19-l14-par").hexdigest()
    _l14_mp = hashlib.sha256(b"d19-l14-mp").hexdigest()
    _op14_hex = sl.encode_opreturn(0x14, "88" * 32).hex()
    _txs_14mp = {
        _l14_par: {
            "txid": _l14_par, "blockhash": b200, "confirmations": 5, "vin": [],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op14_hex}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}},
            ],
        },
        _l14_mp: {
            "txid": _l14_mp,
            "vin": [{"txid": _l14_par, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op14_hex}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}},
            ],
        },
    }
    def _mock_14mp(m: str, *a: Any) -> Any:
        if m == "getrawmempool":
            return [_l14_mp]
        if m == "getrawtransaction" and a[0] in _txs_14mp:
            return _txs_14mp[a[0]]
        if m == "gettxout" and a[0] == _l14_mp and a[1] == 1:
            return {"confirmations": 0, "scriptPubKey": {"hex": spk1.hex()}}
        return mock_rpc_d17(m, *a)
    _cv_14mp = ColdNamecoinObserver(_mock_14mp, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_l14_mp])
    assert _l14_par in _cv_14mp["txs"] and _l14_mp in _cv_14mp["txs"]

    # (x) build_chain_view step 4b: 3-item P2WSH witness (1-of-2 multisig) inside consented 0x13 T_offer input harvests owner_policy
    _pol_1of1 = {"kind": "multisig", "m": 1, "pks": sorted([pk1, pk2])}
    _spk_1of1, _ws_1of1 = sl.compile_script_policy(_pol_1of1)
    assert _ws_1of1 is not None
    _fu_pw = hashlib.sha256(b"d19-fu-pw").hexdigest()
    _tx13_pw = hashlib.sha256(b"d19-tx13-pw").hexdigest()
    _fu_b2pw = hashlib.sha256(b"d19-fu-b2pw").hexdigest()
    _txs_pw = {
        _fu_pw: {"txid": _fu_pw, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/pw13", rand=b"\x43" * 20, value=v1_b).hex()}}]},
        _fu_b2pw: {"txid": _fu_b2pw, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _spk_1of1, name=b"id/b2pw", rand=b"\x44" * 20, value=v1_b).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _spk_1of1.hex()}}]},
        _tx13_pw: {
            "txid": _tx13_pw, "version": 0x7100, "blockhash": b200, "confirmations": 5,
            "vin": [
                {"txid": _fu_pw, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]},
                {"txid": _fu_b2pw, "vout": 1, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig, _ws_1of1.hex()]},
            ],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "79" * 32, b2_reg_txid_hex=_fu_b2pw, b2_reg_vout=0, delay_blocks=3).hex()}},
                {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/pw13", value=v1_b).hex()}},
            ],
        },
    }
    def _mock_pw13(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs_pw:
            return _txs_pw[a[0]]
        if m == "name_history" and a[0] == "id/pw13":
            return [{"txid": _fu_pw, "vout": 0, "height": 150}, {"txid": _tx13_pw, "vout": 1, "height": 200}]
        if m == "name_history" and a[0] == "id/b2pw":
            return [{"txid": _fu_b2pw, "vout": 0, "height": 151}]
        return mock_rpc_d17(m, *a)
    _cv_pw = ColdNamecoinObserver(_mock_pw13, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/pw13"])
    assert _cv_pw["node_reachable"] is True and _cv_pw["names"]["id/b2pw"]["updates"][0]["owner_policy"] == _pol_1of1

    # 30. Draft.20 Wave-3 Regression Suite (D20-FIX-09 #1..#9 + D20-DEC-4/5/8)
    # 30a. D20-FIX-09 #1: 70 unconfirmed mempool 0x13 txs MUST NOT exhaust Step 4b or flip node_reachable=False!
    _mp_dos_txs: dict[str, dict[str, Any]] = {}
    for _di in range(70):
        _dtid = hashlib.sha256(f"d20-mp13-dos-{_di}".encode()).hexdigest()
        _dfu = hashlib.sha256(f"d20-mp13-tgt-{_di}".encode()).hexdigest()
        _mp_dos_txs[_dtid] = {
            "txid": _dtid, "version": 0x7100, "vin": [],
            "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, f"{_di:064x}", b2_reg_txid_hex=_dfu, b2_reg_vout=0, delay_blocks=3).hex()}}],
        }
    def _mock_mp_dos(m: str, *a: Any) -> Any:
        if m == "getrawmempool":
            return list(_mp_dos_txs.keys())
        if m == "getrawtransaction" and a[0] in _mp_dos_txs:
            return _mp_dos_txs[a[0]]
        return mock_rpc_d17(m, *a)
    _cv_dos = ColdNamecoinObserver(_mock_mp_dos, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/school"])
    assert _cv_dos["node_reachable"] is True, "Mempool 0x13 flood MUST NOT trip rebind_budget_exhausted!"

    # 30b. D20-FIX-09 #2: Step 4b backfills already-discovered b2_name owner_policy from harvested tx13 preimages!
    _cv_pw_bf = ColdNamecoinObserver(_mock_pw13, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/b2pw", "id/pw13"])
    assert _cv_pw_bf["node_reachable"] is True and _cv_pw_bf["names"]["id/b2pw"]["updates"][0]["owner_policy"] == _pol_1of1

    # 30c. D20-FIX-09 #3: Per-log trusted_log_heads scoping (Log A anchor does NOT suppress Log B genesis!) + handover_next_vout + historical checkpoint non-enqueue
    _lb_gen = hashlib.sha256(b"d20-logb-gen").hexdigest()
    _lb_cp1 = hashlib.sha256(b"d20-logb-cp1").hexdigest()
    _lb_txs = {
        _lb_gen: {"txid": _lb_gen, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}}]},
        _lb_cp1: {
            "txid": _lb_cp1, "blockhash": b204, "confirmations": 1,
            "vin": [{"txid": _lb_gen, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}],
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "66" * 32).hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}},
            ],
        },
    }
    def _mock_multilog(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _lb_txs:
            return _lb_txs[a[0]]
        if m == "gettxout" and a[0] == _lb_gen and a[1] == 0:
            return None
        if m == "gettxout" and a[0] == _lb_cp1 and a[1] == 1:
            return {"confirmations": 1, "scriptPubKey": {"hex": spk2.hex()}}
        if m == "getblock" and a[0] == b204:
            return {"hash": b204, "tx": [_lb_txs[_lb_cp1]]}
        if m == "getblock" and a[0] == b200:
            return {"hash": b200, "tx": [_lb_txs[_lb_gen]]}
        return _mock_l300(m, *a)
    _wo_multi = [
        {"head_checkpoint_txid": _l300_ids[-1], "head_checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _l300_gen, "vout": 0}, "next_log_vout": 1, "terminal": False}},
         "checkpoint_txid": _l300_ids[0], "checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _l300_gen, "vout": 0}, "next_log_vout": 1, "terminal": False}}},
        {"genesis_seal_outpoint": {"txid": _lb_gen, "vout": 0}},
    ]
    _cv_ml = ColdNamecoinObserver(_mock_multilog, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=_wo_multi, trusted_log_heads=[_l300_ids[289]], max_log_chain_hops=20)
    assert _cv_ml["node_reachable"] is True and _l300_ids[0] in _cv_ml["txs"] and _l300_ids[1] not in _cv_ml["txs"] and _lb_cp1 in _cv_ml["txs"]
    # Verify terminal handover_next_vout collected into log_outpoints
    _ho_lops: set[tuple[str, int]] = set()
    _collect_wire_hints(
        {"head_checkpoint_txid": _lb_cp1, "head_checkpoint": {"payload": {"terminal": True, "handover_next_vout": 1}}},
        names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, log_outpoints=_ho_lops,
    )
    assert (_lb_cp1, 1) in _ho_lops

    # 30d. D20-FIX-09 #4 & D20-DEC-5: Hostile legacy P2PKH OP_NAME_UPDATE & spent P2WSH(OP_TRUE) emit unsupported_script with history_truncated=False!
    _p2pkh_tail = bytes.fromhex("76a914" + ("44" * 20) + "88ac")
    _op_true_ws = b"\x51"
    _p2wsh_optrue = b"\x00\x20" + sl.sha256(_op_true_ws)
    _fu_h4 = hashlib.sha256(b"d20-h4-fu").hexdigest()
    _u_optrue = hashlib.sha256(b"d20-h4-optrue").hexdigest()
    _u_p2pkh = hashlib.sha256(b"d20-h4-p2pkh").hexdigest()
    _txs_h4 = {
        _fu_h4: {"txid": _fu_h4, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/h4", rand=b"\x01" * 20, value=b"{}").hex()}}]},
        _u_optrue: {"txid": _u_optrue, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [{"txid": _fu_h4, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02{}\x6d\x75" + _p2wsh_optrue).hex()}}]},
        _u_p2pkh: {"txid": _u_p2pkh, "version": 0x7100, "blockhash": b200, "confirmations": 5, "vin": [{"txid": _u_optrue, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_op_true_ws.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02\xff\xfe\x6d\x75" + _p2pkh_tail).hex()}}]},
    }
    def _mock_h4(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs_h4:
            return _txs_h4[a[0]]
        if m == "name_history" and a[0] == "id/h4":
            return [{"txid": _fu_h4, "vout": 0, "height": 150}, {"txid": _u_optrue, "vout": 0, "height": 151}, {"txid": _u_p2pkh, "vout": 0, "height": 200}]
        return mock_rpc_d17(m, *a)
    _cv_h4 = ColdNamecoinObserver(_mock_h4, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/h4"])
    _h4_rec = _cv_h4["names"]["id/h4"]
    assert _h4_rec.get("history_truncated") is not True and len(_h4_rec["updates"]) == 3
    # BUG-020: unsupported_script keeps the observed trailing script.
    assert _h4_rec["updates"][1]["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _p2wsh_optrue.hex()}, _h4_rec["updates"][1]
    assert _h4_rec["updates"][2]["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _p2pkh_tail.hex()}, _h4_rec["updates"][2]
    assert _h4_rec["updates"][2]["prev_input"]["witness_policy"] == _h4_rec["updates"][1]["owner_policy"]

    # 30e. D20-FIX-09 #6: _check_txindex(tip_h) fails closed when best_block_height < tip_h!
    _obs_lag = ColdNamecoinObserver(
        lambda m, *a: {"txindex": {"synced": True, "best_block_height": 203}} if m == "getindexinfo" else mock_rpc_d17(m, *a),
        [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True,
    )
    assert _obs_lag._check_txindex(203) is True and _obs_lag._check_txindex(204) is False

    # 30f. D20-FIX-09 #7: Frameless wallet change vout 0 does NOT chase unknown outputs past max_spend_hops!
    _obs_fl = ColdNamecoinObserver(_noop_rpc, [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    assert _obs_fl._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": other_spk.hex()}}]}, {}, {spk1.hex(): pol1}) == []
    assert _obs_fl._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}, {}, {spk1.hex(): pol1}, spends_state_seal=True) == [0]

    # 30g. D20-FIX-09 #8: Mempool 0x14 sweeping P2A vout=2 MUST NOT trigger backward 0x14 walk!
    _p2a_src = hashlib.sha256(b"d20-p2a-src").hexdigest()
    _p2a_m14 = hashlib.sha256(b"d20-p2a-m14").hexdigest()
    _p2a_par = hashlib.sha256(b"d20-p2a-par").hexdigest()
    _txs_p2a8 = {
        _p2a_src: {"txid": _p2a_src, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 2, "value_sat": 240, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}]},
        _p2a_par: {"txid": _p2a_par, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "91" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _p2a_m14: {"txid": _p2a_m14, "vin": [{"txid": _p2a_par, "vout": 1}, {"txid": _p2a_src, "vout": 2}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "92" * 32).hex()}}]},
    }
    def _mock_p2a8(m: str, *a: Any) -> Any:
        if m == "getrawmempool":
            return [_p2a_m14]
        if m == "getrawtransaction" and a[0] in _txs_p2a8:
            return _txs_p2a8[a[0]]
        return mock_rpc_d17(m, *a)
    _cv_p2a8 = ColdNamecoinObserver(_mock_p2a8, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_p2a_src])
    assert _p2a_par not in _cv_p2a8["txs"]

    # 30h. D20-FIX-09 #9 & D20-DEC-8: _is_hex64 strict lowercase, non-int pre_lineage_error vout safety, & cold 78B 0x0c target discovery!
    assert _is_hex64("A" * 64) is False and _is_hex64(("a" * 62) + " \n") is False
    _obs_badv = ColdNamecoinObserver(
        lambda m, *a: [{"txid": "bad", "vout": "not-an-int", "height": 100}] if m == "name_history" else mock_rpc_d17(m, *a),
        [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True,
    )
    _badv_lins = _obs_badv._discover_name_lineages("id/badv", {}, {}, {})
    assert len(_badv_lins) == 1 and _badv_lins[0]["history_truncated"] is True and _badv_lins[0]["registration"] == {"txid": "0" * 64, "vout": 0}
    # Cold 78B 0x0c recovery spend discovers withheld target name id/rec0c-tgt!
    _r0c_seal = hashlib.sha256(b"d20-r0c-seal").hexdigest()
    _r0c_tgt_fu = hashlib.sha256(b"d20-r0c-tgt-fu").hexdigest()
    _r0c_sp = hashlib.sha256(b"d20-r0c-spend").hexdigest()
    _txs_r0c = {
        _r0c_seal: {"txid": _r0c_seal, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _r0c_tgt_fu: {"txid": _r0c_tgt_fu, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/rec0c-tgt", rand=b"\x02" * 20, value=b"{}").hex()}}]},
        _r0c_sp: {
            "txid": _r0c_sp, "blockhash": b200, "confirmations": 5,
            "vin": [{"txid": _r0c_seal, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
            "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, "ab" * 32, reg_txid_hex=_r0c_tgt_fu, reg_vout=0).hex()}}],
        },
    }
    def _mock_r0c(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs_r0c:
            return _txs_r0c[a[0]]
        if m == "gettxout" and a[0] == _r0c_seal and a[1] == 0:
            return None
        if m == "name_history" and a[0] == "id/rec0c-tgt":
            return [{"txid": _r0c_tgt_fu, "vout": 0, "height": 151}]
        return mock_rpc_d17(m, *a)
    _cv_r0c = ColdNamecoinObserver(_mock_r0c, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_outpoints=[(_r0c_seal, 0)], extra_spend_hints={(_r0c_seal, 0): _r0c_sp})
    assert _cv_r0c["node_reachable"] is True and "id/rec0c-tgt" in _cv_r0c["names"]

    # 30i. D20-DEC-10: Close all remaining adapter mutation boundaries & edge guards
    assert _is_p2wpkh_hex("0014" + "aa" * 20) is True
    assert _is_p2wpkh_hex("0014" + "aa" * 19) is False and _is_p2wpkh_hex("0015" + "aa" * 20) is False
    assert _is_p2wsh_hex("0020" + "bb" * 32) is True
    assert _is_p2wsh_hex("0020" + "bb" * 31) is False and _is_p2wsh_hex("0021" + "bb" * 32) is False
    assert _is_sw_v0_hex("0014" + "aa" * 20) is True and _is_sw_v0_hex("0020" + "bb" * 32) is True and _is_sw_v0_hex("76a914" + "00" * 20 + "88ac") is False
    for _tok_e in _RPC_TRANSPORT_ERR_TOKENS:
        assert _is_rpc_not_found(RuntimeError(f"rpc {_tok_e} error code: -5")) is False
        _obs_ge = ColdNamecoinObserver(lambda m, *a, _t=_tok_e: (_ for _ in ()).throw(RuntimeError(f"rpc {_t} error code: -8")), [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
        _obs_ge._hdr_rpc_failed = False
        assert _obs_ge._get_active_blockhash(9999) is None and _obs_ge._hdr_rpc_failed is True
    _obs_g404 = ColdNamecoinObserver(lambda m, *a: (_ for _ in ()).throw(RuntimeError("HTTP 404 block height out of range")), [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _obs_g404._hdr_rpc_failed = False
    assert _obs_g404._get_active_blockhash(9999) is None and _obs_g404._hdr_rpc_failed is True
    _obs_g404ok = ColdNamecoinObserver(lambda m, *a: (_ for _ in ()).throw(RuntimeError("HTTP 404 error code: -8")), [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _obs_g404ok._hdr_rpc_failed = False
    assert _obs_g404ok._get_active_blockhash(9999) is None and _obs_g404ok._hdr_rpc_failed is False
    _obs_gunk = ColdNamecoinObserver(lambda m, *a: (_ for _ in ()).throw(RuntimeError("weird rpc failure")), [("p", _as_peer(_noop_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _obs_gunk._hdr_rpc_failed = False
    assert _obs_gunk._get_active_blockhash(9999) is None and _obs_gunk._hdr_rpc_failed is True
    _ho_mis: set[tuple[str, int]] = set()
    _collect_wire_hints(
        [
            {"head_checkpoint_txid": _lb_cp1, "head_checkpoint": {"payload": {"terminal": True, "next_log_vout": 1}}},
            {"head_checkpoint_txid": _lb_cp1, "head_checkpoint": {"payload": {"terminal": False, "handover_next_vout": 1}}},
        ],
        names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), continuation_vouts_by_frame={}, log_outpoints=_ho_mis,
    )
    assert _ho_mis == set()
    _obs_emp = ColdNamecoinObserver(
        lambda m, *a: {"txid": _r0c_seal, "blockhash": b200, "confirmations": 5, "vout": [{"n": 0, "scriptPubKey": {"hex": ""}}]} if (m == "getrawtransaction" and a[0] == _r0c_seal) else mock_rpc_d17(m, *a),
        [("p", mock_compare_rpc)], network="regtest", allow_local_clock_for_testing=True,
    )
    _tv_emp = _obs_emp._txd_to_view(
        {"txid": _lb_cp1, "vin": [{"txid": _r0c_seal, "vout": 0, "txinwitness": [fake_sig, pk1]}], "vout": []},
        set(), {}, set(), known_txids=set(), known_txs={}, funding_prevouts_out=None,
    )
    assert "prevout_script_pubkey_hex" not in _tv_emp["inputs"][0]
    _mp_par_wsh = {"txid": _u_optrue, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": _p2wsh_optrue.hex()}}
    _mp_child_wsh = {"txid": hashlib.sha256(b"mp-wsh-1").hexdigest(), "vin": [{"txid": _u_optrue, "vout": 0, "txinwitness": [_op_true_ws.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02{}\x6d\x75" + spk1).hex()}}]}
    _mu1 = _obs_fl._discover_mempool_name_updates("id/h4", _mp_par_wsh, {}, {_mp_child_wsh["txid"]: _mp_child_wsh})
    assert len(_mu1) == 1 and _mp_par_wsh["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _p2wsh_optrue.hex()}
    assert _mu1[0]["prev_input"]["witness_policy"] == _mp_par_wsh["owner_policy"]
    _mp_par_wsh_emp = {"txid": _u_optrue, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": _p2wsh_optrue.hex()}}
    _mp_child_wsh_emp = {"txid": hashlib.sha256(b"mp-wsh-0").hexdigest(), "vin": [{"txid": _u_optrue, "vout": 0, "txinwitness": []}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02{}\x6d\x75" + spk1).hex()}}]}
    _obs_fl._discover_mempool_name_updates("id/h4", _mp_par_wsh_emp, {}, {_mp_child_wsh_emp["txid"]: _mp_child_wsh_emp})
    assert _mp_par_wsh_emp["owner_policy"]["kind"] == "unknown_unspent_spk"
    _mp_par_p2pkh = {"txid": _u_p2pkh, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": _p2pkh_tail.hex()}}
    _mp_child_p2pkh = {"txid": hashlib.sha256(b"mp-p2pkh-0").hexdigest(), "vin": [{"txid": _u_p2pkh, "vout": 0, "txinwitness": []}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02{}\x6d\x75" + spk1).hex()}}]}
    _obs_fl._discover_mempool_name_updates("id/h4", _mp_par_p2pkh, {}, {_mp_child_p2pkh["txid"]: _mp_child_p2pkh})
    assert _mp_par_p2pkh["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _p2pkh_tail.hex()}
    _ms_pol_1 = {"kind": "multisig", "m": 1, "pks": sorted([pk1, pk2])}
    _ms_spk_1, _ms_ws_1 = sl.compile_script_policy(_ms_pol_1)
    assert _ms_ws_1 is not None
    _mp_par_ms1 = {"txid": _u_optrue, "vout": 0, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": _ms_spk_1.hex()}}
    _mp_child_ms1 = {"txid": hashlib.sha256(b"mp-ms1-1").hexdigest(), "vin": [{"txid": _u_optrue, "vout": 0, "txinwitness": [_ms_ws_1.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": (b"\x53\x05id/h4\x02{}\x6d\x75" + spk1).hex()}}]}
    _obs_fl._discover_mempool_name_updates("id/h4", _mp_par_ms1, {}, {_mp_child_ms1["txid"]: _mp_child_ms1})
    assert _mp_par_ms1["owner_policy"] == _ms_pol_1
    _fu_ms1 = hashlib.sha256(b"d20-ms1-fu").hexdigest()
    _u_ms1 = hashlib.sha256(b"d20-ms1-u").hexdigest()
    _txs_ms1 = {
        _fu_ms1: {"txid": _fu_ms1, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _ms_spk_1, name=b"id/ms1", rand=b"\x03" * 20, value=b"{}").hex()}}]},
        _u_ms1: {"txid": _u_ms1, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [{"txid": _fu_ms1, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_ms_ws_1.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/ms1", value=b"{}").hex()}}]},
    }
    _obs_ms1 = ColdNamecoinObserver(
        lambda m, *a: _txs_ms1[a[0]] if (m == "getrawtransaction" and a[0] in _txs_ms1) else ([{"txid": _fu_ms1, "vout": 0, "height": 150}, {"txid": _u_ms1, "vout": 0, "height": 151}] if (m == "name_history" and a[0] == "id/ms1") else mock_rpc_d17(m, *a)),
        [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True,
    )
    _cv_ms1 = _obs_ms1.build_chain_view(extra_names=["id/ms1"])
    assert _cv_ms1["names"]["id/ms1"]["updates"][0]["owner_policy"] == _ms_pol_1
    _c_opret_frame = sl.encode_opreturn(0x0E, "11" * 32).hex()
    assert _obs_fl._continuation_vouts_for_spender(
        {"vout": [{"n": 0, "scriptPubKey": {"hex": "6a021234"}}, {"n": 1, "scriptPubKey": {"hex": _c_opret_frame}}]},
        {}, {},
    ) == []
    assert _obs_fl._continuation_vouts_for_spender(
        {"vout": [{"n": 0, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}, {"n": 1, "scriptPubKey": {"hex": _c_opret_frame}}]},
        {}, {},
    ) == []
    assert _obs_fl._continuation_vouts_for_spender(
        {"vout": [{"n": 0, "scriptPubKey": {"hex": "abc"}}, {"n": 1, "scriptPubKey": {"hex": _c_opret_frame}}]},
        {}, {},
    ) == [0]
    _p2a_v1_src = hashlib.sha256(b"d20-p2a-v1-src").hexdigest()
    _p2a_v1_m14 = hashlib.sha256(b"d20-p2a-v1-m14").hexdigest()
    _p2a_v1_par = hashlib.sha256(b"d20-p2a-v1-par").hexdigest()
    _txs_p2a_v1 = {
        _p2a_v1_src: {"txid": _p2a_v1_src, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 1, "value_sat": 240, "scriptPubKey": {"hex": sl.P2A_SCRIPTPUBKEY.hex()}}]},
        _p2a_v1_par: {"txid": _p2a_v1_par, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "93" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _p2a_v1_m14: {"txid": _p2a_v1_m14, "vin": [{"coinbase": "00"}, {"txid": _p2a_v1_src, "vout": 1}, {"txid": _p2a_v1_par, "vout": 1}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "94" * 32).hex()}}]},
    }
    def _mock_p2a_v1(m: str, *a: Any) -> Any:
        if m == "getrawmempool":
            return [_p2a_v1_m14]
        if m == "getrawtransaction" and a[0] in _txs_p2a_v1:
            return _txs_p2a_v1[a[0]]
        return mock_rpc_d17(m, *a)
    _cv_p2a_v1 = ColdNamecoinObserver(_mock_p2a_v1, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_txids=[_p2a_v1_src])
    assert _p2a_v1_par not in _cv_p2a_v1["txs"]

    # 30j. R19-9 H-01 Part 1A: prev_log_outpoint MUST NOT leak into generic target_outpoints (preserves >256-block tickets under trusted_log_heads)
    _plo_tx = hashlib.sha256(b"d20-plo-tx").hexdigest()
    _plo_ops: set[tuple[str, int]] = set()
    _plo_txs: set[str] = set()
    _collect_wire_hints(
        [
            {"prev_log_outpoint": {"txid": _plo_tx, "vout": 0}},
            {"prev_log_outpoint": {"txid": "not-hex", "vout": 0}},
            {"prev_log_outpoint": {"txid": _plo_tx, "vout": -1}},
            {"prev_log_outpoint": "not-a-dict"},
        ],
        names=set(), policies_by_spk={}, outpoints=_plo_ops, txids=_plo_txs, block_hashes=set(), continuation_vouts_by_frame={},
    )
    assert _plo_ops == set() and _plo_txs == {_plo_tx}
    _t_p5_gen = hashlib.sha256(b"d20-p5-gen").hexdigest()
    _t_p5_cp1 = hashlib.sha256(b"d20-p5-cp1").hexdigest()
    _t_p5_cp2 = hashlib.sha256(b"d20-p5-cp2").hexdigest()
    _t_p5_cp3 = hashlib.sha256(b"d20-p5-cp3").hexdigest()
    _t_p5_cp4 = hashlib.sha256(b"d20-p5-cp4").hexdigest()
    _p5_tip = 605
    _p5_hdrs = {h: hashlib.sha256(f"d20-p5-blk-{h}".encode()).hexdigest() for h in range(0, _p5_tip + 1)}
    _p5_hdrs[0] = gen
    _p5_txs = {
        _t_p5_gen: {"txid": _t_p5_gen, "blockhash": _p5_hdrs[250], "confirmations": _p5_tip - 250 + 1, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _t_p5_cp1: {"txid": _t_p5_cp1, "blockhash": _p5_hdrs[260], "confirmations": _p5_tip - 260 + 1, "vin": [{"txid": _t_p5_gen, "vout": 0}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "a1" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _t_p5_cp2: {"txid": _t_p5_cp2, "blockhash": _p5_hdrs[520], "confirmations": _p5_tip - 520 + 1, "vin": [{"txid": _t_p5_cp1, "vout": 1}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "a2" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _t_p5_cp3: {"txid": _t_p5_cp3, "blockhash": _p5_hdrs[560], "confirmations": _p5_tip - 560 + 1, "vin": [{"txid": _t_p5_cp2, "vout": 1}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "a3" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _t_p5_cp4: {"txid": _t_p5_cp4, "blockhash": _p5_hdrs[600], "confirmations": _p5_tip - 600 + 1, "vin": [{"txid": _t_p5_cp3, "vout": 1}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "a4" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
    }
    def _mock_p5(m: str, *a: Any) -> Any:
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": _p5_tip, "headers": _p5_tip, "bestblockhash": _p5_hdrs[_p5_tip], "initialblockdownload": False, "mediantime": 1795220000}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": _p5_tip}}
        if m == "getblockhash":
            return _p5_hdrs[int(a[0])]
        if m == "getblockheader":
            h_m = next(k for k, v in _p5_hdrs.items() if v == a[0])
            return {"hash": a[0], "height": h_m, "time": 1795220000 - (_p5_tip - h_m) * 600, "mediantime": 1795220000 - (_p5_tip - h_m) * 600, "confirmations": _p5_tip - h_m + 1}
        if m == "getblock":
            h_m = next(k for k, v in _p5_hdrs.items() if v == a[0])
            return {"hash": a[0], "height": h_m, "tx": [t for t in _p5_txs.values() if t["blockhash"] == a[0]]}
        if m == "getrawmempool":
            return []
        if m == "getrawtransaction" and a[0] in _p5_txs:
            return _p5_txs[a[0]]
        if m == "gettxout":
            return {"confirmations": _p5_tip - 600 + 1, "scriptPubKey": {"hex": spk1.hex()}} if (a[0], int(a[1])) == (_t_p5_cp4, 1) else None
        raise RuntimeError(f"Unexpected _mock_p5 RPC: {m}")
    _p5_wire = {
        "checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _t_p5_gen, "vout": 0}, "prev_log_outpoint": {"txid": _t_p5_gen, "vout": 0}, "terminal": False, "next_log_vout": 1}},
        "checkpoint_txid": _t_p5_cp1,
        "head_checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _t_p5_gen, "vout": 0}, "prev_log_outpoint": {"txid": _t_p5_cp3, "vout": 1}, "terminal": False, "next_log_vout": 1}},
        "head_checkpoint_txid": _t_p5_cp4,
    }
    _cv_p5 = ColdNamecoinObserver(_mock_p5, [("peer-a", _as_peer(_mock_p5))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_p5_wire], trusted_log_heads=[_t_p5_cp3])
    assert _cv_p5["node_reachable"] is True and _t_p5_cp4 in _cv_p5["txs"] and _t_p5_cp2 not in _cv_p5["txs"]

    # 31. Draft.21 Wave-3 Regression Suite (D21-FIX-08 / D21-FIX-13 / D21-FIX-27(a,b,c))
    # 31a. D21-FIX-27(c): Real nc28.0 -txindex=0 stderr WITH RPC -5, plus -50 / -80 non-boundary collisions MUST fail closed!
    for _txi_err in (
        "error code: -5\nerror message:\nNo such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries.",
        '{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash"}}',
        "error code: -50\nUnexpected custom RPC error",
        '{"code":-50,"message":"other"}',
    ):
        assert _is_rpc_not_found(RuntimeError(_txi_err)) is False, _txi_err
    assert _is_rpc_not_found(RuntimeError("error code: -5\nNo such mempool or blockchain transaction.")) is True
    _obs_m80 = ColdNamecoinObserver(
        lambda m, *a: (_ for _ in ()).throw(RuntimeError("error code: -80\nUnexpected custom error")),
        [],
        network="regtest",
        clock_mode="regtest_deterministic",
        allow_local_clock_for_testing=True,
    )
    _obs_m80._hdr_rpc_failed = False
    assert _obs_m80._get_active_blockhash(100) is None and _obs_m80._hdr_rpc_failed is True

    # 31b. D21-FIX-13: Self-funded unspent SegWit OP_NAME_FIRSTUPDATE derives concrete P2WPKH/P2WSH owner_policy from NAME_NEW witness!
    _nn_sf_id = hashlib.sha256(b"d21-nn-sf").hexdigest()
    _fu_sf_id = hashlib.sha256(b"d21-fu-sf").hexdigest()
    _nn_sf_wsh_id = hashlib.sha256(b"d21-nn-sf-wsh").hexdigest()
    _fu_sf_wsh_id = hashlib.sha256(b"d21-fu-sf-wsh").hexdigest()
    _sf_rand = b"\x55" * 20
    _sf_name = b"id/d21-sf-pk"
    _sf_name_w = b"id/d21-sf-wsh"
    _sf_nn_spk = bytes([0x51, 0x14]) + sl.hash160(_sf_rand + _sf_name) + bytes([0x6D]) + spk1
    _sf_fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=_sf_name, rand=_sf_rand, value=v1_b)
    _sf_nn_w_spk = bytes([0x51, 0x14]) + sl.hash160(_sf_rand + _sf_name_w) + bytes([0x6D]) + _spk_1of1
    _sf_fu_w_spk = sl.encode_name_output("NAME_FIRSTUPDATE", _spk_1of1, name=_sf_name_w, rand=_sf_rand, value=v1_b)
    _sf_txs = {
        _nn_sf_id: {"txid": _nn_sf_id, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": _sf_nn_spk.hex()}}]},
        _fu_sf_id: {"txid": _fu_sf_id, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [{"txid": _nn_sf_id, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": _sf_fu_spk.hex()}}]},
        _nn_sf_wsh_id: {"txid": _nn_sf_wsh_id, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": _sf_nn_w_spk.hex()}}]},
        _fu_sf_wsh_id: {"txid": _fu_sf_wsh_id, "version": 0x7100, "blockhash": b151, "confirmations": 54, "vin": [{"txid": _nn_sf_wsh_id, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig, _ws_1of1.hex()]}], "vout": [{"n": 0, "scriptPubKey": {"hex": _sf_fu_w_spk.hex()}}]},
    }
    def _mock_sf(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _sf_txs:
            return _sf_txs[a[0]]
        if m == "name_history" and a[0] == "id/d21-sf-pk":
            return [{"txid": _fu_sf_id, "vout": 0, "height": 151}]
        if m == "name_history" and a[0] == "id/d21-sf-wsh":
            return [{"txid": _fu_sf_wsh_id, "vout": 0, "height": 151}]
        return mock_rpc_d17(m, *a)
    _cv_sf = ColdNamecoinObserver(_mock_sf, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/d21-sf-pk", "id/d21-sf-wsh"])
    assert _cv_sf["names"]["id/d21-sf-pk"]["updates"][0]["firstupdate_self_funded"] is True
    assert _cv_sf["names"]["id/d21-sf-pk"]["updates"][0]["owner_policy"] == {"kind": "key", "pk": pk1}
    assert _cv_sf["names"]["id/d21-sf-wsh"]["updates"][0]["firstupdate_self_funded"] is True
    assert _cv_sf["names"]["id/d21-sf-wsh"]["updates"][0]["owner_policy"] == _pol_1of1

    # 31c. D21-FIX-27(a): 70 inert/unconsented (and dummy-fee-input) confirmed 0x13 frames on a tracked lineage MUST NOT exhaust max_hint_names!
    _inert_fu = hashlib.sha256(b"d21-inert-fu").hexdigest()
    _inert_fee = hashlib.sha256(b"d21-inert-fee").hexdigest()
    _inert_txs: dict[str, dict[str, Any]] = {
        _inert_fu: {"txid": _inert_fu, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/d21-inert", rand=b"\x66" * 20, value=v1_b).hex()}}]},
        _inert_fee: {"txid": _inert_fee, "version": 2, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 5000, "scriptPubKey": {"hex": spk1.hex()}}]},
    }
    _inert_hist = [{"txid": _inert_fu, "vout": 0, "height": 150}]
    _prev_itx, _prev_iv = _inert_fu, 0
    for _ii in range(70):
        _stranger_fu = hashlib.sha256(f"d21-stranger-fu-{_ii}".encode()).hexdigest()
        _inert_txs[_stranger_fu] = {"txid": _stranger_fu, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=f"id/d21-str-{_ii}".encode(), rand=b"\x77" * 20, value=v1_b).hex()}}]}
        _utx = hashlib.sha256(f"d21-inert-u-{_ii}".encode()).hexdigest()
        _vins_i = [{"txid": _prev_itx, "vout": _prev_iv, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}]
        if _ii % 2 == 1:
            # Dummy non-T_offer fee input (not a NAME_FIRSTUPDATE/NAME_UPDATE of stranger name)
            _vins_i.append({"txid": _inert_fee, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]})
        _inert_txs[_utx] = {
            "txid": _utx, "version": 0x7100, "blockhash": b200, "confirmations": 5, "vin": _vins_i,
            "vout": [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, f"{_ii:064x}", b2_reg_txid_hex=_stranger_fu, b2_reg_vout=0, delay_blocks=3).hex()}},
                {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/d21-inert", value=v1_b).hex()}},
            ],
        }
        _inert_hist.append({"txid": _utx, "vout": 1, "height": 200})
        _prev_itx, _prev_iv = _utx, 1
    _stranger_hist_calls = {"n": 0}
    def _mock_inert13(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _inert_txs:
            return _inert_txs[a[0]]
        if m == "name_history":
            if a[0] == "id/d21-inert":
                return _inert_hist
            _stranger_hist_calls["n"] += 1
            return []
        return mock_rpc_d17(m, *a)
    _cv_in13 = ColdNamecoinObserver(_mock_inert13, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/d21-inert"])
    assert _cv_in13["node_reachable"] is True and len(_cv_in13["names"]) == 1 and _stranger_hist_calls["n"] == 0

    # 31d. D21-FIX-27(b): Stateful 0x14 adapter (StateRecordInclusion, PredecessorTerminalCheckpoint, repeat-head O(1) cutoff, reorg_prev_checkpoint_txid)
    _t_p5_rp = hashlib.sha256(b"d21-p5-reorg-prev").hexdigest()
    _p5_txs[_t_p5_rp] = {"txid": _t_p5_rp, "blockhash": _p5_hdrs[595], "confirmations": _p5_tip - 595 + 1, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "a9" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]}
    _p5_wire_full = {
        **_p5_wire,
        "release_state_inclusion": {"batch_proof": {}, "checkpoint": _p5_wire["checkpoint"], "checkpoint_txid": _t_p5_cp1, "checkpoints_proof": {}},
        "release_predecessor_chain": [{"checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _t_p5_gen, "vout": 0}, "terminal": True, "handover_next_vout": 1}}, "checkpoint_txid": _t_p5_cp1}],
        "release_reorg_prev_checkpoint": _p5_wire["checkpoint"],
        "release_reorg_prev_checkpoint_txid": _t_p5_rp,
    }
    _cv_p5_adv = ColdNamecoinObserver(_mock_p5, [("peer-a", _as_peer(_mock_p5))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_p5_wire_full], trusted_log_heads=[_t_p5_cp3])
    assert _cv_p5_adv["node_reachable"] is True and _t_p5_rp in _cv_p5_adv["txs"] and _t_p5_cp2 not in _cv_p5_adv["txs"]
    _cv_p5_rep = ColdNamecoinObserver(_mock_p5, [("peer-a", _as_peer(_mock_p5))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_p5_wire_full], trusted_log_heads=[_t_p5_cp4])
    assert _cv_p5_rep["node_reachable"] is True and _t_p5_cp3 in _cv_p5_rep["txs"] and _t_p5_cp2 not in _cv_p5_rep["txs"]

    # 31e. D21-FIX-08: Consensus non-canonical DROP (OP_DROP OP_DROP OP_DROP) + non-UTF-8 value_bytes parses cleanly with history_truncated=False!
    _nc_fu = hashlib.sha256(b"d21-nc-fu").hexdigest()
    _nc_u = hashlib.sha256(b"d21-nc-u").hexdigest()
    _nc_val_bad_utf8 = b"\xe9\xffnot-utf8"
    _nc_spk_noncanon = bytes([0x53]) + sl._push_data(b"id/d21-nc") + sl._push_data(_nc_val_bad_utf8) + bytes([0x75, 0x75, 0x75]) + spk1
    _nc_txs = {
        _nc_fu: {"txid": _nc_fu, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/d21-nc", rand=b"\x88" * 20, value=v1_b).hex()}}]},
        _nc_u: {"txid": _nc_u, "version": 0x7100, "blockhash": b200, "confirmations": 5, "vin": [{"txid": _nc_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "scriptPubKey": {"hex": _nc_spk_noncanon.hex()}}]},
    }
    def _mock_nc(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _nc_txs:
            return _nc_txs[a[0]]
        if m == "name_history" and a[0] == "id/d21-nc":
            return [{"txid": _nc_fu, "vout": 0, "height": 150}, {"txid": _nc_u, "vout": 0, "height": 200}]
        return mock_rpc_d17(m, *a)
    _cv_nc = ColdNamecoinObserver(_mock_nc, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(extra_names=["id/d21-nc"])
    assert not _cv_nc["names"]["id/d21-nc"].get("history_truncated") and len(_cv_nc["names"]["id/d21-nc"]["updates"]) == 2

    # 31f. Strict-semantic mutation coverage for D21-FIX-27 (_is_rpc_not_found, _collect_wire_hints SRI,
    # _vin_spends_non_p2a_log_slot bridge, and _resolve_actionable_tracked_0x13 edge guards)!
    assert not _is_rpc_not_found(RuntimeError("RPC error -5: No such mempool transaction. Use -txindex"))
    assert not _is_rpc_not_found(RuntimeError("RPC error -5: Use txindex to query"))
    assert not _is_rpc_not_found(RuntimeError("RPC error -5: provide a block hash to query"))
    assert not _is_rpc_not_found(RuntimeError("RPC error -5: no such mempool transaction"))
    # _collect_wire_hints: standalone StateRecordInclusion suppresses log_outpoints, while container with head_checkpoint/smt_proof/act_smt_proof/notary_act does NOT!
    _sri_cp_tx = hashlib.sha256(b"d21-sri-cp-tx").hexdigest()
    _sri_gen_tx = hashlib.sha256(b"d21-sri-gen-tx").hexdigest()
    _sri_cp_obj = {"payload": {"genesis_seal_outpoint": {"txid": _sri_gen_tx, "vout": 0}, "next_log_vout": 1, "terminal": False}}
    _sri_base = {"batch_proof": {}, "checkpoint": _sri_cp_obj, "checkpoint_txid": _sri_cp_tx}
    _nm_s, _pol_s, _op_s, _tx_s, _lop_s, _lgop_s, _lgbt_s, _cv_s = set(), {}, set(), set(), set(), set(), {}, {}
    _collect_wire_hints(_sri_base, names=_nm_s, policies_by_spk=_pol_s, outpoints=_op_s, txids=_tx_s, block_hashes=set(), log_outpoints=_lop_s, log_genesis_outpoints=_lgop_s, log_genesis_by_txid=_lgbt_s, continuation_vouts_by_frame=_cv_s)
    assert (_sri_cp_tx, 1) not in _lop_s and _sri_cp_tx in _tx_s
    for _non_sri_k in ("smt_proof", "act_smt_proof", "notary_act"):
        _lop_ns: set[tuple[str, int]] = set()
        _collect_wire_hints({**_sri_base, _non_sri_k: {}}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), log_outpoints=_lop_ns, log_genesis_outpoints=set(), log_genesis_by_txid={}, continuation_vouts_by_frame={})
        assert (_sri_cp_tx, 1) in _lop_ns, f"non-SRI key {_non_sri_k} must NOT suppress log_outpoints"
    _lop_hc: set[tuple[str, int]] = set()
    _sri_hc_tx = hashlib.sha256(b"d21-sri-hc-tx").hexdigest()
    _collect_wire_hints({**_sri_base, "head_checkpoint": _sri_cp_obj, "head_checkpoint_txid": _sri_hc_tx}, names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(), log_outpoints=_lop_hc, log_genesis_outpoints=set(), log_genesis_by_txid={}, continuation_vouts_by_frame={})
    assert (_sri_hc_tx, 1) in _lop_hc
    # _vin_spends_non_p2a_log_slot bridge branch: 0x14 tx spending a bridge output in log_backwalk_bridge_ops (NOT in all_hint_outpoints)!
    _br_prev = hashlib.sha256(b"d21-br-prev").hexdigest()
    _br_cp = hashlib.sha256(b"d21-br-cp").hexdigest()
    _br_other_gen = hashlib.sha256(b"d21-br-other-gen").hexdigest()
    _br_txs = {
        _br_other_gen: {"txid": _br_other_gen, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _br_prev: {"txid": _br_prev, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
        _br_cp: {"txid": _br_cp, "blockhash": b200, "confirmations": 5, "vin": [{"txid": _br_prev, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "b1" * 32).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]},
    }
    def _mock_br(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _br_txs:
            return _br_txs[a[0]]
        if m == "gettxout" and a[0] in (_br_cp, _br_other_gen):
            return {"confirmations": 5, "scriptPubKey": {"hex": spk1.hex()}}
        return mock_rpc_d17(m, *a)
    _br_wire = {"predecessor_chain": [{"checkpoint": {"payload": {"genesis_seal_outpoint": {"txid": _br_other_gen, "vout": 0}, "handover_next_vout": 1, "terminal": True}}, "checkpoint_txid": _br_prev}]}
    _cv_br = ColdNamecoinObserver(_mock_br, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_br_wire], extra_txids=[_br_cp])
    assert _br_prev in _cv_br["txs"]
    # _resolve_actionable_tracked_0x13 edge guards on network="main" (delay bounds 143/144/35000/35001, version!=0x7100, non-SIGHASH_ALL, legacy P2PKH b2, self-rebind, empty name, same-block T_offer)
    _fake_sig_none = "30440220" + "11" * 32 + "0220" + "22" * 32 + "02"
    _p2pkh_spk = bytes.fromhex("76a914" + "aa" * 20 + "88ac")
    def _run_0x13_probe(
        tag: str,
        *,
        net: str = "main",
        ver13: int = 0x7100,
        sig_b1: str | None = fake_sig,
        d_blk: int = 144,
        b2_nm: bytes = b"id/d21-tgt",
        b2_spk_tail: bytes = spk2,
        offer_spk_tail: bytes | None = None,
        offer_h: int = 199,
        h13: int = 200,
    ) -> bool:
        _b1_fu = hashlib.sha256(f"p13-b1fu-{tag}".encode()).hexdigest()
        _b2_fu = hashlib.sha256(f"p13-b2fu-{tag}".encode()).hexdigest()
        _b2_off = hashlib.sha256(f"p13-b2off-{tag}".encode()).hexdigest()
        _tx13 = hashlib.sha256(f"p13-u13-{tag}".encode()).hexdigest()
        _b1_nm = b"id/d21-src"
        _off_bh = b151 if offer_h < h13 else b200
        _off_conf = 54 if offer_h < h13 else 5
        _eff_off_spk = offer_spk_tail if offer_spk_tail is not None else b2_spk_tail
        _ptxs = {
            _b1_fu: {"txid": _b1_fu, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=_b1_nm, rand=b"\x91" * 20, value=v1_b).hex()}}]},
            _b2_fu: {"txid": _b2_fu, "version": 0x7100, "blockhash": b150, "confirmations": 55, "vin": [], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", b2_spk_tail, name=b2_nm, rand=b"\x92" * 20, value=v1_b).hex()}}]},
            _b2_off: {"txid": _b2_off, "version": 0x7100, "blockhash": _off_bh, "confirmations": _off_conf, "vin": [{"txid": _b2_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]}], "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _eff_off_spk, name=b2_nm, value=v1_b).hex()}}, {"n": 1, "scriptPubKey": {"hex": _eff_off_spk.hex()}}]},
            _tx13: {
                "txid": _tx13, "version": ver13, "blockhash": b200, "confirmations": 5,
                "vin": [
                    {"txid": _b1_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ([sig_b1, pk1] if sig_b1 is not None else [])},
                    {"txid": _b2_off, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk2]},
                ],
                "vout": [
                    {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "cc" * 32, b2_reg_txid_hex=_b2_fu, b2_reg_vout=0, delay_blocks=d_blk).hex()}},
                    {"n": 1, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=_b1_nm, value=v1_b).hex()}},
                ],
            },
        }
        _seen_tgt = {"hit": False}
        def _mr(m: str, *a: Any) -> Any:
            if m == "getblockchaininfo":
                res_bi = dict(mock_rpc_d17(m, *a))
                res_bi["chain"] = net
                return res_bi
            if m == "getrawtransaction" and a[0] in _ptxs:
                return _ptxs[a[0]]
            if m == "name_history":
                if a[0] == "id/d21-src":
                    return [{"txid": _b1_fu, "vout": 0, "height": 150}, {"txid": _tx13, "vout": 1, "height": h13}]
                _seen_tgt["hit"] = True
                return [{"txid": _b2_fu, "vout": 0, "height": 150}, {"txid": _b2_off, "vout": 0, "height": offer_h}]
            return mock_rpc_d17(m, *a)
        ColdNamecoinObserver(_mr, [("peer-a", _as_peer(_mr))], network=net, clock_mode="operational" if net != "regtest" else "regtest_deterministic", allow_local_clock_for_testing=(net == "regtest"), credible_utc_interval_fn=(lambda: (1795220000, 1795220010)) if net != "regtest" else None).build_chain_view(extra_names=["id/d21-src"])
        return _seen_tgt["hit"]
    assert _run_0x13_probe("ok-144", d_blk=144) is True
    assert _run_0x13_probe("ok-35000", d_blk=35000) is True
    assert _run_0x13_probe("bad-143", d_blk=143) is False
    assert _run_0x13_probe("bad-35001", d_blk=35001) is False
    assert _run_0x13_probe("bad-ver", ver13=2) is False
    assert _run_0x13_probe("bad-sighash", sig_b1=_fake_sig_none) is False
    assert _run_0x13_probe("bad-empty-wit", sig_b1=None) is False
    assert _run_0x13_probe("bad-p2pkh", b2_spk_tail=_p2pkh_spk, offer_spk_tail=spk2) is False
    assert _run_0x13_probe("bad-self", b2_nm=b"id/d21-src") is False
    assert _run_0x13_probe("bad-empty", b2_nm=b"") is False
    assert _run_0x13_probe("bad-sameblk", offer_h=200, h13=200) is False

    # 32. D22-FIX-03 + D22-FIX-06 E2E ColdNamecoinObserver -> Tier1Verifier regression:
    # (a) Unconsented 0x13 with ordinary wallet fee input + matured 0x0c recovery cleanly recovers B_2 without bricking!
    # (b) Empty-tail CNameScript NAME_UPDATE does NOT set history_truncated=True!
    from seallink_verifier import ChainView as _CV22, Tier1Verifier as _T1V22

    _sk_i22 = hashlib.sha256(b"d22-e2e-iss").digest()
    _sk_i22_r = hashlib.sha256(b"d22-e2e-iss-role").digest()
    _sk_b1 = hashlib.sha256(b"d22-e2e-b1").digest()
    _sk_b2 = hashlib.sha256(b"d22-e2e-b2").digest()
    _sk_rd = hashlib.sha256(b"d22-e2e-rdisp").digest()
    _sk_ra = hashlib.sha256(b"d22-e2e-rarb").digest()
    _sk_bs = hashlib.sha256(b"d22-e2e-bs").digest()
    _sk_ss = hashlib.sha256(b"d22-e2e-ss").digest()
    _sk_fee = hashlib.sha256(b"d22-e2e-fee").digest()
    _p_i22 = {"kind": "key", "pk": sl.compressed_pubkey(_sk_i22)}
    _p_b1 = {"kind": "key", "pk": sl.compressed_pubkey(_sk_b1)}
    _p_b2 = {"kind": "key", "pk": sl.compressed_pubkey(_sk_b2)}
    _p_rs = {"kind": "branch", "template": "both_of_2", "keys": dict(zip(["a", "b"], sorted([sl.compressed_pubkey(_sk_rd), sl.compressed_pubkey(_sk_ra)])))}
    _p_bs = {"kind": "key", "pk": sl.compressed_pubkey(_sk_bs)}
    _p_ss = {"kind": "key", "pk": sl.compressed_pubkey(_sk_ss)}
    _p_fee = {"kind": "key", "pk": sl.compressed_pubkey(_sk_fee)}
    _s_i22 = sl.compile_script_policy(_p_i22)[0]
    _s_b1 = sl.compile_script_policy(_p_b1)[0]
    _s_b2 = sl.compile_script_policy(_p_b2)[0]
    _s_rs, _ws_rs = sl.compile_script_policy(_p_rs)
    _s_bs = sl.compile_script_policy(_p_bs)[0]
    _s_ss = sl.compile_script_policy(_p_ss)[0]
    _s_fee = sl.compile_script_policy(_p_fee)[0]
    _tip22 = 400
    _now22 = 1795220000
    _bh22 = lambda _h: hashlib.sha256(f"d22-e2e-blk-{_h}".encode()).hexdigest()
    _rt_gen22 = _bh22(0)
    _tx_fee = hashlib.sha256(b"d22-e2e-tx-fee").hexdigest()
    _tx_iss_fu = hashlib.sha256(b"d22-e2e-tx-iss-fu").hexdigest()
    _tx_iss_u1 = hashlib.sha256(b"d22-e2e-tx-iss-u1").hexdigest()
    _tx_b1_nn = hashlib.sha256(b"d22-e2e-tx-b1-nn").hexdigest()
    _tx_b1_fu = hashlib.sha256(b"d22-e2e-tx-b1-fu").hexdigest()
    _tx_b1_u1 = hashlib.sha256(b"d22-e2e-tx-b1-u1").hexdigest()
    _tx_b1_13 = hashlib.sha256(b"d22-e2e-tx-b1-13").hexdigest()
    _tx_b2_nn = hashlib.sha256(b"d22-e2e-tx-b2-nn").hexdigest()
    _tx_b2_fu = hashlib.sha256(b"d22-e2e-tx-b2-fu").hexdigest()
    _tx_b2_u1 = hashlib.sha256(b"d22-e2e-tx-b2-u1").hexdigest()
    _tx_bs = hashlib.sha256(b"d22-e2e-tx-bs").hexdigest()
    _tx_ss = hashlib.sha256(b"d22-e2e-tx-ss").hexdigest()
    _tx_rs = hashlib.sha256(b"d22-e2e-tx-rs").hexdigest()
    _tx_oa = hashlib.sha256(b"d22-e2e-tx-oa").hexdigest()
    _tx_b1_bind = hashlib.sha256(b"d22-e2e-tx-b1-bind").hexdigest()
    _tx_rec = hashlib.sha256(b"d22-e2e-tx-rec").hexdigest()
    _tx_stranger = hashlib.sha256(b"d22-e2e-stranger-b2").hexdigest()
    _iss_pin22 = {"name": "id/d22-iss", "owner_policy": _p_i22, "registration": {"txid": _tx_iss_fu, "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(_sk_i22_r)]}}
    _orig_p22 = {
        "binding_seal": {"script_policy": _p_bs, "txid": _tx_bs, "vout": 0},
        "claims": {"intended_name": "id/d22-b1", "intended_owner_policy": _p_b1}, "genesis": _rt_gen22,
        "issuer": _iss_pin22, "network": "regtest", "origin_class": "organization",
        "name_recovery": {"arbiter_pk": sl.compressed_pubkey(_sk_ra), "delay_blocks": 144, "disposer_pk": sl.compressed_pubkey(_sk_rd), "mode": "dual_party_delayed", "recovery_seal": {"script_policy": _p_rs, "txid": _tx_rs, "vout": 0}},
        "request_sha256": hashlib.sha256(b"d22-e2e-req").hexdigest(),
        "status_seal": {"script_policy": _p_ss, "txid": _tx_ss, "vout": 0},
        "subject_initial_key": sl.xonly_pubkey(_sk_b1),
        "type": "seallink-origin/1",
    }
    _orig_e22 = sl.sign_envelope(_orig_p22, [_sk_i22_r])
    _oid22 = sl.object_id(_orig_p22)
    _b1_22 = {"binding_mode": "initial", "genesis": _rt_gen22, "name": "id/d22-b1", "network": "regtest", "origin_id": _oid22, "owner_policy": _p_b1, "registration": {"txid": _tx_b1_fu, "vout": 0}, "seq": 1, "type": "seallink-name-binding/1"}
    _b2_22 = {"binding_mode": "recovery", "genesis": _rt_gen22, "name": "id/d22-b2", "network": "regtest", "next_recovery_policy": _p_rs, "next_recovery_vout": 1, "origin_id": _oid22, "owner_policy": _p_b2, "registration": {"txid": _tx_b2_fu, "vout": 0}, "seq": 2, "supersedes_binding_id": sl.object_id(_b1_22), "type": "seallink-name-binding/1"}
    _ob22 = {"name_binding": _b1_22, "name_binding_txid": _tx_b1_bind, "origin": _orig_e22, "origin_anchor_txid": _tx_oa, "recovery_bindings": [_b2_22]}
    _v_iss22 = sl.jcs_encode({"link": {"cred": sl.xonly_pubkey(_sk_i22_r)}})
    _v_oid22 = sl.jcs_encode({"link": {"origin": _oid22}})
    _tx_emp_fu = hashlib.sha256(b"d22-e2e-emp-fu").hexdigest()
    _tx_emp_u1 = hashlib.sha256(b"d22-e2e-emp-u1").hexdigest()
    _mk_e2e_tx = lambda tid, h, vin, vout, ver=2: {"txid": tid, "version": ver, "blockhash": _bh22(h), "confirmations": _tip22 - h + 1, "vin": vin, "vout": vout}
    _tx_cb = hashlib.sha256(b"d22-e2e-tx-cb").hexdigest()
    _fee_in = {"txid": _tx_fee, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_fee["pk"]]}
    _e2e_txs = {
        _tx_cb: _mk_e2e_tx(_tx_cb, 100, [{"coinbase": "0101"}], [{"n": 0, "value_sat": 500000, "scriptPubKey": {"hex": _s_fee.hex()}}]),
        _tx_fee: _mk_e2e_tx(_tx_fee, 140, [{"txid": _tx_cb, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_fee["pk"]]}], [{"n": 0, "value_sat": 100000, "scriptPubKey": {"hex": _s_fee.hex()}}, {"n": 1, "value_sat": 100000, "scriptPubKey": {"hex": _s_fee.hex()}}, {"n": 2, "value_sat": 100000, "scriptPubKey": {"hex": _s_fee.hex()}}, {"n": 3, "value_sat": 100000, "scriptPubKey": {"hex": _s_fee.hex()}}]),
        _tx_bs: _mk_e2e_tx(_tx_bs, 150, [{**_fee_in, "vout": 1}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _s_bs.hex()}}]),
        _tx_ss: _mk_e2e_tx(_tx_ss, 150, [{**_fee_in, "vout": 2}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _s_ss.hex()}}]),
        _tx_rs: _mk_e2e_tx(_tx_rs, 150, [{**_fee_in, "vout": 3}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _s_rs.hex()}}]),
        _tx_iss_fu: _mk_e2e_tx(_tx_iss_fu, 375, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_i22, name=b"id/d22-iss", rand=b"\x01" * 20, value=_v_iss22).hex()}}], 0x7100),
        _tx_iss_u1: _mk_e2e_tx(_tx_iss_u1, 380, [{"txid": _tx_iss_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_i22["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_i22, name=b"id/d22-iss", value=_v_iss22).hex()}}], 0x7100),
        _tx_b1_nn: _mk_e2e_tx(_tx_b1_nn, 185, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", _s_b1, hash20=sl.hash160(b"\x02" * 20 + b"id/d22-b1")).hex()}}], 0x7100),
        _tx_b1_fu: _mk_e2e_tx(_tx_b1_fu, 200, [{"txid": _tx_b1_nn, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b1, name=b"id/d22-b1", rand=b"\x02" * 20, value=_v_oid22).hex()}}], 0x7100),
        _tx_b1_u1: _mk_e2e_tx(_tx_b1_u1, 202, [{"txid": _tx_b1_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=_v_oid22).hex()}}], 0x7100),
        _tx_b1_13: _mk_e2e_tx(_tx_b1_13, 210, [{"txid": _tx_b1_u1, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}, {"txid": _tx_fee, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_fee["pk"]]}], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, "dd" * 32, b2_reg_txid_hex=_tx_stranger, b2_reg_vout=0, delay_blocks=144).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}}], 0x7100),
        _tx_b2_nn: _mk_e2e_tx(_tx_b2_nn, 200, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", _s_b2, hash20=sl.hash160(b"\x03" * 20 + b"id/d22-b2")).hex()}}], 0x7100),
        _tx_b2_fu: _mk_e2e_tx(_tx_b2_fu, 212, [{"txid": _tx_b2_nn, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b2["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b2, name=b"id/d22-b2", rand=b"\x03" * 20, value=_v_oid22).hex()}}], 0x7100),
        _tx_b2_u1: _mk_e2e_tx(_tx_b2_u1, 385, [{"txid": _tx_b2_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b2["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b2, name=b"id/d22-b2", value=_v_oid22).hex()}}], 0x7100),
        _tx_oa: _mk_e2e_tx(_tx_oa, 381, [{"txid": _tx_fee, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_fee["pk"]]}], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x09, sl.content_addr(_orig_e22)).hex()}}]),
        _tx_b1_bind: _mk_e2e_tx(_tx_b1_bind, 204, [{"txid": _tx_bs, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_bs["pk"]]}], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0c, sl.object_id(_b1_22), reg_txid_hex=_tx_b1_fu, reg_vout=0).hex()}}]),
        _tx_rec: _mk_e2e_tx(_tx_rec, 215, [{"txid": _tx_rs, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": ["", fake_sig, fake_sig, _ws_rs.hex()]}], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0c, sl.object_id(_b2_22), reg_txid_hex=_tx_b2_fu, reg_vout=0).hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_rs.hex()}}]),
        _tx_emp_fu: _mk_e2e_tx(_tx_emp_fu, 380, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b1, name=b"id/d22-emp", rand=b"\x09" * 20, value=b"{}").hex()}}], 0x7100),
        _tx_emp_u1: _mk_e2e_tx(_tx_emp_u1, 385, [{"txid": _tx_emp_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": (b"\x53\x0aid/d22-emp\x02{}\x6d\x75").hex()}}], 0x7100),
    }
    _e2e_bh_to_h = {_bh22(h): h for h in range(0, _tip22 + 1)}
    _e2e_b2_renew_u = [
        _mk_e2e_tx(hashlib.sha256(f"d22-b2-rn-{k}".encode()).hexdigest(), h, [], [], 0x7100)
        for k, h in enumerate(range(235, 385, 25))
    ]
    # Keep id/d22-b2 alive across regtest name_expiry_blocks=30 from h=212 -> 385
    _prev_b2_t = _tx_b2_fu
    _b2_nh = [{"txid": _tx_b2_fu, "vout": 0, "height": 212}]
    for _k22, _h22 in enumerate(range(235, 385, 25)):
        _tid_rn = hashlib.sha256(f"d22-b2-rn-{_k22}".encode()).hexdigest()
        _e2e_txs[_tid_rn] = _mk_e2e_tx(_tid_rn, _h22, [{"txid": _prev_b2_t, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b2["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b2, name=b"id/d22-b2", value=_v_oid22).hex()}}], 0x7100)
        _b2_nh.append({"txid": _tid_rn, "vout": 0, "height": _h22})
        _prev_b2_t = _tid_rn
    _e2e_txs[_tx_b2_u1]["vin"][0]["txid"] = _prev_b2_t
    _b2_nh.append({"txid": _tx_b2_u1, "vout": 0, "height": 385})
    _e2e_txs[_tx_oa]["blockhash"] = _bh22(198)
    _e2e_txs[_tx_oa]["confirmations"] = _tip22 - 198 + 1
    _e2e_txs[_tx_iss_fu]["blockhash"] = _bh22(195)
    _e2e_txs[_tx_iss_fu]["confirmations"] = _tip22 - 195 + 1
    _e2e_txs[_tx_iss_u1]["blockhash"] = _bh22(197)
    _e2e_txs[_tx_iss_u1]["confirmations"] = _tip22 - 197 + 1
    _unspent22 = {_tx_ss: _s_ss.hex(), _tx_rec: _s_rs.hex(), _tx_iss_u1: _s_i22.hex(), _tx_b1_13: _s_b1.hex(), _tx_b2_u1: _s_b2.hex()}
    def _mr_e2e(m: str, *a: Any) -> Any:
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": _tip22, "headers": _tip22, "bestblockhash": _bh22(_tip22), "initialblockdownload": False, "mediantime": _now22 - 300, "time": _now22}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": _tip22}}
        if m == "getrawmempool":
            return []
        if m == "getblockhash":
            return _bh22(int(a[0]))
        if m == "getblockheader":
            _hh = _e2e_bh_to_h[a[0]]
            return {"hash": a[0], "height": _hh, "confirmations": _tip22 - _hh + 1, "time": _now22 - (_tip22 - _hh) * 600, "mediantime": _now22 - (_tip22 - _hh) * 600 - 300}
        if m == "getblock":
            _hh = _e2e_bh_to_h[a[0]]
            _btxs = [td if (len(a) > 1 and a[1] == 2) else t for t, td in _e2e_txs.items() if td["blockhash"] == a[0]]
            return {"hash": a[0], "height": _hh, "confirmations": _tip22 - _hh + 1, "time": _now22 - (_tip22 - _hh) * 600, "mediantime": _now22 - (_tip22 - _hh) * 600 - 300, "tx": _btxs}
        if m == "getrawtransaction" and a[0] in _e2e_txs:
            return _e2e_txs[a[0]]
        if m == "getrawtransaction" and a[0] == _tx_stranger:
            raise RuntimeError("RPC error -5: No such mempool or blockchain transaction")
        if m == "gettxout":
            if a[0] in _unspent22:
                return {"confirmations": 5, "scriptPubKey": {"hex": _unspent22[a[0]]}}
            return None
        if m == "name_history":
            return {
                "id/d22-iss": [{"txid": _tx_iss_fu, "vout": 0, "height": 195}, {"txid": _tx_iss_u1, "vout": 0, "height": 197}],
                "id/d22-b1": [{"txid": _tx_b1_fu, "vout": 0, "height": 200}, {"txid": _tx_b1_u1, "vout": 0, "height": 202}, {"txid": _tx_b1_13, "vout": 1, "height": 210}],
                "id/d22-b2": _b2_nh,
                "id/d22-emp": [{"txid": _tx_emp_fu, "vout": 0, "height": 380}, {"txid": _tx_emp_u1, "vout": 0, "height": 385}],
            }.get(a[0], [])
        raise RuntimeError(f"unexpected RPC {m} {a}")
    _cv22_raw = ColdNamecoinObserver(_mr_e2e, [("peer-a", _as_peer(_mr_e2e))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob22], extra_names=["id/d22-emp"])
    assert not _cv22_raw["names"]["id/d22-emp"].get("history_truncated")
    assert _cv22_raw["names"]["id/d22-emp"]["updates"][-1]["owner_policy"] == {"kind": "unsupported_script", "spk_hex": ""}
    _v22_e2e = _T1V22(pinned_network="regtest", pinned_genesis=_rt_gen22, trusted_origin_issuer_pins=[{"name": "id/d22-iss", "registration": {"txid": _tx_iss_fu, "vout": 0}, "valid_from_height": 0}])
    _st22, _err22 = _v22_e2e.verify_origin_and_status(_ob22, _CV22(_cv22_raw))
    assert _err22 is None and _st22 is not None and _st22["binding"]["name"] == "id/d22-b2" and _st22["binding"]["seq"] == 2, (_st22, _err22)

    # 33. D23-FIX-02 (R22-3 B-01): End-to-end regressions for self_change, self_change_coinbase, & thief_decoy (kills L2361 or->and!)
    _sk_dc = sl.deterministic_privkey("d23-e2e-decoy")
    _p_dc = {"kind": "key", "pk": sl.compressed_pubkey(_sk_dc)}
    _s_dc = sl.compile_script_policy(_p_dc)[0]
    _tx_dc_fu = hashlib.sha256(b"d23-e2e-decoy-fu").hexdigest()
    _tx_str_fu = hashlib.sha256(b"d23-e2e-stranger-fu").hexdigest()
    for _b01_mode in ("self_change", "self_change_coinbase", "thief_decoy"):
        _txs23 = copy.deepcopy(_e2e_txs)
        _txs23[_tx_b1_u1]["vout"].append({"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_b1.hex()}})
        _extra_b01_nh: dict[str, list[dict[str, Any]]] = {}
        if _b01_mode == "self_change":
            _txs23[_tx_b1_13]["vin"][1] = {"txid": _tx_b1_u1, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}
            _target_b2_23 = _tx_stranger
        elif _b01_mode == "self_change_coinbase":
            _txs23[_tx_b1_13]["vin"][1] = {"txid": _tx_b1_u1, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}
            _target_b2_23 = _tx_cb
            _txs23[_tx_b1_13]["vout"][0]["scriptPubKey"]["hex"] = sl.encode_opreturn(0x13, "dd" * 32, b2_reg_txid_hex=_tx_cb, b2_reg_vout=0, delay_blocks=144).hex()
        else:
            _txs23[_tx_dc_fu] = _mk_e2e_tx(_tx_dc_fu, 203, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_dc, name=b"id/d23-decoy", rand=b"\x07" * 20, value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_dc.hex()}}], 0x7100)
            _txs23[_tx_str_fu] = _mk_e2e_tx(_tx_str_fu, 203, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b2, name=b"id/d23-stranger", rand=b"\x08" * 20, value=b"{}").hex()}}], 0x7100)
            _txs23[_tx_b1_13]["vin"][1] = {"txid": _tx_dc_fu, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_dc["pk"]]}
            _txs23[_tx_b1_13]["vout"][0]["scriptPubKey"]["hex"] = sl.encode_opreturn(0x13, "dd" * 32, b2_reg_txid_hex=_tx_str_fu, b2_reg_vout=0, delay_blocks=144).hex()
            _target_b2_23 = _tx_str_fu
            _extra_b01_nh["id/d23-stranger"] = [{"txid": _tx_str_fu, "vout": 0, "height": 203}]
        _nh_calls_23: list[str] = []
        def _mr_b01(m: str, *a: Any, _txs_m: dict[str, Any] = _txs23, _enh: dict[str, Any] = _extra_b01_nh, _nhc: list[str] = _nh_calls_23) -> Any:
            if m == "getblock":
                _hh = _e2e_bh_to_h[a[0]]
                _btxs = [td if (len(a) > 1 and a[1] == 2) else t for t, td in _txs_m.items() if td["blockhash"] == a[0]]
                return {"hash": a[0], "height": _hh, "confirmations": _tip22 - _hh + 1, "time": _now22 - (_tip22 - _hh) * 600, "mediantime": _now22 - (_tip22 - _hh) * 600 - 300, "tx": _btxs}
            if m == "getrawtransaction":
                if a[0] in _txs_m:
                    return _txs_m[a[0]]
                raise RuntimeError("RPC error -5: No such mempool or blockchain transaction")
            if m == "name_history":
                _nhc.append(a[0])
                if a[0] in _enh:
                    return _enh[a[0]]
                return _mr_e2e(m, *a)
            return _mr_e2e(m, *a)
        _cv23_raw = ColdNamecoinObserver(_mr_b01, [("peer-a", _as_peer(_mr_b01))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob22])
        if _b01_mode == "thief_decoy":
            assert "id/d23-stranger" not in _nh_calls_23, _nh_calls_23
            assert _tx_str_fu in _cv23_raw["txs"]
        _st23, _err23 = _v22_e2e.verify_origin_and_status(_ob22, _CV22(_cv23_raw))
        assert _err23 is None and _st23 is not None and _st23["binding"]["name"] == "id/d22-b2" and _st23["binding"]["seq"] == 2, (_b01_mode, _st23, _err23)

    # 34. D24-FIX-09 (F-12): Exact total_span == max_spender_scan_blocks with require_spender_tx=True MUST NOT raise SPENDER_SCAN_LIMIT_EXCEEDED (kills L1208 > -> >=)!
    _obs_f12 = ColdNamecoinObserver(_mr_e2e, [("peer-a", _as_peer(_mr_e2e))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    try:
        _sp_eq, _abs_eq = _obs_f12._find_spender_cold(
            hashlib.sha256(b"d24-f12-unspent-absent").hexdigest(), 0, _tip22 - 2, _tip22, {},
            max_spender_scan_blocks=3, require_spender_tx=True,
        )
    except RuntimeError as _exc_f12:
        raise AssertionError(f"exact boundary total_span == max_spender_scan_blocks must not fail: {_exc_f12}") from _exc_f12
    assert _sp_eq is None and _abs_eq is True, (_sp_eq, _abs_eq)

    # 35. D25-FIX-03 (H07 / F-11): Verify prev_roster_outpoint (RosterRecord) and prev_outpoint (GuardianRecord)
    # require the spender before advancing a continuation past the scan window.
    assert "prev_roster_outpoint" in _CONTINUATION_SEAL_KEYS and "prev_outpoint" in _CONTINUATION_SEAL_KEYS
    assert "roster_prev_outpoint" not in _CONTINUATION_SEAL_KEYS
    _tx_d25_pr = hashlib.sha256(b"d25-prev-roster").hexdigest()
    _tx_d25_pg = hashlib.sha256(b"d25-prev-guard").hexdigest()
    _txs25_cont = copy.deepcopy(_e2e_txs)
    for _tid_c in (_tx_d25_pr, _tx_d25_pg):
        _txs25_cont[_tid_c] = _mk_e2e_tx(
            _tid_c, 200, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _s_b1.hex()}}], 2
        )
    def _mr_d25_cont(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs25_cont:
            return _txs25_cont[a[0]]
        if m == "gettxout" and a[0] in (_tx_d25_pr, _tx_d25_pg):
            return None
        if m == "getblock":
            _hh = _e2e_bh_to_h[a[0]]
            return {"hash": a[0], "height": _hh, "confirmations": _tip22 - _hh + 1, "time": _now22 - (_tip22 - _hh) * 600, "mediantime": _now22 - (_tip22 - _hh) * 600 - 300, "tx": []}
        return _mr_e2e(m, *a)
    for _w_cont, _t_cont in (
        ({"payload": {"type": "seallink-roster/1", "prev_roster_outpoint": {"txid": _tx_d25_pr, "vout": 0}}}, _tx_d25_pr),
        ({"payload": {"type": "seallink-guardian/1", "prev_outpoint": {"txid": _tx_d25_pg, "vout": 0}}}, _tx_d25_pg),
    ):
        _cv_c = ColdNamecoinObserver(
            _mr_d25_cont, [("peer-a", _as_peer(_mr_d25_cont))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
        ).build_chain_view(wire_objects=[_w_cont], max_spender_scan_blocks=2)
        assert _cv_c["node_reachable"] is False, _w_cont
        assert not _cv_c["txs"][_t_cont]["outputs"]["0"].get("absent_from_utxo")

    # 36. D26-FIX-11 (H-S2-13): Self-funded NAME_FIRSTUPDATE updates[0] MUST attach prev_input pointing to spent OP_NAME_NEW!
    _u0_e2e = _cv23_raw["names"]["id/d22-b1"]["updates"][0]
    assert _u0_e2e.get("firstupdate_self_funded") is True, _u0_e2e
    assert isinstance(_u0_e2e.get("prev_input"), dict) and _u0_e2e["prev_input"]["txid"] != _u0_e2e["txid"], _u0_e2e

    # 37. D26-FIX-11 (H-S2-08): pre_effect_recheck propagates extra_spend_hints + require_spender_tx=True for single_use_1_of_2 seals!
    _su_k1, _su_k2 = sl.deterministic_privkey("d26-su-k1"), sl.deterministic_privkey("d26-su-k2")
    _su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": sl.compressed_pubkey(_su_k1), "grantee": sl.compressed_pubkey(_su_k2)}}
    _su_spk, _su_ws = sl.compile_script_policy(_su_pol)
    assert _su_ws is not None
    _tx_su_create = hashlib.sha256(b"d26-su-create").hexdigest()
    _tx_su_use = hashlib.sha256(b"d26-su-use").hexdigest()
    _txs26_su = copy.deepcopy(_e2e_txs)
    _txs26_su[_tx_su_create] = _mk_e2e_tx(_tx_su_create, 190, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _su_spk.hex()}}], 2)
    _txs26_su[_tx_su_use] = _mk_e2e_tx(_tx_su_use, 210, [{"txid": _tx_su_create, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, "01", _su_ws.hex()]}], [{"n": 0, "value_sat": 900, "scriptPubKey": {"hex": _s_b1.hex()}}], 2)
    def _mr_d26_su(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs26_su:
            return _txs26_su[a[0]]
        if m == "gettxout" and a[0] == _tx_su_create:
            return None
        if m == "getblock":
            _hh = _e2e_bh_to_h[a[0]]
            return {"hash": a[0], "height": _hh, "confirmations": _tip22 - _hh + 1, "time": _now22 - (_tip22 - _hh) * 600, "mediantime": _now22 - (_tip22 - _hh) * 600 - 300, "tx": []}
        return _mr_e2e(m, *a)
    _obs_su = ColdNamecoinObserver(_mr_d26_su, [("peer-a", _as_peer(_mr_d26_su))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    # A missing body after the scan bound must leave the single-use grant
    # retryable. The same observer recovers it from the supplied spend hint.
    _miss_su = _obs_su.build_chain_view(extra_outpoints=[(_tx_su_create, 0)], extra_policies=[_su_pol],
                                        max_spender_scan_blocks=2)
    assert not _miss_su["node_reachable"]
    assert not _miss_su["txs"][_tx_su_create]["outputs"]["0"].get("absent_from_utxo")
    _cv_su_base = _obs_su.build_chain_view(max_spender_scan_blocks=2, extra_outpoints=[(_tx_su_create, 0)], extra_policies=[_su_pol], extra_spend_hints={(_tx_su_create, 0): _tx_su_use})
    assert _cv_su_base["node_reachable"] is True and _cv_su_base["txs"][_tx_su_create]["outputs"]["0"].get("spent_by_txid") == _tx_su_use
    _cv_su_re = _obs_su.pre_effect_recheck(_cv_su_base, [(_tx_su_create, 0)], extra_policies=[_su_pol], extra_spend_hints={(_tx_su_create, 0): _tx_su_use})
    assert _cv_su_re["node_reachable"] is True and _cv_su_re["txs"][_tx_su_create]["outputs"]["0"].get("spent_by_txid") == _tx_su_use
    _cv_su_nohint = _obs_su.pre_effect_recheck(_cv_su_base, [(_tx_su_create, 0)], extra_policies=[_su_pol])
    assert _cv_su_nohint["txs"][_tx_su_create]["outputs"]["0"].get("spent_by_txid") == _tx_su_use  # retained/recovered cleanly via chain_view hint!

    # 38. D26-FORK-5 (H-XM-08): ColdNamecoinObserver harvests guardian_assent_anchors txids into chain_view['txs']!
    _tx_ga_anc = hashlib.sha256(b"d26-ga-anc").hexdigest()
    _txs26_ga = copy.deepcopy(_e2e_txs)
    _txs26_ga[_tx_ga_anc] = _mk_e2e_tx(_tx_ga_anc, 200, [], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x01, "aa" * 32).hex()}}], 2)
    def _mr_d26_ga(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs26_ga:
            return _txs26_ga[a[0]]
        return _mr_e2e(m, *a)
    _cv_ga = ColdNamecoinObserver(_mr_d26_ga, [("peer-a", _as_peer(_mr_d26_ga))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[{**_ob22, "guardian_assent_anchors": {"11" * 32: _tx_ga_anc}}])
    assert _tx_ga_anc in _cv_ga["txs"], _cv_ga["txs"].keys()

    # 39. D26-FIX-09 (P2-S3-03): Inert post-supersession 0x13 spam on dead B_1 MUST NOT flip node_reachable=False or exhaust max_hint_names!
    _txs26_spam = copy.deepcopy(_e2e_txs)
    _nh_spam_b1 = list(_mr_e2e("name_history", "id/d22-b1"))
    _prev_sp_tx = _tx_b1_13
    for _si in range(30):
        _sp_tx = hashlib.sha256(f"d26-p2s303-spam-{_si}".encode()).hexdigest()
        _sp_b2 = hashlib.sha256(f"d26-p2s303-bogus-b2-{_si}".encode()).hexdigest()
        _sp_opret = sl.encode_opreturn(0x13, hashlib.sha256(f"c-{_si}".encode()).hexdigest(), b2_reg_txid_hex=_sp_b2, b2_reg_vout=0, delay_blocks=144).hex()
        _txs26_spam[_sp_tx] = _mk_e2e_tx(
            _sp_tx, 210 + (_si % 5),
            [{"txid": _prev_sp_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
            [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}},
             {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": _sp_opret}}],
            0x7100,
        )
        _nh_spam_b1.append({"txid": _sp_tx, "vout": 0, "height": 210 + (_si % 5)})
        _prev_sp_tx = _sp_tx
    def _mr_d26_spam(m: str, *a: Any) -> Any:
        if m == "getrawtransaction":
            if a[0] in _txs26_spam:
                return _txs26_spam[a[0]]
            raise RuntimeError("RPC error -5: No such mempool or blockchain transaction")
        if m == "name_history" and a[0] == "id/d22-b1":
            return _nh_spam_b1
        return _mr_e2e(m, *a)
    _cv_spam = ColdNamecoinObserver(_mr_d26_spam, [("peer-a", _as_peer(_mr_d26_spam))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob22], max_hint_names=8)
    assert _cv_spam["node_reachable"] is True, _cv_spam["node_reachable"]

    # 40. D26-FIX-09 (P2-S3-03 / Defect #8a): Distinct re-registered autonomous lineage sharing the same name as a known-reg unemancipated ward MUST NOT be suppressed by name!
    _tx_rr_fu = hashlib.sha256(b"d26-rereg-auton-fu").hexdigest()
    _tx_rr_13 = hashlib.sha256(b"d26-rereg-auton-13").hexdigest()
    _tx_rr_b2 = hashlib.sha256(b"d26-rereg-auton-b2").hexdigest()
    _txs26_rr = copy.deepcopy(_e2e_txs)
    _txs26_rr[_tx_rr_fu] = _mk_e2e_tx(_tx_rr_fu, 240, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b2, name=b"id/d22-b1", rand=b"\x09" * 20, value=b"{}").hex()}}], 0x7100)
    _txs26_rr[_tx_rr_b2] = _mk_e2e_tx(_tx_rr_b2, 241, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b2, name=b"id/d26-rereg-target", rand=b"\x0a" * 20, value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_b2.hex()}}], 0x7100)
    _rr_op13 = sl.encode_opreturn(0x13, hashlib.sha256(b"d26-rr-c").hexdigest(), b2_reg_txid_hex=_tx_rr_b2, b2_reg_vout=0, delay_blocks=144).hex()
    _txs26_rr[_tx_rr_13] = _mk_e2e_tx(
        _tx_rr_13, 242,
        [{"txid": _tx_rr_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b2["pk"]]}, {"txid": _tx_rr_b2, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b2["pk"]]}],
        [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b2, name=b"id/d22-b1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": _rr_op13}}],
        0x7100,
    )
    _tx_w13_b2 = hashlib.sha256(b"d26-ward-b1-13-b2").hexdigest()
    _tx_w13_upd = hashlib.sha256(b"d26-ward-b1-13-upd").hexdigest()
    _txs26_rr[_tx_w13_b2] = _mk_e2e_tx(_tx_w13_b2, 205, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b1, name=b"id/d26-ward-suppressed", rand=b"\x0d" * 20, value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_b1.hex()}}], 0x7100)
    _txs26_rr[_tx_w13_upd] = _mk_e2e_tx(_tx_w13_upd, 206, [{"txid": _tx_b1_u1, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}, {"txid": _tx_w13_b2, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, hashlib.sha256(b"d26-w13-c").hexdigest(), b2_reg_txid_hex=_tx_w13_b2, b2_reg_vout=0, delay_blocks=10).hex()}}], 0x7100)
    _nh_rr_b1 = [{"txid": _tx_b1_fu, "vout": 0, "height": 200}, {"txid": _tx_b1_u1, "vout": 0, "height": 202}, {"txid": _tx_w13_upd, "vout": 0, "height": 206}, {"txid": _tx_rr_fu, "vout": 0, "height": 240}, {"txid": _tx_rr_13, "vout": 0, "height": 242}]
    _rr_nh_seen: list[str] = []
    def _mr_d26_rr(m: str, *a: Any) -> Any:
        if m == "getrawtransaction" and a[0] in _txs26_rr:
            return _txs26_rr[a[0]]
        if m == "name_history":
            _rr_nh_seen.append(a[0])
            if a[0] == "id/d22-b1":
                return _nh_rr_b1
            if a[0] == "id/d26-rereg-target":
                return [{"txid": _tx_rr_b2, "vout": 0, "height": 241}]
            if a[0] == "id/d26-ward-suppressed":
                return [{"txid": _tx_w13_b2, "vout": 0, "height": 205}]
        return _mr_e2e(m, *a)
    _ob_ward_known = copy.deepcopy(_ob22)
    _ob_ward_known.pop("recovery_bindings", None)
    _ob_ward_known["origin"]["payload"].pop("name_recovery", None)
    _ob_ward_known["origin"]["payload"]["guardian_policy"] = {"revision": 1}
    _cv_rr = ColdNamecoinObserver(_mr_d26_rr, [("peer-a", _as_peer(_mr_d26_rr))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob_ward_known])
    assert "id/d26-rereg-target" in _rr_nh_seen, f"distinct re-registered lineage sharing name with known-reg ward was wrongly suppressed: {_rr_nh_seen}"
    # 41. D26-FIX-19: Exact boundary & logic closure for _harvest_pred_hints, _scan_origins_for_step4b, and _iter_step4b_candidates
    # (41a) _harvest_pred_hints depth boundary (depth==8 harvested, depth==9 ignored; kills L2212 > -> >=)
    def _wrap_depth(inner: dict[str, Any], d: int) -> dict[str, Any]:
        cur = inner
        for _ in range(d):
            cur = {"x": cur}
        return cur
    _psh_payload = {"predecessor_seal_spend_hints": {f"{_tx_su_create}:0": _tx_su_use, "not-hex:0": _tx_su_use, f"{_tx_su_create}:bad": _tx_su_use}}
    # An outpoint inside a continuation field and a standalone single-use
    # seal independently require spend bodies. An ordinary revocation does not.
    continuation_ops: set[tuple[str, int]] = set()
    _collect_wire_hints(
        [{"recovery_seal": {"txid": _tx_rs, "vout": 0}},
         {"txid": _tx_su_create, "vout": 0, "script_policy": _su_pol},
         {"txid": _tx_ss, "vout": 0}],
        names=set(), policies_by_spk={}, outpoints=set(), txids=set(), block_hashes=set(),
        continuation_outpoints=continuation_ops, continuation_vouts_by_frame={},
    )
    assert continuation_ops == {(_tx_rs, 0), (_tx_su_create, 0)}

    # H-S6-11: an unhinted P2WSH bare root may be single_use_1_of_2, so a cold observer that cannot
    # reach its spender inside the scan window fails closed instead of reporting absent_from_utxo.
    _obs_su._invalidate_caches()
    bare_root = _obs_su.build_chain_view(extra_outpoints=[(_tx_su_create, 0)], max_spender_scan_blocks=1)
    assert bare_root["node_reachable"] is False
    assert not bare_root["txs"][_tx_su_create]["outputs"]["0"].get("absent_from_utxo")
    # Cold lookup of the depth-eight hint must work without the warm cache.
    _obs_su._invalidate_caches()
    _cv_h8 = _obs_su.build_chain_view(extra_outpoints=[(_tx_su_create, 0)], extra_policies=[_su_pol], wire_objects=[_wrap_depth(_psh_payload, 8)], max_spender_scan_blocks=1)
    assert _cv_h8["txs"][_tx_su_create]["outputs"]["0"].get("spent_by_txid") == _tx_su_use
    # Start cold so the prior successful hint does not seed a known spend.
    _obs_su._invalidate_caches()
    _cv_h9 = _obs_su.build_chain_view(extra_outpoints=[(_tx_su_create, 0)], extra_policies=[_su_pol], wire_objects=[_wrap_depth(_psh_payload, 9)], max_spender_scan_blocks=1)
    assert _cv_h9["node_reachable"] is False
    assert not _cv_h9["txs"][_tx_su_create]["outputs"]["0"].get("absent_from_utxo")

    # (41b) Unemancipated ward known-reg suppresses ward B_1 (kills L2610 or->and) & malformed nb_w.registration falls back to name (kills L2337 and->or)
    assert "id/d26-ward-suppressed" not in _rr_nh_seen, f"known-reg ward B_1 0x13 should be suppressed: {_rr_nh_seen}"
    _ob_ward_badreg = copy.deepcopy(_ob_ward_known)
    _ob_ward_badreg["name_binding"]["registration"] = {"txid": "not-hex", "vout": 0}
    _rr_nh_badreg: list[str] = []
    def _mr_d26_badreg(m: str, *a: Any) -> Any:
        if m == "name_history":
            _rr_nh_badreg.append(a[0])
        return _mr_d26_rr(m, *a)
    ColdNamecoinObserver(_mr_d26_badreg, [("peer-a", _as_peer(_mr_d26_badreg))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob_ward_badreg])
    assert "id/d26-rereg-target" not in _rr_nh_badreg and "id/d26-ward-suppressed" not in _rr_nh_badreg, _rr_nh_badreg

    # (41c) _scan_origins_for_step4b 0x0c maturation, 0x10 cancellation window [h_0c, mat_h_0c), commitment match, lineage match, and uh_4b >= sup_cut (kills L2396, L2400x2, L2407, L2414x2, L2622)
    _rs_pol_41 = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(_p_b1["pk"], _p_b2["pk"])}
    _rs_spk_41, _ = sl.compile_script_policy(_rs_pol_41)
    _tx_rs_41 = hashlib.sha256(b"d26-41-rs").hexdigest()
    _tx_0c_41 = hashlib.sha256(b"d26-41-0c").hexdigest()
    _tx_b2_0c_41 = hashlib.sha256(b"d26-41-b2-0c").hexdigest()
    _tx_10_41 = hashlib.sha256(b"d26-41-10").hexdigest()
    _tx_post13_41 = hashlib.sha256(b"d26-41-post13").hexdigest()
    _tx_postb2_41 = hashlib.sha256(b"d26-41-postb2").hexdigest()
    _cand_41 = hashlib.sha256(b"d26-41-cand").hexdigest()
    _wrong_cand_41 = hashlib.sha256(b"d26-41-wrong-cand").hexdigest()

    def _run_step4b_0c_case(
        *,
        h_0c: int,
        d_rec: int,
        h_10: int | None,
        c_10: str,
        h_13: int,
        tip_ov: int = _tip22,
        invalid_target: bool = False,
        target_name: bytes = b"id/d26-41-rescued",
        target_version: int = 0x7100,
        target_height: int | None = None,
        registrar_funded: bool = False,
        update_height: int | None = None,
        break_custody: bool = False,
        history_size: int = 1,
        hint_limit: int = 64,
    ) -> list[str]:
        _ob_41 = copy.deepcopy(_ob22)
        _ob_41["origin"]["payload"]["name_recovery"] = {"mode": "dual_party_delayed", "delay_blocks": d_rec, "recovery_seal": {"txid": _tx_rs_41, "vout": 0, "script_policy": _rs_pol_41}}
        _txs_41 = copy.deepcopy(_e2e_txs)
        _txs_41[_tx_rs_41] = _mk_e2e_tx(_tx_rs_41, 180, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _rs_spk_41.hex()}}], 2)
        _op0c_41 = sl.encode_opreturn(0x0C, _cand_41, reg_txid_hex=_tx_b2_0c_41, reg_vout=0).hex()
        _txs_41[_tx_0c_41] = _mk_e2e_tx(
            _tx_0c_41, h_0c,
            [{"txid": _tx_rs_41, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
            [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": _op0c_41}}], 2,
        )
        # A promotable recovery needs a self-funded registration pointing to this origin.
        _tx_nn_41 = hashlib.sha256(b"d28-target-new").hexdigest()
        _target_41 = target_name
        target_h = h_0c - 2 if target_height is None else target_height
        target_spk = _s_b2
        funding_witness = [fake_sig, (_p_b1 if registrar_funded else _p_b2)["pk"]]
        if history_size > 1:
            # A 1-of-1 P2WSH lineage exercises witness-script recovery
            # without repeatedly hashing an identical P2WPKH key in Python.
            target_spk, script = sl.compile_script_policy({"kind": "multisig", "m": 1, "pks": [_p_b2["pk"]]})
            assert script is not None
            funding_witness = ["", fake_sig, script.hex()]
        sponsor_spk = _s_b1 if registrar_funded else target_spk
        _salt_41 = b"\x0b" * 20
        _txs_41[_tx_nn_41] = _mk_e2e_tx(_tx_nn_41, h_0c - 18, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", sponsor_spk, hash20=sl.hash160(_salt_41 + _target_41)).hex()}}], 0x7100)
        _txs_41[_tx_b2_0c_41] = _mk_e2e_tx(
            _tx_b2_0c_41, target_h,
            [{"txid": _tx_nn_41, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": funding_witness}],
            [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output(
                "NAME_FIRSTUPDATE", target_spk, name=_target_41, rand=_salt_41,
                value=b"{}" if invalid_target else sl.jcs_encode({"link": {"origin": sl.object_id(_ob_41["origin"]["payload"])}})
            ).hex()}}], target_version,
        )
        target_history = [{"txid": _tx_b2_0c_41, "vout": 0, "height": target_h}]
        if update_height is not None:
            # At maturity an alien owner value or custody break blocks promotion.
            changed_id = hashlib.sha256(b"d28-maturity-update").hexdigest()
            new_spk = _s_b1 if break_custody else _s_b2
            signature = fake_sig[:-2] + "02" if break_custody else fake_sig
            _txs_41[changed_id] = _mk_e2e_tx(
                changed_id, update_height,
                [{"txid": _tx_b2_0c_41, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [signature, _p_b2["pk"]]}],
                [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output(
                    "NAME_UPDATE", new_spk, name=target_name, value=b"{}").hex()}}], 0x7100,
            )
            target_history.append({"txid": changed_id, "vout": 0, "height": update_height})
        if history_size > 1:
            # Finite regtest history spread across the recovery delay. Every
            # same-owner update spends the preceding output in name_history order.
            update_hex = sl.encode_name_output("NAME_UPDATE", target_spk, name=target_name, value=sl.jcs_encode({"link": {"origin": sl.object_id(_ob_41["origin"]["payload"])}})).hex()
            for step in range(1, history_size):
                txid = hashlib.sha256(f"d28-history-{step}".encode()).hexdigest()
                height = h_0c + step * d_rec // history_size
                _txs_41[txid] = _mk_e2e_tx(txid, height,
                    [{"txid": target_history[-1]["txid"], "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": funding_witness}],
                    [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": update_hex}}], 0x7100)
                target_history.append({"txid": txid, "vout": 0, "height": height})
        _txs_41[_tx_postb2_41] = _mk_e2e_tx(_tx_postb2_41, h_13 - 1, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b1, name=b"id/d26-41-spam-b2", rand=b"\x0c" * 20, value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_b1.hex()}}], 0x7100)
        _op13_41 = sl.encode_opreturn(0x13, hashlib.sha256(b"d26-41-p13").hexdigest(), b2_reg_txid_hex=_tx_postb2_41, b2_reg_vout=0, delay_blocks=5).hex()
        _nh_41 = [{"txid": _tx_b1_fu, "vout": 0, "height": 200}]
        _prev_41 = _tx_b1_fu
        if h_10 is not None:
            _op10_41 = sl.encode_opreturn(0x10, c_10).hex()
            _txs_41[_tx_10_41] = _mk_e2e_tx(
                _tx_10_41, h_10,
                [{"txid": _prev_41, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
                [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": _op10_41}}], 0x7100,
            )
            _nh_41.append({"txid": _tx_10_41, "vout": 0, "height": h_10})
            _prev_41 = _tx_10_41
        _txs_41[_tx_post13_41] = _mk_e2e_tx(
            _tx_post13_41, h_13,
            [{"txid": _prev_41, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}, {"txid": _tx_postb2_41, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
            [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": _op13_41}}], 0x7100,
        )
        _nh_41.append({"txid": _tx_post13_41, "vout": 0, "height": h_13})
        _nh_seen_41: list[str] = []
        def _mr_41(m: str, *a: Any) -> Any:
            if m == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_ov, "headers": tip_ov, "bestblockhash": _bh22(tip_ov), "initialblockdownload": False, "mediantime": _now22 - 300}
            if m == "getblockhash":
                return _bh22(int(a[0]))
            if m == "getblockheader":
                _hh = _e2e_bh_to_h[a[0]]
                return {"hash": a[0], "height": _hh, "confirmations": tip_ov - _hh + 1, "time": _now22 - (tip_ov - _hh) * 600, "mediantime": _now22 - (tip_ov - _hh) * 600 - 300}
            if m == "getblock":
                _hh = _e2e_bh_to_h[a[0]]
                _btxs = [_txs_41[_tx_0c_41]] if _hh == h_0c else []
                return {"hash": a[0], "height": _hh, "confirmations": tip_ov - _hh + 1, "time": _now22 - (tip_ov - _hh) * 600, "mediantime": _now22 - (tip_ov - _hh) * 600 - 300, "tx": _btxs}
            if m == "gettxout" and a[0] == _tx_rs_41:
                return None
            if m == "getrawtransaction" and a[0] in _txs_41:
                return _txs_41[a[0]]
            if m == "name_history":
                _nh_seen_41.append(a[0])
                if a[0] == "id/d22-b1":
                    return _nh_41
                if a[0] == target_name.decode():
                    return target_history
                if a[0] == "id/d26-41-spam-b2":
                    return [{"txid": _tx_postb2_41, "vout": 0, "height": h_13 - 1}]
            return _mr_e2e(m, *a)
        ColdNamecoinObserver(_mr_41, [("peer-a", _as_peer(_mr_41))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob_41], max_hint_names=hint_limit, extra_spend_hints={(_tx_rs_41, 0): _tx_0c_41})
        return _nh_seen_41

    # Uncancelled 0x0c maturing at EXACT mat_h_0c == tip_ov (210+10=220) suppresses 0x13 at exact uh_4b == sup_cut (220)! Kills L2414 <=-> < & L2622 >= -> >
    assert "id/d26-41-spam-b2" not in _run_step4b_0c_case(h_0c=210, d_rec=10, h_10=None, c_10=_cand_41, h_13=220, tip_ov=220)
    # A missing origin link makes the recovery invalid, preserving B1 discovery.
    assert "id/d26-41-spam-b2" in _run_step4b_0c_case(h_0c=210, d_rec=10, h_10=None, c_10=_cand_41, h_13=220, tip_ov=220, invalid_target=True)
    # 0x10 at exact h_10 == h_0c (210) CANCELS 0x0c so 0x13 at 220 IS discovered! Kills L2396 and->or, L2400 <= -> <, L2414 and->or
    assert "id/d26-41-spam-b2" in _run_step4b_0c_case(h_0c=210, d_rec=10, h_10=210, c_10=_cand_41, h_13=220, tip_ov=220)
    # 0x10 at exact h_10 == mat_h_0c (220) is TOO LATE -> does NOT cancel 0x0c -> 0x13 at 225 suppressed! Kills L2400 < -> <=
    assert "id/d26-41-spam-b2" not in _run_step4b_0c_case(h_0c=210, d_rec=10, h_10=220, c_10=_cand_41, h_13=225, tip_ov=230)
    # 0x10 with WRONG commitment at 212 does NOT cancel 0x0c -> 0x13 at 225 suppressed! Kills L2407 and->or
    assert "id/d26-41-spam-b2" not in _run_step4b_0c_case(h_0c=210, d_rec=10, h_10=212, c_10=_wrong_cand_41, h_13=225, tip_ov=230)

    def _recovery_lookups(**changes: Any) -> list[str]:
        params = dict(h_0c=210, d_rec=10, h_10=None, c_10=_cand_41, h_13=220, tip_ov=221)
        return _run_step4b_0c_case(**{**params, **changes})

    # Recovery promotion suppresses discovery on B1 only for a valid,
    # owner-authored target from no later than the recovery block.
    later_offer = "id/d26-41-spam-b2"
    assert later_offer not in _recovery_lookups(target_height=210)
    assert later_offer in _recovery_lookups(target_height=211)
    assert later_offer in _recovery_lookups(target_version=2)
    assert later_offer in _recovery_lookups(target_name=b"ID/Invalid")
    assert later_offer in _recovery_lookups(registrar_funded=True)
    assert later_offer in _recovery_lookups(update_height=220, break_custody=True)
    assert later_offer in _recovery_lookups(update_height=220)
    assert later_offer not in _recovery_lookups(update_height=221)
    # Regtest expires a name exactly 30 blocks after its last valid update.
    assert later_offer in _recovery_lookups(d_rec=28, h_13=238, tip_ov=238)
    assert later_offer not in _recovery_lookups(d_rec=27, h_13=237, tip_ov=237)
    # The three named presentation hints leave no space for an extra target.
    assert "id/d26-41-rescued" not in _recovery_lookups(hint_limit=3)
    assert "id/d26-41-rescued" in _recovery_lookups(hint_limit=4)
    # The inclusive history limit admits 16,384 genuine linked entries.
    assert later_offer not in _recovery_lookups(history_size=16384)

    # (41d) Exact 16-attempt cap (L2616, L2658) & exact window-end boundary uh == win_end_prev (L2661, L2734)
    def _run_multi13(count: int, step_h: int, delay_b: int, *, cancel_first: bool = False) -> tuple[dict[str, Any], list[str]]:
        _txs_m13 = copy.deepcopy(_e2e_txs)
        _nh_m13 = [{"txid": _tx_b1_fu, "vout": 0, "height": 200}]
        _prev_m13 = _tx_b1_fu
        _b2_map: dict[str, list[dict[str, Any]]] = {}
        for _mi in range(count):
            _hh_m = 202 + _mi * step_h
            _b2_nm_m = f"id/d26-m13-b2-{_mi}"
            _b2_tx_m = hashlib.sha256(f"d26-m13-b2-{_mi}".encode()).hexdigest()
            _t13_m = hashlib.sha256(f"d26-m13-t13-{_mi}".encode()).hexdigest()
            _txs_m13[_b2_tx_m] = _mk_e2e_tx(_b2_tx_m, _hh_m - 1, [], [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _s_b1, name=_b2_nm_m.encode(), rand=bytes([(_mi + 1) & 0xFF]) * 20, value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": _s_b1.hex()}}], 0x7100)
            _op13_m = sl.encode_opreturn(0x13, hashlib.sha256(f"d26-m13-c-{_mi}".encode()).hexdigest(), b2_reg_txid_hex=_b2_tx_m, b2_reg_vout=0, delay_blocks=delay_b).hex()
            _txs_m13[_t13_m] = _mk_e2e_tx(
                _t13_m, _hh_m,
                [{"txid": _prev_m13, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}, {"txid": _b2_tx_m, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
                [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": _op13_m}}], 0x7100,
            )
            _nh_m13.append({"txid": _t13_m, "vout": 0, "height": _hh_m})
            _b2_map[_b2_nm_m] = [{"txid": _b2_tx_m, "vout": 0, "height": _hh_m - 1}]
            _prev_m13 = _t13_m
            if cancel_first and _mi == 0:
                cancel = hashlib.sha256(b"d28-cancel-first").hexdigest()
                frame = sl.encode_opreturn(0x10, hashlib.sha256(b"d26-m13-c-0").hexdigest())
                _txs_m13[cancel] = _mk_e2e_tx(
                    cancel, _hh_m, [{"txid": _prev_m13, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, _p_b1["pk"]]}],
                    [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _s_b1, name=b"id/d22-b1", value=b"{}").hex()}},
                     {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": frame.hex()}}], 0x7100,
                )
                _nh_m13.append({"txid": cancel, "vout": 0, "height": _hh_m})
                _prev_m13 = cancel
        _nh_seen_m13: list[str] = []
        def _mr_m13(m: str, *a: Any) -> Any:
            if m == "getrawtransaction" and a[0] in _txs_m13:
                return _txs_m13[a[0]]
            if m == "name_history":
                _nh_seen_m13.append(a[0])
                if a[0] == "id/d22-b1":
                    return _nh_m13
                if a[0] in _b2_map:
                    return _b2_map[a[0]]
            return _mr_e2e(m, *a)
        _cv_m = ColdNamecoinObserver(_mr_m13, [("peer-a", _as_peer(_mr_m13))], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(wire_objects=[_ob22], max_hint_names=32)
        return _cv_m, _nh_seen_m13

    # Only a matching confirmed cancellation lifts the overlapping-proposal filter.
    assert "id/d26-m13-b2-1" not in _run_multi13(2, 1, 5)[1]
    assert "id/d26-m13-b2-1" in _run_multi13(2, 1, 5, cancel_first=True)[1]

    # 17 non-overlapping attempts (step_h == delay_b == 2 -> exact uh == win_end_prev accepted!): exactly 16 discovered, 17th capped (kills L2616, L2658, L2661)
    _cv_17, _seen_17 = _run_multi13(17, step_h=2, delay_b=2)
    assert _cv_17["node_reachable"] is True
    assert "id/d26-m13-b2-15" in _seen_17 and "id/d26-m13-b2-16" not in _seen_17, _seen_17

    # 42. External audit BUG-018..BUG-021 on one cold chain at tip 10 (BUG-017 is checked in section 0).
    _h42 = {h: gen if h == 0 else hashlib.sha256(f"bug42-blk-{h}".encode()).hexdigest() for h in range(11)}
    _hh42 = {bh: h for h, bh in _h42.items()}
    _ops42 = lambda n: [{"n": i, "value_sat": 0, "scriptPubKey": {"hex": "6a"}} for i in range(1, n + 1)]
    _rand42 = b"\x42" * 20
    _fu42, _u42, _mp42, _nnw42, _fuw42 = (hashlib.sha256(f"bug42-{s}".encode()).hexdigest() for s in ("fu", "u", "mp", "nnw", "fuw"))
    _txs42 = {
        # Legacy P2PKH registration with 64 OP_RETURN outputs, then a P2PKH update with 65.
        _fu42: {"txid": _fu42, "version": 0x7100, "blockhash": _h42[8], "confirmations": 3, "vin": [],
                "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _p2pkh_tail, name=b"id/bug42", rand=_rand42, value=b"{}").hex()}}] + _ops42(64)},
        _u42: {"txid": _u42, "version": 0x7100, "blockhash": _h42[9], "confirmations": 2, "vin": [{"txid": _fu42, "vout": 0, "scriptSig": {"hex": "00"}}],
               "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", _p2pkh_tail, name=b"id/bug42", value=b"{}").hex()}}] + _ops42(65)},
        # Mempool update to an empty trailing script, also with 65 OP_RETURN outputs.
        _mp42: {"txid": _mp42, "version": 0x7100, "vin": [{"txid": _u42, "vout": 0, "scriptSig": {"hex": "00"}}],
                "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", b"", name=b"id/bug42", value=b"{}").hex()}}] + _ops42(65)},
        # Self-funded registration whose NAME_NEW spend reveals P2WSH(OP_TRUE).
        _nnw42: {"txid": _nnw42, "version": 0x7100, "blockhash": _h42[6], "confirmations": 5, "vin": [],
                 "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", _p2wsh_optrue, hash20=sl.hash160(_rand42 + b"id/bug42w")).hex()}}]},
        _fuw42: {"txid": _fuw42, "version": 0x7100, "blockhash": _h42[7], "confirmations": 4,
                 "vin": [{"txid": _nnw42, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_op_true_ws.hex()]}],
                 "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _p2wsh_optrue, name=b"id/bug42w", rand=_rand42, value=b"{}").hex()}}]},
    }
    _nh42 = {"id/bug42": [{"txid": _fu42, "vout": 0, "height": 8}, {"txid": _u42, "vout": 0, "height": 9}], "id/bug42w": [{"txid": _fuw42, "vout": 0, "height": 7}]}
    _log42: list[tuple[Any, ...]] = []
    def _rpc42(m: str, *a: Any) -> Any:
        _log42.append((m, *a))
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 10, "headers": 10, "bestblockhash": _h42[10], "initialblockdownload": False}
        if m == "getblockheader":
            return {"height": _hh42[a[0]], "confirmations": 11 - _hh42[a[0]], "time": 1795214000 + _hh42[a[0]] * 600, "mediantime": 1795213700 + _hh42[a[0]] * 600}
        if m == "getblockhash":
            return _h42[int(a[0])]
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": 10}}
        if m == "getrawmempool":
            return [_mp42]
        if m == "getrawtransaction":
            return _txs42[a[0]]
        if m == "name_history":
            return _nh42[a[0]]
        raise RuntimeError(f"unexpected RPC {m} {a}")
    def _peer42(blocks: int, ibd: bool = False) -> RpcFn:
        def _p(m: str, *a: Any) -> Any:
            if m == "getblockchaininfo":
                return {"chain": "regtest", "blocks": blocks, "bestblockhash": _h42[blocks], "initialblockdownload": ibd}
            if int(a[0]) > blocks:
                raise RuntimeError("error code: -8: Block height out of range")
            return _h42[int(a[0])]
        return _p
    _cv42 = ColdNamecoinObserver(
        _rpc42, [("lag", _peer42(9)), ("tip", _peer42(10)), ("ibd", _peer42(10, True))],
        network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True,
    ).build_chain_view(extra_names=["id/bug42", "id/bug42w"])
    # BUG-018: a peer one block behind has no hash at tip_height and is unhealthy; a peer at tip_height attests it.
    assert _cv42["comparison_peers"] == [
        {"healthy": False, "height": 9, "id": "lag"},
        {"hash_at_tip": _h42[10], "healthy": True, "height": 10, "id": "tip"},
        {"hash_at_tip": _h42[10], "healthy": False, "height": 10, "id": "ibd"},
    ], _cv42["comparison_peers"]
    _v42 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen)
    assert _v42.check_chain_observation(sv.ChainView(_cv42)) is None
    assert _v42.check_chain_observation(sv.ChainView({**_cv42, "comparison_peers": _cv42["comparison_peers"][:1]})) == "CHAIN_UNHEALTHY"
    # BUG-019: the genesis hash is read inside the bracket, before the closing tip sample.
    _gbi42 = [i for i, c in enumerate(_log42) if c == ("getblockchaininfo",)]
    assert _cv42["genesis"] == gen and _gbi42[0] < _log42.index(("getblockhash", 0)) < _gbi42[-1], _log42
    # BUG-020: every unsupported_script record keeps the observed trailing script, even an empty one.
    _rec42 = _cv42["names"]["id/bug42"]
    _p2pkh42 = {"kind": "unsupported_script", "spk_hex": _p2pkh_tail.hex()}
    assert [u["owner_policy"] for u in _rec42["updates"]] == [_p2pkh42, _p2pkh42], _rec42
    assert _rec42["updates"][1]["prev_input"]["witness_policy"] == _p2pkh42
    assert [u.get("owner_policy") for u in _rec42.get("mempool_updates", [])] == [{"kind": "unsupported_script", "spk_hex": ""}], _rec42
    assert _cv42["names"]["id/bug42w"]["updates"][0]["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _p2wsh_optrue.hex()}
    # BUG-021: `opreturns[]` keeps exactly 64 entries and is omitted at 65, while `outputs` stays complete.
    assert len(_rec42["updates"][0].get("opreturns", [])) == 64 and len(_cv42["txs"][_fu42].get("opreturns", [])) == 64
    assert "opreturns" not in _rec42["updates"][1] and "opreturns" not in _rec42["mempool_updates"][0]
    assert all("opreturns" not in _cv42["txs"][t] and len(_cv42["txs"][t]["outputs"]) == 66 for t in (_u42, _mp42))
    if sv.jsonschema_available():
        _errs42 = list(cv_val.iter_errors(_cv42))
        assert not _errs42, f"_cv42 failed closed ChainViewSnapshot schema: {_errs42[0].message} at {list(_errs42[0].path)}"

    # Pre-merge round 2 (adapter) self-tests begin.
    # NB-S6-07: the password travels on stdin (-stdinrpcpass), never in argv. H-S6-14: JSON numbers parse as Decimal.
    _cli_seen: list[tuple[list[str], str]] = []
    def _fake_cli_run(cmd: list[str], **kw: Any) -> Any:
        _cli_seen.append((list(cmd), str(kw.get("input", ""))))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout='{"value": 90071992.54740991, "bad": NaN}', stderr="")
    _orig_run_r2 = subprocess.run
    try:
        subprocess.run = _fake_cli_run  # type: ignore[assignment]
        _cli_res = make_cli_rpc(Path("/bin"), Path("/tmp"), 18443, rpcuser="u", rpcpassword="pw-secret")("gettxout", "aa" * 32, 0)
        assert "-stdinrpcpass" in _cli_seen[-1][0] and not any("pw-secret" in x for x in _cli_seen[-1][0]), _cli_seen[-1]
        assert _cli_seen[-1][1] == "pw-secret\n" + "aa" * 32 + "\n0\n", _cli_seen[-1]
        assert type(_cli_res["value"]) is Decimal and _cli_res["value"] == Decimal("90071992.54740991") and _cli_res["bad"].is_nan()
        make_cli_rpc(Path("/bin"), Path("/tmp"), 18443)("getblockcount")
        assert "-stdinrpcpass" not in _cli_seen[-1][0] and _cli_seen[-1][1] == "", _cli_seen[-1]
    finally:
        subprocess.run = _orig_run_r2  # type: ignore[assignment]
    _assert_raises(ValueError, make_cli_rpc, Path("/bin"), Path("/tmp"), 18443, rpcpassword="a\nb")
    _assert_raises(ValueError, make_cli_rpc, Path("/bin"), Path("/tmp"), 18443, rpcpassword="a\rb")

    # H-S6-14: exact satoshi amounts; NaN, infinities, sub-satoshi, negative and > 2**53 - 1 amounts fail closed.
    assert _assert_ok(_vout_value_sat, {"value_sat": 0}) == 0
    assert _assert_ok(_vout_value_sat, {"value_sat": sl.MAX_UINT53}) == sl.MAX_UINT53
    assert _assert_ok(_vout_value_sat, {"value": Decimal("90071992.54740991")}) == sl.MAX_UINT53
    assert _assert_ok(_vout_value_sat, {"value": 0.0001}) == 10000 and _assert_ok(_vout_value_sat, {"value": 2}) == 200000000
    assert _assert_ok(_vout_value_sat, {"n": 0}) is None
    for _bad_amt in (
        {"value_sat": -1}, {"value_sat": sl.MAX_UINT53 + 1}, {"value_sat": True}, {"value_sat": 5.0},
        {"value": Decimal("4E-9")}, {"value": Decimal("NaN")}, {"value": Decimal("Infinity")}, {"value": float("nan")},
        {"value": float("inf")}, {"value": Decimal("1E+999990")}, {"value": Decimal("-0.00000001")}, {"value": "0.1"}, {"value": True},
    ):
        _assert_raises(ValueError, _vout_value_sat, _bad_amt)
    _amt_tx = hashlib.sha256(b"r2-amount-exact").hexdigest()
    _nan_tx = hashlib.sha256(b"r2-amount-nan").hexdigest()
    _op01_r2 = sl.encode_opreturn(0x01, "77" * 32).hex()
    txs[_amt_tx] = {"txid": _amt_tx, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [
        {"n": 0, "value": Decimal("90071992.54740991"), "scriptPubKey": {"hex": spk1.hex()}},
        {"n": 1, "value": Decimal("0E-8"), "scriptPubKey": {"hex": _op01_r2}}]}
    txs[_nan_tx] = {"txid": _nan_tx, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [
        {"n": 0, "value": Decimal("NaN"), "scriptPubKey": {"hex": spk1.hex()}}]}
    _cv_amt = obs_d17.build_chain_view(extra_txids=[_amt_tx])
    assert _cv_amt["node_reachable"] is True and _cv_amt["txs"][_amt_tx]["outputs"]["0"]["value_sat"] == sl.MAX_UINT53
    assert _cv_amt["txs"][_amt_tx]["opreturns"] == [{"script_pubkey_hex": _op01_r2, "value_sat": 0, "vout": 1}]
    _cv_nan = obs_d17.build_chain_view(extra_txids=[_nan_tx])
    assert _cv_nan["node_reachable"] is False and "value_sat" not in _cv_nan["txs"][_nan_tx]["outputs"]["0"]

    # NB-S2-01: a harvested single_use_1_of_2 (or guardian_slot_pending) template never becomes a name owner_policy.
    _su_r2 = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": pk1, "grantee": pk2}}
    assert _owner_policy(_su_r2) is None and _owner_policy(None) is None and _owner_policy({"kind": "unsupported_script"}) is None
    assert _owner_policy(pol1) == pol1 and _owner_policy(ms_pol) == ms_pol and _owner_policy(br_pol) == br_pol
    _su_spk_r2, _su_ws_r2 = sl.compile_script_policy(_su_r2)
    assert _su_ws_r2 is not None
    _nn_r2 = hashlib.sha256(b"r2-su-name-new").hexdigest()
    _fu_r2 = hashlib.sha256(b"r2-su-name-fu").hexdigest()
    txs[_nn_r2] = {"txid": _nn_r2, "version": 0x7100, "blockhash": b200, "confirmations": 5, "vin": [], "vout": [
        {"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", _su_spk_r2, hash20=sl.hash160(b"\x31" * 20 + b"id/r2su")).hex()}}]}
    txs[_fu_r2] = {"txid": _fu_r2, "version": 0x7100, "blockhash": b203, "confirmations": 2,
                   "vin": [{"txid": _nn_r2, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, "01", _su_ws_r2.hex()]}],
                   "vout": [{"n": 0, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", _su_spk_r2, name=b"id/r2su", rand=b"\x31" * 20, value=v1_b).hex()}}]}
    def _mr_r2nm(m: str, *a: Any) -> Any:
        if m == "name_history" and a[0] == "id/r2su":
            return [{"txid": _fu_r2, "vout": 0, "height": 203}]
        return mock_rpc_d17(m, *a)
    _cv_su_nm = ColdNamecoinObserver(_mr_r2nm, [("peer-a", mock_compare_rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True).build_chain_view(
        wire_objects=[{"script_policy": _su_r2}], extra_names=["id/r2su"])
    assert _cv_su_nm["names"]["id/r2su"]["updates"][0]["owner_policy"] == {"kind": "unsupported_script", "spk_hex": _su_spk_r2.hex()}, _cv_su_nm["names"]["id/r2su"]

    # H-S6-15: unique peer ids, no alias of read_rpc, and a healthy peer must share the network and genesis block.
    _assert_raises(ValueError, ColdNamecoinObserver, mock_rpc, [("p1", mock_compare_rpc), ("p1", _as_peer(mock_compare_rpc))], network="regtest", allow_local_clock_for_testing=True)
    _assert_raises(ValueError, ColdNamecoinObserver, mock_rpc, [("p1", mock_compare_rpc), ("self", mock_rpc)], network="regtest", allow_local_clock_for_testing=True)
    _ep_read = make_cli_rpc(Path("/bin"), Path("/node-b"), 18443)
    _assert_raises(ValueError, ColdNamecoinObserver, _ep_read, [("p1", make_cli_rpc(Path("/bin"), Path("/other"), 18443))], network="regtest", allow_local_clock_for_testing=True)
    _assert_ok(ColdNamecoinObserver, _ep_read, [("p1", make_cli_rpc(Path("/bin"), Path("/node-b"), 18444))], network="regtest", allow_local_clock_for_testing=True)
    _peer_test_net = lambda m, *a: {**mock_compare_rpc(m, *a), "chain": "test"} if m == "getblockchaininfo" else mock_compare_rpc(m, *a)
    _peer_other_gen = lambda m, *a: ("ab" * 32) if (m == "getblockhash" and a == (0,)) else mock_compare_rpc(m, *a)
    _obs_cmp = ColdNamecoinObserver(mock_rpc, [("good", mock_compare_rpc), ("net", _peer_test_net), ("gen", _peer_other_gen)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    _pp_r2 = _obs_cmp._poll_comparison_peers(204)
    assert _pp_r2 == [{"hash_at_tip": active_hashes[204], "healthy": True, "height": state["tip_h"], "id": "good"}, {"healthy": False, "id": "net"}, {"healthy": False, "id": "gen"}], _pp_r2

    # NB-S6-03: known-policy outputs are walked only after a state-continuation frame or a declared state seal.
    _sp_0d_r2 = {"vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0D, "12" * 32).hex()}}, {"n": 1, "scriptPubKey": {"hex": spk1.hex()}}]}
    _sp_0a_r2 = {"vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0A, "13" * 32).hex()}}, {"n": 1, "scriptPubKey": {"hex": spk1.hex()}}]}
    assert _obs_fl._continuation_vouts_for_spender(_sp_0d_r2, {}, {spk1.hex(): pol1}) == [1]
    assert _obs_fl._continuation_vouts_for_spender(_sp_0a_r2, {}, {spk1.hex(): pol1}) == []
    assert _obs_fl._continuation_vouts_for_spender({"vout": [{"n": 0, "scriptPubKey": {"hex": spk1.hex()}}]}, {}, {spk1.hex(): pol1}) == []

    # A compact long chain (tip 300); `add` confirms a transaction at a height and keeps the UTXO set.
    def _long_chain(tag: str, tip_l: int = 300) -> tuple[Callable[..., None], RpcFn, RpcFn, dict[str, int]]:
        hashes_l = {h: (gen if h == 0 else hashlib.sha256(f"r2-{tag}-{h}".encode()).hexdigest()) for h in range(tip_l + 1)}
        height_l = {bh: h for h, bh in hashes_l.items()}
        blocks_l: dict[int, list[dict[str, Any]]] = {}
        txs_l: dict[str, dict[str, Any]] = {}
        utxo_l: dict[tuple[str, int], dict[str, Any]] = {}
        calls_l: dict[str, int] = {}
        def _add(h: int, tx: dict[str, Any]) -> None:
            t = {**tx, "blockhash": hashes_l[h], "confirmations": tip_l - h + 1}
            txs_l[t["txid"]] = t
            blocks_l.setdefault(h, []).append(t)
            for vin_l in t.get("vin", []):
                utxo_l.pop((vin_l["txid"], vin_l["vout"]), None)
            for o_l in t["vout"]:
                if not o_l["scriptPubKey"]["hex"].startswith("6a"):
                    utxo_l[(t["txid"], o_l["n"])] = {"confirmations": tip_l - h + 1, "scriptPubKey": dict(o_l["scriptPubKey"])}
        def _rpc(m: str, *a: Any) -> Any:
            calls_l[m] = calls_l.get(m, 0) + 1
            if m == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_l, "headers": tip_l, "bestblockhash": hashes_l[tip_l], "initialblockdownload": False, "mediantime": 1700000000 + tip_l * 600}
            if m == "getblockhash":
                return hashes_l[int(a[0])]
            if m == "getblockheader":
                return {"hash": a[0], "height": height_l[a[0]], "confirmations": tip_l - height_l[a[0]] + 1, "time": 1700000000 + height_l[a[0]] * 600, "mediantime": 1699999700 + height_l[a[0]] * 600}
            if m == "getblock":
                return {"hash": a[0], "height": height_l[a[0]], "tx": list(blocks_l.get(height_l[a[0]], []))}
            if m == "getindexinfo":
                return {"txindex": {"synced": True, "best_block_height": tip_l}}
            if m == "getrawmempool":
                return []
            if m == "gettxspendingprevout":
                return [{"txid": a[0][0]["txid"], "vout": a[0][0]["vout"]}]
            if m == "getrawtransaction" and a[0] in txs_l:
                return txs_l[a[0]]
            if m == "getrawtransaction":
                raise RuntimeError("error code: -5\nerror message:\nNo such mempool or blockchain transaction")
            if m == "gettxout":
                if (a[0], a[1]) == ("ee" * 32, 1):
                    raise RuntimeError("namecoin-cli gettxout failed: connection reset by peer")
                return utxo_l.get((a[0], a[1]))
            if m == "name_history":
                raise RuntimeError("error code: -4: name not found")
            raise RuntimeError(f"unexpected RPC {m}")
        def _peer(m: str, *a: Any) -> Any:
            if m == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_l, "bestblockhash": hashes_l[tip_l], "initialblockdownload": False}
            return hashes_l[int(a[0])]
        return _add, _rpc, _peer, calls_l
    def _lc_obs(rpc_l: RpcFn, peer_l: RpcFn) -> ColdNamecoinObserver:
        return ColdNamecoinObserver(rpc_l, [("peer-l", peer_l)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    def _r2tx(tag: str) -> str:
        return hashlib.sha256(f"r2-tx-{tag}".encode()).hexdigest()
    def _spend(tag: str, prev: tuple[str, int], spk_out: bytes) -> dict[str, Any]:
        return {"txid": _r2tx(tag), "vin": [{"txid": prev[0], "vout": prev[1], "scriptSig": {"hex": ""}, "txinwitness": [fake_sig, pk1]}],
                "vout": [{"n": 0, "value_sat": 900, "scriptPubKey": {"hex": spk_out.hex()}}]}

    # H-S6-11(a): a 512-block LRU keeps one 256-block spend scan, so four seals created together scan it once.
    _add_a, _rpc_a, _peer_a, _calls_a = _long_chain("lru")
    _lru_ops = [(_r2tx(f"lru-seal-{i}"), 0) for i in range(4)]
    for _i, (_lru_tx, _v) in enumerate(_lru_ops):
        _add_a(10, {"txid": _lru_tx, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]})
        _add_a(290, _spend(f"lru-spend-{_i}", (_lru_tx, 0), spk2))
    _cv_lru = _lc_obs(_rpc_a, _peer_a).build_chain_view(extra_outpoints=_lru_ops)
    assert _cv_lru["node_reachable"] is True and _calls_a["getblock"] == 256, _calls_a
    assert all(_cv_lru["txs"][t]["outputs"]["0"].get("absent_from_utxo") is True for t, _v in _lru_ops)

    # H-S6-11(b): without policies a single-use or state-carrying seal spent beyond the scan window fails closed,
    # in build_chain_view and in pre_effect_recheck; a known simple P2WSH seal still closes on its absence.
    _add_b, _rpc_b, _peer_b, _calls_b = _long_chain("kind")
    _su_seal_r2, _ms_seal_r2, _st_seal_r2 = _r2tx("su-seal"), _r2tx("ms-seal"), _r2tx("state-seal")
    _ms_spk_r2 = sl.compile_script_policy(ms_pol)[0]
    _add_b(10, {"txid": _su_seal_r2, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _su_spk_r2.hex()}}]})
    _add_b(10, {"txid": _ms_seal_r2, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": _ms_spk_r2.hex()}}]})
    _add_b(10, {"txid": _st_seal_r2, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x09, "14" * 32).hex()}},
                                                         {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]})
    for _tag_b, _op_b in (("su", (_su_seal_r2, 0)), ("ms", (_ms_seal_r2, 0)), ("st", (_st_seal_r2, 1))):
        _add_b(290, _spend(f"kind-spend-{_tag_b}", _op_b, spk2))
    _obs_b = _lc_obs(_rpc_b, _peer_b)
    for _op_b, _pols_b in (((_su_seal_r2, 0), None), ((_su_seal_r2, 0), [_su_r2]), ((_st_seal_r2, 1), None)):
        _cv_b = _obs_b.build_chain_view(extra_outpoints=[_op_b], extra_policies=_pols_b, max_spender_scan_blocks=4)
        assert _cv_b["node_reachable"] is False and not _cv_b["txs"][_op_b[0]]["outputs"][str(_op_b[1])].get("absent_from_utxo"), (_op_b, _pols_b)
    _cv_ms_b = _obs_b.build_chain_view(extra_outpoints=[(_ms_seal_r2, 0)], extra_policies=[ms_pol], max_spender_scan_blocks=4)
    assert _cv_ms_b["node_reachable"] is True and _cv_ms_b["txs"][_ms_seal_r2]["outputs"]["0"].get("absent_from_utxo") is True
    _base_b = _obs_b.build_chain_view(extra_txids=[_su_seal_r2, _st_seal_r2])
    assert _base_b["node_reachable"] is True
    for _op_b in ((_su_seal_r2, 0), (_st_seal_r2, 1)):
        _re_b = _obs_b.pre_effect_recheck(_base_b, [_op_b])
        assert _re_b["node_reachable"] is False and not _re_b["txs"][_op_b[0]]["outputs"][str(_op_b[1])].get("absent_from_utxo"), _op_b
    # The snapshot already proved the simple multisig seal absent, so the recheck keeps that classification.
    _re_ms_b = _obs_b.pre_effect_recheck(_cv_ms_b, [(_ms_seal_r2, 0)])
    assert _re_ms_b["node_reachable"] is True and _re_ms_b["txs"][_ms_seal_r2]["outputs"]["0"].get("absent_from_utxo") is True

    # NB-S6-04: a predecessor_seal_spend_hints key needs 1-10 ASCII digits; anything else is ignored, never a crash.
    _add_h, _rpc_h, _peer_h, _calls_h = _long_chain("hint", 40)
    _hint_seal = _r2tx("hint-seal")
    _add_h(10, {"txid": _hint_seal, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]})
    _add_h(30, _spend("hint-spend", (_hint_seal, 0), spk2))
    _obs_h = _lc_obs(_rpc_h, _peer_h)
    def _hint_cv(key_vout: str) -> dict[str, Any]:
        return _obs_h.build_chain_view(wire_objects=[{"predecessor_seal_spend_hints": {f"{_hint_seal}:{key_vout}": _r2tx("hint-spend")}}],
                                       extra_outpoints=[(_hint_seal, 0)], max_spender_scan_blocks=4)
    assert _hint_cv("0000000000")["txs"][_hint_seal]["outputs"]["0"].get("spent_by_txid") == _r2tx("hint-spend")
    for _bad_key in ("00000000000", "²", "٠", "x"):
        _o_bad = _assert_ok(_hint_cv, _bad_key)["txs"][_hint_seal]["outputs"]["0"]
        assert _o_bad.get("absent_from_utxo") is True and "spent_by_txid" not in _o_bad, (_bad_key, _o_bad)

    # NB-S6-03: revoking a simple grant seal with change back to the issuer key never walks that change.
    _add_c, _rpc_c, _peer_c, _calls_c = _long_chain("chg", 40)
    _grant_r2, _rev_r2 = _r2tx("grant-seal"), _r2tx("grant-revoke")
    _add_c(10, {"txid": _grant_r2, "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]})
    _add_c(10, {**_spend("grant-revoke", (_grant_r2, 0), spk1), "txid": _rev_r2})
    _add_c(30, _spend("change-spend", (_rev_r2, 0), spk2))
    _cv_chg_r2 = _lc_obs(_rpc_c, _peer_c).build_chain_view(
        wire_objects=[{"type": "seallink-grant/1", "seal_outpoint": {"txid": _grant_r2, "vout": 0}, "seal_policy": pol1}], max_spender_scan_blocks=4)
    assert _cv_chg_r2["node_reachable"] is True and _cv_chg_r2["txs"][_grant_r2]["outputs"]["0"].get("spent_by_txid") == _rev_r2
    assert not {"spent_by_txid", "absent_from_utxo"} & set(_cv_chg_r2["txs"][_rev_r2]["outputs"]["0"])

    # H-S2-06 Part 1: Gatekeeper-scoped notary scans. Untrusted entries are never scanned; a trusted notary whose
    # log head was spent beyond the scan window fails only its own entry when quorum or a durable closure allows.
    _add_g, _rpc_g, _peer_g, _calls_g = _long_chain("gk", 40)
    def _notary_r2(tag: str, stale: bool) -> tuple[dict[str, Any], dict[str, Any], str]:
        reg_g = {"txid": _r2tx(f"{tag}-reg"), "vout": 0}
        cp_g = "ee" * 32 if tag == "n-rpc" else _r2tx(f"{tag}-cp")
        lid_g = hashlib.sha256(f"r2-lid-{tag}".encode()).hexdigest()
        _add_g(10, {"txid": cp_g, "vin": [], "vout": [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x14, "15" * 32).hex()}},
                                                     {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk1.hex()}}]})
        if stale:
            _add_g(30, _spend(f"{tag}-head-spend", (cp_g, 1), spk2))
        entry_g = {"notary_act": {"payload": {"notary": {"name": f"id/{tag}", "registration": reg_g}, "log_id": lid_g}},
                   "head_checkpoint": {"payload": {"log_id": lid_g, "terminal": False, "next_log_vout": 1}}, "head_checkpoint_txid": cp_g}
        return entry_g, {"notary_pin": {"name": f"id/{tag}", "registration": reg_g}, "log_id": lid_g}, cp_g
    _e_n1, _t_n1, _cp_n1 = _notary_r2("n1", True)
    _e_n2, _t_n2, _cp_n2 = _notary_r2("n2", False)
    _e_n3, _t_n3, _cp_n3 = _notary_r2("n3", False)
    _e_ev, _t_ev, _cp_ev = _notary_r2("evil", True)
    _e_rpc, _t_rpc, _cp_rpc = _notary_r2("n-rpc", False)
    _obs_g = _lc_obs(_rpc_g, _peer_g)
    def _gk_cv(entries: list[dict[str, Any]], trusted: list[dict[str, Any]], mode: str = "standard", quorum: int = 2, journal_g: Any = None) -> dict[str, Any]:
        ticket_g = {"type": "seallink-ticket/1", "notarizations": entries}
        policy_g = {"mode": mode, "trusted_notaries": trusted, "quorum_m": quorum, "required_claims": [], "allow_reinstatement": False}
        return _obs_g.build_chain_view(wire_objects=[ticket_g], gatekeeper_policy=policy_g, journal=journal_g, max_spender_scan_blocks=4)
    _trusted3 = [_t_n1, _t_n2, _t_n3]
    _cv_g = _gk_cv([_e_n1, _e_n2, _e_n3], _trusted3)
    assert _cv_g["node_reachable"] is True and _cv_g["txs"][_cp_n1]["outputs"]["1"].get("absent_from_utxo") is True
    assert not {"spent_by_txid", "absent_from_utxo"} & set(_cv_g["txs"][_cp_n2]["outputs"]["1"])
    _cv_g_hard = _gk_cv([_e_n1, _e_n2, _e_n3], _trusted3, mode="hardened")
    assert _cv_g_hard["node_reachable"] is False and not _cv_g_hard["txs"][_cp_n1]["outputs"]["1"].get("absent_from_utxo")
    assert _gk_cv([_e_n1, _e_n2], _trusted3)["node_reachable"] is False
    _cv_g_ev = _gk_cv([_e_ev, _e_n2, _e_n3], _trusted3, quorum=3)
    assert _cv_g_ev["node_reachable"] is True and _cp_ev not in _cv_g_ev["txs"]
    # Without a policy no entry is known to be needed: the stale head reads absent and the node stays reachable.
    _cv_g_np = _obs_g.build_chain_view(wire_objects=[{"type": "seallink-ticket/1", "notarizations": [_e_ev, _e_n2]}], max_spender_scan_blocks=4)
    assert _cv_g_np["node_reachable"] is True and _cv_g_np["txs"][_cp_ev]["outputs"]["1"].get("absent_from_utxo") is True
    class _ClosedLogs:
        def __init__(self, lids: set[str]) -> None:
            self.lids = lids
        def lookup_closure(self, subject: dict[str, Any], legacy_key: str | None = None) -> dict[str, Any] | None:
            return {"cause": "LOG_COMPROMISED"} if subject.get("subject_kind") == "log" and subject.get("log_id") in self.lids else None
    _cv_g_cl = _gk_cv([_e_n1, _e_n2, _e_n3], _trusted3, quorum=3, journal_g=_ClosedLogs({_t_n2["log_id"]}))
    assert _cv_g_cl["node_reachable"] is True and _cv_g_cl["txs"][_cp_n1]["outputs"]["1"].get("absent_from_utxo") is True
    assert _gk_cv([_e_n1, _e_n2, _e_n3], _trusted3, quorum=3, journal_g=_ClosedLogs({"00" * 32}))["node_reachable"] is False
    # A transport failure on a trusted notary's head is a node failure, never an isolated entry.
    assert _gk_cv([_e_rpc, _e_n2, _e_n3], [_t_rpc, _t_n2, _t_n3])["node_reachable"] is False
    # Pre-merge round 2 (adapter) self-tests end.


if __name__ == "__main__":
    self_test()
    print(
        "nc_rpc_adapter self_test PASS "
        "(D18 + D19 + D20-DEC-4/5/8 + D20-FIX-09 #1..#9 + D21-FIX-08/13/27 + D22-FIX-03/06 + D23-FIX-02 + D25 + D26-W3)"
    )
