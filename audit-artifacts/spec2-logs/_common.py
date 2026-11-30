"""Shared harness for the SealLink draft.16 spec2-logs audit PoCs.

Tree selection (see `_trees.py`):
  * default / `S2L_TARGET=base`: the AUDITED base 7b52364 (tree 98b54a1), materialised from git -> the PoCs
    reproduce every vulnerability;
  * `S2L_TARGET=fixed`: this branch's fixed `tools/` -> expectations tagged `exploit=True` must NOT hold any more
    (exploit closed) while every control must still hold.

Every PoC drives `Tier1Verifier` with the same configuration as the security conformance runner
(`tools/build_security_suite.py::execute_security_case`): enforce_schemas=True, require_jsonschema=True,
operator_min_depth=1, max_total_0x14_steps=16384. Fixtures come from the repository's own conformance builders
(`build_draft11_suite._build_log_ecosystem`, `build_draft14_suite._mk_handover_log_chain`).
"""
from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any

sys.dont_write_bytecode = True
import _trees  # noqa: E402

TARGET = _trees.target()
FIX_MODE = TARGET == "fixed"
REPO = _trees.REPO
TREE = _trees.tree_for(TARGET)  # root of the implementation under test (base tree or this checkout)
TOOLS = os.path.join(TREE, "tools")
sys.path.insert(0, TOOLS)
os.chdir(TREE)  # schema loader resolves "schemas/..." relative to the tree root

import build_draft11_suite as bd11  # noqa: E402
import build_draft14_suite as bd14  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

assert os.path.dirname(os.path.abspath(sv.__file__)) == TOOLS, (sv.__file__, TOOLS)
GENESIS_MAIN = rm.GENESIS_MAIN

_FAILS: list[str] = []


def h32(label: str) -> str:
    return sl.sha256(f"seallink-spec2-logs-audit:{label}".encode("utf-8")).hex()


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"spec2-logs-audit:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def mk_verifier(**overrides: Any) -> sv.Tier1Verifier:
    """Tier1Verifier configured exactly like the security-conformance runner."""
    cfg: dict[str, Any] = dict(
        pinned_network="main",
        pinned_genesis=GENESIS_MAIN,
        operator_min_depth=1,
        allow_window_only=False,
        trusted_origin_issuer_pins=None,
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=4096,
        max_automaton_steps=1024,
        max_total_0x14_steps=16384,
        require_observation_bracket=True,
        enabled_modules=None,
    )
    cfg.update(overrides)
    return sv.Tier1Verifier(**cfg)


def mk_journal(label: str) -> sv.FencedJournal:
    return sv.FencedJournal(h32(f"journal:{label}"))


def chain_view(chain_dict: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView(copy.deepcopy(chain_dict))


def res_tuple(res: Any) -> tuple[str, str | None]:
    return res.verdict, res.refusal_code


def check(label: str, got: Any, want: Any, *, exploit: bool = False) -> None:
    """exploit=True marks the vulnerable behaviour; under FIX_MODE it must disappear (got != want)."""
    if FIX_MODE and exploit:
        ok = got != want
        print(f"  [{'OK ' if ok else 'BAD'}] (fixed) {label}: got={got!r} vulnerable_value={want!r}")
    else:
        ok = got == want
        tag = "EXPLOIT " if exploit else ""
        print(f"  [{'OK ' if ok else 'BAD'}] {tag}{label}: got={got!r} want={want!r}")
    if not ok:
        _FAILS.append(label)


def banner(title: str) -> None:
    print("=" * 100)
    print(title + ("   [S2L_TARGET=fixed: this branch's tools/]" if FIX_MODE else f"   [S2L_TARGET=base: audited tree {_trees.AUDITED_BASE_TREE[:12]}]"))
    print("=" * 100)


def finish(name: str, ok_msg: str = "exploit reproduced, controls behave as stated") -> None:
    print("-" * 100)
    if _FAILS:
        print(f"{name}: {len(_FAILS)} expectation(s) NOT met: {_FAILS}")
        sys.exit(1)
    if FIX_MODE:
        print(f"{name}: FIX VALIDATED on this branch (every exploit expectation is gone, every control still holds)")
    else:
        print(f"{name}: ALL EXPECTATIONS MET ({ok_msg})")


def log_closed(journal: sv.FencedJournal, log_id: str, role: str) -> bool:
    return journal.lookup_closure({"log_id": log_id, "role": role, "subject_kind": "log"}) is not None


def add_anchor_tx(chain: dict[str, Any], txid: str, height: int, action: int, commitment_hex: str,
                  *, funding_label: str, outputs: dict[str, Any] | None = None) -> None:
    """Add a confirmed tx that carries exactly ONE zero-value SLNK OP_RETURN and is funded by an
    unrelated, attacker-owned native SegWit UTXO (no log seal is spent)."""
    chain["txs"][txid] = {
        "block_hash": h32(f"blk:{txid}"),
        "confirmed_height": height,
        "inputs": [sv.make_segwit_input(h32(f"fund:{funding_label}"), 0)],
        "opreturn_hex": sl.encode_opreturn(action, commitment_hex).hex(),
        "outputs": outputs if outputs is not None else {},
    }


def dump(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True)
