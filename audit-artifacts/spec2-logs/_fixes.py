"""Proposed minimal surgical fixes for F-01..F-06, applied IN MEMORY as exact source transformations of the
unmodified tools/seallink_verifier.py (no repository file is changed).

Each patch is the literal diff recommended in REPORT.md. `apply_fixes()` fails loudly if any anchor text
is not found exactly once, so the validation can never silently run against unpatched code.
"""
from __future__ import annotations

import functools
import inspect
import textwrap
from typing import Any, Callable

import seallink_verifier as sv

_APPLIED = False


def _patch_method(cls: type, name: str, edits: list[tuple[str, str]]) -> None:
    src = inspect.getsource(getattr(cls, name))  # anchors use the file's own indentation
    for old, new in edits:
        n = src.count(old)
        if n != 1:
            raise RuntimeError(f"fix anchor for {name} found {n} times (expected 1):\n{old}")
        src = src.replace(old, new)
    src = textwrap.dedent(src)
    ns: dict[str, Any] = {}
    exec(compile(src, f"<fixed {name}>", "exec"), sv.__dict__, ns)  # noqa: S102 - audit-only in-memory patch
    setattr(cls, name, ns[name])


# ---------------------------------------------------------------------------------------------------------
# F-01: every checkpoint referenced by a fraud proof must be a member of the log's single-use-seal chain.
# ---------------------------------------------------------------------------------------------------------
def _fraud_cp_on_seal_chain(self: sv.Tier1Verifier, cp_p: dict[str, Any], txid: str, tx: dict[str, Any], chain: sv.ChainView) -> bool:
    prev_op = cp_p["prev_log_outpoint"]
    prev_out = chain.get_output(prev_op["txid"], prev_op["vout"])
    if not prev_out:
        return False
    if prev_out.get("spent_by_txid") and prev_out["spent_by_txid"] != txid:
        return False
    if not (prev_out.get("spent_by_txid") == txid or self._tx_spends_outpoint(tx, prev_op)):
        return False
    if cp_p["seq"] == 1:
        return prev_op == cp_p["genesis_seal_outpoint"]
    return self._verify_0x14_utxo_chain(cp_p["seq"], prev_op, cp_p["prev_checkpoint_id"], cp_p["genesis_seal_outpoint"], chain, ex_head=None)


F01_EDITS = [(
    """            assert tx is not None
            h_c = int(tx["confirmed_height"])
""",
    """            assert tx is not None
            if not self._fraud_cp_on_seal_chain(cp_p, txid, tx, chain):  # F-01
                return None, "CHAIN_FRAME_INVALID"
            h_c = int(tx["confirmed_height"])
""",
)]

# ---------------------------------------------------------------------------------------------------------
# F-02: initial-entry invariants (type == revocation, state_seq == 1) only prove fraud for ADJACENT cp_a -> cp_b.
# ---------------------------------------------------------------------------------------------------------
F02_EDITS = [(
    """                            or not _same_actor_reg(rbp["issuer"], cp_a["payload"]["issuer"])
                            or rbp["type"] != "seallink-log-revocation/1"
                            or rbp["state_seq"] != 1
                        )
                        if struct_bad_abs:""",
    """                            or not _same_actor_reg(rbp["issuer"], cp_a["payload"]["issuer"])
                            or (
                                cp_a_lid == log_id and seq_b == seq_a + 1  # F-02: adjacency required
                                and (rbp["type"] != "seallink-log-revocation/1" or rbp["state_seq"] != 1)
                            )
                        )
                        if struct_bad_abs:""",
)]

# ---------------------------------------------------------------------------------------------------------
# F-03: Mode 4 binds cp_prev through prev_log_outpoint (authenticated by F-01) and treats a wrong
#        prev_checkpoint_id as a VIOLATION instead of a precondition.
# ---------------------------------------------------------------------------------------------------------
F03_EDITS = [(
    """                    and np_c.get("prev_checkpoint_id") == prev_oid
                    and sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]
                    and (
                        np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(peaks, k - 2, sl.ckpt_leaf(k - 1, prev_oid))""",
    """                    and np_c["prev_log_outpoint"] == {"txid": f_res["cp_prev_txid"], "vout": 1}  # F-03
                    and sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]
                    and (
                        np_c.get("prev_checkpoint_id") != prev_oid  # F-03: violation, not precondition
                        or np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(peaks, k - 2, sl.ckpt_leaf(k - 1, prev_oid))""",
)]

# ---------------------------------------------------------------------------------------------------------
# F-04: a non-log_tracked act of a log-pinned trusted notary does not discharge that notary's target: veto.
# ---------------------------------------------------------------------------------------------------------
F04_EDITS = [
    (
        """            if tn_match.get("log_id") is not None:
                seen_trusted_log_ids.add(tn_match["log_id"])""",
        """            if tn_match.get("log_id") is not None and np["lifecycle"] == "log_tracked":  # F-04
                seen_trusted_log_ids.add(tn_match["log_id"])""",
    ),
    (
        """            if tn_key in seen_trusted_notaries or tn_lid is None:
                continue""",
        """            if tn_lid is None or tn_lid in seen_trusted_log_ids:  # F-04: veto checked unless a log_tracked act proved it
                continue""",
    ),
]

# ---------------------------------------------------------------------------------------------------------
# F-05: one cumulative cold-walk budget per top-level verification call.
# ---------------------------------------------------------------------------------------------------------
F05_WALK_EDITS = [
    ("        steps_left = self.max_total_0x14_steps\n",
     "        budget = self._call_walk_budget if getattr(self, \"_call_walk_budget\", None) is not None else [self.max_total_0x14_steps]  # F-05\n"),
    ("                if steps_left <= 0:\n                    return False\n                steps_left -= 1\n",
     "                if budget[0] <= 0:\n                    return False\n                budget[0] -= 1\n"),
]
F05_ENTRY_POINTS = (
    "verify_log_checkpoint", "verify_log_fraud", "verify_credential", "verify_notary_act", "verify_release", "verify_artifact_ticket",
)


def _with_call_budget(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(self: sv.Tier1Verifier, *a: Any, **kw: Any) -> Any:
        outer = getattr(self, "_call_walk_budget", None) is None
        if outer:
            self._call_walk_budget = [self.max_total_0x14_steps]
        try:
            return fn(self, *a, **kw)
        finally:
            if outer:
                self._call_walk_budget = None
    return wrapper


# ---------------------------------------------------------------------------------------------------------
# F-06: when the journaled head is ORPHANED, a same-seq re-anchored checkpoint whose denial state is unchanged
#        (denials_root, terminal) is a reorg re-anchor, not equivocation (journal format unchanged).
# ---------------------------------------------------------------------------------------------------------
F06_EDITS = [
    (
        """            if ex_head is not None:
                if p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id:""",
        """            reorg_same_state = (  # F-06
                ex_head is not None and ex_head_orphaned_j and p["seq"] == ex_head["max_seq"]
                and p["denials_root"] == ex_head["denials_root"] and p["terminal"] == ex_head["terminal"]
            )
            if ex_head is not None:
                if p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id and not reorg_same_state:""",
    ),
    (
        """                    p["seq"] == ex_head["max_seq"]
                    and cp_state_id == ex_state_id
                    and ex_head_orphaned_j""",
        """                    p["seq"] == ex_head["max_seq"]
                    and (cp_state_id == ex_state_id or reorg_same_state)  # F-06
                    and ex_head_orphaned_j""",
    ),
]


def apply_fixes() -> None:
    global _APPLIED
    if _APPLIED:
        return
    cls = sv.Tier1Verifier
    cls._fraud_cp_on_seal_chain = _fraud_cp_on_seal_chain
    _patch_method(cls, "verify_log_checkpoint", F06_EDITS)
    _patch_method(cls, "verify_log_fraud", F01_EDITS + F02_EDITS + F03_EDITS)
    _patch_method(cls, "verify_artifact_ticket", F04_EDITS)
    _patch_method(cls, "_verify_0x14_utxo_chain", F05_WALK_EDITS)
    for ep in F05_ENTRY_POINTS:
        setattr(cls, ep, _with_call_budget(getattr(cls, ep)))
    _APPLIED = True
