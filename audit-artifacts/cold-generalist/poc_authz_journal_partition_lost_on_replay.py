#!/usr/bin/env python3
"""PoC (authz/journal): the (network, genesis) partition of a FencedJournal does not survive restart replay.

SPEC-06 §6.1 binds a journal_id "strictly to ONE (network, genesis) partition" and requires
cross-chain reuse to be refused. Neither the commitment chain (c(0) = H_tag(journal_id)) nor any
JournalEntry carries (network, genesis); the binding lives only in the in-memory `chain_scope`.
`replay_persisted_entries()` (the mandatory witness-verified restart path) rebuilds the journal with
chain_scope = None, so the first verifier that touches it re-binds it to whatever ledger that
verifier is pinned to -- and the original ledger is then refused.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

PROSE = [
    "spec/SPEC-06-grants-and-delegation.md:190   'journal_id bound strictly to ONE (network, genesis) partition (a journal initialized for one ledger MUST refuse cross-chain reuse with CHAIN_MISMATCH / JOURNAL_LOST)'; c(0) = H_tag(\"seallink-journal/1\", journal_id)",
    "spec/SPEC-06-grants-and-delegation.md:195   restart reconstruction MUST deterministically restore journal state",
    "spec/SPEC-02-ledger-and-names.md:37          'FencedJournal state, closures, nonces, and caches MUST be strictly partitioned by (network, genesis)'",
    "tools/seallink_verifier.py:720-726 (bind_chain binds on first use), :819 (replay_persisted_entries: cls(journal_id, write_token=...) -> chain_scope None)",
]


def main() -> int:
    vec = json.loads((root / "vectors" / "trace-01-mail-offline-revoke.json").read_text())
    bundle = {
        "grants": [vec["grant"]["object"]], "manifests": copy.deepcopy(vec["initial_chain_state"]["manifests"]),
        "recipient_auth_proof": vec["ledger_state"]["recipient_auth_proof"], "recipient_manifest": vec["ledger_state"]["recipient_manifest"],
    }
    step = vec["steps"][0]
    v_main = sv.Tier1Verifier()  # pinned to Namecoin main
    v_other = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis="22" * 32)

    live = sv.FencedJournal.from_dict(vec["initial_journal_state"])
    r = v_main.verify_invocation(
        step["invocation"]["object"], bundle, sv.ChainView(vec["initial_chain_state"]), live, vec["executor_config"],
        actual_message_meta=step["actual_message_meta"],
    )
    live_scope = live.chain_scope
    live_cross = v_other._check_journal(live)

    # Mandatory restart path: witness-verified replay of the persisted entries.
    replayed = sv.FencedJournal.replay_persisted_entries(
        live.journal_id, json.loads(json.dumps(live.entries)), witness_pos=live.pos, witness_commitment=live.commitment
    )
    scope_after_replay = replayed.chain_scope
    same_commitment = replayed.commitment == live.commitment and replayed.nonces == live.nonces
    cross_after_replay = v_other._check_journal(replayed)   # foreign-ledger verifier touches the mainnet journal first
    scope_rebound = replayed.chain_scope
    main_after = v_main._check_journal(replayed)            # ...and the rightful ledger is now locked out

    entry_keys = sorted({k for e in live.entries for k in e})
    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print(f"mainnet admission wrote {len(live.entries)} entry; entry members: {entry_keys} (no network/genesis)")
    print(f"live journal scope                          : {live_scope}")
    print(f"live journal used by a regtest verifier     : {live_cross}   (correct)")
    print(f"after replay_persisted_entries(): scope     : {scope_after_replay}; commitment+nonces restored: {same_commitment}")
    print("replayed mainnet journal used by a regtest verifier")
    print("  expected by prose : CHAIN_MISMATCH (or JOURNAL_LOST)")
    print(f"  actual            : {cross_after_replay}  (accepted; journal re-bound to {scope_rebound})")
    print(f"same journal then used by its rightful mainnet verifier: {main_after}")
    ok = (
        r.verdict == "ADMIT" and live_scope == ("main", v_main.pinned_genesis) and live_cross == "CHAIN_MISMATCH"
        and scope_after_replay is None and same_commitment
        and cross_after_replay is None and main_after == "CHAIN_MISMATCH"
    )
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
