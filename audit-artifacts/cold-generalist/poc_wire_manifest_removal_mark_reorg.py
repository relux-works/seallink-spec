#!/usr/bin/env python3
"""PoC: manifest set removal marks (and per-set seq high-water) are discarded when the journaled anchoring_txid is
orphaned, although SL-IDEN-008 says they MUST be retained -> removed set resurrected at a lower seq is ADMITTED.

Prose (spec/SPEC-03-identity-and-custody.md:136-137, SL-IDEN-008):
  "Omitting a previously present set in a valid newer manifest records a durable removal mark at its highest seen
   `seq`; reintroducing the set requires a strictly higher `seq`."
  "If `anchoring_txid` is orphaned by a chain reorg, the verifier adopts the highest confirmed manifest on the new
   active chain while retaining all recorded removal marks and seal closures."

Reference (tools/seallink_verifier.py resolve_manifest):
  :2919-2930  per-set seq and removed_sets checks run ONLY inside `if prev_active:`
  :2932       prev_h = prev if prev_active else None
  :2936       new_removed = dict(prev_h.get("removed_sets", {})) if prev_h is not None else {}   <- marks dropped
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def h32(s: str) -> str:
    return sl.sha256(("poc-mrm:" + s).encode()).hex()


def main() -> int:
    fx = copy.deepcopy(rm._base_invocation_fixture())
    reg, opol = fx["_alice_reg"], fx["_alice_owner_pol"]
    gr = fx["_keys"]["alice_gr"]["xonly"]

    def manifest(seq: int, devices_seq: int | None) -> dict:
        m = {"network": "main", "owner": "id/alice", "seq": seq, "type": "seallink-manifest/1"}
        if devices_seq is not None:
            m["sets"] = {"devices": {"seq": devices_seq, "sha256": h32(f"devices-head-{devices_seq}")}}
        return m

    def chain_with(upds: list[tuple[str, dict, int]]) -> dict:
        ch = copy.deepcopy(fx["chain"])
        nval = lambda m: {"link": {"grant": gr}, "m": {"h": sl.content_addr(m), "s": m["seq"]}}  # noqa: E731
        extra = [{"txid": h32(lbl), "confirmed_height": ht, "value": nval(m)} for (lbl, m, ht) in upds[1:]]
        ch["names"]["id/alice"] = sv.make_name_history(
            "id/alice", reg, opol, nval(upds[0][1]), first_height=748000, update_height=749000,
            update_txid=h32(upds[0][0]), extra_updates=extra,
        )
        return ch

    v = sv.Tier1Verifier()
    reg_key = ("id/alice", sv._outpoint_key(reg))

    def step(journal: sv.FencedJournal, ch: dict, m: dict) -> tuple[str, dict]:
        cv = sv.ChainView(ch)
        nrec, nerr = v.resolve_name("id/alice", cv)
        assert nerr is None, nerr
        _, err = v.resolve_manifest("id/alice", nrec, {sl.content_addr(m): m}, cv, journal, record_head=True)
        head = journal.manifest_heads.get(reg_key, {})
        return (err or "ADMIT"), head

    m1 = manifest(1, devices_seq=5)      # sets.devices present at seq 5
    m2 = manifest(2, devices_seq=None)   # sets.devices omitted  -> durable removal mark @5
    m3 = manifest(3, devices_seq=3)      # sets.devices reintroduced at seq 3 (<= mark 5) -> MUST refuse

    chain_a1 = chain_with([("u1", m1, 749000)])
    chain_a2 = chain_with([("u1", m1, 749000), ("u2", m2, 749100)])
    chain_a3 = chain_with([("u1", m1, 749000), ("u2", m2, 749100), ("u3", m3, 749200)])
    # Reorg: u2 is orphaned; the new active chain carries u2' (different txid) pinning m3 directly after u1.
    chain_b = chain_with([("u1", m1, 749000), ("u2-prime", m3, 749100)])

    print("prose : spec/SPEC-03-identity-and-custody.md:136-137 (durable removal mark; retained across reorg)")
    print("code  : tools/seallink_verifier.py:2919-2930, 2932, 2936")
    print()

    def show(label: str, res: str, head: dict) -> None:
        sets = {k: s["seq"] for k, s in head.get("sets", {}).items()}
        print(f"{label:62s} -> {res:18s} journal head: seq={head.get('seq')} sets={sets} removed_sets={head.get('removed_sets')}")

    # Control journal (no reorg): the resurrection is refused.
    jc = sv.FencedJournal.from_dict({"journal_id": h32("control")})
    show("control 1: manifest seq1, devices@5", *step(jc, chain_a1, m1))
    show("control 2: manifest seq2, devices omitted", *step(jc, chain_a2, m2))
    ctrl_res, ctrl_head = step(jc, chain_a3, m3)
    show("control 3: devices reintroduced @3 (anchor still active)", ctrl_res, ctrl_head)

    # Attack journal: same history, then the anchoring tx of the removal is orphaned.
    ja = sv.FencedJournal.from_dict({"journal_id": h32("reorg")})
    show("reorg 1: manifest seq1, devices@5", *step(ja, chain_a1, m1))
    r2, h2 = step(ja, chain_a2, m2)
    show("reorg 2: manifest seq2, devices omitted", r2, h2)
    mark_recorded = h2.get("removed_sets") == {"devices": 5}
    r3, h3 = step(ja, chain_b, m3)
    show("reorg 3: u2 orphaned; devices reintroduced @3 on new chain", r3, h3)
    print("          expected by prose: MANIFEST_ROLLBACK (removal mark devices@5 retained; 3 is not strictly higher)")

    confirmed = ctrl_res == "MANIFEST_ROLLBACK" and mark_recorded and r3 == "ADMIT" and not h3.get("removed_sets")
    print()
    print(f"removal mark recorded before reorg: {mark_recorded}; after reorg ADMIT with mark discarded: {r3 == 'ADMIT' and not h3.get('removed_sets')}")
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
