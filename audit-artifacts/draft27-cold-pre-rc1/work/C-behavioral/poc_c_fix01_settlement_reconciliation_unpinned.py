"""C-FIX01-COV: D27-FIX-01(4) 1-to-1 reservation<->settlement reconciliation inside FencedJournal.append / replay is
not pinned by any portable vector (lead CI data: surviving mutants at seallink_verifier.py L1747 `or`->`and` and
L1748 raise removed), although it is the only guard on the journal-level paths that the portable runners expose
(`continuity` / `replay_journal_tamper` replay -> JOURNAL_LOST per SPEC-06:219 "semantic-replay invariants";
`journal_cas_fence` direct append -> WIRE_MEMBER per SPEC-06:77-80 Pass 0/Pass 2).

Builds 3 portable-runner cases (shorthand JournalSeed initial_entries / journal_cas_fence append) from a real
reservation body taken from row d10-l9-replay-tampered-uncertain-nonzero-released-refuse:
  A continuity: reservation(1 line, amount 1) + settlement(outcome=refused, settlements=[])
  B continuity: reservation(1 line, amount 1) + settlement(outcome=executed, settled=1, released=1)   (sum 2 != 1)
  C journal_cas_fence: initial reservation, append settlement with a foreign key (unit 'msgs')
Reference must REFUSE (JOURNAL_LOST / JOURNAL_LOST / WIRE_MEMBER); both mutants ADMIT => CONFIRMED (unpinned).
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

MUTANTS = {
    "m_or_to_and": ("if len(slines_chk) != len(r_map_chk) or s_map_chk != r_map_chk:", "if len(slines_chk) != len(r_map_chk) and s_map_chk != r_map_chk:"),
    "m_no_raise": ("""                    if len(slines_chk) != len(r_map_chk) or s_map_chk != r_map_chk:
                        raise ValueError("WIRE_MEMBER")""", """                    if len(slines_chk) != len(r_map_chk) or s_map_chk != r_map_chk:
                        pass"""),
}


def cases() -> dict:
    src = C.load_case("d10-l9-replay-tampered-uncertain-nonzero-released-refuse", 3)
    res_body = copy.deepcopy(src["inputs"]["entries"][0]["body"])
    st_body = copy.deepcopy(src["inputs"]["entries"][1]["body"])
    line = st_body["settlements"][0]
    jid = "c0" * 32
    out = {}
    a = copy.deepcopy(st_body)
    a.update({"outcome": "refused", "settlements": []})
    out["A_continuity_empty_settlements"] = {"id": "c-A", "runner": "continuity", "module": "core", "inputs": {"journal": {"journal_id": jid, "initial_entries": [{"kind": "reservation", "body": res_body}, {"kind": "settlement", "body": a}]}}}
    b = copy.deepcopy(st_body)
    b.update({"outcome": "executed", "settlements": [dict(line, settled="1", released="1")]})
    out["B_continuity_sum_mismatch"] = {"id": "c-B", "runner": "continuity", "module": "core", "inputs": {"journal": {"journal_id": jid, "initial_entries": [{"kind": "reservation", "body": res_body}, {"kind": "settlement", "body": b}]}}}
    c = copy.deepcopy(st_body)
    c.update({"outcome": "executed", "settlements": [dict(line, unit="msgs", settled="1", released="0")]})
    out["C_cas_fence_append_foreign_key"] = {"id": "c-C", "runner": "journal_cas_fence", "module": "core", "inputs": {"journal_id": jid, "initial_entries": [{"kind": "reservation", "body": res_body}], "append_kind": "settlement", "append_body": c}}
    # control: a reconciling settlement is accepted by every variant
    d = copy.deepcopy(st_body)
    d.update({"outcome": "executed", "settlements": [dict(line, settled="1", released="0")]})
    out["D_control_reconciling"] = {"id": "c-D", "runner": "continuity", "module": "core", "inputs": {"journal": {"journal_id": jid, "initial_entries": [{"kind": "reservation", "body": res_body}, {"kind": "settlement", "body": d}]}}}
    return out


if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        if var in MUTANTS:
            C.install_mutant(*MUTANTS[var])
        print("VARIANT_JSON " + json.dumps({k: list(C.run(v)) for k, v in cases().items()}))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), ["reference", *MUTANTS])
    for k, v in res.items():
        print(f"{k:12s} {v}")
    ref = res["reference"]
    ok = (
        ref["A_continuity_empty_settlements"] == ["REFUSE", "JOURNAL_LOST"]
        and ref["B_continuity_sum_mismatch"] == ["REFUSE", "JOURNAL_LOST"]
        and ref["C_cas_fence_append_foreign_key"] == ["REFUSE", "WIRE_MEMBER"]
        and ref["D_control_reconciling"] == ["ADMIT", None]
        and all(res[m]["A_continuity_empty_settlements"][0] == "ADMIT" or res[m]["B_continuity_sum_mismatch"][0] == "ADMIT" or res[m]["C_cas_fence_append_foreign_key"][0] == "ADMIT" for m in MUTANTS)
    )
    C.result(ok, "reference enforces 1-to-1 reconciliation; mutants admit -> behaviour reachable through portable runners but unpinned")
