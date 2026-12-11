"""C-ROWS-PIN: does each new D27 row in slice C actually fail under the draft.26 logic it claims to fix?

Each variant re-installs the exact draft.26 code for ONE fix (git diff v1.0.0-draft.26..v1.0.0-draft.27 --
tools/seallink_verifier.py) and runs the corresponding published rows:
  d26_sbug004 : restore `if sp["seq"] == floor_v / prev_role_v["seq"]: need_sh_write = False`
  d26_sbug021 : restore `cp_txid == ex_head["checkpoint_txid"] and not ex_head_orphaned` + orphan-only persistence
  d26_sbug013 : restore `if not is_hist_cutoff and journal is not None:` + `max_h is None or not (scl_h > max_h)`
A row "pins" its fix iff it FAILS (result != expected) under the draft.26 variant. The SBUG-013 `gt-hanchor-admit`
row is a paired ADMIT control (it guards against over-application of closures) and is reported but not counted.
CONFIRMED iff at least one fix-pinning D27 row of slice C does NOT fail under draft.26 logic (non-discriminating).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

D26 = {
    "d26_sbug004": [(
        """                if sp["seq"] < floor_v or (sp["seq"] == floor_v and latest_sid_v != stmt_id):
                    return VerifierResult("REFUSE", "MANIFEST_ROLLBACK")
            elif prev_role_v is not None:
                if sp["seq"] < prev_role_v["seq"] or (sp["seq"] == prev_role_v["seq"] and latest_sid_v != stmt_id):
                    return VerifierResult("REFUSE", "MANIFEST_ROLLBACK")
            # D27-FIX-03 (SBUG-004): Gate idempotent statement-head write-skip strictly on same signer_class's own persisted head!
            prev_own_v = prev_dev_v if signer_class == "device" else prev_role_v
            if prev_own_v is not None and (int(prev_own_v["seq"]), prev_own_v.get("statement_id")) == (sp["seq"], stmt_id):
                need_sh_write = False""",
        """                if sp["seq"] < floor_v or (sp["seq"] == floor_v and latest_sid_v != stmt_id):
                    return VerifierResult("REFUSE", "MANIFEST_ROLLBACK")
                if sp["seq"] == floor_v:
                    need_sh_write = False
            elif prev_role_v is not None:
                if sp["seq"] < prev_role_v["seq"] or (sp["seq"] == prev_role_v["seq"] and latest_sid_v != stmt_id):
                    return VerifierResult("REFUSE", "MANIFEST_ROLLBACK")
                if sp["seq"] == prev_role_v["seq"]:
                    need_sh_write = False""")],
    "d26_sbug021": [(
        """                and (cp_txid, cp_tx["block_hash"], h_cp)
                == (ex_head.get("checkpoint_txid"), ex_head.get("block_hash"), ex_head.get("confirmed_height"))
                and ex_head_tea_verified""",
        """                and cp_txid == ex_head["checkpoint_txid"]
                and not ex_head_orphaned
                and ex_head_tea_verified"""), (
        """                        cand_anchor != cur_ex_anchor
                        or (""",
        """                        (isinstance(cur_ex.get("block_hash"), str) and not (isinstance(blocks_map, dict) and cur_ex.get("block_hash") in blocks_map and (cur_ex.get("confirmed_height") is None or blocks_map[cur_ex.get("block_hash")] == cur_ex["confirmed_height"])))
                        or (""")],
    "d26_sbug013": [(
        """                    if journal is not None:
                        scl = journal.lookup_closure(slot_subj)
                        if scl is not None:
                            scl_h = scl.get("observed_height")
                            if not has_cutoff or (isinstance(scl_h, int) and not isinstance(scl_h, bool) and scl_h <= limit_h):""",
        """                    if not is_hist_cutoff and journal is not None:
                        scl = journal.lookup_closure(slot_subj)
                        if scl is not None:
                            scl_h = scl.get("observed_height")
                            if max_h is None or not (isinstance(scl_h, int) and not isinstance(scl_h, bool) and scl_h > max_h):""")],
}
ROWS = {
    "d26_sbug004": [("d27-sbug004-role-then-device-same-seq-persists-device-head", 3), ("d27-sbug004-dev-superseded-by-role-updates-device-head", 3)],
    "d26_sbug021": [("d27-sbug021-root-seq1-honest-reanchor-updates-lrh", 3)],
    "d26_sbug013": [("d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse", 2), ("d27-sbug013-hist-guardian-slot-closure-gt-hanchor-admit", 2)],
}

if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        C.install_mutant(D26[var])
        out = {}
        for rid, sh in ROWS[var]:
            c = C.load_case(rid, sh)
            out[rid] = {"got": list(C.run(c)), "exp": [c["expected_verdict"], c.get("expected_refusal")]}
        print("VARIANT_JSON " + json.dumps(out))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), list(D26))
    nonpin = []
    controls = {"d27-sbug013-hist-guardian-slot-closure-gt-hanchor-admit"}
    for var, rows in res.items():
        for rid, r in rows.items():
            pins = r["got"] != r["exp"]
            tag = " [paired control]" if rid in controls else ""
            print(f"{var}: {rid:62s} under draft.26 logic -> {r['got']} (expected {r['exp']}) pins_fix={pins}{tag}")
            if not pins and rid not in controls:
                nonpin.append(rid)
    C.result(bool(nonpin), "non-discriminating rows: " + repr(nonpin))
