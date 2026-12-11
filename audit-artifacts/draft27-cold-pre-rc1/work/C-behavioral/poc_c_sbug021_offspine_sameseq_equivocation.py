"""C-SBUG021-COV: no portable vector pins "UTXO spine BEFORE same-seq LOG_COMPROMISED" on the rewritten
same_as_journal_head short-circuit (lead CI data: surviving mutant L13618 `and cp_state_id == ex_state_id_chk` -> `or`).

Normative order (vectors/RUNNERS.md:185, D27-FIX-08 / SBUG-032): ... 0x14 UTXO spine induction & log_root_height
cross-check -> post-auth 0x0b(log_seal) ... -> post-auth ex_head equivocation/rollback (persisting durable
LOG_COMPROMISED strictly post-auth!); SPEC-05:184 "Every seq >= 2 checkpoint MUST authenticate its prev_log_outpoint
backwards via an iterative ... walk ... (CHAIN_FRAME_INVALID)" (the only carve-out is seq == prev_head.max_seq with IDENTICAL
checkpoint_state_id); the SPEC-05:205 same-seq LOG_COMPROMISED rule therefore applies to spine-authenticated checkpoints.

Scenario: honest seq2 checkpoint verified into the journal (head max_seq=2, spine genesis->cp1->cp2). The issuer key then signs a DIFFERENT-state
seq-2 checkpoint (next_log_policy changed) anchored in a confirmed Profile-W 0x14 tx that spends a random outpoint,
i.e. NOT the seal spine (prev_log_outpoint off-spine).
  reference  -> REFUSE CHAIN_FRAME_INVALID with 0 closures (spine walk runs first)
  mutant     -> same_as_journal_head short-circuits the spine walk -> durable LOG_COMPROMISED kill-switch closure.
CONFIRMED iff reference == (CHAIN_FRAME_INVALID, 0 closures) AND mutant differs (i.e. the behaviour is pinned only
by code; the lead's CI shows no vector kills the mutant).
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

OLD = """                and p["seq"] == ex_head["max_seq"]
                and cp_state_id == ex_state_id_chk
                and (cp_txid, cp_tx["block_hash"], h_cp)"""
NEW = """                and p["seq"] == ex_head["max_seq"]
                or cp_state_id == ex_state_id_chk
                and (cp_txid, cp_tx["block_hash"], h_cp)"""


def scenario() -> dict:
    import build_draft22_suite as bd22
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    log = bd22._mk_4cp_log("c-sbug021-offspine", "notary", None)
    ch = copy.deepcopy(log["chain"])
    for t in log["cp_txs"][2:]:
        ch["txs"].pop(t, None)
    ch["txs"][log["cp_txs"][1]]["outputs"]["1"].pop("spent_by_txid", None)
    rm.normalize_chain_fixture(ch)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(sl.sha256(b"c-sbug021-offspine-j").hex(), chain_scope=("main", rm.GENESIS_MAIN))
    r2 = v.verify_log_checkpoint(log["cps"][1], log["cp_txs"][1], sv.ChainView(copy.deepcopy(ch)), journal=j)
    # Forged same-seq different-state checkpoint, issuer-signed, anchored off-spine.
    p2 = copy.deepcopy(log["cps"][1]["payload"])
    other_seal = rm._kp("c-sbug021-other-seal")
    p2["next_log_policy"] = {"kind": "key", "pk": other_seal["comp"]}
    rnd_txid = sl.sha256(b"c-sbug021-rnd-parent").hex()
    rnd_pol = {"kind": "key", "pk": rm._kp("c-sbug021-rnd")["comp"]}
    p2["prev_log_outpoint"] = {"txid": rnd_txid, "vout": 0}
    env2 = sl.sign_envelope(p2, [log["iss_role"]["sk"]])
    assert sl.checkpoint_state_id(p2) != log["sids"][1]
    f_txid = sl.sha256(b"c-sbug021-forged-cp2").hex()
    f_bh = sl.sha256(b"c-sbug021-forged-blk").hex()
    ch2 = copy.deepcopy(ch)
    ch2["blocks"][f_bh] = 749915
    ch2["txs"][f_txid] = {
        "block_hash": f_bh,
        "confirmed_height": 749915,
        "inputs": [rm.make_policy_input(rnd_txid, 0, rnd_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env2)).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": rm._spk_hex(p2["next_log_policy"]), "value_sat": 10000},
        },
    }
    rm.normalize_chain_fixture(ch2)
    n_cl = len(j.closures)
    n_en = len(j.entries)
    r3 = v.verify_log_checkpoint(env2, f_txid, sv.ChainView(ch2), journal=j)
    return {
        "seq2": [r2.verdict, r2.refusal_code],
        "forged": [r3.verdict, r3.refusal_code],
        "closures_delta": len(j.closures) - n_cl,
        "entries_delta": len(j.entries) - n_en,
        "closure_causes": sorted({str(cv.get("cause")) for cv in j.closures.values()}) if isinstance(j.closures, dict) else None,
    }


if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        if var == "mutant":
            C.install_mutant(OLD, NEW)
        print("VARIANT_JSON " + json.dumps(scenario()))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), ["reference", "mutant"])
    for k, val in res.items():
        print(f"{k:9s}: {val}")
    ref, mut = res["reference"], res["mutant"]
    ok = (
        ref["seq2"][0] == "ADMIT"
        and ref["forged"] == ["REFUSE", "CHAIN_FRAME_INVALID"] and ref["closures_delta"] == 0
        and (mut["forged"] != ref["forged"] or mut["closures_delta"] != ref["closures_delta"])
    )
    C.result(ok, "reference keeps the spine walk before equivocation; mutant short-circuits it (no portable row distinguishes)")
