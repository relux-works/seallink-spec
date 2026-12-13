"""Portable controls for the final Unit 1 corrections."""

import copy

import build_draft11_suite as bd11
import build_draft27_suite as bd27
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def add_closure_cases(cases, add):
    rows = {r["id"]: r["inputs"] for r in cases}
    _ward_recovery(rows, add)
    _origin_history(rows, add)
    _single_use_retry(rows, add)
    _declared_types(rows, add)
    _handover_outpoint(rows, add)


def _ward_recovery(rows, add):
    # The initial binding JSON cannot reveal a later rotation. Both a new
    # childhood recovery and a post-majority recovery may supersede it.
    for stage, verdict in (("after", "ADMIT_AUTONOMOUS"), ("before", "ADMIT_WARD")):
        inp = copy.deepcopy(rows["d14-b10-emancipation-majority-exact-time-boundary-admit"])
        ob, ch = inp["origin_bundle"], inp["chain"]
        previous, current = ob["recovery_bindings"]
        last = ch["names"][previous["name"]]["updates"][-1]
        clause = {"kind": "multisig", "m": 2, "pks": sorted(rm._kp("ward-rot-" + x)["comp"] for x in "ab")}
        spk = sl.compile_script_policy(clause)[0]
        last["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": spk.hex()}
        last["output_script_hex"] = sl.encode_name_output(
            "NAME_UPDATE", spk, name=previous["name"].encode(), value=b"{}"
        ).hex()
        ch["txs"][last["txid"]]["outputs"][str(last["vout"])]["script_pubkey_hex"] = last["output_script_hex"]
        ob["recovery_bindings"] = [current]
        if stage == "before":
            # Keep order and intervals fixed while moving this entire tip
            # and its preceding observations to before the committed date.
            for field in ("tip_header_time", "tip_first_sight", "now", "clock_watermark", "tip_median_time_past"):
                ch[field] -= 7200
            ch["credible_utc_interval"] = [t - 7200 for t in ch["credible_utc_interval"]]
            ch["block_times"] = {h: t - 7200 for h, t in ch["block_times"].items()}
            for tx in ch["txs"].values():
                if "block_time" in tx:
                    tx["block_time"] -= 7200
            for record in ch["names"].values():
                for update in record["updates"]:
                    update["block_time"] -= 7200
        add("d28-rotated-childhood-p2wsh-" + stage, ["SL-ORIG-011"], "origin_status", inp,
            verdict, None, "A fresh third binding supersedes a rotated unspent P2WSH without reusing its script.",
            normalize_chain=False)

    # Move only the spend's observed MTP. Both promotions are after T.
    for offset, label in ((-1, "before"), (0, "exact")):
        inp = copy.deepcopy(rows["d10-h5-post-majority-0x0c-handover-admits-autonomous"])
        ob, ch = inp["origin_bundle"], inp["chain"]
        seal = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]
        txid = ch["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
        tx = ch["txs"][txid]
        tx["block_time"] = ob["opened_majority_unix"] + offset
        ch["block_times"][str(tx["confirmed_height"])] = tx["block_time"]
        add("d28-calendar-spend-" + label, ["SL-ORIG-011"], "origin_status", inp,
            "REFUSE" if offset else "ADMIT_AUTONOMOUS", "GUARDIAN_TRANSFER_PENDING" if offset else None,
            "Calendar emancipation compares the recovery spend MTP with majority, independently of promotion time.",
            normalize_chain=False)


def _origin_history(rows, add):
    # A later publication of the same origin cannot erase a confirmed end.
    sample = copy.deepcopy(rows["d28-status-end-after-capacity"])
    ob, ch = sample["origin_bundle"], sample["chain"]
    repeated = rm._h32("d28-origin-additional-publication")
    original = ch["txs"][ob["origin_anchor_txid"]]
    block = rm._h32("d28-later-block")
    ch["blocks"][block] = 750050
    ch["txs"][repeated] = {
        "confirmed_height": 750050, "block_hash": block, "block_time": ch["tip_median_time_past"] - 50,
        "inputs": [sv.make_segwit_input(rm._h32("d28-new-funding"), 0)],
        "outputs": copy.deepcopy(original["outputs"]), "version": 2,
    }
    ob["origin_anchor_txid"] = repeated
    step = {"kind": "origin_status", "chain": ch, "origin_bundle": ob, "want_verdict": "REFUSE",
            "want_refusal": "SUBJECT_ENDED", "expect_closures_delta": 1, "expect_entries_delta": 1}
    add("d28-late-origin-durable-end", ["SL-ORIG-012"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("late-origin-end")},
        "trusted_origin_issuer_pins": sample["trusted_origin_issuer_pins"],
        "steps": [{"label": "late anchor", **step}, {"kind": "replay_restart", "label": "restart"},
                  {**step, "label": "restored end", "expect_closures_delta": 0, "expect_entries_delta": 0}],
    }, "ADMIT", None, "A duplicate origin publication cannot undo an end or append a second closure on restart.",
        normalize_chain=False)

    # A non-ALL signature on an otherwise matching status spend is a Profile W error.
    inp = copy.deepcopy(rows["d28-status-end-after-capacity"])
    ob, ch = inp["origin_bundle"], inp["chain"]
    seal = ob["end_record"]["payload"]["status_prev_outpoint"]
    txid = ch["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
    witness = ch["txs"][txid]["inputs"][0]["witness"]
    i = 0 if witness[0] else 1
    assert witness[i].endswith("01")
    witness[i] = witness[i][:-2] + "81"
    add("d28-end-after-capacity-profile-w", ["SL-ORIG-012", "SL-LDGR-014"], "origin_status", inp,
        "REFUSE", "CHAIN_TX_CONSTRUCTION", "Profile W is required on the spend of the successor status seal.",
        normalize_chain=False)

    # Pre-offer owner frames invalidate only the proposed registration.
    for label, script in (("reserved", "6a05534c4e4b150100"), ("malformed", "6a05534c4e4b01")):
        inp = bd11._build_autonomous_origin_rebind_fixture("preoffer-" + label, recovery_mode="none", h_act=749745)
        ch = inp["chain"]
        first = ch["names"]["id/alice-v2"]["updates"][0]
        assert first["firstupdate_self_funded"]
        first["opreturn_hex"] = script
        ch["txs"][first["txid"]]["outputs"]["1"] = {"script_pubkey_hex": script, "value_sat": 0}
        inp.update(expect_active_name="id/alice-v1", expect_rebind_outcome="aborted_b2_invalid")
        add("d28-preoffer-" + label, ["SL-ORIG-017"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
            "An owner-authored invalid frame before the offer aborts the candidate and preserves the original binding.")


def _single_use_retry(rows, add):
    # An absent output does not identify a branch. Retry against a complete
    # observation in the same journal without recording an early closure.
    good = copy.deepcopy(rows["d17-bs2-single-use-named-recipient-retry-cached-receipt"])
    first = copy.deepcopy(good["chain"])
    seal = good["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    out = first["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    assert out.pop("spent_by_txid") == good["use_txid"]
    out["absent_from_utxo"] = True
    first["txs"].pop(good["use_txid"])
    # A spender known only by its txid identifies no branch either.
    bodiless = copy.deepcopy(good["chain"])
    bodiless["txs"].pop(good["use_txid"])
    step = {key: good[key] for key in ("invocation", "bundle", "executor_cfg", "actual_message_meta")}
    step["kind"] = "invocation"
    add("d28-single-use-unobserved-retry", ["SL-LDGR-012"], "multi_step_journal", {
        "journal": {"journal_id": good["journal_id"]},
        "steps": [{**step, "label": "unobserved", "chain": first, "want_verdict": "REFUSE",
                   "want_refusal": "SEAL_UNAVAILABLE", "expect_closures_delta": 0, "expect_entries_delta": 0},
                  {**step, "label": "bodiless", "chain": bodiless, "want_verdict": "REFUSE",
                   "want_refusal": "SEAL_UNAVAILABLE", "expect_closures_delta": 0, "expect_entries_delta": 0},
                  {**step, "label": "witnessed", "chain": good["chain"], "use_txid": good["use_txid"],
                   "want_verdict": "ADMIT", "expect_closures_delta": 0}],
    }, "ADMIT", None, "A missing spend body leaves an honest single-use presentation retryable.",
        normalize_chain=False)


def _declared_types(rows, add):
    # Parent and delegated calls use the same local declaration without
    # args_schema. The original signed string control is retained separately.
    keys = rm._delegation_fx()["_keys"]
    for depth in (1, 2):
        inp = copy.deepcopy(rows["d27-sbug001-string-eq-prefix-narrowing-admit"])
        profile = inp["executor_cfg"]["action_profiles"]["org.example/paged-read"]
        profile.pop("args_schema")
        parent, child = [g["payload"] for g in inp["bundle"]["grants"]]
        parent["capabilities"][0]["where"] = {"folder": {"prefix": "1"}}
        parent["delegate"]["groups"][0]["template"]["capabilities"][0]["where"] = {"folder": {"prefix": "1"}}
        child["capabilities"][0]["where"] = {"folder": {"eq": "10"}}
        child["parent"]["grant_id"] = sl.object_id(parent)
        grants = [sl.sign_envelope(parent, [keys["alice_gr"]["sk"]]),
                  sl.sign_envelope(child, [rm._kp("del-key")["sk"]])]
        inv = inp["invocation"]["payload"]
        for hop, grant in zip(inv["proof_path"], grants):
            hop["grant_id"] = sl.object_id(grant["payload"])
            tx = inp["chain"]["txs"][hop["issuance_txid"]]
            tx["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, bd27._iss_digest(grant)).hex()
        inp["bundle"]["grants"] = grants[:depth]
        inv["proof_path"] = inv["proof_path"][:depth]
        inv["arguments"]["folder"] = 10
        signer = rm._kp("del-key") if depth == 1 else keys["agent_req"]
        inp["invocation"] = sl.sign_envelope(inv, [signer["sk"]])
        inp["expect_zero_writes"] = True
        add(f"d28-local-string-depth-{depth}", ["SL-WIRE-017"], "invocation", inp, "REFUSE", "WIRE_MEMBER",
            "An integer folder fails the local string type even without an argument schema.", normalize_chain=False)


def _handover_outpoint(rows, add):
    # A terminal handover uses the same fixed continuation index as a live head.
    head = copy.deepcopy(rows["d28-log-head-vout-1"]["body"])
    head["terminal"] = True
    head["handover_next_outpoint"] = {**head.pop("next_log_outpoint"), "vout": 2}
    head["handover_next_policy"] = head.pop("next_log_policy")
    add("d28-handover-next-index", ["SL-CONT-012"], "journal_entry_wire",
        {"journal_id": rm._h32("handover-index"), "kind": "log-head", "body": head},
        "REFUSE", "WIRE_MEMBER", "The handover continuation must use output one.")
