"""Contract and log continuity cases for the draft.28 closure review."""

import copy

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def _handover_gossip(src, *, wrong_parent=False):
    """Build two connected epochs. The first ends in a revocation and the next reinstates it."""
    data = copy.deepcopy(src)
    ne = data["ticket"]["notarizations"][0]
    txs = data["chain"]["txs"]
    previous = data["provisional_revocations"][0]
    key = previous["payload"]["denial_key"]
    signer = bd11._kp("d20-gk-role")["sk"]
    original = ne["checkpoint"]["payload"]
    first_tx = ne["checkpoint_txid"]
    end_tx = ne["head_checkpoint"]["payload"]["prev_log_outpoint"]["txid"]
    start_tx = ne["head_checkpoint_txid"]
    final_tx = rm._h32("d28-new-epoch-second")
    owner = original["next_log_policy"]
    origin = {"txid": end_tx, "vout": 1}
    issuer = original["issuer"]
    retained = sl.smt_root({key: sl.content_addr(previous)})
    old_leaves = [sl.ckpt_leaf(1, sl.checkpoint_state_id(original))]
    domain = {k: original[k] for k in ("network", "genesis", "type", "issuer", "role")}
    end = {**domain, "log_id": original["log_id"], "seq": 2, "terminal": True,
           "batch_count": 1, "batch_root": sl.build_log_batch_root([sl.log_entry_digest(2, sl.content_addr(previous))])[0],
           "denials_root": retained, "checkpoints_root": sl.rfc9162_mth(old_leaves).hex(),
           "cumulative_entries_count": 2, "prev_checkpoint_id": sl.checkpoint_state_id(original),
           "genesis_seal_outpoint": original["genesis_seal_outpoint"],
           "prev_log_outpoint": {"txid": first_tx, "vout": 1},
           "handover_next_policy": owner, "handover_next_vout": 1}
    new_id = sl.compute_log_id("main", rm.GENESIS_MAIN, "notary", issuer["name"], issuer["registration"],
                               origin, predecessor_log_id=original["log_id"], predecessor_terminal_denials_root=retained)
    new_domain = {**domain, "log_id": new_id, "predecessor_log_id": original["log_id"],
                  "genesis_seal_outpoint": origin, "next_log_policy": owner, "next_log_vout": 1, "terminal": False}
    start = {**new_domain, "seq": 1, "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
             "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 0,
             "denials_root": retained, "prev_log_outpoint": origin, "predecessor_terminal_denials_root": retained}
    parent = sl.object_id(previous["payload"]) if wrong_parent else sl.content_addr(previous)
    record = sl.sign_envelope({**ne["act_state_record"]["payload"], "log_id": new_id,
                               "prev_record_id": parent}, [signer])
    leaf = sl.log_entry_digest(3, sl.content_addr(record))
    root, paths = sl.build_log_batch_root([leaf])
    state = {key: sl.content_addr(record)}
    final = {**new_domain, "seq": 2, "batch_count": 1, "batch_root": root, "denials_root": sl.smt_root(state),
             "checkpoints_root": sl.ckpt_leaf(1, sl.checkpoint_state_id(start)).hex(),
             "cumulative_entries_count": 1, "prev_checkpoint_id": sl.checkpoint_state_id(start),
             "prev_log_outpoint": {"txid": start_tx, "vout": 1}}
    txs[start_tx]["outputs"]["1"]["spent_by_txid"] = final_tx
    txs[final_tx] = {"confirmed_height": 749990, "inputs": [rm.make_policy_input(start_tx, 1, owner)],
                     "outputs": {"1": {"script_pubkey_hex": rm._spk_hex(owner)}}}
    for txid, payload in ((end_tx, end), (start_tx, start), (final_tx, final)):
        signed = sl.sign_envelope(payload, [signer])
        txs[txid]["outputs"]["0"] = {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(signed)).hex(),
                                     "value_sat": 0}
    final_env = sl.sign_envelope(final, [signer])
    ne.pop("head_inclusion_proof")
    ne.update(act_state_record=record, act_smt_proof=sl.smt_prove(state, key),
              target_smt_proof=sl.smt_prove(state, ne["target_smt_proof"]["key_str"]),
              checkpoints_proof=sl.rfc9162_inclusion_proof(old_leaves, 0),
              head_checkpoint=final_env, head_checkpoint_txid=final_tx,
              predecessor_chain=[{"checkpoint": sl.sign_envelope(end, [signer]), "checkpoint_txid": end_tx}],
              act_state_inclusion={"batch_proof": paths[leaf], "checkpoint": final_env, "checkpoint_txid": final_tx})
    return data


def add_closure_logs(cases, add):
    # A verified successor can supersede an adjacent veto only by committing
    # to its exact signed envelope, even after an authenticated epoch handover.
    src = next(c["inputs"] for c in cases if c["id"] == "d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit")
    for invalid in (False, True):
        data = _handover_gossip(src, wrong_parent=invalid)
        if invalid:
            data["expect_zero_writes"] = True
        add("d28-reinstatement-wrong-parent" if invalid else "d28-newer-reinstatement-across-epochs",
            ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket", data, "REFUSE" if invalid else "ADMIT",
            "ARTIFACT_POLICY_DENIED" if invalid else None,
            "The successor reinstatement must link to the signed predecessor across an epoch handover.",
            module="artifact-notarization")

    # A seal-only arbiter is neutral at funding. A later party notary
    # appointment can invalidate the last-assent slice independently.
    for overlap in (False, True):
        fx = rm._contract_fx()
        chain, co = fx["chain"], fx["bundle"]["contract"]
        arb = rm._kp("d28-onchain-arbiter")
        seal = co["seal"]
        policy = seal["script_policy"]
        policy["template"] = "arbiter_or_both"
        policy["keys"]["arbiter"] = arb["comp"]
        chain["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["script_pubkey_hex"] = rm._spk_hex(policy)
        co["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"],
                                         "registration": fx["_alice_reg"]}
        link = {"grant": fx["_keys"]["alice_gr"]["xonly"]}
        next_link = {**link, "notary": (arb if overlap else rm._kp("d28-independent-notary"))["xonly"]}
        chain["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": link},
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
            extra_updates=[{"confirmed_height": 749400, "txid": rm._h32("d28-assent-notary"),
                            "value": {"link": next_link}}])
        assents = [sl.sign_envelope({**item["payload"], "target_id": sl.object_id(co)},
                                    [fx["_keys"][signer]["sk"]])
                   for item, signer in zip(fx["bundle"]["contract_assents"], ("alice_gr", "agent_req"))]
        data = {"chain": chain, "contract": co, "assents": assents, "anchor_height": 749505, "anchor_time": 1795219490}
        rm.attach_assent_anchors(chain, data, assents, anchor_height=749500, tag="d28-branch-neutral")
        add("d28-seal-arbiter-" + ("overlap" if overlap else "independent"), ["SL-CONT-003"],
            "contract_assents", data, "REFUSE" if overlap else "ADMIT", "WIRE_SIGNATURE" if overlap else None,
            "A contract party's notary at the last assent must be independent from the seal's on-chain arbiter.")
