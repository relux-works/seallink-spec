"""Targeted portable regression controls for Unit 1 draft.28."""


def add_draft28_conformance_cases(cases, add):
    """Append independently checked rows to the existing three-shard suite."""
    add1(cases, add)
    add2(cases, add)
    add3(cases, add)
    add4(cases, add)
    add4log(cases, add)
    add5(cases, add)
    add_log_controls(cases, add)


def add1(cases, add):
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {case["id"]: case["inputs"] for case in cases}
    # The same invocation passes with the original integer schema.
    inp = copy.deepcopy(rows["d27-sbug001-string-eq-prefix-narrowing-admit"])
    profile = inp["executor_cfg"]["action_profiles"]["org.example/paged-read"]
    profile["args_schema"]["properties"]["page"] = {"type": "string"}
    profile["arg_types"]["page"] = "string"
    add("d28-local-args-type-refuse", ["SL-WIRE-017"], "invocation", inp, "REFUSE", "WIRE_MEMBER",
        "An integer page fails a local string schema before capability matching.")

    # Only an authenticated successor set resets the device watermark.
    seq = rows["d27-sbug004-dev-superseded-by-role-updates-device-head"]
    dev, role = seq["steps"][:2]
    payload = dev["statement"]["payload"]
    seed = {"issuer_name": payload["issuer"]["name"], "issuer_registration": payload["issuer"]["registration"],
            "scope_key": sv._statement_subject_scope_key(payload), "statement_kind": payload["statement_kind"],
            "seq": (1 << 53)-1, "signer_class": "device", "statement_id": rm._h32("old-device")}
    for label, step, epoch, when, deny in (
        ("device-same-set", dev, 1, 0, True),
        ("device-new-set", dev, 0, 0, False),
        ("role-stale", role, 1, 0, True),
        ("role-fresh", role, 1, -1, False),
    ):
        inp = {k: copy.deepcopy(v) for k, v in step.items() if k in (
            "chain", "statement", "owner_manifest", "device_proof", "trust_root_pin"
        )}
        inp["journal"] = {**seq["journal"], "statement_heads": [
            {**seed, "devices_set_head_seq": epoch, "not_before": payload["not_before"] + when}
        ]}
        add("d28-statement-" + label, ["SL-IDEN-005"], "statement", inp,
            "REFUSE" if deny else "ADMIT", "MANIFEST_ROLLBACK" if deny else None,
            "Compare owner issuance time or the authenticated devices set against a maximal device sequence.")

    # Clause byte and member limits hold even for text containing LF.
    for cid, text, reason in (("bad-member", "line\nline", "WIRE_MEMBER"),
                              ("size-first", "z"*65536 + "\n", "WIRE_SIZE")):
        obj = {"text": text, "unexpected": True}
        add("d28-clause-" + cid, ["SL-WIRE-013"], "raw_wire",
            {"allow_untyped": True, "raw_bytes_hex": sl.jcs_encode(obj, allow_lf_paths=sl.CLAUSE_LF_PATHS).hex()},
            "REFUSE", reason, "Check the untyped clause byte limit before validating strings and members.")

    # Even a signed binding must have a valid endpoint.
    for label, transport, endpoint in (("separator", "https-tls-spki", "https://example.org/a%2fb"),
                                        ("age-checksum", "age", "age1" + "q"*58)):
        obj = copy.deepcopy(rows["d15-transport-age-admit"]["statement"]["payload"])
        obj["subject"].update(transport=transport, endpoint=endpoint)
        if transport == "https-tls-spki":
            obj["subject"]["key_alg"] = "sha256-spki"
        signed = sl.sign_envelope(obj, [rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]])
        add("d28-endpoint-" + label, ["SL-IDEN-006"], "raw_wire", {"object": signed},
            "REFUSE", "WIRE_STRING", "Validate the transport endpoint before trusting a signed binding.")


def add2(cases, add):
    """Cover witness binding, fork continuity, durable retirement and redundant frame views."""
    import copy
    import build_draft11_suite as bd11
    import build_draft13_suite as bd13
    import seallink_ref as sl
    import seallink_verifier as sv

    by_id = {row["id"]: row["inputs"] for row in cases}
    keys = sorted([bd11._kp(f"d28-check7-{n}") for n in range(3)], key=lambda k: k["comp"])
    single = {"kind": "key", "pk": keys[0]["comp"]}
    multi = {"kind": "multisig", "m": 2, "pks": [k["comp"] for k in keys]}
    other_pk = bytes.fromhex(keys[1]["comp"])
    # All outer SPV commitments are rebuilt. Each case changes only the
    # name-input witness relative to the signed Check-7 positive controls.
    for defect, policy, transform in (
        ("wrong-key", single, lambda w: [w[0], other_pk]),
        ("extra-item", single, lambda w: [b""] + w),
        ("bad-signature", single, lambda w: [w[0][:-1] + b"\x81", w[1]]),
        ("undercount", multi, lambda w: w[:2] + w[-1:]),
        ("reversed", multi, lambda w: [w[0], w[2], w[1], w[3]]),
        ("nulldummy", multi, lambda w: [b"\x01"] + w[1:]),
        ("wrong-script", multi, lambda w: w[:-1] + [w[-1] + b"\x61"]),
    ):
        name = "id/d28-check7"
        proof, _ = bd11._build_synthetic_spv_proof(
            "d28-check7", policy, [k["sk"] for k in keys[:2]], name, "{}",
            op_kind="NAME_FIRSTUPDATE", witness_transform=transform,
        )
        add("d28-check7-" + defect, ["SL-ARTF-005", "SL-LDGR-007"], "tier2_name_history",
            {"expected_owner_policy": policy, "page": bd13._mk_t2_page(name, [proof]), "pinned_network": "regtest"},
            "REFUSE", "TICKET_PROOF_INVALID", f"Check 7 rejects {defect} despite an intact witness commitment.",
            module="artifact-notarization")

    # The trusted first header is on a different fork from the carried name cursor.
    fork = copy.deepcopy(by_id["d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit"])
    fork["expected_cursor"]["last_block_hash"] = bd11._h32("d28-other-fork")
    add("d28-tier2-continuation-splice", ["SL-ARTF-005"], "tier2_name_history", fork,
        "REFUSE", "TICKET_PROOF_INVALID", "A continuation must connect to the cursor block even with a trusted first header.",
        module="artifact-notarization")
    # Advancing the tip alone cannot unretire an evicted grant role.
    direct = copy.deepcopy(by_id["d10-l1-mempool-role-rotation-refuse"])
    direct["chain"]["names"]["id/alice"].pop("mempool_updates")
    grant = direct["bundle"]["grants"][0]
    issuer = grant["payload"]["issuer"]
    recent = direct["chain"]["blocks"][grant["payload"]["recent_block"]]
    journal = sv.FencedJournal(bd11._h32("d28-role-journal"), chain_scope=("main", grant["payload"]["genesis"]))
    subject = {"subject_kind": "role", "role": "grant", "name": issuer["name"],
               "registration": issuer["registration"], "policy_sha256": sv._policy_sha256(grant["signatures"]["policy"]),
               "retired_before_height": recent}
    journal.record_closure(subject, "NAME_ROLE_CHANGED", observed_at=direct["chain"]["now"] - 600,
                           observed_height=recent - 1)
    direct["journal"] = {"journal_id": journal.journal_id, "closures": journal.closures}
    add("d28-evicted-rotation-still-closed", ["SL-IDEN-004"], "invocation", direct,
        "REFUSE", "NAME_ROLE_CHANGED", "An evicted rotation remains binding until the role returns on chain.")
    # Matching indexed and anonymous views count once, including vout zero.
    frame = copy.deepcopy(by_id["d26m-s2-slnk-dedup-opreturns-and-outputs-admit"])
    for tx in frame["chain"]["txs"].values():
        for op in tx.get("opreturns", []):
            op.pop("vout", None)
    add("d28-unindexed-frame-view", ["SL-LDGR-001"], "invocation", frame, "ADMIT", None,
        "An unindexed OP_RETURN observation matches the same zero-valued indexed output once.", normalize_chain=False)


def add3(cases, add):
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl

    rows = {c["id"]: c["inputs"] for c in cases}
    def clone(cid):
        return copy.deepcopy(rows[cid])

    # The spend precedes capacity by one block even though promotion follows it.
    early = clone("d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous")
    chain = early["chain"]
    seal = early["origin_bundle"]["origin"]["payload"]["status_seal"]
    spend = chain["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
    anchor = chain["txs"][spend]
    anchor["confirmed_height"] = 749601
    anchor["block_hash"] = rm._h32("d28-cap-at-749601")
    chain["blocks"][anchor["block_hash"]] = 749601
    recovery = early["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_tx = chain["txs"][recovery["txid"]]["outputs"][str(recovery["vout"])]["spent_by_txid"]
    anchor["block_time"] = chain["txs"][rec_tx]["block_time"] + 1
    add("d28-recovery-before-capacity", ["SL-ORIG-011"], "origin_status", early,
        "REFUSE", "GUARDIAN_TRANSFER_PENDING",
        "A recovery confirmed one block before capacity remains a childhood recovery.", normalize_chain=False)

    # Reserved forward-only events on the candidate never retire the proposer.
    for index, label in ((1, "offer"), (2, "maturity")):
        inp = clone("d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit")
        chain = inp["chain"]
        upd = chain["names"]["id/alice-v2"]["updates"][index]
        frame = (b"\x6a\x05SLNK\x15\x20" + bytes.fromhex(rm._h32("d28-b2-" + label))).hex()
        upd["opreturn_hex"] = frame
        chain["txs"][upd["txid"]]["outputs"]["1"] = {"script_pubkey_hex": frame, "value_sat": 0}
        inp["expect_active_name"] = "id/alice-v1"
        inp["expect_rebind_outcome"] = "aborted_b2_invalid"
        add("d28-b2-forward-" + label, ["SL-ORIG-017"], "origin_status", inp,
            "ADMIT_AUTONOMOUS", None,
            "The forward-only candidate frame at " + label + " aborts B_2 and preserves B_1.", normalize_chain=False)

    # The active guardian rotated after the trigger but before emancipation.
    inp = clone("d14-b10-emancipation-majority-exact-time-boundary-admit")
    ch = inp["chain"]
    target = inp["origin_bundle"]["recovery_bindings"][-1]["owner_policy"]
    u = ch["names"]["id/child-em-b2"]["updates"][-1]
    u["owner_policy"] = target
    u["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", sl.compile_script_policy(target)[0], name=b"id/child-em-b2",
        value=sl.jcs_encode({"link": {"origin": inp["origin_bundle"]["name_binding"]["origin_id"]}})).hex()
    ch["txs"][u["txid"]]["outputs"][str(u["vout"])]["script_pubkey_hex"] = u["output_script_hex"]
    inp.pop("expect_active_name")
    add("d28-guardian-key-after-trigger", ["SL-ORIG-011"], "origin_status", inp, "REFUSE",
        "GUARDIAN_TRANSFER_PENDING", "A guardian key used before emancipation cannot become the autonomous policy.", normalize_chain=False)

    # Uncompressed legacy public keys have a different HASH160 at the same x.
    inp = clone("d26-fix09-fork1-p2pkh-collision-refuse")
    pk = bytes.fromhex(inp["origin_bundle"]["recovery_bindings"][0]["owner_policy"]["pk"])
    x, y = sl._lift_x(int.from_bytes(pk[1:], "big"))
    h20 = sl.hash160(b"\x04" + pk[1:] + y.to_bytes(32, "big"))
    upd = inp["chain"]["names"]["id/child-leo"]["updates"][-1]
    upd["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", b"\x76\xa9\x14" + h20 + b"\x88\xac", name=b"id/child-leo", value=b"{}").hex()
    add("d28-guardian-uncompressed-p2pkh", ["SL-ORIG-011"], "origin_status", inp, "REFUSE",
        "GUARDIAN_TRANSFER_PENDING", "Uncompressed P2PKH reuse blocks emancipation.", normalize_chain=False)

    # The committed childhood binding is the only opening of this unspent script.
    inp = clone("d14-b10-emancipation-majority-exact-time-boundary-admit")
    ob = inp["origin_bundle"]
    ch = inp["chain"]
    old, new = ob["recovery_bindings"]
    old["owner_policy"] = ob["name_binding"]["owner_policy"]
    new["supersedes_binding_id"] = sl.object_id(old)
    recovery = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]
    for binding in (old, new):
        spend_id = ch["txs"][recovery["txid"]]["outputs"][str(recovery["vout"])]["spent_by_txid"]
        tx = ch["txs"][spend_id]
        ret = next(o for o in tx["outputs"].values() if o["script_pubkey_hex"].startswith("6a"))
        ret["script_pubkey_hex"] = rm.encode_0c(binding).hex()
        recovery = {"txid": spend_id, "vout": binding["next_recovery_vout"]}
    updates = ch["names"][old["name"]]["updates"]
    for extra in updates[1:]:
        ch["txs"].pop(extra["txid"])
    del updates[1:]
    fu = updates[0]
    spk = sl.compile_script_policy(old["owner_policy"])[0]
    raw = bytes.fromhex(fu["output_script_hex"])
    fu["output_script_hex"] = (raw[:-22] + spk).hex()
    fu["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": spk.hex()}
    # The funding NAME_NEW commits to the same trailing policy as the
    # FIRSTUPDATE. Its witness spends that policy, independently of B_2 JSON.
    first_tx = ch["txs"][fu["txid"]]
    coin = first_tx["inputs"][0]
    prev = ch["txs"][coin["prev_txid"]]["outputs"][str(coin["prev_vout"])]
    prev["script_pubkey_hex"] = prev["script_pubkey_hex"][:-44] + spk.hex()
    funding = rm.make_policy_input(coin["prev_txid"], coin["prev_vout"], old["owner_policy"])
    funding["prevout_script_pubkey_hex"] = prev["script_pubkey_hex"]
    first_tx["inputs"][0] = funding
    out = first_tx["outputs"][str(fu["vout"])]
    out.pop("spent_by_txid")
    out["script_pubkey_hex"] = fu["output_script_hex"]
    add("d28-childhood-p2wsh-retained", ["SL-ORIG-011"], "origin_status", copy.deepcopy(inp),
        "ADMIT_AUTONOMOUS", None, "A retained childhood P2WSH binding reveals disjoint guardian keys.", normalize_chain=False)
    ob["recovery_bindings"] = [new]
    inp.pop("expect_active_name")
    add("d28-childhood-p2wsh-omitted", ["SL-ORIG-011"], "origin_status", inp,
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "Missing childhood P2WSH evidence blocks Path 2.", normalize_chain=False)


def add4(cases, add):
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {c["id"]: c["inputs"] for c in cases}
    def clone(cid):
        return copy.deepcopy(rows[cid])

    # The bound and chain tip checks are independent of signature validity.
    mod = rm._kp("d26m-s10-mod")
    for label, code in (("zero-bound", "WIRE_MEMBER"), ("future-tip", "CONTRACT_TERMS_MISMATCH")):
        inp = clone("d26m-s10-neutral-nb0-admit")
        vp = inp["verdict"]["payload"]
        if label == "zero-bound":
            inp["contract"]["window"]["not_before_height"] = 0
            vp["contract_id"] = sl.object_id(inp["contract"])
        else:
            vp["tip_height"] = inp["chain"]["tip_height"] + 1
        inp["verdict"] = sl.sign_envelope(vp, [mod["sk"]])
        add("d28-verdict-" + label, ["SL-CONT-006"], "verdict", inp, "REFUSE", code,
            "The moderated verdict fails the " + label + " check even with a valid signature.", normalize_chain=False)

    # A valid independent fee input proves neither party authored this anchor.
    inp = clone("d26-fix13-fork2-hformation-post-rot-admit")
    tx = inp["chain"]["txs"][inp["contract_anchor_txid"]]
    coin = tx["inputs"][0]
    unrelated = rm.make_policy_input(coin["prev_txid"], coin["prev_vout"],
                                     {"kind": "key", "pk": rm._kp("d28-unrelated")["comp"]})
    parent = inp["chain"]["txs"].get(coin["prev_txid"])
    if parent is not None:
        parent["outputs"][str(coin["prev_vout"])]["script_pubkey_hex"] = unrelated["prevout_script_pubkey_hex"]
    tx["inputs"][0] = unrelated
    add("d28-unrelated-contract-anchor", ["SL-CONT-003"], "verdict", inp, "REFUSE",
        "CHAIN_FRAME_INVALID", "An unrelated Profile W input cannot set the contract formation height.", normalize_chain=False)

    # A moderator cannot sign for the separately declared arbiter.
    inp = clone("d26m-s10-neutral-nb0-admit")
    contract = inp["contract"]
    arb = rm._kp("d28-arbiter-policy")
    contract["arbiter_signing_policy"] = {"m": 1, "pks": [arb["xonly"]]}
    contract["seal"]["script_policy"]["template"] = "arbiter_or_both"
    contract["seal"]["script_policy"]["keys"]["arbiter"] = rm._kp("d28-seal-arbiter")["comp"]
    seal = contract["seal"]
    inp["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["script_pubkey_hex"] = rm._spk_hex(seal["script_policy"])
    term = {"contract_id": sl.object_id(contract), "network": "main", "genesis": rm.GENESIS_MAIN,
            "issued_at": inp["chain"]["now"] - 30, "termination_branch": "arbiter",
            "type": "seallink-termination/1", "reason": "ruling"}
    for signer, label, verdict, code in ((arb, "arbiter", "ADMIT", None), (mod, "moderator", "REFUSE", "WIRE_SIGNATURE")):
        add("d28-termination-" + label, ["SL-CONT-005"], "termination",
            {"chain": copy.deepcopy(inp["chain"]), "contract": copy.deepcopy(contract),
             "termination": sl.sign_envelope(term, [signer["sk"]])}, verdict, code,
            "The explicit policy permits only the arbiter to sign the detached ruling.", normalize_chain=False)

    # The second slice sees an intervening notary appointment after seal funding.
    for overlap in (False, True):
        fx = rm._contract_fx()
        chain = fx["chain"]
        co = fx["bundle"]["contract"]
        co["moderation"] = {"moderator_kind": "agent", "moderator_key": mod["xonly"],
                            "rules_sha256": rm._h32("d28-rules")}
        co["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"],
                                         "registration": fx["_alice_reg"]}
        link = {"grant": fx["_keys"]["alice_gr"]["xonly"]}
        next_link = {**link, "notary": (mod if overlap else rm._kp("d28-other"))["xonly"]}
        chain["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": link},
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
            extra_updates=[{"confirmed_height": 749400, "txid": rm._h32("d28-new-notary"),
                            "value": {"link": next_link}}])
        assents = [sl.sign_envelope({**item["payload"], "target_id": sl.object_id(co)},
                                    [fx["_keys"][signer]["sk"]])
                   for item, signer in zip(fx["bundle"]["contract_assents"], ("alice_gr", "agent_req"))]
        data = {"chain": chain, "contract": co, "assents": assents, "anchor_height": 749505, "anchor_time": 1795219490}
        rm.attach_assent_anchors(chain, data, assents, anchor_height=749500, tag="d28-approval")
        add("d28-neutrality-at-assent-" + ("overlap" if overlap else "disjoint"), ["SL-CONT-003"],
            "contract_assents", data, "REFUSE" if overlap else "ADMIT", "WIRE_SIGNATURE" if overlap else None,
            "Role separation applies at assent as well as at the earlier seal funding height.")

    # Confirmed reinstatement supersedes lower-sequence provisional gossip across epochs.
    inp = clone("d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit")
    rec = inp["provisional_revocations"][0]["payload"]
    rec["log_id"] = rm._h32("d28-maturing-notary")
    inp["provisional_revocations"] = [sl.sign_envelope(rec, [rm._kp("d20-gk-role")["sk"]])]
    add("d28-newer-reinstatement-across-epochs", ["SL-ARTF-003"], "artifact_ticket", inp, "ADMIT", None,
        "An authenticated newer reinstatement for the exact notary and denial key supersedes provisional gossip.",
        module="artifact-notarization", normalize_chain=False)

    # A release signer remains authoritative across pending handover.
    inp = clone("d22-fix19-cons-site3-4-5-ticket-all-jumps-admit")
    release = inp["ticket"]["release"]["payload"]
    rec = {"denial_key": "rel:" + sl.object_id(release) + "|*", "genesis": release["genesis"],
           "issued_at": inp["chain"]["now"] - 1, "issuer": release["issuer"],
           "log_id": rm._h32("d28-maturing-release"), "network": "main", "reason_code": "halt",
           "role": "release", "state_seq": 1, "type": "seallink-log-revocation/1"}
    inp["provisional_revocations"] = [sl.sign_envelope(rec, [rm._kp("d22-tk-rel-role")["sk"]])]
    inp["expect_zero_writes"] = True
    add("d28-release-gossip-across-epochs", ["SL-ARTF-003"], "artifact_ticket", inp, "REFUSE", "ARTIFACT_POLICY_DENIED",
        "A trusted release issuer vetoes its exact release across epochs before any head is advanced.",
        module="artifact-notarization", normalize_chain=False)


def add4log(cases, add):
    """Cover log evidence across a role rotation, a break and a predecessor fork."""
    import copy
    import build_draft11_suite as bd11
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {r["id"]: r["inputs"] for r in cases}
    # Both revocable wire types reject anchors earlier than issuer registration.
    for source, runner in (("credential", "credential"), ("notary-act", "notary_act")):
        inp = copy.deepcopy(rows["d18-pos-revocable-" + source + "-admit"])
        chain = inp["chain"]
        for height, upd in enumerate(chain["names"]["id/d18-rev-issuer"]["updates"], start=749510):
            for tx in (upd, chain["txs"][upd["txid"]]):
                tx["confirmed_height"] = height
                tx.pop("block_hash", None)
                tx.pop("block_time", None)
        add("d28-" + source + "-anchor-before-registration", ["SL-CONT-008"], runner, inp,
            "REFUSE", "CRED_ANCHOR_MISSING", "A later issuer registration cannot authenticate an earlier anchor.")

    # Adjacent checkpoints determine introduction without a redundant batch proof.
    adjacent = copy.deepcopy(rows["d21-fix05-mode3-pre-hb-0x0b-convicting-admit"])
    adjacent["fraud"].pop("rec_b_inclusion")
    add("d28-adjacent-record-compromise", ["SL-CONT-013"], "log_fraud", adjacent, "ADMIT", None,
        "An applicable compromise predating the only possible transition establishes fraud.")

    # A proven inclusion height bounds the window but does not erase the earlier signing policy.
    queued = copy.deepcopy(rows["d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse"])
    proof = queued["fraud"]
    leaf = sl.log_entry_digest(0x03, sl.content_addr(proof["rec_b"]))
    root, paths = sl.build_log_batch_root([leaf])
    assert root == proof["cp_b"]["payload"]["batch_root"]
    proof["rec_b_inclusion"] = {"batch_proof": paths[leaf], "checkpoint": proof["cp_b"],
                                 "checkpoint_txid": proof["cp_b_txid"]}
    add("d28-proven-inclusion-queued-rotation", ["SL-CONT-013"], "log_fraud", queued,
        "REFUSE", "CHAIN_FRAME_INVALID", "Proven inclusion after routine rotation permits the original queued signer.")

    # The same signing interval applies to raw checkpoint bytes.
    eco = bd11._build_log_ecosystem("d28-queued")
    chain = eco["chain"]
    name, owner = eco["iss_name"], eco["iss_pol"]
    chain["names"][name] = sv.make_name_history(
        name, eco["iss_reg"], owner, {"link": {"notary": eco["iss_role"]["xonly"]}},
        first_height=749000, update_height=749100,
        extra_updates=[{"txid": bd11._h32("d28-rotate"), "confirmed_height": 749500,
                        "value": {"link": {"notary": bd11._kp("d28-next")["xonly"]}}}],
    )
    raw = {"cp_prev": eco["cp1_env"], "cp_prev_txid": eco["cp1_tx"],
           "cp_next_raw_hex": sl.jcs_encode(eco["cp2_env"]).hex(), "cp_next_txid": eco["cp2_tx"],
           "fraud_mode": "invalid_checkpoint_chain", "genesis": chain["genesis"],
           "genesis_seal_outpoint": eco["gen_op"], "log_id": eco["log_id"],
           "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
    add("d28-raw-successor-queued-rotation", ["SL-CONT-013"], "log_fraud",
        {"chain": chain, "fraud": raw, "journal": {"journal_id": bd11._h32("d28-raw-j")}, "expect_zero_writes": True},
        "REFUSE", "CHAIN_FRAME_INVALID", "A lawful queued raw checkpoint remains valid across a routine role rotation.")

    # A historical terminal below the durable sequence closes the selected log directly.
    src = rows["d19-mc5-lti-nonhead-jh-seq-mismatch-same-sid-refuse"]
    ctx = src["log_ctx"]
    add("d28-historical-terminal-below-head", ["SL-CONT-012"], "log_checkpoint",
        {"chain": src["chain"], "checkpoint": ctx["checkpoint"], "checkpoint_txid": ctx["checkpoint_txid"],
         "is_head": False, "journal": src["journal"], "expect_closure_written": True},
        "REFUSE", "LOG_COMPROMISED", "A lower terminal checkpoint contradicts a later head during historical verification.")


def add5(cases, add):
    """Exercise Wave 5 with signed grants and chain-consistent isolated changes."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl

    source = {case["id"]: case["inputs"] for case in cases}

    def clone(cid):
        return copy.deepcopy(source[cid])

    h = rm._h32
    genesis = rm.GENESIS_MAIN

    def anchor(chain, txid, grant):
        digest = sl.signing_digest({
            "genesis": genesis, "grant_content_addr": sl.content_addr(grant),
            "grant_id": sl.object_id(grant["payload"]), "type": "seallink-issuance/1",
        })
        tx = chain["txs"][txid]
        frame = sl.encode_opreturn(0x01, digest.hex()).hex()
        if "0" in tx["outputs"]:
            tx["outputs"]["0"]["script_pubkey_hex"] = frame
        else:
            tx["opreturn_hex"] = frame

    # Valid commitments isolate missing, duplicate and post-recovery settlements.
    identity = {"grant_id": h("d28-g"), "invocation_id": h("d28-i"), "recorded_at": 1800000000}
    reserve = ("reservation", {**identity, "action": "mail/list", "expires_at": 1800000010,
                               "nonce": h("d28-n"), "reservations": []})
    settle = ("settlement", {**identity, "outcome": "executed",
                             "receipt_sha256": h("d28-receipt"), "settlements": []})
    recovery = ("recovery", {"boundary_header_time": 1800007201, "boundary_height": 750000,
                             "fenced_at": 1800000000, "new_write_token": 2, "prev_write_token": 1})
    for label, sequence in (
        ("orphan", [settle]), ("duplicate", [reserve, settle, settle]),
        ("after-recovery", [reserve, recovery, settle]), ("pending", [reserve, settle]),
    ):
        jid = h("d28-journal-" + label)
        entries = []
        commitment = sl.journal_commit_init(jid, "main", genesis)
        for pos, (kind, body) in enumerate(sequence, 1):
            entry = {"journal_id": jid, "type": "seallink-journal-entry/1", "pos": pos,
                     "prev_commitment": commitment, "kind": kind, "body": body}
            entries.append(entry)
            commitment = sl.journal_commit_step(commitment, entry)
        ok = label == "pending"
        add("d28-settlement-" + label, ["SL-GRNT-014"], "replay_journal_tamper",
            {"journal_id": jid, "entries": entries, "witness_pos": len(entries) - 1,
             "witness_commitment": entries[-1]["prev_commitment"]},
            "ADMIT" if ok else "REFUSE", None if ok else "JOURNAL_LOST",
            f"D28-FORK-5: Pending settlement ({label}) requires one outstanding reservation even for empty lines.")

    # Both forms of boundary preserve a fresh iat, only a lost store exhausts quotas.
    for lost in (False, True):
        fx = rm._base_invocation_fixture()
        gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
        gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "resource": gp["capabilities"][0]["target"],
                                           "unit": "reads", "window": "term", "max": "5"}]
        rm._reanchor_grant(fx, gp)
        t = fx["chain"]["tip_median_time_past"]
        body = {"fenced_at": t - 7201, "new_write_token": 2, "prev_write_token": 1,
                "boundary_height": fx["chain"]["tip_height"], "boundary_header_time": t,
                "block_hash": fx["chain"]["tip_hash"], "prior_store_lost": lost}
        fx["journal"] = {"journal_id": h("d28-lost"), "initial_entries": [{"kind": "recovery", "body": body}]}
        add("d28-recovery-" + ("store-lost" if lost else "in-place"), ["SL-GRNT-014"], "invocation", fx,
            "REFUSE" if lost else "ADMIT", "QUOTA_EXCEEDED" if lost else None,
            f"D28-FORK-5: Pre-boundary quota-bearing grant with fresh invocation and prior_store_lost={str(lost).lower()}.")

    # No creation-age substitute for a confirmed spend.
    mig = clone("d26-fix16-fork8-migration-absent-utxo-confirmed-admit")
    seal = mig["export_bundle"]["fencing_statement"]["payload"]["subject"]["predecessor_grant_seals"][0]
    txs = mig["chain"]["txs"]
    out = txs[seal["txid"]]["outputs"][str(seal["vout"])]
    txs.pop(out.pop("spent_by_txid"))
    out["absent_from_utxo"] = True
    mig["expect_zero_writes"] = True
    add("d28-migration-bare-absence", ["SL-SERV-003"], "migration", mig, "REFUSE", "SERVICE_MIGRATION_INVALID",
        "D28-FORK-3: Bare UTXO absence cannot prove spent depth.", module="service-migration")

    # Closing an expired session requires no grant of new quotas.
    close = clone("d24-fix12-m10-session-close-after-expiry-plus3600-admit")
    closing = close["steps"][-1]
    cp = closing["session_open"]["payload"]
    cp.pop("quotas")
    closing["session_open"] = sl.sign_envelope(cp, [rm._base_invocation_fixture()["_keys"]["agent_req"]["sk"]])
    add("d28-close-without-quotas", ["SL-GRNT-013"], "session_lifecycle", close, "ADMIT", None,
        "D28-FORK-8: A fresh close command on an expired session may omit quotas.", module="bearer-sessions")

    # Module refusal occurs before state access even for a valid signed command.
    owner = clone("d20-fix22-own-host-session-terminate-admit")
    owner["journal"].pop("initial_entries")
    owner["expect_zero_writes"] = True
    add("d28-session-terminate-disabled", ["SL-IDEN-011"], "owner_command", owner, "REFUSE", "ACTION_UNSUPPORTED",
        "D28-FORK-8: Core does not enable session termination.")

    # Verify a Class 1 action cannot enter a session on a Class 2-only observation.
    tool = rm._delegation_fx()
    chain = tool["chain"]
    for field in ("tip_header_time", "tip_first_sight", "tip_median_time_past"):
        chain[field] = chain["now"] - 4000
    invocation = tool["invocation"]["payload"]
    opening = sl.sign_envelope({
        "type": "seallink-session-open/1", "op": "open", "executor": invocation["executor"],
        "network": "main", "genesis": genesis, "iat": chain["now"], "exp": chain["now"] + 300,
        "proof_path": invocation["proof_path"], "slot_binding": "slot-d28", "nonce": h("d28-risk"), "quotas": [],
    }, [tool["_keys"]["agent_req"]["sk"]])
    add("d28-session-open-risk-one", ["SL-GRNT-013"], "session_lifecycle",
        {"executor_cfg": tool["executor_cfg"], "journal": {"journal_id": h("d28-jrisk")},
         "steps": [{"kind": "session_open", "chain": chain, "bundle": tool["bundle"], "session_open": opening,
                    "label": "class-one", "want_verdict": "REFUSE", "want_refusal": "CHAIN_TIP_STALE", "expect_zero_writes": True}]},
        "ADMIT", None, "D28-FORK-8: A 4000-second-old observation refuses Class 1 agent/tool at open.", module="bearer-sessions")

    # A predicate mismatch takes precedence over missing required notary evidence.
    bs = clone("d26m-s7-bs-req-notary-missing-refuse")
    bs["arguments"]["tool_name"] = "lint"
    bs["expect_zero_writes"] = True
    add("d28-bearer-where-before-notary", ["SL-GRNT-013"], "bearer_session", bs, "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "D28-FORK-8: A denied tool never reaches the notary or changes the journal.", module="bearer-sessions")

    # Admission and metering use the authenticated Phase 2 grant.
    pii = clone("d26m-s7-fed-p2-valid-admit")
    gid = sl.object_id(pii["grant"]["payload"])
    pii["journal"]["quotas_used"] = [{"scope": f"own:{gid}", "quota_key": ["seallink/count", "mail/read", "count", "term"],
                                      "bucket_id": "term", "used": 5}]
    pii["expect_zero_writes"] = True
    add("d28-pii-quota-exhausted", ["SL-SERV-004"], "federation", pii, "REFUSE", "QUOTA_EXCEEDED",
        "D28-FORK-9: Exhaustion leaves the fresh level-2 approval nonce unused.", module="federated-screening")

    for label in ("non-disclosure", "unmeasured"):
        fed = clone("d26m-s7-fed-p2-valid-admit")
        gp = fed["grant"]["payload"]
        cap = gp["capabilities"][0]
        if label == "non-disclosure":
            cap.pop("where")
            cap.update(action="agent/brief", target="station:id/alice:agent")
            cap["quotas"][0].update(resource=cap["target"], unit="starts")
        else:
            cap["quotas"][0].update(kind="seallink/bytes", unit="bytes")
            fed["peer_ctx"] = {"phase": "screening", "peer_id": "id/peer-b", "issuance_txid": fed["peer_ctx"]["issuance_txid"]}
        fed["grant"] = sl.sign_envelope(gp, [rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]])
        anchor(fed["chain"], fed["peer_ctx"]["issuance_txid"], fed["grant"])
        if label == "non-disclosure":
            command = fed["peer_ctx"]["approval_command"]["payload"]
            command["arguments"]["grant_id"] = sl.object_id(gp)
            fed["peer_ctx"]["approval_command"] = sl.sign_envelope(command, [rm._kp("d26m-fedp2-dev-ok")["sk"]])
        fed["expect_zero_writes"] = True
        add("d28-federation-" + label, ["SL-SERV-004"], "federation", fed, "REFUSE", "FEDERATION_POLICY_DENIED",
            f"D28-FORK-9: Refuse {label} capability before durable state changes.", module="federated-screening")

    # The same valid assignment is reached within the budget for two common
    # candidates and beyond the canonical 4096-state bound for three.
    for width in (2, 3):
        fx = rm._delegation_fx()
        root, child = [copy.deepcopy(g["payload"]) for g in fx["bundle"]["grants"]]
        base = root["capabilities"][0]
        q = base["quotas"][0]
        names = ["pytest"] + [f"test{i}" for i in range(1, 8)]

        def capability(limit, where=None):
            cap = {**base, "quotas": [{**q, "max": str(limit)}]}
            if where:
                cap["where"] = {"tool_name": where}
            return cap

        root["capabilities"] = (
            [capability(35 + i) for i in range(width)]
            + [capability(40 + i, {"in": names[1:]}) for i in range(2)]
            + [capability(72, {"eq": names[0]})]
        )
        delegate = root["delegate"]
        delegate["groups"][0]["template"]["capabilities"] = [
            capability(i + 1, {"eq": name}) for i, name in enumerate(names)
        ]
        delegate["pools"] = [{**q, "max": "72"}]
        child["capabilities"][0]["quotas"][0]["max"] = "1"
        child["parent"]["grant_id"] = sl.object_id(root)
        grants = [sl.sign_envelope(root, [fx["_keys"]["alice_gr"]["sk"]]), sl.sign_envelope(child, [fx["_del_k"]["sk"]])]
        fx["bundle"]["grants"] = grants
        ip = fx["invocation"]["payload"]
        for pe, grant in zip(ip["proof_path"], grants):
            pe["grant_id"] = sl.object_id(grant["payload"])
            anchor(fx["chain"], pe["issuance_txid"], grant)
        fx["invocation"] = sl.sign_envelope(ip, [fx["_keys"]["agent_req"]["sk"]])
        add(f"d28-r85-budget-{width}", ["SL-GRNT-010"], "invocation", fx,
            "ADMIT" if width == 2 else "REFUSE", None if width == 2 else "GRANT_CHILD_WIDER",
            f"D28-FORK-6: Eight canonical classes and {width} common parent candidates exercise the exact expansion limit.")


def add_log_controls(cases, add):
    import copy
    import build_draft22_suite as bd22
    import build_refusal_matrix as rm
    import seallink_ref as sl

    # A cached sequence and state cannot establish that the current outpoint descends from genesis.
    eco = bd22._mk_4cp_log("d28-spine", "notary", None)
    chain = copy.deepcopy(eco["chain"])
    tx1, tx2, tx3, tx4 = eco["cp_txs"]
    for txid in (tx3, tx4):
        chain["txs"].pop(txid)
    chain["txs"][tx2]["outputs"]["1"].pop("spent_by_txid", None)
    rm.normalize_chain_fixture(chain)
    head = copy.deepcopy(eco["lh_cp2"])
    seed = {"journal_id": rm._h32("d28-head"), "initial_entries": [{"kind": "log-head", "body": head}]}
    inputs = {"checkpoint": eco["cps"][1], "checkpoint_txid": tx2, "chain": chain, "journal": seed}
    add("d28-active-head", ["SL-CONT-012"], "log_checkpoint", copy.deepcopy(inputs), "ADMIT", None,
        "An exact active anchor and an unchanged state can use the persisted head.")
    # Reissue the same state on a new branch with a payment output in place of its 0x14 parent.
    switched = copy.deepcopy(inputs)
    alt = switched["chain"]
    tx2_new = rm._h32("d28-remine")
    alt["txs"][tx2_new] = alt["txs"].pop(tx2)
    switched["checkpoint_txid"] = tx2_new
    tx1_new = rm._h32("d28-payment")
    alt["txs"][tx1_new] = alt["txs"].pop(tx1)
    for tx in alt["txs"].values():
        for out in tx.get("outputs", {}).values():
            if out.get("spent_by_txid") == tx1:
                out["spent_by_txid"] = tx1_new
        for vin in tx.get("inputs", []):
            if vin.get("prev_txid") == tx1:
                vin["prev_txid"] = tx1_new
    payload = switched["checkpoint"]["payload"]
    payload["prev_log_outpoint"]["txid"] = tx1_new
    switched["checkpoint"] = sl.sign_envelope(payload, [eco["iss_role"]["sk"]])
    alt["txs"][tx2_new]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(
        0x14, sl.content_addr(switched["checkpoint"])
    ).hex()
    alt["txs"][tx2_new].pop("opreturn_hex", None)
    tx1 = tx1_new
    alt["txs"][tx1]["outputs"]["1"]["spent_by_txid"] = tx2_new
    alt["txs"][tx1]["outputs"]["0"] = {"script_pubkey_hex": alt["txs"][tx1]["outputs"]["1"]["script_pubkey_hex"], "value_sat": 5000}
    alt["txs"][tx1].pop("opreturn_hex", None)
    add("d28-same-state-off-spine", ["SL-CONT-012"], "log_checkpoint", switched, "REFUSE", "CHAIN_FRAME_INVALID",
        "A different checkpoint transaction must revalidate ancestry even at the same state and sequence.")
    # An explicitly empty indexed view cannot be filled in by the shorthand.
    empty = copy.deepcopy(inputs)
    empty.pop("journal")
    tx = empty["chain"]["txs"][tx2]
    tx["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(eco["cps"][1])).hex()
    tx["outputs"] = {}
    add("d28-empty-outputs", ["SL-CONT-012"], "log_checkpoint", empty, "REFUSE", "CRED_ANCHOR_MISSING",
        "An empty output map cannot carry an authenticated checkpoint.", normalize_chain=False, allow_malformed_chain=True)
