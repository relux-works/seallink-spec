"""Recovery, roster and contract transitions at their confirmation boundaries."""

import copy

import build_draft11_suite as bd11
import build_draft24_suite as bd24
import build_draft27_suite as bd27
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def add_origins_cases(cases, add):
    add_origin(cases, add)
    add_origin_edges(cases, add)
    add_origin_slots(cases, add)
    add_origin_issuance(cases, add)
    add_origin_order(cases, add)
    add_origin_lookup(cases, add)
    add_origin_exits(cases, add)
    add_origin_prefix(cases, add)


def add_origin(cases, add):
    """Cover seal evidence, recovery boundaries, rebind timing and contractual authority."""
    rows = {r["id"]: r["inputs"] for r in cases}
    _origin_seal_evidence(rows, add)
    _origin_recovery_targets(rows, add)
    _origin_rebind_timing(rows, add)
    _contract_assent_evidence(rows, add)
    _contract_verdict_history(rows, add)
    _contract_termination_authority(rows, add)


def _origin_seal_evidence(rows, add):
    """Separate an incomplete spine from a non-Profile-W historical seal."""

    # These are standard SIGHASH_ALL|ANYONECANPAY spends, outside Witness Profile W.
    def restrict_input(tx):
        witness = tx["inputs"][0]["witness"]
        index = 1 if witness[0] == "" else 0
        assert witness[index].endswith("01")
        witness[index] = witness[index][:-2] + "81"

    for label in ("binding", "status"):
        inp = copy.deepcopy(rows["d10-m8-historical-existence-exact-eval-height-seals-admit"])
        seal = inp["origin_bundle"]["origin"]["payload"][label + "_seal"]
        restrict_input(inp["chain"]["txs"][seal["txid"]])
        add("d28-historical-" + label + "-funding", ["SL-ORIG-001", "SL-LDGR-005"], "origin_status",
            inp, "REFUSE", "CHAIN_TX_CONSTRUCTION",
            "The historical " + label + " seal must have a Profile W funding transaction.", normalize_chain=False)

    # The same two reported seal spends are valid in the source rows. Unknown,
    # non-current and non-Profile-W observations have distinct evidence defects.
    for label, src, path in (
        ("recovery", "d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous", ("name_recovery", "recovery_seal")),
        ("roster", "d7-bnd-roster-spend-depth-eq-2-admit", ("guardian_policy", "roster_seal")),
    ):
        for defect in ("funding-sighash", "spender-missing", "spender-unconfirmed"):
            inp = copy.deepcopy(rows[src])
            op = inp["origin_bundle"]["origin"]["payload"]
            seal = op[path[0]][path[1]]
            txs = inp["chain"]["txs"]
            funding = txs[seal["txid"]]
            spend = funding["outputs"][str(seal["vout"])]["spent_by_txid"]
            if defect == "funding-sighash":
                restrict_input(funding)
                note = "The funding transaction does not commit to every input."
            elif defect == "spender-missing":
                txs.pop(spend)
                note = "The spender is identified but its transaction is unavailable."
            else:
                for key in ("confirmed_height", "block_hash", "block_time"):
                    txs[spend].pop(key, None)
                note = "The node cannot confirm the spender or place it in the mempool."
            add("d28-" + label + "-" + defect, ["SL-ORIG-014" if label == "recovery" else "SL-ORIG-015"],
                "origin_status", inp, "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
                "The " + label + " spine is incomplete. " + note, normalize_chain=False)

    # Invalid authorization on the actual status or roster transition must
    # not be mistaken for an intact, unspent seal or a promoted successor.
    for label, source in (
        ("capacity", "d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous"),
        ("revision", "d7-bnd-roster-spend-depth-eq-2-admit"),
    ):
        inp = copy.deepcopy(rows[source])
        op = inp["origin_bundle"]["origin"]["payload"]
        seal = op["status_seal"] if label == "capacity" else op["guardian_policy"]["roster_seal"]
        txs = inp["chain"]["txs"]
        spend = txs[seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
        restrict_input(txs[spend])
        add("d28-" + label + "-spend-sighash", ["SL-ORIG-011" if label == "capacity" else "SL-ORIG-015"],
            "origin_status", inp, "REFUSE", "CHAIN_TX_CONSTRUCTION" if label == "capacity" else "ORIGIN_STATUS_INCOMPLETE",
            "A " + label + " transition must bind every input to the signed transaction.", normalize_chain=False)


def _origin_recovery_targets(rows, add):
    """Compare the same custody and origin changes on either side of promotion."""

    source = rows["d14-b10-0x0c-candidate-firstupdate-exact-hr-admit"]
    op = source["origin_bundle"]["origin"]["payload"]["name_recovery"]
    txs = source["chain"]["txs"]
    initial = op["recovery_seal"]
    spend_id = txs[initial["txid"]]["outputs"][str(initial["vout"])]["spent_by_txid"]
    maturity = txs[spend_id]["confirmed_height"] + op["delay_blocks"]
    name = source["expect_active_name"]
    prior_name = source["origin_bundle"]["name_binding"]["name"]

    # A bad update at maturity aborts recovery. The same later defect
    # invalidates the successor without restoring the superseded binding.
    for event in ("foreign-origin", "custody-break"):
        for offset in (0, 1):
            inp = copy.deepcopy(source)
            updates = inp["chain"]["names"][name]["updates"]
            prior = updates[-1]
            rotated = {"kind": "key", "pk": rm._kp("d28-rec-owner")["comp"]}
            value = {"link": {"origin": rm._h32("foreign-origin")}} if event == "foreign-origin" else {}
            update = bd24._name_upd(
                name, rotated if event == "custody-break" else prior["owner_policy"], value,
                txid=rm._h32("d28-rec-" + event), height=maturity + offset, prev_txid=prior["txid"],
                prev_vout=prior["vout"], prev_pol=prior["owner_policy"], sighash=[2 if event == "custody-break" else 1],
            )
            updates.append(update)
            if offset == 0:
                inp.update(expect_active_name=prior_name, expect_recovery_outcome="aborted_rec_invalid")
            add("d28-recovery-" + event + ("-after" if offset else "-at-maturity"),
                ["SL-ORIG-014", "SL-LDGR-007"], "origin_status", inp,
                "REFUSE" if offset else "ADMIT_AUTONOMOUS", "ORIGIN_BINDING_INVALID" if offset else None,
                "The " + event + (" invalidates the already promoted binding." if offset else " preserves the predecessor at maturity."))

    # A known transaction first seen at exactly h_rec is not evidence that
    # its registration was late. Lack of the name index remains indeterminate.
    inp = copy.deepcopy(source)
    inp["chain"]["names"].pop(name)
    add("d28-recovery-exact-height-unindexed", ["SL-ORIG-014"], "origin_status", inp,
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "An on-time FIRSTUPDATE still requires its missing registration history.",
        normalize_chain=False)

    # The record commitment alone does not establish a different registration.
    inp = copy.deepcopy(source)
    binding = inp["origin_bundle"]["recovery_bindings"][0]
    binding["registration"] = {"txid": rm._h32("d28-other-registration"), "vout": 0}
    out = next(v for v in inp["chain"]["txs"][spend_id]["outputs"].values() if v["script_pubkey_hex"].startswith("6a"))
    reg = source["chain"]["names"][name]["registration"]
    out["script_pubkey_hex"] = sl.encode_opreturn(0x0c, sl.object_id(binding), reg_txid_hex=reg["txid"], reg_vout=reg["vout"]).hex()
    add("d28-recovery-preimage-registration", ["SL-ORIG-014"], "origin_status", inp,
        "REFUSE", "ORIGIN_BINDING_INVALID", "The final binding must name the same registration as the recovery frame.",
        normalize_chain=False)


def _origin_rebind_timing(rows, add):
    """Distinguish when an offer, activation and cancellation can affect a registration."""

    # Activation follows maturity by 16 blocks. Its own depth controls admission.
    for depth in (41, 42):
        inp = copy.deepcopy(rows["d11-0x13-voluntary-rebind-rotated-eff-pol-1-admit"])
        inp["operator_min_depth"] = depth
        add("d28-delayed-activation-depth-" + str(depth), ["SL-ORIG-017", "SL-LDGR-015"],
            "origin_status", inp, "ADMIT_AUTONOMOUS" if depth == 41 else "REFUSE",
            None if depth == 41 else "CHAIN_DEPTH_INSUFFICIENT",
            "The confirmed Step 3 has exactly 41 confirmations even though rebind maturity is deeper.", normalize_chain=False)

    # A successor with no remaining block for activation cannot retire B_1.
    inp = bd11._build_autonomous_origin_rebind_fixture(
        "d28-last-block", recovery_mode="none", h_offer=749500, h_13=750499,
        delay_blocks=35000, h_act=None, tip_h=785600)
    inp.update(expect_active_name="id/alice-v1", expect_rebind_outcome="aborted_b2_invalid")
    add("d28-rebind-last-usable-block", ["SL-ORIG-017"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
        "An offer last refreshed exactly 35,999 blocks before maturity cannot complete the rebind.")

    # A missing history prefix could hide an earlier veto. A known candidate
    # defect and missing evidence lead to different outcomes.
    for defect in ("truncated", "unresolved"):
        inp = bd11._build_autonomous_origin_rebind_fixture("d28-gap", recovery_mode="none", h_act=None)
        rec = inp["chain"]["names"]["id/alice-v2"]
        if defect == "truncated":
            rec.update(history_truncated=True, first_error_height=749743)
        else:
            prev = rec["updates"][-1]
            u = bd27._name_upd("id/alice-v2", inp["_b2_pol"], {}, txid=rm._h32("unknown-spk-update"),
                               height=749743, prev_txid=prev["txid"], prev_pol=prev["owner_policy"])
            u["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": rm._spk_hex(inp["_b2_pol"])}
            rec["updates"].append(u)
        add("d28-rebind-window-" + defect, ["SL-ORIG-017"], "origin_status", inp,
            "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "Missing authority evidence on the last veto block prevents a final decision.")

    # The proposer prefix ends just before maturity. A renewal one block
    # earlier puts four entries inside a three-entry limit. Its malformed
    # frame lies outside the indexed prefix, so the budget decides.
    for h in (749743, 749744):
        inp = bd11._build_autonomous_origin_rebind_fixture("d28-prefix", recovery_mode="none", h_act=749745)
        upd = inp["chain"]["names"]["id/alice-v1"]["updates"]
        prev = upd[-1]
        upd.append(bd27._name_upd("id/alice-v1", prev["owner_policy"], {}, txid=rm._h32("prefix-renewal"),
                                  height=h, prev_txid=prev["txid"], prev_vout=prev["vout"], prev_pol=prev["owner_policy"],
                                  opreturn_hex="6a05534c4e4b100100" if h == 749743 else None))
        inp.update(max_history_steps=3, expect_active_name="id/alice-v2")
        add("d28-rebind-proposer-cutoff-" + str(h), ["SL-ORIG-017"], "origin_status", inp,
            "ADMIT_AUTONOMOUS" if h == 749744 else "REFUSE", None if h == 749744 else "ORIGIN_STATUS_INCOMPLETE",
            "The proposing registration must fit the history budget through the last veto block.")

    # Cancellation restores the predecessor only. A presenter cannot assert
    # the cancelled binding in that same view.
    inp = copy.deepcopy(rows["d11-0x13-phase4b-same-block-0x10-cancel-on-b1-admit"])
    inp["assert_binding_id"] = sl.object_id(inp["origin_bundle"]["voluntary_rebind_bindings"][0])
    add("d28-cancelled-binding-assertion", ["SL-ORIG-017"], "origin_status", inp,
        "REFUSE", "RECOVERY_FORBIDDEN", "The explicitly asserted binding was cancelled in its proposal block.",
        normalize_chain=False)


def _contract_assent_evidence(rows, add):
    """Check that the 0x07 evidence and the claimed assent time agree."""

    source = rows["d28-neutrality-at-assent-disjoint"]
    inp = {k: copy.deepcopy(source[k]) for k in ("chain", "contract", "anchor_height", "anchor_time")}
    inp["assent"] = copy.deepcopy(source["assents"][0])
    pid = inp["assent"]["payload"]["party_id"]
    inp["assent_anchor_txid"] = source["assent_anchors"][pid]["txid"]
    anchor = rm._h32("d28-party-funding-anchor")
    inp["contract_anchor_txid"] = anchor
    party = rm._contract_fx()["_keys"]["alice_gr"]
    coin = rm.make_policy_input(rm._h32("d28-party-input"), 0, {"kind": "key", "pk": party["comp"]})
    tx = {"confirmed_height": inp["anchor_height"], "block_time": inp["anchor_time"], "inputs": [coin],
          "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x07, sl.object_id(inp["contract"])).hex(), "value_sat": 0}}}
    inp["chain"]["txs"][anchor] = tx
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, strip_bare_opreturn=True)
    inp["anchor_time"] = tx["block_time"]
    for variant, cause in (("matching", None), ("wrong-time", "CHAIN_FRAME_INVALID"),
                           ("partial-sighash", "CHAIN_FRAME_INVALID"), ("different-signers", "CHAIN_FRAME_INVALID"),
                           ("offline", "CHAIN_UNHEALTHY"),
                           ("missing-registration", "NAME_NOT_FOUND")):
        case = copy.deepcopy(inp)
        if variant == "wrong-time":
            case["anchor_time"] += 1
        elif variant == "partial-sighash":
            stack = case["chain"]["txs"][anchor]["inputs"][0]["witness"]
            stack[0] = stack[0][:-2] + "81"
        elif variant == "different-signers":
            # A matching threshold alone is insufficient if an unrelated
            # second key could authorize the same funding input.
            policy = {"kind": "multisig", "m": 1,
                      "pks": sorted([party["comp"], rm._kp("unrelated-funder")["comp"]])}
            spend = case["chain"]["txs"][anchor]
            prev = spend["inputs"][0]
            replacement = rm.make_policy_input(prev["prev_txid"], prev["prev_vout"], policy)
            funding = case["chain"]["txs"].get(prev["prev_txid"])
            if funding is not None:
                funding["outputs"][str(prev["prev_vout"])]["script_pubkey_hex"] = replacement["prevout_script_pubkey_hex"]
            spend["inputs"][0] = replacement
        elif variant == "offline":
            case["chain"]["node_reachable"] = False
        elif variant == "missing-registration":
            case["chain"]["names"].pop("id/alice")
        add("d28-assent-evidence-" + variant, ["SL-CONT-003"], "assent", case,
            "REFUSE" if cause else "ADMIT", cause,
            "The named assent requires a party-funded commitment, its exact block time and the authenticated name history.",
            normalize_chain=False)

    # The envelope still authenticates, but its genesis differs from the contract.
    foreign = copy.deepcopy(source)
    envelope = foreign["assents"][0]
    foreign["assents"][0] = sl.sign_envelope({**envelope["payload"], "genesis": rm._h32("other-genesis")}, [party["sk"]])
    atx = foreign["chain"]["txs"][foreign["assent_anchors"][pid]["txid"]]
    atx["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, sl.content_addr(foreign["assents"][0])).hex()
    add("d28-contract-assent-other-genesis", ["SL-CONT-003"], "contract_assents", foreign,
        "REFUSE", "CHAIN_MISMATCH", "Aggregate verification preserves a chain mismatch in a signed party assent.",
        normalize_chain=False)

    # Aggregation preserves an unavailable journal and an unhealthy chain
    # instead of reporting either one as a missing signature.
    for variant, cause in (("fenced", "JOURNAL_FENCED"), ("offline", "CHAIN_UNHEALTHY")):
        case = copy.deepcopy(source)
        if variant == "fenced":
            case["journal"] = {"journal_id": rm._h32("d28-assent-journal"), "write_token_active": False}
        else:
            case["chain"]["txindex"] = False
        add("d28-contract-assents-" + variant, ["SL-CONT-003"], "contract_assents", case,
            "REFUSE", cause, "All assents are present but the verifier lacks a usable journal or chain view.",
            normalize_chain=False)


def _contract_verdict_history(rows, add):
    """Require a monotone signed verdict chain and disjoint current party keys."""

    base = rows["d26m-s10-neutral-nb0-admit"]
    moderator = rm._kp("d26m-s10-mod")
    # Equal tip heights are allowed. A skipped ordinal and a predecessor
    # attributed to another signer each fail independently.
    for variant, cause in (("same-tip", None), ("skipped", "CONTRACT_TERMS_MISMATCH"),
                           ("wrong-policy", "WIRE_SIGNATURE"), ("bad-signature", "WIRE_SIGNATURE")):
        inp = copy.deepcopy(base)
        prev = inp["verdict"]
        vp = prev["payload"]
        if variant == "wrong-policy":
            prev = sl.sign_envelope(vp, [rm._kp("d28-independent-issuer")["sk"]])
        elif variant == "bad-signature":
            prev["signatures"]["sigs"][0]["sig"] = "00" * 64
        next_vp = {**vp, "ordinal": 3 if variant == "skipped" else 2, "prev_verdict_id": sl.object_id(vp)}
        inp.update(prev_verdict=prev, verdict=sl.sign_envelope(next_vp, [moderator["sk"]]))
        add("d28-previous-verdict-" + variant, ["SL-CONT-006"], "verdict", inp,
            "REFUSE" if cause else "ADMIT", cause,
            "A successor verdict requires the immediately preceding ordinal and an authentic moderator signature.",
            normalize_chain=False)

    # A seal-less contract can use its committed lower bound at the observed
    # tip. A future formation height cannot be evaluated against today's names.
    for offset in (0, 1):
        inp = copy.deepcopy(base)
        co = inp["contract"]
        co.pop("seal")
        tip = inp["chain"]["tip_height"]
        co["window"] = {"not_before_height": tip + offset}
        vp = {**inp["verdict"]["payload"], "contract_id": sl.object_id(co), "tip_height": tip}
        inp["verdict"] = sl.sign_envelope(vp, [moderator["sk"]])
        add("d28-formation-" + ("beyond-tip" if offset else "at-tip"), ["SL-CONT-006"], "verdict", inp,
            "REFUSE" if offset else "ADMIT", "CHAIN_FRAME_INVALID" if offset else None,
            "The observed tip is inclusive for both the lower bound and verdict height.", normalize_chain=False)

    # Resolve the current owner even when the pinned owner had no overlap.
    fx = rm._contract_fx()
    co = copy.deepcopy(base["contract"])
    co["parties"][0]["name_pin"] = {"name": "id/alice", "registration": fx["_alice_reg"],
                                     "owner_policy": fx["_alice_owner_pol"]}
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {}, first_height=748000, update_height=748100,
        firstupdate_self_funded=True, extra_updates=[
            {"txid": rm._h32("d28-neutral-transfer"), "confirmed_height": 748700, "value": {},
             "owner_policy": {"kind": "key", "pk": moderator["comp"]}},
            {"txid": rm._h32("d28-neutral-renewal"), "confirmed_height": 748900, "value": {}},
        ])
    vp = {**base["verdict"]["payload"], "contract_id": sl.object_id(co)}
    add("d28-moderator-current-owner", ["SL-CONT-006"], "verdict",
        {"contract": co, "chain": fx["chain"], "verdict": sl.sign_envelope(vp, [moderator["sk"]])},
        "REFUSE", "WIRE_SIGNATURE", "A moderator who acquired the party registration before seal funding is not independent.")


def _contract_termination_authority(rows, add):
    """Separate an unavailable ward history, retired slot and terminal subject."""

    source = rows["d13-m10-termination-by-ward-with-guardian-approvals-admit"]
    oid = source["termination"]["payload"]["guardian_context"]["origin_id"]
    for variant, cause in (("missing-origin", "ORIGIN_UNVERIFIED"), ("ended", "SUBJECT_ENDED"),
                           ("halted", "GUARDIAN_INACTIVE"), ("fenced", "JOURNAL_FENCED"),
                           ("offline", "CHAIN_UNHEALTHY")):
        inp = copy.deepcopy(source)
        journal = {"journal_id": rm._h32("d28-termination-" + variant)}
        inp["journal"] = journal
        inp["expect_zero_writes"] = True
        if variant == "missing-origin":
            inp.pop("origin_bundle")
        elif variant == "ended":
            subject = {"subject_kind": "origin", "subject_id": oid}
            journal["closures"] = {"origin:" + oid: {"cause": cause, "subject": subject}}
        elif variant == "halted":
            txs = inp["chain"]["txs"]
            # A returning verifier has already observed both the clean
            # predecessor spend and the pending halt on the successor.
            journal["closures"] = {}
            for action in ("12", "0e"):
                txid = next(k for k, tx in txs.items() if any(
                    o["script_pubkey_hex"].startswith("6a05534c4e4b" + action) for o in tx["outputs"].values()))
                subject = {"subject_kind": "guardian_slot", "origin_id": oid, "outpoint": {"txid": txid, "vout": 0}}
                spend_id = txs[txid]["outputs"]["0"].get("spent_by_txid")
                observed = txs[spend_id]["confirmed_height"] if spend_id else inp["chain"]["tip_height"] + 1
                journal["closures"]["guardian_slot:" + oid + ":" + txid + ":0"] = {
                    "cause": "SEAL_SPENT", "subject": subject, "observed_height": observed}
        elif variant == "fenced":
            journal["write_token_active"] = False
        else:
            inp["chain"]["node_reachable"] = False
        add("d28-ward-termination-" + variant, ["SL-CONT-005", "SL-ORIG-006"], "termination", inp,
            "REFUSE", cause, "A ward termination cannot proceed with " + variant + " authority evidence.",
            normalize_chain=False)


def add_origin_edges(cases, add):
    """Check exact guardian handover cutoffs and independent evidence of an incomplete recovery."""

    rows = {r["id"]: r["inputs"] for r in cases}

    # Without the subject's first self-update an on-time recovery is
    # pending. A recovery before the trigger cannot use that path.
    for trigger, delta in (("majority", 0), ("capacity", 0), ("capacity", 1)):
        source = ("d26-fix09-fork1-path2-p2wsh-exempt-admit" if trigger == "majority"
                  else "d26-fix09-fork1-cap-pre-hbind-p2wsh-path2-admit")
        inp = copy.deepcopy(rows[source])
        ob = inp["origin_bundle"]
        op = ob["origin"]["payload"]
        chain = inp["chain"]
        txs = chain["txs"]
        target = ob["recovery_bindings"][0]["name"]
        history = chain["names"][target]["updates"]
        removed = history.pop()
        txs.pop(removed["txid"])
        txs[history[0]["txid"]]["outputs"][str(history[0]["vout"])].pop("spent_by_txid")
        if trigger == "capacity":
            seal = op["status_seal"]
            cap_tx = txs[txs[seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]]
            recovery = op["name_recovery"]["recovery_seal"]
            rec_tx = txs[txs[recovery["txid"]]["outputs"][str(recovery["vout"])]["spent_by_txid"]]
            cap_tx["confirmed_height"] = rec_tx["confirmed_height"] + delta
            cap_tx["block_time"] = rec_tx["block_time"] + delta
            cap_tx["block_hash"] = rec_tx["block_hash"] if not delta else rm._h32("capacity-after-recovery")
            chain["blocks"][cap_tx["block_hash"]] = cap_tx["confirmed_height"]
        add("d28-missing-self-update-" + trigger + ("-late" if delta else "-exact"),
            ["SL-ORIG-011"], "origin_status", inp, "REFUSE",
            "ORIGIN_STATUS_INCOMPLETE" if delta else "GUARDIAN_TRANSFER_PENDING",
            "An unopened predecessor P2WSH can be bypassed only by an eligible recovery. The subject still owes a self-update.",
            normalize_chain=False)

    # The last guardian-controlled policy at the promotion height still
    # counts. The superseded name has no control one block later.
    for h in (749764, 749765):
        inp = copy.deepcopy(rows["d28-guardian-key-after-trigger"])
        chain = inp["chain"]
        upd = chain["names"]["id/child-em-b2"]["updates"][-1]
        height_source = next(tx for tx in chain["txs"].values() if tx["confirmed_height"] == h) if h == 749765 else None
        bh = height_source["block_hash"] if height_source else rm._h32("d28-at-promotion")
        bt = height_source["block_time"] if height_source else chain["block_times"][str(h)]
        chain["blocks"][bh] = h
        for item in (upd, chain["txs"][upd["txid"]]):
            item.update(confirmed_height=h, block_hash=bh, block_time=bt)
        if h == 749765:
            inp["expect_active_name"] = "id/child-em-b3"
        add("d28-superseded-owner-" + str(h), ["SL-ORIG-011"], "origin_status", inp,
            "REFUSE" if h == 749764 else "ADMIT_AUTONOMOUS",
            "GUARDIAN_TRANSFER_PENDING" if h == 749764 else None,
            "The original registration is guardian-controlled up to and including the height of promotion.",
            normalize_chain=False)

    # If capacity takes effect in the same block as majority-based promotion,
    # the authority basis is capacity. Later capacity cannot change that result.
    for h in (750044, 750045):
        inp = copy.deepcopy(rows["d26m-s11-emancip-path2-exact-depth3-maj-eq-admit"])
        inp["operator_min_depth"] = 1
        inp["expect_emancipated_by_majority"] = h > 750044
        chain = inp["chain"]
        ob = inp["origin_bundle"]
        op = ob["origin"]["payload"]
        status = op["status_seal"]
        cap = copy.deepcopy(rows["d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous"]["origin_bundle"]["capacity_record"]["payload"])
        cap.update(origin_id=sl.object_id(op), issuer=op["issuer"], issued_at=chain["block_times"][str(h)] - 1,
                   status_prev_outpoint={"txid": status["txid"], "vout": status["vout"]})
        ob["capacity_record"] = sl.sign_envelope(cap, [rm._base_origin_fixture()["_keys"]["reg_cred"]["sk"]])
        spend = rm._h32("d28-capacity-" + str(h))
        chain["txs"][status["txid"]]["outputs"][str(status["vout"])]["spent_by_txid"] = spend
        chain["txs"][spend] = {
            "confirmed_height": h,
            "inputs": [rm.make_policy_input(status["txid"], status["vout"], status["script_policy"])],
            "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(ob["capacity_record"])).hex(),
            "outputs": {str(cap["next_status_vout"]): {"script_pubkey_hex": rm._spk_hex(cap["next_status_policy"])}},
        }
        add("d28-capacity-meets-majority-" + str(h), ["SL-ORIG-011"], "origin_status", inp,
            "ADMIT_AUTONOMOUS", None, "A capacity confirmation can establish the basis for emancipation only through the promotion block.")

    # The last update recovers to the same script, but a missing opening
    # cannot prove continuous custody of the target during recovery.
    inp = copy.deepcopy(rows["d14-b10-0x0c-candidate-firstupdate-exact-hr-admit"])
    last = inp["chain"]["names"][inp["expect_active_name"]]["updates"][-1]
    last["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": rm._spk_hex(last["owner_policy"])}
    add("d28-recovery-indeterminate-custody", ["SL-ORIG-014"], "origin_status", inp,
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "A target with unresolved custody evidence cannot be promoted.", normalize_chain=False)


def add_origin_slots(cases, add):
    """Check committed scripts at issuance, spending authority and slot-specific outcomes."""

    rows = {r["id"]: r["inputs"] for r in cases}
    active = rows["d19-mc3-0x0e-same-txid-diff-vout-first-active"]

    # All three outputs are unspent. Test a valid but unrelated script at
    # each required outpoint without introducing a broken funding witness.
    for slot in ("vacant", "roster", "recovery"):
        inp = copy.deepcopy(active)
        op = inp["origin_bundle"]["origin"]["payload"]
        guardian = op["guardian_policy"]
        outpoint = {"vacant": guardian["slots"][1]["vacant_utxo"], "roster": guardian["roster_seal"],
                    "recovery": op["name_recovery"]["recovery_seal"]}[slot]
        out = inp["chain"]["txs"][outpoint["txid"]]["outputs"][str(outpoint["vout"])]
        assert "spent_by_txid" not in out
        out["script_pubkey_hex"] = rm._spk_hex({"kind": "key", "pk": rm._kp("other-disposer")["comp"]})
        add("d28-wrong-" + slot + "-funding-script", ["SL-ORIG-005" if slot == "vacant" else
            "SL-ORIG-015" if slot == "roster" else "SL-ORIG-014"], "origin_status", inp,
            "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
            "The " + slot + " funding script differs from the policy committed by the origin.", normalize_chain=False)

    # The upper version bound remains a valid uint32. The relative delay
    # is encoded by the actual guardian input rather than the fee input.
    inp = copy.deepcopy(active)
    tx = next(tx for tx in inp["chain"]["txs"].values() if any(
        o["script_pubkey_hex"].startswith("6a05534c4e4b0e") for o in tx["outputs"].values()))
    tx["version"] = 0xffffffff
    add("d28-guardian-max-version", ["SL-ORIG-007"], "origin_status", inp, "ADMIT_WARD", None,
        "An otherwise valid activation at the maximum unsigned transaction version enables the guardian.", normalize_chain=False)

    # Partial signatures on a slot funding transaction or on the transition
    # back to vacancy do not affect any other slot in the roster.
    for label in ("initial", "resignation", "challenge"):
        if label == "challenge":
            seed = copy.deepcopy(rows["d26m-s12e-trace-slot-pending-vac-eq-horigin-vacant"])
            step = seed["steps"][0]
            inp = {"chain": step["chain"], "origin_bundle": step["origin_bundle"],
                   "trusted_origin_issuer_pins": seed["trusted_origin_issuer_pins"]}
            tx = inp["chain"]["txs"][rm._h32("d26m-s12e-ts-chal")]
        else:
            inp = copy.deepcopy(rows["d19-mc3-slot-active-to-vacant-exact-min-depth-admit"])
            txs = inp["chain"]["txs"]
            if label == "initial":
                tx = txs[rm._h32("os2-vac")]
            else:
                tx = txs[txs[rm._h32("og1-init-0x12")]["outputs"]["0"]["spent_by_txid"]]
        wit = tx["inputs"][0]["witness"]
        index = 1 if not wit[0] else 0
        assert wit[index].endswith("01")
        wit[index] = wit[index][:-2] + "81"
        inp["expect_slot_states"] = {"1" if label == "resignation" else "2": "contested_burned"}
        add("d28-slot-" + label + "-partial-sighash", ["SL-ORIG-007"], "origin_status", inp, "ADMIT_WARD", None,
            "The " + label + " transaction lacks a full-input signature. Only the affected slot loses authority.",
            normalize_chain=False)

    # A fully signed pair of compressed keys still has to include the
    # roster disposer. Commit the replacement policy to the actual output.
    fx = rm._base_origin_fixture()
    ob = fx["origin_bundle"]
    policy = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(
        rm._kp("d28-other-a")["comp"], rm._kp("d28-other-b")["comp"])}
    record = {**ob["guardian_records"][0]["payload"], "active_policy": policy}
    ob["guardian_records"] = [sl.sign_envelope(record, [fx["_keys"]["reg_cred"]["sk"]])]
    assent = {**ob["guardian_assents"][0]["payload"], "target_id": sl.object_id(record)}
    ob["guardian_assents"] = [sl.sign_envelope(assent, [fx["_keys"]["g1_gr"]["sk"]])]
    tx = fx["chain"]["txs"][rm._h32("og1-init-0x12")]
    tx["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(ob["guardian_records"][0])).hex()
    tx["outputs"] = {"0": {"script_pubkey_hex": rm._spk_hex(policy)}}
    add("d28-initial-guardian-disposer-omitted", ["SL-ORIG-007"], "origin_status",
        {"chain": fx["chain"], "origin_bundle": ob, "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"],
         "expect_slot_states": {"1": "contested_burned"}}, "ADMIT_WARD", None,
        "A properly signed and funded initial activation without the roster disposer cannot enable the slot.")


def add_origin_issuance(cases, add):
    """Distinguish binding-time policy, independent recovery expiry, veto identity and status ordering."""

    rows = {r["id"]: r["inputs"] for r in cases}

    # When a FIRSTUPDATE is still the tip at the binding height, a grant key
    # cannot overlap its owner. A later clean update cannot correct that past tip.
    for initial in (True, False):
        source = ("d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit" if initial else
                  "d14-b10-0x0c-candidate-firstupdate-exact-hr-admit")
        inp = copy.deepcopy(rows[source])
        ob = inp["origin_bundle"]
        chain = inp["chain"]
        binding = ob["name_binding"] if initial else ob["recovery_bindings"][0]
        name = binding["name"]
        fu, renewal = chain["names"][name]["updates"][:2]
        parsed = sl.parse_name_output_raw(bytes.fromhex(fu["output_script_hex"]))
        owner = binding["owner_policy"]
        value = {"link": {"origin": binding["origin_id"], "grant": owner["pk"][2:]}}
        encoded = sl.encode_name_output("NAME_FIRSTUPDATE", sl.compile_script_policy(owner)[0], name=name.encode(),
                                        rand=parsed["rand_bytes"], value=sl.jcs_encode(value)).hex()
        fu["output_script_hex"] = encoded
        chain["txs"][fu["txid"]]["outputs"][str(fu["vout"])]["script_pubkey_hex"] = encoded
        renewal_tx = chain["txs"][renewal["txid"]]
        for vin in renewal_tx["inputs"]:
            if vin["prev_txid"] == fu["txid"] and "prevout_script_pubkey_hex" in vin:
                vin["prevout_script_pubkey_hex"] = encoded
        if initial:
            add("d28-initial-tip-role-overlap", ["SL-ORIG-004"], "origin_status", inp, "REFUSE", "ORIGIN_BINDING_INVALID",
                "The first binding cannot rely on a later update to clear a role conflict.", normalize_chain=False)
        else:
            # At maturity this registration still has only its FIRSTUPDATE.
            for item in (renewal, renewal_tx):
                item["confirmed_height"] = 749755
                item.pop("block_hash", None)
                item.pop("block_time", None)
            inp.update(expect_active_name=ob["name_binding"]["name"], expect_recovery_outcome="aborted_rec_invalid")
            add("d28-recovery-tip-role-overlap", ["SL-ORIG-014"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
                "The role conflict at promotion invalidates the target even when it is resolved the next block.")

    # A target that expires at promotion preserves its predecessor. One
    # remaining block is sufficient for a recovery with no Step 3 requirement.
    source = rows["d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit"]
    for age in (35999, 36000):
        inp = copy.deepcopy(source)
        chain = inp["chain"]
        ob = inp["origin_bundle"]
        recovery = ob["origin"]["payload"]["name_recovery"]
        seal = recovery["recovery_seal"]
        txs = chain["txs"]
        spend = txs[seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
        maturity = txs[spend]["confirmed_height"] + recovery["delay_blocks"]
        inp["at_height"] = maturity
        fu = chain["names"][inp["expect_active_name"]]["updates"][0]
        first_tx = txs[fu["txid"]]
        def redate(tx, height):
            tx.update(confirmed_height=height, block_hash=rm._h32("d28-early-block-" + str(height)),
                      block_time=chain["tip_median_time_past"] - (chain["tip_height"] - height))
            chain["blocks"][tx["block_hash"]] = height

        # Move the whole funding chain with the lookup target.
        height = maturity - age
        redate(fu, height)
        redate(first_tx, height)
        coin = txs[first_tx["inputs"][0]["prev_txid"]]
        redate(coin, height - 12)
        for vin in coin.get("inputs", []):
            if vin["prev_txid"] in txs:
                redate(txs[vin["prev_txid"]], height - 13)
        if age == 36000:
            inp.update(expect_active_name=ob["name_binding"]["name"], expect_recovery_outcome="aborted_rec_invalid")
        else:
            inp["expect_recovery_outcome"] = "promoted"
        add("d28-recovery-registration-age-" + str(age), ["SL-ORIG-014"], "origin_status", inp,
            "ADMIT_WARD", None, "Registration expiry is inclusive at the recovery promotion block.", normalize_chain=False)

    # A veto belongs to its exact candidate, including in the proposal block.
    inp = bd11._build_autonomous_origin_rebind_fixture("d28-veto", recovery_mode="none")
    updates = inp["chain"]["names"]["id/alice-v1"]["updates"]
    prev = updates[-1]
    updates.append(bd27._name_upd(
        "id/alice-v1", prev["owner_policy"], {}, txid=rm._h32("d28-other-veto"),
        height=prev["confirmed_height"], prev_txid=prev["txid"], prev_vout=prev["vout"], prev_pol=prev["owner_policy"],
        opreturn_hex=sl.encode_opreturn(0x10, rm._h32("other-proposal")).hex()))
    inp.update(expect_active_name="id/alice-v2", expect_rebind_outcome="promoted")
    add("d28-rebind-different-veto", ["SL-ORIG-017"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
        "An owner veto naming another proposal has no effect on the accepted candidate.")

    # The first spend authenticates capacity. The subsequent spend of its
    # successor is terminal. A missing end opening cannot be treated as capacity.
    inp = copy.deepcopy(rows["d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous"])
    ob = inp["origin_bundle"]
    op = ob["origin"]["payload"]
    txs = inp["chain"]["txs"]
    initial_seal = op["status_seal"]
    cap_txid = txs[initial_seal["txid"]]["outputs"][str(initial_seal["vout"])]["spent_by_txid"]
    cap = ob["capacity_record"]["payload"]
    prev = {"txid": cap_txid, "vout": cap["next_status_vout"]}
    end = sl.sign_envelope({
        "type": "seallink-end/1", "issuer": op["issuer"], "network": "main", "genesis": rm.GENESIS_MAIN,
        "basis_sha256": rm._h32("d28-status-basis"), "reason": "death", "origin_id": cap["origin_id"],
        "issued_at": inp["chain"]["now"] - 200, "status_prev_outpoint": prev,
    }, [rm._base_origin_fixture()["_keys"]["reg_cred"]["sk"]])
    end_id = rm._h32("d28-terminal-status")
    txs[cap_txid]["outputs"][str(prev["vout"])]["spent_by_txid"] = end_id
    txs[end_id] = {"confirmed_height": 750000, "outputs": {},
                   "inputs": [rm.make_policy_input(cap_txid, prev["vout"], cap["next_status_policy"])],
                   "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end)).hex()}
    add("d28-status-end-withheld", ["SL-ORIG-012"], "origin_status", copy.deepcopy(inp),
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "A later status spend with a withheld opening leaves status unknown.")
    ob["end_record"] = end
    add("d28-status-end-after-capacity", ["SL-ORIG-012"], "origin_status", inp,
        "REFUSE", "SUBJECT_ENDED", "Only the second status spend terminates the subject.")


def add_origin_order(cases, add):
    """Compare same-block authority changes with a previously authenticated actor."""

    rows = {r["id"]: r["inputs"] for r in cases}

    # The first self-update must precede the rebind. A proposal that also
    # supplies the first evidence of emancipation is too early.
    inp = copy.deepcopy(rows["d11-bnd-p1cap-exact-boundary-admit"])
    history = inp["chain"]["names"]["id/child-leo"]["updates"]
    new_owner, self_update, proposal = history[-3:]
    assert new_owner["confirmed_height"] == self_update["confirmed_height"] == proposal["confirmed_height"]
    history.pop(-2)
    txs = inp["chain"]["txs"]
    txs.pop(self_update["txid"])
    txs[new_owner["txid"]]["outputs"][str(new_owner["vout"])]["spent_by_txid"] = proposal["txid"]
    proposal["prev_input"].update(txid=new_owner["txid"], vout=new_owner["vout"])
    coin = next(x for x in txs[proposal["txid"]]["inputs"] if x["prev_txid"] == self_update["txid"])
    coin.update(prev_txid=new_owner["txid"], prev_vout=new_owner["vout"],
                prevout_script_pubkey_hex=new_owner["output_script_hex"])
    inp.update(expect_active_name="id/child-leo", expect_rebind_outcome="rejected")
    add("d28-rebind-during-first-self-update", ["SL-ORIG-011", "SL-ORIG-017"], "origin_status", inp,
        "ADMIT_AUTONOMOUS", None, "An emancipating self-update cannot simultaneously approve voluntary rebinding.",
        normalize_chain=False)

    # A proposal funded before the sixteenth cancellation but mined immediately
    # afterwards in that same block is already beyond the per-binding limit.
    inp = copy.deepcopy(rows["d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit"])
    chain = inp["chain"]
    cancel, proposal = chain["names"]["id/alice-v1"]["updates"][-2:]
    offer = chain["names"]["id/alice-v2"]["updates"][-1]
    for upd, location in ((proposal, cancel), (offer, chain["names"]["id/alice-v1"]["updates"][-3])):
        for item in (upd, chain["txs"][upd["txid"]]):
            for field in ("confirmed_height", "block_hash", "block_time"):
                item[field] = location[field]
    inp["expect_rebind_outcome"] = "rejected"
    add("d28-same-block-attempt-limit", ["SL-ORIG-017"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
        "A seventeenth proposal immediately after cancellation sixteen remains inert even within the same block.",
        normalize_chain=False)

    # A proved successful move does not authorize a claim about the prior binding.
    inp = copy.deepcopy(rows["d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"])
    inp["assert_binding_id"] = sl.object_id(inp["origin_bundle"]["name_binding"])
    add("d28-superseded-binding-assertion", ["SL-ORIG-017"], "origin_status", inp,
        "REFUSE", "ORIGIN_BINDING_INVALID", "Once the successor activates, the predecessor no longer represents this origin.",
        normalize_chain=False)

    # A new guardian policy is visible exactly at majority. Its same-block
    # proposal is rejected, and the later eligible recovery remains independent.
    inp = copy.deepcopy(rows["d10-h5-post-majority-0x0c-handover-admits-autonomous"])
    ch = inp["chain"]
    history = ch["names"]["id/child-leo"]["updates"]
    prev = history[-1]
    successor = {"kind": "key", "pk": rm._kp("d28-custodian")["comp"]}
    h = 749599
    ch["block_times"][str(h)] = inp["origin_bundle"]["opened_majority_unix"]
    transfer = bd27._name_upd("id/child-leo", successor, {}, height=h, txid=rm._h32("d28-custodian-transfer"),
                              prev_txid=prev["txid"], prev_pol=prev["owner_policy"])
    transfer["prev_input"]["sighash_bytes"] = [1] * prev["owner_policy"]["m"]
    frame = sl.encode_opreturn(0x13, rm._h32("d28-early-approval"), b2_reg_txid_hex=rm._h32("d28-target"),
                               b2_reg_vout=0, delay_blocks=144).hex()
    proposal = bd27._name_upd("id/child-leo", successor, {}, height=h, txid=rm._h32("d28-custodian-proposal"),
                              prev_txid=transfer["txid"], prev_pol=successor, opreturn_hex=frame)
    history.extend([transfer, proposal])
    inp["expect_rebind_outcome"] = "rejected"
    inp["expect_emancipated_by_majority"] = True
    add("d28-majority-block-proposal", ["SL-ORIG-011", "SL-ORIG-017"], "origin_status", inp,
        "ADMIT_AUTONOMOUS", None, "A guardian proposal at majority remains ineligible before a fresh recovery takes effect.")

    # A historical majority decision at an owner change requires evidence
    # of the trigger at that update, including at the exact evaluation height.
    inp = copy.deepcopy(rows["d10-h5-post-majority-0x0c-handover-admits-autonomous"])
    inp.update(at_height=h, at_time=inp["origin_bundle"]["opened_majority_unix"])
    ch = inp["chain"]
    ch["names"]["id/child-leo"]["updates"].append(copy.deepcopy(transfer))
    rm.normalize_chain_fixture(ch, wire_context=inp, strip_bare_opreturn=True)
    ch["block_times"].pop(str(h), None)
    ch["names"]["id/child-leo"]["updates"][-1].pop("block_time", None)
    ch["txs"][transfer["txid"]].pop("block_time", None)
    add("d28-majority-rotation-missing-time", ["SL-ORIG-011"], "origin_status", inp,
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "A historical caller's time cannot stand in for the missing rotation block time.",
        normalize_chain=False)

    # A disclosed manifest can open a different historical policy than
    # the policy declared by the contracting party. Missing proof fails closed.
    fx = rm._contract_fx()
    inp = copy.deepcopy(rows["d26m-s10-neutral-nb0-admit"])
    co = inp["contract"]
    co["parties"][0]["name_pin"] = {"name": "id/alice", "registration": fx["_alice_reg"],
                                     "owner_policy": fx["_alice_owner_pol"]}
    pol = {"m": 1, "pks": [rm._kp("d28-disclosed-policy")["xonly"]]}
    manifest = {**fx["_alice_man"], "role_policies": {"grant": pol}}
    content = sl.content_addr(manifest)
    fx["chain"]["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"],
        {"link": {"grant": {"p": sl.sha256(sl.jcs_encode(pol)).hex()}}, "m": {"h": content, "s": 1}},
        first_height=748000, update_height=749000, firstupdate_self_funded=True)
    inp["chain"] = fx["chain"]
    inp["verdict"] = sl.sign_envelope({**inp["verdict"]["payload"], "contract_id": sl.object_id(co)},
                                      [rm._kp("d26m-s10-mod")["sk"]])
    for disclosed in (True, False):
        item = copy.deepcopy(inp)
        if disclosed:
            item["manifests"] = {content: manifest}
        add("d28-dormant-neutral-" + ("disclosed" if disclosed else "withheld"), ["SL-CONT-006"], "verdict", item,
            "ADMIT" if disclosed else "REFUSE", None if disclosed else "WIRE_SIGNATURE",
            "A different historical grant policy requires a matching manifest before neutrality can be established.")


def add_origin_lookup(cases, add):
    """Check fields the observer can prove before requiring a full name history."""

    rows = {r["id"]: r["inputs"] for r in cases}
    rebind = rows["d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"]
    recovery = rows["d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit"]
    # The Namecoin registration uses uppercase bytes, outside NameStr.
    # Preserve its commitment and input scripts when omitting the name index.
    for source, kind in ((rebind, "rebind"), (recovery, "recovery")):
        inp = copy.deepcopy(source)
        chain = inp["chain"]
        txs = chain["txs"]
        name = inp["expect_active_name"]
        lineage = chain["names"].pop(name)
        new_name = name.upper().encode()
        first = lineage["updates"][0]
        fu = sl.parse_name_output_raw(bytes.fromhex(first["output_script_hex"]))
        prev = txs[first["txid"]]["inputs"][0]
        name_new = txs[prev["prev_txid"]]["outputs"][str(prev["prev_vout"])]
        name_new["script_pubkey_hex"] = sl.encode_name_output(
            "NAME_NEW", bytes.fromhex(fu["trailing_script_pubkey"]), hash20=sl.hash160(fu["rand_bytes"] + new_name)).hex()
        prev["prevout_script_pubkey_hex"] = name_new["script_pubkey_hex"]
        for update in lineage["updates"]:
            out = txs[update["txid"]]["outputs"][str(update["vout"])]
            script = out["script_pubkey_hex"].replace(name.encode().hex(), new_name.hex(), 1)
            out["script_pubkey_hex"] = script
            if out.get("spent_by_txid"):
                spender = txs[out["spent_by_txid"]]
                coin = next(x for x in spender["inputs"] if x["prev_txid"] == update["txid"] and x["prev_vout"] == update["vout"])
                coin["prevout_script_pubkey_hex"] = script
        inp["expect_active_name"] = inp["origin_bundle"]["name_binding"]["name"]
        if kind == "rebind":
            inp["expect_rebind_outcome"] = "rejected"
        else:
            inp["expect_recovery_outcome"] = "aborted_rec_invalid"
        add("d28-unindexed-uppercase-" + kind, ["SL-ORIG-017" if kind == "rebind" else "SL-ORIG-014"],
            "origin_status", inp, "ADMIT_AUTONOMOUS" if kind == "rebind" else "ADMIT_WARD", None,
            "The raw registration name excludes the candidate even without an indexed history.", normalize_chain=False)

    # A sparse transaction view containing just the consent output cannot
    # rule out an authentic offer when the name index is unavailable.
    inp = copy.deepcopy(rebind)
    ch = inp["chain"]
    candidate = ch["names"].pop(inp["expect_active_name"])
    offer = ch["txs"][candidate["updates"][1]["txid"]]
    successor = candidate["updates"][2]
    ch["txs"].pop(successor["txid"])
    offer["outputs"].pop("0")
    add("d28-partial-offer-unindexed", ["SL-ORIG-017"], "origin_status", inp, "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE", "Missing consent evidence cannot be treated as a proved fee-only input.",
        normalize_chain=False)

    # An unconfirmed status spend stops a live decision but does not
    # change the earlier confirmed status of this subject.
    inp = copy.deepcopy(rows["d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous"])
    ch = inp["chain"]
    seal = inp["origin_bundle"]["origin"]["payload"]["status_seal"]
    spend = ch["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
    tx = ch["txs"][spend]
    for key in ("confirmed_height", "block_hash", "block_time"):
        tx.pop(key)
    tx["in_mempool"] = True
    add("d28-capacity-mempool-live", ["SL-ORIG-011"], "origin_status", copy.deepcopy(inp),
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "A mempool capacity transaction cannot advance live status.", normalize_chain=False)
    inp.update(at_height=749550, expect_active_name="id/child-leo")
    add("d28-capacity-mempool-historical", ["SL-ORIG-011"], "origin_status", inp,
        "ADMIT_WARD", None, "A pending capacity transaction does not alter historical guardianship.", normalize_chain=False)


def add_origin_exits(cases, add):
    """Distinguish a provisional clean vacancy from a confirmed structural defect."""

    rows = {r["id"]: r["inputs"] for r in cases}
    for transition in ("resignation", "challenge"):
        if transition == "challenge":
            seed = copy.deepcopy(rows["d26m-s12e-trace-slot-pending-vac-eq-horigin-vacant"])
            step = seed["steps"][0]
            base = {"chain": step["chain"], "origin_bundle": step["origin_bundle"],
                    "trusted_origin_issuer_pins": seed["trusted_origin_issuer_pins"]}
            spend_id = rm._h32("d26m-s12e-ts-chal")
            ch = base["chain"]
            ch["txs"][spend_id].update(confirmed_height=ch["tip_height"], block_hash=ch["tip_hash"],
                                      block_time=ch["tip_median_time_past"])
            base["operator_min_depth"] = 2
            slot, pending = "2", "pending_delay"
        else:
            base = copy.deepcopy(rows["d19-mc3-slot-active-to-vacant-exact-min-depth-admit"])
            spend_id = base["chain"]["txs"][rm._h32("og1-init-0x12")]["outputs"]["0"]["spent_by_txid"]
            base["operator_min_depth"] = 7
            slot, pending = "1", "halted"
        # A shallow clean spend leaves the prior transition waiting. A
        # confirmed spend to another script immediately burns that slot.
        for matches in (True, False):
            inp = copy.deepcopy(base)
            if not matches:
                output = inp["chain"]["txs"][spend_id]["outputs"]["0"]
                output["script_pubkey_hex"] = rm._spk_hex({"kind": "key", "pk": rm._kp("unrelated-output")["comp"]})
            inp["expect_slot_states"] = {slot: pending if matches else "contested_burned"}
            add("d28-shallow-" + transition + ("-vacant" if matches else "-burn"),
                ["SL-ORIG-007"], "origin_status", inp, "ADMIT_WARD", None,
                "A shallow " + transition + " can await finality only if it creates the required vacancy.",
                normalize_chain=False)

    # A terminal status transaction has no successor to recheck its witness.
    inp = copy.deepcopy(rows["d7-bnd-status-spend-depth-eq-2-subject-ended"])
    status = inp["origin_bundle"]["origin"]["payload"]["status_seal"]
    txs = inp["chain"]["txs"]
    end_id = txs[status["txid"]]["outputs"][str(status["vout"])]["spent_by_txid"]
    witness = txs[end_id]["inputs"][0]["witness"]
    index = 1 if not witness[0] else 0
    assert witness[index].endswith("01")
    witness[index] = witness[index][:-2] + "81"
    add("d28-terminal-status-partial-sighash", ["SL-ORIG-012"], "origin_status", inp,
        "REFUSE", "CHAIN_TX_CONSTRUCTION", "A terminal status spend outside Profile W cannot establish that the subject ended.",
        normalize_chain=False)


def add_origin_prefix(cases, add):
    """Distinguish a terminal prefix from later history at cap and majority boundaries."""

    rows = {r["id"]: r["inputs"] for r in cases}

    # The fourth proposing-name entry lies outside the three-entry prefix
    # and lands at the cutoff. Step 3 has its own registration budget.
    inp = bd11._build_autonomous_origin_rebind_fixture("d28-limited", recovery_mode="none", h_act=749745)
    history = inp["chain"]["names"]["id/alice-v1"]["updates"]
    prev = history[-1]
    history.append(bd27._name_upd(
        "id/alice-v1", prev["owner_policy"], {}, txid=rm._h32("d28-prefix-frame"),
        height=749744, prev_txid=prev["txid"], prev_vout=prev["vout"], prev_pol=prev["owner_policy"],
        opreturn_hex="6a05534c4e4b150100"))
    inp.update(max_history_steps=3, expect_active_name="id/alice-v2", expect_rebind_outcome="promoted")
    add("d28-rebind-excluded-frame", ["SL-ORIG-017"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
        "A reserved frame outside the proposer prefix at the cutoff does not retire the valid successor.")

    # A missing renewal time cannot block an independently confirmed post-trigger
    # recovery if the update is a routine renewal or outside the event budget.
    for event in ("routine", "over-limit"):
        inp = copy.deepcopy(rows["d10-h5-post-majority-0x0c-handover-admits-autonomous"])
        ch = inp["chain"]
        history = ch["names"]["id/child-leo"]["updates"]
        prev = history[-1]
        owner = prev["owner_policy"] if event == "routine" else {"kind": "key", "pk": rm._kp("d28-custodian")["comp"]}
        change = bd27._name_upd("id/child-leo", owner, {}, txid=rm._h32("d28-renewal-" + event),
                                height=749599, prev_txid=prev["txid"], prev_pol=prev["owner_policy"])
        change["prev_input"]["sighash_bytes"] = [1] * prev["owner_policy"]["m"]
        history.append(change)
        rm.normalize_chain_fixture(ch, wire_context=inp, strip_bare_opreturn=True)
        ch["block_times"].pop("749599", None)
        ch["names"]["id/child-leo"]["updates"][-1].pop("block_time", None)
        ch["txs"][change["txid"]].pop("block_time", None)
        inp.update(max_history_steps=3 if event == "routine" else 2, expect_active_name="id/child-leo-rec",
                   expect_emancipated_by_majority=True)
        add("d28-calendar-" + event + "-renewal", ["SL-ORIG-011"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
            "The " + event + " renewal creates no independent emancipation event.", normalize_chain=False)

    # The original registration had already been superseded before this
    # exact-majority update. Its later owner no longer acts as a guardian.
    inp = copy.deepcopy(rows["d14-b10-emancipation-majority-exact-time-boundary-admit"])
    history = inp["chain"]["names"]["id/child-leo"]["updates"]
    owner = inp["origin_bundle"]["recovery_bindings"][-1]["owner_policy"]
    prev = history[-1]
    update = bd27._name_upd("id/child-leo", owner, {}, txid=rm._h32("d28-inactive-owner"),
                            height=749610, prev_txid=prev["txid"], prev_pol=prev["owner_policy"])
    update["prev_input"]["sighash_bytes"] = [1] * prev["owner_policy"]["m"]
    history.append(update)
    inp["chain"]["block_times"]["749610"] = inp["origin_bundle"]["opened_majority_unix"]
    add("d28-inactive-owner-at-majority", ["SL-ORIG-011"], "origin_status", inp, "ADMIT_AUTONOMOUS", None,
        "An exact-majority update on a long-superseded registration cannot taint the subject's new recovery policy.")

    # A critical frame on an unresolved FIRSTUPDATE is not equivalent to
    # the otherwise admissible unspent registration with just link.origin.
    inp = copy.deepcopy(rows["d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit"])
    fu = inp["chain"]["names"][inp["expect_active_name"]]["updates"][0]
    fu["opreturn_hex"] = "6a05534c4e4b150100"
    inp["chain"]["txs"][fu["txid"]]["outputs"]["1"] = {"script_pubkey_hex": fu["opreturn_hex"], "value_sat": 0}
    add("d28-unspent-registration-critical-frame", ["SL-ORIG-014"], "origin_status", inp,
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "A critical frame on an unspent unresolved registration requires further evidence.",
        normalize_chain=False)
