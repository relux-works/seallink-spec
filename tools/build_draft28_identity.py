"""Statement recovery, ledger observations and log anchor continuity."""

import copy
import json

import build_draft22_suite as bd22
import build_draft24_suite as bd24
import build_draft25_suite as bd25
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def add_identity_cases(cases, add):
    add_core(cases, add)
    add_seed_boundaries(cases, add)
    add_wire_boundaries(cases, add)
    add_header_cases(cases, add)
    add_state_cases(cases, add)
    add_logs(cases, add)


def add_core(cases, add):
    rows = {r["id"]: r["inputs"] for r in cases}
    _statement_recovery(rows, add)
    _observation_time(rows, add)
    _registration_history(rows, add)


def _statement_recovery(rows, add):
    """The journal applies the same watermark at replay and live append."""
    source = rows["d25m-g-j-sh-dev-sameseq-sameid-admit"]
    head = source["append_body"]
    maximum = (1 << 53) - 1
    device = {**head, "not_before": 50, "devices_set_head_seq": 3, "seq": maximum}
    new_id = rm._h32("d28-new-statement")
    owner = {**head, "not_before": 51, "signer_class": "role", "seq": 3, "statement_id": new_id}
    for label, saved, incoming, accept, claim in (
        ("earlier-set", device, {**device, "devices_set_head_seq": 2}, False,
         "An earlier device set stays retired even at the largest sequence."),
        ("newer-set", device, {**device, "devices_set_head_seq": 4, "seq": 1, "not_before": 51, "statement_id": new_id}, True,
         "The successor set starts afresh in the absence of an owner floor."),
        ("before-owner", owner, {**head, "devices_set_head_seq": 4}, False,
         "Resetting a device epoch cannot reset the owner floor."),
        ("owner-equal-time", device, {**owner, "not_before": 50}, False,
         "Equality of issuance time is insufficient for recovery below the device sequence."),
        ("owner-fresh", device, owner, True, "A later owner issuance recovers over a maximal sequence."),
        ("owner-legacy", head, {**owner, "seq": 1}, False,
         "An old head without a timestamp cannot authorize time-based recovery."),
    ):
        inp = {"journal_id": rm._h32("d28-statement-" + label),
               "initial_entries": [{"kind": "statement-head", "body": saved}],
               "append_kind": "statement-head", "append_body": incoming}
        add("d28-head-" + label, ["SL-IDEN-012"], "journal_cas_fence", inp,
            "ADMIT" if accept else "REFUSE", None if accept else "MANIFEST_ROLLBACK", claim)

    # Rank by the authenticated set first, independently of seed array order.
    current = {**device, "devices_set_head_seq": 4, "seq": 1, "not_before": 51, "statement_id": new_id}
    key = sv._outpoint_key(head["issuer_registration"])
    alias = {k: v for k, v in current.items() if k != "issuer_registration"}
    alias["reg_key"] = key
    for label, heads, ok in (
        ("registration-alias", [current, alias], True),
        ("conflicting-registration", [{**current, "reg_key": rm._h32("other-reg") + ":0"}], False),
        ("conflicting-seed", [current, device, {**device, "statement_id": new_id}], False),
        ("max-vout", [{**alias, "reg_key": key[:65] + "4294967295"}], True),
        ("overflow-vout", [{**alias, "reg_key": key[:65] + "4294967296"}], False),
    ):
        add("d28-seed-" + label, ["SL-IDEN-012"], "continuity",
            {"journal": {"journal_id": rm._h32(label), "statement_heads": heads}},
            "ADMIT" if ok else "REFUSE", None if ok else "JOURNAL_LOST",
            "A restored statement head must have consistent identifiers and a representable registration outpoint.")


def _observation_time(rows, add):
    """Block MTP, materialized transaction time and local time share one inclusive bound."""
    base = rows["bnd-chain-obs-header-eq-future-bound-admit"]
    for label, offset, mtp, want in (
        ("exact", 600, 600, None), ("without-mtp", 600, None, None),
        ("future", 601, None, "CHAIN_CLOCK_ERROR"), ("above-mtp", 1, 0, "CHAIN_CLOCK_ERROR"),
    ):
        inp = copy.deepcopy(base)
        chain = inp["chain"]
        tip = chain["tip_height"]
        block_hash = chain["tip_hash"]
        instant = chain["now"] + offset
        if mtp is None:
            chain.pop("tip_median_time_past", None)
        else:
            chain["tip_median_time_past"] = chain["now"] + mtp
        chain["txs"][rm._h32("d28-observed")] = {
            "confirmed_height": tip, "block_hash": block_hash, "block_time": instant,
            "inputs": [sv.make_segwit_input(rm._h32("d28-clock-parent"), 0)],
            "outputs": {"0": {"script_pubkey_hex": "0014" + "ab"*20, "value_sat": 5000}},
        }
        add("d28-clock-" + label, ["SL-LDGR-008"], "chain_obs", inp,
            "REFUSE" if want else "ADMIT", want,
            "Check the transaction MTP against both the local future limit and the available tip MTP.",
            normalize_chain=False, allow_malformed_chain=bool(want))


def _registration_history(rows, add):
    """A mempool retirement needs an actual confirmed departure and return."""
    base = rows["d28-evicted-rotation-still-closed"]
    for label, departure, restored, admit in (
        ("departure-at-floor", 749989, 749990, True),
        ("departure-before-floor", 749988, 749990, False),
        ("restored-after-recent", 749989, 749991, False),
    ):
        inp = copy.deepcopy(base)
        chain = inp["chain"]
        issuer = inp["bundle"]["grants"][0]["payload"]["issuer"]
        name = issuer["name"]
        rec = chain["names"][name]
        original = json.loads(sl.parse_name_output_raw(bytes.fromhex(rec["updates"][-1]["output_script_hex"]))["value_bytes"])
        other = copy.deepcopy(original)
        other["link"]["grant"] = rm._kp("d28-interim-grant")["xonly"]
        new = sv.make_name_history(name, rec["registration"], issuer["owner_policy"], original,
            first_height=748000, update_height=749000, firstupdate_self_funded=True,
            extra_updates=[{"confirmed_height": departure, "value": other, "txid": rm._h32("role-departure")},
                           {"confirmed_height": restored, "value": original, "txid": rm._h32("role-return")}])
        previous = rec["updates"][-1]
        new["updates"][2]["prev_input"].update(txid=previous["txid"], vout=previous["vout"])
        rec["updates"].extend(new["updates"][2:])
        add("d28-role-" + label, ["SL-IDEN-004"], "invocation", inp,
            "ADMIT" if admit else "REFUSE", None if admit else "NAME_ROLE_CHANGED",
            "The confirmed return to the same role must follow an observed departure and precede or equal the recent block.")


def add_seed_boundaries(cases, add):
    """Check that the offline seed and durable head use the same integer domain."""
    rows = {r["id"]: r["inputs"] for r in cases}
    one = rows["d25m-g-j-sh-dev-sameseq-sameid-admit"]["append_body"]
    max_seq = (1 << 53) - 1
    for label, scope, seq, epoch, idx in (
        ("lower", "x", 1, 0, 0), ("upper", "x"*256, max_seq, max_seq, (1 << 32)-1),
    ):
        head = {**one, "scope_key": scope, "seq": seq, "devices_set_head_seq": epoch, "not_before": epoch,
                "issuer_registration": {**one["issuer_registration"], "vout": idx}}
        add("d28-seed-watermark-" + label, ["SL-IDEN-012"], "continuity",
            {"journal": {"journal_id": rm._h32("watermark-" + label), "statement_heads": [head]}},
            "ADMIT", None, "A seeded watermark retains inclusive scope, epoch and outpoint limits.")
    for label, when, code in (("zero", 0, "JOURNAL_LOST"), ("first", 1, "JOURNAL_FENCED"),
                              ("last", max_seq, "JOURNAL_FENCED")):
        cutoff = {"fenced_at": when, "boundary_height": 0, "boundary_header_time": 0}
        add("d28-restored-fence-" + label, ["SL-GRNT-014"], "continuity",
            {"journal": {"journal_id": rm._h32("cutoff-"+label), "recovery_epoch_cutoff": cutoff}},
            "REFUSE", code, "Only positive timestamps represent a valid uncleared recovery fence.")
    stale = copy.deepcopy(rows["d28-evicted-rotation-still-closed"])
    for closure in stale["journal"]["closures"].values():
        closure["observed_height"] = closure["subject"]["retired_before_height"]
    add("d28-confirmed-role-floor-equality", ["SL-IDEN-004"], "invocation", stale,
        "REFUSE", "NAME_ROLE_CHANGED", "A confirmed retirement whose rotation is no longer on the active chain, as after a reorg, still closes a request at the recent block (H-S2-05).",
        normalize_chain=False)


def add_wire_boundaries(cases, add):
    """Check that input shape cannot alter the configured wire limits."""
    rows = {r["id"]: r["inputs"] for r in cases}
    base = rows["d17-mut-t2-min-chainwork-exact-admit"]
    for label, threshold, ok in (("exact", "2", True), ("large", "10000000000000000", False)):
        add("d28-page-work-" + label, ["SL-ARTF-005"], "tier2_name_history",
            {**copy.deepcopy(base), "minimum_chainwork": threshold}, "ADMIT" if ok else "REFUSE",
            None if ok else "TICKET_PROOF_INVALID",
            "A canonical hexadecimal work floor compares exactly even when it exceeds a Uint53.",
            module="artifact-notarization", normalize_chain=False)

    # Live metadata must be typed even during takeover, before the journal
    # infers store loss and writes the derived marker.
    for label, attrs, reason in (
        ("bad-marker", {"prior_store_lost": 1}, "WIRE_MEMBER"),
        ("missing-block", {}, "CHAIN_FRAME_INVALID"),
    ):
        body = {"fenced_at": 1, "boundary_height": 0, "boundary_header_time": 0,
                "new_write_token": 2, "prev_write_token": 1, **attrs}
        add("d28-takeover-" + label, ["SL-GRNT-014"], "journal_entry_wire",
            {"journal_id": rm._h32(label), "kind": "recovery", "body": body},
            "REFUSE", reason, "A fresh recovery cannot coerce or omit the supplied witness metadata.")


def add_logs(cases, add):
    """Cover log history continuity and consumer-facing refusal behavior."""

    rows = {r["id"]: r["inputs"] for r in cases}
    def clone(cid):
        return copy.deepcopy(rows[cid])

    _checkpoint_history(clone, add)
    _checkpoint_proofs(add)


def _checkpoint_history(clone, add):
    """A warm handover must reach its pinned ancestry with the correct state."""

    def checkpoint(label, inp, note, refusal="CHAIN_FRAME_INVALID"):
        add("d28-checkpoint-" + label, ["SL-CONT-012"], "log_checkpoint", inp,
            "REFUSE" if refusal else "ADMIT", refusal, note, normalize_chain=False)

    # The successor uses the cached terminal L1 record. The local pin is the
    # non-terminal L1 genesis. Only a cached descent proof suffices here.
    fx = bd25._build_3epoch_pre_tea_fixture("d25ml-wt")
    warm = clone("d25m-l-warm-tea-matching-lrh-admit")
    tea = warm["trusted_epoch_anchor"]
    assert tea["log_id"] == fx["l1_id"]
    tea.pop("handover_next_policy")
    tea.pop("handover_next_vout")
    tea.update(checkpoint_txid=fx["l1_cp1_tx"], checkpoint_state_id=sl.checkpoint_state_id(fx["l1_cp1"]["payload"]),
               checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT, seq=1, terminal=False,
               next_log_vout=1, next_log_policy=fx["seal_pol"])
    checkpoint("warm-no-descent", copy.deepcopy(warm),
               "The local nonterminal pin requires verified descent of the cached predecessor.")
    head = warm["journal"]["initial_entries"][0]["body"]
    head["tea_verified_at"] = tea["checkpoint_state_id"]
    checkpoint("warm-verified", copy.deepcopy(warm),
               "A verified terminal predecessor can resume the successor after restart.", None)
    head["tea_verified_at"] = rm._h32("d28-unrelated-state")
    checkpoint("warm-unrelated-descent", warm,
               "An attestation of descent from a different pinned state does not authenticate this handover.")

    # At equal sequences, a marked cache must still point at the actual predecessor used by the successor.
    same = clone("d26m-s9-warm-tea-direct-tamper-checkpoint_txid")
    same["journal"]["initial_entries"][0]["body"]["tea_verified_at"] = same["trusted_epoch_anchor"]["checkpoint_state_id"]
    checkpoint("same-sequence-wrong-outpoint", same,
               "A verified marker cannot replace the outpoint required at the pinned sequence.")

    # A two-hop cached chain reaches the root at the correct height, but
    # terminal reachability additionally depends on exact anchor identity.
    two = clone("d25m-j-pred-2hop-warm-tea-lrh-refuse")
    two["trusted_epoch_anchor"]["log_root_height"] = 749000
    checkpoint("cached-root", copy.deepcopy(two), "Both persisted predecessor epochs reach the exact root pin.", None)
    two["trusted_epoch_anchor"]["checkpoint_state_id"] = rm._h32("d28-different-root")
    checkpoint("cached-root-mismatch", two, "A root with a different state ID cannot terminate the cached ancestry walk.")

    # Distinguish stale physical anchoring from a cached state. A superseded
    # terminal pin and verified anchor cannot be substituted for one another.
    warm = clone("d25m-l-warm-tea-matching-lrh-admit")
    warm["trusted_epoch_anchor"]["issuer_name"] = "id/other-issuer"
    checkpoint("different-anchor-issuer", warm,
               "The policy anchor must belong to the same issuer as the successor.")

    cp = clone("d11-0x14-checkpoint-seq2-chained-admit")
    outputs = cp["chain"]["txs"][cp["checkpoint_txid"]]["outputs"]
    outputs["0"], outputs["1"] = outputs["1"], outputs["0"]
    checkpoint("misordered-outputs", cp,
               "A complete checkpoint requires the frame at vout zero even when a seal is present.")


def _checkpoint_proofs(add):
    """Pin consistency proof bases during same-state replay and log freeze."""

    log = bd22._mk_4cp_log("d28-continuity", "notary", None)
    lid = log["log_id"]
    def at(seq):
        chain = copy.deepcopy(log["chain"])
        for txid in log["cp_txs"][seq:]:
            del chain["txs"][txid]
        txid = log["cp_txs"][seq - 1]
        chain["txs"][txid]["outputs"]["1"].pop("spent_by_txid", None)
        return {"chain": chain, "checkpoint": log["cps"][seq - 1], "checkpoint_txid": txid}

    # The same proof is relevant from the pinned sequence, but becomes
    # redundant once the local journal already covers the new sequence.
    replay = at(2)
    replay["trusted_epoch_anchor"] = bd24._mk_tea_from_log4(log, 0)
    replay["head_inclusion_proof"] = sl.rfc9162_inclusion_proof(log["leaves"][:1], 0)
    add("d28-inclusion-from-cold-pin", ["SL-CONT-012"], "log_checkpoint", copy.deepcopy(replay),
        "ADMIT", None, "A one-leaf inclusion proves the first checkpoint at the next sequence.")
    replay["journal"] = {"journal_id": rm._h32("d28-replay"), "initial_entries": [
        {"kind": "log-head", "body": copy.deepcopy(log["lh_cp2"])}]}
    add("d28-inclusion-from-same-sequence", ["SL-CONT-012"], "log_checkpoint", replay,
        "REFUSE", "CHAIN_FRAME_INVALID", "The proof starts below the highest applicable persisted sequence.")

    # A freeze at sequence four permits a rollback to three. The pinned
    # sequence two binds this adjacent pair directly, as on a cold read.
    rollback = at(3)
    rollback["trusted_epoch_anchor"] = bd24._mk_tea_from_log4(log, 1)
    journal = sv.FencedJournal(rm._h32("d28-freeze"), chain_scope=("main", log["cps"][0]["payload"]["genesis"]))
    head = copy.deepcopy(log["lh_cp2"])
    cp4 = log["cps"][3]
    head.update(max_seq=4, checkpoint_txid=log["cp_txs"][3], confirmed_height=log["cp_hs"][3],
                block_hash=log["cp_blks"][3], checkpoint_id=sl.content_addr(cp4),
                checkpoint_object_id=sl.object_id(cp4["payload"]), checkpoint_state_id=log["sids"][3],
                next_log_outpoint={"txid": log["cp_txs"][3], "vout": 1},
                checkpoints_root=cp4["payload"]["checkpoints_root"], checkpoints_peaks=sl.rfc9162_peaks(log["leaves"][:3]),
                tea_verified_at=log["sids"][1])
    journal.append("log-head", head)
    journal.record_closure(
        {"subject_kind": "log_seal", "name": log["iss_name"], "registration": log["iss_reg"],
         "log_id": lid, "cutoff_height": log["cp_hs"][3]},
        "CRED_ISSUER_CLOSED", observed_height=749950, observed_at=rollback["chain"]["now"])
    rollback["journal"] = {"journal_id": journal.journal_id, "initial_entries": journal.entries}
    rollback["chain"]["blocks"].pop(log["cp_blks"][3], None)
    rollback["head_inclusion_proof"] = sl.rfc9162_inclusion_proof(log["leaves"][:2], 1)
    add("d28-freeze-missing-consistency", ["SL-CONT-012"], "log_checkpoint", copy.deepcopy(rollback),
        "ADMIT", None, "A rollback to the sequence after the anchor needs no consistency proof; a supplied inclusion proof is still checked.")
    rollback["head_consistency_proof"] = sl.rfc9162_consistency_proof(log["leaves"][:2], 1, 2)
    rollback["expect_log_head_txid"] = rollback["checkpoint_txid"]
    rollback["expect_journal_writes"] = 1
    add("d28-freeze-ratchet", ["SL-CONT-012"], "log_checkpoint", rollback,
        "ADMIT", None, "A verified rollback publishes exactly the authenticated pre-freeze checkpoint.")


def add_header_cases(cases, add):
    """Match native append, replay and the closed statement head schema."""
    rows = {r["id"]: r["inputs"] for r in cases}
    prior = rows["d25m-g-j-sh-dev-sameseq-sameid-admit"]["append_body"]
    maximum = (1 << 53) - 1
    registration = prior["issuer_registration"]

    # Exercise valid bounds separately from malformed metadata. Each attempt
    # targets a fresh store and carries exactly one new statement watermark.
    for label, change, allowed in (
        ("legacy", {}, True),
        ("first", {"seq": 1, "scope_key": "s", "not_before": 0, "devices_set_head_seq": 0}, True),
        ("last", {"seq": maximum, "scope_key": "s"*256, "not_before": maximum, "devices_set_head_seq": maximum,
                  "issuer_registration": {**registration, "vout": 0xFFFFFFFF}}, True),
        ("missing-issuer", {"issuer_name": ""}, False),
        ("empty-scope", {"scope_key": ""}, False),
        ("long-scope", {"scope_key": "s"*257}, False),
        ("short-id", {"statement_id": "ff"*31}, False),
        ("missing-index", {"issuer_registration": {"txid": registration["txid"]}}, False),
        ("short-registration", {"issuer_registration": {**registration, "txid": "ff"*31}}, False),
        ("index-overflow", {"issuer_registration": {**registration, "vout": 1 << 32}}, False),
        ("boolean-index", {"issuer_registration": {**registration, "vout": False}}, False),
        ("sequence-zero", {"seq": 0}, False),
        ("sequence-boolean", {"seq": True}, False),
        ("set-boolean", {"devices_set_head_seq": False}, False),
        ("time-boolean", {"not_before": True}, False),
        ("unknown-signer", {"signer_class": "unknown"}, False),
        ("unknown-kind", {"statement_kind": "unknown"}, False),
    ):
        add("d28-native-head-" + label, ["SL-IDEN-012"], "journal_entry_wire",
            {"journal_id": rm._h32("native-" + label), "kind": "statement-head", "body": {**prior, **change}},
            "ADMIT" if allowed else "REFUSE", None if allowed else "WIRE_MEMBER",
            "A native statement head must have a valid signer, time, identity and registration.")

    # A nonterminal log seal is uniquely located at vout 1.
    base = rows["d11-bnd-cp-idempotent-same-seq-log-head-zero-writes"]
    original = next(e["body"] for e in base["journal"]["initial_entries"] if e["kind"] == "log-head")
    for idx in (0, 1, 2):
        body = copy.deepcopy(original)
        body["next_log_outpoint"]["vout"] = idx
        add(f"d28-log-head-vout-{idx}", ["SL-CONT-012"], "journal_entry_wire",
            {"journal_id": rm._h32("native-log"), "kind": "log-head", "body": body},
            "ADMIT" if idx == 1 else "REFUSE", None if idx == 1 else "WIRE_MEMBER",
            "A materialized next seal must use the checkpoint continuation output.")

    # A current signer is not evidence that the policy existed at an earlier height.
    cred = rows["d18-pos-revocable-credential-admit"]
    pin = cred["credential"]["payload"]["issuer"]
    history = cred["chain"]["names"][pin["name"]]["updates"]
    activated = history[0]["confirmed_height"]
    for label, offset, omit, error in (
        ("before", -1, False, "CRED_ANCHOR_MISSING"),
        ("first", 0, False, None),
        ("unpinned", 0, True, "WIRE_SIGNATURE"),
    ):
        issuer = copy.deepcopy(pin)
        if omit:
            issuer.pop("role_policy")
        add("d28-revocable-role-" + label, ["SL-CONT-010"], "issuer_role",
            {"issuer_pin": issuer, "chain": cred["chain"], "role": "cred", "anchor_height": activated+offset,
             "resolve_at_tip": True, "envelope": cred["credential"], "expect_zero_writes": True},
            "REFUSE" if error else "ADMIT", error, "Validate the first active height and the signed issuer policy.",
            normalize_chain=False)


def add_state_cases(cases, add):
    """Cold-start bounds for the same fields used in the live journal."""
    inputs = {r["id"]: r["inputs"] for r in cases}

    session = inputs["d25m-g-j-ss-dup-open-refuse"]["initial_entries"][0]["body"]
    for label, height, refusal in (("zero", 0, None), ("maximum", sl.MAX_UINT53, None), ("boolean", True, "WIRE_MEMBER")):
        add("d28-session-root-height-" + label, ["SL-GRNT-013"], "journal_entry_wire", {
            "journal_id": rm._h32("session-height-" + label), "kind": "session-state",
            "body": {**session, "root_recent_height": height}},
            "REFUSE" if refusal else "ADMIT", refusal,
            "An optional root height is a Uint53. A Boolean cannot represent a height.",
            module="bearer-sessions")

    # Invalid host configuration must leave the authentication nonce untouched.
    wrong_host = copy.deepcopy(inputs["d15-hw-auth-challenge-fido2-es256-uv-admit"])
    wrong_host.update(executor_cfg={"expected_hosts": [""]}, expect_zero_writes=True)
    add("d28-empty-expected-host", ["SL-WIRE-012"], "auth_challenge", wrong_host,
        "REFUSE", "WIRE_SIGNATURE", "An empty host in executor configuration invalidates the entire local host list.",
        module="webauthn-fido2", normalize_chain=False)

    # Losing a storage epoch cannot silently reset the role sequence.
    recovered = copy.deepcopy(inputs["d28-statement-role-fresh"])
    seed = recovered["journal"]["statement_heads"][0]
    recovered["journal"]["statement_heads"] = [
        {**seed, "seq": 7, "signer_class": "role", "not_before": 10},
        {**seed, "seq": 1, "signer_class": "role", "not_before": 9, "statement_id": rm._h32("earlier-role")},
    ]
    add("d28-role-seed-high-first", ["SL-IDEN-012"], "statement", recovered, "REFUSE", "MANIFEST_ROLLBACK",
        "A lower role seed listed last cannot replace the earlier higher watermark.", normalize_chain=False)

    # A confirmed input cannot use its embedded prevout summary to override the
    # observer's explicit absence proof or an indexed parent without that vout.
    for defect in ("absent", "missing-index"):
        inp = copy.deepcopy(inputs["d18-pos-revocable-credential-admit"])
        chain = inp["chain"]
        vin = chain["txs"][inp["anchor_txid"]]["inputs"][0]
        if defect == "absent":
            chain["txs"].pop(vin["prev_txid"])
            chain.setdefault("absent_txids", []).append(vin["prev_txid"])
        else:
            chain["txs"][vin["prev_txid"]]["outputs"].pop(str(vin["prev_vout"]))
        add("d28-credential-prevout-" + defect, ["SL-LDGR-007"], "credential", inp,
            "REFUSE", "CHAIN_TX_CONSTRUCTION", "A supplied witness summary cannot override materialized input evidence.",
            normalize_chain=False, allow_malformed_chain=True)

    # Anchoring exactly on rotation needs the policy that becomes active in that block.
    current = copy.deepcopy(inputs["d26m-s2-issuer-role-at-rotation-h-newkey-admit"])
    previous = copy.deepcopy(current)
    previous["anchor_height"] -= 1
    add("d28-signing-policy-before-rotation", ["SL-IDEN-004"], "issuer_role", previous,
        "REFUSE", "WIRE_SIGNATURE", "The first valid block for the successor key is inclusive.",
        normalize_chain=False)
