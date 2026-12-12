"""Journal reconciliation, grant accounting and service transitions."""

import copy

import build_d19_mut_c6 as mc6
import build_refusal_matrix as rm
import seallink_ref as sl


def add_journal_cases(cases, add):
    inputs = {case["id"]: case["inputs"] for case in cases}
    _journal_continuity(inputs, add)
    _settlement_and_recovery(inputs, add)
    _grant_admission(inputs, add)
    _grant_recovery(inputs, add)
    _session_authority(inputs, add)
    _migration_evidence(inputs, add)
    _federation_admission(inputs, add)
    _grant_evidence_boundaries(inputs, add)
    _migration_origin_status(inputs, add)


def _journal_continuity(inputs, add):
    """Distinguish unavailable partition, disputed head, and writer loss."""
    jid = rm._h32("d28-continuity")
    head = sl.journal_commit_init(jid, "main", rm.GENESIS_MAIN)
    witness = {"journal_id": jid, "network": "main", "genesis": rm.GENESIS_MAIN,
               "pos": 0, "commitment": head, "active_write_token": 2}
    for label, attributes, code, claim in (
        ("unbound", {"chain_scope": None}, "JOURNAL_LOST", "An unbound store cannot establish continuity."),
        ("disputed", {"witness_pos": 0, "witness_commitment": rm._h32("different-head")}, "JOURNAL_LOST",
         "Equal positions do not rescue a different genesis commitment."),
        ("takeover", {"external_witness": witness, "write_token": 1}, "JOURNAL_FENCED",
         "A successor token fences the old writer even when the head is unchanged."),
    ):
        add("d28-continuity-" + label, ["SL-GRNT-014"], "continuity",
            {"journal": {"journal_id": jid, **attributes}}, "REFUSE", code, claim)

    # A log seal cutoff at the beginning of the chain is a valid explicit floor.
    # Require the key to preserve that floor exactly even on a snapshot import.
    reg = rm._h32("d28-log-registration")
    subject = {"subject_kind": "log_seal", "name": "id/log", "registration": {"txid": reg, "vout": 1},
               "cutoff_height": 100, "min_log_root_height": 0}
    closure = {"cause": "CRED_ISSUER_CLOSED", "observed_at": 1800000000, "observed_height": 101, "subject": subject}
    for label, suffix, code in (("zero", ":mrh=0", None), ("omitted", "", "JOURNAL_LOST"),
                                ("changed", ":mrh=1", "JOURNAL_LOST")):
        key = f"log_seal:CRED_ISSUER_CLOSED:id/log:{reg}:1:*{suffix}"
        add("d28-log-seal-floor-" + label, ["SL-GRNT-014"], "continuity",
            {"journal": {"journal_id": jid, "closures": {key: closure}}},
            "REFUSE" if code else "ADMIT", code, "A seeded log seal key must match its explicit minimum root height.")


def _settlement_and_recovery(inputs, add):
    """Enforce terminality, exact quota conservation, and active recovery evidence."""
    replay = inputs["d28-settlement-pending"]
    reserve, settle = replay["entries"]
    add("d28-live-second-settlement", ["SL-GRNT-014"], "journal_cas_fence",
        {"journal_id": replay["journal_id"], "initial_entries": [reserve, settle],
         "append_kind": "settlement", "append_body": settle["body"]},
        "REFUSE", "INVOKE_REPLAY", "A completed invocation cannot accept a second live settlement.")

    # The row account is distinct from the leaf account, even with equal debits.
    line = {"account": "own", "grant_id": reserve["body"]["grant_id"], "quota_kind": "seallink/count",
            "resource": "mailbox:id/log:work", "unit": "reads", "window": "term", "bucket_id": "term"}
    row = {**line, "account": "row", "grant_id": rm._h32("d28-parent-grant"), "row_ordinal": 1}
    reserved = {"kind": "reservation", "body": {**reserve["body"], "action": "mail/read",
                "reservations": [{**ln, "amount": "1"} for ln in (line, row)]}}
    own, parent = [{**ln, "settled": "1", "released": "0"} for ln in (line, row)]
    for label, lines, error in (
        ("reordered", [parent, own], None),
        ("over-release", [own, {**parent, "released": "1"}], "WIRE_MEMBER"),
        ("repeat-row", [own, parent, parent], "WIRE_MEMBER"),
    ):
        add("d28-live-settlement-" + label, ["SL-GRNT-014"], "journal_cas_fence",
            {"journal_id": replay["journal_id"], "initial_entries": [reserved], "append_kind": "settlement",
             "append_body": {**settle["body"], "settlements": lines}},
            "REFUSE" if error else "ADMIT", error,
            "Every reserved own and row account must reconcile once regardless of settlement order.")

    # Keep the actual MTP proof constant while varying only the claimed block.
    for label, digest in (("missing", None), ("foreign", rm._h32("other-recovery-chain"))):
        case = copy.deepcopy(inputs["d26m-s3-recovery-clear-exact-tip-admit"])
        if digest is None:
            case["append_body"].pop("block_hash")
        else:
            case["append_body"]["block_hash"] = digest
        add("d28-live-recovery-block-" + label, ["SL-GRNT-014"], "journal_cas_fence", case,
            "REFUSE", "CHAIN_FRAME_INVALID", "Matching MTP cannot clear a live fence without the active block hash.")


def _grant_admission(inputs, add):
    """The same signed request is recoverable after a presentation error."""
    read = copy.deepcopy(inputs["d28-recovery-in-place"])
    step = {"kind": "invocation", **{k: read[k] for k in ("chain", "actual_message_meta", "executor_cfg", "invocation", "bundle")}}
    original = read["bundle"]
    # A misplaced but otherwise valid object must be refused at bundle ingress.
    # A corrected retry proves that no nonce was consumed by the earlier failures.
    manifest = next(iter(original["manifests"].values()))
    grant = original["grants"][0]
    misplaced = (("contract", manifest), ("framework_contract", manifest),
                 ("recipient_manifest", grant), ("manifests", {sl.content_addr(grant): grant}))
    ingress_steps = [
        {**step, "label": field, "bundle": {**original, field: obj}, "want_verdict": "REFUSE",
         "want_refusal": "WIRE_TYPE", "expect_entries_delta": 0}
        for field, obj in misplaced
    ]
    ingress_steps.append({**step, "label": "corrected", "want_verdict": "ADMIT"})
    add("d28-read-presentation-retry", ["SL-GRNT-014"], "multi_step_journal",
        {"journal": read["journal"], "steps": ingress_steps}, "ADMIT", None,
        "An object in the wrong evidence slot refuses before recording the invocation nonce.")

    # Verify the signed local request network before accepting the main-chain grant.
    foreign = copy.deepcopy(read)
    foreign["invocation"] = sl.sign_envelope({**read["invocation"]["payload"], "network": "regtest"},
                                             [rm._base_invocation_fixture()["_keys"]["agent_req"]["sk"]])
    foreign["expect_zero_writes"] = True
    add("d28-invocation-network-mismatch", ["SL-GRNT-005"], "invocation", foreign, "REFUSE", "CHAIN_MISMATCH",
        "A signed request whose network label conflicts with the pinned chain cannot consume the grant.")

    # Real target binding precedes economic admission even for a delegated tool.
    wrong_path = copy.deepcopy(inputs["d28-r85-budget-2"])
    wrong_path["executed_resource_path"] = "/workspace/other"
    wrong_path["expect_zero_writes"] = True
    add("d28-delegated-resource-mismatch", ["SL-GRNT-005"], "invocation", wrong_path,
        "REFUSE", "INVOKE_CONSTRAINT_FAILED",
        "The execution path must equal the signed tool path even when the input digest matches.")

    # Invalid size types never authorize a read. Both the actual size and
    # caller ceiling must satisfy the signed range.
    fx = rm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["where"]["max_bytes"] = {"range": ["0", "1024"]}
    rm._reanchor_grant(fx, gp)
    request = fx["invocation"]["payload"]
    steps = [{"label": "unobserved-size", "kind": "invocation", "chain": fx["chain"],
              "invocation": fx["invocation"], "bundle": fx["bundle"], "executor_cfg": fx["executor_cfg"],
              "actual_message_meta": {"folder": request["arguments"]["folder"]},
              "want_verdict": "REFUSE", "want_refusal": "INVOKE_CONSTRAINT_FAILED", "expect_entries_delta": 0}]
    for label, limit, observed, verdict in (
        ("boolean-size", "1024", True, "REFUSE"),
        ("request-over-cap", "1025", "512", "REFUSE"),
        ("at-cap", "1024", "1024", "ADMIT"),
    ):
        inv = sl.sign_envelope({**request, "arguments": {**request["arguments"], "max_bytes": limit}},
                               [fx["_keys"]["agent_req"]["sk"]])
        frame = {"label": label, "kind": "invocation", "chain": fx["chain"], "invocation": inv,
                 "bundle": fx["bundle"], "executor_cfg": fx["executor_cfg"], "want_verdict": verdict,
                 "actual_message_meta": {"folder": request["arguments"]["folder"], "size_bytes": observed}}
        if verdict == "REFUSE":
            frame.update(want_refusal="INVOKE_CONSTRAINT_FAILED", expect_entries_delta=0)
        steps.append(frame)
    add("d28-read-actual-and-request-limits", ["SL-GRNT-005"], "multi_step_journal",
        {"journal": fx["journal"], "steps": steps}, "ADMIT", None,
        "A read checks the observed size and the requested ceiling separately before reservation.")


def _grant_recovery(inputs, add):
    """A later child cannot recreate lost accounting on the parent."""
    fx = rm._delegation_fx()
    parent, leaf = fx["bundle"]["grants"]
    old_height = parent["payload"]["not_before_height"]
    child = sl.sign_envelope({**leaf["payload"], "not_before_height": old_height + 1}, [fx["_del_k"]["sk"]])
    child_id = sl.object_id(child["payload"])
    ip = copy.deepcopy(fx["invocation"]["payload"])
    proof = ip["proof_path"][1]
    proof["grant_id"] = child_id
    digest = sl.signing_digest({"genesis": rm.GENESIS_MAIN, "grant_content_addr": sl.content_addr(child),
                                "grant_id": child_id, "type": "seallink-issuance/1"})
    fx["chain"]["txs"][proof["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x01, digest.hex()).hex()
    fx["bundle"]["grants"] = [parent, child]
    fx["invocation"] = sl.sign_envelope(ip, [fx["_keys"]["agent_req"]["sk"]])
    # Choose the parent start as the boundary, keeping a distinct later child window.
    ch = fx["chain"]
    h = next((bh for bh, n in ch["blocks"].items() if n == old_height), rm._h32("d28-recovery-at-parent-start"))
    ch["blocks"][h] = old_height
    previous = max((tx["block_time"] for tx in ch["txs"].values() if tx.get("confirmed_height", old_height + 1) <= old_height and "block_time" in tx), default=ip["iat"] - 300)
    ch.setdefault("block_times", {})[str(old_height)] = previous
    body = {"fenced_at": previous - 7201, "boundary_height": old_height,
            "boundary_header_time": previous, "block_hash": h, "prev_write_token": 1, "new_write_token": 2}
    for lost in (False, True):
        journal = {"journal_id": rm._h32("d28-parent-recovery"),
                   "initial_entries": [{"kind": "recovery", "body": {**body, "prior_store_lost": lost}}]}
        case = {**fx, "journal": journal, "expect_zero_writes": lost}
        add("d28-delegated-fence-" + ("lost" if lost else "in-place"), ["SL-GRNT-010", "SL-GRNT-014"], "invocation",
            case, "REFUSE" if lost else "ADMIT", "QUOTA_EXCEEDED" if lost else None,
            "A parent beginning exactly at the fence remains exhausted after store loss even if the child starts later.")

    start = copy.deepcopy(inputs["d26-fix13-fork2-invocation-dormant-hash-manifest-disclosed-admit"])
    start["journal"] = copy.deepcopy(inputs["d28-recovery-store-lost"]["journal"])
    start["expect_zero_writes"] = True
    add("d28-session-start-lost-quota", ["SL-GRNT-014"], "invocation", start, "REFUSE", "QUOTA_EXCEEDED",
        "A regular agent session start consumes its grant quota even though emergency halt is zero debit.")


def _session_authority(inputs, add):
    """Both open and bearer use check the target and the real session scope."""
    fixture = inputs["d24-fix12-f31-session-quotas-cap-enforced-refuse"]
    original_open = fixture["steps"][0]
    original_use = fixture["steps"][1]

    # The issuer name alone cannot authorize an open against a new mailbox registration.
    invalid = copy.deepcopy(fixture)
    invalid["steps"] = invalid["steps"][:1]
    target = original_use["target"]
    invalid["executor_cfg"]["mailbox_bindings"][target]["registration"]["txid"] = rm._h32("d28-reprovisioned")
    invalid["steps"][0].update(want_verdict="REFUSE", want_refusal="GRANT_TARGET_UNAUTHORIZED", expect_zero_writes=True)
    invalid["steps"][0].pop("expect_bearer_token", None)
    add("d28-session-reprovisioned-target", ["SL-GRNT-013"], "session_lifecycle", invalid,
        "ADMIT", None, "A session cannot open against a mailbox provisioned for a different registration.")

    # A failed proof type check and an unprovisioned mailbox must leave the
    # legitimate session and its only debit available across restart.
    malformed = copy.deepcopy(original_open)
    malformed["bundle"]["grants"] = [original_open["session_open"]]
    malformed.update(label="wrong-object", want_verdict="REFUSE", want_refusal="WIRE_TYPE", expect_zero_writes=True)
    malformed.pop("expect_bearer_token", None)
    wrong = {**original_use, "label": "unprovisioned", "target": "mailbox:id/alice:other",
             "want_verdict": "REFUSE", "want_refusal": "GRANT_TARGET_UNAUTHORIZED", "expect_zero_writes": True}
    retry = {**fixture, "steps": [malformed, original_open, wrong, {"kind": "replay_restart", "label": "restart"},
                                   original_use, fixture["steps"][-1]]}
    add("d28-session-recoverable-admission", ["SL-GRNT-013"], "session_lifecycle", retry,
        "ADMIT", None, "Reject a misplaced grant and foreign mailbox without losing the one valid session debit.")

    # Restoring a pre-provisioned grant pin must not permit quota spend after
    # loss. A regular start refuses while the emergency halt remains available.
    stale = copy.deepcopy(inputs["d26m-s10-zero-debit-halt-bearer-1st-admit-2nd-refuse"])
    opened = stale["steps"][0]
    payload = opened["session_open"]["payload"]
    grant = opened["bundle"]["grants"][0]["payload"]
    token = rm._h32("d28-recovered-session")
    sid = sl.object_id(payload)
    stale["journal"] = copy.deepcopy(inputs["d28-recovery-store-lost"]["journal"])
    stale["journal"]["sessions"] = {sl.sha256(token.encode()).hex(): {
        "closed": False, "session_id": sid, "grant_id": sl.object_id(grant), "slot_binding": payload["slot_binding"],
        "exp": payload["exp"], "quotas": payload["quotas"], "proof_path": payload["proof_path"],
        "root_recent_height": opened["chain"]["blocks"][grant["recent_block"]],
    }}
    start, stop = stale["steps"][1], stale["steps"][3]
    start.update(token=token, want_verdict="REFUSE", want_refusal="QUOTA_EXCEEDED", expect_zero_writes=True)
    stop.update(token=token)
    stale["steps"] = [start, stop]
    add("d28-bearer-recovered-token-halt", ["SL-GRNT-013", "SL-GRNT-014"], "session_lifecycle", stale,
        "ADMIT", None, "A restored token cannot spend a pre-loss quota, but can halt an existing delegated service.")


def _migration_evidence(inputs, add):
    """Check predecessor discovery, embedded signatures, and both chain pins."""
    source = inputs["d26m-s7-mig-spend-eq-cre-admit"]
    seed = source["journal"]
    activation = {k: v for k, v in source.items() if k != "journal"}
    # A full lookup map may carry unrelated archived outpoints. They are hints,
    # never evidence for a different seal. The matching hint names the real spend.
    full = copy.deepcopy(source)
    seal = full["export_bundle"]["fencing_statement"]["payload"]["subject"]["predecessor_grant_seals"][0]
    spender = full["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"]
    hints = {f"{rm._h32(f'd28-archived-{n}')}:{n}": rm._h32(f"d28-spend-{n}") for n in range(254)}
    hints[f"{rm._h32('d28-last-lookup')}:4294967295"] = rm._h32("d28-last-spend")
    hints[f"{seal['txid']}:{seal['vout']}"] = spender
    full["predecessor_seal_spend_hints"] = hints
    add("d28-migration-full-hint-map", ["SL-SERV-005"], "migration", full, "ADMIT", None,
        "An exact 256-entry hint map accepts canonical uint32 keys without promoting unrelated hints to evidence.",
        module="service-migration")

    # A migration cannot substitute a majority threshold above the number
    # of declared signers, even if the contained signature bytes are valid.
    threshold = copy.deepcopy(source)
    threshold["export_bundle"]["fencing_statement"]["signatures"]["policy"]["m"] = 2
    threshold["expect_zero_writes"] = True
    add("d28-migration-threshold", ["SL-SERV-005"], "migration", threshold, "REFUSE", "WIRE_SIGNATURE",
        "A one-key fence with a two-signature threshold fails the nested signing policy check.", module="service-migration")

    # Authenticate each envelope independently. Foreign snapshots and cross-chain
    # signatures must not consume the valid activation or its holder assent.
    steps = []
    alternate = inputs["d17-mut-confirmed-height-zero-admit"]["chain"]
    signer_source = mc6._kp("mig-srk-d26m-mp-heq")["sk"]
    signer_dest = mc6._kp("mig-drk-d26m-mp-heq")["sk"]
    for field in ("snapshot", "migration", "fencing_statement", "dest_accept_stmt"):
        item = copy.deepcopy(activation)
        if field == "snapshot":
            item["chain"] = alternate
        else:
            container = item["export_bundle"] if field == "fencing_statement" else item
            signed = container[field]
            change = {"network": "regtest"} if field == "migration" else {"genesis": alternate["genesis"]}
            signer = signer_dest if field == "dest_accept_stmt" else signer_source
            container[field] = sl.sign_envelope({**signed["payload"], **change}, [signer])
        steps.append({**item, "kind": "migration", "label": field, "want_verdict": "REFUSE",
                      "want_refusal": "CHAIN_MISMATCH", "expect_entries_delta": 0})
    steps.append({**activation, "kind": "migration", "label": "corrected", "want_verdict": "ADMIT"})
    add("d28-migration-partition-retry", ["SL-SERV-005"], "multi_step_journal",
        {"journal": seed, "steps": steps}, "ADMIT", None,
        "Both source and destination statements must use the migration chain. Correcting a mismatch permits retry.",
        module="service-migration")

    # A valid holder assent needs live holder registration evidence.
    absent = copy.deepcopy(source)
    holder = absent["migration"]["payload"]["holder"]["name"]
    absent["chain"]["names"].pop(holder)
    absent["chain"].get("name_registrations", {}).pop(holder, None)
    absent["expect_zero_writes"] = True
    add("d28-migration-holder-unavailable", ["SL-SERV-005"], "migration", absent, "REFUSE", "NAME_NOT_FOUND",
        "A signed migration assent cannot replace the holder's required chain record.", module="service-migration")

    # Damaged destination acceptance cannot persist a holder closure. The
    # same evidence with a verified acceptance durably records it exactly once.
    closure = copy.deepcopy(inputs["d26m-s7-mig-0b-auth-fenced-refuse"])
    closure.pop("journal")
    damaged = copy.deepcopy(closure["dest_accept_stmt"])
    damaged["signatures"]["sigs"][0]["sig"] = "00" * 64
    step = {**closure, "kind": "migration", "want_verdict": "REFUSE", "want_refusal": "CRED_ISSUER_CLOSED"}
    add("d28-migration-holder-closure-retry", ["SL-SERV-005"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28-authenticated-holder")},
        "steps": [{**step, "label": "damaged", "dest_accept_stmt": damaged, "expect_entries_delta": 0},
                  {**step, "label": "authentic", "expect_entries_delta": 1, "expect_closures_delta": 1},
                  {"kind": "replay_restart", "label": "restart"},
                  {**step, "label": "retry", "expect_entries_delta": 0, "expect_closures_delta": 0}]},
        "ADMIT", None, "A verified destination acceptance authorizes a durable holder closure, even on refusal.",
        module="service-migration")


def _federation_admission(inputs, add):
    """Check cross-chain, recipient, local trust, and lost-quota gates."""
    source = inputs["d26m-s7-fed-p2-valid-admit"]
    peer_ctx = {**source["peer_ctx"], "manifests": source["manifests"]}
    step = {"kind": "federation", "chain": source["chain"], "grant": source["grant"],
            "peer_ctx": peer_ctx, "policy": source["policy"]}
    # A second trusted peer is still not the named recipient. Refusals
    # preserve the same approval for the correct destination and chain.
    wrong_peer = {**peer_ctx, "peer_id": "id/other"}
    also_trusted = {**source["policy"], "trusted_peers": [peer_ctx["peer_id"], "id/other"]}
    other_chain = inputs["d17-mut-confirmed-height-zero-admit"]["chain"]
    add("d28-disclosure-recipient-and-chain", ["SL-SERV-004"], "multi_step_journal",
        {"journal": source["journal"], "steps": [
            {**step, "label": "chain", "chain": other_chain, "want_verdict": "REFUSE",
             "want_refusal": "CHAIN_MISMATCH", "expect_entries_delta": 0},
            {**step, "label": "peer", "peer_ctx": wrong_peer, "policy": also_trusted,
             "want_verdict": "REFUSE", "want_refusal": "FEDERATION_POLICY_DENIED", "expect_entries_delta": 0},
            {**step, "label": "corrected", "want_verdict": "ADMIT"},
        ]}, "ADMIT", None, "A valid approval is usable only on its chain and by the exact peer it names.",
        module="federated-screening")

    # A missing recipient registration cannot be inferred from L2 approval.
    missing = copy.deepcopy(source)
    recipient = peer_ctx["peer_id"]
    missing["chain"]["names"].pop(recipient)
    missing["chain"].get("name_registrations", {}).pop(recipient, None)
    missing["expect_zero_writes"] = True
    add("d28-disclosure-peer-unavailable", ["SL-SERV-004"], "federation", missing, "REFUSE", "NAME_NOT_FOUND",
        "The signed grant and approval do not replace the live named recipient record.", module="federated-screening")

    # A recovered service with missing accounting cannot spend either phase
    # of an old grant, even with a still-valid single-use approval.
    screen = {"phase": "screening", "peer_id": recipient, "issuance_txid": peer_ctx["issuance_txid"]}
    exhausted = {**step, "want_verdict": "REFUSE", "want_refusal": "QUOTA_EXCEEDED", "expect_entries_delta": 0}
    add("d28-disclosure-lost-accounting", ["SL-SERV-004", "SL-GRNT-014"], "multi_step_journal",
        {"journal": inputs["d28-recovery-store-lost"]["journal"], "steps": [
            {**exhausted, "label": "screen", "peer_ctx": screen},
            {"kind": "replay_restart", "label": "restart"},
            {**exhausted, "label": "disclose"},
        ]}, "ADMIT", None, "Store loss exhausts both screening and disclosure limits across restart.",
        module="federated-screening")

    # A spent seal only becomes durable after authenticating the local L2
    # configuration. Correcting the native origin list allows one closure.
    spent = inputs["d26m-s7-fed-p2-spent-seal-auth-fenced-refuse"]
    preauth = {"kind": "federation", "chain": spent["chain"], "grant": spent["grant"],
               "peer_ctx": {**spent["peer_ctx"], "manifests": spent["manifests"]},
               "policy": spent["policy"], "want_verdict": "REFUSE", "want_refusal": "SEAL_SPENT"}
    bad = {**spent["policy"], "executor_cfg": {"allowed_fido2_origins": ["ios:bundle-id:good", "https://example.org"]}}
    add("d28-disclosure-closure-preauth", ["SL-SERV-004"], "multi_step_journal",
        {"journal": {"journal_id": rm._h32("d28-preauth")}, "steps": [
            {**preauth, "label": "invalid-local-policy", "policy": bad, "expect_entries_delta": 0},
            {**preauth, "label": "authenticated", "expect_entries_delta": 1, "expect_closures_delta": 1},
        ]}, "ADMIT", None, "Invalid local origin configuration cannot commit a disclosure closure.",
        module="federated-screening")


def _grant_evidence_boundaries(inputs, add):
    """Distinguish unavailable contract evidence from a merely shallow spend."""
    # A seal present in the mempool is not a confirmed binding yet.
    pending = copy.deepcopy(inputs["d17-mut-contract-seal-depth-insufficient-unavailable-refuse"])
    creation = pending["bundle"]["contract"]["seal"]["txid"]
    tx = pending["chain"]["txs"][creation]
    for key in ("confirmed_height", "block_hash", "block_time"):
        tx.pop(key)
    tx["in_mempool"] = True
    pending["expect_zero_writes"] = True
    add("d28-contract-seal-awaiting-confirmation", ["SL-GRNT-005"], "invocation", pending,
        "REFUSE", "CONTRACT_SEAL_MISSING", "A mempool seal is missing the required confirmation, even when its script matches.",
        normalize_chain=False)

    # A screening call cannot downgrade its underlying contract's risk class.
    screen = copy.deepcopy(inputs["d19-mc6-cfw-contract-closure-via-fed-refuse"])
    screen["chain"]["now"] += 4000
    screen["journal"] = {"journal_id": rm._h32("d28-screening-freshness")}
    screen["expect_zero_writes"] = True
    add("d28-screening-contract-freshness", ["SL-SERV-004"], "federation", screen, "REFUSE", "CHAIN_TIP_STALE",
        "A tip valid for Class 2 screening can still be stale for its Class 1 contract.",
        module="federated-screening")

    # A fully provisioned node can support every registered module at once.
    add("d28-all-registered-modules", ["SL-GRNT-014"], "init_verifier",
        {"enabled_modules": ["core", "artifact-notarization", "bearer-sessions", "federated-screening",
                             "service-migration", "webauthn-fido2"]},
        "ADMIT", None, "A complete implementation may opt into all five modules alongside core.")


def _migration_origin_status(inputs, add):
    """Preserve hard origin errors while verifying a migration fence."""
    # Use a signed statement claiming a holder identity with a known closure.
    # This exercises the live origin gate before the later issuer match.
    fixture = copy.deepcopy(inputs["d19-mc6-mig-holder-autonomous-origin-admit"])
    fence = fixture["export_bundle"]["fencing_statement"]["payload"]
    fence["issuer"] = fixture["migration"]["payload"]["holder"]
    fixture["export_bundle"]["fencing_statement"] = sl.sign_envelope(fence, [mc6._kp("mig-ho-src-rk")["sk"]])
    origin = fixture.pop("origin_bundle")
    oid = sl.object_id(origin["origin"]["payload"])
    fixture["origin_bundles_by_oid"] = {oid: origin}
    issuer = origin["origin"]["payload"]["issuer"]
    digest = sl.sha256(sl.jcs_encode(issuer["role_policy"])).hex()
    role = {"subject_kind": "role", "role": "cred", "name": issuer["name"],
            "registration": issuer["registration"], "policy_sha256": digest, "cutoff_height": 0}
    reg = role["registration"]
    key = f"role:CRED_ISSUER_CLOSED:{role['name']}:{reg['txid']}:{reg['vout']}:{digest}"
    for label, scope, subject, code in (
        ("ended", f"origin:{oid}", {"subject_kind": "origin", "subject_id": oid}, "SUBJECT_ENDED"),
        ("closed-issuer", key, role, "CRED_ISSUER_CLOSED"),
    ):
        closure = {"cause": code, "subject": subject, "observed_at": fixture["chain"]["now"],
                   "observed_height": fixture["chain"]["tip_height"]}
        journal = {"journal_id": rm._h32("d28-fence-" + label), "closures": {scope: closure}}
        add("d28-migration-fence-" + label, ["SL-SERV-005"], "migration",
            {**fixture, "journal": journal, "expect_zero_writes": True}, "REFUSE", code,
            "The destination preserves an authenticated origin status error from the presented fence.",
            module="service-migration")
