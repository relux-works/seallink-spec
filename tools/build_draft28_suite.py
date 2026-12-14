"""Targeted portable regression controls for Unit 1 draft.28."""


def add_draft28_conformance_cases(cases, add):
    """Append independently checked rows to the existing three-shard suite."""
    from build_draft28_identity import add_identity_cases
    from build_draft28_origins import add_origins_cases
    from build_draft28_journal import add_journal_cases
    from build_draft28_closure_identity import add_closure_identity
    from build_draft28_closure import add_closure_cases

    add_wire_cases(cases, add)
    add_history_cases(cases, add)
    add_guardianship_cases(cases, add)
    add_contract_cases(cases, add)
    add_log_window_cases(cases, add)
    add_grant_cases(cases, add)
    add_log_controls(cases, add)
    add_origin_configuration(cases, add)
    add_formation_and_promotion_cases(cases, add)
    add_replay_and_migration_cases(cases, add)
    add_spv(cases, add)
    add_identity_cases(cases, add)
    add_origins_cases(cases, add)
    add_journal_cases(cases, add)
    # The final closure controls derive from rows built above, including
    # the origin and journal fixtures, so they run after every base group.
    add_closure_identity(cases, add)
    add_closure_cases(cases, add)
    add_external_audit_regressions(cases, add)
    add_premerge_identity(cases, add)
    add_premerge_wire(cases, add)
    add_premerge_tier2(cases, add)
    add_premerge_ledger(cases, add)
    add_premerge_origin(cases, add)
    add_premerge_guardian(cases, add)
    add_premerge_logs(cases, add)
    add_premerge_contracts(cases, add)
    add_premerge_journal(cases, add)
    add_premerge_sessions(cases, add)
    add_alexis_d28_regressions(cases, add)


def add_premerge_identity(cases, add):
    """Pre-merge round 2: statement heads, root rotation and SL-IDEN-003."""
    import copy
    import json
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    source = {case["id"]: case["inputs"] for case in cases}
    fx = rm._base_invocation_fixture()
    reg, owner = fx["_alice_reg"], fx["_alice_owner_pol"]
    now, tip = fx["chain"]["now"], fx["chain"]["tip_height"]
    issuer = {"name": "id/alice", "owner_policy": owner, "registration": reg}

    def alice(value, *extra):
        chain = copy.deepcopy(fx["chain"])
        chain["names"]["id/alice"] = sv.make_name_history("id/alice", reg, owner, value, extra_updates=list(extra))
        return chain

    # H-S1-12 (D28P2-FORK-2): a host pins only the confirmed live link.grant, so a
    # later 0x0b(role="grant") break can always close the pinned policy.
    old, safe = fx["_keys"]["alice_gr"], rm._kp("d28p2-rr-safe")
    first = sv.make_name_history("id/alice", reg, owner, {"link": {"grant": old["xonly"]}})["updates"][-1]["txid"]

    def grant_break(key, h_c, spent):
        brk = {"compromised_policy": {"m": 1, "pks": [key["xonly"]]}, "genesis": rm.GENESIS_MAIN, "h_c": h_c,
               "issuer": {"name": "id/alice", "registration": reg}, "name_input": {"txid": spent, "vout": 0},
               "role": "grant", "type": "seallink-credential-break/1"}
        return sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()

    def rotate(new, signer):
        return sl.sign_envelope({
            "genesis": rm.GENESIS_MAIN, "issuer": issuer, "network": "main", "not_after": now + 3600,
            "not_before": now - 60, "seq": 1, "statement_kind": "root-rotate",
            "subject": {"host_id": "id/mail-host-a", "new_role_policy": {"m": 1, "pks": [new["xonly"]]}},
            "type": "seallink-statement/1"}, [signer["sk"]])

    rotated = {"confirmed_height": tip - 10, "txid": rm._h32("d28p2-rr-rotation"), "value": {"link": {"grant": safe["xonly"]}}}
    pinned = {"expected_policy": {"m": 1, "pks": [old["xonly"]]}, "kind": "statement", "local_host_id": "id/mail-host-a"}
    add("d28-root-rotate-confirmed-grant", ["SL-IDEN-012"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28p2-root-rotate")},
        "steps": [
            {**pinned, "chain": alice({"link": {"grant": old["xonly"]}}), "expect_entries_delta": 0,
             "label": "off-chain-policy", "statement": rotate(rm._kp("d28p2-rr-attacker"), old),
             "want_refusal": "WIRE_SIGNATURE", "want_verdict": "REFUSE"},
            {**pinned, "chain": alice({"link": {"grant": old["xonly"]}}, rotated, {
                "confirmed_height": tip, "opreturn_hex": grant_break(safe, tip, rotated["txid"]),
                "txid": rm._h32("d28p2-rr-safe-break"), "value": rotated["value"]}),
             "expect_entries_delta": 0, "label": "live-grant-broken-at-tip", "statement": rotate(safe, old),
             "want_refusal": "CRED_ISSUER_CLOSED", "want_verdict": "REFUSE"},
            {**pinned, "chain": alice({"link": {"grant": old["xonly"]}}, {**rotated, "opreturn_hex": grant_break(old, tip - 10, first)}),
             "expect_entries_delta": 1, "label": "confirmed-grant-after-break", "statement": rotate(safe, safe),
             "want_verdict": "ADMIT"},
        ],
    }, "ADMIT", None,
        "A root-rotate re-pins only to the confirmed live link.grant that no 0x0b break has closed at the tip.")

    # H-S1-13 and NB-S1-03 (SL-IDEN-003): a disclosed auth key and every policy a
    # verified manifest reveals join the key sets checked against dormant pins.
    own_x = owner["pk"][2:]
    auth, seal_key = rm._kp("d28p2-auth-key"), rm._kp("d28p2-auth-seal")
    seal_txid = rm._h32("d28p2-auth-seal-tx")
    seal_pol = {"kind": "key", "pk": seal_key["comp"]}
    entry = {"type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice", "salt": rm._h32("d28p2-auth-salt"),
             "label": "login", "key": auth["xonly"], "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_pol}}
    root, proofs = sl.build_salted_set_merkle([entry], depth=16, mask_seed=sl.sha256(b"d28p2-auth-mask"))
    head = {"type": "seallink-set-head/1", "network": "main", "owner": "id/alice", "set_kind": "auth", "seq": 1,
            "merkle_root": root}
    auth_man = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
                "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(head)}}}

    def pin(*keys):
        return {"p": sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted(keys)})).hex()}

    auth_chain = alice({"link": {"cred": pin(own_x, auth["xonly"])}, "m": {"h": sl.content_addr(auth_man), "s": 1}})
    auth_chain["txs"][seal_txid] = {
        "confirmed_height": 749000, "block_hash": fx["chain"]["names"]["id/alice"]["updates"][-1]["block_hash"],
        "inputs": [sv.make_segwit_input(rm._h32("d28p2-auth-seal-in"), 0)],
        "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol)[0].hex(), "value_sat": 1000}}}
    nonce = rm._h32("d28p2-auth-nonce")
    challenge = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": rm.GENESIS_MAIN,
        "service_id": "https://svc.example", "name": "id/alice", "nonce": nonce, "issued_at": now - 10,
        "expires_at": now + 60, "auth_alg": "bip340", "auth_pubkey": auth["xonly"]}, [auth["sk"]])
    k1, k2, k3 = (rm._kp("d28p2-nb03-" + t) for t in ("k1", "k2", "k3"))
    grant = {"m": 1, "pks": sorted([k1["xonly"], k2["xonly"]])}
    revealing = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
                 "role_policies": {"cred": {"m": 1, "pks": sorted([k2["xonly"], k3["xonly"]])}}}
    receipt = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
               "service": {"service_type": "mail", "actions": [], "endpoint": "https://alice.example/mail",
                           "receipt_key": k2["xonly"]}}
    stored = alice({"link": {"grant": pin(*grant["pks"])}, "m": {"h": sl.content_addr(receipt), "s": 1}})
    stored["manifests"][sl.content_addr(receipt)] = receipt
    profile = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": rm.GENESIS_MAIN, "issuer": issuer,
        "statement_kind": "profile-section", "subject": {"section_kind": "example.com/bio"},
        "body_sha256": rm._h32("d28p2-nb03-bio"), "seq": 1, "not_before": now - 10, "not_after": now + 3600},
        [k1["sk"]], policy_pks=grant["pks"], m=1)
    refused = {"expect_closures_delta": 0, "expect_entries_delta": 0, "want_refusal": "NAME_VALUE_INVALID",
               "want_verdict": "REFUSE"}
    add("d28-sl-iden-003-disclosed-keys", ["SL-IDEN-003"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28p2-sl-iden-003"), "auth_nonces": {nonce: {
            "purpose": "auth-challenge", "service_id": "https://svc.example", "issued_at": now - 10,
            "expires_at": now + 60}}},
        "steps": [
            {**refused, "auth_proof": {"head": head, "entry": entry, "proof": proofs[sl.signing_digest(entry).hex()]},
             "chain": auth_chain, "challenge": challenge, "kind": "auth_challenge", "label": "auth-key-in-owner-pin",
             "manifests": {"id/alice": auth_man}, "service_id": "https://svc.example"},
            {**refused, "chain": alice({"link": {"grant": pin(*grant["pks"]), "cred": pin(k2["xonly"], k3["xonly"])},
                                        "m": {"h": sl.content_addr(revealing), "s": 1}}),
             "kind": "statement", "label": "revealed-cred-policy", "owner_manifest": revealing, "statement": profile},
            {**refused, "chain": stored, "kind": "statement", "label": "stored-receipt-key", "statement": profile},
            # With a disjoint key the challenge passes SL-IDEN-003 and stops at the seal stage.
            {"cause": "SEAL_SPENT", "expect_closures_delta": 1, "kind": "record_closure", "label": "seal-spent",
             "observed_at": now, "observed_height": tip,
             "subject": {"outpoint": {"txid": seal_txid, "vout": 0}, "subject_kind": "seal"}},
            {**refused, "auth_proof": {"head": head, "entry": entry, "proof": proofs[sl.signing_digest(entry).hex()]},
             "chain": alice({"m": {"h": sl.content_addr(auth_man), "s": 1}}), "challenge": challenge,
             "kind": "auth_challenge", "label": "durable-seal-closure", "manifests": {"id/alice": auth_man},
             "service_id": "https://svc.example", "want_refusal": "SEAL_SPENT"},
        ],
    }, "ADMIT", None,
        "A disclosed auth key, a manifest-revealed role policy and a stored manifest's receipt key all join SL-IDEN-003, "
        "which a challenge passes before its seal stage.")

    # SWARM H-S1-11: the same multi-key search on the standalone set-entry path.
    shared = copy.deepcopy(source["d16-mut-set-entry-auth-collides-dormant-pin-refuse"])
    disclosed = shared["entry_proof"]["entry"]["key"]
    history = shared["chain"]["names"]["id/alice"]["updates"]
    owner_key = history[-1]["owner_policy"]["pk"][2:]
    for upd in history:
        parsed = sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))
        value = json.loads(parsed["value_bytes"])
        value["link"]["notary"] = pin(disclosed, owner_key)
        extra = {"rand": parsed["rand_bytes"]} if upd["op"] == "NAME_FIRSTUPDATE" else {}
        upd["output_script_hex"] = sl.encode_name_output(
            upd["op"], bytes.fromhex(parsed["trailing_script_pubkey"]), name=parsed["name_bytes"],
            value=sl.jcs_encode(value), **extra).hex()
    add("d28-set-entry-auth-key-in-owner-pin", ["SL-IDEN-003"], "set_entry", shared, "REFUSE",
        "NAME_VALUE_INVALID", "A dormant pin over a disclosed auth key and an owner key collides with SL-IDEN-003.")


def add_premerge_wire(cases, add):
    """Pre-merge round 2: wire pipeline, SSRF, FIDO2 origins and action profile overrides."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl

    rows = {case["id"]: case["inputs"] for case in cases}

    # The development flag gates an https://localhost origin as well (PRERC1 H-03).
    flag_off = copy.deepcopy(rows["d25-fix13-l12-auth-challenge-localhost-https-admit"])
    flag_off["allow_localhost_fido2"] = False
    add("d28-localhost-https-needs-flag", ["SL-IDEN-005", "SL-WIRE-012"], "auth_challenge", flag_off,
        "REFUSE", "WIRE_SIGNATURE",
        "An otherwise valid https://localhost assertion is refused without the local development flag.",
        module="webauthn-fido2")

    # Steps 1-5 precede the untyped clause ceiling, which therefore measures canonical bytes.
    add("d28-clause-canonical-before-ceiling", ["SL-WIRE-018", "SL-WIRE-013"], "raw_wire",
        {"allow_untyped": True, "raw_bytes_utf8": '{"text":"' + "\\u0061" * 11000 + '"}'},
        "REFUSE", "WIRE_NOT_CANONICAL",
        "A non-canonical clause whose canonical form fits the ceiling fails the canonical step, not the size step.")

    # Staging verifies every embedded envelope of the export bundle like activation does.
    staged = copy.deepcopy(rows["d26m-s7-mig-spend-eq-cre-admit"])
    seed = staged.pop("journal")
    bundle = staged["export_bundle"]
    bundle["holder_assent"] = staged.pop("holder_assent")
    bundle["dest_accept_stmt"] = staged.pop("dest_accept_stmt")
    fence = bundle["fencing_statement"]["payload"]
    public = rows["d15-transport-mls-admit"]["statement"]["payload"]
    binding = copy.deepcopy(public)
    binding["subject"].update(transport="org.example/opaque", endpoint="did:web:169.254.169.254")
    branch = {"kind": "branch", "template": "either_of_2", "keys": {
        "a": {"m": 2, "pks": sorted(rm._kp(f"d28-carrier-branch-{i}")["comp"] for i in range(2))},
        "b": rm._kp("d28-carrier-branch-b")["comp"]}}
    control = copy.deepcopy(bundle)
    control["holder_assent"]["payload"]["party_role"] = "holder\u0007"
    variants = (
        ("fido2", {**bundle, "fencing_statement": sl.sign_envelope(
            public, [sl.deterministic_p256_privkey("d28-carrier-fido2")], alg="fido2-es256", rp_id="example.org")},
         "ACTION_UNSUPPORTED"),
        ("string", control, "WIRE_STRING"),
        ("locator", {**bundle, "fencing_statement": sl.sign_envelope(binding, [rm._kp("d28-carrier-locator")["sk"]])},
         "WIRE_STRING"),
        ("script", {**bundle, "fencing_statement": sl.sign_envelope(
            {**fence, "issuer": {**fence["issuer"], "owner_policy": branch}}, [rm._kp("d28-carrier-script")["sk"]])},
         "CHAIN_SCRIPT_UNSUPPORTED"),
    )
    common = {**staged, "kind": "migration", "mode": "stage", "expect_entries_delta": 0}
    add("d28-migration-stage-carrier-passes", ["SL-SERV-003", "SL-WIRE-018"], "multi_step_journal",
        {"journal": seed, "steps": [
            *({**common, "label": label, "export_bundle": carrier, "want_verdict": "REFUSE", "want_refusal": code}
              for label, carrier, code in variants),
            {**common, "label": "staged", "export_bundle": bundle, "want_verdict": "ADMIT"},
        ]}, "ADMIT", None,
        "Staging refuses a disabled FIDO2 envelope, a bad string, a private locator and an invalid script policy.",
        module="service-migration")

    # A local override of a registered action keeps the registry's types but applies its other fields.
    read = copy.deepcopy(rows["d7-b01-control-owner-mailbox-admit"])
    eref = copy.deepcopy(rows["d19-mc6-bgc-eref-nonmut-disallowed-action-refuse"])
    read_seed = read.pop("journal")
    eref.pop("journal")

    def override(base, action, fields, label, verdict, code):
        step = copy.deepcopy(base)
        step["executor_cfg"]["action_profiles"] = {action: fields}
        return {**step, "kind": "invocation", "label": label, "want_verdict": verdict, "want_refusal": code,
                **({"expect_entries_delta": 0} if code else {})}

    quota = [{"kind": "seallink/count", "resource": "{target}", "unit": "reads"}]
    add("d28-registered-profile-override", ["SL-GRNT-005", "SL-WIRE-017"], "multi_step_journal",
        {"journal": read_seed, "steps": [
            override(read, "mail/read", {"required_quotas": quota}, "quota", "REFUSE", "QUOTA_EXCEEDED"),
            override(read, "mail/read", {"requires_contract": True}, "contract", "REFUSE", "GRANT_CONTRACT_REQUIRED"),
            override(eref, "agent/brief", {"allows_executor_ref": True}, "executor-ref", "REFUSE",
                     "GRANT_EXECUTOR_REF_FORBIDDEN"),
            override(read, "mail/read", {"arg_types": {"folder": "uint53"}}, "types", "ADMIT", None),
        ]}, "ADMIT", None,
        "Operator fields tighten a registered profile, the executor_ref ban covers quota-consuming actions, and types stay registered.")

    # Opaque addresses and relying party IDs cannot name a local host.
    base = rows["d15-transport-mls-admit"]
    signer = rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]

    def binding_step(endpoint, label, verdict, code, *, rp_id=None):
        stmt = copy.deepcopy(base["statement"]["payload"])
        stmt["subject"].update(transport="org.example/opaque", endpoint=endpoint)
        step = {"kind": "statement", "label": label, "chain": copy.deepcopy(base["chain"]),
                "statement": sl.sign_envelope(stmt, [signer]), "want_verdict": verdict, "want_refusal": code,
                **({"expect_entries_delta": 0} if code else {})}
        if rp_id is not None:
            step["executor_cfg"] = {"expected_rp_id": rp_id}
        return step

    did_key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    add("d28-opaque-local-hosts", ["SL-IDEN-006", "SL-WIRE-012"], "multi_step_journal",
        {"journal": {"journal_id": rm._h32("d28-opaque-local-hosts")}, "steps": [
            binding_step("custom:localhost.", "root-dot", "REFUSE", "WIRE_STRING"),
            binding_step("custom:meta.internal.", "suffix-dot", "REFUSE", "WIRE_STRING"),
            binding_step("CUSTOM:foo:127.0.0.1", "second-segment", "REFUSE", "WIRE_STRING"),
            binding_step("did:web:localhost", "did-web", "REFUSE", "WIRE_STRING"),
            binding_step(did_key, "rp-id", "REFUSE", "WIRE_SIGNATURE", rp_id="sub.localhost"),
            binding_step(did_key, "did-key", "ADMIT", None),
        ]}, "ADMIT", None,
        "Trailing root dots, later segments and did:web hosts cannot reach a local host, nor can a localhost subdomain be an RP ID.")


def add_premerge_tier2(cases, add):
    """Pre-merge round 2: Tier-2 SPV pagination and custody."""
    import copy
    import build_draft11_suite as bd11
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    source = {case["id"]: case["inputs"] for case in cases}

    # A page may resume from the checkpoint returned with the cursor even when
    # it lies more than one block above it: here Page 3 after the published
    # post-registration header bridge, whose cursor sits 29 blocks lower.
    bridged = copy.deepcopy(source["d14-b08-tier2-post-fu-bridging-before-expiry-admit"])
    page2 = bridged["page"]
    probe = sv.Tier1Verifier(pinned_network=bridged["pinned_network"], pinned_genesis=page2["genesis"],
                             enabled_modules=sv.ALL_OPTIONAL_MODULES)
    found = probe.verify_tier2_name_history_page(
        page2, bridged["expected_owner_policy"], trusted_checkpoint=bridged["trusted_checkpoint"],
        expected_cursor=bridged["expected_cursor"])
    assert found.verdict == "ADMIT", found
    cursor, checkpoint = found.details["next_cursor"], found.details["next_header_checkpoint"]
    assert checkpoint["height"] > cursor["height"] + 1 and checkpoint["cursor_last_block_hash"] == cursor["last_block_hash"]
    page3 = {key: page2[key] for key in ("type", "network", "genesis", "name", "registration", "limit")}
    page3.update(headers=page2["headers"][-1:], updates=[], has_more=False, cursor_height=cursor["height"],
                 cursor_txid=cursor["txid"], cursor_vout=cursor["vout"], cursor_owner_policy=cursor["owner_policy"])
    bridged.update(page=page3, trusted_checkpoint=checkpoint, expected_cursor=cursor)
    add("d28-t2-bridge-resumes-from-bound-checkpoint", ["SL-ARTF-005"], "tier2_name_history", bridged,
        "ADMIT", None,
        "A page resumes from the next_header_checkpoint returned with its cursor, however far above the cursor it lies.",
        module="artifact-notarization")

    # Only that checkpoint can: one bound to another block (a different page or fork) cannot.
    spliced = copy.deepcopy(bridged)
    spliced["trusted_checkpoint"]["cursor_last_block_hash"] = source[
        "d14-b08-tier2-post-fu-bridging-before-expiry-admit"]["trusted_checkpoint"]["block_hash"]
    add("d28-t2-bridge-checkpoint-bound-to-other-block", ["SL-ARTF-005"], "tier2_name_history", spliced,
        "REFUSE", "TICKET_PROOF_INVALID",
        "A checkpoint more than one block above the cursor must name the cursor block in cursor_last_block_hash.",
        module="artifact-notarization")

    # A historical cursor rotated after at_height into a P2WSH branch policy.
    # Its owner may author SLNK frames, here a 0x0b, which Tier-2 cannot
    # evaluate: the page refuses as out of scope instead of erasing the frame.
    branchy = copy.deepcopy(source["d26m-s12d-t2-unk-p2wsh-admit"])
    page, cursor = branchy["page"], branchy["expected_cursor"]
    arbiter = rm._kp("d28-t2-branch-arbiter")
    owners = sorted([rm._kp("d28-t2-branch-a")["comp"], rm._kp("d28-t2-branch-b")["comp"]])
    branch_pol = {"kind": "branch", "template": "arbiter_or_both",
                  "keys": {"a": owners[0], "b": owners[1], "arbiter": arbiter["comp"]}}
    revoke = sl.encode_opreturn(0x0B, rm._h32("d28-t2-branch-0b"), loc_type=0x00, h_c=1)
    proof, header = bd11._build_synthetic_spv_proof(
        "d28-t2-branch", branch_pol, [arbiter["sk"]], page["name"], "{}", block_height=2, block_time=1795220060,
        opreturns=[revoke], prev_block_hash_le=bytes.fromhex(cursor["last_block_hash"])[::-1],
        witness_transform=lambda stack: [stack[1], b"", stack[-1]],
    )
    unknown = {"kind": "unknown_unspent_spk", "spk_hex": sl.compile_script_policy(branch_pol)[0].hex()}
    cursor.update(txid=sl.parse_raw_tx(bytes.fromhex(proof["prevout_tx_hex"]))["txid"], owner_policy=unknown)
    page.pop("final_owner_policy")
    page.update(updates=[proof], cursor_txid=cursor["txid"], cursor_owner_policy=unknown)
    page["headers"][-1]["header_hex"] = header.hex()
    add("d28-t2-branch-owner-after-at-height", ["SL-ARTF-005", "SL-LDGR-007"], "tier2_name_history", branchy,
        "REFUSE", "CHAIN_SCRIPT_UNSUPPORTED",
        "A post-at_height spend that reveals a branch owner policy refuses as out of Tier-2 scope, never as a custody break.",
        module="artifact-notarization")


def add_premerge_ledger(cases, add):
    """Pre-merge round 2: ledger observation, name policies and seals."""
    import copy
    import json
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {case["id"]: case["inputs"] for case in cases}
    h = rm._h32

    # H-S2-11: one MTP per height. The tip's block time is the tip MTP and a
    # confirmed transaction carries the block time of its own height.
    obs = copy.deepcopy(rows["d26m-s2-obs-bt-zero-val-mtp-zero-admit"]["chain"])
    obs.pop("manifests", None)
    obs["tip_median_time_past"] = 90
    tip_bt = copy.deepcopy(obs)
    tip_bt["block_times"][str(obs["tip_height"])] = 89
    add("d28-ledger-tip-block-time-below-mtp", ["SL-LDGR-015"], "chain_obs", {"chain": tip_bt},
        "REFUSE", "CHAIN_CLOCK_ERROR", "H-S2-11: block_times at the tip height is the tip median time past.",
        normalize_chain=False, allow_malformed_chain=True)
    tx_bt = copy.deepcopy(obs)
    tx_bt["blocks"][h("d28-ledger-blk-3")] = 3
    tx_bt["block_times"]["3"] = 50
    tx_bt["txs"][h("d28-ledger-tx-3")] = {"block_hash": h("d28-ledger-blk-3"), "block_time": 40,
                                         "confirmed_height": 3, "outputs": {}}
    add("d28-ledger-tx-block-time-mismatch", ["SL-LDGR-015"], "chain_obs", {"chain": tx_bt},
        "REFUSE", "CHAIN_CLOCK_ERROR", "H-S2-11: a confirmed transaction's block_time equals block_times at its height.",
        normalize_chain=False, allow_malformed_chain=True)

    # H-S2-09: no history exists above the observed tip, and each update of a
    # registration confirms before the previous one expires.
    future = copy.deepcopy(rows["d19-mc2-role-historical-ignores-mempool"])
    future["at_height"] = future["chain"]["tip_height"] + 1
    add("d28-ledger-name-at-height-above-tip", ["SL-LDGR-003", "SL-IDEN-004"], "name_resolve", future,
        "REFUSE", "NAME_HISTORY_UNAVAILABLE", "H-S2-09: a historical lookup above the observed tip has no history.",
        normalize_chain=False)
    gap = copy.deepcopy(rows["bnd-name-resolve-exact-at-height-admit"])
    gap.pop("at_height")
    gap_ch = gap["chain"]
    gap_ch.pop("manifests", None)
    gap_ch["names"] = {gap["name"]: gap_ch["names"][gap["name"]]}
    gap_ch["txs"] = {}
    first, second = gap_ch["names"][gap["name"]]["updates"][:2]
    first.pop("block_time", None)
    first["confirmed_height"] = second["confirmed_height"] - sv.DEFAULT_BINDING_PROFILES["main"].name_expiry_blocks
    first["block_hash"] = h("d28-ledger-blk-gap")
    gap_ch["blocks"][first["block_hash"]] = first["confirmed_height"]
    add("d28-ledger-name-update-expiry-gap", ["SL-LDGR-003", "SL-IDEN-004"], "name_resolve", gap,
        "REFUSE", "NAME_HISTORY_UNAVAILABLE", "H-S2-09: an update exactly D blocks after the previous one follows an expiry.",
        normalize_chain=False)

    # One signed invocation against isolated ledger defects in a shared journal.
    base = rows["d7-b01-control-owner-mailbox-admit"]
    seal = base["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
    alice = base["chain"]["names"]["id/alice"]["updates"]
    owner_pol = alice[-1]["owner_policy"]
    step = {key: base[key] for key in ("invocation", "bundle", "executor_cfg", "actual_message_meta")}
    step["kind"] = "invocation"
    steps = []

    def chain():
        return copy.deepcopy(base["chain"])

    def block_at(ch, height):
        found = [bh for bh, bh_h in ch["blocks"].items() if bh_h == height]
        if found:
            return found[0]
        ch["blocks"][h(f"d28-ledger-blk-{height}")] = height
        return h(f"d28-ledger-blk-{height}")

    def refuse(label, ch, code, closures=0):
        steps.append({**step, "label": label, "chain": ch, "want_verdict": "REFUSE", "want_refusal": code,
                      "expect_closures_delta": closures, "expect_entries_delta": closures})

    def name_script(spk, value):
        return sl.encode_name_output("NAME_UPDATE", spk, name=b"id/alice", value=sl.jcs_encode(value)).hex()

    value = json.loads(sl.parse_name_output_raw(bytes.fromhex(alice[-1]["output_script_hex"]))["value_bytes"])
    tip = base["chain"]["tip_height"]

    # H-S2-11: a consistent recheck bracket opens and closes at the tip, a
    # healthy peer cannot be below the tip, and blocks records the tip.
    ch = chain()
    ch["observation_bracket"].update(pre_effect_rechecked=True, pre_effect_start={"hash": ch["tip_hash"], "height": tip},
                                     pre_effect_end={"hash": h("d28-ledger-recheck-end"), "height": tip})
    refuse("recheck-moved", ch, "CHAIN_OBSERVATION_VOID")
    ch = chain()
    for peer in ch["comparison_peers"]:
        peer["height"] = tip - 1
    refuse("peer-below-tip", ch, "CHAIN_UNHEALTHY")
    ch = chain()
    ch["blocks"].pop(ch["tip_hash"])
    refuse("blocks-without-tip", ch, "CHAIN_OBSERVATION_VOID")

    # H-S2-08: a superseded update pays the script of its recorded owner, even
    # an inert (non-SIGHASH_ALL) one that the role walk never parses.
    ch = chain()
    upds = ch["names"]["id/alice"]["updates"]
    moved = {**copy.deepcopy(upds[-1]), "txid": h("d28-ledger-alice-u2"), "confirmed_height": tip - 20}
    moved.pop("block_time", None)
    moved["block_hash"] = block_at(ch, moved["confirmed_height"])
    moved["prev_input"] = {**upds[-1]["prev_input"], "txid": upds[-1]["txid"], "vout": upds[-1]["vout"]}
    upds[-1]["prev_input"]["sighash_bytes"] = [0x81]
    upds[-1]["output_script_hex"] = name_script(bytes.fromhex(rm._spk_hex({"kind": "key", "pk": rm._kp("d28-ledger-other")["comp"]})), value)
    upds.append(moved)
    refuse("superseded-script-mismatch", ch, "CHAIN_SCRIPT_UNSUPPORTED")

    # H-S2-06: a reported spender must spend the seal on the active chain.
    ch = chain()
    orphan = h("d28-ledger-orphan-spend")
    ch["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = orphan
    ch["txs"][orphan] = {"block_hash": h("d28-ledger-orphan-blk"), "confirmed_height": tip - 1, "outputs": {},
                         "inputs": [{"prev_txid": seal["txid"], "prev_vout": seal["vout"], "script_sig_hex": "", "witness": []}]}
    refuse("orphan-seal-spender", ch, "SEAL_UNAVAILABLE")

    # H-S2-07: Witness Profile W refuses a CSV spend before BIP-68 maturity.
    ch = chain()
    seal_tx = ch["txs"][seal["txid"]]
    gsp = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 16,
           "keys": {"disposer": rm._kp("d28-ledger-disposer")["comp"], "challenger": rm._kp("d28-ledger-challenger")["comp"],
                    "guardian": rm._kp("d28-ledger-guardian")["comp"]}}
    gsp_spk, gsp_ws = sl.compile_script_policy(gsp)
    parent = h("d28-ledger-csv-parent")
    parent_h = seal_tx["confirmed_height"] - gsp["delay_blocks"] + 1
    ch["txs"][parent] = {"block_hash": block_at(ch, parent_h), "confirmed_height": parent_h,
                         "outputs": {"0": {"script_pubkey_hex": gsp_spk.hex(), "spent_by_txid": seal["txid"], "value_sat": 10000}}}
    seal_tx["version"] = 2
    seal_tx["inputs"].append({"prev_txid": parent, "prev_vout": 0, "script_sig_hex": "", "sequence": gsp["delay_blocks"],
                              "witness": [seal_tx["inputs"][0]["witness"][0], "", "", gsp_ws.hex()]})
    refuse("immature-csv-funding", ch, "CHAIN_TX_CONSTRUCTION")

    # H-S2-06: an orphaned single-use spender identifies no branch.
    single = copy.deepcopy(rows["d17-bs2-single-use-named-recipient-retry-cached-receipt"])
    single["chain"]["txs"][single["use_txid"]]["block_hash"] = h("d28-ledger-orphan-use-blk")
    steps.append({**{key: single[key] for key in ("invocation", "bundle", "executor_cfg", "actual_message_meta")},
                  "kind": "invocation", "label": "orphan-single-use-spender", "chain": single["chain"],
                  "use_txid": single["use_txid"], "want_verdict": "REFUSE", "want_refusal": "SEAL_UNAVAILABLE",
                  "expect_closures_delta": 0, "expect_entries_delta": 0})

    # H-S2-05: an owner role change in the mempool is closed durably even when
    # a chained mempool transfer follows it, and stays closed after eviction.
    ch = chain()
    rotated = copy.deepcopy(value)
    rotated["link"]["grant"] = rm._kp("d28-ledger-next-grant")["xonly"]
    buyer = {"kind": "key", "pk": rm._kp("d28-ledger-buyer")["comp"]}
    owner_spk = bytes.fromhex(rm._spk_hex(owner_pol))
    m1 = {"op": "NAME_UPDATE", "txid": h("d28-ledger-m1"), "vout": 0, "owner_policy": owner_pol,
          "output_script_hex": name_script(owner_spk, rotated),
          "prev_input": {"txid": alice[-1]["txid"], "vout": alice[-1]["vout"], "sighash_bytes": [1], "witness_policy": owner_pol}}
    m2 = {"op": "NAME_UPDATE", "txid": h("d28-ledger-m2"), "vout": 0, "owner_policy": buyer,
          "output_script_hex": name_script(bytes.fromhex(rm._spk_hex(buyer)), {}),
          "prev_input": {"txid": m1["txid"], "vout": 0, "sighash_bytes": [1], "witness_policy": owner_pol}}
    ch["names"]["id/alice"]["mempool_updates"] = [m1, m2]
    refuse("role-change-then-transfer", ch, "NAME_ROLE_CHANGED", closures=1)
    refuse("after-eviction", chain(), "NAME_ROLE_CHANGED")
    add("d28-ledger-observation-and-history", ["SL-LDGR-007", "SL-LDGR-009", "SL-LDGR-011", "SL-LDGR-012", "SL-LDGR-015"],
        "multi_step_journal", {"journal": {"journal_id": h("d28-ledger-journal")}, "steps": steps}, "ADMIT", None,
        "Pre-merge ledger checks: recheck bracket, peers, tip block, superseded owner scripts, "
        "seal spenders, BIP-68 maturity under Witness Profile W, and a mempool role change before a transfer.",
        normalize_chain=False)


def add_premerge_origin(cases, add):
    """Pre-merge round 2: origin automaton and emancipation barrier."""
    import copy
    import build_draft11_suite as bd11
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {c["id"]: c["inputs"] for c in cases}

    def h32(label):
        return rm._h32("d28p2-origin-" + label)

    def key_pol(label):
        return {"kind": "key", "pk": rm._kp("d28p2-origin-" + label)["comp"]}

    def recovery(oid, rec_pol, name, pol, seq, prev_id):
        return {
            "binding_mode": "recovery", "genesis": rm.GENESIS_MAIN, "name": name, "network": "main",
            "next_recovery_policy": rec_pol, "next_recovery_vout": 0, "origin_id": oid, "owner_policy": pol,
            "registration": {"txid": h32(name + "-reg"), "vout": 0}, "seq": seq,
            "supersedes_binding_id": prev_id, "type": "seallink-name-binding/1",
        }

    def voluntary(oid, name, pol, reg, consent, seq, prev_id):
        return {
            "binding_mode": "voluntary", "consent_outpoint": consent, "delay_blocks": 144, "genesis": rm.GENESIS_MAIN,
            "name": name, "network": "main", "origin_id": oid, "owner_policy": pol, "registration": reg,
            "seq": seq, "supersedes_binding_id": prev_id, "type": "seallink-name-binding/1",
        }

    def register(ch, oid, binding, fu_h, self_h=None):
        ch["names"][binding["name"]] = sv.make_name_history(
            binding["name"], binding["registration"], binding["owner_policy"], {"link": {"origin": oid}},
            first_height=fu_h, update_height=self_h or fu_h, first_only=self_h is None, firstupdate_self_funded=True)

    def update(ch, name, label, height, *, pol=None, value=None, frame=None):
        updates = ch["names"][name]["updates"]
        prev = updates[-1]
        pol = pol or prev["owner_policy"]
        upd = {
            "confirmed_height": height, "op": "NAME_UPDATE", "owner_policy": pol, "txid": h32(label), "vout": 0,
            "output_script_hex": sl.encode_name_output(
                "NAME_UPDATE", sl.compile_script_policy(pol)[0], name=name.encode("utf-8"),
                value=sl.jcs_encode({} if value is None else value)).hex(),
            "prev_input": {"sighash_bytes": [0x01] * prev["owner_policy"].get("m", 1), "txid": prev["txid"],
                           "vout": prev["vout"], "witness_policy": prev["owner_policy"]},
        }
        if frame is not None:
            upd["opreturn_hex"] = frame
            ch["txs"][upd["txid"]] = {"confirmed_height": height, "opreturn_hex": frame, "outputs": {}}
        updates.append(upd)
        return upd

    def open_recovery(ch, rec_pol, seal_txid, binding, label, height):
        ch["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = h32(label)
        ch["txs"][h32(label)] = {
            "confirmed_height": height, "inputs": [rm.make_policy_input(seal_txid, 0, rec_pol)],
            "opreturn_hex": rm.encode_0c(binding).hex(), "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(rec_pol)}},
        }
        return h32(label)

    def capacity(fx, subject_pol, height, issued_at, label):
        ob, ch = fx["origin_bundle"], fx["chain"]
        seal = ob["origin"]["payload"]["status_seal"]
        cap = sl.sign_envelope({
            "basis_sha256": h32(label + "-basis"), "genesis": rm.GENESIS_MAIN, "issued_at": issued_at,
            "issuer": ob["origin"]["payload"]["issuer"], "network": "main",
            "next_status_policy": seal["script_policy"], "next_status_vout": 0, "origin_id": fx["_origin_id"],
            "status_prev_outpoint": {"txid": seal["txid"], "vout": seal["vout"]},
            "subject_new_owner_policy": subject_pol, "type": "seallink-capacity/1",
        }, [fx["_keys"]["reg_cred"]["sk"]])
        ch["txs"][seal["txid"]]["outputs"]["0"]["spent_by_txid"] = h32(label)
        ch["txs"][h32(label)] = {
            "confirmed_height": height, "inputs": [rm.make_policy_input(seal["txid"], 0, seal["script_policy"])],
            "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
            "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal["script_policy"])}},
        }
        ob["capacity_record"] = cap

    def set_clock(ch, times, tip, mtp, now, interval):
        ch["block_times"] = {str(height): t for height, t in times.items()}
        ch.update(tip_median_time_past=mtp, tip_header_time=mtp + 10, now=now, tip_first_sight=now - 5,
                  clock_watermark=now - 100, credible_utc_interval=interval)
        rm.sync_chain_tip(ch, height=tip, tip_hash=h32("tip-" + str(tip)))

    def veto(cand):
        return sl.encode_opreturn(0x10, sl.object_id(cand)).hex()

    # H-S3-01 (D28P2-FORK-5): a Path-2 calendar emancipation is hidden when the
    # majority opening is withheld. A later capacity record must not lock out the
    # adult's veto of a recovery onto another registration.
    fx = rm._base_origin_fixture()
    ch, ob, oid, maj, rec_pol = fx["chain"], fx["origin_bundle"], fx["_origin_id"], fx["_maj_unix"], fx["_rec_pol"]
    seal_txid = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]["txid"]
    adult = recovery(oid, rec_pol, "id/child-leo-adult", key_pol("adult"), 2, sl.object_id(ob["name_binding"]))
    hijack = recovery(oid, rec_pol, "id/child-leo-hijack", key_pol("hijack"), 3, sl.object_id(adult))
    register(ch, oid, adult, 749190, 749300)
    register(ch, oid, hijack, 750005, 750050)
    first = open_recovery(ch, rec_pol, seal_txid, adult, "adult-0x0c", 749200)
    capacity(fx, key_pol("rogue"), 750000, maj + 990, "rogue-cap")
    open_recovery(ch, rec_pol, first, hijack, "hijack-0x0c", 750010)
    update(ch, adult["name"], "adult-veto", 750020, frame=veto(hijack))
    set_clock(ch, {749190: maj + 50, 749200: maj + 100, 749300: maj + 200, 750000: maj + 1000, 750005: maj + 1010,
                   750010: maj + 1020, 750020: maj + 1030, 750050: maj + 1060},
              750200, maj + 1500, maj + 1510, [maj + 1500, maj + 1520])
    ob["recovery_bindings"] = [adult, hijack]
    ob.pop("opened_majority_unix")
    ob.pop("majority_salt_hex")
    add("d28-withheld-opening-capacity-veto", ["SL-ORIG-011", "SL-ORIG-014"], "origin_status",
        {"chain": ch, "origin_bundle": ob, "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "Without the majority opening a capacity record cannot decide the veto of a subject that may already be adult.")

    # H-S3-02 (D28P2-FORK-5): completing the Path-1 handover voids a childhood
    # recovery that is still pending, even though its veto lands in the same block.
    fx = rm._base_origin_fixture()
    ch, ob, oid, rec_pol = fx["chain"], fx["origin_bundle"], fx["_origin_id"], fx["_rec_pol"]
    seal_txid = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]["txid"]
    childhood = recovery(oid, rec_pol, "id/child-leo-kept", ob["name_binding"]["owner_policy"], 2,
                         sl.object_id(ob["name_binding"]))
    register(ch, oid, childhood, 749190)
    open_recovery(ch, rec_pol, seal_txid, childhood, "kept-0x0c", 749200)
    adult_pol = key_pol("handover-adult")
    capacity(fx, adult_pol, 749340, ch["now"] - 500, "handover-cap")
    update(ch, "id/child-leo", "handover-transfer", 749342, pol=adult_pol)
    update(ch, "id/child-leo", "handover-self", 749343)
    update(ch, "id/child-leo", "handover-veto", 749343, frame=veto(childhood))
    ob["recovery_bindings"] = [childhood]
    add("d28-emancipation-voids-childhood-recovery", ["SL-ORIG-011", "SL-ORIG-014"], "origin_status",
        {"chain": ch, "expect_active_name": "id/child-leo", "expect_recovery_outcome": "voided_by_emancipation",
         "origin_bundle": ob, "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None, "Emancipation voids the childhood recovery opened before it, so it never matures.")

    # H-S3-08 (SWARM H-S3-14): a guardian rotation to the BIP-86 key-path output
    # key of the later emancipated key reuses that key.
    inp = copy.deepcopy(rows["d26-fix09-fork1-p2pkh-collision-refuse"])
    pk = bytes.fromhex(inp["origin_bundle"]["recovery_bindings"][0]["owner_policy"]["pk"])
    tweak = int.from_bytes(sl.tagged_hash("TapTweak", pk[1:]), "big")
    out_key = sl._point_add(sl._lift_x(int.from_bytes(pk[1:], "big")), sl._point_mul(sl._G, tweak))
    upd = inp["chain"]["names"]["id/child-leo"]["updates"][-1]
    upd["output_script_hex"] = sl.encode_name_output(
        "NAME_UPDATE", b"\x51\x20" + out_key[0].to_bytes(32, "big"), name=b"id/child-leo", value=b"{}").hex()
    add("d28-guardian-taproot-tweak", ["SL-ORIG-011"], "origin_status", inp, "REFUSE", "GUARDIAN_TRANSFER_PENDING",
        "A guardian rotation to the BIP-86 output key of the emancipated key blocks emancipation.", normalize_chain=False)

    # H-S3-09: a recovery confirmed after T does not emancipate while the live
    # interval still precedes T, and a later recovery without block_times[h_rec]
    # cannot be placed before or after T.
    fx = rm._base_origin_fixture()
    ch, ob, oid, maj, rec_pol = fx["chain"], fx["origin_bundle"], fx["_origin_id"], fx["_maj_unix"], fx["_rec_pol"]
    seal_txid = ob["origin"]["payload"]["name_recovery"]["recovery_seal"]["txid"]
    early = recovery(oid, rec_pol, "id/child-leo-early", key_pol("early"), 2, sl.object_id(ob["name_binding"]))
    late = recovery(oid, rec_pol, "id/child-leo-late", key_pol("late"), 3, sl.object_id(early))
    register(ch, oid, early, 749190, 749250)
    register(ch, oid, late, 749390, 749450)
    first = open_recovery(ch, rec_pol, seal_txid, early, "early-0x0c", 749200)
    open_recovery(ch, rec_pol, first, late, "late-0x0c", 749400)
    set_clock(ch, {749190: maj - 50, 749200: maj, 749250: maj + 9, 749390: maj + 33, 749450: maj + 43},
              749600, maj + 70, maj - 200, [maj - 300, maj - 100])
    ob["recovery_bindings"] = [early, late]
    add("d28-majority-boundary-recovery-time", ["SL-ORIG-010", "SL-ORIG-011"], "origin_status",
        {"chain": ch, "origin_bundle": ob, "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"],
         "_preserve_missing_block_time_txids": {h32("late-0x0c")}},
        "REFUSE", "ORIGIN_STATUS_INCOMPLETE",
        "A recovery without its block time is undecidable, and the earlier one cannot emancipate at the time boundary.")

    # NB-S3-01, H-S3-11, H-S3-03 and NB-S3-04 (D28P2-FORK-6) on one autonomous origin:
    # a B_1 veto after a competing proposal and an unordered b2_reg veto cannot open
    # the competing proposal; a veto that cancels a recovery re-checks Step 3, so the
    # next rebind proceeds; and a recovery target with an invalid value aborts.
    fx = bd11._build_autonomous_origin_rebind_fixture("d28p2-order", h_offer=749500, h_13=749600, h_act=None,
                                                       tip_h=750200)
    ch, ob, oid = fx["chain"], fx["origin_bundle"], fx["_oid"]
    b1_updates = ch["names"]["id/alice-v1"]["updates"]
    t_rebind = b1_updates.pop()

    def offer(name, pol, fu_h, offer_h):
        reg = {"txid": h32(name + "-reg"), "vout": 0}
        ch["names"][name] = sv.make_name_history(name, reg, pol, {}, first_height=fu_h, first_only=True,
                                                 firstupdate_self_funded=True)
        upd = update(ch, name, name + "-offer", offer_h)
        ch["txs"][upd["txid"]] = {
            "confirmed_height": offer_h, "version": 0x7100, "inputs": [rm.make_policy_input(reg["txid"], 0, pol)],
            "outputs": {"0": {"script_pubkey_hex": upd["output_script_hex"]}, "2": {"script_pubkey_hex": rm._spk_hex(pol)}},
        }
        return reg, {"txid": upd["txid"], "vout": 2}

    def propose(proposer, label, height, cand):
        frame = sl.encode_opreturn(0x13, sl.object_id(cand), b2_reg_txid_hex=cand["registration"]["txid"],
                                   b2_reg_vout=cand["registration"]["vout"], delay_blocks=144).hex()
        prev = ch["names"][proposer]["updates"][-1]
        update(ch, proposer, label, height, frame=frame)
        consent = cand["consent_outpoint"]
        ch["txs"][h32(label)].update(version=0x7100, inputs=[
            rm.make_policy_input(prev["txid"], prev["vout"], prev["owner_policy"]),
            rm.make_policy_input(consent["txid"], consent["vout"], cand["owner_policy"]),
        ])
        ch["txs"][consent["txid"]]["outputs"][str(consent["vout"])]["spent_by_txid"] = h32(label)

    cands = []
    for suffix in ("a", "b"):
        pol = key_pol("order-v2" + suffix)
        reg, consent = offer("id/alice-v2" + suffix, pol, 749250, 749280)
        cands.append(voluntary(oid, "id/alice-v2" + suffix, pol, reg, consent, 2, fx["_b1_id"]))
    # Update order on B_1: proposal a, proposal b, then the B_1 veto of a. B_2a also vetoes a in that block.
    propose("id/alice-v1", "order-13a", 749300, cands[0])
    propose("id/alice-v1", "order-13b", 749300, cands[1])
    update(ch, "id/alice-v1", "order-10a", 749300, frame=veto(cands[0]))
    update(ch, "id/alice-v2a", "order-10a-b2", 749300, frame=veto(cands[0]))
    last = b1_updates[-1]
    old_input = t_rebind["prev_input"]["txid"]
    t_rebind["prev_input"].update(txid=last["txid"], vout=last["vout"])
    b1_updates.append(t_rebind)
    reb_tx = ch["txs"][fx["_t_rebind_txid"]]
    reb_tx["inputs"] = [i for i in reb_tx["inputs"] if i["prev_txid"] != old_input] + [
        rm.make_policy_input(last["txid"], last["vout"], last["owner_policy"])]
    # B_2 matures at 749744. A malformed frame and an alien origin that B_1 writes in
    # the maturity block lie outside the proposer history (H-S3-04). A recovery then
    # opens, Step 3 confirms while it is pending, and the B_2 veto cancels the recovery.
    update(ch, "id/alice-v1", "order-b1-at-maturity", 749744, value={"link": {"origin": h32("alien-origin")}},
           frame="6a05534c4e4b100100")
    rescue = recovery(oid, fx["_rec_pol"], "id/alice-rescue", key_pol("order-rescue"), 3, fx["_b2_id"])
    register(ch, oid, rescue, 749745)
    first = open_recovery(ch, fx["_rec_pol"], fx["_rec_seal_tx"], rescue, "order-0x0c", 749750)
    update(ch, "id/alice-v2", "order-step3", 749760, value={"link": {"origin": oid}})
    update(ch, "id/alice-v2", "order-10-rescue", 749770, frame=veto(rescue))
    pol3 = key_pol("order-v3")
    reg3, consent3 = offer("id/alice-v3", pol3, 749780, 749790)
    third = voluntary(oid, "id/alice-v3", pol3, reg3, consent3, 3, fx["_b2_id"])
    propose("id/alice-v2", "order-13c", 749800, third)
    update(ch, "id/alice-v3", "order-step3-v3", 749950, value={"link": {"origin": oid}})
    # The next recovery target publishes a value that overlaps its own key before maturity.
    bad_kp = rm._kp("d28p2-origin-order-bad")
    bad = recovery(oid, fx["_rec_pol"], "id/alice-bad", {"kind": "key", "pk": bad_kp["comp"]}, 4, sl.object_id(third))
    register(ch, oid, bad, 749955)
    update(ch, "id/alice-bad", "order-bad-value", 749970, value={"link": {"grant": bad_kp["xonly"], "origin": oid}})
    open_recovery(ch, fx["_rec_pol"], first, bad, "order-0x0c-bad", 749960)
    ob["voluntary_rebind_bindings"] += cands + [third]
    ob["recovery_bindings"] = [rescue, bad]
    add("d28-same-block-rebind-veto-order", ["SL-ORIG-017", "SL-ORIG-014"], "origin_status",
        {"chain": ch, "expect_active_name": "id/alice-v3", "expect_rebind_outcome": "promoted",
         "expect_recovery_outcome": "aborted_rec_invalid", "origin_bundle": ob,
         "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS", None,
        "Same-block vetoes follow update order, a veto of a recovery lets Step 3 take effect, and an invalid target aborts.")


def add_premerge_guardian(cases, add):
    """Pre-merge round 2: guardian slot closures and status codes."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    # A two-slot ward whose identity-link statement both initial guardians approve.
    base = copy.deepcopy(next(c["inputs"] for c in cases if c["id"] == "d26m-s12e-stmt-ward-by-oid-map-admit"))
    (oid, ob), = base["origin_bundles_by_oid"].items()
    op = ob["origin"]["payload"]
    gpol = op["guardian_policy"]
    ch0, stmt, pins = base["chain"], base["statement"], base["trusted_origin_issuer_pins"]
    vacant = sl.compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(
        gpol["disposer_pk"], gpol["arbiter_pk"])})[0].hex()
    burnt = sl.compile_script_policy({"kind": "key", "pk": rm._kp("d28p2-guardian-burn")["comp"]})[0].hex()
    # A stranger key signs slot 1: the envelope is well formed but unauthenticated.
    forged = sl.sign_guardian_envelope(stmt["payload"], [
        {"slot": 1, "revision": 1, "guardian_name": "id/parent-a", "signers": [rm._kp("d28p2-guardian-stranger")["sk"]]},
        {"slot": 2, "revision": 1, "guardian_name": "id/parent-b", "signers": [rm._kp("o-g2-gr")["sk"]]},
    ])
    second = {"guardian_approvals": stmt["guardian_approvals"][1:], "payload": stmt["payload"]}

    def seal(slot):
        vac = next(s["vacant_utxo"] for s in gpol["slots"] if s["slot"] == slot)
        rec = next(g["payload"] for g in ob["guardian_records"] if g["payload"]["slot"] == slot)
        txid = ch0["txs"][vac["txid"]]["outputs"][str(vac["vout"])]["spent_by_txid"]
        return {"txid": txid, "vout": rec["active_vout"]}, rec["active_policy"]

    def spent(slot, script, label, height):
        """Spend the slot's active seal to `script`, confirmed at `height` or in the mempool."""
        ch = copy.deepcopy(ch0)
        out, policy = seal(slot)
        txid = rm._h32("d28p2-guardian-" + label)
        tx = {"inputs": [rm.make_policy_input(out["txid"], out["vout"], policy)],
              "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000}}}
        tx.update({"in_mempool": True} if height is None else {"confirmed_height": height})
        ch["txs"][txid] = tx
        ch["txs"][out["txid"]]["outputs"][str(out["vout"])]["spent_by_txid"] = txid
        return ch

    def statement(label, env, ch, want, code, delta, bundle=ob):
        return {"kind": "statement", "label": label, "statement": env, "chain": ch,
                "origin_bundles_by_oid": {oid: bundle}, "want_verdict": want, "want_refusal": code,
                "expect_closures_delta": delta}

    # H-S3-07 / NB-S3-03: a clean halt at operator_min_depth and a shallow burn
    # each close the slot once the cited guardian authenticates; a reorg that
    # drops the spend cannot restore the guardian, and a forged request writes nothing.
    halt, burn = spent(1, vacant, "halt", 750095), spent(2, burnt, "burn", 750099)
    add("d28p2-guardian-spend-reorg", ["SL-ORIG-007", "SL-ORIG-006"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28p2-guardian-spend-reorg")},
        "operator_min_depth": 6, "trusted_origin_issuer_pins": pins,
        "steps": [
            statement("forged halt", forged, halt, "REFUSE", "GUARDIAN_INACTIVE", 0),
            statement("deep halt", stmt, halt, "REFUSE", "GUARDIAN_INACTIVE", 1),
            statement("halt reorged", stmt, ch0, "REFUSE", "GUARDIAN_INACTIVE", 0),
            statement("shallow burn", second, burn, "REFUSE", "GUARDIAN_INACTIVE", 1),
            statement("burn reorged", second, ch0, "REFUSE", "GUARDIAN_INACTIVE", 0),
        ],
    }, "ADMIT", None, "Every confirmed halt or burn of an active slot seal persists its closure after the cited guardian authenticates.")

    # H-S3-07: a guardian retained by the 0x0f whose seal is halted by eff_h(2)
    # keeps the staged closure on the burned revision-2 slot.
    ret = copy.deepcopy(next(c["inputs"] for c in cases if c["id"] == "d13-c2-stmt-ward-identity-link-guardian-quorum-admit"))
    rob, rch = ret["origin_bundle"], ret["chain"]
    rrec = next(g["payload"] for g in rob["guardian_records"] if g["payload"]["activation_mode"] == "initial")
    rout = next(s for s in rob["roster_records"][0]["payload"]["slots"] if s["action"] == "retain_active")["active_outpoint"]
    rpol = rob["roster_records"][0]["payload"]
    # The source burns this seal after eff_h(2); without that burn, G1 stays retained.
    rch["txs"].pop(rch["txs"][rout["txid"]]["outputs"][str(rout["vout"])].pop("spent_by_txid"))
    rhalt = copy.deepcopy(rch)
    rtx = rm._h32("d28p2-guardian-retained-halt")
    rhalt["txs"][rtx] = {"confirmed_height": 749900, "inputs": [rm.make_policy_input(rout["txid"], rout["vout"], rrec["active_policy"])],
                         "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(
                             rpol["disposer_pk"], rpol["arbiter_pk"])})[0].hex(), "value_sat": 1000}}}
    rhalt["txs"][rout["txid"]]["outputs"][str(rout["vout"])]["spent_by_txid"] = rtx
    renv = sl.sign_guardian_envelope(ret["statement"]["payload"], [
        {"slot": 1, "revision": 2, "guardian_name": rrec["guardian"]["name"], "signers": [rm._kp("o-g1-gr")["sk"]]}])
    add("d28p2-guardian-retained-halt", ["SL-ORIG-015", "SL-ORIG-007"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28p2-guardian-retained-halt")},
        "trusted_origin_issuer_pins": ret["trusted_origin_issuer_pins"],
        "steps": [{"kind": "statement", "label": label, "statement": renv, "chain": ch, "origin_bundle": rob,
                   "want_verdict": "REFUSE", "want_refusal": "GUARDIAN_INACTIVE", "expect_closures_delta": delta}
                  for label, ch, delta in (("retained seal halted", rhalt, 1), ("halt reorged", rch, 0))],
    }, "ADMIT", None, "A retained guardian whose seal is halted by eff_h persists its closure through the next revision's slot.")

    # H-S3-06: a spend confirmed above the cutoff supersedes the mempool closure
    # floor (tip + 1) that an earlier observation recorded at or below it.
    out1, _ = seal(1)
    floor = {"cause": "SEAL_SPENT", "observed_at": ch0["now"], "observed_height": 750051,
             "subject": {"origin_id": oid, "outpoint": out1, "subject_kind": "guardian_slot"}}
    add("d28p2-guardian-confirmed-spend-floor", ["SL-ORIG-007"], "origin_status", {
        "chain": spent(1, vacant, "late", 750080), "origin_bundle": ob, "at_height": 750060,
        "journal": {"journal_id": rm._h32("d28p2-guardian-confirmed-spend-floor"),
                    "closures": {f"guardian_slot:{oid}:{out1['txid']}:{out1['vout']}": floor}},
        "expect_slot_states": {"1": "active"}, "trusted_origin_issuer_pins": pins,
    }, "ADMIT_WARD", None, "A historical cutoff applies a mempool slot closure only while no confirmed spend height is visible.")

    # H-S3-10 / NB-S3-02: a late duplicate 0x09 cannot suppress the durable end,
    # and the durable end then precedes the envelope's own approval checks.
    ended = copy.deepcopy(ch0)
    dup = rm._h32("d28p2-guardian-dup-origin")
    ended["txs"][dup] = {"confirmed_height": 749500, "version": 2,
                         "inputs": [sv.make_segwit_input(rm._h32("d28p2-guardian-dup-funding"), 0)],
                         "outputs": copy.deepcopy(ended["txs"][ob["origin_anchor_txid"]]["outputs"])}
    status_seal = op["status_seal"]
    end_env = sl.sign_envelope({
        "basis_sha256": rm._h32("d28p2-guardian-end-basis"), "genesis": op["genesis"], "issued_at": ch0["now"] - 60000,
        "issuer": op["issuer"], "network": op["network"], "origin_id": oid, "reason": "death",
        "status_prev_outpoint": {"txid": status_seal["txid"], "vout": status_seal["vout"]}, "type": "seallink-end/1",
    }, [rm._kp("o-reg-cred")["sk"]])
    end_tx = rm._h32("d28p2-guardian-end")
    ended["txs"][end_tx] = {
        "confirmed_height": 750000,
        "inputs": [rm.make_policy_input(status_seal["txid"], status_seal["vout"], status_seal["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "value_sat": 0}},
    }
    ended["txs"][status_seal["txid"]]["outputs"][str(status_seal["vout"])]["spent_by_txid"] = end_tx
    dup_end = {**copy.deepcopy(ob), "end_record": end_env, "origin_anchor_txid": dup}
    add("d28p2-ward-late-anchor-end", ["SL-ORIG-012", "SL-ORIG-006"], "multi_step_journal", {
        "journal": {"journal_id": rm._h32("d28p2-ward-late-anchor-end")},
        "trusted_origin_issuer_pins": pins,
        "steps": [
            statement("forged at end", forged, ended, "REFUSE", "SUBJECT_ENDED", 0, dup_end),
            statement("late anchor end", stmt, ended, "REFUSE", "SUBJECT_ENDED", 1, dup_end),
            statement("end reorged", forged, ch0, "REFUSE", "SUBJECT_ENDED", 0),
        ],
    }, "ADMIT", None, "A late duplicate origin anchor still persists the authenticated end, which then precedes approval checks.")


def add_premerge_logs(cases, add):
    """Pre-merge round 2: transparency logs, TEA and fraud proofs."""
    import copy
    import hashlib
    import json
    import build_refusal_matrix as rm
    import build_security_suite as bss
    import seallink_ref as sl
    import seallink_verifier as sv

    gen = rm.GENESIS_MAIN
    now = 1795220000
    sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    def h32(label):
        return hashlib.sha256(f"d28-logs:{label}".encode()).hexdigest()

    def key(label):
        sk = sl.deterministic_privkey(f"d28-logs:{label}")
        pol = {"kind": "key", "pk": sl.compressed_pubkey(sk)}
        return {"sk": sk, "cpk": pol["pk"], "pol": pol, "rpol": {"m": 1, "pks": [sl.xonly_pubkey(sk)]},
                "xpk": sl.xonly_pubkey(sk), "spk": sl.compile_script_policy(pol)[0].hex()}

    def fixture(label, tip):
        times = {str(h): now - (tip - h) * 600 - 15 for h in range(tip + 1)}
        top = h32(f"{label}-blk-{tip}")
        chain = {"network": "main", "genesis": gen, "node_reachable": True, "in_ibd": False, "txindex": True,
                 "tip_height": tip, "best_header_height": tip, "tip_hash": top, "tip_header_time": times[str(tip)] + 5,
                 "tip_median_time_past": times[str(tip)], "tip_first_sight": now - 10, "clock_watermark": now - 20,
                 "now": now, "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip, "hash_at_tip": top}],
                 "observation_bracket": {"consistent": True, "start": {"height": tip, "hash": top},
                                         "end": {"height": tip, "hash": top}},
                 "blocks": {h32(f"{label}-blk-{h}"): h for h in range(tip + 1)}, "block_times": times,
                 "names": {}, "txs": {}}
        return {"label": label, "chain": chain}

    def put_tx(fx, txid, height, inputs, outputs, version=2):
        fx["chain"]["txs"][txid] = {"version": version, "confirmed_height": height,
                                    "block_hash": h32(f"{fx['label']}-blk-{height}"),
                                    "block_time": fx["chain"]["block_times"][str(height)],
                                    "inputs": inputs, "outputs": outputs}

    def spend(txid, vout, k):
        return {"prev_txid": txid, "prev_vout": vout, "prevout_script_pubkey_hex": k["spk"], "script_sig_hex": "",
                "witness": [sig, k["cpk"]]}

    def name(fx, nm, specs):
        """Owner-authored name history. A spec may carry break=(role, h_c, compromised_policy or None)."""
        updates, reg, prev = [], None, None
        for idx, spec in enumerate(specs):
            own, height = spec["own"], spec["h"]
            txid = h32(f"{fx['label']}-{nm}-u{idx}")
            value = sl.jcs_encode(spec["val"])
            trailing = sl.compile_script_policy(own["pol"])[0]
            if idx == 0:
                spk = sl.encode_name_output("NAME_FIRSTUPDATE", trailing, name=nm.encode(),
                                            rand=bytes.fromhex(h32(f"{nm}-rand")[:40]), value=value).hex()
            else:
                spk = sl.encode_name_output("NAME_UPDATE", trailing, name=nm.encode(), value=value).hex()
            upd = {"op": "NAME_FIRSTUPDATE" if idx == 0 else "NAME_UPDATE", "txid": txid, "vout": 0,
                   "confirmed_height": height, "block_hash": h32(f"{fx['label']}-blk-{height}"),
                   "block_time": fx["chain"]["block_times"][str(height)], "output_script_hex": spk,
                   "owner_policy": copy.deepcopy(own["pol"])}
            outs = {"0": {"script_pubkey_hex": spk, "value_sat": 1000000}}
            if idx == 0:
                upd["firstupdate_self_funded"] = True
                reg = {"txid": txid, "vout": 0}
                signer = own
            else:
                signer = specs[idx - 1]["own"]
                upd["prev_input"] = {"txid": prev[0], "vout": 0, "sighash_bytes": [1],
                                     "witness_policy": copy.deepcopy(signer["pol"])}
            if "break" in spec:
                role, h_c, policy = spec["break"]
                frame = {"genesis": gen, "h_c": h_c, "issuer": {"name": nm, "registration": reg},
                         "name_input": {"txid": prev[0], "vout": 0}, "role": role,
                         "type": "seallink-credential-break/1"}
                if policy is not None:
                    frame["compromised_policy"] = copy.deepcopy(policy)
                op = sl.encode_opreturn(0x0B, sl.signing_digest(frame).hex(), h_c=h_c).hex()
                outs["1"] = {"script_pubkey_hex": op, "value_sat": 0}
                upd["opreturns"] = [{"vout": 1, "script_pubkey_hex": op, "value_sat": 0}]
            funding = spend(prev[0], 0, signer) if prev else spend(h32(f"{nm}-new"), 0, own)
            if prev:
                funding["prevout_script_pubkey_hex"] = prev[1]
            put_tx(fx, txid, height, [funding], outs, version=0x7100)
            updates.append(upd)
            prev = (txid, spk)
        fx["chain"]["names"][nm] = {"registration": reg, "updates": updates}
        return reg

    def new_log(fx, label, pin, seal, *, gen_h=12, gen_op=None, pred=None, pred_cp=None):
        if gen_op is None:
            gen_op = {"txid": h32(f"{label}-gen"), "vout": 0}
            put_tx(fx, gen_op["txid"], gen_h, [spend(h32(f"{label}-fund"), 0, key(f"{label}-fund"))],
                   {"0": {"script_pubkey_hex": seal["spk"], "value_sat": 10000}})
        pred_dr = pred_cp["env"]["payload"]["denials_root"] if pred_cp is not None else None
        lid = sl.compute_log_id("main", gen, "notary", pin["name"], pin["registration"], gen_op,
                                predecessor_log_id=pred, predecessor_terminal_denials_root=pred_dr)
        return {"fx": fx, "label": label, "pin": pin, "seal": seal, "gen_op": gen_op, "lid": lid, "pred": pred,
                "pred_dr": pred_dr, "prev_op": dict(gen_op), "prev_sid": None, "leaves": [], "cum": 0,
                "smt": dict(pred_cp["smt"]) if pred_cp is not None else {}, "count": 0}

    def checkpoint(log, height, role_k, *, items=(), revoke=None, terminal=False, handover=False, seq=None):
        seq = log["count"] + 1 if seq is None else seq
        digests = [sl.log_entry_digest(kind, sl.content_addr(obj)) for kind, obj in items]
        b_root, proofs = sl.build_log_batch_root(digests) if digests else (sl.EMPTY_BATCH_ROOT, {})
        log["smt"].update(revoke or {})
        p = {"type": "seallink-log-checkpoint/1", "network": "main", "genesis": gen, "role": "notary",
             "issuer": {**copy.deepcopy(log["pin"]), "role_policy": role_k["rpol"]}, "log_id": log["lid"],
             "genesis_seal_outpoint": dict(log["gen_op"]), "seq": seq, "prev_log_outpoint": dict(log["prev_op"]),
             "terminal": terminal, "batch_count": len(digests), "cumulative_entries_count": log["cum"] + len(digests),
             "batch_root": b_root, "denials_root": sl.smt_root(log["smt"]),
             "checkpoints_root": sl.rfc9162_mth(log["leaves"]).hex() if log["leaves"] else sl.EMPTY_CHECKPOINTS_ROOT}
        if seq >= 2:
            p["prev_checkpoint_id"] = log["prev_sid"]
        if log["pred"] is not None:
            p["predecessor_log_id"] = log["pred"]
            if seq == 1:
                p["predecessor_terminal_denials_root"] = log["pred_dr"]
        if not terminal:
            p.update(next_log_vout=1, next_log_policy=copy.deepcopy(log["seal"]["pol"]))
        elif handover:
            p.update(handover_next_vout=1, handover_next_policy=copy.deepcopy(log["seal"]["pol"]))
        env = sl.sign_envelope(p, [role_k["sk"]])
        txid = h32(f"{log['label']}-cp{seq}-h{height}")
        outs = {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0}}
        if not terminal or handover:
            outs["1"] = {"script_pubkey_hex": log["seal"]["spk"], "value_sat": 10000}
        fx = log["fx"]
        fx["chain"]["txs"][log["prev_op"]["txid"]]["outputs"][str(log["prev_op"]["vout"])]["spent_by_txid"] = txid
        put_tx(fx, txid, height, [spend(log["prev_op"]["txid"], log["prev_op"]["vout"], log["seal"])], outs)
        rec = {"env": env, "txid": txid, "sid": sl.checkpoint_state_id(p), "proofs": proofs,
               "smt": dict(log["smt"]), "leaves": list(log["leaves"])}
        log.update(count=log["count"] + 1, prev_op={"txid": txid, "vout": 1}, prev_sid=rec["sid"],
                   cum=log["cum"] + len(digests))
        log["leaves"].append(sl.ckpt_leaf(seq, rec["sid"]))
        return rec

    def record(pin, role_k, lid, denial_key, state_seq, prev=None):
        p = {"type": "seallink-log-revocation/1" if prev is None else "seallink-log-reinstatement/1",
             "network": "main", "genesis": gen, "role": "notary", "issuer": copy.deepcopy(pin), "log_id": lid,
             "denial_key": denial_key, "state_seq": state_seq, "reason_code": "revoked" if prev is None else "reinstated",
             "issued_at": 1795210000 + state_seq}
        if prev is not None:
            p["prev_record_id"] = prev
        return sl.sign_envelope(p, [role_k["sk"]])

    def issuer(fx, nm, own, role_k, extra=()):
        reg = name(fx, nm, [{"h": 10, "own": own, "val": {"link": {"notary": role_k["xpk"]}}}, *extra])
        return {"name": nm, "registration": reg, "owner_policy": own["pol"], "role_policy": role_k["rpol"]}

    def anchor(log, rec, seq, log_root_height, root, **extra):
        p = rec["env"]["payload"]
        return {"log_id": log["lid"], "root_log_id": root, "seq": seq, "terminal": p["terminal"],
                "issuer_name": log["pin"]["name"], "issuer_registration": log["pin"]["registration"],
                "genesis_seal_outpoint": log["gen_op"], "checkpoint_state_id": rec["sid"],
                "checkpoint_txid": rec["txid"], "denials_root": p["denials_root"],
                "checkpoints_root": p["checkpoints_root"], "log_root_height": log_root_height, **extra}

    # H-S4-08: L_0 -> L_1 -> L_2 with a pinned TEA on L_2. L_1's terminal batch
    # holds a revocation that its denials_root omits. A tail rooted at the TEA
    # authenticates L_1's terminal, and the fraud proof supplies L_0's terminal
    # root in place of L_0 itself.
    fx = fixture("tail", 40)
    own, role, seal = key("tail-own"), key("tail-role"), key("tail-seal")
    pin = issuer(fx, "id/d28-logs-tail", own, role)
    l0 = new_log(fx, "tail-l0", pin, seal)
    l0_term = checkpoint(l0, 15, role, terminal=True, handover=True)
    l1 = new_log(fx, "tail-l1", pin, seal, gen_op={"txid": l0_term["txid"], "vout": 1}, pred=l0["lid"], pred_cp=l0_term)
    checkpoint(l1, 20, role)
    denial = f"target:{h32('tail-artifact')}|*"
    revocation = record(pin, role, l1["lid"], denial, 1)
    l1_term = checkpoint(l1, 25, role, items=[(0x02, revocation)], terminal=True, handover=True)
    l2 = new_log(fx, "tail-l2", pin, seal, gen_op={"txid": l1_term["txid"], "vout": 1}, pred=l1["lid"], pred_cp=l1_term)
    l2_cp1 = checkpoint(l2, 30, role)
    l2_cp2 = checkpoint(l2, 35, role)
    l0_root = l0_term["env"]["payload"]["denials_root"]
    proof = {"type": "seallink-log-fraud/1", "network": "main", "genesis": gen, "role": "notary",
             "log_id": l2["lid"], "genesis_seal_outpoint": l2["gen_op"], "predecessor_log_id": l1["lid"],
             "fraud_mode": "revocation_omission", "cp_a": l1_term["env"], "cp_a_txid": l1_term["txid"],
             "cp_b": l2_cp2["env"], "cp_b_txid": l2_cp2["txid"], "revocation": revocation,
             "batch_proof": l1_term["proofs"][sl.log_entry_digest(0x02, sl.content_addr(revocation))],
             "smt_proof": sl.smt_prove(l2_cp2["smt"], denial),
             "predecessor_chain": [{"checkpoint": l1_term["env"], "checkpoint_txid": l1_term["txid"]}],
             "predecessor_terminal_denials_root": l0_root}
    tea = anchor(l2, l2_cp1, 1, 15, l0["lid"], predecessor_log_id=l1["lid"], ancestor_log_ids=[l0["lid"], l1["lid"]],
                 predecessor_terminal_denials_root=l1_term["env"]["payload"]["denials_root"])
    add("d28-logs-fraud-tail-from-anchor", ["SL-CONT-012"], "log_fraud",
        {"chain": copy.deepcopy(fx["chain"]), "fraud": copy.deepcopy(proof), "trusted_epoch_anchor": tea,
         "journal": {"journal_id": h32("tail-journal")}},
        "ADMIT", None,
        "A tail rooted at the pinned anchor binds the predecessor's terminal, so its omission convicts without the root epoch.")
    # Without a pinned anchor the full chain to the root is required, and a
    # predecessor root on the fraud proof itself is superfluous.
    proof["predecessor_chain"].append({"checkpoint": l0_term["env"], "checkpoint_txid": l0_term["txid"]})
    add("d28-logs-fraud-predecessor-root-unanchored", ["SL-CONT-012"], "log_fraud",
        {"chain": copy.deepcopy(fx["chain"]), "fraud": proof, "journal": {"journal_id": h32("tail-unanchored")},
         "expect_zero_writes": True},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "A fraud proof that walks to the root epoch must not also carry a predecessor terminal root.")

    # H-S4-10: a handover successor's first checkpoint copies the terminal
    # denial state. A reinstatement smuggled into its batch never establishes
    # an introduction height, even when signed before a later key break.
    fx = fixture("handover", 70)
    own, k1, k2, seal = key("handover-own"), key("handover-k1"), key("handover-k2"), key("handover-seal")
    pin = issuer(fx, "id/d28-logs-handover", own, k1, [
        {"h": 50, "own": own, "val": {"link": {"notary": k2["xpk"]}}, "break": ("notary", 45, k1["rpol"])}])
    first = new_log(fx, "handover-l1", pin, seal)
    artifact = {"scheme": "sha256", "digest": h32("handover-artifact")}
    act = sl.sign_envelope({
        "type": "seallink-notary/1", "network": "main", "genesis": gen, "act_kind": "artifact-notarization",
        "notary": copy.deepcopy(pin), "target_sha256": sl.artifact_target_id(artifact), "lifecycle": "log_tracked",
        "log_id": first["lid"], "tip_height": 15, "tip_hash": h32("handover-blk-15"), "attested_at": 1795210000,
        "details": {"kind": "artifact-notarization", "artifact_identity": artifact,
                    "claims": [{"claim_id": "build/ok", "verdict": "pass"}]}}, [k1["sk"]])
    denial = f"act:{sl.object_id(act['payload'])}|*"
    issued = checkpoint(first, 20, k1, items=[(0x01, act)])
    revocation = record(pin, k1, first["lid"], denial, 1)
    term = checkpoint(first, 30, k1, items=[(0x02, revocation)], revoke={denial: sl.content_addr(revocation)},
                      terminal=True, handover=True)
    second = new_log(fx, "handover-l2", pin, seal, gen_op={"txid": term["txid"], "vout": 1}, pred=first["lid"],
                     pred_cp=term)
    reinstatement = record(pin, k1, second["lid"], denial, 2, prev=sl.content_addr(revocation))
    smuggled = checkpoint(second, 40, k1, items=[(0x03, reinstatement)])
    head = checkpoint(second, 60, k2, revoke={denial: sl.content_addr(reinstatement)})
    log_ctx = {
        "checkpoint": issued["env"], "checkpoint_txid": issued["txid"],
        "batch_proof": issued["proofs"][sl.log_entry_digest(0x01, sl.content_addr(act))],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(term["leaves"], 0),
        "head_checkpoint": head["env"], "head_checkpoint_txid": head["txid"],
        "predecessor_chain": [{"checkpoint": term["env"], "checkpoint_txid": term["txid"]}],
        "smt_proof": sl.smt_prove(head["smt"], denial), "state_record": reinstatement,
        "state_record_inclusion": {
            "checkpoint": smuggled["env"], "checkpoint_txid": smuggled["txid"],
            "batch_proof": smuggled["proofs"][sl.log_entry_digest(0x03, sl.content_addr(reinstatement))],
            "checkpoints_proof": sl.rfc9162_inclusion_proof(head["leaves"], 0)}}
    add("d28-logs-handover-first-checkpoint-inclusion", ["SL-CONT-012"], "notary_act",
        {"chain": fx["chain"], "notary": act, "log_ctx": log_ctx}, "REFUSE", "CHAIN_FRAME_INVALID",
        "A state record inclusion never points at a handover successor's first checkpoint.")

    # NB-S4-03: a warm journal already holds sequence two. A confirmed
    # successor that repeats it is the Mode 4b fraud itself, so the proof
    # closes the log instead of stopping at the equivocation check.
    fx = fixture("replay", 40)
    own, role, seal = key("replay-own"), key("replay-role"), key("replay-seal")
    pin = issuer(fx, "id/d28-logs-replay", own, role)
    log = new_log(fx, "replay", pin, seal)
    checkpoint(log, 15, role)
    prev = checkpoint(log, 20, role)
    warm = sv.FencedJournal(h32("replay-journal"), chain_scope=("main", gen))
    seen = sv.Tier1Verifier(pinned_network="main", pinned_genesis=gen).verify_log_checkpoint(
        prev["env"], prev["txid"], sv.ChainView(copy.deepcopy(fx["chain"])), journal=warm)
    assert seen.verdict == "ADMIT" and warm.log_heads[log["lid"]]["max_seq"] == 2, seen
    denial = f"target:{h32('replay-artifact')}|*"
    revocation = record(pin, role, log["lid"], denial, 1)
    replay = checkpoint(log, 25, role, items=[(0x02, revocation)], revoke={denial: sl.content_addr(revocation)}, seq=2)
    add("d28-logs-fraud-replayed-warm-sequence", ["SL-CONT-012"], "log_fraud",
        {"chain": fx["chain"], "journal": {"journal_id": warm.journal_id, "initial_entries": warm.entries},
         "fraud": {"type": "seallink-log-fraud/1", "network": "main", "genesis": gen, "role": "notary",
                   "log_id": log["lid"], "genesis_seal_outpoint": log["gen_op"],
                   "fraud_mode": "invalid_checkpoint_chain", "cp_prev": prev["env"], "cp_prev_txid": prev["txid"],
                   "cp_next": replay["env"], "cp_next_txid": replay["txid"]}},
        "ADMIT", None, "A successor repeating the persisted sequence is the proven fraud and closes the log.")

    # H-S4-05: extend the freeze ratchet row. A warm verifier admitted a rogue
    # post-terminal checkpoint before 0x0b(log_seal, h_c) cut it. The freeze
    # discards that head and a TEA pinned on it, so the terminal frozen head
    # ratchets down without a contradiction closure.
    fx = fixture("freeze", 40)
    own, role, seal = key("freeze-own"), key("freeze-role"), key("freeze-seal")
    pin = issuer(fx, "id/d28-logs-freeze", own, role)
    log = new_log(fx, "freeze", pin, seal)
    checkpoint(log, 15, role)
    frozen = checkpoint(log, 20, role, terminal=True, handover=True)
    rogue = checkpoint(log, 25, role)
    before = copy.deepcopy(fx["chain"])
    name(fx, pin["name"], [{"h": 10, "own": own, "val": {"link": {"notary": role["xpk"]}}},
                           {"h": 28, "own": own, "val": {"link": {"notary": role["xpk"]}}, "break": ("log_seal", 25, None)}])
    for chain in (before, fx["chain"]):
        rm.normalize_chain_fixture(chain)
    ratchet = next(c for c in cases if c["id"] == "d26m-s12e-ratchet-curex-eq-freeze-hc-step")
    ratchet["inputs"]["steps"] += [
        {"chain": before, "checkpoint": rogue["env"], "checkpoint_txid": rogue["txid"], "kind": "log_checkpoint",
         "label": "d28-logs-rogue-head", "want_verdict": "ADMIT", "expect_entries_delta": 1},
        {"chain": copy.deepcopy(fx["chain"]), "checkpoint": frozen["env"], "checkpoint_txid": frozen["txid"],
         "kind": "log_checkpoint", "label": "d28-logs-terminal-ratchet", "want_verdict": "ADMIT",
         "expect_closures_delta": 1, "expect_entries_delta": 2},
        {"chain": copy.deepcopy(fx["chain"]), "checkpoint": frozen["env"], "checkpoint_txid": frozen["txid"],
         "kind": "log_checkpoint", "label": "d28-logs-cut-anchor", "want_verdict": "ADMIT",
         "trusted_epoch_anchor": anchor(log, rogue, 3, 15, log["lid"])},
    ]
    assert bss.execute_security_case(ratchet) == ("ADMIT", None)

    # SWARM H-S4-03: re-commit the published lawful delta == 2 proof to a
    # reinstatement at rec_a.state_seq + 1 whose prev_record_id is broken.
    # The immediate predecessor is verified alongside, so this convicts.
    rows = {c["id"]: c["inputs"] for c in cases}
    lawful = copy.deepcopy(rows["d11-fraud-mode3-lawful-revoke1-reinstate2-revoke3-not-fraud-refuse"])
    broken = rows["d11-fraud-mode3c-adjacent-broken-prev-record-id-admit"]["fraud"]["rec_b"]
    proof = lawful["fraud"]
    denial = proof["rec_a"]["payload"]["denial_key"]
    leaf = sl.content_addr(broken)
    batch_root, _ = sl.build_log_batch_root([sl.log_entry_digest(0x03, leaf)])
    cp_b = sl.sign_envelope(dict(proof["cp_b"]["payload"], denials_root=sl.smt_root({denial: leaf}), batch_root=batch_root),
                            [sl.deterministic_privkey("d11:nlog1-role")])
    lawful["chain"]["txs"][proof["cp_b_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(
        0x14, sl.content_addr(cp_b)).hex()
    proof.update(cp_b=cp_b, rec_b=broken, smt_proof_b=sl.smt_prove({denial: leaf}, denial))
    # Keep only the log issuer and the transactions reachable from the proof;
    # the rest of the published fixture belongs to unrelated invocation cases.
    chain = lawful["chain"]
    chain["names"] = {k: v for k, v in chain["names"].items() if k == cp_b["payload"]["issuer"]["name"]}
    chain.pop("manifests", None)
    keep, frontier = set(), json.dumps([proof, chain["names"]])
    while found := {t for t in chain["txs"] if t not in keep and t in frontier}:
        keep |= found
        frontier = json.dumps([chain["txs"][t] for t in sorted(found)])
    chain["txs"] = {t: tx for t, tx in chain["txs"].items() if t in keep}
    add("d28-logs-fraud-delta2-broken-link", ["SL-CONT-012"], "log_fraud", lawful, "ADMIT", None,
        "At a distance of two checkpoints a reinstatement at the next state sequence must still link to the revocation.")

    # NB-S4-05: a reorg removed notary B's 0x0b break, but the journal keeps
    # the durable cutoff. A gossip veto from B's compromised key is ignored.
    fx = fixture("gossip", 70)
    own_a, role_a, seal_a = key("gossip-a-own"), key("gossip-a-role"), key("gossip-a-seal")
    own_b, role_b = key("gossip-b-own"), key("gossip-b-role")
    pin_a = issuer(fx, "id/d28-logs-gossip-a", own_a, role_a)
    pin_b = issuer(fx, "id/d28-logs-gossip-b", own_b, role_b)
    log = new_log(fx, "gossip-a", pin_a, seal_a)
    artifact = {"scheme": "sha256", "digest": h32("gossip-artifact")}
    target = sl.artifact_target_id(artifact)
    act = sl.sign_envelope({
        "type": "seallink-notary/1", "network": "main", "genesis": gen, "act_kind": "artifact-notarization",
        "notary": copy.deepcopy(pin_a), "target_sha256": target, "lifecycle": "log_tracked", "log_id": log["lid"],
        "tip_height": 25, "tip_hash": h32("gossip-blk-25"), "attested_at": fx["chain"]["block_times"]["25"],
        "details": {"kind": "artifact-notarization", "artifact_identity": artifact,
                    "claims": [{"claim_id": "build/ok", "verdict": "pass"}]}}, [role_a["sk"]])
    issued = checkpoint(log, 30, role_a, items=[(0x01, act)])
    lid_b = sl.compute_log_id("main", gen, "notary", pin_b["name"], pin_b["registration"],
                              {"txid": h32("gossip-b-gen"), "vout": 0})
    before = {"label": "gossip", "chain": copy.deepcopy(fx["chain"])}
    name(before, pin_b["name"], [
        {"h": 10, "own": own_b, "val": {"link": {"notary": role_b["xpk"]}}},
        {"h": 60, "own": own_b, "val": {"link": {"notary": role_b["xpk"]}}, "break": ("notary", 50, role_b["rpol"])}])
    fact = sl.sign_envelope({
        "type": "seallink-notary/1", "network": "main", "genesis": gen, "act_kind": "fact-attestation",
        "notary": copy.deepcopy(pin_b), "lifecycle": "eternal", "target_sha256": h32("gossip-fact"),
        "details": {"kind": "fact-attestation", "fact_sha256": h32("gossip-fact"), "fact_schema": "t/v1"},
        "tip_height": 60, "tip_hash": h32("gossip-blk-60"), "attested_at": before["chain"]["block_times"]["60"]},
        [role_b["sk"]])
    put_tx(before, h32("gossip-fact-anchor"), 60, [spend(h32("gossip-fact-fund"), 0, own_b)],
           {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(fact)).hex(), "value_sat": 0}})
    durable = sv.FencedJournal(h32("gossip-journal"), chain_scope=("main", gen), enabled_modules=sv.ALL_OPTIONAL_MODULES)
    seen = sv.Tier1Verifier(pinned_network="main", pinned_genesis=gen).verify_notary_act(
        fact, h32("gossip-fact-anchor"), sv.ChainView(before["chain"]), journal=durable)
    assert seen.refusal_code == "CRED_ISSUER_CLOSED" and durable.closures, seen
    veto = sl.sign_envelope({
        "type": "seallink-log-revocation/1", "network": "main", "genesis": gen, "log_id": lid_b, "role": "notary",
        "issuer": copy.deepcopy(pin_b), "denial_key": f"target:{target}|*", "state_seq": sl.MAX_UINT53,
        "prev_record_id": h32("gossip-prev"), "reason_code": "lockup",
        "issued_at": fx["chain"]["block_times"]["65"]}, [role_b["sk"]])
    add("d28-logs-gossip-durable-break", ["SL-ARTF-003", "SL-CONT-012"], "artifact_ticket",
        {"chain": fx["chain"], "journal": {"journal_id": durable.journal_id, "initial_entries": durable.entries},
         "provisional_revocations": [veto],
         "policy": {"mode": "standard", "quorum_m": 1, "required_claims": ["build/ok"], "allow_reinstatement": True,
                    "trusted_notaries": [{"notary_pin": {"name": pin_a["name"], "registration": pin_a["registration"]},
                                          "log_id": log["lid"]},
                                         {"notary_pin": {"name": pin_b["name"], "registration": pin_b["registration"]},
                                          "log_id": lid_b}]},
         "ticket": {"type": "seallink-ticket/1", "network": "main", "genesis": gen, "artifact_identity": artifact,
                    "target_sha256": target, "notarizations": [{
                        "notary_act": act, "checkpoint": issued["env"], "checkpoint_txid": issued["txid"],
                        "batch_proof": issued["proofs"][sl.log_entry_digest(0x01, sl.content_addr(act))],
                        "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(act['payload'])}|*"),
                        "target_smt_proof": sl.smt_prove({}, f"target:{target}|*")}]}},
        "ADMIT", None, "A durable issuer cutoff survives a reorg and rejects a gossip veto from the compromised key.",
        module="artifact-notarization")


def add_premerge_contracts(cases, add):
    """Pre-merge round 2: contracts, neutrality and revocable anchors."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {c["id"]: c["inputs"] for c in cases}
    mod = rm._kp("d28p2-moderator")

    def notary_history(fx, steps):
        link = {"grant": fx["_keys"]["alice_gr"]["xonly"]}
        extra = [{"confirmed_height": height, "txid": rm._h32(f"d28p2-notary-{height}"),
                  "value": {"link": {**link, "notary": mod["xonly"]} if biased else link}}
                 for height, biased in steps]
        return sv.make_name_history("id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": link},
                                    first_height=748000, update_height=749000, firstupdate_self_funded=True,
                                    extra_updates=extra)

    def moderated(fx):
        contract = copy.deepcopy(fx["bundle"]["contract"])
        contract["parties"][0]["name_pin"] = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"],
                                              "registration": fx["_alice_reg"]}
        contract["moderation"] = {"moderator_key": mod["xonly"], "moderator_kind": "agent",
                                  "rules_sha256": rm._h32("d28p2-rules")}
        return contract

    # The earliest valid 0x07 fixes formation. A party's notary key was the
    # moderator there, so a later party-authored anchor cannot move formation
    # to a height where the moderator looks neutral.
    fx = rm._contract_fx()
    contract = moderated(fx)
    cid = sl.object_id(contract)
    chain = fx["chain"]
    chain["names"]["id/alice"] = notary_history(fx, ((749400, True), (749600, False)))
    anchors = []
    for height, signer in ((749500, "alice_gr"), (749700, "agent_req")):
        txid = rm._h32(f"d28p2-formation-{height}")
        fund = rm.make_policy_input(rm._h32(f"d28p2-formation-fund-{height}"), 0,
                                    {"kind": "key", "pk": fx["_keys"][signer]["comp"]})
        chain["txs"][txid] = {"confirmed_height": height, "inputs": [fund],
                              "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x07, cid).hex(), "value_sat": 0}}}
        anchors.append(txid)
    verdict = sl.sign_envelope({
        "contract_id": cid, "genesis": contract["genesis"], "network": "main", "ordinal": 1,
        "grant_id": sl.object_id(fx["bundle"]["grants"][0]["payload"]),
        "request_salted_sha256": rm._h32("d28p2-request"), "response_salted_sha256": rm._h32("d28p2-response"),
        "rules_sha256": rm._h32("d28p2-rules"), "tip_height": 750000, "type": "seallink-verdict/1",
        "violated_rule": "rule-1"}, [mod["sk"]])
    add("d28p2-formation-earliest-anchor", ["SL-CONT-005", "SL-CONT-007"], "verdict",
        {"chain": chain, "contract": contract, "contract_anchor_txid": anchors[1], "verdict": verdict},
        "REFUSE", "WIRE_SIGNATURE",
        "Formation is the earliest valid contract anchor, so selecting a later anchor cannot hide a party-held moderator key.")

    # Neutrality holds at every party's authenticated assent height, not only
    # at formation and the latest assent.
    fx = rm._contract_fx()
    chain = fx["chain"]
    contract = moderated(fx)
    chain["names"]["id/alice"] = notary_history(fx, ((749300, True), (749450, False)))
    assents = [sl.sign_envelope({**item["payload"], "target_id": sl.object_id(contract)}, [fx["_keys"][signer]["sk"]])
               for item, signer in zip(fx["bundle"]["contract_assents"], ("alice_gr", "agent_req"))]
    data = {"chain": chain, "contract": contract, "assents": assents, "anchor_height": 749505,
            "anchor_time": 1795219490, "assent_anchors": {}}
    for env, height in zip(assents, (749350, 749500)):
        data["assent_anchors"].update(rm.attach_assent_anchors(chain, {}, [env], anchor_height=height, tag="d28p2-assent"))
    add("d28p2-neutrality-at-each-assent", ["SL-CONT-004", "SL-CONT-005"], "contract_assents", data,
        "REFUSE", "WIRE_SIGNATURE",
        "An earlier party assent is a neutrality slice even when formation and the last assent are disjoint.")

    # A revocable signer must be the active role at the anchor height. An
    # earlier activation cannot authorize an anchor after rotation (A -> B -> A).
    cred = copy.deepcopy(rows["d18-pos-revocable-credential-admit"])
    pin = cred["credential"]["payload"]["issuer"]
    cred_key, other = rm._kp("d18-rev-iss-cred"), rm._kp("d28p2-rotated-cred")
    notary = rm._kp("d18-rev-iss-not")["xonly"]
    cred["chain"]["names"][pin["name"]] = sv.make_name_history(
        pin["name"], pin["registration"], pin["owner_policy"], {"link": {"cred": cred_key["xonly"], "notary": notary}},
        first_height=748000, update_height=749000, extra_updates=[
            {"confirmed_height": 749200, "txid": rm._h32("d28p2-role-away"),
             "value": {"link": {"cred": other["xonly"], "notary": notary}}},
            {"confirmed_height": 749400, "txid": rm._h32("d28p2-role-back"),
             "value": {"link": {"cred": cred_key["xonly"], "notary": notary}}}])
    add("d28p2-revocable-role-restored", ["SL-CONT-010"], "issuer_role",
        {"issuer_pin": pin, "chain": cred["chain"], "role": "cred", "anchor_height": 749300, "resolve_at_tip": True,
         "envelope": cred["credential"], "expect_zero_writes": True},
        "REFUSE", "CRED_ANCHOR_MISSING", "A restored signing policy cannot authorize an anchor made while it was retired.")

    # A confirmed ward 0x08 is authorized by the guardians active at its spend
    # height. A later routine guardian key rotation does not invalidate it.
    ward = copy.deepcopy(rows["d13-m10-termination-by-ward-with-guardian-approvals-admit"])
    chain, seal, term = ward["chain"], ward["contract"]["seal"], ward["termination"]
    spend_h = chain["tip_height"]
    tip_hash = rm._h32("d28p2-ward-tip")
    chain["blocks"][tip_hash] = spend_h + 5
    rm.sync_chain_tip(chain, spend_h + 5, tip_hash)
    spend = rm._h32("d28p2-ward-0x08")
    funder = {"kind": "key", "pk": rm._kp("d28p2-ward-funder")["comp"]}
    chain["txs"][seal["txid"]] = {
        "confirmed_height": spend_h - 20, "inputs": [rm.make_policy_input(rm._h32("d28p2-ward-fund"), 0, funder)],
        "outputs": {str(seal["vout"]): {"script_pubkey_hex": rm._spk_hex(seal["script_policy"]),
                                        "spent_by_txid": spend, "value_sat": 10000}}}
    chain["txs"][spend] = {
        "confirmed_height": spend_h, "inputs": [rm.make_policy_input(seal["txid"], seal["vout"], seal["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x08, sl.signing_digest(term["payload"]).hex()).hex(),
                          "value_sat": 0}}}
    guardian = term["guardian_approvals"][0]["guardian_name"]
    history = chain["names"][guardian]["updates"]
    last = history[-1]
    value = sl.jcs_validate(sl.parse_name_output_raw(bytes.fromhex(last["output_script_hex"]))["value_bytes"])[1]
    value["link"]["grant"] = rm._kp("d28p2-guardian-rotated")["xonly"]
    history.append({
        "op": "NAME_UPDATE", "txid": rm._h32("d28p2-guardian-rotation"), "vout": 0, "confirmed_height": spend_h + 3,
        "owner_policy": copy.deepcopy(last["owner_policy"]),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(last["owner_policy"])[0],
                                                   name=guardian.encode("utf-8"), value=sl.jcs_encode(value)).hex(),
        "prev_input": {"txid": last["txid"], "vout": last["vout"], "witness_policy": copy.deepcopy(last["owner_policy"]),
                       "sighash_bytes": [1]}})
    ward["spend_txid"] = spend
    add("d28p2-ward-termination-at-spend", ["SL-CONT-005", "SL-ORIG-006"], "termination", ward, "ADMIT", None,
        "Guardian approvals of a confirmed termination spend are evaluated at the spend height.")


def add_premerge_journal(cases, add):
    """Pre-merge round 2: fenced journal recovery, cutoffs and replay."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl

    h = rm._h32
    genesis = rm.GENESIS_MAIN

    # H-S5-01: an authenticated block seven below the tip is too old for a live
    # recovery, even though its time would clear the fence at once.
    fx = rm._base_invocation_fixture()
    ch, t = fx["chain"], fx["chain"]["tip_median_time_past"]
    old_h = ch["tip_height"] - 7
    ch["blocks"][h("d28p2-old-block")] = old_h
    ch["block_times"] = {str(old_h): t - 1, str(ch["tip_height"]): t}
    add("d28-recovery-stale-block", ["SL-GRNT-014"], "journal_cas_fence",
        {"append_kind": "recovery", "chain": ch, "journal_id": h("d28p2-stale"),
         "append_body": {"block_hash": h("d28p2-old-block"), "boundary_header_time": t - 1, "boundary_height": old_h,
                         "fenced_at": 1, "new_write_token": 1, "prev_write_token": 0}},
        "REFUSE", "CHAIN_FRAME_INVALID",
        "A live recovery naming a confirmed block more than six blocks below the tip cannot clear the fence.")

    # H-S5-02: an in-place failover after a store loss keeps the loss cutoff, so a
    # quota grant issued after the loss stays usable. Equal fence times and an entry
    # recorded between the failovers replay.
    fx = rm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "resource": gp["capabilities"][0]["target"],
                                       "unit": "reads", "window": "term", "max": "5"}]
    rm._reanchor_grant(fx, gp)
    ch, t = fx["chain"], fx["chain"]["tip_median_time_past"]
    lost = {"block_hash": h("d28p2-loss-block"), "boundary_header_time": t, "boundary_height": gp["not_before_height"] - 1,
            "fenced_at": t - 7201, "new_write_token": 2, "prev_write_token": 1, "prior_store_lost": True}
    in_place = {"block_hash": ch["tip_hash"], "boundary_header_time": t, "boundary_height": ch["tip_height"],
                "fenced_at": t - 7201, "new_write_token": 3, "prev_write_token": 2}
    nonce = {"expires_at": t + 600, "invocation_id": h("d28p2-between-i"), "nonce": h("d28p2-between-n"), "scope": "auth"}
    fx["journal"] = {"journal_id": h("d28p2-two-failovers"),
                     "initial_entries": [{"kind": "recovery", "body": lost}, {"kind": "nonce", "body": nonce},
                                         {"kind": "recovery", "body": in_place}]}
    add("d28-store-loss-cutoff-kept", ["SL-GRNT-014"], "invocation", fx, "ADMIT", None,
        "An in-place failover after a store loss does not move the loss cutoff onto a grant issued after the loss.")

    # H-S5-04: a Pending tail persisted behind an uncleared recovery fails replay,
    # so continuity never advances the witness over the unfenced reservation.
    jid = h("d28p2-pending-fence")
    sequence = (
        ("recovery", {"block_hash": h("d28p2-fence-block"), "boundary_header_time": 1795227200, "boundary_height": 750009,
                      "fenced_at": 1795220000, "new_write_token": 2, "prev_write_token": 1, "prior_store_lost": True}),
        ("reservation", {"action": "mail/read", "expires_at": 1795230000, "grant_id": h("d28p2-fence-g"),
                         "invocation_id": h("d28p2-fence-i"), "nonce": h("d28p2-fence-n"), "recorded_at": 1795220010,
                         "reservations": []}),
    )
    entries, commitment = [], sl.journal_commit_init(jid, "main", genesis)
    for pos, (kind, body) in enumerate(sequence, 1):
        entry = {"body": body, "journal_id": jid, "kind": kind, "pos": pos,
                 "prev_commitment": commitment, "type": "seallink-journal-entry/1"}
        entries.append(entry)
        commitment = sl.journal_commit_step(commitment, entry)
    add("d28-pending-behind-fence", ["SL-GRNT-014"], "replay_journal_tamper",
        {"journal_id": jid, "entries": entries, "witness_pos": 1, "witness_commitment": entries[-1]["prev_commitment"]},
        "REFUSE", "JOURNAL_LOST",
        "A Pending reservation persisted while the recovery fence is uncleared fails replay instead of advancing the witness.")

    # H-S5-04: a repeated reservation line would double-debit and never settle one-to-one.
    line = {"account": "own", "amount": "1", "bucket_id": "term", "grant_id": h("d28p2-dup-g"),
            "quota_kind": "seallink/count", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}
    add("d28-reservation-duplicate-line", ["SL-GRNT-007", "SL-GRNT-014"], "journal_cas_fence",
        {"append_kind": "reservation", "journal_id": h("d28p2-dup"),
         "append_body": {"action": "mail/read", "expires_at": 1795220610, "grant_id": h("d28p2-dup-g"),
                         "invocation_id": h("d28p2-dup-i"), "nonce": h("d28p2-dup-n"), "recorded_at": 1795220010,
                         "reservations": [line, copy.deepcopy(line)]}},
        "REFUSE", "WIRE_MEMBER", "A reservation that repeats a quota line is rejected before any quota is debited.")

    # SWARM N-S5-01: a journal-required entrypoint refuses a missing journal instead of raising.
    fx = rm._base_invocation_fixture()
    fx["journal"] = None
    fx["expect_zero_writes"] = True
    add("d28-invocation-journal-null", ["SL-GRNT-014"], "invocation", fx, "REFUSE", "JOURNAL_LOST",
        "An invocation verified without a journal refuses JOURNAL_LOST and writes nothing.")


def add_premerge_sessions(cases, add):
    """Pre-merge round 2: bearer sessions, bindings and halts."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    source = {case["id"]: case["inputs"] for case in cases}
    h = rm._h32
    genesis = rm.GENESIS_MAIN

    # H-S5-14 (D28P2-FORK-10(1)): a quota declared only on another action's capability
    # never debits or refuses this action, the emergency agent/session halt included.
    fx = rm._contract_fx()
    tgt = "station:id/station-a:slot1"
    q_starts = {"kind": "seallink/count", "max": "5", "resource": tgt, "unit": "starts", "window": "term"}
    q_dur = {"kind": "seallink/duration", "max": "600", "resource": tgt, "unit": "seconds", "window": "term"}
    q_calls = {"kind": "seallink/count", "max": "10", "resource": tgt, "unit": "calls", "window": "term"}
    q_cost = {"kind": "seallink/cost", "max": "50000", "resource": tgt, "unit": "usd_micros", "window": "term"}
    caps = [{"action": "agent/session", "quotas": [q_starts, q_dur], "target": tgt},
            {"action": "agent/tool", "quotas": [q_calls, q_cost], "target": tgt}]
    contract = copy.deepcopy(fx["bundle"]["contract"])
    contract["window"]["not_after_unix"] = int(fx["chain"]["now"]) + 600
    clause = copy.deepcopy(fx["bundle"]["disclosed_clauses"]["0"]["clause"])
    clause["machine_terms"]["capabilities"] = copy.deepcopy(caps)
    salt = h("d28-sibling-clause")
    contract["clause_commitments"] = [sl.clause_commit(salt, clause)]
    cid = sl.object_id(contract)
    now = int(fx["chain"]["now"])
    assents = [
        sl.sign_envelope({"expires_at": now + 3600, "genesis": genesis, "issued_at": 1795219000, "network": "main",
                          "nonce": h(f"d28-sibling-assent-{i}"), "party_id": party["party_id"], "party_role": party["role"],
                          "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
                         [fx["_keys"][signer]["sk"]])
        for i, (party, signer) in enumerate(zip(contract["parties"], ("alice_gr", "agent_req")))
    ]
    grant = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    grant["contract_id"] = cid
    grant["capabilities"] = copy.deepcopy(caps)
    rm._reanchor_grant(fx, grant)
    proof = [{"grant_id": sl.object_id(grant), "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]
    bundle = {"contract": contract, "contract_assents": assents, "grants": fx["bundle"]["grants"],
              "disclosed_clauses": {"0": {"clause": clause, "salt_hex": salt}}}
    rm.attach_assent_anchors(fx["chain"], bundle, assents, anchor_height=749500, tag="d28-sibling")
    rm.normalize_chain_fixture(fx["chain"])
    opening = sl.sign_envelope({
        "exp": now + 300, "executor": {"key": fx["executor_cfg"]["key"], "name": fx["executor_cfg"]["name"]},
        "genesis": genesis, "iat": now - 10, "network": "main", "nonce": h("d28-sibling-open"), "op": "open",
        "proof_path": proof, "quotas": [q_starts, q_dur, q_calls, q_cost], "slot_binding": "slot-sibling",
        "type": "seallink-session-open/1",
    }, [fx["_keys"]["agent_req"]["sk"]])
    cfg = h("cfg-agreed")
    raw = b'{"q":"sibling"}'
    seal = contract["seal"]
    spent = copy.deepcopy(fx["chain"])
    spend = h("d28-sibling-contract-spend")
    spent["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = spend
    spent["txs"][spend] = {"confirmed_height": 750005, "inputs": [rm.make_policy_input(seal["txid"], seal["vout"], seal["script_policy"])], "outputs": {}}
    late = copy.deepcopy(spent)
    late["now"] = late["tip_header_time"] + 4000
    closing = sl.sign_envelope({
        "exp": late["now"] + 600, "executor": {"key": fx["executor_cfg"]["key"], "name": fx["executor_cfg"]["name"]},
        "genesis": genesis, "iat": late["now"] - 5, "network": "main", "nonce": h("d28-sibling-close"), "op": "close",
        "proof_path": proof, "session_id": sl.object_id(opening["payload"]), "slot_binding": "slot-sibling",
        "type": "seallink-session-open/1",
    }, [fx["_keys"]["agent_req"]["sk"]])
    use = {"chain": fx["chain"], "contract_env": contract, "disclosed_clauses": bundle["disclosed_clauses"],
           "grant_env": bundle["grants"][0], "kind": "bearer_session", "slot_binding": "slot-sibling", "target": tgt,
           "token": "__FROM_OPEN__", "want_verdict": "ADMIT", "expect_debit_count": 4}
    refused = {**{k: v for k, v in use.items() if k != "expect_debit_count"}, "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"}
    add("d28-bearer-sibling-quotas", ["SL-GRNT-013"], "session_lifecycle", {
        "executor_cfg": fx["executor_cfg"], "journal": {"journal_id": h("d28-sibling-j")},
        "steps": [
            {"bundle": bundle, "chain": fx["chain"], "expect_bearer_token": True, "kind": "session_open",
             "label": "open", "session_open": opening, "want_verdict": "ADMIT"},
            {**use, "action": "agent/session", "label": "start",
             "arguments": {"config_sha256": cfg, "max_wall_sec": "60", "op": "start", "session_slot": "slot1"}},
            {**use, "action": "agent/session", "label": "halt",
             "arguments": {"config_sha256": cfg, "op": "halt", "session_slot": "slot1"}},
            {**use, "action": "agent/tool", "label": "tool", "raw_input_hex": raw.hex(),
             "arguments": {"input_sha256": sl.sha256(raw).hex(), "max_cost": "100", "max_output_bytes": "1024", "tool_name": "search"}},
            # D28P2-FORK-10(2): a use records the spent contract seal; the recorded session still closes after
            # its contract's calendar cutoff, with the contract seal spent, on a 4000-second-old tip.
            {**refused, "action": "agent/session", "chain": spent, "label": "use-after-contract-seal-spent",
             "arguments": {"config_sha256": cfg, "max_wall_sec": "60", "op": "start", "session_slot": "slot1"}},
            {"bundle": bundle, "chain": late, "kind": "session_open", "label": "close-after-contract-end",
             "session_open": closing, "want_verdict": "ADMIT"},
        ],
    }, "ADMIT", None,
        "D28P2-FORK-10(1)/(2): each action debits only its own capability's quotas, and the recorded session closes after its contract ended.",
        module="bearer-sessions")

    # H-S5-12, SWARM H-S5-09 and H-S5-11 (D28P2-FORK-10(2)): an extend by a second sets.auth key adds its seal
    # to the halt set, and a recorded session can be closed after its grant expired, at Class-2 freshness.
    fx = rm._base_invocation_fixture()
    now = int(fx["chain"]["now"])
    agent = "id/alice-acct-agent"
    seals = []
    for label in ("a", "b"):
        seal_key = rm._kp(f"d28-extend-seal-{label}")
        policy = {"kind": "key", "pk": seal_key["comp"]}
        txid = h(f"d28-extend-seal-tx-{label}")
        fx["chain"]["txs"][txid] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(policy)}}}
        seals.append({"script_policy": policy, "txid": txid, "vout": 0})
    devices = [rm._kp("d28-extend-dev-a"), rm._kp("d28-extend-dev-b")]
    auth_head, auth_proofs = rm.make_salted_auth_set(agent, [
        {"alg": "bip340", "key": devices[i]["xonly"], "label": f"dev-{label}", "seal": seals[i]} for i, label in enumerate("ab")])
    agent_manifest = copy.deepcopy(fx["bundle"]["recipient_manifest"])
    agent_manifest["sets"] = {"auth": {"seq": 1, "sha256": sl.content_addr(auth_head)}}
    agent_hash = sl.content_addr(agent_manifest)
    record = fx["chain"]["names"][agent]
    fx["chain"]["names"][agent] = sv.make_name_history(agent, record["registration"], record["updates"][0]["owner_policy"],
                                                       {"m": {"h": agent_hash, "s": 1}}, first_height=748000, update_height=749000)
    fx["chain"]["manifests"][agent_hash] = agent_manifest
    q_send = {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "term"}
    grant = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    grant["recipient"] = {"mode": "name", "name": agent, "owner_policy": record["updates"][0]["owner_policy"],
                          "registration": record["registration"]}
    grant["capabilities"].append({"action": "mail/send", "quotas": [q_send], "target": "mailbox:id/alice:work"})
    grant["not_after_unix"] = now + 600
    rm._reanchor_grant(fx, grant)
    proof = [{"grant_id": sl.object_id(grant), "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}]
    manifests = {**fx["bundle"]["manifests"], agent_hash: agent_manifest}
    by_device = [{**fx["bundle"], "manifests": manifests, "recipient_auth_proof": auth_proofs[i], "recipient_manifest": agent_manifest}
                 for i in range(2)]

    def request(op, signer, iat, exp, **extra):
        payload = {"executor": grant["executor"], "exp": exp, "genesis": genesis, "iat": iat, "network": "main",
                   "nonce": h(f"d28-extend-{op}-{signer}"), "op": op, "proof_path": proof, "slot_binding": "slot-extend",
                   "type": "seallink-session-open/1", **extra}
        return sl.sign_envelope(payload, [devices[signer]["sk"]])

    opened = request("open", 0, now, now + 300, quotas=[q_send])
    session_id = sl.object_id(opened["payload"])
    spent = copy.deepcopy(fx["chain"])
    spend = h("d28-extend-spend-b")
    spent["txs"][seals[1]["txid"]]["outputs"]["0"]["spent_by_txid"] = spend
    spent["txs"][spend] = {"confirmed_height": 750005, "inputs": [rm.make_policy_input(seals[1]["txid"], 0, seals[1]["script_policy"])], "outputs": {}}
    late = copy.deepcopy(fx["chain"])
    late["now"] = late["tip_header_time"] + 4000
    read = {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"},
            "grant_env": fx["bundle"]["grants"][0], "kind": "bearer_session", "slot_binding": "slot-extend",
            "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "SESSION_INVALID", "want_verdict": "REFUSE"}
    add("d28-session-extender-seal-and-late-close", ["SL-GRNT-013"], "session_lifecycle", {
        "executor_cfg": fx["executor_cfg"], "journal": {"journal_id": h("d28-extend-j")}, "manifests": manifests,
        "steps": [
            {"bundle": by_device[0], "chain": fx["chain"], "kind": "session_open", "label": "open-a", "session_open": opened,
             "want_verdict": "ADMIT"},
            {"bundle": by_device[1], "chain": fx["chain"], "kind": "session_open", "label": "extend-b", "want_verdict": "ADMIT",
             "session_open": request("extend", 1, now, now + 600, quotas=[q_send], session_id=session_id)},
            {**read, "chain": spent, "label": "use-after-b-spent"},
            {"bundle": by_device[0], "chain": late, "kind": "session_open", "label": "close-a-expired-class-two",
             "session_open": request("close", 0, late["now"] - 5, late["now"] + 600, session_id=session_id), "want_verdict": "ADMIT"},
            {**read, "chain": late, "label": "use-after-close"},
        ],
    }, "ADMIT", None,
        "D28P2-FORK-10(2): spending the second key's seal halts the session, and the recorded session closes after its grant expired at a 4000-second tip.",
        module="bearer-sessions")

    # H-S5-11: session-terminate is revocation and uses the Class-2 bound.
    terminate = copy.deepcopy(source["d20-fix22-own-host-session-terminate-admit"])
    for field in ("tip_header_time", "tip_first_sight", "tip_median_time_past"):
        terminate["chain"][field] = terminate["chain"]["now"] - 4000
    add("d28-session-terminate-class-two", ["SL-IDEN-011"], "owner_command", terminate, "ADMIT", None,
        "D28P2-FORK-10(2): A 4000-second-old observation still admits session termination.", module="bearer-sessions")

    # H-S5-16 (D28P2-FORK-11): a mailbox name binding without owner_policy is not a NamePin.
    mailbox = copy.deepcopy(source["d28-recovery-in-place"])
    target = mailbox["invocation"]["payload"]["target"]
    mailbox["executor_cfg"]["mailbox_bindings"][target].pop("owner_policy")
    mailbox["expect_zero_writes"] = True
    add("d28-mailbox-binding-without-owner-policy", ["SL-GRNT-005"], "invocation", mailbox,
        "REFUSE", "GRANT_TARGET_UNAUTHORIZED",
        "D28P2-FORK-11: A (name, registration) mailbox binding cannot authorize the read.")


def add_alexis_d28_regressions(cases, add):
    """External draft.28 audit (2026-12-14) residuals: SBUG-D28-001, BUG-D28-001 and BUG-003."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    source = {case["id"]: case for case in cases}

    # SBUG-D28-001 / BUG-D28-012: guardian_seal_pk is a single CompressedPubkey66, so keys.a is always that
    # string. A threshold disposer placed in keys.a fails the closed schema at Step 8 (WIRE_MEMBER).
    g_pay = copy.deepcopy(source["d26-fix10-hs320-guardian-seal-pk-non-compressed-refuse"]["inputs"]["object"]["payload"])
    g_thr = {"m": 2, "pks": sorted(rm._kp(f"d28-alexis-disposer-{i}")["comp"] for i in range(2))}
    g_pay["active_policy"] = {"keys": {"a": g_thr, "b": rm._kp("d28-alexis-guardian-seal")["comp"]}, "kind": "branch", "template": "either_of_2"}
    add("d28-alexis-sbug-d28-001-guardian-keys-a-multisig-step8", ["SL-ORIG-005", "SL-WIRE-005"], "raw_wire",
        {"object": sl.sign_envelope(g_pay, [rm._kp("d28-alexis-guardian-signer")["sk"]])}, "REFUSE", "WIRE_MEMBER",
        "SBUG-D28-001: a GuardianRecord whose active_policy.keys.a is a threshold policy fails Step 8 (WIRE_MEMBER).")

    # Guardian id/parent-a serves Tenure 1 under K_o1, routinely rotates its owner
    # to K_o2 and is re-appointed as Tenure 2 under K_o2. Tenure 2 then halts
    # cleanly (the slot is vacant) and the owner rotates on to K_o3. The Tenure 2
    # owner key stays a neutrality input, so it cannot moderate the ward's contract.
    ward = copy.deepcopy(source["d13-m10-termination-by-ward-with-guardian-approvals-admit"]["inputs"])
    ward.pop("termination")
    chain, bundle, contract = ward["chain"], ward["origin_bundle"], ward["contract"]
    owners = [rm._kp(f"d28-alexis-g1-owner-{i}") for i in (2, 3)]
    pols = [{"kind": "key", "pk": k["comp"]} for k in owners]
    old_rec = bundle["guardian_records"][1]
    new_p = {**old_rec["payload"], "guardian": {**old_rec["payload"]["guardian"], "owner_policy": pols[0]}}
    new_rec = sl.sign_envelope(new_p, [rm._kp("o-reg-cred")["sk"]])
    old_id, new_id = sl.object_id(old_rec["payload"]), sl.object_id(new_p)
    old_ass = next(a for a in bundle["guardian_assents"] if a["payload"]["target_id"] == old_id)
    new_ass = sl.sign_envelope({**old_ass["payload"], "target_id": new_id}, [rm._kp("o-g1-gr")["sk"]])
    # Re-point the 0x0d, 0x0e and incoming-assent 0x01 commitments to the re-pinned tenure.
    swaps = {sl.content_addr(old_rec): sl.content_addr(new_rec), old_id: new_id,
             sl.content_addr(old_ass): sl.content_addr(new_ass)}
    moved = {}
    for txid, tx in chain["txs"].items():
        for out in (tx.get("outputs") or {}).values():
            for old, new in swaps.items():
                if out.get("script_pubkey_hex", "").startswith("6a") and old in out["script_pubkey_hex"]:
                    out["script_pubkey_hex"] = out["script_pubkey_hex"].replace(old, new)
                    moved[new] = txid
    assert len(moved) == 3, moved
    act_tx = moved[new_id]
    bundle["guardian_records"][1] = new_rec
    bundle["guardian_assents"] = [new_ass if a is old_ass else a for a in bundle["guardian_assents"]]
    bundle["guardian_assent_anchors"][new_id] = bundle["guardian_assent_anchors"].pop(old_id)
    # Tenure 2 is activated at the old tip. It halts two blocks later and the owner rotates after that.
    spend_h = chain["tip_height"]
    tip_hash = rm._h32("d28-alexis-g1-tip")
    chain["blocks"][tip_hash] = spend_h + 10
    rm.sync_chain_tip(chain, spend_h + 10, tip_hash)
    halt = rm._h32("d28-alexis-g1-halt")
    chain["txs"][act_tx]["outputs"]["0"]["spent_by_txid"] = halt
    vacant = bundle["origin"]["payload"]["guardian_policy"]["roster_seal"]["script_policy"]
    chain["txs"][halt] = {"confirmed_height": spend_h + 2, "inputs": [rm.make_policy_input(act_tx, 0, new_p["active_policy"])],
                          "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(vacant), "value_sat": 10000}}}
    # Each owner rotation is followed by an owner-authored self-update keeping link.grant.
    history = chain["names"]["id/parent-a"]["updates"]
    value = sl.jcs_validate(sl.parse_name_output_raw(bytes.fromhex(history[-1]["output_script_hex"]))["value_bytes"])[1]
    for idx, (height, pol) in enumerate(((749944, pols[0]), (749945, pols[0]), (spend_h + 3, pols[1]), (spend_h + 4, pols[1]))):
        prev = history[-1]
        history.append({
            "op": "NAME_UPDATE", "txid": rm._h32(f"d28-alexis-g1-upd-{idx}"), "vout": 0, "confirmed_height": height,
            "owner_policy": copy.deepcopy(pol),
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(pol)[0],
                                                       name=b"id/parent-a", value=sl.jcs_encode(value)).hex(),
            "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(prev["owner_policy"]),
                           "sighash_bytes": [1]}})
    contract["moderation"] = {"moderator_key": owners[0]["xonly"], "moderator_kind": "agent",
                              "rules_sha256": rm._h32("d28-alexis-rules")}
    contract["window"]["not_before_height"] = spend_h + 5
    ward["verdict"] = sl.sign_envelope({
        "contract_id": sl.object_id(contract), "genesis": contract["genesis"], "network": "main", "ordinal": 1,
        "grant_id": rm._h32("d28-alexis-grant"), "request_salted_sha256": rm._h32("d28-alexis-request"),
        "response_salted_sha256": rm._h32("d28-alexis-response"), "rules_sha256": rm._h32("d28-alexis-rules"),
        "tip_height": spend_h + 5, "type": "seallink-verdict/1", "violated_rule": "rule-1"}, [owners[0]["sk"]])
    add("d28-alexis-bug-d28-001-rotated-guardian-tenure-neutrality", ["SL-ARCH-006", "SL-CONT-007"], "verdict", ward,
        "REFUSE", "WIRE_SIGNATURE",
        "BUG-D28-001: a halted guardian tenure's owner key stays a neutrality input after the owner rotates again.")

    # BUG-003: Step 3a refuses issuance_txid on a window_only proof_path entry before the Step 4 chain checks,
    # so a stale tip cannot mask it (CHAIN_TIP_STALE without the forbidden member).
    def _h3(label):
        return sl.sha256(("d28-alexis-bug003:" + label).encode()).hex()

    sk_i3, sk_r3, sk_e3 = (sl.deterministic_privkey("d28-alexis-bug003:" + lbl) for lbl in ("issuer", "recipient", "executor"))
    ex3 = {"key": sl.xonly_pubkey(sk_e3), "name": "id/alexis-e"}
    gp3 = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/alexis-a:w"}], "executor": ex3, "genesis": rm.GENESIS_MAIN,
        "issuer": {"name": "id/alexis-a", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sk_i3)},
                   "registration": {"txid": _h3("reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(sk_i3)]}},
        "network": "main", "not_after_height": 110, "not_before_height": 100, "recent_block": _h3("rb"),
        "recipient": {"key": sl.xonly_pubkey(sk_r3), "mode": "key"}, "revocation": {"mode": "window_only"}, "type": "seallink-grant/1",
    }
    ip3 = {
        "action": "mail/read", "arguments": {"folder": "inbox", "max_bytes": "1024", "message_id": "m1"}, "executor": ex3, "exp": 8000,
        "genesis": rm.GENESIS_MAIN, "iat": 1000, "network": "main", "nonce": _h3("nonce"),
        "proof_path": [{"grant_id": sl.object_id(gp3), "issuance_txid": _h3("forbidden")}], "target": "mailbox:id/alexis-a:w",
        "type": "seallink-invocation/1",
    }
    tip3 = _h3("tip")
    stale3 = {
        "best_header_height": 105, "blocks": {tip3: 105, _h3("rb"): 95}, "clock_watermark": 1000,
        "comparison_peers": [{"hash_at_tip": tip3, "healthy": True, "height": 105, "id": "p1"}], "genesis": rm.GENESIS_MAIN,
        "in_ibd": False, "network": "main", "node_reachable": True, "now": 7000,
        "observation_bracket": {"consistent": True, "end": {"hash": tip3, "height": 105}, "start": {"hash": tip3, "height": 105}},
        "names": {}, "tip_first_sight": 100, "tip_hash": tip3, "tip_header_time": 100, "tip_height": 105, "txindex": True, "txs": {},
    }
    add("d28-alexis-bug-003-window-only-proof-path-prechain", ["SL-GRNT-004", "SL-WIRE-005"], "invocation", {
        "allow_window_only": True, "bundle": {"grants": [sl.sign_envelope(gp3, [sk_i3])]}, "chain": stale3, "executor_cfg": ex3,
        "expect_zero_writes": True, "invocation": sl.sign_envelope(ip3, [sk_r3]), "journal": {"journal_id": _h3("journal")},
    }, "REFUSE", "WIRE_MEMBER",
        "BUG-003: a window_only proof_path entry with issuance_txid refuses at Step 3a, before the stale tip is examined.")


def add_external_audit_regressions(cases, add):
    """Pin the verdicts changed by the draft.27 external audit fixes (BUG-004/005/006/015/016)."""
    import copy
    import build_refusal_matrix as rm
    import seallink_verifier as sv

    source = {case["id"]: case["inputs"] for case in cases}

    # BUG-004: staging reads the journal's manifest heads and durable closures
    # through a private overlay and still writes nothing.
    staged = copy.deepcopy(source["d21-fix28-migration-dest-manifest-rollback-refuse"])
    src = staged["migration"]["payload"]["source_executor"]
    seq = next(m["seq"] for m in staged["manifests"].values() if m["owner"] == src["name"])
    heads = sv.FencedJournal(rm._h32("d28-stage-rollback"), chain_scope=("main", rm.GENESIS_MAIN))
    heads.append("manifest-head", {
        "anchoring_txid": staged["chain"]["names"][src["name"]]["updates"][-1]["txid"],
        "manifest_sha256": rm._h32("d28-stage-higher-manifest"), "name": src["name"],
        "registration": src["registration"], "seq": seq + 1,
    })
    staged["journal"] = {"journal_id": rm._h32("d28-stage-rollback"),
                         "initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in heads.entries]}
    add("d28-migration-stage-manifest-rollback", ["SL-SERV-003", "SL-IDEN-008"], "migration",
        {**staged, "mode": "stage", "expect_zero_writes": True}, "REFUSE", "MANIFEST_ROLLBACK",
        "Staging checks the source manifest against the recorded head and writes nothing.",
        module="service-migration")

    ended = copy.deepcopy(source["d20-ward-forbid-14-migration-dest-executor-refuse"])
    oid = next(iter(ended["origin_bundles_by_oid"]))
    closure = {"cause": "SUBJECT_ENDED", "subject": {"subject_kind": "origin", "subject_id": oid},
               "observed_at": ended["chain"]["now"], "observed_height": ended["chain"]["tip_height"]}
    ended["journal"] = {"journal_id": rm._h32("d28-stage-ended"), "closures": {f"origin:{oid}": closure}}
    add("d28-migration-stage-durable-end", ["SL-SERV-003", "SL-ORIG-002"], "migration",
        {**ended, "expect_zero_writes": True}, "REFUSE", "SUBJECT_ENDED",
        "Staging honours a durable end of the destination's origin before its live ward status.",
        module="service-migration")

    # BUG-005: a snapshot travels only with a cursor that has passed at_height.
    # The caller expects the multisig whose P2WSH the cursor carries, so a
    # cursor at at_height would otherwise report an unknown_unspent_spk owner.
    early = copy.deepcopy(source["d26m-s12d-t2-unk-p2wsh-admit"])
    early["at_height"] = early["expected_cursor"]["height"]
    early["expected_owner_policy"] = {"kind": "multisig", "m": 1, "pks": sorted(
        [rm._kp("d26m-s12d-t2")["comp"], rm._kp("d26m-s12d-t2b")["comp"]])}
    early["page"].pop("final_owner_policy", None)
    add("d28-t2-snapshot-before-at-height", ["SL-ARTF-005"], "tier2_name_history", early,
        "REFUSE", "TICKET_PROOF_INVALID",
        "A cursor at or below at_height carries neither a snapshot nor an unknown_unspent_spk owner.",
        module="artifact-notarization")

    # BUG-006: a continuation page past at_height must return the same snapshot.
    crossed = copy.deepcopy(source["d25m-b-t2-p2-at-height-snapshot-valid-admit"])
    page = crossed["page"]
    page["has_more"] = True
    page.pop("final_owner_policy", None)
    probe = sv.Tier1Verifier(pinned_network=crossed["pinned_network"], pinned_genesis=crossed["pinned_genesis"],
                             enabled_modules=sv.ALL_OPTIONAL_MODULES, enforce_schemas=False)
    found = probe.verify_tier2_name_history_page(
        page, crossed["expected_owner_policy"], trusted_checkpoint=crossed["trusted_checkpoint"],
        expected_cursor=crossed["expected_cursor"], at_height=crossed["at_height"],
        current_time=crossed["current_time"])
    assert found.verdict == "ADMIT" and "at_height_snapshot" in found.details["next_cursor"], found
    page["next_cursor"] = {k: v for k, v in found.details["next_cursor"].items() if k != "at_height_snapshot"}
    add("d28-t2-next-cursor-drops-snapshot", ["SL-ARTF-005"], "tier2_name_history", crossed,
        "REFUSE", "TICKET_PROOF_INVALID",
        "A next_cursor past at_height must repeat the verified at_height_snapshot.",
        module="artifact-notarization")

    # A page that ends exactly at at_height has not passed it: no snapshot yet.
    level = copy.deepcopy(source["d25m-b-t2-p2-at-height-snapshot-valid-admit"])
    page = level["page"]
    page["has_more"] = True
    page.pop("final_owner_policy", None)
    level["expected_cursor"].pop("at_height_snapshot")
    # The source cursor is the at_height=101 one; at 103 the update at 102 counts too.
    level["expected_cursor"].update(entries_seen=2, tip_value_validated=True)
    level["at_height"] = page["updates"][-1]["block_height"]
    found = probe.verify_tier2_name_history_page(
        page, level["expected_owner_policy"], trusted_checkpoint=level["trusted_checkpoint"],
        expected_cursor=level["expected_cursor"], at_height=level["at_height"],
        current_time=level["current_time"])
    assert found.verdict == "ADMIT" and "at_height_snapshot" not in found.details["next_cursor"], found
    page["next_cursor"] = found.details["next_cursor"]
    add("d28-t2-next-cursor-at-at-height", ["SL-ARTF-005"], "tier2_name_history", level,
        "ADMIT", None,
        "A next_cursor whose last update sits exactly at at_height carries no snapshot yet.",
        module="artifact-notarization")

    # BUG-015: the expected type is Step 6, ahead of the optional-module gate.
    typed = copy.deepcopy(source["d28-recovery-in-place"])
    manifests = typed["bundle"]["manifests"]
    for key, manifest in manifests.items():
        if manifest["owner"] == "id/alice":
            manifests[key] = {"type": "seallink-ticket/1"}
    typed["expect_zero_writes"] = True
    add("d28-manifest-wrong-type-before-module", ["SL-WIRE-010"], "invocation", typed,
        "REFUSE", "WIRE_TYPE",
        "A ticket presented where a manifest is expected fails the type step, not the disabled module gate.")

    # BUG-016: an empty binding for the full station target revokes it.
    revoked = copy.deepcopy(source["d7-b10-issuance-prep-without-assent-addrs-admit"])
    bindings = revoked["executor_cfg"]["station_slot_bindings"]
    target, pins = next(iter(bindings.items()))
    revoked["executor_cfg"]["station_slot_bindings"] = {target: [], target.rsplit(":", 1)[1]: pins}
    revoked["expect_zero_writes"] = True
    add("d28-station-slot-revoked", ["SL-GRNT-012", "SL-AGNT-002"], "invocation", revoked,
        "REFUSE", "GRANT_TARGET_UNAUTHORIZED",
        "An empty binding for the full station target wins over a bare slot key that still lists the issuer.")


def add_wire_cases(cases, add):
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    rows = {case["id"]: case["inputs"] for case in cases}
    # The same invocation passes with the original integer schema. The
    # declared type still matches, so only the stricter local schema refuses.
    inp = copy.deepcopy(rows["d27-sbug001-string-eq-prefix-narrowing-admit"])
    profile = inp["executor_cfg"]["action_profiles"]["org.example/paged-read"]
    profile["args_schema"]["properties"]["page"] = {"type": "string"}
    add("d28-local-args-type-refuse", ["SL-WIRE-017"], "invocation", inp, "REFUSE", "WIRE_MEMBER",
        "An integer page fails a local string schema before capability matching, even when its declared type matches.")

    # Only an authenticated successor set resets the device watermark.
    seq = rows["d27-sbug004-dev-superseded-by-role-updates-device-head"]
    dev, role = seq["steps"][:2]
    payload = dev["statement"]["payload"]
    seed = {"issuer_name": payload["issuer"]["name"], "issuer_registration": payload["issuer"]["registration"],
            "scope_key": sv._statement_subject_scope_key(payload), "statement_kind": payload["statement_kind"],
            "seq": (1 << 53)-1, "signer_class": "device", "statement_id": rm._h32("old-device")}
    for label, step, epoch, when, deny in (
        ("device-same-set", dev, 1, 0, True),
        ("device-new-set", dev, 0, -1, False),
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

    # A signed custom locator still has to satisfy percent encoding in
    # every parameter, including a display name after a valid topic.
    magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Sample"
    for label, endpoint, ok in (("encoded", magnet + "%20File", True),
                                ("malformed", magnet + "%ZZFile", False)):
        obj = copy.deepcopy(rows["d15-transport-mls-admit"]["statement"]["payload"])
        obj["subject"].update(transport="org.example/magnet", endpoint=endpoint)
        signed = sl.sign_envelope(obj, [rm._base_invocation_fixture()["_keys"]["alice_gr"]["sk"]])
        add("d28-magnet-display-" + label, ["SL-IDEN-006"], "raw_wire", {"object": signed},
            "ADMIT" if ok else "REFUSE", None if ok else "WIRE_STRING",
            "The optional display name of a magnet URI requires complete hexadecimal escapes.")


def add_history_cases(cases, add):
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


def add_guardianship_cases(cases, add):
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


def add_contract_cases(cases, add):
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

    from build_draft28_closure_logs import add_closure_logs
    add_closure_logs(cases, add)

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


def add_log_window_cases(cases, add):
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

    # Structured evidence needs an authenticated successor. Bind each supplied
    # envelope to its own confirmed transaction and leave the journal untouched.
    queued = next(r["inputs"] for r in cases if r["id"] == "d28-raw-successor-queued-rotation")
    for signer, reason in (("queued", "CHAIN_FRAME_INVALID"), ("unrelated", "WIRE_SIGNATURE")):
        inp = copy.deepcopy(queued)
        proof = inp["fraud"]
        proof.pop("cp_next_raw_hex")
        successor = eco["cp2_env"]
        if signer == "unrelated":
            successor = sl.sign_envelope(successor["payload"], [bd11._kp("d28-other-signer")["sk"]])
        proof["cp_next"] = successor
        anchor = inp["chain"]["txs"][proof["cp_next_txid"]]
        anchor["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(successor)).hex()
        add("d28-structured-successor-" + signer, ["SL-CONT-013"], "log_fraud", inp, "REFUSE", reason,
            "The original signer authenticates a queued continuation. An unrelated signer cannot establish fraud.",
            normalize_chain=False)

    # A historical terminal below the durable sequence closes the selected log directly.
    src = rows["d19-mc5-lti-nonhead-jh-seq-mismatch-same-sid-refuse"]
    ctx = src["log_ctx"]
    add("d28-historical-terminal-below-head", ["SL-CONT-012"], "log_checkpoint",
        {"chain": src["chain"], "checkpoint": ctx["checkpoint"], "checkpoint_txid": ctx["checkpoint_txid"],
         "is_head": False, "journal": src["journal"], "expect_closure_written": True},
        "REFUSE", "LOG_COMPROMISED", "A lower terminal checkpoint contradicts a later head during historical verification.")


def add_grant_cases(cases, add):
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


def add_origin_configuration(cases, add):
    """Check that local origin validation never spends an authenticated caller's nonce."""
    import copy
    import build_refusal_matrix as rm

    rows = {r["id"]: r["inputs"] for r in cases}
    bad = {"allowed_fido2_origins": ["ios:bundle-id:good", "https://example.org"]}

    # Retry each signed request with the original trusted configuration and the
    # same journal. The failed configuration cannot advance a head or nonce.
    for runner, source in (
        ("auth_challenge", "d15-hw-auth-challenge-fido2-es256-uv-admit"),
        ("auth_upgrade", "d15-hw-auth-upgrade-fido2-es256-admit"),
        ("owner_command", "d15-hw-owner-command-fido2-uv-admit"),
        ("statement", "d15-hw-statement-fido2-up-admit"),
        ("invocation", "d15-hw-grant-recipient-fido2-uv-invocation-admit"),
    ):
        step = copy.deepcopy(rows[source])
        seed = step.pop("journal", {"journal_id": rm._h32("d28-config-" + runner)})
        step["kind"] = runner
        wrong = {**step, "executor_cfg": {**step.get("executor_cfg", {}), **bad}}
        steps = [
            {**wrong, "label": "bad-origin", "want_verdict": "REFUSE", "want_refusal": "WIRE_SIGNATURE",
             "expect_entries_delta": 0, "expect_closures_delta": 0},
        ]
        # A malformed caller container is likewise refused before any journal
        # work. Manifest maps hold wire objects and grants form an array.
        refused = {"label": "bad-container", "want_verdict": "REFUSE", "want_refusal": "WIRE_MEMBER",
                   "expect_entries_delta": 0, "expect_closures_delta": 0}
        if runner in ("owner_command", "statement"):
            steps.append({**step, **refused, "manifests": {"id/alice": "not-a-manifest"}})
        elif runner == "invocation":
            steps.append({**step, **refused, "bundle": {**step["bundle"], "grants": step["bundle"]["grants"][0]}})
        steps.append({**step, "label": "retry", "want_verdict": "ADMIT"})
        add("d28-origin-config-" + runner.replace("_", "-"), ["SL-WIRE-012"], "multi_step_journal",
            {"journal": seed, "steps": steps}, "ADMIT", None,
            "A rejected web origin in the native client list leaves the signed request retryable." if len(steps) == 2
            else "A rejected web origin or malformed container leaves the signed request retryable.",
            module="webauthn-fido2", normalize_chain=False)

    # A certificate proof cannot bypass the statement verifier's origin policy.
    cert = copy.deepcopy(rows["d15-cert-entry-proof-depth20-admit"])
    cert["executor_cfg"] = bad
    add("d28-cert-invalid-native-origin", ["SL-IDEN-005"], "cert_entry_proof", cert,
        "REFUSE", "WIRE_SIGNATURE", "Reject malformed local origin configuration before certificate verification.",
        normalize_chain=False)

    # A phase-two decision validates the executor's host bindings before consuming approval.
    pii = copy.deepcopy(rows["d26m-s7-fed-p2-valid-admit"])
    pii["policy"]["executor_cfg"] = {**pii["policy"].get("executor_cfg", {}), **bad}
    pii["expect_zero_writes"] = True
    add("d28-disclosure-invalid-native-origin", ["SL-SERV-004"], "federation", pii,
        "REFUSE", "WIRE_SIGNATURE", "A malformed native origin list leaves the disclosure approval unused.",
        module="federated-screening", normalize_chain=False)
    # A bad local approval configuration must not create even a provisional session state.
    session = copy.deepcopy(rows["d7-obj-session-open-full-lifecycle-admit"])
    session["executor_cfg"].update(bad)
    session["steps"] = [{**session["steps"][0], "want_verdict": "REFUSE", "want_refusal": "WIRE_SIGNATURE",
                         "expect_zero_writes": True}]
    add("d28-open-invalid-native-origin", ["SL-GRNT-013"], "session_lifecycle", session,
        "ADMIT", None, "A session cannot open with a web origin in the native client list.",
        module="bearer-sessions", normalize_chain=False)

    # A device from an older set stays retired from a restored seed, even after a valid owner recovery.
    original = copy.deepcopy(rows["d27-sbug004-dev-superseded-by-role-updates-device-head"])
    step = original["steps"][0]
    seed = copy.deepcopy(rows["d28-statement-role-fresh"]["journal"])
    latest = seed["statement_heads"][0]
    latest["devices_set_head_seq"] = 2
    stale = {**step, "label": "retired-set", "expect_entries_delta": 0,
             "want_verdict": "REFUSE", "want_refusal": "MANIFEST_ROLLBACK"}
    add("d28-retired-device-set-restart", ["SL-IDEN-005"], "multi_step_journal",
        {"journal": seed, "steps": [stale, original["steps"][1],
                                    {**stale, "label": "retired-after-recovery"}]},
        "ADMIT", None, "A successor set stays authoritative after the owner advances its independent head.",
        normalize_chain=False)


def add_formation_and_promotion_cases(cases, add):
    """Exercise proposal maturity, key-only assent and detached termination boundaries."""
    import copy
    import build_draft27_suite as bd27
    import build_refusal_matrix as rm
    import seallink_ref as sl

    rows = {r["id"]: r["inputs"] for r in cases}
    # The existing same-height positive control promotes B_2. The proposer
    # remains accountable for its own origin and frames through H - 1, the
    # last veto block (D28P2-FORK-6 / H-S3-04); maturity itself is pinned by
    # d28-same-block-rebind-veto-order.
    for label, frame, value, cause in (
        ("malformed", "6a05534c4e4b100100", {}, "CHAIN_FRAME_INVALID"),
        ("reserved", "6a05534c4e4b150100", {}, "ORIGIN_STATUS_INCOMPLETE"),
        ("alien-origin", None, {"link": {"origin": rm._h32("alien-origin")}}, "ORIGIN_BINDING_INVALID"),
    ):
        inp = copy.deepcopy(rows["d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"])
        inp.pop("expect_active_name")
        inp.pop("expect_rebind_outcome")
        chain = inp["chain"]
        updates = chain["names"]["id/alice-v1"]["updates"]
        prev = updates[-1]
        height = chain["names"]["id/alice-v2"]["updates"][-1]["confirmed_height"] - 1
        updates.append(bd27._name_upd(
            "id/alice-v1", prev["owner_policy"], value, txid=rm._h32("d28-proposer-" + label),
            height=height, prev_txid=prev["txid"], prev_vout=prev["vout"], prev_pol=prev["owner_policy"],
            opreturn_hex=frame,
        ))
        add("d28-proposer-at-maturity-" + label, ["SL-ORIG-017"], "origin_status", inp,
            "REFUSE", cause, "A " + label + " update on the proposing registration in the last block before maturity blocks promotion.")

    # A key-only party is identified by its signing policy and party ID.
    fx = rm._contract_fx()
    party = fx["bundle"]["contract_assents"][0]["payload"]
    assent = sl.sign_envelope({**party, "party_name": "id/unpinned"}, [fx["_keys"]["alice_gr"]["sk"]])
    add("d28-key-only-assent-name", ["SL-CONT-002"], "assent",
        {"assent": assent, "chain": fx["chain"], "contract": fx["bundle"]["contract"]},
        "REFUSE", "CONTRACT_ASSENT_INVALID", "A key-only party cannot assert a name even in a validly signed assent.")

    # The existing authenticated controls omit a contract anchor. A caller
    # cannot substitute a genuine but unrelated transaction for the anchor.
    for runner, source in (("contract_assents", "d28-neutrality-at-assent-disjoint"),
                           ("termination", "d28-termination-arbiter")):
        inp = copy.deepcopy(rows[source])
        inp["contract_anchor_txid"] = inp["contract"]["seal"]["txid"]
        add("d28-wrong-anchor-" + runner.replace("_", "-"), ["SL-CONT-003"], runner, inp,
            "REFUSE", "CHAIN_FRAME_INVALID", "Seal funding cannot serve as a contract anchor without the required commitment.",
            normalize_chain=False)

    # The existing arbiter positive has a script permitting this branch.
    inp = copy.deepcopy(rows["d28-termination-arbiter"])
    inp["contract"].pop("seal")
    term = {**inp["termination"]["payload"], "contract_id": sl.object_id(inp["contract"])}
    inp["termination"] = sl.sign_envelope(term, [rm._kp("d28-arbiter-policy")["sk"]])
    add("d28-detached-unsealed-termination", ["SL-CONT-005"], "termination", inp, "REFUSE",
        "CONTRACT_SEAL_MISSING", "An authenticated arbiter cannot terminate a contract lacking a script-defined branch.",
        normalize_chain=False)


def add_replay_and_migration_cases(cases, add):
    """Check recovery, journal replay, migration evidence and disclosure isolation."""
    import copy
    import build_refusal_matrix as rm
    import seallink_ref as sl

    source = {case["id"]: case["inputs"] for case in cases}

    # The full NamePin used to provision the mailbox includes its owner's policy.
    mailbox = copy.deepcopy(source["d28-recovery-in-place"])
    target = mailbox["invocation"]["payload"]["target"]
    mailbox["executor_cfg"]["mailbox_bindings"][target]["owner_policy"] = {
        "kind": "key", "pk": rm._kp("d28-other-mail-owner")["comp"],
    }
    mailbox["expect_zero_writes"] = True
    add("d28-mailbox-owner-pin-mismatch", ["SL-GRNT-005"], "invocation", mailbox,
        "REFUSE", "GRANT_TARGET_UNAUTHORIZED",
        "An otherwise valid read cannot use a mailbox provisioned for a different owner policy.")

    # Even a quota-free reservation has one terminal result and one grant ID.
    replay = source["d28-settlement-pending"]
    reservation, settlement = replay["entries"]
    body = {**settlement["body"], "grant_id": rm._h32("d28-different-grant")}
    add("d28-live-settlement-grant-mismatch", ["SL-GRNT-014"], "journal_cas_fence",
        {"journal_id": replay["journal_id"], "initial_entries": [reservation],
         "append_kind": "settlement", "append_body": body},
        "REFUSE", "WIRE_MEMBER", "A live settlement cannot claim another grant's outstanding reservation.")

    # A fresh, signed session request after restart cannot revive pre-loss quotas.
    old = copy.deepcopy(source["d28-recovery-store-lost"])
    inv = old["invocation"]["payload"]
    opening = sl.sign_envelope({
        "type": "seallink-session-open/1", "executor": inv["executor"], "network": "main",
        "genesis": rm.GENESIS_MAIN, "iat": inv["iat"], "exp": inv["exp"],
        "nonce": rm._h32("d28-lost-session"), "op": "open", "proof_path": inv["proof_path"],
        "slot_binding": "inbox", "quotas": old["bundle"]["grants"][0]["payload"]["capabilities"][0]["quotas"],
    }, [rm._base_invocation_fixture()["_keys"]["agent_req"]["sk"]])
    add("d28-session-after-lost-store", ["SL-GRNT-013", "SL-GRNT-014"], "session_lifecycle",
        {"journal": old["journal"], "executor_cfg": old["executor_cfg"], "steps": [
            {"kind": "replay_restart", "label": "restart"},
            {"kind": "session_open", "chain": old["chain"], "bundle": old["bundle"],
             "session_open": opening, "label": "open", "expect_zero_writes": True,
             "want_verdict": "REFUSE", "want_refusal": "QUOTA_EXCEEDED"},
        ]}, "ADMIT", None,
        "Replaying a lost-store boundary preserves exhaustion for a fresh session request.", module="bearer-sessions")

    # Reject a conflicting hint even when a verified spend is available.
    migration = copy.deepcopy(source["d26m-s7-mig-spend-eq-cre-admit"])
    seal = migration["export_bundle"]["fencing_statement"]["payload"]["subject"]["predecessor_grant_seals"][0]
    migration["predecessor_seal_spend_hints"] = {f"{seal['txid']}:{seal['vout']}": rm._h32("d28-conflicting-spend")}
    migration["expect_zero_writes"] = True
    add("d28-migration-inconsistent-hint", ["SL-SERV-005"], "migration", migration,
        "REFUSE", "SERVICE_MIGRATION_INVALID",
        "A lookup hint that conflicts with the confirmed spend backlink blocks activation.", module="service-migration")

    # Key validation across the whole carrier precedes envelope verification.
    # Neither malformed presentation may consume a valid activation.
    activation = copy.deepcopy(source["d26m-s7-mig-spend-eq-cre-admit"])
    seed = activation.pop("journal")
    bundle = activation["export_bundle"]
    bundle["dest_accept_stmt"] = activation.pop("dest_accept_stmt")
    signature = copy.deepcopy(bundle)
    signature["fencing_statement"]["signatures"]["sigs"][0]["sig"] = "00" * 64
    key = copy.deepcopy(signature)
    key["dest_accept_stmt"]["signatures"]["policy"]["pks"][0] = "ff" * 32
    common = {**activation, "kind": "migration"}
    add("d28-migration-carrier-validation-order", ["SL-SERV-005"], "multi_step_journal",
        {"journal": seed, "steps": [
            {**common, "label": "manifest-map", "expect_entries_delta": 0,
             "manifests": {**common["manifests"], next(iter(common["manifests"])): "not-a-manifest"},
             "want_verdict": "REFUSE", "want_refusal": "WIRE_MEMBER"},
            {**common, "label": "key", "export_bundle": key, "expect_entries_delta": 0,
             "want_verdict": "REFUSE", "want_refusal": "WIRE_KEY"},
            {**common, "label": "signature", "export_bundle": signature, "expect_entries_delta": 0,
             "want_verdict": "REFUSE", "want_refusal": "WIRE_SIGNATURE"},
            {**common, "label": "activate", "want_verdict": "ADMIT"},
        ]}, "ADMIT", None, "Container shape, then a destination key failure, precede a fence signature error without blocking a corrected activation.",
        module="service-migration")

    # A screening decision records a reservation and settlement before restart.
    # A fresh L2 approval still needs a separate disclosure grant afterwards.
    pii = copy.deepcopy(source["d26m-s7-fed-p2-valid-admit"])
    common = {"kind": "federation", "chain": pii["chain"], "grant": pii["grant"], "policy": pii["policy"]}
    approval = {**pii["peer_ctx"], "manifests": pii["manifests"]}
    screen = {"phase": "screening", "peer_id": approval["peer_id"], "issuance_txid": approval["issuance_txid"]}
    add("d28-screening-cannot-disclose-after-restart", ["SL-SERV-004"], "multi_step_journal",
        {"journal": pii["journal"], "steps": [
            {**common, "label": "screen", "peer_ctx": screen, "want_verdict": "ADMIT", "expect_entries_delta": 2},
            {"kind": "replay_restart", "label": "restart"},
            {**common, "label": "disclose", "peer_ctx": approval, "want_verdict": "REFUSE",
             "want_refusal": "FEDERATION_POLICY_DENIED", "expect_entries_delta": 0},
        ]}, "ADMIT", None, "Screening charges are settled and their phase survives journal replay.",
        module="federated-screening")


def add_spv(cases, add):
    import copy
    import build_draft11_suite as bd11
    import build_refusal_matrix as rm
    import seallink_ref as sl

    # A historical continuation must open the cursor's P2WSH commitment even
    # when the witness tree, coinbase commitment and block header all agree.
    base = next(c for c in cases if c["id"] == "d26m-s12d-t2-unk-p2wsh-admit")
    inp = copy.deepcopy(base["inputs"])
    page, cursor = inp["page"], inp["expected_cursor"]
    signer = rm._kp("d26m-s12d-t2")
    policy = {"kind": "multisig", "m": 1,
              "pks": sorted([signer["comp"], rm._kp("d26m-s12d-t2b")["comp"]])}
    _, other_script = sl.compile_script_policy({"kind": "multisig", "m": 1, "pks": [signer["comp"]]})
    assert other_script is not None
    proof, header = bd11._build_synthetic_spv_proof(
        "d26m-s12d-t2ms2", policy, [signer["sk"]], page["name"], "{}",
        block_height=2, block_time=1795220060, new_owner_pol=page["final_owner_policy"],
        prev_raw_override=bytes.fromhex(page["updates"][0]["prevout_tx_hex"]),
        prev_vout=cursor["vout"], prev_block_hash_le=bytes.fromhex(cursor["last_block_hash"])[::-1],
        witness_transform=lambda stack: stack[:-1] + [other_script],
    )
    page["updates"] = [proof]
    page["headers"][-1]["header_hex"] = header.hex()
    add("d28-check7-cursor-p2wsh-wrong-script", ["SL-ARTF-005", "SL-LDGR-007"], "tier2_name_history",
        inp, "REFUSE", "TICKET_PROOF_INVALID",
        "A continuation witness script must hash to the P2WSH program saved in the historical cursor.",
        module="artifact-notarization")
