"""Portable identity controls for the final draft.28 review."""

import copy

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def add_closure_identity(cases, add):
    rows = {r["id"]: r["inputs"] for r in cases}

    # Keep the grant key set and signed statement fixed. Only the receipt
    # key and its corresponding on-chain manifest commitment change.
    fx = rm._base_invocation_fixture()
    signer = fx["_keys"]["alice_gr"]
    receipt = rm._kp("closure-receipt")
    keys = sorted([signer["xonly"], receipt["xonly"]])
    grant_pin = sl.sha256(sl.jcs_encode({"m": 1, "pks": keys})).hex()
    payload = rows["d15-transport-mls-admit"]["statement"]["payload"]
    statement = sl.sign_envelope(payload, [signer["sk"]], policy_pks=keys, m=1)
    for label, key, reason in (("distinct", rm._kp("separate-receipt"), None),
                               ("shared", receipt, "NAME_VALUE_INVALID")):
        manifest = {"type": "seallink-manifest/1", "owner": "id/alice", "network": "main", "seq": 1,
                    "service": {"service_type": "mail", "actions": [], "endpoint": "https://alice.example/mail",
                                "receipt_key": key["xonly"]}}
        chain = copy.deepcopy(fx["chain"])
        chain["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"],
            {"link": {"grant": {"p": grant_pin}}, "m": {"h": sl.content_addr(manifest), "s": 1}},
            first_height=748000, update_height=749000,
        )
        inputs = {"chain": chain, "statement": statement, "owner_manifest": manifest,
                  "journal": {"journal_id": rm._h32("grant-receipt-" + label)}}
        if reason:
            inputs["expect_zero_writes"] = True
        add("d28-grant-receipt-" + label, ["SL-IDEN-003"], "statement", inputs,
            "REFUSE" if reason else "ADMIT", reason,
            "A grant policy revealed by a statement must be disjoint from the pinned service receipt key.")

    # The neighboring new-set control uses a strictly later issuance time.
    replay = copy.deepcopy(rows["d28-statement-device-new-set"])
    replay["journal"]["statement_heads"][0]["not_before"] = replay["statement"]["payload"]["not_before"]
    replay["expect_zero_writes"] = True
    add("d28-device-republication-equal-time", ["SL-IDEN-005"], "statement", replay,
        "REFUSE", "MANIFEST_ROLLBACK", "A later devices set cannot revive an equally old device statement.",
        normalize_chain=False)

    # A slash may terminate an IPv6 authority. An encoded slash may not
    # become a delimiter in an opaque locator.
    address = copy.deepcopy(rows["d26-fix03-transport-bare-ipv6-linklocal-refuse"])
    address["object"]["transports"][0]["address"] = "[2606:4700:4700::1111]:443/"
    add("d28-ipv6-empty-path", ["SL-WIRE-018"], "raw_wire", address, "ADMIT", None,
        "An empty path is valid after a bracketed public IPv6 address and port.")
    opaque = copy.deepcopy(rows["d26-fix03-locator-about-blank-refuse"])
    opaque["object"]["links"][0]["url"] = "custom:localhost%2f"
    add("d28-opaque-encoded-slash", ["SL-WIRE-018"], "raw_wire", opaque, "REFUSE", "WIRE_STRING",
        "Reject encoded authority delimiters before decoding opaque locators.")
