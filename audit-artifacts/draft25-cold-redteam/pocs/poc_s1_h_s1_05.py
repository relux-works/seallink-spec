#!/usr/bin/env python3
"""
PoC for H-S1-05 (Class I — Confirmed Spec + Implementation Exploit, HIGH):
SL-IDEN-003 Key-Role Disjointness Gaps:
  1. Dormant H_policy(owner_policy, m') bypassed by proper subsets of 3+-key multisig
     owner_policy AND by branch sub-policies of branch owner_policy.
  2. resolve_manifest() checks only 1-of-1 {"m":1,"pks":[k]} against dormant pins,
     allowing manifest.role_policies.cred = 2-of-2([C1,C2]) to collide with dormant
     link.grant = {"p": H(1-of-2([C1,C2]))}.
  3. _collect_role_key_sets() completely omits manifest.service.receipt_key, allowing
     manifest.service.receipt_key == owner_xonly to pass resolve_manifest() AND
     allowing sets.auth to reuse manifest.service.receipt_key in verify_set_entry()!
  4. nostr.names.<other> explicitly bypasses SL-IDEN-003 (nostr.names.alice == owner_xonly
     passes strict Draft 2020-12 name-value schema and _parse_update_value).
  5. Class II contrast: resolve_role_policy() DOES reject a revealed {"p": H} policy
     overlapping owner_policy in code (seallink_verifier.py:3904-3925), even though
     SPEC-03 §1.2 omits mandating signatures.policy expansion on Statement/Assent/Termination.
  6. Negative controls: full-set H_policy(owner_policy, m'), direct link.grant == owner_xonly,
     and nostr.names._ == owner_xonly ALL refuse NAME_VALUE_INVALID.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _mk_update(owner_pol: dict, val_obj: dict, name: str = "id/alice") -> dict:
    spk, _ = sl.compile_script_policy(owner_pol)
    return {
        "owner_policy": owner_pol,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=sl.jcs_encode(val_obj)).hex(),
    }


def main() -> None:
    assert sv.jsonschema_available(), "strict Draft 2020-12 jsonschema must be available"
    v_core = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules={"core"})

    sk1 = sl.deterministic_privkey("h-s1-05-op1")
    sk2 = sl.deterministic_privkey("h-s1-05-op2")
    sk3 = sl.deterministic_privkey("h-s1-05-op3")
    k1, k2, k3 = sl.compressed_pubkey(sk1), sl.compressed_pubkey(sk2), sl.compressed_pubkey(sk3)
    x1, x2, x3 = k1[2:], k2[2:], k3[2:]

    # 1a. Proper 2-key subset of a 2-of-3 multisig owner_policy bypasses dormant H_policy check
    op_2of3 = {"kind": "multisig", "m": 2, "pks": sorted([k1, k2, k3])}
    sub_pol = {"m": 1, "pks": sorted([x1, x2])}
    h_sub = sl.sha256(sl.jcs_encode(sub_pol)).hex()
    val_sub = {"link": {"grant": {"p": h_sub}}}
    parsed_sub, err_sub = v_core._parse_update_value(_mk_update(op_2of3, val_sub), "id/alice")
    assert err_sub is None and parsed_sub == val_sub, f"expected 2-key subset dormant pin to pass, got {err_sub}"

    # 1b. Branch sub-policy [k1, k2] of either_of_2([k1, k2], k3) bypasses dormant H_policy check
    op_branch = {
        "kind": "branch",
        "template": "either_of_2",
        "keys": sl.canonical_branch_pair({"m": 2, "pks": sorted([k1, k2])}, k3),
    }
    br_sub_pol = {"m": 2, "pks": sorted([x1, x2])}
    h_br_sub = sl.sha256(sl.jcs_encode(br_sub_pol)).hex()
    val_br = {"link": {"grant": {"p": h_br_sub}}}
    parsed_br, err_br = v_core._parse_update_value(_mk_update(op_branch, val_br), "id/alice")
    assert err_br is None and parsed_br == val_br, f"expected branch sub-policy dormant pin to pass, got {err_br}"

    # 2 & 3. resolve_manifest accepts BOTH:
    #    - manifest.service.receipt_key == owner_xonly (cold owner key reused as hot receipt key!)
    #    - dormant link.grant = {"p": H(1-of-2([C1,C2]))} colliding with revealed manifest.role_policies.cred = 2-of-2([C1,C2])!
    svc_op_pol = {"kind": "key", "pk": k1}
    c1 = sl.xonly_pubkey(sl.deterministic_privkey("h-s1-05-cred1"))
    c2 = sl.xonly_pubkey(sl.deterministic_privkey("h-s1-05-cred2"))
    cred_pol = {"m": 2, "pks": sorted([c1, c2])}
    grant_dormant_pol = {"m": 1, "pks": sorted([c1, c2])}  # Same 2 keys as cred, different threshold m!

    # Also build a sets.auth entry reusing manifest.service.receipt_key (= owner_xonly? no, test fresh receipt_key reused in sets.auth!)
    fresh_rcpt_sk = sl.deterministic_privkey("h-s1-05-receipt")
    fresh_rcpt_x = sl.xonly_pubkey(fresh_rcpt_sk)
    auth_seal_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("h-s1-05-auth-seal"))}
    auth_seal_spk, _ = sl.compile_script_policy(auth_seal_pol)
    auth_entry = {
        "key": fresh_rcpt_x,  # REUSES manifest.service.receipt_key!
        "label": "auth-reusing-receipt-key",
        "network": "main",
        "owner": "id/svc",
        "salt": "55" * 32,
        "seal": {"script_policy": auth_seal_pol, "txid": "aa" * 32, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    root_auth, proofs_auth = sl.build_salted_set_merkle([auth_entry], depth=16, mask_seed=b"\x01" * 32)
    set_head = {
        "merkle_root": root_auth,
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    set_head_ca = sl.content_addr(set_head)

    # First manifest: receipt_key == owner_xonly + dormant m=1 vs revealed m=2 overlap
    man_owner_reuse = {
        "network": "main",
        "owner": "id/svc",
        "role_policies": {"cred": cred_pol},
        "seq": 1,
        "service": {"actions": ["mail/send"], "endpoint": "https://svc.example.com", "receipt_key": x1, "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(man_owner_reuse))[0]
    man1_h = sl.content_addr(man_owner_reuse)
    val1 = {
        "link": {
            "cred": {"p": sl.sha256(sl.jcs_encode(cred_pol)).hex()},
            "grant": {"p": sl.sha256(sl.jcs_encode(grant_dormant_pol)).hex()},
        },
        "m": {"h": man1_h, "s": 1},
    }
    nrec1 = {"_name": "id/svc", "_value_obj": val1, "owner_policy": svc_op_pol, "registration": {"txid": "11" * 32, "vout": 0}, "updates": []}
    chain = sv.ChainView({"genesis": v_core.pinned_genesis, "network": "main", "now": 1770000000, "tip_hash": "22" * 32, "tip_height": 750000})
    res_m1, err_m1 = v_core.resolve_manifest("id/svc", nrec1, {man1_h: man_owner_reuse}, chain, journal=None)
    assert res_m1 is not None and err_m1 is None, f"expected receipt_key==owner_xonly + dormant m=1/2 to pass resolve_manifest, got {err_m1}"

    # Second manifest: sets.auth entry reusing manifest.service.receipt_key passes _verify_salted_set_entry_proof!
    man_auth_reuse = {
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "service": {"actions": ["mail/send"], "endpoint": "https://svc.example.com", "receipt_key": fresh_rcpt_x, "service_type": "mail"},
        "sets": {"auth": {"seq": 1, "sha256": set_head_ca}},
        "type": "seallink-manifest/1",
    }
    assert v_core.verify_wire_bytes(sl.jcs_encode(man_auth_reuse))[0]
    man2_h = sl.content_addr(man_auth_reuse)
    nrec2 = {"_name": "id/svc", "_value_obj": {"m": {"h": man2_h, "s": 1}}, "owner_policy": svc_op_pol, "registration": {"txid": "11" * 32, "vout": 0}, "updates": []}
    auth_proof = {"entry": auth_entry, "head": set_head, "proof": proofs_auth[sl.signing_digest(auth_entry).hex()]}
    matched_a, aerr = v_core._verify_salted_set_entry_proof(
        auth_proof,
        set_key="auth",
        entry_type="seallink-auth-entry/1",
        owner_name="id/svc",
        expected_alg="bip340",
        expected_key=fresh_rcpt_x,
        name_rec=nrec2,
        man=man_auth_reuse,
        chain=chain,
        required_depth=1,
        unpinned_err="AUTH_KEY_UNPINNED",
        pin_mismatch_err="MANIFEST_MISMATCH",
        check_seal=False,
    )
    assert matched_a is not None and aerr is None, f"expected sets.auth reusing service.receipt_key to pass, got {aerr}"

    # 4. nostr.names.<other> explicitly bypasses SL-IDEN-003 (nostr.names.alice == owner_xonly)
    nostr_root = sl.xonly_pubkey(sl.deterministic_privkey("h-s1-05-nostr-root"))
    val_nostr_other = {"nostr": {"names": {"_": nostr_root, "alice": x1}}}
    parsed_no, err_no = v_core._parse_update_value(_mk_update(svc_op_pol, val_nostr_other), "id/alice")
    assert err_no is None and parsed_no == val_nostr_other

    # 5. Class II contrast: resolve_role_policy() DOES catch revealed {"p": H} overlapping owner_policy in code
    #    (even though SPEC-03 §1.2 omits specifying signatures.policy expansion on Statement/Assent/Termination)
    nrec_sub = {"_name": "id/alice", "_value_obj": val_sub, "owner_policy": op_2of3, "registration": {"txid": "11" * 32, "vout": 0}, "updates": []}
    rpol_sub, rerr_sub = v_core.resolve_role_policy(nrec_sub, "grant", presented_role_policy=sub_pol)
    assert rpol_sub is None and rerr_sub == "NAME_VALUE_INVALID"

    # === NEGATIVE CONTROLS ===
    # NC1: Full-set H_policy(owner_policy, m') for m'=1..3 IS rejected with NAME_VALUE_INVALID
    for m_p in (1, 2, 3):
        h_full = sl.sha256(sl.jcs_encode({"m": m_p, "pks": sorted([x1, x2, x3])})).hex()
        _, err_full = v_core._parse_update_value(_mk_update(op_2of3, {"link": {"grant": {"p": h_full}}}), "id/alice")
        assert err_full == "NAME_VALUE_INVALID"

    # NC2: Direct link.grant == owner_xonly IS rejected with NAME_VALUE_INVALID
    _, err_dir = v_core._parse_update_value(_mk_update(svc_op_pol, {"link": {"grant": x1}}), "id/alice")
    assert err_dir == "NAME_VALUE_INVALID"

    # NC3: nostr.names._ == owner_xonly IS rejected with NAME_VALUE_INVALID
    _, err_nr = v_core._parse_update_value(_mk_update(svc_op_pol, {"nostr": {"names": {"_": x1}}}), "id/alice")
    assert err_nr == "NAME_VALUE_INVALID"

    print("PASS H-S1-05: dormant subset/branch pin bypass, receipt_key reuse in manifest & sets.auth, dormant m=1/2 overlap, nostr.names.<other> loophole, Class-II contrast, and negative controls verified.")


if __name__ == "__main__":
    main()
