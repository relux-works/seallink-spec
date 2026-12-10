#!/usr/bin/env python3
"""
SealLink v1.0.0-draft.18 Conformance & Security Regression Suite Builder.

Covers every ratified draft.18 architectural decision (D18-DEC-1..7), positive
ADMIT coverage gaps (R17-8 H-2 revocable credentials & revocable notary acts,
Page-1 pre-registration bridging, label-bound migrations, stateful peaks[] &
65th O(1) handover), and cross-language regressions for all Wave 1–3 fixes.
"""

from __future__ import annotations

import copy
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
_h32 = rm._h32
_kp = rm._kp
_spk_hex = rm._spk_hex


def _bech32_encode(hrp: str, data: bytes) -> str:
    """RFC-style Bech32 encoder (BIP-173) for constructing deterministic NIP-19 test vectors."""
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def _polymod(values: list[int]) -> int:
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        chk = 1
        for v in values:
            b = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                chk ^= gen[i] if ((b >> i) & 1) else 0
        return chk

    def _hrp_expand(h: str) -> list[int]:
        return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]

    # Convert 8-bit bytes to 5-bit groups
    acc = 0
    bits = 0
    ret: list[int] = []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            ret.append((acc >> bits) & 31)
    if bits:
        ret.append((acc << (5 - bits)) & 31)
    polymod = _polymod(_hrp_expand(hrp) + ret + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(charset[d] for d in ret + checksum)


def _mine_rt_hdr(prev_hash_le: bytes, merkle_root_le: bytes, ntime: int, nbits: int = 0x207FFFFF, version: int = 0x00010004) -> bytes:
    target = sl.bits_to_target(nbits)
    for nonce in range(100000):
        hdr = struct.pack("<I", version) + prev_hash_le + merkle_root_le + struct.pack("<III", ntime, nbits, nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("failed to mine regtest header")


def add_draft18_conformance_cases(add: Callable[..., None]) -> None:
    fx0 = rm._base_invocation_fixture()
    now0 = int(fx0["chain"]["now"])

    # =========================================================================
    # 1. R17-8 H-2: Positive ADMIT & Spent-Seal REFUSE for revocable credentials and revocable notary acts
    # =========================================================================
    iss_own = _kp("d18-rev-iss-own")
    iss_cred = _kp("d18-rev-iss-cred")
    iss_not = _kp("d18-rev-iss-not")
    subj_own = _kp("d18-rev-subj-own")
    c_seal_k = _kp("d18-rev-cseal")
    n_seal_k = _kp("d18-rev-nseal")
    iss_reg = {"txid": _h32("d18-rev-iss-reg"), "vout": 0}
    subj_reg = {"txid": _h32("d18-rev-subj-reg"), "vout": 0}
    iss_pol = {"kind": "key", "pk": iss_own["comp"]}
    subj_pol = {"kind": "key", "pk": subj_own["comp"]}
    c_seal_pol = {"kind": "key", "pk": c_seal_k["comp"]}
    n_seal_pol = {"kind": "key", "pk": n_seal_k["comp"]}
    c_seal_tx = _h32("d18-rev-cseal-tx")
    c_anc_tx = _h32("d18-rev-canc-tx")
    n_seal_tx = _h32("d18-rev-nseal-tx")
    n_anc_tx = _h32("d18-rev-nanc-tx")

    rev_cred_p = {
        "claims": {"clearance": "tier-2", "member_since": 2026},
        "credential_kind": "org/membership-v1",
        "genesis": GENESIS_MAIN,
        "issued_at": now0 - 120,
        "issuer": {"name": "id/d18-rev-issuer", "owner_policy": iss_pol, "registration": iss_reg, "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]}},
        "lifecycle": "revocable",
        "network": "main",
        "not_after_height": 760000,
        "not_before_height": 749000,
        "revocation_seal": {"script_policy": c_seal_pol, "txid": c_seal_tx, "vout": 0},
        "subject": {"mode": "name", "name_pin": {"name": "id/d18-rev-subj", "owner_policy": subj_pol, "registration": subj_reg}},
        "type": "seallink-credential/1",
    }
    rev_cred_env = sl.sign_envelope(rev_cred_p, [iss_cred["sk"]])

    rev_art = {"digest": _h32("d18-rev-art"), "scheme": "sha256"}
    rev_not_p = {
        "act_kind": "artifact-notarization",
        "attested_at": now0 - 120,
        "details": {"artifact_identity": rev_art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN,
        "lifecycle": "revocable",
        "network": "main",
        "notary": {"name": "id/d18-rev-issuer", "owner_policy": iss_pol, "registration": iss_reg, "role_policy": {"m": 1, "pks": [iss_not["xonly"]]}},
        "notary_seal": {"script_policy": n_seal_pol, "txid": n_seal_tx, "vout": 0},
        "target_sha256": sl.artifact_target_id(rev_art),
        "tip_hash": fx0["chain"]["tip_hash"],
        "tip_height": fx0["chain"]["tip_height"],
        "type": "seallink-notary/1",
    }
    rev_not_env = sl.sign_envelope(rev_not_p, [iss_not["sk"]])

    ch_rev = copy.deepcopy(fx0["chain"])
    ch_rev["names"]["id/d18-rev-issuer"] = sv.make_name_history(
        "id/d18-rev-issuer", iss_reg, iss_pol,
        {"link": {"cred": iss_cred["xonly"], "notary": iss_not["xonly"]}},
        first_height=748000, update_height=749000,
    )
    ch_rev["names"]["id/d18-rev-subj"] = sv.make_name_history(
        "id/d18-rev-subj", subj_reg, subj_pol, {},
        first_height=748000, update_height=749000,
    )
    ch_rev["txs"][c_seal_tx] = {"confirmed_height": 749500, "outputs": {"0": {"script_pubkey_hex": _spk_hex(c_seal_pol)}, "1": {"script_pubkey_hex": _spk_hex(iss_pol), "spent_by_txid": c_anc_tx}}}
    ch_rev["txs"][c_anc_tx] = {"confirmed_height": 749501, "inputs": [rm.make_policy_input(c_seal_tx, 1, iss_pol)], "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rev_cred_env)).hex(), "outputs": {}}
    ch_rev["txs"][n_seal_tx] = {"confirmed_height": 749502, "outputs": {"0": {"script_pubkey_hex": _spk_hex(n_seal_pol)}, "1": {"script_pubkey_hex": _spk_hex(iss_pol), "spent_by_txid": n_anc_tx}}}
    ch_rev["txs"][n_anc_tx] = {"confirmed_height": 749503, "inputs": [rm.make_policy_input(n_seal_tx, 1, iss_pol)], "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(rev_not_env)).hex(), "outputs": {}}

    add(
        "d18-pos-revocable-credential-admit",
        ["SL-CONT-008", "SL-CONT-011"],
        "credential",
        {"anchor_txid": c_anc_tx, "chain": ch_rev, "credential": rev_cred_env, "journal": {"journal_id": _h32("d18-rc-j1")}},
        "ADMIT",
        None,
        "draft.18 (R17-8 H-2): Revocable credential with unspent UTXO seal and confirmed Profile-W 0x09 anchor admits cleanly.",
    )
    ch_rev_c_spent = copy.deepcopy(ch_rev)
    c_rev_sp = _h32("d18-rev-cseal-spend")
    ch_rev_c_spent["txs"][c_seal_tx]["outputs"]["0"]["spent_by_txid"] = c_rev_sp
    ch_rev_c_spent["txs"][c_rev_sp] = {"confirmed_height": 749600, "inputs": [rm.make_policy_input(c_seal_tx, 0, c_seal_pol)], "outputs": {}}
    add(
        "d18-neg-revocable-credential-seal-spent-refuse",
        ["SL-CONT-011"],
        "credential",
        {"anchor_txid": c_anc_tx, "chain": ch_rev_c_spent, "credential": rev_cred_env, "journal": {"journal_id": _h32("d18-rc-j2")}},
        "REFUSE",
        "SEAL_SPENT",
        "draft.18 (R17-8 H-2): Revocable credential whose UTXO seal has been spent MUST refuse SEAL_SPENT.",
    )
    add(
        "d18-pos-revocable-notary-act-admit",
        ["SL-CONT-008"],
        "notary_act",
        {"anchor_txid": n_anc_tx, "chain": ch_rev, "journal": {"journal_id": _h32("d18-rn-j1")}, "notary": rev_not_env},
        "ADMIT",
        None,
        "draft.18 (R17-8 H-2): Revocable notary act with unspent UTXO seal and confirmed Profile-W 0x04 anchor admits cleanly.",
    )
    ch_rev_n_spent = copy.deepcopy(ch_rev)
    n_rev_sp = _h32("d18-rev-nseal-spend")
    ch_rev_n_spent["txs"][n_seal_tx]["outputs"]["0"]["spent_by_txid"] = n_rev_sp
    ch_rev_n_spent["txs"][n_rev_sp] = {"confirmed_height": 749601, "inputs": [rm.make_policy_input(n_seal_tx, 0, n_seal_pol)], "outputs": {}}
    add(
        "d18-neg-revocable-notary-act-seal-spent-refuse",
        ["SL-CONT-008"],
        "notary_act",
        {"anchor_txid": n_anc_tx, "chain": ch_rev_n_spent, "journal": {"journal_id": _h32("d18-rn-j2")}, "notary": rev_not_env},
        "REFUSE",
        "SEAL_SPENT",
        "draft.18 (R17-8 H-2): Revocable notary act whose UTXO seal has been spent MUST refuse SEAL_SPENT.",
    )

    # =========================================================================
    # 2. D18-DEC-5 / D19-FIX-18: Tier-2 SPV Page-1 pre-registration header bridge (genesis-seeded) + Page-2 consumption + registration_height 0x0b bound
    # =========================================================================
    t2_k = _kp("d18-t2-own")
    t2_pol = {"kind": "key", "pk": t2_k["comp"]}
    hdr_b0 = struct.pack(
        "<I32s32sIII",
        1, b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1296688602, 0x207FFFFF, 2,
    )
    assert sl.dsha256(hdr_b0)[::-1].hex() == GENESIS_REGTEST
    hdr_b1 = _mine_rt_hdr(sl.dsha256(hdr_b0), b"\x11" * 32, 1795220000)
    hdr_b2 = _mine_rt_hdr(sl.dsha256(hdr_b1), b"\x22" * 32, 1795220060)
    p1_bridge = {
        **bd13._mk_t2_page(
            "id/d18-t2-bridge", [],
            headers=[
                {"header_hex": hdr_b0.hex(), "height": 0},
                {"header_hex": hdr_b1.hex(), "height": 1},
                {"header_hex": hdr_b2.hex(), "height": 2},
            ],
            has_more=True,
        ),
        "genesis": GENESIS_REGTEST,
        "next_header_checkpoint": {
            "block_hash": sl.dsha256(hdr_b2)[::-1].hex(),
            "epoch_start_time": 1296688602,
            "height": 2,
            "nbits_hex": "207fffff",
            "recent_11_times": [1296688602, 1795220000, 1795220060],
        },
    }
    add(
        "d18-dec5-tier2-page1-pre-registration-bridge-admit",
        ["SL-ARTF-005", "SL-ARTF-006"],
        "tier2_name_history",
        {"expect_bridged_pre_registration": True, "expect_final_owner_policy_is_none": True, "expected_owner_policy": t2_pol, "page": p1_bridge, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest"},
        "ADMIT",
        None,
        "draft.18 (D18-DEC-5) / D19-FIX-18: Genesis-seeded pre-registration Page-1 header bridge (heights 0..2, 3 timestamps) admits with bridged_pre_registration=True and consumable next_header_checkpoint.",
        module="artifact-notarization",
    )
    pr_b3, hdr_b3 = bd11._build_synthetic_spv_proof(
        "d18-t2-b3", t2_pol, [t2_k["sk"]], "id/d18-t2-bridge", "{}",
        block_height=3, op_kind="NAME_FIRSTUPDATE", header_version=0x00010004,
        prev_block_hash_le=sl.dsha256(hdr_b2), block_time=1795220120,
    )
    hdr_b3_m = _mine_rt_hdr(sl.dsha256(hdr_b2), hdr_b3[36:68], 1795220120)
    pr_b3["block_header_hex"] = hdr_b3_m.hex()
    pr_b3["block_hash"] = sl.dsha256(hdr_b3_m)[::-1].hex()
    b3_txid = sl.parse_raw_tx(bytes.fromhex(pr_b3["tx_hex"]))["txid"]
    p2_bridge = {
        **bd13._mk_t2_page(
            "id/d18-t2-bridge", [pr_b3],
            registration={"txid": b3_txid, "vout": 0},
            headers=[{"header_hex": hdr_b2.hex(), "height": 2}, {"header_hex": hdr_b3_m.hex(), "height": 3}],
            has_more=False,
        ),
        "genesis": GENESIS_REGTEST,
    }
    add(
        "d18-dec5-tier2-page2-consumes-pre-registration-bridge-admit",
        ["SL-ARTF-005", "SL-ARTF-006"],
        "tier2_name_history",
        {"expected_owner_policy": t2_pol, "page": p2_bridge, "pinned_genesis": GENESIS_REGTEST, "pinned_network": "regtest", "trusted_checkpoint": p1_bridge["next_header_checkpoint"]},
        "ADMIT",
        None,
        "D19-FIX-18: Page 2 consumes Page 1's genesis-seeded next_header_checkpoint and verifies FIRSTUPDATE at height 3 cleanly.",
        module="artifact-notarization",
    )
    # Page 2 carrying 0x0b with h_c < expected_cursor.registration_height -> TICKET_PROOF_INVALID!
    t2_0b_opret = sl.encode_opreturn(0x0B, _h32("d18-t2-0b-dig"), h_c=99)  # registration_height=100!
    pr_0b_low, hdr_0b_low = bd11._build_synthetic_spv_proof(
        "d18-t2-0b-low", t2_pol, [t2_k["sk"]], "id/d18-t2-0b", "{}",
        block_height=105, op_kind="NAME_UPDATE", header_version=0x00010004, block_time=1795220200,
        opreturns=[t2_0b_opret],
    )
    hdr_0b_low_m = _mine_rt_hdr(hdr_0b_low[4:36], hdr_0b_low[36:68], 1795220200)
    pr_0b_low["block_header_hex"] = hdr_0b_low_m.hex()
    pr_0b_low["block_hash"] = sl.dsha256(hdr_0b_low_m)[::-1].hex()
    prev_0b_txid = sl.parse_raw_tx(bytes.fromhex(pr_0b_low["prevout_tx_hex"]))["txid"]
    p2_0b_reg = {"txid": prev_0b_txid, "vout": 0}
    p2_0b_low = bd13._mk_t2_page(
        "id/d18-t2-0b", [pr_0b_low],
        registration=p2_0b_reg,
        headers=[{"header_hex": hdr_0b_low_m.hex(), "height": 105}],
        cursor_height=102, cursor_txid=prev_0b_txid, cursor_vout=0, cursor_owner_policy=t2_pol,
    )
    add(
        "d18-dec5-tier2-0x0b-below-registration-height-refuse",
        ["SL-ARTF-005", "SL-CONT-009"],
        "tier2_name_history",
        {
            "expected_cursor": {"custody_broken": False, "entries_seen": 1, "height": 102, "last_block_hash": _h32("d18-t2-0b-bh102"), "name": "id/d18-t2-0b", "owner_policy": t2_pol, "registration": p2_0b_reg, "registration_height": 100, "h_seg": 100, "last_tx_index": 1, "tip_value_validated": True, "txid": prev_0b_txid, "vout": 0, "writer_verified": True},
            "expected_owner_policy": t2_pol,
            "page": p2_0b_low,
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.18 (D18-DEC-5): Continuation page 0x0b with h_c (99) < expected_cursor.registration_height (100) MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # =========================================================================
    # 3. D18-DEC-6 + D18-H03: Label-bound migration ADMIT/REFUSE + stage dest_executor check
    # =========================================================================
    fx_m = rm._base_invocation_fixture()
    src_rk, dst_rk = fx_m["_keys"]["host_rcpt"], _kp("d18-mig-dst-rk")
    dst_own = _kp("d18-mig-dst-own")
    dst_pol = {"kind": "key", "pk": dst_own["comp"]}
    dst_reg = {"txid": _h32("d18-mig-dst-reg"), "vout": 0}
    src_pin = {"name": "id/mail-host-a", "owner_policy": fx_m["_host_owner_pol"], "registration": fx_m["_host_reg"]}
    dst_pin = {"name": "id/d18-mail-dst", "owner_policy": dst_pol, "registration": dst_reg}
    h_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
    dst_man = {"network": "main", "owner": "id/d18-mail-dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst18.example.org/sl", "receipt_key": dst_rk["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("d18-mig-tls")}, "type": "seallink-manifest/1"}
    al_man_inbox = {"network": "main", "owner": "id/alice", "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    al_man_wrong = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    mid_18 = _h32("d18-mig-1")
    jc_18 = _h32("d18-mig-jc")
    inv_18 = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("d18-m1"), "size_bytes": "64"}], "label": "inbox", "migration_id": mid_18, "service_type": "mail"}
    inv_18_sha = sl.sha256(sl.jcs_encode(inv_18)).hex()
    mp_18 = {"dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_18_sha, "issued_at": now0 - 10, "journal_commitment": jc_18, "journal_pos": 5, "label": "inbox", "migration_id": mid_18, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1"}
    menv_18 = sl.sign_envelope(mp_18, [src_rk["sk"]])
    f_stmt_18 = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_18_sha, "migration_id": mid_18, "predecessor_grant_seals": [], "source_journal_commitment": jc_18, "source_journal_pos": 5}, "type": "seallink-statement/1"}, [src_rk["sk"]])
    ha_18 = sl.sign_envelope({"expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 10, "network": "main", "nonce": _h32("d18-mig-ha"), "party_id": "h", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp_18), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx_m["_keys"]["alice_gr"]["sk"]])
    acc_18 = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"fencing_statement_id": sl.object_id(f_stmt_18["payload"]), "holder": h_pin, "inventory_sha256": inv_18_sha, "migration_id": mid_18, "source_executor": src_pin}, "type": "seallink-statement/1"}, [dst_rk["sk"]])
    ch_mig18 = copy.deepcopy(fx_m["chain"])
    ch_mig18["names"]["id/d18-mail-dst"] = sv.make_name_history("id/d18-mail-dst", dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000)
    ch_mig18["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_inbox), "s": 2}}, first_height=748000, update_height=749000)
    mans_18 = {sl.content_addr(fx_m["_host_man"]): fx_m["_host_man"], sl.content_addr(dst_man): dst_man, sl.content_addr(al_man_inbox): al_man_inbox}
    eb_18 = {"fencing_statement": f_stmt_18, "inventory": inv_18, "source_journal_commitment": jc_18, "source_journal_pos": 5}
    add("d18-dec6-migration-label-matched-admit", ["SL-SERV-003"], "migration", {"chain": ch_mig18, "dest_accept_stmt": acc_18, "export_bundle": eb_18, "holder_assent": ha_18, "journal": {"journal_id": _h32("d18-mj-ok")}, "local_executor_pin": dst_pin, "manifests": mans_18, "migration": menv_18, "mode": "activate"}, "ADMIT", None, "draft.18 (D18-DEC-6): Migration activate with exact (service_type='mail', label='inbox', dest_executor) triple admits cleanly.", module="service-migration")

    ch_mig18_wlbl = copy.deepcopy(ch_mig18)
    ch_mig18_wlbl["names"]["id/alice"] = sv.make_name_history("id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"], {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_wrong), "s": 2}}, first_height=748000, update_height=749000)
    mans_18_w = {**mans_18, sl.content_addr(al_man_wrong): al_man_wrong}
    add("d18-dec6-migration-label-provider-mismatch-refuse", ["SL-SERV-003"], "migration", {"chain": ch_mig18_wlbl, "dest_accept_stmt": acc_18, "export_bundle": eb_18, "holder_assent": ha_18, "journal": {"journal_id": _h32("d18-mj-wlbl")}, "local_executor_pin": dst_pin, "manifests": mans_18_w, "migration": menv_18, "mode": "activate"}, "REFUSE", "SERVICE_PROVIDER_UNBOUND", "draft.18 (D18-DEC-6): Holder manifest binding dest_executor under label='work' instead of migration.label='inbox' MUST refuse SERVICE_PROVIDER_UNBOUND.", module="service-migration")

    inv_18_badlbl = {**inv_18, "label": "work"}
    mp_18_badlbl = {**mp_18, "inventory_sha256": sl.sha256(sl.jcs_encode(inv_18_badlbl)).hex()}
    menv_18_badlbl = sl.sign_envelope(mp_18_badlbl, [src_rk["sk"]])
    add("d18-dec6-migration-inventory-label-mismatch-refuse", ["SL-SERV-003"], "migration", {"chain": ch_mig18, "export_bundle": {"inventory": inv_18_badlbl, "source_journal_commitment": jc_18, "source_journal_pos": 5}, "journal": {"journal_id": _h32("d18-mj-ilbl")}, "local_executor_pin": dst_pin, "manifests": mans_18, "migration": menv_18_badlbl, "mode": "stage"}, "REFUSE", "SERVICE_MIGRATION_INVALID", "draft.18 (D18-DEC-6): migration_inventory.label ('work') != migration.label ('inbox') MUST refuse SERVICE_MIGRATION_INVALID.", module="service-migration")

    ch_mig18_nodst = copy.deepcopy(ch_mig18)
    del ch_mig18_nodst["names"]["id/d18-mail-dst"]
    add("d18-h03-migration-stage-unknown-dest-refuse", ["SL-SERV-003"], "migration", {"chain": ch_mig18_nodst, "export_bundle": {"inventory": inv_18, "source_journal_commitment": jc_18, "source_journal_pos": 5}, "journal": {"journal_id": _h32("d18-mj-nodst")}, "local_executor_pin": dst_pin, "manifests": mans_18, "migration": menv_18, "mode": "stage"}, "REFUSE", "NAME_NOT_FOUND", "draft.18 (D18-H03): Migration mode='stage' MUST authenticate dest_executor before returning ADMIT.", module="service-migration")

    # =========================================================================
    # 4. D18-DEC-3 + D18-B08: Stateful peaks[]/cumulative_entries_count, 65th O(1) handover & cross-handover equivocation
    # =========================================================================
    eco18 = bd11._build_log_ecosystem("d18-pk", role="notary", with_4_checkpoints=True)
    lh_cp2_ok = {
        "body": {
            "block_hash": eco18["chain_at_cp2"]["txs"][eco18["cp2_tx"]]["block_hash"],
            "checkpoint_id": eco18["cp2_ca"],
            "checkpoint_object_id": eco18["cp2_oid"],
            "checkpoint_state_id": eco18["cp2_sid"],
            "checkpoint_txid": eco18["cp2_tx"],
            "checkpoints_peaks": [eco18["cp2_env"]["payload"]["checkpoints_root"]],
            "checkpoints_root": eco18["cp2_env"]["payload"]["checkpoints_root"],
            "confirmed_height": 749990,
            "cumulative_entries_count": eco18["cp2_env"]["payload"]["cumulative_entries_count"],
            "denials_root": eco18["cp2_env"]["payload"]["denials_root"],
            "issuer_name": eco18["iss_name"],
            "issuer_registration": eco18["iss_reg"],
            "log_id": eco18["log_id"],
            "log_root_height": 749200,
            "max_seq": 2,
            "next_log_outpoint": {"txid": eco18["cp2_tx"], "vout": 1},
            "next_log_policy": eco18["seal_pol"],
            "role": "notary",
            "terminal": False,
        },
        "kind": "log-head",
    }
    add("d18-dec3-stateful-peaks-advance-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": eco18["chain_at_cp3"], "checkpoint": eco18["cp3_env"], "checkpoint_txid": eco18["cp3_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp2_ok], "journal_id": _h32("d18-pk-j1")}}, "ADMIT", None, "draft.18 (D18-DEC-3): Stateful seq=max_seq+1 advance verifies checkpoints_peaks[] and cumulative_entries_count and admits.")

    cp3_badcr_p = dict(eco18["cp3_env"]["payload"], checkpoints_root=_h32("d18-forged-cp3-cr"))
    cp3_badcr_env = sl.sign_envelope(cp3_badcr_p, [eco18["iss_role"]["sk"]])
    ch_cp3_badcr = copy.deepcopy(eco18["chain_at_cp3"])
    ch_cp3_badcr["txs"][eco18["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_badcr_env)).hex()
    add("d18-dec3-stateful-peaks-mismatch-compromised", ["SL-CONT-012", "SL-CONT-013"], "log_checkpoint", {"chain": ch_cp3_badcr, "checkpoint": cp3_badcr_env, "checkpoint_txid": eco18["cp3_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp2_ok], "journal_id": _h32("d18-pk-j2")}}, "REFUSE", "LOG_COMPROMISED", "draft.18 (D18-DEC-3) / D19-FIX-03: Forged cp3 checkpoints_root mismatching persisted valid checkpoints_peaks[] on seq=max_seq+1 MUST refuse LOG_COMPROMISED.")

    lh_cp2_badcum = copy.deepcopy(lh_cp2_ok)
    lh_cp2_badcum["body"]["cumulative_entries_count"] = 999
    add("d18-dec3-stateful-cum-entries-mismatch-compromised", ["SL-CONT-012", "SL-CONT-013"], "log_checkpoint", {"chain": eco18["chain_at_cp3"], "checkpoint": eco18["cp3_env"], "checkpoint_txid": eco18["cp3_tx"], "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": [lh_cp2_badcum], "journal_id": _h32("d18-pk-j3")}}, "REFUSE", "LOG_COMPROMISED", "draft.18 (D18-DEC-3): Mismatched cumulative_entries_count on seq=max_seq+1 MUST refuse LOG_COMPROMISED.")

    # 65th stateful handover via persisted terminal log-head chain (L_0 -> ... -> L_64 in journal -> L_65 O(1) ADMIT!)
    ch_ho65 = copy.deepcopy(eco18["chain_at_cp3"])
    l_prev_tx = eco18["cp3_tx"]
    l_prev_lid = eco18["log_id"]
    l_prev_dr = eco18["cp3_env"]["payload"]["denials_root"]
    ho65_entries: list[dict[str, Any]] = []
    # Seed L_0..L_64 terminal log-heads in journal, then verify L_65 live on-chain in O(1)!
    ch_ho65["txs"][eco18["cp3_tx"]]["outputs"]["1"] = {"script_pubkey_hex": _spk_hex(eco18["seal_pol"])}
    ho65_entries.append({
        "kind": "log-head",
        "body": {
            "block_hash": ch_ho65["txs"][eco18["cp3_tx"]]["block_hash"],
            "checkpoint_id": eco18["cp3_ca"],
            "checkpoint_object_id": eco18["cp3_oid"],
            "checkpoint_state_id": eco18["cp3_sid"],
            "checkpoint_txid": eco18["cp3_tx"],
            "checkpoints_peaks": [eco18["cp3_env"]["payload"]["checkpoints_root"]],
            "checkpoints_root": eco18["cp3_env"]["payload"]["checkpoints_root"],
            "confirmed_height": int(ch_ho65["txs"][eco18["cp3_tx"]]["confirmed_height"]),
            "cumulative_entries_count": eco18["cp3_env"]["payload"]["cumulative_entries_count"],
            "denials_root": l_prev_dr,
            "handover_next_outpoint": {"txid": eco18["cp3_tx"], "vout": 1},
            "handover_next_policy": eco18["seal_pol"],
            "issuer_name": eco18["iss_name"],
            "issuer_registration": eco18["iss_reg"],
            "log_id": l_prev_lid,
            "log_root_height": 749200,
            "max_seq": 3,
            "role": "notary",
            "terminal": True,
        },
    })
    for h_idx in range(1, 66):
        h_tx = _h32(f"d18-ho65-tx-{h_idx}")
        h_bh = _h32(f"d18-ho65-bh-{h_idx}")
        h_gen = {"txid": l_prev_tx, "vout": 1}
        h_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco18["iss_name"], eco18["iss_reg"], h_gen, predecessor_log_id=l_prev_lid, predecessor_terminal_denials_root=l_prev_dr)
        is_65 = (h_idx == 65)
        h_p: dict[str, Any] = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": l_prev_dr,
            "genesis": GENESIS_MAIN, "genesis_seal_outpoint": h_gen, "issuer": eco18["iss_role_pin"],
            "log_id": h_lid, "network": "main", "predecessor_log_id": l_prev_lid,
            "predecessor_terminal_denials_root": l_prev_dr, "prev_log_outpoint": h_gen,
            "role": "notary", "seq": 1, "terminal": not is_65, "type": "seallink-log-checkpoint/1",
        }
        if is_65:
            h_p["next_log_policy"] = eco18["seal_pol"]
            h_p["next_log_vout"] = 1
        else:
            h_p["handover_next_policy"] = eco18["seal_pol"]
            h_p["handover_next_vout"] = 1
        h_env = sl.sign_envelope(h_p, [eco18["iss_role"]["sk"]])
        ch_ho65["txs"][l_prev_tx]["outputs"]["1"]["spent_by_txid"] = h_tx
        ch_ho65["txs"][h_tx] = {
            "block_hash": h_bh, "confirmed_height": 749995 + h_idx,
            "inputs": [rm.make_policy_input(l_prev_tx, 1, eco18["seal_pol"])],
            "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(h_env)).hex(),
            "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco18["seal_pol"])}},
        }
        if is_65:
            ho65_cp_env, ho65_cp_tx = h_env, h_tx
        else:
            ho65_entries.append({
                "kind": "log-head",
                "body": {
                    "block_hash": h_bh, "checkpoint_id": sl.content_addr(h_env), "checkpoint_object_id": sl.object_id(h_p),
                    "checkpoint_state_id": sl.checkpoint_state_id(h_p), "checkpoint_txid": h_tx,
                    "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": 749995 + h_idx,
                    "cumulative_entries_count": 0, "denials_root": l_prev_dr,
                    "handover_next_outpoint": {"txid": h_tx, "vout": 1}, "handover_next_policy": eco18["seal_pol"],
                    "issuer_name": eco18["iss_name"], "issuer_registration": eco18["iss_reg"],
                    "log_id": h_lid, "log_root_height": 749200, "max_seq": 1, "predecessor_log_id": l_prev_lid, "role": "notary", "root_log_id": eco18["log_id"], "terminal": True,
                },
            })
        l_prev_tx, l_prev_lid = h_tx, h_lid
    rm.sync_chain_tip(ch_ho65, height=750100)
    rm.normalize_chain_fixture(ch_ho65)
    # D26-FIX-07 (H-S4-10): Keep persisted log-head (block_hash, confirmed_height) synchronized with active chain.blocks after normalize_chain_fixture!
    for _ent65 in ho65_entries:
        _b65 = _ent65["body"]
        _tx65 = ch_ho65["txs"][_b65["checkpoint_txid"]]
        _b65["block_hash"] = _tx65["block_hash"]
        _b65["confirmed_height"] = int(_tx65["confirmed_height"])
    add("d18-dec3-65th-stateful-handover-o1-admit", ["SL-CONT-012"], "log_checkpoint", {"chain": ch_ho65, "checkpoint": ho65_cp_env, "checkpoint_txid": ho65_cp_tx, "journal": {"chain_scope": ["main", GENESIS_MAIN], "initial_entries": ho65_entries, "journal_id": _h32("d18-ho65-j")}}, "ADMIT", None, "draft.18 (D18-DEC-3): 65th stateful handover executes in O(1) via persisted terminal log-head without tripping the 64-hop cold stateless cap.")

    # Cross-handover equivocation on predecessor (is_head=False) -> LOG_COMPROMISED (D18-B08)
    ch_xho = copy.deepcopy(eco18["chain_at_cp3"])
    ho_term_p = {
        **copy.deepcopy(eco18["cp3_env"]["payload"]),
        "handover_next_policy": eco18["seal_pol"], "handover_next_vout": 1, "terminal": True,
    }
    ho_term_p.pop("next_log_policy", None)
    ho_term_p.pop("next_log_vout", None)
    ho_term_env = sl.sign_envelope(ho_term_p, [eco18["iss_role"]["sk"]])
    ho_l1_tx = _h32("d18-xho-l1-tx")
    ho_l1_gen = {"txid": eco18["cp3_tx"], "vout": 1}
    ho_l1_lid = sl.compute_log_id("main", GENESIS_MAIN, "notary", eco18["iss_name"], eco18["iss_reg"], ho_l1_gen, predecessor_log_id=eco18["log_id"], predecessor_terminal_denials_root=ho_term_p["denials_root"])
    ho_l1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": ho_term_p["denials_root"],
        "genesis": GENESIS_MAIN, "genesis_seal_outpoint": ho_l1_gen, "issuer": eco18["iss_role_pin"],
        "log_id": ho_l1_lid, "network": "main", "next_log_policy": eco18["seal_pol"], "next_log_vout": 1,
        "predecessor_log_id": eco18["log_id"], "predecessor_terminal_denials_root": ho_term_p["denials_root"],
        "prev_log_outpoint": ho_l1_gen, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    ho_l1_env = sl.sign_envelope(ho_l1_p, [eco18["iss_role"]["sk"]])
    ch_xho["txs"][eco18["cp3_tx"]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(ho_term_env)).hex()
    ch_xho["txs"][eco18["cp3_tx"]]["outputs"]["1"] = {"script_pubkey_hex": _spk_hex(eco18["seal_pol"]), "spent_by_txid": ho_l1_tx}
    ch_xho["txs"][ho_l1_tx] = {"block_hash": _h32("d18-xho-l1-blk"), "confirmed_height": 749996, "inputs": [rm.make_policy_input(eco18["cp3_tx"], 1, eco18["seal_pol"])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(ho_l1_env)).hex(), "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco18["seal_pol"])}}}
    # Journal holds DIFFERENT checkpoint_state_id at seq=3 for predecessor log L_0 -> equivocation caught even with is_head=False!
    j_xho_equiv = {
        "chain_scope": ["main", GENESIS_MAIN],
        "initial_entries": [{
            "kind": "log-head",
            "body": {
                "block_hash": ch_xho["txs"][eco18["cp3_tx"]]["block_hash"],
                "checkpoint_id": _h32("d18-xho-other-ca"), "checkpoint_object_id": _h32("d18-xho-other-oid"),
                "checkpoint_state_id": _h32("d18-xho-other-sid"), "checkpoint_txid": eco18["cp3_tx"],
                "checkpoints_peaks": [ho_term_p["checkpoints_root"]], "checkpoints_root": ho_term_p["checkpoints_root"],
                "confirmed_height": ch_xho["txs"][eco18["cp3_tx"]]["confirmed_height"], "cumulative_entries_count": ho_term_p["cumulative_entries_count"],
                "denials_root": ho_term_p["denials_root"], "issuer_name": eco18["iss_name"], "issuer_registration": eco18["iss_reg"],
                "log_id": eco18["log_id"], "log_root_height": 749200, "max_seq": 3, "next_log_outpoint": {"txid": eco18["cp3_tx"], "vout": 1},
                "next_log_policy": eco18["seal_pol"], "role": "notary", "terminal": False,
            },
        }],
        "journal_id": _h32("d18-xho-j"),
    }
    add("d18-b08-cross-handover-predecessor-equivocation-compromised", ["SL-CONT-012", "SL-CONT-013"], "log_checkpoint", {"chain": ch_xho, "checkpoint": ho_l1_env, "checkpoint_txid": ho_l1_tx, "journal": j_xho_equiv, "predecessor_terminal_checkpoint": {"checkpoint": ho_term_env, "checkpoint_txid": eco18["cp3_tx"]}}, "REFUSE", "LOG_COMPROMISED", "draft.18 (D18-B08): Predecessor checkpoint equivocation at seq==max_seq MUST be caught against FencedJournal even when verified with is_head=False during handover.")

    # =========================================================================
    # 5. D18-DEC-7B: Historical assent block_time_lag_slack_seconds (7200s exact boundary)
    # =========================================================================
    fx_slk = rm._contract_fx()
    c_slk = fx_slk["bundle"]["contract"]
    cid_slk = sl.object_id(c_slk)
    anc_bt = 1795219975
    a_slk_ok = sl.sign_envelope({"expires_at": anc_bt + 20000, "genesis": GENESIS_MAIN, "issued_at": anc_bt + 7200, "network": "main", "nonce": _h32("d18-slk-ok"), "party_id": "client-1", "party_role": "client", "target_id": cid_slk, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_slk["_keys"]["alice_gr"]["sk"]])
    a_slk_over = sl.sign_envelope({"expires_at": anc_bt + 20000, "genesis": GENESIS_MAIN, "issued_at": anc_bt + 7201, "network": "main", "nonce": _h32("d18-slk-over"), "party_id": "client-1", "party_role": "client", "target_id": cid_slk, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [fx_slk["_keys"]["alice_gr"]["sk"]])
    a_slk_ok_tx = _h32("d18-slk-ok-0x01")
    a_slk_over_tx = _h32("d18-slk-over-0x01")
    fx_slk["chain"]["txs"][a_slk_ok_tx] = {"confirmed_height": 749990, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a_slk_ok)).hex(), "outputs": {}}
    fx_slk["chain"]["txs"][a_slk_over_tx] = {"confirmed_height": 749990, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a_slk_over)).hex(), "outputs": {}}
    add("d18-dec7b-historical-assent-within-block-time-slack-admit", ["SL-CONT-004"], "assent", {"anchor_height": 749990, "anchor_time": anc_bt, "assent": a_slk_ok, "assent_anchor_txid": a_slk_ok_tx, "chain": fx_slk["chain"], "contract": c_slk}, "ADMIT", None, "draft.18 (D18-DEC-7B / D20-DEC-6): Confirmed 0x01 historical assent with issued_at == anchor_block_time + block_time_lag_slack_seconds (7200s) admits cleanly.")
    add("d18-dec7b-historical-assent-over-block-time-slack-refuse", ["SL-CONT-004"], "assent", {"anchor_height": 749990, "anchor_time": anc_bt, "assent": a_slk_over, "assent_anchor_txid": a_slk_over_tx, "chain": fx_slk["chain"], "contract": c_slk}, "REFUSE", "CONTRACT_ASSENT_INVALID", "draft.18 (D18-DEC-7B): Historical assent with issued_at == anchor_block_time + 7201 (> 7200s slack) MUST refuse CONTRACT_ASSENT_INVALID.")

    # =========================================================================
    # 6. D18-H01 + D18-M01: FIDO2 evil.localhost, port mismatch, CBOR Tag 2 bignum canonicalization
    # =========================================================================
    p256_sk = sl.deterministic_p256_privkey("d18-f2-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    n_el = _h32("d18-f2-el")
    ac_el = sl.sign_envelope(
        {"auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": now0 + 60, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "nonce": n_el, "rp_id": "localhost", "service_id": "https://localhost", "type": "seallink-auth-challenge/1"},
        [p256_sk], alg="fido2-es256", rp_id="localhost", origin="https://evil.localhost", fido2_flags=0x05,
    )
    add("d18-h01-fido2-evil-localhost-refuse", ["SL-WIRE-012", "SL-IDEN-010"], "auth_challenge", {"chain": fx0["chain"], "challenge": ac_el, "expected_rp_id": "localhost", "journal": {"auth_nonces": {n_el: {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": "https://localhost", "used": False}}, "journal_id": _h32("d18-f2-j1")}, "service_id": "https://localhost"}, "REFUSE", "WIRE_SIGNATURE", "draft.18 (D18-H01): WebAuthn origin https://evil.localhost MUST NOT match rp_id='localhost'.", module="webauthn-fido2")

    n_pt = _h32("d18-f2-pt")
    ac_pt = sl.sign_envelope(
        {"auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": now0 + 60, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "nonce": n_pt, "rp_id": "sso.example.org", "service_id": "https://sso.example.org", "type": "seallink-auth-challenge/1"},
        [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org:8443", fido2_flags=0x05,
    )
    add("d18-h01-fido2-port-mismatch-refuse", ["SL-WIRE-012", "SL-IDEN-010"], "auth_challenge", {"chain": fx0["chain"], "challenge": ac_pt, "expected_rp_id": "sso.example.org", "journal": {"auth_nonces": {n_pt: {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": "https://sso.example.org", "used": False}}, "journal_id": _h32("d18-f2-j2")}, "service_id": "https://sso.example.org"}, "REFUSE", "WIRE_SIGNATURE", "draft.18 (D18-H01): WebAuthn origin with mismatched effective port (:8443 vs default :443) MUST refuse WIRE_SIGNATURE.", module="webauthn-fido2")

    # Non-canonical CBOR Tag 2 bignum (< 2^64) in FIDO2 authenticator_data extension -> WIRE_SIGNATURE (D18-M01)
    ac_tag2 = copy.deepcopy(ac_pt)
    sig0 = ac_tag2["signatures"]["sigs"][0]
    ad_bytes = bytes.fromhex(sig0["authenticator_data_hex"])
    # Set ED flag (0x80) and append CBOR map {1: Tag(2, b"\x01")} (value 1 < 2^64 -> non-canonical bignum!)
    ad_with_ext = ad_bytes[:32] + bytes([ad_bytes[32] | 0x80]) + ad_bytes[33:] + bytes.fromhex("a101c24101")
    sig0["authenticator_data_hex"] = ad_with_ext.hex()
    add("d18-m01-cbor-tag2-bignum-noncanonical-refuse", ["SL-WIRE-012"], "raw_wire", {"object": ac_tag2}, "REFUSE", "WIRE_SIGNATURE", "draft.18 (D18-M01): Non-canonical RFC 8949 Tag 2 bignum (< 2^64) inside FIDO2 authenticator_data extensions MUST refuse WIRE_SIGNATURE.", module="webauthn-fido2")

    # =========================================================================
    # 7. D18-DEC-2: 0x13 unconsented T_offer, withheld B_2 blocking B_2->B_3, same-height Phase 2b activation
    # =========================================================================
    rb_uncons = bd11._build_autonomous_origin_rebind_fixture("d18-uncons", h_act=None)
    # Remove the B_2 owner-script input from tx13 -> only spends B_1 input (unconsented targeting of B_2!)
    b1_u_list = rb_uncons["chain"]["names"]["id/alice-v1"]["updates"]
    tx13_id_u = b1_u_list[-1]["txid"]
    for _rem_in in rb_uncons["chain"]["txs"][tx13_id_u]["inputs"][1:]:
        _pt_u = rb_uncons["chain"]["txs"].get(_rem_in["prev_txid"])
        if isinstance(_pt_u, dict):
            _po_u = (_pt_u.get("outputs") or {}).get(str(_rem_in["prev_vout"]))
            if isinstance(_po_u, dict) and _po_u.get("spent_by_txid") == tx13_id_u:
                _po_u.pop("spent_by_txid", None)
    rb_uncons["chain"]["txs"][tx13_id_u]["inputs"] = [rb_uncons["chain"]["txs"][tx13_id_u]["inputs"][0]]
    add("d18-dec2-0x13-unconsented-t-offer-rejected", ["SL-ORIG-017"], "origin_status", {"chain": rb_uncons["chain"], "expect_active_name": "id/alice-v1", "expect_rebind_outcome": "rejected", "origin_bundle": rb_uncons["origin_bundle"], "trusted_origin_issuer_pins": rb_uncons["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.18 (D18-DEC-2): 0x13 transaction lacking a confirmed B_2 owner-script T_offer consent input MUST be rejected on-chain preserving B_1 active.")

    # Phase 2b exact same-height Step-3 activation (h_act == h_13 + delay_blocks) -> ADMIT_AUTONOMOUS on id/alice-v2!
    rb_p2b = bd11._build_autonomous_origin_rebind_fixture("d18-p2b", delay_blocks=144, h_offer=749500, h_13=749600, h_act=749744, tip_h=749800)
    add("d18-dec2-0x13-same-height-phase2b-activation-admit", ["SL-ORIG-017"], "origin_status", {"chain": rb_p2b["chain"], "expect_active_name": "id/alice-v2", "expect_rebind_outcome": "promoted", "origin_bundle": rb_p2b["origin_bundle"], "trusted_origin_issuer_pins": rb_p2b["trusted_origin_issuer_pins"]}, "ADMIT_AUTONOMOUS", None, "draft.18 (D18-DEC-2 Phase 2b): Step-3 activation OP_NAME_UPDATE at exact maturity height h_act == h_13 + D activates B_2 cleanly.")

    # Withheld B_2 JSON matured on-chain -> sets awaiting_activation=True -> second 0x13 B_2->B_3 rejected on-chain, refuses ORIGIN_STATUS_INCOMPLETE!
    rb_wh23 = bd11._build_autonomous_origin_rebind_fixture("d18-wh23", delay_blocks=144, h_offer=749500, h_13=749600, h_act=None, tip_h=750100)
    rb_wh23["origin_bundle"]["voluntary_rebind_bindings"] = []
    b2_us = rb_wh23["chain"]["names"]["id/alice-v2"]["updates"]
    b2_prev = b2_us[-1]
    b3_reg_tx = _h32("d18-wh23-b3-reg")
    tx13_23 = _h32("d18-wh23-tx13-23")
    op13_23 = sl.encode_opreturn(0x13, _h32("d18-wh23-b3-cid"), b2_reg_txid_hex=b3_reg_tx, b2_reg_vout=0, delay_blocks=144).hex()
    b2_us.append(bd13._mk_upd("id/alice-v2", rb_wh23["_b2_pol"], b"", tx13_23, 749800, b2_prev["txid"], rb_wh23["_b2_pol"], prev_vout=b2_prev["vout"], opreturn_hex=op13_23))
    add("d18-dec2-0x13-withheld-b2-matured-blocks-b2-to-b3", ["SL-ORIG-017"], "origin_status", {"chain": rb_wh23["chain"], "origin_bundle": rb_wh23["origin_bundle"], "trusted_origin_issuer_pins": rb_wh23["trusted_origin_issuer_pins"]}, "REFUSE", "ORIGIN_STATUS_INCOMPLETE", "draft.18 (D18-DEC-2): Matured 0x13 with withheld B_2 JSON promotes unconditionally on-chain with awaiting_activation=True, blocking B_2->B_3 and refusing ORIGIN_STATUS_INCOMPLETE.")

    # =========================================================================
    # 8. D18-B07: Guardian shallow active -> vacant spend enters halt_pending with ZERO closures
    # =========================================================================
    of_hp = rm._base_origin_fixture()
    gp_hp = of_hp["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    s1_vac = gp_hp["slots"][0]["vacant_utxo"]
    vac_pol_hp = {"keys": sl.canonical_branch_pair(gp_hp["disposer_pk"], gp_hp["arbiter_pk"]), "kind": "branch", "template": "both_of_2"}
    g1_tx = of_hp["chain"]["txs"][s1_vac["txid"]]["outputs"][str(s1_vac["vout"])]["spent_by_txid"]
    g1_act_pol = of_hp["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"]
    hp_vtx = _h32("d18-hp-vtx")
    tip_hp = int(of_hp["chain"]["tip_height"])
    of_hp["chain"]["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = hp_vtx
    of_hp["chain"]["txs"][hp_vtx] = {"confirmed_height": tip_hp - 2, "inputs": [rm.make_policy_input(g1_tx, 0, g1_act_pol)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(vac_pol_hp)}}}
    add("d18-b07-guardian-shallow-active-to-vacant-halt-pending", ["SL-ORIG-007"], "origin_status", {"chain": of_hp["chain"], "expect_slot_states": {"1": "halted"}, "operator_min_depth": 6, "origin_bundle": of_hp["origin_bundle"], "trusted_origin_issuer_pins": of_hp["trusted_origin_issuer_pins"]}, "ADMIT_WARD", None, "D19-DEC-4 / D18-B07: Lawful active->vacant spend at depth 3 < operator_min_depth=6 enters durable non-signing halted state immediately.")

    # =========================================================================
    # 9. D18-B09: Monotonic removed_sets across manifest reorg + pre-auth manifest-head non-poisoning
    # =========================================================================
    man_s1 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": _h32("d18-ms-a1")}}, "type": "seallink-manifest/1"}
    man_s2_rem = {"network": "main", "owner": "id/alice", "seq": 2, "sets": {}, "type": "seallink-manifest/1"}
    man_s3_add = {"network": "main", "owner": "id/alice", "seq": 3, "sets": {"auth": {"seq": 2, "sha256": _h32("d18-ms-a2")}}, "type": "seallink-manifest/1"}
    man_s3_reorg_low = {"network": "main", "owner": "id/alice", "seq": 4, "sets": {"auth": {"seq": 1, "sha256": _h32("d18-ms-a1-old")}}, "type": "seallink-manifest/1"}
    ch_ms1 = copy.deepcopy(fx0["chain"])
    ch_ms1["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s1), "s": 1}}, first_height=748000, update_height=749000)
    ch_ms2 = copy.deepcopy(fx0["chain"])
    ch_ms2["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s2_rem), "s": 2}}, first_height=748000, update_height=749010)
    ch_ms3 = copy.deepcopy(fx0["chain"])
    ch_ms3["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s3_add), "s": 3}}, first_height=748000, update_height=749020)
    ch_ms4 = copy.deepcopy(fx0["chain"])
    ch_ms4["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s3_reorg_low), "s": 4}}, first_height=748000, update_height=749030)
    add(
        "d18-b09-manifest-removed-sets-reorg-monotonic-refuse",
        ["SL-IDEN-008"],
        "multi_step_journal",
        {
            "journal": {"chain_scope": ["main", GENESIS_MAIN], "journal_id": _h32("d18-mrem-j")},
            "steps": [
                {"chain": ch_ms1, "kind": "manifest", "label": "observe-seq1-auth1", "manifests": {sl.content_addr(man_s1): man_s1}, "name": "id/alice", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_ms2, "kind": "manifest", "label": "observe-seq2-remove-auth", "manifests": {sl.content_addr(man_s2_rem): man_s2_rem}, "name": "id/alice", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_ms3, "kind": "manifest", "label": "observe-seq3-readd-auth2", "manifests": {sl.content_addr(man_s3_add): man_s3_add}, "name": "id/alice", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_ms4, "kind": "manifest", "label": "reorg-old-auth1-refuse", "manifests": {sl.content_addr(man_s3_reorg_low): man_s3_reorg_low}, "name": "id/alice", "want_refusal": "MANIFEST_ROLLBACK", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.18 (D18-B09): removed_sets watermark remains monotonic even after legitimate set re-addition, refusing subsequent seq<=removed_seq rollback.",
    )

    # =========================================================================
    # 10. D18-H04: verify_termination witness branch enforcement & arbiter/party pubkey disjointness
    # =========================================================================
    fx_trm = rm._contract_fx()
    ka_s, kb_s, karb_s = _kp("d18-trm-sa"), _kp("d18-trm-sb"), _kp("d18-trm-sarb")
    arb_role = _kp("d18-trm-arb-role")
    p_ab = sorted([ka_s["comp"], kb_s["comp"]])
    arb_seal_pol = {"keys": {"a": p_ab[0], "arbiter": karb_s["comp"], "b": p_ab[1]}, "kind": "branch", "template": "arbiter_or_both"}
    _, arb_ws = sl.compile_script_policy(arb_seal_pol)
    assert arb_ws is not None
    arb_seal_tx = _h32("d18-trm-seal-tx")
    c_arb = copy.deepcopy(fx_trm["bundle"]["contract"])
    c_arb["arbiter_signing_policy"] = {"m": 1, "pks": [arb_role["xonly"]]}
    c_arb["seal"] = {"script_policy": arb_seal_pol, "txid": arb_seal_tx, "vout": 0}
    c_arb_id = sl.object_id(c_arb)
    t_arb_p = {"contract_id": c_arb_id, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main", "reason": "Arbiter ruling", "termination_branch": "arbiter", "type": "seallink-termination/1"}
    t_arb_env = sl.sign_envelope(t_arb_p, [arb_role["sk"]])
    sig_der = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    sp_ok_tx, sp_forged_tx = _h32("d18-trm-sp-ok"), _h32("d18-trm-sp-forged")
    ch_trm_ok = copy.deepcopy(fx_trm["chain"])
    ch_trm_ok["txs"][arb_seal_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(arb_seal_pol), "spent_by_txid": sp_ok_tx}}}
    ch_trm_ok["txs"][sp_ok_tx] = {
        "confirmed_height": 750005,
        "inputs": [{"prev_txid": arb_seal_tx, "prev_vout": 0, "prevout_script_pubkey_hex": _spk_hex(arb_seal_pol), "script_sig_hex": "", "witness": [sig_der, "", arb_ws.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_arb_p).hex()).hex(),
        "outputs": {},
    }
    add("d18-h04-termination-arbiter-branch-valid-admit", ["SL-CONT-005", "SL-CONT-007"], "termination", {"chain": ch_trm_ok, "contract": c_arb, "spend_txid": sp_ok_tx, "termination": t_arb_env}, "ADMIT", None, "draft.18 (D18-H04): arbiter_or_both contract termination with matching ELSE ('') arbiter witness branch admits cleanly.")

    ch_trm_forg = copy.deepcopy(fx_trm["chain"])
    ch_trm_forg["txs"][arb_seal_tx] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": _spk_hex(arb_seal_pol), "spent_by_txid": sp_forged_tx}}}
    ch_trm_forg["txs"][sp_forged_tx] = {
        "confirmed_height": 750005,
        "inputs": [rm.make_policy_input(arb_seal_tx, 0, arb_seal_pol)],  # selector '01' (both_together) instead of '' (arbiter)!
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_arb_p).hex()).hex(),
        "outputs": {},
    }
    add("d18-h04-termination-arbiter-branch-forged-with-both-witness-refuse", ["SL-CONT-005", "SL-CONT-007"], "termination", {"chain": ch_trm_forg, "contract": c_arb, "spend_txid": sp_forged_tx, "termination": t_arb_env}, "REFUSE", "CHAIN_FRAME_INVALID", "draft.18 (D18-H04): termination_branch='arbiter' paired with both_together ('01') witness stack MUST refuse CHAIN_FRAME_INVALID.")

    # Arbiter policy reusing an ordinary party BIP-340 pubkey -> CONTRACT_TERMS_MISMATCH (D18-H04)
    c_arb_shared = copy.deepcopy(c_arb)
    party0_pk = c_arb_shared["parties"][0]["signing_policy"]["pks"][0]
    c_arb_shared["arbiter_signing_policy"] = {"m": 1, "pks": sorted([party0_pk, arb_role["xonly"]])}
    t_arb_sh = sl.sign_envelope({**t_arb_p, "contract_id": sl.object_id(c_arb_shared)}, [arb_role["sk"]])
    add("d18-h04-termination-arbiter-shares-party-key-refuse", ["SL-CONT-007"], "termination", {"chain": fx_trm["chain"], "contract": c_arb_shared, "termination": t_arb_sh}, "REFUSE", "WIRE_SIGNATURE", "draft.18 (D18-H04): Contract whose arbiter_signing_policy shares a BIP-340 pubkey with an ordinary party MUST refuse WIRE_SIGNATURE.")

    # =========================================================================
    # 11. D18-H07: Locator SSRF & syntax hardening (nostr NIP-19 TLV relay SSRF, SIIT IPv6, magnet mt, sftp empty path)
    # =========================================================================
    # Build valid Bech32 nevent1 with type=0 (32B event id) + type=1 (TLV relay hint "wss://127.0.0.1")
    tlv_ev = bytes([0, 32]) + bytes.fromhex(_h32("d18-nostr-ev"))
    bad_relay = b"wss://127.0.0.1"
    tlv_rel = bytes([1, len(bad_relay)]) + bad_relay
    nevent_ssrf = "nostr:" + _bech32_encode("nevent", tlv_ev + tlv_rel)
    for loc_tag, bad_loc, desc_loc in [
        ("nostr-nip19-relay-ssrf", nevent_ssrf, "draft.18 (D18-H07): nostr:nevent1 TLV relay hint pointing to loopback wss://127.0.0.1 MUST refuse WIRE_STRING."),
        ("siit-ipv6-ssrf", "https://[::ffff:0:127.0.0.1]/blob", "draft.18 (D18-H07): SIIT ::ffff:0:0:0/96 IPv6 SSRF literal MUST refuse WIRE_STRING."),
        ("magnet-mt-param", "magnet:?xt=urn:btmh:1220" + ("aa" * 32) + "&mt=https://example.org/manifest", "draft.18 (D18-H07): magnet: URI carrying forbidden mt parameter MUST refuse WIRE_STRING."),
        ("sftp-empty-path", "sftp://files.example.org", "draft.18 (D18-H07): sftp:// URI omitting non-empty /<path> MUST refuse WIRE_STRING."),
    ]:
        card_loc = {
            "avatar": {"bytes": 64, "locators": [bad_loc], "mime": "image/png", "sha256": _h32("d18-av")},
            "contact": "", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "test", "seq": 1, "transports": [], "type": "seallink-card/1",
        }
        add(f"d18-h07-locator-{loc_tag}-refuse", ["SL-WIRE-017"], "raw_wire", {"object": card_loc}, "REFUSE", "WIRE_STRING", desc_loc)

    # =========================================================================
    # 12. D18-DEC-4 + D18-H06: Strict Profile-W witness element allowlist, missing funding prevout, & post-at_height 0x0b unknown_spk
    # =========================================================================
    fx_ww = rm._base_invocation_fixture()
    itx_ww = fx_ww["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_ww["chain"]["txs"][itx_ww]["inputs"][0]["witness"].insert(0, "02")  # neither DER nor "" nor "01"
    add("d18-dec4-witness-w-non-empty-non-01-item-refuse", ["SL-LDGR-008"], "invocation", {"_preserve_bad_witness_txids": [itx_ww], **fx_ww}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.18 (D18-DEC-4): Non-DER witness stack item other than '' or '01' ('02') MUST refuse CHAIN_TX_CONSTRUCTION.")

    fx_fp = rm._base_invocation_fixture()
    stx_fp = fx_fp["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
    missing_f = _h32("d18-missing-funding-prevout")
    fx_fp["chain"]["txs"][stx_fp]["inputs"] = [sv.make_segwit_input(missing_f, 0)]
    add("d18-dec4-missing-funding-prevout-height-refuse", ["SL-LDGR-008"], "invocation", {"_preserve_bad_witness_txids": [stx_fp], **fx_fp}, "REFUSE", "CHAIN_TX_CONSTRUCTION", "draft.18 (D18-DEC-4): Funding input on seal-creation tx lacking confirmed prevout height < a_h MUST fail closed CHAIN_TX_CONSTRUCTION.")

    # D18-H06: Update strictly after at_height carrying a 0x0b break with unknown_unspent_spk MUST refuse NAME_HISTORY_UNAVAILABLE!
    ch_h06 = copy.deepcopy(fx0["chain"])
    u_last_h6 = ch_h06["names"]["id/alice"]["updates"][-1]
    u_0b_unk = copy.deepcopy(u_last_h6)
    u_0b_unk["txid"] = _h32("d18-h06-0b-unk")
    u_0b_unk["confirmed_height"] = int(u_last_h6["confirmed_height"]) + 10
    u_0b_unk["opreturn_hex"] = sl.encode_opreturn(0x0B, _h32("d18-h06-dig"), h_c=748000).hex()
    u_0b_unk["prev_input"] = {"sighash_bytes": [0x01], "txid": u_last_h6["txid"], "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}}
    ch_h06["names"]["id/alice"]["updates"].append(u_0b_unk)
    add("d18-h06-resolve-name-post-at-height-0x0b-unknown-spk-refuse", ["SL-LDGR-007", "SL-CONT-009"], "name_resolve", {"at_height": int(u_last_h6["confirmed_height"]), "chain": ch_h06, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.18 (D18-H06): Update after at_height carrying a retroactive 0x0b frame with unknown_unspent_spk MUST fail closed NAME_HISTORY_UNAVAILABLE.")
