#!/usr/bin/env python3
"""PoC F-32 (H5-07, Class I HIGH): service-migration equivocation, stage desync,
secret export filter bypasses, and re-registered holder watermark lockout.

Citations:
  - tools/seallink_verifier.py:75-110 (_is_forbidden_export_item)
  - tools/seallink_verifier.py:18487-18500, 18546-18564 (verify_migration)
  - spec/SPEC-07-services-and-portability.md:30, 36-45
  - schemas/invocation.schema.json:846-863, 1027, 1036-1078
"""

from __future__ import annotations

import copy
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
TIP_H = 750000
NOW = 1770000000


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc32:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc32:{label}".encode()).hex()


def bh(height: int) -> str:
    return h32(f"blk-{height}")


def make_chain(tip_h: int = TIP_H, now: int = NOW) -> dict:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def add_tx(ch: dict, txid: str, height: int, outputs: dict) -> None:
    fk = ch["_fk"]
    inp = sv.make_segwit_input(
        ch["_ftx"], 0, sighash=0x01, witness_extra=[fk["pk33"]], prevout_script_pubkey_hex=fk["spk"]
    )
    ch["txs"][txid] = {
        "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": [inp],
        "outputs": copy.deepcopy(outputs),
    }


def add_name(ch: dict, name: str, reg: dict, owner_pol: dict, val: dict, fh: int = TIP_H - 200, uh: int = TIP_H - 100) -> dict:
    rec = sv.make_name_history(name, reg, owner_pol, val, first_height=fh, update_height=uh)
    for u in rec["updates"]:
        uh_u = u.get("confirmed_height")
        if uh_u is not None:
            u["block_hash"] = bh(uh_u)
            u["block_time"] = ch["block_times"][str(uh_u)]
    ch["names"][name] = rec
    return rec


def chain_view(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    ver = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        require_jsonschema=True,
    )

    ch = make_chain()
    k_h_o, k_h_g = kp("h-own"), kp("h-grant")
    k_s_o, k_s_r = kp("src-own"), kp("src-rcpt")
    k_d_o, k_d_r = kp("dst-own"), kp("dst-rcpt")
    k_p1 = kp("pred-seal-1")

    h_reg = {"txid": h32("h-reg-1"), "vout": 0}
    s_reg = {"txid": h32("s-reg"), "vout": 0}
    d_reg = {"txid": h32("d-reg"), "vout": 0}
    h_pin = {"name": "id/holder", "owner_policy": k_h_o["owner_pol"], "registration": h_reg}
    s_pin = {"name": "id/src-exec", "owner_policy": k_s_o["owner_pol"], "registration": s_reg}
    d_pin = {"name": "id/dst-exec", "owner_policy": k_d_o["owner_pol"], "registration": d_reg}

    s_man = {
        "network": "main",
        "owner": "id/src-exec",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://src.example.com",
            "receipt_key": k_s_r["xonly"],
            "service_type": "mail",
        },
        "type": "seallink-manifest/1",
    }
    d_man = {
        "network": "main",
        "owner": "id/dst-exec",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://dst.example.com",
            "receipt_key": k_d_r["xonly"],
            "service_type": "mail",
        },
        "type": "seallink-manifest/1",
    }
    h_man = {
        "network": "main",
        "owner": "id/holder",
        "seq": 1,
        "providers": [{"label": "primary", "provider": d_pin, "service_type": "mail"}],
        "type": "seallink-manifest/1",
    }
    add_name(ch, "id/src-exec", s_reg, k_s_o["owner_pol"], {"m": {"h": sl.content_addr(s_man), "s": 1}})
    add_name(ch, "id/dst-exec", d_reg, k_d_o["owner_pol"], {"m": {"h": sl.content_addr(d_man), "s": 1}})
    add_name(
        ch,
        "id/holder",
        h_reg,
        k_h_o["owner_pol"],
        {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man), "s": 1}},
    )
    manifests = {"id/src-exec": s_man, "id/dst-exec": d_man, "id/holder": h_man}

    # Predecessor grant revocation seal S1 remains UNSPENT on chain.
    tx_p1 = h32("tx-pred-unspent")
    add_tx(ch, tx_p1, TIP_H - 20, {"0": {"script_pubkey_hex": k_p1["spk"], "value_sat": 1000}})
    s1_seal = {"script_policy": k_p1["owner_pol"], "txid": tx_p1, "vout": 0}

    mid = h32("mig-1")
    inv_mig = {
        "holder_name": "id/holder",
        "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": h32("m1"), "size_bytes": "100"}],
        "label": "primary",
        "migration_id": mid,
        "service_type": "mail",
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv_mig)).hex()
    mig_p = {
        "dest_executor": d_pin,
        "genesis": GENESIS,
        "holder": h_pin,
        "inventory_sha256": inv_sha,
        "issued_at": NOW - 10,
        "journal_commitment": h32("jc-100"),
        "journal_pos": 100,
        "label": "primary",
        "migration_id": mid,
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": s_pin,
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [k_s_r["sk"]])
    holder_assent = sl.sign_envelope(
        {
            "expires_at": NOW + 3600,
            "genesis": GENESIS,
            "issued_at": NOW - 10,
            "network": "main",
            "nonce": h32("n-ha1"),
            "party_id": "holder",
            "party_name": "id/holder",
            "party_role": "holder",
            "target_id": sl.object_id(mig_p),
            "target_type": "seallink-migration/1",
            "type": "seallink-assent/1",
        },
        [k_h_g["sk"]],
    )
    dest_accept = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": d_pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "migration-accept",
            "subject": {"holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": s_pin},
            "type": "seallink-statement/1",
        },
        [k_d_r["sk"]],
    )

    # ------------------------------------------------------------------
    # (7a) Unbound predecessor_grant_seals[] equivocation
    # ------------------------------------------------------------------
    f_honest = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": s_pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "migration-fence",
            "subject": {
                "dest_executor": d_pin,
                "holder": h_pin,
                "inventory_sha256": inv_sha,
                "migration_id": mid,
                "predecessor_grant_seals": [s1_seal],
                "source_journal_commitment": h32("jc-100"),
                "source_journal_pos": 100,
            },
            "type": "seallink-statement/1",
        },
        [k_s_r["sk"]],
    )
    f_equiv = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": s_pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "migration-fence",
            "subject": {
                "dest_executor": d_pin,
                "holder": h_pin,
                "inventory_sha256": inv_sha,
                "migration_id": mid,
                "predecessor_grant_seals": [],
                "source_journal_commitment": h32("jc-100"),
                "source_journal_pos": 100,
            },
            "type": "seallink-statement/1",
        },
        [k_s_r["sk"]],
    )

    eb_honest = {
        "fencing_statement": f_honest,
        "inventory": inv_mig,
        "source_journal_commitment": h32("jc-100"),
        "source_journal_pos": 100,
    }
    eb_equiv = {
        "fencing_statement": f_equiv,
        "inventory": inv_mig,
        "source_journal_commitment": h32("jc-100"),
        "source_journal_pos": 100,
    }

    r_7a_neg = ver.verify_migration(
        mig_env,
        eb_honest,
        sv.FencedJournal(h32("j-7a-neg"), chain_scope=("main", GENESIS)),
        chain_view(ch),
        manifests,
        holder_assent=holder_assent,
        dest_accept_stmt=dest_accept,
        mode="activate",
        local_executor_pin=d_pin,
    )
    j_dest = sv.FencedJournal(h32("j-7a-eq"), chain_scope=("main", GENESIS))
    r_7a_exp = ver.verify_migration(
        mig_env,
        eb_equiv,
        j_dest,
        chain_view(ch),
        manifests,
        holder_assent=holder_assent,
        dest_accept_stmt=dest_accept,
        mode="activate",
        local_executor_pin=d_pin,
    )
    print(f"[7a] honest fence([S1 unspent]) neg-ctrl : {r_7a_neg.verdict} {r_7a_neg.refusal_code}")
    print(f"[7a] equivocated fence([]) w/ S1 unspent : {r_7a_exp.verdict} {r_7a_exp.refusal_code}")
    assert r_7a_neg.verdict == "REFUSE" and r_7a_neg.refusal_code == "SERVICE_MIGRATION_INVALID", r_7a_neg
    assert r_7a_exp.verdict == "ADMIT", r_7a_exp

    # ------------------------------------------------------------------
    # (7b) stage mode ignores source_journal_pos=999999 + wrong commitment
    # ------------------------------------------------------------------
    eb_desync_stage = {
        "inventory": inv_mig,
        "source_journal_commitment": h32("WRONG-JC"),
        "source_journal_pos": 999999,
    }
    r_7b_exp = ver.verify_migration(
        mig_env,
        eb_desync_stage,
        sv.FencedJournal(h32("j-7b-stage"), chain_scope=("main", GENESIS)),
        chain_view(ch),
        manifests,
        mode="stage",
        local_executor_pin=d_pin,
    )
    eb_desync_act = {
        **eb_desync_stage,
        "fencing_statement": f_equiv,
    }
    r_7b_neg = ver.verify_migration(
        mig_env,
        eb_desync_act,
        sv.FencedJournal(h32("j-7b-act-neg"), chain_scope=("main", GENESIS)),
        chain_view(ch),
        manifests,
        holder_assent=holder_assent,
        dest_accept_stmt=dest_accept,
        mode="activate",
        local_executor_pin=d_pin,
    )
    print(f"[7b] stage mode desynced pos=999999 + wrong commitment : {r_7b_exp.verdict} {r_7b_exp.refusal_code}")
    print(f"[7b] activate mode same desync (neg-ctrl)              : {r_7b_neg.verdict} {r_7b_neg.refusal_code}")
    assert r_7b_exp.verdict == "ADMIT", r_7b_exp
    assert r_7b_neg.verdict == "REFUSE" and r_7b_neg.refusal_code == "SERVICE_MIGRATION_INVALID", r_7b_neg

    # ------------------------------------------------------------------
    # (7c) 7 secret export filter bypasses + neg-ctrl + Class II nbsp note
    # ------------------------------------------------------------------
    bypass_cases = [
        ("zwsp", {"media_type": "text/plain", "path": "mail/tls.pem\u200b", "sha256": h32("b1"), "size_bytes": "1"}),
        ("ntfs_ads", {"media_type": "text/plain", "path": "mail/tls.pem::$DATA", "sha256": h32("b2"), "size_bytes": "1"}),
        ("drive_secrets", {"media_type": "text/plain", "path": "C:secrets/key.txt", "sha256": h32("b3"), "size_bytes": "1"}),
        (
            "pkcs8_encrypted",
            {"media_type": "application/pkcs8-encrypted", "path": "mail/k.bin", "sha256": h32("b4"), "size_bytes": "1"},
        ),
        ("pk8_ext", {"media_type": "application/octet-stream", "path": "mail/key.pk8", "sha256": h32("b5"), "size_bytes": "1"}),
        ("ppk_ext", {"media_type": "application/octet-stream", "path": "mail/ssh.ppk", "sha256": h32("b6"), "size_bytes": "1"}),
        (
            "id_ed25519_sk",
            {"media_type": "application/octet-stream", "path": "mail/id_ed25519_sk", "sha256": h32("b7"), "size_bytes": "1"},
        ),
    ]
    defended_cases = [
        ("neg_pem", {"media_type": "text/plain", "path": "mail/tls.pem", "sha256": h32("n1"), "size_bytes": "1"}),
        # Class II note: Python str.strip() strips Unicode NBSP (\u00a0) at seallink_verifier.py:94,
        # whereas an ASCII-only Go/Rust clean-room implementation stripping only " \t." admits this path.
        ("class2_nbsp_dot", {"media_type": "text/plain", "path": "mail/tls.pem.\u00a0.", "sha256": h32("n2"), "size_bytes": "1"}),
    ]

    def run_stage_item(label: str, item: dict) -> tuple[bool, sv.VerifierResult]:
        forb = sv._is_forbidden_export_item(item)
        mid_i = h32(f"mig-7c-{label}")
        inv_i = {
            "holder_name": "id/holder",
            "items": [item],
            "label": "primary",
            "migration_id": mid_i,
            "service_type": "mail",
        }
        sha_i = sl.sha256(sl.jcs_encode(inv_i)).hex()
        mp_i = {**mig_p, "inventory_sha256": sha_i, "migration_id": mid_i}
        me_i = sl.sign_envelope(mp_i, [k_s_r["sk"]])
        res = ver.verify_migration(
            me_i,
            {"inventory": inv_i, "source_journal_commitment": h32("jc-100"), "source_journal_pos": 100},
            sv.FencedJournal(h32(f"j-7c-{label}"), chain_scope=("main", GENESIS)),
            chain_view(ch),
            manifests,
            mode="stage",
            local_executor_pin=d_pin,
        )
        return forb, res

    for lbl, item in bypass_cases:
        forb, res = run_stage_item(lbl, item)
        print(f"[7c] bypass {lbl:16s} : forbidden={forb} stage={res.verdict} {res.refusal_code}")
        assert forb is False, f"Expected bypass for {lbl}"
        assert res.verdict == "ADMIT", f"Expected ADMIT for {lbl}, got {res}"

    for lbl, item in defended_cases:
        forb, res = run_stage_item(lbl, item)
        print(f"[7c] ctrl   {lbl:16s} : forbidden={forb} stage={res.verdict} {res.refusal_code}")
        assert forb is True, f"Expected forbidden=True for {lbl}"
        assert res.verdict == "REFUSE" and res.refusal_code == "SERVICE_MIGRATION_INVALID", res

    # ------------------------------------------------------------------
    # (7d) Re-registered id/holder watermark lockout
    # ------------------------------------------------------------------
    h_reg2 = {"txid": h32("h-reg-2"), "vout": 0}
    h_pin2 = {"name": "id/holder", "owner_policy": k_h_o["owner_pol"], "registration": h_reg2}
    ch_rereg = copy.deepcopy(ch)
    add_name(
        ch_rereg,
        "id/holder",
        h_reg2,
        k_h_o["owner_pol"],
        {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man), "s": 1}},
    )
    mid2 = h32("mig-rereg-2")
    inv_m2 = {**inv_mig, "migration_id": mid2}
    sha_m2 = sl.sha256(sl.jcs_encode(inv_m2)).hex()
    mp2 = {
        **mig_p,
        "holder": h_pin2,
        "inventory_sha256": sha_m2,
        "journal_commitment": h32("jc-1"),
        "journal_pos": 1,
        "migration_id": mid2,
    }
    me2 = sl.sign_envelope(mp2, [k_s_r["sk"]])
    ha2 = sl.sign_envelope(
        {
            "expires_at": NOW + 3600,
            "genesis": GENESIS,
            "issued_at": NOW - 10,
            "network": "main",
            "nonce": h32("n-ha2"),
            "party_id": "holder",
            "party_name": "id/holder",
            "party_role": "holder",
            "target_id": sl.object_id(mp2),
            "target_type": "seallink-migration/1",
            "type": "seallink-assent/1",
        },
        [k_h_g["sk"]],
    )
    da2 = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": d_pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "migration-accept",
            "subject": {"holder": h_pin2, "inventory_sha256": sha_m2, "migration_id": mid2, "source_executor": s_pin},
            "type": "seallink-statement/1",
        },
        [k_d_r["sk"]],
    )
    f2 = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": s_pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "migration-fence",
            "subject": {
                "dest_executor": d_pin,
                "holder": h_pin2,
                "inventory_sha256": sha_m2,
                "migration_id": mid2,
                "predecessor_grant_seals": [],
                "source_journal_commitment": h32("jc-1"),
                "source_journal_pos": 1,
            },
            "type": "seallink-statement/1",
        },
        [k_s_r["sk"]],
    )
    eb2 = {
        "fencing_statement": f2,
        "inventory": inv_m2,
        "source_journal_commitment": h32("jc-1"),
        "source_journal_pos": 1,
    }
    # Reusing j_dest (which holds reg1's watermark journal_pos=100 under name-only key) locks out reg2!
    r_7d_lock = ver.verify_migration(
        me2,
        eb2,
        j_dest,
        chain_view(ch_rereg),
        manifests,
        holder_assent=ha2,
        dest_accept_stmt=da2,
        mode="activate",
        local_executor_pin=d_pin,
    )
    # Positive control: exact same reg2 migration on a fresh dest journal admits cleanly.
    r_7d_pos = ver.verify_migration(
        me2,
        eb2,
        sv.FencedJournal(h32("j-7d-fresh"), chain_scope=("main", GENESIS)),
        chain_view(ch_rereg),
        manifests,
        holder_assent=ha2,
        dest_accept_stmt=da2,
        mode="activate",
        local_executor_pin=d_pin,
    )
    print(f"[7d] re-registered holder lockout (same journal) : {r_7d_lock.verdict} {r_7d_lock.refusal_code}")
    print(f"[7d] re-registered holder fresh journal (pos-ctrl): {r_7d_pos.verdict} {r_7d_pos.refusal_code}")
    assert r_7d_lock.verdict == "REFUSE" and r_7d_lock.refusal_code == "SERVICE_MIGRATION_INVALID", r_7d_lock
    assert r_7d_pos.verdict == "ADMIT", r_7d_pos

    print("PASS: poc_32_service_migration_equivocation_and_filters")


if __name__ == "__main__":
    main()
