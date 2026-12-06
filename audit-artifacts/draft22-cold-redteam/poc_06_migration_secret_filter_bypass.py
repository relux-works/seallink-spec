#!/usr/bin/env python3
"""
PoC 06 — Class I (HIGH): Service Migration Secret-Exclusion Filter Bypass (F-06 / H5-05)
         + Class II (MEDIUM): Undocumented RFC 2045 MIME Parameter Stripping (D-04)

Spec Citation:
  - spec/SPEC-07-services-and-portability.md:30 (SL-SERV-002):
      "every item MUST NOT carry a forbidden media type ... OR a path whose basename is
       `.env` / `.env.*` or matches forbidden credential filenames (`wallet.dat`, `id_rsa`,
       `id_ed25519`, `id_ecdsa`) or private-key extensions (`.pem`, `.key`, `.p12`, `.pfx`,
       `.jks`, `.kdbx`, `.age`, `.asc`, `.gpg`, `.p8`, `.der`, `.keystore`, `.mnemonic`,
       `.seed`) -> `SERVICE_MIGRATION_INVALID`"
Code Citation:
  - tools/seallink_verifier.py:74-109 (`_is_forbidden_export_item`) checks ONLY `.env`/`.env.*`
    and `_FORBIDDEN_EXPORT_EXTENSIONS`, COMPLETELY OMITTING `wallet.dat`, `id_rsa`,
    `id_ed25519`, and `id_ecdsa`!

Exploit (Class I):
  - An export bundle containing ALL FOUR explicitly forbidden credential files
    (`mail/wallet.dat`, `ssh/id_rsa`, `ssh/id_ed25519`, `ssh/id_ecdsa`) with
    `media_type = "application/octet-stream"` is **ADMITTED** by unmodified
    `Tier1Verifier.verify_migration` (both `stage` and `activate`, with strict Draft 2020-12
    JSON Schema validation enabled)!

Negative Control (Class I):
  - An export bundle containing `mail/priv.pem` is properly REFUSED with
    `SERVICE_MIGRATION_INVALID`.

Class II Demonstration (D-04):
  - `SPEC-07 §2.1:30` specifies only *"lowercased before comparison"* for `media_type`
    (omitting RFC 2045 parameter stripping). A spec-literal Go/Rust clean-room filter comparing
    `media_type.lower() in FORBIDDEN_MEDIA_TYPES` ADMITS `"application/x-pem-file; charset=utf-8"`,
    whereas Python `seallink_verifier.py:76` strips `"; ..."` via `.split(";", 1)[0].strip().lower()`
    and REFUSES `SERVICE_MIGRATION_INVALID`!
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc06:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc06:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    tip_h = 750000
    now = 1770000000
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=genesis,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )

    k_src_o, k_src_r = _kp("src-o"), _kp("src-r")
    k_dst_o, k_dst_r = _kp("dst-o"), _kp("dst-r")
    k_h_o, k_h_g = _kp("h-o"), _kp("h-g")

    s_reg = {"txid": _h32("s-reg"), "vout": 0}
    d_reg = {"txid": _h32("d-reg"), "vout": 0}
    h_reg = {"txid": _h32("h-reg"), "vout": 0}
    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": s_reg}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": d_reg}
    h_pin = {"name": "id/holder", "owner_policy": k_h_o["owner_pol"], "registration": h_reg}

    s_man = {
        "network": "main",
        "owner": "id/src",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://src.example.com/sl",
            "receipt_key": k_src_r["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": _h32("stls"),
        },
        "type": "seallink-manifest/1",
    }
    d_man = {
        "network": "main",
        "owner": "id/dst",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://dst.example.com/sl",
            "receipt_key": k_dst_r["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": _h32("dtls"),
        },
        "type": "seallink-manifest/1",
    }
    h_man = {
        "network": "main",
        "owner": "id/holder",
        "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}],
        "seq": 1,
        "type": "seallink-manifest/1",
    }

    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}

    def _mk_name(name: str, reg: dict[str, Any], opol: dict[str, Any], val: dict[str, Any]) -> dict[str, Any]:
        rec = sv.make_name_history(name, reg, opol, val, first_height=tip_h - 2000, update_height=tip_h - 1000)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        return rec

    chain = sv.ChainView({
        "network": "main",
        "genesis": genesis,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {
            "id/src": _mk_name("id/src", s_reg, k_src_o["owner_pol"], {"m": {"h": sl.content_addr(s_man), "s": 1}}),
            "id/dst": _mk_name("id/dst", d_reg, k_dst_o["owner_pol"], {"m": {"h": sl.content_addr(d_man), "s": 1}}),
            "id/holder": _mk_name("id/holder", h_reg, k_h_o["owner_pol"], {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man), "s": 1}}),
        },
        "txs": {},
    })

    def _run_migration(label: str, items: list[dict[str, Any]], mode: str = "activate") -> sv.VerifierResult:
        mid = _h32(f"mig-{label}")
        inv = {
            "holder_name": "id/holder",
            "items": items,
            "label": "inbox",
            "migration_id": mid,
            "service_type": "mail",
        }
        inv_sha = sl.sha256(sl.jcs_encode(inv)).hex()
        mig_p = {
            "dest_executor": dst_pin,
            "genesis": genesis,
            "holder": h_pin,
            "inventory_sha256": inv_sha,
            "issued_at": now - 60,
            "journal_commitment": _h32(f"jc-{label}"),
            "journal_pos": 1,
            "label": "inbox",
            "migration_id": mid,
            "network": "main",
            "outstanding_exposure": [],
            "service_type": "mail",
            "source_executor": src_pin,
            "type": "seallink-migration/1",
        }
        mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
        f_stmt = sl.sign_envelope({
            "genesis": genesis,
            "issuer": src_pin,
            "network": "main",
            "not_after": now + 3600,
            "not_before": now - 60,
            "seq": 1,
            "statement_kind": "migration-fence",
            "subject": {
                "dest_executor": dst_pin,
                "holder": h_pin,
                "inventory_sha256": inv_sha,
                "migration_id": mid,
                "predecessor_grant_seals": [],
                "source_journal_commitment": mig_p["journal_commitment"],
                "source_journal_pos": 1,
            },
            "type": "seallink-statement/1",
        }, [k_src_r["sk"]])
        d_stmt = sl.sign_envelope({
            "genesis": genesis,
            "issuer": dst_pin,
            "network": "main",
            "not_after": now + 3600,
            "not_before": now - 60,
            "seq": 1,
            "statement_kind": "migration-accept",
            "subject": {
                "holder": h_pin,
                "inventory_sha256": inv_sha,
                "migration_id": mid,
                "source_executor": src_pin,
            },
            "type": "seallink-statement/1",
        }, [k_dst_r["sk"]])
        h_assent = sl.sign_envelope({
            "expires_at": now + 3600,
            "genesis": genesis,
            "issued_at": now - 60,
            "network": "main",
            "nonce": _h32(f"ha-{label}"),
            "party_id": "holder",
            "party_name": "id/holder",
            "party_role": "holder",
            "target_id": sl.object_id(mig_p),
            "target_type": "seallink-migration/1",
            "type": "seallink-assent/1",
        }, [k_h_g["sk"]])
        eb = {
            "dest_accept_stmt": d_stmt,
            "fencing_statement": f_stmt,
            "holder_assent": h_assent,
            "inventory": inv,
            "source_journal_commitment": mig_p["journal_commitment"],
            "source_journal_pos": 1,
        }
        j = sv.FencedJournal(_h32(f"j-{label}"), chain_scope=("main", genesis))
        return v.verify_migration(
            mig_env,
            eb,
            j,
            chain,
            {"id/src": s_man, "id/dst": d_man, "id/holder": h_man},
            mode=mode,
            local_executor_pin=dst_pin,
        )

    # POSITIVE CLASS I EXPLOIT:
    # All 4 explicitly forbidden filenames from SPEC-07 §2.1:30 bypass _is_forbidden_export_item!
    forbidden_secret_items = [
        {"media_type": "application/octet-stream", "path": "backup/wallet.dat", "sha256": _h32("f1"), "size_bytes": "4096"},
        {"media_type": "application/octet-stream", "path": "ssh/id_rsa", "sha256": _h32("f2"), "size_bytes": "1679"},
        {"media_type": "application/octet-stream", "path": "ssh/id_ed25519", "sha256": _h32("f3"), "size_bytes": "411"},
        {"media_type": "application/octet-stream", "path": "ssh/id_ecdsa", "sha256": _h32("f4"), "size_bytes": "512"},
    ]
    res_exp_stage = _run_migration("exp-stage", forbidden_secret_items, mode="stage")
    res_exp_act = _run_migration("exp-act", forbidden_secret_items, mode="activate")
    assert res_exp_stage.verdict == "ADMIT" and res_exp_act.verdict == "ADMIT", (
        f"Expected forbidden filenames to ADMIT on vulnerable draft.22, got stage={res_exp_stage}, act={res_exp_act}"
    )

    # NEGATIVE CONTROL (Class I): .pem extension is properly refused
    ctrl_pem_item = [{"media_type": "application/octet-stream", "path": "keys/priv.pem", "sha256": _h32("fpem"), "size_bytes": "1200"}]
    res_ctrl_pem = _run_migration("ctrl-pem", ctrl_pem_item, mode="activate")
    assert res_ctrl_pem.verdict == "REFUSE" and res_ctrl_pem.refusal_code == "SERVICE_MIGRATION_INVALID", (
        f"Expected .pem negative control REFUSE/SERVICE_MIGRATION_INVALID, got {res_ctrl_pem}"
    )

    # CLASS II DEMONSTRATION (D-04):
    # SPEC-07 §2.1:30 says ONLY "lowercased before comparison" (no RFC 2045 '; param' stripping).
    param_mime_item = [{"media_type": "application/x-pem-file; charset=utf-8", "path": "data/blob.bin", "sha256": _h32("fmime"), "size_bytes": "512"}]
    spec_literal_forbidden = param_mime_item[0]["media_type"].lower() in sv._FORBIDDEN_EXPORT_MEDIA_TYPES
    assert spec_literal_forbidden is False, "Spec-literal lowercasing misses '; charset=utf-8' parameter"
    res_py_mime = _run_migration("py-mime", param_mime_item, mode="activate")
    assert res_py_mime.verdict == "REFUSE" and res_py_mime.refusal_code == "SERVICE_MIGRATION_INVALID", (
        f"Expected Python reference to strip MIME params and refuse, got {res_py_mime}"
    )

    print("[PASS] PoC 06 (F-06 / H5-05 + Class II D-04): CONFIRMED Class I exploit & Class II divergence!")
    print("       Class I: verify_migration ADMITTED wallet.dat, id_rsa, id_ed25519, id_ecdsa (stage & activate)")
    print(f"       Exploit: stage={res_exp_stage.verdict}, activate={res_exp_act.verdict} | Control (.pem): {res_ctrl_pem.verdict}/{res_ctrl_pem.refusal_code}")
    print(f"       Class II (D-04): 'application/x-pem-file; charset=utf-8' -> spec-literal ADMITS (forbidden={spec_literal_forbidden}) vs Python {res_py_mime.verdict}/{res_py_mime.refusal_code}")


if __name__ == "__main__":
    main()
