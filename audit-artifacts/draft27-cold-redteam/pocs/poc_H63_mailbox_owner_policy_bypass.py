#!/usr/bin/env python3
"""PoC for H-63 [Class I — MEDIUM (H-63(i)) + Class II — LOW (H-63(ii))]:
  (i) Class I [MEDIUM]: `_check_target_authority` (`seallink_verifier.py` L19126) checks
      `executor_cfg.mailbox_bindings[target]` via `_same_actor_reg(iss_pin, mb_bind)`, IGNORING
      `mb_bind["owner_policy"]` even when `mailbox_bindings` pins a full `NamePin`!
      Empirically confirmed: `mail/read` ADMITs when `mailbox_bindings` pins old `owner_policy=K_old`
      while the Namecoin name and grant use a rotated/stolen `owner_policy=K_new` (negative control:
      mismatched `registration` refuses `GRANT_TARGET_UNAUTHORIZED`).
  (ii) Class II [LOW]: `verify_release` (L16027) DOES enforce
      `release.target_sha256 == artifact_target_id(release.artifact_identity)` (`WIRE_MEMBER`),
      while `PROFILE-artifact-v1 §2(3)` L31 omits specifying this check.
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h63:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h63-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def main() -> int:
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao_old, ao_new, ag, ex_o, ex_g, ex_k, dv = (kp(s) for s in ("f", "ao1", "ao2", "ag", "exo", "exg", "exk", "dv"))
    ftx = h32("ftx")
    ch = {
        "best_header_height": tip_h,
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): tip_mtp - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "clock_watermark": now - 100,
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "credible_utc_interval": [now - 10, now + 10],
        "genesis": GENESIS, "in_ibd": False, "names": {}, "network": "main", "node_reachable": True,
        "now": now,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": bh(tip_h)}, "end": {"height": tip_h, "hash": bh(tip_h)}},
        "tip_first_sight": tip_t, "tip_hash": bh(tip_h), "tip_header_time": tip_t, "tip_height": tip_h,
        "tip_median_time_past": tip_mtp, "txindex": True,
        "txs": {ftx: {"block_hash": bh(tip_h - 2999), "block_time": tip_mtp - 2999 * 600, "confirmed_height": tip_h - 2999, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
    }

    def w_in(ptx=ftx, pv=0, ki=fk):
        return sv.make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid, h, outs, inputs=None, opr=None):
        o = copy.deepcopy(outs)
        if opr is not None and "0" not in o:
            o["0"] = {"script_pubkey_hex": opr, "value_sat": 0}
        ch["txs"][txid] = {"block_hash": bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h, "inputs": inputs or [w_in()], "outputs": o}

    areg = {"txid": h32("areg"), "vout": 0}
    ereg = {"txid": h32("ereg"), "vout": 0}
    ex_pin = {"name": "d/mailhost", "registration": ereg, "owner_policy": ex_o["owner_pol"]}
    # Alice's name on-chain now has owner_policy = ao_new (e.g. rotated/hijacked key), while
    # mailhost's mailbox_bindings STILL pins full NamePin with owner_policy = ao_old!
    alice_man = {"type": "seallink-manifest/1", "network": "main", "owner": "d/alice", "seq": 1, "providers": [{"label": "primary", "provider": ex_pin, "service_type": "mail"}]}
    rec_a = sv.make_name_history("d/alice", areg, ao_new["owner_pol"], {"link": {"grant": ag["xonly"]}, "m": {"h": sl.content_addr(alice_man), "s": 1}}, first_height=748000, update_height=749000)
    for u in rec_a["updates"]:
        if u.get("confirmed_height") is not None:
            u["block_hash"] = bh(u["confirmed_height"])
            u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"]["d/alice"] = rec_a

    stx, lk = h32("s63"), kp("lk63")
    add_tx(stx, 749400, {"0": {"script_pubkey_hex": ao_new["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}})
    gp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "d/alice", "registration": areg, "owner_policy": ao_new["owner_pol"], "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/mailhost", "key": ex_k["xonly"]},
        "recipient": {"mode": "key", "key": dv["xonly"]},
        "capabilities": [{"action": "mail/read", "target": "mailbox:d/alice:primary", "quotas": [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "reads", "window": "seconds:3600", "max": "5"}]}],
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao_new["owner_pol"]}},
        "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
    }
    g = sl.sign_envelope(gp, [ag["sk"]])
    gid = sl.object_id(gp)
    itx = h32("itx63")
    add_tx(itx, 749600, {}, inputs=[w_in(stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())

    inv = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/mailhost", "key": ex_k["xonly"]}, "action": "mail/read", "target": "mailbox:d/alice:primary",
        "arguments": {"folder": "INBOX", "message_id": "msg-1"},
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "nonce": h32("inv63"), "iat": now - 100, "exp": now + 900,
    }, [dv["sk"]])

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    def mk_j(lbl):
        jid = h32(lbl)
        ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
        j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        ew["commitment"] = j.commitment
        return j

    # POSITIVE EXPLOIT (H-63(i)): mailbox_bindings pins FULL NamePin with owner_policy=ao_old,
    # yet grant & chain use ao_new != ao_old -> _same_actor_reg ignores owner_policy -> ADMIT!
    assert ao_old["owner_pol"] != ao_new["owner_pol"]
    ecfg_old_pol = {
        "name": "d/mailhost", "key": ex_k["xonly"], "pin": ex_pin,
        "mailbox_bindings": {"mailbox:d/alice:primary": {"name": "d/alice", "registration": areg, "owner_policy": ao_old["owner_pol"]}},
    }
    r_pos = v.admit_and_reserve(inv, {"grants": [g], "manifests": {"d/alice": alice_man}}, sv.ChainView(ch), mk_j("j-pos"), ecfg_old_pol, actual_message_meta={"folder": "INBOX", "sender_domain": "a.com", "size_bytes": 100})
    assert r_pos.verdict == "ADMIT", f"Expected ADMIT despite mismatched owner_policy in mailbox_bindings, got {r_pos}"
    print(f"PASS [positive H-63(i)]: mail/read ADMITted despite mailbox_bindings pinning different owner_policy (ao_old != ao_new) -> {r_pos.verdict}")

    # NEGATIVE CONTROL 1 (H-63(i)): Mismatched `registration` in mailbox_bindings IS refused GRANT_TARGET_UNAUTHORIZED!
    ecfg_bad_reg = {
        "name": "d/mailhost", "key": ex_k["xonly"], "pin": ex_pin,
        "mailbox_bindings": {"mailbox:d/alice:primary": {"name": "d/alice", "registration": {"txid": h32("other-reg"), "vout": 0}, "owner_policy": ao_new["owner_pol"]}},
    }
    r_neg = v.admit_and_reserve(inv, {"grants": [g], "manifests": {"d/alice": alice_man}}, sv.ChainView(ch), mk_j("j-neg"), ecfg_bad_reg, actual_message_meta={"folder": "INBOX", "sender_domain": "a.com", "size_bytes": 100})
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "GRANT_TARGET_UNAUTHORIZED", f"Expected GRANT_TARGET_UNAUTHORIZED on bad registration, got {r_neg}"
    print(f"PASS [negative control H-63(i)]: mismatched mailbox_bindings registration properly refused -> {r_neg.verdict} {r_neg.refusal_code}")

    # NEGATIVE CONTROL 2 (H-63(ii) Class II check): verify_release enforces target_sha256 == artifact_target_id(artifact_identity)!
    po, pg, pr = kp("po"), kp("pg"), kp("pr")
    preg = {"txid": h32("preg"), "vout": 0}
    rec_p = sv.make_name_history("d/pub", preg, po["owner_pol"], {"link": {"grant": pg["xonly"], "release": pr["xonly"]}}, first_height=748000, update_height=749000)
    for u in rec_p["updates"]:
        if u.get("confirmed_height") is not None:
            u["block_hash"] = bh(u["confirmed_height"])
            u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"]["d/pub"] = rec_p
    art_id = {"scheme": "sha256", "digest": h32("art")}
    rel_bad = sl.sign_envelope({
        "type": "seallink-release/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "d/pub", "registration": preg, "owner_policy": po["owner_pol"], "role_policy": {"m": 1, "pks": [pr["xonly"]]}},
        "product_id": "app/tool", "version_str": "1.0.0", "release_seq": 1,
        "artifact_identity": art_id, "target_sha256": h32("bogus-tid"),
        "lifecycle": "eternal", "released_at": now - 100,
    }, [pr["sk"]])
    ratx = h32("ratx")
    add_tx(ratx, 749600, {}, opr=sl.encode_opreturn(0x04, sl.content_addr(rel_bad)).hex())
    r_rel = v.verify_release(rel_bad, sv.ChainView(ch), anchor_txid=ratx)
    assert r_rel.verdict == "REFUSE" and r_rel.refusal_code == "WIRE_MEMBER"
    print(f"PASS [negative control H-63(ii)]: verify_release enforces target_sha256 == artifact_target_id(artifact_identity) -> {r_rel.refusal_code} (Class II prose gap in PROFILE-artifact-v1 §2(3))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
