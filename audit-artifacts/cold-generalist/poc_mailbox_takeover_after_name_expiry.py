#!/usr/bin/env python3
"""PoC F-06: `mailbox:<owner_name>:<label>` authority is a bare name string -> whoever re-registers an
expired holder name inherits the holder's hosted mailbox.

Cross-layer chain:
  * SPEC-02 §2.1 (SL-LDGR-003): a Namecoin name expires `D = 36000` blocks (~250 days) after its last
    update; anyone may then re-register the same spelling (new `registration` outpoint, new owner).
  * PROFILE-mail-v1 §4 (SL-MAIL-003) + `registry/actions.json` `target_authority = "mailbox_owner"`:
    "The provider MUST verify that the root grant's `issuer.name == <owner_name>`" and that
    `<owner_name>`'s confirmed manifest binds this provider's NamePin. The PROVIDER is pinned by
    `(name, registration, owner_policy)`; the HOLDER is identified by spelling only.
  * SPEC-03 §5 item 2 says the opposite for logins: "existing service accounts MUST retain their original
    (name, registration, owner_policy) binding so a re-registered name string MUST NOT take over an old
    account" -- the grant path (SPEC-06 §4 / PROFILE-mail) has no such rule, and the reference
    `Tier1Verifier._check_target_authority` (tools/seallink_verifier.py:8746) implements exactly the prose.

Scenario at ONE mail host with ONE persistent FencedJournal:
  t1 (tip 750010)  Alice (registration R_alice) delegates mail/read on mailbox:id/alice:work -> ADMIT.
  ...              Alice misses a renewal; id/alice expires at 785000.
  t2 (tip 790010)  Mallory re-registers id/alice (registration R_mallory, her own keys), publishes a
                   manifest that copies the public provider NamePin, issues herself a mail/read grant on the
                   SAME target and invokes it at the SAME host -> ADMIT.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN
TARGET = "mailbox:id/alice:work"


def main() -> int:
    fx = rm._base_invocation_fixture()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                         enforce_schemas=True, require_jsonschema=True)
    journal = sv.FencedJournal.from_dict(fx["journal"])      # the host's single durable journal
    host_cfg = fx["executor_cfg"]

    # ---- t1: the legitimate holder -------------------------------------------------------------
    r1 = v.verify_invocation(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), journal, host_cfg,
                             actual_message_meta=fx["actual_message_meta"])
    alice_reg = fx["_alice_reg"]
    print(f"t1 tip={fx['chain']['tip_height']}  issuer id/alice @ {alice_reg['txid'][:16]}…  target {TARGET}  ->", r1.verdict, r1.refusal_code)

    # ---- t2: id/alice expired and was re-registered by Mallory ------------------------------------
    m_own, m_gr, m_seal, m_rcpt = rm._kp("mallory-own"), rm._kp("mallory-gr"), rm._kp("mallory-seal"), rm._kp("mallory-rcpt")
    m_pol = {"kind": "key", "pk": m_own["comp"]}
    m_reg = {"txid": rm._h32("mallory-rereg-id-alice"), "vout": 0}
    host_pin = host_cfg["pin"]
    m_man = {
        "network": "main", "owner": "id/alice", "seq": 1, "type": "seallink-manifest/1",
        "providers": [{"label": "work", "provider": host_pin, "service_type": "mail"}],   # copied from public data
    }
    ch = copy.deepcopy(fx["chain"])
    rm.sync_chain_tip(ch, 790010, rm._h32("tip-790010"))
    old_lineage = ch["names"].pop("id/alice")
    last_h = old_lineage["updates"][-1]["confirmed_height"]
    expiry_h = last_h + 36000
    ch.setdefault("name_registrations", {})["id/alice"] = [old_lineage]          # historical archive only
    ch["names"]["id/alice"] = sv.make_name_history(
        "id/alice", m_reg, m_pol, {"link": {"grant": m_gr["xonly"]}, "m": {"h": sl.content_addr(m_man), "s": 1}},
        first_height=786000, update_height=786100,
    )
    # the host kept renewing its own name
    host_val = {"m": {"h": sl.content_addr(fx["_host_man"]), "s": 1}}
    ch["names"]["id/mail-host-a"] = sv.make_name_history(
        "id/mail-host-a", fx["_host_reg"], fx["_host_owner_pol"], host_val, first_height=748000, update_height=749000,
        extra_updates=[{"txid": rm._h32("host-renewal-786500"), "confirmed_height": 786500, "value": host_val}],
    )
    ch["manifests"][sl.content_addr(m_man)] = m_man

    seal_pol = {"kind": "key", "pk": m_seal["comp"]}
    seal_tx, iss_tx, recent = rm._h32("mallory-seal-tx"), rm._h32("mallory-iss-tx"), rm._h32("recent-blk-789990")
    ch["blocks"][recent] = 789990
    gp = {
        "capabilities": [{"action": "mail/read", "target": TARGET}],
        "executor": {"key": host_cfg["key"], "name": host_cfg["name"]},
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "owner_policy": m_pol, "registration": m_reg, "role_policy": {"m": 1, "pks": [m_gr["xonly"]]}},
        "network": "main", "not_after_height": 800000, "not_before_height": 790000, "recent_block": recent,
        "recipient": {"key": m_rcpt["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                       "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g_env = sl.sign_envelope(gp, [m_gr["sk"]])
    gid = sl.object_id(gp)
    iss_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(g_env), "grant_id": gid, "type": "seallink-issuance/1"}
    ch["txs"][seal_tx] = {"confirmed_height": 789995, "inputs": [sv.make_segwit_input(rm._h32("mallory-fund"), 0)],
                          "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}, "1": {"script_pubkey_hex": rm._spk_hex(m_pol)}}}
    ch["txs"][iss_tx] = {"confirmed_height": 789998, "inputs": [sv.make_segwit_input(seal_tx, 1)],
                         "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex(), 0x00).hex(), "outputs": {}}
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p["nonce"] = rm._h32("mallory-inv-nonce")
    inv_p["proof_path"] = [{"grant_id": gid, "issuance_txid": iss_tx}]
    inv = sl.sign_envelope(inv_p, [m_rcpt["sk"]])
    bundle = {"grants": [g_env], "manifests": {sl.content_addr(m_man): m_man, sl.content_addr(fx["_host_man"]): fx["_host_man"]}}

    r2 = v.verify_invocation(inv, bundle, sv.ChainView(ch), journal, host_cfg, actual_message_meta=fx["actual_message_meta"])
    print(f"   id/alice last updated at {last_h} -> expired at {expiry_h}; re-registered by Mallory at 786000")
    print(f"t2 tip={ch['tip_height']}  issuer id/alice @ {m_reg['txid'][:16]}…  target {TARGET}  ->", r2.verdict, r2.refusal_code)
    print("   same host identity:", host_cfg["name"], "| same journal object:", True,
          "| registrations differ:", alice_reg != m_reg, "| owner policies differ:", fx["_alice_owner_pol"] != m_pol)
    print("   executor_cfg keys available to pin a mailbox holder:", sorted(k for k in host_cfg if "mailbox" in k) or "none")

    ok = r1.verdict == "ADMIT" and r2.verdict == "ADMIT" and alice_reg != m_reg
    print()
    if ok:
        print("The host admits mail/read on Alice's mailbox for a different registration of the same spelling.")
        print("Nothing in PROFILE-mail-v1 / registry/actions.json / the verifier binds the mailbox to the holder's")
        print("(name, registration, owner_policy): a lapsed renewal is a full mailbox takeover (read, list and send).")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
