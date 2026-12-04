#!/usr/bin/env python3
"""PoC GRANTS-01: a `single_use` ROOT grant that carries `delegate` yields TWO admitted, executed effects across a 1-block reorg
when it is exercised through two depth-2 children.

Why: the D20-FIX-13 Step 5.6 guard (SPEC-06 §4 Step 5.6: "if ANY grant in proof_path using revocation.kind = single_use already has an
unsettled reservation under a different invocation_id, refuse INVOKE_REPLAY") is implemented in the reference by matching the
*reservation's* `grant_id` (= leaf) and `single_use` flag (= leaf's revocation kind) only, and the Phase-2 settlement records
`single_use_consumed` / `closes_grant_id` for the LEAF only.  So a single_use root reached via a revocable child is never marked
in-flight nor consumed in the journal; after a reorg replaces T_use(I1) by T_use(I2) the chain says "consumed by I2" and I2 is admitted.

Control: the very same single_use root invoked DIRECTLY (proof_path of length 1) is protected in both phases (INVOKE_REPLAY).

Offline, read-only; drives tools/seallink_verifier.py (Tier1Verifier) + tools/seallink_ref.py.
"""
import argparse, copy, os, sys


def find_repo():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    sys.exit("repo root not found (use --repo)")


REPO = find_repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label):
    return sl.sha256(f"poc-su-root:{label}".encode()).hex()


def kp(label):
    sk = sl.deterministic_privkey("poc-su-root:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def spk(pol):
    return sl.compile_script_policy(pol)[0].hex()


org_owner, org_grant = kp("owner"), kp("grant")
root_iss_seal, root_grantee_seal = kp("root-seal-issuer"), kp("root-seal-grantee")
del_key, child_seal_key, row_k, st_a, w1 = kp("del"), kp("child-seal"), kp("row"), kp("station-a"), kp("worker1")
owner_pol = {"kind": "key", "pk": org_owner["c"]}
root_seal_pol = {"keys": {"grantee": root_grantee_seal["c"], "issuer": root_iss_seal["c"]}, "kind": "branch", "template": "single_use_1_of_2"}
T = "station:id/station-a:tools"


def q(m):
    return {"kind": "seallink/count", "max": m, "resource": T, "unit": "calls", "window": "term"}


recent, root_seal_tx, rows_tx = h32("recent"), h32("root-seal-tx"), h32("rows-tx")
iss_pin = {"name": "id/org", "owner_policy": owner_pol, "registration": {"txid": h32("org-reg"), "vout": 0},
           "role_policy": {"m": 1, "pks": [org_grant["x"]]}}
root = {
    "capabilities": [{"action": "agent/tool", "quotas": [q("8")], "target": T}],
    "delegate": {"child_seal_key": child_seal_key["c"], "key": del_key["x"], "pools": [q("4")],
                 "groups": [{"ranges": [{"count": 2, "first": 0, "script_policy": {"kind": "key", "pk": row_k["c"]}, "txid": rows_tx}],
                             "template": {"capabilities": [{"action": "agent/tool", "quotas": [q("2")], "target": T}],
                                          "executor": {"key": st_a["x"], "name": "id/station-a"}, "notary_mode": "none",
                                          "recipient_rule": {"key": w1["x"], "mode": "exact_key"}}}]},
    "executor": {"key": st_a["x"], "name": "id/station-a"}, "genesis": GEN, "issuer": iss_pin, "network": "main",
    "not_after_height": 760000, "not_before_height": 750000, "recent_block": recent,
    "recipient": {"key": w1["x"], "mode": "key"},
    "revocation": {"construction": "W", "kind": "single_use", "mode": "seal",
                   "seal": {"script_policy": root_seal_pol, "txid": root_seal_tx, "vout": 0}},
    "type": "seallink-grant/1"}
root_env = sl.sign_envelope(root, [org_grant["sk"]])
root_id = sl.object_id(root)


def iss_op(env):
    p = env["payload"]
    return sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GEN, "grant_content_addr": sl.content_addr(env),
                                                       "grant_id": sl.object_id(p), "type": "seallink-issuance/1"}).hex()).hex()


def child(ordinal, label):
    seal_tx = h32(label + "-seal-tx")
    p = {"capabilities": [{"action": "agent/tool", "quotas": [q("2")], "target": T}],
         "executor": {"key": st_a["x"], "name": "id/station-a"}, "genesis": GEN, "network": "main",
         "not_after_height": 755000, "not_before_height": 750100, "parent": {"grant_id": root_id, "ordinal": ordinal},
         "recent_block": recent, "recipient": {"key": w1["x"], "mode": "key"},
         "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                        "seal": {"script_policy": {"kind": "key", "pk": child_seal_key["c"]}, "txid": seal_tx, "vout": 0}},
         "type": "seallink-grant/1"}
    return sl.sign_envelope(p, [del_key["sk"]]), seal_tx


c1_env, c1_seal_tx = child(1, "c1")
c2_env, c2_seal_tx = child(2, "c2")
c1_id, c2_id = sl.object_id(c1_env["payload"]), sl.object_id(c2_env["payload"])
root_iss_txid, c1_iss_txid, c2_iss_txid = h32("root-iss"), h32("c1-iss"), h32("c2-iss")


def inv(path, nonce, iat=1795220000):
    p = {"action": "agent/tool", "arguments": {"input_sha256": h32("args"), "max_output_bytes": "1024", "tool_name": "pytest"},
         "executor": {"key": st_a["x"], "name": "id/station-a"}, "exp": 1795221000, "genesis": GEN, "iat": iat, "network": "main",
         "nonce": h32(nonce), "proof_path": path, "target": T, "type": "seallink-invocation/1"}
    return sl.sign_envelope(p, [w1["sk"]])


PP_ROOT = {"grant_id": root_id, "issuance_txid": root_iss_txid}
tip = h32("tip-750110")


def chain(use_txid, inv_env):
    """Active chain whose tip block (750110) confirms T_use spending the ROOT single_use seal via branch 0 + 0x11(content_addr(inv_env))."""
    ch = {"network": "main", "genesis": GEN, "tip_height": 750110, "tip_hash": tip, "tip_header_time": 1795220040,
          "tip_median_time_past": 1795220040, "tip_first_sight": 1795220045, "now": 1795220050, "clock_watermark": 1795219000,
          "best_header_height": 750110, "in_ibd": False, "txindex": True, "node_reachable": True,
          "observation_bracket": {"consistent": True, "start": {"height": 750110, "hash": tip}, "end": {"height": 750110, "hash": tip}},
          "comparison_peers": [{"id": "observer-1", "healthy": True, "height": 750110, "hash_at_tip": tip}],
          "blocks": {recent: 750000},
          "names": {"id/org": sv.make_name_history("id/org", {"txid": h32("org-reg"), "vout": 0}, owner_pol, {"link": {"grant": org_grant["x"]}},
                                                   first_height=748000, update_height=749000)},
          "txs": {
              rows_tx: {"confirmed_height": 749990, "outputs": {
                  "0": {"script_pubkey_hex": spk({"kind": "key", "pk": row_k["c"]}), "spent_by_txid": c1_iss_txid},
                  "1": {"script_pubkey_hex": spk({"kind": "key", "pk": row_k["c"]}), "spent_by_txid": c2_iss_txid}}},
              root_seal_tx: {"confirmed_height": 750002, "inputs": [sv.make_segwit_input(h32("org-fund"), 0)],
                             "outputs": {"0": {"script_pubkey_hex": spk(root_seal_pol), "spent_by_txid": use_txid},
                                         "1": {"script_pubkey_hex": spk(owner_pol)}}},
              root_iss_txid: {"confirmed_height": 750005, "inputs": [sv.make_segwit_input(root_seal_tx, 1, witness_extra=[owner_pol["pk"]])],
                              "opreturn_hex": iss_op(root_env), "outputs": {}},
              c1_seal_tx: {"confirmed_height": 750101, "inputs": [sv.make_segwit_input(h32("c1-fund"), 0)],
                           "outputs": {"0": {"script_pubkey_hex": spk({"kind": "key", "pk": child_seal_key["c"]})},
                                       "1": {"script_pubkey_hex": spk(owner_pol)}}},
              c1_iss_txid: {"confirmed_height": 750102, "inputs": [sv.make_segwit_input(rows_tx, 0, witness_extra=[row_k["c"]]),
                                                                   sv.make_segwit_input(c1_seal_tx, 1, witness_extra=[owner_pol["pk"]])],
                            "opreturn_hex": iss_op(c1_env), "outputs": {}},
              c2_seal_tx: {"confirmed_height": 750101, "inputs": [sv.make_segwit_input(h32("c2-fund"), 0)],
                           "outputs": {"0": {"script_pubkey_hex": spk({"kind": "key", "pk": child_seal_key["c"]})},
                                       "1": {"script_pubkey_hex": spk(owner_pol)}}},
              c2_iss_txid: {"confirmed_height": 750102, "inputs": [sv.make_segwit_input(rows_tx, 1, witness_extra=[row_k["c"]]),
                                                                   sv.make_segwit_input(c2_seal_tx, 1, witness_extra=[owner_pol["pk"]])],
                            "opreturn_hex": iss_op(c2_env), "outputs": {}},
              use_txid: {"confirmed_height": 750110, "inputs": [sv.make_single_use_spend_input(root["revocation"]["seal"], branch=0)],
                         "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv_env), 0x00).hex(), "outputs": {}},
          }}
    rm.normalize_chain_fixture(ch, wire_context={"grants": [root_env, c1_env, c2_env]}, upgrade_witness_w=True, strip_bare_opreturn=True)
    return sv.ChainView(ch)


cfg = {"name": "id/station-a", "key": st_a["x"], "actions": ["agent/tool"],
       "station_slot_bindings": {T: [{"name": "id/org", "owner_policy": owner_pol, "registration": {"txid": h32("org-reg"), "vout": 0}}]}}
bundle = {"grants": [root_env, c1_env, c2_env]}
res_obj = {"exit_code": 0, "output_bytes": "10", "output_sha256": h32("out"), "tool_name": "pytest"}


def receipt(inv_env, gid, row_ord):
    st = [{"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": T, "settled": "1", "unit": "calls", "window": "term"}]
    if row_ord is not None:
        st.append({"account": "row", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": T, "row_ordinal": row_ord,
                   "settled": "1", "unit": "calls", "window": "term"})
    p = {"action": "agent/tool", "executor_name": "id/station-a", "genesis": GEN, "grant_id": gid,
         "invocation_id": sl.object_id(inv_env["payload"]), "network": "main", "outcome": "executed", "recorded_at": 1795220050,
         "result_sha256": sl.content_addr(res_obj), "settlements": st, "tip_hash": tip, "tip_height": 750110, "type": "seallink-receipt/1"}
    return sl.sign_envelope(p, [st_a["sk"]])


def scenario(label, I1, I2, gid1, gid2, ord1, ord2):
    use1, use2 = h32(label + "-use-1"), h32(label + "-use-2")
    v = sv.Tier1Verifier()
    j = sv.FencedJournal.from_dict({"journal_id": h32(label + "-journal")})
    chA, chB = chain(use1, I1), chain(use2, I2)   # chB = chain A after a 1-block reorg that replaced T_use(I1) by T_use(I2)
    r1 = v.admit_and_reserve(I1, bundle, chA, j, cfg, use_txid=use1)
    body = r1.journal_writes[-1]["entry"]["body"] if r1.journal_writes else {}
    print(f"  [{label}] I1 on chain A           : {r1.verdict} {r1.refusal_code} outcome={r1.outcome} "
          f"reservation.grant_id={'root' if body.get('grant_id') == root_id else 'child'} reservation.single_use={body.get('single_use')}")
    # (a) reorg while I1 is still unsettled (crash/slow effect window)
    ja = copy.deepcopy(j)
    r2a = v.admit_and_reserve(I2, bundle, chB, ja, cfg, use_txid=use2)
    print(f"  [{label}] (a) I2 after reorg, I1 UNSETTLED: {r2a.verdict} {r2a.refusal_code}")
    # (b) I1 executed + settled, then reorg, then I2
    p2 = v.commit_result(receipt(I1, gid1, ord1), j, cfg, invocation_id=sl.object_id(I1["payload"]), grant_id=gid1)
    sb = p2.journal_writes[0]["entry"]["body"] if p2.journal_writes else {}
    closes = sb.get("closes_grant_id")
    print(f"  [{label}] commit I1                : {p2.verdict} outcome={p2.outcome} single_use_consumed={sb.get('single_use_consumed')} "
          f"closes_grant_id={'root' if closes == root_id else ('child' if closes else None)}")
    r2b = v.verify_invocation(I2, bundle, chB, j, cfg, use_txid=use2, receipt_env_for_cache=receipt(I2, gid2, ord2))
    print(f"  [{label}] (b) I2 after reorg, I1 SETTLED  : {r2b.verdict} {r2b.refusal_code} outcome={r2b.outcome}; "
          f"executed receipts in journal = {sum(1 for r in j.receipts.values() if r['payload']['outcome'] == 'executed')}")
    return r1, r2a, r2b


print("SPEC-06 §4 Step 5.6 (prose):")
spec = open(os.path.join(REPO, "spec/SPEC-06-grants-and-delegation.md"), encoding="utf-8").read().splitlines()
for i, ln in enumerate(spec, 1):
    if "if ANY grant in `proof_path` using `revocation.kind = \"single_use\"`" in ln:
        s = ln.index("if ANY grant")
        print(f"  SPEC-06:{i}: ...{ln[s:s + 230]}...")
src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
for i, ln in enumerate(src, 1):
    if 'u_rec.get("single_use") is True and u_rec.get("grant_id") in ppath_gids' in ln \
            or 'if leaf_gp["revocation"].get("kind") == "single_use":' in ln or 'set_body["closes_grant_id"] = grant_id' in ln:
        print(f"  seallink_verifier.py:{i}: {ln.strip()}")

print("\nDEPTH-2: single_use root exercised through child #1 (I1) and child #2 (I2):")
I1 = inv([PP_ROOT, {"grant_id": c1_id, "issuance_txid": c1_iss_txid}], "n1")
I2 = inv([PP_ROOT, {"grant_id": c2_id, "issuance_txid": c2_iss_txid}], "n2", iat=1795220010)
d_r1, d_r2a, d_r2b = scenario("depth2", I1, I2, c1_id, c2_id, 1, 2)

print("\nCONTROL: the SAME single_use root invoked directly (proof_path = [root]):")
J1 = inv([PP_ROOT], "d1")
J2 = inv([PP_ROOT], "d2", iat=1795220010)
c_r1, c_r2a, c_r2b = scenario("direct", J1, J2, root_id, root_id, None, None)

ok = (d_r1.verdict == "ADMIT" and d_r2a.verdict == "ADMIT" and d_r2b.verdict == "ADMIT" and d_r2b.outcome == "executed"
      and c_r1.verdict == "ADMIT" and c_r2a.refusal_code == "INVOKE_REPLAY" and c_r2b.refusal_code == "INVOKE_REPLAY")
if ok:
    print("\nCONFIRMED: a single_use root grant with delegate is admitted and executed TWICE (I1 via child 1, I2 via child 2) across a "
          "1-block reorg, both while I1 is unsettled and after it settled, because the D20-FIX-13 guard and the SINGLE_USE_CONSUMED "
          "closure only track the leaf; the same grant invoked directly is refused INVOKE_REPLAY.")
    sys.exit(0)
print("\nNOT REPRODUCED: verdicts differ from the expected pattern (see above).")
sys.exit(1)
