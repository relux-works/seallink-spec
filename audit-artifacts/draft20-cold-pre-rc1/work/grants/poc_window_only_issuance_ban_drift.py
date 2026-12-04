#!/usr/bin/env python3
"""PoC GRANTS-02: the D20-DEC-6 `window_only` proof_path ban is specified, implemented and tested three different ways.

 prose  (SPEC-06 §1.4 and §4 Step 10b): only `proof_path[0].issuance_txid` is forbidden, checked at Step 10b (after Steps 6-10a).
 ref    (tools/seallink_verifier.py `_verify_backing_grant_chain`): `issuance_txid` OR `batch_proof` on ANY window_only entry, checked
        BEFORE Step 6 (closures), Step 7 (issuer), 10a (window).
 vectors: no published vector exercises the ban on a window_only ROOT (the only window_only+issuance_txid case is a schema-invalid
        window_only CHILD); the D20-DEC-6 refusal is kept alive only by the Python self_test().

Probes on an otherwise admissible window_only `agent/brief` root grant (executor opts in, require_seal = false):
  V1 batch_proof only                      -> prose: no rule -> ADMIT          ref: WIRE_MEMBER
  V2 issuance_txid + window closed (10a)   -> prose: GRANT_WINDOW_CLOSED       ref: WIRE_MEMBER
  V3 issuance_txid + journaled grant closure (6a) -> prose: GRANT_CLOSED       ref: WIRE_MEMBER
Offline, read-only.
"""
import argparse, json, os, sys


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
    return sl.sha256(f"poc-wo:{label}".encode()).hex()


def kp(label):
    sk = sl.deterministic_privkey("poc-wo:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


org_owner, org_grant, st_a, w1 = kp("owner"), kp("grant"), kp("station-a"), kp("worker")
owner_pol = {"kind": "key", "pk": org_owner["c"]}
T = "station:id/station-a:brief"
recent = h32("recent")
iss_pin = {"name": "id/org", "owner_policy": owner_pol, "registration": {"txid": h32("org-reg"), "vout": 0},
           "role_policy": {"m": 1, "pks": [org_grant["x"]]}}
grant = {"capabilities": [{"action": "agent/brief", "quotas": [{"kind": "seallink/count", "max": "5", "resource": T, "unit": "starts", "window": "term"}],
                           "target": T}],
         "executor": {"key": st_a["x"], "name": "id/station-a"}, "genesis": GEN, "issuer": iss_pin, "network": "main",
         "not_after_height": 750112, "not_before_height": 750100, "recent_block": recent,
         "recipient": {"key": w1["x"], "mode": "key"}, "revocation": {"mode": "window_only"}, "type": "seallink-grant/1"}
g_env = sl.sign_envelope(grant, [org_grant["sk"]])
gid = sl.object_id(grant)
brief = b"Daily summary: 3 invoices approved."


def inv(pe):
    p = {"action": "agent/brief", "arguments": {"brief_sha256": sl.sha256(brief).hex(), "max_duration_sec": "300", "task_id": "task-1"},
         "executor": {"key": st_a["x"], "name": "id/station-a"}, "exp": 1795220300, "genesis": GEN, "iat": 1795220000, "network": "main",
         "nonce": h32("n-" + json.dumps(pe, sort_keys=True)), "proof_path": [pe], "target": T, "type": "seallink-invocation/1"}
    return sl.sign_envelope(p, [w1["sk"]])


def chain(tip_h=750110):
    tip = h32(f"tip-{tip_h}")
    ch = {"network": "main", "genesis": GEN, "tip_height": tip_h, "tip_hash": tip, "tip_header_time": 1795220040,
          "tip_median_time_past": 1795220040, "tip_first_sight": 1795220045, "now": 1795220050, "clock_watermark": 1795219000,
          "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
          "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip}, "end": {"height": tip_h, "hash": tip}},
          "comparison_peers": [{"id": "observer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip}],
          "blocks": {recent: 750000},
          "names": {"id/org": sv.make_name_history("id/org", {"txid": h32("org-reg"), "vout": 0}, owner_pol, {"link": {"grant": org_grant["x"]}},
                                                   first_height=748000, update_height=749000)},
          "txs": {}}
    rm.normalize_chain_fixture(ch, wire_context={"grants": [g_env]}, upgrade_witness_w=True, strip_bare_opreturn=True)
    return sv.ChainView(ch)


cfg = {"name": "id/station-a", "key": st_a["x"], "actions": ["agent/brief"],
       "station_slot_bindings": {T: [{"name": "id/org", "owner_policy": owner_pol, "registration": {"txid": h32("org-reg"), "vout": 0}}]}}


def admit(pe, ch=None, journal=None):
    v = sv.Tier1Verifier(allow_window_only=True)
    j = journal or sv.FencedJournal.from_dict({"journal_id": h32("j-" + json.dumps(pe, sort_keys=True))})
    r = v.admit_and_reserve(inv(pe), {"grants": [g_env]}, ch or chain(), j, cfg, raw_brief_bytes=brief)
    return (r.verdict, r.refusal_code)


spec = open(os.path.join(REPO, "spec/SPEC-06-grants-and-delegation.md"), encoding="utf-8").read().splitlines()
for i, ln in enumerate(spec, 1):
    for needle in ("`proof_path[0].issuance_txid` is **STRICTLY FORBIDDEN** on `window_only` grants", "10b. If `revocation.mode = \"window_only\"`"):
        if needle in ln:
            s = ln.find(needle)
            print(f"SPEC-06:{i}: ...{ln[s:s + 175]}...  [mentions batch_proof: {'batch_proof' in ln}]")
src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
ref_line = next(i for i, ln in enumerate(src, 1) if '"window_only" and ("issuance_txid" in pe_wo or "batch_proof" in pe_wo)' in ln)
step6_line = next(i for i, ln in enumerate(src, 1) if "# Step 6: Durable closure check across grant" in ln)
print(f"seallink_verifier.py:{ref_line}: {src[ref_line - 1].strip()}   (Step 6 starts at :{step6_line})")

base = admit({"grant_id": gid})
v1 = admit({"grant_id": gid, "batch_proof": {"leaf_digest": h32("leaf"), "root": h32("root"), "steps": []}})
v2 = admit({"grant_id": gid, "issuance_txid": h32("itx")}, ch=chain(750112))
v2_alone = admit({"grant_id": gid}, ch=chain(750112))
jc = sv.FencedJournal.from_dict({"journal_id": h32("j-closed")})
jc.bind_chain("main", GEN)
jc.record_closure({"subject_id": gid, "subject_kind": "grant"}, "GRANT_CLOSED", observed_at=1795219990, observed_height=750105)
v3 = admit({"grant_id": gid, "issuance_txid": h32("itx")}, journal=jc)
jc2 = sv.FencedJournal.from_dict({"journal_id": h32("j-closed-2")})
jc2.bind_chain("main", GEN)
jc2.record_closure({"subject_id": gid, "subject_kind": "grant"}, "GRANT_CLOSED", observed_at=1795219990, observed_height=750105)
v3_alone = admit({"grant_id": gid}, journal=jc2)
print(f"\nV0 baseline window_only root, no issuance_txid/batch_proof       -> {base}")
print(f"V1 + batch_proof only                 ref={v1}   prose (only issuance_txid banned) -> ('ADMIT', None)")
print(f"V2 + issuance_txid, tip == not_after  ref={v2}   prose (10a before 10b) -> {v2_alone}")
print(f"V3 + issuance_txid, grant closure     ref={v3}   prose (6a before 10b)  -> {v3_alone}")

print("\nloading vectors/security-conformance.json + refusal-coverage-matrix.json for a census ...")


def walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


census = []
for f in ("security-conformance.json", "refusal-coverage-matrix.json"):
    for c in json.load(open(os.path.join(REPO, "vectors", f)))["cases"]:
        wo_roots = {sl.object_id(o["payload"]) for o in walk(c["inputs"]) if isinstance(o.get("payload"), dict)
                    and o["payload"].get("type") == "seallink-grant/1" and "issuer" in o["payload"]
                    and isinstance(o["payload"].get("revocation"), dict) and o["payload"]["revocation"].get("mode") == "window_only"}
        if not wo_roots:
            continue
        for o in walk(c["inputs"]):
            for pe in (o.get("proof_path") or []) if isinstance(o.get("proof_path"), list) else []:
                if isinstance(pe, dict) and pe.get("grant_id") in wo_roots and ("issuance_txid" in pe or "batch_proof" in pe):
                    census.append(c.get("id") or c.get("code"))
print(f"published cases presenting issuance_txid/batch_proof for a window_only ROOT grant: {len(census)} {census[:5]}")
selftest = [i for i, ln in enumerate(src, 1) if "_wo_pe in (" in ln]
print(f"reference self_test() lines exercising the ban instead: {selftest}")

if base == ("ADMIT", None) and v1 == ("REFUSE", "WIRE_MEMBER") and v2 == ("REFUSE", "WIRE_MEMBER") and v2_alone == ("REFUSE", "GRANT_WINDOW_CLOSED") \
        and v3 == ("REFUSE", "WIRE_MEMBER") and v3_alone == ("REFUSE", "GRANT_CLOSED") and not census:
    print("\nCONFIRMED: the window_only proof_path ban differs between prose (issuance_txid only, Step 10b) and reference (issuance_txid or "
          "batch_proof, before Step 6) - 3/3 probes give a different (verdict, code) - and no published vector pins any of it.")
    sys.exit(0)
print("\nNOT REPRODUCED: see probe results above.")
sys.exit(1)
