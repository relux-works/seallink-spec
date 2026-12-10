"""PoC X2-04 (c): the only D25-FIX-08 / H01 vector `d25-fix08-h01-r85-per-parent-cap-budget-widening-refuse`
declares `delegate.pools = []`, so it refuses GRANT_CHILD_WIDER at R8.5 (i) ("a matching pool entry exists") before
the new per-parent-capability rule (ii) is evaluated: with check_whole_parent_budget_r85 reverted to the verbatim
draft.24 function (max() across capabilities) the vector still passes. Rebuilt with the one field the rule needs (pools = [K: 1000] = 2 rows x 500), the vector discriminates:
reference GRANT_CHILD_WIDER, R8.5 reverted to draft.24 (max()-across-caps) passes R8.5 (first refusal is a later,
unrelated fixture check).
Usage: python poc_r85_h01_vector_nonisolating.py [checkout]
"""
import copy, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X
import x2neutralize as N

VID = "d25-fix08-h01-r85-per-parent-cap-budget-widening-refuse"
PATCH = None  # set in main(): verbatim draft.24 check_whole_parent_budget_r85 (reverts exactly D25-FIX-08 / H01)


def build(pool_max):
    """Verbatim tools/build_draft25_suite.py:759-797 with delegate.pools = [] replaced by [K: pool_max] when given."""
    import build_draft24_suite as bd24
    bss, sv, sl, rm = X.mods()
    fx = rm._delegation_fx()
    T = "mailbox:id/alice:work"
    K = lambda m: {"kind": "seallink/count", "max": str(m), "resource": T, "unit": "count", "window": "term"}
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{"action": "mail/read", "quotas": [K(1000)], "target": T}, {"action": "mail/send", "quotas": [K(1)], "target": T}]
    gp["delegate"]["groups"][0]["template"]["capabilities"] = [{"action": "mail/send", "quotas": [K(500)], "target": T}]
    gp["delegate"]["pools"] = [] if pool_max is None else [K(pool_max)]
    p_env = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    p_id = sl.object_id(gp)
    gc = copy.deepcopy(fx["bundle"]["grants"][1]["payload"])
    gc["parent"]["grant_id"] = p_id
    gc["capabilities"] = [{"action": "mail/send", "quotas": [K(500)], "target": T}]
    c_env = sl.sign_envelope(gc, [fx["_del_k"]["sk"]])
    c_id = sl.object_id(gc)
    p_itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    c_itx = fx["invocation"]["payload"]["proof_path"][1]["issuance_txid"]
    fx["chain"]["txs"][p_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, bd24._issuance_digest(p_env)).hex()
    fx["chain"]["txs"][c_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, bd24._issuance_digest(c_env)).hex()
    fx["bundle"]["grants"] = [p_env, c_env]
    raw = b"hello world"
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["action"] = "mail/send"
    ip["arguments"] = {"body_sha256": sl.sha256(raw).hex(), "size_bytes": str(len(raw)), "subject": "Hi", "to": "bob@example.org"}
    ip["proof_path"] = [{"grant_id": p_id, "issuance_txid": p_itx}, {"grant_id": c_id, "issuance_txid": c_itx}]
    import x2build as B
    return B.mk_case(f"x2-04-h01-pool-{pool_max}", "invocation", {"bundle": fx["bundle"], "chain": fx["chain"], "executor_cfg": fx["executor_cfg"],
                     "invocation": sl.sign_envelope(ip, [fx["_keys"]["agent_req"]["sk"]]), "journal": {"journal_id": rm._h32(f"x2-04-j{pool_max}")}, "raw_body_hex": raw.hex()},
                     "REFUSE", "GRANT_CHILD_WIDER")


def main():
    global PATCH
    PATCH = [N.d24_r85_revert_patch(X.CK)]
    X.mods()
    pub = X.case(VID)
    print("published vector delegate.pools =", json.dumps(pub["inputs"]["bundle"]["grants"][0]["payload"]["delegate"]["pools"]))
    rebuilt_pub = build(None)
    print(f"(0) rebuilt published shape (pools=[]) -> reference {X.run(rebuilt_pub)} (published expects {pub['expected_verdict']} {pub['expected_refusal']}: {X.run(pub)})")
    c500 = build(1000)
    r500 = X.run(c500)
    print(f"(1) same fixture with pools=[K:1000] -> reference {r500}")
    # neutralized reference (per-capability narrowing block deleted)
    n_pub, fl_pub, _ = N.flips(X.CK, PATCH, ids=[VID])
    tmp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_x2_04_cases.json")
    root, _ = N.make_root(X.CK, PATCH)
    try:
        json.dump([rebuilt_pub, c500], open(tmp, "w"))
        code = ("import json,sys;sys.path.insert(0,sys.argv[1]+'/tools');import os;os.chdir(sys.argv[1]);import build_security_suite as b;"
                "print(json.dumps([list(b.execute_security_case(c)) for c in json.load(open(sys.argv[2]))]))")
        out = subprocess.run([sys.executable, "-P", "-s", "-c", code, root, tmp], capture_output=True, text=True, timeout=600)
        got = json.loads(out.stdout.strip().splitlines()[-1])
    finally:
        import shutil
        shutil.rmtree(root, ignore_errors=True)
        os.remove(tmp)
    print(f"(2) R8.5 reverted to draft.24: published vector flips={len(fl_pub)} (still passes); rebuilt pools=[] -> {got[0]}; pools=[K:1000] -> {got[1]}")
    ok = (not fl_pub) and r500 == ("REFUSE", "GRANT_CHILD_WIDER") and got[1] != ["REFUSE", "GRANT_CHILD_WIDER"] and got[0] == ["REFUSE", "GRANT_CHILD_WIDER"]
    X.result(ok, "H01 vector refuses for the empty pool (R8.5 (i)), not for per-capability narrowing; with pools=[K:1000] only the fixed reference refuses")


X.main_guard(main)
