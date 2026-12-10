"""PoC X2-03: D25-FIX-08 / H01 R8.5 "per-parent-capability" conservation sums ceilings across parent capabilities that
declare the SAME quota 4-tuple, although at run time all capabilities of one grant debit ONE shared `own` account per
4-tuple (SPEC-06:69 account key has no capability index). A delegating root whose two capabilities each cap key K at 2
(effective root budget for K = 2) may delegate pool K = 4 to two rows (2 + 2): R8.5 passes under both the reference
and the text formula of SPEC-06 §3 (ii), so `direct + delegated_rows <= root_cap` (SPEC-06:69) is violated 2x.
Usage: python poc_r85_shared_quota_key_amplification.py [checkout]
"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X
import x2build as B

T = "mailbox:id/alice:work"


def K(m):
    return {"kind": "seallink/count", "max": str(m), "resource": T, "unit": "count", "window": "term"}


def text_formula_ok(delegate, pcaps):
    """Literal SPEC-06 §3 R8.5 (i)+(ii) with the obvious assignment (group g -> the parent cap it narrows)."""
    pools = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in delegate["pools"]}
    need = {}
    for g in delegate["groups"]:
        rows = sum(r["count"] for r in g["ranges"])
        for cap in g["template"]["capabilities"]:
            for q in cap.get("quotas", []):
                k = (q["kind"], q["resource"], q["unit"], q["window"])
                need[k] = need.get(k, 0) + rows * int(q["max"])
    if any(k not in pools or v > pools[k] for k, v in need.items()):
        return False
    # (ii) assignment g0->P0, g1->P1: per-pcap sum <= pcap max, pool_max(q) <= sum over matched pcaps carrying q
    for gi, g in enumerate(delegate["groups"]):
        rows = sum(r["count"] for r in g["ranges"])
        for cap in g["template"]["capabilities"]:
            for q in cap["quotas"]:
                if rows * int(q["max"]) > int(next(pq["max"] for pq in pcaps[gi]["quotas"] if pq["kind"] == q["kind"] and pq["resource"] == q["resource"] and pq["unit"] == q["unit"] and pq["window"] == q["window"])):
                    return False
    for k, pv in pools.items():
        tot = sum(int(pq["max"]) for pc in pcaps for pq in pc["quotas"] if (pq["kind"], pq["resource"], pq["unit"], pq["window"]) == k)
        if pv > tot:
            return False
    return True


def main():
    bss, sv, sl, rm = X.mods()
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)", 80))
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "so `direct + delegated_rows <= root_cap` holds", 40))
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "the child grant's `own` account keyed by `(account=\"own\", grant_id=child_grant_id, quota_kind, resource, unit, window, bucket_id)`", 40))
    P = [{"action": "mail/read", "quotas": [K(2)], "target": T, "where": {"folder": {"eq": "Work"}}},
         {"action": "mail/read", "quotas": [K(2)], "target": T, "where": {"folder": {"eq": "Inbox"}}}]
    # (1) runtime: the two capabilities share ONE own account for K -> root budget for K is 2, not 4
    fx = rm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = copy.deepcopy(P)
    rm._reanchor_grant(fx, gp)
    base = fx["invocation"]["payload"]
    steps = []
    for i, (fold, wv, wr) in enumerate([("Work", "ADMIT", None), ("Work", "ADMIT", None), ("Inbox", "REFUSE", "QUOTA_EXCEEDED")]):
        inv = sl.sign_envelope({**base, "arguments": {"folder": fold, "message_id": f"m{i}"}, "nonce": rm._h32(f"x2-03-n{i}")}, [fx["_keys"]["agent_req"]["sk"]])
        st = {"actual_message_meta": {"folder": fold}, "bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "executor_cfg": fx["executor_cfg"], "invocation": inv, "kind": "invocation", "label": f"{fold}-{i}", "want_verdict": wv}
        if wr:
            st["want_refusal"] = wr
        steps.append(st)
    r1 = X.run(B.mk_case("x2-03-shared-own-account", "multi_step_journal", {"journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": rm._h32("x2-03-j")}, "steps": steps}))
    print(f"(1) root caps P0(Work, K max 2) + P1(Inbox, K max 2): Work, Work ADMIT, then Inbox REFUSE QUOTA_EXCEEDED -> {r1} (shared own account: root budget for K = 2)")
    # (2) delegation: two groups (1 row each) narrowing P0 and P1 with K max 2, pool K = 4
    d = copy.deepcopy(rm._delegation_fx()["bundle"]["grants"][0]["payload"]["delegate"])
    g0 = d["groups"][0]
    g0["ranges"][0]["count"] = 1
    g1 = copy.deepcopy(g0)
    g1["ranges"][0]["first"] = 1
    g0["template"]["capabilities"] = [copy.deepcopy(P[0])]
    g1["template"]["capabilities"] = [copy.deepcopy(P[1])]
    d["groups"] = [g0, g1]
    d["pools"] = [K(4)]
    ref = sl.check_whole_parent_budget_r85(d, parent_capabilities=P)
    txt = text_formula_ok(d, P)
    d5 = copy.deepcopy(d)
    d5["pools"] = [K(5)]
    ref5 = sl.check_whole_parent_budget_r85(d5, parent_capabilities=P)
    import subprocess
    d24src = subprocess.run(["git", "-C", X.CK, "show", "v1.0.0-draft.24:tools/seallink_ref.py"], capture_output=True, text=True, check=True).stdout
    i = d24src.index("def check_whole_parent_budget_r85(")
    ns = {"Any": object, "MAX_UINT64": 2**64 - 1}
    exec(d24src[i:d24src.index("\ndef ", i + 10)], ns)
    d24 = ns["check_whole_parent_budget_r85"](copy.deepcopy(d), parent_capabilities=copy.deepcopy(P))
    print(f"(2) R8.5 pool K=4 over rows 2+2: reference -> {ref}; literal SPEC-06 §3 formula -> {txt}; control pool K=5 -> {ref5[0]}")
    print(f"    draft.24 check_whole_parent_budget_r85 (root_cap = max over caps sharing K = 2) on the same delegate -> {d24[0]}  => regression introduced by D25-FIX-08 / H01")
    print("    run-time consequence (SPEC-06:69): root direct own ceiling = max(0, 2 - 4) = 0; row 0 + row 1 each debit their own row account up to 2 -> delegated total 4 = 2x the root budget for K")
    ok = r1 == ("ADMIT", None) and ref[0] is True and txt is True and ref5[0] is False and d24[0] is False
    X.result(ok, "R8.5 admits a delegated pool (4) twice the root's shared-account budget (2) for one quota key (reference and text formula; draft.24 refused it)")


X.main_guard(main)
