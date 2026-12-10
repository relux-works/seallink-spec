#!/usr/bin/env python3
"""Item 4 finding PoC (draft.25, D25-FIX-04 / FORK #1 / B01): the pre-TEA `predecessor_terminal_denials_root` rule
("strictly REQUIRED iff verifying a pre-TEA non-root ancestor epoch at seq >= 2, forbidden otherwise", SPEC-05:155,
RUNNERS.md:113) is defined on 4 carriers - runner LogCtx, log StateRecordInclusion, profile-artifact
NotarizationTicketEntry and ArtifactTicket.release_predecessor_terminal_denials_root - but only the LogCtx/credential path
is exercised by any vector.
  1. static: schema carriers + prose anchors;
  2. vector scan (all 11 suites): which carriers ever carry the field;
  3. white-box probe: copies tools/ into a temp dir (never edits the checkout), inserts 2 counters at the pre-TEA decision
     points of seallink_verifier.py (_verify_state_record_inclusion_height: need_sri_pred_dr; _verify_log_tracked_item:
     need_ctx_pred_dr, recording the calling verify_* entry point), and runs every security case that carries a
     TrustedEpochAnchor or a state-record inclusion through build_security_suite.execute_security_case.
Usage: python -P -s poc_pretea_ptdr_carriers_d25.py [<checkout>] [<tmp-base>]
RESULT CONFIRMED if the pre-TEA branch is never reached on the StateRecordInclusion path and never from
verify_notary_act / verify_release / verify_artifact_ticket (i.e. those carriers are unpinned)."""
import builtins, collections, json, os, re, shutil, sys, tempfile
ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g")
BASE = sys.argv[2] if len(sys.argv) > 2 else "/tmp/claude-1001/s/813929563205/scratchpad/G"
def main():
    os.chdir(ROOT)
    J = lambda p: json.load(open(p, encoding="utf-8"))
    L = J("schemas/log.schema.json")["$defs"]; A = J("schemas/profile-artifact.schema.json")["$defs"]; RC = J("schemas/runner-contract.schema.json")["$defs"]
    car = {"LogCtx": "predecessor_terminal_denials_root" in RC["LogCtx"]["properties"],
           "StateRecordInclusion": "predecessor_terminal_denials_root" in L["StateRecordInclusion"]["properties"],
           "NotarizationTicketEntry": "predecessor_terminal_denials_root" in A["NotarizationTicketEntry"]["properties"],
           "ArtifactTicket": "release_predecessor_terminal_denials_root" in A["ArtifactTicket"]["properties"]}
    s05 = open("spec/SPEC-05-contracts-and-credentials.md", encoding="utf-8").read().split("\n")
    anchor = [i for i, l in enumerate(s05, 1) if "`LogCtx` / `StateRecordInclusion` / `NotarizationTicketEntry` / `ArtifactTicket.release_predecessor_terminal_denials_root`" in l]
    print(f"1. schema carriers present: {car}; prose SPEC-05:{anchor} names all four carriers")
    # 2. vector scan
    hits = collections.Counter(); TEA_OR_INC = []
    keys = ('"trusted_epoch_anchor"', '"state_record_inclusion"', '"rec_b_inclusion"', '"act_state_inclusion"', '"release_state_inclusion"')
    def walk(o, path):
        if isinstance(o, dict):
            if "predecessor_terminal_denials_root" in o or "release_predecessor_terminal_denials_root" in o:
                c = ("LogCtx" if path.endswith("log_ctx") else "StateRecordInclusion" if re.search(r"(state_record_inclusion|rec_b_inclusion|act_state_inclusion|release_state_inclusion)$", path)
                     else "NotarizationTicketEntry" if re.search(r"notarizations/\d+$", path) else "ArtifactTicket" if path.endswith("/ticket") else None)
                if c: hits[c] += 1
            for k, v in o.items(): walk(v, path + "/" + k)
        elif isinstance(o, list):
            for i, v in enumerate(o): walk(v, f"{path}/{i}")
    for f in sorted(os.listdir("vectors")):
        if not f.endswith(".json"): continue
        if f.startswith("security-conformance-"):
            for i, line in enumerate(open("vectors/" + f, encoding="utf-8"), 1):
                if line.lstrip().startswith('{"'):
                    if "predecessor_terminal_denials_root" in line: walk(json.loads(line.rstrip().rstrip(",")), "")
                    if any(k in line for k in keys): TEA_OR_INC.append((f[21:23], i, line))
        else:
            walk(J("vectors/" + f), "")
    print(f"2. vectors carrying the field, by carrier: { {k: hits.get(k, 0) for k in car} }")
    # 3. probe
    tmp = tempfile.mkdtemp(prefix="g-ptdr-probe-", dir=BASE if os.path.isdir(BASE) else None)
    try:
        shutil.copytree(os.path.join(ROOT, "tools"), os.path.join(tmp, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
        for d in ("registry", "schemas", "conformance", "vectors", "spec", "profiles"):
            os.symlink(os.path.join(ROOT, d), os.path.join(tmp, d))
        vp = os.path.join(tmp, "tools", "seallink_verifier.py"); s = open(vp, encoding="utf-8").read()
        a = '        need_sri_pred_dr = is_pre_tea_sri and isinstance(inc_pred_lid_h, str) and icp_pre.get("seq") != 1\n'
        b = '            need_ctx_pred_dr = is_pre_tea_item and cp_pred_lid_h is not None and cp_p_pre.get("seq") != 1\n'
        assert s.count(a) == 1 and s.count(b) == 1, "probe anchors moved"
        s = s.replace(a, a + '        __import__("builtins").__dict__.setdefault("_G_PROBE", []).append(("StateRecordInclusion", "-", bool(is_pre_tea_sri), bool(need_sri_pred_dr), sri_pred_dr is not None))\n')
        s = s.replace(b, b + '            __import__("builtins").__dict__.setdefault("_G_PROBE", []).append(("LogCtx", __import__("sys")._getframe(1).f_code.co_name, bool(is_pre_tea_item), bool(need_ctx_pred_dr), ctx_pred_dr is not None))\n')
        open(vp, "w", encoding="utf-8").write(s)
        sys.path.insert(0, os.path.join(tmp, "tools")); os.environ["SEALLINK_ROOT"] = ROOT
        import build_security_suite as bss
        agg = collections.Counter(); mism = 0; reach = collections.defaultdict(list)
        for sh, ln, line in TEA_OR_INC:
            c = json.loads(line.rstrip().rstrip(","))
            builtins.__dict__["_G_PROBE"] = []
            v, r = bss.execute_security_case(c)
            mism += not (v == c.get("expected_verdict") and r == c.get("expected_refusal"))
            for x in builtins.__dict__["_G_PROBE"]:
                agg[x] += 1
                if x[2]: reach[(x[0], x[1])].append(f"S{sh[1]}:{ln} {c['id']} -> {v} {r} need={x[3]} present={x[4]}")
        print(f"3. probe: {len(TEA_OR_INC)} cases (TEA or inclusion), reference verdict mismatches vs expected: {mism}")
        for k, n in sorted(agg.items(), key=str): print(f"   (carrier, caller, pre_tea, need, present) {k}: {n}")
        for k, lst in sorted(reach.items()):
            print(f"   pre-TEA branch reached via {k}: {len(lst)}"); [print("      " + x) for x in lst]
        sri_pre = sum(n for k, n in agg.items() if k[0] == "StateRecordInclusion" and k[2])
        callers = {k[1] for k, n in agg.items() if k[0] == "LogCtx" and k[2]}
        unpinned = [cl for cl in ("verify_notary_act", "verify_release", "verify_artifact_ticket") if cl not in callers]
        if sri_pre == 0 and unpinned and mism == 0:
            print(f"RESULT: CONFIRMED D25-FIX-04 pre-TEA predecessor_terminal_denials_root rule is pinned only via LogCtx/{sorted(callers)}: 0 vectors carry the field on StateRecordInclusion/NotarizationTicketEntry/ArtifactTicket, the StateRecordInclusion pre-TEA branch is reached 0 times, and {unpinned} never reach the pre-TEA branch")
            return 0
        print("RESULT: NOT-CONFIRMED pre-TEA branch is exercised on the other carriers"); return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
