#!/usr/bin/env python3
"""C-06 PoC (lead request on D24-FIX-04): which check refuses `d24-fix04-mode4-ho-keyholder-replay-refuse`, the
missing negative-vector shapes for each raw L1_zombie binding, and the raw-vs-structured asymmetry.

Part A  trace the refusing line of the canonical replay vector (structured, cp_next = honest successor L1 seq 1,
        fraud.log_id = L0): it is the generic `_auth_cp` log_id test, not any D24-FIX-04 binding.
Part B  vector-shaped log_fraud cases (canonical case dict, normalized like the suite) on a handover-terminal log A
        whose handover output is spent by a 0x14 tx Z, driven through the intact reference and through scratch
        copies with ONE / BOTH bindings deleted (seallink_verifier.py :12978 prev_log_outpoint, :12979 seq,
        :12975 role):
          B1 F-01 replay: raw cp_next = A's own terminal checkpoint bytes (attacker needs only the handover key)
          B2 genuine A-signed object, prev_log_outpoint=(T_term,1), seq == terminal seq   (kills the :12979 deletion)
          B3 genuine A-signed object, seq = terminal+1, prev_log_outpoint != (T_term,1)  (kills the :12978 deletion)
          B4 genuine A-signed object, seq = terminal+1, correct outpoint, payload role 'release' (kills :12975)
Part C  the SAME on-chain evidence as B2 presented STRUCTURED convicts A (4a) while raw refuses: SPEC-05:225 lists
        the seq/outpoint bindings only for the raw representation; :227 (structured) lists only log_id equality.
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c24lib as L  # noqa: E402

sl, rm, sv = L.sl, L.rm, L.sv
SCR = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/mutants_m4"
B78 = '                            or np_r["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": exp_vout_r}\n'
B79 = '                            or np_r["seq"] <= pp_c["seq"]\n'
B75 = '                            or np_r["role"] != pp_c["role"]\n'
VARIANTS = {"intact": [], "del-12978": [B78], "del-12979": [B79], "del-12978+12979": [B78, B79], "del-12975": [B75]}

CHILD = r'''
import copy, json, os, sys
mdir, repo, cases_path = sys.argv[1], sys.argv[2], sys.argv[3]
os.environ["SEALLINK_ROOT"] = repo
sys.path.insert(0, os.path.join(mdir, "tools")); os.chdir(repo)
import build_security_suite as bss, build_refusal_matrix, speclint  # noqa
import seallink_verifier as sv
assert sv.__file__.startswith(mdir)
out = {}
for c in json.load(open(cases_path)):
    try:
        out[c["id"]] = list(bss.execute_security_case(copy.deepcopy(c)))
    except Exception as e:
        out[c["id"]] = ["EXC", type(e).__name__]
print(json.dumps(out))
'''


def part_a() -> str:
    case = L.load_case("d24-fix04-mode4-ho-keyholder-replay-refuse")
    vf = os.path.abspath("tools/seallink_verifier.py")
    last = {"ln": None}

    def tr(frame, event, arg):
        if frame.f_code.co_filename != vf:
            return None
        if event == "return" and frame.f_code.co_name in ("_auth_cp", "verify_log_fraud"):
            if isinstance(arg, tuple) and len(arg) == 2 and arg[1] is not None and last["ln"] is None and frame.f_code.co_name == "_auth_cp":
                last["ln"] = (frame.f_code.co_name, frame.f_lineno, arg[1])
        return tr
    sys.settrace(tr)
    res = L.run(case)
    sys.settrace(None)
    f = case["inputs"]["fraud"]
    return (f"canonical replay vector -> {res}; refused inside {last['ln'][0]} at seallink_verifier.py:{last['ln'][1]} ({last['ln'][2]}); "
            f"cp_next.log_id={f['cp_next']['payload']['log_id'][:8]} != fraud.log_id={f['log_id'][:8]} (structured, honest successor)")


def build_cases() -> list[dict]:
    lin = L.build_lineage("c24-m4b", [3], last_handover=True)
    ch0 = lin["chain"]
    ep = lin["epochs"][0]
    a_term, t_term = ep["cps"][2], ep["txs"][2]
    p_t = a_term["payload"]
    sk = lin["iss_role"]["sk"]
    cases = []

    def zombie_case(cid: str, cp_next_env: dict, *, raw: bool, extra_txs: dict | None = None) -> dict:
        ch = copy.deepcopy(ch0)
        z = L._h32(f"{cid}-Z")
        commit = sl.sha256(sl.jcs_encode(cp_next_env)).hex() if raw else sl.content_addr(cp_next_env)
        assert commit == sl.content_addr(cp_next_env)
        ch["txs"][t_term]["outputs"]["1"]["spent_by_txid"] = z
        h_z = lin["next_h"] + 3
        bh = L._h32(f"{cid}-blk")
        ch["blocks"][bh] = h_z
        ch["txs"][z] = {"block_hash": bh, "confirmed_height": h_z,
                        "inputs": [rm.make_policy_input(t_term, 1, lin["seal_pol"])],
                        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, commit).hex(), "value_sat": 0},
                                    "1": {"script_pubkey_hex": lin["seal_spk"], "value_sat": 9000}}}
        fraud = {"cp_next_txid": z, "cp_prev": a_term, "cp_prev_txid": t_term, "fraud_mode": "invalid_checkpoint_chain",
                 "genesis": L.GENESIS_MAIN, "genesis_seal_outpoint": ep["gen_op"], "log_id": ep["log_id"],
                 "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
        if raw:
            fraud["cp_next_raw_hex"] = sl.jcs_encode(cp_next_env).hex()
        else:
            fraud["cp_next"] = cp_next_env
        inp = {"chain": ch, "expect_zero_closures": False, "fraud": fraud,
               "journal": {"journal_id": sl.sha256(cid.encode()).hex()}}
        return L.mk_case(cid, "log_fraud", inp, admit=True)

    def signed(mut: dict) -> dict:
        p = copy.deepcopy(p_t)
        p.pop("handover_next_policy", None)
        p.pop("handover_next_vout", None)
        p.update({"terminal": False, "next_log_policy": lin["seal_pol"], "next_log_vout": 1,
                  "prev_checkpoint_id": sl.checkpoint_state_id(p_t),
                  "prev_log_outpoint": {"txid": t_term, "vout": 1}})
        p.update(mut)
        return sl.sign_envelope(p, [sk])

    cases.append(zombie_case("B1-raw-replay-own-terminal", a_term, raw=True))
    cases.append(zombie_case("B2-raw-genuine-seq-eq-terminal", signed({"seq": p_t["seq"]}), raw=True))
    cases.append(zombie_case("B3-raw-genuine-wrong-prev-op", signed({"seq": p_t["seq"] + 1, "prev_log_outpoint": {"txid": ep["txs"][1], "vout": 1}}), raw=True))
    cases.append(zombie_case("B4-raw-genuine-foreign-role", signed({"seq": p_t["seq"] + 1, "role": "release"}), raw=True))
    cases.append(zombie_case("B5-raw-genuine-true-zombie", signed({"seq": p_t["seq"] + 1}), raw=True))
    cases.append(zombie_case("C2-structured-genuine-seq-eq-terminal", signed({"seq": p_t["seq"]}), raw=False))
    cases.append(zombie_case("C5-structured-genuine-true-zombie", signed({"seq": p_t["seq"] + 1}), raw=False))
    return cases


def main() -> int:
    print("Part A:", part_a())
    cases = build_cases()
    os.makedirs(SCR, exist_ok=True)
    cpath = os.path.join(SCR, "cases.json")
    json.dump(cases, open(cpath, "w"))
    open(os.path.join(SCR, "child.py"), "w").write(CHILD)
    table: dict[str, dict] = {}
    for vname, dels in VARIANTS.items():
        mdir = os.path.join(SCR, vname)
        shutil.rmtree(mdir, ignore_errors=True)
        shutil.copytree(os.path.join(L.REPO, "tools"), os.path.join(mdir, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
        for sub in ("registry", "schemas"):
            shutil.copytree(os.path.join(L.REPO, sub), os.path.join(mdir, sub))
        vf = os.path.join(mdir, "tools", "seallink_verifier.py")
        src = open(vf).read()
        for d in dels:
            assert src.count(d) == 1, d
            src = src.replace(d, "")
        open(vf, "w").write(src)
        r = subprocess.run([sys.executable, "-P", "-s", os.path.join(SCR, "child.py"), mdir, L.REPO, cpath], capture_output=True, text=True)
        table[vname] = json.loads(r.stdout.strip().splitlines()[-1])
    ids = [c["id"] for c in cases]
    print(f"{'case':42s} " + " ".join(f"{v:>18s}" for v in VARIANTS))
    for cid in ids:
        print(f"{cid:42s} " + " ".join(f"{(table[v][cid][0] + ':' + str(table[v][cid][1] or '-'))[:18]:>18s}" for v in VARIANTS))
    t = table
    conv = ["ADMIT", None]
    cfi = ["REFUSE", "CHAIN_FRAME_INVALID"]
    ok = (
        t["intact"]["B1-raw-replay-own-terminal"] == cfi and t["del-12978+12979"]["B1-raw-replay-own-terminal"] == conv
        and t["del-12978"]["B1-raw-replay-own-terminal"] == cfi and t["del-12979"]["B1-raw-replay-own-terminal"] == cfi
        and t["intact"]["B2-raw-genuine-seq-eq-terminal"] == cfi and t["del-12979"]["B2-raw-genuine-seq-eq-terminal"] == conv
        and t["intact"]["B3-raw-genuine-wrong-prev-op"] == cfi and t["del-12978"]["B3-raw-genuine-wrong-prev-op"] == conv
        and t["intact"]["B4-raw-genuine-foreign-role"] == cfi and t["del-12975"]["B4-raw-genuine-foreign-role"] == conv
        and t["intact"]["B5-raw-genuine-true-zombie"] == conv
        and t["intact"]["C2-structured-genuine-seq-eq-terminal"] == conv
    )
    if ok:
        print("RESULT: CONFIRMED  each raw L1_zombie binding is decisive only on a vector shape absent from the suite (B1 replay kills only the double deletion); "
              "structured representation convicts the B2 evidence that raw refuses")
        return 0
    print("RESULT: NOT-CONFIRMED  outcomes differ from the hypothesis")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED  error {type(e).__name__}: {e}")
        sys.exit(2)
