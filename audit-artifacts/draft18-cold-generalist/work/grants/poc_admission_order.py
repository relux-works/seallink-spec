#!/usr/bin/env python3
"""PoC: SPEC-06 §4 / §5 deterministic refusal order vs the reference verifier (two-defect inputs).

CONFORMANCE.md §2.1 requires "the exact first refusal code prescribed by ... SPEC-06 §4"; SL-ARCH-010 says a
prose/reference disagreement is a release defect.  Three independent divergences, each with ONE input carrying
two defects, are driven through the real reference verifier:

 (a) SPEC-06 §4 Step 2a (`iat <= now < exp` -> INVOKE_TIME_INVALID) and 2b (executor pin -> GRANT_EXECUTOR_MISMATCH)
     precede Step 3a / 4b (`(network, genesis)` -> CHAIN_MISMATCH); vectors/RUNNERS.md §4 repeats
     "1 Wire -> 2a [iat, exp) -> 2b Executor -> 3 Bundle wire & (network, genesis)".  The reference checks the
     invocation's network/genesis BEFORE 2a.  Input: invocation with network "regtest" AND an expired window.
 (b) SPEC-06 §4 Step 3a: "verifying `proof_path[0]` carries `issuer` (`GRANT_NOT_DELEGABLE`) **before** `proof_path`
     lookup (`WIRE_MEMBER`)".  The reference looks up root AND leaf first.  Input: proof_path[0] = a present child
     grant (no issuer), proof_path[1] = absent grant.
 (c) SPEC-06 §5.1 session check order: "... `_check_journal`, single-use `nonce` (`INVOKE_REPLAY` ...), wall-clock
     window ... (`SESSION_INVALID`)".  The reference checks the window (and executor, grant wire) before the nonce.
     Input: second `op=open` reusing an already-journaled nonce AND an expired window.
 (d) SPEC-07 §2.2 step 4: "`dest_executor` MUST check `local_executor_pin` **FIRST** (...), verify `network`/`genesis`,
     `check_chain_observation`, `_check_journal` ..." (RUNNERS §4 repeats the order).  The reference checks
     network/genesis, chain observation and journal BEFORE the pin.  Input: published ADMIT vector
     d18-dec6-migration-label-matched-admit with a foreign local pin AND (stale tip | unreadable witness).

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_admission_order.py
"""
from __future__ import annotations

import copy
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_draft10_suite as bd10  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

s06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text().splitlines()
runners = (ROOT / "vectors/RUNNERS.md").read_text()
step2a = next(l for l in s06 if l.strip().startswith("- 2a."))
step3a = next(l for l in s06 if l.strip().startswith("- 3a."))
sess = next(l for l in s06 if "**Check order & replay:**" in l)
print("[spec] " + step2a.strip())
print("[spec] " + step3a.strip()[:330])
print("[spec] " + sess.strip()[:330])
print("[runners] verify_invocation order mentions '`2a` `[iat, exp)` -> `2b` Executor -> `3` Bundle wire & `(network, genesis)`':",
      "`2a` `[iat, exp)` -> `2b` Executor -> `3` Bundle wire & `(network, genesis)`" in runners)


def inv_case(fx, inv, bundle=None):
    return bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": {
        "invocation": inv, "bundle": bundle or fx["bundle"], "chain": fx["chain"], "journal": fx["journal"],
        "executor_cfg": fx["executor_cfg"], "actual_message_meta": fx.get("actual_message_meta")}})


results = {}
# ---------------------------------------------------------------- (a)
fx = rm._base_invocation_fixture()
sk = fx["_keys"]["agent_req"]["sk"]
p_exp = copy.deepcopy(fx["invocation"]["payload"]); p_exp["iat"], p_exp["exp"] = 1795219000, 1795219300
p_net = copy.deepcopy(fx["invocation"]["payload"]); p_net["network"] = "regtest"
p_both = copy.deepcopy(p_exp); p_both["network"] = "regtest"
p_both2 = copy.deepcopy(fx["invocation"]["payload"]); p_both2["network"] = "regtest"; p_both2["executor"] = {"key": fx["_keys"]["agent_req"]["xonly"], "name": "id/other-host"}
ra = {k: inv_case(fx, sl.sign_envelope(p, [sk])) for k, p in
      (("expired only", p_exp), ("wrong network only", p_net), ("wrong network + expired", p_both), ("wrong network + wrong executor", p_both2))}
for k, r in ra.items():
    print(f"(a) {k:32s} -> {r}")
results["a"] = ra["wrong network + expired"] == ("REFUSE", "CHAIN_MISMATCH") and ra["expired only"] == ("REFUSE", "INVOKE_TIME_INVALID") \
    and ra["wrong network + wrong executor"] == ("REFUSE", "CHAIN_MISMATCH")
print(f"    spec-prescribed first code for 'wrong network + expired' = INVOKE_TIME_INVALID (Step 2a); "
      f"'wrong network + wrong executor' = GRANT_EXECUTOR_MISMATCH (Step 2b) -> divergence={results['a']}")

# ---------------------------------------------------------------- (b)
fd = rm._delegation_fx()
parent_env, child_env = fd["bundle"]["grants"]
cid = sl.object_id(child_env["payload"])
pb = copy.deepcopy(fd["invocation"]["payload"]); pb["proof_path"] = [{"grant_id": cid}, {"grant_id": "22" * 32}]
bb = copy.deepcopy(fd["bundle"]); bb["grants"] = [child_env]
rb_two = inv_case(fd, sl.sign_envelope(pb, [fd["_keys"]["agent_req"]["sk"]]), bb)
pb1 = copy.deepcopy(fd["invocation"]["payload"]); pb1["proof_path"] = [{"grant_id": cid}]
rb_one = inv_case(fd, sl.sign_envelope(pb1, [fd["_keys"]["agent_req"]["sk"]]), bb)
print(f"(b) proof_path=[child(no issuer)]                -> {rb_one}")
print(f"(b) proof_path=[child(no issuer), <absent grant>] -> {rb_two}   (spec: GRANT_NOT_DELEGABLE before lookup)")
results["b"] = rb_one == ("REFUSE", "GRANT_NOT_DELEGABLE") and rb_two == ("REFUSE", "WIRE_MEMBER")

# ---------------------------------------------------------------- (c)
fs = rm._base_invocation_fixture()
gps = copy.deepcopy(fs["bundle"]["grants"][0]["payload"])
gps["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Invoices"]}},
                        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]}]
g_env, gid = bd10._reanchor(fs, gps)
itx = fs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
now = fs["chain"]["now"]
so_p = {"executor": gps["executor"], "exp": now + 600, "genesis": rm.GENESIS_MAIN, "iat": now - 10, "network": "main",
        "nonce": rm._h32("poc-order-sess-nonce"), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "quotas": gps["capabilities"][0]["quotas"], "slot_binding": "slot-poc", "type": "seallink-session-open/1"}
so1 = sl.sign_envelope(so_p, [fs["_keys"]["agent_req"]["sk"]])
so2_p = dict(so_p, slot_binding="slot-poc-2", iat=now - 900, exp=now - 300)   # same nonce, expired window
so2 = sl.sign_envelope(so2_p, [fs["_keys"]["agent_req"]["sk"]])
so3_p = dict(so_p, slot_binding="slot-poc-3")                                 # same nonce, valid window
so3 = sl.sign_envelope(so3_p, [fs["_keys"]["agent_req"]["sk"]])
v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
ch = sv.ChainView(fs["chain"])
j = sv.FencedJournal(rm._h32("poc-order-sess-j"), chain_scope=("main", rm.GENESIS_MAIN))
r1 = v.verify_session_open(so1, fs["bundle"], ch, j, fs["executor_cfg"], bearer_token=rm._h32("poc-order-tok"))
r3 = v.verify_session_open(so3, fs["bundle"], ch, j, fs["executor_cfg"])
r2 = v.verify_session_open(so2, fs["bundle"], ch, j, fs["executor_cfg"])
print(f"(c) open #1                                  -> {(r1.verdict, r1.refusal_code)}")
print(f"(c) open reusing nonce (valid window)        -> {(r3.verdict, r3.refusal_code)}")
print(f"(c) open reusing nonce + expired window      -> {(r2.verdict, r2.refusal_code)}   (spec §5.1 order: INVOKE_REPLAY first)")
results["c"] = r1.verdict == "ADMIT" and r3.refusal_code == "INVOKE_REPLAY" and r2.refusal_code == "SESSION_INVALID"

# ---------------------------------------------------------------- (d) migration: local_executor_pin "FIRST"
import json  # noqa: E402
s07 = (ROOT / "spec/SPEC-07-services-and-portability.md").read_text()
print("[spec] SPEC-07 §2.2 step 4 says 'MUST check `local_executor_pin` **FIRST**':", "MUST check `local_executor_pin` **FIRST**" in s07)
print("[runners] verify_migration order 'Wire -> `local_executor_pin` (`GRANT_EXECUTOR_MISMATCH`) -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal`':",
      "Wire -> `local_executor_pin` (`GRANT_EXECUTOR_MISMATCH`) -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal`" in runners)
sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
mc = next(c for c in sec if c["id"] == "d18-dec6-migration-label-matched-admit")
m_base = bss.execute_security_case(copy.deepcopy(mc))
m_pin = copy.deepcopy(mc); m_pin["inputs"]["local_executor_pin"] = dict(m_pin["inputs"]["local_executor_pin"], name="id/other-dest")
m_both = copy.deepcopy(m_pin); chm = m_both["inputs"]["chain"]; chm["tip_header_time"] = chm["now"] - 4000; chm["tip_first_sight"] = chm["now"] - 4000
m_jl = copy.deepcopy(m_pin); m_jl["inputs"]["journal"] = dict(m_jl["inputs"]["journal"], witness_readable=False)
rd = {"base (vector)": m_base, "wrong local pin": bss.execute_security_case(m_pin),
      "wrong local pin + stale tip": bss.execute_security_case(m_both), "wrong local pin + journal lost": bss.execute_security_case(m_jl)}
for k, r in rd.items():
    print(f"(d) migration {k:32s} -> {r}")
results["d"] = rd["base (vector)"] == ("ADMIT", None) and rd["wrong local pin"] == ("REFUSE", "GRANT_EXECUTOR_MISMATCH") \
    and rd["wrong local pin + stale tip"] == ("REFUSE", "CHAIN_TIP_STALE") and rd["wrong local pin + journal lost"] == ("REFUSE", "JOURNAL_LOST")

print(f"\ndivergences reproduced: {results}")
if all(results.values()):
    print("CONFIRMED: for two-defect inputs the reference emits CHAIN_MISMATCH (not INVOKE_TIME_INVALID/GRANT_EXECUTOR_MISMATCH), "
          "WIRE_MEMBER (not GRANT_NOT_DELEGABLE), SESSION_INVALID (not INVOKE_REPLAY) and CHAIN_TIP_STALE/JOURNAL_LOST (not the "
          "'FIRST' GRANT_EXECUTOR_MISMATCH of migration activate), contradicting the normative SPEC-06 §4/§5 and SPEC-07 §2.2 order")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
