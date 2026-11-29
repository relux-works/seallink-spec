#!/usr/bin/env python3
"""PoC (MEDIUM x2): multi-chain isolation is not fail-closed on every entrypoint, and FencedJournal loses its partition.

Normative text under test
  SPEC-02 §1.2(2): "A verifier initialized with or receiving an unregistered <chain-slug>:<net> (such as "nmc:main"
                    without a registered profile) MUST fail closed with CHAIN_MISMATCH".
  SPEC-02 §1.2(3): "every verification session and every object binds strictly to ONE (network, genesis) pair
                    (CHAIN_MISMATCH on mismatch) and FencedJournal state, closures, nonces, and caches MUST be strictly
                    partitioned by (network, genesis)".
  SPEC-06 §6(1):   "journal_id bound strictly to ONE (network, genesis) partition (a journal initialized for one ledger
                    MUST refuse cross-chain reuse with CHAIN_MISMATCH / JOURNAL_LOST)".

Part 1 (tools/seallink_verifier.py): the (binding_profile, network, genesis) guard lives only in
  check_chain_observation (line 1746). Public entrypoints that never call it — evaluate_seal (1918),
  resolve_name (2097), verify_issuer_role_at_height (2554), verify_verdict (8254, anchor path) — ADMIT (a) under a
  verifier pinned to the UNREGISTERED network "nmc:main" and (b) a ChainView whose genesis is a different chain.
  Tier1Verifier.__init__ (1306-1308) accepts the unregistered network silently, and ChainView.name_expiry_blocks
  (1213-1217) silently substitutes Namecoin-mainnet D=36000 for an unknown chain.

Part 2 (FencedJournal): chain_scope is in-memory only. replay_persisted_entries (794-868) — the documented restart
  path — has no chain_scope parameter and the hash chain (journal_commit_init) does not commit to it, so a journal
  written for `main` comes back unbound; the first verifier to touch it (here: one pinned to regtest) re-binds it
  (trust-on-first-use, bind_chain 720-726), inherits main's nonces/closures, and the rightful main verifier is then
  locked out with CHAIN_MISMATCH. Separately, evaluate_seal(journal=...) writes a permanent closure into a journal
  bound to ANOTHER chain because it never calls _check_journal.

All cases are the repository's own conformance vectors executed by the repository's own runner
(tools/build_security_suite.execute_security_case); nothing under audit is patched. Exit 0 == reproduced.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASES = json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]
BY_ID = {c["id"]: c for c in CASES}
G_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
G_OTHER = "ab" * 32
ok = True


def banner(t: str) -> None:
    print("=" * 110)
    print(t)
    print("=" * 110)


def run(case: dict) -> tuple[str, str | None]:
    return bss.execute_security_case(case)


def variants(case_id: str) -> tuple[tuple, tuple, tuple]:
    base = BY_ID[case_id]
    unreg = copy.deepcopy(base)
    unreg["inputs"]["pinned_network"] = "nmc:main"          # verifier pinned to an UNREGISTERED <slug>:<net>
    unreg["inputs"]["chain"]["network"] = "nmc:main"        # ChainView relabelled consistently
    foreign = copy.deepcopy(base)
    foreign["inputs"]["chain"]["genesis"] = G_OTHER          # verifier stays main; ChainView belongs to another chain
    return run(base), run(unreg), run(foreign)


banner("Part 1 — unregistered network / foreign-genesis ChainView per public entrypoint")
rows = [
    ("check_chain_observation  [control]", "bnd-chain-obs-lag-eq-limit-admit", True),
    ("evaluate_seal", "bnd-seal-depth-exact-required-admit", False),
    ("resolve_name", "bnd-name-history-exact-max-steps-admit", False),
    ("verify_issuer_role_at_height", "accept-0x0b-other-role-notary-unaffected", False),
]
print(f"  {'entrypoint':38s} {'baseline':18s} {'pinned=nmc:main (unregistered)':34s} foreign-genesis ChainView")
for label, cid, is_control in rows:
    b, u, f = variants(cid)
    print(f"  {label:38s} {str(b):18s} {str(u):34s} {f}")
    ok &= b == ("ADMIT", None)
    if is_control:
        ok &= u == ("REFUSE", "CHAIN_MISMATCH") and f == ("REFUSE", "CHAIN_MISMATCH")
    else:
        ok &= u == ("ADMIT", None) and f == ("ADMIT", None)

# verify_verdict: object payload is chain-bound, the ChainView it reads the 0x03 anchor from is not.
vd = BY_ID["d7-obj-verdict-ordinal1-0x03-admit"]
vd_f = copy.deepcopy(vd)
vd_f["inputs"]["chain"]["genesis"] = G_OTHER
vd_f["inputs"]["chain"]["network"] = "regtest"
r_vb, r_vf = run(vd), run(vd_f)
print(f"  {'verify_verdict (0x03 anchor lookup)':38s} {str(r_vb):18s} {'n/a (payload is chain-bound)':34s} {r_vf}")
ok &= r_vb == ("ADMIT", None) and r_vf == ("ADMIT", None)

v_unreg = sv.Tier1Verifier(pinned_network="nmc:main", pinned_genesis=G_OTHER)
d_unknown = sv.ChainView({"network": "nmc:main", "genesis": G_OTHER}).name_expiry_blocks
print(f"  Tier1Verifier(pinned_network='nmc:main') constructed; binding_profile = {v_unreg.binding_profile}")
print(f"  ChainView(network='nmc:main').name_expiry_blocks = {d_unknown}  (silent Namecoin-mainnet D for an unknown chain)")
ok &= v_unreg.binding_profile is None and d_unknown == 36000


banner("Part 2a — control: an explicitly scoped journal refuses a verifier pinned to another chain")
rr = BY_ID["accept-restart-recovery-restores-watermarks-and-cached-receipts"]
inp = rr["inputs"]
mods = ["core", rr["module"]] if rr.get("module") in sv.ALL_OPTIONAL_MODULES else None
v_main = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G_MAIN, enabled_modules=mods,
                          trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))
v_reg = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=G_OTHER, enabled_modules=["core", "bearer-sessions"])


def invoke(v: sv.Tier1Verifier, step: dict, journal: sv.FencedJournal) -> tuple[str, str | None]:
    raw_msg = bytes.fromhex(step["raw_message_hex"]) if "raw_message_hex" in step else None
    res = v.verify_invocation(step["invocation"], step["bundle"], sv.ChainView(step["chain"]), journal, inp["executor_cfg"],
                              use_txid=step.get("use_txid"), receipt_env_for_cache=step.get("receipt_env"),
                              raw_message_bytes=raw_msg, actual_quota_usage=step.get("actual_quota_usage"),
                              actual_message_meta=step.get("actual_message_meta"))
    return res.verdict, res.refusal_code


J = sv.FencedJournal(inp["journal_id"], chain_scope=("main", G_MAIN))
for step in inp["pre_restart_steps"]:
    r = invoke(v_main, step, J)
    print(f"  main verifier, journal scoped to main: {step['label']:22s} -> {r}")
    ok &= r == (step["want_verdict"], step.get("want_refusal"))
ctl = v_reg._check_journal(J)
print(f"  regtest-pinned verifier on the SAME in-memory journal -> {ctl}   [partition works while chain_scope is set]")
ok &= ctl == "CHAIN_MISMATCH"
print(f"  journal now holds {len(J.entries)} entries, nonces={len(J.nonces)}, receipts={len(J.receipts)}")


banner("Part 2b — restart: replay_persisted_entries() drops the partition; a regtest verifier re-binds main's journal")
J2 = sv.FencedJournal.replay_persisted_entries(
    J.journal_id, json.loads(json.dumps(J.entries)), receipt_store=json.loads(json.dumps(J.receipt_store)),
    witness_pos=J.pos, witness_commitment=J.commitment)
print(f"  replayed journal: pos={J2.pos} commitment_equal={J2.commitment == J.commitment} chain_scope={J2.chain_scope}")
ok &= J2.chain_scope is None and J2.commitment == J.commitment

# A healthy regtest ChainView (the repo's own chain_obs ADMIT vector, relabelled) driven through a guarded PUBLIC entrypoint.
reg_chain = copy.deepcopy(BY_ID["bnd-chain-obs-lag-eq-limit-admit"]["inputs"]["chain"])
reg_chain["network"], reg_chain["genesis"] = "regtest", G_OTHER
res_b = v_reg.verify_bearer_session("00" * 32, "slot-x", sv.ChainView(reg_chain), J2, action="mail.read", target="t", arguments={})
print(f"  regtest verifier -> verify_bearer_session(...) on main's replayed journal: {res_b.verdict}/{res_b.refusal_code}"
      f"   (no CHAIN_MISMATCH; got past _check_journal)")
print(f"  journal.chain_scope is now {J2.chain_scope}; it still carries main's nonces={len(J2.nonces)} receipts={len(J2.receipts)}")
ok &= res_b.refusal_code != "CHAIN_MISMATCH" and J2.chain_scope == ("regtest", G_OTHER) and len(J2.nonces) > 0

post = next(s for s in inp["post_restart_steps"] if s["label"] == "post-clock-eq-watermark")
r_lock = invoke(v_main, post, J2)
print(f"  rightful main verifier, same journal, vector step '{post['label']}' (expects {post['want_verdict']}): {r_lock}")
ok &= post["want_verdict"] == "ADMIT" and r_lock == ("REFUSE", "CHAIN_MISMATCH")

J3 = sv.FencedJournal.replay_persisted_entries(
    J.journal_id, json.loads(json.dumps(J.entries)), receipt_store=json.loads(json.dumps(J.receipt_store)),
    witness_pos=J.pos, witness_commitment=J.commitment)
r_ctl = invoke(v_main, post, J3)
print(f"  control (fresh replay, main verifier touches it first): {r_ctl}")
ok &= r_ctl == ("ADMIT", None)


banner("Part 2c — evaluate_seal() writes a permanent closure into a journal bound to another chain")
seal_case = copy.deepcopy(BY_ID["bnd-seal-depth-exact-required-admit"]["inputs"])
seal = seal_case["seal"]
seal_case["chain"]["network"], seal_case["chain"]["genesis"] = "regtest", G_OTHER
out = seal_case["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
out["spent_by_txid"] = "ee" * 32                      # the regtest view says this outpoint is spent
J_main = sv.FencedJournal("11" * 32, chain_scope=("main", G_MAIN))
before = len(J_main.entries)
state, code, jw = v_reg.evaluate_seal(seal, sv.ChainView(seal_case["chain"]), journal=J_main, subject_id="22" * 32)
print(f"  regtest verifier + regtest ChainView + journal scoped {J_main.chain_scope}: state={state} code={code}")
print(f"  entries written into the main-scoped journal: {len(J_main.entries) - before}; "
      f"closure visible to main: {J_main.lookup_closure({'subject_id': '22' * 32, 'subject_kind': 'grant'}) is not None}")
ok &= code == "SEAL_SPENT" and len(J_main.entries) == before + 1

print()
if ok:
    print("[CONFIRMED] (1) evaluate_seal / resolve_name / verify_issuer_role_at_height / verify_verdict do not fail closed on "
          "unregistered or foreign chains; (2) FencedJournal partition is lost on replay and bypassed by evaluate_seal")
    sys.exit(0)
print("[NOT-REPRODUCED]")
sys.exit(1)
