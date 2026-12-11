"""D2 PoC (coverage, companion of poc_cov_fork3_sbug016_undiscriminated.py): two more D27 closures with no discriminating row.

In-memory mutants implementing the REJECTED / pre-draft.27 reading (not tools/mutation_audit.py):
  M4 (D27-FIX-08, RUNNERS.md:182 'non-FIDO2' removal; SPEC-03:102 step (4)): verify_statement lets a device_proof through
     when expected_policy is a FIDO2 policy (the stale draft.26 RUNNERS wording).
  M5 (SBUG-034, SPEC-06:146 (iii)->(iv), SPEC-06:216 'fresh (non-cached-terminal)'): admit_and_reserve applies the
     attended-recovery cutoff iat < boundary_header_time BEFORE the cached terminal receipt lookup.
Rows considered: every pinned `statement` row carrying device_proof (M4); every pinned row of the journal/invocation
family whose inputs mention a recovery cutoff (M5). RESULT: CONFIRMED when a mutant survives (no row detects it).
"""
import gc
import inspect
import json
import os
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_verifier as sv  # noqa: E402

d2lib.assert_text("vectors/RUNNERS.md", 182, "(unconditionally for ANY `expected_policy`, `D27-FIX-08`)")
d2lib.assert_text("spec/SPEC-06-grants-and-delegation.md", 216, "unsettled-reservation `UNCERTAIN` lookup and cached signed terminal receipt replay precede this cutoff check")


def mutate(fn, old: str, new: str):
    src = inspect.getsource(fn)
    assert src.count(old) == 1, f"reference drift in {fn.__name__}"
    src = textwrap.dedent(src.replace(old, new))
    ns: dict = {}
    exec(compile(src, "<mutant>", "exec"), sv.__dict__, ns)
    return ns[fn.__name__]


ORIG_VS = sv.Tier1Verifier.verify_statement
M4 = mutate(ORIG_VS, "                or expected_policy is not None\n",
            '                or (expected_policy is not None and not str(expected_policy.get("alg", "")).startswith("fido2"))\n')

ORIG_AR = sv.Tier1Verifier.admit_and_reserve
cut = ('        # D19-DEC-8A: Attended recovery epoch cutoff permanently blocks pre-boundary replays!\n'
       '        if journal.recovery_boundary_header_time is not None and inv_p["iat"] < journal.recovery_boundary_header_time:\n'
       '            return VerifierResult("REFUSE", "INVOKE_REPLAY")\n')
src_ar = inspect.getsource(ORIG_AR)
assert src_ar.count(cut) == 1 and src_ar.count("        if inv_id in journal.receipts:\n") == 1, "reference drift in admit_and_reserve"
src_ar = textwrap.dedent(src_ar.replace(cut, "").replace("        if inv_id in journal.receipts:\n", cut + "        if inv_id in journal.receipts:\n"))
ns5: dict = {}
exec(compile(src_ar, "<mutant>", "exec"), sv.__dict__, ns5)
M5 = ns5["admit_and_reserve"]

rep = {"M4": [0, 0], "M5": [0, 0]}
for n in (1, 2, 3):
    for c in d2lib.shard(n)["cases"]:
        inp = c["inputs"]
        targets = []
        if c["runner"] == "statement" and "device_proof" in inp:
            targets.append(("M4", "verify_statement", M4, ORIG_VS))
        if c["runner"] in ("invocation", "two_phase_commit", "commit_edge", "multi_step_journal", "restart_recovery", "replay_journal_tamper", "session_lifecycle", "bearer_session"):
            s = json.dumps({k: v for k, v in inp.items() if k != "chain"})
            if "boundary_header_time" in s or '"recovery"' in s:
                targets.append(("M5", "admit_and_reserve", M5, ORIG_AR))
        for mk, attr, mut, orig in targets:
            setattr(sv.Tier1Verifier, attr, mut)
            try:
                got = d2lib.run(c)
            finally:
                setattr(sv.Tier1Verifier, attr, orig)
            rep[mk][0] += 1
            if got != d2lib.pinned(c):
                rep[mk][1] += 1
                print(f"  {mk} killed by S{n} {c['id']}: pinned={d2lib.pinned(c)} mutant={got}")
    d2lib._cache.clear()
    gc.collect()
surv = []
for mk, (reached, killed) in rep.items():
    print(f"{mk}: candidate rows={reached}, rows that detect the mutant={killed}")
    if reached and not killed:
        surv.append(mk)


# ---- liveness: each mutant DOES change the verdict on a constructed input ----
import copy as _copy  # noqa: E402
import seallink_ref as _sl  # noqa: E402
import build_security_suite as _bss  # noqa: E402

live = {}
b4 = _copy.deepcopy(d2lib.case(1, "d25m-d-st-device-with-nonfido-exp-policy-refuse"))
b4["inputs"]["expected_policy"] = {"alg": "fido2-es256", "m": 1, "pks": ["036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"], "rp_id": "example.com"}
o4 = d2lib.run(b4)
sv.Tier1Verifier.verify_statement = M4
try:
    m4 = d2lib.run(b4)
finally:
    sv.Tier1Verifier.verify_statement = ORIG_VS
live["M4"] = (o4, m4)


def _cached_before_cutoff(ar_fn):
    c = d2lib.case(3, "d19-dec8a-recovery-cutoff-iat-below-refuse")
    inp = c["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=_bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    rec = _copy.deepcopy(inp["journal"]["initial_entries"][0])
    seed = _copy.deepcopy(inp["journal"])
    seed["initial_entries"] = []
    j = sv.FencedJournal.from_dict(seed, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    ch = sv.ChainView(inp["chain"])
    inv = inp["invocation"]
    p1 = ORIG_AR(v, inv, inp["bundle"], ch, j, inp["executor_cfg"], actual_message_meta=inp.get("actual_message_meta"))
    assert p1.verdict == "ADMIT"
    inv_id = p1.details["invocation_id"]
    res = j.unsettled_reservations[inv_id]
    receipt = {"payload": {"type": "seallink-receipt/1", "invocation_id": inv_id, "outcome": "executed", "poc": "d2"}, "signatures": {}}
    rsha = _sl.content_addr(receipt)
    j.receipt_store[rsha] = receipt
    lines = [{**{k: ln[k] for k in ln if k != "amount"}, "settled": ln["amount"], "released": "0"} for ln in res["reservations"]]
    j.append("settlement", {"grant_id": res["grant_id"], "invocation_id": inv_id, "outcome": "executed", "receipt_sha256": rsha,
                            "recorded_at": res["recorded_at"], "settlements": lines})
    j.append("recovery", rec["body"], check_external_witness=False)
    assert inv["payload"]["iat"] < j.recovery_boundary_header_time
    r = ar_fn(v, inv, inp["bundle"], ch, j, inp["executor_cfg"], actual_message_meta=inp.get("actual_message_meta"))
    return (r.verdict, r.refusal_code)


live["M5"] = (_cached_before_cutoff(ORIG_AR), _cached_before_cutoff(M5))
for mk, (o, m) in live.items():
    print(f"liveness {mk}: reference={o} mutant={m} -> {'LIVE' if o != m else 'NOT LIVE'}")
surv = [mk for mk in surv if live[mk][0] != live[mk][1]]

d2lib.verdict(bool(surv), f"live yet undiscriminated mutants: {surv}")
