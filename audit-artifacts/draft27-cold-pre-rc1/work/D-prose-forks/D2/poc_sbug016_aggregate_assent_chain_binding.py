"""D2 PoC (SBUG-016): aggregate verify_contract_assents never names the per-assent (network, genesis) check.

SPEC-05:43 defines verify_assent step (1) as "wire pipeline ... (WIRE_*) and (network, genesis) match
(CHAIN_MISMATCH)", but the aggregate order (ii) only runs "per-assent wire validation
(CONTRACT_ASSENT_INVALID), full per-assent semantic verification (verify_assent steps 2-7, propagating CHAIN_* ...)".
SPEC-01 §7 (the wire pipeline) contains no chain-binding step, so a validly signed assent whose own payload
names a foreign network but whose target_id is the in-network contract is (a) not checked at all (literal
reading of "steps 2-7"), (b) a "per-assent wire failure" -> CONTRACT_ASSENT_INVALID, or (c) CHAIN_MISMATCH
propagated as CHAIN_* (reference). The SBUG-016 closure sentence itself lists "per-assent wire failures"
(collapse) and CHAIN_* (propagate) without saying where the assent network check sits.
Built from pinned row S2 branch-contract-assents-invalid-member with fresh party keys.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402

d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 43, "(1) wire pipeline on `seallink-assent/1` and `seallink-contract/1` (`WIRE_*`) and `(network, genesis)` match (`CHAIN_MISMATCH`)")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 43, "running per-assent wire validation (`CONTRACT_ASSENT_INVALID`), full per-assent semantic verification (`verify_assent` steps 2–7")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 43, "per-assent wire failures and non-propagated `verify_assent` refusals")

base = d2lib.case(2, "branch-contract-assents-invalid-member")
assert d2lib.pinned(base) == ("REFUSE", "CONTRACT_ASSENT_INVALID")
k1 = sl.deterministic_privkey("d2:sbug016:p1")
k2 = sl.deterministic_privkey("d2:sbug016:p2")
c = copy.deepcopy(base)
con = c["inputs"]["contract"]
con["parties"][0]["signing_policy"] = {"m": 1, "pks": [sl.xonly_pubkey(k1)]}
con["parties"][1]["signing_policy"] = {"m": 1, "pks": [sl.xonly_pubkey(k2)]}
cid = sl.object_id(con)
p1 = dict(c["inputs"]["assents"][0]["payload"], target_id=cid)
p2 = dict(c["inputs"]["assents"][1]["payload"], target_id=cid)
c["inputs"]["assents"] = [sl.sign_envelope(p1, [k1]), sl.sign_envelope(p2, [k2])]
ok = d2lib.run(c)
print("baseline (both assents valid):", ok)
assert ok == ("ADMIT", None), ok

results = {}
for label, mut in (("foreign-network", {"network": "regtest"}), ("foreign-genesis", {"genesis": "11" * 32})):
    v = copy.deepcopy(c)
    v["inputs"]["assents"][1] = sl.sign_envelope(dict(p2, **mut), [k2])
    agg = d2lib.run(v)
    st = copy.deepcopy(v)
    st["runner"] = "assent"
    st["inputs"] = {"assent": v["inputs"]["assents"][1], "contract": con, "chain": v["inputs"]["chain"]}
    sta = d2lib.run(st)
    results[label] = (agg, sta)
    print(f"{label}: aggregate verify_contract_assents -> {agg}; standalone verify_assent -> {sta}")

# Text-derivable aggregate answers: ADMIT (step 1 not run) or CONTRACT_ASSENT_INVALID (treated as wire failure);
# reference answer: CHAIN_MISMATCH. Confirmed when the reference lands outside the text's aggregate (ii) wording.
confirmed = all(r[0] == ("REFUSE", "CHAIN_MISMATCH") for r in results.values())
d2lib.verdict(confirmed, "reference propagates CHAIN_MISMATCH for a per-assent chain-binding failure that SPEC-05:43 (ii) never places (steps 2-7 exclude step 1; SPEC-01 §7 wire pipeline has no chain step)")
