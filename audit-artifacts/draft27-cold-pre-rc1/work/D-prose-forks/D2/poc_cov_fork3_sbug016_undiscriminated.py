"""D2 PoC (coverage): D27-FORK-3 and SBUG-016 prose closures have no discriminating pinned row.

Method: in-memory mutants of the reference (NOT tools/mutation_audit.py) that implement the *rejected* reading
of each closed item, replayed against every pinned row that reaches the mutated code path:
  M1 (FORK-3 rejected option): revocable credential / notary 0x0b cutoff evaluated at tip instead of h_anchor
     (SPEC-05:108/:128/:149 mandate cutoff_height = h_anchor).
  M2 (SBUG-016, propagate-all): verify_contract_assents propagates EVERY per-assent verify_assent refusal verbatim
     (SPEC-05:43 mandates collapsing WIRE_SIGNATURE / NAME_* / GUARDIAN_TRANSFER_PENDING / GUARDIAN_TIME_BOUNDARY).
  M3 (SBUG-016, collapse-most): verify_contract_assents propagates only CHAIN_*, ORIGIN_UNVERIFIED and
     WARD_AUTONOMOUS_FORBIDDEN, collapsing JOURNAL_*, ORIGIN_BINDING_INVALID, ORIGIN_STATUS_INCOMPLETE, SUBJECT_ENDED,
     GUARDIAN_INACTIVE, GUARDIAN_QUORUM_UNMET and CRED_ISSUER_CLOSED (SPEC-05:43 mandates verbatim propagation).
RESULT: CONFIRMED when a mutant survives (every reachable pinned row still passes), i.e. the rc1 vectors cannot
distinguish the ratified text from the rejected reading.
"""
import copy
import gc
import inspect
import json
import os
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_verifier as sv  # noqa: E402

SP5 = "spec/SPEC-05-contracts-and-credentials.md"
d2lib.assert_text(SP5, 108, "is ALWAYS evaluated at `cutoff_height = h_anchor`")
d2lib.assert_text(SP5, 43, "collapse uniformly to **`CONTRACT_ASSENT_INVALID`** while `CHAIN_*`, `JOURNAL_*`, `WARD_AUTONOMOUS_FORBIDDEN`, `ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_INACTIVE`, `GUARDIAN_QUORUM_UNMET`, and `CRED_ISSUER_CLOSED` propagate verbatim")

ORIG_VIRH = sv.Tier1Verifier.verify_issuer_role_at_height
ORIG_VCA = sv.Tier1Verifier.verify_contract_assents


def m1_virh(self, issuer_pin, env, role, anchor_height, chain, *a, resolve_at_tip=False, **kw):
    if resolve_at_tip:
        anchor_height = chain.tip_height  # rejected FORK-3 option: cutoff at tip
    return ORIG_VIRH(self, issuer_pin, env, role, anchor_height, chain, *a, resolve_at_tip=resolve_at_tip, **kw)


def build_vca(new_cond: str):
    src = textwrap.dedent(inspect.getsource(ORIG_VCA))
    old = 'if rc_a.startswith("CHAIN_") or rc_a.startswith("JOURNAL_") or rc_a in ('
    assert src.count(old) == 1, "reference drift: propagation condition not found"
    start = src.index(old)
    end = src.index("):", start) + 2
    src = src[:start] + new_cond + src[end:]
    ns: dict = {}
    exec(compile(src, "<mutant>", "exec"), sv.__dict__, ns)
    return ns["verify_contract_assents"]


M2 = build_vca("if True:")
M3 = build_vca('if rc_a.startswith("CHAIN_") or rc_a in ("WARD_AUTONOMOUS_FORBIDDEN", "ORIGIN_UNVERIFIED"):')


def reaches_revocable(c) -> bool:
    s = json.dumps({k: v for k, v in c["inputs"].items() if k != "chain"})
    return '"lifecycle": "revocable"' in s and ('"seallink-credential/1"' in s or '"seallink-notary/1"' in s)


def reaches_contract_assents(c) -> bool:
    if c["runner"] in ("contract_assents", "assent"):
        return True
    s = json.dumps({k: v for k, v in c["inputs"].items() if k != "chain"})
    return '"seallink-assent/1"' in s or '"seallink-contract/1"' in s


report = {"M1": [0, 0], "M2": [0, 0], "M3": [0, 0]}
for n in (1, 2, 3):
    cases = d2lib.shard(n)["cases"]
    for c in cases:
        r1 = reaches_revocable(c)
        r2 = reaches_contract_assents(c)
        if not (r1 or r2):
            continue
        want = d2lib.pinned(c)
        if r1:
            sv.Tier1Verifier.verify_issuer_role_at_height = m1_virh
            try:
                got = d2lib.run(c)
            finally:
                sv.Tier1Verifier.verify_issuer_role_at_height = ORIG_VIRH
            report["M1"][0] += 1
            report["M1"][1] += got != want
        if r2:
            for mk, fn in (("M2", M2), ("M3", M3)):
                sv.Tier1Verifier.verify_contract_assents = fn
                try:
                    got = d2lib.run(c)
                finally:
                    sv.Tier1Verifier.verify_contract_assents = ORIG_VCA
                report[mk][0] += 1
                report[mk][1] += got != want
                if got != want:
                    print(f"  {mk} killed by S{n} {c['id']}: pinned={want} mutant={got}")
    d2lib._cache.clear()
    gc.collect()

survivors = []
for mk, (reached, killed) in report.items():
    scope = "rows carrying a revocable credential/notary object" if mk == "M1" else "rows carrying a contract/assent object (or assent/contract_assents runner)"
    print(f"{mk}: {scope}={reached}, rows that detect the mutant={killed}")
    if reached and killed == 0:
        survivors.append(mk)


# ---- liveness: each mutant DOES change the verdict on a constructed input (so survival means missing coverage) ----
import copy as _copy  # noqa: E402
import seallink_ref as _sl  # noqa: E402
import build_draft18_suite as _b18  # noqa: E402
import build_refusal_matrix as _rm  # noqa: E402


def _fork3_probe():
    base = d2lib.case(2, "d18-pos-revocable-credential-admit")
    iss_own, iss_cred, iss_not = _b18._kp("d18-rev-iss-own"), _b18._kp("d18-rev-iss-cred"), _b18._kp("d18-rev-iss-not")
    reg = {"txid": _b18._h32("d18-rev-iss-reg"), "vout": 0}
    pol = {"kind": "key", "pk": iss_own["comp"]}
    val = {"link": {"cred": iss_cred["xonly"], "notary": iss_not["xonly"]}}
    h0 = sv.make_name_history("id/d18-rev-issuer", reg, pol, val, first_height=748000, update_height=749000)
    pu = h0["updates"][-1]
    brk = {"compromised_policy": {"m": 1, "pks": [iss_cred["xonly"]]}, "genesis": _b18.GENESIS_MAIN, "h_c": 749502,
           "issuer": {"name": "id/d18-rev-issuer", "registration": reg}, "name_input": {"txid": pu["txid"], "vout": pu["vout"]},
           "role": "cred", "type": "seallink-credential-break/1"}
    c = _copy.deepcopy(base)
    c["inputs"]["chain"]["names"]["id/d18-rev-issuer"] = sv.make_name_history(
        "id/d18-rev-issuer", reg, pol, val, first_height=748000, update_height=749000,
        extra_updates=[{"txid": _b18._h32("d2-cov-brk"), "confirmed_height": 749600, "value": val,
                        "opreturn_hex": _sl.encode_opreturn(0x0B, _sl.signing_digest(brk).hex(), 0x00, h_c=749502).hex()}])
    _rm.normalize_chain_fixture(c["inputs"]["chain"])
    return c  # h_anchor = 749501 < h_c = 749502 <= tip


def _agg_probe():
    a = d2lib.case(2, "branch-ward-guardian-term-expired")
    c = {"id": "liveness-agg", "runner": "contract_assents", "module": a.get("module"),
         "inputs": {k: v for k, v in a["inputs"].items() if k != "assent"}}
    c["inputs"]["assents"] = [a["inputs"]["assent"]]
    return c


live_rep = {}
p1 = _fork3_probe()
o = d2lib.run(p1)
sv.Tier1Verifier.verify_issuer_role_at_height = m1_virh
try:
    m = d2lib.run(p1)
finally:
    sv.Tier1Verifier.verify_issuer_role_at_height = ORIG_VIRH
live_rep["M1"] = (o, m)
p3 = _agg_probe()
o = d2lib.run(p3)
sv.Tier1Verifier.verify_contract_assents = M3
try:
    m = d2lib.run(p3)
finally:
    sv.Tier1Verifier.verify_contract_assents = ORIG_VCA
live_rep["M3"] = (o, m)
for mk, (o, m) in live_rep.items():
    print(f"liveness {mk}: reference={o} mutant={m} -> {'LIVE' if o != m else 'NOT LIVE'}")
survivors = [mk for mk in survivors if live_rep.get(mk, (0, 1))[0] != live_rep.get(mk, (0, 1))[1]]

d2lib.verdict(bool(survivors), f"live yet undiscriminated mutants: {survivors}")
