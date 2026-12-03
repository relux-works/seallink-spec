#!/usr/bin/env python3
"""
ARTF-13 PoC - conformance-vector coverage holes on PROFILE-artifact-v1 decision paths (line-level execution trace of the
reference over every published `tier2_name_history` and `artifact_ticket` vector).

Claim
-----
The dual-implementation gate (OPEN-QUESTIONS.md:21: Go and Rust "pass 100% of all 9 vectors/*.json suites") cannot detect a
clean-room implementation that gets any of the following wrong, because no published runner vector executes them:
  (1) mainnet difficulty retarget inside page verification, incl. the epoch_start_time roll-forward
      (profiles/PROFILE-artifact-v1.md:58, :98-101; tools/seallink_verifier.py:10933-10942) - every mainnet page vector is a
      single header at height <= 1; the retarget goldens in vectors/ledger-scripts-and-opreturn.json only test the pure function;
  (2) mainnet AuxPoW / version-height rules (profiles/PROFILE-artifact-v1.md:90-97) - no mainnet header with auxpow;
  (3) D19-DEC-9 gossip supersession `head_state_seq > gossip.state_seq` -> ignore the gossip
      (profiles/PROFILE-artifact-v1.md:30; tools/seallink_verifier.py:10797-10798) - only the equal/refuse side is pinned;
  (4) D19-DEC-9A legacy (non-SegWit) registrar OP_NAME_NEW (profiles/PROFILE-artifact-v1.md:81; tools/seallink_ref.py:4167-4169);
  (5) a non-log_tracked (0x04) notarization inside an ADMITted ticket, and the "companion absent_notary_proof" rule for a
      pinned-log notary's 0x04 act in hardened mode (profiles/PROFILE-artifact-v1.md:33).
Also: decisions/ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md:30 states the supersession condition as `head_state_seq >= gossip.state_seq`, contradicting
the profile's strict `>` (and vector d19-mc4-ticket-gossip-state-seq-equal-head-refuse).

Method: sys.settrace restricted to verify_tier2_name_history_page, verify_artifact_ticket and
verify_segwit_name_update_proof; run all vectors of the two runners; report whether the marker lines ever executed.
"""
import argparse, copy, json, os, struct, sys

def _find_repo() -> str:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found (pass --repo)")
        d = nd

REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def finish(ok: bool, msg: str, why: str = "") -> None:
    if ok:
        print("CONFIRMED: " + msg)
        sys.exit(0)
    print("NOT REPRODUCED: " + (why or msg))
    sys.exit(1)


def load_cases() -> dict:
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        return {c["id"]: c for c in json.load(fh)["cases"]}


def read_lines(rel: str) -> list:
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read().split("\n")


# ---------------------------------------------------------------------------------------------------------------------
# PoC body
# ---------------------------------------------------------------------------------------------------------------------
import inspect  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = load_cases()
with open(os.path.join(REPO, "vectors", "refusal-coverage-matrix.json")) as fh:
    matrix = json.load(fh)["cases"]

targets = {
    sv.Tier1Verifier.verify_tier2_name_history_page.__code__: "t2",
    sv.Tier1Verifier.verify_artifact_ticket.__code__: "gk",
    sl.verify_segwit_name_update_proof.__code__: "spv",
}
hit = {"t2": set(), "gk": set(), "spv": set()}


def tracer(frame, event, arg):
    key = targets.get(frame.f_code)
    if key is None:
        return None
    lines = hit[key]

    def local(fr, ev, a):
        if ev == "line":
            lines.add(fr.f_lineno)
        return local

    return local


def marker(fn, needle, offset=0):
    src, start = inspect.getsourcelines(fn)
    for i, line in enumerate(src):
        if needle in line:
            return start + i + offset
    raise SystemExit("marker not found: " + needle)


m_retarget = marker(sv.Tier1Verifier.verify_tier2_name_history_page, "anc_h = sl.namecoin_retarget_ancestor_height(h_num")
m_supersede = marker(sv.Tier1Verifier.verify_artifact_ticket, "if head_sseq is not None and head_sseq > g_sseq", 1)
m_gossip_refuse = marker(sv.Tier1Verifier.verify_artifact_ticket, "if head_sseq is not None and head_sseq > g_sseq", 2)
m_legacy = marker(sl.verify_segwit_name_update_proof, "# D19-DEC-9A: legacy / non-SegWit-v0 registrar OP_NAME_NEW input", 1)
m_0x04 = marker(sv.Tier1Verifier.verify_artifact_ticket, "n_res = self.verify_notary_act(")
m_0x04_pass = marker(sv.Tier1Verifier.verify_artifact_ticket, "passed_here: set[str] = set()")

aux_calls = {"main": 0, "regtest": 0}
orig_aux = sl.verify_namecoin_auxpow


def counting_aux(header_hex, auxpow, *, network="main", height=None):
    aux_calls[network] = aux_calls.get(network, 0) + 1
    return orig_aux(header_hex, auxpow, network=network, height=height)


sl.verify_namecoin_auxpow = counting_aux
n = {"tier2_name_history": 0, "artifact_ticket": 0}
mismatch = 0
main_pages = []
admit_with_0x04 = 0
companion_cases = 0
sys.settrace(tracer)
try:
    for c in list(cases.values()) + matrix:
        r = c.get("runner")
        if r not in n:
            continue
        n[r] += 1
        before_pass = m_0x04 in hit["gk"]
        got = bss.execute_security_case(c)
        if "expected_verdict" in c and got != (c["expected_verdict"], c["expected_refusal"]):
            mismatch += 1
        if r == "tier2_name_history" and isinstance(c["inputs"].get("page"), dict) and c["inputs"]["page"].get("network") == "main":
            main_pages.append((c["id"], [h["height"] for h in c["inputs"]["page"]["headers"]]))
        if r == "artifact_ticket":
            t = c["inputs"]["ticket"]
            lifecycles = [e["notary_act"]["payload"].get("lifecycle") for e in t.get("notarizations", []) if isinstance(e, dict)]
            if got[0] == "ADMIT" and any(lc in ("eternal", "revocable") for lc in lifecycles):
                admit_with_0x04 += 1
            if any(lc in ("eternal", "revocable") for lc in lifecycles) and t.get("absent_notary_proofs"):
                companion_cases += 1
finally:
    sys.settrace(None)
    sl.verify_namecoin_auxpow = orig_aux

print(f"vectors executed: {n} (verdict mismatches vs published expectations: {mismatch})")
print(f"(1) mainnet retarget branch  seallink_verifier.py:{m_retarget} executed: {m_retarget in hit['t2']}")
print(f"    mainnet page vectors (id, header heights): {main_pages}")
print(f"(2) verify_namecoin_auxpow calls by network: {aux_calls}")
print(f"(3) gossip superseded `continue` seallink_verifier.py:{m_supersede} executed: {m_supersede in hit['gk']} "
      f"(gossip refuse line {m_gossip_refuse} executed: {m_gossip_refuse in hit['gk']})")
print(f"(4) legacy registrar branch  seallink_ref.py:{m_legacy} executed: {m_legacy in hit['spv']}")
print(f"(5) 0x04 notarization path   seallink_verifier.py:{m_0x04} executed: {m_0x04 in hit['gk']}; ADMIT tickets containing a "
      f"0x04 act: {admit_with_0x04}; tickets pairing a 0x04 act with absent_notary_proofs: {companion_cases}")
adr = read_lines("decisions/ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md")
adr_ge = [i + 1 for i, line in enumerate(adr) if "head_state_seq >= gossip.state_seq" in line]
prof_gt = [i + 1 for i, line in enumerate(read_lines("profiles/PROFILE-artifact-v1.md")) if "head_state_seq > gossip.state_seq" in line]
print(f"ADR-028 lines with `head_state_seq >= gossip.state_seq`: {adr_ge}; profile lines with strict `>`: {prof_gt}")

ok = (
    mismatch == 0 and n["tier2_name_history"] == 123 and n["artifact_ticket"] == 59
    and m_retarget not in hit["t2"] and aux_calls.get("main", 0) == 0 and all(max(h) <= 1 and len(h) == 1 for _, h in main_pages)
    and m_supersede not in hit["gk"] and m_gossip_refuse in hit["gk"]
    and m_legacy not in hit["spv"] and admit_with_0x04 == 0 and companion_cases == 0 and adr_ge and prof_gt
)
finish(ok, "0 of 123 tier2_name_history + 59 artifact_ticket vectors execute the mainnet retarget branch, any mainnet AuxPoW, "
           "the gossip-supersession ADMIT path, the legacy-registrar branch, or an admitted 0x04 notarization (with or "
           "without a companion absent proof); ADR-028 states `>=` where the profile and a vector require `>`")
