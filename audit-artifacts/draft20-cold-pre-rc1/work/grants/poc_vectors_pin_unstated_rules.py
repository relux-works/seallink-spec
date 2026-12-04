#!/usr/bin/env python3
"""PoC GRANTS-03: published vectors in the grants slice whose expected (verdict, refusal_code) is NOT derivable from the
SPEC-06 / PROFILE-mail prose (a prose-faithful implementation fails them).

 (1) d16-bnd-session-open-{grant,contract,framework}-not-after-unix-exact-eq-refuse: want GRANT_WINDOW_CLOSED.
     The same input necessarily also violates the op=open rule "exp <= not_after_unix (SESSION_INVALID)" (exp > now == not_after_unix);
     SPEC-06 §5 lists that rule BEFORE "Executor MUST run the complete §4 backing-grant chain admission" and states no order.
 (2) d13-mk-session-open-agent-session-missing-config-sha256-refuse: want CONTRACT_CONFIG_MISMATCH; the open has quotas = [] so the
     op=open rule "every required_quotas entry ... MUST be present on ... session.quotas (QUOTA_EXCEEDED)" also fails (listed first).
 (3) d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse / d19-mc6-so-depth1-r85-pool-exceeds-cap-refuse: want GRANT_CHILD_WIDER on a
     DEPTH-1 path; prose puts R8.5 / pool<=root only in Step 9 "Re-delegation checks (depth 2, §3)", and §2.2 gives the direct ceiling
     max(0, root_cap - pool_max) = 0 -> QUOTA_EXCEEDED.
 (4) d19-mc6-target-auth-self-hosted-no-manifest-admit: want ADMIT with no provider manifest; PROFILE-mail §4 item 2 requires the manifest
     binding "for both executor_ref and concrete executor grants" (SERVICE_PROVIDER_UNBOUND); the exemption exists only in SPEC-06 §1.3
     ("non-self-hosted") and the reference additionally keys it on an executor_cfg.self_hosted flag no prose defines.
Each case is also executed through the reference runner to show the published expectation reproduces.
Offline, read-only.
"""
import argparse, json, os, sys


def find_repo():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    sys.exit("repo root not found (use --repo)")


REPO = find_repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as sec  # noqa: E402


def lines(path):
    return open(os.path.join(REPO, path), encoding="utf-8").read().splitlines()


SPEC6 = lines("spec/SPEC-06-grants-and-delegation.md")
MAIL = lines("profiles/PROFILE-mail-v1.md")
ACTIONS = {a["action"]: a for a in json.load(open(os.path.join(REPO, "registry/actions.json")))["actions"]}


def find(doc, needle):
    for i, ln in enumerate(doc, 1):
        if needle in ln:
            return i, ln
    return None, ""


def walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


print("loading vectors/security-conformance.json ...")
CASES = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors/security-conformance.json")))["cases"]}
ok_all = True


def run(cid):
    c = CASES[cid]
    got = sec.execute_security_case(c)
    exp = (c["expected_verdict"], c.get("expected_refusal"))
    step_want = [(s.get("want_verdict"), s.get("want_refusal")) for s in c["inputs"].get("steps", [])]
    print(f"  reference run: {got}  expected: {exp}  step wants: {step_want}  -> {'reproduces' if tuple(got) == exp else 'MISMATCH'}")
    return tuple(got) == exp


# ---------------------------------------------------------------- (1) + (2): op=open rules vs §4 chain order
i_open, l_open = find(SPEC6, "**`op = \"open\"`:**")
p_nau = l_open.find("`exp <= not_after_unix` for any active")
p_quo = l_open.find("every `required_quotas` entry declared")
p_chain = l_open.find("Executor MUST run the **complete `§4` backing-grant chain admission**")
print(f"\nSPEC-06:{i_open} op=open text order: required_quotas(QUOTA_EXCEEDED)@{p_quo} < exp<=not_after_unix(SESSION_INVALID)@{p_nau} "
      f"< 'run the complete §4 chain'@{p_chain}; contains the word 'order'? {'order' in l_open[:p_chain]}")
textual_first = 0 <= p_quo < p_nau < p_chain
ok_all &= textual_first

print("\n(1) session-open at decision_now == not_after_unix")
for cid in ("d16-bnd-session-open-grant-not-after-unix-exact-eq-refuse",
            "d16-bnd-session-open-contract-not-after-unix-exact-eq-refuse",
            "d16-bnd-session-open-framework-not-after-unix-exact-eq-refuse"):
    c = CASES[cid]
    st = c["inputs"]["steps"][0]
    sp = st["session_open"]["payload"]
    ch = st["chain"]
    now = (ch.get("rebracket_tip") or {}).get("now", ch.get("now"))
    naus = sorted({o["not_after_unix"] for o in walk(st["bundle"]) if isinstance(o.get("not_after_unix"), int)})
    both = bool(naus) and now >= naus[0] and sp["exp"] > naus[0]
    print(f" {cid}: want={st['want_refusal']}; decision_now={now} not_after_unix(min)={naus[0] if naus else None} "
          f"session.exp={sp['exp']} -> 'exp <= not_after_unix' violated too: {both}")
    ok_all &= both and st["want_refusal"] == "GRANT_WINDOW_CLOSED" and run(cid)

print("\n(2) agent/session-backed open, contract without config_sha256, quotas = []")
cid = "d13-mk-session-open-agent-session-missing-config-sha256-refuse"
st = CASES[cid]["inputs"]["steps"][0]
sp = st["session_open"]["payload"]
leaf = [g["payload"] for g in st["bundle"]["grants"]][0]
acts = [cp["action"] for cp in leaf["capabilities"]]
req = ACTIONS["agent/session"]["required_quotas"]
missing = "agent/session" in acts and sp.get("quotas") == [] and len(req) > 0
print(f" {cid}: want={st['want_refusal']}; capabilities={acts}; registry required_quotas(agent/session)={req}; session.quotas={sp.get('quotas')} "
      f"-> op=open required-quota rule (QUOTA_EXCEEDED) violated too: {missing}")
ok_all &= missing and st["want_refusal"] == "CONTRACT_CONFIG_MISMATCH" and run(cid)

# ---------------------------------------------------------------- (3): depth-1 R8.5
i9, l9 = find(SPEC6, "9. **Re-delegation checks (depth 2, `§3`):**")
i22, l22 = find(SPEC6, "caps direct `own` usage at `max(0, root_cap - pool_max)`")
print(f"\n(3) SPEC-06:{i9}: {l9[:120]}...\n    SPEC-06:{i22}: ...caps direct `own` usage at `max(0, root_cap - pool_max)`...")
ok_all &= bool(i9) and bool(i22)


def r85_facts(gp):
    rc = {}
    for cp in gp["capabilities"]:
        for q in cp.get("quotas", []):
            k = (q["kind"], q["resource"], q["unit"], q["window"])
            rc[k] = max(rc.get(k, 0), int(q["max"]))
    pools = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in gp["delegate"]["pools"]}
    return {k: (rc[k], pools[k], max(0, rc[k] - pools[k])) for k in rc if k in pools}


for cid in ("d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse", "d19-mc6-so-depth1-r85-pool-exceeds-cap-refuse"):
    c = CASES[cid]
    if c["runner"] == "invocation":
        inp, pp, want = c["inputs"], c["inputs"]["invocation"]["payload"]["proof_path"], c["expected_refusal"]
        bundle = inp["bundle"]
    else:
        st = c["inputs"]["steps"][0]
        bundle, pp, want = st["bundle"], st["session_open"]["payload"]["proof_path"], st["want_refusal"]
    roots = [g["payload"] for g in bundle["grants"] if "delegate" in g["payload"]]
    facts = r85_facts(roots[0])
    zero = all(v[2] == 0 for v in facts.values()) and len(pp) == 1
    print(f" {cid}: want={want}; proof_path length={len(pp)}; (root_cap, pool_max, prose direct ceiling)={list(facts.values())} "
          f"-> prose-derived first failure would be QUOTA_EXCEEDED (ceiling 0): {zero}")
    ok_all &= zero and want == "GRANT_CHILD_WIDER" and run(cid)

# ---------------------------------------------------------------- (4): self-hosted mailbox exemption
im, lm = find(MAIL, "For **both `executor_ref` and concrete `executor` grants**")
i13, l13 = find(SPEC6, "non-self-hosted mail executors MUST verify BOTH")
defined = [f"{p}:{i}" for p, doc in (("SPEC-06", SPEC6), ("PROFILE-mail", MAIL)) for i, ln in enumerate(doc, 1) if "self_hosted" in ln]
print(f"\n(4) PROFILE-mail:{im}: ...{lm[lm.find('For **both'):lm.find('For **both') + 170]}...")
print(f"    SPEC-06:{i13}: ...non-self-hosted mail executors MUST verify BOTH ... ; prose lines defining an executor_cfg 'self_hosted' flag: {defined}")
cid = "d19-mc6-target-auth-self-hosted-no-manifest-admit"
c = CASES[cid]
cfg = c["inputs"]["executor_cfg"]
gp = c["inputs"]["bundle"]["grants"][0]["payload"]
no_manifest = not c["inputs"]["bundle"].get("manifests") and "executor" in gp and "executor_ref" not in gp
print(f" {cid}: want={c['expected_verdict']}; concrete executor={'executor' in gp}; manifests presented={bool(c['inputs']['bundle'].get('manifests'))}; "
      f"executor_cfg.self_hosted={cfg.get('self_hosted')} -> PROFILE-mail rule would refuse SERVICE_PROVIDER_UNBOUND: {no_manifest}")
ok_all &= bool(im) and bool(i13) and not defined and no_manifest and run(cid)

# ---------------------------------------------------------------- (5): require_seal vs executor window_only opt-in
SPEC7 = lines("spec/SPEC-07-services-and-portability.md")
rs6 = [i for i, ln in enumerate(SPEC6, 1) if "require_seal" in ln]
i7, l7 = find(SPEC7, "`requires_contract`, `require_seal`, and Chain Risk Class")
iopt, lopt = find(SPEC6, "**Executors MUST refuse `window_only` by default (`GRANT_SEAL_REQUIRED`)** unless local executor policy explicitly opts in")
print(f"\n(5) SPEC-06 lines mentioning require_seal: {rs6}; SPEC-07:{i7} lists the property with no semantics; SPEC-06:{iopt}: "
      "'...MUST refuse window_only by default (GRANT_SEAL_REQUIRED) unless local executor policy explicitly opts in for that action...'")
cid = "bnd-window-only-forbidden-on-require-seal-action-even-when-allowed"
c = CASES[cid]
act = c["inputs"]["invocation"]["payload"]["action"]
print(f" {cid}: allow_window_only={c['inputs'].get('allow_window_only')}; action={act} require_seal={ACTIONS[act]['require_seal']}; want={c['expected_refusal']}")
ok_all &= (not rs6) and bool(i7) and bool(iopt) and c["inputs"].get("allow_window_only") is True and c["expected_refusal"] == "GRANT_SEAL_REQUIRED" and run(cid)

if ok_all:
    print("\nCONFIRMED: 8 published vectors (3 x d16 session-open not_after_unix, d13 session-open config, 2 x depth-1 R8.5, self-hosted mailbox, "
          "require_seal vs window_only opt-in) require a first refusal / verdict that SPEC-06 + PROFILE-mail do not state (textual order or "
          "the stated rule gives SESSION_INVALID / QUOTA_EXCEEDED / SERVICE_PROVIDER_UNBOUND / ADMIT instead).")
    sys.exit(0)
print("\nNOT REPRODUCED: at least one premise did not hold (see above).")
sys.exit(1)
