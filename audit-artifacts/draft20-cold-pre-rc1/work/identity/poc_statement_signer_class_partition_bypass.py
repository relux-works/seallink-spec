#!/usr/bin/env python3
"""
IDENTITY-03 (draft.20, new in D20-DEC-9) — the statement-head anti-rollback is partitioned by `signer_class`, but the
reference derives `signer_class = "device"` from the mere PRESENCE of a presenter-supplied `device_proof`, even on the
two role-signed paths that never look at `device_proof` (`expected_policy` = host-pinned grant policy for
root-rotate/root-cancel, and `guardian_approvals[]`). A presenter can therefore attach any junk `device_proof`
(e.g. `{}`) to move a superseded role-signed statement into the empty "device" partition and bypass MANIFEST_ROLLBACK.

Prose: SPEC-03:102 "if `device_proof` is supplied OR `signatures.policy.alg` is present, the statement enters the
`"device"` signer path"; device path for root-rotate/root-cancel is "Forbidden (`DEVICE_UNAUTHORIZED`)" (:114-115,
:196 "failing closed `DEVICE_UNAUTHORIZED` on ... device signers"); wards sign identity-link via
"`guardian_approvals[]` ONLY" (:112). A prose-faithful verifier refuses DEVICE_UNAUTHORIZED; the reference ADMITs.

Scenario A (realistic, re-signed with the suite's deterministic test keys): host h1 pins grant policy P0.
S1 = root-rotate{h1 -> P1} seq 1 signed by P0; S2 = root-rotate{h1 -> P0} seq 2 signed by P1 (host back on P0).
Replaying S1 must refuse MANIFEST_ROLLBACK (vector d19-fix16-statement-head-rollback-refuse pins exactly this);
replaying S1 with `device_proof = {}` is ADMITTED and re-installs P1.
Scenario B: the published ward identity-link vector d13-c2-stmt-ward-identity-link-guardian-quorum-admit against a
journal whose role-class head is already at seq 2 (MANIFEST_ROLLBACK) vs. the same with `device_proof = {}`.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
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
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

S03 = open(os.path.join(REPO, "spec/SPEC-03-identity-and-custody.md"), encoding="utf-8").read().splitlines()
for n, needle in ((102, "if `device_proof` is supplied OR `signatures.policy.alg` is present, the statement enters the `\"device\"` signer path"),
                  (114, "| `\"root-rotate\"` | **`link.grant` (`bip340` `SignatureSet`) ONLY** — NEVER device key | Forbidden (`DEVICE_UNAUTHORIZED`)"),
                  (112, "Ward: **`guardian_approvals[]` ONLY**"),
                  (196, "failing closed `DEVICE_UNAUTHORIZED` on foreign verifiers, device signers")):
    assert needle in S03[n - 1], f"SPEC-03:{n} changed"
    print(f"  SPEC-03:{n}: ...{needle}...")
src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
sc_line = [i + 1 for i, l in enumerate(src) if "D19-FIX-16 / D20-DEC-9: Monotonic statement-head anti-rollback partitioned by signer_class" in l]
print(f"  tools/seallink_verifier.py:{sc_line[0]}-{sc_line[0] + 14}: signer_class = 'device' if device_proof is not None or signatures.policy.alg ...")

cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}

# ------------------------------------------------------------------ Scenario A
base = cases["d19-fix16-statement-head-rollback-refuse"]
assert bss.execute_security_case(copy.deepcopy(base)) == (base["expected_verdict"], base.get("expected_refusal"))
st0 = base["inputs"]["steps"][0]
chain = st0["chain"]
tmpl = st0["statement"]["payload"]
iss = tmpl["issuer"]
sk_p0 = sl.deterministic_privkey("matrix:alice-grant")
assert {"m": 1, "pks": [sl.xonly_pubkey(sk_p0)]} == st0["statement"]["signatures"]["policy"], "suite grant key changed"
sk_p1 = sl.deterministic_privkey("poc:identity-03:p1")
P0 = {"m": 1, "pks": [sl.xonly_pubkey(sk_p0)]}
P1 = {"m": 1, "pks": [sl.xonly_pubkey(sk_p1)]}


def stmt(subject, seq, sk):
    p = {"type": "seallink-statement/1", "network": tmpl["network"], "genesis": tmpl["genesis"], "issuer": copy.deepcopy(iss),
         "statement_kind": "root-rotate", "subject": subject, "seq": seq, "not_before": tmpl["not_before"], "not_after": tmpl["not_after"]}
    return sl.sign_envelope(p, [sk])


S1 = stmt({"host_id": "h1", "new_role_policy": P1}, 1, sk_p0)
S2 = stmt({"host_id": "h1", "new_role_policy": P0}, 2, sk_p1)


def step(label, st, want, **kw):
    d = {"kind": "statement", "label": label, "chain": chain, "statement": st, "want_verdict": want[0], "want_refusal": want[1],
         "expected_host_id": "h1"}
    d.update(kw)
    return d


def run_steps(steps):
    c = {"id": "poc", "runner": "multi_step_journal", "module": "core", "inputs": {"journal": {"journal_id": "ab" * 32}, "steps": steps}}
    return bss.execute_security_case(c)


honest = [step("S1 under P0", S1, ("ADMIT", None), expected_policy=P0), step("S2 under P1", S2, ("ADMIT", None), expected_policy=P1)]
rA1 = run_steps(honest + [step("replay S1", S1, ("REFUSE", "MANIFEST_ROLLBACK"), expected_policy=P0)])
rA2 = run_steps(honest + [step("replay S1 + device_proof={}", S1, ("ADMIT", None), expected_policy=P0, device_proof={}, trust_root_pin=iss)])
print("\n== Scenario A: root-rotate A->B->A, host back on P0")
print(f"  S1, S2 admitted; replay S1 (role)                       -> all steps as wanted (replay = MANIFEST_ROLLBACK): {rA1}")
print(f"  S1, S2 admitted; replay S1 with device_proof={{}} + pin -> all steps as wanted (replay = ADMIT):             {rA2}")
v = sv.Tier1Verifier()
j = sv.FencedJournal.from_dict({"journal_id": "cd" * 32})
ch = sv.ChainView(copy.deepcopy(chain))
for lab, st, kw in (("S1", S1, dict(expected_policy=P0)), ("S2", S2, dict(expected_policy=P1)), ("replay S1", S1, dict(expected_policy=P0)),
                    ("replay S1 + device_proof={}", S1, dict(expected_policy=P0, device_proof={}, trust_root_pin=iss))):
    r = v.verify_statement(st, ch, journal=j, expected_host_id="h1", **kw)
    print(f"  direct API {lab:28s} -> {r.verdict:6s} {str(r.refusal_code):18s} signer_class={(r.details or {}).get('signer_class')} new_role_policy={st['payload']['subject']['new_role_policy']['pks'][0][:12]}..")
replay_ok = r.verdict == "ADMIT"

# ------------------------------------------------------------------ Scenario B
print("\n== Scenario B: ward identity-link (guardian_approvals path)")
g = cases["d13-c2-stmt-ward-identity-link-guardian-quorum-admit"]
assert bss.execute_security_case(copy.deepcopy(g)) == ("ADMIT", None)
gp = g["inputs"]["statement"]["payload"]
seed = {"journal_id": "ef" * 32, "statement_heads": [{
    "issuer_name": gp["issuer"]["name"], "issuer_registration": gp["issuer"]["registration"],
    "scope_key": sv._statement_subject_scope_key(gp), "signer_class": "role", "seq": gp["seq"] + 1,
    "statement_id": "00" * 32, "statement_kind": gp["statement_kind"]}]}
gb = copy.deepcopy(g)
gb["inputs"]["journal"] = copy.deepcopy(seed)
rB1 = bss.execute_security_case(gb)
gc = copy.deepcopy(gb)
gc["inputs"]["device_proof"] = {}
gc["inputs"]["trust_root_pin"] = copy.deepcopy(gp["issuer"])
rB2 = bss.execute_security_case(gc)
print(f"  journal role-head at seq {gp['seq'] + 1}; present seq {gp['seq']}                 -> {rB1}")
print(f"  same + device_proof={{}} + trust_root_pin=ward          -> {rB2}")

if rA1 == ("ADMIT", None) and rA2 == ("ADMIT", None) and replay_ok and rB1 == ("REFUSE", "MANIFEST_ROLLBACK") and rB2[0] == "ADMIT":
    print("CONFIRMED: a junk presenter-supplied device_proof moves a role-signed root-rotate / guardian-approved statement into the empty "
          "'device' statement-head partition, so a superseded root-rotate (A->B->A) and a lower-seq ward identity-link are ADMITTED "
          "instead of MANIFEST_ROLLBACK (prose: device signer path => DEVICE_UNAUTHORIZED)")
    sys.exit(0)
print("NOT REPRODUCED: device_proof on role-signed paths no longer bypasses the statement-head partition")
sys.exit(1)
