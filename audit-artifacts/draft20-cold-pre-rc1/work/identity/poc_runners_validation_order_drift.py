#!/usr/bin/env python3
"""
IDENTITY-02 (draft.20) — the RUNNERS.md §3.3 "fixed normative validation order" rows for
verify_auth_challenge/upgrade (RUNNERS.md:123) and verify_owner_command/verify_statement (RUNNERS.md:124) versus
SPEC-03 §5/§6, SPEC-02:178, the published vectors and the reference. Re-derived from the draft.20 text (the draft.19
PoC compared against stale draft.19 rows: its owner-command probes no longer differ).

Every probe is a published vector, mutated only in verifier-observed state (node reachability, clock, journal seed,
local inputs) -- no re-signing. Classification printed per probe:
  (i)   published vector contradicts the RUNNERS.md row (SPEC-03 silent or agreeing with the vector)
  (ii)  RUNNERS.md row contradicts SPEC prose, no vector decides
  (iii) reference-only behaviour, no vector reaches it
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
import build_security_suite as bss  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402


def text(path):
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        return f.read().splitlines()


RUN = text("vectors/RUNNERS.md")
S03 = text("spec/SPEC-03-identity-and-custody.md")
S02 = text("spec/SPEC-02-ledger-and-names.md")


def need(lines, n, needle, path):
    assert needle in lines[n - 1], f"{path}:{n} lost {needle!r}"
    print(f"  {path}:{n}: ...{needle}...")


print("== Normative text (asserted present)")
need(RUN, 117, "every domain entrypoint MUST evaluate stages in this fixed order (returning the first refusal)", "vectors/RUNNERS.md")
need(RUN, 117, "the owning `spec/SPEC-*.md` and `profiles/PROFILE-*.md` sections are authoritative over this summary table", "vectors/RUNNERS.md")
need(RUN, 123, "unconditional `clock_watermark` (`CHAIN_CLOCK_ERROR`) & `check_chain_observation` -> mandatory `_check_journal`", "vectors/RUNNERS.md")
need(RUN, 123, "-> nonce anti-replay (`INVOKE_REPLAY`) ->", "vectors/RUNNERS.md")
need(RUN, 124, "Wire -> `is_foreign_service` (`DEVICE_UNAUTHORIZED`) -> `network`/`genesis` (`CHAIN_MISMATCH`)", "vectors/RUNNERS.md")
need(RUN, 124, "-> mandatory `_check_journal` (`JOURNAL_LOST` / `JOURNAL_FENCED`) ->", "vectors/RUNNERS.md")
need(RUN, 124, "mandatory `trust_root_pin` (`NAME_OWNER_MISMATCH` on `owner_command` and device-signed `statement`)", "vectors/RUNNERS.md")
need(RUN, 161, "| `statement` | Security | `chain`, `statement` |", "vectors/RUNNERS.md")
need(S03, 178, "(`AUTH_CHALLENGE_INVALID` on any mismatch or unknown/reused nonce), verifies `issued_at <= now < expires_at` (`AUTH_CHALLENGE_EXPIRED`)", "spec/SPEC-03-identity-and-custody.md")
need(S03, 102, "When a `FencedJournal` is supplied, verifiers durably persist", "spec/SPEC-03-identity-and-custody.md")
need(S02, 178, "and all entrypoints not explicitly listed as Class 2):** `tip_age <= 3600s`", "spec/SPEC-02-ledger-and-names.md")
assert "check_chain_observation" not in S03[177] and "check_chain_observation" not in S03[178] and "check_chain_observation" not in S03[179]
print("  spec/SPEC-03-identity-and-custody.md:178-180 (auth §5.1-5.3) never mention check_chain_observation")

sec = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
mat = json.load(open(os.path.join(REPO, "vectors", "refusal-coverage-matrix.json")))["cases"]


def run(c):
    return bss.execute_security_case(copy.deepcopy(c))


rows = []


def probe(cls, label, case_or_result, runners_says, spec_says):
    got = case_or_result if isinstance(case_or_result, tuple) else run(case_or_result)
    shown = got[1] or got[0]
    rows.append((cls, label, runners_says, spec_says, shown))
    print(f"  ({cls}) {label}\n        RUNNERS.md §3.3 => {runners_says:22s} SPEC => {spec_says:28s} reference/vector => {shown}")


print("\n== verify_auth_challenge / verify_auth_upgrade (RUNNERS.md:123 vs SPEC-03:178-181)")
c = copy.deepcopy(sec["bnd-auth-challenge-ttl-exact-120-admit"])
assert "name" not in c["inputs"]["challenge"]["payload"] and run(c) == ("ADMIT", None)
c["inputs"]["chain"]["node_reachable"] = False
probe("ii/iii", "provisional (nameless) valid challenge, node unreachable", c, "CHAIN_UNHEALTHY", "ADMIT (no observation in §5.1/5.3)")

c = copy.deepcopy(sec["d13-c2-auth-salted-bip340-audience-admit"])
assert run(c) == ("ADMIT", None)
c["inputs"]["journal"]["auth_nonces"] = {}
c["inputs"]["chain"]["node_reachable"] = False
probe("ii/iii", "named challenge, unknown nonce AND node unreachable", c, "CHAIN_UNHEALTHY", "AUTH_CHALLENGE_INVALID")

m = [x for x in mat if x["code"] == "AUTH_CHALLENGE_INVALID"][0]
used = [r.get("used") for r in m["inputs"]["journal"]["auth_nonces"].values()]
assert used == [True] and m["expected_refusal"] == "AUTH_CHALLENGE_INVALID"
r = brm.execute_matrix_case(copy.deepcopy(m))
probe("i", "PUBLISHED refusal-coverage-matrix AUTH_CHALLENGE_INVALID (nonce record used=True)", ("REFUSE", r), "INVOKE_REPLAY", "AUTH_CHALLENGE_INVALID")
v = sec["d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay"]
st = v["inputs"]["steps"][-1]
assert st["label"] == "au-nonce-replay-refuse" and st["want_refusal"] == "AUTH_CHALLENGE_INVALID"
assert run(v) == (v["expected_verdict"], v.get("expected_refusal")), "reference no longer reproduces d14-b11"
probe("i", "PUBLISHED d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay step 3 (replayed nonce)", ("REFUSE", st["want_refusal"]), "INVOKE_REPLAY", "AUTH_CHALLENGE_INVALID")

c = copy.deepcopy(sec["bnd-auth-challenge-now-eq-exp-refuse"])
assert run(c) == ("REFUSE", "AUTH_CHALLENGE_EXPIRED")
for rec in c["inputs"]["journal"]["auth_nonces"].values():
    rec["used"] = True
probe("ii/iii", "challenge expired AND its nonce already used", c, "AUTH_CHALLENGE_EXPIRED", "AUTH_CHALLENGE_INVALID")

c = copy.deepcopy(sec["d13-c2-auth-salted-bip340-audience-admit"])
ch = c["inputs"]["chain"]
for k in ("tip_header_time", "tip_first_sight", "tip_median_time_past"):
    ch[k] = ch["now"] - 4000
import seallink_verifier as sv  # noqa: E402
_v = sv.Tier1Verifier()
assert _v.check_chain_observation(sv.ChainView(copy.deepcopy(ch)), risk_class=1) == "CHAIN_TIP_STALE"
assert _v.check_chain_observation(sv.ChainView(copy.deepcopy(ch)), risk_class=2) is None
probe("iii", "named challenge, tip_age = 4000 s (Class 1 limit 3600 s per SPEC-02:178 / RUNNERS.md:52)", c, "CHAIN_TIP_STALE", "CHAIN_TIP_STALE (Class 1)")

print("\n== verify_statement (RUNNERS.md:124 shared row vs SPEC-03 §3.1)")
c = copy.deepcopy(sec["d17-mut-stmt-foreign-own-host-kind-refuse"])
assert run(c) == ("REFUSE", "DEVICE_UNAUTHORIZED")
c["inputs"]["chain"]["now"] = c["inputs"]["statement"]["payload"]["not_before"] - 1
probe("iii", "foreign verifier + own-host statement_kind AND now < not_before", c, "DEVICE_UNAUTHORIZED", "(no order for statements)")

nopin = [cid for cid, cc in sec.items() if cc["runner"] in ("statement", "cert_entry_proof")
         and cc["inputs"].get("device_proof") is not None and "trust_root_pin" not in cc["inputs"]
         and not cc["inputs"].get("is_foreign_service")]
for cid in nopin:
    probe("i", f"PUBLISHED {cid} (device_proof, no trust_root_pin, local)", sec[cid], "NAME_OWNER_MISMATCH", "(code unstated; :102 'requiring non-null')")

nj = [cid for cid, cc in sec.items() if cc["runner"] == "statement" and "journal" not in cc["inputs"] and cc.get("expected_verdict") == "ADMIT"]
print(f"  (i/ii) {len(nj)} PUBLISHED statement ADMIT vectors carry no journal (e.g. {nj[:3]}); RUNNERS.md:124 'mandatory _check_journal (JOURNAL_LOST)'"
      f" => JOURNAL_LOST; SPEC-03:102 'When a FencedJournal is supplied' and RUNNERS.md:161 (journal optional) => ADMIT")
rows.append(("i/ii", "statement without journal", "JOURNAL_LOST", "ADMIT", run(sec[nj[0]])[0]))

base = sec["d7-stmt-device-list-p256-admit"]
c = copy.deepcopy(base)
assert run(c) == ("ADMIT", None) and "trust_root_pin" in c["inputs"]
c["inputs"]["is_foreign_service"] = True
c["inputs"]["chain"]["node_reachable"] = False
probe("iii", "foreign verifier + device-signed statement AND node unreachable", c, "DEVICE_UNAUTHORIZED", "(no order for statements)")

print("\n== Runner input contract (RUNNERS.md:167 documents `upgraded_accounts` for auth_challenge)")
need(RUN, 167, "`expect_registration`, `manifests`, `origin_bundle`, `upgraded_accounts`", "vectors/RUNNERS.md")
for cid, cc in sec.items():
    if cc["runner"] == "auth_challenge" and "account_upgraded" in cc["inputs"]:
        d = copy.deepcopy(cc)
        d["inputs"].pop("account_upgraded")
        print(f"  PUBLISHED {cid} expects {cc['expected_refusal']} via undocumented key `account_upgraded`; "
              f"a harness reading only documented keys => {run(d)}")

differ = [r for r in rows if r[4] != r[2]]
print(f"\n{len(differ)}/{len(rows)} probes differ from RUNNERS.md §3.3")
if len(differ) >= 8:
    print(f"CONFIRMED: on draft.20, {len(differ)}/{len(rows)} probes contradict the RUNNERS.md:123/:124 'fixed normative validation order'; "
          f"{sum(1 for r in differ if r[0] == 'i')} of them are published vectors "
          f"(matrix AUTH_CHALLENGE_INVALID, d14-b11 step 3, {len(nopin)} no-pin device statements) plus {len(nj)} journal-less statement ADMIT vectors")
    sys.exit(0)
print("NOT REPRODUCED: RUNNERS.md §3.3 rows agree with SPEC-03, the vectors and the reference")
sys.exit(1)
