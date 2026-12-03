#!/usr/bin/env python3
"""
PoC WIRE-07: the runner contract (vectors/RUNNERS.md + schemas/runner-contract.schema.json) does not describe
what the reference runner actually does - hidden defaults, undocumented inputs used by published cases, and a
different evaluation order - although RUNNERS.md claims to be the "complete, language-independent execution
contract" (line 8) with "Explicit Verifier Defaults (Zero Hidden Implicit Behavior)" (§2, line 28).

Shown by running the real reference runner (tools/build_security_suite.py::execute_security_case):

 (a) Hidden default journal.  For `auth_upgrade` and `session_lifecycle` an ABSENT `journal` input silently
     becomes a fresh empty journal with a reference-private seeded id (build_security_suite.py:546 `_h32("au-j")`,
     :831 `_h32("sl-j")`), whereas an explicit `null` means "no journal".  RUNNERS.md lists `journal` as optional
     for both runners (lines 167, 209) and gives no default (§2 table has no `journal` row); SPEC-03 §5
     (spec/SPEC-03-identity-and-custody.md:178) says "omitting `journal` refuses `JOURNAL_LOST` uniformly".
     Published case `d13-c2-auth-upgrade-audience-mismatch-refuse` omits `journal` and expects
     AUTH_CHALLENGE_INVALID; a harness that passes "no journal" gets JOURNAL_LOST.
 (b) Default drift.  RUNNERS.md §2 (line 40): max name-history walk entries default `16384`; the security runner
     constructs the verifier with `max_history_steps = 4096` (build_security_suite.py:76) while the matrix runner
     (build_refusal_matrix.py:1622-1631) leaves the profile default 16384.
 (c) Inputs that published cases use but RUNNERS.md never lists for that runner (neither in the §4 runner
     tables nor as a global key of the §2 defaults table).
 (d) `raw_wire` object mode: RUNNERS.md §4.1 (line 143) says the size cap is checked while canonicalising and the
     `expected_type` check happens "at Step 6"; the reference runs the whole pipeline first
     (build_security_suite.py:332-336, seallink_verifier.py:1948-1954), so an object that is both of the wrong
     type and schema-invalid yields WIRE_MEMBER, not WIRE_TYPE, and an oversize + invalid object yields the
     pipeline code, not WIRE_SIZE.
 (e) RUNNERS.md §3.3 "Fixed Normative Validation Order" row for `verify_auth_challenge` / `verify_auth_upgrade`
     (line 122: "Wire -> network/genesis -> check_chain_observation -> _check_journal -> service_id/... ->
     nonce anti-replay (INVOKE_REPLAY) -> ...") does not describe the reference, nor SPEC-03 §5 item 1
     (spec/SPEC-03-identity-and-custody.md:178, "AUTH_CHALLENGE_INVALID on any mismatch or unknown/reused
     nonce"): a reused nonce refuses AUTH_CHALLENGE_INVALID (never INVOKE_REPLAY), the challenge-record check
     runs BEFORE chain observation (seallink_verifier.py:4094-4110 vs :4168), and provisional key-only auth
     never calls check_chain_observation at all.
 (f) `init_verifier`: RUNNERS.md §4.2 (line 151) says "bare strings without NamePin structure -> REFUSE /
     ORIGIN_UNVERIFIED"; SPEC-04 §2 (spec/SPEC-04-origin-and-guardianship.md:35) says "bare name strings remain a
     backwards-compatible shorthand", the runner-contract `TrustedOriginIssuerPin` is `oneOf [NameStr, object]`
     and the reference ADMITs a bare valid NameStr.  The runner also maps EVERY constructor error to
     ORIGIN_UNVERIFIED (build_security_suite.py:60-61), so published cases mandate ORIGIN_UNVERIFIED for an invalid
     `enabled_modules` list or an invalid `binding_profile` - behaviour RUNNERS.md never mentions.
"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import os
import re
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    mat = json.loads((ROOT / "vectors" / "refusal-coverage-matrix.json").read_text(encoding="utf-8"))["cases"]
    by_id = {c["id"]: c for c in sec}
    md = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    ok = True

    # ---------------------------------------------------------------- (a) hidden default journal
    print("(a) hidden default journal")
    c = by_id["d13-c2-auth-upgrade-audience-mismatch-refuse"]
    assert "journal" not in c["inputs"]
    got_absent = bss.execute_security_case(c)
    c_null = copy.deepcopy(c)
    c_null["inputs"]["journal"] = None
    got_null = bss.execute_security_case(c_null)
    print(f"    {c['id']}: `journal` key absent -> reference {got_absent} (vector expects ({c['expected_verdict']}, {c['expected_refusal']}))")
    print(f"    same case with explicit \"journal\": null -> reference {got_null}")
    omit = collections.Counter((x["runner"], x["expected_verdict"], x["expected_refusal"]) for x in sec if x["runner"] in ("auth_upgrade", "session_lifecycle") and "journal" not in x["inputs"])
    print("    published cases relying on the seeded default journal:", dict(omit))
    src = (ROOT / "tools" / "build_security_suite.py").read_text(encoding="utf-8").split("\n")
    print("    build_security_suite.py:546:", src[545].strip()[:150])
    print("    build_security_suite.py:831:", src[830].strip()[:150])
    sec2 = md[md.index("## 2. Explicit Verifier Defaults"):md.index("### 2.1 Module Selection")]
    has_journal_default_row = bool(re.search(r"\|[^|\n]*\| `journal` \|", sec2))
    print("    RUNNERS.md §2 defaults table has a `journal` row:", has_journal_default_row)
    ok &= got_absent == ("REFUSE", "AUTH_CHALLENGE_INVALID") and got_null == ("REFUSE", "JOURNAL_LOST") and not has_journal_default_row and sum(omit.values()) >= 5

    # ---------------------------------------------------------------- (b) default drift
    print("(b) max name-history default: RUNNERS.md §2 vs the two reference runners")
    captured = {}
    orig_init = sv.Tier1Verifier.__init__

    def spy(self, *a, **kw):
        orig_init(self, *a, **kw)
        captured.setdefault("vals", []).append(self.max_history_steps)

    sv.Tier1Verifier.__init__ = spy
    try:
        bss.execute_security_case(by_id["d14-b03-jcs-reject-nan"])
        sec_default = captured["vals"][-1]
        rm.execute_matrix_case(next(x for x in mat if x["runner"] == "wire_raw"))
        mat_default = captured["vals"][-1]
    finally:
        sv.Tier1Verifier.__init__ = orig_init
    row = next(ln for ln in md.split("\n") if ln.startswith("| Max name-history walk entries"))
    print("    RUNNERS.md §2:", row)
    print(f"    security runner verifier.max_history_steps = {sec_default}; matrix runner verifier.max_history_steps = {mat_default}")
    ok &= sec_default == 4096 and mat_default == 16384 and "`16384`" in row

    # ---------------------------------------------------------------- (c) undocumented inputs used by published cases
    print("(c) inputs used by published cases that RUNNERS.md lists neither for the runner (§4) nor as a global default key (§2)")
    table = {}
    for line in md.split("\n"):
        m = re.match(r"\| `([a-z0-9_]+)` \| ([^|]+) \| ([^|]*) \| ([^|]*) \| ", line)
        if m:
            table[m.group(1)] = set(re.findall(r"`([A-Za-z0-9_]+)`", m.group(3) + m.group(4)))
    # keys of the §2 "Explicit Verifier Defaults" table are global inputs for every runner
    global_keys = set()
    for ln in sec2.split("\n"):
        cols = ln.split("|")
        if len(cols) >= 4:
            global_keys |= set(re.findall(r"`([A-Za-z0-9_]+)`", cols[2]))
    used = collections.defaultdict(collections.Counter)
    for x in sec:
        used[x["runner"]].update(x["inputs"].keys())
    undocumented = {r: {k: n for k, n in ks.items() if k not in table.get(r, set()) and k not in global_keys} for r, ks in used.items()}
    undocumented = {r: d for r, d in undocumented.items() if d}
    for r, d in sorted(undocumented.items()):
        print(f"    {r:24s} {d}")
    n_undoc = sum(len(d) for d in undocumented.values())
    ok &= n_undoc >= 8 and "require_custody_chain" in undocumented.get("issuer_role", {}) and "binding_profile" in undocumented.get("init_verifier", {})

    # ---------------------------------------------------------------- (d) raw_wire object-mode order
    print("(d) raw_wire object mode: order of expected_type / max_wire_bytes vs the pipeline")
    card = by_id["d7-obj-card-valid-admit"]["inputs"]["object"]
    row143 = next(ln for ln in md.split("\n") if ln.startswith("| `raw_wire`"))
    print("    RUNNERS.md §4.1:", row143[row143.index("If raw bytes"):][:230])
    case_t = {"runner": "raw_wire", "module": "core", "inputs": {"object": dict(card, bogus_member=1), "expected_type": "seallink-manifest/1"}}
    got_t = bss.execute_security_case(case_t)
    print(f"    valid card + unknown member, expected_type=seallink-manifest/1 -> reference {got_t}; RUNNERS.md order (type check at Step 6) -> ('REFUSE', 'WIRE_TYPE')")
    case_s = {"runner": "raw_wire", "module": "core", "inputs": {"object": dict(card, bogus_member=1), "max_wire_bytes": 16}}
    got_s = bss.execute_security_case(case_s)
    print(f"    same object, max_wire_bytes=16 -> reference {got_s}; RUNNERS.md order (size checked while canonicalising) -> ('REFUSE', 'WIRE_SIZE')")
    ok &= got_t == ("REFUSE", "WIRE_MEMBER") and got_s == ("REFUSE", "WIRE_MEMBER")

    # ---------------------------------------------------------------- (e) RUNNERS.md §3.3 auth order row
    print("(e) RUNNERS.md §3.3 fixed order for verify_auth_challenge vs reference")
    row122 = next(ln for ln in md.split("\n") if ln.startswith("| **`verify_auth_challenge` / `verify_auth_upgrade`"))
    print("    RUNNERS.md §3.3:", row122[row122.index("| Wire"):][:260])
    named = by_id["d13-c2-auth-salted-p256-admit"]
    prov = by_id["bnd-auth-challenge-ttl-exact-120-admit"]
    assert "name" in named["inputs"]["challenge"]["payload"] and "name" not in prov["inputs"]["challenge"]["payload"]

    def unhealthy(cx):
        cx = copy.deepcopy(cx)
        cx["inputs"]["chain"]["in_ibd"] = True
        return cx

    def used_nonce(cx):
        cx = copy.deepcopy(cx)
        cx["inputs"]["journal"]["auth_nonces"][cx["inputs"]["challenge"]["payload"]["nonce"]]["used"] = True
        return cx

    r_base = (bss.execute_security_case(named), bss.execute_security_case(prov))
    r_unh = bss.execute_security_case(unhealthy(named))
    r_used = bss.execute_security_case(used_nonce(named))
    r_both = bss.execute_security_case(used_nonce(unhealthy(named)))
    r_prov_unh = bss.execute_security_case(unhealthy(prov))
    print(f"    baselines (named, provisional)                         -> {r_base}")
    print(f"    named, chain in_ibd=true                               -> {r_unh}")
    print(f"    named, nonce already used                              -> {r_used}   (RUNNERS.md row: INVOKE_REPLAY)")
    print(f"    named, in_ibd=true AND nonce already used              -> {r_both}   (RUNNERS.md order: CHAIN_UNHEALTHY first)")
    print(f"    provisional (no name), chain in_ibd=true               -> {r_prov_unh}   (RUNNERS.md order: check_chain_observation is stage 3)")
    ok &= (r_unh == ("REFUSE", "CHAIN_UNHEALTHY") and r_used == ("REFUSE", "AUTH_CHALLENGE_INVALID") and r_both == ("REFUSE", "AUTH_CHALLENGE_INVALID")
           and r_prov_unh == ("ADMIT", None) and "INVOKE_REPLAY" in row122)

    # ---------------------------------------------------------------- (f) init_verifier
    print("(f) init_verifier")
    row151 = next(ln for ln in md.split("\n") if ln.startswith("| `init_verifier`"))
    print("    RUNNERS.md §4.2:", row151[row151.index("Validates"):][:120])
    r_bare = bss.execute_security_case({"runner": "init_verifier", "module": "core", "inputs": {"trusted_origin_issuer_pins": ["id/registry"]}})
    print(f"    trusted_origin_issuer_pins = [\"id/registry\"] (bare valid NameStr) -> reference {r_bare}")
    non_pin = [(x["id"], x["expected_refusal"]) for x in sec if x["runner"] == "init_verifier" and x["expected_verdict"] == "REFUSE"
               and not x["inputs"].get("trusted_origin_issuer_pins")]
    print(f"    published init_verifier REFUSE cases with NO pins at all (error is in enabled_modules / binding_profile): {len(non_pin)} -> codes {sorted(set(c for _, c in non_pin))}")
    ok &= r_bare == ("ADMIT", None) and "bare strings" in row151 and len(non_pin) >= 5 and {c for _, c in non_pin} == {"ORIGIN_UNVERIFIED"}

    if ok:
        print(f"CONFIRMED: reference runner uses a hidden seeded journal default (5 published cases), a 4096 history default vs documented 16384, {n_undoc} undocumented inputs used by published cases, and a raw_wire object-mode order that differs from RUNNERS.md")
        return 0
    print("NOT REPRODUCED: runner behaviour matches RUNNERS.md")
    return 1


if __name__ == "__main__":
    sys.exit(main())
