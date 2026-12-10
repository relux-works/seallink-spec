#!/usr/bin/env python3
"""PoC W-02: RUNNERS §5.1 now takes the fido2_wire_checks REFUSE code from `<expected_refusal>`, a member that none of
the 45 items carries (draft.23 stated the literal "WIRE_SIGNATURE").  For the 3 new allowlist-configuration rows the
corpus names no direct-suite code for a "verifier initialization MUST fail closed" failure; the only stated init-failure
mapping (RUNNERS §4.2 init_verifier) is ORIGIN_UNVERIFIED.

Clean-room: RUNNERS.md, SPEC-01, vectors/wire-jcs-and-hashes.json, and the slice-W clean-room FIDO2 library.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_fido as F  # noqa: E402


def bullet(text, prefix):
    lines = text.split("\n")
    for i, l in enumerate(lines, 1):
        if l.startswith(prefix):
            return i, l
    raise KeyError(prefix)


def main():
    d24 = open("vectors/RUNNERS.md", encoding="utf-8").read()
    d23 = subprocess.run(["git", "show", "945e99c:vectors/RUNNERS.md"], capture_output=True, text=True, check=True).stdout
    ln, b24 = bullet(d24, "- `fido2_wire_checks[]`")
    _, b23 = bullet(d23, "- `fido2_wire_checks[]`")
    m24 = re.search(r'`"REFUSE"` / ([^)]+)\)', b24)
    # X2 d25 adapter: draft.25 rewrote the bullet as `verdict = "REFUSE"`, `refusal_code = "WIRE_SIGNATURE"` (D25-FIX-14 / M10)
    code24 = m24.group(1) if m24 else ('literal "WIRE_SIGNATURE"' if 'refusal_code = "WIRE_SIGNATURE"' in b24 else '<none>')
    code23 = re.search(r'`"REFUSE"` / ([^)]+)\)', b23).group(1)
    print("RUNNERS.md:%d (draft.24) REFUSE code source: %s ; draft.23: %s" % (ln, code24, code23))
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    items = w["fido2_wire_checks"]
    refuse = [it for it in items if it["expected_valid"] is False]
    with_field = [it["id"] for it in items if "expected_refusal" in it]
    print("fido2_wire_checks: %d items, %d expected_valid=false, %d carry expected_refusal" % (len(items), len(refuse), len(with_field)))
    # sections where RUNNERS uses <expected_refusal>: does their data carry the member?
    sec = {"namecoin_prefix_scripts.negative": None, "opreturn_negative": None, "script_policies_negative": None}
    l = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    sec["namecoin_prefix_scripts.negative"] = all("expected_refusal" in x for x in l["namecoin_prefix_scripts"]["negative"])
    sec["opreturn_negative"] = all("expected_refusal" in x for x in l["opreturn_negative"])
    sec["script_policies_negative"] = all("expected_refusal" in x for x in l["script_policies_negative"])
    c = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    sec["negative_guardian_consistency_fixtures"] = all("expected_refusal" in x for x in c["negative_guardian_consistency_fixtures"])
    print("other <expected_refusal> sections carry the member: %s" % sec)
    # SPEC-01:72 is the only remaining code source
    spec = open("spec/SPEC-01-wire-and-crypto.md", encoding="utf-8").read().split("\n")
    s72 = next(i for i, t in enumerate(spec, 1) if "EVERY FIDO2 signature entry MUST satisfy ALL of the following rules" in t)
    s92 = next(i for i, t in enumerate(spec, 1) if "verifier initialization MUST fail closed" in t)
    r208 = next(i for i, t in enumerate(d24.split("\n"), 1) if t.startswith("| `init_verifier` |"))
    print("SPEC-01:%d 'WIRE_SIGNATURE on any failure'; SPEC-01:%d 'verifier initialization MUST fail closed' (no code); "
          "RUNNERS.md:%d init_verifier: 'ANY constructor configuration validation failure maps uniformly to REFUSE / "
          "ORIGIN_UNVERIFIED in this harness runner'" % (s72, s92, r208))
    init_rows = []
    for it in items:
        try:
            F.validate_allowed_origins(it.get("allowed_origins", ()))
        except F.ConfigError as e:
            init_rows.append((it["id"], str(e)[:90]))
    print("rows whose failure is a verifier-initialization failure: %s" % init_rows)
    canon = {}
    _nd = "audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson"  # X2: diagnostic only, absent here
    for line in (open(_nd, encoding="utf-8") if os.path.exists(_nd) else []):
        r = json.loads(line)
        if r["suite"] == "wire-jcs-and-hashes.json" and r["id"].startswith("fido2_wire_checks#"):
            canon[r["id"].split("#", 1)[1]] = (r["verdict"], r["refusal_code"])
    print("canonical codes of the init rows (diagnostic): %s" % [canon.get(i) for i, _ in init_rows])
    alt = sum(1 for i, _ in init_rows if canon.get(i) != ("REFUSE", "ORIGIN_UNVERIFIED"))
    print("X2 d25: RUNNERS states the init-failure rows refuse WIRE_SIGNATURE in this suite vs ORIGIN_UNVERIFIED in init_verifier:", "vs `\"ORIGIN_UNVERIFIED\"` in the `init_verifier` runner" in b24)
    confirmed = ("expected_refusal" in code24 and '"WIRE_SIGNATURE"' in code23 and len(refuse) == 36
                 and not with_field and all(sec.values()) and len(init_rows) == 3 and alt == 3)
    if confirmed:
        print("RESULT: CONFIRMED RUNNERS.md:%d takes the code from <expected_refusal>, absent from 45/45 items "
              "(36 REFUSE rows; draft.23 said \"WIRE_SIGNATURE\"); 3 new rows fail at verifier initialization, for which "
              "the only stated mapping (RUNNERS.md:%d) gives ORIGIN_UNVERIFIED, not the canonical WIRE_SIGNATURE" % (ln, r208))
        return 0
    print("RESULT: NOT-CONFIRMED (%s %s %d %d %d)" % (code24, code23, len(refuse), len(with_field), len(init_rows)))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
