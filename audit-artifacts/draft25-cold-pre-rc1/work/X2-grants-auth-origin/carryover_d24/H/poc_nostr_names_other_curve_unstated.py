#!/usr/bin/env python3
"""H-01 PoC: canonical row `d24-fix13-f10-nostr-other-offcurve-refuse` (NDJSON 3201, REFUSE NAME_VALUE_INVALID) rests on
an unstated rule (secp256k1 curve validation of nostr.names.<other>). The normative corpus says only names._ is read,
restricts SL-IDEN-003 to names._, and enumerates the name-value checks without curve validation; the schema pattern
accepts the off-curve value. Removing only the reference's names.<other> curve loop flips the row to ADMIT.

Run from the repo root: <venv-python> -P -s audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/poc_nostr_names_other_curve_unstated.py
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import json, re, sys
from pathlib import Path
try:
    HERE = Path(__file__).resolve().parent
    sys.path.insert(0, str(HERE))
    import hharness as H
    sl, sv = H.sl, H.sv
    ROOT = H.ROOT
    CID = "d24-fix13-f10-nostr-other-offcurve-refuse"
    case = H.load_cases([CID])[CID]
    # 1. Canonical expectation and reference outcome
    exp = H.expected(case); got = H.run(case)
    print(f"[1] {CID}: expected={exp} reference={got}")
    # 2. The value under test: nostr.names.bob = 00..00 (x = 0 is not on secp256k1)
    upd = case["inputs"]["chain"]["names"][case["inputs"]["name"]]["updates"][-1]
    val = json.loads(sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))["value_bytes"])
    bob = val["nostr"]["names"]["bob"]
    print(f"[2] name value nostr.names = {val['nostr']['names']}; is_valid_xonly_pubkey(bob)={sl.is_valid_xonly_pubkey(bob)}")
    # 3. Step-8 style schema validation of the name value passes (pattern-only XOnlyPubkey64)
    sch_err = sv.validate_against_schema("schemas/name-value.schema.json", val, require_jsonschema=True)
    print(f"[3] schemas/name-value.schema.json validation error: {sch_err} (None = schema-valid)")
    # 4. Text anchors (read from the corpus, verbatim substrings)
    s03 = (ROOT / "spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8").splitlines()
    s02 = (ROOT / "spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    reg = json.loads((ROOT / "registry/refusal-codes.json").read_text(encoding="utf-8"))
    a1 = 'Only `"_"` is read' in s03[22]
    a2 = "**`names._` strictly** — never arbitrary `names.<other>`!" in s03[42]
    a3 = ("+ `schemas/name-value.schema.json` (plus `SL-IDEN-003` key-disjointness" in s02[137]
          and "`NAME_VALUE_INVALID` on UTF-8 / `521..1023`-byte / other JCS / schema / disjointness violations" in s02[137])
    nvi = next(c["description"] for c in reg["codes"] if c["code"] == "NAME_VALUE_INVALID")
    a4 = "nostr" not in nvi and "curve" not in nvi
    corpus = [ROOT / p for p in ("spec", "profiles", "registry", "schemas")]
    hits = []
    for d in corpus:
        for f in sorted(d.rglob("*")):
            if f.is_file() and "drafts" not in f.parts and f.suffix in (".md", ".json"):
                for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                    if re.search(r"names\.<", line) and re.search(r"curve|on-curve|valid secp256k1|is_valid", line):
                        hits.append(f"{f.relative_to(ROOT)}:{i}")
    print(f"[4] SPEC-03:23 'Only \"_\" is read'={a1}; SPEC-03:43 names._-only disjointness={a2}; "
          f"SPEC-02:138 enumerated name-value checks without curve validation={a3}; registry NAME_VALUE_INVALID omits nostr/curve={a4} ({nvi!r}); "
          f"corpus lines stating curve validation for names.<k>: {hits}")
    # 5. Reference with ONLY the names.<other> curve loop removed (text-literal reading) -> ADMIT
    orig = sv.Tier1Verifier._check_name_value_disjointness.__func__
    def text_literal(cls, val_obj, owner_policy):
        v2 = json.loads(json.dumps(val_obj))
        nn = (v2.get("nostr") or {}).get("names") if isinstance(v2.get("nostr"), dict) else None
        if isinstance(nn, dict):
            for k in [k for k in nn if k != "_"]:
                del nn[k]  # names.<other> carries zero SealLink semantics under SPEC-03:23/:43 and SPEC-02:138
        return orig(cls, v2, owner_policy)
    sv.Tier1Verifier._check_name_value_disjointness = classmethod(text_literal)
    try:
        got_literal = H.run(case)
    finally:
        sv.Tier1Verifier._check_name_value_disjointness = classmethod(orig)
    print(f"[5] reference minus the unstated names.<other> curve check -> {got_literal}")
    confirmed = (got == exp == ("REFUSE", "NAME_VALUE_INVALID") and not sl.is_valid_xonly_pubkey(bob) and sch_err is None
                 and a1 and a2 and a3 and a4 and not hits and got_literal == ("ADMIT", None))
    if confirmed:
        print("RESULT: CONFIRMED -- NDJSON row d24-fix13-f10-nostr-other-offcurve-refuse needs a curve check on nostr.names.<other> that no normative text states (text says only names._ is read); the text-literal reading ADMITs")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- row outcome is derivable from the corpus or the reference does not depend on the rule")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
