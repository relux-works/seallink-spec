#!/usr/bin/env python3
"""PoC: name-value alias refusal uses Python FULL case folding (`str.casefold()`), not the 71 SIMPLE case-fold
aliases enumerated by prose + schema -> owner-defined keys such as "noﬆr" (U+FB06) make the whole name unresolvable
in the reference while prose/schema say they are unknown members that MUST be ignored.

Prose (spec/SPEC-03-identity-and-custody.md:17, SL-IDEN-002):
  "refusing duplicate keys and all 71 Unicode simple case-fold aliases of `link`, `m`, and `nostr` (explicitly
   enumerated in `schemas/name-value.schema.json`) with `WIRE_DUPLICATE` ... and MUST ignore unknown owner-defined
   top-level members."
Schema: schemas/name-value.schema.json propertyNames.not.enum = exactly 71 strings (no U+FB05 / U+FB06 forms).
Reference: tools/seallink_verifier.py:2087
  if any(k not in ("link", "m", "nostr") and k.casefold() in ("link", "m", "nostr") for k in val_obj): WIRE_DUPLICATE
  -> "ﬆ"/"ﬅ" full-fold to "st", so 2 x 2^3 = 16 additional keys are refused.
"""
from __future__ import annotations

import copy
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    fx = copy.deepcopy(rm._base_invocation_fixture())
    reg, opol = fx["_alice_reg"], fx["_alice_owner_pol"]
    gr = fx["_keys"]["alice_gr"]["xonly"]
    v = sv.Tier1Verifier()

    def resolve(extra_key: str | None) -> str:
        nval = {"link": {"grant": gr}}
        if extra_key is not None:
            nval[extra_key] = "x"
        ch = copy.deepcopy(fx["chain"])
        ch["names"]["id/alice"] = sv.make_name_history("id/alice", reg, opol, nval)
        _, err = v.resolve_name("id/alice", sv.ChainView(ch))
        return err or "ADMIT"

    schema = json.loads((ROOT / "schemas" / "name-value.schema.json").read_text(encoding="utf-8"))
    enum = set(schema["propertyNames"]["not"]["enum"])
    print("prose : spec/SPEC-03-identity-and-custody.md:17  (71 simple case-fold aliases, enumerated in schema; unknown members ignored)")
    print("code  : tools/seallink_verifier.py:2087  (str.casefold() = FULL case folding)")
    print(f"schema: propertyNames.not.enum has {len(enum)} entries")
    print()

    controls = [("x-owner-defined", "ADMIT"), ("Link", "WIRE_DUPLICATE"), ("linK", "WIRE_DUPLICATE"), ("noſtr", "WIRE_DUPLICATE")]
    controls_ok = True
    for key, want in controls:
        got = resolve(key)
        controls_ok &= got == want and ((key in enum) == (want == "WIRE_DUPLICATE"))
        print(f"control key {key!r:20} in 71-enum={key in enum!s:5} prose={want:15s} reference={got}")

    # All keys whose FULL case fold is "nostr" via the st-ligatures U+FB05 / U+FB06
    extra: list[str] = []
    for lig in ("ﬅ", "ﬆ"):
        for n, o, r in itertools.product("nN", "oO", "rR"):
            extra.append(f"{n}{o}{lig}{r}")
    refused = 0
    for key in extra:
        schema_err = sv.validate_against_schema("schemas/name-value.schema.json", {"link": {"grant": gr}, key: "x"})
        got = resolve(key)
        if key not in enum and schema_err is None and got == "WIRE_DUPLICATE":
            refused += 1
    sample = extra[0]
    print()
    print(f"sample key {sample!r} (n,o,U+FB05,r): casefold()={sample.casefold()!r} in 71-enum={sample in enum} "
          f"schema={'valid' if sv.validate_against_schema('schemas/name-value.schema.json', {'link': {'grant': gr}, sample: 'x'}) is None else 'invalid'} "
          f"prose=ADMIT (unknown member ignored) reference={resolve(sample)}")
    print(f"keys outside the 71-alias enum, schema-valid, yet refused WIRE_DUPLICATE by reference: {refused}/{len(extra)}")

    confirmed = controls_ok and len(enum) == 71 and refused == len(extra) == 16
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
