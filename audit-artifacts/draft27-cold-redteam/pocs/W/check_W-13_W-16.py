#!/usr/bin/env python3
"""W-13 (ClauseObject LF exception vs. name values) and W-16 (Turkic case-mapping aliases of `link`).

W-13 expected Class III: SPEC-01:21 grants the LF exception to the *standalone untyped ClauseObject* and states
"All other untyped objects (including name-value objects, which lack a root type) have NO \\n exception"; the
reference parses every name value (current AND superseded) with `jcs_validate(..., allow_typed_lf=False)`
(tools/seallink_verifier.py:4191, :4385, :4650, :7000, :7981, :8289, :17287), i.e. by context, never by shape.
W-16 expected Class III (defence-in-depth gap only): schemas/name-value.schema.json propertyNames deny-list (87 full
case-fold aliases) lacks the per-character ToUpper/ToLower forms with U+0131/U+0130; conforming readers match `link`
exactly (SL-IDEN-002) so only non-conforming case-insensitive readers are affected.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = H.Result("W-13/W-16")
BASE = H.case("bnd-name-resolve-exact-at-height-admit")
OWN, GK, GK2 = rm._kp("w13-owner"), rm._kp("w13-grant"), rm._kp("w13-grant-2")
POL = {"kind": "key", "pk": OWN["comp"]}
REG = {"txid": rm._h32("w13-reg"), "vout": 0}


def resolve(first_val, final_val=None) -> tuple:
    ch = copy.deepcopy(BASE["inputs"]["chain"])
    final_val = final_val if final_val is not None else {"link": {"grant": GK["xonly"]}}
    ch["names"]["id/w13"] = sv.make_name_history("id/w13", REG, POL, first_val, first_height=748000, update_height=749000,
                                                 extra_updates=[{"value": final_val, "txid": rm._h32("w13-upd2"), "confirmed_height": 749500}])
    return H.run(U.case("name_resolve", {"chain": ch, "name": "id/w13"}, normalize=True))


# ---------------------------------------------------------------- W-13
LF_VAL = '{"text":"a\\nb"}'
R.check("W-13 superseded name value {\"text\":\"a\\nb\"} (clause-shaped) refused by context", resolve(LF_VAL), ("REFUSE", "NAME_VALUE_INVALID"))
R.check("W-13 CTRL superseded {\"text\":\"ab\"} accepted", resolve('{"text":"ab"}'), ("ADMIT", None))
R.check("W-13 same bytes as standalone ClauseObject (raw_wire allow_untyped) accepted",
        H.run({"runner": "raw_wire", "inputs": {"raw_bytes_utf8": '{"text":"a\\nb"}', "allow_untyped": True}}), ("ADMIT", None))
R.check("W-13 name-value parser context: jcs_validate(allow_typed_lf=False)",
        sl.jcs_validate(LF_VAL.encode(), max_bytes=520, allow_typed_lf=False), (False, "WIRE_STRING"))

# ---------------------------------------------------------------- W-16
TURK = "lınk"                      # 'lınk'  (U+0131 dotless i)
R.check("W-16 per-character ToUpper folds 'lınk' to LINK (python str.upper)", TURK.upper(), "LINK")
import json  # noqa: E402
with open(os.path.join(U.REPO, "schemas", "name-value.schema.json"), encoding="utf-8") as _f:
    DENY = set(json.load(_f)["propertyNames"]["not"]["enum"])
R.check("W-16 deny-list has 87 entries incl. Kelvin-sign 'linK'", (len(DENY), "linK" in DENY), (87, True))
R.check("W-16 'lınk' / 'lİnk' / 'LİNK' absent from deny-list", [w in DENY for w in (TURK, "lİnk", "LİNK")], [False, False, False])
R.check("W-16 REF resolves {link:K1, lınk:K2} (unknown member ignored; binds only link)",
        resolve('{}', {"link": {"grant": GK["xonly"]}, TURK: {"grant": GK2["xonly"]}}), ("ADMIT", None))
R.check("W-16 CTRL Kelvin-sign alias 'linK' (U+212A) is refused",
        resolve('{}', {"link": {"grant": GK["xonly"]}, "linK": {"grant": GK2["xonly"]}})[0], "REFUSE")

R.finish("CLASS III VERIFIED NO EXPLOIT")
