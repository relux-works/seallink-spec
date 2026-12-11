#!/usr/bin/env python3
"""W-07 — JCS keys / in-operands ordered by UTF-16 code units vs. code-point/UTF-8 sorters (expected Class III).

Spec: SPEC-01:22 (RFC 8785, "object keys sorted by UTF-16 code units"), SPEC-01:173/:248 (in/not_in operands strictly
ascending in UTF-16 code units). Code: tools/seallink_ref.py:272-273 (`_utf16_sort_key = s.encode("utf-16-be")`),
jcs_validate re-encode-and-compare (:629-632), validate_predicate (:3347). The published conformance vector
vectors/wire-jcs-and-hashes.json `jcs-utf16-key-order` (U+1F512 before U+E000) already fails any code-point/UTF-8
sorter, so a clean-room stack that passes the suite cannot carry the split.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("W-07")
EMO, TIL = "\U0001F600", "～"   # UTF-16: D83D.. < FF5E ; code point / UTF-8: FF5E < 1F600
R.check("python code-point sort puts U+FF5E first (the trap)", sorted([EMO, TIL]), [TIL, EMO])
utf16 = ('{"' + EMO + '":1,"' + TIL + '":2}').encode()
cpord = ('{"' + TIL + '":2,"' + EMO + '":1}').encode()
R.check("REF accepts UTF-16 key order", sl.jcs_validate(utf16)[0], True)
R.check("REF rejects code-point key order", sl.jcs_validate(cpord), (False, "WIRE_NOT_CANONICAL"))
R.check("REF in-operand UTF-16 order valid", sl.validate_predicate({"in": [EMO, TIL]}), True)
R.check("REF in-operand code-point order invalid (WIRE_CONSTRAINT path)", sl.validate_predicate({"in": [TIL, EMO]}), False)

with open(os.path.join(U.REPO, "vectors", "wire-jcs-and-hashes.json"), encoding="utf-8") as f:
    wj = json.load(f)
vec = next(v for v in wj["jcs_positive"] if v["id"] == "jcs-utf16-key-order")
raw = vec["input_utf8"].encode("utf-8")
R.check("published vector jcs-utf16-key-order is canonical in REF", sl.jcs_validate(raw)[0], True)
obj = json.loads(raw)
cp_reencode = ("{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + json.dumps(obj[k], ensure_ascii=False, separators=(",", ":"))
                              for k in sorted(obj)) + "}").encode()
R.check("a code-point sorter re-encodes that vector differently (=> fails conformance)", cp_reencode != raw, True)

R.finish("CLASS III VERIFIED NO EXPLOIT")
