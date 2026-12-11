"""C-FIX01-OPRET: D27-FIX-01(1) runtime guard (bare opreturn_hex ignored when outputs == {}) vs RUNNERS.md:133 /
conformance/schemas/chainview.schema.json wording.

RUNNERS.md:133: precedence "opreturns[] > 6a outputs{} > deprecated opreturn_hex"; "bare opreturn_hex with empty
outputs: {} is strictly FORBIDDEN for valid/prerequisite transactions and is retained exclusively for malformed-frame
negative fixtures". chainview.schema.json ChainViewTx.opreturn_hex: "NEVER valid as a zero-value SLNK output when
outputs{} is empty". Three readings: (R) reference = ignore (no frame); (F) precedence fallback = parse opreturn_hex
(draft.26 behaviour); (X) "never valid zero-value SLNK output" = frame-invalid. The guard also makes the documented
purpose ("malformed-frame negative fixtures") untestable: a malformed bare frame next to outputs {} is invisible.
This script (1) shows the three readings disagree at the helper level and (2) shows that all 3 remaining pinned rows
with opreturn_hex + outputs {} are insensitive to the reading (no pinned row depends on the guard).
CONFIRMED iff readings disagree on the helper AND every pinned row is insensitive (=> unpinned latent ambiguity).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

T = sv.Tier1Verifier
good = sl.encode_opreturn(0x01, "ab" * 32).hex()
bad = "6a05534c4e4b01ff"  # malformed SLNK frame
for lbl, oh in (("well-formed", good), ("malformed", bad)):
    rec = {"opreturn_hex": oh, "outputs": {}}
    r_ref = T._extract_slnk_bytes_strict(rec)
    r_fb = T._extract_slnk_bytes_strict({"opreturn_hex": oh})
    print(f"{lbl:11s} bare opreturn_hex + outputs {{}}: reference={(r_ref[0].hex() if r_ref[0] else None, r_ref[1])}  fallback-reading={(r_fb[0].hex() if r_fb[0] else None, r_fb[1])}  frame-invalid-reading=(None, True)")
ids = {"d26m-s12d-auth-now-lt-wm-clock-err": 1, "d26m-s12d-auth-rb-now-lt-now-clock-err": 1, "d26-fix15-hs508-boundary-above-tip-refuse": 3}
orig_collect = T._collect_rec_opreturns
orig_extract = T._extract_slnk_bytes_strict


def collect_fb(rec):
    if isinstance(rec, dict) and rec.get("outputs") == {} and rec.get("opreturn_hex"):
        rec = {k: v for k, v in rec.items() if k != "outputs"}
    return orig_collect(rec)


def extract_fi(rec, chain=None):
    for r in (rec, chain.get_tx(rec["txid"]) if chain is not None and isinstance(rec, dict) and isinstance(rec.get("txid"), str) else None):
        if isinstance(r, dict) and r.get("outputs") == {} and r.get("opreturn_hex"):
            return None, True
    return orig_extract(rec, chain)


insensitive = True
for cid, sh in ids.items():
    c = C.load_case(cid, sh)
    a = C.run(c)
    T._collect_rec_opreturns = staticmethod(collect_fb)
    b = C.run(c)
    T._collect_rec_opreturns = staticmethod(orig_collect)
    T._extract_slnk_bytes_strict = staticmethod(extract_fi)
    x = C.run(c)
    T._extract_slnk_bytes_strict = staticmethod(orig_extract)
    print(f"{cid:48s} expected={(c['expected_verdict'], c.get('expected_refusal'))} reference={a} fallback={b} frame-invalid={x}")
    insensitive &= (a == b == x)
r1 = T._extract_slnk_bytes_strict({"opreturn_hex": good, "outputs": {}})
r2 = T._extract_slnk_bytes_strict({"opreturn_hex": good})
C.result(r1 != r2 and insensitive)
