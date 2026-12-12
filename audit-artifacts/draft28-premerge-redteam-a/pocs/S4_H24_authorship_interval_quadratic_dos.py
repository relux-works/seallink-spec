"""S4-H24 -- verify_log_fraud authorship-interval scan is quadratic in the issuer's name history (CPU DoS).

ID(s):     S4-H24
Class:     I  (reference implementation; the spec requires testing every policy segment but not
           re-resolving the whole name history once per segment).
Severity:  MEDIUM (unauthenticated, unbudgeted CPU exhaustion of any verifier that processes public
           fraud proofs; attacker cost = one cheap on-chain NAME_UPDATE per block on its own name plus
           its own 0x14 log; no integrity impact).

Claim.  `seallink-log-fraud/1` is an unsigned, publicly submittable proof.  For Modes 2c/3/4 the reference
evaluates rec_b authorship with `_check_log_authorship` (tools/seallink_verifier.py:14767-14829): it builds
`heights = {h_prev, h_target} U {every update height in (h_prev, h_target)}` and, for EACH height, calls
`resolve_name(..., require_history=True, at_height=height)` (which walks and classifies the full update
history up to that height, :4479ff) plus `_verify_rebound_pin`, and only exits early on a successful
signature.  A record whose signature fails at every segment therefore costs O(N^2) in the number N of
issuer name updates inside the window; there is no cap besides the 16,384-entry history limit, and none of
`max_total_0x14_steps` / `max_history_steps` bounds the number of segments.  An attacker who owns an issuer
name performs one NAME_UPDATE per block (identical value, so there is only ONE distinct policy), runs its
own log, anchors a genesis Mode 3 proof whose rec_b is signed by a stranger, and submits the (tiny) proof
to victims.  This PoC measures the reference on the official public case runner: N = 30/60/120 interval
updates, wall time grows ~4x per doubling; extrapolated to N = 16,384 the single proof costs days of CPU.
The paired control uses the SAME chain (same N updates) with a validly signed rec_b: the loop exits at
the first segment and verification is fast, so the cost is the per-segment re-resolution, not chain size.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:238 ("Test the signature against every owner and
               role policy active in the closed interval ... every intervening policy change"),
               :222 (fraud proofs are unsigned / publicly verifiable), :192 (only 0x14 UTXO steps budgeted).
Code anchors:  tools/seallink_verifier.py:14782-14828 (per-height resolve_name loop),
               :15444-15464 (Mode 3 genesis h_0 -> _check_sig_window), :4479 (resolve_name).
Minimal fix:   Resolve the history once per call (single forward pass collecting the distinct
               (owner_policy, link.<role>) segments with their first height), deduplicate identical
               policies, verify each distinct policy's signature set once, evaluate the 0x0b inclusion
               guard per segment arithmetically, and add an explicit per-call segment budget.
"""
import copy
import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-H24"
BASE = "d17-mut-fraud-genesis-rec-b-h0g-eq-hb-admit"
# Fixture keys are derived with the public test-vector KDF (tools/build_draft11_suite.py:34-36 label scheme).
ROLE_SK = sl.deterministic_privkey("d11:e11-hg-eq-role")


def base_case():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    return copy.deepcopy(next(c for c in doc["cases"] if c["id"] == BASE))


def with_history(case, n_updates):
    """Give the attacker's issuer name n_updates owner-authored self-updates at distinct heights in [h_0, h_b]."""
    case = copy.deepcopy(case)
    inp = case["inputs"]
    fraud, chain = inp["fraud"], inp["chain"]
    iss = fraud["cp_b"]["payload"]["issuer"]
    old = chain["names"][iss["name"]]
    value = json.loads(sl.parse_name_output(bytes.fromhex(old["updates"][-1]["output_script_hex"]))["value"])
    h_b = chain["txs"][fraud["cp_b_txid"]]["confirmed_height"]
    first = h_b - n_updates - 2
    extra = [{"txid": sl.sha256(b"audit-s4h24-upd-%d" % i).hex(), "confirmed_height": first + 1 + i, "value": value}
             for i in range(1, n_updates + 1)]
    hist = sv.make_name_history(iss["name"], iss["registration"], iss["owner_policy"], value,
                                first_height=first, update_height=first + 1, firstupdate_self_funded=True,
                                extra_updates=extra)
    by_h = {h: bh for bh, h in chain["blocks"].items()}
    for upd in hist["updates"]:
        h = upd["confirmed_height"]
        bh = by_h.get(h) or sl.sha256(b"audit-s4h24-blk-%d" % h).hex()
        chain["blocks"][bh] = h
        by_h[h] = bh
        upd["block_hash"] = bh
        upd["block_time"] = chain["now"] - (chain["tip_height"] - h) * 600
    chain["names"][iss["name"]] = hist
    return case


def with_valid_rec_b(case):
    """Control: re-sign rec_b with the issuer's own link.notary key and re-anchor cp_b (public helpers only)."""
    case = copy.deepcopy(case)
    inp = case["inputs"]
    fraud, chain = inp["fraud"], inp["chain"]
    rec = sl.sign_envelope(fraud["rec_b"]["payload"], [ROLE_SK])
    key = fraud["smt_proof_b"]["key_str"]
    kv = {key: sl.content_addr(rec)}
    cp_p = {**fraud["cp_b"]["payload"], "denials_root": sl.smt_root(kv)}
    cp = sl.sign_envelope(cp_p, [ROLE_SK])
    chain["txs"][fraud["cp_b_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp)).hex()
    fraud.update(rec_b=rec, cp_b=cp, smt_proof_b=sl.smt_prove(kv, key))
    return case


def timed(case):
    t0 = time.perf_counter()
    res = bss.execute_security_case(case)
    return res, time.perf_counter() - t0


def main() -> int:
    base = base_case()
    fraud = base["inputs"]["fraud"]
    assert sl.xonly_pubkey(ROLE_SK) == fraud["cp_b"]["payload"]["issuer"]["role_policy"]["pks"][0]
    assert fraud["rec_b"]["signatures"]["policy"]["pks"][0] != sl.xonly_pubkey(ROLE_SK), "rec_b is stranger-signed"

    res0, t0 = timed(copy.deepcopy(base))
    print(f"unmutated vector ({BASE}): {res0} in {t0:.2f}s")
    ok = res0 == ("ADMIT", None)

    sizes = (30, 60, 120)
    times = {}
    for n in sizes:
        case = with_history(base, n)
        assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", case["inputs"]["fraud"], require_jsonschema=True) is None
        res, dt = timed(case)
        times[n] = dt
        print(f"stranger-signed rec_b, {n:4d} issuer updates inside [h_0, h_b]: {res} in {dt:7.2f}s")
        ok &= res == ("ADMIT", None)
    exps = [math.log2(times[b] / times[a]) for a, b in zip(sizes, sizes[1:])]
    print(f"scaling exponents per doubling: {[round(e, 2) for e in exps]} (1.0 = linear, 2.0 = quadratic)")
    per_unit = times[sizes[-1]] / (sizes[-1] ** 2)
    for n in (1000, 16384):
        print(f"  extrapolated single-proof cost at N={n}: ~{per_unit * n * n / 3600:.1f} h CPU")

    # (a) Positive defect assertion: super-linear (≈quadratic) growth in the number of in-window updates.
    defect = all(e > 1.6 for e in exps)
    print(f"(a) quadratic growth observed: {defect}")
    ok &= defect

    # (b) Paired control: identical chain with the same 120 updates, validly signed rec_b.
    ctl = with_valid_rec_b(with_history(base, sizes[-1]))
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", ctl["inputs"]["fraud"], require_jsonschema=True) is None
    res_c, dt_c = timed(ctl)
    control = res_c == ("REFUSE", "CHAIN_FRAME_INVALID") and dt_c < times[sizes[-1]] / 10
    print(f"(b) control (same 120 updates, lawful rec_b): {res_c} in {dt_c:.2f}s -> early exit, {times[sizes[-1]] / max(dt_c, 1e-9):.0f}x faster: {control}")
    ok &= control

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
