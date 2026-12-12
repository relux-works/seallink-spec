#!/usr/bin/env python3
"""S3-H02: an unspent rotated P2WSH on a superseded *childhood recovery* binding (B_k, k >= 2)
permanently bricks the origin; the Path-2 burn-P2WSH exemption covers only B_1.

Class: I (spec + reference; the reference additionally applies the rule at childhood promotions)
Severity: BLOCKER (precondition: the ward once had a childhood 0x0c recovery, so a recovery-mode
          binding B_k exists).  Two triggers, both permanent for every verifier:
  (A) hostile custodians: one owner-authored rotation of B_k to a never-spent P2WSH, made at any
      time up to the adult's Path-2 maturity (even reactively inside its delay window) ->
      the court-ordered emancipation and the whole origin fail ORIGIN_STATUS_INCOMPLETE forever;
  (B) honest guardians: routine rotation of B_k to a fresh P2WSH multisig, keys then lost before
      the first spend, institution performs the remedial childhood 0x0c -> from that promotion on
      the ward origin is ORIGIN_STATUS_INCOMPLETE forever (no adversary needed).

Claim
-----
SPEC-04:195 rule (3): Path-2 "is explicitly exempt from failing closed on unspent pre-trigger P2WSH
`unknown_unspent_spk` on superseded B_1 (so a malicious guardian cannot permanently brick
court-ordered 0x0c emancipation by locking B_1 to a burn P2WSH!)"; Option B: "retain the committed
binding JSON for each superseded childhood 0x0c binding whose unspent pre-trigger P2WSH has
kind = unknown_unspent_spk. Verify its binding ID and compiled owner script ... Missing proof returns
ORIGIN_STATUS_INCOMPLETE."  The committed binding JSON only describes B_k's *own* owner script; a
later rotation of B_k to another P2WSH can never be proven, so Option B can never succeed and the
B_1 exemption does not apply.  SPEC-04:39 promises "guardian key loss or refusal at majority can
never permanently lock a ward's identity".
The reference performs the Option-B check at every non-autonomous recovery promotion from a
recovery-mode binding (tools/seallink_verifier.py:8697-8711), i.e. also for childhood -> childhood
promotions where no emancipation is being evaluated, returning ORIGIN_STATUS_INCOMPLETE for the
whole origin at every eval_h >= h_promo.

PoC (base: pinned vector d28-childhood-p2wsh-retained, ADMIT_AUTONOMOUS; childhood B_2 =
id/child-em-b2 is a 2-of-3 custodian P2WSH with its binding JSON retained; adult Path-2 recovery
T_rec at 749620 matures at 749764 onto id/child-em-b3):
  (A) custodians rotate B_2 -> fresh unknown P2WSH at 749300 (pre-trigger) or 749700 (inside the
      adult's window): REFUSE ORIGIN_STATUS_INCOMPLETE (live and at historical h >= h_promo).
  (B) same chain with every timestamp before majority (second recovery = childhood recovery),
      rotation to an unspent P2WSH whose keys are lost: REFUSE ORIGIN_STATUS_INCOMPLETE
      (the unmodified pre-trigger chain is ADMIT_WARD).
Controls (same automaton path, only B_2's rotation target differs): rotation to a revealed
multisig -> ADMIT; rotation to an unspent P2WPKH -> ADMIT; and the same burn rotation applied to
the *initial* binding B_1 of d10-h5-post-majority-0x0c-handover-admits-autonomous -> ADMIT
(the B_1 exemption works).

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:39 (never permanently lock a ward's identity)
  spec/SPEC-04-origin-and-guardianship.md:195 (rule (3) B_1-only exemption; Option B)
  spec/SPEC-04-origin-and-guardianship.md:213 ("Subject to the childhood P2WSH exception in §5.1")
Code anchors
  tools/seallink_verifier.py:8003-8037  (_record_pre_trigger_policy: unknown P2WSH -> unknown_pre_trigger_p2wsh)
  tools/seallink_verifier.py:8152-8166  (_record_guardian_history: known_binding_pol only for updates[0])
  tools/seallink_verifier.py:8697-8711  (_promote_pending_rec, `if not is_autonomous`: Option-B loop returns ORIGIN_STATUS_INCOMPLETE)
  tools/seallink_verifier.py:9553-9556  (Phase 2 propagates the error for the whole origin)

Proposed minimal fix
  Extend the Path-2 exemption from "superseded B_1" to every superseded guardian-held binding
  (treat its unknown P2WSH only as a forbidden compiled script, exactly as for B_1), keep Option B
  only as an optional disclosure, and evaluate any remaining Option-B requirement solely when an
  emancipation predicate is evaluated (never at a childhood -> childhood promotion).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S3-H02"
CHILD_CASE = "d28-childhood-p2wsh-retained"
B1_CASE = "d10-h5-post-majority-0x0c-handover-admits-autonomous"
B2 = "id/child-em-b2"
DUMMY_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return sl.sha256(("audit-s3-h02:" + label).encode()).hex()


def jcs_bytes(obj) -> bytes:
    b = sl.jcs_encode(obj)
    return b if isinstance(b, bytes) else b.encode()


def p2wsh_unknown(label: str) -> dict:
    ws = bytes.fromhex("21" + sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-h02:" + label)) + "ac")
    return {"kind": "unknown_unspent_spk", "spk_hex": "0020" + sl.sha256(ws).hex()}


def p2wpkh_unknown(label: str) -> dict:
    pk = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-h02:" + label))
    return {"kind": "unknown_unspent_spk", "spk_hex": "0014" + sl.hash160(bytes.fromhex(pk)).hex()}


def rotate(ch: dict, name: str, *, new_policy: dict, height: int, label: str, block_time: int,
           prev_known_policy: dict | None = None, value_obj: dict | None = None) -> None:
    """Owner-authored SIGHASH_ALL transfer of `name` (custody preserved) to `new_policy`."""
    rec = ch["names"][name]
    prev = rec["updates"][-1]
    if prev_known_policy is not None:      # spending the previous output reveals its witness script
        prev["owner_policy"] = prev_known_policy
    prev_pol = prev["owner_policy"]
    m = prev_pol.get("m", 1) if prev_pol.get("kind") == "multisig" else 1
    trailing = bytes.fromhex(new_policy["spk_hex"]) if new_policy.get("kind") == "unknown_unspent_spk" \
        else sl.compile_script_policy(new_policy)[0]
    txid, bh = h32("tx:" + label), h32("blk:" + label)
    ch["blocks"][bh] = height
    script = sl.encode_name_output("NAME_UPDATE", trailing, name=name.encode(), value=jcs_bytes(value_obj or {})).hex()
    upd = {"block_hash": bh, "block_time": block_time, "confirmed_height": height, "op": "NAME_UPDATE",
           "output_script_hex": script, "owner_policy": new_policy, "txid": txid, "version": 0x7100, "vout": 0,
           "prev_input": {"sighash_bytes": [1] * m, "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev_pol}}
    prev_out = ch["txs"][prev["txid"]]["outputs"][str(prev["vout"])]
    prev_out["spent_by_txid"] = txid
    ch["txs"][txid] = {"block_hash": bh, "block_time": block_time, "confirmed_height": height, "version": 0x7100,
                       "inputs": [{"prev_txid": prev["txid"], "prev_vout": prev["vout"],
                                   "prevout_script_pubkey_hex": prev_out["script_pubkey_hex"], "script_sig_hex": "",
                                   "witness": [""] + [DUMMY_SIG] * m + ["00"]}],
                       "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000000}}}
    rec["updates"].append(upd)


def shift_before_majority(inp: dict, T: int) -> None:
    """Move every timestamp >= T - 10000 down by 20000 s: the same chain, entirely before majority."""
    ch = inp["chain"]

    def f(t):
        return t - 20000 if (isinstance(t, int) and t >= T - 10000) else t
    ch["block_times"] = {k: f(v) for k, v in ch["block_times"].items()}
    for tx in ch["txs"].values():
        if "block_time" in tx:
            tx["block_time"] = f(tx["block_time"])
    for rec in ch["names"].values():
        for u in rec["updates"]:
            if "block_time" in u:
                u["block_time"] = f(u["block_time"])
    for k in ("tip_median_time_past", "tip_header_time", "now", "tip_first_sight", "clock_watermark"):
        if k in ch:
            ch[k] = f(ch[k])
    ch["credible_utc_interval"] = [f(x) for x in ch["credible_utc_interval"]]


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    cases = {c["id"]: c for c in doc["cases"] if c["id"] in (CHILD_CASE, B1_CASE)}
    child, b1case = cases[CHILD_CASE], cases[B1_CASE]
    ob = child["inputs"]["origin_bundle"]
    T = ob["opened_majority_unix"]
    oid = sl.object_id(ob["origin"]["payload"])
    b2_json_pol = next(b for b in ob["recovery_bindings"] if b["name"] == B2)["owner_policy"]
    fresh_ms = {"kind": "multisig", "m": 2,
                "pks": sorted(sl.compressed_pubkey(sl.deterministic_privkey(f"audit-s3-h02:fresh{i}")) for i in range(3))}

    def variant(new_pol: dict | None, *, height: int = 749300, bt: int = 1999995000, pre_trigger: bool = False,
                at_height: int | None = None) -> tuple:
        c = copy.deepcopy(child)
        inp = c["inputs"]
        if pre_trigger:
            shift_before_majority(inp, T)
            inp.pop("expect_active_name", None)
            bt = 1999980000
        if new_pol is not None:
            rotate(inp["chain"], B2, new_policy=new_pol, height=height, label=f"rot{height}{pre_trigger}",
                   block_time=bt, prev_known_policy=copy.deepcopy(b2_json_pol), value_obj={"link": {"origin": oid}})
        if at_height is not None:
            inp["at_height"] = at_height
        return bss.execute_security_case(c)

    ok = True
    r = variant(None)
    print(f"[base   ] pinned {CHILD_CASE}: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    print("(A) hostile custodians, adult Path-2 recovery 749620 -> 749764")
    r = variant(p2wsh_unknown("burnA1"))
    print(f"  [defect ] B_2 -> never-spent P2WSH at 749300 (pre-trigger): {r}")
    ok &= r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    r = variant(p2wsh_unknown("burnA2"), height=749700, bt=2000000080)
    print(f"  [defect ] B_2 -> never-spent P2WSH at 749700 (inside the adult's window): {r}")
    ok &= r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    r = variant(p2wsh_unknown("burnA1"), at_height=749900)
    print(f"  [defect ] same, historical at_height=749900: {r}  (every eval_h >= h_promo replays the refusal)")
    ok &= r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    r = variant(fresh_ms)
    print(f"  [control] B_2 -> revealed fresh multisig at 749300: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    r = variant(p2wpkh_unknown("pkA"))
    print(f"  [control] B_2 -> unspent P2WPKH at 749300: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    print("(B) honest guardians, whole chain before majority (second recovery is a childhood recovery)")
    r = variant(None, pre_trigger=True)
    print(f"  [control] no rotation: {r}")
    ok &= r == ("ADMIT_WARD", None)
    r = variant(fresh_ms, pre_trigger=True)
    print(f"  [control] B_2 -> revealed fresh multisig: {r}")
    ok &= r == ("ADMIT_WARD", None)
    r = variant(p2wsh_unknown("lostkeys"), pre_trigger=True)
    print(f"  [defect ] B_2 -> fresh P2WSH multisig, keys lost before first spend, remedial 0x0c: {r}")
    ok &= r == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")

    print("(C) the B_1 exemption, for comparison")
    c = copy.deepcopy(b1case)
    rotate(c["inputs"]["chain"], "id/child-leo", new_policy=p2wsh_unknown("b1burn"), height=749650,
           label="b1burn", block_time=2000000060)
    r = bss.execute_security_case(c)
    print(f"  [control] initial binding B_1 -> never-spent P2WSH inside the adult's window: {r}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    if ok:
        print("A never-spent P2WSH on a superseded childhood recovery binding permanently refuses the origin; on B_1 it does not.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
