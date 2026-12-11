"""D2 PoC (SBUG-027): committed-`uncertain`-receipt state vs PROFILE-agent-v1:58 / PROFILE-mail-v1:70.

The profiles now say: UNCERTAIN only "if an unsettled reservation exists (... before terminal settlement and receipt
persistence, with NO stored receipt yet)"; "once terminal `settlement` is committed with verified persisted receipt
bytes, the host returns the stored signed receipt". SPEC-06:74/82 call EVERY Phase-2 settlement entry (incl. a final
`uncertain` outcome) the "single atomic terminal settlement entry", and SPEC-06:84 returns the stored receipt whenever
"a terminal settlement entry exists and the verified receipt blob ... is present".
Pinned rows nevertheless require that a committed uncertain receipt is NOT a cached terminal receipt:
  S3 d10-m4-uncertain-admit-replay-returns-uncertain-then-reconciles (agent/tool): mid-step re-invoke MUST be UNCERTAIN
  S3 d19-mc1-inv-uncertain-settlement-not-cached-from-receipt-store (mail/read): MUST be INVOKE_REPLAY (not cached)
This PoC replays S3:267 step by step and shows the journal holds a committed settlement + persisted verified receipt
bytes at the moment the pinned verdict is UNCERTAIN (profile literal reading -> stored receipt / ADMIT-cached).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

PA, PM, S6 = "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-mail-v1.md", "spec/SPEC-06-grants-and-delegation.md"
d2lib.assert_text(PA, 58, "with NO stored receipt yet), the host MUST return zero-write `verdict = \"UNCERTAIN\"`")
d2lib.assert_text(PA, 58, "once terminal `settlement` is committed with verified persisted receipt bytes, the host returns the stored signed receipt")
d2lib.assert_text(PM, 70, "with NO stored receipt yet), the host MUST return zero-write `verdict = \"UNCERTAIN\"`")
d2lib.assert_text(PM, 70, "once terminal `settlement` is committed with verified persisted receipt bytes, the host returns the original stored signed receipt")
d2lib.assert_text(S6, 74, "Once the effect completes (or produces a final `refused`/`uncertain` outcome)")
d2lib.assert_text(S6, 82, "**Single atomic terminal `settlement` entry (`+1` witness advance):** Append ONE single atomic `settlement` journal entry")
d2lib.assert_text(S6, 84, "if a terminal `settlement` entry exists and the verified receipt blob matching `receipt_sha256` is present in the receipt store, return that stored signed receipt")
d2lib.assert_text(S6, 75, "re-invoking while `uncertain` returns `UNCERTAIN`")


def make_verifier(c):
    inp = c["inputs"]
    if "enabled_modules" in inp:
        mods = inp["enabled_modules"]
    elif c.get("module") in sv.ALL_OPTIONAL_MODULES:
        mods = ["core", c["module"]]
    else:
        mods = None
    return sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"), pinned_genesis=inp.get("pinned_genesis", bss.GENESIS_MAIN),
        operator_min_depth=inp.get("operator_min_depth", 1), allow_window_only=inp.get("allow_window_only", False),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"), enforce_schemas=True, require_jsonschema=True,
        max_history_steps=inp.get("max_history_steps", 16384), max_automaton_steps=inp.get("max_automaton_steps", 1024),
        max_total_0x14_steps=inp.get("max_total_0x14_steps", 16384),
        require_observation_bracket=inp.get("require_observation_bracket", True), enabled_modules=mods,
        allowed_fido2_origins=inp.get("allowed_fido2_origins"), expected_rp_id=inp.get("expected_rp_id"),
        allow_localhost_fido2=bool(inp.get("allow_localhost_fido2", False)))


c = d2lib.case(3, "d10-m4-uncertain-admit-replay-returns-uncertain-then-reconciles")
print("S3:267 pinned", d2lib.pinned(c), "full runner ->", d2lib.run(c))
inp = c["inputs"]
v = make_verifier(c)
j = sv.FencedJournal(inp["journal_id"], chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
ch = sv.ChainView(inp["chain"])
kw = dict(use_txid=inp.get("use_txid"), raw_input_bytes=bytes.fromhex(inp["raw_input_hex"]),
          executed_resource_path=inp.get("executed_resource_path"), actual_message_meta=inp.get("actual_message_meta"))
p1 = v.admit_and_reserve(inp["invocation"], inp["bundle"], ch, j, inp["executor_cfg"], **kw)
assert p1.verdict == "ADMIT", p1
r = inp["receipt_env"]
p2 = v.commit_result(r, j, inp["executor_cfg"], invocation_id=p1.details["invocation_id"], grant_id=p1.details["grant_id"])
inv_id = p1.details["invocation_id"]
caddr = sl.content_addr(r)
settle = [e for e in j.entries if e["kind"] == "settlement"]
state = {
    "receipt_outcome": r["payload"]["outcome"],
    "p2": (p2.verdict, p2.refusal_code),
    "settlement_entries_committed": len(settle),
    "settlement_outcome": settle[-1]["body"]["outcome"] if settle else None,
    "verified_receipt_bytes_persisted": caddr in j.receipt_store and settle[-1]["body"].get("receipt_sha256") == caddr,
    "reservation_still_unsettled": inv_id in j.unsettled_reservations,
    "in_cached_receipt_index": inv_id in j.receipts,
}
print("journal state after commit_result(uncertain):", json.dumps(state))
mid = v.admit_and_reserve(inp["invocation"], inp["bundle"], ch, j, inp["executor_cfg"], **kw)
print("re-invoke verdict (pinned via admit_replay_after_p2):", (mid.verdict, mid.refusal_code), "| want", inp["admit_replay_after_p2"])

c556 = d2lib.case(3, "d19-mc1-inv-uncertain-settlement-not-cached-from-receipt-store")
js = c556["inputs"]["journal"]
st = [e for e in js["initial_entries"] if e["kind"] == "settlement"][0]["body"]
blob_present = st["receipt_sha256"] in js.get("receipt_store", {})
iat = c556["inputs"]["invocation"]["payload"]["iat"]
bht = [e for e in js["initial_entries"] if e["kind"] == "recovery"][0]["body"]["boundary_header_time"]
print("S3:556 pinned", d2lib.pinned(c556), "got", d2lib.run(c556), "| uncertain settlement receipt blob present:", blob_present,
      "| iat >= boundary_header_time (cutoff inapplicable):", iat >= bht)

literal_profile = "stored signed receipt (cached ADMIT, outcome=uncertain)"
confirmed = (state["settlement_entries_committed"] == 1 and state["settlement_outcome"] == "uncertain"
             and state["verified_receipt_bytes_persisted"] and (mid.verdict, mid.refusal_code) == ("UNCERTAIN", None)
             and d2lib.pinned(c556) == ("REFUSE", "INVOKE_REPLAY") and blob_present and iat >= bht)
d2lib.verdict(confirmed, "a committed settlement with verified persisted (uncertain) receipt bytes exists, profile literal text "
              f"prescribes {literal_profile}; pinned rows/reference return UNCERTAIN (S3:267) and INVOKE_REPLAY (S3:556)")
