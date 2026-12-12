"""PC-11 -- a predecessor_chain entry strictly below the TrustedEpochAnchor: SPEC-05:172 says fail closed,
SPEC-05:162/:170(ii), the reference and the vectors admit it as the pre-TEA suffix.

ID(s):     PC-11 (same finding as S4-H14 and the S4 section's C1)
Class:     II  (two normative texts contradict; the reference and the vectors follow :162/:170(ii))
Severity:  LOW (the divergence is fail-closed for a clean-room verifier following :172 -- historical pre-TEA
           items become unverifiable -- and the conformance vectors disambiguate; the suffix walk shares the
           per-call 0x14 step budget, so the CPU concern of S4-H14 does not apply)

Claim.  A cold verifier pinned to a TEA in epoch L2 verifies a credential issued in the pre-TEA epoch L1
with `log_ctx.predecessor_chain = [L1_term]`.  SPEC-05:172 (strict stop-at-TEA) says "any trailing entries
in predecessor_chain strictly below TrustedEpochAnchor MUST fail closed CHAIN_FRAME_INVALID", and L1_term
is strictly below the TEA.  SPEC-05:170(ii) instead resolves `pred_terminal` from an "authenticated
pre-TEA predecessor_chain suffix ... with zero trailing entries", and SPEC-05:162 (new, D28-FORK-2) says
"Split a supplied predecessor chain at the TEA epoch".  The reference splits the chain
(`_split_predecessor_chain_at_tea`, tools/seallink_verifier.py:12346-12368), walks the suffix in
`_resolve_pre_tea_terminal_for_epoch` (:12370-12588, charging the shared `_step_budget`) and ADMITs; only
entries that are not consumed are refused.  Vector `d26-fix05-pre-tea-nonroot-seq1-valid-admit` pins ADMIT
for exactly this shape, so a literal reading of :172 fails the conformance suite.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:162, :170 (branch ii), :172.
Code anchors:  tools/seallink_verifier.py:12346-12368, :12370-12588, :16070 and :16164 (split for pre-TEA items),
               :16412-16415 (zero trailing entries across the union).
Minimal fix:   Reword SPEC-05:172 to apply the strict stop only to the head/handover walk and to entries that
               are neither consumed by the head walk nor by the pre-TEA suffix binding of (ii); e.g. "after
               splitting at the TEA epoch (SPEC-05:162), any entry consumed by neither walk MUST fail closed".
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-11"
CASE = "d26-fix05-pre-tea-nonroot-seq1-valid-admit"


def main() -> int:
    spec = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    l172, l170, l162 = spec[171], spec[169], spec[161]
    assert "any trailing entries in `predecessor_chain` strictly below `TrustedEpochAnchor` MUST fail closed **`CHAIN_FRAME_INVALID`**" in l172
    assert "authenticated pre-TEA `predecessor_chain` suffix walking backwards" in l170
    assert "Split a supplied predecessor chain at the TEA epoch" in l162
    print("SPEC-05:172 forbids entries strictly below the TEA; SPEC-05:170(ii)/:162 require walking/splitting a pre-TEA suffix")

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    case = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == CASE))
    inp = case["inputs"]
    tea, ctx = inp["trusted_epoch_anchor"], inp["log_ctx"]
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea, require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LogCtx", ctx, require_jsonschema=True) is None
    item_lid = ctx["checkpoint"]["payload"]["log_id"]
    head_lid = ctx["head_checkpoint"]["payload"]["log_id"]
    chain_lids = [e["checkpoint"]["payload"]["log_id"] for e in ctx["predecessor_chain"]]
    below = [lid for lid in chain_lids if lid != tea["log_id"] and lid in {tea.get("predecessor_log_id"), tea["root_log_id"], *tea.get("ancestor_log_ids", [])}]
    print(f"TEA epoch={tea['log_id'][:8]} (seq {tea['seq']}), head epoch={head_lid[:8]}, item epoch={item_lid[:8]}, "
          f"predecessor_chain epochs={[x[:8] for x in chain_lids]} (strictly below TEA: {[x[:8] for x in below]})")
    shape = head_lid == tea["log_id"] and item_lid == tea.get("predecessor_log_id") and below == chain_lids and len(chain_lids) == 1

    # (a) Defect: a literal SPEC-05:172 verifier must refuse CHAIN_FRAME_INVALID; the reference admits.
    got = bss.execute_security_case(copy.deepcopy(case))
    print(f"reference (public runner, strict schemas): {got}; vector expects {(case['expected_verdict'], case.get('expected_refusal'))}")
    defect = shape and got == ("ADMIT", None) == (case["expected_verdict"], case.get("expected_refusal"))

    # (b) Control: one extra entry that neither walk consumes is refused, as both readings agree.
    ctl = copy.deepcopy(case)
    ctl["inputs"]["log_ctx"]["predecessor_chain"].append(copy.deepcopy(ctx["predecessor_chain"][0]))
    got_c = bss.execute_security_case(ctl)
    print(f"control (same suffix + one unconsumed trailing entry): {got_c}")
    control = got_c == ("REFUSE", "CHAIN_FRAME_INVALID")

    # (b') Control: without any suffix the pre-TEA item cannot be bound at all.
    ctl2 = copy.deepcopy(case)
    ctl2["inputs"]["log_ctx"].pop("predecessor_chain")
    got_c2 = bss.execute_security_case(ctl2)
    print(f"control (no suffix): {got_c2}")
    control &= got_c2[0] == "REFUSE"

    ok = defect and control
    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
