#!/usr/bin/env python3
"""S2-MINOR (Phase-1 "Minor (metadata only)" item under §6 Surface S2): NAME_HISTORY_UNAVAILABLE
is registered `retryable: true`, but for the 16,384-entry cap the condition is permanent.

Class: II (registry metadata vs normative prose)
Severity: LOW (editorial; a client honoring `retryable` retries forever on an over-cap name)

Claim
-----
registry/refusal-codes.json registers NAME_HISTORY_UNAVAILABLE with `"retryable": true` and a
description covering BOTH "exceeded the fixed protocol entry bound (> 16384 confirmed updates
<= at_height)" AND "node could not supply history".  SPEC-02:38 and SPEC-03:44 state that
"because confirmed name updates are append-only, exceeding 16,384 updates is permanent for
live resolution on that registration".  One code with one retryability flag therefore covers a
transient condition (truncated RPC history, retry helps) and a permanent one (cap exceeded,
retry can never help: the lineage only grows).

Defect demonstration (public APIs, strict schemas; the cap is lowered with the documented
`max_history_steps` harness override instead of serializing 16,385 updates):
  over-cap live lineage -> NAME_HISTORY_UNAVAILABLE, and it stays so after the lineage grows
  (append-only) -- retrying never succeeds although the registry says retryable.
Control (same code path): a lineage marked `history_truncated: true` (transient node failure)
  -> NAME_HISTORY_UNAVAILABLE, and once the node supplies the complete history the identical
  request ADMITs, i.e. the retryable flag is right only for this cause.

Spec anchors
  spec/SPEC-02-ledger-and-names.md:38   ("exceeding 16,384 updates is permanent for live resolution")
  spec/SPEC-03-identity-and-custody.md:44
  registry/refusal-codes.json            (NAME_HISTORY_UNAVAILABLE: retryable true)
Code anchors
  tools/seallink_verifier.py:4526-4527  (same code for truncation and over-cap)

Proposed minimal fix
  Split the causes (e.g. keep NAME_HISTORY_UNAVAILABLE retryable for missing/truncated history and
  add a non-retryable code for the consensus cap), or document that `retryable` is advisory and
  callers must not retry the cap case.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "S2-MINOR-RETRYABLE"
CASE_ID = "bnd-name-history-exact-max-steps-admit"


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    reg = json.loads((ROOT / "registry/refusal-codes.json").read_text(encoding="utf-8"))
    entry = next(c for c in reg["codes"] if c["code"] == "NAME_HISTORY_UNAVAILABLE")
    spec02 = (ROOT / "spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    permanent_text = "exceeding `16,384` updates is **permanent** for live resolution" in spec02[37]
    print(f"registry: retryable={entry['retryable']} description={entry['description']!r}")
    print(f"SPEC-02:38 says over-cap is permanent for live resolution: {permanent_text}")

    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    name = base["inputs"]["name"]
    n_entries = len(base["inputs"]["chain"]["names"][name]["updates"])

    def run(case: dict) -> tuple:
        assert sv.validate_against_schema(cv_schema, case["inputs"]["chain"]) is None
        return bss.execute_security_case(case)

    # Over-cap live lineage (cap lowered to n-1 via the documented harness override).
    over = copy.deepcopy(base)
    over["inputs"]["max_history_steps"] = n_entries - 1
    first = run(over)
    # "Retry later": the lineage only grows (append one more confirmed owner self-update).
    grown = copy.deepcopy(over)
    ch = grown["inputs"]["chain"]
    ups = ch["names"][name]["updates"]
    nxt = copy.deepcopy(ups[-1])
    nxt["txid"] = hashlib.sha256(b"s2-minor-next").hexdigest()
    nxt["block_hash"] = hashlib.sha256(b"s2-minor-next-block").hexdigest()
    nxt["confirmed_height"] = ups[-1]["confirmed_height"] + 1
    nxt["prev_input"]["txid"], nxt["prev_input"]["vout"] = ups[-1]["txid"], ups[-1]["vout"]
    ch["blocks"][nxt["block_hash"]] = nxt["confirmed_height"]
    ups.append(nxt)
    retry = run(grown)
    print(f"over-cap live lineage -> {first}; after the lineage grows (retry) -> {retry}")

    # Control: transient truncation is genuinely retryable.
    trunc = copy.deepcopy(base)
    trunc["inputs"]["chain"]["names"][name]["history_truncated"] = True
    t_first = run(trunc)
    healed = run(copy.deepcopy(base))
    print(f"control: truncated history -> {t_first}; complete history supplied on retry -> {healed}")

    defect_ok = (
        entry["retryable"] is True and permanent_text
        and first == ("REFUSE", "NAME_HISTORY_UNAVAILABLE") and retry == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
    )
    control_ok = t_first == ("REFUSE", "NAME_HISTORY_UNAVAILABLE") and healed == ("ADMIT", None)
    if defect_ok and control_ok:
        print("One retryable code covers a permanent consensus-cap refusal and a transient truncation refusal.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"defect_ok={defect_ok} control_ok={control_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
