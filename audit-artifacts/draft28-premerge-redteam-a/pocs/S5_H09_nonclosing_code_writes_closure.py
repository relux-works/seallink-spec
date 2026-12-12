"""S5-H09 -- bearer-session revocation persists a durable closure under the NON-closing code SESSION_INVALID.

ID:        S5-H09
Class:     II (refusal taxonomy contradiction; the reference and the vectors follow SPEC-06 §5 and are secure)
Severity:  LOW (editorial; a clean-room implementation that derives "write a closure?" from the verdict
           taxonomy / registry flag would drop the closure and re-admit after mempool eviction, but the
           vectors d23-fix14-m15-opener-auth-seal-spent-durable-refuse and
           d21-fix28-session-extend-journal-closure-opener-seal-refuse would catch it)

Claim
-----
spec/SPEC-06-grants-and-delegation.md:194 (also :189, :192): on a bearer use, "any mempool/confirmed spend or
persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`".
But spec/SPEC-00-architecture.md:50 (SL-ARCH-002) defines a ``Refuse`` as "non-closing; transient or invalid
presentation, zero closure written", and registry/refusal-codes.json:95 registers SESSION_INVALID with
``creates_closure: false`` ("Unknown, expired, closed, or slot-mismatched bearer session token").  The
(verdict, refusal_code, durable_journal_effects) tuple of SL-ARCH-002 therefore cannot be derived from the
refusal code: SESSION_INVALID sometimes carries a durable closure.

What the reference does (secure; this PoC asserts it): the opener_auth_seal spend seen in the MEMPOOL during a
bearer use refuses SESSION_INVALID and writes a closure (+1 entry); after the spend is evicted the same token
still refuses SESSION_INVALID from the durable closure.  Control: the same post-eviction use on a journal that
never observed the spend is ADMITTED -- so the refusal really comes from the durable closure.

Code anchors: tools/seallink_verifier.py:23048-23064 (verify_bearer_session opener/member seal fast-to-halt via
evaluate_seal(journal=overlay) -> SESSION_INVALID) and tools/seallink_verifier.py:2536-2545
(_publish_journal_decision publishes buffered closures for every non-ADMIT verdict, independent of the code).

Minimal fix (spec-side): register SESSION_INVALID's closing collapse explicitly -- either mark it
"creates_closure: conditional" with a description "a revoked opener/member/backing-grant seal additionally
persists a SEAL_SPENT closure (SPEC-06 §5)", or state in SL-ARCH-002 that journal effects are determined by
the observed cause, not by the returned refusal code.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402,F401

ID = "S5-H09"


def main() -> int:
    ok = True
    spec00 = (ROOT / "spec" / "SPEC-00-architecture.md").read_text().splitlines()
    spec06 = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text().splitlines()
    reg = json.loads((ROOT / "registry" / "refusal-codes.json").read_text())
    reg_codes = reg["codes"] if isinstance(reg, dict) and "codes" in reg else reg
    sess_inv = next(c for c in reg_codes if isinstance(c, dict) and c.get("code") == "SESSION_INVALID")
    texts = {
        "SPEC-06:194 bearer use: persist durable SEAL_SPENT closure AND refuse SESSION_INVALID":
            "MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`" in spec06[193],
        "SPEC-00:50 SL-ARCH-002: Refuse = non-closing, zero closure written":
            "`Refuse` (non-closing; transient or invalid presentation, zero closure written" in spec00[49],
        "registry SESSION_INVALID creates_closure == false": sess_inv.get("creates_closure") is False,
    }
    for k, v in texts.items():
        print(f"[text] {k}: {v}")
        ok &= v

    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
    base = copy.deepcopy(next(c for c in data["cases"] if c["id"] == "d19-dec8c-bearer-session-opener-auth-seal-spent-refuse"))
    steps = base["inputs"]["steps"]
    assert [s["kind"] for s in steps] == ["session_open", "bearer_session", "bearer_session"]
    open_step, use_ok, use_spent = steps
    assert use_spent["want_verdict"] == "REFUSE" and use_spent["want_refusal"] == "SESSION_INVALID"

    # Identify the opener_auth_seal outpoint (sets.auth entry seal presented at open) and its mempool spender.
    seal = open_step["bundle"]["recipient_auth_proof"]["entry"]["seal"]
    spent_out = use_spent["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    spender = use_spent["chain"]["txs"][spent_out["spent_by_txid"]]
    print(f"[setup] opener_auth_seal {seal['txid'][:16]}:{seal['vout']} spent by mempool tx (in_mempool={spender.get('in_mempool')})")
    ok &= spender.get("in_mempool") is True

    # Post-eviction bearer use: identical request, chain view WITHOUT the spend.
    evicted = copy.deepcopy(use_spent)
    ev_out = evicted["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    ev_tx = ev_out.pop("spent_by_txid")
    evicted["chain"]["txs"].pop(ev_tx, None)

    # (1) Defect side: the SESSION_INVALID refusal WRITES (runner flags any write on that step).
    c_write = copy.deepcopy(base)
    c_write["inputs"]["steps"][2]["expect_zero_writes"] = True
    r_write = bss.execute_security_case(c_write)
    print(f"[1] SESSION_INVALID step with expect_zero_writes -> {r_write}")
    ok &= r_write == ("REFUSE", f"SESSION_UNEXPECTED_WRITES:{use_spent['label']}")

    # (2) The write is a durable closure: after eviction the same use still refuses SESSION_INVALID.
    c_durable = copy.deepcopy(base)
    ev_refuse = copy.deepcopy(evicted)
    ev_refuse["label"] = "post-eviction-still-refused"
    ev_refuse["want_verdict"], ev_refuse["want_refusal"] = "REFUSE", "SESSION_INVALID"
    ev_refuse["expect_zero_writes"] = True
    c_durable["inputs"]["steps"].append(ev_refuse)
    r_durable = bss.execute_security_case(c_durable)
    print(f"[2] open -> use -> use(mempool spend) -> use(evicted, want SESSION_INVALID, 0 writes) -> {r_durable}")
    ok &= r_durable == ("ADMIT", None)

    # (3) Control: never observed the spend -> the very same post-eviction use is ADMITTED.
    c_ctrl = copy.deepcopy(base)
    ev_admit = copy.deepcopy(evicted)
    ev_admit["label"] = "post-eviction-never-observed"
    ev_admit["want_verdict"], ev_admit["want_refusal"] = "ADMIT", None
    c_ctrl["inputs"]["steps"] = [open_step, use_ok, ev_admit]
    r_ctrl = bss.execute_security_case(c_ctrl)
    print(f"[3] control: open -> use -> use(evicted, want ADMIT) -> {r_ctrl}")
    ok &= r_ctrl == ("ADMIT", None)

    if ok:
        print("Divergence: SESSION_INVALID (registry creates_closure=false; SL-ARCH-002 'Refuse = zero closure written') is "
              "returned together with a durable SEAL_SPENT closure, exactly as SPEC-06 §5 requires; the reference is secure, "
              "the taxonomy texts are contradictory.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
