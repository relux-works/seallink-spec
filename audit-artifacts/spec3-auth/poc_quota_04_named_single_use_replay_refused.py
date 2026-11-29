#!/usr/bin/env python3
"""
PoC QUOTA-04 (LOW) - idempotent replay / crash-recovery contract is broken for `single_use` grants
whose recipient is `mode = "name"`: an IDENTICAL retry of the already-settled invocation is refused
`INVOKE_REPLAY` instead of returning the stored receipt (terminal) or `UNCERTAIN` (unreconciled),
because the Step 6a `SINGLE_USE_CONSUMED` closure test ignores the "(for a new `invocation_id`)"
qualifier and runs before the (Step 11a) replay lookup of named recipients.

Normative text
  * SPEC-06 §4 Step 6a: "`INVOKE_REPLAY` if closed specifically by `SINGLE_USE_CONSUMED`
    (**for a new `invocation_id`**), else `GRANT_CLOSED`".
  * SPEC-06 §4 Step 3c / 11a: for `recipient.mode = "name"` "this identical replay/crash-recovery
    check runs immediately after Step 11a" (cached receipt, or `outcome = "uncertain"`).
  * SPEC-06 §2.2 item 3: "re-invoking while `uncertain` returns `UNCERTAIN`"; item 4: "replay MUST
    return `outcome = "uncertain"`"; item 5: "if a terminal `settlement` entry exists and the
    verified receipt blob ... is present ..., return that stored signed receipt".
  * SPEC-02 §6.2 row `consumed`: "Identical `invocation_id`: perform zero second effect and return
    cached receipt ... Different `invocation_id`: refuse."
  * PROFILE-mail-v1 §4 (the action used here): "for `mail/send`, a duplicate `invocation_id` MUST
    perform zero second SMTP handoff and MUST return the original stored signed receipt (including
    `outcome = "uncertain"` if unresolved)".

Verifier: tools/seallink_verifier.py `_verify_backing_grant_chain` l.9293-9299
      if cl.get("cause") == "SINGLE_USE_CONSUMED":
          return False, VerifierResult("REFUSE", "INVOKE_REPLAY"), {}
  (no comparison with the invocation being presented; `check_local_replay_or_crash()` for named
  recipients is only reached at l.9026, after Steps 6-10.)

Impact: fail-closed (no second effect), but the legitimate named caller of a one-shot `mail/send`
that ended `uncertain` (crash in the SMTP hand-off window) or `executed` can never obtain the signed
receipt / `uncertain` status again - it gets the non-retryable code used for "already-consumed
single-use grant", i.e. it is told its own request was a replay. Key-mode recipients get the
specified answer, so the outcome depends on `recipient.mode` only. A spec-faithful second
implementation diverges on verdict (ADMIT/UNCERTAIN vs REFUSE).

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_quota_04_named_single_use_replay_refused.py
Exit status: 0 iff the deviation reproduces.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402  (imported as a module only; nothing is rebuilt)

GEN = brm.GENESIS_MAIN
TARGET = "mailbox:id/alice:work"
QUOTA = {"kind": "seallink/count", "max": "1", "resource": TARGET, "unit": "messages", "window": "term"}


def single_use_fixture(mode: str) -> dict[str, Any]:
    """Stock ADMIT fixture (concrete executor id/mail-host-a bound for ("mail","work")) turned into a
    one-shot `mail/send` grant: `revocation.kind = "single_use"`, seal already spent by the grantee
    (branch 0 + OP_RETURN 0x11 committing content_addr(invocation)), 5 blocks deep."""
    f = brm._base_invocation_fixture()
    k_iss, k_gr = brm._kp("poc-q04-su-iss"), brm._kp("poc-q04-su-gr")
    su_pol = {"keys": {"grantee": k_gr["comp"], "issuer": k_iss["comp"]}, "kind": "branch", "template": "single_use_1_of_2"}
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{"action": "mail/send", "quotas": [QUOTA], "target": TARGET}]
    gp["revocation"]["kind"] = "single_use"
    gp["revocation"]["seal"]["script_policy"] = su_pol
    if mode == "name":
        # The base fixture already carries id/alice-acct-agent's confirmed manifest + sets.auth proof
        gp["recipient"] = {
            "mode": "name",
            "name": "id/alice-acct-agent",
            "owner_policy": {"kind": "key", "pk": f["_keys"]["agent_own"]["comp"]},
            "registration": {"txid": brm._h32("agent-reg"), "vout": 0},
        }
    brm._reanchor_grant(f, gp)
    ip = copy.deepcopy(f["invocation"]["payload"])
    ip["action"] = "mail/send"
    ip["arguments"] = {"body_sha256": brm._h32("poc-q04-body"), "size_bytes": "100", "subject": "invoice", "to": "bob@partner.example"}
    f["invocation"] = sl.sign_envelope(ip, [f["_keys"]["agent_req"]["sk"]])
    use_tx = brm._h32("poc-q04-use-tx")
    seal = gp["revocation"]["seal"]
    f["chain"]["txs"][seal["txid"]]["outputs"]["0"] = {"script_pubkey_hex": brm._spk_hex(su_pol), "spent_by_txid": use_tx}
    f["chain"]["txs"][use_tx] = {
        "confirmed_height": 750006,
        "inputs": [sv.make_single_use_spend_input(seal, 0)],
        "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(f["invocation"])).hex(),
        "outputs": {},
    }
    f["use_txid"] = use_tx
    return f


def receipt(f: dict[str, Any], outcome: str) -> dict[str, Any]:
    ip = f["invocation"]["payload"]
    rp: dict[str, Any] = {
        "action": ip["action"],
        "executor_name": f["executor_cfg"]["name"],
        "genesis": GEN,
        "grant_id": ip["proof_path"][-1]["grant_id"],
        "invocation_id": sl.object_id(ip),
        "network": "main",
        "outcome": outcome,
        "recorded_at": f["chain"]["now"],
        "settlements": [{
            "account": "own", "kind": QUOTA["kind"], "released": "0", "reserved": "1",
            "resource": TARGET, "settled": "1", "unit": QUOTA["unit"], "window": QUOTA["window"],
        }],
        "tip_hash": f["chain"]["tip_hash"],
        "tip_height": f["chain"]["tip_height"],
        "type": "seallink-receipt/1",
    }
    if outcome == "executed":
        rp["result_sha256"] = brm._h32("poc-q04-result")
    return sl.sign_envelope(rp, [f["_keys"]["host_rcpt"]["sk"]])


def scenario(mode: str, outcome: str) -> dict[str, str]:
    f = single_use_fixture(mode)
    v = sv.Tier1Verifier(  # exact vectors/RUNNERS.md §2 defaults
        pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, allow_window_only=False,
        enforce_schemas=True, require_jsonschema=True,
    )
    journal = sv.FencedJournal.from_dict(f["journal"])
    ip = f["invocation"]["payload"]

    def admit(inv: dict[str, Any]) -> sv.VerifierResult:
        return v.admit_and_reserve(
            inv, f["bundle"], sv.ChainView(f["chain"]), journal, f["executor_cfg"], use_txid=f["use_txid"],
        )

    def show(r: sv.VerifierResult) -> str:
        if r.verdict == "REFUSE":
            return f"REFUSE/{r.refusal_code}"
        return f"{r.verdict}/{r.outcome}" + ("+cached_receipt" if r.cached_receipt_content_addr else "")

    p1 = admit(f["invocation"])
    p2 = v.commit_result(
        receipt(f, outcome), journal, f["executor_cfg"],
        invocation_id=sl.object_id(ip), grant_id=ip["proof_path"][-1]["grant_id"],
    )
    n_before = len(journal.entries)
    same = admit(f["invocation"])                                     # IDENTICAL invocation_id
    other_inv = sl.sign_envelope({**ip, "nonce": brm._h32("poc-q04-other")}, [f["_keys"]["agent_req"]["sk"]])
    other = admit(other_inv)                                          # NEW invocation_id on a consumed grant
    return {
        "phase1": show(p1), "phase2": show(p2), "identical_retry": show(same), "new_invocation": show(other),
        "writes_on_retry": str(len(journal.entries) - n_before),
    }


def main() -> int:
    expect_same = {"executed": "ADMIT/executed+cached_receipt", "uncertain": "UNCERTAIN/uncertain"}
    ok = True
    rows: dict[tuple[str, str], dict[str, str]] = {}
    for mode in ("key", "name"):
        for outcome in ("executed", "uncertain"):
            rows[(mode, outcome)] = r = scenario(mode, outcome)
            print(f"mail/send, recipient.mode={mode:<4} settled outcome={outcome:<9} | phase1={r['phase1']} phase2={r['phase2']}")
            print(f"      identical retry -> {r['identical_retry']:<32} (spec: {expect_same[outcome]})")
            print(f"      new invocation  -> {r['new_invocation']:<32} (spec: REFUSE/INVOKE_REPLAY)   journal writes on retries: {r['writes_on_retry']}")

    for outcome in ("executed", "uncertain"):
        k, n = rows[("key", outcome)], rows[("name", outcome)]
        # positive control: both modes admit Phase 1 / Phase 2; key mode honours the replay contract
        ok &= k["phase1"] == n["phase1"] == "ADMIT/reserved" and k["phase2"].startswith("ADMIT") and n["phase2"].startswith("ADMIT")
        ok &= k["identical_retry"] == expect_same[outcome]
        # negative control: a genuinely NEW invocation on the consumed grant is refused in both modes
        ok &= k["new_invocation"] == n["new_invocation"] == "REFUSE/INVOKE_REPLAY"
        # the deviation: named recipient's IDENTICAL retry is refused as a replay
        ok &= n["identical_retry"] == "REFUSE/INVOKE_REPLAY"

    print()
    print("observed     : named recipient, identical invocation_id -> REFUSE/INVOKE_REPLAY (after `executed` AND after `uncertain`)")
    print("spec-expected: stored signed receipt (terminal) / UNCERTAIN (unreconciled), exactly as for key recipients")
    print("RESULT:", "DEVIATION REPRODUCED" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
