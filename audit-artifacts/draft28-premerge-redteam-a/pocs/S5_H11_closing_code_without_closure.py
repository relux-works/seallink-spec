"""S5-H11 -- closing refusal returned with ZERO closures on unauthenticated / foreign-executor requests.

ID:        S5-H11
Class:     II (normative prose contradiction; the reference and the vectors follow SPEC-06 §6)
Severity:  LOW (editorial / SL-ARCH-010 release defect; no authority is gained either way)

Claim
-----
For a request whose caller signature is valid but whose backing grant is NOT authenticated (forged
issuer signature) or does NOT target this executor (foreign concrete ``grant.executor``), the reference
observes a genuinely spent seal, returns the closing refusal ``SEAL_SPENT`` and writes ZERO journal
entries / closures.  This is exactly what SPEC-06 §6 rule 1 demands ("on any unauthenticated/forged/
foreign-executor request, the overlay is discarded with ZERO mutations") and what the vectors pin
(``d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut``, ``d26m-s12c-preauth-d2-forged-del-sig-zero-mut``,
``d26m-s7-grant-eref-preauth-*-0w``: REFUSE SEAL_SPENT + expect_zero_writes).

It contradicts the closing-code prose a clean-room implementer also has to follow:
  * spec/SPEC-00-architecture.md:50 (SL-ARCH-002): ``Close`` = "permanent, durably journaled closure
    written BEFORE returning the refusal, e.g. a revocation SEAL_SPENT ... Where a verification helper
    returns a refusal tuple for a closing cause, the durable closure entry MUST be committed before returning."
  * spec/SPEC-02-ledger-and-names.md:305 + :322: a witnessed spend is ``revoked`` -> durable closure; "The two
    non-closing cases are a conflicting grantee presentation and a matching pre-boundary spend" (exhaustive).
  * registry/refusal-codes.json:32: SEAL_SPENT ``creates_closure: true`` with only those two carve-outs.
  * spec/SPEC-06-grants-and-delegation.md:150 (Step 5.5): the AuthEntry seal closure is recorded
    "only post-auth" right after *caller signature/key authentication* (backing grant not yet checked);
    SPEC-06:161-162 let a Step 8 contract closure persist before the Step 9 executor pre-check, which only
    guards "Step 9 stop-coin or Step 10c seal" closures.
versus spec/SPEC-06-grants-and-delegation.md:210 (§6 rule 1: flush only after caller, backing grant AND
local executor target are authenticated; zero mutations otherwise).

A clean-room implementation following SL-ARCH-002 / SPEC-02 §6 / the registry flag / Step 5.5+8 literally
writes +1 closure for both requests below; the reference (and the vectors) write 0.  The 3-tuple
(verdict, refusal_code, durable_journal_effects) of SL-ARCH-002 is therefore not a function of the refusal
code: SEAL_SPENT is closing or non-closing depending on authentication state, which no prose/registry
entry states.

Code anchors (reference follows §6):
  tools/seallink_verifier.py:19911  (_verify_named_recipient_auth persists the Step 5.5 closure only if
                                     allow_persist_closures() == _backing_grant_preauth_ok(...), L19678)
  tools/seallink_verifier.py:21080  (_verify_backing_grant_chain commits buffered Step 6-10 closures on a
                                     refusal only if _grant_targets_this_executor(...), L19603)
  tools/seallink_verifier.py:2536-2545 (_publish_journal_decision: REFUSE publishes closures only)

Minimal fix (spec-side): add the third non-closing case to SPEC-02:322, SL-ARCH-002 (SPEC-00:50) and the
registry SEAL_SPENT / SUBJECT_ENDED / CRED_ISSUER_CLOSED / NAME_ROLE_CHANGED descriptions: "a closing cause
observed while serving a request whose caller, backing grant or local executor target is not authenticated
returns the code without writing a closure (SPEC-06 §6 rule 1)"; reword SPEC-06:150/161/162 so every
pre-auth closure is explicitly deferred to the §6 flush point.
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
import seallink_verifier as sv  # noqa: E402,F401  (imported per PoC convention)

ID = "S5-H11"


def load_cases() -> dict[str, dict]:
    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
    return {c["id"]: c for c in data["cases"]}


def with_flags(case: dict) -> dict:
    """Ask the official runner to report ANY journal entry / closure written by the call."""
    c = copy.deepcopy(case)
    c["inputs"]["expect_zero_writes"] = True
    c["inputs"]["expect_zero_closures"] = True
    return c


def issuance_digest(grant_env: dict) -> str:
    gp = grant_env["payload"]
    prep = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        prep["contract_id"] = gp["contract_id"]
    return sl.signing_digest(prep).hex()


def forged_issuer_signature(case: dict) -> dict:
    """Same grant payload (same grant_id, so the genuine recipient-signed invocation still binds), but the
    issuer signature is produced by an attacker key under the attacker's own policy (wire-consistent)."""
    c = copy.deepcopy(case)
    attacker = sl.deterministic_privkey("poc:s5-h11:attacker")
    g = c["inputs"]["bundle"]["grants"][0]
    g["signatures"] = sl.sign_envelope(copy.deepcopy(g["payload"]), [attacker])["signatures"]
    return c


def foreign_executor(case: dict) -> dict:
    """Genuine issuer re-signs the grant naming a FOREIGN concrete executor (and re-anchors it on the
    view); the genuine recipient signs an invocation addressed to THIS executor (Step 2 passes)."""
    c = copy.deepcopy(case)
    inp = c["inputs"]
    issuer_sk = sl.deterministic_privkey("matrix:alice-grant")   # issuer link.grant key of the fixture
    recipient_sk = sl.deterministic_privkey("matrix:agent-req")  # grant.recipient key of the fixture
    gp = copy.deepcopy(inp["bundle"]["grants"][0]["payload"])
    foreign_sk = sl.deterministic_privkey("poc:s5-h11:foreign-host")
    gp["executor"] = {"key": sl.xonly_pubkey(foreign_sk), "name": "id/mail-host-b"}
    genv = sl.sign_envelope(gp, [issuer_sk])
    inp["bundle"]["grants"][0] = genv
    ip = copy.deepcopy(inp["invocation"]["payload"])
    itx = ip["proof_path"][0]["issuance_txid"]
    inp["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, issuance_digest(genv)).hex()
    ip["proof_path"][0]["grant_id"] = sl.object_id(gp)
    inp["invocation"] = sl.sign_envelope(ip, [recipient_sk])
    assert ip["executor"] == {"key": inp["executor_cfg"]["key"], "name": inp["executor_cfg"]["name"]}
    return c


def main() -> int:
    ok = True
    cases = load_cases()

    # ---- normative texts that make SEAL_SPENT a closing code (with exactly two carve-outs) ----
    spec00 = (ROOT / "spec" / "SPEC-00-architecture.md").read_text().splitlines()
    spec02 = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text().splitlines()
    spec06 = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text().splitlines()
    reg = json.loads((ROOT / "registry" / "refusal-codes.json").read_text())
    reg_codes = reg["codes"] if isinstance(reg, dict) and "codes" in reg else reg
    seal_spent = next(c for c in reg_codes if isinstance(c, dict) and c.get("code") == "SEAL_SPENT")
    texts = {
        "SPEC-00:50 SL-ARCH-002 closing => closure before return": "durably journaled closure written BEFORE returning the refusal" in spec00[49]
        and "the durable closure entry MUST be committed before returning" in spec00[49],
        "SPEC-02:322 exactly two non-closing SEAL_SPENT cases": "The two non-closing cases are a conflicting grantee presentation and a matching pre-boundary spend" in spec02[321],
        "registry SEAL_SPENT creates_closure=true": seal_spent.get("creates_closure") is True,
        "SPEC-06:150 Step 5.5 closure 'only post-auth' (caller auth)": "recording durable `SEAL_SPENT` closure only post-auth" in spec06[149]
        and "strictly **after** caller signature/key authentication succeeds" in spec06[149],
        "SPEC-06:162 executor pre-check guards only Step 9/10c closures": "strictly before persisting any Step 9 stop-coin or Step 10c seal closure" in spec06[161],
        "SPEC-06:210 zero mutations for forged/foreign-executor": "on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations" in spec06[209],
    }
    for k, v in texts.items():
        print(f"[text] {k}: {v}")
        ok &= v

    # ---- (A) Step 5.5: named recipient, spent AuthEntry seal, forged issuer signature ----
    base_a = cases["d16-q5-name-recipient-spent-auth-seal-refuse"]
    ctrl_a = bss.execute_security_case(base_a)
    ctrl_a_flags = bss.execute_security_case(with_flags(base_a))
    forged_a = bss.execute_security_case(forged_issuer_signature(base_a))
    forged_a_flags = bss.execute_security_case(with_flags(forged_issuer_signature(base_a)))
    print(f"[A control ] honest request                 -> {ctrl_a}; with zero-write flags -> {ctrl_a_flags}")
    print(f"[A defect  ] forged issuer signature        -> {forged_a}; with zero-write flags -> {forged_a_flags}")
    ok &= ctrl_a == ("REFUSE", "SEAL_SPENT") and ctrl_a_flags == ("REFUSE", "UNEXPECTED_CLOSURES:1")
    ok &= forged_a == ("REFUSE", "SEAL_SPENT") and forged_a_flags == ("REFUSE", "SEAL_SPENT")

    # ---- (B) Step 8 contract seal spent, genuine grant naming a FOREIGN executor ----
    base_b = cases["branch-inv-contract-seal-spent"]
    ctrl_b = bss.execute_security_case(base_b)
    ctrl_b_flags = bss.execute_security_case(with_flags(base_b))
    forg_b = foreign_executor(base_b)
    forged_b = bss.execute_security_case(forg_b)
    forged_b_flags = bss.execute_security_case(with_flags(forg_b))
    print(f"[B control ] honest local-executor request  -> {ctrl_b}; with zero-write flags -> {ctrl_b_flags}")
    print(f"[B defect  ] genuine grant, foreign executor-> {forged_b}; with zero-write flags -> {forged_b_flags}")
    ok &= ctrl_b == ("REFUSE", "SEAL_SPENT") and ctrl_b_flags == ("REFUSE", "UNEXPECTED_CLOSURES:1")
    ok &= forged_b == ("REFUSE", "SEAL_SPENT") and forged_b_flags == ("REFUSE", "SEAL_SPENT")

    # ---- the vectors pin the zero-write behaviour (so prose and vectors disagree) ----
    pinned = cases["d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut"]
    pin_res = bss.execute_security_case(pinned)
    print(f"[vector    ] d26m-s12c-preauth-wrong-exec-spent-seal-zero-mut expects "
          f"({pinned['expected_verdict']}, {pinned['expected_refusal']}) + expect_zero_writes={pinned['inputs'].get('expect_zero_writes')} -> {pin_res}")
    ok &= pin_res == ("REFUSE", "SEAL_SPENT") and pinned["inputs"].get("expect_zero_writes") is True

    if ok:
        print("Divergence: same refusal code SEAL_SPENT is closing (+1 closure) for the authenticated request and "
              "non-closing (0 writes) for the forged / foreign-executor request; SL-ARCH-002, SPEC-02:322 and the "
              "registry allow only two non-closing SEAL_SPENT cases, SPEC-06 §6 + vectors require a third.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
