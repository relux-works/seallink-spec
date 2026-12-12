"""L-02 -- a mempool revocation first observed while serving a non-authenticated request is not made durable.

ID:        L-02
Class:     II (normative tension: SL-ARCH-011 / SPEC-02 §6.1 vs SPEC-06 §6 rule 1; the reference follows §6)
Severity:  LOW (needs the revocation spend to be evicted from the mempool without replacement; any
           authenticated request that observes the spend first makes the closure durable -- verified below)

Claim
-----
spec/SPEC-00-architecture.md:133 (SL-ARCH-011) promises that "any observing verifier reading its own healthy
node permanently closes an authority upon first validated observation of a seal spend (in its mempool or in a
block)", and spec/SPEC-02-ledger-and-names.md:305 says a spend "witnessed in mempool" makes the seal ``revoked``:
"Durably write permanent closure ... Reorgs or mempool eviction MUST NOT reopen a closed seal."
spec/SPEC-06-grants-and-delegation.md:210 instead discards every buffered closure "on any unauthenticated/forged/
foreign-executor request ... with ZERO mutations" (anti closure-poisoning / CAS exhaustion).

Concrete divergence (public API only, strict schemas):
  1. A named recipient R revokes its sets.auth key by spending the AuthEntry seal; the spend sits in the
     executor's mempool.
  2. The executor receives R's genuine, correctly signed invocation (valid recipient_auth_proof) paired with
     a grant envelope whose issuer signature is forged.  The verifier *observes* the mempool revocation of R's
     key (it refuses SEAL_SPENT) but writes nothing (SPEC-06 §6).
  3. The revocation spend is evicted (fee pressure / expiry).  R's genuine invocation with the genuine grant is
     now ADMITTED by the same verifier with the same journal: the authority it already saw revoked is live again.
Control: if the first observation comes from an authenticated request, the closure is durable and the same
post-eviction request still refuses SEAL_SPENT (the implementation requirement of the L-02 hypothesis holds).

Code anchors:
  tools/seallink_verifier.py:19911 (_verify_named_recipient_auth: Step 5.5 closure persisted only when
                                    _backing_grant_preauth_ok(...) [L19678] succeeds)
  tools/seallink_verifier.py:2536-2545 (_publish_journal_decision: REFUSE publishes only buffered closures)
Spec anchors: SPEC-00:133, SPEC-02:305, SPEC-06:150, SPEC-06:210.

Minimal fix (spec-side, keeping the anti-poisoning design): qualify SL-ARCH-011 and SPEC-02:305 -- "upon first
validated observation *while serving a request whose caller, backing grant and executor target authenticated*;
observations made while serving unauthenticated or foreign-executor requests are not persisted and an evicted
mempool spend may then be re-observed as unspent".  (An implementation-side alternative is a bounded,
rate-limited 'observed-spend' cache that is re-checked on the next authenticated request.)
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

ID = "L-02"


def load_case(case_id: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text())
    return copy.deepcopy(next(c for c in data["cases"] if c["id"] == case_id))


def make_verifier(case: dict) -> sv.Tier1Verifier:
    # Same construction as build_security_suite.execute_security_case for this case (module webauthn-fido2).
    return sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=bss.GENESIS_MAIN,
        operator_min_depth=1,
        allow_window_only=False,
        trusted_origin_issuer_pins=None,
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=16384,
        max_automaton_steps=1024,
        max_total_0x14_steps=16384,
        require_observation_bracket=True,
        enabled_modules=["core", case["module"]],
        allowed_fido2_origins=None,
        expected_rp_id=None,
        allow_localhost_fido2=False,
    )


def invoke(v: sv.Tier1Verifier, inp: dict, journal: sv.FencedJournal) -> tuple[str, str | None, int, int]:
    b_e, b_c = len(journal.entries), len(journal.closures)
    res = v.verify_invocation(
        inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), journal, inp["executor_cfg"],
        actual_message_meta=inp.get("actual_message_meta"),
    )
    return res.verdict, res.refusal_code, len(journal.entries) - b_e, len(journal.closures) - b_c


def main() -> int:
    ok = True
    spec00 = (ROOT / "spec" / "SPEC-00-architecture.md").read_text().splitlines()
    spec02 = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text().splitlines()
    spec06 = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text().splitlines()
    texts = {
        "SPEC-00:133 SL-ARCH-011 permanent closure on first validated (mempool) observation":
            "permanently closes an authority upon first validated observation of a seal spend (in its mempool or in a block)" in spec00[132],
        "SPEC-02:305 mempool-witnessed spend => durable closure, eviction MUST NOT reopen":
            "a valid spend is witnessed in mempool" in spec02[304] and "Reorgs or mempool eviction MUST NOT reopen a closed seal" in spec02[304],
        "SPEC-06:210 unauthenticated/forged/foreign-executor => ZERO mutations":
            "on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations" in spec06[209],
    }
    for k, val in texts.items():
        print(f"[text] {k}: {val}")
        ok &= val

    # Honest fixture: named recipient id/alice-acct-agent (fido2-es256, uv) on a contract-bound mail/read grant.
    honest = load_case("d16-q5-contract-bound-name-recipient-fido2-uv-admit")
    inp_ok = honest["inputs"]
    auth_seal = inp_ok["bundle"]["recipient_auth_proof"]["entry"]["seal"]
    seal_out = inp_ok["chain"]["txs"][auth_seal["txid"]]["outputs"][str(auth_seal["vout"])]
    assert "spent_by_txid" not in seal_out and not seal_out.get("absent_from_utxo")

    # Mempool revocation of R's sets.auth key (AuthEntry seal spent by an unconfirmed tx).
    revoked = copy.deepcopy(inp_ok)
    m_txid = sl.sha256(b"poc:l-02:mempool-auth-key-revocation").hex()
    revoked["chain"]["txs"][auth_seal["txid"]]["outputs"][str(auth_seal["vout"])]["spent_by_txid"] = m_txid
    revoked["chain"]["txs"][m_txid] = {"in_mempool": True, "inputs": [sv.make_segwit_input(auth_seal["txid"], auth_seal["vout"])]}

    # Same invocation (still validly signed by R, same grant_id) paired with a forged issuer signature.
    unauth_revoked = copy.deepcopy(revoked)
    g = unauth_revoked["bundle"]["grants"][0]
    g["signatures"] = sl.sign_envelope(copy.deepcopy(g["payload"]), [sl.deterministic_privkey("poc:l-02:attacker")])["signatures"]

    v = make_verifier(honest)

    # ---- divergence: observation during a non-authenticated request, then eviction ----
    j1 = sv.FencedJournal.from_dict(copy.deepcopy(inp_ok["journal"]), default_chain_scope=(v.pinned_network, v.pinned_genesis),
                                    enabled_modules=v.enabled_modules)
    s1 = invoke(v, unauth_revoked, j1)
    s2 = invoke(v, copy.deepcopy(inp_ok), j1)  # revocation evicted: view without the spend
    print(f"[defect ] 1) R-signed invocation + forged grant sig, auth seal spent in mempool -> {s1[:2]} entries+{s1[2]} closures+{s1[3]}")
    print(f"[defect ] 2) after eviction, R's genuine invocation, same journal            -> {s2[:2]} entries+{s2[2]} closures+{s2[3]}")
    ok &= s1 == ("REFUSE", "SEAL_SPENT", 0, 0)
    ok &= s2[0] == "ADMIT" and s2[3] == 0

    # ---- control: first observation during an authenticated request is durable ----
    j2 = sv.FencedJournal.from_dict(copy.deepcopy(inp_ok["journal"]), default_chain_scope=(v.pinned_network, v.pinned_genesis),
                                    enabled_modules=v.enabled_modules)
    c1 = invoke(v, copy.deepcopy(revoked), j2)
    c2 = invoke(v, copy.deepcopy(inp_ok), j2)
    print(f"[control] 1) R's genuine invocation, auth seal spent in mempool               -> {c1[:2]} entries+{c1[2]} closures+{c1[3]}")
    print(f"[control] 2) after eviction, same request, same journal                       -> {c2[:2]} entries+{c2[2]} closures+{c2[3]}")
    ok &= c1 == ("REFUSE", "SEAL_SPENT", 1, 1)
    ok &= c2 == ("REFUSE", "SEAL_SPENT", 0, 0)

    if ok:
        print("Divergence: the verifier observed R's mempool key revocation (SEAL_SPENT) but, because the request's backing "
              "grant was unauthenticated, persisted nothing; after eviction the same verifier admits R again, whereas "
              "SL-ARCH-011 / SPEC-02:305 promise a permanent closure on first validated observation.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
