#!/usr/bin/env python3
"""D-08 quick check — Federation trusts `peer_ctx` (no recipient signature): design boundary, Class III.

Hypothesis: a relay/hub holding a copy of a screening/disclosure grant presents `peer_ctx{peer_id = grant.recipient}`
and is admitted without any recipient signature; Phase-1 "+1" metering makes non-count quotas unbounded.

Finding: the reference admits screening on `peer_ctx` alone -- exactly as specified: "`peer_ctx` represents the
pre-authenticated transport-adapter peer binding" (spec/SPEC-07-services-and-portability.md:54). `peer_ctx` is
produced by the verifier-local transport adapter, not by the presenter, so a relay can only claim `peer_id = P`
by authenticating as P at the transport layer (out of protocol scope by design). Everything the protocol does
control is enforced: peer_id must be in the vault-local `trusted_peers` and equal `grant.recipient.name`
(tools/seallink_verifier.py:24257-24269), Phase 2 additionally requires a fresh holder L2 approval bound to
(grant_id, recipient_name, fields_sha256, route_mode) and a single direct hop to the recipient
(:24355-24422; relay/hub roles :24360, approval binding :24414-24421). Phase-1 metering is "+1 per admission" for every quota exactly as SPEC-07:70 states
("enforcing `used + 1 <= min(int(q.max), policy.max_screening_cap)`"; code :24277-24353, debit at :24314); an issuer-chosen
`max` (even a bytes quota) therefore bounds screening *calls*, and the vault-local `max_screening_cap`
bounds it further (:24272-24276). No exploit beyond the documented trust boundary.

Exit 1 = defence/design boundary confirmed (claim NOT reproduced); exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _util as U  # noqa: E402
    import build_d19_mut_c6 as mc6  # noqa: E402
except Exception as exc:  # pragma: no cover
    print(f"HARNESS ERROR: {exc}")
    sys.exit(2)

sl, sv, rm, H = U.sl, U.sv, U.rm, U.H


def fed_inputs(tag: str, quotas: list | None = None) -> dict:
    ff = mc6._mk_fed_fx(f"chk-d08-{tag}")
    if quotas is not None:
        gp = copy.deepcopy(ff["_gp"])
        gp["capabilities"][0]["quotas"] = quotas
        ff["grant"] = sl.sign_envelope(gp, [ff["_alice_gr"]["sk"]])
        ff["chain"]["txs"][ff["_itx"]]["opreturn_hex"] = sl.encode_opreturn(0x01, mc6._iss_digest(ff["grant"])).hex()
    return U.normalize_inputs({k: ff[k] for k in ("chain", "grant", "journal", "peer_ctx", "policy")})


def screen_n(inp: dict, n: int) -> list:
    v = U.verifier(enabled_modules=["core", "federated-screening"])
    j = U.journal(v, inp["journal"])
    out = []
    for _ in range(n):
        r = v.verify_federation_disclosure(inp["policy"], inp["peer_ctx"], inp["grant"], chain=sv.ChainView(inp["chain"]), journal=j)
        out.append((r.verdict, r.refusal_code))
    return out


def run(inp: dict, runner: str = "federation") -> tuple:
    return H.run({"id": "chk-d08", "runner": runner, "module": "federated-screening", "inputs": copy.deepcopy(inp)})


def main() -> None:
    r = U.Result("D-08")
    base = fed_inputs("base")
    # By design: screening admitted on transport-authenticated peer_ctx alone (no recipient signature in protocol).
    r.check("by design: screening on peer_ctx{peer_id=grant.recipient.name}, no recipient signature -> ADMIT", run(base), ("ADMIT", None))
    # Protocol-side defences.
    relay = copy.deepcopy(base)
    relay["policy"]["trusted_peers"] = ["id/peer-b", "id/relay-hub"]
    relay["peer_ctx"]["peer_id"] = "id/relay-hub"
    r.check("defence: transport-authenticated relay (peer_id != grant.recipient.name) -> FEDERATION_POLICY_DENIED", run(relay), ("REFUSE", "FEDERATION_POLICY_DENIED"))
    untrusted = copy.deepcopy(base)
    untrusted["policy"]["trusted_peers"] = ["id/someone-else"]
    r.check("defence: peer_id not in vault-local trusted_peers -> FEDERATION_POLICY_DENIED", run(untrusted), ("REFUSE", "FEDERATION_POLICY_DENIED"))
    # Metering: +1 per admission, exactly as SPEC-07:70 specifies.
    seq = screen_n(base, 6)
    r.check("metering: count max=5 -> exactly 5 admissions, 6th QUOTA_EXCEEDED", seq, [("ADMIT", None)] * 5 + [("REFUSE", "QUOTA_EXCEEDED")])
    bq = fed_inputs("bytes", quotas=[{"kind": "seallink/bytes", "max": "3", "resource": "mail/read", "unit": "bytes", "window": "term"}])
    r.check("metering: bytes max=3 is a call bound (spec-literal +1): 3 admissions then QUOTA_EXCEEDED", screen_n(bq, 4), [("ADMIT", None)] * 3 + [("REFUSE", "QUOTA_EXCEEDED")])
    capped = copy.deepcopy(base)
    capped["policy"]["max_screening_cap"] = 2
    r.check("defence: vault-local max_screening_cap=2 < q.max=5 -> grant refused FEDERATION_POLICY_DENIED", run(capped), ("REFUSE", "FEDERATION_POLICY_DENIED"))
    # Phase 2: PII only with fresh holder L2 approval and a single direct hop to the recipient.
    p2 = H.case("d26m-s7-fed-p2-valid-admit")
    r.check("Phase-2 baseline (published vector) -> ADMIT", H.run(copy.deepcopy(p2)), ("ADMIT", None))
    p2_noappr = copy.deepcopy(p2)
    p2_noappr["inputs"]["peer_ctx"].pop("approval_command")
    r.check("defence: Phase-2 without holder approve-pii-disclosure -> FEDERATION_POLICY_DENIED", H.run(p2_noappr), ("REFUSE", "FEDERATION_POLICY_DENIED"))
    p2_relay = copy.deepcopy(p2)
    p2_relay["inputs"]["peer_ctx"]["route_hops"][0]["role"] = "relay"
    r.check("defence: Phase-2 via relay hop -> FEDERATION_POLICY_DENIED", H.run(p2_relay), ("REFUSE", "FEDERATION_POLICY_DENIED"))
    print(f"== D-08")
    for line in r.lines:
        print(line)
    if not r.ok:
        print("RESULT D-08: CHECK ERROR (unexpected verdict; inspect above)")
        sys.exit(2)
    print("RESULT D-08: CLASS III (defended) — NOT REPRODUCED")
    sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover
        print(f"HARNESS ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
