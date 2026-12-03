#!/usr/bin/env python3
"""GRANTS-04 PoC: chain-freshness risk class of `seallink-session-open/1` (and `seallink-verdict/1`)
is never stated in prose; SPEC-02 says the default is Class 1 (3600 s) and RUNNERS.md pins the
default `risk_class = 1`, but the reference hard-codes Class 2 (5400 s).  For 3600 s < tip_age <= 5400 s
a prose/RUNNERS-following executor answers REFUSE CHAIN_TIP_STALE where the reference ADMITs and
journals a session - even when every capability of the backing grant is a Class-1 action.
No published vector exercises a session-open (or verdict) in that band.

Normative citations
-------------------
* spec/SPEC-02-ledger-and-names.md:178-179     Class 1 "tip_age <= 3600s (60 min; default if unstated)"; Class 2 "<= 5400s"
* spec/SPEC-06-grants-and-delegation.md:179    session-open check order: "... `check_chain_observation`, `_check_journal`, ..." (no class given)
* spec/SPEC-06-grants-and-delegation.md:183    only the PER-USE check "selects chain freshness risk_class from registry/actions.json"
* spec/SPEC-05-contracts-and-credentials.md:85 verdict: "checks `check_chain_observation`" (no class given)
* vectors/RUNNERS.md:52                        "Risk class for chain freshness | `risk_class` | `1` (3600s max tip age; Class 2 = 5400s)"
* registry/actions.json                        mail/send: "risk_class": 1
* tools/seallink_verifier.py:13941             verify_session_open: check_chain_observation(chain, risk_class=2)
* tools/seallink_verifier.py:11272             verify_verdict:      check_chain_observation(chain, risk_class=2)
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32 = rm._h32
TGT = "mailbox:id/alice:work"


def scan_vectors():
    """Count published session-open steps / verdict cases with 3600 < tip_age <= 5400."""
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        cases = json.load(fh)["cases"]
    n_open = n_open_band = n_verdict = n_verdict_band = 0

    def age(ch):
        rb = ch.get("rebracket_tip") or {}
        now = rb.get("now", ch["now"])
        return max(now - ch["tip_header_time"], now - ch["tip_first_sight"])

    for c in cases:
        if c["runner"] == "session_lifecycle":
            for st in c["inputs"]["steps"]:
                if st.get("kind") == "session_open":
                    n_open += 1
                    n_open_band += 3600 < age(st["chain"]) <= 5400
        elif c["runner"] == "verdict":
            n_verdict += 1
            n_verdict_band += 3600 < age(c["inputs"]["chain"]) <= 5400
    return n_open, n_open_band, n_verdict, n_verdict_band


def main() -> int:
    f = rm._base_invocation_fixture()
    k = f["_keys"]
    quota = {"kind": "seallink/count", "max": "5", "resource": TGT, "unit": "messages", "window": "term"}
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{"action": "mail/send", "target": TGT, "quotas": [quota]}]  # Class-1, external_mutation
    rm._reanchor_grant(f, gp)
    gid = sl.object_id(gp)
    prof = json.load(open(os.path.join(REPO, "registry", "actions.json")))
    rc = {a["action"]: a["risk_class"] for a in prof["actions"]}
    print(f"registry/actions.json risk_class: mail/send={rc['mail/send']} (every capability of the backing grant is Class 1)")

    out = {}
    for tip_age in (3600, 4000, 5400, 5401):
        ch = copy.deepcopy(f["chain"])
        ch["tip_first_sight"] = ch["tip_header_time"]
        ch["now"] = ch["tip_header_time"] + tip_age
        p = {"type": "seallink-session-open/1", "network": "main", "genesis": G,
             "executor": {"name": f["executor_cfg"]["name"], "key": f["executor_cfg"]["key"]},
             "proof_path": [{"grant_id": gid, "issuance_txid": f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}],
             "op": "open", "slot_binding": "slot-4", "quotas": [quota], "nonce": _h32("poc4-%d" % tip_age), "iat": ch["now"] - 5, "exp": ch["now"] + 600}
        env = sl.sign_envelope(p, [k["agent_req"]["sk"]])
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
        j = sv.FencedJournal(_h32("poc4-j-%d" % tip_age), chain_scope=("main", G))
        r = v.verify_session_open(env, f["bundle"], sv.ChainView(ch), j, f["executor_cfg"])
        c1 = v.check_chain_observation(sv.ChainView(ch), risk_class=1)
        c2 = v.check_chain_observation(sv.ChainView(ch), risk_class=2)
        out[tip_age] = (r.verdict, r.refusal_code)
        print(f"tip_age={tip_age:>4}s  verify_session_open -> {r.verdict} {r.refusal_code}  journal={[e['kind'] for e in j.entries]}"
              f"   | check_chain_observation: Class1={c1} Class2={c2}")

    n_open, n_open_band, n_verdict, n_verdict_band = scan_vectors()
    print(f"published vectors: session_open steps={n_open}, of which with 3600<tip_age<=5400: {n_open_band}; verdict cases={n_verdict}, in band: {n_verdict_band}")
    ok = out[3600][0] == "ADMIT" and out[4000][0] == "ADMIT" and out[5400][0] == "ADMIT" and out[5401] == ("REFUSE", "CHAIN_TIP_STALE") and n_open_band == 0
    if ok:
        print("CONFIRMED: session-open is admitted (and journaled) up to tip_age 5400 s although prose/RUNNERS default to Class 1 (3600 s); no vector pins either")
        return 0
    print(f"NOT REPRODUCED: {out} band_vectors={n_open_band}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
