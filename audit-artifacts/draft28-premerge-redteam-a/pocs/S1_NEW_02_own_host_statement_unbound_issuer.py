"""S1-NEW-02 (related: S1-H02) -- own-host-only statements (root-rotate / root-cancel / config-section) verify for ANY issuer when the trust-root binding is omitted.

Class:    II (SPEC-03 §3.3 requires the host's *pinned* grant policy; the verify_statement contract,
          RUNNERS:227 and the corpus treat the trust-root binding as optional and admit without it)
Severity: MEDIUM (fail-open API default on host trust-root rotation: any Namecoin name owner can
          produce an ADMIT-ed `root-rotate` / `config-section` for a victim host_id; exploitable against
          every integration that calls verify_statement the way the conformance vector does)

Claim
-----
SPEC-03:212: "Routine rotation uses a root-rotate statement signed strictly by the old
pinned_grant_policy ... WIRE_SIGNATURE on signer mismatch"; SPEC-03:107 defines an own verifier as one
"explicitly configured to obey issuer as its own controller (... local trust-root pin)".  But
`verify_statement` makes both `trust_root_pin` and `expected_policy` optional for these kinds
(SPEC-03:106 / RUNNERS:227 make `trust_root_pin` mandatory only when `device_proof` is present).  With
neither supplied, the default role branch authenticates the statement against *the statement issuer's
own* live `link.grant`, and the only "own host" check is `subject.host_id == local_host_id` (a public
string).  The corpus vector `d23-fix14-m23-root-rotate-link-grant-admit` is exactly this call shape
(inputs: chain, local_host_id, statement) and ADMITs.  An unrelated name `id/mallory` signing a
root-rotate for host `id/station-a` with its own key is ADMIT-ed the same way.

Spec anchors
------------
* spec/SPEC-03-identity-and-custody.md:212 (root-rotate signed strictly by the old pinned_grant_policy),
  :107 (own verifier obeys a pinned controller), :106 (trust_root_pin mandatory only with device_proof),
  :118-119 (signer matrix: link.grant ONLY).
* vectors/RUNNERS.md:227 (`statement` runner: trust_root_pin mandatory only when device_proof present).

Code anchors
------------
* tools/seallink_verifier.py:18913-18924 (own-host check is only host_id equality),
  18950-18951 (trust_root_pin checked only if supplied), 19246-19306 (default branch: issuer's own live
  link.grant), 18999-19071 (expected_policy branch -- the only place a pinned policy is enforced).

Proposed minimal fix
--------------------
For `config-section`, `root-rotate` and `root-cancel` refuse fail-closed (e.g. `DEVICE_UNAUTHORIZED` /
`NAME_OWNER_MISMATCH`) unless `trust_root_pin` is supplied and equals the issuer, and require
`expected_policy` (the pinned grant policy, with the specified 0x0b fallback) for root-rotate/root-cancel;
update RUNNERS:227 and the vector to pass the binding.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-NEW-02"
NAME = "id/mallory"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def key(label: str) -> dict:
    sk = sl.deterministic_privkey("poc-s1-new-02:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def main() -> int:
    ok = True
    case = load("d23-fix14-m23-root-rotate-link-grant-admit")
    inp = case["inputs"]
    honest = inp["statement"]["payload"]
    print(f"[info] corpus vector inputs: {sorted(inp)}; issuer={honest['issuer']['name']} host_id={honest['subject']['host_id']} "
          f"-> {bss.execute_security_case(case)}")

    # Attacker: an unrelated name with its own link.grant key.
    owner, grant = key("owner"), key("grant")
    pol = {"kind": "key", "pk": owner["c"]}
    reg = {"txid": h32("mallory-registration"), "vout": 0}
    man = {"network": "main", "owner": NAME, "seq": 1, "type": "seallink-manifest/1"}
    chain = inp["chain"]
    chain["names"][NAME] = sv.make_name_history(NAME, reg, pol, {"link": {"grant": grant["x"]}, "m": {"h": sl.content_addr(man), "s": 1}},
                                                first_height=748000, update_height=749000)
    chain.setdefault("manifests", {})[sl.content_addr(man)] = man
    rm.normalize_chain_fixture(chain)
    payload = copy.deepcopy(honest)
    payload["issuer"] = {"name": NAME, "owner_policy": pol, "registration": reg}
    payload["subject"] = {"host_id": honest["subject"]["host_id"], "new_role_policy": {"m": 1, "pks": [key("attacker-root")["x"]]}}
    attack = copy.deepcopy(case)
    attack["inputs"]["chain"] = chain
    attack["inputs"]["statement"] = sl.sign_envelope(payload, [grant["sk"]])
    r_attack = bss.execute_security_case(attack)
    print(f"[defect] root-rotate for host {payload['subject']['host_id']!r} signed by unrelated {NAME}, same call shape: {r_attack}")
    ok &= r_attack == ("ADMIT", None)

    # Same for config-section (host configuration) issued by the attacker.
    cfg = copy.deepcopy(payload)
    cfg["statement_kind"] = "config-section"
    cfg["subject"] = {"host_id": honest["subject"]["host_id"], "section": "network"}
    cfg["body_sha256"] = h32("attacker config")
    cfg_case = copy.deepcopy(attack)
    cfg_case["inputs"]["statement"] = sl.sign_envelope(cfg, [grant["sk"]])
    r_cfg = bss.execute_security_case(cfg_case)
    print(f"[defect] config-section for the same host signed by {NAME}: {r_cfg}")
    ok &= r_cfg == ("ADMIT", None)

    # Controls: supplying the host's binding refuses the attacker.
    with_pin = copy.deepcopy(attack)
    with_pin["inputs"]["trust_root_pin"] = copy.deepcopy(honest["issuer"])
    r_pin = bss.execute_security_case(with_pin)
    victim = chain["names"][honest["issuer"]["name"]]
    victim_value = json.loads(sl.parse_name_output_raw(bytes.fromhex(victim["updates"][-1]["output_script_hex"]))["value_bytes"])
    with_pol = copy.deepcopy(attack)
    with_pol["inputs"]["expected_policy"] = {"m": 1, "pks": [victim_value["link"]["grant"]]}
    r_pol = bss.execute_security_case(with_pol)
    print(f"[control] same attack with trust_root_pin=host trust root: {r_pin}")
    print(f"[control] same attack with expected_policy=pinned grant policy: {r_pol}")
    ok &= r_pin == ("REFUSE", "NAME_OWNER_MISMATCH") and r_pol == ("REFUSE", "WIRE_SIGNATURE")
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
