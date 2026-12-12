"""L-11 -- unhandled Python exceptions escape public verifier entrypoints on attacker-controlled containers.

Class:    I (reference robustness bug; violates the SL-ARCH-002 "deterministic 3-tuple" contract)
Severity: LOW (per-request availability: the call raises instead of refusing; the journal-decision
          wrapper / early position means no partial journal writes were observed; a clean-room
          Go/Rust verifier will return *some* refusal, so verdicts are not reproducible across impls)

Claim
-----
The SPEC-01 §7 wire pipeline validates every *signed object*, but several unsigned containers that a
remote party supplies next to them are used without type checks.  A mutation fuzzer seeded from the
1,112 conformance cases of the attacked runners (statement, auth_challenge, auth_upgrade,
owner_command, set_entry, cert/member_entry_proof, invocation, raw_wire) found TypeError /
ValueError / AttributeError escaping:

  verify_invocation  bundle not a dict             -> seallink_verifier.py:20012 `dict(bundle)`
  verify_invocation  bundle.grants not a list      -> :20014 `for g in bundle.get("grants", [])`
  verify_invocation  bundle.contract_assents=True  -> :11495 `for a in assents` (verify_contract_assents)
  verify_invocation  bundle.member_proofs a list   -> :21582 `mproofs_b.get(...)`
  verify_invocation  bundle.notary_anchor_txid {..}-> :2768  `ChainView.get_tx` unhashable key
  verify_auth_challenge presented manifests = 7    -> :5936  `target_h in presented_manifests`
  verify_owner_command  presented manifests = 7    -> :6650  `dict(presented_manifests or {})`
  verify_statement      presented manifests "00.." -> :19122 `dict(presented_manifests or {})` (device path)

(`verify_statement`'s `pending_override` crash at :19338 is omitted: that input is host-local state.)
`verify_wire_bytes` itself never raised in the run (all malformed bytes mapped to WIRE_* codes).

Spec anchors
------------
* spec/SPEC-00-architecture.md:50 (SL-ARCH-002: every verification yields the deterministic 3-tuple;
  unknown/unsupported evidence never degrades to Admit).
* vectors/RUNNERS.md (bundle / manifests are runner inputs supplied by the presenting party).

Code anchors
------------
See the table above (tools/seallink_verifier.py line numbers at a44447f9).

Proposed minimal fix
--------------------
Validate container shapes at entry (bundle: dict with list `grants`, dict `manifests`, list
`contract_assents`/`assent_anchors`/`framework_*`, dict `member_proofs`, Hex64 `*_anchor_txid`;
presented manifests: dict[str, dict]) and map violations to `WIRE_MEMBER`; as a backstop wrap each
public entrypoint so any unexpected exception becomes a fixed refusal code with zero journal writes.
"""
from __future__ import annotations

import copy
import json
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402

ID = "L-11"


def load(file: str, cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / file).read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


S01 = "security-conformance-01-wire-identity-origin.json"
S03 = "security-conformance-03-grants-sessions-modules.json"


def run(case: dict):
    """Return ('tuple', (verdict, code)) or ('exception', type, innermost seallink frame)."""
    try:
        return ("tuple", bss.execute_security_case(case))
    except Exception as exc:  # noqa: BLE001 -- the defect is precisely that this is reachable
        frames = traceback.extract_tb(sys.exc_info()[2])
        inner = [f for f in frames if Path(f.filename).name in ("seallink_verifier.py", "seallink_ref.py")]
        loc = f"{Path(inner[-1].filename).name}:{inner[-1].lineno} {inner[-1].name}" if inner else "runner"
        name = traceback.format_exception_only(exc)[-1].split(":")[0].strip()
        return ("exception", name, loc)


def mutated(file: str, cid: str, path: list, value) -> dict:
    case = load(file, cid)
    node = case["inputs"]
    for p in path[:-1]:
        node = node[p]
    node[path[-1]] = value
    return case


def main() -> int:
    ok = True
    probes = [
        (S03, "d15-hw-grant-recipient-ssh-ed25519-invocation-admit", ["bundle"], [["grants", []]], "verify_invocation bundle=list-of-pairs"),
        (S03, "d15-hw-grant-recipient-ssh-ed25519-invocation-admit", ["bundle"], 7, "verify_invocation bundle=7"),
        (S03, "d15-hw-grant-recipient-ssh-ed25519-invocation-admit", ["bundle", "grants"], 7, "verify_invocation bundle.grants=7"),
        (S03, "d7-b10-issuance-prep-without-assent-addrs-admit", ["bundle", "contract_assents"], True, "verify_invocation bundle.contract_assents=true"),
        (S03, "d7-b06-member-class-absent-member-refuse", ["bundle", "member_proofs"], [], "verify_invocation bundle.member_proofs=[]"),
        (S03, "d7-b04-revoked-notary-act-0x05-refuse", ["bundle", "notary_anchor_txid"], {"k": "x"}, "verify_invocation bundle.notary_anchor_txid={...}"),
        (S01, "d13-c2-auth-salted-bip340-audience-admit", ["manifests"], 7, "verify_auth_challenge manifests=7"),
        (S01, "d17-mut-owner-cmd-fido2-rp-mismatch-refuse", ["manifests"], 7, "verify_owner_command manifests=7"),
        (S01, "d25m-h-st-device-spent-seal-refuse", ["manifests"], "00" * 32, "verify_statement manifests='00..00' (str)"),
    ]
    raised = 0
    for file, cid, path, value, label in probes:
        base = run(load(file, cid))
        res = run(mutated(file, cid, path, value))
        print(f"[control] {cid}: unmodified -> {base}")
        print(f"[defect]  {label}: -> {res}")
        ok &= base[0] == "tuple"
        if res[0] == "exception" and res[2].startswith("seallink_verifier.py"):
            raised += 1
    # Control: type confusion *inside a signed object* is caught by the wire pipeline (clean refusal).
    wire_ctrl = mutated(S03, "d15-hw-grant-recipient-ssh-ed25519-invocation-admit", ["invocation", "payload", "arguments"], 7)
    r_wire = run(wire_ctrl)
    print(f"[control] invocation.payload.arguments=7 (signed object) -> {r_wire}")
    ok &= r_wire[0] == "tuple" and r_wire[1][0] == "REFUSE"
    print(f"[defect] {raised}/{len(probes)} attacker-supplied container mutations raised out of the verifier")
    ok &= raised == len(probes)
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
