#!/usr/bin/env python3
"""
IDENTITY-01 — device-signed `seallink-statement/1` is admitted with NO local trust-root pin
(fail-open `is_foreign_service = false` default), for ANY issuer; 4 published vectors mandate it.

Claim
-----
SPEC-03 makes "local / own verifier" an *explicitly configured* status and requires every local
device-signed statement to be resolved against the local `trust_root_pin`:

  * spec/SPEC-03-identity-and-custody.md:103 — "A local / own verifier is a host, executor, or key-holder
    daemon explicitly configured to obey `issuer` as its own controller (`target_executor` / local
    trust-root pin); ANY other relying party ... is a foreign verifier (`is_foreign_service = true`).
    A foreign verifier MUST refuse EVERY device-signed `seallink-statement/1` ... `DEVICE_UNAUTHORIZED`."
  * spec/SPEC-03-identity-and-custody.md:190 — "Every `seallink-owner-command/1` AND every local
    device-signed `seallink-statement/1` MUST resolve `owner` (`issuer`) against `trust_root_pin` ..."

Reference / runner contract / vectors do the opposite:

  * tools/seallink_verifier.py:11702 — `is_foreign_service: bool = False` (default = "I am local").
  * tools/seallink_verifier.py:11761 — `if trust_root_pin is not None and not _name_pin_equal(...)`
    (pin check is skipped when the pin is omitted; contrast :4501 where `verify_owner_command` refuses
    `NAME_OWNER_MISMATCH` when the pin is omitted).
  * vectors/RUNNERS.md:51 — default `is_foreign_service = false`; :160 lists `trust_root_pin` as optional.
  * vectors/security-conformance.json — `d7-stmt-device-list-p256-admit`,
    `d14-b06-statement-config-section-l2-presence-admit`, `d14-b06-statement-profile-l1-exact-ceiling-admit`,
    `d15-hw-statement-fido2-up-admit` expect ADMIT for device-signed statements with no `trust_root_pin`.

Scenario
--------
A host whose controller is `id/alice` is handed a `config-section` statement for its own `host_id`
issued by an unrelated actor `id/mallory`, signed by mallory's own enrolled L2 device and carrying
mallory's own (perfectly valid) manifest + DeviceEntryProof.  With the runner-contract defaults the
reference returns ADMIT; only an (optional) pin turns it into NAME_OWNER_MISMATCH.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True

    print("== 1. published vectors: device-signed statements, no trust_root_pin, is_foreign_service absent ==")
    for cid in (
        "d7-stmt-device-list-p256-admit",
        "d14-b06-statement-config-section-l2-presence-admit",
        "d14-b06-statement-profile-l1-exact-ceiling-admit",
        "d15-hw-statement-fido2-up-admit",
    ):
        c = cases[cid]
        inp = c["inputs"]
        got = bss.execute_security_case(copy.deepcopy(c))
        print(
            f"  {cid}: kind={inp['statement']['payload']['statement_kind']} device_proof={'device_proof' in inp} "
            f"trust_root_pin={'trust_root_pin' in inp} is_foreign_service={inp.get('is_foreign_service', '<absent>')} "
            f"expected={c['expected_verdict']} reference={got}"
        )
        ok &= ("trust_root_pin" not in inp) and c["expected_verdict"] == "ADMIT" and got == ("ADMIT", None)

    print("== 2. unrelated actor id/mallory -> host controlled by id/alice ==")
    base = copy.deepcopy(cases["d14-b06-statement-config-section-l2-presence-admit"])
    inp = base["inputs"]
    alice_pin = inp["statement"]["payload"]["issuer"]
    ch = copy.deepcopy(inp["chain"])
    m_owner, m_dev, m_seal = rm._kp("poc-mallory-owner"), rm._kp("poc-mallory-dev"), rm._kp("poc-mallory-seal")
    m_pol = {"kind": "key", "pk": m_owner["comp"]}
    m_reg = {"txid": rm._h32("poc-mallory-reg"), "vout": 0}
    seal_pol = {"kind": "key", "pk": m_seal["comp"]}
    seal_tx = rm._h32("poc-mallory-seal-tx")
    ch.setdefault("txs", {})[seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
    dh, dps = rm.make_salted_device_set(
        "id/mallory",
        [{"alg": "bip340", "ceiling": 2, "key": m_dev["xonly"], "label": "m-l2", "presence": True,
          "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}}],
    )
    man = rm.bind_sets_manifest(ch, "id/mallory", m_pol, m_reg, device_head=dh)
    ch = rm.normalize_chain_fixture(ch)
    now = ch["now"]
    sp = {
        "body_sha256": rm._h32("attacker-chosen-config"), "genesis": bss.GENESIS_MAIN,
        "issuer": {"name": "id/mallory", "owner_policy": m_pol, "registration": m_reg},
        "network": "main", "not_after": now + 600, "not_before": now, "seq": 1,
        "statement_kind": "config-section", "subject": {"host_id": "id/station-a", "section": "net"},
        "type": "seallink-statement/1",
    }
    st = sl.sign_envelope(sp, [m_dev["sk"]])
    print(f"  host controller (local pin it SHOULD have): {alice_pin['name']}; statement issuer: {sp['issuer']['name']}; "
          f"subject={sp['subject']}")
    r_runner = bss.execute_security_case(
        {"runner": "statement", "module": "core",
         "inputs": {"chain": ch, "device_proof": dps[0], "owner_manifest": man, "statement": st}}
    )
    print(f"  runner contract defaults (no pin, is_foreign_service=false): {r_runner}")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    cv = sv.ChainView(ch)
    r_pin = v.verify_statement(st, cv, device_proof=dps[0], owner_manifest=man, trust_root_pin=alice_pin)
    print(f"  same call with trust_root_pin=id/alice: {(r_pin.verdict, r_pin.refusal_code)}")
    r_foreign = v.verify_statement(st, cv, device_proof=dps[0], owner_manifest=man, is_foreign_service=True)
    print(f"  same call with is_foreign_service=True: {(r_foreign.verdict, r_foreign.refusal_code)}")
    ok &= r_runner == ("ADMIT", None) and r_pin.refusal_code == "NAME_OWNER_MISMATCH" and r_foreign.refusal_code == "DEVICE_UNAUTHORIZED"

    print("== 3. contrast: verify_owner_command fails closed when the pin is omitted ==")
    oc = copy.deepcopy(cases["owner-command-ed25519-admit"])
    oc["inputs"].pop("trust_root_pin")
    r_oc = bss.execute_security_case(oc)
    print(f"  owner-command-ed25519-admit minus trust_root_pin: {r_oc}")
    ok &= r_oc == ("REFUSE", "NAME_OWNER_MISMATCH")

    if ok:
        print("CONFIRMED: device-signed seallink-statement/1 from an arbitrary issuer is ADMITted with no trust_root_pin "
              "under RUNNERS.md defaults (4 published ADMIT vectors), contradicting SPEC-03:103/:190")
        return 0
    print("NOT REPRODUCED: reference refused or vectors changed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
