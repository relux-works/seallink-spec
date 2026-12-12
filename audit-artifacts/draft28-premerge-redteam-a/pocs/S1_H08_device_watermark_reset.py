"""S1-H08 (see also PC-04 / C-2) -- superseded device-signed statements replay after a devices-set republication.

Class:    I (live statement-head rollback in the reference, mandated by the SPEC-03:102 reset rule)
Severity: MEDIUM (own-host statement rollback; needs a routine devices-set republication, a
          still-valid superseded statement and the signer's DeviceEntryProof for the new set)

Claim
-----
`statement-head` anti-rollback (SPEC-03 §3.1) promises "Refuse rollback with MANIFEST_ROLLBACK".
For device signers the reference keys the watermark to the authenticated devices-set head
(`devices_set_head_seq`) and drops the whole device head whenever a newer set is authenticated
(`_statement_advance`: `if epoch > prior_epoch: device = None`).  Nothing ties the statement itself
to the set epoch, so any older device statement that is still inside `[not_before, not_after)`
becomes acceptable again the first time it is presented after the owner republishes the devices
set (e.g. enrolling a new phone) -- even though a newer statement (higher seq) by the same, still
enrolled device had already superseded it.  A relay/MITM feeding the owner's own host can roll
config-/profile-/transport-binding statements back.  (Legacy heads with no `devices_set_head_seq`
behave the same, because the default epoch is 0.)

Spec anchors
------------
* spec/SPEC-03-identity-and-custody.md:102 -- "A newer authenticated set starts a fresh device
  watermark. Never revert to an older set. The device floor is the maximum of the same-set device
  and role sequences, treating absent heads as zero." / "Refuse rollback with MANIFEST_ROLLBACK."
* spec/SPEC-06-grants-and-delegation.md:218 -- (contradicting) "`device` bounded below by
  `max(prev_device, prev_role)`" (no set scoping) -> MANIFEST_ROLLBACK.
* Vector pinning the reset: vectors/security-conformance-01-wire-identity-origin.json
  `d28-statement-device-new-set` (ADMIT seq 5 below a MAX device head of an older set).

Code anchors
------------
* tools/seallink_verifier.py:1091-1122 `_statement_advance` (epoch reset at 1104-1105).
* tools/seallink_verifier.py:19358-19360 (`devices_set_head_seq` = current set head seq),
  19362-19367 (watermark check), 19373-19376 (head write).

Proposed minimal fix
--------------------
On `epoch > prior_epoch` keep a time floor instead of discarding the device head: require
`incoming.not_before > prior_device.not_before` (mirroring `_role_recovers`), or bind device-signed
statements to the devices-set seq they were issued under (signed field) and refuse statements whose
set seq is older than the authenticated set.  Either keeps compromised-device MAX-seq recovery while
blocking replays of older statements.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H08"
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NAME = "id/s1h08"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def key(label: str) -> dict:
    sk = sl.deterministic_privkey("poc-s1-h08:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def base_chain() -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == "d28-statement-role-fresh":
            return copy.deepcopy(case["inputs"]["chain"])
    raise SystemExit("base vector missing")


OWNER, GRANT, LAPTOP, PHONE = key("owner"), key("grant"), key("laptop"), key("phone")
OWNER_POL = {"kind": "key", "pk": OWNER["c"]}
REG = {"txid": h32("s1h08-registration"), "vout": 0}
PIN = {"name": NAME, "owner_policy": OWNER_POL, "registration": REG}


def seal(label: str) -> dict:
    return {"script_policy": {"kind": "key", "pk": key("seal-" + label)["c"]}, "txid": h32("seal-" + label), "vout": 0}


SEAL_LAPTOP, SEAL_PHONE = seal("laptop"), seal("phone")
LAPTOP_SPEC = {"ceiling": 1, "key": LAPTOP["x"], "label": "laptop", "presence": "declared", "seal": SEAL_LAPTOP}
PHONE_SPEC = {"ceiling": 1, "key": PHONE["x"], "label": "phone", "presence": "declared", "seal": SEAL_PHONE}
HEAD1, PROOFS1 = rm.make_salted_device_set(NAME, [LAPTOP_SPEC], seq=1, salt_prefix="poc-s1h08")
HEAD2, PROOFS2 = rm.make_salted_device_set(NAME, [LAPTOP_SPEC, PHONE_SPEC], seq=2, salt_prefix="poc-s1h08")


def manifest(seq: int, head: dict) -> dict:
    return {"network": "main", "owner": NAME, "seq": seq, "type": "seallink-manifest/1",
            "sets": {"devices": {"seq": head["seq"], "sha256": sl.content_addr(head)}}}


MAN1, MAN2 = manifest(1, HEAD1), manifest(2, HEAD2)


def chain_view(republished: bool) -> sv.ChainView:
    chain = base_chain()
    v1 = {"link": {"grant": GRANT["x"]}, "m": {"h": sl.content_addr(MAN1), "s": 1}}
    v2 = {"link": {"grant": GRANT["x"]}, "m": {"h": sl.content_addr(MAN2), "s": 2}}
    extra = [{"confirmed_height": 749900, "value": v2, "txid": h32("s1h08-devices-set-2")}] if republished else None
    chain["names"][NAME] = sv.make_name_history(NAME, REG, OWNER_POL, v1, first_height=748000,
                                                update_height=749000, extra_updates=extra)
    chain["manifests"][sl.content_addr(MAN1)] = MAN1
    chain["manifests"][sl.content_addr(MAN2)] = MAN2
    for s in (SEAL_LAPTOP, SEAL_PHONE):
        spk = sl.compile_script_policy(s["script_policy"])[0].hex()
        chain["txs"][s["txid"]] = {"confirmed_height": 748500, "outputs": {"0": {"script_pubkey_hex": spk, "value_sat": 1000}}}
    rm.normalize_chain_fixture(chain)
    return sv.ChainView(chain)


def statement(seq: int, body: str, now: int) -> dict:
    payload = {"body_sha256": h32(body), "genesis": GENESIS, "issuer": PIN, "network": "main",
               "not_after": now + 86400, "not_before": now - 600, "seq": seq, "statement_kind": "profile-section",
               "subject": {"section_kind": "org.example/contact", "visibility": "public"}, "type": "seallink-statement/1"}
    return sl.sign_envelope(payload, [LAPTOP["sk"]])


def main() -> int:
    ch1, ch2 = chain_view(False), chain_view(True)
    s5 = statement(5, "old contact details", ch1.now)
    s7 = statement(7, "new contact details", ch1.now)
    verifier = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    journal = sv.FencedJournal.from_dict({"journal_id": h32("s1h08-own-host")},
                                         default_chain_scope=(verifier.pinned_network, verifier.pinned_genesis),
                                         enabled_modules=verifier.enabled_modules)

    def verify(env, chain, proof):
        return verifier.verify_statement(env, chain, device_proof=proof, trust_root_pin=PIN, journal=journal)

    r1 = verify(s5, ch1, PROOFS1[0])
    r2 = verify(s7, ch1, PROOFS1[0])
    print(f"[setup] laptop statement seq 5 under devices set 1: {r1.verdict} {r1.refusal_code}")
    print(f"[setup] laptop statement seq 7 under devices set 1 (supersedes seq 5): {r2.verdict} {r2.refusal_code}")
    ctrl = verify(s5, ch1, PROOFS1[0])
    print(f"[control] replay seq 5 while devices set 1 is current: {ctrl.verdict} {ctrl.refusal_code}")
    attack = verify(s5, ch2, PROOFS2[0])
    print(f"[defect] replay seq 5 after owner republished devices set 2 (phone added): {attack.verdict} {attack.refusal_code}")
    heads = {k[-1]: (h["seq"], h.get("devices_set_head_seq"), h["statement_id"][:12]) for k, h in journal.statement_heads.items()}
    print(f"[defect] statement-head after replay: {heads}  (seq 7 watermark lost; seq 5 is the latest again)")
    ok = (
        r1.verdict == "ADMIT" and r2.verdict == "ADMIT"
        and ctrl.verdict == "REFUSE" and ctrl.refusal_code == "MANIFEST_ROLLBACK"
        and attack.verdict == "ADMIT"
        and heads.get("device", (None,))[0] == 5
    )
    # Literal SPEC-06:218 rule: device bounded below by max(prev_device, prev_role) -> 5 < 7 refuses.
    spec06_refuses = 5 < max(7, 0)
    print(f"[spec] SPEC-06:218 literal rule would refuse the replay (5 < max(prev_device=7, prev_role=0)): {spec06_refuses}")
    ok = ok and spec06_refuses
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
