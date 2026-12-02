#!/usr/bin/env python3
"""PoC: State-4 emancipation is NOT sticky in the reference verifier (prose says it is).

SPEC-04 §5.1 State 4: "the emancipated `owner_policy` MUST share zero ... x-coordinates with
`intended_owner_policy` or any pre-trigger guardian update ... Once completed at `h_emancipated`,
State-4 autonomy is sticky at the `origin_id` level ..." and "Effective active owner policy advances to
`effective_binding.owner_policy` ..., enabling autonomous grants, contracts, and routine owner key rotation."

The reference re-runs `_check_emancipation_handover` on *every* evaluation against the LATEST owner policy
(`seallink_verifier.py:4234`), so an adult who emancipated cleanly and later rotates (routine, owner-authored
SIGHASH_ALL) into a policy that contains any key that ever appeared in the childhood name policy (e.g. adds a
parent's key as a third co-signer) silently falls back to GUARDIAN_TRANSFER_PENDING.  A verifier that reads the
prose as "sticky once completed" admits.  Control: the same rotation to fresh keys admits.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_emancipation_not_sticky.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
assert "State-4 autonomy is sticky at the `origin_id` level" in spec04
assert "enabling autonomous grants, contracts, and routine owner key rotation" in spec04
print("[spec] SPEC-04 §5.1: 'the emancipated `owner_policy` MUST share zero ...'; 'State-4 autonomy is sticky ...';"
      " '... enabling ... routine owner key rotation'")


def run(inputs: dict) -> tuple:
    inp = copy.deepcopy(inputs)
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


of = rm._base_origin_fixture()
op = of["origin_bundle"]["origin"]["payload"]
stat_pol = op["status_seal"]["script_policy"]
adult = bss._kp("poc-leo-adult-owner")
P1 = {"kind": "key", "pk": adult["comp"]}
cap_p = {"basis_sha256": H("poc-cap-basis"), "genesis": rm.GENESIS_MAIN, "issued_at": 1795220000, "issuer": op["issuer"],
         "network": "main", "next_status_policy": stat_pol, "next_status_vout": 0, "origin_id": of["_origin_id"],
         "status_prev_outpoint": {"txid": H("ostat-tx"), "vout": 0}, "subject_new_owner_policy": P1,
         "type": "seallink-capacity/1"}
cap = sl.sign_envelope(cap_p, [of["_keys"]["reg_cred"]["sk"]])
cap_tx = H("poc-cap-tx")
ch = of["chain"]
ch["txs"][H("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx
ch["txs"][cap_tx] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
                     "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(stat_pol)}}}
of["origin_bundle"]["capacity_record"] = cap
val_b = sl.jcs_encode({"link": {"origin": of["_origin_id"]}})


def app(ups: list, txid: str, h: int, pol: dict) -> None:
    prev = ups[-1]
    spk, _ = sl.compile_script_policy(pol)
    ups.append({"op": "NAME_UPDATE", "txid": txid, "vout": 0, "confirmed_height": h, "owner_policy": pol,
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/child-leo", value=val_b).hex(),
                "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"],
                               "sighash_bytes": [0x01]}})


ups0 = ch["names"]["id/child-leo"]["updates"]
app(ups0, H("poc-handover-xfer"), 750060, P1)      # guardians transfer to subject_new_owner_policy
app(ups0, H("poc-adult-self"), 750070, P1)         # subject-authored SIGHASH_ALL self-update
base = {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
r0 = run(base)
print("[ref] after capacity/1 + handover + self-update (tip 750100):", r0)

parent_a_pk = ch["names"]["id/parent-a"]["updates"][0]["owner_policy"]["pk"]
assert parent_a_pk in op["claims"]["intended_owner_policy"]["pks"]
backup = bss._kp("poc-leo-adult-backup")
results = {}
for label, P2 in [
    ("rotate to fresh 2-of-2 {adult, adult_backup}", {"kind": "multisig", "m": 2, "pks": sorted([adult["comp"], backup["comp"]])}),
    ("rotate to 2-of-3 {adult, adult_backup, parent_a}", {"kind": "multisig", "m": 2, "pks": sorted([adult["comp"], backup["comp"], parent_a_pk])}),
]:
    b = copy.deepcopy(base)
    u = b["chain"]["names"]["id/child-leo"]["updates"]
    app(u, H("poc-rot-" + label), 750080, P2)        # owner-authored (by P1) SIGHASH_ALL rotation
    app(u, H("poc-rot-self-" + label), 750090, P2)   # owner-authored self-update under P2
    results[label] = run(b)
    print(f"[ref] {label} ->", results[label])

ok = (r0 == ("ADMIT_AUTONOMOUS", None)
      and results["rotate to fresh 2-of-2 {adult, adult_backup}"] == ("ADMIT_AUTONOMOUS", None)
      and results["rotate to 2-of-3 {adult, adult_backup, parent_a}"] == ("REFUSE", "GUARDIAN_TRANSFER_PENDING"))
if ok:
    print("CONFIRMED: an already-emancipated (State 4) adult reverts to GUARDIAN_TRANSFER_PENDING after a routine "
          "owner-authored rotation into a policy containing a childhood-policy key; prose says State 4 is sticky")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
