#!/usr/bin/env python3
"""PoC: one non-SIGHASH_ALL renewal by a certifying institution permanently bricks every later status/roster record of all its wards.

SPEC-02 §3.3(2) (SL-LDGR-007): an earlier non-SIGHASH_ALL update leaves writer_verified=false "without permanently bricking the
    registration: a subsequent clean SIGHASH_ALL self-update authored by the same owner_policy restores writer_verified = true".
SPEC-04 §2.1(6): status-spine and guardianship authorities are verified "against continuous owner-authored history at that record's
    confirmed anchor height"; SL-ORIG-008: "routine issuer key rotation never orphans wards".
Reference: verify_issuer_role_at_height(require_custody_chain=True) (seallink_verifier.py:3100-3107) refuses NAME_WRITER_UNVERIFIED if
    ANY update 1..target is not owner-authored, used for origin/capacity/end/0x12/0x0d/0x0f authorities only (:4737 :4951 :4986 :6281
    :6354 :6564).  Vector d17-mut-issuer-role-custody-chain-bad-sighash-refuse pins this while citing only SL-LDGR-007 -- the rule
    whose text says the clean self-update restores writer verification.  RUNNERS.md's issuer_role row does not even list the
    `require_custody_chain` input that flips the verdict.
Consequence: after one SIGHASH_ALL|ANYONECANPAY (0x81) renewal by the registry (e.g. a fee-sponsored renewal), every later capacity/1
or 0x0f for any of its wards is refused, and because those txs already spent status_seal / roster_seal, the wards are permanently
ORIGIN_STATUS_INCOMPLETE (agent wards forever; persons until majority + 0x0c).

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_issuer_custody_brick.py
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = rm._h32
spec02 = Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
runners = Path("vectors/RUNNERS.md").read_text(encoding="utf-8")
for txt, q in [(spec02, "**without** permanently bricking the registration"),
               (spec02, "restores `writer_verified = true` strictly from that clean self-update height forward"),
               (spec04, "against continuous owner-authored history at that record's confirmed anchor height"),
               (spec04, "so routine issuer key rotation never orphans wards")]:
    assert q in txt, q
    print("[text] found:", q)
row = [ln for ln in runners.splitlines() if ln.startswith("| `issuer_role` |")]
print("[RUNNERS.md] issuer_role row mentions require_custody_chain:", bool(row) and "require_custody_chain" in row[0])

vec = json.loads(Path("vectors/security-conformance.json").read_text())
vc = next(c for c in vec["cases"] if c["id"] == "d17-mut-issuer-role-custody-chain-bad-sighash-refuse")
hist = [(u.get("confirmed_height"), (u.get("prev_input") or {}).get("sighash_bytes")) for u in vc["inputs"]["chain"]["names"]["id/alice"]["updates"]]
print(f"[vector] {vc['id']}: rules={vc['rules']} expected={vc['expected_verdict']}/{vc['expected_refusal']} "
      f"require_custody_chain={vc['inputs'].get('require_custody_chain')} issuer history (height, sighash)={hist}")


def build(bad: bool, *, with_cap: bool = False, with_roster: bool = False) -> dict:
    of = rm._base_origin_fixture()
    op = of["origin_bundle"]["origin"]["payload"]
    k = of["_keys"]
    ch = of["chain"]
    val = {"link": {"cred": k["reg_cred"]["xonly"]}}
    extra = []
    if bad:   # one fee-sponsored SIGHASH_ALL|ANYONECANPAY renewal by the registry, same owner_policy
        extra.append({"txid": H("poc-reg-acp"), "confirmed_height": 749050, "value": val, "sighash_bytes": [0x81]})
    extra.append({"txid": H("poc-reg-clean"), "confirmed_height": 749060, "value": val})   # clean SIGHASH_ALL self-update
    ch["names"]["id/civil-registry"] = sv.make_name_history("id/civil-registry", op["issuer"]["registration"], op["issuer"]["owner_policy"],
                                                            val, first_height=748000, update_height=748500, extra_updates=extra)
    if with_cap:
        stat_pol = op["status_seal"]["script_policy"]
        P1 = {"kind": "key", "pk": bss._kp("poc-brick-adult")["comp"]}
        cap_p = {"basis_sha256": H("poc-brick-cap"), "genesis": rm.GENESIS_MAIN, "issued_at": 1795220000, "issuer": op["issuer"],
                 "network": "main", "next_status_policy": stat_pol, "next_status_vout": 0, "origin_id": of["_origin_id"],
                 "status_prev_outpoint": {"txid": H("ostat-tx"), "vout": 0}, "subject_new_owner_policy": P1, "type": "seallink-capacity/1"}
        cap = sl.sign_envelope(cap_p, [k["reg_cred"]["sk"]])
        cap_tx = H("poc-brick-cap-tx")
        ch["txs"][H("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx
        ch["txs"][cap_tx] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
                             "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(stat_pol)}}}
        of["origin_bundle"]["capacity_record"] = cap
        val_b = sl.jcs_encode({"link": {"origin": of["_origin_id"]}})
        ups = ch["names"]["id/child-leo"]["updates"]
        for txid, h in ((H("poc-brick-xfer"), 750060), (H("poc-brick-self"), 750070)):
            prev = ups[-1]
            spk, _ = sl.compile_script_policy(P1)
            ups.append({"op": "NAME_UPDATE", "txid": txid, "vout": 0, "confirmed_height": h, "owner_policy": P1,
                        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/child-leo", value=val_b).hex(),
                        "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"], "sighash_bytes": [1]}})
    if with_roster:
        gp = op["guardian_policy"]
        vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k["disp"]["comp"], k["arb"]["comp"])}
        g1_id = sl.object_id(of["origin_bundle"]["guardian_records"][0]["payload"])
        rp = {"arbiter_pk": k["arb"]["comp"], "challenger_pk": gp["challenger_pk"], "disposer_pk": k["disp"]["comp"],
              "effective_delay_blocks": 144, "genesis": rm.GENESIS_MAIN, "issuer": op["issuer"], "network": "main",
              "next_roster_policy": vac_pol, "next_roster_vout": 0, "origin_id": of["_origin_id"], "prev_revision": 1,
              "prev_roster_outpoint": {"txid": H("oroster-tx"), "vout": 0}, "quorums": gp["quorums"], "revision": 2, "revision_size": 2,
              "slots": [{"action": "retain_active", "active_outpoint": {"txid": H("og1-init-0x12"), "vout": 0}, "guardian_id": g1_id, "slot": 1},
                        {"action": "retain_vacant", "vacant_outpoint": {"txid": H("os2-vac"), "vout": 0}, "slot": 2}],
              "type": "seallink-guardian-roster/1"}
        rr = sl.sign_envelope(rp, [k["reg_cred"]["sk"]])
        rtx = H("poc-brick-roster")
        ch["txs"][H("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = rtx
        ch["txs"][rtx] = {"confirmed_height": 749800, "inputs": [rm.make_policy_input(H("oroster-tx"), 0, vac_pol)],
                          "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(rr)).hex(),
                          "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(vac_pol)}}}
        of["origin_bundle"]["roster_records"] = [rr]
    return {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}


def run(inputs: dict) -> tuple:
    inp = copy.deepcopy(inputs)
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


res = {}
for bad in (False, True):
    tag = "registry made one 0x81 renewal @749050 (+clean renewal @749060)" if bad else "control: registry history all SIGHASH_ALL"
    res[(bad, "base")] = run(build(bad))
    res[(bad, "cap")] = run(build(bad, with_cap=True))
    res[(bad, "roster")] = run(build(bad, with_roster=True))
    print(f"[ref] {tag}\n       ward today: {res[(bad, 'base')]} | capacity/1 @750050 + handover: {res[(bad, 'cap')]} | "
          f"0x0f roster @749800: {res[(bad, 'roster')]}")

ok = (vc["expected_refusal"] == "NAME_WRITER_UNVERIFIED" and vc["rules"] == ["SL-LDGR-007"] and hist[-1][1] == [1]
      and res[(False, "cap")] == ("ADMIT_AUTONOMOUS", None) and res[(False, "roster")] == ("ADMIT_WARD", None)
      and res[(True, "base")] == ("ADMIT_WARD", None)
      and res[(True, "cap")] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
      and res[(True, "roster")] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
if ok:
    print("CONFIRMED: after a single non-SIGHASH_ALL (0x81) renewal by the certifying registry, every later capacity/1 and 0x0f of its "
          "wards is refused and the already-spent status/roster spine is permanently ORIGIN_STATUS_INCOMPLETE, contradicting SL-LDGR-007.2's "
          "restoration rule (vector pins this citing SL-LDGR-007)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
