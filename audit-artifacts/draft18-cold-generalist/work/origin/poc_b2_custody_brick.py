#!/usr/bin/env python3
"""PoC: after a completed 0x13 rebind, ONE later non-SIGHASH_ALL renewal of B_2 permanently invalidates the origin (mode "none": identity lost).

SPEC-04 §6.1 Step 3: "To admit live actions under B_2, awaiting_activation MUST be cleared, b2_reg MUST continue writer-verified / non-expired
through eval_h (updating effective_binding.owner_policy to the current writer-verified policy on B_2)".
SPEC-02 §3.3(2): a non-SIGHASH_ALL update leaves writer_verified=false only until "a subsequent clean SIGHASH_ALL self-update authored by the
same owner_policy restores writer_verified = true"; SPEC-04 §6.1 claims the 0x13 design prevents "accidental self-burn under
name_recovery.mode = "none"".
Reference: _check_b2_step3_activated (seallink_verifier.py:4590-4596) requires EVERY B_2 update for the whole life of the binding to be
owner-authored; a single SIGHASH_ALL|ANYONECANPAY renewal after activation -> ORIGIN_BINDING_INVALID forever (:6064-6067).  The identical
renewal on an initial (non-voluntary) binding is harmless (contrast below), so the same subject's verdict depends on how the binding entered.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_b2_custody_brick.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
spec02 = Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
for txt, q in [(spec04, "`b2_reg` MUST continue writer-verified / non-expired through `eval_h`"),
               (spec04, "preventing accidental self-burn under `name_recovery.mode = \"none\"`"),
               (spec02, "a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true`")]:
    assert q in txt, q
    print("[text] found:", q)


def run(inputs: dict) -> tuple:
    inp = copy.deepcopy(inputs)
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


def add_renewals(ups: list, name: bytes, first_sighash: int, tag: str, h1: int, h2: int) -> None:
    last = ups[-1]
    pol = last["owner_policy"]
    val = sl.parse_name_output(bytes.fromhex(last["output_script_hex"]))["value"].encode("utf-8")
    for txid, h, sh in ((H(tag + "-r1"), h1, [first_sighash]), (H(tag + "-r2"), h2, [0x01])):
        prev = ups[-1]
        ups.append({"confirmed_height": h, "op": "NAME_UPDATE",
                    "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(rm._spk_hex(pol)), name=name, value=val).hex(),
                    "owner_policy": pol, "prev_input": {"sighash_bytes": sh, "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol},
                    "txid": txid, "vout": 0})


res = {}
for mode in ("none", "dual_party_delayed"):
    fx = bd11._build_autonomous_origin_rebind_fixture("poc-b2brick-" + mode, recovery_mode=mode, delay_blocks=144, h_offer=749500,
                                                       h_13=749600, h_act=749744, tip_h=749900)
    base = {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}
    res[(mode, "activated")] = run(base)
    for label, sh in (("two clean renewals", 0x01), ("ALL|ANYONECANPAY renewal then clean renewal", 0x81)):
        b = copy.deepcopy(base)
        add_renewals(b["chain"]["names"]["id/alice-v2"]["updates"], b"id/alice-v2", sh, f"poc-b2brick-{mode}-{sh}", 749760, 749770)
        res[(mode, label)] = run(b)
    print(f"[ref] mode={mode}: B_1->B_2 0x13 matured+activated @749744 -> {res[(mode, 'activated')]}; "
          f"+ two clean renewals -> {res[(mode, 'two clean renewals')]}; "
          f"+ one ALL|ANYONECANPAY renewal then a clean one -> {res[(mode, 'ALL|ANYONECANPAY renewal then clean renewal')]}")

# Contrast: same renewal pattern on an INITIAL binding of an emancipated adult (capacity path)
of = rm._base_origin_fixture()
op = of["origin_bundle"]["origin"]["payload"]
stat_pol = op["status_seal"]["script_policy"]
P1 = {"kind": "key", "pk": bss._kp("poc-b2brick-adult")["comp"]}
cap = sl.sign_envelope({"basis_sha256": H("poc-b2brick-cap"), "genesis": rm.GENESIS_MAIN, "issued_at": 1795220000, "issuer": op["issuer"],
                        "network": "main", "next_status_policy": stat_pol, "next_status_vout": 0, "origin_id": of["_origin_id"],
                        "status_prev_outpoint": {"txid": H("ostat-tx"), "vout": 0}, "subject_new_owner_policy": P1,
                        "type": "seallink-capacity/1"}, [of["_keys"]["reg_cred"]["sk"]])
ch = of["chain"]
ch["txs"][H("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = H("poc-b2brick-cap-tx")
ch["txs"][H("poc-b2brick-cap-tx")] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
                                     "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(stat_pol)}}}
of["origin_bundle"]["capacity_record"] = cap
ups = ch["names"]["id/child-leo"]["updates"]
val_b = sl.jcs_encode({"link": {"origin": of["_origin_id"]}})
for txid, h in ((H("poc-b2brick-x"), 750060), (H("poc-b2brick-s"), 750070)):
    prev = ups[-1]
    ups.append({"op": "NAME_UPDATE", "txid": txid, "vout": 0, "confirmed_height": h, "owner_policy": P1,
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(rm._spk_hex(P1)), name=b"id/child-leo", value=val_b).hex(),
                "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"], "sighash_bytes": [1]}})
add_renewals(ups, b"id/child-leo", 0x81, "poc-b2brick-initial", 750080, 750090)
res["initial"] = run({"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]})
print(f"[ref] contrast: emancipated adult on an INITIAL binding, ALL|ANYONECANPAY renewal then clean renewal -> {res['initial']}")

ok = (all(res[(m, "activated")] == ("ADMIT_AUTONOMOUS", None) and res[(m, "two clean renewals")] == ("ADMIT_AUTONOMOUS", None)
          and res[(m, "ALL|ANYONECANPAY renewal then clean renewal")] == ("REFUSE", "ORIGIN_BINDING_INVALID") for m in ("none", "dual_party_delayed"))
      and res["initial"] == ("ADMIT_AUTONOMOUS", None))
if ok:
    print("CONFIRMED: one non-SIGHASH_ALL renewal of B_2 after a completed 0x13 makes the origin ORIGIN_BINDING_INVALID forever (no recovery under "
          "mode 'none'), while the same renewal on an initial binding is harmless and SL-LDGR-007.2 says writer verification is restored")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
