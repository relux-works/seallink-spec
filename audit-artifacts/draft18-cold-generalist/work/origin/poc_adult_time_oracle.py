#!/usr/bin/env python3
"""PoC: the open OQ-001 time oracle and the majority disclosure gate every action of an emancipated adult, for life.

Prose scopes the majority machinery to guardian admission / wards:
  SPEC-04 §2.1(5): verifiers MUST require off-chain disclosure (salt, {"majority_unix": T}) "before admitting any guardian action"
  SPEC-04 §4:      "tip_median_time_past < T MUST hold for guardian admission; omitting tip_median_time_past ... when evaluating a ward
                    with majority_commitment MUST fail closed"; "Guardian admission is allowed ONLY if the entire credible UTC interval ..."
  SPEC-02 §2.2:    tip_median_time_past "REQUIRED for evaluating any ward origin with majority_commitment"
  OPEN-QUESTIONS:  OQ-001 (trusted calendar time-interval oracle) is `open`; SL-ARCH-010(3): readers fail closed on unprofiled open constructs.

The reference evaluates the oracle and the disclosure before the emancipation automaton, unconditionally, so an adult who was
emancipated via seallink-capacity/1 (State 4, sticky) is refused GUARDIAN_TIME_BOUNDARY whenever no credible_utc_interval is
supplied (the v1.0 default, OQ-001 open) or when it straddles T, and ORIGIN_STATUS_INCOMPLETE if they decline to reveal their
birth date -- on every name resolution through the universal origin gate (_verify_rebound_pin -> verify_origin_and_status).

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_adult_time_oracle.py
"""
from __future__ import annotations

import copy
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
spec02 = Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
oq = Path("OPEN-QUESTIONS.md").read_text(encoding="utf-8")
quotes = [
    (spec04, "before admitting any guardian action"),
    (spec04, "`tip_median_time_past < T` MUST hold for guardian admission"),
    (spec04, "Guardian admission is allowed ONLY if the entire credible UTC interval"),
    (spec02, "REQUIRED for evaluating any ward origin with `majority_commitment`"),
    (oq, "| `OQ-001` | `SPEC-04 §4` (`SL-ORIG-010`) | `open` |"),
]
for txt, q in quotes:
    assert q in txt, q
    print("[text] found:", q)


def run(inputs: dict) -> tuple:
    inp = copy.deepcopy(inputs)
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


# Person ward emancipated early via seallink-capacity/1 + handover + subject self-update (State 4)
of = rm._base_origin_fixture()
op = of["origin_bundle"]["origin"]["payload"]
stat_pol = op["status_seal"]["script_policy"]
adult = bss._kp("poc-oracle-adult")
P1 = {"kind": "key", "pk": adult["comp"]}
cap_p = {"basis_sha256": H("poc-oracle-cap-basis"), "genesis": rm.GENESIS_MAIN, "issued_at": 1795220000, "issuer": op["issuer"],
         "network": "main", "next_status_policy": stat_pol, "next_status_vout": 0, "origin_id": of["_origin_id"],
         "status_prev_outpoint": {"txid": H("ostat-tx"), "vout": 0}, "subject_new_owner_policy": P1, "type": "seallink-capacity/1"}
cap = sl.sign_envelope(cap_p, [of["_keys"]["reg_cred"]["sk"]])
ch = of["chain"]
cap_tx = H("poc-oracle-cap-tx")
ch["txs"][H("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = cap_tx
ch["txs"][cap_tx] = {"confirmed_height": 750050, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
                     "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(stat_pol)}}}
of["origin_bundle"]["capacity_record"] = cap
val_b = sl.jcs_encode({"link": {"origin": of["_origin_id"]}})
ups = ch["names"]["id/child-leo"]["updates"]
for txid, h in ((H("poc-oracle-xfer"), 750060), (H("poc-oracle-self"), 750070)):
    prev = ups[-1]
    spk, _ = sl.compile_script_policy(P1)
    ups.append({"op": "NAME_UPDATE", "txid": txid, "vout": 0, "confirmed_height": h, "owner_policy": P1,
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/child-leo", value=val_b).hex(),
                "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"], "sighash_bytes": [0x01]}})
base = {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
T = of["_maj_unix"]
res = {}
res["baseline (oracle supplied, interval < T)"] = run(base)
b = copy.deepcopy(base); b["chain"].pop("credible_utc_interval")
res["no credible_utc_interval (OQ-001 unprofiled)"] = run(b)
b = copy.deepcopy(base); b["chain"]["credible_utc_interval"] = [T - 100, T + 100]
res["interval straddles T (18th birthday +-100 s)"] = run(b)
b = copy.deepcopy(base); b["origin_bundle"].pop("opened_majority_unix"); b["origin_bundle"].pop("majority_salt_hex")
res["adult declines to disclose majority_unix"] = run(b)
for k, v in res.items():
    print(f"[ref] State-4 adult (capacity/1 at h=750050, T={T}) | {k}: {v}")

# Coverage: no vector evaluates the oracle/disclosure on an already-emancipated subject
cov = 0
for f in glob.glob("vectors/*.json"):
    d = json.loads(Path(f).read_text())
    for c in (d.get("cases") if isinstance(d, dict) and isinstance(d.get("cases"), list) else []):
        if isinstance(c, dict) and c.get("expected_refusal") == "GUARDIAN_TIME_BOUNDARY":
            ob = (c.get("inputs") or {}).get("origin_bundle") or {}
            if ob.get("capacity_record"):
                cov += 1
print("[vectors] GUARDIAN_TIME_BOUNDARY cases on a subject with capacity_record:", cov)

ok = (res["baseline (oracle supplied, interval < T)"] == ("ADMIT_AUTONOMOUS", None)
      and res["no credible_utc_interval (OQ-001 unprofiled)"] == ("REFUSE", "GUARDIAN_TIME_BOUNDARY")
      and res["interval straddles T (18th birthday +-100 s)"] == ("REFUSE", "GUARDIAN_TIME_BOUNDARY")
      and res["adult declines to disclose majority_unix"] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
      and cov == 0)
if ok:
    print("CONFIRMED: an emancipated State-4 adult is refused GUARDIAN_TIME_BOUNDARY without the open OQ-001 oracle (or near T) and "
          "ORIGIN_STATUS_INCOMPLETE without disclosing majority_unix, although prose scopes both to guardian admission/wards")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
