#!/usr/bin/env python3
"""PoC: status_seal and name_recovery institutional L1 keys can never be rotated during the subject's lifetime.

- name_recovery: SPEC-04 §6 requires every 0x0c continuation to be `next_recovery_policy = both_of_2(disposer_pk, arbiter_pk)` of the
  immutable origin; a 0x0c that hands the recovery spine to rotated institutional keys burns recovery for ever (shown below).
- status_seal: its ScriptPolicy is fixed in origin/1; the only continuing record is seallink-capacity/1 (emancipation) -- there is no
  rotation record (registry/object-types.json, schemas/guardian.schema.json).  Losing the status_seal keys therefore removes capacity/1
  AND end/1 for ever (an agent ward can then never be emancipated or ended -- yet SPEC-04 §7 relies on end/1 to terminate compromised agents).
- SPEC-04 §2.1(6) delegates status_seal key custody to "GUIDE-01 §1", which never mentions status_seal or recovery_seal; SL-ORIG-008 speaks
  of "routine issuer key rotation never orphans wards" while guardian_policy disposer/arbiter DO have a rotation path (0x0f) and these do not.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_no_seal_key_rotation.py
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
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
guide01 = Path("guides/GUIDE-01-custody-and-signers.md").read_text(encoding="utf-8")
for q in ["`next_recovery_policy = both_of_2(disposer_pk, arbiter_pk)`",
          "exclusive custody of dedicated L1 `status_seal` keys is an **issuer key-custody requirement** (`GUIDE-01 §1`)",
          "so routine issuer key rotation never orphans wards",
          "an agent whose `owner_policy` is irrecoverably compromised is terminated cleanly via `status_seal`"]:
    assert q in spec04, q
    print("[spec] found:", q)
print("[guide] GUIDE-01 mentions status_seal / recovery_seal:", "status_seal" in guide01, "/", "recovery_seal" in guide01)
ot = json.loads(Path("registry/object-types.json").read_text())
status_types = [t["type"] for t in ot["types"] if t["type"] in ("seallink-capacity/1", "seallink-end/1") or "status" in t["type"]]
print("[registry] object types that can spend status_seal:", status_types, "(no rotation record)")
cap_schema = json.loads(Path("schemas/guardian.schema.json").read_text())["$defs"]["CapacityRecord"]["properties"]["payload"]
print("[schema] CapacityRecord required fields include subject_new_owner_policy:", "subject_new_owner_policy" in cap_schema["required"])

# Drive the reference: a 0x0c whose continuation moves the recovery spine to rotated (new) disposer/arbiter keys
of = rm._base_origin_fixture()
op = of["origin_bundle"]["origin"]["payload"]
rec_s = op["name_recovery"]["recovery_seal"]
new_pol = {"kind": "branch", "template": "both_of_2",
           "keys": sl.canonical_branch_pair(bss._kp("poc-rot-new-disp")["comp"], bss._kp("poc-rot-new-arb")["comp"])}
b2_pol = {"kind": "key", "pk": bss._kp("poc-rot-b2")["comp"]}
b2 = {"binding_mode": "recovery", "genesis": rm.GENESIS_MAIN, "name": "id/poc-rot-b2", "network": "main", "next_recovery_policy": new_pol,
      "next_recovery_vout": 0, "origin_id": of["_origin_id"], "owner_policy": b2_pol, "registration": {"txid": H("poc-rot-b2-reg"), "vout": 0},
      "seq": 2, "supersedes_binding_id": sl.object_id(of["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1"}
ch = of["chain"]
rtx = H("poc-rot-0x0c")
ch["txs"][rec_s["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
ch["txs"][rtx] = {"confirmed_height": 749600, "inputs": [rm.make_policy_input(rec_s["txid"], 0, of["_rec_pol"])],
                  "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
                  "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(new_pol)}}}
ch["names"]["id/poc-rot-b2"] = sv.make_name_history("id/poc-rot-b2", b2["registration"], b2_pol, {"link": {"origin": of["_origin_id"]}},
                                                    first_height=749590, update_height=749595)
of["origin_bundle"]["recovery_bindings"] = [b2]
inp = {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                     trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
print(f"[ref] 0x0c rotating the recovery spine to new institutional keys: err={err} recovery_burned={(st or {}).get('recovery_burned')} "
      f"events={[e.get('outcome') for e in (st or {}).get('recovery_events', [])]} active={(st or {}).get('binding', {}).get('name')}")

ok = (err is None and st.get("recovery_burned") is True and "status_seal" not in guide01 and "recovery_seal" not in guide01
      and status_types == ["seallink-capacity/1", "seallink-end/1"])
if ok:
    print("CONFIRMED: there is no rotation path for name_recovery or status_seal keys (rotating the recovery spine burns recovery; the only "
          "status_seal continuation is emancipation), and the custody guidance SPEC-04 delegates to GUIDE-01 §1 does not exist")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
