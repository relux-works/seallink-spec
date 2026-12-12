"""
ID(s): S6-H14
Class: I (reference verifier violates two normative zero-pre-auth-mutation rules)
Severity: LOW (the persisted closure always reflects a genuine on-chain fact; the attacker only
          forces a durable journal append + external CAS witness advance without authenticating)

Claim:
  SPEC-06:210 requires that "on any unauthenticated/forged/foreign-executor request, the overlay is
  discarded with ZERO mutations to FencedJournal or external_witness" across ALL verifier
  entrypoints, and SPEC-03:87 says verify_cert_entry_proof chains full verify_statement
  "without mutating the journal before statement authentication succeeds".
  Tier1Verifier.verify_cert_entry_proof first runs verify_set_entry("certs", ...,
  _persist_closures=True), whose origin walk buffers a guardian-slot SEAL_SPENT closure, and only
  then runs verify_statement. When verify_statement refuses the caller (forged device_proof ->
  DEVICE_UNAUTHORIZED) the @_journal_decision wrapper still commits buffered closures for every
  non-ADMIT verdict, so an unauthenticated presenter replaying a public cert proof forces a durable
  closure and a witness advance. The same forged request sent to verify_statement directly writes
  nothing.

Spec anchors: spec/SPEC-06-grants-and-delegation.md:210; spec/SPEC-03-identity-and-custody.md:87
Code anchors: tools/seallink_verifier.py:18700-18760 (verify_set_entry(..., _persist_closures=True)
  before verify_statement at :18765), tools/seallink_verifier.py:2536-2540
  (_publish_journal_decision commits closures when verdict != ADMIT)

Scenario (vector-derived, public APIs only): ward id/child-leo from security vector
  d26m-s12e-ward-cal-mtp0-admit publishes a cert set containing its own statement (pinned by a
  NAME_UPDATE manifest pointer); guardian slot 1's active outpoint is absent from the UTXO set
  (a true chain fact). A forged device_proof is taken from vector
  d26m-s12e-stmt-ward-with-device-proof-refuse. Each request runs on a fresh FencedJournal with an
  external CAS witness.
Paired controls: (a) verify_statement with the same forged device_proof -> zero writes;
  (b) honest verify_cert_entry_proof -> the closure IS written (harness observes writes);
  (c) verify_cert_entry_proof with a tampered guardian signature -> zero writes.

Proposed minimal fix: call verify_set_entry with _persist_closures=False inside
  verify_cert_entry_proof (verify_statement already persists the same closure after
  authentication), or discard the overlay whenever the statement leg refuses before authentication.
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

ID = "S6-H14"
GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SHARDS = ("security-conformance-01-wire-identity-origin.json", "security-conformance-02-logs-contracts-spv.json",
          "security-conformance-03-grants-sessions-modules.json")


def load_cases(ids):
    want, out = set(ids), {}
    for fn in SHARDS:
        for c in json.loads((ROOT / "vectors" / fn).read_text(encoding="utf-8"))["cases"]:
            if c.get("id") in want:
                out[c["id"]] = c
        if len(out) == len(want):
            break
    return out


def make_verifier(case):
    inp = case["inputs"]
    mods = inp["enabled_modules"] if "enabled_modules" in inp else (
        ["core", case["module"]] if case.get("module") in sv.ALL_OPTIONAL_MODULES else None)
    return sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"), pinned_genesis=inp.get("pinned_genesis", GENESIS_MAIN),
        operator_min_depth=inp.get("operator_min_depth", 1), allow_window_only=inp.get("allow_window_only", False),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"), enforce_schemas=True, require_jsonschema=True,
        max_history_steps=inp.get("max_history_steps", 16384), max_automaton_steps=inp.get("max_automaton_steps", 1024),
        max_total_0x14_steps=inp.get("max_total_0x14_steps", 16384),
        require_observation_bracket=inp.get("require_observation_bracket", True), enabled_modules=mods,
        allowed_fido2_origins=inp.get("allowed_fido2_origins"), expected_rp_id=inp.get("expected_rp_id"),
        allow_localhost_fido2=bool(inp.get("allow_localhost_fido2", False)))


def make_journal(v, cfg):
    cfg = copy.deepcopy(cfg) if cfg is not None else {"journal_id": sl.sha256(b"poc-h14").hex()}
    cfg.setdefault("external_witness", {})
    j = sv.FencedJournal.from_dict(cfg, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    j.check_continuity()  # startup catch-up of any seeded Pending entry (spec-allowed), BEFORE the request
    return j


def snap(j):
    return (j.pos, len(j.entries), j.commitment, json.dumps(j.external_witness, sort_keys=True))


def new_entries(j, before):
    return [(e["kind"], e["body"].get("cause"), (e["body"].get("subject") or {}).get("subject_kind")) for e in j.entries[before[1]:]]


def main() -> int:
    hon_id, dev_id = "d26m-s12e-ward-cal-mtp0-admit", "d26m-s12e-stmt-ward-with-device-proof-refuse"
    cs = load_cases([hon_id, dev_id])
    if len(cs) != 2:
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    case = cs[hon_id]
    inp = case["inputs"]
    stmt, ob = copy.deepcopy(inp["statement"]), copy.deepcopy(inp["origin_bundle"])
    ward = stmt["payload"]["issuer"]["name"]
    forged_dp = copy.deepcopy(cs[dev_id]["inputs"]["device_proof"])
    trust_root_pin = copy.deepcopy(cs[dev_id]["inputs"]["trust_root_pin"])

    chain = copy.deepcopy(inp["chain"])
    st0, e0 = make_verifier(case).verify_origin_and_status(copy.deepcopy(ob), sv.ChainView(copy.deepcopy(chain)))
    if e0 is not None:
        print(f"setup failed: {e0}\nRESULT: NOT-REPRODUCED {ID}")
        return 1
    slot1 = st0["slots"][1]["active_outpoint"]
    chain["txs"][slot1["txid"]]["outputs"][str(slot1["vout"])]["absent_from_utxo"] = True  # true chain fact
    head, proofs = rm.make_salted_cert_set(ward, [stmt], salt_prefix="poc-h14-cs")
    man = {"network": "main", "owner": ward, "seq": 1, "type": "seallink-manifest/1",
           "sets": {"certs": {"seq": head["seq"], "sha256": sl.content_addr(head)}}}
    man_h = sl.content_addr(man)
    nrec = chain["names"][ward]
    first = nrec["updates"][-1]
    owner_pol = first["owner_policy"]
    spk, _ = sl.compile_script_policy(owner_pol)
    val = sl.jcs_encode({"link": {"origin": st0["origin_id"]}, "m": {"h": man_h, "s": 1}})
    upd_h, upd_bh = first["confirmed_height"] + 3, sl.sha256(b"poc-h14-manifest-update-block").hex()
    chain["blocks"][upd_bh] = upd_h
    nrec["updates"].append({
        "op": "NAME_UPDATE", "txid": sl.sha256(b"poc-h14-manifest-update").hex(), "vout": 0, "confirmed_height": upd_h,
        "block_hash": upd_bh, "owner_policy": copy.deepcopy(owner_pol),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=ward.encode(), value=val).hex(),
        "prev_input": {"txid": first["txid"], "vout": first["vout"], "witness_policy": copy.deepcopy(owner_pol),
                       "sighash_bytes": [0x01] * owner_pol.get("m", 1)}})
    chain.setdefault("manifests", {})[man_h] = man
    common = dict(origin_bundle=copy.deepcopy(ob), origin_bundles_by_oid=inp.get("origin_bundles_by_oid"))

    def run(label, call):
        v = make_verifier(case)
        j = make_journal(v, inp.get("journal"))
        before = snap(j)
        r = call(v, j)
        after = snap(j)
        wrote = new_entries(j, before)
        print(f"{label:<62} -> {r.verdict} {r.refusal_code or ''} | journal_pos {before[0]}->{after[0]} "
              f"witness_changed={before[3] != after[3]} new={wrote}")
        return r, before != after, wrote

    r_ref, m_ref, _ = run("[control] verify_statement + forged device_proof", lambda v, j: v.verify_statement(
        copy.deepcopy(stmt), sv.ChainView(copy.deepcopy(chain)), journal=j, owner_manifest=man,
        device_proof=copy.deepcopy(forged_dp), trust_root_pin=copy.deepcopy(trust_root_pin), **common))
    r_hon, m_hon, w_hon = run("[control] verify_cert_entry_proof honest", lambda v, j: v.verify_cert_entry_proof(
        copy.deepcopy(proofs[0]), copy.deepcopy(stmt), sv.ChainView(copy.deepcopy(chain)), owner_manifest=man, journal=j, **common))
    r_bad, m_bad, w_bad = run("[defect]  verify_cert_entry_proof + forged device_proof", lambda v, j: v.verify_cert_entry_proof(
        copy.deepcopy(proofs[0]), copy.deepcopy(stmt), sv.ChainView(copy.deepcopy(chain)), owner_manifest=man, journal=j,
        device_proof=copy.deepcopy(forged_dp), trust_root_pin=copy.deepcopy(trust_root_pin), **common))
    tampered = copy.deepcopy(stmt)
    s0 = tampered["guardian_approvals"][0]["signatures"]["sigs"][0]["sig"]
    tampered["guardian_approvals"][0]["signatures"]["sigs"][0]["sig"] = ("0" if s0[0] != "0" else "1") + s0[1:]
    r_tam, m_tam, _ = run("[control] verify_cert_entry_proof + tampered guardian sig", lambda v, j: v.verify_cert_entry_proof(
        copy.deepcopy(proofs[0]), tampered, sv.ChainView(copy.deepcopy(chain)), owner_manifest=man, journal=j, **common))

    closure = ("closure", "SEAL_SPENT", "guardian_slot")
    defect = r_bad.verdict == "REFUSE" and r_bad.refusal_code == "DEVICE_UNAUTHORIZED" and m_bad and closure in w_bad
    control = (r_ref.refusal_code == "DEVICE_UNAUTHORIZED" and not m_ref
               and m_hon and closure in w_hon
               and r_tam.verdict == "REFUSE" and not m_tam)
    if defect and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
