"""S4-H10 -- prev_record_id is defined only implicitly by the Mode 3(3c) fraud predicate; the normative
vector corpus itself builds an "honest" reinstatement with the object_id convention, which any third party
can turn into a permanent LOG_COMPROMISED.

ID(s):     S4-H10
Class:     II  (normative under-specification; the vector fixtures and the fraud prose use different
           conventions for the same field; item verification never checks the field)
Severity:  HIGH (clean-room security divergence on the issuer side: an honest issuer whose tooling follows the
           sibling `*_id = object_id(...)` convention -- as the specification's own fixture builder did --
           gets its log permanently closed (LOG_COMPROMISED, 100% of items) by any third party; item
           verification never flags the record; the reference verifier itself is consistent with SPEC-05:237)

Claim.  SPEC-05:218 only says revocations/reinstatements "require prev_record_id iff state_seq >= 2"; the
schema field (schemas/log.schema.json LogRevocation/LogReinstatement prev_record_id) has no description.
Its value is implied solely by Mode 3(3c) (SPEC-05:237: at delta == 1, "rec_b.prev_record_id !=
content_addr(rec_a)" is fraud), while sibling chains use object_id (prev_verdict_id == object_id(prev.payload),
SPEC-05:92) or checkpoint_state_id.  Item verification never inspects prev_record_id, so a reinstatement
built with the object_id convention is accepted everywhere -- the normative vectors
`d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit` and
`d28-newer-reinstatement-across-epochs` ADMIT tickets whose head SMT holds exactly such a reinstatement
(log "d20-gk", built in tools/build_draft20_suite.py:1702 with prev_record_id = object_id(rev1.payload)).
This PoC re-derives the fixture's checkpoint cp2 and revocation rev1 bit-exactly (deterministic BIP-340
signing with the public test-vector KDF key), submits a public Mode 3 proof (cp2 -> cp3, delta == 1), and
the reference convicts the fixture log (ADMIT, LOG_COMPROMISED); the very ticket the vector admits is then
refused LOG_COMPROMISED.  Control: the same log rebuilt with prev_record_id = content_addr(rev1) is not
convictable (REFUSE CHAIN_FRAME_INVALID, zero closures).

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:218, :237 (3c), :92 (object_id convention), :250.
Code anchors:  tools/seallink_verifier.py:15572 (broken_adj uses content_addr(rec_a)); _check_smt_denial
               (no prev_record_id check at item verification); tools/build_draft20_suite.py:1702 (fixture).
Minimal fix:   Define prev_record_id normatively at SPEC-05:218 ("= content_addr(previous state record for the
               same denial_key)"), add a schema description, check it during item verification
               (state_seq >= 2) so mis-built records fail closed before anchoring, and regenerate the d20-gk
               fixture (and any other vectors) with content_addr.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-H10"
TICKET_CASE = "d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit"
ROLE_SK = sl.deterministic_privkey("d11:d20-gk-role")  # public test-vector KDF label of the d20-gk fixture


def load():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    by = {c["id"]: c for c in doc["cases"]}
    return copy.deepcopy(by[TICKET_CASE]), copy.deepcopy(by["d28-newer-reinstatement-across-epochs"])


def reconstruct(case):
    inp = case["inputs"]
    tp = inp["ticket"]["payload"] if "payload" in inp["ticket"] else inp["ticket"]
    n0 = tp["notarizations"][0]
    cp1, cp1_txid, cp3, cp3_txid, reinst2 = n0["checkpoint"], n0["checkpoint_txid"], n0["head_checkpoint"], n0["head_checkpoint_txid"], n0["act_state_record"]
    rp = reinst2["payload"]
    assert sl.xonly_pubkey(ROLE_SK) == cp3["payload"]["issuer"]["role_policy"]["pks"][0]
    rev1_p = {"denial_key": rp["denial_key"], "genesis": rp["genesis"], "issued_at": rp["issued_at"] - 40, "issuer": rp["issuer"],
              "log_id": rp["log_id"], "network": "main", "reason_code": "temp", "role": "notary", "state_seq": 1,
              "type": "seallink-log-revocation/1"}
    assert sl.object_id(rev1_p) == rp["prev_record_id"], "fixture used prev_record_id = object_id(rev1.payload)"
    rev1 = sl.sign_envelope(rev1_p, [ROLE_SK])
    c3 = cp3["payload"]
    cp1_sid = sl.checkpoint_state_id(cp1["payload"])
    kv2 = {rp["denial_key"]: sl.content_addr(rev1)}
    cp2_p = {"batch_count": 1, "batch_root": sl.build_merkle_tree([sl.log_entry_digest(0x02, sl.content_addr(rev1))])[0],
             "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_sid)]).hex(), "cumulative_entries_count": 2,
             "denials_root": sl.smt_root(kv2), "genesis": c3["genesis"], "genesis_seal_outpoint": c3["genesis_seal_outpoint"],
             "issuer": c3["issuer"], "log_id": c3["log_id"], "network": "main", "next_log_policy": c3["next_log_policy"],
             "next_log_vout": 1, "prev_checkpoint_id": cp1_sid, "prev_log_outpoint": {"txid": cp1_txid, "vout": 1},
             "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1"}
    cp2 = sl.sign_envelope(cp2_p, [ROLE_SK])
    cp2_txid = c3["prev_log_outpoint"]["txid"]
    exact = (inp["chain"]["txs"][cp2_txid]["outputs"]["0"]["script_pubkey_hex"] == sl.encode_opreturn(0x14, sl.content_addr(cp2)).hex()
             and c3["prev_checkpoint_id"] == sl.checkpoint_state_id(cp2_p))
    return dict(cp2=cp2, cp2_txid=cp2_txid, rev1=rev1, kv2=kv2, cp3=cp3, cp3_txid=cp3_txid, reinst2=reinst2, exact=exact)


def fraud(fx, cp3, reinst):
    c3 = cp3["payload"]
    dk = reinst["payload"]["denial_key"]
    kv3 = {dk: sl.content_addr(reinst)}
    return {"type": "seallink-log-fraud/1", "network": "main", "genesis": c3["genesis"], "log_id": c3["log_id"], "role": "notary",
            "genesis_seal_outpoint": c3["genesis_seal_outpoint"], "fraud_mode": "illegal_reversion",
            "cp_a": fx["cp2"], "cp_a_txid": fx["cp2_txid"], "rec_a": fx["rev1"], "smt_proof_a": sl.smt_prove(fx["kv2"], dk),
            "cp_b": cp3, "cp_b_txid": fx["cp3_txid"], "rec_b": reinst, "smt_proof_b": sl.smt_prove(kv3, dk)}


def main() -> int:
    spec = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    assert "both require `prev_record_id` iff `state_seq >= 2`" in spec[217]
    assert "`rec_b.prev_record_id != content_addr(rec_a)`" in spec[236]
    assert "`prev_verdict_id == object_id(prev.payload)`" in spec[91]
    print("SPEC-05:218 leaves prev_record_id undefined; only 3c (SPEC-05:237) implies content_addr; SPEC-05:92 uses object_id")

    ticket_case, nr_case = load()
    print(f"vector {TICKET_CASE}: {bss.execute_security_case(copy.deepcopy(ticket_case))}; d28-newer-reinstatement-across-epochs: {bss.execute_security_case(copy.deepcopy(nr_case))}")
    fx = reconstruct(ticket_case)
    print(f"fixture cp2/rev1 re-derived bit-exactly from the vector chain: {fx['exact']}")
    ok = fx["exact"]
    inp = ticket_case["inputs"]
    chain = inp["chain"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=chain["genesis"], operator_min_depth=1,
                         enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])

    # (a) Defect: a public Mode 3 proof convicts the vector's own log because its reinstatement uses object_id.
    f_bad = fraud(fx, fx["cp3"], fx["reinst2"])
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", f_bad, require_jsonschema=True) is None
    j = sv.FencedJournal(sl.sha256(b"audit-s4h10").hex(), chain_scope=("main", chain["genesis"]))
    r = v.verify_log_fraud(f_bad, sv.ChainView(copy.deepcopy(chain)), journal=j)
    closed = j.lookup_closure({"log_id": f_bad["log_id"], "role": "notary", "subject_kind": "log"}) is not None
    print(f"(a) Mode 3 (delta=1) against the fixture log: {r.verdict} {r.refusal_code} closure_cause={r.details.get('closure_cause')} persisted={closed}")
    t = v.verify_artifact_ticket(inp["ticket"], inp["policy"], sv.ChainView(copy.deepcopy(chain)), journal=j,
                                 provisional_revocations=inp.get("provisional_revocations"))
    print(f"    the vector's admitted ticket after the public conviction: {t.verdict} {t.refusal_code}")
    ok &= r.verdict == "ADMIT" and closed and t.refusal_code == "LOG_COMPROMISED"

    # (b) Control: identical log with prev_record_id = content_addr(rev1) is lawful (no conviction).
    rp = fx["reinst2"]["payload"]
    reinst_ok = sl.sign_envelope({**rp, "prev_record_id": sl.content_addr(fx["rev1"])}, [ROLE_SK])
    kv3 = {rp["denial_key"]: sl.content_addr(reinst_ok)}
    c3 = {**fx["cp3"]["payload"], "denials_root": sl.smt_root(kv3),
          "batch_root": sl.build_merkle_tree([sl.log_entry_digest(0x03, sl.content_addr(reinst_ok))])[0]}
    cp3_ok = sl.sign_envelope(c3, [ROLE_SK])
    chain_ok = copy.deepcopy(chain)
    chain_ok["txs"][fx["cp3_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp3_ok)).hex()
    f_ok = fraud(fx, cp3_ok, reinst_ok)
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", f_ok, require_jsonschema=True) is None
    j2 = sv.FencedJournal(sl.sha256(b"audit-s4h10-ctl").hex(), chain_scope=("main", chain["genesis"]))
    r2 = v.verify_log_fraud(f_ok, sv.ChainView(chain_ok), journal=j2)
    print(f"(b) control, content_addr convention: {r2.verdict} {r2.refusal_code}, closures={len(j2.closures)}")
    ok &= r2.verdict == "REFUSE" and r2.refusal_code == "CHAIN_FRAME_INVALID" and len(j2.closures) == 0

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
