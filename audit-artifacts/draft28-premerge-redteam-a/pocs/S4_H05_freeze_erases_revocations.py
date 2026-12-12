"""S4-H05 -- a 0x0b(log_seal) freeze erases every revocation recorded at h >= h_c, and the mandated remedy
("Operators MUST re-revoke on a successor epoch") is impossible.

ID(s):     S4-H05 (same finding as the S4 section's C7)
Class:     II  (normative requirement that the normative freeze rules make unsatisfiable; the reference
           implements the freeze rules faithfully)
Severity:  MEDIUM (revocation erasure: a revoked act/credential/release becomes admissible again after the
           issuer's own compromise response, with no protocol path to revoke it again; requires an
           owner-authored 0x0b(log_seal) with h_c below the revocation, i.e. the issuer's cold owner key)

Claim.  SPEC-05:117(a)/(b) freeze every checkpoint of the log and of every handover descendant confirmed at
h_cp >= h_c (CRED_ISSUER_CLOSED) and make the last checkpoint below h_c an EOL-equivalent frozen head.
SPEC-05:160 (new, D28-FORK-2) then says "Operators MUST re-revoke on a successor epoch".  But a successor
epoch confirmed at >= h_c is frozen as well (SPEC-05:114, "propagates across handovers to EVERY descendant
log ... confirmed at >= h_c"; an unscoped freeze covers all of the issuer's logs), and items are bound to
their own lineage (cp.log_id == item.log_id, SPEC-05:129/179), so a fresh lineage cannot carry denials for
them either.  Part A builds a genuine post-h_c continuation cp4 that revokes `act:<X>|*` (validly signed by
the issuer's link.notary key, anchored, spending cp3's seal): without the freeze cp4 is the head and the
revocation is effective; with the freeze cp4 is refused CRED_ISSUER_CLOSED and the reference admits the
frozen pre-h_c head cp3 whose SMT does not contain the revocation (erasure).  Part B uses vector
`d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse`: a handover successor epoch L_{k+1} seq 1 confirmed at
h >= h_c is refused CRED_ISSUER_CLOSED (re-revocation impossible); the control without the 0x0b frame
admits the same successor.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:114, :117 (a)(b), :160, :129, :179.
Code anchors:  tools/seallink_verifier.py:14134-14146 (freeze cutoff on every checkpoint incl. descendants),
               :12181-12256 (_log_seal_freeze_for_issuer across known lineage ids).
Minimal fix:   Either drop the impossible MUST, or define a re-revocation channel that survives the freeze
               (e.g. allow an owner-authorized post-freeze successor epoch whose log_id commits to the
               frozen head and whose SMT may only ADD revocations for pre-h_c items), and document that a
               freeze rolls back all revocations recorded at or after h_c.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-H05"
ROLE_SK = sl.deterministic_privkey("matrix:d28-continuity-role")  # public test-vector KDF label of the fixture


def vectors():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    return {c["id"]: c for c in doc["cases"]}


def part_a(cases):
    base = copy.deepcopy(cases["d28-freeze-ratchet"])
    inp = base["inputs"]
    cp3, cp3_txid, chain = inp["checkpoint"], inp["checkpoint_txid"], inp["chain"]
    entries = inp["journal"]["initial_entries"]
    head4 = next(e["body"] for e in entries if e["kind"] == "log-head")
    freeze = next(e["body"] for e in entries if e["kind"] == "closure")
    p3 = cp3["payload"]
    assert sl.xonly_pubkey(ROLE_SK) == p3["issuer"]["role_policy"]["pks"][0]
    # A legitimate revocation of act X recorded in the seq-4 checkpoint at height 749930 (>= h_c).
    act_x = sl.sha256(b"audit-s4h05-act-X").hex()
    rev = sl.sign_envelope({"type": "seallink-log-revocation/1", "network": "main", "genesis": p3["genesis"], "role": "notary",
                            "issuer": p3["issuer"], "log_id": p3["log_id"], "denial_key": f"act:{act_x}|*", "state_seq": 1,
                            "reason_code": "withdrawn", "issued_at": chain["now"] - 3600}, [ROLE_SK])
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogRevocation", rev, require_jsonschema=True) is None
    assert p3["denials_root"] == sl.SMT_EMPTY_ROOT
    kv = {f"act:{act_x}|*": sl.content_addr(rev)}
    batch_root, _ = sl.build_log_batch_root([sl.log_entry_digest(0x02, sl.content_addr(rev))])
    p4 = copy.deepcopy(p3)
    p4.update(seq=4, prev_checkpoint_id=sl.checkpoint_state_id(p3), prev_log_outpoint={"txid": cp3_txid, "vout": 1},
              checkpoints_root=head4["checkpoints_root"], batch_count=1, batch_root=batch_root,
              cumulative_entries_count=p3["cumulative_entries_count"] + 1, denials_root=sl.smt_root(kv))
    cp4 = sl.sign_envelope(p4, [ROLE_SK])
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp4, require_jsonschema=True) is None
    txid4, h4, bh4 = head4["checkpoint_txid"], head4["confirmed_height"], head4["block_hash"]
    chain["blocks"][bh4] = h4
    chain["txs"][txid4] = {"block_hash": bh4, "block_time": chain["now"] - (chain["tip_height"] - h4) * 600, "confirmed_height": h4,
                           "inputs": [rm.make_policy_input(cp3_txid, 1, p3["next_log_policy"])],
                           "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4)).hex(), "value_sat": 0},
                                       "1": {"script_pubkey_hex": sl.compile_script_policy(p4["next_log_policy"])[0].hex(), "value_sat": 1000}}}
    chain["txs"][cp3_txid]["outputs"]["1"]["spent_by_txid"] = txid4
    assert freeze["subject"]["subject_kind"] == "log_seal" and freeze["subject"]["cutoff_height"] <= h4

    def run(cp, txid, frozen):
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=chain["genesis"], operator_min_depth=1,
                             enforce_schemas=True, require_jsonschema=True)
        j = sv.FencedJournal(sl.sha256(b"audit-s4h05-%d" % frozen).hex(), chain_scope=("main", chain["genesis"]))
        if frozen:  # owner freeze persisted as a durable log_seal closure (SPEC-05:117)
            j.record_closure(freeze["subject"], freeze["cause"], observed_height=freeze["observed_height"], observed_at=freeze["observed_at"])
        r = v.verify_log_checkpoint(cp, txid, sv.ChainView(copy.deepcopy(chain)), journal=j, is_head=True)
        return r.verdict, r.refusal_code, r.details.get("denials_root") if r.verdict == "ADMIT" else None

    res = {
        ("cp4", False): run(cp4, txid4, False), ("cp3", False): run(cp3, cp3_txid, False),
        ("cp4", True): run(cp4, txid4, True), ("cp3", True): run(cp3, cp3_txid, True),
    }
    for (name, frozen), r in res.items():
        print(f"  head={name} ({'with' if frozen else 'without'} freeze h_c={freeze['subject']['cutoff_height']}): {r[:2]}")
    revoked_visible = kv and p4["denials_root"] != p3["denials_root"]
    control = res[("cp4", False)][:2] == ("ADMIT", None) and res[("cp3", False)][:2] == ("REFUSE", "CHAIN_FRAME_INVALID")
    defect = res[("cp4", True)][:2] == ("REFUSE", "CRED_ISSUER_CLOSED") and res[("cp3", True)][:2] == ("ADMIT", None)
    print(f"  control: without the freeze the revoking cp4 is the only valid head (revocation effective): {control and revoked_visible}")
    print(f"  defect: with the freeze cp4 is refused and the head without the revocation is admitted (erased): {defect}")
    return control and defect and revoked_visible


def part_b(cases):
    case = copy.deepcopy(cases["d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse"])
    inp = case["inputs"]
    p = inp["checkpoint"]["payload"]
    h = inp["chain"]["txs"][inp["checkpoint_txid"]]["confirmed_height"]
    got = bss.execute_security_case(copy.deepcopy(case))
    print(f"  successor epoch seq {p['seq']} (predecessor {p['predecessor_log_id'][:8]}) confirmed at {h} under the freeze: {got}")
    ctl = copy.deepcopy(case)
    upd = ctl["inputs"]["chain"]["names"][p["issuer"]["name"]]["updates"]
    last = upd[-1]
    dec = [sl.decode_opreturn(bytes.fromhex(o["script_pubkey_hex"])) for o in ctl["inputs"]["chain"]["txs"][last["txid"]]["outputs"].values()
           if o.get("script_pubkey_hex", "").startswith("6a")]
    assert any(isinstance(x, dict) and x.get("action") == "0x0b" and x.get("h_c") <= h for x in dec)
    upd.pop()  # control: the identical chain without the owner's 0x0b(log_seal) update
    got_c = bss.execute_security_case(ctl)
    print(f"  control (same successor, no 0x0b frame): {got_c}")
    return got == ("REFUSE", "CRED_ISSUER_CLOSED") and got_c == ("ADMIT", None)


def main() -> int:
    spec = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    assert "Operators MUST re-revoke on a successor epoch." in spec[159]
    assert "propagates across handovers to EVERY descendant log" in spec[113]
    assert "or any handover descendant confirmed at **`h_cp >= h_c`**" in spec[116]
    print("SPEC-05:160 'Operators MUST re-revoke on a successor epoch' vs SPEC-05:114/117(a) (every descendant >= h_c frozen)")
    cases = vectors()
    print("Part A: revocation recorded at h >= h_c is erased by the freeze")
    a = part_a(cases)
    print("Part B: a successor epoch confirmed at h >= h_c cannot carry a re-revocation")
    b = part_b(cases)
    ok = a and b
    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
