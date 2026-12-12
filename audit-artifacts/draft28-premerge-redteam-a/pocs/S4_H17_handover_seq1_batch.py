"""S4-H17 -- "A handover successor at sequence 1 cannot add a batch" (SPEC-05:239) is contradicted by the
vectors and is not enforced anywhere by the reference.

ID(s):     S4-H17
Class:     II  (normative prose vs normative vectors + reference)
Severity:  MEDIUM (hard SL-ARCH-010 prose/vector contradiction; a clean-room verifier that applies the sentence
           literally refuses every item issued in a handover seq-1 batch and -- through the raw Mode 4 rule
           "fails ANY successor invariant" -- would convict honest successor logs with LOG_COMPROMISED; the
           reference and vectors treat such batches as lawful)

Claim.  SPEC-05:239 ends the authorship paragraph with "A handover successor at sequence 1 cannot add a
batch."  Nothing in the reference implements it: verify_log_checkpoint only checks, for a seq-1 handover,
that predecessor_terminal_denials_root and denials_root equal the predecessor's terminal root
(tools/seallink_verifier.py:14024-14027); raw Mode 4 treats a handover seq-1 successor as lawful without any
batch condition (:15737-15745); structured Mode 4 genesis likewise (:15758-15775).  The normative vector
`d26-fix05-pre-tea-nonroot-seq1-valid-admit` requires ADMIT for a credential whose own 0x01 issue entry
sits in the batch of a handover successor's seq-1 checkpoint (batch_count = 1).  Part 2 below anchors, for
the d20-dec1 handover fixture, an L2 seq-1 checkpoint that adds a one-entry batch (denials_root unchanged)
and submits it as a raw Mode 4 proof: the reference refuses CHAIN_FRAME_INVALID (lawful, zero closures),
whereas the literal prose makes it an invalid successor that MUST convict.  Control: the same successor
with denials_root != the predecessor's terminal root is convicted (ADMIT, LOG_COMPROMISED).

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:239, :237 (handover seq 1 performs zero SMT
               transitions), :248 (raw Mode 4 convicts on ANY successor invariant), :195.
Code anchors:  tools/seallink_verifier.py:14024-14027, :15737-15745, :15758-15775.
Minimal fix:   Replace the sentence with the intended invariant, e.g. "A handover successor at sequence 1 MUST
               NOT introduce SMT state records (0x02/0x03 entries) and MUST copy the predecessor's terminal
               denials_root; 0x01 issue entries are permitted" -- or, if batches are really forbidden,
               enforce batch_count == 0 in verify_log_checkpoint and Mode 4 and fix the vectors.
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

ID = "S4-H17"
ROLE_SK = sl.deterministic_privkey("d11:d20-dec1-role")  # public test-vector KDF label of the d20-dec1 fixture


def cases():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    return {c["id"]: c for c in doc["cases"]}


def l2_seq1(cp_prev, cp_prev_txid, *, batch_items, denials_root=None):
    pp = cp_prev["payload"]
    gen = {"txid": cp_prev_txid, "vout": pp["handover_next_vout"]}
    lid = sl.compute_log_id("main", pp["genesis"], pp["role"], pp["issuer"]["name"], pp["issuer"]["registration"], gen,
                            predecessor_log_id=pp["log_id"], predecessor_terminal_denials_root=pp["denials_root"])
    digests = [sl.log_entry_digest(0x01, sl.sha256(b"audit-s4h17-item-%d" % i).hex()) for i in range(batch_items)]
    root = sl.build_log_batch_root(digests)[0] if digests else sl.EMPTY_BATCH_ROOT
    p = {"batch_count": len(digests), "batch_root": root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
         "cumulative_entries_count": len(digests), "denials_root": denials_root or pp["denials_root"],
         "genesis": pp["genesis"], "genesis_seal_outpoint": gen, "issuer": pp["issuer"], "log_id": lid, "network": "main",
         "next_log_policy": pp["handover_next_policy"], "next_log_vout": 1, "predecessor_log_id": pp["log_id"],
         "predecessor_terminal_denials_root": pp["denials_root"], "prev_log_outpoint": gen, "role": pp["role"],
         "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
    return sl.sign_envelope(p, [ROLE_SK])


def raw_mode4(base, successor, *, zero_closures):
    case = copy.deepcopy(base)
    inp = case["inputs"]
    f = inp["fraud"]
    raw = sl.jcs_encode(successor)
    inp["chain"]["txs"][f["cp_next_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw).hex()).hex()
    f["cp_next_raw_hex"] = raw.hex()
    assert f["log_id"] == successor["payload"]["log_id"]
    inp.setdefault("journal", {"journal_id": sl.sha256(b"audit-s4h17-journal").hex()})
    if zero_closures:
        inp["expect_zero_closures"] = True
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", f, require_jsonschema=True) is None
    return bss.execute_security_case(case)


def main() -> int:
    l239 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()[238]
    assert l239.rstrip().endswith("A handover successor at sequence 1 cannot add a batch.")
    print("SPEC-05:239: 'A handover successor at sequence 1 cannot add a batch.'")
    cs = cases()

    # Part 1: the normative vector admits an item issued in a handover seq-1 batch.
    v1 = copy.deepcopy(cs["d26-fix05-pre-tea-nonroot-seq1-valid-admit"])
    cp = v1["inputs"]["log_ctx"]["checkpoint"]["payload"]
    leaf = sl.log_entry_digest(0x01, sl.content_addr(v1["inputs"]["credential"]))
    item_in_handover_batch = cp["seq"] == 1 and "predecessor_log_id" in cp and cp["batch_count"] >= 1 and v1["inputs"]["log_ctx"]["batch_proof"]["leaf_digest"] == leaf
    got1 = bss.execute_security_case(v1)
    print(f"Part 1: vector credential issued in handover seq-1 batch (batch_count={cp['batch_count']}): {item_in_handover_batch}; reference {got1}, vector expects {(v1['expected_verdict'], v1.get('expected_refusal'))}")
    ok = item_in_handover_batch and got1 == ("ADMIT", None) == (v1["expected_verdict"], v1.get("expected_refusal"))

    # Part 2: raw Mode 4 against a handover L2 seq 1 that adds a batch.
    base = copy.deepcopy(cs["d20-dec1-mode4-terminal-handover-raw-hex-closes-l2-admit"])
    cp_prev, cp_prev_txid = base["inputs"]["fraud"]["cp_prev"], base["inputs"]["fraud"]["cp_prev_txid"]
    assert sl.xonly_pubkey(ROLE_SK) == cp_prev["payload"]["issuer"]["role_policy"]["pks"][0]
    with_batch = l2_seq1(cp_prev, cp_prev_txid, batch_items=1)
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", with_batch, require_jsonschema=True) is None
    got2 = raw_mode4(base, with_batch, zero_closures=True)
    print(f"Part 2 (a): raw Mode 4, L2 seq 1 with a 1-entry batch (denials_root unchanged): {got2} -> literal SPEC-05:239 says invalid successor => convict")
    ok &= got2 == ("REFUSE", "CHAIN_FRAME_INVALID")

    # Controls on the same harness.
    empty = l2_seq1(cp_prev, cp_prev_txid, batch_items=0)
    got_e = raw_mode4(base, empty, zero_closures=True)
    bad_dr = l2_seq1(cp_prev, cp_prev_txid, batch_items=1, denials_root=sl.sha256(b"audit-s4h17-other-root").hex())
    got_b = raw_mode4(base, bad_dr, zero_closures=False)
    print(f"Part 2 (b) controls: empty-batch L2 seq 1 -> {got_e}; L2 seq 1 with changed denials_root -> {got_b}")
    ok &= got_e == ("REFUSE", "CHAIN_FRAME_INVALID") and got_b == ("ADMIT", None)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
