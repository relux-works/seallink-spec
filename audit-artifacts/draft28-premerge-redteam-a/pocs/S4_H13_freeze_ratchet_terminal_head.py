"""S4-H13 -- 0x0b(log_seal) freeze ratchet over a persisted TERMINAL head: SPEC-05:160 vs SPEC-05:117(c)/:214.

ID(s):     S4-H13 (same finding as the S4 section's C2)
Class:     II  (two normative texts read differently; the reference follows 117(c)/214 and ratchets)
Severity:  MEDIUM (a clean-room verifier that follows the natural reading of the new D28-FORK-2 sentence
           permanently refuses every pre-freeze item at stateful verifiers that persisted an attacker's
           terminal checkpoint, i.e. the freeze rescue fails exactly where it is needed; the case is not
           pinned by any vector, so such an implementation passes the conformance suite)

Claim.  An attacker holding the log_seal and link.notary keys appends a terminal (permanent EOL) checkpoint
cp4' at h >= h_c; a stateful verifier persists it (max_seq 4, terminal).  The issuer answers with a
backdated 0x0b(log_seal, h_c).  SPEC-05:117(c) and :214 say a persisted head at height >= h_c "MUST ratchet
journal.log_heads[log_id] down" to the authenticated pre-freeze head.  The new D28-FORK-2 paragraph
(SPEC-05:160) says "A freeze may ratchet a nonterminal head back to the last valid checkpoint. It cannot
resolve a contradiction about termination."  Read naturally ("ratchet X back"), X is the persisted head,
so a persisted terminal head may NOT be ratcheted and the log stays dead for that verifier (stale-rollback
CHAIN_FRAME_INVALID forever), while cold verifiers admit the same items.  The reference instead only looks
at the PRESENTED checkpoint's terminality (tools/seallink_verifier.py:14228-14251): it ratchets over the
persisted terminal head and admits.  This PoC builds a genuine, validly signed and anchored attacker EOL
cp4' (keys derived with the public test-vector KDF of the d28 fixture), persists it as the journal head,
records the freeze, and presents the pre-freeze head cp3.  Controls: the same journal without the freeze
refuses CHAIN_FRAME_INVALID (stale rollback), and the original vector (nonterminal persisted head) admits.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:117 (c), :160, :214.
Code anchors:  tools/seallink_verifier.py:14226-14251 (rolling_back / D28-FORK-2 terminal rule),
               :14134-14146 (freeze cutoff).
Minimal fix:   Reword SPEC-05:160 to "A freeze may ratchet the persisted head (terminal or not) back to the
               last valid nonterminal checkpoint below h_c; a TERMINAL checkpoint presented below the
               persisted maximum remains a contradiction" and add a vector with a persisted terminal head.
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

ID = "S4-H13"
BASE = "d28-freeze-ratchet"
ROLE_SK = sl.deterministic_privkey("matrix:d28-continuity-role")  # fixture key, public test-vector KDF


def load():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    return copy.deepcopy(next(c for c in doc["cases"] if c["id"] == BASE))


def attacker_terminal_case(base, *, with_freeze=True):
    case = copy.deepcopy(base)
    inp = case["inputs"]
    cp3, cp3_txid, chain = inp["checkpoint"], inp["checkpoint_txid"], inp["chain"]
    entries = inp["journal"]["initial_entries"]
    head = copy.deepcopy(next(e["body"] for e in entries if e["kind"] == "log-head"))
    closure = next(e["body"] for e in entries if e["kind"] == "closure")
    p3 = cp3["payload"]
    assert sl.xonly_pubkey(ROLE_SK) == p3["issuer"]["role_policy"]["pks"][0]
    # Attacker's permanent-EOL seq-4 checkpoint: lawful continuation of cp3, terminal, no vout 1.
    p4 = {k: copy.deepcopy(v) for k, v in p3.items() if k not in ("next_log_policy", "next_log_vout")}
    p4.update(seq=4, terminal=True, prev_checkpoint_id=sl.checkpoint_state_id(p3),
              prev_log_outpoint={"txid": cp3_txid, "vout": 1}, checkpoints_root=head["checkpoints_root"])
    cp4 = sl.sign_envelope(p4, [ROLE_SK])
    assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp4, require_jsonschema=True) is None
    # Anchor cp4' on the active chain at the persisted height (>= h_c), spending cp3's vout 1.
    txid4, h4, bh4 = head["checkpoint_txid"], head["confirmed_height"], head["block_hash"]
    chain["blocks"][bh4] = h4
    chain["txs"][txid4] = {
        "block_hash": bh4, "block_time": chain["now"] - (chain["tip_height"] - h4) * 600, "confirmed_height": h4,
        "inputs": [rm.make_policy_input(cp3_txid, 1, p3["next_log_policy"])],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp4)).hex(), "value_sat": 0}},
    }
    chain["txs"][cp3_txid]["outputs"]["1"]["spent_by_txid"] = txid4
    # The stateful verifier persisted the attacker's EOL as its head before the freeze was published.
    head.update(terminal=True, checkpoint_state_id=sl.checkpoint_state_id(p4), checkpoint_id=sl.content_addr(cp4),
                checkpoint_object_id=sl.object_id(p4))
    head.pop("next_log_outpoint", None)
    head.pop("next_log_policy", None)
    j = sv.FencedJournal(inp["journal"]["journal_id"], chain_scope=("main", chain["genesis"]))
    j.append("log-head", head)
    if with_freeze:
        assert closure["subject"]["subject_kind"] == "log_seal" and closure["subject"]["cutoff_height"] <= h4
        j.record_closure(closure["subject"], closure["cause"], observed_height=closure["observed_height"], observed_at=closure["observed_at"])
    inp["journal"] = {"journal_id": j.journal_id, "initial_entries": j.entries}
    assert sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/JournalSeed", inp["journal"], require_jsonschema=True) is None
    inp.pop("expect_log_head_txid", None)
    inp.pop("expect_journal_writes", None)
    return case, cp4, txid4


def main() -> int:
    l160 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()[159]
    assert "A freeze may ratchet a nonterminal head back to the last valid checkpoint. It cannot resolve a contradiction about termination." in l160
    print("SPEC-05:160: 'A freeze may ratchet a nonterminal head back to the last valid checkpoint. It cannot resolve a contradiction about termination.'")
    base = load()

    # Sanity: the attacker's EOL is a genuinely authenticated checkpoint (a stateful verifier would persist it).
    case_auth, cp4, txid4 = attacker_terminal_case(base, with_freeze=False)
    inp = case_auth["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], operator_min_depth=1,
                         enforce_schemas=True, require_jsonschema=True)
    r_auth = v.verify_log_checkpoint(cp4, txid4, sv.ChainView(copy.deepcopy(inp["chain"])), is_head=True)
    print(f"attacker EOL cp4' (seq 4, terminal) cold-verifies as authentic: {r_auth.verdict} {r_auth.refusal_code}")
    ok = r_auth.verdict == "ADMIT"

    # (a) Defect: persisted TERMINAL head + freeze -> the reference ratchets and admits the pre-freeze head.
    case_frozen = attacker_terminal_case(base, with_freeze=True)[0]
    got = bss.execute_security_case(case_frozen)
    print(f"(a) persisted terminal head >= h_c + 0x0b(log_seal) freeze, present pre-freeze cp3: reference {got} "
          f"(SPEC-05:160 'nonterminal head' reading: no ratchet -> refuse)")
    ok &= got == ("ADMIT", None)

    # (b) Controls: the freeze is what enables the rollback; and the nonterminal-head vector agrees.
    got_nf = bss.execute_security_case(attacker_terminal_case(base, with_freeze=False)[0])
    print(f"(b) same journal without the freeze: {got_nf}")
    got_orig = bss.execute_security_case(copy.deepcopy(base))
    print(f"(b) original vector {BASE} (nonterminal persisted head): {got_orig}")
    ok &= got_nf == ("REFUSE", "CHAIN_FRAME_INVALID") and got_orig == ("ADMIT", None)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
