"""N-S2-02 -- Badge I, tier-2: owner-authorship signature counting ignores the threshold of a
`guardian_slot_pending` clause (found while triaging H-S2-13).

Statement. SPEC-02 §3.3 establishes authorship only when "the witness summary [contains] exactly
one `0x01` per authorizing signature (one for a key or exactly `m` for `m`-of-`n`)", and §3.2
repeats "a threshold clause requires exactly `m`" with the observer validating the branch
selection. The ChainView ABI admits every ScriptPolicy template as a name `owner_policy`
(including `guardian_slot_pending`, whose `disposer`/`challenger` may be m-of-n), and SPEC-02
§3.2 classifies supported templates as such rather than `unsupported_script`. The reference
computes the allowed counts per template for `either_of_2`, `both_of_2` and `arbiter_or_both`,
but falls back to `{policy.get("m", 1)} == {1}` for `guardian_slot_pending`. So for a name owned
by a guardian_slot_pending script with a 2-of-2 disposer, an honest 2-byte SIGHASH_ALL summary
of a disposer self-update is classified non-owner-authored (NAME_WRITER_UNVERIFIED), while an
under-counted 1-byte summary is accepted as owner-authored (ADMIT). The same construction with an
`arbiter_or_both` 2-of-2 arbiter is handled exactly as the text says (CONTROL). Code contradicts
unambiguous text on a schema-valid input; the honest-adapter effect is fail-closed: tier-2.
(H-S2-13's own claim -- that hopping through these templates should break custody -- is Badge III;
SPEC-02:87 scopes the prohibition to wire pins.)

Rulebook: spec/SPEC-02-ledger-and-names.md:154 (exactly `m` for `m`-of-`n` to establish
authorship), :148 (a threshold clause requires exactly `m`; observer validates branch selection),
:137 (classify supported templates; unsupported_script only for unsupported trailing scripts),
:101 (guardian_slot_pending disposer/challenger are BranchKeySpec);
conformance/schemas/chainview.schema.json:54-56 (ChainViewOwnerPolicy admits ScriptPolicy).
Code: tools/seallink_verifier.py:4214-4229 (`counts = {prev_pol.get("m", 1)}`; per-template
counts only for either_of_2 / both_of_2 / arbiter_or_both), :4388-4393 (owner_authored =
prev_all and same_owner), :4652-4653 (require_writer -> NAME_WRITER_UNVERIFIED).
"""
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

import seallink_ref as sl
import seallink_verifier as sv

h.assert_text("spec/SPEC-02-ledger-and-names.md", 154, "(one for a key or exactly `m` for `m`-of-`n`) to establish authorship")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 148, "a threshold clause requires exactly `m`")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 101, "(`disposer, challenger` are `BranchKeySpec`")

CV_SCHEMA = h.load_json("conformance/schemas/chainview.schema.json")
BASE = "d13-h10-clean-sighash-all-restores-writer-verified-admit"


def pk(label):
    return sl.compressed_pubkey(sl.deterministic_privkey(label))


d1, d2 = sorted([pk("n-s2-02-disposer-1"), pk("n-s2-02-disposer-2")])
GUARDIAN_SLOT = {"kind": "branch", "template": "guardian_slot_pending",
                 "keys": {"disposer": {"m": 2, "pks": [d1, d2]}, "challenger": pk("n-s2-02-challenger"),
                          "guardian": pk("n-s2-02-guardian")}, "delay_blocks": 144}
a1, a2 = sorted([pk("n-s2-02-arbiter-1"), pk("n-s2-02-arbiter-2")])
ARBITER = {"kind": "branch", "template": "arbiter_or_both",
           "keys": {"a": pk("n-s2-02-party-a"), "b": pk("n-s2-02-party-b"), "arbiter": {"m": 2, "pks": [a1, a2]}}}


def history(policy, self_update_sighash):
    """Key-owned name: SIGHASH_ALL transfer key -> policy, then a policy -> policy self-update."""
    case = h.find_case(BASE)
    ch = case["inputs"]["chain"]
    ups = ch["names"][case["inputs"]["name"]]["updates"]
    key_pol = ups[-1]["owner_policy"]
    key_spk = sl.compile_script_policy(key_pol)[0].hex()
    assert ups[-1]["output_script_hex"].endswith(key_spk)
    prefix = ups[-1]["output_script_hex"][: -len(key_spk)]
    new_script = prefix + sl.compile_script_policy(policy)[0].hex()
    prev = ups[-1]
    for i, (height, wit_pol, sighash) in enumerate(((749970, key_pol, [1]), (749975, policy, self_update_sighash))):
        txid = hashlib.sha256(f"n-s2-02-tx-{i}-{json.dumps(policy, sort_keys=True)}".encode()).hexdigest()
        bhash = hashlib.sha256(f"n-s2-02-block-{height}".encode()).hexdigest()
        ch["blocks"][bhash] = height
        upd = {"block_hash": bhash, "block_time": 1795219950 + 5 * i, "confirmed_height": height, "op": "NAME_UPDATE",
               "output_script_hex": new_script, "owner_policy": policy, "txid": txid, "vout": 0,
               "prev_input": {"sighash_bytes": sighash, "txid": prev["txid"], "vout": prev["vout"], "witness_policy": wit_pol}}
        ups.append(upd)
        ch["txs"][txid] = {"block_hash": bhash, "block_time": 1795219950 + 5 * i, "confirmed_height": height, "version": 0x7100,
                           "outputs": {"0": {"script_pubkey_hex": new_script, "value_sat": 1000000}},
                           "inputs": [{"prev_txid": prev["txid"], "prev_vout": prev["vout"], "script_sig_hex": "", "witness": []}]}
        prev = upd
    case["inputs"]["expected_owner_policy"] = policy
    assert sv.validate_against_schema(CV_SCHEMA, ch) is None
    return h.run_case(case)


h.check(h.run_case(h.find_case(BASE)) == ("ADMIT", None), "CONTROL", "published key-owned history -> ADMIT")
h.check(history(ARBITER, [1, 1]) == ("ADMIT", None), "CONTROL",
        "arbiter_or_both 2-of-2 arbiter self-update with exactly m=2 SIGHASH_ALL bytes -> owner-authored (ADMIT)")
h.check(history(ARBITER, [1]) == ("REFUSE", "NAME_WRITER_UNVERIFIED"), "CONTROL",
        "arbiter_or_both 2-of-2 arbiter self-update with 1 byte -> NAME_WRITER_UNVERIFIED")
got_m = history(GUARDIAN_SLOT, [1, 1])
h.check(got_m == ("REFUSE", "NAME_WRITER_UNVERIFIED"), "DEMONSTRATION",
        f"guardian_slot_pending 2-of-2 disposer self-update with exactly m=2 bytes -> {got_m} (text: owner-authored)")
got_1 = history(GUARDIAN_SLOT, [1])
h.check(got_1 == ("ADMIT", None), "DEMONSTRATION",
        f"guardian_slot_pending 2-of-2 disposer self-update with 1 byte (under-count) -> {got_1} (text: not authored)")

h.done("N-S2-02")
