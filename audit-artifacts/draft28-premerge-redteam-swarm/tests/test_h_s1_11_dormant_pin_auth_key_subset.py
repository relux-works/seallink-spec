"""H-S1-11 -- Badge II -- tier-3 -- SL-IDEN-003 subset search omits disclosed BIP-340 auth/device keys.

Statement. SPEC-03 §2 (SL-IDEN-003) checks a dormant `{"p": H}` pin against the
single-key hash of every disclosed BIP-340 `AuthEntry`/`DeviceEntry` key, but the
bounded multi-key subset search forms its sets `R` only from owner_policy, BranchKeySpec
clauses, revealed role policies, direct roles, the receipt key and the nostr keys --
disclosed auth/device keys are not listed. The same paragraph's selective-disclosure
sentence requires verifiers to enforce disjointness across "every key disclosed in
the current verification context (including ... expanded `H_policy` subset/...
hashes against every dormant pin)". The two readings differ on a concrete input: a
name whose dormant `link.notary = {"p": SHA256(JCS({"m":1,"pks":sorted([a, o])}))}`
combines the disclosed auth key `a` with the owner key `o`. The reference (explicit
R-set reading) ADMITs the `set_entry` for `a`; the selective-disclosure reading
includes `a` in the union and refuses NAME_VALUE_INVALID. The reference does refuse
the analogous pin over two on-chain role keys `[o, g]` and the single-key pin `[a]`,
showing the omission is specific to disclosed keys. Tier-3: under-specification; the
collision is caught once the pin is revealed as a role policy.

Rulebook: spec/SPEC-03-identity-and-custody.md:43 (all three quoted clauses).
Code: tools/seallink_verifier.py:5869-5876 (`set_entry` auth/devices: direct
membership + single-key pin hash only), tools/seallink_verifier.py:4401-4434
(`_dormant_pin_collides` subset search over role sets only),
tools/seallink_verifier.py:5620 (`_collect_role_key_sets`).
Input: published `d16-mut-set-entry-auth-collides-dormant-pin-refuse`; only the
dormant pin hash inside both on-chain name scripts is replaced (public
`parse_name_output_raw` / `encode_name_output`), manifest and auth proof untouched.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import json

import seallink_ref as sl

SPEC03 = "spec/SPEC-03-identity-and-custody.md"
h.assert_text(SPEC03, 43, "or disclosed `bip340` `AuthEntry`/`DeviceEntry` key `k`, NOR equal a candidate policy hash from the following bounded search")
h.assert_text(SPEC03, 43, "Form individual sets `R` of normalized x-only keys for the full `owner_policy`, each explicit nested `BranchKeySpec` threshold clause, each revealed role policy, each direct role, the receipt key and the combined `nostr` keys.")
h.assert_text(SPEC03, 43, "verifiers deterministically enforce disjointness across every key observable on-chain and every key disclosed in the current verification context (including checking `SHA256(JCS({\"m\":1,\"pks\":[k]}))` and expanded `H_policy` subset/sub-clause/threshold hashes against every dormant `{\"p\": H}` pin in `link.*`)")

CASE = "d16-mut-set-entry-auth-collides-dormant-pin-refuse"
base = h.find_case(CASE)
A = base["inputs"]["entry_proof"]["entry"]["key"]                                   # disclosed bip340 auth key
O = base["inputs"]["chain"]["names"]["id/alice"]["updates"][-1]["owner_policy"]["pk"][2:]  # owner x-only key
G = None


def with_pin(keys):
    global G
    case = h.find_case(CASE)
    text = json.dumps(case)
    pin = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted(keys)})).hex()
    for upd in case["inputs"]["chain"]["names"]["id/alice"]["updates"]:
        parsed = sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))
        val = json.loads(parsed["value_bytes"])
        G = val["link"]["grant"]
        assert "p" in val["link"]["notary"]
        val["link"]["notary"] = {"p": pin}
        kw = {"name": parsed["name_bytes"], "value": sl.jcs_encode(val)}
        if upd["op"] == "NAME_FIRSTUPDATE":
            kw["rand"] = parsed["rand_bytes"]
        spk = parsed["trailing_script_pubkey"]
        spk = bytes.fromhex(spk) if isinstance(spk, str) else spk
        text = text.replace(upd["output_script_hex"], sl.encode_name_output(upd["op"], spk, **kw).hex())
    return json.loads(text)


with_pin([A])  # sets G
got = h.run_case(with_pin([A, O]))
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"dormant notary pin H(1-of-[auth a, owner o]) -> {got}; selective-disclosure reading -> NAME_VALUE_INVALID")
got_ag = h.run_case(with_pin([A, G]))
h.check(got_ag == ("ADMIT", None), "DEMONSTRATION", f"dormant notary pin H(1-of-[auth a, link.grant g]) -> {got_ag}")

# CONTROL: single-key pin over the disclosed key (published), and a multi-key pin over on-chain role keys, both refuse.
h.check(h.run_case(h.find_case(CASE)) == ("REFUSE", "NAME_VALUE_INVALID"), "CONTROL", f"{CASE} (pin H(1-of-[a])) -> NAME_VALUE_INVALID")
h.check(h.run_case(with_pin([O, G])) == ("REFUSE", "NAME_VALUE_INVALID"), "CONTROL", "pin H(1-of-[owner o, link.grant g]) -> NAME_VALUE_INVALID (subset search)")
unrelated = sl.xonly_pubkey(sl.deterministic_privkey("h-s1-11-unrelated"))
h.check(h.run_case(with_pin([unrelated])) == ("ADMIT", None), "CONTROL", "pin over an unrelated key -> ADMIT")
h.done("H-S1-11")
