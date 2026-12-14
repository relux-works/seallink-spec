"""H-S5-15 (sub-issue: Phase-2 capability count) -- Badge II, tier-3: "one dedicated capability" can be read as
"exactly one" or "at least one". The reference reads "exactly one", so a Phase-2 grant with two disclosure
capabilities is refused.

Statement. SPEC-07 §3 says "Phase 2 requires one dedicated capability whose registered profile sets
`discloses_data == true` and `external_mutation == false`" (SPEC-07:77). The common rule for both phases only
restricts `capabilities[]` "to non-empty registered read-only/disclosure actions (`external_mutation == false`)
in BOTH phases" (SPEC-07:70), which allows several capabilities. A Phase-2 grant carrying [mail/read, mail/list]
(both `discloses_data = true`, `external_mutation = false`, registry/actions.json) satisfies the "at least one"
reading and SPEC-07:70. The reference requires `len(capabilities) == 1` and refuses FEDERATION_POLICY_DENIED. A
clean-room build that reads "requires one" as "requires a" proceeds to the remaining checks and, with every other
input valid, admits. No published Phase-2 vector carries more than one capability. Tier-3: the refusal is
fail-closed.
(The other sub-issue of H-S5-15, the nonce index `i`, is not a gap. The reference hashes the zero-based line
offset (0, 64, ...) of each batch, exactly as SPEC-07:81 says; tools/seallink_verifier.py:24531-24533.)

Rulebook: spec/SPEC-07-services-and-portability.md:77 (one dedicated capability), :70 (non-empty read-only or
disclosure capabilities in BOTH phases), :81 (i = zero-based line offset).
Code: tools/seallink_verifier.py:24952-24955 (len(fed_caps) != 1 -> FEDERATION_POLICY_DENIED).

Construction: published vector d26m-s7-fed-p2-valid-admit. The grant is re-signed with the builder's
deterministic issuer key (matrix:alice-grant), and its 0x01 issuance frame is re-committed. The L2
`approve-pii-disclosure` command is re-signed with the vector's device key (matrix:d26m-fedp2-dev-ok) so that it
binds the new grant_id. The same recipe with a single capability admits (control).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl

SPEC07 = "spec/SPEC-07-services-and-portability.md"
h.assert_text(SPEC07, 77, "Phase 2 requires one dedicated capability whose registered profile sets `discloses_data == true` and `external_mutation == false`.")
h.assert_text(SPEC07, 70, "restrict `capabilities[]` to non-empty registered read-only/disclosure actions (`external_mutation == false`) in BOTH phases")
h.assert_text(SPEC07, 81, "`i` the zero-based line offset")
actions = {a["action"]: a for a in h.load_json("registry/actions.json")["actions"]}
for act in ("mail/read", "mail/list"):
    assert actions[act]["discloses_data"] is True and actions[act]["external_mutation"] is False

BASE_ID = "d26m-s7-fed-p2-valid-admit"
base = h.find_case(BASE_ID)
assert base["inputs"]["peer_ctx"]["phase"] == "pii_disclosure"
ITX = base["inputs"]["peer_ctx"]["issuance_txid"]
ISSUER_SK = sl.deterministic_privkey("matrix:alice-grant")
DEVICE_SK = sl.deterministic_privkey("matrix:d26m-fedp2-dev-ok")
assert sl.xonly_pubkey(ISSUER_SK) == base["inputs"]["grant"]["signatures"]["policy"]["pks"][0]
assert sl.xonly_pubkey(DEVICE_SK) == base["inputs"]["peer_ctx"]["approval_command"]["signatures"]["policy"]["pks"][0]


def issuance_frame(g_env: dict) -> str:
    gp = g_env["payload"]
    prep = {"genesis": gp["genesis"], "grant_content_addr": sl.content_addr(g_env),
            "grant_id": sl.object_id(gp), "type": "seallink-issuance/1"}
    return sl.encode_opreturn(0x01, sl.signing_digest(prep).hex()).hex()


assert issuance_frame(base["inputs"]["grant"]) == base["inputs"]["chain"]["txs"][ITX]["outputs"]["0"]["script_pubkey_hex"]

READ = copy.deepcopy(base["inputs"]["grant"]["payload"]["capabilities"][0])
LIST = {"action": "mail/list", "target": READ["target"],
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mail/list", "unit": "count", "window": "term"}]}


def phase2(capabilities: list) -> dict:
    case = copy.deepcopy(base)
    inp = case["inputs"]
    gp = inp["grant"]["payload"]
    gp["capabilities"] = copy.deepcopy(capabilities)
    gp["not_after_height"] -= 1  # fresh grant id for every variant, the single-capability control included
    inp["grant"] = sl.sign_envelope(gp, [ISSUER_SK])
    inp["chain"]["txs"][ITX]["outputs"]["0"]["script_pubkey_hex"] = issuance_frame(inp["grant"])
    cmd = copy.deepcopy(inp["peer_ctx"]["approval_command"]["payload"])
    cmd["arguments"]["grant_id"] = sl.object_id(gp)
    inp["peer_ctx"]["approval_command"] = sl.sign_envelope(cmd, [DEVICE_SK])
    return case


# DEMONSTRATION: two registered disclosure capabilities -> FEDERATION_POLICY_DENIED.
got = h.run_case(phase2([READ, LIST]))
h.check(got == ("REFUSE", "FEDERATION_POLICY_DENIED"), "DEMONSTRATION",
        f"Phase-2 grant [mail/read, mail/list] -> {got} ('at least one' reading of SPEC-07:77 proceeds)")

# CONTROL: the same re-signing recipe with exactly one disclosure capability admits (read or list).
h.check(h.run_case(phase2([READ])) == ("ADMIT", None), "CONTROL", "re-signed single mail/read capability admits")
h.check(h.run_case(phase2([LIST])) == ("ADMIT", None), "CONTROL", "re-signed single mail/list capability admits")
h.check(h.run_case(h.find_case(BASE_ID)) == ("ADMIT", None), "CONTROL", BASE_ID)

h.done("H-S5-15")
