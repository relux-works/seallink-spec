"""H-S5-11 -- Badge II, tier-3: the order of entries inside one outer decision (manifest-head vs session-state
vs statement-head) is not fixed by the rulebook. The reference uses opposite orders in two entrypoints, so `c(n)`
is not reproducible from the text.

Statement. SPEC-03 §6 step (14) says to "durably commit `manifest-head`, paired `statement-head`, `session-state`
close (if `session-terminate`), and `nonce`" (SPEC-03:209). SPEC-06 §5.1 says to commit "deferred `manifest-head`
watermarks and append[] ONE atomic `session-state` entry" (SPEC-06:190), also manifest-head first. Two other
texts read the other way: "A failed session-state append cannot advance a manifest head" (SPEC-06:208) and
"Validate session state before advancing the manifest" (RUNNERS:185). Only `session-state` before the
owner-command `nonce` is mandated (SPEC-03:211). The reference publishes:
- owner-command `session-terminate`: session-state, then manifest-head, then nonce;
- owner-command `policy-apply`: statement-head, then manifest-head, then nonce;
- `verify_session_open`: manifest-head, then session-state.
A clean-room build that follows the SPEC-03:209 listing appends the same schema-valid bodies in another order,
so its journal commitment differs. The test re-appends the reference's own bodies in the listed order with the
public FencedJournal API. No vector pins an owner-command journal commitment. Tier-3: verdicts are unaffected and
NDJSON rows do not carry commitments.

Rulebook: spec/SPEC-03-identity-and-custody.md:209 (step 14 listing), :211 (session-state before nonce),
spec/SPEC-06-grants-and-delegation.md:190 (manifest-head then session-state), :208 (failed session-state cannot
advance a manifest head), vectors/RUNNERS.md:185 (validate session state before advancing the manifest).
Code: tools/seallink_verifier.py:6829-6878 (owner command: statement-head, session-state close, manifest-head,
nonce), :22596-22638 (session open: manifest-head, then session-state).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl
import seallink_verifier as sv

SPEC03 = "spec/SPEC-03-identity-and-custody.md"
SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
h.assert_text(SPEC03, 209, "and durably commit `manifest-head`, paired `statement-head`, `session-state` close (if `session-terminate`), and `nonce`")
h.assert_text(SPEC03, 211, "strictly **before** appending the `owner-command` `nonce`")
h.assert_text(SPEC06, 190, "before committing deferred `manifest-head` watermarks and appending ONE atomic `session-state` entry")
h.assert_text(SPEC06, 208, "A failed session-state append cannot advance a manifest head.")
h.assert_text("vectors/RUNNERS.md", 185, "Validate session state before advancing the manifest.")

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
LISTED = ["manifest-head", "statement-head", "session-state", "nonce"]  # SPEC-03:209 step (14) order


def verifier(case: dict) -> sv.Tier1Verifier:
    mods = ["core", case["module"]] if case.get("module") in sv.ALL_OPTIONAL_MODULES else None
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True,
                            require_jsonschema=True, enabled_modules=mods)


def seed(v: sv.Tier1Verifier, cfg: dict) -> sv.FencedJournal:
    return sv.FencedJournal.from_dict(cfg, default_chain_scope=("main", GENESIS), enabled_modules=v.enabled_modules)


def owner_command(case_id: str):
    case = h.find_case(case_id)
    inp = case["inputs"]
    v = verifier(case)
    j = seed(v, inp["journal"])
    n0 = len(j.entries)
    res = v.verify_owner_command(
        inp["command"], inp.get("device_proof"), inp["is_foreign_service"], sv.ChainView(inp["chain"]),
        trust_root_pin=inp.get("trust_root_pin"), owner_manifest=inp.get("owner_manifest"),
        presented_manifests=inp.get("manifests"), journal=j, expected_target_executor=inp.get("expected_target_executor"),
        paired_statement=inp.get("paired_statement") or inp.get("config_statement"),
        paired_statement_device_proof=inp.get("paired_statement_device_proof"),
        expected_config_bytes=(inp["expected_config_bytes"].encode("utf-8") if isinstance(inp.get("expected_config_bytes"), str) else None),
        executor_cfg=inp.get("executor_cfg"),
    )
    assert res.verdict == "ADMIT", (case_id, res.verdict, res.refusal_code)
    return v, inp, j, j.entries[n0:]


def listed_order_commitment(v, inp, writes) -> str:
    """Append the reference's own bodies in SPEC-03:209 listed order to the same seed journal."""
    alt = seed(v, copy.deepcopy(inp["journal"]))
    for w in sorted(writes, key=lambda w: LISTED.index(w["kind"])):
        alt.append(w["kind"], copy.deepcopy(w["body"]))
    return alt.commitment


# DEMONSTRATION 1: session-terminate publishes session-state before manifest-head (listing says the reverse).
v, inp, j, writes = owner_command("d20-fix22-own-host-session-terminate-admit")
kinds = [w["kind"] for w in writes]
alt_c = listed_order_commitment(v, inp, writes)
h.check(kinds == ["session-state", "manifest-head", "nonce"] and alt_c != j.commitment, "DEMONSTRATION",
        f"terminate writes {kinds}; SPEC-03:209 listed order gives a different head commitment")

# DEMONSTRATION 2: policy-apply publishes statement-head before manifest-head (listing says the reverse).
v2, inp2, j2, writes2 = owner_command("d20-fix22-own-host-policy-apply-admit")
kinds2 = [w["kind"] for w in writes2]
alt_c2 = listed_order_commitment(v2, inp2, writes2)
h.check(kinds2 == ["statement-head", "manifest-head", "nonce"] and alt_c2 != j2.commitment, "DEMONSTRATION",
        f"policy-apply writes {kinds2}; SPEC-03:209 listed order gives a different head commitment")

# DEMONSTRATION 3: verify_session_open uses the opposite manifest-head / session-state order.
so = h.find_case("d28-close-without-quotas")
v3 = verifier(so)
j3 = seed(v3, so["inputs"].get("journal", {"journal_id": sl.sha256(b"sl-j").hex()}))
step = so["inputs"]["steps"][0]
r3 = v3.verify_session_open(step["session_open"], step["bundle"], sv.ChainView(step["chain"]), j3, so["inputs"]["executor_cfg"])
kinds3 = [e["kind"] for e in j3.entries]
h.check(r3.verdict == "ADMIT" and kinds3 == ["manifest-head", "session-state"], "DEMONSTRATION",
        f"session open writes {kinds3} (manifest-head first, unlike terminate)")

# CONTROL: the one mandated pairwise order (session-state close before the owner-command nonce) holds.
h.check(kinds.index("session-state") < kinds.index("nonce"), "CONTROL", "SPEC-03:211 session-state precedes nonce")

h.done("H-S5-11")
