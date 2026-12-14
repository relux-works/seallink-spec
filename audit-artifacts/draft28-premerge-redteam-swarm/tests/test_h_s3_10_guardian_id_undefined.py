"""H-S3-10 — Badge II, tier-3: `retain_active.guardian_id` is never defined; `id` vs `content_addr` decide whether a slot survives a `0x0f`.

Statement. SPEC-04 §3.5(2) requires a `retain_active` entry to carry
`(active_outpoint, guardian_id)` and "Both the outpoint and the original
`guardian_id` MUST match". `schemas/guardian.schema.json` types `guardian_id`
as a bare `Hex64` with no description, and no other rulebook file (spec/,
profiles/, RUNNERS, CONFORMANCE, registry/) defines it. A `seallink-guardian/1`
record has two 32-byte identifiers (SPEC-01 SL-WIRE-011): `id` (payload hash)
and `content_addr` (signed-envelope hash). The chain anchors use both:
`0x12` / `0x0d` commit `content_addr(seallink-guardian/1)` while `0x0e` commits
`id(seallink-guardian/1)` (registry/opreturn-actions.json). A clean-room
verifier that keys `guardian_id` to the `0x12` anchor commitment
(`content_addr`) burns a lawfully retained slot that the reference keeps
active. The reference uses `object_id(payload)` (`id`). Published vectors built
with `object_id` (e.g. `d19-mc3-roster-duplicate-retain-active-slot2-burned`,
expect slot 1 `active`) pin the reference reading, so this is an editorial
under-definition (tier-3) with an observable slot-state and quorum split.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:159 — "Carries forward an unspent `active` OR `zero_authority` slot outpoint `(active_outpoint, guardian_id)`" ... "Both the outpoint and the original `guardian_id` MUST match."
- schemas/guardian.schema.json:236,241 — `"required": [..., "guardian_id"]`, `"guardian_id": { "$ref": "common.schema.json#/$defs/Hex64" }`
- spec/SPEC-01-wire-and-crypto.md:47 — `id` = SHA256(payload_bytes) vs `content_addr` = SHA256(signed_bytes), "`0x12`" listed among content_addr anchors
- registry/opreturn-actions.json — 0x0d / 0x12 commitment "content_addr(seallink-guardian/1)", 0x0e commitment "id(seallink-guardian/1)"
Code citations:
- tools/seallink_verifier.py:10349 (slot state records `"guardian_id": sl.object_id(gp_rec)`)
- tools/seallink_verifier.py:10778-10791 (`retain_active`: `prev_s_gid != sspec["guardian_id"]` -> `contested_burned`)

Inputs: deep copy of the published ADMIT_WARD vector
`d19-mc3-roster-duplicate-retain-active-slot2-burned` (revision-2 roster:
slot 1 `retain_active` of the `0x12`-activated guardian, slot 2 a duplicate).
DEMONSTRATION re-signs the roster (builder key `matrix:o-reg-cred`) with
`guardian_id = content_addr(guardian record)` (equal to the on-chain `0x12`
commitment) in both `retain_active` entries and recommits the `0x0f` frame:
the retained guardian is lost (no active slot). CONTROL is the published
vector and its re-signed copy with `guardian_id = id(record)`: slot 1 active.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 159, "slot outpoint `(active_outpoint, guardian_id)`")
h.assert_text(SPEC4, 159, "Both the outpoint and the original `guardian_id` MUST match.")
h.assert_text("schemas/guardian.schema.json", 236, '"required": ["slot", "action", "active_outpoint", "guardian_id"]')
h.assert_text("schemas/guardian.schema.json", 241, '"guardian_id": { "$ref": "common.schema.json#/$defs/Hex64" }')
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 47, "**Object Identifier (`id`):** `SHA256(payload_bytes)`")
h.assert_text("spec/SPEC-01-wire-and-crypto.md", 47, "**Content Address (`content_addr`):** `SHA256(signed_bytes)`")

# The term is used exactly once in the prose rulebook and never defined.
hits = []
for pattern in ("spec/*.md", "profiles/*.md", "vectors/RUNNERS.md", "CONFORMANCE.md", "registry/*.json"):
    for path in sorted(h.ROOT.glob(pattern)):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "guardian_id" in line:
                hits.append(f"{path.relative_to(h.ROOT)}:{n}")
h.check(hits == [f"{SPEC4}:159"], "SETUP", f"prose/registry occurrences of guardian_id: {hits}")
actions = {a["code"]: a["commitment"] for a in h.load_json("registry/opreturn-actions.json")["actions"]}
h.check(actions["0x12"] == "content_addr(seallink-guardian/1)" and actions["0x0d"] == "content_addr(seallink-guardian/1)"
        and actions["0x0e"] == "id(seallink-guardian/1)", "SETUP",
        "the chain anchors guardian records by content_addr (0x12, 0x0d) and by id (0x0e)")

base = h.find_case("d19-mc3-roster-duplicate-retain-active-slot2-burned")
ob0 = base["inputs"]["origin_bundle"]
g1 = ob0["guardian_records"][0]
gid_pub = ob0["roster_records"][0]["payload"]["slots"][0]["guardian_id"]
h.check(gid_pub == sl.object_id(g1["payload"]) != sl.content_addr(g1), "SETUP", "published roster uses guardian_id = id(record)")
anchor_comms = [sl.decode_opreturn(bytes.fromhex(o["script_pubkey_hex"]))["commitment"]
                for tx in base["inputs"]["chain"]["txs"].values() for o in (tx.get("outputs") or {}).values()
                if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b12")]
h.check(anchor_comms == [sl.content_addr(g1)], "SETUP", "the slot-1 0x12 anchor commits content_addr(record)")

sk = sl.deterministic_privkey("matrix:o-reg-cred")
h.check(ob0["roster_records"][0]["signatures"]["sigs"][0]["pk"] == sl.xonly_pubkey(sk), "SETUP", "roster signed by the builder issuer key")


def with_guardian_id(gid):
    c = copy.deepcopy(base)
    ob = c["inputs"]["origin_bundle"]
    old_ca = sl.content_addr(ob["roster_records"][0])
    payload = copy.deepcopy(ob["roster_records"][0]["payload"])
    for slot in payload["slots"]:  # both retain_active entries name the same 0x12 guardian
        slot["guardian_id"] = gid
    new = sl.sign_envelope(payload, [sk])
    ob["roster_records"] = [new]
    n = 0
    for tx in c["inputs"]["chain"]["txs"].values():
        for o in (tx.get("outputs") or {}).values():
            spk = o.get("script_pubkey_hex", "")
            if spk.startswith("6a05534c4e4b0f") and sl.decode_opreturn(bytes.fromhex(spk))["commitment"] == old_ca:
                o["script_pubkey_hex"] = sl.encode_opreturn(0x0F, sl.content_addr(new)).hex()
                n += 1
    assert n == 1
    c["inputs"]["expect_slot_states"] = {"1": "contested_burned", "2": "contested_burned"}
    return c


demo = h.run_case(with_guardian_id(sl.content_addr(g1)))
h.check(demo == ("ADMIT_WARD", None), "DEMONSTRATION",
        f"retain_active with guardian_id = content_addr(record) (the 0x12 commitment) -> {demo} with slots 1 and 2 contested_burned; "
        "the rulebook never says which 32-byte identifier guardian_id is")

ctrl = h.run_case(base)
resigned = with_guardian_id(gid_pub)
resigned["inputs"]["expect_slot_states"] = {"1": "active", "2": "contested_burned"}
ctrl2 = h.run_case(resigned)
h.check(ctrl == ("ADMIT_WARD", None) and ctrl2 == ("ADMIT_WARD", None), "CONTROL",
        f"guardian_id = id(record): published vector -> {ctrl}, re-signed copy -> {ctrl2}, slot 1 active")

h.done("H-S3-10")
