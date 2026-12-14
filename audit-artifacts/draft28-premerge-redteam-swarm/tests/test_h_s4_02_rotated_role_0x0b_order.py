"""H-S4-02 — Badge II, tier-3: revocable issuer with a rotated live role AND a 0x0b cutoff — CRED_ISSUER_CLOSED vs the (6e) rotation code.

Statement. SPEC-05 §4.2 step 6 (`verify_issuer_role_at_height`) "Executes in
exact numbered order": (6e) "fail on role-policy resolution mismatch
(`NAME_OWNER_MISMATCH` / `NAME_ROLE_CHANGED` / `WIRE_SIGNATURE`)" comes before
(6g), the `0x0b` cutoff check, and (6g) explicitly covers `revocable` objects
that resolve `link.<role>` "at `resolve_height = tip` in 6b–6d". The
unnumbered preamble of the same section says, for revocable `0x04`/`0x09`
records, "If the live role changed or disappeared, authenticate against the
issuer pin and evaluate any confirmed `0x0b` cutoff before reporting the
rotation. Persist and return `CRED_ISSUER_CLOSED` ...", and RUNNERS §3.3
repeats that. For a revocable credential signed by retired key A (anchored at
749500, after A's first activation) whose issuer later rotated A -> B (749600)
and published `0x0b(A, h_c = 749400)`, the numbered order yields the (6e)
live-mismatch code (the reference's own (6e) code for this rotation is
`WIRE_SIGNATURE`, as the CONTROL shows) and the preamble yields
`CRED_ISSUER_CLOSED`. The reference
follows the preamble. No published vector pins this input class (the published
0x0b-plus-rotation vectors are `eternal`, resolved at `h_anchor`, and the
`d28-revocable-role-*` vectors carry no rotation or break). A clean-room
implementation following "exact numbered order" diverges on the refusal code.

Rulebook citations:
- spec/SPEC-05-contracts-and-credentials.md:124 — "If the live role changed or disappeared, authenticate against the issuer pin and evaluate any confirmed `0x0b` cutoff before reporting the rotation."
- spec/SPEC-05-contracts-and-credentials.md:131 — "Executes in exact numbered order" ... "(6e) fail on role-policy resolution mismatch (`NAME_OWNER_MISMATCH` / `NAME_ROLE_CHANGED` / `WIRE_SIGNATURE`)" ... "(6g)"
- vectors/RUNNERS.md:187 — "Check the first active height and compromise cutoff before returning a live rotation mismatch."
- vectors/RUNNERS.md:223 — "in exact `SPEC-05 §4.2 Step 6` order"
Code citations:
- tools/seallink_verifier.py:5523-5547 (revocable + resolve_at_tip: first-active-height scan; live NAME_ROLE_CHANGED/WIRE_SIGNATURE deferred into `live_error`)
- tools/seallink_verifier.py:5581-5617 (0x0b cutoff evaluated before `return live_error`)

Inputs: chain of the published vector `accept-0x0b-retired-key-a-at-cutoff-refuse`
(issuer id/issuer-rot: link.cred A since 748000; owner-authored update at
749600 rotating to B and carrying 0x0b(A, h_c=749400)); its key-A credential
re-issued as `revocable` (adds a `revocation_seal`; re-signed with builder key
"branch:0x0b-cred-key-A") and run through the public `issuer_role` runner with
`resolve_at_tip = true`, role `cred`.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC = "spec/SPEC-05-contracts-and-credentials.md"
h.assert_text(SPEC, 124, "If the live role changed or disappeared, authenticate against the issuer pin and evaluate any confirmed `0x0b` cutoff before reporting the rotation.")
h.assert_text(SPEC, 131, "Executes in exact numbered order")
h.assert_text(SPEC, 131, "(6e) fail on role-policy resolution mismatch (`NAME_OWNER_MISMATCH` / `NAME_ROLE_CHANGED` / `WIRE_SIGNATURE`)")
h.assert_text(SPEC, 131, "even when `revocable` resolves issuer name, `link.<role>`, and origin at `resolve_height = tip` in 6b–6d")
h.assert_text("vectors/RUNNERS.md", 187, "Check the first active height and compromise cutoff before returning a live rotation mismatch.")
h.assert_text("vectors/RUNNERS.md", 223, "in exact `SPEC-05 §4.2 Step 6` order")

KEY_A = sl.deterministic_privkey("branch:0x0b-cred-key-A")
src = h.find_case("accept-0x0b-retired-key-a-at-cutoff-refuse")
h.check(h.run_case(copy.deepcopy(src)) == ("REFUSE", "CRED_ISSUER_CLOSED"), "SETUP",
        "published eternal twin (resolved at h_anchor=749500) refuses CRED_ISSUER_CLOSED")
chain = src["inputs"]["chain"]
cred_p = copy.deepcopy(src["inputs"]["credential"]["payload"])
h.check(cred_p["issuer"]["role_policy"] == {"m": 1, "pks": [sl.xonly_pubkey(KEY_A)]}, "SETUP", "credential signer = key A")
upd = chain["names"][cred_p["issuer"]["name"]]["updates"]
h.check(upd[-1]["confirmed_height"] == 749600 and upd[-1].get("opreturn_hex", "").startswith("6a05534c4e4b0b"),
        "SETUP", "issuer history: rotation A->B with 0x0b frame at 749600 (h_c = 749400)")

cred_p["lifecycle"] = "revocable"
cred_p["revocation_seal"] = {"script_policy": {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("s4-audit:rev-seal"))},
                             "txid": sl.sha256(b"s4-audit:rev-seal-tx").hex(), "vout": 0}
cred_env = sl.sign_envelope(cred_p, [KEY_A])


def issuer_role(anchor_height):
    return h.run_case({
        "id": "s4-h-s4-02", "runner": "issuer_role", "module": "core",
        "inputs": {"anchor_height": anchor_height, "chain": copy.deepcopy(chain), "envelope": cred_env,
                   "issuer_pin": cred_p["issuer"], "resolve_at_tip": True, "role": "cred"},
    })


demo = issuer_role(749500)
h.check(demo == ("REFUSE", "CRED_ISSUER_CLOSED"), "DEMONSTRATION",
        f"revocable, live role rotated A->B, 0x0b(A,h_c=749400), anchor 749500 -> {demo}; SPEC-05:124 preamble gives "
        "CRED_ISSUER_CLOSED, SPEC-05:131 exact numbered order (6e before 6g) gives the 6e rotation code")

ctrl = issuer_role(749300)
h.check(ctrl == ("REFUSE", "WIRE_SIGNATURE"), "CONTROL",
        f"same input anchored before the cutoff (749300 < h_c) -> {ctrl}: the (6e) live-rotation code; both readings agree")

h.done("H-S4-02")
