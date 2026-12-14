"""H-S2-14 -- Badge II, tier-3: `expiry_height` / `expires_at_height` are undefined, and the
only published value makes RUNNERS' "anchored at h_anchor <= expiry_height remain valid" admit
an anchor that SPEC-02's liveness rule refuses.

Statement. SPEC-02 §2.1: a name is live at height H iff its latest update height h satisfies
H < h + D (NAME_EXPIRED otherwise). RUNNERS §2.3 adds that "historical eternal and log_tracked
credentials, notary acts, and releases anchored at `h_anchor <= expiry_height` remain valid", but
neither prose nor the schema defines `expiry_height` or the ChainView field `expires_at_height`.
The one published fixture that sets the field (`d7-d6-eternal-credential-subject-name-pin-at-h-anchor-admit`)
uses `expires_at_height = h + D` (777000 = 741000 + 36000), i.e. the first expired height. Moving
that fixture's 0x09 anchor to exactly 777000 makes the reference refuse NAME_EXPIRED (it follows
SPEC-02 H < h + D), whereas the RUNNERS sentence read with the fixture's own
`expires_at_height` keeps the credential valid. A clean-room reader can pick either. The
reference ignores the advisory `expired` / `expires_at_height` snapshot fields entirely. No
published vector pins the credential-anchor-at-exact-expiry class: tier-3.

Rulebook: spec/SPEC-02-ledger-and-names.md:51 (live iff H < h + D); vectors/RUNNERS.md:140
(expired reflects tip >= h + D; h_anchor <= expiry_height remain valid);
conformance/schemas/chainview.schema.json:162-163 (`expired`, `expires_at_height`, no semantics).
Code: tools/seallink_verifier.py:4640-4643 (`eval_h >= target_h + D` -> NAME_EXPIRED); no reader
of `expired` / `expires_at_height` in tools/seallink_verifier.py.
"""
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

import seallink_verifier as sv

h.assert_text("spec/SPEC-02-ledger-and-names.md", 51, "satisfies `H < h + D` (`NAME_EXPIRED` otherwise)")
h.assert_text("vectors/RUNNERS.md", 140, "anchored at `h_anchor <= expiry_height` remain valid")
h.assert_text("conformance/schemas/chainview.schema.json", 163, "\"expires_at_height\"")

CV_SCHEMA = h.load_json("conformance/schemas/chainview.schema.json")
CASE = "d7-d6-eternal-credential-subject-name-pin-at-h-anchor-admit"


def anchored_at(height):
    case = h.find_case(CASE)
    ch = case["inputs"]["chain"]
    tx = ch["txs"][case["inputs"]["anchor_txid"]]
    old = tx["block_hash"]
    new = hashlib.sha256(f"h-s2-14-block-{height}".encode()).hexdigest()
    ch["blocks"][new] = height
    tx["block_hash"], tx["confirmed_height"] = new, height
    if not any(t.get("block_hash") == old for t in ch["txs"].values()):
        ch["blocks"].pop(old, None)
    assert sv.validate_against_schema(CV_SCHEMA, ch) is None
    return case, h.run_case(case)


base = h.find_case(CASE)
rec = base["inputs"]["chain"]["names"]["id/grad-d6"]
last_h = max(u["confirmed_height"] for u in rec["updates"])
D = 36000
assert rec["expired"] is True and rec["expires_at_height"] == last_h + D == 777000

h.check(h.run_case(base) == ("ADMIT", None), "CONTROL", "published fixture (anchor at 745000) -> ADMIT")
_, got_last_live = anchored_at(last_h + D - 1)
h.check(got_last_live == ("ADMIT", None), "CONTROL", f"anchor at h + D - 1 = {last_h + D - 1} -> {got_last_live}")
_, got_eq = anchored_at(rec["expires_at_height"])
h.check(got_eq == ("REFUSE", "NAME_EXPIRED"), "DEMONSTRATION",
        f"anchor at the fixture's own expires_at_height {rec['expires_at_height']} -> {got_eq}; "
        "RUNNERS:140 'h_anchor <= expiry_height remain valid' with expiry_height = expires_at_height admits it")

h.done("H-S2-14")
