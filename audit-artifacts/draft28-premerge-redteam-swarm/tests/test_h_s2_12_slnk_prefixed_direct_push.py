"""H-S2-12 -- Badge II, tier-3: whether an OP_RETURN whose data push has some other length but
begins with `SLNK` is an (invalid) SLNK frame or an ignorable foreign OP_RETURN is undefined.

Statement. SPEC-02 §5.2 defines the SLNK outer envelope as a script "starting with
`6a 05 534c4e4b <action:1B>`" and explicitly extends recognition to non-minimal
`OP_PUSHDATA1/2/4` pushes of the 5-byte `SLNK<action>` prefix ("as malformed SLNK frames rather
than ignoring them"); the only foreign prefix it tells parsers to ignore is `SLSC`. It never says
what a direct push of another length that begins with `SLNK` is (e.g. `6a 2a 'SLNK' 0b ...`, a
42-byte push). The reference `is_slnk_opreturn` recognizes only PUSH5 and the three non-minimal
5-byte pushes, so such an output on an owner-authored name update is silently ignored and live
resolution ADMITs; a clean-room parser that treats "an OP_RETURN carrying SLNK" as any
`SLNK`-prefixed data push must refuse CHAIN_FRAME_INVALID per the outer-envelope rule. The only
published `opreturn_ignored` item is the `SLSC` prefix, so this input class is unpinned.
Fail-closed vs ignore on a frame-like output that has no defined SLNK effect: tier-3.

Rulebook: spec/SPEC-02-ledger-and-names.md:224 (PUSH5 framing), :271 (only SLSC is ignored),
:274 (outer envelope: starting with `6a 05 534c4e4b`, non-minimal PUSHDATA of the 5-byte prefix
are malformed SLNK frames, any violation refuses CHAIN_FRAME_INVALID);
vectors/ledger-scripts-and-opreturn.json opreturn_ignored (SLSC only).
Code: tools/seallink_ref.py:3079-3093 (`is_slnk_opreturn`), tools/seallink_verifier.py:3604-3605
(only `is_slnk_opreturn` items are SLNK), :4750-4752 (frame_bad -> CHAIN_FRAME_INVALID).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

import seallink_ref as sl
import seallink_verifier as sv

h.assert_text("spec/SPEC-02-ledger-and-names.md", 274, "starting with `6a 05 534c4e4b <action:1B>`")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 274, "as malformed `SLNK` frames rather than ignoring them")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 271, "Every `SLNK` parser **MUST ignore** `OP_RETURN` outputs carrying `SLSC`")
ignored = [it["id"] for it in h.load_json("vectors/ledger-scripts-and-opreturn.json")["opreturn_ignored"]]
assert ignored == ["sibling-prefix-SLSC-ignored-by-SLNK-parser"], ignored

CV_SCHEMA = h.load_json("conformance/schemas/chainview.schema.json")
CASE = "d10-f3-name-history-opreturns-single-advisory-0x20-admit"
TX = "afe70a57c36f4a49725228fb09be88ea875599ff142310dfd3b50481be025304"
COMM = sl.sha256(b"h-s2-12").hex()

# 42-byte direct push that begins with SLNK and a 0x0b action byte (looks like a compromise break).
direct_42 = "6a2a" + (b"SLNK" + b"\x0b" + b"\x01" + bytes.fromhex(COMM) + b"\x00\x00\x00\x00").hex()
assert len(bytes.fromhex(direct_42)) == 44 and bytes.fromhex(direct_42)[2:6] == b"SLNK"
# Same 5-byte SLNK<action> prefix via non-minimal OP_PUSHDATA1 (explicitly malformed per SPEC-02:274).
pushdata1 = "6a4c05534c4e4b0b2a01" + COMM + "0000000000000000" + "00"


def with_frame(script_hex):
    case = h.find_case(CASE)
    ch = case["inputs"]["chain"]
    upd = ch["names"][case["inputs"]["name"]]["updates"][2]
    assert upd["txid"] == TX and upd["prev_input"]["sighash_bytes"] == [1]  # owner-authored SIGHASH_ALL self-update
    upd["opreturns"] = [{"script_pubkey_hex": script_hex, "value_sat": 0}]
    ch["txs"][TX]["outputs"]["1"] = {"script_pubkey_hex": script_hex, "value_sat": 0}
    assert sv.validate_against_schema(CV_SCHEMA, ch) is None
    return h.run_case(case)


h.check(h.run_case(h.find_case(CASE)) == ("ADMIT", None), "CONTROL", "published advisory-frame name history -> ADMIT")
h.check(sl.is_slnk_opreturn(bytes.fromhex(direct_42)) is False, "DEMONSTRATION",
        "reference does not classify a 42-byte direct push beginning 'SLNK' as an SLNK OP_RETURN")
got = with_frame(direct_42)
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"owner-authored update carrying 6a2a'SLNK'0b... -> {got} (ignored, not CHAIN_FRAME_INVALID)")
h.check(sl.is_slnk_opreturn(bytes.fromhex(pushdata1)) is True, "CONTROL", "non-minimal PUSHDATA1 SLNK prefix is recognized")
h.check(with_frame(pushdata1) == ("REFUSE", "CHAIN_FRAME_INVALID"), "CONTROL",
        "owner-authored update carrying 6a4c05'SLNK'0b... -> CHAIN_FRAME_INVALID (pinned by SPEC-02:274)")

h.done("H-S2-12")
