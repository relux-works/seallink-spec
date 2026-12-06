#!/usr/bin/env python3
"""PoC A-01 (MEDIUM): namecoin_prefix_scripts.positive[]/negative[] have no defined parse mode; 3 of 4 negative goldens
are consensus-valid CNameScripts, 2 of them 'remain valid' under SPEC-02 §3.2 rule 3 and under draft.23's own
runner-level vector, and the identical bytes of one negative are a PASS golden in consensus_raw_positive[].

Anchors (checked at run time):
  RUNNERS.md:17   suite inventory: "Namecoin prefix scripts (+/-, consensus `CNameScript`)"
  RUNNERS.md:306  positive[] PASS / negative[] REFUSE <expected_refusal> / consensus_raw_positive[] PASS
                  "binary-safe `CNameScript` parser" -- no parse mode stated for positive[]/negative[]
  SPEC-02 §3.2    rule 3: "alternative consensus drop forms matching (OP_DROP | OP_2DROP | OP_NOP)+ with minimal pushes and
                  valid SegWit v0 <trailing_script_pubkey> remain valid"
  security-conformance.json d23-fix04-cnamescript-alt-drop-3x-admit (name_resolve, ADMIT): owner-authored update with a
                  75 75 75 drop form + P2WPKH tail.
Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ledger as LG  # noqa: E402


def find(path, needle):
    for i, l in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if needle in l:
            return i
    return None


def main():
    a17 = find("vectors/RUNNERS.md", "Namecoin prefix scripts (+/-, consensus `CNameScript`)")
    a306 = find("vectors/RUNNERS.md", "`consensus_raw_positive[]` (`id = \"namecoin_prefix_scripts.consensus_raw_positive#<item.id>\"`, `PASS`, binary-safe `CNameScript` parser")
    r3 = find("spec/SPEC-02-ledger-and-names.md", "alternative consensus drop forms matching `(OP_DROP | OP_2DROP | OP_NOP)+` with minimal pushes and valid SegWit v0 `<trailing_script_pubkey>` remain valid")
    std = find("spec/SPEC-02-ledger-and-names.md", "and standard wallet drop forms:")
    print("anchors: RUNNERS.md:%s, RUNNERS.md:%s, SPEC-02:%s (rule 3), SPEC-02:%s ('SealLink-authored ... standard wallet drop forms')" % (a17, a306, r3, std))
    if not (a17 and a306 and r3):
        print("RESULT: NOT-CONFIRMED anchor text changed")
        return 1
    line306 = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()[a306 - 1]
    mode_stated = any(w in line306.split("`negative[]`")[0] for w in ("SealLink-authored", "standard wallet", "strict"))
    led = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    nps = led["namecoin_prefix_scripts"]
    cons_pos = {it["script_hex"]: it["id"] for it in nps["consensus_raw_positive"]}
    flips, rule3 = [], []
    for it in nps["negative"]:
        s = bytes.fromhex(it["script_hex"])
        p = LG.cnamescript_parse(s)
        t = p["trailing"] if p else b""
        segwit = p is not None and ((len(t) == 22 and t[:2] == b"\x00\x14") or (len(t) == 34 and t[:2] == b"\x00\x20"))
        minimal = p is not None and all(LG.minimal_push(rp, x) for rp, x in zip(p["pushes"], p["args"]))
        print("negative#%-28s expected %s/%s | consensus CNameScript parse: %s | drops=%s minimal=%s segwit_tail=%s | identical bytes in consensus_raw_positive: %s"
              % (it["id"], "REFUSE", it["expected_refusal"], "ok" if p else "fail", p["drops"].hex() if p else "-", minimal, segwit,
                 cons_pos.get(it["script_hex"], "-")))
        if p is not None and minimal and segwit:
            flips.append(it["id"])
            if p["op"] != "NAME_NEW" and p["drops"] != LG.STANDARD_DROPS[p["op"]]:
                rule3.append(it["id"])
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    c = next(x for x in sec["cases"] if x["id"] == "d23-fix04-cnamescript-alt-drop-3x-admit")
    ups = c["inputs"]["chain"]["names"][c["inputs"]["name"]]["updates"]
    alt = [LG.cnamescript_parse(bytes.fromhex(u["output_script_hex"])) for u in ups]
    alt_drops = [p["drops"].hex() for p in alt if p]
    print("runner vector d23-fix04-cnamescript-alt-drop-3x-admit: expected %s; drop forms on its name history: %s; sighash %s"
          % (c["expected_verdict"], alt_drops, [u.get("prev_input", {}).get("sighash_bytes") for u in ups]))
    shared = [cons_pos[it["script_hex"]] for it in nps["negative"] if it["script_hex"] in cons_pos]
    ok = (not mode_stated) and len(rule3) >= 2 and bool(shared) and c["expected_verdict"] == "ADMIT" and "757575" in alt_drops
    if ok:
        print("RESULT: CONFIRMED RUNNERS:306 states no parse mode for namecoin_prefix_scripts.negative[]; %d of 4 REFUSE goldens %s are consensus-valid "
              "minimal-push SegWit-tail CNameScripts (RUNNERS:17 calls the section 'consensus CNameScript'); %s use alternative drop forms that "
              "SPEC-02:%d rule 3 and runner vector d23-fix04-cnamescript-alt-drop-3x-admit (ADMIT) treat as valid; negative#nc-noncanonical-drop-drop "
              "is byte-identical to PASS golden %s" % (len(flips), flips, rule3, r3, shared))
        return 0
    print("RESULT: NOT-CONFIRMED parse mode stated or no contradicting golden")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        sys.exit(2)
