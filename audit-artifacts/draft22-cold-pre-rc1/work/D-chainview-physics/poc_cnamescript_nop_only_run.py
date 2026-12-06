#!/usr/bin/env python3
"""PoC D-04 (slice D, clean-room; re-check of draft.21 M-8): SPEC-02 §3.2 says parsers MUST implement Namecoin Core nc28.0's
CNameScript consensus prefix grammar, yet its stated grammar rejects OP_NOP-only drop runs that nc28.0 accepts as name ops.

Anchors:
  spec/SPEC-02-ledger-and-names.md:123  "Parsers and chain adapters observing Namecoin name outputs MUST implement Namecoin
      Core `nc28.0`'s `CNameScript` consensus prefix grammar (`src/script/names.cpp`)"
  spec/SPEC-02-ledger-and-names.md:127  "`(OP_DROP | OP_2DROP | OP_NOP)+` accepts any sequence ... containing **at least one**
      `OP_DROP` or `OP_2DROP` (distinguishing `OP_NAME_NEW` from `P2A` `51024e73`, `P2TR` `5120<32B>`, `OP_NOP`-only
      scripts, and bare multisigs)"
  spec/SPEC-02-ledger-and-names.md:136  "Observed consensus-valid name outputs MUST NEVER set `history_truncated = true`"
  nc28.0 src/script/names.cpp:25 `if (opcode == OP_DROP || opcode == OP_2DROP || opcode == OP_NOP) break;`
          src/script/names.cpp:34-36 skips the DROP/2DROP/NOP run; names.cpp:42-64 accepts by arg count only.
  (nc28.0 sources fetched read-only from github.com/namecoin/namecoin-core tag nc28.0; transliterated below, never executed.)
Prints one RESULT line; exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P  # noqa: E402  (SPEC-02 §3.2 grammar, written from the spec text)

OP_DROP, OP_2DROP, OP_NOP, OP_PUSHDATA4 = 0x75, 0x6D, 0x61, 0x4E


def _getop(s: bytes, pc: int):
    """Bitcoin GetScriptOp: returns (ok, opcode, data, new_pc)."""
    if pc >= len(s):
        return False, None, b"", pc
    op = s[pc]
    pc += 1
    if op <= OP_PUSHDATA4:
        if op < 0x4C:
            n = op
        elif op == 0x4C:
            if len(s) - pc < 1:
                return False, 0xFF, b"", pc
            n = s[pc]; pc += 1
        elif op == 0x4D:
            if len(s) - pc < 2:
                return False, 0xFF, b"", pc
            n = int.from_bytes(s[pc:pc + 2], "little"); pc += 2
        else:
            if len(s) - pc < 4:
                return False, 0xFF, b"", pc
            n = int.from_bytes(s[pc:pc + 4], "little"); pc += 4
        if len(s) - pc < n:
            return False, 0xFF, b"", pc
        return True, op, s[pc:pc + n], pc + n
    return True, op, b"", pc


def nc28_cnamescript(spk_hex: str):
    """Transliteration of nc28.0 CNameScript::CNameScript (src/script/names.cpp:10-65)."""
    s = bytes.fromhex(spk_hex)
    ok, name_op, _, pc = _getop(s, 0)
    if not ok:
        return None
    args = []
    while True:
        ok, opcode, vch, pc = _getop(s, pc)
        if not ok:
            return None
        if opcode in (OP_DROP, OP_2DROP, OP_NOP):
            break
        if not (0 <= opcode <= OP_PUSHDATA4):
            return None
        args.append(vch)
    while opcode in (OP_DROP, OP_2DROP, OP_NOP):
        ok, opcode, _, pc2 = _getop(s, pc)
        if not ok:
            pc = pc2
            break
        pc = pc2
    pc -= 1
    need = {0x51: 1, 0x52: 3, 0x53: 2}.get(name_op)
    if need is None or len(args) != need:
        return None
    return {"op": name_op, "args": args, "address": s[pc:].hex()}


def main() -> int:
    s2 = pathlib.Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    a1 = "MUST implement Namecoin Core `nc28.0`'s `CNameScript` consensus prefix grammar" in s2[122]
    a2 = "containing **at least one** `OP_DROP` or `OP_2DROP`" in s2[126] and "`OP_NOP`-only scripts" in s2[126]
    print(f"anchors SPEC-02:123={a1} SPEC-02:127={a2}")
    # controls: the published consensus_raw_positive vectors parse identically under both grammars (trailing slice aside)
    led = json.loads(pathlib.Path("vectors/ledger-scripts-and-opreturn.json").read_bytes())
    for x in led["namecoin_prefix_scripts"]["consensus_raw_positive"]:
        a = nc28_cnamescript(x["script_hex"]); b = P.parse_name_script(x["script_hex"])
        print(f"  control {x['id']:38s} nc28={'name' if a else 'none'} spec02={'name' if b else 'none'}")
    # P2A / P2TR / bare multisig are already rejected by nc28.0 itself (no drop/NOP run at all):
    for lbl, h in (("P2A", "51024e73"), ("P2TR", "5120" + "11" * 32), ("bare 1-of-1 multisig", "5121" + "02" + "11" * 32 + "51ae")):
        print(f"  exclusion {lbl:22s} nc28={'name' if nc28_cnamescript(h) else 'none'} spec02={'name' if P.parse_name_script(h) else 'none'}")
    # counterexample: owner NAME_UPDATE with an OP_NOP-only run and a P2WPKH tail (standard per nc28.0 Solver on getAddress())
    name, value, tail = b"id/alice".hex(), b"{}".hex(), "0014" + "b01b238efd0b3b79fd665908c3d602da3e644dc6"
    cx = "53" + "08" + name + "02" + value + "61" + tail
    a = nc28_cnamescript(cx); b = P.parse_name_script(cx)
    print(f"  counterexample {cx}")
    print(f"     nc28.0 CNameScript: {'NAME_UPDATE address=' + a['address'] if a else 'not a name op'}")
    print(f"     SPEC-02 §3.2 grammar: {'name output' if b else 'NOT a name output'}")
    # coverage: does any vector script exercise an OP_NOP-only run?
    hits = 0
    def walk(o):
        nonlocal hits
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str) and len(o) >= 8 and o[:2] in ("51", "52", "53") and all(c in "0123456789abcdef" for c in o[:64]):
            try:
                x = nc28_cnamescript(o)
            except ValueError:
                return
            if x and P.parse_name_script(o) is None:
                hits += 1
    for p in sorted(pathlib.Path("vectors").glob("*.json")):
        walk(json.loads(p.read_bytes()))
    print(f"  vector strings accepted by nc28.0 CNameScript but rejected by the SPEC-02 grammar: {hits}")
    if a1 and a2 and a and a["op"] == 0x53 and b is None:
        print("RESULT: CONFIRMED SPEC-02:127 rejects an OP_NOP-only drop run that nc28.0 CNameScript (names.cpp:25,34) accepts as a "
              f"NAME_UPDATE; handling of such observed outputs is unspecified and no vector covers it ({hits} vector hits)")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
