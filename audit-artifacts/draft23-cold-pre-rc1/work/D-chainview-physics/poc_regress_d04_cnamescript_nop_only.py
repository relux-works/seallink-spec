#!/usr/bin/env python3
"""Regression check (slice D, draft.23, clean-room) of draft.22 D-04 / R22-5 M-11 (fixed by D23-FIX-04 per CHANGELOG.md:13).
Original draft.22 docstring follows.
PoC D-04 (slice D, clean-room; re-check of draft.21 M-8): SPEC-02 §3.2 says parsers MUST implement Namecoin Core nc28.0's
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
    fixed = "accepts any non-empty sequence (`>= 1` opcode)" in s2[126] and "mainnet-standard `OP_NOP`-only separators" in s2[126]
    print(f"anchors SPEC-02:123={a1}; SPEC-02:127 now accepts any non-empty (OP_DROP|OP_2DROP|OP_NOP)+ run incl. OP_NOP-only: {fixed}")
    led = json.loads(pathlib.Path("vectors/ledger-scripts-and-opreturn.json").read_bytes())
    agree = 0
    for x in led["namecoin_prefix_scripts"]["consensus_raw_positive"] + led["namecoin_prefix_scripts"]["positive"]:
        a = nc28_cnamescript(x["script_hex"]); b = P.parse_name_script(x["script_hex"])
        agree += (bool(a) == bool(b)) and (not a or a["address"] == b["trailing"].hex())
    print(f"  published name-script goldens parsed identically by nc28.0 transliteration and the SPEC-02 grammar: {agree}")
    excl_ok = True
    for lbl, h in (("P2A", "51024e73"), ("P2TR", "5120" + "11" * 32), ("bare 1-of-1 multisig", "5121" + "02" + "11" * 32 + "51ae")):
        a, b = nc28_cnamescript(h), P.parse_name_script(h)
        excl_ok &= (a is None and b is None)
        print(f"  exclusion {lbl:22s} nc28={'name' if a else 'none'} spec02={'name' if b else 'none'}")
    name, value, tail = b"id/alice".hex(), b"{}".hex(), "0014" + "b01b238efd0b3b79fd665908c3d602da3e644dc6"
    cx = "53" + "08" + name + "02" + value + "61" + tail
    a = nc28_cnamescript(cx); b = P.parse_name_script(cx)
    same = bool(a) and bool(b) and a["address"] == b["trailing"].hex()
    print(f"  OP_NOP-only NAME_UPDATE {cx[:40]}..: nc28={'name' if a else 'none'} spec02={'name' if b else 'none'} same_tail={same}")
    nop_only = 0; diverge = 0; where = []
    def walk(o, path):
        nonlocal nop_only, diverge
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, path + "." + k)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path)
        elif isinstance(o, str) and len(o) >= 8 and o[:2] in ("51", "52", "53") and all(c in "0123456789abcdef" for c in o[:64]):
            try:
                x = nc28_cnamescript(o); y = P.parse_name_script(o)
            except ValueError:
                return
            if bool(x) != bool(y):
                diverge += 1
            if y and set(y["sep"]) == {0x61}:
                nop_only += 1
                if len(where) < 5:
                    where.append(path)
    for p in sorted(pathlib.Path("vectors").glob("*.json")):
        walk(json.loads(p.read_bytes()), p.name)
    print(f"  vector strings where nc28.0 and SPEC-02 grammar disagree: {diverge}; OP_NOP-only-separator name scripts in vectors: {nop_only} {where}")
    if fixed and same and excl_ok and diverge == 0:
        print(f"RESULT: NOT-CONFIRMED draft.22 D-04 is fixed in text: SPEC-02:127 now matches nc28.0 (OP_NOP-only accepted, P2A/P2TR/multisig excluded, 0 divergences); runner-level vector coverage of OP_NOP-only scripts = {nop_only}")
        return 1
    print("RESULT: CONFIRMED SPEC-02 grammar still diverges from nc28.0 CNameScript")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
