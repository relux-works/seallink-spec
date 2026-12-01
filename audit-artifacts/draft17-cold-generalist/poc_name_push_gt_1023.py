#!/usr/bin/env python3
"""PoC (sub-audit A, re-verified by the lead auditor) (rule-level): SPEC-02:130 -- "A consensus-valid minimal OP_PUSHDATA2 value push of 521..1023 bytes passes
script parsing and refuses value validation with NAME_VALUE_INVALID, whereas any non-minimal push or push > 1023
bytes refuses CHAIN_SCRIPT_UNSUPPORTED." tools/seallink_ref.py:2320-2354 (_read_push) has no 1023 cap, so
parse_name_output accepts a 1024+ byte value and the verifier (seallink_verifier.py:2531-2540) later returns
NAME_VALUE_INVALID instead of CHAIN_SCRIPT_UNSUPPORTED (same for the `script_parse` runner: no parse error)."""
import struct, sys
ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[2])
sys.path.insert(0, f"{ROOT}/tools")
import seallink_ref as sl  # code side only

def prose_parse(spk):  # minimal prose rule for the value push of an OP_NAME_UPDATE script
    name_len = spk[1]; pos = 2 + name_len
    op = spk[pos]
    n = struct.unpack("<H", spk[pos + 1:pos + 3])[0] if op == 0x4d else None
    if op == 0x4d and (n <= 0xff or n > 1023):
        return "CHAIN_SCRIPT_UNSUPPORTED"
    return "parse-ok (then NAME_VALUE_INVALID if > 520)"

name = b"id/alice"
for n in (1023, 1024):
    val = (b'{"a":"' + b"x" * n)[:n - 2] + b'"}'
    spk = b"\x53" + bytes([len(name)]) + name + b"\x4d" + struct.pack("<H", len(val)) + val + b"\x6d\x75" + b"\x00\x14" + b"\x11" * 20
    try:
        sl.parse_name_output(spk); code = "parse-ok"
    except ValueError as e:
        code = str(e)
    print(f"value push {len(val)}B: prose={prose_parse(spk):45s} code={code}")

if prose_parse(spk).startswith("CHAIN_SCRIPT_UNSUPPORTED") and code == "parse-ok":
    print("\nCONFIRMED: >1023-byte name value push parses (later NAME_VALUE_INVALID) instead of CHAIN_SCRIPT_UNSUPPORTED (SPEC-02:130).")
    sys.exit(1)
print("not reproduced")
