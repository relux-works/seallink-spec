#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
the Trace 08 "live BIP-68 CSV `delay_blocks = 65535`" step never executes the CSV opcode, so nc28.0 never evaluated the
`03ffff00` CScriptNum operand; and the `h + 127` rejection reason the README quotes is neither asserted exactly nor recorded.

Claims under test
  * conformance/traces-regtest/README.md:27  "Live BIP-68 `CScriptNum` `delay_blocks = 65535` funding + cancel spend AND `delay_blocks = 128`
      (... rejected by `nc28.0` at `h + 127` with `non-BIP68-final`, accepted & mined at `h + 128`)" -> "`CSV 65535` & `CSV 128` ... -> `PASS`"
  * README.md:61 "Trace 08 covering BIP-68 CSV `65535`/`128`";  CHANGELOG.md:38 "proving BIP-68 CSV `65535`/`128`"
  * conformance/traces-regtest/README.md:39  "All raw transaction hexes, txids, witnessScripts, negative-control rejection reasons ... are recorded"
Reality (conformance/traces-regtest/run_traces_regtest.py)
  * L3986-3989: the only spend of the 65535 output is `selectors=[b"\\x01"]`, signer=disposer -> script path `OP_IF <disposer> OP_CHECKSIG`;
    the `OP_ELSE ... 03ffff00 OP_CHECKSEQUENCEVERIFY ...` branch is skipped by the interpreter. A witnessScript whose CSV operand is
    garbage is spendable in exactly the same way (shown below with a model of the script rules).
  * L4016-4021: the h+127 rejection is accepted if the node says `non-BIP68-final` OR `mandatory-script-verify-flag-failed`, and only a
    boolean (`csv_128_rejected_at_127`) is written to observed-traces.json; no raw tx / witnessScript / reason is recorded for Trace 08.

The script walk below is a small model of Bitcoin Script IF/ELSE + BIP-112 (not nc28.0 itself): it re-builds the harness transactions
with the harness's own deterministic keys and tx builder and verifies the real ECDSA signatures with tools/seallink_ref.py.
Nothing in the audited checkout is modified and nothing is written. Exit status: 0 iff the issue reproduces.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
TR = ROOT / "conformance" / "traces-regtest"
RUNNER = TR / "run_traces_regtest.py"
sys.path.insert(0, str(ROOT / "tools"))
_spec = importlib.util.spec_from_file_location("rtr_audit_copy", RUNNER)
rtr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rtr)  # functions only; main() is not invoked, no node is contacted
sl, kp, build_signed_tx = rtr.sl, rtr.kp, rtr.build_signed_tx
SEAL_SAT, FEE_SAT = rtr.SEAL_SAT, rtr.FEE_SAT

OP = {0x63: "OP_IF", 0x67: "OP_ELSE", 0x68: "OP_ENDIF", 0xAC: "OP_CHECKSIG", 0xB2: "OP_CHECKSEQUENCEVERIFY", 0x75: "OP_DROP"}
SEQ_DISABLE, SEQ_TYPE, SEQ_MASK = 1 << 31, 1 << 22, 0xFFFF
results: list[bool] = []


def check(ok: bool, msg: str) -> bool:
    print(f"   [{'CONFIRMED' if ok else 'NOT-REPRODUCED'}] {msg}")
    results.append(ok)
    return ok


def scriptnum(b: bytes) -> int:
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        v = -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def parse_script(ws: bytes) -> list[tuple[str, bytes]]:
    out, i = [], 0
    while i < len(ws):
        op = ws[i]
        i += 1
        if 1 <= op <= 75:
            out.append(("PUSH", ws[i : i + op]))
            i += op
        elif 0x51 <= op <= 0x60:
            out.append(("PUSH", bytes([op - 0x50])))
        elif op in OP:
            out.append((OP[op], b""))
        else:
            raise ValueError(f"opcode 0x{op:02x} outside the guardian_slot_pending template")
    return out


def run_p2wsh_input(raw_hex: str, in_idx: int, value_sat: int) -> tuple[bool, str, list[str]]:
    """Model of SegWit-v0 P2WSH script execution for the guardian_slot_pending template (IF/ELSE, CHECKSIG, BIP-112 CSV, DROP)."""
    tx = sl.parse_raw_tx(bytes.fromhex(raw_hex))
    vin = tx["vin"][in_idx]
    wit = list(vin["witness"])
    ws, stack = wit[-1], wit[:-1]
    executed: list[str] = []
    cond: list[bool] = []
    for name, data in parse_script(ws):
        live = all(cond)
        if name == "OP_IF":
            if live:
                top = stack.pop()
                if top not in (b"", b"\x01"):
                    return False, "MINIMALIF", executed
                cond.append(top == b"\x01")
                executed.append("OP_IF")
            else:
                cond.append(False)
            continue
        if name == "OP_ELSE":
            cond[-1] = not cond[-1] if all(cond[:-1]) else False
            continue
        if name == "OP_ENDIF":
            cond.pop()
            continue
        if not live:
            continue  # non-executed branch: opcodes and pushes are skipped, operands are never interpreted
        if name == "PUSH":
            stack.append(data)
            executed.append(f"PUSH({data.hex() if len(data) <= 4 else data.hex()[:8] + '..'})")
        elif name == "OP_CHECKSIG":
            pk, sig = stack.pop(), stack.pop()
            z = sl.compute_bip143_sighash(tx, in_idx, ws, value_sat, sig[-1] if sig else 1)
            ok, _ = sl.secp256k1_ecdsa_verify_bip66(z, pk.hex(), sig)
            stack.append(b"\x01" if ok else b"")
            executed.append("OP_CHECKSIG")
        elif name == "OP_CHECKSEQUENCEVERIFY":
            executed.append("OP_CHECKSEQUENCEVERIFY")
            if len(stack[-1]) > 5:
                return False, "CSV operand longer than 5 bytes", executed
            n = scriptnum(stack[-1])
            if n < 0:
                return False, "Negative locktime", executed
            if not n & SEQ_DISABLE:
                seq = vin["sequence"]
                if tx["version"] < 2 or seq & SEQ_DISABLE or (n & SEQ_TYPE) != (seq & SEQ_TYPE) or (n & SEQ_MASK) > (seq & SEQ_MASK):
                    return False, "Locktime requirement not satisfied", executed
        elif name == "OP_DROP":
            stack.pop()
            executed.append("OP_DROP")
    ok = len(stack) == 1 and stack[0] == b"\x01"
    return ok, "ok" if ok else "script evaluated false / unclean stack", executed


def policy(delay: int, d, c, g) -> dict:
    return {"delay_blocks": delay, "keys": {"challenger": c["comp"], "disposer": d["comp"], "guardian": g["comp"]}, "kind": "branch", "template": "guardian_slot_pending"}


def spend(ws: bytes, signer, selectors: list[bytes], sequence: int | None, version: int = 2) -> str:
    inp = {"txid": "ab" * 32, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": ws, "signer": signer, "selectors": selectors}
    if sequence is not None:
        inp["sequence"] = sequence
    return build_signed_tx([inp], [(SEAL_SAT - FEE_SAT, kp("cluster-funder")["p2wpkh_spk"])], version=version)[1]


def main() -> int:
    print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.\n")
    src = RUNNER.read_text(encoding="utf-8")
    d, c, g = kp("t8-csv-disp"), kp("t8-csv-chal"), kp("t8-csv-guard")
    _, ws_65535 = sl.compile_script_policy(policy(65535, d, c, g))
    _, ws_128 = sl.compile_script_policy(policy(128, d, c, g))
    names = {d["comp"]: "<disposer>", c["comp"]: "<challenger>", g["comp"]: "<guardian>"}
    pretty = " ".join(names.get(x.hex(), f"PUSH({x.hex()})") if n == "PUSH" else n for n, x in parse_script(ws_65535))

    print("== 1. What the harness does with the 65535 output (static) ==")
    print(f"   witnessScript (rebuilt from the harness's deterministic keys): {pretty}")
    cancel_stmt = '"kind": "p2wsh_single_key_branch", "witness_script": ws_65535, "signer": disp_k, "selectors": [b"\\x01"]}'
    n_spends = src.count('"witness_script": ws_65535')
    print(f"   spends of the 65535 output in the runner: {n_spends}; it is the disposer cancel: {cancel_stmt in src}")
    check(n_spends == 1 and cancel_stmt in src, "the ONLY spend of the CSV-65535 output takes the first OP_IF branch (selector 01, disposer key)")
    print()

    print("== 2. Script walk of that spend: is OP_CHECKSEQUENCEVERIFY ever executed? ==")
    ok_a, why_a, ex_a = run_p2wsh_input(spend(ws_65535, d, [b"\x01"], None), 0, SEAL_SAT)
    print(f"   as in the harness (disposer, selector 01, default nSequence): valid={ok_a} ({why_a}); executed: {ex_a}")
    check(ok_a and "OP_CHECKSEQUENCEVERIFY" not in ex_a and not any("ffff00" in e for e in ex_a),
          "the cancel spend is valid and neither the `ffff00` push nor OP_CHECKSEQUENCEVERIFY is executed")
    bad = ws_65535.replace(bytes.fromhex("03ffff00"), bytes.fromhex("02ffff"))
    assert bad != ws_65535 and ws_65535.count(bytes.fromhex("03ffff00")) == 1
    ok_b, why_b, ex_b = run_p2wsh_input(spend(bad, d, [b"\x01"], None), 0, SEAL_SAT)
    ok_b2, why_b2, _ = run_p2wsh_input(spend(bad, g, [b"", b""], 65535), 0, SEAL_SAT)
    print(f"   witnessScript with a WRONG operand `02ffff` (CScriptNum {scriptnum(bytes.fromhex('ffff'))}), same disposer cancel: valid={ok_b} ({why_b})")
    print(f"   that wrong script through its CSV branch (guardian, nSequence=65535): valid={ok_b2} ({why_b2})   <- model control: CSV is enforced when executed")
    check(ok_b and not ok_b2, "a mis-encoded delay would pass the harness step unchanged: 'fund + cancel' says nothing about the 65535 CScriptNum / BIP-68 semantics")
    ok_c, why_c, ex_c = run_p2wsh_input(spend(ws_65535, g, [b"", b""], 65535), 0, SEAL_SAT)
    print(f"   the path the trace does NOT take (guardian, nSequence=65535): script valid={ok_c}; executed: {ex_c}")
    print()

    print("== 3. Control: the 128 case really runs the CSV branch (this half of the claim holds) ==")
    stmt128 = '"sequence": 128, "kind": "p2wsh_single_key_branch", "witness_script": ws_128, "signer": guard_k, "selectors": [b"", b""]}'
    ok_d, why_d, ex_d = run_p2wsh_input(spend(ws_128, g, [b"", b""], 128), 0, SEAL_SAT)
    ok_e, why_e, _ = run_p2wsh_input(spend(ws_128, g, [b"", b""], 127), 0, SEAL_SAT)
    print(f"   harness statement present: {stmt128 in src}; guardian spend nSequence=128: valid={ok_d}, executed: {ex_d}")
    print(f"   same with nSequence=127: valid={ok_e} ({why_e})")
    check(stmt128 in src and ok_d and "OP_CHECKSEQUENCEVERIFY" in ex_d and not ok_e, "positive control: for delay 128 the CSV opcode is on the executed path")
    print()

    print("== 4. What is asserted and recorded for the h+127 negative control ==")
    loose = 'assert "non-BIP68-final" in str(exc) or "mandatory-script-verify-flag-failed" in str(exc)'
    t8 = json.loads((TR / "observed-traces.json").read_text(encoding="utf-8"))["trace_08_draft16_csv65535_cred0x14_sets_fido2_spv"]
    non_verdict = {k: v for k, v in t8.items() if k != "verdicts"}
    print(f"   runner accepts either reject reason: {loose in src}")
    print(f"   everything Trace 08 records besides verdicts: {non_verdict}")
    has_reason = any("reason" in k for k in t8)
    has_raw = any(k.endswith("raw_hex") or "witness_script" in k for k in t8)
    check(loose in src and t8.get("csv_128_rejected_at_127") is True and not has_reason and not has_raw,
          "README quotes `non-BIP68-final` for h+127, but the harness also accepts a script failure and records only a boolean; "
          "no raw tx, witnessScript or reject reason exists for any Trace 08 step (README.md:39 says all are recorded)")
    print()

    ok = all(results)
    print("RESULT:", "[CONFIRMED] CSV 65535 is funded and cancelled without ever executing CSV; the 127-block reason is unrecorded" if ok
          else "[NOT-REPRODUCED] at least one expectation above did not hold")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
