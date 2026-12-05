#!/usr/bin/env python3
"""PoC E2-F3: SPEC-02 §3.2 claims "Namecoin Core nc28.0's exact CNameScript consensus prefix grammar" but its grammar
(<trailing_script_pubkey> = bytes after the drop run, required non-empty) diverges from nc28.0 src/script/names.cpp,
whose `pc--` after the drop loop makes `getAddress()` start ONE BYTE before the end of the first post-drop opcode.

Offline: nc28.0 logic is transliterated below (source: github.com/namecoin/namecoin-core tag nc28.0,
commit a08218ef2d44b81c53d25c399898e59271f4b642, src/script/names.cpp L10-65, src/script/script.cpp GetScriptOp L325-375,
src/script/script.cpp IsWitnessProgram L254-268, src/script/interpreter.cpp VerifyScript L1972-2001).
If the downloaded source is present under $E2_DL it is cross-checked verbatim.
"""
import hashlib, os, struct, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C  # clean-room SPEC-02 §3.2 parser (written from spec text only)

DL = os.environ.get("E2_DL", "/tmp/claude-1001/s/447856876254/scratchpad/dl-E2")
CORE_SNIPPET = [
    "  // Move the pc to after any DROP or NOP.",
    "  while (opcode == OP_DROP || opcode == OP_2DROP || opcode == OP_NOP)",
    "    if (!script.GetOp (pc, opcode))",
    "      break;",
    "  pc--;",
    "  address = CScript (pc, script.end ());",
]


# ---------------- nc28.0 transliteration ----------------
def core_getop(s, pc, want_data=True):
    """GetScriptOp: returns (ok, opcode, data, new_pc). pc advances even on failure (by-reference iterator)."""
    end = len(s)
    if pc >= end:
        return False, 0xFF, b"", pc
    op = s[pc]; pc += 1
    data = b""
    if op <= 0x4E:
        if op < 0x4C:
            n = op
        elif op == 0x4C:
            if end - pc < 1: return False, 0xFF, b"", pc
            n = s[pc]; pc += 1
        elif op == 0x4D:
            if end - pc < 2: return False, 0xFF, b"", pc
            n = struct.unpack_from("<H", s, pc)[0]; pc += 2
        else:
            if end - pc < 4: return False, 0xFF, b"", pc
            n = struct.unpack_from("<I", s, pc)[0]; pc += 4
        if end - pc < n:
            return False, 0xFF, b"", pc
        data = s[pc:pc + n]; pc += n
    return True, op, data, pc


def core_cnamescript(s):
    """CNameScript::CNameScript — returns (op or None, args, address)."""
    ok, name_op, _, pc = core_getop(s, 0)
    if not ok:
        return None, [], s
    args = []
    while True:
        ok, op, data, pc = core_getop(s, pc)
        if not ok:
            return None, [], s
        if op in (0x75, 0x6D, 0x61):
            break
        if not (0 <= op <= 0x4E):
            return None, [], s
        args.append(data)
    while op in (0x75, 0x6D, 0x61):
        ok, op, _, pc = core_getop(s, pc)
        if not ok:
            break
    pc -= 1
    need = {0x51: 1, 0x52: 3, 0x53: 2}.get(name_op)
    if need is None or len(args) != need:
        return None, [], s
    return {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}[name_op], args, s[pc:]


def is_witness_program(spk):
    """CScript::IsWitnessProgram(allowNames=false)."""
    if len(spk) < 4 or len(spk) > 42:
        return None
    if spk[0] != 0 and not (0x51 <= spk[0] <= 0x60):
        return None
    if spk[1] + 2 == len(spk):
        return (0 if spk[0] == 0 else spk[0] - 0x50), spk[2:]
    return None


def eval_push_drop(script, stack):
    """EvalScript restricted to push / OP_1..16 / DROP / 2DROP / NOP (enough for name prefixes + tails used here)."""
    pc = 0
    while pc < len(script):
        ok, op, data, pc = core_getop(script, pc)
        if not ok:
            return False, stack, "bad push"
        if op <= 0x4E:
            if len(data) > 520:
                return False, stack, "SCRIPT_ERR_PUSH_SIZE"
            stack.append(data)
        elif 0x51 <= op <= 0x60:
            stack.append(bytes([op - 0x50]))
        elif op == 0x75:
            if len(stack) < 1: return False, stack, "INVALID_STACK_OPERATION"
            stack.pop()
        elif op == 0x6D:
            if len(stack) < 2: return False, stack, "INVALID_STACK_OPERATION"
            stack.pop(); stack.pop()
        elif op == 0x61:
            pass
        else:
            return None, stack, "opcode 0x%02x outside mini-interpreter" % op
    return True, stack, "ok"


def main():
    # optional verbatim cross-check against downloaded nc28.0 source
    src = os.path.join(DL, "src_script_names.cpp")
    if os.path.exists(src):
        txt = open(src, encoding="utf-8").read()
        print("nc28.0 names.cpp present; snippet lines found verbatim:", all(l in txt for l in CORE_SNIPPET),
              "sha256:", hashlib.sha256(txt.encode()).hexdigest()[:16])
    else:
        print("nc28.0 source not downloaded; using embedded transliteration of:")
    for l in CORE_SNIPPET:
        print("   |", l)

    name = b"id/alice"; val = b"{}"
    h20 = bytes.fromhex("b01b238efd0b3b79fd665908c3d602da3e644dc6")  # = HASH160(03b6fb5e...0b3b), vector p2wpkh-key
    pk = bytes.fromhex("03b6fb5e620f4be7987ea6b240b5f731d5814691dd57429b68eb522a6bc0080b3b")
    prefix = bytes([0x53, len(name)]) + name + bytes([len(val)]) + val + bytes([0x6D, 0x75])
    cases = {
        "E1 empty trailing (name prefix + 2DROP DROP, nothing after)": prefix,
        "E2 push-first tail 01 00 | 14 <h20>": prefix + bytes([0x01, 0x00, 0x14]) + h20,
        "E3 P2PK tail 21 <pk33> ac": prefix + bytes([0x21]) + pk + bytes([0xAC]),
        "E4 truncated PUSHDATA1 tail 4c 05 aa": prefix + bytes.fromhex("4c05aa"),
        "control standard P2WPKH tail": prefix + bytes([0x00, 0x14]) + h20,
        "control extra drop absorbed 75 0014<h20>": prefix + bytes([0x75, 0x00, 0x14]) + h20,
        "control P2A 51024e73": bytes.fromhex("51024e73"),
        "control P2TR 5120<32>": bytes([0x51, 0x20]) + bytes(32),
        "control bare 1-of-2 multisig": bytes([0x51, 0x21]) + pk + bytes([0x21]) + pk + bytes([0x52, 0xAE]),
    }
    diverge = []
    for label, spk in cases.items():
        op, args, addr = core_cnamescript(spk)
        sp = C.parse_cnamescript(spk)
        core_view = None if op is None else (op, addr.hex())
        spec_view = None if sp is None else (sp["op"], sp["trailing"].hex())
        same = core_view == spec_view
        print("\n%s\n  script     %s\n  nc28.0     %s\n  SPEC-02    %s\n  agree      %s" % (label, spk.hex(), core_view, spec_view, same))
        if op is not None:
            wp = is_witness_program(addr)
            print("  nc28.0 IsWitnessProgram(getAddress())=%s; SealLink owner_policy=%s" % (
                None if wp is None else ("v%d" % wp[0], wp[1].hex()),
                "not a name output" if sp is None else ("P2WPKH/P2WSH template" if (C.is_p2wpkh(sp["trailing"]) or C.is_p2wsh(sp["trailing"])) else "unsupported_script(spk_hex=%s)" % sp["trailing"].hex())))
        if not same:
            diverge.append(label)
    # consensus semantics of the two key divergences
    print("\n-- consensus spend semantics (VerifyScript: EvalScript(scriptSig) then EvalScript(full scriptPubKey)) --")
    r = eval_push_drop(cases["E1 empty trailing (name prefix + 2DROP DROP, nothing after)"], [b"\x01"])  # scriptSig = OP_1
    print("E1 with scriptSig OP_1:", r[0], "top truthy:", bool(r[1]) and C.cast_to_bool(r[1][-1]),
          "-> anyone-can-spend name UTXO (getAddress()='75' is not a witness program)")
    r2 = eval_push_drop(cases["E2 push-first tail 01 00 | 14 <h20>"], [])  # empty scriptSig (witness spend)
    print("E2 with empty scriptSig:", r2[0], "top truthy:", bool(r2[1]) and C.cast_to_bool(r2[1][-1]),
          "-> nc28.0 then runs P2WPKH(h20) witness verification: owner = key with HASH160 == %s" % h20.hex())
    # vectors' consensus_raw_positive rows agree under both parsers (sanity)
    import json
    V = json.load(open("vectors/ledger-scripts-and-opreturn.json"))
    agree_vec = all(core_cnamescript(bytes.fromhex(it["script_hex"]))[2] == C.parse_cnamescript(bytes.fromhex(it["script_hex"]))["trailing"]
                    for it in V["namecoin_prefix_scripts"]["consensus_raw_positive"])
    print("vector consensus_raw_positive rows: nc28.0 == SPEC-02 parser:", agree_vec)
    if diverge:
        print("RESULT: CONFIRMED nc28.0 CNameScript and SPEC-02 §3.2 grammar classify %d consensus-valid script classes differently: %s" % (len(diverge), "; ".join(diverge)))
        return 0
    print("RESULT: NOT-CONFIRMED no divergence found")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
