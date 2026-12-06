#!/usr/bin/env python3
"""Task 1 / PoC T-06: differential check of SPEC-02 §3.2 `CNameScript` grammar (t2lib.spec_cnamescript)
against an exact port of Namecoin Core nc28.0 `CNameScript::CNameScript` (t2lib.nc28_cnamescript, ported from
src/script/names.cpp:10-65 fetched read-only into the scratchpad; sha256 prefix d1cecf079473c4d3).

Checks (deterministic PRNG, 400k random + targeted scripts):
  A. acceptance parity: nc28 isNameOp() == spec grammar match            (M-11 regression)
  B. op / args parity on accepted scripts
  C. P2A 51024e73, P2TR 5120<32B>, bare 1..3-of-N multisig, P2WPKH/P2WSH: rejected by both
  D. trailing-script parity: spec `<trailing_script_pubkey>` = remaining slice; nc28 getAddress() = slice from
     (end of first post-run op) - 1 byte (the `pc--` at names.cpp:37).  Count accepted scripts where the spec
     classifies the owner as `unsupported_script` but nc28 getAddress() is a standard P2WPKH/P2WSH (which
     nc28.0 Solver()/IsWitnessProgram(true,...) use for standardness AND consensus spending), and vice versa.
RESULT: CONFIRMED if A,B,C hold (no acceptance divergence) AND class D is non-empty (unacknowledged trailing-
script divergence beyond the documented empty-tail case).  Exit 0 confirmed / 1 not / 2 error.
"""
import os, sys, random, hashlib
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
try:
    import t2lib as L
    names_cpp = "/tmp/claude-1001/s/276296953222/scratchpad/dl-T/src_script_names.cpp"
    if os.path.exists(names_cpp):
        src = open(names_cpp, "rb").read()
        print("nc28.0 names.cpp sha256:", hashlib.sha256(src).hexdigest()[:16], "| pc-- present:", b"  pc--;" in src,
              "| NOP in run:", b"opcode == OP_DROP || opcode == OP_2DROP || opcode == OP_NOP" in src)
    rnd = random.Random(20261206)
    def rpush():
        k = rnd.random()
        if k < 0.15: return b"\x00"
        if k < 0.6: n = rnd.randint(1, 30); return bytes([n]) + bytes(rnd.getrandbits(8) for _ in range(n))
        if k < 0.75: n = rnd.randint(0, 30); return b"\x4c" + bytes([n]) + bytes(rnd.getrandbits(8) for _ in range(n))
        if k < 0.85: n = rnd.randint(0, 10); return b"\x4d" + n.to_bytes(2, "little") + bytes(rnd.getrandbits(8) for _ in range(n))
        if k < 0.9: return bytes([rnd.choice([0x4f, 0x50, 0x51, 0x60, 0x76])])   # non-push opcodes
        return bytes([rnd.randint(1, 20)]) + b"\xaa" * rnd.randint(0, 3)          # possibly truncated
    def rtail():
        k = rnd.random()
        if k < 0.25: return b"\x00\x14" + bytes(20)
        if k < 0.35: return b"\x00\x20" + bytes(32)
        if k < 0.45: return b""
        if k < 0.6: return bytes([0x14]) + bytes(rnd.getrandbits(8) for _ in range(19)) + b"\x00" + b"\x14" + bytes(20)   # push whose last data byte doubles as OP_0
        if k < 0.7: return b"\x76\xa9\x14" + bytes(20) + b"\x88\xac"
        return bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 40)))
    def rscript():
        op = rnd.choice([0x51, 0x52, 0x53, 0x51, 0x00, 0x54])
        s = bytes([op]) + b"".join(rpush() for _ in range(rnd.choice([0, 1, 2, 3, 3, 4])))
        s += bytes(rnd.choice([0x75, 0x6d, 0x61]) for _ in range(rnd.choice([0, 1, 1, 2, 3])))
        return s + rtail()
    targeted = [bytes.fromhex("51024e73"), b"\x51\x20" + bytes(32), b"\x00\x14" + bytes(20), b"\x00\x20" + bytes(32),
                b"\x51\x21" + b"\x02" + bytes(32) + b"\x51\xae", b"\x52\x21\x02" + bytes(32) + b"\x21\x03" + bytes(32) + b"\x52\xae",
                b"\x53\x21\x02" + bytes(32) + b"\x21\x03" + bytes(32) + b"\x21\x02" + b"\x11" * 32 + b"\x53\xae",
                bytes.fromhex("530869642f616c696365027b7d61") + b"\x00\x14" + bytes(20),              # OP_NOP-only, P2WPKH
                bytes.fromhex("530869642f616c696365027b7d6d"),                                     # empty tail
                bytes.fromhex("530869642f616c696365027b7d61") + bytes([0x14]) + b"\x55" * 19 + b"\x00" + b"\x14" + b"\x99" * 20]
    acc_div = []; arg_div = []; std_rej_fail = []; d_spec_unsup_nc_std = []; d_spec_std_nc_other = []; empty_tail = 0; accepted = 0
    for i in range(400000 + len(targeted)):
        s = targeted[i] if i < len(targeted) else rscript()
        a = L.nc28_cnamescript(s); b = L.spec_cnamescript(s)
        if (a is None) != (b is None): acc_div.append(s.hex()); continue
        if i < 7 and (a is not None or b is not None): std_rej_fail.append(s.hex())
        if a is None: continue
        accepted += 1
        if a["op"] != b["op"] or a["args"] != b["args"]: arg_div.append(s.hex())
        cs, cn = L.classify_spk(b["tail"]), L.classify_spk(a["address"])
        if b["tail"] == b"": empty_tail += 1; continue
        if cs == "unsupported" and cn != "unsupported": d_spec_unsup_nc_std.append(s.hex())
        if cs != "unsupported" and (cn != cs or a["address"] != b["tail"]): d_spec_std_nc_other.append(s.hex())
    print("scripts: %d  accepted(name ops): %d  empty-tail (documented): %d" % (400000 + len(targeted), accepted, empty_tail))
    print("A acceptance divergences:", len(acc_div), acc_div[:2])
    print("B op/args divergences:", len(arg_div), arg_div[:2])
    print("C P2A/P2TR/P2WPKH/P2WSH/bare-multisig accepted by either parser:", len(std_rej_fail), std_rej_fail[:2])
    print("D1 spec=unsupported_script but nc28 getAddress()=P2WPKH/P2WSH:", len(d_spec_unsup_nc_std), "e.g.", d_spec_unsup_nc_std[:1])
    print("D2 spec=supported template but nc28 address differs:", len(d_spec_std_nc_other))
    ex = targeted[-1]; a = L.nc28_cnamescript(ex); b = L.spec_cnamescript(ex)
    print("minimal example:", ex.hex())
    print("   spec tail (%d B) -> %s ; nc28 getAddress() (%d B) = %s -> %s" % (len(b["tail"]), L.classify_spk(b["tail"]), len(a["address"]), a["address"].hex(), L.classify_spk(a["address"])))
    conf = not acc_div and not arg_div and not std_rej_fail and d_spec_unsup_nc_std and not d_spec_std_nc_other
    print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED",
          "acceptance/op/args parity with nc28.0 holds (M-11 fixed); %d accepted scripts have an nc28.0 getAddress() P2WPKH/P2WSH owner that SPEC-02 §3.2 classifies unsupported_script (pc-- quirk, undocumented, conservative)" % len(d_spec_unsup_nc_std)
          if conf else "unexpected parity result"))
    sys.exit(0 if conf else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
