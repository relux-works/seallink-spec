#!/usr/bin/env python3
"""PoC E2-F9: mutation sensitivity of the direct ledger suite (88 rows) + AuxPoW wire rows (7) against the
clean-room implementation. Each mutation deletes ONE normative rule (anchored below). A mutation that keeps
95/95 rows green identifies a MUST that the direct vectors do not pin. Controls (expected to be caught) are included."""
import os, sys, types
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "cleanroom_ledger.py"), encoding="utf-8").read()

MUTATIONS = [
    # (id, anchor, old, new, control?)
    ("M01 SLNK version byte == 0x01 not checked", "SPEC-02:223,268",
     'if payload[0] != 0x01:\n            raise Refuse("CHAIN_FRAME_INVALID", "version != 0x01")', 'if False:\n            pass', False),
    ("M02 loc_type 0x00 <-> 34B / 0x01..05 <-> 66B consistency not checked", "SPEC-02:220",
     "if (loc == 0x00) != (n == 34):", "if False:", False),
    ("M03 Merkle batch: no de-duplication of item digests", "SPEC-02:277",
     "ds = sorted(set(items))", "ds = sorted(items)", False),
    ("M04 Merkle proof: len(steps) <= 16 not enforced", "SPEC-02:281",
     "if len(steps) > 16:", "if False:", False),
    ("M05 CSV delay range 1..65535 not enforced", "SPEC-02:86",
     'if not (1 <= d <= 65535):\n        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "delay out of range")', 'if False:\n        pass', False),
    ("M06 retarget timespan clamp [302400, 4838400] removed", "PROFILE-artifact-v1:101",
     "ts = max(TIMESPAN // 4, min(TIMESPAN * 4, ts))", "pass", False),
    ("M07 retarget powLimit cap removed", "PROFILE-artifact-v1:101",
     "new = min(POW_LIMIT[network], (old * ts) // TIMESPAN)", "new = (old * ts) // TIMESPAN", False),
    ("M08 nBlocksBack always 2016 (pre-auxpow 2015 branch removed)", "PROFILE-artifact-v1:101",
     "back = 2016 if (h - 1) >= AUXPOW_START[network] and h > 2016 else 2015", "back = 2016", False),
    ("M09 pairwise distinct x-coordinates not enforced", "SPEC-02:81",
     'if len(set(xs)) != len(xs):\n        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "duplicate x-coordinate across policy")', 'if False:\n        pass', False),
    ("M10 multisig pks strict ascending order not enforced", "SPEC-02:81",
     'raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "multisig pks not strictly ascending")', 'pass', False),
    ("M11 secp256k1 point validity (WIRE_KEY) not checked", "SPEC-02:79",
     "    return (y * y) % _P == y2", "    return True", False),
    ("M12 strict name parser: minimal pushes not required", "SPEC-02:127",
     'if not p["pushes_minimal"]:\n        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "non-minimal push")', 'if False:\n        pass', False),
    ("M13 strict name parser: NAME_NEW hash size 20 not required", "SPEC-02:131",
     'if len(p["args"][0]) != 20:', 'if False:', False),
    ("M14 CNameScript: empty trailing accepted (nc28.0-like)", "SPEC-02:127",
     "if len(trailing) == 0:\n        return None", "if False:\n        return None", False),
    ("M15 BranchKeySpec 2<=n<=5 / m<=n bounds not enforced", "SPEC-02:91",
     'if not (2 <= len(pks) <= 5 and 1 <= m <= len(pks)):', 'if False:', False),
    ("M16 either/both ordering a<b not enforced", "SPEC-02:81,97,98",
     'if not _ordered(a, b):\n            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "a >= b")', 'if False:\n            pass', False),
    # controls: rules that the direct suite DOES pin
    ("C01 control: allowed_locators not enforced", "SPEC-02:214",
     'if allowed is not None and loc not in allowed:', 'if False:', True),
    ("C02 control: custom-length (0x0c=70B, 0x13=74B) not enforced", "SPEC-02:268",
     'if plen != CUSTOM_N[action]:', 'if False:', True),
    ("C03 control: odd-node duplication instead of promotion", "SPEC-02:280",
     "nxt.append(level[-1])  # odd-node promotion", "nxt.append(merkle_node(level[-1], level[-1]))", True),
    ("C04 control: CastToBool ignores 0x80 sign byte", "SPEC-02:205",
     "if i == len(item) - 1 and c == 0x80:\n                return False", "if False:\n                return False", True),
]


def load(src, name):
    m = types.ModuleType(name)
    m.__file__ = os.path.join(HERE, name + ".py")
    exec(compile(src, m.__file__, "exec"), m.__dict__)
    return m


def score(mod):
    try:
        rows = mod.run_ledger_suite() + mod.run_wire_auxpow()
        return sum(1 for r in rows if r[4]), len(rows)
    except Exception as e:  # mutation crashed the runner -> caught
        return -1, repr(e)[:60]


def main():
    base = score(load(SRC, "cl_base"))
    print("baseline: %s/%s" % base)
    unpinned, caught_controls, bad = [], [], []
    for mid, anchor, old, new, control in MUTATIONS:
        if old not in SRC:
            bad.append(mid); print("%-70s anchor-not-found" % mid); continue
        ok, tot = score(load(SRC.replace(old, new, 1), "cl_mut"))
        survived = (ok == base[0] and tot == base[1])
        print("%-72s %-26s %s/%s %s" % (mid, anchor, ok, tot, "SURVIVES (unpinned)" if survived else "killed"))
        if survived and not control:
            unpinned.append(mid)
        if control and not survived:
            caught_controls.append(mid)
    # corpus-wide: does ANY SLNK frame in vectors/*.json violate only the version byte or the loc/pointer rule?
    import json, re
    hexre = re.compile(r"^6a05534c4e4b(?:[0-9a-f]{2})+$")
    seen, ver_bad, locptr_bad = 0, 0, 0
    def walk(o):
        nonlocal seen, ver_bad, locptr_bad
        if isinstance(o, dict):
            for v in o.values(): walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
        elif isinstance(o, str) and hexre.match(o):
            b = bytes.fromhex(o); seen += 1
            if len(b) >= 9 and 1 <= b[7] <= 0x4B and len(b) == 8 + b[7]:
                pl = b[8:]
                known = (0x01 <= b[6] <= 0x14 and b[6] != 0x06) or (0x20 <= b[6] <= 0x2F)
                if known and pl[0] != 0x01:  # critical 0x15..0x1f is exempt; 0x06/unknown fail on action first
                    ver_bad += 1
                if b[6] not in (0x0B, 0x0C, 0x13) and not (0x15 <= b[6] <= 0x1F) and len(pl) in (34, 66) and pl[33] <= 5 and (pl[33] == 0) != (len(pl) == 34):
                    locptr_bad += 1
    for fn in sorted(os.listdir("vectors")):
        if fn.endswith(".json"):
            with open(os.path.join("vectors", fn), "rb") as f:
                walk(json.loads(f.read()))
    print("corpus-wide SLNK frames: %d; known/advisory-action frames with version != 0x01: %d; with loc_type/pointer-length mismatch: %d" % (seen, ver_bad, locptr_bad))
    if base[0] == base[1] and not bad and len(caught_controls) == sum(1 for m in MUTATIONS if m[4]) and unpinned:
        print("RESULT: CONFIRMED %d normative rules are not pinned by the direct ledger/AuxPoW vectors (controls killed: %d)" % (len(unpinned), len(caught_controls)))
        return 0
    print("RESULT: NOT-CONFIRMED base=%s bad=%s controls=%s" % (base, bad, caught_controls))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
