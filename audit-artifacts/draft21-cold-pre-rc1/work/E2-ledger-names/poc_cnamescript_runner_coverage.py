#!/usr/bin/env python3
"""PoC E2-F4: D21-DEC-3 / D21-FIX-08 binary-safe CNameScript behaviour has no runner-level vectors, and the
owner-authored treatment of non-standard drop sequences is under-specified.

Scans EVERY name output script in every vector suite (JSON script fields + outputs of raw transactions inside
Tier-2 proofs), classifies with the clean-room SPEC-02 §3.2 parser, and reports how many are non-minimal-push /
non-standard-drop / non-UTF-8 per runner. Also checks the two conflicting normative statements.
"""
import json, os, re, struct, sys
from collections import Counter
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C

SCRIPT_KEYS = {"output_script_hex", "script_pubkey_hex", "prevout_script_pubkey_hex", "spk_hex", "script_hex"}
RAWTX_KEYS = {"tx_hex", "prevout_tx_hex"}
HEXRE = re.compile(r"^(?:[0-9a-f]{2})+$")


def varint(b, pc):
    v = b[pc]
    if v < 0xFD: return v, pc + 1
    if v == 0xFD: return struct.unpack_from("<H", b, pc + 1)[0], pc + 3
    if v == 0xFE: return struct.unpack_from("<I", b, pc + 1)[0], pc + 5
    return struct.unpack_from("<Q", b, pc + 1)[0], pc + 9


def tx_outputs(raw):
    pc = 6 if (raw[4] == 0 and raw[5] == 1) else 4
    n, pc = varint(raw, pc)
    for _ in range(n):
        pc += 36; sl, pc = varint(raw, pc); pc += sl + 4
    n, pc = varint(raw, pc)
    outs = []
    for _ in range(n):
        pc += 8; sl, pc = varint(raw, pc); outs.append(raw[pc:pc + sl]); pc += sl
    return outs


def main():
    stats = Counter(); per_runner = Counter(); examples = {}
    for fn in sorted(os.listdir("vectors")):
        if not fn.endswith(".json"):
            continue
        with open(os.path.join("vectors", fn), "rb") as f:
            doc = json.loads(f.read())
        units = [(c.get("id") or c.get("code"), c.get("runner")) + (c,) for c in doc["cases"]] if isinstance(doc.get("cases"), list) else [(fn, "direct", doc)]
        for cid, runner, c in units:
            def classify(spk, where):
                p = C.parse_cnamescript(spk)
                if p is None:
                    return
                std = p["drops"] == C.STANDARD_DROPS[p["opcode"]]
                texts = [] if p["opcode"] == 0x51 else ([p["args"][0], p["args"][2]] if p["opcode"] == 0x52 else [p["args"][0], p["args"][1]])
                try:
                    [a.decode("utf-8") for a in texts]; u8 = True
                except UnicodeDecodeError:
                    u8 = False
                key = ("minimal" if p["pushes_minimal"] else "NON-MINIMAL", "std-drops" if std else "NON-STD-DROPS", "utf8" if u8 else "NON-UTF8")
                stats[key] += 1
                per_runner[(runner,) + key] += 1
                examples.setdefault((runner,) + key, "%s:%s" % (cid, where))

            def walk(o, path):
                if isinstance(o, dict):
                    for k, v in o.items(): walk(v, path + (k,))
                elif isinstance(o, list):
                    for i, v in enumerate(o): walk(v, path + (i,))
                elif isinstance(o, str) and path and len(o) >= 8 and HEXRE.match(o):
                    if path[-1] in SCRIPT_KEYS and o[:2] in ("51", "52", "53"):
                        classify(bytes.fromhex(o), "/".join(map(str, path[-3:])))
                    elif path[-1] in RAWTX_KEYS:
                        try:
                            for spk in tx_outputs(bytes.fromhex(o)):
                                if spk[:1] in (b"\x51", b"\x52", b"\x53"):
                                    classify(spk, "/".join(map(str, path[-3:])) + "#out")
                        except Exception:
                            pass
            walk(c, ())
    print("all name-output scripts in vectors/*.json by (push minimality, drop form, UTF-8 of name/value):")
    for k, v in sorted(stats.items()):
        print("  %6d %s" % (v, k))
    print("non-canonical occurrences by runner:")
    nonc = {k: v for k, v in per_runner.items() if k[1:] != ("minimal", "std-drops", "utf8")}
    for k, v in sorted(nonc.items(), key=str):
        print("  %6d %-28s %s  e.g. %s" % (v, k[0], k[1:], examples[k]))
    spec = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read().splitlines()
    s127 = "SealLink-authored name outputs MUST use native SegWit v0 trailing `scriptPubKey`s" in spec[126] and "and standard wallet drop forms" in spec[126]
    s138 = "`CHAIN_SCRIPT_UNSUPPORTED` on non-minimal pushes or pushes `> 1023` bytes" in spec[137]
    s138_drops = "drop" in spec[137].split("Conversely, on **`owner_authored == true`** updates")[1] if "Conversely, on **`owner_authored == true`** updates" in spec[137] else None
    print("SPEC-02:127 requires standard wallet drop forms for SealLink-authored outputs:", s127)
    print("SPEC-02:138 owner-authored CHAIN_SCRIPT_UNSUPPORTED list = non-minimal pushes / >1023B:", s138, "; mentions drop forms:", s138_drops)
    runner_nonc = sum(v for k, v in nonc.items() if k[0] not in ("direct",))
    nonutf8_only = all(k[1] == "minimal" and k[2] == "std-drops" for k in nonc if k[0] != "direct")
    if s127 and s138 and s138_drops is False and nonutf8_only:
        print("RESULT: CONFIRMED zero runner-level vectors carry a non-minimal push or non-standard drop sequence (%d non-canonical runner occurrences, all non-UTF-8 only); owner-authored drop-form treatment is unspecified" % runner_nonc)
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
