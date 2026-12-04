#!/usr/bin/env python3
"""poc_numeric_token_partition — SPEC-01 §7 Step 2c classifies `.e5`, `+e5`, `+-1`, `-.e1`, `..5`, `1..2` as lexical
malformed numeric tokens (-> WIRE_NUMBER); the reference returns WIRE_JSON, and no vector pins any of them.

Step 2c (SPEC-01 §7, line quoted below): a "lexical malformed ASCII numeric value token" is a maximal token over
[0-9+\\-.eE] in value position, containing >= 1 ASCII digit, failing RFC 8259 `number`, AND matching any of:
leading `+`, leading `.` or `-.`, leading zero + digit, trailing `.`, incomplete exponent, or extra-dot/fractional-exponent.
If replacing such tokens with 0 yields valid JSON, the result is WIRE_NUMBER (after dup/size/null precedence).

Usage: python3 -B poc_numeric_token_partition.py [--repo PATH]
"""
import sys

sys.dont_write_bytecode = True
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import REPO, sl, sv  # noqa: E402

RFC8259_NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z")


def prose_step2c(tok: str) -> bool:
    """Literal transcription of the Step 2c predicate (token already maximal over [0-9+-.eE], in value position)."""
    if not re.fullmatch(r"[0-9+\-.eE]+", tok) or not re.search(r"[0-9]", tok) or RFC8259_NUMBER.match(tok):
        return False
    return (tok.startswith("+") or tok.startswith(".") or tok.startswith("-.")
            or re.match(r"-?0[0-9]", tok) is not None
            or re.search(r"[0-9]\.\Z", tok) is not None
            or re.search(r"[0-9][eE][+-]?\Z", tok) is not None
            or tok.count(".") >= 2 or re.search(r"[eE][^.]*\.", tok) is not None)


def main():
    print(f"repo: {REPO}")
    spec = open(os.path.join(REPO, "spec/SPEC-01-wire-and-crypto.md"), encoding="utf-8").read().splitlines()
    for i, line in enumerate(spec, 1):
        if "lexical malformed ASCII numeric value token" in line:
            s = line.find("matches any of")
            print(f"  spec/SPEC-01-wire-and-crypto.md:{i}: ...{line[s:s + 330]}...")
    w = json.load(open(os.path.join(REPO, "vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
    pinned = {}
    for e in w["jcs_negative"]:
        raw = bytes.fromhex(e["input_hex"]).decode("utf-8", "replace") if "input_hex" in e else ""
        m = re.fullmatch(r'\{"a":([0-9+\-.eE]+)\}', raw)
        if m:
            pinned[m.group(1)] = e["expected_refusal"]
    print("  numeric tokens pinned by jcs_negative: " + ", ".join(f"{(k if len(k) < 20 else k[:12] + '...(' + str(len(k)) + ' digits)')}={c}" for k, c in pinned.items()))
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    diverge = []
    print(f"  {'token':8s} {'prose Step 2c':14s} {'reference':12s} pinned?")
    for tok in ("+1", ".5", "1.", "1e", "01", "1.2.3", ".e5", "+e5", "+-1", "-.e1", "..5", "1..2"):
        raw = ('{"a":' + tok + "}").encode()
        ok, code = v.verify_wire_bytes(raw, allow_untyped=True)
        ref = "OK" if ok else code
        prose = "WIRE_NUMBER" if prose_step2c(tok) else "WIRE_JSON"
        flag = "" if prose == ref else "  <-- DIVERGES"
        print(f"  {tok:8s} {prose:14s} {ref:12s} {pinned.get(tok, '-')}{flag}")
        if prose != ref and tok not in pinned:
            diverge.append(tok)
    if diverge:
        print(f"CONFIRMED: tokens {diverge} satisfy the Step 2c 'leading +/./-. or extra-dot' clauses (prose -> WIRE_NUMBER) but the reference "
              f"returns WIRE_JSON, and no vector pins them, so prose-following and reference-following verifiers emit different first refusals")
        return 0
    print("NOT REPRODUCED: reference matches the literal Step 2c partition")
    return 1


if __name__ == "__main__":
    sys.exit(main())
