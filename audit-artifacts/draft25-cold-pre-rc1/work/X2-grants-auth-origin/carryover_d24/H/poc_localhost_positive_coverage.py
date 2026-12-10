#!/usr/bin/env python3
"""H-09 PoC (LOW, coverage): after draft.24 removed `d19-mc2-{ac,au}-fido2-sub-localhost-admit`, no vector in any suite
ADMITs/PASSes a FIDO2 assertion with rp_id == "localhost", and the local-dev `http://localhost` flag (SPEC-01:93
"strictly when an explicit non-production local-dev flag is enabled") is not a runner input at all, so an implementation that
refuses every localhost flow (or never honours the flag) reproduces every canonical row.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import json, sys
from pathlib import Path
try:
    ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
    pos, neg = [], []
    def walk(o, out):
        if isinstance(o, dict):
            if "client_data_hex" in o:
                out.append(o)
            for x in o.values():
                walk(x, out)
        elif isinstance(o, list):
            for x in o:
                walk(x, out)
    sc = json.loads((ROOT / "vectors/security-conformance.json").read_text())
    for c in sc["cases"]:
        ents = []; walk(c["inputs"], ents)
        for e in ents:
            try:
                origin = json.loads(bytes.fromhex(e["client_data_hex"])).get("origin")
            except Exception:
                origin = None
            ad = bytes.fromhex(e.get("authenticator_data_hex", "")) if e.get("authenticator_data_hex") else b""
            import hashlib
            is_local = ad[:32] == hashlib.sha256(b"localhost").digest()
            if is_local:
                (pos if c["expected_verdict"] != "REFUSE" else neg).append((c["id"], origin, c["expected_verdict"], c["expected_refusal"]))
    wj = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text())
    for it in wj["fido2_wire_checks"]:
        if it.get("rp_id") == "localhost":
            (pos if it.get("expected_valid") else neg).append(("fido2_wire_checks#" + it["id"], None, it.get("expected_valid"), None))
    flag_inputs = sum(1 for c in sc["cases"] if "allow_http_localhost" in json.dumps(c["inputs"]))
    runners = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8")
    rc = (ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8")
    print(f"positive localhost vectors: {pos}")
    print(f"negative localhost vectors: {neg}")
    print(f"cases carrying a local-dev flag input: {flag_inputs}; flag documented in RUNNERS.md: {'allow_http_localhost' in runners}; in runner-contract schema: {'allow_http_localhost' in rc}")
    if not pos and neg:
        print(f"RESULT: CONFIRMED -- 0 positive rp_id=localhost vectors (vs {len(neg)} negatives) and no runner input for the local-dev flag")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- a positive localhost vector exists")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
