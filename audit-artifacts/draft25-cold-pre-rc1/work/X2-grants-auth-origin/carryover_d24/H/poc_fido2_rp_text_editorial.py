#!/usr/bin/env python3
"""H-06 PoC (LOW, editorial): (a) SPEC-01:74 says an UNCONFIGURED expected_rp_id MUST fail closed AUTH_CHALLENGE_INVALID on
auth-challenge/auth-upgrade, but canonical ADMIT rows run auth-challenge with no expected_rp_id (service-host fallback);
(b) SPEC-03:181 (auth-upgrade) states its rp rule through the private reference helper `_rp_id_matches_service` and the harness
parameter `expected_provisional_rp_id`, neither defined in the 41-file corpus.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import sys
from pathlib import Path
try:
    HERE = Path(__file__).resolve().parent
    sys.path.insert(0, str(HERE))
    import hharness as H
    ROOT = H.ROOT
    s01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()
    a = "An unconfigured or mismatched `expected_rp_id` MUST fail closed **`AUTH_CHALLENGE_INVALID`** on `seallink-auth-challenge/1` and `seallink-auth-upgrade/1`" in s01[73]
    ids = ["d17-mut-fido2-service-host-port-1-admit", "d17-mut-fido2-service-host-port-65535-admit", "d19-mc1-svc-origin-port-65535-exact-admit"]
    cs = H.load_cases(ids)
    rows = []
    for i in ids:
        inp = cs[i]["inputs"]
        cfg = inp.get("executor_cfg") or {}
        unconfigured = "expected_rp_id" not in inp and "expected_rp_id" not in cfg
        rows.append((i, unconfigured, H.expected(cs[i]), H.run(cs[i])))
        print(f"(a) {i}: expected_rp_id unconfigured={unconfigured} canonical={H.expected(cs[i])} reference={H.run(cs[i])}")
    corpus = []
    for d in ("spec", "profiles", "registry", "schemas"):
        corpus += [f for f in sorted((ROOT / d).rglob("*")) if f.is_file() and "drafts" not in f.parts]
    corpus += [ROOT / "CONFORMANCE.md", ROOT / "OPEN-QUESTIONS.md", ROOT / "vectors/RUNNERS.md"]
    uses = {}
    for ident in ("_rp_id_matches_service", "expected_provisional_rp_id"):
        uses[ident] = [f"{f.relative_to(ROOT)}:{n}" for f in corpus for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1) if ident in line]
    print(f"(b) identifier occurrences in the 41-file corpus: {uses}")
    defined = any("def " in l or "is defined as" in l for f in corpus for l in f.read_text(encoding="utf-8").splitlines() if "_rp_id_matches_service" in l and "SPEC-03" not in str(f))
    ok_a = a and all(r[1] and r[2] == ("ADMIT", None) == r[3] for r in rows)
    ok_b = any("SPEC-03" in u for u in uses["_rp_id_matches_service"]) and not defined
    if ok_a and ok_b:
        print("RESULT: CONFIRMED -- SPEC-01:74 'unconfigured expected_rp_id MUST fail closed' contradicts 3 canonical auth-challenge ADMIT rows without expected_rp_id; SPEC-03:181 normatively cites an undefined implementation helper")
        sys.exit(0)
    print(f"RESULT: NOT-CONFIRMED -- (a)={ok_a} (b)={ok_b}")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
