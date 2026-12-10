#!/usr/bin/env python3
"""Regression of R23-3 F-08 (FIDO2 apex fallback + allowed_origins gaps) on draft.24.
Re-uses the prior PoC's harness functions but PRINTS outcomes instead of asserting the draft.23 behavior."""
from __future__ import annotations
import importlib.util, json, sys
from pathlib import Path
ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("p08", str(Path(__file__).parent / "prior_r23_3" / "poc_08_fido2_apex_fallback.py"))
p08 = importlib.util.module_from_spec(spec); spec.loader.exec_module(p08)
sl, sv = p08.sl, p08.sv
sk = sl.deterministic_p256_privkey("poc08-fido2"); pk = sl.p256_compressed_pubkey(sk)
rows = []
def rec(label, got, want):
    rows.append((label, got, want, got == want)); print(("OK  " if got == want else "BAD ") + label, got, "want", want)
# 1. apex fallback, auth-challenge
rec("ac svc=https://login.example.com?x=1 origin=apex", p08.run_auth_challenge("https://login.example.com?x=1", "https://example.com", sk, pk), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
rec("ac svc=https://login.example.com?x=1 origin=login", p08.run_auth_challenge("https://login.example.com?x=1", "https://login.example.com", sk, pk), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
rec("ac svc=http://localhost:3000/v1 (no http flag) origin=https://localhost", p08.run_auth_challenge("http://localhost:3000/v1", "https://localhost", sk, pk, rp_id="localhost"), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
rec("ac svc=https://login.example.com:8443/v1 origin=login:8443 (honest)", p08.run_auth_challenge("https://login.example.com:8443/v1", "https://login.example.com:8443", sk, pk), ("ADMIT", None))
rec("ac svc=https://login.example.com:8443/v1 origin=apex", p08.run_auth_challenge("https://login.example.com:8443/v1", "https://example.com", sk, pk), ("REFUSE", "WIRE_SIGNATURE"))
rec("ac svc=https://example.com origin=evil.example.com", p08.run_auth_challenge("https://example.com", "https://evil.example.com", sk, pk), ("REFUSE", "WIRE_SIGNATURE"))
rec("ac svc=https://example.com origin=:443 explicit", p08.run_auth_challenge("https://example.com", "https://example.com:443", sk, pk), ("ADMIT", None))
# 2. auth-upgrade
rec("au svc=https://login.example.com?x=1 origin=apex", p08.run_auth_upgrade("https://login.example.com?x=1", "https://example.com", sk, pk), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
rec("au svc=http://localhost:3000/v1 origin=https://localhost", p08.run_auth_upgrade("http://localhost:3000/v1", "https://localhost", sk, pk, rp_id="localhost"), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
rec("au svc=https://login.example.com:8443/v1 origin=login:8443 (honest)", p08.run_auth_upgrade("https://login.example.com:8443/v1", "https://login.example.com:8443", sk, pk), ("ADMIT", None))
# 3. allowed_origins scheme gaps
for o in ("chrome-extension://abcdef", "filesystem:https://evil.com", "view-source:https://evil.com", "android:apk-key-hash:x\u0085", "ios:bundle-id:", "https://evil.com"):
    rec(f"native origin valid? {o!r}", sl._is_valid_native_fido2_origin(o), False)
try:
    sv.Tier1Verifier(allowed_fido2_origins={"https://evil.com", "android:apk-key-hash:ok"}, expected_rp_id="example.com", enabled_modules=sv.ALL_OPTIONAL_MODULES)
    rec("Tier1Verifier init with https:// allowed origin raises", "no-raise", "raise")
except ValueError:
    rec("Tier1Verifier init with https:// allowed origin raises", "raise", "raise")
bad = [r for r in rows if not r[3]]
print(f"{len(rows) - len(bad)}/{len(rows)} draft.24 outcomes match the fixed behavior")
sys.exit(0 if not bad else 1)
