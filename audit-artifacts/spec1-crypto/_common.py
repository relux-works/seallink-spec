#!/usr/bin/env python3
"""Shared helpers for the SPEC-01 crypto/auth audit PoCs and harnesses (SealLink v1.0.0-draft.16).

Everything here only *reads* the repository: it imports the unmodified reference
(`tools/seallink_ref.py`), the unmodified verifier (`tools/seallink_verifier.py`),
the repository's own conformance executor (`tools/build_security_suite.py`) and the
published vectors (`vectors/*.json`). No repository file is modified.

Requirements: Python >= 3.9 and `jsonschema>=4.23` (same as `.github/workflows/ci.yml`).
"""

from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
# Never leave .pyc files behind in the audited tree (keeps `git status` clean).
sys.dont_write_bytecode = True

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

if not sv.jsonschema_available():
    sys.stderr.write(
        "ERROR: the `jsonschema` package (>=4.23) is required, exactly as in the repository CI.\n"
        "       python3 -m pip install 'jsonschema>=4.23'\n"
    )
    sys.exit(2)

_CASES: dict[str, dict[str, Any]] | None = None


def load_case(case_id: str) -> dict[str, Any]:
    """Return a deep copy of one published case from vectors/security-conformance.json."""
    global _CASES
    if _CASES is None:
        with open(os.path.join(ROOT, "vectors", "security-conformance.json"), encoding="utf-8") as fh:
            _CASES = {c["id"]: c for c in json.load(fh)["cases"]}
    return copy.deepcopy(_CASES[case_id])


def run_case(case: dict[str, Any]) -> tuple[str, str | None]:
    """Execute a case through the repository's own executor (which drives Tier1Verifier)."""
    return bss.execute_security_case(case)


def load_vector(name: str) -> Any:
    with open(os.path.join(ROOT, "vectors", name), encoding="utf-8") as fh:
        return json.load(fh)


def core_verifier() -> "sv.Tier1Verifier":
    """Default fail-closed verifier: enabled_modules = {"core"} (CONFORMANCE.md §1.1)."""
    return sv.Tier1Verifier()


def fido2_verifier(**kw: Any) -> "sv.Tier1Verifier":
    return sv.Tier1Verifier(enabled_modules={"core", "webauthn-fido2"}, **kw)


def wire(verifier: "sv.Tier1Verifier", obj: dict[str, Any]) -> str:
    """Run SPEC-01 §7 steps 1..9b; return 'OK', a refusal code, or 'EXCEPTION <Type>: <msg>'."""
    raw = sl.jcs_encode(obj)
    try:
        ok, res = verifier.verify_wire_bytes(raw)
    except Exception as exc:  # noqa: BLE001 - an uncaught exception IS the finding
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "OK" if ok else str(res)


FIDO2_BASE_CASE = "d16-b02-fido2-ed1-valid-cbor-map-admit"  # published ADMIT case: named fido2-es256 auth-challenge
FIDO2_P256_SK = sl.deterministic_p256_privkey("d16-fido2-p256")  # fixture passkey used by the published vectors


def raw_fido2_env(payload: dict[str, Any], *, rp_id: str, auth_data: bytes, client_data: bytes) -> dict[str, Any]:
    """Valid fido2-es256 assertion over caller-chosen authenticatorData / clientDataJSON bytes."""
    pk = sl.p256_compressed_pubkey(FIDO2_P256_SK)
    sig = sl.p256_sign_low_s(sl.sha256(auth_data + sl.sha256(client_data)), FIDO2_P256_SK)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"alg": "fido2-es256", "m": 1, "pks": [pk], "rp_id": rp_id},
            "sigs": [{"authenticator_data_hex": auth_data.hex(), "client_data_hex": client_data.hex(), "pk": pk, "sig": sig}],
        },
    }


def named_fido2_auth_case(*, auth_data: bytes | None = None, client_data: bytes | None = None, **extra: Any) -> tuple[str, str | None]:
    """Named-mode auth-challenge (service sso.example.org, AuthEntry rp_id example.org, presence uv) through
    Tier1Verifier.verify_auth_challenge with custom authenticatorData / clientDataJSON bytes."""
    case = load_case(FIDO2_BASE_CASE)
    payload = case["inputs"]["challenge"]["payload"]
    digest = sl.signing_digest(payload)
    ad = auth_data if auth_data is not None else sl.fido2_make_authenticator_data("example.org", flags=0x05)
    cd = client_data if client_data is not None else sl.fido2_make_client_data(digest, "https://sso.example.org")
    case["inputs"]["challenge"] = raw_fido2_env(payload, rp_id="example.org", auth_data=ad, client_data=cd)
    case["inputs"].update(extra)
    return run_case(case)


def provisional_fido2_auth_case(*, service_id: str, rp_id: str, origin: str, **extra: Any) -> tuple[str, str | None]:
    """Provisional (key-only, no `name`) fido2-es256 auth-challenge through Tier1Verifier.verify_auth_challenge."""
    case = load_case(FIDO2_BASE_CASE)
    payload = dict(case["inputs"]["challenge"]["payload"])
    payload.pop("name", None)
    payload["rp_id"] = rp_id
    payload["service_id"] = service_id
    for rec in case["inputs"]["journal"]["auth_nonces"].values():
        rec["service_id"] = service_id
    case["inputs"]["service_id"] = service_id
    case["inputs"].pop("auth_proof", None)
    case["inputs"]["challenge"] = sl.sign_envelope(
        payload, [FIDO2_P256_SK], alg="fido2-es256", rp_id=rp_id, origin=origin, fido2_flags=0x05
    )
    case["inputs"].update(extra)
    return run_case(case)


class Report:
    """Tiny pass/fail tracker so every script has a meaningful exit code."""

    def __init__(self, title: str) -> None:
        self.title = title
        self.failed = 0
        self.total = 0
        print("=" * 100)
        print(title)
        print("=" * 100)

    def section(self, text: str) -> None:
        print(f"\n--- {text}")

    def check(self, label: str, cond: bool, detail: str = "") -> bool:
        self.total += 1
        if not cond:
            self.failed += 1
        mark = "[x]" if cond else "[ ]"
        tail = f"  ({detail})" if detail else ""
        print(f"  {mark} {label}{tail}")
        return cond

    def info(self, text: str) -> None:
        print(f"      {text}")

    def finish(self, ok_text: str, bad_text: str) -> None:
        print()
        if self.failed == 0:
            print(f"RESULT: {ok_text}  [{self.total}/{self.total} checks]")
            sys.exit(0)
        print(f"RESULT: {bad_text}  [{self.total - self.failed}/{self.total} checks]")
        sys.exit(1)
