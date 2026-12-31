"""Small, deterministic records shared by the offline reader and qualification host."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORT = "conformance/joint-interop-v2-qualification.json"
FORMAT = "seallink-joint-interop-v2-qualification/1"
QUALIFIED = "draft29_python_and_f7_qualified_not_rc1_full_dual_impl"
PENDING = "provisional_pending_curator_ssh_context_repin"
FAMILIES = ("P1", "P2", "F1", "F2", "F3", "F4", "F5", "F6", "F7")
MAPPING = "seallink-payload-sha256"
SSH = "D-ssh-mldsa44-ed25519-valid"
COMPONENT = b"COMPSIG-MLDSA44-Ed25519-SHA512".hex()
DOMAIN = b"seallink-v2:ssh-mldsa44-ed25519".hex()
J = dict[str, Any]


class Invalid(ValueError):
    """A failed contract, including a malformed or incomplete observation."""


def require(ok: bool, what: str) -> None:
    if not ok:
        raise Invalid(what)


def _unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON member")
    return obj


def _invalid_number(_):
    raise Invalid("non-integral JSON number")


def parse(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique, parse_float=_invalid_number, parse_constant=_invalid_number
    )


def read(path: Path) -> Any:
    return parse(path.read_bytes())


def encoded(value: Any) -> bytes:
    # All report member names are ASCII. Protocol-specific JCS is checked separately.
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def digest(value: Any) -> str:
    return sha(encoded(value))


def equal(actual: Any, expected: Any, what: str) -> None:
    # True, 1 and 1.0 must not compare equal. Avoid dumping signed inputs or local paths.
    if encoded(actual) != encoded(expected):
        detail = ""
        if len(encoded(actual)) + len(encoded(expected)) <= 220:
            detail = f" (got {actual!r}, expected {expected!r})"
        raise Invalid(what + detail)


def write(path: Path, raw: bytes) -> None:
    """Publish a complete local image and sync both bytes and directory metadata."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_name(path.name + ".new")
    with pending.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(pending, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def image(folder: Path) -> dict[str, str]:
    return {p.relative_to(folder).as_posix(): sha(p.read_bytes()) for p in sorted(folder.rglob("*")) if p.is_file()}


def changes(before: J, after: J) -> list[str]:
    return sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))


def decision(verdict: str, code: str | None = None, writes: int = 0, **detail) -> J:
    return dict(verdict=verdict, refusal_code=code, writes=writes, **detail)


def upstream(code: str = "", writes: int = 0) -> J:
    return decision("REFUSE" if code else "ADMIT", code or None, writes)


def local(code: str = "", writes: int = 0, *, verdict: str = "", reason: str = "") -> J:
    return decision(
        verdict or ("refuse" if code else "admit"), code or None, writes, **({"reason": reason} if reason else {})
    )


def observed(response: J) -> J:
    output = response.get("outputs", {})
    require("refusal_code" in response, "missing provider refusal_code")
    return decision(
        response["verdict"],
        response["refusal_code"],
        output.get("writes", 0),
        **({"reason": output["reason"]} if "reason" in output else {}),
    )


class Results:
    """Preserve test order. Each oracle is supplied by the calling case, never by a provider."""

    def __init__(self):
        self.rows: dict[str, list[J]] = {family: [] for family in FAMILIES}
        self.ids: set[tuple[str, str]] = set()

    def add(self, family: str, name: str, expected: J, actual: J, **evidence) -> None:
        require((family, name) not in self.ids, f"duplicate case {family}/{name}")
        self.ids.add((family, name))
        equal(actual, expected, f"{family}/{name} outcome")
        require(bool(evidence), f"{family}/{name} lacks observations")
        # Freeze at the observation boundary. In particular, closing a session
        # later must not change a previously recorded witness through aliasing.
        row = dict(id=name, expected=expected, measured=actual, evidence=evidence, evidence_sha256=digest(evidence))
        self.rows[family].append(parse(encoded(row)))
