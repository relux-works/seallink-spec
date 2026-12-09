#!/usr/bin/env python3
"""
PoC for H-S5-13 (Class II — Confirmed Spec-Only / Clean-Room Divergence, MEDIUM):
`spec/SPEC-07-services-and-portability.md §2.1` L30 defines the `service-migration` export
denylist path normalizer by splitting on `/`, skipping empty and `.` segments, and then
taking `leaf = segments[-1]` — WITHOUT specifying `if segments is empty -> reject`!
Empirical contrast:
  1. Schema-valid `MigrationInventory` items with `path` in `(".", "/", "   ", "././")` PASS
     strict Draft 2020-12 JSON Schema validation (`schemas/invocation.schema.json#/$defs/MigrationInventory`).
  2. Following `SPEC-07 §2.1` L30 verbatim produces `segments == []` -> `IndexError` panic on
     `segments[-1]` in clean-room Go/Rust!
  3. Reference `tools/seallink_verifier.py:130-131` (`_is_forbidden_export_item`) defends ONLY
     via the undocumented guard `if not segs: return True`.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    _is_forbidden_export_item,
    jsonschema_available,
    validate_against_schema,
)


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-13:{lbl}".encode("utf-8")).hex()


def _cleanroom_spec07_normalize(raw_p: str) -> list[str]:
    """Literal implementation of SPEC-07 §2.1 L30 without the undocumented empty-segments guard."""
    norm_p = raw_p.strip(" \t").replace("\\", "/")
    segs: list[str] = []
    for raw_seg in norm_p.split("/"):
        s = raw_seg.strip(" \t")
        if s in ("", "."):
            continue
        if s == "..":
            raise ValueError("forbidden ..")
        cur = s
        while True:
            nxt = cur.rstrip(". \t").strip(" \t")
            if nxt == cur:
                break
            cur = nxt
        segs.append(cur.lower())
    return segs


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"

    # 1. Confirm SPEC-07 §2.1 L30 omits an empty-segments rejection clause
    spec07 = (ROOT / "spec/SPEC-07-services-and-portability.md").read_text(encoding="utf-8")
    assert "skip empty" in spec07.lower() or "empty" in spec07.lower()
    assert "if `segments` is empty" not in spec07 and "empty segment list" not in spec07

    # 2. Prove schema-valid empty-normalizing paths pass strict Draft 2020-12 MigrationInventory,
    #    crash literal SPEC-07 §2.1 L30 `segments[-1]`, and are rejected ONLY by undocumented seallink_verifier.py:130!
    for bad_path in (".", "/", "   ", "././", " / . / "):
        inv: dict[str, Any] = {
            "holder_name": "id/alice",
            "items": [
                {
                    "media_type": "text/plain",
                    "path": bad_path,
                    "sha256": _h32(bad_path),
                    "size_bytes": "12",
                }
            ],
            "label": "primary",
            "migration_id": _h32("mig"),
            "service_type": "mail",
        }
        sch_err = validate_against_schema("schemas/invocation.schema.json#/$defs/MigrationInventory", inv, require_jsonschema=True)
        assert sch_err is None, f"Expected MigrationInventory schema to accept {bad_path!r}, got {sch_err}"

        # Literal SPEC-07 §2.1 L30 yields empty segments -> panic on segments[-1]!
        segs = _cleanroom_spec07_normalize(bad_path)
        assert segs == [], f"Expected empty segments for {bad_path!r}, got {segs}"

        # Contrast: Reference tools/seallink_verifier.py:130-131 rejects via undocumented `if not segs: return True`
        assert _is_forbidden_export_item(inv["items"][0]) is True

    # Negative control: normal safe relative path passes both schema and _is_forbidden_export_item
    good_item = {"media_type": "text/plain", "path": "inbox/msg-001.eml", "sha256": _h32("ok"), "size_bytes": "42"}
    assert validate_against_schema(
        "schemas/invocation.schema.json#/$defs/MigrationInventory",
        {"holder_name": "id/alice", "items": [good_item], "label": "primary", "migration_id": _h32("mig"), "service_type": "mail"},
        require_jsonschema=True,
    ) is None
    assert _is_forbidden_export_item(good_item) is False

    print("PASS H-S5-13 (Class II, MEDIUM): MigrationInventory accepts '.', '/', '   ', '././'; literal SPEC-07 §2.1 L30 yields segments=[] (panic on segments[-1]), defended only by undocumented seallink_verifier.py:130.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
