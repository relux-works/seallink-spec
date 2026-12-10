#!/usr/bin/env python3
"""H-07 PoC (LOW): SPEC-07:30 (rewritten by D24-FIX-12 for R23-6 L-14) normalizes the migration export media type and path
segments by ASCII-lowercasing; the reference uses Python str.lower(), which maps U+212A KELVIN SIGN to ASCII 'k'.
Items whose only 'k' is a Kelvin sign are refused by the reference but not by the text-literal ASCII rule.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import sys
from pathlib import Path
try:
    ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
    sys.path.insert(0, str(ROOT / "tools"))
    import seallink_verifier as sv
    s07 = (ROOT / "spec/SPEC-07-services-and-portability.md").read_text(encoding="utf-8").splitlines()[29]
    t_mt = "trimming leading/trailing ASCII space `0x20` and tab `0x09` only, and ASCII-lowercasing) equals one of the exact six forbidden credential media types" in s07
    t_p = "and ASCII-lowercasing) has ANY directory segment in" in s07
    K = "K"
    def ascii_lower(s: str) -> str:
        return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)
    def text_forbidden(item):
        mt = item["media_type"].split(";", 1)[0].strip(" \t")
        if ascii_lower(mt) in sv._FORBIDDEN_EXPORT_MEDIA_TYPES:
            return True
        segs = [ascii_lower(x.strip(" \t").rstrip(". \t")) for x in item["path"].strip(" \t").replace("\\", "/").split("/") if x.strip(" \t") not in ("", ".")]
        base = segs[-1]
        return (any(s in sv._FORBIDDEN_EXPORT_DIR_SEGMENTS for s in segs[:-1]) or base == ".env" or base.startswith(".env.")
                or base in sv._FORBIDDEN_EXPORT_FILENAMES or base.endswith("_sk") or base.endswith(sv._FORBIDDEN_EXPORT_EXTENSIONS))
    probes = [
        {"media_type": "application/octet-stream", "path": "mail/archive.bin"},                 # control: allowed by both
        {"media_type": "application/pkcs8", "path": "mail/x.bin"},                              # control: forbidden by both
        {"media_type": f"application/p{K}cs8", "path": "mail/x.bin"},                           # Kelvin in media type
        {"media_type": "application/octet-stream", "path": f"mail/id.{K}ey"},                   # Kelvin in extension
        {"media_type": "application/octet-stream", "path": f"{K}eys/wallet.bin"},               # Kelvin in reserved dir
    ]
    div = 0
    for it in probes:
        ref = sv._is_forbidden_export_item(it); txt = text_forbidden(it)
        div += ref != txt
        print(f"{it!r:80s} reference_forbidden={ref} text_ascii_forbidden={txt}{'  <-- DIVERGE' if ref != txt else ''}")
    if t_mt and t_p and div:
        print(f"RESULT: CONFIRMED -- {div} export items diverge (reference Unicode str.lower() vs text ASCII-lowercasing; U+212A KELVIN SIGN)")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- no divergence")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
