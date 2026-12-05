#!/usr/bin/env python3
"""PoC A-02: RUNNERS.md §5.1 line 277 says `log_entry_digests` emits one row per sorted member key
(`#<sorted_key>`), with no exclusion. The vector object has 4 members (entry_0x01..03 and
`input_content_addr`), so a RUNNERS-literal runner emits 4 rows / 3051 total, while the canonical
NDJSON emits 3 rows / 3050 total (it silently skips `input_content_addr`).
Also re-runs the clean-room generator in both modes to show the resulting digests.

Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "reference_full.ndjson")
REF_SHA = "a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738"


def main():
    try:
        raw = open(REF, "rb").read()
        if hashlib.sha256(raw).hexdigest() != REF_SHA:
            print("RESULT: NOT-CONFIRMED reference NDJSON sha256 mismatch")
            return 2
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        l277 = md[276]
        assert "`log_entry_digests`" in l277 and "#<sorted_key>" in l277, l277
        led = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))["artifact_and_log_primitives"]["log_entry_digests"]
        ref_ids = [json.loads(l)["id"] for l in raw.decode("utf-8").splitlines()
                   if json.loads(l)["id"].startswith("artifact_and_log_primitives.log_entry_digests#")]
        spec = importlib.util.spec_from_file_location("gen", os.path.join(HERE, "cleanroom_expected_ndjson.py"))
        gen = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True
        spec.loader.exec_module(gen)
        lines, _ = gen.generate(strict=False)
        lit = "".join(lines).encode()
        gen.ADOPT_QUIRKS = True
        qlines, _ = gen.generate(strict=False)
        q = "".join(qlines).encode()
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:277: %s" % l277.strip())
    print("vector log_entry_digests members (sorted): %s" % sorted(led))
    print("RUNNERS-literal rows: %d ; reference rows: %d -> %s" % (len(led), len(ref_ids), ref_ids))
    print("clean-room generator, RUNNERS-literal : %d rows sha256=%s" % (len(lines), hashlib.sha256(lit).hexdigest()))
    print("clean-room generator, + 2 undocumented reference behaviours (A-01 order, A-02 skip): %d rows sha256=%s byte-identical=%s"
          % (len(qlines), hashlib.sha256(q).hexdigest(), q == raw))
    missing = sorted(set("artifact_and_log_primitives.log_entry_digests#" + k for k in led) - set(ref_ids))
    if len(led) == 4 and len(ref_ids) == 3 and missing == ["artifact_and_log_primitives.log_entry_digests#input_content_addr"]:
        print("RESULT: CONFIRMED RUNNERS §5.1 yields 4 log_entry_digests rows (3051 total); reference emits 3 (3050), skipping input_content_addr without any documented rule")
        return 0
    print("RESULT: NOT-CONFIRMED row sets agree")
    return 1


if __name__ == "__main__":
    sys.exit(main())
