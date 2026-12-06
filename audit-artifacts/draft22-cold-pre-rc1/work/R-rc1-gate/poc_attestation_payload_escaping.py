#!/usr/bin/env python3
"""PoC R-09: CONFORMANCE.md §4.1 defines the signed payload only as "exact UTF-8, single-line, lexicographically sorted
compact JSON". It does not say how strings are escaped. The gate builds the payload with Python
json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) (verify_rc1_gate.py:456).
Go's standard encoding/json Marshal escapes <, > and & as \\u003c/\\u003e/\\u0026 by default (also U+2028/2029). The schema
allows these characters in `toolchain` (SingleLineText). For such a toolchain, a Go implementer who follows §4.1 with the
stock encoder signs different bytes, and the gate rejects a correct attestation (fail-closed interop trap).
Requires the `go` toolchain (offline: standard library only).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GO_SRC = r'''package main
import ("encoding/json"; "fmt"; "os")
func main() {
	m := map[string]interface{}{"canonical_ndjson_sha256": "d4f6", "language": "go", "live_traces_sha256": "aa",
		"normative_content_sha256": "bb", "normative_tree_sha256": "cc", "repo_commit": "0123456789abcdef0123456789abcdef01234567",
		"status": "pass", "tag": "v1.0.0-rc1", "toolchain": os.Args[1], "total_cases": 3148, "vectors_tree_sha256": "dd"}
	b, _ := json.Marshal(m)
	fmt.Printf("%s\n", b)
}
'''


def main() -> int:
    if not shutil.which("go"):
        print("RESULT: NOT-CONFIRMED -- go toolchain not available")
        return 1
    with tempfile.TemporaryDirectory(prefix="rc1-goesc-") as td:
        Path(td, "main.go").write_text(GO_SRC)
        env = dict(os.environ, GOCACHE=str(Path(td, ".cache")), GOPATH=str(Path(td, ".gopath")), GO111MODULE="off", GOFLAGS="")
        rows = []
        for tc in ("go1.24.0 linux/amd64", "go1.24.0 <devel> & experiments", "rustc 1.83.0 (90b35a623 2024-11-26)"):
            go = subprocess.run(["go", "run", "main.go", tc], cwd=td, capture_output=True, env=env, timeout=600).stdout
            obj = {"canonical_ndjson_sha256": "d4f6", "language": "go", "live_traces_sha256": "aa", "normative_content_sha256": "bb",
                   "normative_tree_sha256": "cc", "repo_commit": "0123456789abcdef0123456789abcdef01234567", "status": "pass",
                   "tag": "v1.0.0-rc1", "toolchain": tc, "total_cases": 3148, "vectors_tree_sha256": "dd"}
            py = (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
            rows.append((tc, go == py, go.decode().split('"toolchain":')[1].split(',"total')[0] if go else "<go failed>"))
            print(f"{tc!r:42s} go==python: {go == py}  go toolchain field: {rows[-1][2]}")
    if rows[0][1] and rows[2][1] and not rows[1][1]:
        print("RESULT: CONFIRMED -- stock Go encoding/json yields different §4.1 payload bytes for a schema-valid toolchain containing <, > or &")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- {rows}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
