#!/usr/bin/env python3
"""Run the repository's live nc28.0 regtest trace harness unchanged and record the raw transactions it broadcasts.

`conformance/traces-regtest/run_traces_regtest.py` is imported from a pristine checkout and executed through its own
`main()`. The only interposition is a pass-through wrapper around `subprocess.run` that copies the namecoin-cli traffic
of a few methods (broadcasts, block/tx lookups) into a log, so the transactions the published `observed-traces.json`
records only by txid (e.g. the Trace-08 `0x0B` break inside `OP_NAME_UPDATE`) can be decoded independently afterwards.
No repository file is modified; the harness creates and deletes its own two loopback regtest nodes.

    HOME=<scratch>/home TMPDIR=<scratch>/tmp python3 run_traces_capture.py \
        --repo <pristine checkout> --bin-dir <nc28.0 bin dir> --out-dir <dir>

Writes into --out-dir: observed-traces.live.json, trace-07-tier2-spv-fixture.live.json, rpc-capture.json
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

CAPTURE = {
    "sendrawtransaction", "submitpackage", "testmempoolaccept", "generatetoaddress",
    "getrawtransaction", "getblockheader", "getblockhash", "name_history",
    "invalidateblock", "reconsiderblock",
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    a = ap.parse_args()
    repo, out = a.repo.resolve(strict=True), a.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path[:0] = [str(repo / "conformance" / "traces-regtest"), str(repo / "tools")]

    log: list[dict] = []
    real_run = subprocess.run

    def run(cmd, *args, **kw):  # pass-through; records, never alters, the call or its result
        t = time.time()
        p = real_run(cmd, *args, **kw)
        try:
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("namecoin-cli"):
                method = next((str(c) for c in cmd[1:] if not str(c).startswith("-")), None)
                if method in CAPTURE:
                    port = next((str(c).split("=", 1)[1] for c in cmd if str(c).startswith("-rpcport=")), None)
                    log.append({
                        "seq": len(log), "t": round(t, 3), "port": port, "method": method,
                        "params": [x for x in (kw.get("input") or "").split("\n") if x],
                        "rc": p.returncode,
                        "stdout": p.stdout if p.returncode == 0 else None,
                        "stderr": (p.stderr or "")[:600] if p.returncode else None,
                    })
        except Exception as exc:  # recording must never change harness behaviour
            log.append({"seq": len(log), "capture_error": repr(exc)})
        return p

    subprocess.run = run
    import run_traces_regtest as rt  # noqa: E402  (imported after the wrapper is installed)

    sys.argv = [
        "run_traces_regtest.py", "--bin-dir", str(a.bin_dir),
        "--output-json", str(out / "observed-traces.live.json"),
        "--spv-fixture-out", str(out / "trace-07-tier2-spv-fixture.live.json"),
    ]
    rc: int | str = "exception"
    t0 = time.time()
    try:
        rc = rt.main()
    finally:
        (out / "rpc-capture.json").write_text(json.dumps(
            {"harness_rc": rc, "wall_seconds": round(time.time() - t0, 1), "calls": log}, separators=(",", ":")) + "\n")
    return int(rc) if isinstance(rc, int) else 1


if __name__ == "__main__":
    sys.exit(main())
