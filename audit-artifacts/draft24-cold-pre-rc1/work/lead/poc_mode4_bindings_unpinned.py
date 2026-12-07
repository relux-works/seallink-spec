#!/usr/bin/env python3
"""Lead PoC: D24-FIX-04 Mode-4 raw continuation bindings are not pinned by the portable vectors.

D24-FIX-04 (CHANGELOG.md:9; SPEC-05 §6 Mode 4, spec/SPEC-05-contracts-and-credentials.md ~:221-227) says spending a
terminated handover epoch's `handover_next_vout` cannot convict honest terminated L1 without a GENUINE same-epoch
continuation fault. The reference decides "genuine" in `verify_log_fraud` (tools/seallink_verifier.py ~:12970-12980)
with an OR-chain of seven bindings on the raw continuation `np_r` vs the authenticated predecessor `pp_c`:
  network, genesis, role, log_id, genesis_seal_outpoint, prev_log_outpoint == {cp_prev_txid, handover vout}, seq > prev seq.

The CI portable mutation report (run 47811570039, vo-verifier-logic.json) shows every `or->and` mutant on those lines
SURVIVED. This PoC makes the stronger, implementer-shaped change: it DELETES one binding line at a time (an
implementation that simply forgot that check) in a scratch worktree and runs the portable oracle
(`speclint --strict --require-jsonschema --vectors-only --emit-ndjson`).
RESULT: CONFIRMED if, for at least one deleted binding, the canonical NDJSON stays byte-identical (7e6c63f7...),
i.e. a Go/Rust implementation without that binding still attests `status: pass`.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

wt = Path(sys.argv[1]).resolve()
py = sys.argv[2]
CANON = "7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff"
vf = wt / "tools" / "seallink_verifier.py"
orig = vf.read_text(encoding="utf-8")
lines = orig.split("\n")

TARGETS = {
    "role": 'or np_r["role"] != pp_c["role"]',
    "prev_log_outpoint": 'or np_r["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": exp_vout_r}',
    "seq_increase": 'or np_r["seq"] <= pp_c["seq"]',
}
sel = sys.argv[3].split(",") if len(sys.argv) > 3 else list(TARGETS)
survivors = []
try:
    for name in sel:
        needle = TARGETS[name]
        hits = [i for i, l in enumerate(lines) if l.strip() == needle]
        if len(hits) != 1:
            print(f"{name}: anchor hits={len(hits)} (expected 1) -> skip")
            continue
        i = hits[0]
        patched = lines[:i] + lines[i + 1:]
        vf.write_text("\n".join(patched), encoding="utf-8")
        out = wt / f"poc_mode4_{name}.ndjson"
        env = dict(os.environ, PYTHONHASHSEED="42")
        p = subprocess.run([py, "-P", "-s", "tools/speclint.py", "--strict", "--require-jsonschema", "--vectors-only",
                            "--emit-ndjson", str(out)], cwd=wt, capture_output=True, text=True, env=env, timeout=7200)
        dig = hashlib.sha256(out.read_bytes()).hexdigest() if out.exists() else None
        tail = (p.stdout.strip().splitlines() or [""])[-1][:120]
        print(f"deleted binding '{name}' (tools/seallink_verifier.py:{i + 1}): speclint rc={p.returncode} [{tail}] sha256={dig} identical={dig == CANON}")
        if p.returncode == 0 and dig == CANON:
            survivors.append(name)
        vf.write_text(orig, encoding="utf-8")
        out.unlink(missing_ok=True)
finally:
    vf.write_text(orig, encoding="utf-8")

if survivors:
    print(f"RESULT: CONFIRMED portable vectors stay byte-identical with Mode-4 continuation binding(s) {survivors} deleted")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED every deleted binding changes the portable NDJSON")
sys.exit(1)
