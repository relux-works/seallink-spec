#!/usr/bin/env python3
"""Run every draft.17 standards-review probe against a SealLink checkout and merge the results.

Offline and deterministic: no network, no wallet, no node. Each probe module under probes/
imports the code under test from <repo>/tools and never writes into the checkout.

    PYTHONDONTWRITEBYTECODE=1 python3 observations.py --repo <checkout> --out observations.json

Probe modules (keys of the merged JSON):
  journal_wire   B2 restart, chain-bound c(0) definitions, 80-byte 0x13, recorded nc28.0 evidence,
                 Witness Profile W, vector ChainView/blocks scan, SPEC-01 §7 precedence,
                 clientDataJSON I-JSON, deterministic CBOR, SSHSIG via stock OpenSSH
  quotas_budget  B1 quota-key injectivity (admission/settlement/replay/bearer/rows), H2 0x14 budget
  reorg_b3_b4    B3 transitive honest-RBF checkpoint_state_id, B4 removed_sets across reorgs
  spv            B5 / H1 Tier-2 SPV (genuine mainnet headers + real mined Trace-07 regtest fixture)
  codes_notes    M1 avatar labels, M2 named-recipient codes, L1 migration modes, Implementation Notes
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULES = ("journal_wire", "quotas_budget", "reorg_b3_b4", "spv", "codes_notes")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=HERE.parents[1])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only", help="comma-separated module names")
    a = ap.parse_args()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    # Tree ids of the reviewed directories (unchanged by the additive audit commit, so the snapshot stays reproducible).
    trees = {}
    for d in ("conformance", "profiles", "registry", "schemas", "spec", "tools", "vectors"):
        trees[d] = subprocess.run(["git", "-C", str(a.repo), "rev-parse", f"HEAD:{d}"], capture_output=True, text=True).stdout.strip() or None
    merged: dict[str, object] = {"reviewed_trees": trees}
    failed = []
    for m in (a.only.split(",") if a.only else MODULES):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / f"{m}.json"
            p = subprocess.run([sys.executable, str(HERE / "probes" / f"{m}.py"), "--repo", str(a.repo.resolve()), "--out", str(out)],
                               env=env, capture_output=True, text=True, timeout=1800)
            if p.returncode != 0:
                failed.append(m)
                merged[m] = {"error": p.stderr[-4000:]}
            else:
                merged[m] = json.loads(out.read_text())
    a.out.write_text(json.dumps(merged, indent=2, sort_keys=True, default=str) + "\n")
    print(f"wrote {a.out} ({', '.join(k for k in merged if k != 'repo_head')}); failed: {failed or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
