#!/usr/bin/env python3
"""Run the R22-7 checker (origin/audit/draft22-cold-pre-rc1-astra:audit-artifacts/draft22-cold-pre-rc1/check_chainviews.py,
copied verbatim as r22_7_check_chainviews_verbatim.py) against the draft.23 vectors/ of the current repo root, and summarise
its differences by group (opt-out negative / other negative / positive_or_trace). Run from repo root."""
import contextlib, io, json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import r22_7_check_chainviews_verbatim as R
R.VECTORS = pathlib.Path("vectors").resolve()
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    R.main()
out = json.loads(buf.getvalue())
print("snapshots_by_suite:", out["snapshots_by_suite"], "total", sum(out["snapshots_by_suite"].values()))
print("differences_by_group:", json.dumps(out["differences_by_group"], sort_keys=True))
nonopt = {k: [d for d in v if not d["opt_out"]] for k, v in out["differences"].items()}
print("non-opt-out differences:", {k: len(v) for k, v in nonopt.items() if v})
for k, v in nonopt.items():
    for d in v[:6]:
        print("   ", k, d["suite"][:14], d["case"][:90], d["location"][:60], d["verdict"], d["refusal"])
obs = out["observations"]
print("observations:", {k: obs[k] for k in sorted(obs) if not k.startswith(("block_above", "stale", "height_inv", "competing", "spent_by_m", "spent_by_o", "name_op", "indexed", "bare", "contract_seal", "self_funded_mis", "self_funded_no", "name_height", "confirmed_sp"))})
print("exemptions:", len(out["exemptions"]))
