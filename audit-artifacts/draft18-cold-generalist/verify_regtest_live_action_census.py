#!/usr/bin/env python3
"""Live companion to poc_regtest_19of19_hardcoded.py (TOOL-03), NOT a defect PoC: measures which SLNK action bytes the
nine-trace nc28.0 regtest run ACTUALLY puts on chain, instead of trusting the hard-coded literal.

It runs conformance/traces-regtest/run_traces_regtest.py unchanged, except that RegtestCluster.stop() is
wrapped: before the nodes are torn down, every block of the writer node is fetched (getblock <hash> 2) and
every output script is decoded; SLNK frames (OP_RETURN 'SLNK' <action> ...) found in confirmed blocks and in
the mempool are tallied. Requires official Namecoin Core 28.0 binaries; takes ~20 minutes.

Usage (from repo root):
  python3 audit-artifacts/draft18-cold-generalist/verify_regtest_live_action_census.py \
      --bin-dir /path/to/namecoin-28.0/bin --out-dir /some/scratch/dir
Exit 0 + CONFIRMED when the on-chain census differs from the runner's claimed 19/19 set; exit 1 ("NOT REPRODUCED")
when every claimed action byte really was confirmed on chain. Audit result on 2026-12-02 (nc28.0): exit 1, 19/19 confirmed
(see logs/live-census/), i.e. the CLAIM is true; only its derivation (a literal) and its evidence (raw hex for 10/19) are defective.
"""
import argparse, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser()
ap.add_argument("--bin-dir", required=True, type=Path)
ap.add_argument("--out-dir", required=True, type=Path)
a = ap.parse_args()
a.out_dir.mkdir(parents=True, exist_ok=True)
census_path = a.out_dir / "slnk-census.json"

sys.path.insert(0, str(ROOT / "conformance" / "traces-regtest"))
import run_traces_regtest as rt  # noqa: E402

def slnk_action(spk_hex: str):
    b = bytes.fromhex(spk_hex)
    if len(b) < 7 or b[0] != 0x6A:
        return None
    if b[1] <= 75:
        body = b[2:]
    elif b[1] == 0x4C:
        body = b[3:]
    else:
        return None
    return f"0x{body[4]:02x}" if body[:4] == b"SLNK" and len(body) > 4 else None

_orig_stop = rt.RegtestCluster.stop
def _stop_with_census(self):
    census = {"confirmed": {}, "mempool": {}, "error": None, "tip": None}
    try:
        tip = int(self.rpc(0, "getblockcount")); census["tip"] = tip
        for h in range(tip + 1):
            blk = self.rpc(0, "getblock", self.rpc(0, "getblockhash", h), 2)
            for tx in blk["tx"]:
                for vo in tx.get("vout", []):
                    act = slnk_action(vo["scriptPubKey"]["hex"])
                    if act:
                        census["confirmed"].setdefault(act, []).append({"height": h, "txid": tx["txid"], "vout": vo["n"]})
        for txid in self.rpc(0, "getrawmempool") or []:
            tx = self.rpc(0, "getrawtransaction", txid, True)
            for vo in tx.get("vout", []):
                act = slnk_action(vo["scriptPubKey"]["hex"])
                if act:
                    census["mempool"].setdefault(act, []).append({"txid": txid, "vout": vo["n"]})
    except Exception as exc:  # keep teardown intact
        census["error"] = f"{type(exc).__name__}: {exc}"
    census_path.write_text(json.dumps(census, indent=1, sort_keys=True))
    return _orig_stop(self)
rt.RegtestCluster.stop = _stop_with_census

sys.argv = ["run_traces_regtest.py", "--bin-dir", str(a.bin_dir), "--output-json", str(a.out_dir / "observed-traces.json"),
            "--spv-fixture-out", str(a.out_dir / "trace-07-tier2-spv-fixture.json")]
rc = rt.main()
census = json.loads(census_path.read_text())
claimed = json.loads((a.out_dir / "observed-traces.json").read_text())["live_opreturn_actions_covered"] if rc == 0 else []
conf = sorted(census["confirmed"]); memp = sorted(census["mempool"])
print(f"runner exit code: {rc}; tip height {census['tip']}; census error: {census['error']}")
print(f"claimed live actions ({len(claimed)}): {claimed}")
print(f"actions confirmed on chain ({len(conf)}): {conf}")
print(f"actions only in mempool: {sorted(set(memp) - set(conf))}")
for act in sorted(census["confirmed"]):
    print(f"  {act}: {len(census['confirmed'][act])} confirmed output(s), first at height {census['confirmed'][act][0]['height']}")
missing = [x for x in claimed if x not in census["confirmed"]]
if rc == 0 and missing:
    print(f"CONFIRMED: runner reports 19/19 but {len(missing)} claimed action byte(s) never confirmed on chain: {missing}")
    sys.exit(0)
print(f"NOT REPRODUCED: every claimed action byte was confirmed on chain ({len(conf)} distinct); the 19/19 literal is true for this run")
sys.exit(1)
