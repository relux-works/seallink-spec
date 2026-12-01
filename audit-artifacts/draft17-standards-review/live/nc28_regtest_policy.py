#!/usr/bin/env python3
"""Live nc28.0 checks of SPEC-02 deployment / relay-policy statements on throwaway regtest nodes.

Each node gets a fresh temporary datadir and a free loopback RPC port, with no P2P listening, no peers, no DNS seeds;
it is stopped and its datadir deleted afterwards. Nothing touches any other node or datadir.

  help_defaults   `namecoind -help` text: -datacarriersize default, -prune / -txindex / -namehistory
  prune_txindex   SPEC-02:31 Implementation Note: -prune=1 -txindex=1 and -prune=550 -txindex=1 (expected: refuse to
                  start), -prune=1 -namehistory=1, and -prune=1 alone (starts; then getindexinfo, getrawtransaction
                  without a block hash, and the reference adapter's txindex health check + verifier verdict)
  opreturn_relay  testmempoolaccept under -acceptnonstdtxn=0 for SLNK-shaped OP_RETURN scripts of 80 (0x13 frame),
                  83 and 84 bytes

    python3 nc28_regtest_policy.py --repo <checkout> --bin-dir <nc28.0 bin> --work <scratch dir> --out regtest-policy.json
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


class Node:
    def __init__(self, bin_dir: Path, work: Path, flags: list[str]) -> None:
        self.bin = bin_dir
        self.dd = Path(tempfile.mkdtemp(prefix="nc28-policy-", dir=work))
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.cmd = [str(bin_dir / "namecoind"), "-regtest", f"-datadir={self.dd}", f"-rpcport={self.port}",
                    "-server=1", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-listen=0", "-connect=0", "-dnsseed=0",
                    "-fixedseeds=0", "-discover=0", "-onion=0", "-listenonion=0", "-printtoconsole=1", *flags]
        # console output goes to a file: an unread PIPE fills up and blocks namecoind on its log writes
        self.console = self.dd / "console.log"
        self._fh = open(self.console, "w")
        self.p = subprocess.Popen(self.cmd, stdout=self._fh, stderr=subprocess.STDOUT, text=True)

    def wait_ready(self, limit: float = 60.0) -> tuple[bool, str]:
        t0 = time.monotonic()
        while time.monotonic() - t0 < limit:
            if self.p.poll() is not None:
                self._fh.flush()
                return False, self.console.read_text()
            try:
                self.rpc("getblockchaininfo")
                return True, ""
            except RuntimeError:
                time.sleep(0.3)
        return False, "timeout"

    def rpc(self, method: str, *args: Any, wallet: str | None = None) -> Any:
        cmd = [str(self.bin / "namecoin-cli"), "-regtest", f"-datadir={self.dd}", f"-rpcport={self.port}",
               "-rpcconnect=127.0.0.1", "-stdin"] + ([f"-rpcwallet={wallet}"] if wallet else []) + [method]
        vals = [v if isinstance(v, str) else json.dumps(v) for v in args]
        p = subprocess.run(cmd, input="\n".join(vals) + ("\n" if vals else ""), capture_output=True, text=True, timeout=120)
        if p.returncode:
            raise RuntimeError(p.stderr.strip())
        out = p.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def stop(self) -> bool:
        if self.p.poll() is None:
            try:
                self.rpc("stop")
            except RuntimeError:
                self.p.terminate()
            try:
                self.p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        ok = self.p.poll() is not None
        self._fh.close()
        shutil.rmtree(self.dd, ignore_errors=True)
        return ok


def errline(text: str) -> str | None:
    m = re.findall(r"Error: [^\n]*", text)
    return m[-1].strip() if m else None


def p_help_defaults(bin_dir: Path, **_) -> dict:
    h = subprocess.run([str(bin_dir / "namecoind"), "-help"], capture_output=True, text=True).stdout
    def opt(name: str) -> str:
        m = re.search(rf"\n  -{name}[=<\n].*?(?=\n  -|\Z)", h, re.S)
        return re.sub(r"\s+", " ", m.group(0)).strip() if m else None
    dc = re.search(r"-datacarriersize[^\n]*\n(?:\s{3,}[^\n]*\n)*?[^\n]*?default:\s*(\d+)", h)
    return {"version": subprocess.run([str(bin_dir / "namecoind"), "-version"], capture_output=True, text=True).stdout.splitlines()[0],
            "datacarriersize_default": int(dc.group(1)) if dc else None,
            "datacarriersize": opt("datacarriersize"), "datacarrier": opt("datacarrier"),
            "prune": opt("prune"), "txindex": opt("txindex"), "namehistory": opt("namehistory")}


def _startup_case(bin_dir: Path, work: Path, flags: list[str]) -> dict:
    n = Node(bin_dir, work, flags)
    ready, text = n.wait_ready()
    res = {"flags": flags, "started": ready, "error": None if ready else errline(text), "exit_code": n.p.poll()}
    n.stop()
    return res


def p_prune_txindex(bin_dir: Path, work: Path, repo: Path, **_) -> dict:
    out: dict[str, Any] = {"cases": [_startup_case(bin_dir, work, f) for f in
                                     (["-prune=1", "-txindex=1"], ["-prune=550", "-txindex=1"], ["-prune=1", "-namehistory=1"])]}
    n = Node(bin_dir, work, ["-prune=1"])
    ready, text = n.wait_ready()
    out["prune1_alone_started"] = ready
    if ready:
        bi = n.rpc("getblockchaininfo")
        out["prune1_getblockchaininfo"] = {k: bi.get(k) for k in ("pruned", "automatic_pruning", "prune_target_size")}
        out["prune1_getindexinfo"] = n.rpc("getindexinfo")
        n.rpc("generatetodescriptor", 2, "raw(51)")
        cb = n.rpc("getblock", n.rpc("getblockhash", 1))["tx"][0]
        try:
            n.rpc("getrawtransaction", cb)
            out["prune1_getrawtransaction_without_blockhash"] = "ok"
        except RuntimeError as e:
            out["prune1_getrawtransaction_without_blockhash"] = str(e)[:200]
        sys.path.insert(0, str(repo / "tools"))
        import nc_rpc_adapter as nca  # noqa: E402
        import seallink_verifier as sv  # noqa: E402
        obs = nca.ColdNamecoinObserver(nca.make_cli_rpc(bin_dir, n.dd, n.port, regtest=True), [], network="regtest",
                                       clock_mode="regtest_deterministic")
        out["adapter_check_txindex"] = obs._check_txindex()
        try:
            cv = obs.build_chain_view()
            v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=n.rpc("getblockhash", 0))
            out["adapter_chainview_txindex"] = cv.get("txindex")
            out["verifier_check_chain_observation"] = v.check_chain_observation(sv.ChainView(cv))
        except Exception as e:  # report what the adapter does on this deployment
            out["adapter_build_chain_view_error"] = repr(e)[:300]
    else:
        out["prune1_error"] = errline(text)
    out["stopped"] = n.stop()
    return out


def _spk_slnk(total: int) -> bytes:
    """SLNK-shaped OP_RETURN of exactly `total` bytes: 6a 05 'SLNK' 13 <push N> <N bytes> [OP_1 filler]."""
    head = bytes.fromhex("6a05534c4e4b13")
    n = min(total - len(head) - 1, 75)
    s = head + bytes([n]) + bytes(range(n))
    while len(s) < total:
        s += b"\x51"  # OP_1: push-only filler
    assert len(s) == total
    return s


def _ser_tx(prev_txid: str, vout: int, outs: list[tuple[int, bytes]]) -> str:
    b = struct.pack("<I", 2) + b"\x01" + bytes.fromhex(prev_txid)[::-1] + struct.pack("<I", vout) + b"\x00" + b"\xff\xff\xff\xfd"[::-1]
    b += bytes([len(outs)])
    for val, spk in outs:
        b += struct.pack("<q", val) + bytes([len(spk)]) + spk
    return (b + b"\x00\x00\x00\x00").hex()


def p_opreturn_relay(bin_dir: Path, work: Path, **_) -> dict:
    n = Node(bin_dir, work, ["-acceptnonstdtxn=0", "-txindex=1", "-fallbackfee=0.0002"])
    ready, text = n.wait_ready()
    if not ready:
        return {"error": errline(text)}
    out: dict[str, Any] = {"node_flags": ["-acceptnonstdtxn=0", "-txindex=1"]}
    try:
        n.rpc("createwallet", "policy")
        addr = n.rpc("getnewaddress", "", "bech32", wallet="policy")
        spk = bytes.fromhex(n.rpc("getaddressinfo", addr, wallet="policy")["scriptPubKey"])
        n.rpc("generatetoaddress", 110, addr)
        utxos = sorted(n.rpc("listunspent", 1, 9999999, wallet="policy"), key=lambda u: (-u["confirmations"], u["txid"]))
        res = []
        for k, total in enumerate((42, 50, 80, 83, 84)):
            u = utxos[k]
            amt = int(round(u["amount"] * 1e8))
            raw = _ser_tx(u["txid"], u["vout"], [(amt - 100000, spk), (0, _spk_slnk(total))])  # 0.001 NMC fee: above nc28 min relay fee
            signed = n.rpc("signrawtransactionwithwallet", raw, wallet="policy")
            t = n.rpc("testmempoolaccept", [signed["hex"]])[0]
            res.append({"opreturn_script_bytes": total, "signed": signed["complete"], "allowed": t.get("allowed"),
                        "reject_reason": t.get("reject-reason")})
        out["results"] = res
    finally:
        out["stopped"] = n.stop()
    return out


PROBES = {"help_defaults": p_help_defaults, "prune_txindex": p_prune_txindex, "opreturn_relay": p_opreturn_relay}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only")
    a = ap.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in (a.only.split(",") if a.only else PROBES):
        try:
            out[name] = PROBES[name](bin_dir=a.bin_dir, work=a.work, repo=a.repo.resolve())
        except Exception as e:
            import traceback
            out[name] = {"error": repr(e), "trace": traceback.format_exc()[-2000:]}
    a.out.write_text(json.dumps(out, indent=2, sort_keys=True, default=str) + "\n")
    print(json.dumps(out, indent=1, default=str)[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
