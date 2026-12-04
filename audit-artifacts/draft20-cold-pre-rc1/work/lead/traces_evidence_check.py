#!/usr/bin/env python3
"""Independent integrity check of the committed live-regtest evidence (conformance/traces-regtest, p2a-regtest).

Does NOT import any repository tool. Checks:
  1. both SHA256SUMS files against the working tree;
  2. `observed-traces.json.artifact_sha256` (21 entries) against the working tree;
  3. `live_opreturn_provenance`: every raw transaction is parsed with a parser written here, its txid is recomputed
     (double-SHA256 of the witness-stripped serialisation), the named output must be an `OP_RETURN PUSH5 "SLNK"||action …`
     frame whose action byte equals the provenance key, frames must be <= 83 bytes, `0x0c` must be the 78-byte and
     `0x13` the 82-byte self-describing layout; the 19 covered action bytes must be exactly 0x01..0x14 minus 0x06;
  4. the published totals (108 live verdicts + 4 offline supplementary checks, 75 decoded frames, tip height, version);
  5. with --rerun FILE: compares every verdict leaf of an independent live re-run with the committed evidence.

Usage: python3 traces_evidence_check.py [--repo PATH] [--rerun observed-traces-rerun.json]
Ends with `EVIDENCE-CHECK: n OK, m DEVIATION` (exit 0 iff no deviation).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Rd:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise ValueError("truncated")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def varint(self) -> int:
        f = self.u(1)
        return f if f < 0xFD else self.u({0xFD: 2, 0xFE: 4, 0xFF: 8}[f])


def parse_tx(raw: bytes) -> dict:
    r = Rd(raw)
    ver = r.take(4)
    segwit = raw[4:6] == b"\x00\x01"
    if segwit:
        r.take(2)
    start_io = r.i
    vin = []
    for _ in range(r.varint()):
        prev = r.take(36)
        ss = r.take(r.varint())
        seq = r.u(4)
        vin.append((prev, ss, seq))
    vout = []
    for _ in range(r.varint()):
        val = r.u(8)
        spk = r.take(r.varint())
        vout.append((val, spk))
    end_io = r.i
    if segwit:
        for _ in vin:
            for _ in range(r.varint()):
                r.take(r.varint())
    lock = r.take(4)
    if r.i != len(raw):
        raise ValueError("trailing bytes")
    stripped = ver + raw[start_io:end_io] + lock
    txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    return {"txid": txid, "vout": vout, "segwit": segwit, "nin": len(vin)}


def slnk_frame(spk: bytes):
    """Return (action, payload) for `OP_RETURN PUSH5 'SLNK'||action [single push payload]`, else None."""
    if len(spk) < 7 or spk[0] != 0x6A or spk[1] != 0x05 or spk[2:6] != b"SLNK":
        return None
    action, rest = spk[6], spk[7:]
    if not rest:
        return action, b""
    op = rest[0]
    if 1 <= op <= 75:
        n, body = op, rest[1:]
    elif op == 0x4C and len(rest) >= 2:
        n, body = rest[1], rest[2:]
    else:
        return None
    return (action, body) if len(body) == n else None


class Rep:
    def __init__(self):
        self.ok = self.dev = 0

    def row(self, good: bool, what: str, detail: str = ""):
        self.ok += bool(good)
        self.dev += (not good)
        print(f"{'OK       ' if good else 'DEVIATION'} {what}" + (f"  [{detail}]" if detail else ""), flush=True)


def leaves(o, path=""):
    if isinstance(o, dict):
        for k in sorted(o):
            yield from leaves(o[k], f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, f"{path}[{i}]")
    else:
        yield path, o


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--rerun")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    rep = Rep()

    print("## 1. SHA256SUMS")
    for d in ("conformance/traces-regtest", "conformance/p2a-regtest"):
        bad = []
        n = 0
        for ln in (repo / d / "SHA256SUMS").read_text().splitlines():
            if not ln.strip():
                continue
            h, name = ln.split()
            n += 1
            if sha((repo / d / name).read_bytes()) != h:
                bad.append(name)
        rep.row(not bad and n > 0, f"{d}/SHA256SUMS: {n} entries match the working tree", ", ".join(bad))

    obs = json.loads((repo / "conformance/traces-regtest/observed-traces.json").read_text())
    print("\n## 2. artifact_sha256")
    art = obs["artifact_sha256"]
    bad = [k for k, v in art.items() if not (repo / k).is_file() or sha((repo / k).read_bytes()) != v]
    rep.row(len(art) == 21 and not bad, f"observed-traces.json artifact_sha256: {len(art)} files pinned, all equal to the working tree", ", ".join(bad))
    must = {"tools/seallink_verifier.py", "tools/seallink_ref.py", "tools/nc_rpc_adapter.py", "conformance/traces-regtest/run_traces_regtest.py",
            "conformance/schemas/chainview.schema.json", "registry/opreturn-actions.json"} | {f"schemas/{p.name}" for p in (repo / "schemas").glob("*.schema.json")}
    rep.row(must <= set(art), "pinned set covers the verifier, reference, adapter, runner, all 15 schemas + chainview schema, opreturn registry",
            ", ".join(sorted(must - set(art))))

    print("\n## 3. live_opreturn_provenance (independent raw-transaction parser)")
    prov = obs["live_opreturn_provenance"]
    want = {f"0x{i:02x}" for i in range(1, 0x15)} - {"0x06"}
    rep.row(set(prov) == want, f"provenance keys are exactly the 19 non-reserved action bytes 0x01..0x14 without 0x06 ({len(prov)} keys)")
    reg = json.loads((repo / "registry/opreturn-actions.json").read_text())
    lens = {}
    for k in sorted(prov):
        e = prov[k]
        try:
            tx = parse_tx(bytes.fromhex(e["raw_tx_hex"]))
        except Exception as exc:  # noqa: BLE001
            rep.row(False, f"{k}: raw tx parses", str(exc))
            continue
        spk = tx["vout"][e["vout"]][1] if e["vout"] < len(tx["vout"]) else b""
        fr = slnk_frame(spk)
        good = tx["txid"] == e["txid"] and fr is not None and fr[0] == int(k, 16) and len(spk) <= 83 and tx["vout"][e["vout"]][0] == 0
        lens[k] = len(spk)
        rep.row(good, f"{k}: txid recomputed == recorded, vout {e['vout']} is a zero-value SLNK frame with action {k}, script {len(spk)} B <= 83 B, {e.get('observation')} at height {e.get('block_height')}",
                "" if good else f"txid_ok={tx['txid'] == e['txid']} frame={fr}")
        if k == "0x0c" and fr:
            p = fr[1]
            rep.row(len(spk) == 78 and len(p) == 70 and p[0] == 0x01 and p[69] == 0x00,
                    "0x0c: 78-byte script = OP_RETURN PUSH5 SLNK||0x0c PUSH70 [version 0x01 | binding_id 32 | target_reg_txid 32 | vout le32 | loc_type 0x00]",
                    f"script={len(spk)} payload={len(p)} version={p[:1].hex()} loc_type={p[-1:].hex()}")
        if k == "0x13" and fr:
            rep.row(len(spk) == 82 and len(fr[1]) == 74, "0x13: 82-byte script (74-byte payload)", f"script={len(spk)} payload={len(fr[1])}")
    print("    frame script lengths observed on chain:", json.dumps(lens, sort_keys=True))
    print("    registry/opreturn-actions.json top-level keys:", sorted(reg)[:12])

    print("\n## 4. published totals")
    counts = obs["live_opreturn_action_counts"]
    nv = sum(len(v.get("verdicts", {})) for k, v in obs.items() if k.startswith("trace_"))
    noff = sum(len(v.get("offline_supplementary_checks", {})) for k, v in obs.items() if k.startswith("trace_"))
    ntr = sum(1 for k in obs if k.startswith("trace_"))
    rep.row(ntr == 9, f"{ntr} traces recorded (claimed 9)")
    rep.row(nv == 108, f"{nv} live verdict entries (claimed 108)")
    rep.row(noff == 4, f"{noff} offline supplementary checks (claimed 4)")
    rep.row(sum(counts.values()) == 75 and set(counts) == want, f"{sum(counts.values())} decoded SLNK frames over {len(counts)} action bytes (claimed 75 / 19)")
    rep.row(obs.get("live_opreturn_actions_count") == 19, "live_opreturn_actions_count == 19")
    rep.row(obs.get("final_tip_height") == 1320 and obs.get("elapsed_seconds") == 1353.94, "final_tip_height 1320 and elapsed 1353.94 s as published",
            f"{obs.get('final_tip_height')} / {obs.get('elapsed_seconds')}")
    rep.row(obs.get("spec_version") == "1.0.0-draft.20", "spec_version == 1.0.0-draft.20")
    rep.row(obs.get("node_meta", {}).get("subversion") == "/Satoshi:28.0.0/" and obs.get("chain") == "regtest", "Namecoin Core /Satoshi:28.0.0/ regtest")
    rep.row(obs.get("stopped_all_owned_processes") is True and obs.get("node_b_rpcwhitelist_enforced") is True and len(obs.get("node_b_rpcwhitelist", [])) == 9,
            "observer node B ran with an enforced 9-method read-only RPC whitelist; all owned processes stopped")

    if a.rerun:
        print("\n## 5. independent live re-run vs committed evidence")
        rr = json.loads(Path(a.rerun).read_text())
        same = diff = 0
        diffs = []
        for k in sorted(k for k in obs if k.startswith("trace_")):
            a_l = dict(leaves(obs[k].get("verdicts", {})))
            b_l = dict(leaves(rr.get(k, {}).get("verdicts", {})))
            for path in sorted(set(a_l) | set(b_l)):
                if a_l.get(path, "<absent>") == b_l.get(path, "<absent>"):
                    same += 1
                else:
                    diff += 1
                    diffs.append(f"{k}{path}: committed={a_l.get(path, '<absent>')!r} rerun={b_l.get(path, '<absent>')!r}")
        nv_r = sum(len(v.get("verdicts", {})) for k, v in rr.items() if k.startswith("trace_"))
        print(f"    verdict leaves identical: {same}; different: {diff}; re-run verdict entries: {nv_r}; re-run tip {rr.get('final_tip_height')}, {rr.get('elapsed_seconds')} s")
        for dln in diffs[:20]:
            print("      ", dln[:300])
        txid_only = all(("txid" in d or "_hash" in d or "height" in d) for d in diffs)
        rep.row(nv_r == 108 and (diff == 0 or txid_only), "re-run reproduces every verdict leaf (differences, if any, are run-specific txids/hashes/heights)",
                f"{diff} differing leaves")
        rep.row(rr.get("live_opreturn_action_counts") == counts, "re-run decodes the same per-action frame counts", json.dumps(rr.get("live_opreturn_action_counts"), sort_keys=True))
        rep.row(rr.get("final_tip_height") == obs.get("final_tip_height"), "re-run reaches the same final tip height", str(rr.get("final_tip_height")))

    print(f"\nEVIDENCE-CHECK: {rep.ok} OK, {rep.dev} DEVIATION")
    return 0 if rep.dev == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
