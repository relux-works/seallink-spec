"""Verify recorded evidence directly from bytes. Run in the pinned checkout's root."""
import hashlib
import io
import json
import re
import sys
from pathlib import Path

TRACE = Path("conformance/traces-regtest")
TAG = "v1.0.0-draft.23"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_n(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise ValueError("truncated transaction")
    return data


def compact(stream):
    lead = read_n(stream, 1)[0]
    if lead < 253:
        return lead
    return int.from_bytes(read_n(stream, 1 << (lead - 252)), "little")


def parse_tx(raw):
    stream = io.BytesIO(raw)
    version = read_n(stream, 4)
    has_witness = raw[4:6] == b"\x00\x01"
    if has_witness:
        read_n(stream, 2)
    start = stream.tell()
    inputs = compact(stream)
    for _ in range(inputs):
        read_n(stream, 36)
        read_n(stream, compact(stream))
        read_n(stream, 4)
    outputs = []
    for _ in range(compact(stream)):
        value = int.from_bytes(read_n(stream, 8), "little")
        outputs.append((value, read_n(stream, compact(stream))))
    end = stream.tell()
    if has_witness:
        for _ in range(inputs):
            for _ in range(compact(stream)):
                read_n(stream, compact(stream))
    stripped = version + raw[start:end] + read_n(stream, 4)
    assert stream.read() == b""
    txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    return txid, outputs


def normalize(rel, raw):
    if rel.endswith(".py"):
        return raw
    if rel.startswith("registry/"):
        old = b'"version": "1.0.0-draft.23"'
        assert raw.count(old) == 1
        return raw.replace(old, b'"version": "<RELEASE_VERSION>"')
    pattern = rb'("(?:\$id|\$ref)"\s*:\s*"https://seallink\.org/releases/)' + re.escape(TAG.encode()) + rb'/'
    norm, n = re.subn(pattern, rb'\g<1><RELEASE_TAG>/', raw)
    assert n >= 1
    return norm


def verify_record(j):
    counts = j["live_opreturn_action_counts"]
    proofs = j["live_opreturn_provenance"]
    codes = {f"0x{i:02x}" for i in range(1, 21) if i != 6}
    reg = json.loads(Path("registry/opreturn-actions.json").read_bytes())
    assert codes == {x["code"] for x in reg["actions"] if x["status"] != "reserved"}
    assert codes == set(counts) == set(proofs) == set(j["live_opreturn_actions_covered"])
    for opcode, p in proofs.items():
        txid, outputs = parse_tx(bytes.fromhex(p["raw_tx_hex"]))
        value, script = outputs[p["vout"]]
        assert txid == p["txid"] and value == 0
        assert script.startswith(b"\x6a\x05SLNK" + bytes.fromhex(opcode[2:]))
        assert script[7] == len(script[8:]) <= 75 and script[8] == 1
    traces = [v for k, v in sorted(j.items()) if k.startswith("trace_")]
    verdicts = [len(v["verdicts"]) for v in traces]
    offline = sum(len(v.get("offline_supplementary_checks", {})) for v in traces)
    n = traces[-1]["verdicts"]["d23_fix04_live_cnamescript_op_nop_only_standard"]
    assert (n["verdict"], n["testmempoolaccept_allowed"], n["history_truncated"], n["updates_count"]) == ("ADMIT", True, False, 5)
    assert verdicts == [5, 10, 13, 3, 10, 9, 15, 21, 25] and offline == 4
    assert sum(counts.values()) == 78 and j["stopped_all_owned_processes"]
    assert j["node_meta"]["version"] == 280000 and j["node_b_rpcwhitelist_enforced"]
    return {"verdict_counts": verdicts, "sum": sum(verdicts), "offline": offline,
            "opreturn_txids_decoded": len(proofs), "action_observations": sum(counts.values()),
            "op_nop": n, "tip": j["final_tip_height"], "elapsed_seconds": j["elapsed_seconds"]}


def main():
    sums = (TRACE / "SHA256SUMS").read_text().splitlines()
    for line in sums:
        digest, filename = line.split("  ")
        assert sha((TRACE / filename).read_bytes()) == digest
    j = json.loads((TRACE / "observed-traces.json").read_bytes())
    paths = {str(p) for p in Path("schemas").glob("*.schema.json")} | {
        "conformance/schemas/chainview.schema.json", "conformance/traces-regtest/run_traces_regtest.py",
        "registry/opreturn-actions.json", "tools/nc_rpc_adapter.py", "tools/seallink_ref.py", "tools/seallink_verifier.py",
    }
    assert len(paths) == 21 and paths == set(j["artifact_sha256"]) == set(j["artifact_content_sha256"])
    for rel in sorted(paths):
        raw = Path(rel).read_bytes()
        assert sha(raw) == j["artifact_sha256"][rel]
        assert sha(normalize(rel, raw)) == j["artifact_content_sha256"][rel]
    result = {"raw": len(paths), "normalized": len(paths), "checksums": len(sums), "archived": verify_record(j)}
    if len(sys.argv) > 1:
        result["local_run"] = verify_record(json.loads(Path(sys.argv[1]).read_bytes()))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
