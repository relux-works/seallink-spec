"""Check the recorded trace provenance and two canonical NDJSON streams independently.

Usage from a checkout of the audit branch:
  python3 verify_evidence.py FULL.ndjson VECTORS-ONLY.ndjson [PROJECTED.ndjson]
Only published fixture bytes and the standard library are used.
"""
import argparse
import hashlib
import json
from collections import Counter
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def exact(stream, n):
    part = stream.read(n)
    check(len(part) == n, "short transaction or script")
    return part


def compact(stream):
    prefix = exact(stream, 1)[0]
    if prefix < 253:
        return prefix
    return int.from_bytes(exact(stream, 1 << (prefix - 252)), "little")


def field(stream):
    return exact(stream, compact(stream))


def parse_tx(raw):
    stream = BytesIO(raw)
    version = exact(stream, 4)
    witness = raw[4:6] == bytes((0, 1))
    if witness:
        exact(stream, 2)
    start = stream.tell()
    inputs = compact(stream)
    for _ in range(inputs):
        exact(stream, 36)
        field(stream)
        exact(stream, 4)
    scripts = []
    for _ in range(compact(stream)):
        exact(stream, 8)
        scripts.append(field(stream))
    end = stream.tell()
    if witness:
        for _ in range(inputs):
            for _ in range(compact(stream)):
                field(stream)
    locktime = exact(stream, 4)
    check(stream.read() == b"", "trailing transaction bytes")
    stripped = version + raw[start:end] + locktime
    txid = hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()
    return txid, scripts


def opreturn_action(script):
    stream = BytesIO(script)
    check(exact(stream, 2) == bytes((0x6a, 5)), "expected OP_RETURN PUSH5")
    header = exact(stream, 5)
    check(header[:4] == b"SLNK", "unexpected OP_RETURN magic")
    return f"0x{header[4]:02x}"


def traces():
    folder = ROOT / "conformance/traces-regtest"
    record = json.loads((folder / "observed-traces.json").read_bytes())
    hashes = record["artifact_sha256"]
    check(len(hashes) == 21 and all(sha((ROOT / p).read_bytes()) == h
                                    for p, h in hashes.items()), "raw provenance hashes")
    actions = json.loads((ROOT / "registry/opreturn-actions.json").read_bytes())["actions"]
    registry = {a["code"] for a in actions if a.get("status") != "reserved"}
    provenance = record["live_opreturn_provenance"]
    check(len(registry) == 19 and set(provenance) == registry, "action coverage")
    obs = Counter()
    for code, entry in sorted(provenance.items()):
        txid, scripts = parse_tx(bytes.fromhex(entry["raw_tx_hex"]))
        check(txid == entry["txid"] and opreturn_action(scripts[entry["vout"]]) == code,
              f"txid or output does not bind {code}")
        obs[entry["observation"]] += 1
    trace_data = [v for k, v in sorted(record.items()) if k.startswith("trace_")]
    counts = [len(t["verdicts"]) for t in trace_data]
    offline = sum(len(t.get("offline_supplementary_checks", {})) for t in trace_data)
    occurrences = sum(record["live_opreturn_action_counts"].values())
    check(record["spec_version"] == "1.0.0-draft.22" and len(counts) == 9
          and sum(counts) == 110 and offline == 4 and occurrences == 78
          and record["final_tip_height"] == 1374 and record["elapsed_seconds"] == 1447.85,
          "draft.22 README totals")
    print(f"Trace hashes {len(hashes)}/21; independent txid/output/action decode {len(registry)}/19; {dict(obs)}")
    print(f"Recorded trace verdicts by trace {counts} = {sum(counts)}, offline {offline}, observed actions {occurrences}")


def streams(full, portable, projected):
    data = full.read_bytes()
    check(data == portable.read_bytes(), "full vs portable byte inequality")
    check(data.endswith(b"\n") and sha(data) == EXPECTED, "published complete stream digest")
    seen = set()
    suites, verdicts = Counter(), Counter()
    for line in data.splitlines(keepends=True):
        row = json.loads(line)
        check(line == (json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode(), "row encoding")
        key = row["suite"], row["id"]
        check(key not in seen and row["ok"] is True and
              bool(row["refusal_code"]) == (row["verdict"] == "REFUSE"), str(key))
        seen.add(key)
        suites[row["suite"]] += 1
        verdicts[row["verdict"]] += 1
    check(len(seen) == 3148 and len(suites) == 9, "row/suite counts")
    print(f"Canonical NDJSON {len(data)} bytes, {len(seen)} unique (suite,id), SHA-256 {sha(data)}")
    for name, count in sorted(suites.items()):
        print(f"  {name} {count}")
    print("Verdicts", dict(sorted(verdicts.items())))
    if projected is not None:
        check(data == projected.read_bytes(), "fixture expectation projection differs")
        print("Byte-identical independent expected-row projection; contradictory ok=true rows: 0")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("full", type=Path)
    ap.add_argument("portable", type=Path)
    ap.add_argument("projected", type=Path, nargs="?")
    args = ap.parse_args()
    traces()
    streams(args.full, args.portable, args.projected)
