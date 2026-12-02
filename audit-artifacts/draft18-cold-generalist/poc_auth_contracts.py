#!/usr/bin/env python3
"""Read-only contract and hash comparisons on the unmodified draft.18 fixtures."""
import ast
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]


def load(path):
    return json.loads((ROOT / path).read_text())


def jcs(obj):
    # The selected fixtures use the ASCII and integer subset of restricted JCS.
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).digest()


def tagged(tag, data):
    tag_hash = digest(tag.encode())
    return digest(tag_hash + tag_hash + data)


def check_hash_controls():
    example = load("vectors/wire-jcs-and-hashes.json")["journal_commit_vectors"]
    seed = {key: example[key] for key in ("genesis", "journal_id", "network")}
    head = tagged("seallink-journal-init/1", jcs(seed))
    assert head.hex() == example["c0"]
    for step in example["steps"]:
        assert step["entry"]["prev_commitment"] == head.hex()
        head = tagged("seallink-journal-step/1", head + jcs(step["entry"]))
        assert head.hex() == step["c_after"]
    print(f"CONTROL init plus {len(example['steps'])} step commitments match the golden bytes.")

    for name in ("trace-01-mail-offline-revoke", "trace-04-agent-guardian-intake"):
        trace = load(f"vectors/{name}.json")
        sample = next(x for x in trace["steps"] if "result_object" in x)
        result = sample["result_object"]["object"]
        receipt = sample["receipt"]["object"]["payload"]
        assert digest(jcs(result)).hex() == receipt["result_sha256"]
        if name.startswith("trace-04"):
            args = sample["invocation"]["object"]["payload"]["arguments"]
            frame = {k: args[k] for k in ("origin_id", "subject_ward_name", "revision", "channel", "message_sha256")}
            frame.update({k: result[k] for k in ("verified_slots", "verified_guardians", "recorded_at")})
            frame["grant_id"] = trace[sample["grant_ref"]]["object_id"]
            frame["invocation_id"] = sample["invocation"]["object_id"]
            assert digest(jcs(frame)).hex() == result["frame_sha256"]
            assert digest(trace["raw_message_utf8"].encode()).hex() == frame["message_sha256"]
        print(f"CONTROL {name}: published result matches signed payload digest.")


def check_session_format(cases):
    case = cases["d7-obj-session-open-full-lifecycle-admit"]
    operations = [s["session_open"]["payload"] for s in case["inputs"]["steps"]
                  if s["kind"] == "session_open" and s["want_verdict"] == "ADMIT"]
    request_ids = [digest(jcs(op)).hex() for op in operations]
    assert [op["op"] for op in operations] == ["open", "extend", "close"]
    branches = load("schemas/invocation.schema.json")["$defs"]["JournalEntry"]["oneOf"]
    body = next(branch["properties"]["body"] for branch in branches
                if branch["properties"]["kind"].get("const") == "session-state")
    assert body["additionalProperties"] is False
    assert "invocation_id" not in body["properties"] and "nonce" not in body["required"]
    for operation, request_id in zip(operations, request_ids):
        session_id = operation.get("session_id", request_id)
        assert session_id == request_ids[0]
        assert (session_id == request_id) == (operation["op"] == "open")
        print(f"SESSION {operation['op']}: signed request {request_id}, journal session ID {session_id}")
    print("SESSION closed session-state properties lack invocation_id; nonce is optional.")


def check_migration_clock():
    file = ROOT / "tools/seallink_verifier.py"
    tree = ast.parse(file.read_text())
    method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "verify_migration")
    byte_source = ast.unparse(method)
    assert 'chain.now < hap[\'issued_at\']' in byte_source
    assert 'chain.now >= hap[\'expires_at\']' in byte_source
    assert "self._decision_now(chain)" not in byte_source
    order = {}
    for node in ast.walk(method):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("check_chain_observation", "_check_journal"):
                order[node.func.attr] = node.lineno
        if isinstance(node, ast.Return) and ast.unparse(node).endswith("'GRANT_EXECUTOR_MISMATCH')"):
            order["destination_pin_refusal"] = node.lineno
    assert order["check_chain_observation"] < order["_check_journal"] < order["destination_pin_refusal"]
    print(f"MIGRATION reference check order {order['check_chain_observation']} -> "
          f"{order['_check_journal']} -> {order['destination_pin_refusal']} (observation, journal, destination pin).")
    print("MIGRATION assent uses chain.now for both boundaries; SPEC-07 §2.2(b) specifies decision_now.")


def check_origin_and_endpoint(cases):
    case = cases["d18-h01-fido2-port-mismatch-refuse"]
    i = case["inputs"]
    sig = i["challenge"]["signatures"]["sigs"][0]
    origin = urlsplit(json.loads(bytes.fromhex(sig["client_data_hex"]))["origin"])
    service = urlsplit(i["service_id"])
    assert origin.hostname == service.hostname == i["expected_rp_id"]
    assert origin.port == 8443 and service.port is None and service.scheme == "https"
    assert case["expected_refusal"] == "WIRE_SIGNATURE"
    print("WEBAUTHN shipped fixture has the same ASCII host and different effective ports; expected WIRE_SIGNATURE.")
    schema = load("schemas/manifest.schema.json")["properties"]["service"]["properties"]["endpoint"]
    assert schema["$ref"] == "common.schema.json#/$defs/HttpsUri"
    pattern = load("schemas/common.schema.json")["$defs"]["HttpsUri"]["pattern"]
    assert re.fullmatch(pattern, "https://station.example")
    assert not re.fullmatch(pattern, "unix:///srv/station/socket")
    print("AGENT service endpoint accepts HTTPS; the signed schema has no Unix socket locator.")


if __name__ == "__main__":
    cases = {case["id"]: case for case in load("vectors/security-conformance.json")["cases"]}
    check_hash_controls()
    check_session_format(cases)
    check_migration_clock()
    check_origin_and_endpoint(cases)
