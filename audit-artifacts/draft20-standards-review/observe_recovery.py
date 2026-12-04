"""Read-only inventory of the pinned wire contracts and the production entrypoints."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_json(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def method(class_node, name):
    return next(node for node in class_node.body if isinstance(node, ast.FunctionDef) and node.name == name)


def calls(node, name):
    return sorted((n for n in ast.walk(node) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Attribute) and n.func.attr == name), key=lambda n: n.lineno)


def main():
    schemas = sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance/schemas").glob("*.schema.json"))
    for path in schemas:
        schema = read_json(path)
        print(f"{path.relative_to(ROOT)}: {schema['$schema']}, {len(schema.get('$defs', {}))} definitions")
    print(f"Schema documents: {len(schemas)}")

    types = {t["type"]: t for t in read_json("registry/object-types.json")["types"]}
    names = ("end", "log-revocation", "log-reinstatement", "tier2-name-history")
    for name in names:
        entry = types[f"seallink-{name}/1"]
        print(f"{entry['type']}: {entry['max_bytes']} bytes")
    defs = read_json("schemas/profile-artifact.schema.json")["$defs"]
    print("parent_coinbase_hex:", defs["AuxPowProof"]["properties"]["parent_coinbase_hex"]["maxLength"])
    for name in ("SegWitNameUpdateProof", "LegacyFirstUpdateProof"):
        props = defs[name]["properties"]
        print(name, {f: props[f]["maxLength"] for f in ("tx_hex", "prevout_tx_hex", "coinbase_tx_hex")})

    source = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
    verifier = next(n for n in ast.parse(source).body if isinstance(n, ast.ClassDef) and n.name == "Tier1Verifier")
    domain = method(verifier, "verify_tier2_name_history_page")
    adapter = method(verifier, "_verify_object_wire")
    wire = method(verifier, "verify_wire_bytes")
    for caller, callee in ((domain, "_verify_object_wire"), (adapter, "verify_wire_bytes")):
        call, = calls(caller, callee)
        print(f"tools/seallink_verifier.py:{call.lineno} {ast.unparse(call)}")
    wire_cap = next(n for n in wire.body if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                    and n.targets[0].id == "max_b")
    print(f"tools/seallink_verifier.py:{wire_cap.lineno} {ast.unparse(wire_cap)}")

    # Reference locations in control flow for the extend operation.
    for node in verifier.body:
        if isinstance(node, ast.FunctionDef) and node.name == "verify_session_open":
            for call in calls(node, "_verify_backing_grant_chain") + calls(node, "evaluate_seal"):
                print(f"tools/seallink_verifier.py:{call.lineno} {node.name} -> {call.func.attr}")

    cases = read_json("vectors/security-conformance.json")["cases"]
    select = ("d20-dec8-", "d20-dec9-", "d20-fix13-session", "d18-dec5-tier2-page1-pre-registration-bridge")
    for case in cases:
        if case["id"].startswith(select):
            print(f"published vector {case['id']} expects {case['expected_verdict']} / {case['expected_refusal']}")

if __name__ == "__main__":
    main()
