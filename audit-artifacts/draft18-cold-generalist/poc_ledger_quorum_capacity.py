#!/usr/bin/env python3
"""Compute a lower bound on the encoded size of a permitted ward quorum."""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parents[2]


def load_json(path):
    return json.loads((ROOT / path).read_bytes())


def field_width(schema):
    match = re.search(r"\{(\d+)\}", schema["pattern"])
    assert match, schema
    return int(match.group(1))


def main():
    common = load_json("schemas/common.schema.json")["$defs"]
    registry = load_json("registry/object-types.json")["types"]
    slots, signers = 8, 32
    assert slots <= common["GuardianApprovals"]["maxItems"]
    assert signers <= common["ThresholdPolicy"]["properties"]["m"]["maximum"]
    assert signers <= common["ThresholdPolicy"]["properties"]["pks"]["maxItems"]
    assert signers <= common["SignatureSet"]["properties"]["sigs"]["maxItems"]
    assert set(common["SignatureSet"]["required"]) == {"policy", "sigs"}
    assert set(common["SignatureEntry"]["required"]) == {"pk", "sig"}
    key_width = field_width(common["XOnlyPubkey64"])
    sig_width = field_width(common["Sig128"])
    per_signer = key_width + key_width + sig_width
    raw_hex = slots * signers * per_signer
    print(f"{slots} required slots, {signers} required BIP-340 signers per slot.")
    print(f"Each signer contributes {key_width} + {key_width} + {sig_width} = {per_signer} hex characters.")
    print(f"The mandatory hex values alone occupy {raw_hex} bytes before JSON punctuation, member names and payload.")
    for entry in registry:
        if "guardian_quorum" in entry.get("signer_roles", []):
            print(f"{entry['type']}: wire cap {entry['max_bytes']} bytes")
            assert raw_hex >= entry["max_bytes"]


if __name__ == "__main__":
    main()
