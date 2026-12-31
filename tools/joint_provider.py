"""Curator calls in a separate interpreter with its own staged requirements."""

import json
import sys
from pathlib import Path

# The parent verified the exact clean source before starting this process.
sys.path.insert(0, str(Path.cwd() / "tools"))
import curator_verifier as cv
import seallink_v2_adapter as adapter

ctx = cv.SpecContext(Path.cwd())


def evaluate(method, request):
    if method == "wire":
        return cv.run_wire_validate(ctx, request)
    if method == "profile":
        return cv.run_profile_gate(ctx, request)
    if method == "crypto":
        return cv.run_crypto_policy(ctx, request)
    if method == "target":
        return cv.run_artifact_target_id(ctx, request)
    if method == "artifact":
        return cv.run_trust_proof_gate(ctx, dict(request, op="seallink_artifact_v2"))
    if method == "project":
        return adapter.project_seallink_result(**request)
    if method == "schema":
        return adapter.valid(request["name"], request["value"])
    if method == "verify":
        return cv.run_trust_proof_gate(ctx, dict(op="seallink_envelope_v2", envelope=request))
    if method == "authority":
        return adapter.seallink_authority_v2(request)
    raise ValueError("unknown Curator operation")


if __name__ == "__main__":
    for line in sys.stdin.buffer:
        name, inputs = json.loads(line)
        result = evaluate(name, inputs)
        sys.stdout.buffer.write(adapter._jcs(result) + b"\n")
        sys.stdout.buffer.flush()
