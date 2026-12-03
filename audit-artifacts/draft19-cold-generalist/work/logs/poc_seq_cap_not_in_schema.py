#!/usr/bin/env python3
"""
LOGS-02 (MEDIUM): SPEC-05 §6 claims the hard `1 <= seq <= 4096` cap is "enforced strictly
in `schemas/log.schema.json`", but `schemas/log.schema.json` places NO `maximum` on
`LogCheckpoint.payload.seq` (it is `common.schema.json#/$defs/PositiveUint53`, max 2^53-1).
The cap is only a verifier-code rule (`_MAX_0X14_SEQ`), and the prose's alternate `WIRE_MEMBER`
refusal path is unreachable. A clean-room implementer validating only against the closed schema
would accept `seq = 4097` at the schema layer (SL-ARCH-010 prose<->schema disagreement).

Citations:
  - spec/SPEC-05-contracts-and-credentials.md:154 ("enforced strictly in schemas/log.schema.json
    AND on both cold and stateful verifier paths, refusing CHAIN_FRAME_INVALID / WIRE_MEMBER
    whenever seq > 4096")
  - schemas/log.schema.json LogCheckpoint.payload.seq -> PositiveUint53 (no maximum)
  - tools/seallink_verifier.py:8039 (_MAX_0X14_SEQ=4096), :8849 (verifier-only enforcement)
"""
import sys, os, json, copy

def _find_repo():
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")

REPO = _find_repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
os.chdir(REPO)  # validate_against_schema resolves schema paths relative to cwd
sys.dont_write_bytecode = True
import seallink_ref as sl  # noqa
import seallink_verifier as sv  # noqa
import build_draft11_suite as d11  # noqa

SCHEMA_DIR = os.path.join(REPO, "schemas")


def main() -> int:
    with open(os.path.join(SCHEMA_DIR, "log.schema.json")) as f:
        log_schema = json.load(f)
    seq_def = log_schema["$defs"]["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]
    print(f"[schema] LogCheckpoint.seq = {json.dumps(seq_def)}")
    has_max = "maximum" in seq_def and int(seq_def["maximum"]) <= 4096

    # Start from a REAL schema-valid checkpoint envelope (cp2, seq=2) built by the reference suite.
    eco = d11._build_log_ecosystem("seqcap", role="cred", with_4_checkpoints=True)
    control_env = copy.deepcopy(eco["cp2_env"])
    err_ctrl = sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", control_env, require_jsonschema=True)

    # Isolate seq: bump ONLY seq to 4097 (> hard cap). Everything else stays schema-valid.
    over_env = copy.deepcopy(eco["cp2_env"])
    over_env["payload"]["seq"] = 4097
    err_over = sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", over_env, require_jsonschema=True)

    print(f"[validate] control cp (seq=2) -> schema result: {err_ctrl!r}")
    print(f"[validate] mutated   seq=4097 -> schema result: {err_over!r}")

    ok = (not has_max) and (err_ctrl is None) and (err_over is None)
    if ok:
        print("CONFIRMED: log.schema.json imposes no seq<=4096 maximum; a seq=4097 LogCheckpoint passes "
              "the repo's own closed-schema validator, contradicting SPEC-05 §6:154 'enforced strictly "
              "in schemas/log.schema.json' (cap is verifier-code-only; the prose WIRE_MEMBER path is dead).")
        return 0
    print(f"NOT REPRODUCED: has_max={has_max}, err_ctrl={err_ctrl!r}, err_over={err_over!r}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
