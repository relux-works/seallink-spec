#!/usr/bin/env python3
"""PoC for BLOCKER-02: Normative Contradiction on 0x14 checkpoints_root & prev_checkpoint_id Preimage.

Demonstrates that:
  - SPEC-05:156-160, schemas/log.schema.json:120,192, registry/opreturn-actions.json:269,
    seallink_ref.py:149-152, and seallink_verifier.py:7449,7699,8386 commit
    RBF-invariant `checkpoint_state_id(cp.payload)` (omitting `prev_log_outpoint`).
  - SPEC-00:100, registry/object-types.json:397, and vectors/RUNNERS.md:172,209
    normatively specify `object_id(payload)` (`checkpoint_object_ids[]`) instead.

Proves on a concrete schema-valid `seallink-log-checkpoint/1` that `object_id(payload)`
and `checkpoint_state_id(payload)` ALWAYS differ, causing divergent `prev_checkpoint_id`
and `checkpoints_root` Merkle trees for every seq >= 2.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402


def main() -> None:
    # 1. Verify exact contradicting normative text in repo files
    spec00 = (ROOT / "spec" / "SPEC-00-architecture.md").read_text(encoding="utf-8").splitlines()
    spec05 = (ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text(encoding="utf-8").splitlines()
    obj_types = json.loads((ROOT / "registry" / "object-types.json").read_text(encoding="utf-8"))
    opret = json.loads((ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8"))
    runners = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()

    cp_obj_desc = next(e["description"] for e in obj_types["types"] if e["type"] == "seallink-log-checkpoint/1")
    op14_desc = next(e["description"] for e in opret["actions"] if e["code"] == "0x14")

    assert "object_id(payload)" in spec00[99]  # line 100
    assert "checkpoint_state_id(cp_{k-1}.payload)" in spec05[159]  # line 160
    assert "object_id(payload)" in cp_obj_desc
    assert "checkpoint_state_id" in op14_desc
    assert "object_id(payload)" in runners[171]  # line 172
    assert "checkpoint_object_ids[]" in runners[208]  # line 209

    # 2. Construct a representative seq=1 checkpoint payload and show irreversible Merkle divergence
    cp1_payload = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        "role": "notary",
        "log_id": "11" * 32,
        "issuer": {
            "name": "id/notary-1",
            "registration": {"txid": "22" * 32, "vout": 0},
            "owner_policy": {"kind": "key", "pk": "02" + "33" * 32},
        },
        "genesis_seal_outpoint": {"txid": "44" * 32, "vout": 0},
        "prev_log_outpoint": {"txid": "44" * 32, "vout": 0},
        "seq": 1,
        "terminal": False,
        "batch_count": 1,
        "cumulative_entries_count": 1,
        "batch_root": "55" * 32,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoints_root": sl.rfc9162_mth([]).hex(),
    }

    cp1_state_id = sl.checkpoint_state_id(cp1_payload)
    cp1_object_id = sl.object_id(cp1_payload)
    assert cp1_state_id != cp1_object_id

    root_spec05 = sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_state_id)]).hex()
    root_spec00_registry = sl.rfc9162_mth([sl.ckpt_leaf(1, cp1_object_id)]).hex()
    assert root_spec05 != root_spec00_registry

    # Show RBF invariance property: changing prev_log_outpoint preserves checkpoint_state_id but changes object_id
    cp1_rbf = dict(cp1_payload, prev_log_outpoint={"txid": "99" * 32, "vout": 1})
    assert sl.checkpoint_state_id(cp1_rbf) == cp1_state_id
    assert sl.object_id(cp1_rbf) != cp1_object_id

    print("Normative sources using checkpoint_state_id (RBF-invariant):")
    print("  - spec/SPEC-05-contracts-and-credentials.md:156-160")
    print("  - schemas/log.schema.json:120,192")
    print("  - registry/opreturn-actions.json:269")
    print("  - tools/seallink_ref.py:149-152 & tools/seallink_verifier.py:7449,7699,8386")
    print()
    print("Contradicting normative sources mandating object_id(payload):")
    print("  - spec/SPEC-00-architecture.md:100")
    print("  - registry/object-types.json:397")
    print("  - vectors/RUNNERS.md:172,209")
    print()
    print(f"cp1 checkpoint_state_id         : {cp1_state_id}")
    print(f"cp1 object_id(payload)          : {cp1_object_id}")
    print(f"seq=2 checkpoints_root (SPEC-05): {root_spec05}")
    print(f"seq=2 checkpoints_root (SPEC-00): {root_spec00_registry}")
    print()
    print("CONFIRMED BLOCKER-02: Irreversible checkpoints_root & prev_checkpoint_id preimage contradiction.")


if __name__ == "__main__":
    main()
