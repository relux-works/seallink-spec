#!/usr/bin/env python3
"""S5-H19f -- federation metering batches by line count, so a schema-valid 64-quota grant cannot be metered.

ID:        S5-H19f (new S5-H19 sub-item, same root cause as S5-H13)
Class:     II (normative self-contradiction: SPEC-07:79 promises to accept all schema-valid grant widths;
           the 64-line batch rule plus the SPEC-06:210 65,536-B journal-entry cap make that impossible)
Severity:  LOW (fail-closed refusal of an issuer-authored grant; no authority gained)

Claim
-----
SPEC-07:79 (D28-FORK-9): "split the sorted charges into consecutive batches of at most 64 lines, accepting
all schema-valid grant widths (64 capabilities, each with at most 32 quotas)".  Each batch becomes ONE
synthetic `reservation` and ONE `settlement` JournalEntry, and every JournalEntry is capped at 65,536 bytes
(SPEC-06:210/218).  A batch of 64 lines whose `resource`/`unit` strings are long (schema allows 256 and 64
characters, i.e. up to 1,024 + 256 UTF-8 bytes per line) exceeds the cap.  A wire-valid screening grant of
~63 KB (2 capabilities x 32 `seallink/count` quotas, well below the 131,072-B grant cap) is therefore refused
with `WIRE_SIZE` by `verify_federation_disclosure`, although it is within the promised widths.  The same grant
with slightly shorter strings is admitted.  An implementation that honours the SPEC-07:79 promise by
batching on bytes would admit it (verdict split).

Spec anchors
------------
spec/SPEC-07-services-and-portability.md:79   ("batches of at most 64 lines, accepting all schema-valid grant widths ...")
spec/SPEC-07-services-and-portability.md:82   (each batch = one synthetic reservation + one settlement)
spec/SPEC-06-grants-and-delegation.md:210,218 (65,536-B JournalEntry ceiling, validated before append)
schemas/common.schema.json#/$defs/Quota       (resource <= 256 chars, unit <= 64 chars; Capability.quotas <= 32)

Code anchors
------------
tools/seallink_verifier.py:24366-24392  (`_meter_federation`: `range(0, ..., 64)` batches; append failure returned as the refusal)
tools/seallink_verifier.py:1800-1805    (FencedJournal.append: jcs_validate(max_bytes=65536) -> WIRE_SIZE)

Minimal fix
-----------
Batch by encoded size as well as by line count (start a new batch before a reservation or settlement entry
would exceed 65,536 B), or bound per-quota string bytes so that 64 lines always fit; align the SPEC-07:79 text.

Method
------
Public APIs only.  Vector `d26m-s10-fed-dup-equal-max-admit` (Phase-1 screening), grant re-signed with the
deterministic fixture issuer key (public `seallink_ref.deterministic_privkey`) and re-anchored as the vector
builder does; `Tier1Verifier.verify_federation_disclosure` with strict schemas.  Control: identical grant with
shorter padding is admitted.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S5-H19f"
G = bss.GENESIS_MAIN
BASE_ID = "d26m-s10-fed-dup-equal-max-admit"
ISSUER_SK = sl.deterministic_privkey("matrix:alice-grant")


def run(base: dict, pad: int) -> dict:
    inp = copy.deepcopy(base["inputs"])
    gp = copy.deepcopy(inp["grant"]["payload"])
    template = copy.deepcopy(gp["capabilities"][0])
    caps = []
    for c in range(2):
        cap = copy.deepcopy(template)
        cap["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": f"pool:{c}:{i:02d}:" + "一" * pad,
                          "unit": "二" * 60, "window": "term"} for i in range(32)]
        caps.append(cap)
    gp["capabilities"] = caps
    env = sl.sign_envelope(gp, [ISSUER_SK])
    gid = sl.object_id(gp)
    itx = inp["peer_ctx"]["issuance_txid"]
    prep = {"genesis": G, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
    inp["chain"]["txs"][itx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True,
                         enabled_modules=["core", "federated-screening"])
    wire_ok, _ = v.verify_wire_bytes(sl.jcs_encode(env))
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", G), enabled_modules=v.enabled_modules)
    res = v.verify_federation_disclosure(inp["policy"], inp["peer_ctx"], env, chain=sv.ChainView(inp["chain"]), journal=j)
    return {"pad": pad, "grant_bytes": len(sl.jcs_encode(env)), "grant_wire_ok": wire_ok, "quota_keys": 64,
            "verdict": (res.verdict, res.refusal_code), "entries": [e["kind"] for e in j.entries],
            "entry_bytes": [len(sl.jcs_encode(e)) for e in j.entries]}


def main() -> int:
    cases = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))["cases"]
    base = next(c for c in cases if c["id"] == BASE_ID)
    control = run(base, 200)
    defect = run(base, 230)
    print("control:", control)
    print("defect :", defect)
    spec07 = (ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8").splitlines()
    text_ok = "accepting all schema-valid grant widths (64 capabilities, each with at most 32 quotas)" in spec07[78]
    control_ok = (control["grant_wire_ok"] and control["verdict"] == ("ADMIT", None)
                  and control["entries"] == ["reservation", "settlement"] and max(control["entry_bytes"]) <= 65536)
    defect_ok = (defect["grant_wire_ok"] and defect["grant_bytes"] <= 131072
                 and defect["verdict"] == ("REFUSE", "WIRE_SIZE") and defect["entries"] == [])
    print(f"text_ok={text_ok} control_asserted={control_ok} defect_asserted={defect_ok}")
    if text_ok and control_ok and defect_ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
