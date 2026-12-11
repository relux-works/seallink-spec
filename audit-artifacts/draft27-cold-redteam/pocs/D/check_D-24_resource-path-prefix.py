#!/usr/bin/env python3
"""D-24 quick check (Class III): agent/tool `resource_path` prefix has no segment boundary; executed path
equality is lexical.

Observed (informational): `where.resource_path {prefix: "/repo/src"}` admits `/repo/src-secrets/id_ed25519`
end-to-end through the unmodified reference — exactly the normative registry semantics
(registry/constraints.json prefix.match_rule `arg.startswith(operand)`, "Exact code-point prefix match";
SPEC-01 §6.2 row `prefix`). A clean-room implementation behaves identically, so this is a grant-authoring
footgun, not a reference defect. `executed_resource_path` is compared by string equality (host-supplied):
a host that reports realpath() refuses a symlink escape, a host that reports the lexical path admits it —
PROFILE-agent's "actual executed canonical path" is not defined (spec-clarity note).

Defences confirmed:
  (1) segment-safe operand `prefix: "/repo/src/"` refuses the sibling and admits children;
  (2) NormalizedResourcePath schema refuses `..`, `.`, `//`, trailing `/` (WIRE_MEMBER);
  (3) executed path mismatch (realpath host) refuses INVOKE_CONSTRAINT_FAILED; omission refuses.

Exit 1 = defence confirmed (Class III), 0 = defence NOT confirmed (review), 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
TGT = "station:id/station-a:slot1"


def tool(where: dict | None, rp_arg: str | None, exec_rp: str | None):
    fx = U.base_inv_fx()
    fx["executor_cfg"]["name"] = "id/station-a"
    fx["executor_cfg"].pop("pin", None)
    fx["executor_cfg"]["station_slot_bindings"] = {
        TGT: [{"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}]
    }
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": fx["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    cap = {"action": "agent/tool", "target": TGT,
           "quotas": [{"kind": "seallink/count", "max": "10", "resource": TGT, "unit": "calls", "window": "term"}]}
    if where is not None:
        cap["where"] = where
    gp["capabilities"] = [cap]
    U.reanchor_grant(fx, gp)
    raw_in = b"read-file request"
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["action"] = "agent/tool"
    ip["executor"] = gp["executor"]
    ip["target"] = TGT
    args = {"input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "1024", "tool_name": "read-file"}
    if rp_arg is not None:
        args["resource_path"] = rp_arg
    ip["arguments"] = args
    U.resign_invocation(fx, ip)
    fx.pop("actual_message_meta", None)
    inp = U.normalize_inputs(fx)
    v = U.verifier()
    j = U.journal(v, inp["journal"])
    r = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
                            raw_input_bytes=raw_in, executed_resource_path=exec_rp)
    return r.verdict, r.refusal_code


def main() -> int:
    lines, ok = [], True

    def chk(label, got, want, info=False):
        nonlocal ok
        good = got == want
        if not info:
            ok &= good
        lines.append(f"  [{'PASS' if good else 'FAIL'}]{' (info)' if info else ''} {label}: got={got} want={want}")

    A = {"resource_path": {"prefix": "/repo/src"}}
    B = {"resource_path": {"prefix": "/repo/src/"}}
    sib = "/repo/src-secrets/id_ed25519"
    chk("prefix '/repo/src' admits child /repo/src/main.py", tool(A, "/repo/src/main.py", "/repo/src/main.py"), ("ADMIT", None))
    chk("prefix '/repo/src' refuses /etc/passwd", tool(A, "/etc/passwd", "/etc/passwd"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk(f"prefix '/repo/src' admits sibling {sib} (registry code-point semantics)", tool(A, sib, sib), ("ADMIT", None), info=True)
    chk("reference == registry match_rule `arg.startswith(operand)` on the sibling", sl.match_predicate(A["resource_path"], sib), sib.startswith("/repo/src"))
    chk("[defence 1] segment-safe operand '/repo/src/' refuses the sibling", tool(B, sib, sib), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk("[defence 1] segment-safe operand '/repo/src/' admits /repo/src/main.py", tool(B, "/repo/src/main.py", "/repo/src/main.py"), ("ADMIT", None))
    for bad in ("/repo/src/../x", "/repo/src/./x", "/repo//x", "/repo/src/"):
        chk(f"[defence 2] NormalizedResourcePath refuses {bad!r}", tool(None, bad, bad), ("REFUSE", "WIRE_MEMBER"))
    chk("[defence 3] realpath-reporting host: symlink /repo/src/link -> /etc refused",
        tool(A, "/repo/src/link/passwd", "/etc/passwd"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk("lexical-reporting host: same symlink admitted ('canonical' undefined, host-dependent)",
        tool(A, "/repo/src/link/passwd", "/repo/src/link/passwd"), ("ADMIT", None), info=True)
    chk("[defence 3] executed_resource_path omitted while resource_path present -> refused",
        tool(A, "/repo/src/main.py", None), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))

    print("== D-24")
    for ln in lines:
        print(ln)
    print("  - spec: registry/constraints.json:32-38 (prefix: exact code-point), spec/SPEC-01-wire-and-crypto.md:180,"
          " profiles/PROFILE-agent-v1.md:49-50 ('actual executed canonical path'), schemas/profile-agent.schema.json:6-16")
    print("  - code: tools/seallink_ref.py:3386-3387 (prefix startswith), tools/seallink_verifier.py:19841-19843 & 22821-22823 (string equality)")
    if ok:
        print("RESULT D-24: CLASS III (defended) — NOT REPRODUCED")
        return 1
    print("RESULT D-24: DEFENCE NOT CONFIRMED — REVIEW")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
