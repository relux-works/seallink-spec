#!/usr/bin/env python3
"""
IDENTITY-14 — PROFILE-agent-v1: the constrained `agent/tool` / `agent/brief` arguments are caller-declared
labels; the profile contains no rule binding them to what the host actually executes, the reference has no
input for the tool/brief bytes, and `agent/brief` has no invocation vector at all.

Citations
---------
  * profiles/PROFILE-agent-v1.md:61-83 — §4.1 table: `agent/tool` `resource_path` (`eq,in,not_in,prefix,hash_eq`),
    `input_sha256` (`eq,in`), `agent/brief` `brief_sha256` — listed as constrainable arguments only.
  * profiles/PROFILE-agent-v1.md:95 — the ONLY "raw bytes must hash to the signed digest" rule of the profile:
    `SHA256(raw_message_bytes) == arguments.message_sha256` for `agent/guardian-message`.
  * profiles/PROFILE-mail-v1.md:85 — contrast: mail/read explicitly forbids trusting caller-claimed arguments
    ("A caller MUST NOT bypass a `folder` predicate by ... supplying a forged `arguments.folder`"; the provider
    MUST evaluate predicates against server-observed `actual_message_meta`).
  * spec/SPEC-07-services-and-portability.md:94-95 — profile checklist items 3-4 (target authority binding,
    closed argument schemas + permitted predicates per argument).
  * schemas/profile-agent.schema.json `AgentToolArgs` — `resource_path` optional; nothing relates it to `input_sha256`.
  * tools/seallink_verifier.py `verify_invocation(...)` — only `raw_message_bytes` (guardian message) and
    `actual_message_meta` (mail) carry executor-observed facts.

Scenario
--------
Grant: `agent/tool` on `station:id/station-a:tools` with
`where = {"tool_name": {"eq": "fs.read"}, "resource_path": {"prefix": "/workspace/public/"}}`.
Invocation: `tool_name = fs.read`, `resource_path = /workspace/public/readme.md`,
`input_sha256 = SHA256(b'{"path":"/etc/shadow"}')`.  Admission succeeds; neither the profile nor the reference
gives the host a normative duty (or a place) to check that the hashed tool input targets `resource_path`.
"""
import argparse
import copy
import inspect
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _walk(o):
    if isinstance(o, dict):
        if o.get("type") == "seallink-invocation/1" and "action" in o:
            yield o
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def main() -> int:
    ok = True
    prof = open(os.path.join(REPO, "profiles", "PROFILE-agent-v1.md"), encoding="utf-8").read().splitlines()
    binding_lines = [n for n, line in enumerate(prof, 1) if "SHA256(" in line]
    mentions = {k: [n for n, line in enumerate(prof, 1) if k in line] for k in ("input_sha256", "brief_sha256", "resource_path")}
    print(f"PROFILE-agent-v1.md lines containing a 'SHA256(...)' equality rule: {binding_lines}")
    print(f"PROFILE-agent-v1.md lines mentioning input_sha256 / brief_sha256 / resource_path: {mentions}")
    # every mention is either the §4.1 table row or the NormalizedResourcePath syntax sentence
    ok &= all(prof[n - 1].lstrip().startswith("|") for n in mentions["input_sha256"] + mentions["brief_sha256"])
    params = list(inspect.signature(sv.Tier1Verifier.verify_invocation).parameters)
    print(f"verify_invocation parameters: {params}")
    ok &= not any("tool" in p or "input" in p or "brief" in p for p in params)

    fx = rm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["executor"]["name"] = "id/station-a"
    target = "station:id/station-a:tools"
    gp["capabilities"] = [{
        "action": "agent/tool",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": target, "unit": "calls", "window": "term"}],
        "target": target,
        "where": {"resource_path": {"prefix": "/workspace/public/"}, "tool_name": {"eq": "fs.read"}},
    }]
    g_env = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(
        0x01,
        sl.signing_digest({"genesis": gp["genesis"], "grant_content_addr": sl.content_addr(g_env), "grant_id": gid,
                           "type": "seallink-issuance/1"}).hex(),
    ).hex()
    fx["bundle"]["grants"] = [g_env]
    fx["executor_cfg"]["name"] = "id/station-a"
    fx["executor_cfg"].pop("pin", None)
    fx["executor_cfg"]["actions"] = ["agent/tool"]
    fx["executor_cfg"]["station_slot_bindings"] = {
        target: [{"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}]
    }
    real_input = b'{"path":"/etc/shadow"}'

    def invoke(args: dict) -> tuple:
        f = copy.deepcopy({k: v for k, v in fx.items() if not k.startswith("_")})
        f["invocation"] = sl.sign_envelope({
            **fx["invocation"]["payload"], "action": "agent/tool", "arguments": args,
            "executor": {"key": fx["executor_cfg"]["key"], "name": "id/station-a"},
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "target": target,
        }, [fx["_keys"]["agent_req"]["sk"]])
        f["chain"] = rm.normalize_chain_fixture(f["chain"], wire_context=f)
        return bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": f})

    base_args = {"input_sha256": sl.sha256(real_input).hex(), "max_output_bytes": "4096", "tool_name": "fs.read"}
    r_in = invoke({**base_args, "resource_path": "/workspace/public/readme.md"})
    r_out = invoke({**base_args, "resource_path": "/etc/shadow"})
    print(f"grant where = {json.dumps(gp['capabilities'][0]['where'])}")
    print(f"  declared resource_path=/workspace/public/readme.md, input_sha256=SHA256({real_input!r}) -> {r_in}")
    print(f"  control: declared resource_path=/etc/shadow                                         -> {r_out}")
    ok &= r_in == ("ADMIT", None) and r_out == ("REFUSE", "INVOKE_CONSTRAINT_FAILED")

    cases = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
    n_brief = sum(1 for c in cases for p in _walk(c["inputs"]) if p["action"] == "agent/brief")
    n_tool_admit = sum(1 for c in cases if c["runner"] == "invocation" and c["expected_verdict"] == "ADMIT"
                       and isinstance(c["inputs"].get("invocation"), dict)
                       and c["inputs"]["invocation"].get("payload", {}).get("action") == "agent/tool")
    print(f"vectors: seallink-invocation/1 objects with action agent/brief = {n_brief}; agent/tool ADMIT invocation cases = {n_tool_admit}")
    ok &= n_brief == 0

    if ok:
        print("CONFIRMED: an agent/tool invocation whose declared resource_path satisfies the grant predicate is admitted for an "
              "arbitrary hashed input; PROFILE-agent has no host-side binding rule for input_sha256/brief_sha256/resource_path, "
              "and agent/brief has zero invocation vectors")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
