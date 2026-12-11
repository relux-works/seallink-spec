#!/usr/bin/env python3
"""D-NEW-3: reference station target authority reads `station_slot_bindings` more leniently than the
normative contract (code != spec, fail-open on contradictory operator config).

Normative text:
  * profiles/PROFILE-agent-v1.md:49 — "if executor_cfg.station_slot_bindings is configured, the root grant's
    issuer NamePin MUST match an entry in station_slot_bindings[target] (NamePin[]) ... any other issuer MUST
    refuse GRANT_TARGET_UNAUTHORIZED";
  * vectors/RUNNERS.md:118 — `station_slot_bindings` (`{ "station:<host>:<slot>": NamePin[] }`).
Reference: tools/seallink_verifier.py:19158 —
    raw_pins = station_bindings.get(target_str) or station_bindings.get(s_slot) or []
  (a) falls back to a bare `<slot>` key never defined by the spec;
  (b) an explicit empty list for the full target (`[]`, i.e. "no issuer may use this target") is falsy and
      falls through to the bare-slot entry -> admitted (fail-open);
  (c) a single NamePin dict is accepted where the contract says NamePin[] (line 19159).
A clean-room host implementing the text refuses (a)/(b) with GRANT_TARGET_UNAUTHORIZED -> verdict split on
identical inputs. Not attacker-reachable without operator-config influence (operator is trusted): LOW.

Exit 0 iff the divergence reproduces; 2 on harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
TGT = "station:id/station-a:slot1"


def tool(ssb: dict):
    fx = U.base_inv_fx()
    fx["executor_cfg"]["name"] = "id/station-a"
    fx["executor_cfg"].pop("pin", None)
    fx["executor_cfg"]["station_slot_bindings"] = ssb
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["executor"] = {"key": fx["_keys"]["host_rcpt"]["xonly"], "name": "id/station-a"}
    gp["capabilities"] = [{"action": "agent/tool", "target": TGT,
                           "quotas": [{"kind": "seallink/count", "max": "10", "resource": TGT, "unit": "calls", "window": "term"}]}]
    U.reanchor_grant(fx, gp)
    raw_in = b"tool input"
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["action"] = "agent/tool"
    ip["executor"] = gp["executor"]
    ip["target"] = TGT
    ip["arguments"] = {"input_sha256": sl.sha256(raw_in).hex(), "max_output_bytes": "1024", "tool_name": "pytest"}
    U.resign_invocation(fx, ip)
    fx.pop("actual_message_meta", None)
    inp = U.normalize_inputs(fx)
    v = U.verifier()
    j = U.journal(v, inp["journal"])
    r = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"], raw_input_bytes=raw_in)
    return r.verdict, r.refusal_code


def spec_literal(ssb: dict, iss_pin: dict) -> tuple[str, str | None]:
    """PROFILE-agent-v1.md:49 / RUNNERS.md:118 read literally: match an entry of station_slot_bindings[target] (NamePin[])."""
    pins = ssb.get(TGT)
    ok = isinstance(pins, list) and any(isinstance(p, dict) and p == iss_pin for p in pins)
    return ("ADMIT", None) if ok else ("REFUSE", "GRANT_TARGET_UNAUTHORIZED")


def main() -> None:
    R = U.Result("D-NEW-3")
    fx = U.base_inv_fx()
    alice = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    other = {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]}
    cases = [
        ("[neg-control] normative key station:<host>:<slot> -> [alice]", {TGT: [alice]}, ("ADMIT", None), ("ADMIT", None)),
        ("[neg-control] target bound to another issuer only", {TGT: [other]}, ("REFUSE", "GRANT_TARGET_UNAUTHORIZED"), ("REFUSE", "GRANT_TARGET_UNAUTHORIZED")),
        ("(a) bare-slot key 'slot1' only", {"slot1": [alice]}, ("ADMIT", None), ("REFUSE", "GRANT_TARGET_UNAUTHORIZED")),
        ("(b) explicit deny-all {target: []} + stale bare-slot key", {TGT: [], "slot1": [alice]}, ("ADMIT", None), ("REFUSE", "GRANT_TARGET_UNAUTHORIZED")),
        ("(c) single NamePin dict instead of NamePin[]", {TGT: alice}, ("ADMIT", None), ("REFUSE", "GRANT_TARGET_UNAUTHORIZED")),
    ]
    for label, ssb, want_ref, want_spec in cases:
        R.check(f"reference: {label}", tool(ssb), want_ref)
        R.check(f"spec-literal: {label}", spec_literal(ssb, alice), want_spec)
    R.note("divergent verdicts on (a)/(b)/(c): reference ADMIT vs normative GRANT_TARGET_UNAUTHORIZED; (b) is fail-open")
    R.finish("CODE-LEVEL LOW CONFIRMED")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
