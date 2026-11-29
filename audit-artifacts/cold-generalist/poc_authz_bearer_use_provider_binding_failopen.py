#!/usr/bin/env python3
"""PoC (authz/bearer-sessions): per-use provider-binding re-check is skipped unless the caller passes `manifests`.

SPEC-06 §5.2 requires EVERY in-session request to re-verify the `mailbox:` provider binding. In
verify_bearer_session() that check sits behind `presented_manifests is not None` (and the concrete
executor check behind `isinstance(executor_cfg, dict)`); both parameters default to None and are
"Optional" in the runner contract. After the holder re-points ("mail","work") to another provider,
the old provider keeps serving the unsigned bearer token until the session expires.

Fixture: published case d7-obj-session-open-full-lifecycle-admit (signed session-open + grant),
followed by a simulated confirmed name update of id/alice pinning a manifest that binds id/mail-host-b.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

PROSE = [
    "spec/SPEC-06-grants-and-delegation.md:176,180  every unsigned in-session request MUST re-run live backing-grant verification incl. 'mailbox: provider binding against executor_cfg'",
    "profiles/PROFILE-mail-v1.md:62                 provider MUST verify the holder's confirmed manifest binds this provider for (mail, <label>) (SERVICE_PROVIDER_UNBOUND)",
    "spec/SPEC-07-services-and-portability.md:23    switching providers MUST NOT create duplicate authorized effects",
    "tools/seallink_verifier.py:10967-10976         `elif isinstance(executor_cfg, dict) ...: if presented_manifests is not None and ...: _check_target_authority(...)`",
    "vectors/RUNNERS.md:175-176                     bearer_session / session_lifecycle list `manifests` and `executor_cfg` as optional inputs",
]


def h32(label: str) -> str:
    return sl.sha256(f"poc-authz-bearer:{label}".encode()).hex()


def main() -> int:
    cases = {c["id"]: c for c in json.loads((root / "vectors" / "security-conformance.json").read_text())["cases"]}
    inp = cases["d7-obj-session-open-full-lifecycle-admit"]["inputs"]
    steps = {s["label"]: s for s in inp["steps"]}
    so, us = steps["open"], steps["use-open"]
    exec_cfg = inp["executor_cfg"]
    v = sv.Tier1Verifier(enabled_modules=["core", "bearer-sessions"])
    journal = sv.FencedJournal.from_dict(inp["journal"])

    opened = v.verify_session_open(so["session_open"], so["bundle"], sv.ChainView(so["chain"]), journal, exec_cfg, bearer_token=so.get("bearer_token"))
    token = opened.details.get("bearer_token")

    def use(chain: dict, **kw) -> sv.VerifierResult:
        return v.verify_bearer_session(
            token, us["slot_binding"], sv.ChainView(chain), journal, grant_env=us["grant_env"], action=us["action"], target=us["target"],
            arguments=us["arguments"], actual_message_meta=us["actual_message_meta"], **kw,
        )

    before = use(us["chain"], executor_cfg=exec_cfg)

    # Holder cut-over: confirmed NAME_UPDATE of id/alice -> manifest seq+1 whose ("mail","work") provider is id/mail-host-b.
    chain = copy.deepcopy(us["chain"])
    alice = chain["names"]["id/alice"]
    last = alice["updates"][-1]
    old_val = json.loads(sl.parse_name_output(bytes.fromhex(last["output_script_hex"]))["value"])
    old_man = chain["manifests"][old_val["m"]["h"]]
    new_man = copy.deepcopy(old_man)
    new_man["seq"] = old_man["seq"] + 1
    hb = sl.compressed_pubkey(sl.deterministic_privkey("poc-authz-bearer-host-b-owner"))
    new_man["providers"] = [{"label": "work", "provider": {"name": "id/mail-host-b", "owner_policy": {"kind": "key", "pk": hb}, "registration": {"txid": h32("host-b-reg"), "vout": 0}}, "service_type": "mail"}]
    new_val = copy.deepcopy(old_val)
    new_val["m"] = {"h": sl.content_addr(new_man), "s": new_man["seq"]}
    owner_spk = sl.compile_script_policy(last["owner_policy"])[0]
    alice["updates"].append({
        "op": "NAME_UPDATE", "txid": h32("alice-upd"), "vout": 0, "confirmed_height": chain["tip_height"] - 1,
        "owner_policy": copy.deepcopy(last["owner_policy"]),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", owner_spk, name=b"id/alice", value=sl.jcs_encode(new_val)).hex(),
        "prev_input": {"txid": last["txid"], "vout": last["vout"], "witness_policy": copy.deepcopy(last["owner_policy"]), "sighash_bytes": [1]},
    })
    chain["manifests"][new_val["m"]["h"]] = new_man

    after_default = use(chain, executor_cfg=exec_cfg)                       # manifests omitted (as in the published vector step)
    after_noexec = use(chain)                                              # executor_cfg omitted as well
    after_strict = use(chain, executor_cfg=exec_cfg, presented_manifests={})  # any dict (even empty) enables the check
    fresh_open = v.verify_session_open(
        so["session_open"], so["bundle"], sv.ChainView(chain), sv.FencedJournal.from_dict(inp["journal"]), exec_cfg, bearer_token=so.get("bearer_token")
    )

    def fmt(r: sv.VerifierResult) -> str:
        return f"{r.verdict} {r.refusal_code} journal_writes={len(r.journal_writes)}"

    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print(f"session-open at id/mail-host-a (holder manifest binds host-a)        : {fmt(opened)}")
    print(f"bearer use before cut-over                                           : {fmt(before)}")
    print("--- holder's confirmed manifest now binds id/mail-host-b for (mail, work) ---")
    print("expected by prose for every later bearer use at host-a               : REFUSE SERVICE_PROVIDER_UNBOUND")
    print(f"actual, manifests omitted (runner default)                           : {fmt(after_default)}")
    print(f"actual, executor_cfg AND manifests omitted                           : {fmt(after_noexec)}")
    print(f"actual, presented_manifests={{}} (check enabled, chain manifest used)  : {fmt(after_strict)}")
    print(f"control: signed session-open on the same chain                       : {fmt(fresh_open)}")
    ok = (
        opened.verdict == "ADMIT" and before.verdict == "ADMIT"
        and after_default.verdict == "ADMIT" and after_noexec.verdict == "ADMIT"
        and after_strict.refusal_code == "SERVICE_PROVIDER_UNBOUND"
        and fresh_open.refusal_code == "SERVICE_PROVIDER_UNBOUND"
    )
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
