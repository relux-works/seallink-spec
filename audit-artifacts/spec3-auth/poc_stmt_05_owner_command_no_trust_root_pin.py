#!/usr/bin/env python3
"""
PoC STMT-05 (MEDIUM) — `verify_owner_command` authenticates a command against WHOEVER CURRENTLY
HOLDS the name string `payload.owner`: there is no way to hand it the executor's trust-root pin
`(root_name, registration, owner_policy)`, and the ADMIT result does not expose the resolved
registration either. In addition the two per-command MUST checks (target executor, nonce replay)
silently switch off when their optional arguments are omitted.

Normative text
  * SPEC-03 §6 (spec/SPEC-03-identity-and-custody.md:175): owner commands are "For commanding an
    autonomous actor's OWN hosts, executors, and managed agent key holders".
  * SPEC-03 §6.3 `SL-IDEN-012` (:183): "An isolated host/runtime pins `(network, genesis, root_name,
    registration, owner_policy, pinned_grant_policy)` in admin-owned read-only storage".
  * SPEC-03 §3.1 (:90): "A local / own verifier is a host, executor, or key-holder daemon explicitly
    configured to obey `issuer` as its own controller (`target_executor` / local trust-root pin)".
  * SPEC-03 §6.1 (:177): "Every `seallink-owner-command/1` MUST check fenced journal continuity,
    verify `target_executor` matches the local executor's own identity (`DEVICE_UNAUTHORIZED` on
    mismatch), reject replayed `nonce` values (`INVOKE_REPLAY`) and durably persist a `nonce` entry".
  * Same threat is closed everywhere else by `NamePin` (e.g. SPEC-03 §5.2: "a re-registered name
    string MUST NOT take over an old account"; §3.1 `members`: "Pinning `registration` prevents an
    expired member name string from being hijacked upon re-registration").

Schema / verifier
  * schemas/invocation.schema.json `OwnerCommand.payload.owner` = bare `NameStr` (no registration).
  * tools/seallink_verifier.py `verify_owner_command` (l.3249-3361): `resolve_name(p["owner"], chain,
    require_writer=True, require_history=True, ...)` — no `expected_registration` /
    `expected_owner_policy` parameter exists (contrast `verify_auth_challenge(expected_registration=)`
    l.2970/3038); ADMIT details = `{device_alg, device_label}` only (l.3359).
  * l.3272 `if expected_target_executor is not None and ...` and l.3277 `if journal is not None:`
    -> both MUST checks are skipped for the default `None` (RUNNERS.md §4.3 lists both as optional).

Attack A (name re-registration take-over): `id/alice` lapses and is re-registered by Mallory, who
publishes her own manifest + `sets.devices`. Her L2 `keyholder-halt` (equally `policy-apply`,
`approve-pii-disclosure`) addressed to Alice's executor is ADMITTED although that executor is
pinned to Alice's original registration; nothing in the API lets the executor notice.

Attack B (fail-open defaults): the same signed command is admitted by a different executor when
`expected_target_executor` is omitted, and is admitted twice when `journal` is omitted.

Controls
  * POSITIVE: Alice's own L2 device, pinned executor, journal -> ADMIT.
  * NEGATIVE: wrong `expected_target_executor` -> `DEVICE_UNAUTHORIZED`; replay with a journal ->
    `INVOKE_REPLAY`; the registration pin, where an entry point offers it, does stop Mallory
    (`resolve_name(..., expected_registration=<Alice's>)` -> `NAME_OWNER_MISMATCH`).

Exit status: 0 iff attack A is admitted with all controls holding (attack B is reported as well).
"""

from __future__ import annotations

import copy
import inspect
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
EXECUTOR = "id/station-a"


def _h(label: str) -> str:
    return rm._h32("stmt05:" + label)


def _kp(label: str) -> dict[str, Any]:
    return rm._kp("stmt05:" + label)


def _verifier() -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)


def _journal(tag: str) -> sv.FencedJournal:
    return sv.FencedJournal.from_dict({"journal_id": _h("journal-" + tag)})


def main() -> int:
    fx = rm._base_invocation_fixture()
    now = fx["chain"]["now"]
    alice_reg, alice_opol = fx["_alice_reg"], fx["_alice_owner_pol"]

    seal_pol = {"kind": "key", "pk": _kp("dev-seal")["comp"]}
    seal_tx = _h("dev-seal-tx")
    fx["chain"]["txs"][seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
    seal = {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}

    def command(sk: bytes, nonce: str) -> dict[str, Any]:
        return sl.sign_envelope({
            "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now + 300, "genesis": GEN, "iat": now,
            "level": 2, "network": "main", "nonce": _h(nonce), "owner": "id/alice", "target_executor": EXECUTOR,
            "type": "seallink-owner-command/1",
        }, [sk])

    # ---- Alice (original registration R1): L2 device enrolled in her confirmed manifest
    alice_dev = _kp("alice-l2-device")
    chain_alice = copy.deepcopy(fx["chain"])
    _, alice_proofs = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": alice_dev["xonly"], "label": "alice-l2", "presence": True, "seal": seal}], salt_prefix="stmt05-alice")
    alice_head = alice_proofs[0]["head"]
    alice_man = rm.bind_sets_manifest(chain_alice, "id/alice", alice_opol, alice_reg, device_head=alice_head,
                                      extra_link={"grant": fx["_keys"]["alice_gr"]["xonly"]})
    cmd_alice = command(alice_dev["sk"], "alice-cmd")

    def run(cmd: dict[str, Any], proof: dict[str, Any], chain: dict[str, Any], man: dict[str, Any], **kw: Any) -> sv.VerifierResult:
        return _verifier().verify_owner_command(cmd, proof, False, sv.ChainView(copy.deepcopy(chain)), owner_manifest=man, **kw)

    def code(res: sv.VerifierResult) -> str:
        return res.refusal_code or res.verdict

    pos = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, journal=_journal("pos"), expected_target_executor=EXECUTOR))
    neg_target = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, journal=_journal("neg"), expected_target_executor="id/station-b"))
    j_replay = _journal("replay")
    first = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, journal=j_replay, expected_target_executor=EXECUTOR))
    neg_replay = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, journal=j_replay, expected_target_executor=EXECUTOR))

    # ---- Attack A: the NAME STRING is re-registered by Mallory (new registration R2, her own owner key, manifest, devices)
    mal_own, mal_dev = _kp("mallory-owner"), _kp("mallory-device")
    mal_reg = {"txid": _h("mallory-registration"), "vout": 0}
    mal_opol = {"kind": "key", "pk": mal_own["comp"]}
    chain_mal = copy.deepcopy(fx["chain"])
    _, mal_proofs = rm.make_salted_device_set("id/alice", [{"alg": "bip340", "ceiling": 2, "key": mal_dev["xonly"], "label": "mallory-l2", "presence": True, "seal": seal}], salt_prefix="stmt05-mallory")
    mal_man = rm.bind_sets_manifest(chain_mal, "id/alice", mal_opol, mal_reg, device_head=mal_proofs[0]["head"])
    cmd_mal = command(mal_dev["sk"], "mallory-cmd")
    res_a = run(cmd_mal, mal_proofs[0], chain_mal, mal_man, journal=_journal("atk-a"), expected_target_executor=EXECUTOR)
    atk_a = code(res_a)
    # the pin, where available, does detect the take-over on the very same chain view:
    _, pin_err = _verifier().resolve_name("id/alice", sv.ChainView(copy.deepcopy(chain_mal)), expected_registration=alice_reg, expected_owner_policy=alice_opol)
    params = set(inspect.signature(sv.Tier1Verifier.verify_owner_command).parameters)
    pin_params = sorted(p for p in params if "registration" in p or "owner_policy" in p or "trust" in p or "expected_owner" in p)

    # ---- Attack B: fail-open defaults
    atk_b_target = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, journal=_journal("atk-b")))   # executor identity never supplied
    b1 = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, expected_target_executor=EXECUTOR))       # journal omitted
    b2 = code(run(cmd_alice, alice_proofs[0], chain_alice, alice_man, expected_target_executor=EXECUTOR))

    print(f"POSITIVE  Alice L2 device, pinned executor + journal        : {pos}")
    print(f"NEGATIVE  expected_target_executor = id/station-b            : {neg_target}   (spec: DEVICE_UNAUTHORIZED)")
    print(f"NEGATIVE  replay with the same journal                       : {first} -> {neg_replay}   (spec: INVOKE_REPLAY)")
    print(f"NEGATIVE  resolve_name(id/alice, expected_registration=R1)   : {pin_err}   (a registration pin detects the take-over)")
    print(f"ATTACK A  re-registered name (R2 != pinned R1), Mallory's key : {atk_a}   details={res_a.details}")
    print(f"          trust-root pin parameters of verify_owner_command  : {pin_params or 'NONE'}")
    print(f"          pinned R1 = {alice_reg['txid'][:16]}…  current R2 = {mal_reg['txid'][:16]}…")
    print(f"ATTACK B  expected_target_executor omitted (other executor)  : {atk_b_target}   (spec: MUST verify target_executor)")
    print(f"ATTACK B  journal omitted, same command twice                : {b1} -> {b2}   (spec: INVOKE_REPLAY)")

    ok = (
        pos == "ADMIT" and neg_target == "DEVICE_UNAUTHORIZED" and first == "ADMIT" and neg_replay == "INVOKE_REPLAY"
        and pin_err == "NAME_OWNER_MISMATCH" and atk_a == "ADMIT" and not pin_params and "registration" not in res_a.details
    )
    print("RESULT:", "VULNERABLE — owner command of a re-registered name admitted; no trust-root pin possible" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
