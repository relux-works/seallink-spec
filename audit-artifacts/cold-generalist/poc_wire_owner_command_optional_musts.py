#!/usr/bin/env python3
"""PoC: owner-command MUST checks (target_executor binding, replay rejection, durable nonce) are opt-in in the
reference AND the conformance vectors expect ADMIT without them.

Prose (spec/SPEC-03-identity-and-custody.md:177, SL-IDEN-011):
  "Every `seallink-owner-command/1` MUST check fenced journal continuity, verify `target_executor` matches the local
   executor's own identity (`DEVICE_UNAUTHORIZED` on mismatch), reject replayed `nonce` values (`INVOKE_REPLAY`) and
   durably persist a `nonce` entry (`scope: "owner-command"`) in the fenced journal ..."
CONFORMANCE.md:26: runners MUST supply inputs verbatim "and NEVER inferring missing security context from
   implementation-private defaults."  vectors/RUNNERS.md:28 "Explicit Verifier Defaults (Zero Hidden Implicit Behavior)".

Reference (tools/seallink_verifier.py:3249-3361 verify_owner_command):
  :3258 journal: FencedJournal | None = None          -> no continuity check, no INVOKE_REPLAY, zero nonce writes
  :3261 expected_target_executor: str | None = None   -> :3272 target check skipped entirely
vectors/RUNNERS.md:135 lists `journal` and `expected_target_executor` as Optional inputs of runner `owner_command`
  with no stated semantics; vectors/security-conformance.json has ADMIT cases supplying neither.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def h32(s: str) -> str:
    return sl.sha256(("poc-oc:" + s).encode()).hex()


def main() -> int:
    fx = copy.deepcopy(rm._base_invocation_fixture())
    ch = fx["chain"]
    now = ch["now"]
    dev_sk = sl.deterministic_privkey("poc-oc:l2-device")
    dev_pk = sl.xonly_pubkey(dev_sk)
    seal_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc-oc:seal"))}
    seal_tx = h32("seal-tx")
    ch["txs"][seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
    head, proofs = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": dev_pk, "label": "hsm", "presence": "declared",
          "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}}],
    )
    man = rm.bind_sets_manifest(ch, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], device_head=head,
                                extra_link={"grant": fx["_keys"]["alice_gr"]["xonly"]})
    # L2 keyholder-halt addressed to executor "id/station-a"
    cmd = sl.sign_envelope({
        "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now + 300, "genesis": rm.GENESIS_MAIN,
        "iat": now, "level": 2, "network": "main", "nonce": h32("nonce-1"), "owner": "id/alice",
        "target_executor": "id/station-a", "type": "seallink-owner-command/1",
    }, [dev_sk])

    def call(**kw):
        v = sv.Tier1Verifier()
        return v.verify_owner_command(cmd, proofs[0], False, sv.ChainView(ch), owner_manifest=man, **kw)

    print("prose : spec/SPEC-03-identity-and-custody.md:177  MUST verify target_executor == local identity, MUST reject")
    print("        replayed nonce (INVOKE_REPLAY), MUST durably persist nonce in the fenced journal")
    print("code  : tools/seallink_verifier.py:3258,3261,3272,3277-3282,3345")
    print()

    # 1. Fully configured executor (control): target bound + journal -> replay refused
    j = sv.FencedJournal.from_dict({"journal_id": h32("j")})
    c1 = call(journal=j, expected_target_executor="id/station-a")
    c2 = call(journal=j, expected_target_executor="id/station-a")
    c3 = call(journal=sv.FencedJournal.from_dict({"journal_id": h32("j2")}), expected_target_executor="id/station-b")
    print(f"control  own id=id/station-a + journal, 1st: ({c1.verdict}, {c1.refusal_code}) writes={len(c1.journal_writes)}")
    print(f"control  same call replayed               : ({c2.verdict}, {c2.refusal_code})")
    print(f"control  own id=id/station-b (not target)  : ({c3.verdict}, {c3.refusal_code})")

    # 2. Runner-contract-legal call with the two Optional inputs omitted
    r1 = call()
    r2 = call()
    print(f"omitted  journal + expected_target_executor, 1st: ({r1.verdict}, {r1.refusal_code}) writes={len(r1.journal_writes)}")
    print(f"omitted  identical command replayed            : ({r2.verdict}, {r2.refusal_code}) writes={len(r2.journal_writes)}")
    print("         expected by prose: no ADMIT without local-identity match; 2nd presentation -> INVOKE_REPLAY; >=1 durable nonce write")

    # 3. Journal present but local identity omitted: executor "id/station-b" would still admit a command for station-a
    r3 = call(journal=sv.FencedJournal.from_dict({"journal_id": h32("j3")}))
    print(f"omitted  expected_target_executor only (cmd targets id/station-a): ({r3.verdict}, {r3.refusal_code})")

    # 4. The shipped vectors encode the same behaviour
    doc = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    bare = [c["id"] for c in doc["cases"]
            if c["runner"] == "owner_command" and c["expected_verdict"] == "ADMIT"
            and "journal" not in c["inputs"] and "expected_target_executor" not in c["inputs"]]
    print(f"vectors  owner_command cases expecting ADMIT with NEITHER journal NOR expected_target_executor: {len(bare)}")
    for cid in bare:
        print(f"           {cid}")

    confirmed = (
        (c1.verdict, c2.refusal_code, c3.refusal_code) == ("ADMIT", "INVOKE_REPLAY", "DEVICE_UNAUTHORIZED")
        and r1.verdict == "ADMIT" and r2.verdict == "ADMIT" and not r1.journal_writes and not r2.journal_writes
        and r3.verdict == "ADMIT"
        and len(bare) >= 1
    )
    print()
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
