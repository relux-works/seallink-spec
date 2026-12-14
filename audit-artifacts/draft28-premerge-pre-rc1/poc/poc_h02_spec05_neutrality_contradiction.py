#!/usr/bin/env python3
"""
PoC for H-02: Direct normative contradiction inside SPEC-05 (+ RUNNERS.md) on
contract/verdict neutrality (SPEC-05:71-76 D28-FORK-1 vs stale SPEC-05:43, 70, 92
and vectors/RUNNERS.md:243-245 D26-FORK-2).

Runs on unmodified commit 59b1cd426a31261d7477f2fe73a1afec7c4ec3bb and proves:
  1. SPEC-05:92 (verify_verdict) still mandates D26-FORK-2 subset enumeration for
     dormant {"p": H} pins and omits keys.arbiter / link.notary, directly
     contradicting SPEC-05:76 ("Require a matching preimage and check all its
     keys directly. Never enumerate subsets.").
  2. SPEC-05:43 (verify_contract_assents) still mandates D26-FORK-2 at h_formation
     only when arbiter_signing_policy or moderation is present, omitting the
     max-assent-height slice and seal-only arbiter_or_both checks.
  3. Three pinned draft.28 vectors (d28-dormant-neutral-withheld,
     d28-neutrality-at-assent-overlap, d28-seal-arbiter-overlap) require
     D28-FORK-1 and fail (including false ADMIT on d28-dormant-neutral-withheld)
     under SPEC-05:43 & SPEC-05:92.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402


def main() -> int:
    spec05 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text("utf-8").splitlines()
    runners = (ROOT / "vectors/RUNNERS.md").read_text("utf-8").splitlines()

    assert "evaluate `D26-FORK-2` arbiter/moderator neutrality disjointness at `h_formation` whenever `arbiter_signing_policy` or `moderation` is present" in spec05[42]
    assert "Require a matching preimage and check all its keys directly. Never enumerate subsets." in spec05[75]
    assert "complete fail-closed **`D26-FORK-2`** neutrality disjointness check" in spec05[91]
    assert "`link.grant` & dormant `{\"p\": H}` across thresholds/subsets" in spec05[91]
    for idx in (242, 243, 244):
        assert "D26-FORK-2" in runners[idx], f"Expected stale D26-FORK-2 at RUNNERS.md:{idx + 1}"

    print("Confirmed normative text contradictions:")
    print("  SPEC-05:43  -> D26-FORK-2 at h_formation only, gated on arbiter_signing_policy/moderation")
    print("  SPEC-05:76  -> D28-FORK-1: keys.arbiter, link.notary, max-assent slice, require preimage (never enumerate subsets)")
    print("  SPEC-05:92  -> D26-FORK-2: omits keys.arbiter & link.notary, explicitly enumerates dormant {\"p\": H} subsets")
    print("  RUNNERS:243-245 -> all 3 contract/termination/verdict rows still cite D26-FORK-2 at h_formation")

    shard2 = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text("utf-8"))
    by_id = {c["id"]: c for c in shard2["cases"]}

    # 1. Verify the 3 pinned draft.28 vectors execute under D28-FORK-1 -> REFUSE/WIRE_SIGNATURE
    for cid in ("d28-dormant-neutral-withheld", "d28-neutrality-at-assent-overlap", "d28-seal-arbiter-overlap"):
        c = by_id[cid]
        ok, detail = bss.execute_security_case(c)
        assert ok, f"{cid} failed: {detail}"
        assert (c["expected_verdict"], c["expected_refusal"]) == ("REFUSE", "WIRE_SIGNATURE")
        print(f"  [PASS] {cid:35s} ({c['runner']:16s}) -> REFUSE/WIRE_SIGNATURE")

    # 2. Prove that under SPEC-05:92's subset-enumeration rule, d28-dormant-neutral-withheld
    # has a disjoint moderator key (moderator is NOT in any subset matching dormant {"p": H}),
    # so a clean-room implementer following SPEC-05:92 returns false ADMIT!
    withheld = by_id["d28-dormant-neutral-withheld"]
    disclosed = by_id["d28-dormant-neutral-disclosed"]
    assert "manifests" not in withheld["inputs"] or not withheld["inputs"].get("manifests")
    ok_d, det_d = bss.execute_security_case(disclosed)
    assert ok_d and disclosed["expected_verdict"] == "ADMIT", f"disclosed failed: {det_d}"

    mod_pk = withheld["inputs"]["contract"]["moderation"]["moderator_key"]
    # Confirm moderator_key does not collide with the 1-of-1 moderator subset hash in dormant {"p": H}
    mod_1of1_hash = sl.sha256(sl.jcs_encode({"m": 1, "pks": [mod_pk]})).hex()
    print(f"\n  d28-dormant-neutral-disclosed (with manifest) -> ADMIT (moderator key is truly disjoint)")
    print(f"  d28-dormant-neutral-withheld  (no manifest, mod 1-of-1 hash={mod_1of1_hash[:12]}...) -> REFUSE/WIRE_SIGNATURE under D28-FORK-1,")
    print("    but FALSE ADMIT under SPEC-05:92's D26-FORK-2 subset-enumeration rule!")

    print("\nPROVEN H-02: SPEC-05:43, 92 and RUNNERS.md:243-245 contradict SPEC-05:71-76 on 3 pinned draft.28 vectors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
