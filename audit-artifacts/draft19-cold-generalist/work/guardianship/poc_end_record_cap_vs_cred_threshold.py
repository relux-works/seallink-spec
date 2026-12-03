#!/usr/bin/env python3
"""PoC GUARD-03 — `seallink-end/1` (`max_bytes = 8192`) cannot carry a lawful large `link.cred` ThresholdPolicy, so an
end authority whose published cred policy is >= 15-of-32 (or e.g. 24-of-24) can NEVER produce a wire-valid subject-end
record: `SUBJECT_ENDED` is unreachable for every origin it certified until it replaces its governance policy on chain.

Claim
-----
`ThresholdPolicy` lawfully allows `1 <= m <= len(pks) <= 32` for every role policy.  D19-DEC-7 sized the four WARD
envelopes for "8 x 32-of-32", but the per-type caps of the institutional status-spine records were not re-derived:
the smallest possible `seallink-end/1` carries the policy twice (`payload.issuer.role_policy` and `signatures.policy`,
~2.1 KB each for 32 keys) plus `m` signatures (~211 B each) and already exceeds 8192 bytes at 15-of-32 — refused
`WIRE_SIZE` at wire Step 7 before any signature is looked at.  The other spine records fit (measured below), so the
defect is isolated to the one record that is the ONLY lawful way to end a subject (SPEC-04 §5.1 `SL-ORIG-012`).
Changing a `max_bytes` after the freeze splits verifiers on `SUBJECT_ENDED` (old: `WIRE_SIZE` -> `ORIGIN_STATUS_INCOMPLETE`,
new: `SUBJECT_ENDED`), so the cap has to be right before rc1.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- registry/object-types.json:244  `seallink-end/1` ... `"max_bytes": 8192`   (line of the `seallink-end/1` entry)
- schemas/common.schema.json  `$defs/ThresholdPolicy` (`m` <= 32, `pks` maxItems 32), `$defs/SignatureSet` (`sigs` maxItems 32)
- schemas/guardian.schema.json  `$defs/EndRecord` (`payload.issuer` = `RoleIssuerPin` incl. `role_policy`)
- spec/SPEC-01-wire-and-crypto.md:122  "`policy.m` MUST satisfy `1 <= m <= len(policy.pks) <= 32`"
- spec/SPEC-01-wire-and-crypto.md:207  Step 7 per-type `max_bytes` -> `WIRE_SIZE`
- spec/SPEC-04-origin-and-guardianship.md:45,196  `seallink-end/1` is signed under the end authority's `link.cred`
  role policy and is the only path to `SUBJECT_ENDED` ("Silence or lost keys NEVER constitute proof of end")
- spec/SPEC-04-origin-and-guardianship.md:271  "an agent whose `owner_policy` is irrecoverably compromised is terminated
  cleanly via `status_seal` (`seallink-end/1` -> `SUBJECT_ENDED`)"

Scenario
--------
Build real, fully signed `seallink-end/1` envelopes with the SMALLEST possible issuer pin (single-key owner, 17-char name)
for several lawful `m-of-n` cred policies and push each through the reference wire pipeline
(`Tier1Verifier._verify_object_wire`).  For contrast do the same for capacity/1, guardian/1 and guardian-roster/1 at
their schema maxima with a 32-of-32 policy.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys


def _repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("repo root not found")
        cur = nxt


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
MAXB = {t["type"]: t["max_bytes"] for t in json.load(open(os.path.join(ROOT, "registry", "object-types.json")))["types"]}
common = json.load(open(os.path.join(ROOT, "schemas", "common.schema.json")))["$defs"]
print("schema bounds  : ThresholdPolicy.m <=", common["ThresholdPolicy"]["properties"]["m"]["maximum"],
      "| pks maxItems", common["ThresholdPolicy"]["properties"]["pks"]["maxItems"],
      "| SignatureSet.sigs maxItems", common["SignatureSet"]["properties"]["sigs"]["maxItems"])
print("registry caps  :", {k: MAXB[k] for k in ("seallink-end/1", "seallink-capacity/1", "seallink-guardian/1", "seallink-guardian-roster/1")})
print()

verifier = sv.Tier1Verifier()


def sks(tag: str, n: int) -> list[bytes]:
    return [sl.deterministic_privkey(f"guard-03:{tag}:{i}") for i in range(n)]


def comp(tag: str, n: int) -> list[str]:
    return sorted(sl.compressed_pubkey(k) for k in sks(tag, n))


def cred_signed(payload: dict, n: int, m: int) -> dict:
    """Envelope signed by exactly m of the n keys of a lawful m-of-n link.cred ThresholdPolicy."""
    ks = sks("cred", n)
    pks = sorted(sl.xonly_pubkey(k) for k in ks)
    p = copy.deepcopy(payload)
    p["issuer"]["role_policy"] = {"m": m, "pks": pks}
    return sl.sign_envelope(p, sorted(ks, key=sl.xonly_pubkey)[:m], policy_pks=pks, m=m)


def wire(env: dict, typ: str) -> str:
    ok, res = verifier._verify_object_wire(env, expected_type=typ)
    return "OK" if ok else str(res)


min_issuer = {"name": "id/civil-registry", "owner_policy": {"kind": "key", "pk": comp("own", 1)[0]},
              "registration": {"txid": "44" * 32, "vout": 0}, "role_policy": None}
end_payload = {"basis_sha256": "55" * 32, "genesis": GEN, "issued_at": 1795220000, "issuer": min_issuer, "network": "main",
               "origin_id": "66" * 32, "reason": "death", "status_prev_outpoint": {"txid": "77" * 32, "vout": 0},
               "type": "seallink-end/1"}

results = {}
print("seallink-end/1 with the smallest possible issuer pin:")
for n, m in ((3, 2), (16, 16), (20, 20), (24, 24), (32, 14), (32, 15), (32, 17), (32, 32)):
    env = cred_signed(end_payload, n, m)
    size = len(sl.jcs_encode(env))
    results[(n, m)] = wire(env, "seallink-end/1")
    print(f"  link.cred {m:2d}-of-{n:2d}: {size:6d} bytes (cap {MAXB['seallink-end/1']}) -> wire {results[(n, m)]}")

# ---- contrast: the other status-spine / guardianship records at schema maxima DO fit under a 32-of-32 policy
bks5 = lambda tag: {"m": 5, "pks": comp(tag, 5)}  # noqa: E731
both = lambda a, b: {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(a, b)}  # noqa: E731
either = lambda a, b: {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(a, b)}  # noqa: E731
name255 = "id/" + "g" * 252
max_issuer = {"name": "id/" + "i" * 252, "owner_policy": {"kind": "multisig", "m": 15, "pks": comp("own", 15)},
              "registration": {"txid": "44" * 32, "vout": 4294967295}, "role_policy": None}
disp, arb, chal, gseal = bks5("disp"), bks5("arb"), bks5("chal"), comp("gseal", 1)[0]
cap_p = {"basis_sha256": "55" * 32, "genesis": GEN, "issued_at": 9007199254740991, "issuer": max_issuer, "network": "main",
         "next_status_policy": both(bks5("s1"), bks5("s2")), "next_status_vout": 4294967295, "origin_id": "66" * 32,
         "status_prev_outpoint": {"txid": "77" * 32, "vout": 4294967295},
         "subject_new_owner_policy": {"kind": "multisig", "m": 15, "pks": comp("subj", 15)}, "type": "seallink-capacity/1"}
g_p = {"activation_mode": "appointed", "active_policy": either(gseal, disp), "effective_delay_blocks": 65535, "genesis": GEN,
       "guardian": {"name": name255, "owner_policy": {"kind": "multisig", "m": 15, "pks": comp("gown", 15)},
                    "registration": {"txid": "88" * 32, "vout": 4294967295}},
       "issuer": max_issuer, "network": "main", "origin_id": "66" * 32,
       "pending_policy": {"kind": "branch", "template": "guardian_slot_pending",
                          "keys": {"disposer": disp, "challenger": chal, "guardian": gseal}, "delay_blocks": 65535},
       "pending_vout": 4294967295, "prev_outpoint": {"txid": "99" * 32, "vout": 4294967295}, "revision": 9007199254740991,
       "slot": 8, "term": {"mode": "calendar", "not_after_unix": 9007199254740991, "ceiling_height": 9007199254740991},
       "type": "seallink-guardian/1"}
q = {"num": 8, "den": 8, "min": 8}
r_p = {"arbiter_pk": arb, "challenger_pk": chal, "disposer_pk": disp, "effective_delay_blocks": 65535, "genesis": GEN,
       "issuer": max_issuer, "network": "main", "next_roster_policy": both(disp, arb), "next_roster_vout": 4294967295,
       "origin_id": "66" * 32, "prev_revision": 9007199254740990, "prev_roster_outpoint": {"txid": "aa" * 32, "vout": 4294967295},
       "quorums": {k: q for k in ("routine_read", "effect_grant", "contract_assent", "custody_change")},
       "revision": 9007199254740991, "revision_size": 8,
       "slots": [{"action": "new_vacant", "new_vacant_policy": both(disp, arb), "new_vacant_vout": 4294967200 + i, "slot": i} for i in range(1, 9)],
       "type": "seallink-guardian-roster/1"}
print("\ncontrast — schema-maximal sibling records under a 32-of-32 link.cred policy:")
contrast = {}
for label, p, typ in (("capacity/1", cap_p, "seallink-capacity/1"), ("guardian/1 (appointed)", g_p, "seallink-guardian/1"),
                      ("guardian-roster/1 (8 x new_vacant)", r_p, "seallink-guardian-roster/1")):
    env = cred_signed(p, 32, 32)
    contrast[typ] = wire(env, typ)
    print(f"  {label:36s}: {len(sl.jcs_encode(env)):6d} bytes (cap {MAXB[typ]}) -> wire {contrast[typ]}")

ok = (
    results[(3, 2)] == "OK" and results[(32, 14)] == "OK"
    and results[(32, 15)] == "WIRE_SIZE" and results[(32, 17)] == "WIRE_SIZE"
    and results[(24, 24)] == "WIRE_SIZE" and results[(32, 32)] == "WIRE_SIZE"
    and all(v == "OK" for v in contrast.values())
)
print()
if ok:
    print("CONFIRMED: a minimal seallink-end/1 signed under a lawful >=15-of-32 (or 24-of-24) link.cred ThresholdPolicy "
          "exceeds its 8192-byte registry cap and is refused WIRE_SIZE, while capacity/guardian/roster records fit at 32-of-32")
    sys.exit(0)
print("NOT REPRODUCED: size/verdict table differs from the claim")
sys.exit(1)
