#!/usr/bin/env python3
"""Wire-feasibility check (owner request B): build the maximal schema-valid ward envelopes
(8 guardian_approvals, each a 32-of-32 BIP-340 SignatureSet, 255-char guardian_name, revision = 2^53-1)
with the reference helpers, measure canonical JCS bytes against registry/object-types.json max_bytes, run the
full wire pipeline with closed-schema enforcement, and cross-check the numbers stated in prose / schema / registry.
Also measures the 16 KiB / 32 KiB / 64 KiB SPEC-04 records signed by a 32-of-32 issuer cred policy.
Not a defect PoC: prints FITS/OVER per object and ends with RESULT: ...  Offline, read-only.
"""
import argparse
import json
import os
import re
import sys

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("could not locate repo root")
        d = nd


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
REPO = os.path.abspath(ap.parse_args().repo or find_repo(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

reg = {e["type"]: e for e in json.load(open(os.path.join(REPO, "registry/object-types.json")))["types"]}
common = json.load(open(os.path.join(REPO, "schemas/common.schema.json")))["$defs"]
v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)

# ---- statements of the bound in prose / schema / registry
print("== stated numbers")
for path, pat in [("spec/SPEC-04-origin-and-guardianship.md", r"8 × 32-of-32.{0,160}"),
                  ("spec/SPEC-01-wire-and-crypto.md", r"each carrying `max_bytes = 131072`.{0,60}"),
                  ("spec/SPEC-05-contracts-and-credentials.md", r"<= 131072` bytes, accommodating.{0,60}"),
                  ("decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md", r"max_slots = 8`, paired with.{0,90}")]:
    for i, line in enumerate(open(os.path.join(REPO, path), encoding="utf-8"), 1):
        m = re.search(pat, line)
        if m:
            print(f"  {path}:{i}: ...{m.group(0)}")
            break
print(f"  schema GuardianApprovals maxItems={common['GuardianApprovals']['maxItems']} GuardianApproval.slot max="
      f"{common['GuardianApproval']['properties']['slot']['maximum']} SignatureSet.sigs maxItems={common['SignatureSet']['properties']['sigs']['maxItems']} "
      f"ThresholdPolicy.pks maxItems={common['ThresholdPolicy']['properties']['pks']['maxItems']} NameStr maxLength={common['NameStr']['maxLength']}")
for t in ("seallink-grant/1", "seallink-assent/1", "seallink-termination/1", "seallink-statement/1",
          "seallink-guardian/1", "seallink-guardian-roster/1", "seallink-capacity/1", "seallink-end/1", "seallink-origin/1"):
    print(f"  registry {t}: max_bytes={reg[t]['max_bytes']}")

MAXREV = 9007199254740991
LONG = lambda c: (c + "/" + "z" * 300)[:255]  # noqa: E731
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NET = "regtest"  # longest Network enum value
assert NET in json.dumps(common["Network"])
keys = [[sl.deterministic_privkey(f"wirefit:{s}:{i}") for i in range(32)] for s in range(8)]
gc = {"origin_id": "ab" * 32, "ward_name": LONG("w"), "revision": MAXREV, "event_class": "custody_change"}
results = []


def measure_ward(label, payload):
    items = [{"slot": s + 1, "revision": MAXREV, "guardian_name": LONG("g%d" % (s + 1)), "signers": keys[s]} for s in range(8)]
    env = sl.sign_guardian_envelope(payload, items)
    assert all(len(a["signatures"]["sigs"]) == 32 and len(a["signatures"]["policy"]["pks"]) == 32 and a["signatures"]["policy"]["m"] == 32
               for a in env["guardian_approvals"])
    raw = sl.jcs_encode(env)
    appr = len(sl.jcs_encode({"guardian_approvals": env["guardian_approvals"]})) - 2
    skeleton = len(sl.jcs_encode({"guardian_approvals": env["guardian_approvals"], "payload": {}}))
    cap = reg[payload["type"]]["max_bytes"]
    ok, res = v.verify_wire_bytes(raw)
    headroom = cap - skeleton + 2  # bytes left for the payload object itself
    print(f"  {label:<44} total={len(raw):>6} cap={cap} margin={cap - len(raw):>6}  approvals_member={appr} "
          f"payload_room={headroom} B ({headroom / 1024:.1f} KiB)  wire+schema={'OK' if ok else res}")
    results.append((label, len(raw) <= cap and ok))
    return appr, headroom


print("== ward envelopes: 8 x 32-of-32 guardian_approvals[]")
ASTRAL = "\U0001F600"
assent_p = {"type": "seallink-assent/1", "network": NET, "genesis": GEN, "target_type": "seallink-contract/1", "target_id": "cd" * 32,
            "party_id": "p" + "a" * 63, "party_role": ASTRAL * 64, "party_name": LONG("w"), "guardian_context": gc,
            "issued_at": MAXREV - 1, "expires_at": MAXREV, "nonce": "ef" * 32}
appr, room = measure_ward("seallink-assent/1 (ward)", assent_p)
term_p = {"type": "seallink-termination/1", "network": NET, "genesis": GEN, "contract_id": "cd" * 32, "termination_branch": "both_together",
          "reason": ASTRAL * 2048, "verdict_id": "aa" * 32, "guardian_context": gc, "issued_at": MAXREV}
measure_ward("seallink-termination/1 (ward, 2048-astral reason)", term_p)

print("== SPEC-04 records signed by a 32-of-32 issuer cred policy (worst-case members)")
sk = lambda lab: sl.deterministic_privkey("wirefit2:" + lab)  # noqa: E731
pk = lambda lab: sl.compressed_pubkey(sk(lab))  # noqa: E731
cred_sks = [sk(f"cred{i}") for i in range(32)]
cred_pol = {"m": 32, "pks": sorted(sl.xonly_pubkey(s) for s in cred_sks)}
ms15 = lambda tag: {"kind": "multisig", "m": 15, "pks": sorted(pk(f"{tag}{i}") for i in range(15))}  # noqa: E731
bks5 = lambda tag: {"m": 5, "pks": sorted(pk(f"{tag}{i}") for i in range(5))}  # noqa: E731
OP = lambda t: {"txid": sl.sha256(t.encode()).hex(), "vout": 4294967295}  # noqa: E731
issuer = {"name": LONG("i"), "registration": OP("ireg"), "owner_policy": ms15("io"), "role_policy": cred_pol}
disp, chal = bks5("d"), bks5("c")
gseal = pk("gseal")
pending = {"kind": "branch", "template": "guardian_slot_pending", "keys": {"disposer": disp, "challenger": chal, "guardian": gseal}, "delay_blocks": 65535}


def measure_signed(label, payload):
    env = sl.sign_envelope(payload, cred_sks)
    raw = sl.jcs_encode(env)
    cap = reg[payload["type"]]["max_bytes"]
    ok, res = v.verify_wire_bytes(raw)
    print(f"  {label:<58} total={len(raw):>6} cap={cap} margin={cap - len(raw):>6} wire+schema={'OK' if ok else res}")
    results.append((label, len(raw) <= cap and ok))


g_app = {"type": "seallink-guardian/1", "network": NET, "genesis": GEN, "activation_mode": "appointed", "origin_id": "ab" * 32, "issuer": issuer,
         "slot": 8, "revision": MAXREV, "guardian": {"name": LONG("g"), "registration": OP("greg"), "owner_policy": ms15("go")},
         "prev_outpoint": OP("prev"), "pending_vout": 4294967295, "pending_policy": pending,
         "active_policy": {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(gseal, disp)},
         "term": {"mode": "calendar", "not_after_unix": MAXREV, "ceiling_height": MAXREV}, "effective_delay_blocks": 65535}
measure_signed("guardian/1 appointed (semantically valid worst case)", g_app)
g_app2 = dict(g_app, active_policy={"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(bks5("x"), disp)})
measure_signed("guardian/1 appointed (schema-max either_of_2 5+5 keys)", g_app2)
both = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp, bks5("a"))}
q = {"num": 8, "den": 8, "min": 8}
roster_p = {"type": "seallink-guardian-roster/1", "network": NET, "genesis": GEN, "origin_id": "ab" * 32, "issuer": issuer, "prev_revision": MAXREV - 1,
            "revision": MAXREV, "revision_size": 8, "disposer_pk": disp, "arbiter_pk": bks5("a"), "challenger_pk": chal,
            "prev_roster_outpoint": OP("pr"), "next_roster_vout": 4294967295, "next_roster_policy": both, "effective_delay_blocks": 65535,
            "quorums": {c: q for c in ("routine_read", "effect_grant", "contract_assent", "custody_change")},
            "slots": [{"slot": i + 1, "action": "new_vacant", "new_vacant_vout": 4294967200 + i, "new_vacant_policy": both} for i in range(8)]}
measure_signed("guardian-roster/1 (8 x new_vacant)", roster_p)
cap_p = {"type": "seallink-capacity/1", "network": NET, "genesis": GEN, "origin_id": "ab" * 32, "issuer": issuer, "status_prev_outpoint": OP("sp"),
         "next_status_vout": 4294967295, "next_status_policy": ms15("ns"), "subject_new_owner_policy": ms15("sn"), "basis_sha256": "cd" * 32, "issued_at": MAXREV}
measure_signed("capacity/1", cap_p)
end_p = {"type": "seallink-end/1", "network": NET, "genesis": GEN, "origin_id": "ab" * 32, "issuer": issuer, "status_prev_outpoint": OP("sp"),
         "reason": "dematerialization", "basis_sha256": "cd" * 32, "issued_at": MAXREV}
measure_signed("end/1", end_p)

print(f"== approvals member {appr} B = {appr / 1024:.1f} KiB; payload room in a 131072 B ward envelope = {room} B = {room / 1024:.1f} KiB "
      f"(prose: '~55 KiB payload headroom')")
bad = [lab for lab, okk in results if not okk]
print("RESULT:", "all worst-case objects FIT their registered caps" if not bad else f"OVER CAP: {bad}")
sys.exit(0 if not bad else 1)
