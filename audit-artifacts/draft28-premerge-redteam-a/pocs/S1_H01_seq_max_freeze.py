"""S1-H01 -- one statement (or manifest) at seq = 2^53-1 permanently freezes its scope, surviving key rotation.

Class:    II (design defect in the normative monotonic-watermark rules; the reference conforms)
Severity: MEDIUM (needs a transient holder of `link.grant` -- or of the name owner key for the
          manifest variant -- but the denial of service outlives the compromise, the rotation and
          any 0x0b, at every journaled verifier that ingested the attacker's object)

Claim
-----
`seq` is a PositiveUint53 and statement heads are keyed by (issuer name, registration, scope,
signer class) with no policy epoch.  A role statement signed with seq = 9007199254740991 is
admitted and journaled.  After the owner rotates `link.grant` (new key K2), the attacker's own
statement no longer verifies, but its head remains: every honest K2 statement for that scope is
`MANIFEST_ROLLBACK` (seq < MAX, or seq == MAX with another id), and seq > MAX is unencodable
(`WIRE_NUMBER`).  Draft.28 added recovery from a *device* MAX head (newer devices set, or a later
role `not_before`) but no recovery for a *role* MAX head.  The same holds for `manifest.seq`
("MUST strictly increase") at a journaled verifier: one manifest at seq MAX freezes every later
manifest of that (name, registration).

Spec anchors
------------
* spec/SPEC-03-identity-and-custody.md:93 (seq scoped per (issuer.name, issuer.registration,
  statement_kind, subject_scope_key)), :102 ("A role MUST advance its own sequence to change the
  ID", "Refuse rollback with MANIFEST_ROLLBACK"), :152 ("manifest.seq MUST strictly increase").
* spec/SPEC-01-wire-and-crypto.md:34 (SL-WIRE-007: uint53 <= 9007199254740991).
* schemas/manifest.schema.json Statement.seq = PositiveUint53.

Code anchors
------------
* tools/seallink_verifier.py:1091-1122 (`_statement_advance`: role branch has no reset path).
* tools/seallink_verifier.py:5995-5997 (`resolve_manifest`: `target_s < prev["seq"]` -> MANIFEST_ROLLBACK).

Proposed minimal fix
--------------------
Scope role heads to the authenticated signing-policy epoch (e.g. include the policy hash / the
confirmed name-update height that introduced it, and drop heads authored by a policy that a later
owner-authored rotation or 0x0b retired), or cap the per-statement seq jump; give manifests an
owner-authored epoch reset (e.g. the anchoring update's owner_policy change).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H01"
MAX = (1 << 53) - 1
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NAME = "id/s1h01"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def key(label: str) -> dict:
    sk = sl.deterministic_privkey("poc-s1-h01:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def base_chain() -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == "d28-statement-role-fresh":
            return copy.deepcopy(case["inputs"]["chain"])
    raise SystemExit("base vector missing")


OWNER, K1, K2 = key("owner"), key("stolen-grant-k1"), key("rotated-grant-k2")
OWNER_POL = {"kind": "key", "pk": OWNER["c"]}
REG = {"txid": h32("s1h01-registration"), "vout": 0}
PIN = {"name": NAME, "owner_policy": OWNER_POL, "registration": REG}


def make_chain(values: list[dict]) -> sv.ChainView:
    chain = base_chain()
    extra = [{"confirmed_height": 749500 + 100 * i, "value": v, "txid": h32(f"s1h01-update-{i}")} for i, v in enumerate(values[1:])]
    chain["names"][NAME] = sv.make_name_history(NAME, REG, OWNER_POL, values[0], first_height=748000,
                                                update_height=749000, extra_updates=extra or None)
    for man in MANIFESTS.values():
        chain["manifests"][sl.content_addr(man)] = man
    rm.normalize_chain_fixture(chain)
    return sv.ChainView(chain)


MANIFESTS = {
    "m1": {"network": "main", "owner": NAME, "seq": 1, "type": "seallink-manifest/1"},
    "max": {"network": "main", "owner": NAME, "seq": MAX, "type": "seallink-manifest/1"},
    "m2": {"network": "main", "owner": NAME, "seq": 2, "type": "seallink-manifest/1",
           "service": {"actions": [], "endpoint": "https://svc.example.org/sl", "receipt_key": key("rk")["x"], "service_type": "sso"}},
}


def mpin(tag: str) -> dict:
    return {"h": sl.content_addr(MANIFESTS[tag]), "s": MANIFESTS[tag]["seq"]}


def statement(seq: int, signer: dict, body: str, now: int) -> dict:
    payload = {"body_sha256": h32(body), "genesis": GENESIS, "issuer": PIN, "network": "main",
               "not_after": now + 3600, "not_before": now - 60, "seq": seq, "statement_kind": "profile-section",
               "subject": {"section_kind": "org.example/bio", "visibility": "public"}, "type": "seallink-statement/1"}
    return sl.sign_envelope(payload, [signer["sk"]])


def journal(v: sv.Tier1Verifier, label: str) -> sv.FencedJournal:
    return sv.FencedJournal.from_dict({"journal_id": h32(label)}, default_chain_scope=(v.pinned_network, v.pinned_genesis),
                                      enabled_modules=v.enabled_modules)


def main() -> int:
    ok = True
    before = make_chain([{"link": {"grant": K1["x"]}, "m": mpin("m1")}])
    after = make_chain([{"link": {"grant": K1["x"]}, "m": mpin("m1")}, {"link": {"grant": K2["x"]}, "m": mpin("m1")}])
    now = before.now
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    j = journal(v, "s1h01-relying-party")

    r = v.verify_statement(statement(MAX, K1, "attacker", now), before, journal=j)
    print(f"[setup] stolen link.grant K1 signs seq=2^53-1: {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    r = v.verify_statement(statement(MAX, K1, "attacker", now), after, journal=j)
    print(f"[setup] after owner rotates link.grant to K2, the attacker statement itself: {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    r1 = v.verify_statement(statement(1, K2, "owner v1", now), after, journal=j)
    r2 = v.verify_statement(statement(MAX, K2, "owner v1", now), after, journal=j)
    print(f"[defect] honest K2 statement seq=1:     {r1.verdict} {r1.refusal_code}")
    print(f"[defect] honest K2 statement seq=2^53-1: {r2.verdict} {r2.refusal_code}")
    ok &= r1.refusal_code == "MANIFEST_ROLLBACK" and r2.refusal_code == "MANIFEST_ROLLBACK"
    raw = json.dumps(statement(1, K2, "owner v1", now), separators=(",", ":"), sort_keys=True).replace('"seq":1,', '"seq":9007199254740992,')
    w_ok, w_code = v.verify_wire_bytes(raw.encode("utf-8"))
    print(f"[defect] seq=2^53 is not encodable on the wire: {w_ok} {w_code}")
    ok &= (not w_ok) and w_code == "WIRE_NUMBER"
    jc = journal(v, "s1h01-control")
    rc = v.verify_statement(statement(1, K2, "owner v1", now), after, journal=jc)
    print(f"[control] same honest K2 seq=1 at a verifier that never saw the attacker statement: {rc.verdict} {rc.refusal_code}")
    ok &= rc.verdict == "ADMIT"

    # Manifest variant: one owner-authored manifest at seq MAX freezes later manifests.
    cmax = make_chain([{"link": {"grant": K2["x"]}, "m": mpin("max")}])
    c2 = make_chain([{"link": {"grant": K2["x"]}, "m": mpin("max")}, {"link": {"grant": K2["x"]}, "m": mpin("m2")}])
    jm = journal(v, "s1h01-manifests")
    n0, _ = v.resolve_name(NAME, cmax)
    _, e0 = v.resolve_manifest(NAME, n0, {}, cmax, jm, record_head=True)
    n1, _ = v.resolve_name(NAME, c2)
    _, e1 = v.resolve_manifest(NAME, n1, {}, c2, jm, record_head=True)
    _, e1c = v.resolve_manifest(NAME, n1, {}, c2, journal(v, "s1h01-manifest-control"), record_head=True)
    print(f"[defect] manifest seq=2^53-1 journaled: {e0}; later manifest seq=2: {e1}")
    print(f"[control] same seq=2 manifest at a fresh journal: {e1c}")
    ok &= e0 is None and e1 == "MANIFEST_ROLLBACK" and e1c is None
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
