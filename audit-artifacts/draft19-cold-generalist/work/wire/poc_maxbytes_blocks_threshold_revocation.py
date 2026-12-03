#!/usr/bin/env python3
"""
PoC WIRE-01: three signed object types have a frozen per-type `max_bytes` (8192) that is SMALLER than a
schema-legal, correctly signed envelope under a role ThresholdPolicy the spec explicitly allows (m <= n <= 32).

Claim
-----
`seallink-end/1`, `seallink-log-revocation/1` and `seallink-log-reinstatement/1` are capped at 8192 bytes
(registry/object-types.json:204, :408, :419) although each of them carries the issuer role policy TWICE
(`payload.issuer.role_policy` = RoleIssuerPin, schemas/common.schema.json `RoleIssuerPin`, and
`signatures.policy`) plus >= m signature entries.  SPEC-01 §4.2 rule 1 (spec/SPEC-01-wire-and-crypto.md:122)
allows `1 <= m <= len(policy.pks) <= 32`, and SPEC-01 §4.2 rule 5 (:126) sizes the ward envelopes at 131072 B
precisely "so up to 8 x 32-of-32 fits cleanly".  For the three 8192-byte types that sizing was not done:

  * any n-of-n role policy with n >= 22, and
  * any 32-key role policy with threshold m >= 15/16

can sign and anchor credentials / origins / log checkpoints (65536 / 16384-byte types), but can NEVER produce a
wire-valid subject-end record, log denial (revocation) or reinstatement: Step 7 refuses `WIRE_SIZE`
(spec/SPEC-01-wire-and-crypto.md:207) before the signatures are even looked at.

Scenario
--------
An issuer pins link.cred = {"p": SHA256(policy)} with a 32-key policy.  We build, with REAL BIP-340 signatures,
(a) a log_tracked `seallink-credential/1` signed 32-of-32  -> wire-valid,
(b) a `seallink-log-revocation/1` for it signed 32-of-32   -> WIRE_SIZE,
(c) a `seallink-end/1` signed 32-of-32                     -> WIRE_SIZE,
and the largest thresholds that still fit.  Everything is driven through Tier1Verifier.verify_wire_bytes().
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
H = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731

SKS = sorted((sl.deterministic_privkey(f"wire01-role-{i}") for i in range(32)), key=sl.xonly_pubkey)
PKS = [sl.xonly_pubkey(sk) for sk in SKS]
OWNER = sl.compressed_pubkey(sl.deterministic_privkey("wire01-owner"))


def issuer(n: int, m: int) -> dict:
    return {
        "name": "id/registry",
        "owner_policy": {"kind": "key", "pk": OWNER},
        "registration": {"txid": H("reg"), "vout": 0},
        "role_policy": {"m": m, "pks": PKS[:n]},
    }


def revocation(n: int, m: int) -> dict:
    return {
        "denial_key": f"cred:{H('cred-1')}|*",
        "genesis": GEN,
        "issued_at": 1795220000,
        "issuer": issuer(n, m),
        "log_id": H("log"),
        "network": "main",
        "reason_code": "withdrawn",
        "role": "cred",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }


def reinstatement(n: int, m: int) -> dict:
    p = revocation(n, m)
    p.update({"type": "seallink-log-reinstatement/1", "state_seq": 2, "prev_record_id": H("prev")})
    return p


def end(n: int, m: int) -> dict:
    return {
        "basis_sha256": H("basis"),
        "genesis": GEN,
        "issued_at": 1795220000,
        "issuer": issuer(n, m),
        "network": "main",
        "origin_id": H("origin"),
        "reason": "death",
        "status_prev_outpoint": {"txid": H("status"), "vout": 0},
        "type": "seallink-end/1",
    }


def credential(n: int, m: int) -> dict:
    return {
        "claims": {"member": True},
        "credential_kind": "example/membership",
        "genesis": GEN,
        "issued_at": 1795220000,
        "issuer": issuer(n, m),
        "lifecycle": "log_tracked",
        "log_id": H("log"),
        "network": "main",
        "not_before_height": 750000,
        "subject": {"key": PKS[0], "mode": "key"},
        "type": "seallink-credential/1",
    }


V = sv.Tier1Verifier()
REG = sv.registered_types()


def run(build, n: int, m: int) -> tuple[str, int, int]:
    payload = build(n, m)
    env = sl.sign_envelope(payload, SKS[:m], policy_pks=PKS[:n], m=m)
    raw = sl.jcs_encode(env)
    ok, res = V.verify_wire_bytes(raw)
    return ("OK" if ok else res), len(raw), REG[payload["type"]]["max_bytes"]


def size_only(build, n: int, m: int) -> int:
    """Exact envelope size with placeholder signatures (same byte length as real ones)."""
    payload = build(n, m)
    env = {"payload": payload, "signatures": {"policy": {"m": m, "pks": PKS[:n]}, "sigs": [{"pk": PKS[i], "sig": "0" * 128} for i in range(m)]}}
    return len(sl.jcs_encode(env))


def main() -> int:
    print("registry max_bytes:", {t: REG[t]["max_bytes"] for t in ("seallink-end/1", "seallink-log-revocation/1", "seallink-log-reinstatement/1", "seallink-credential/1", "seallink-log-checkpoint/1")})
    confirmed = True
    rows = []
    # (a) the same 32-of-32 issuer CAN issue a log_tracked credential
    r = run(credential, 32, 32)
    rows.append(("seallink-credential/1 32-of-32 (issue)", *r))
    confirmed &= r[0] == "OK"
    # (b)/(c)/(d) ... but can never revoke / reinstate / end
    for name, build in (("seallink-log-revocation/1", revocation), ("seallink-log-reinstatement/1", reinstatement), ("seallink-end/1", end)):
        mx = REG[name]["max_bytes"]
        max_m32 = max(m for m in range(1, 33) if size_only(build, 32, m) <= mx)
        max_nn = max(n for n in range(1, 33) if size_only(build, n, n) <= mx)
        r_full = run(build, 32, 32)
        r_fit = run(build, 32, max_m32)
        r_over = run(build, 32, max_m32 + 1)
        r_nn_fit = run(build, max_nn, max_nn)
        r_nn_over = run(build, max_nn + 1, max_nn + 1)
        rows += [
            (f"{name} 32-of-32", *r_full),
            (f"{name} {max_m32}-of-32 (largest fitting m)", *r_fit),
            (f"{name} {max_m32 + 1}-of-32", *r_over),
            (f"{name} {max_nn}-of-{max_nn} (largest fitting n-of-n)", *r_nn_fit),
            (f"{name} {max_nn + 1}-of-{max_nn + 1}", *r_nn_over),
        ]
        confirmed &= r_full[0] == "WIRE_SIZE" and r_fit[0] == "OK" and r_over[0] == "WIRE_SIZE" and r_nn_fit[0] == "OK" and r_nn_over[0] == "WIRE_SIZE"
    print(f"{'object (real BIP-340 signatures)':62s} {'verify_wire_bytes':18s} {'bytes':>6s} {'max_bytes':>9s}")
    for label, verdict, size, mx in rows:
        print(f"{label:62s} {verdict:18s} {size:6d} {mx:9d}")
    print("schema bounds: ThresholdPolicy.m <= 32, pks <= 32 ->", json.dumps({k: v for k, v in json.load(open(ROOT / 'schemas' / 'common.schema.json'))['$defs']['ThresholdPolicy']['properties'].items()}, separators=(',', ':'))[:160])
    if confirmed:
        print("CONFIRMED: a schema-legal 32-key role policy can issue (65536 B) but cannot produce a wire-valid seallink-end/1, seallink-log-revocation/1 or seallink-log-reinstatement/1 above ~14-15 signatures (8192 B max_bytes -> WIRE_SIZE)")
        return 0
    print("NOT REPRODUCED: size boundaries differ from the claim (see table)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
