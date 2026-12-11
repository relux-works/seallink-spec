#!/usr/bin/env python3
"""W-18 — SL-IDEN-003 dormant {"p": H} enumeration gaps (expected Class III, residual LOW).

The hypothesis' concrete attack (link.grant = k_g direct, link.release = {"p": H({"m":1,"pks":[k_g,k_fresh]})})
is undetectable at name resolution (k_fresh unknown) but is caught the moment the release policy is revealed for use:
tools/seallink_verifier.py:4676-4699 (resolve_role_policy: revealed keys vs other roles' direct keys + other dormant
pins via _dormant_pin_collides :4064-4111) -> NAME_VALUE_INVALID. A release record can only verify after that reveal,
so no forged/extra authority results. Residual (owner/wallet fault only): two *dormant* pins sharing a key are never
co-revealed in one verification, so the reuse stays invisible to verifiers — exactly the case SPEC-03:43 leaves to
the wallet ("wallets MUST enforce full pairwise disjointness across ALL generated keys").
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = H.Result("W-18")
BASE = H.case("bnd-name-resolve-exact-at-height-admit")
OWN = rm._kp("w18-owner")
POL = {"kind": "key", "pk": OWN["comp"]}
REG = {"txid": rm._h32("w18-reg"), "vout": 0}
kg, kf, kr, kx, ky = (rm._kp(f"w18-{t}")["xonly"] for t in ("g", "fresh", "r", "x", "y"))


def pin(m: int, pks: list[str]) -> dict:
    return {"p": sl.sha256(sl.jcs_encode({"m": m, "pks": sorted(pks)})).hex()}


def run(link: dict, role: str | None = None, presented: dict | None = None) -> tuple:
    ch = copy.deepcopy(BASE["inputs"]["chain"])
    ch["names"]["id/w18"] = sv.make_name_history("id/w18", REG, POL, {"link": link}, first_height=748000, update_height=749000)
    inp = {"chain": ch, "name": "id/w18"}
    if role is not None:
        inp.update({"check_role": role, "presented_role_policy": presented})
    return H.run(U.case("name_resolve", inp, normalize=True))


attack = {"grant": kg, "release": pin(1, [kg, kf])}
R.check("name value with release pin over {k_g, k_fresh} resolves (pin opaque at resolution)", run(attack), ("ADMIT", None))
R.check("revealing release policy {k_g,k_fresh} for use -> NAME_VALUE_INVALID (k_g is link.grant)",
        run(attack, "release", {"m": 1, "pks": sorted([kg, kf])}), ("REFUSE", "NAME_VALUE_INVALID"))
ok = {"grant": kg, "release": pin(1, [kr, kf])}
R.check("CTRL disjoint release policy {k_r,k_fresh} resolves for use", run(ok, "release", {"m": 1, "pks": sorted([kr, kf])}), ("ADMIT", None))
both_dormant = {"grant": pin(2, [kg, kx]), "release": pin(1, [kg, ky])}
R.check("RESIDUAL both roles dormant & sharing k_g: release reveal not detectable (wallet MUST only)",
        run(both_dormant, "release", {"m": 1, "pks": sorted([kg, ky])}), ("ADMIT", None))

R.finish("CLASS III VERIFIED NO EXPLOIT")
