#!/usr/bin/env python3
"""N-11(b) — miner-malleated OP_IF selector vs ChainView `sighash_bytes` extraction (Class II).

Spec: SPEC-02:153 makes Tier-1 authorship depend on "every authorizing ECDSA signature in that input's
witness ... ending with sighash byte 0x01"; the ChainView ABI (conformance/schemas/chainview.schema.json
#/$defs/ChainViewPrevInput/sighash_bytes, :84-88) carries the extracted bytes with no extraction rule.
"NEVER scanning an OP_IF branch selector element as a DER signature" is normative ONLY for Witness
Profile W (SPEC-02:208).  Under witness-v0 rules MINIMALIF is policy, not consensus, so any miner can
replace a branch selector `01` by any truthy element -- e.g. the 9-byte BIP-66-valid DER shape
`300602010102010181` -- without changing the txid.
Reference: tools/nc_rpc_adapter.py:152-163 (_extract_sighash_bytes -> sl.extract_witness_signature_items,
template-position extraction, selectors skipped; its own self-test at :4014 pins exactly this case).

Test (issuer with owner_policy either_of_2 {a: key, b: 1-of-2}; link.cred K stolen; owner self-update via
branch a carries 0x0b(h_c) ; a miner malleates the selector before mining):
  (1) reference adapter extracts [0x01] for the honest AND the malleated witness -> 0x0b effective ->
      forged credential CRED_ISSUER_CLOSED;
  (2) a clean-room adapter reading SPEC-02:153 literally ("every ECDSA signature" = every BIP-66-DER
      witness item) extracts [0x01, 0x81] for the malleated witness -> update not owner-authored -> 0x0b
      inert -> the forged credential is ADMITTED by the otherwise-unmodified reference verifier.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402  (reference adapter, read-only use)

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-11")
KA, KB1, KB2 = U.kp("n11-a"), U.kp("n11-b1"), U.kp("n11-b2")
POL = {"kind": "branch", "template": "either_of_2", "keys": {"a": KA["comp"], "b": {"m": 1, "pks": sorted([KB1["comp"], KB2["comp"]])}}}
SPK, WS = sl.compile_script_policy(POL)
SIG_A = U.ecdsa(sl.sha256(b"n11-any-digest"), KA["sk"]).hex()   # shape-only: extraction never verifies
DER_SEL = "300602010102010181"                                    # truthy, BIP-66-valid DER, trailing 0x81
assert sl.parse_bip66_der_sig(bytes.fromhex(DER_SEL)) is not None and sl.cast_to_bool(bytes.fromhex(DER_SEL))
WIT_HONEST = [SIG_A, "01", WS.hex()]
WIT_MALLEATED = [SIG_A, DER_SEL, WS.hex()]


def naive_literal_extract(wit):
    """'every ECDSA signature in the witness' = every item that parses as strict BIP-66 DER (+ sighash byte)."""
    out = []
    for it in wit:
        p = sl.parse_bip66_der_sig(bytes.fromhex(it)) if it else None
        if p is not None:
            out.append(p[2])
    return out


R.check("reference adapter: honest witness -> [0x01]", nca._extract_sighash_bytes(WIT_HONEST, prevout_spk_hex=SPK.hex()), [0x01])
R.check("reference adapter: malleated selector ignored -> [0x01]", nca._extract_sighash_bytes(WIT_MALLEATED, prevout_spk_hex=SPK.hex()), [0x01])
R.check("literal extractor: honest witness -> [0x01]", naive_literal_extract(WIT_HONEST), [0x01])
R.check("literal extractor: malleated selector counted -> [0x01, 0x81]", naive_literal_extract(WIT_MALLEATED), [0x01, 0x81])


def world(sighash_bytes, tag):
    iss = U.T1Issuer("n11-" + tag, POL)
    iss.add_update(
        "brk", 749300, {"link": {"cred": iss.role["xonly"]}}, sighash_bytes=sighash_bytes,
        opreturn_hex=U.opret_0x0b(iss.name, iss.reg, "cred", sv._normalize_policy(iss.role_pol), {"txid": iss.last_txid(), "vout": 0}, 749100),
    )
    iss.cred("forged", 749200)
    return iss, iss.chain()


ir, cr = world(nca._extract_sighash_bytes(WIT_MALLEATED, prevout_spk_hex=SPK.hex()), "ref")
il, cl = world(naive_literal_extract(WIT_MALLEATED), "lit")
R.check("reference ChainView: forged credential (anchored >= h_c) -> CRED_ISSUER_CLOSED", H.run(ir.cred_case("forged", cr)), ("REFUSE", "CRED_ISSUER_CLOSED"))
R.check("literal-adapter ChainView: same block -> 0x0b inert -> forged credential ADMITTED", H.run(il.cred_case("forged", cl)), ("ADMIT", None))
R.note("hardening: make the SPEC-02:208 template-position extraction rule normative for name-history prev_input.sighash_bytes, "
       "add minItems:1 to ChainViewPrevInput.sighash_bytes, and add adapter-level vectors with malleated selectors")
R.finish("CLASS II LOW CONFIRMED")
