#!/usr/bin/env python3
"""N-01 — Tier-2 SegWitNameUpdateProof: witness-to-owner_policy binding (Class II).

Claim under test (HYPOTHESES.md N-01): PROFILE-artifact-v1 §3 step 7 only says "Every ECDSA
signature in the name input witness MUST be canonical BIP-66 DER and verify over its exact
BIP-143 sighash" -- it never says against WHICH key, HOW MANY signatures, in WHAT order, that
the dummy is empty, or that witness[-1] / the P2WPKH pubkey must hash to the spent program.

This PoC builds fully consensus-shaped regtest Tier-2 pages (real regtest PoW headers from the
pinned regtest genesis, coinbase with BIP-141 witness commitment, txid + wtxid Merkle branches,
self-funded OP_NAME_FIRSTUPDATE, then a forged owner self-update writing attacker link.* keys)
whose ONLY defect is the name-input witness:

  multisig 2-of-3 {A,B,C} victim
    (a)  ["", ws]                      zero signatures                  (attacker holds 0 keys)
    (b)  ["", sigA, sigA', ws]         two sigs by the SAME key A       (insider holds 1 key)
    (c)  ["", sig_hi, sig_lo, ws]      signatures out of key order
    (d)  ["", sig_att, ws_att]         substituted witnessScript (attacker 1-of-1), 0 victim keys
    (d0) ["", ws_att]                  substituted witnessScript, zero signatures
  key (P2WPKH) victim V
    (e)  [sig_att, pk_att]             attacker pk not hashing to the program (sig over victim scriptCode)
    (a') ["", pk_V]                    empty signature slot

Assertions:
  (1) positive controls: the same pages with an honest witness ADMIT with writer_verified=true;
  (2) the UNMODIFIED reference refuses every forged variant TICKET_PROOF_INVALID;
  (3) a spec-literal model -- the reference's own verify_segwit_name_update_proof with ONLY its
      two step-7 witness predicates replaced by the literal step-7 text (R1: keys + scriptCode from
      cur_owner_policy; R2: key(s) taken from the witness) -- ADMITs the forged pages end-to-end with
      writer_verified=true and the attacker's link.* keys as the tip value.
Exit 0 iff (1)-(3) hold  =>  CLASS II.
"""
from __future__ import annotations

import inspect
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("N-01")

NAME_MS, NAME_K = "id/n01-victim-ms", "id/n01-victim-key"
A, B, C, V, ATT = U.kp("n01-A"), U.kp("n01-B"), U.kp("n01-C"), U.kp("n01-V"), U.kp("n01-attacker")
ATT2 = U.kp("n01-attacker-2")  # SL-IDEN-003: distinct key per role
POL_MS = U.pol_ms(2, [A, B, C])
POL_K = U.pol_key(V)
EVIL_VALUE = sl.jcs_encode({"link": {"cred": ATT["xonly"], "grant": ATT2["xonly"]}})
WS_ATT = U.wscript(U.pol_ms(1, [ATT]))


def build_page(pol, fu_sks, nm, witness_fn):
    fu = U.make_firstupdate(nm, nm, pol, fu_sks, b"{}")
    ch = U.Chain()
    ch.add_block([fu])
    up = U.make_update(fu, nm, pol, EVIL_VALUE, witness_fn=witness_fn)
    ch.add_block([up])
    pg = U.page(nm, {"txid": fu.txid, "vout": 0}, ch.header_entries(0, ch.tip), [ch.proofs[fu.txid], ch.proofs[up.txid]])
    return U.t2_case(pg, pol, require_writer=True, expected_registration={"txid": fu.txid, "vout": 0})


def _sh(unsigned, value, sc):
    return U.sighash(unsigned, 0, sc, value)


ms_sc = U.script_code(POL_MS)
lo_k, hi_k = sorted([A, C], key=lambda k: k["comp"])  # A and C in witnessScript key order

MS_VARIANTS = {
    "control-honest-2of3": lambda u, v: U.honest_witness(POL_MS, [A["sk"], C["sk"]], u, v),
    "(a) zero-sigs": lambda u, v: [b"", U.wscript(POL_MS)],
    "(b) dup-sig-same-key-A": lambda u, v: [b"", U.ecdsa(_sh(u, v, ms_sc), A["sk"]), U.ecdsa(_sh(u, v, ms_sc), A["sk"], nonce_tag=b"2"), U.wscript(POL_MS)],
    "(c) out-of-order-sigs": lambda u, v: [b"", U.ecdsa(_sh(u, v, ms_sc), hi_k["sk"]), U.ecdsa(_sh(u, v, ms_sc), lo_k["sk"]), U.wscript(POL_MS)],
    "(d) substituted-witnessScript": lambda u, v: [b"", U.ecdsa(_sh(u, v, ms_sc), ATT["sk"]), WS_ATT],
    "(d0) substituted-ws-zero-sigs": lambda u, v: [b"", WS_ATT],
}
k_sc = U.script_code(POL_K)
K_VARIANTS = {
    "control-honest-p2wpkh": lambda u, v: U.honest_witness(POL_K, [V["sk"]], u, v),
    "(e) p2wpkh-foreign-pk": lambda u, v: [U.ecdsa(_sh(u, v, k_sc), ATT["sk"]), bytes.fromhex(ATT["comp"])],
    "(a') p2wpkh-empty-sig": lambda u, v: [b"", bytes.fromhex(V["comp"])],
}

# ---------------------------------------------------------------------------------------------
# Spec-literal model: the reference function with ONLY the two step-7 witness predicates swapped.
# ---------------------------------------------------------------------------------------------
_SRC = inspect.getsource(sl.verify_segwit_name_update_proof)
_I1 = _SRC.index("    def _verify_p2wpkh_witness")
_I2 = _SRC.index('    if parsed_new["op"] == "NAME_FIRSTUPDATE" and prev_parsed["trailing_script_pubkey"] != exp_spk.hex():')

_LITERAL_TMPL = '''    def _lit_every_sig_verifies(w_items, sc, keys):
        # PROFILE-artifact-v1 §3 step 7, literally: "Every ECDSA signature in the name input witness MUST be
        # canonical BIP-66 DER and verify over its exact BIP-143 sighash" (scriptCode per step 6).
        all_01 = True
        for it in w_items:
            if parse_bip66_der_sig(it) is None:
                continue  # not an ECDSA signature
            sh = compute_bip143_sighash(tx, name_in_idx, sc, prev_out["value_sat"], it[-1])
            if not any(secp256k1_ecdsa_verify_bip66(sh, k, it)[0] for k in keys):
                return False, False
            all_01 = all_01 and it[-1] == 0x01
        return True, all_01

    def _verify_p2wpkh_witness(pk_hex_exp, w_items):
        sc = b"\\x76\\xa9\\x14" + hash160(bytes.fromhex(pk_hex_exp)) + b"\\x88\\xac"  # step 6: from cur_owner_policy
        keys = [pk_hex_exp]
        if __READING__ == "R2" and w_items and is_valid_compressed_pubkey(w_items[-1].hex()):
            keys = [w_items[-1].hex()]  # R2: verify against the pubkey the witness carries
        return _lit_every_sig_verifies(w_items, sc, keys)

    def _verify_p2wsh_multisig_witness(ms_pol, ws_bytes, w_items):
        keys = list(ms_pol["pks"])
        if __READING__ == "R2" and w_items:
            wpol = parse_p2wsh_multisig_script(w_items[-1])
            if wpol is not None:
                keys = list(wpol["pks"])  # R2: verify against the keys of the script the witness carries
        return _lit_every_sig_verifies(w_items, ws_bytes, keys)

'''


def literal_fn(reading: str):
    src = _SRC[:_I1] + _LITERAL_TMPL.replace("__READING__", repr(reading)) + _SRC[_I2:]
    ns = dict(vars(sl))
    exec(compile(src, f"<spec-literal-step7-{reading}>", "exec"), ns)
    return ns["verify_segwit_name_update_proof"]


def run_with(fn, case):
    orig = sl.verify_segwit_name_update_proof
    sl.verify_segwit_name_update_proof = fn
    try:
        verdict = U.run(case)
        det = U.t2_details(case)
    finally:
        sl.verify_segwit_name_update_proof = orig
    return verdict, det


LIT = {"R1": literal_fn("R1"), "R2": literal_fn("R2")}
# A forged variant must be admitted by at least this reading of the literal model:
WANT_LITERAL = {
    "(a) zero-sigs": "R1",
    "(b) dup-sig-same-key-A": "R1",
    "(c) out-of-order-sigs": "R1",
    "(d) substituted-witnessScript": "R2",
    "(d0) substituted-ws-zero-sigs": "R1",
    "(e) p2wpkh-foreign-pk": "R2",
    "(a') p2wpkh-empty-sig": "R1",
}

literal_admits = 0
for pol, sks, nm, variants in ((POL_MS, [A["sk"], B["sk"]], NAME_MS, MS_VARIANTS), (POL_K, [V["sk"]], NAME_K, K_VARIANTS)):
    for label, wfn in variants.items():
        case = build_page(pol, sks, nm, wfn)
        ref = U.run(case)
        if label.startswith("control"):
            det = U.t2_details(case)
            R.check(f"{label}: reference ADMITs honest page", ref, ("ADMIT", None))
            R.check(f"{label}: writer_verified", det.details.get("writer_verified"), True)
            continue
        R.check(f"{label}: UNMODIFIED reference refuses", ref, ("REFUSE", "TICKET_PROOF_INVALID"))
        rd = WANT_LITERAL[label]
        (lv, ldet) = run_with(LIT[rd], case)
        lit_ok = lv == ("ADMIT", None) and ldet.details.get("writer_verified") is True
        R.check(f"{label}: spec-literal step-7 model [{rd}] ADMITs with writer_verified=true", lit_ok, True)
        if lit_ok:
            literal_admits += 1
            tip_val = ldet.details["verified_updates"][-1]["value"]
            R.check(f"{label}: literal model tip value carries attacker link.*", ATT["xonly"] in tip_val, True)

# Sanity: the literal model still refuses an obviously bad signature (it is not a 'verify nothing' strawman).
bad = build_page(POL_MS, [A["sk"], B["sk"]], NAME_MS, lambda u, v: [b"", U.ecdsa(_sh(u, v, ms_sc), ATT["sk"]), U.wscript(POL_MS)])
R.check("literal model [R1] still refuses a sig by a non-policy key", run_with(LIT["R1"], bad)[0], ("REFUSE", "TICKET_PROOF_INVALID"))
R.note(f"forged variants admitted by the spec-literal model: {literal_admits}/{len(WANT_LITERAL)}; reference: 0/{len(WANT_LITERAL)}")
R.note("reference defence: tools/seallink_ref.py:4971-4980 (P2WPKH pk == policy pk), :4982-5006 (len == m+2, dummy == b'', "
       "witness[-1] == compiled ws, in-order unique key consumption), applied at :5057-5071")
R.finish("CLASS II HIGH CONFIRMED")
