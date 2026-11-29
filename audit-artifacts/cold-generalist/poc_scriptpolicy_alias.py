#!/usr/bin/env python3
"""PoC F-08: two distinct canonical `ScriptPolicy` objects compile to the same scriptPubKey.

SPEC-02 §3.1 (SL-LDGR-004): "Because every supported ScriptPolicy template enforces a unique canonical
input representation (a < b, sorted pks[], no 1-of-1 object form), canonical JCS equality is unambiguous
and unique per policy." The table in the same section compiles single-key `either_of_2(a, b)` to
`OP_1 <a> <b> OP_2 OP_CHECKMULTISIG` and `both_of_2(a, b)` to `OP_2 <a> <b> OP_2 OP_CHECKMULTISIG`, which are
byte-identical to `multisig` 1-of-2 / 2-of-2 over the same keys.

Effects shown:
  * on-chain matching (compiled script) and off-chain equality (JCS, `_name_pin_equal`) disagree: one live
    name output satisfies two NamePins that the verifier treats as different identities;
  * SPEC-05 §2.3 item 2 derives the human-facing termination type from `kind`/`template`, so the SAME seal
    UTXO is rendered `issuer_only` or `either_party` / `both_together` depending on spelling;
  * SPEC-05 §2.1 "pairwise-distinct party identities" (keyed on canonical owner_policy JCS,
    `_party_identity_key`) accepts the same on-chain actor twice.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    a, b = sorted([rm._kp("alias-a")["comp"], rm._kp("alias-b")["comp"]])
    pairs = [
        ("1-of-2", {"kind": "multisig", "m": 1, "pks": [a, b]}, {"kind": "branch", "template": "either_of_2", "keys": {"a": a, "b": b}}),
        ("2-of-2", {"kind": "multisig", "m": 2, "pks": [a, b]}, {"kind": "branch", "template": "both_of_2", "keys": {"a": a, "b": b}}),
    ]
    term = {"multisig": "issuer_only", "either_of_2": "either_party", "both_of_2": "both_together"}
    ok = True
    reg = {"txid": rm._h32("alias-reg"), "vout": 0}
    for label, p_ms, p_br in pairs:
        spk_ms, ws_ms = sl.compile_script_policy(p_ms)
        spk_br, ws_br = sl.compile_script_policy(p_br)
        same_spk = spk_ms == spk_br
        same_jcs = sl.jcs_encode(p_ms) == sl.jcs_encode(p_br)
        pin_ms = {"name": "id/alias", "registration": reg, "owner_policy": p_ms}
        pin_br = {"name": "id/alias", "registration": reg, "owner_policy": p_br}
        pin_eq = sv._name_pin_equal(pin_ms, pin_br)
        # one on-chain name output owned by that script: both pins resolve
        chain = sv.ChainView({"network": "main", "genesis": rm.GENESIS_MAIN, "tip_height": 750000, "tip_hash": "00" * 32, "now": 1795220010,
                              "names": {"id/alias": sv.make_name_history("id/alias", reg, p_ms, {}, first_height=748000, update_height=749000)}})
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN)
        r_ms = v.resolve_name("id/alias", chain, expected_owner_policy=p_ms, expected_registration=reg)[1]
        r_br = v.resolve_name("id/alias", chain, expected_owner_policy=p_br, expected_registration=reg)[1]
        k_ms = sv.Tier1Verifier._party_identity_key({"name_pin": pin_ms})
        k_br = sv.Tier1Verifier._party_identity_key({"name_pin": pin_br})
        print(f"[{label}] scriptPubKey equal: {same_spk} ({spk_ms.hex()})")
        print(f"[{label}] witnessScript equal: {ws_ms == ws_br} | canonical JCS equal: {same_jcs} | _name_pin_equal: {pin_eq}")
        print(f"[{label}] resolve_name with multisig pin -> {r_ms}; with branch pin -> {r_br}")
        print(f"[{label}] termination type by spelling: {term['multisig']} vs {term[p_br['template']]}; distinct party keys: {k_ms != k_br}")
        ok = ok and same_spk and not same_jcs and not pin_eq and r_ms is None and r_br is None and k_ms != k_br
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
