"""D1 check (SBUG-003): SL-LDGR-007 classification when updates[i] is `unknown_unspent_spk` + previous-owner-authorized
transfers (SPEC-02:153 and :156, draft.27).

Text: for u_i unknown_unspent_spk -> prior unsupported_script: owner_authored=false, custody_broken=true; known
prev_spk != u_spk: owner_authored=false, custody_broken=(not prev_owner_sighash_all); NAME_HISTORY_UNAVAILABLE ONLY when
prev_u is unknown_unspent_spk, u_spk == prev_spk, or prev_input witness authorization is unavailable.
Hypothesis tested (divergence): _classify_name_update_authorship deviates on any of these 6 synthetic cases.
RESULT: REFUTED (= no finding) iff all 6 cases match.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

sl = pc.sv.sl
v = pc.sv.Tier1Verifier(pinned_network="main", enforce_schemas=False, require_jsonschema=False)
PK1 = "02" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
PK2 = "02" + "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
P1 = {"kind": "key", "pk": PK1}
P2 = {"kind": "key", "pk": PK2}
SPK2 = sl.compile_script_policy(P2)[0].hex()
SPK1 = sl.compile_script_policy(P1)[0].hex()
U_UNK = {"kind": "unknown_unspent_spk", "spk_hex": SPK2}
U_UNK_SAME = {"kind": "unknown_unspent_spk", "spk_hex": SPK1}


def upd(txid, pol, prev=None, wit=None, sh=(1,)):
    u = {"op": "NAME_UPDATE" if prev else "NAME_FIRSTUPDATE", "txid": txid, "vout": 0, "owner_policy": pol,
         "confirmed_height": 100 if prev is None else 101}
    if prev is None:
        u["firstupdate_self_funded"] = True
    else:
        u["prev_input"] = {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": wit, "sighash_bytes": list(sh)}
    return u


def cls(prev_pol, u_pol, wit, sh=(1,)):
    u0 = upd("aa" * 32, prev_pol)
    u1 = upd("bb" * 32, u_pol, prev=u0, wit=wit, sh=sh)
    r = v._classify_name_update_authorship([u0, u1], 1)
    return (r["status"], r["owner_authored"], r["custody_broken"])


cases = [
    ("prior unsupported_script -> ok, !owner, broken", cls({"kind": "unsupported_script", "spk_hex": "76a914" + "11" * 20 + "88ac"}, U_UNK, P1), ("ok", False, True)),
    ("known prev != u, prev SIGHASH_ALL -> ok, !owner, continuous", cls(P1, U_UNK, P1, (1,)), ("ok", False, False)),
    ("known prev != u, prev non-SIGHASH_ALL -> ok, !owner, broken", cls(P1, U_UNK, P1, (0x81,)), ("ok", False, True)),
    ("prev unknown_unspent_spk -> unavailable", cls({"kind": "unknown_unspent_spk", "spk_hex": SPK1}, U_UNK, P1), ("unavailable", False, False)),
    ("u_spk == prev_spk -> unavailable", cls(P1, U_UNK_SAME, P1), ("unavailable", False, False)),
    ("witness authorization unavailable -> unavailable", cls(P1, U_UNK, {"kind": "unknown_unspent_spk", "spk_hex": SPK1}), ("unavailable", False, False)),
]
ok = True
for name, got, exp in cases:
    print(f"{name:66s}: code={got} text={exp}")
    ok &= got == exp
pc.verdict(not ok, "divergence hypothesis; all 6 SPEC-02:153 unknown_unspent_spk cases match the code")
