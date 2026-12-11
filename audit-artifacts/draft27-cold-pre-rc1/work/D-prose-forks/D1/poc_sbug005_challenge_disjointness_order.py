"""D1 PoC (SBUG-005): position of SL-IDEN-003 disjointness on named `auth-challenge`.

Text (SPEC-03:186 Step (9), :189 Step (11), draft.27): on auth-upgrade disjointness runs in Step (9) before presence;
"on auth-challenge ... SL-IDEN-003 disjointness runs alongside entry.seal in Step (11) after Step (10)" [(10) = universal
origin/ward gate]; Step (11) lists "check durable SEAL_SPENT closure and evaluate entry.seal ... ; and on auth-challenge,
enforce SL-IDEN-003 BIP-340 disjointness -> NAME_VALUE_INVALID".
vectors/RUNNERS.md:180 (verify_auth_challenge / verify_auth_upgrade fixed order, unchanged in draft.27): "(9) ... depth-16
AuthEntryProof key/alg/rp_id (AUTH_KEY_UNPINNED, SL-IDEN-003 -> NAME_VALUE_INVALID) -> entry.presence -> (10) gate ->
(11) post-auth entry.seal" -- i.e. disjointness in (9) for BOTH entrypoints.

Start: S1 `d13-c2-auth-salted-bip340-audience-admit` (named bip340 challenge, ADMIT).
 V1: issuer value gains link.cred == the enrolled auth key            -> NAME_VALUE_INVALID (sanity)
 V2: V1 + link.origin (origin-bound name, no origin_bundle)           -> gate code vs NAME_VALUE_INVALID
 V3: V1 + the auth entry's seal output marked absent_from_utxo (spent) -> NAME_VALUE_INVALID vs SEAL_SPENT
CONFIRMED iff V2 yields the gate refusal (code + SPEC-03 order) although RUNNERS.md:180 puts NAME_VALUE_INVALID first,
and V3 yields NAME_VALUE_INVALID although Step (11) text does not order disjointness vs SEAL_SPENT ("alongside").
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, base = pc.case("S1", "d13-c2-auth-salted-bip340-audience-admit")
auth_pk = base["inputs"]["challenge"]["payload"]["auth_pubkey"]
name = base["inputs"]["challenge"]["payload"]["name"]


def with_value(c, mut):
    c = copy.deepcopy(c)
    pc.set_name_value(c["inputs"]["chain"], name, -1, mut)
    return c


def add_cred(v):
    v["link"]["cred"] = auth_pk
    return v


def add_cred_origin(v):
    v["link"]["cred"] = auth_pk
    v["link"]["origin"] = "ab" * 32
    return v


v1 = with_value(base, add_cred)
v2 = with_value(base, add_cred_origin)
v2_only_origin = with_value(base, lambda v: (v["link"].__setitem__("origin", "ab" * 32), v)[1])
v3 = copy.deepcopy(v1)
seal = v3["inputs"]["auth_proof"]["entry"]["seal"]
v3["inputs"]["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["absent_from_utxo"] = True
v3_seal_only = copy.deepcopy(base)
v3_seal_only["inputs"]["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["absent_from_utxo"] = True
r = {k: pc.run(x) for k, x in (("base", base), ("v1", v1), ("v2", v2), ("v2o", v2_only_origin), ("v3", v3), ("v3s", v3_seal_only))}
print(f"S1:{idx} base                                   : {r['base']}")
print(f"V1 link.cred == auth key                         : {r['v1']}")
print(f"   control: link.origin only                     : {r['v2o']}")
print(f"V2 link.cred == auth key + link.origin           : {r['v2']}")
print(f"   control: entry seal spent only                : {r['v3s']}")
print(f"V3 link.cred == auth key + entry seal spent      : {r['v3']}")
rl = open(os.path.join(pc.WT, "vectors/RUNNERS.md"), encoding="utf-8").read().split("\n")[179]
i_dj, i_gate = rl.find("`SL-IDEN-003` -> `NAME_VALUE_INVALID`"), rl.find("`(10)` universal origin/ward gate")
print(f"RUNNERS.md:180 puts SL-IDEN-003 (@{i_dj}) before (10) gate (@{i_gate}) for both entrypoints: {0 <= i_dj < i_gate}")
pc.verdict(
    r["v1"] == ("REFUSE", "NAME_VALUE_INVALID") and r["v2o"][0] == "REFUSE" and r["v2"] == r["v2o"]
    and r["v3s"] == ("REFUSE", "SEAL_SPENT") and r["v3"] == ("REFUSE", "NAME_VALUE_INVALID") and 0 <= i_dj < i_gate,
    "auth-challenge: code (= SPEC-03 SBUG-005) runs gate before disjointness, RUNNERS.md:180 the reverse; "
    "disjointness-vs-SEAL_SPENT order inside Step (11) is unspecified ('alongside'), code picks NAME_VALUE_INVALID",
)
