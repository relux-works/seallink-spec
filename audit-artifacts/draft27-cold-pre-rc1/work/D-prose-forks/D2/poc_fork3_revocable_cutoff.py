"""D2 PoC (D27-FORK-3 / SBUG-017): revocable credential & notary act 0x0b cutoff is evaluated at h_anchor, not tip.

Text (SPEC-05:108, :128 step 6g, :149): `revocable` resolves issuer name / link.<role> / origin at resolve_height = tip,
while the 0x0b CredentialBreak cutoff h_c is ALWAYS evaluated at cutoff_height = h_anchor
(h_anchor >= h_c -> CRED_ISSUER_CLOSED; h_anchor < h_c survives), also for durable CRED_ISSUER_CLOSED role closures.
No pinned row exercises a revocable object with a 0x0b break, so this PoC derives the counterexamples from
pinned rows S2 d18-pos-revocable-credential-admit / d18-pos-revocable-notary-act-admit by adding an owner-authored
self-update carrying 0x0b(role, h_c) for the SAME (non-rotated) link.<role> key, included at 749600 <= tip.
Hypothesis tested: 'FORK-3 still open (reference diverges from the ratified text)'.
RESULT: REFUTED == reference matches the text on every probe (FORK-3 verified closed); CONFIRMED == a divergence.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_draft18_suite as b18  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

SP5 = "spec/SPEC-05-contracts-and-credentials.md"
d2lib.assert_text(SP5, 108, "is ALWAYS evaluated at `cutoff_height = h_anchor` (`h_anchor >= h_c` refuses `CRED_ISSUER_CLOSED`; `h_anchor < h_c` survives)")
d2lib.assert_text(SP5, 128, "strictly at **`cutoff_height = h_anchor` uniformly across ALL three lifecycles (`eternal`, `log_tracked`, AND `revocable`")
d2lib.assert_text(SP5, 149, "`0x0b` compromise check strictly at **`cutoff_height = h_anchor` uniformly across ALL three lifecycles")

GEN = b18.GENESIS_MAIN
iss_own = b18._kp("d18-rev-iss-own")
iss_cred = b18._kp("d18-rev-iss-cred")
iss_not = b18._kp("d18-rev-iss-not")
iss_reg = {"txid": b18._h32("d18-rev-iss-reg"), "vout": 0}
iss_pol = {"kind": "key", "pk": iss_own["comp"]}


def hist_with_break(role: str, comp_xonly: str, h_c: int) -> dict:
    base = sv.make_name_history("id/d18-rev-issuer", iss_reg, iss_pol, {"link": {"cred": iss_cred["xonly"], "notary": iss_not["xonly"]}}, first_height=748000, update_height=749000)
    prev_u = base["updates"][-1]
    brk = {
        "compromised_policy": {"m": 1, "pks": [comp_xonly]},
        "genesis": GEN,
        "h_c": h_c,
        "issuer": {"name": "id/d18-rev-issuer", "registration": iss_reg},
        "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
        "role": role,
        "type": "seallink-credential-break/1",
    }
    return sv.make_name_history(
        "id/d18-rev-issuer", iss_reg, iss_pol, {"link": {"cred": iss_cred["xonly"], "notary": iss_not["xonly"]}},
        first_height=748000, update_height=749000,
        extra_updates=[{
            "txid": b18._h32(f"d2-fork3-brk-{role}-{h_c}"),
            "confirmed_height": 749600,
            # same link.* keys: NO rotation, so the tip-resolved revocable policy still matches the signer
            "value": {"link": {"cred": iss_cred["xonly"], "notary": iss_not["xonly"]}},
            "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), 0x00, h_c=h_c).hex(),
        }],
    )


def probe(row_id: str, role: str, comp_xonly: str, h_anchor: int):
    base = d2lib.case(2, row_id)
    assert d2lib.pinned(base) == ("ADMIT", None) and d2lib.run(base) == ("ADMIT", None)
    tip = base["inputs"]["chain"]["tip_height"]
    out = []
    for h_c, want in ((h_anchor + 1, ("ADMIT", None)), (h_anchor, ("REFUSE", "CRED_ISSUER_CLOSED")), (h_anchor - 1, ("REFUSE", "CRED_ISSUER_CLOSED"))):
        c = copy.deepcopy(base)
        c["inputs"]["chain"]["names"]["id/d18-rev-issuer"] = hist_with_break(role, comp_xonly, h_c)
        rm.normalize_chain_fixture(c["inputs"]["chain"])
        got = d2lib.run(c)
        out.append((f"{row_id} live 0x0b h_c={h_c} (h_anchor={h_anchor}, tip={tip})", got, want))
    # durable journal CRED_ISSUER_CLOSED role closure (subject keyed per SPEC-05:118)
    pol_sha = sl.sha256(sl.jcs_encode({"m": 1, "pks": [comp_xonly]})).hex()
    for cut, want in ((h_anchor + 1, ("ADMIT", None)), (h_anchor, ("REFUSE", "CRED_ISSUER_CLOSED"))):
        c = copy.deepcopy(base)
        subj = {"cutoff_height": cut, "name": "id/d18-rev-issuer", "policy_sha256": pol_sha, "registration": iss_reg, "role": role, "subject_kind": "role"}
        c["inputs"].setdefault("journal", {"journal_id": b18._h32("d2-fork3-j")})
        c["inputs"]["journal"] = dict(c["inputs"]["journal"])
        c["inputs"]["journal"]["closures"] = {"role-closure": {"cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": tip, "subject": subj}}
        got = d2lib.run(c)
        out.append((f"{row_id} durable closure cutoff={cut}", got, want))
    return out


rows = []
rows += probe("d18-pos-revocable-credential-admit", "cred", iss_cred["xonly"], 749501)
rows += probe("d18-pos-revocable-notary-act-admit", "notary", iss_not["xonly"], 749503)
bad = []
for label, got, want in rows:
    flag = "ok " if got == want else "DIV"
    print(f"[{flag}] {label}: reference={got} text={want}")
    if got != want:
        bad.append(label)
d2lib.verdict(bool(bad), f"divergences: {bad}" if bad else "no divergence: FORK-3 text == reference on all 10 revocable cutoff probes (verified clean)")
