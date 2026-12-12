"""S4-H01 -- 0x0b(role) cutoff "at or before introduction" (SPEC-05:239) vs strict break-inclusion guard.

ID(s):     S4-H01 (fraud-authorship cutoff boundary; Phase-1 hypothesis "a third party can turn the issuer's
           own 0x0b(role) compromise break into a permanent LOG_COMPROMISED on an honest log").
Class:     II  (normative prose vs normative vectors + reference; the reference and the vectors defend).
Severity:  BLOCKER by the audit rubric ("hard SL-ARCH-010 normative contradiction"): no reading of the
           draft.28 sentence is consistent with both d25-d03 boundary vectors, and the prose outcome is a
           false LOG_COMPROMISED conviction of an honest log.  NOT exploitable against the reference, whose
           strict guard and vectors are safe; the fix is a one-sentence prose restoration.  (Introduced by
           draft.28 Wave 4, commit e13331a, which replaced the draft.27 "strictly BEFORE introduction ...
           same-block ... MUST NEVER convict an honest log" back-date guard.)

Claim.  Draft.28 rewrote the Mode 2c/3/4 authorship rule.  SPEC-05:239 now says: "A confirmed 0x0b(role)
cutoff at or before introduction invalidates the affected signing policy ... Without inclusion, use the
confirmed target height".  Draft.27 said the opposite at the boundary ("counts ... ONLY if the 0x0b
transaction itself was confirmed strictly BEFORE introduction ... A same-block ... break MUST NEVER
convict an honest log").  The reference (tools/seallink_verifier.py:5118-5122, strict `inc_h >=
intro -> skip`) and the normative vectors still implement the draft.27 strict guard.  Vector
`d25-d03-0x0b-same-block-at-h-intro-refuse` has a 0x0b(notary) break confirmed in the SAME block as the
checkpoint that introduces rec_b (and h_c = 749993 <= h_intro = 749998): under SPEC-05:239 the policy is
"invalidated" (both under the "confirmation height" and under the "cutoff = h_c" reading), every policy
segment fails with CRED_ISSUER_CLOSED (a conclusive code, SPEC-05:240), and Mode 3(3d) must convict
(ADMIT + LOG_COMPROMISED).  The vector and the reference instead require REFUSE CHAIN_FRAME_INVALID with
zero closures.  Under the "cutoff = h_c" reading the prose additionally contradicts
`d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse` (break confirmed after h_b, back-dated
h_c <= h_intro), which is exactly the S4-H01 attack (anyone convicts an honest log after the issuer's
routine, back-dated compromise response).  A clean-room implementer following the draft.28 text
therefore either fails the conformance vectors or permanently closes honest logs (100% of items).

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:239 (cutoff "at or before introduction"),
               :240 (CRED_ISSUER_CLOSED conclusive), :116 (break never kills the spine, items survive
               below h_c), :250 (LOG_COMPROMISED blocks 100%); spec/SPEC-00-architecture.md:113-114
               (SL-ARCH-010: prose/vector disagreement = defective release).
Code anchors:  tools/seallink_verifier.py:5118-5122 (_policy_compromised_cutoff strict inclusion guard; its own
               comment at :5120 reads "Strict inc_h < h_intro prevents same-block 0x0b false conviction!"),
               :14767-14829 (_check_log_authorship; intro height / exact_intro_height at :14818-14823),
               :15577-15583 (Mode 3 included-slot sig-window call).
Minimal fix:   Restore the draft.27 wording in SPEC-05:239, e.g. "A 0x0b(role) break counts only if its
               transaction was confirmed strictly before the introduction height (inclusion_height <
               h_intro; without inclusion, < each candidate segment height in [h_a, h_b]); a same-block
               or later break never convicts", and state explicitly that h_c itself is not compared.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-H01"
SAME = "d25-d03-0x0b-same-block-at-h-intro-refuse"
PRIOR = "d25-d03-0x0b-prior-block-at-h-intro-minus1-admit"
BACKDATED = "d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse"


def load_cases():
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    by_id = {c["id"]: c for c in doc["cases"]}
    return {k: copy.deepcopy(by_id[k]) for k in (SAME, PRIOR, BACKDATED)}


def break_facts(case):
    """Return (break inclusion height, h_c, h_intro) read from the fixture with public decoders only."""
    inp = case["inputs"]
    fraud = inp["fraud"]
    chain = inp["chain"]
    issuer = fraud["cp_b"]["payload"]["issuer"]
    breaks = []
    for upd in chain["names"][issuer["name"]]["updates"]:
        tx = chain["txs"].get(upd["txid"], {})
        for out in (tx.get("outputs") or {}).values():
            spk = out.get("script_pubkey_hex", "")
            if spk.startswith("6a"):
                dec = sl.decode_opreturn(bytes.fromhex(spk))
                if isinstance(dec, dict) and dec.get("action") == "0x0b":
                    breaks.append((upd["confirmed_height"], dec["h_c"]))
    assert len(breaks) == 1, breaks
    inc_txid = fraud["rec_b_inclusion"]["checkpoint_txid"]
    h_intro = chain["txs"][inc_txid]["confirmed_height"]
    return breaks[0][0], breaks[0][1], h_intro


def prose_convicts(inc_h, h_c, h_intro):
    """SPEC-05:239 literal: a confirmed cutoff 'at or before introduction' invalidates the policy.
    Reading A: the break's confirmation height; reading B: the cutoff value h_c."""
    return {"A(confirmation<=intro)": inc_h <= h_intro, "B(h_c<=intro)": h_c <= h_intro}


def main() -> int:
    spec_lines = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    l239 = spec_lines[238]
    assert "A confirmed `0x0b(role)` cutoff at or before introduction invalidates the affected signing policy" in l239
    assert "Without inclusion, use the confirmed target height" in l239
    assert "`CRED_ISSUER_CLOSED`" in spec_lines[239] and "Only conclusive failures" in spec_lines[239]
    print("SPEC-05:239 says: 'A confirmed 0x0b(role) cutoff at or before introduction invalidates the affected signing policy'")

    cases = load_cases()
    ok = True
    results = {}
    for cid, case in cases.items():
        fraud = case["inputs"]["fraud"]
        # Every fraud object is strictly schema-valid (Draft 2020-12, hash-pinned jsonschema).
        assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud, require_jsonschema=True) is None
        inc_h, h_c, h_intro = break_facts(case)
        prose = prose_convicts(inc_h, h_c, h_intro)
        got = bss.execute_security_case(case)
        results[cid] = (inc_h, h_c, h_intro, prose, got, (case["expected_verdict"], case.get("expected_refusal")))
        print(f"\n[{cid}]\n  0x0b break confirmed at {inc_h}, h_c={h_c}, rec_b introduced at {h_intro}")
        print(f"  SPEC-05:239 literal => policy invalidated / log convicted? {prose}")
        print(f"  vector expects {results[cid][5]}; reference returns {got}")

    # (a) Positive defect assertion: same-block break. Prose (both readings) => conviction (ADMIT);
    #     vector + reference => non-convicting REFUSE CHAIN_FRAME_INVALID with zero closures.
    inc_h, h_c, h_intro, prose, got, exp = results[SAME]
    same_block = inc_h == h_intro and h_c <= h_intro
    defect = same_block and all(prose.values()) and got == ("REFUSE", "CHAIN_FRAME_INVALID") and exp == got
    print(f"\n(a) same-block boundary: prose convicts={all(prose.values())}, reference/vector refuse={got == exp == ('REFUSE', 'CHAIN_FRAME_INVALID')}")
    ok &= defect

    # (a') h_c reading: a post-h_b back-dated break (the S4-H01 attack) is convicting under reading B only.
    inc_h, h_c, h_intro, prose, got, exp = results[BACKDATED]
    backdated = inc_h > h_intro and h_c <= h_intro and prose["B(h_c<=intro)"] and not prose["A(confirmation<=intro)"]
    print(f"(a') back-dated break after h_b: reading B convicts={prose['B(h_c<=intro)']}, reference/vector refuse={got == exp == ('REFUSE', 'CHAIN_FRAME_INVALID')}")
    ok &= backdated and got == exp == ("REFUSE", "CHAIN_FRAME_INVALID")

    # (b) Paired control: identical proof, break confirmed ONE block earlier (strictly before introduction).
    #     Same h_c, same commitment: the reference convicts (ADMIT) exactly as the vector requires.
    inc_h, h_c, h_intro, prose, got, exp = results[PRIOR]
    s_inc, s_hc, s_intro = results[SAME][:3]
    control = inc_h == h_intro - 1 and h_c == s_hc and h_intro == s_intro and got == ("ADMIT", None) == exp
    print(f"(b) control (break at h_intro-1, same h_c): reference convicts={got == ('ADMIT', None)}")
    ok &= control

    # Closure check on the control: the conviction really persists LOG_COMPROMISED in a strict-schema verifier.
    case = copy.deepcopy(load_cases()[PRIOR])
    inp = case["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], operator_min_depth=1,
                         enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", inp["chain"]["genesis"]))
    r = v.verify_log_fraud(inp["fraud"], sv.ChainView(inp["chain"]), journal=j)
    lid = inp["fraud"]["log_id"]
    closed = j.lookup_closure({"log_id": lid, "role": inp["fraud"]["role"], "subject_kind": "log"}) is not None
    print(f"    control persisted LOG_COMPROMISED closure: {r.verdict == 'ADMIT' and closed}")
    ok &= r.verdict == "ADMIT" and closed

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
