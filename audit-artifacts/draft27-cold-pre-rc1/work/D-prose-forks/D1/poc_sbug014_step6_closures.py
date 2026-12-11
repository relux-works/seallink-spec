"""D1 PoC (SBUG-014 / SPEC-06 Step 6): which durable closures are Step-6 refusals in verify_invocation?

Text:
  * SPEC-06:147 (Step 6 intro, unchanged): "Check local closure journal for every grant ID, contract ID, framework ID,
    credential ID, origin ID, guardian slot, issuer role, seal ... in strict order".
  * SPEC-06:151 (6d, draft.27): "Closed contract, framework, or revocable seal (SEAL_SPENT; persisted origin
    SUBJECT_ENDED and guardian_slot GUARDIAN_INACTIVE closures are evaluated inside Step 7b ...)".
  * vectors/RUNNERS.md:179 (unchanged): "-> `6` Closures (GRANT_CLOSED -> ROW_STOPPED -> CRED_ISSUER_CLOSED ->
    NAME_ROLE_CHANGED -> SEAL_SPENT/SUBJECT_ENDED) -> `7` Issuer/origin/ward -> `8` Contract/framework".
Two conditions at once (Step-6-closure + Step-7a NAME_NOT_FOUND by dropping the issuer's lineage from chain.names):
  (a) S3 `d8-1b-state4-emancipated-subject-e2e-grant-admit` + durable origin SUBJECT_ENDED closure
      -> SPEC-06:151: NAME_NOT_FOUND (7a before 7b);  RUNNERS.md:179 + SPEC-06:147: SUBJECT_ENDED (Step 6)
  (b) S3 `d7-bnd-framework-exact-window-and-unix-admit` + durable framework closure (cause SEAL_SPENT)
      -> SPEC-06:151 6d + RUNNERS.md:179: SEAL_SPENT (Step 6);  code checks framework closures in Step 8
CONFIRMED iff the code returns NAME_NOT_FOUND in both (a) and (b): (a) contradicts RUNNERS.md:179/SPEC-06:147,
(b) contradicts SPEC-06:151 itself (the line edited by D27-FIX-05) and RUNNERS.md:179.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402
import seallink_ref as ref  # noqa: E402


def closure(c, key, sid, kind, cause):
    c["inputs"]["journal"].setdefault("closures", {})[key] = {
        "cause": cause, "observed_at": c["inputs"]["chain"]["now"], "observed_height": c["inputs"]["chain"]["tip_height"],
        "spend_txid": "00" * 32, "subject": {"subject_id": sid, "subject_kind": kind}}


ia, a = pc.case("S3", "d8-1b-state4-emancipated-subject-e2e-grant-admit")
oid = ref.object_id(a["inputs"]["bundle"]["origin_bundle"]["origin"]["payload"])
iss_a = a["inputs"]["bundle"]["grants"][0]["payload"]["issuer"]["name"]
a1 = copy.deepcopy(a)
closure(a1, "origin:" + oid, oid, "origin", "SUBJECT_ENDED")
a2 = copy.deepcopy(a1)
a2["inputs"]["chain"]["names"].pop(iss_a)

ib, b = pc.case("S3", "d7-bnd-framework-exact-window-and-unix-admit")
_ct = b["inputs"]["bundle"]["contract"]
fid = (_ct.get("payload") or _ct)["framework_id"]
iss_b = b["inputs"]["bundle"]["grants"][0]["payload"]["issuer"]["name"]
b1 = copy.deepcopy(b)
closure(b1, "contract:" + fid, fid, "contract", "SEAL_SPENT")
b2 = copy.deepcopy(b1)
b2["inputs"]["chain"]["names"].pop(iss_b)

r = {k: pc.run(x) for k, x in (("a", a), ("a1", a1), ("a2", a2), ("b", b), ("b1", b1), ("b2", b2))}
print(f"(a) S3:{ia} base={r['a']} | +origin SUBJECT_ENDED closure={r['a1']} | +closure +issuer lineage missing={r['a2']}")
print(f"(b) S3:{ib} base={r['b']} | +framework closure={r['b1']} | +closure +issuer lineage missing={r['b2']}")
t151 = pc.text_has("spec/SPEC-06-grants-and-delegation.md", "6d. Closed contract, framework, or revocable seal", 151)
t147 = pc.text_has("spec/SPEC-06-grants-and-delegation.md", "framework ID, credential ID, origin ID, guardian slot", 147)
t179 = pc.text_has("vectors/RUNNERS.md", "NAME_ROLE_CHANGED -> SEAL_SPENT/SUBJECT_ENDED`) -> `7` Issuer/origin/ward -> `8` Contract/framework", 179)
print(f"SPEC-06:151 6d lists framework: {t151}; SPEC-06:147 lists origin ID/framework ID: {t147}; RUNNERS.md:179 Step-6 SUBJECT_ENDED: {t179}")
pc.verdict(
    r["a1"] == ("REFUSE", "SUBJECT_ENDED") and r["a2"] == ("REFUSE", "NAME_NOT_FOUND")
    and r["b1"] == ("REFUSE", "SEAL_SPENT") and r["b2"] == ("REFUSE", "NAME_NOT_FOUND") and t151 and t147 and t179,
    "code evaluates origin SUBJECT_ENDED (7b) and framework closures (8) after Step 7a, unlike RUNNERS.md:179, "
    "SPEC-06:147 and (for framework) SPEC-06:151 6d",
)
