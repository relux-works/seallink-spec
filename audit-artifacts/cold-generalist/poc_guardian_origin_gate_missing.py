#!/usr/bin/env python3
"""PoC F-04: the guardian side of a ward approval never passes the origin / ward / end / rebind gate.

Prose:
  * SPEC-04 §3.1 item 4 (SL-ORIG-004/005): "Only an `autonomous` actor MAY hold a guardianship slot."
  * SPEC-04 §6.1 item 4 (SL-ORIG-017): "Every entrypoint resolving a name ... MUST pass the subject's
    origin_bundle into origin status verification" (universal origin/rebind/end gate).
  * SPEC-04 §3.3 Pass 1 (SL-ORIG-006) lists what is checked about an approving guardian: slot state,
    name, term, live (name, registration, owner_policy), writer-verified history, link.grant continuity.
    Nothing about the guardian's own capacity -- prose and code agree on that omission, which is why
    this is a specification gap and not only a reference-code bug.

Code: `Tier1Verifier.verify_ward_approvals` (tools/seallink_verifier.py:5514) and
`_verify_guardian_incoming_assent` (:3367) resolve the guardian with plain `resolve_name` and only call
`_verify_rebound_pin` when the guardian name carries a 0x13 frame -- never with
`enforce_origin_if_bound` / `forbid_ward`. Every other name-resolving entrypoint (grant issuer,
auth-challenge, owner-command, statement, contract party) does run that gate.

Demonstration on one chain snapshot. Guardian `id/parent-a` is turned into an origin-bound name (its own
owner-authored history commits `link.origin`), i.e. exactly the shape of a ward, of a subject whose
`seallink-end/1` was anchored (death / dissolution), or of a binding superseded by a 0x0c recovery:
  1. the universal gate, as used by every other entrypoint, refuses that name without a verified bundle;
  2. a statement issued by that name directly is refused;
  3. the SAME key's guardian approval for ward `id/child-leo` is still accepted.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN


def main() -> int:
    of = rm._base_origin_fixture()
    keys = of["_keys"]
    oid = of["_origin_id"]
    slot1 = of["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]      # NamePin of id/parent-a
    now0 = of["chain"]["now"]

    # Ward grant approved by guardian slot 1 only (routine_read needs 1 of 2 in this fixture).
    grant_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/child-leo:school"}],
        "executor": {"key": rm._kp("poc-host-rcpt")["xonly"], "name": "id/mail-host-a"},
        "genesis": GENESIS,
        "guardian_context": {"event_class": "routine_read", "origin_id": oid, "revision": 1, "ward_name": "id/child-leo"},
        "issuer": {"name": "id/child-leo", "owner_policy": of["origin_bundle"]["name_binding"]["owner_policy"],
                   "registration": of["origin_bundle"]["name_binding"]["registration"]},
        "network": "main", "not_after_height": 760000, "not_before_height": 750000,
        "recent_block": rm._h32("poc-recent"),
        "recipient": {"key": rm._kp("poc-rcpt")["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                       "seal": {"script_policy": {"kind": "key", "pk": rm._kp("poc-gseal")["comp"]}, "txid": rm._h32("poc-gseal-tx"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    grant_env = sl.sign_guardian_envelope(
        grant_p, [{"slot": 1, "revision": 1, "guardian_name": "id/parent-a", "signers": [keys["g1_gr"]["sk"]]}]
    )

    def verifier() -> sv.Tier1Verifier:
        return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                                trusted_origin_issuer_pins=of["trusted_origin_issuer_pins"],
                                enforce_schemas=True, require_jsonschema=True)

    def approvals(chain_raw: dict):
        v = verifier()
        ch = sv.ChainView(chain_raw)
        ok_w, wres = v._verify_object_wire(grant_env, expected_type="seallink-grant/1")
        wst, err = v.verify_origin_and_status(of["origin_bundle"], ch)
        if err or not ok_w:
            return ("origin/wire error", err or wres)
        ok, code, det = v.verify_ward_approvals(grant_env, wst, ch)
        return ok, code, det.get("verified_guardians")

    chain_ok = copy.deepcopy(of["chain"])
    chain_ok["blocks"][rm._h32("poc-recent")] = 750000
    base = approvals(chain_ok)
    print("[0] CONTROL guardian id/parent-a is an ordinary autonomous name ->", base)

    # Guardian's own name now carries an owner-authored link.origin (ward / ended / superseded shape).
    chain_g = copy.deepcopy(chain_ok)
    g_val = {"link": {"grant": keys["g1_gr"]["xonly"], "origin": rm._h32("poc-guardian-own-origin-id")}}
    chain_g["names"]["id/parent-a"] = sv.make_name_history(
        "id/parent-a", slot1["registration"], slot1["owner_policy"], g_val, first_height=748000, update_height=748600,
    )
    v = verifier()
    ch = sv.ChainView(chain_g)
    gnrec, gerr = v.resolve_name("id/parent-a", ch, expected_owner_policy=slot1["owner_policy"], expected_registration=slot1["registration"])
    print("[1] resolve_name(id/parent-a): history-detected origin id      ->", (gnrec or {}).get("_historical_origin_id", gerr))
    gate = v._verify_rebound_pin(gnrec, slot1, None, ch, enforce_origin_if_bound=True, forbid_ward=True)
    print("[1] universal origin/ward gate used by every other entrypoint   ->", gate)

    stmt = sl.sign_envelope({
        "body_sha256": rm._h32("poc-g-body"), "genesis": GENESIS,
        "issuer": slot1, "network": "main", "not_after": now0 + 600, "not_before": now0, "seq": 1,
        "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink/bio"},
        "type": "seallink-statement/1",
    }, [keys["g1_gr"]["sk"]])
    r_st = verifier().verify_statement(stmt, sv.ChainView(chain_g))
    print("[2] statement issued directly by id/parent-a                    ->", r_st.verdict, r_st.refusal_code)

    att = approvals(chain_g)
    print("[3] guardian approval by the same name/key for ward id/child-leo ->", att)

    ok = base[0] is True and gate is not None and r_st.verdict == "REFUSE" and att[0] is True
    print()
    if ok:
        print("An origin-bound guardian name that every other entrypoint refuses (unverified ward / ended subject /")
        print("superseded binding) still satisfies a guardian slot: 'Only an autonomous actor MAY hold a guardianship")
        print("slot' is neither enforced at activation (0x12/0x0d/0x0e) nor at approval time.")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
