#!/usr/bin/env python3
"""D-23 — The migration watermark has no source journal lineage: a source journal rollover locks the
(holder, label, source) triple out of the destination (availability).

Claim (Class I, LOW): the per-6-tuple watermark `(holder_name, holder_registration, service_type, label,
source_name, source_registration) -> max(source_journal_pos)` compares positions taken from DIFFERENT source
journals as if they were one ordered sequence. After the source executor rolls its journal over to a fresh
`journal_id` (attended start-anew recovery after store loss, or the "periodic journal epoch rollover" that
ADR-031 anticipates), every later, fully valid S->D migration of the same (holder, label) carries a lower
`journal_pos` than the old epoch's watermark and is refused `SERVICE_MIGRATION_INVALID` at D -- until S's new
journal happens to grow past the old position. Nothing in the signed migration, fence, accept or the
`migration-applied` entry identifies the source journal, so D cannot tell a rollover from a rollback.

Spec anchors: spec/SPEC-07-services-and-portability.md:43 (watermark keyed per 6-tuple, "refusing any earlier
or stale `source_journal_pos <= prev_source_journal_pos`"); spec/SPEC-06-grants-and-delegation.md:211
(`migration-applied` carries exactly 10 fields -- no source journal_id / commitment); schemas/invocation.schema.json
(`migration-applied` body). Code: tools/seallink_verifier.py:23376-23383 (refusal), :2097 (watermark = max over
positions on append), :1354 (seed restore); ADR-031:39 (non-normative) anticipates journal epoch rollover.

Model: both migrations are genuine (source-signed migration + fence, holder assent, dest accept, holder
manifest pins dest). M1 = S->D at S-epoch-1 pos 100 (activated earlier at D). M2 = S->D at S-epoch-2 pos 10
(new journal_commitment) after S's journal rollover (the D->S return leg in between is applied at S and does
not touch D's journal). Unmodified reference; fixtures from the reference's own builder
(build_d19_mut_c6._mk_mig_fx), re-signed with its deterministic keys.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

import build_d19_mut_c6 as mc6  # noqa: E402

sl, sv, rm = U.sl, U.sv, U.rm
TAG = "pocd23"


def variant(base: dict, *, pos: int, jc: str, mid: str) -> dict:
    """Re-sign the reference migration fixture for a different (migration_id, journal_pos, journal_commitment)."""
    mx = copy.deepcopy(base)
    inv = copy.deepcopy(mx["export_bundle"]["inventory"])
    inv["migration_id"] = mid
    inv_sha = sl.sha256(sl.jcs_encode(inv)).hex()
    mp = copy.deepcopy(mx["_mp"])
    mp.update({"migration_id": mid, "journal_pos": pos, "journal_commitment": jc, "inventory_sha256": inv_sha})
    mx["migration"] = sl.sign_envelope(mp, [mx["_src_rk"]["sk"]])
    fp = copy.deepcopy(mx["_f_stmt_p"])
    fp["subject"].update({"migration_id": mid, "source_journal_pos": pos, "source_journal_commitment": jc, "inventory_sha256": inv_sha})
    mx["export_bundle"] = {"fencing_statement": sl.sign_envelope(fp, [mx["_src_rk"]["sk"]]), "inventory": inv,
                           "source_journal_commitment": jc, "source_journal_pos": pos}
    hp = copy.deepcopy(mx["_h_assent_p"])
    hp.update({"target_id": sl.object_id(mp), "nonce": U.h32(f"{TAG}-ha-{mid}")})
    mx["holder_assent"] = sl.sign_envelope(hp, [mx["_alice_gr"]["sk"]])
    dp = copy.deepcopy(mx["dest_accept_stmt"]["payload"])
    dp["subject"].update({"migration_id": mid, "inventory_sha256": inv_sha, "fencing_statement_id": sl.object_id(fp)})
    mx["dest_accept_stmt"] = sl.sign_envelope(dp, [mx["_dst_rk"]["sk"]])
    return mx


def activate(v, mx: dict, j) -> tuple:
    res = v.verify_migration(
        mx["migration"], mx["export_bundle"], j, sv.ChainView(mx["chain"]), mx["manifests"],
        holder_assent=mx["holder_assent"], dest_accept_stmt=mx["dest_accept_stmt"],
        local_executor_pin=mx["local_executor_pin"], mode="activate",
    )
    return res.verdict, res.refusal_code


def main() -> None:
    r = U.Result("D-23")
    base = mc6._mk_mig_fx(TAG, now_base=1795220010)
    rm.normalize_chain_fixture(base["chain"])
    m1 = variant(base, pos=100, jc=U.h32(f"{TAG}-S-epoch1-c100"), mid=U.h32(f"{TAG}-M1"))
    m2 = variant(base, pos=10, jc=U.h32(f"{TAG}-S-epoch2-c10"), mid=U.h32(f"{TAG}-M2"))
    m2_hi = variant(base, pos=101, jc=U.h32(f"{TAG}-S-epoch2-c101"), mid=U.h32(f"{TAG}-M2hi"))
    v = U.verifier(enabled_modules=["core", "service-migration"])

    # Destination D, one journal, two genuine S->D activations across a source journal rollover.
    jd = U.journal(v, {"journal_id": U.h32(f"{TAG}-dest-journal")})
    r.check("setup: M1 (S epoch-1, journal_pos=100) activates at D", activate(v, m1, jd), ("ADMIT", None))
    wm = [e["body"] for e in jd.entries if e["kind"] == "migration-applied"][-1]
    r.check("migration-applied entry carries no source journal identity (journal_id/commitment)",
            sorted(k for k in wm if "journal" in k), ["source_journal_pos"])
    n_before = len(jd.entries)
    r.check("POSITIVE: genuine M2 (S epoch-2 after rollover, journal_pos=10) is locked out at D",
            activate(v, m2, jd), ("REFUSE", "SERVICE_MIGRATION_INVALID"))
    r.check("  ...with zero journal writes (pure watermark refusal)", len(jd.entries) - n_before, 0)

    # Negative controls: M2 itself is fully valid; only the cross-lineage position comparison refuses it.
    jf = U.journal(v, {"journal_id": U.h32(f"{TAG}-fresh-dest")})
    r.check("NEGATIVE control: identical M2 on a destination without the epoch-1 watermark -> ADMIT",
            activate(v, m2, jf), ("ADMIT", None))
    jd2 = U.journal(v, {"journal_id": U.h32(f"{TAG}-dest-journal-2")})
    activate(v, m1, jd2)
    r.check("control: same epoch-2 migration with journal_pos=101 (> old watermark) -> ADMIT at D",
            activate(v, m2_hi, jd2), ("ADMIT", None))
    r.note("Workarounds exist (new provider label + manifest update, or the source padding its new journal past the old "
           "position), so impact is availability only; no authority is gained by anyone.")
    r.finish("CLASS I LOW CONFIRMED")


if __name__ == "__main__":
    main()
