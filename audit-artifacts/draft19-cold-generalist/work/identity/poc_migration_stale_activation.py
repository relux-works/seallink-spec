#!/usr/bin/env python3
"""
IDENTITY-12 — `seallink-migration/1` activation is unique per `migration_id` only: after the current cut-over is
applied, an OLDER, fully signed migration for the same `(holder, service_type, label, source -> dest)` (lower
`journal_pos`, different inventory) activates as well, and the `migration-applied` journal record cannot even
express "this label was already migrated".

Citations
---------
  * spec/SPEC-07-services-and-portability.md:23 — goal: switch providers "without creating duplicate authorized
    effects or resurrecting spent quotas"; :32 — "Four-Step Exclusive Cut-Over".
  * spec/SPEC-07-services-and-portability.md:43 — proof (d): "... AND no duplicate or conflicting `migration_id` in
    `FencedJournal`"; :45 — "durably append ONE `migration-applied` `JournalEntry`".
  * tools/seallink_verifier.py:15209-15214 — the only uniqueness test is `mid in journal.migrations_applied`.
  * schemas/invocation.schema.json:822-830 — closed `migration-applied` body
    `{migration_id, holder_name, source_name, inventory_sha256, recorded_at}`: no `label`, `service_type`,
    `journal_pos`, holder registration (so per-label exclusivity / monotonic `journal_pos` cannot be derived from a
    conformant journal without changing the closed journal-entry schema).

Scenario
--------
Attempt 1 (journal_pos = 5) is fully signed by source, holder (72 h assent) and destination but not activated
(e.g. the holder had not yet spent the predecessor seals).  The source re-fences later (journal_pos = 10) and
attempt 2 is activated.  Anyone holding the (non-secret) attempt-1 artefacts can now present them: all four
proofs still verify, so the destination records a second `migration-applied` for the stale export.
Fixture: `tools/build_d19_mut_c6._mk_mig_fx` (the generator of the published `d19-mc6-mig-*` vectors).
"""
import argparse
import copy
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_d19_mut_c6 as c6  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    now = rm._base_invocation_fixture()["chain"]["now"]
    fx = c6._mk_mig_fx("poc-stale", now_base=now)
    ch = rm.normalize_chain_fixture(copy.deepcopy(fx["chain"]))
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True,
                         enabled_modules=["core", "service-migration"])
    cv = sv.ChainView(ch)
    j = sv.FencedJournal.from_dict(fx["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis))

    def activate(mig, bundle, assent, accept) -> tuple:
        r = v.verify_migration(mig, bundle, j, cv, fx["manifests"], holder_assent=assent, dest_accept_stmt=accept,
                               local_executor_pin=fx["local_executor_pin"], mode="activate")
        return r.verdict, r.refusal_code

    mp_new = fx["_mp"]
    mid_old = rm._h32("poc-stale-old-migration-id")
    inv_old = {"holder_name": "id/alice",
               "items": [{"media_type": "message/rfc822", "path": "mail/old.eml", "sha256": rm._h32("poc-stale-old-item"), "size_bytes": "7"}],
               "label": mp_new["label"], "migration_id": mid_old, "service_type": mp_new["service_type"]}
    inv_old_sha = sl.sha256(sl.jcs_encode(inv_old)).hex()
    jc_old = rm._h32("poc-stale-old-jc")
    mp_old = {**mp_new, "migration_id": mid_old, "inventory_sha256": inv_old_sha, "journal_pos": 5, "journal_commitment": jc_old,
              "issued_at": mp_new["issued_at"] - 5}
    m_old = sl.sign_envelope(mp_old, [fx["_src_rk"]["sk"]])
    fsp = fx["_f_stmt_p"]
    f_old = sl.sign_envelope({**fsp, "subject": {**fsp["subject"], "migration_id": mid_old, "inventory_sha256": inv_old_sha,
                                                 "source_journal_pos": 5, "source_journal_commitment": jc_old}}, [fx["_src_rk"]["sk"]])
    a_old = sl.sign_envelope({**fx["_h_assent_p"], "target_id": sl.object_id(mp_old), "nonce": rm._h32("poc-stale-assent-n")},
                             [fx["_alice_gr"]["sk"]])
    accp = fx["dest_accept_stmt"]["payload"]
    acc_old = sl.sign_envelope({**accp, "subject": {**accp["subject"], "migration_id": mid_old, "inventory_sha256": inv_old_sha}},
                               [fx["_dst_rk"]["sk"]])
    b_old = {"fencing_statement": f_old, "inventory": inv_old, "source_journal_commitment": jc_old, "source_journal_pos": 5}

    print(f"holder={mp_new['holder']['name']} service_type={mp_new['service_type']} label={mp_new['label']} "
          f"source={mp_new['source_executor']['name']} dest={mp_new['dest_executor']['name']}")
    r1 = activate(fx["migration"], fx["export_bundle"], fx["holder_assent"], fx["dest_accept_stmt"])
    r2 = activate(fx["migration"], fx["export_bundle"], fx["holder_assent"], fx["dest_accept_stmt"])
    r3 = activate(m_old, b_old, a_old, acc_old)
    print(f"  1. activate current migration  (journal_pos=10, id={mp_new['migration_id'][:8]}) -> {r1}")
    print(f"  2. replay the same migration_id                                    -> {r2}")
    print(f"  3. activate OLDER migration    (journal_pos=5,  id={mid_old[:8]}) -> {r3}")
    applied = [e["body"] for e in j.entries if e["kind"] == "migration-applied"]
    for b in applied:
        print("     migration-applied:", {k: (val[:8] if isinstance(val, str) and len(val) == 64 else val) for k, val in sorted(b.items())})
    ok = (r1 == ("ADMIT", None) and r2 == ("REFUSE", "SERVICE_MIGRATION_INVALID") and r3 == ("ADMIT", None) and len(applied) == 2
          and all("label" not in b and "journal_pos" not in b for b in applied))
    if ok:
        print("CONFIRMED: a stale fully-signed migration (lower journal_pos) for the same holder/service_type/label/source/dest is "
              "ADMITted after the current one; uniqueness is per migration_id only and migration-applied records carry no label/"
              "journal_pos")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
