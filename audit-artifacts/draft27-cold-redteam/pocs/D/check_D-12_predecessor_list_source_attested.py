#!/usr/bin/env python3
"""D-12 quick check — `predecessor_grant_seals[]` is chosen by the source and may be empty: trust boundary, Class III.

Hypothesis: the source signs a fence listing `[]` (or unrelated spent outpoints) while a concrete grant X naming the
source is still live; the dest activates and X stays usable at an unfenced source replica (double authority).

Finding: the reference does admit an activation whose source-signed fence lists `[]` while a live predecessor seal
exists on chain -- by design: the source attests "authoritatively on behalf of `source_executor` the complete list"
(spec/SPEC-07-services-and-portability.md:37); `minItems` is absent on purpose (schemas/manifest.schema.json:653-657)
because a holder with only quota-free `executor_ref` grants has nothing to revoke; published ADMIT vectors already
use `[]` (e.g. d8-2a-migration-activate-full-proofs-admit). The claimed double authority needs a SECOND independent
failure of the same source: exclusivity rests primarily on the source's CAS write-token fence ("durably fences new
admissions across all replicas", SPEC-07:37; SPEC-06:212), which makes every stale replica refuse JOURNAL_FENCED
before any admission (tools/seallink_verifier.py:1497-1498, 1761-1763). A concrete grant naming the source cannot be
used at the dest (GRANT_EXECUTOR_MISMATCH), and the list cannot be equivocated toward the dest because
`migration-accept.subject.fencing_statement_id == object_id(fence)` (tools/seallink_verifier.py:23640-23650).
A source that is malicious can serve old grants regardless of any seal (it is the executor). Hardening (optional):
bind `SHA256(JCS(predecessor_grant_seals))` into the holder-signed migration/assent so the issuer co-attests completeness.

Exit 1 = defence/design boundary confirmed (claim NOT reproduced); exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _util as U  # noqa: E402
    import build_d19_mut_c6 as mc6  # noqa: E402
except Exception as exc:  # pragma: no cover
    print(f"HARNESS ERROR: {exc}")
    sys.exit(2)

sl, sv, rm, H = U.sl, U.sv, U.rm, U.H


def mig_case(mx: dict, tag: str) -> dict:
    inputs = {k: mx[k] for k in ("chain", "dest_accept_stmt", "export_bundle", "holder_assent", "journal", "local_executor_pin", "manifests", "migration")}
    inputs["mode"] = "activate"
    return {"id": f"chk-d12-{tag}", "runner": "migration", "module": "service-migration", "inputs": copy.deepcopy(inputs)}


def main() -> None:
    r = U.Result("D-12")
    # (1) By design: empty source-attested list admitted although a live seal of a source-bound grant exists on chain.
    mx = mc6._mk_mig_fx("chk-d12-empty", now_base=1795220010)
    live_pol = {"kind": "key", "pk": U.kp("chk-d12-old-grant-seal")["comp"]}
    live_tx = U.h32("chk-d12-old-grant-seal-tx")
    mx["chain"]["txs"][live_tx] = {"confirmed_height": 749500, "inputs": [sv.make_segwit_input(U.h32("chk-d12-fund"), 0)],
                                   "outputs": {"0": {"script_pubkey_hex": U.spk_hex(live_pol)}}}  # unspent predecessor seal
    rm.normalize_chain_fixture(mx["chain"])
    r.check("by design: fence lists [] while a live source-bound grant seal exists -> activation ADMIT",
            H.run(mig_case(mx, "empty")), ("ADMIT", None))

    # (2) Non-equivocation: dest-accept binds object_id(fence); a second source-signed fence with a shorter list is refused.
    mx2 = mc6._mk_mig_fx("chk-d12-eq", now_base=1795220010)
    ps_pol = {"kind": "key", "pk": U.kp("chk-d12-ps")["comp"]}
    ps_tx, sp_tx = U.h32("chk-d12-ps-tx"), U.h32("chk-d12-sp-tx")
    mx2["chain"]["txs"][ps_tx] = {"confirmed_height": 749990, "inputs": [sv.make_segwit_input(U.h32("chk-d12-fund2"), 0)],
                                  "outputs": {"0": {"script_pubkey_hex": U.spk_hex(ps_pol), "spent_by_txid": sp_tx}}}
    mx2["chain"]["txs"][sp_tx] = {"confirmed_height": 749995, "inputs": [rm.make_policy_input(ps_tx, 0, ps_pol)], "outputs": {}}
    rm.normalize_chain_fixture(mx2["chain"])
    fp_full = copy.deepcopy(mx2["_f_stmt_p"])
    fp_full["subject"]["predecessor_grant_seals"] = [{"script_policy": ps_pol, "txid": ps_tx, "vout": 0}]
    mx2["export_bundle"]["fencing_statement"] = sl.sign_envelope(fp_full, [mx2["_src_rk"]["sk"]])
    dp = copy.deepcopy(mx2["dest_accept_stmt"]["payload"])
    dp["subject"]["fencing_statement_id"] = sl.object_id(fp_full)
    mx2["dest_accept_stmt"] = sl.sign_envelope(dp, [mx2["_dst_rk"]["sk"]])
    r.check("baseline: fence [p_seal] (spent) + dest accept bound to it -> ADMIT", H.run(mig_case(mx2, "full")), ("ADMIT", None))
    mx3 = copy.deepcopy(mx2)
    fp_empty = copy.deepcopy(fp_full)
    fp_empty["subject"]["predecessor_grant_seals"] = []
    mx3["export_bundle"]["fencing_statement"] = sl.sign_envelope(fp_empty, [mx3["_src_rk"]["sk"]])
    r.check("defence: swapping in a second source-signed fence with [] (dest accepted the other) -> SERVICE_MIGRATION_INVALID",
            H.run(mig_case(mx3, "swap")), ("REFUSE", "SERVICE_MIGRATION_INVALID"))

    # (3) A concrete grant naming another executor is unusable at this executor.
    fx = U.base_inv_fx()
    fx["executor_cfg"]["name"] = "id/mail-host-dest"
    fx["executor_cfg"]["key"] = U.kp("chk-d12-dest-rk")["xonly"]
    inp = U.normalize_inputs(fx)
    r.check("defence: old concrete grant (executor = source) presented at dest -> GRANT_EXECUTOR_MISMATCH",
            H.run({"id": "chk-d12-exec", "runner": "invocation", "module": "core", "inputs": inp}), ("REFUSE", "GRANT_EXECUTOR_MISMATCH"))

    # (4) Source fence: a stale replica holding the superseded write token cannot admit anything.
    fx2 = U.base_inv_fx()
    inp2 = U.normalize_inputs(fx2)
    jid = inp2["journal"]["journal_id"]
    inp2["external_witness"] = {"journal_id": jid, "network": "main", "genesis": U.GENESIS_MAIN, "pos": 0,
                                "commitment": sl.journal_commit_init(jid, "main", U.GENESIS_MAIN), "active_write_token": 2}
    inp2["write_token"] = 1
    r.check("defence: stale source replica after CAS fence (token 1 < 2) -> JOURNAL_FENCED on the old grant",
            H.run({"id": "chk-d12-fence", "runner": "invocation", "module": "core", "inputs": inp2}), ("REFUSE", "JOURNAL_FENCED"))

    print("== D-12")
    for line in r.lines:
        print(line)
    if not r.ok:
        print("RESULT D-12: CHECK ERROR (unexpected verdict; inspect above)")
        sys.exit(2)
    print("RESULT D-12: CLASS III (defended) — NOT REPRODUCED")
    sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover
        print(f"HARNESS ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
