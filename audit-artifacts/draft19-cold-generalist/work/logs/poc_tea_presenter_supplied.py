#!/usr/bin/env python3
"""
LOGS-03 (LOW): `TrustedEpochAnchor` provenance divergence. SPEC-05 §6:155/158 describe it as
"an optional LOCAL POLICY input" that defenders "MUST pin ... in verifier policy", analogous to
a Tier-2 SPV TrustedHeaderCheckpoint. But the reference reads the anchor from the
PRESENTER-controlled proof bundle: `_verify_log_tracked_item` does
`eff_anchor = trusted_epoch_anchor if ... else log_ctx.get("trusted_epoch_anchor")`
(tools/seallink_verifier.py:10072), and the `credential`/`notary_act`/`release` runners expose
NO verifier-policy anchor channel (vectors/RUNNERS.md:185-187) -- so for log-tracked items the
only channel is the presenter's `log_ctx`.

This PoC confirms the presenter-supplied anchor is HONORED (it changes verifier control flow /
refusal code). It does NOT demonstrate a verdict flip to ADMIT: the cold UTXO walk still stops at
the anchor's checkpoint tx only after that tx passes its own 0x14 + Witness-Profile-W check, and
a log_tracked item's own seq-1 checkpoint is re-verified independently -- so the on-chain seal
binding appears to gate the obvious truncation attacks (see report "Dropped hypotheses").

Citations:
  - spec/SPEC-05-contracts-and-credentials.md:155 ("optional local policy input TrustedEpochAnchor")
  - spec/SPEC-05-contracts-and-credentials.md:158 ("MUST pin expected_log_id (or TrustedEpochAnchor)
    in verifier policy")
  - tools/seallink_verifier.py:10072 (reads log_ctx["trusted_epoch_anchor"])
  - vectors/RUNNERS.md:185-187 (credential/notary_act/release optional inputs: no trusted_epoch_anchor)
"""
import sys, os, copy

def _find_repo():
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")

REPO = _find_repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
sys.dont_write_bytecode = True
import seallink_ref as sl
import seallink_verifier as sv
import build_refusal_matrix as rm
import build_draft11_suite as d11

GEN = rm.GENESIS_MAIN


def main() -> int:
    eco = d11._build_log_ecosystem("tea-poc", role="cred", with_4_checkpoints=True)
    ch = copy.deepcopy(eco["chain_at_cp2"])
    # Remove the genesis seal tx so the full cold walk cp2 -> cp1 -> genesis cannot complete.
    ch["txs"].pop(eco["gen_op"]["txid"], None)
    log_ctx = {
        "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"], "batch_proof": eco["b1_proof"],
        "head_checkpoint": eco["cp2_env"], "head_checkpoint_txid": eco["cp2_tx"],
        "checkpoints_proof": eco["cp1_in_cp2_proof"], "smt_proof": sl.smt_prove({}, eco["denial_key"]),
    }
    anchor = {
        "log_id": eco["log_id"], "issuer_name": eco["iss_name"], "issuer_registration": eco["iss_reg"],
        "genesis_seal_outpoint": eco["gen_op"], "checkpoint_state_id": eco["cp1_sid"],
        "checkpoint_txid": eco["cp1_tx"], "denials_root": sl.SMT_EMPTY_ROOT,
    }
    rm.normalize_chain_fixture(ch, wire_context={"log_ctx": log_ctx, "credential": eco["item_env"],
                               "trusted_epoch_anchor": anchor}, upgrade_witness_w=True, strip_bare_opreturn=False)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True)

    r_no = v.verify_credential(eco["item_env"], None, sv.ChainView(ch), log_ctx=copy.deepcopy(log_ctx))
    lc2 = copy.deepcopy(log_ctx); lc2["trusted_epoch_anchor"] = anchor
    r_yes = v.verify_credential(eco["item_env"], None, sv.ChainView(ch), log_ctx=lc2)
    print(f"[no presenter anchor ] {r_no.verdict} {r_no.refusal_code}")
    print(f"[presenter anchor set] {r_yes.verdict} {r_yes.refusal_code}")

    ok = (r_no.refusal_code != r_yes.refusal_code)
    if ok:
        print("CONFIRMED: a presenter-supplied TrustedEpochAnchor in log_ctx is honored by the "
              "reference (control flow / refusal code changes), contradicting the SPEC-05 §6 "
              "'local policy input' / 'pin in verifier policy' provenance.")
        return 0
    print("NOT REPRODUCED: presenter anchor did not alter verifier behavior.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
