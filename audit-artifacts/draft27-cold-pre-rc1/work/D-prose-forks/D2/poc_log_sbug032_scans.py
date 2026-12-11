"""D2 PoC (SBUG-032 / L-01 pinned-row reachability scans).

Scan 1: every log_checkpoint row -- does any pinned row have BOTH a prev_log_outpoint spend fault AND a Witness-W or
        min_depth fault on the 0x14 tx (the only inputs where RUNNERS.md:185 and SPEC-05:184 prescribe different codes)?
Scan 2: every log-family row pinned NAME_WRITER_UNVERIFIED -- with the custody-chain override neutralised, does any
        such row expose a different refusal (e.g. a 0x0b(log_seal) freeze), i.e. depend on the unspecified
        custody-vs-freeze order?
RESULT: CONFIRMED iff any pinned row is affected (would raise L-01 to row-level); REFUTED otherwise.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

d2lib.assert_text("vectors/RUNNERS.md", 185, "`0x14` active-chain tx layout & spend")

v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)


def faults(cp_env, cp_txid, chain, min_depth):
    p = cp_env.get("payload", {})
    cp_tx = chain.get_tx(cp_txid) if isinstance(cp_txid, str) else None
    if cp_tx is None:
        return None
    try:
        if v._decode_opreturn_tx(cp_tx, chain=chain, expected_action="0x14", expected_commitment=sl.content_addr(cp_env)) is None:
            return None
    except Exception:
        return None
    h = v._tx_confirmed_height(cp_tx, chain)
    if h is None:
        return None
    w_ok = v._tx_satisfies_witness_w(cp_tx, chain)
    d_ok = chain.tip_height - h + 1 >= min_depth
    po = p.get("prev_log_outpoint")
    out = chain.get_output(po["txid"], po["vout"]) if po else None
    s_ok = (bool(out) and ((out.get("spent_by_txid") == cp_txid) or v._tx_spends_outpoint(cp_tx, po))
            and not (out.get("spent_by_txid") and out["spent_by_txid"] != cp_txid)
            and not (cp_tx.get("inputs") and not v._tx_spends_outpoint(cp_tx, po)))
    return w_ok, d_ok, s_ok


hits1, n1 = [], 0
for sh in (1, 2, 3):
    for c in d2lib.shard(sh)["cases"]:
        if c["runner"] != "log_checkpoint":
            continue
        inp = c["inputs"]
        try:
            ch = sv.ChainView(inp["chain"])
        except Exception:
            continue
        n1 += 1
        r = faults(inp["checkpoint"], inp.get("checkpoint_txid"), ch, inp.get("required_depth") or inp.get("operator_min_depth", 1))
        if r is not None and (not r[2]) and (not r[0] or not r[1]):
            hits1.append((sh, c["id"], c["expected_refusal"], r))
print(f"scan 1: log_checkpoint rows={n1}, rows with spend fault AND (W or depth) fault={len(hits1)} {hits1}")

orig = sv.Tier1Verifier._has_custody_break_after
hits2, n2 = [], 0
for sh in (1, 2, 3):
    for c in d2lib.shard(sh)["cases"]:
        if c["expected_refusal"] != "NAME_WRITER_UNVERIFIED" or c["runner"] not in ("log_checkpoint", "credential", "notary_act", "release", "log_fraud", "artifact_ticket"):
            continue
        n2 += 1
        sv.Tier1Verifier._has_custody_break_after = lambda self, *a, **k: None
        try:
            got = d2lib.run(c)
        finally:
            sv.Tier1Verifier._has_custody_break_after = orig
        if tuple(got) not in (("REFUSE", "NAME_WRITER_UNVERIFIED"), ("ADMIT", None)):
            hits2.append((sh, c["id"], got))
print(f"scan 2: NAME_WRITER_UNVERIFIED log-family rows={n2}, rows exposing another refusal behind the override={len(hits2)} {hits2}")
d2lib.verdict(bool(hits1 or hits2), "pinned rows affected" if (hits1 or hits2) else "no pinned row reaches the L-01 precedence differences")
