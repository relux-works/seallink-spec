#!/usr/bin/env python3
"""PoC: 0x10 RECOVERY_CANCEL validity depends on an unwritten "unbroken custody chain" rule (split-brain on the active binding).

Normative text:
  SPEC-04 §6 (SL-ORIG-014): active_reg "(with its active owner_policy) MAY broadcast an owner-authored (SIGHASH_ALL)
      OP_NAME_UPDATE containing OP_RETURN 0x10" inside [h_rec, h_rec + delay_blocks) -> "B_k restored immediately".
  SPEC-02 §5.2: semantic SLNK effects (0x0b, 0x10, 0x13, ...) "require an owner-authored SIGHASH_ALL update".
  SPEC-02 §3.3(2): an earlier non-SIGHASH_ALL update leaves writer_verified=false for that interval "without permanently
      bricking the registration: a subsequent clean SIGHASH_ALL self-update authored by the same owner_policy restores
      writer_verified = true strictly from that clean self-update height forward".
Reference (_check_0x10_at_h, seallink_verifier.py:5297-5318) additionally requires EVERY update from the binding anchor up to
the cancel to be owner-authored ("L3-53"), a rule that appears nowhere in spec/ and in no vector.

Variant B: the live owner (same owner_policy throughout) once made a non-SIGHASH_ALL self-update, then a clean self-update,
then a valid owner-authored SIGHASH_ALL 0x10 inside the window -> the reference IGNORES the veto and promotes the
disposer+arbiter's 0x0c candidate (while its own resolve_name lists the same 0x10 as a valid recovery cancel).
Variant C (other direction): the name is hijacked through a non-SIGHASH_ALL *transfer*; after the hijacker's clean self-update,
SPEC-02 §3.3 makes the hijacker writer-verified, so a prose-literal verifier honours the hijacker's 0x10 (veto of the rescue),
whereas the reference ignores it. Either way two conformant implementations disagree on which registration is the origin's
active binding.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_0x10_custody_chain.py
"""
from __future__ import annotations

import copy
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
spec02 = Path("spec/SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
for txt, q in [
    (spec04, "MAY broadcast an owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` containing `OP_RETURN 0x10`"),
    (spec02, "require an owner-authored `SIGHASH_ALL` update"),
    (spec02, "a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true`"),
]:
    assert q in txt, q
    print("[text] found:", q)
print("[text] 'custody' rule for 0x10 in SPEC-02/SPEC-04:",
      [w for w in ("chain of custody", "unbroken owner-authored", "custody chain") if w in spec04 + spec02] or "NONE")
def _has_0x10(u: dict) -> bool:
    cands = [u.get("opreturn_hex")]
    cands += [o.get("script_pubkey_hex") for o in (u.get("opreturns") or []) if isinstance(o, dict)]
    outs = u.get("outputs")
    outs = list(outs.values()) if isinstance(outs, dict) else (outs or [])
    cands += [o.get("script_pubkey_hex") for o in outs if isinstance(o, dict)]
    return any(isinstance(x, str) and x.startswith("6a05534c4e4b10") for x in cands)


vec_hits = 0   # vector lineages where a 0x10 update follows an earlier non-SIGHASH_ALL update
for f in glob.glob("vectors/*.json"):
    d = json.loads(Path(f).read_text())
    for c in (d.get("cases") if isinstance(d, dict) and isinstance(d.get("cases"), list) else []):
        ch = (c.get("inputs") or {}).get("chain") if isinstance(c, dict) else None
        if not isinstance(ch, dict):
            continue
        recs = [r for r in (ch.get("names") or {}).values() if isinstance(r, dict)]
        recs += [r for rl in (ch.get("name_registrations") or {}).values() if isinstance(rl, list) for r in rl if isinstance(r, dict)]
        for r in recs:
            ups = r.get("updates") or []
            for i, u in enumerate(ups):
                if i > 0 and _has_0x10(u) and any(
                        any(b != 1 for b in (ups[j].get("prev_input") or {}).get("sighash_bytes", [1])) for j in range(1, i)):
                    vec_hits += 1
print("[vectors] lineages with a 0x10 after an earlier non-SIGHASH_ALL update:", vec_hits)


def build(variant: str) -> dict:
    of = rm._base_origin_fixture()
    op = of["origin_bundle"]["origin"]["payload"]
    rec_s = op["name_recovery"]["recovery_seal"]
    rec_pol = of["_rec_pol"]
    b2_pol = {"kind": "key", "pk": bss._kp("poc-0x10-b2-owner")["comp"]}
    b2 = {"binding_mode": "recovery", "genesis": rm.GENESIS_MAIN, "name": "id/poc-b2", "network": "main",
          "next_recovery_policy": rec_pol, "next_recovery_vout": 0, "origin_id": of["_origin_id"], "owner_policy": b2_pol,
          "registration": {"txid": H("poc-0x10-b2-reg"), "vout": 0}, "seq": 2,
          "supersedes_binding_id": sl.object_id(of["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1"}
    cid = sl.object_id(b2)
    rtx = H("poc-0x10-0x0c")
    ch = of["chain"]
    ch["txs"][rec_s["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
    ch["txs"][rtx] = {"confirmed_height": 749600, "inputs": [rm.make_policy_input(rec_s["txid"], 0, rec_pol)],
                      "opreturn_hex": sl.encode_opreturn(0x0C, cid).hex(),
                      "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(rec_pol)}}}
    ch["names"]["id/poc-b2"] = sv.make_name_history("id/poc-b2", b2["registration"], b2_pol, {"link": {"origin": of["_origin_id"]}},
                                                    first_height=749590, update_height=749595)
    wpol = op["claims"]["intended_owner_policy"]
    val = {"link": {"origin": of["_origin_id"]}}
    extra: list[dict] = []
    if variant == "B":   # same owner, one non-SIGHASH_ALL (SINGLE|ANYONECANPAY) self-update, then clean self-update
        extra.append({"txid": H("poc-0x10-w-0x83"), "confirmed_height": 749100, "value": val, "sighash_bytes": [0x83]})
        extra.append({"txid": H("poc-0x10-w-clean"), "confirmed_height": 749200, "value": val})
    elif variant == "C":  # hijack via non-SIGHASH_ALL (SIGHASH_NONE) transfer, then hijacker's clean self-update
        thief = {"kind": "key", "pk": bss._kp("poc-0x10-thief")["comp"]}
        extra.append({"txid": H("poc-0x10-w-hijack"), "confirmed_height": 749100, "value": val, "owner_policy": thief,
                      "sighash_bytes": [0x02]})
        extra.append({"txid": H("poc-0x10-w-thief-self"), "confirmed_height": 749200, "value": val, "owner_policy": thief})
    else:                # control
        extra.append({"txid": H("poc-0x10-w-clean"), "confirmed_height": 749200, "value": val})
    extra.append({"txid": H("poc-0x10-w-cancel"), "confirmed_height": 749650, "value": val,
                  **({"owner_policy": extra[-1]["owner_policy"]} if "owner_policy" in extra[-1] else {}),
                  "opreturn_hex": sl.encode_opreturn(0x10, cid).hex()})
    ch["names"]["id/child-leo"] = sv.make_name_history(
        "id/child-leo", of["origin_bundle"]["name_binding"]["registration"], wpol, val,
        first_height=749005, update_height=749015, firstupdate_self_funded=True, extra_updates=extra)
    of["origin_bundle"]["recovery_bindings"] = [b2]
    inp = {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return inp


out = {}
for variant, label in (("A", "control: clean history, owner 0x10 at 749650"),
                       ("B", "owner made one SIGHASH_SINGLE|ACP self-update at 749100, clean self-update 749200, owner 0x10 at 749650"),
                       ("C", "hijacker took name via SIGHASH_NONE transfer at 749100, clean self-update 749200, hijacker 0x10 at 749650")):
    inp = build(variant)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    chv = sv.ChainView(inp["chain"])
    st, err = v.verify_origin_and_status(inp["origin_bundle"], chv)
    nrec, nerr = v.resolve_name("id/child-leo", chv, allow_unresolved_voluntary_rebind=True, require_writer=False)
    cancels = [c["confirmed_height"] for c in (nrec or {}).get("_recovery_cancels", [])]
    out[variant] = (err, st and st["binding"]["name"], st and [e.get("outcome") for e in st.get("recovery_events", [])])
    print(f"[ref] {variant}: {label}\n       verify_origin_and_status -> err={err} active={out[variant][1]} events={out[variant][2]} | "
          f"resolve_name(id/child-leo)._recovery_cancels heights={cancels} (err={nerr})")

ok = (out["A"][1] == "id/child-leo" and out["A"][2] == ["cancelled_restored"]
      and out["B"][1] == "id/poc-b2" and out["B"][2] == ["promoted"]
      and out["C"][1] == "id/poc-b2" and vec_hits == 0)
if ok:
    print("CONFIRMED: the reference voids a SIGHASH_ALL owner 0x10 veto because of an earlier same-owner non-SIGHASH_ALL update "
          "(promoting the 0x0c candidate), via an unwritten custody-chain rule; prose-literal verifiers honour it (and, in variant C, "
          "honour a hijacker's veto) -> divergent active binding")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
