#!/usr/bin/env python3
"""PoC: a lawful mempool "fast halt" of an active guardian slot is not durable in the reference; eviction reinstates the guardian.

Normative text:
  SPEC-04 §3.4(4): "Either guardian resigns OR disposer_pk halts immediately by spending the active slot seal ... to a fresh vacant UTXO
      ... First observation in mempool permanently terminates that guardian's authority (GUARDIAN_INACTIVE on ward actions; SEAL_SPENT on
      direct seal check) ... (only non-vacant burns or unconfirmed mempool halts record permanent outpoint closure)".
  SPEC-02 §6.1 (SL-LDGR-011) lists "active guardian slot seal" among seals whose spend "witnessed in mempool" -> revoked -> "Durably write
      permanent closure ... Reorgs or mempool eviction MUST NOT reopen a closed seal."
Reference (draft.18 "D18-B07", seallink_verifier.py:6478-6490): an unconfirmed/shallow active->vacant spend yields a reference-only
`halt_pending` state with ZERO closure; once the halt tx is evicted the slot is `active` again and the halted guardian can sign approvals.
A *junk-script* spend, by contrast, does record the closure -- so only the lawful emergency halt is non-durable.  `halt_pending` is not a
state of the normative slot table (§3.4) yet vector d18-b07-guardian-shallow-active-to-vacant-halt-pending asserts it.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_mempool_halt_not_durable.py
"""
from __future__ import annotations

import copy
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
for txt, q in [(spec04, "First observation in mempool permanently terminates that guardian's authority"),
               (spec04, "only non-`vacant` burns or unconfirmed mempool halts record permanent outpoint closure"),
               (spec02, "active guardian slot seal"),
               (spec02, "Reorgs or mempool eviction MUST NOT reopen a closed seal.")]:
    assert q in txt, q
    print("[text] found:", q)
norm_hits = []
for p in list(Path("spec").glob("*.md")) + list(Path("schemas").glob("*.json")) + list(Path("registry").glob("*.json")) + [Path("vectors/RUNNERS.md")]:
    if "halt_pending" in p.read_text(encoding="utf-8"):
        norm_hits.append(str(p))
print("[normative] files defining `halt_pending`:", norm_hits or "NONE")
vec = json.loads(Path("vectors/security-conformance.json").read_text())
vb07 = next(c for c in vec["cases"] if c["id"] == "d18-b07-guardian-shallow-active-to-vacant-halt-pending")
print(f"[vector] {vb07['id']} asserts expect_slot_states={vb07['inputs'].get('expect_slot_states')}")

of = rm._base_origin_fixture()
k = of["_keys"]
vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k["disp"]["comp"], k["arb"]["comp"])}
act_pol = of["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"]
act_op = {"txid": H("og1-init-0x12"), "vout": 0}


def inputs_with_mempool_spend(spend_spk_hex: str | None) -> dict:
    ch = copy.deepcopy(of["chain"])
    if spend_spk_hex is not None:
        htx = H("poc-fast-halt-mempool")
        ch["txs"][act_op["txid"]]["outputs"]["0"]["spent_by_txid"] = htx
        ch["txs"][htx] = {"inputs": [rm.make_policy_input(act_op["txid"], 0, act_pol)],   # unconfirmed: no confirmed_height
                          "outputs": {"0": {"script_pubkey_hex": spend_spk_hex}}}
    inp = {"chain": ch, "origin_bundle": copy.deepcopy(of["origin_bundle"]), "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    return inp


def slot1(inp: dict, journal) -> tuple:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=journal)
    return err, (st or {}).get("slots", {}).get(1, {}).get("state")


res = {}
for label, spk in (("lawful fast halt to both_of_2(disposer, arbiter)", rm._spk_hex(vac_pol)),
                   ("(contrast) spend to a junk script", rm._spk_hex({"kind": "key", "pk": bss._kp("poc-halt-junk")["comp"]}))):
    j = sv.FencedJournal.from_dict({"journal_id": H("poc-halt-journal-" + label)})
    during = slot1(inputs_with_mempool_spend(spk), j)
    closure = j.lookup_closure({"origin_id": of["_origin_id"], "outpoint": act_op, "slot": 1, "subject_kind": "guardian_slot"})
    after = slot1(inputs_with_mempool_spend(None), j)      # same stateful journal, halt tx evicted from mempool
    res[label] = (during, closure is not None, after)
    print(f"[ref] {label}: in mempool -> {during}; durable closure written={closure is not None}; after eviction -> {after}")

ok = (res["lawful fast halt to both_of_2(disposer, arbiter)"] == ((None, "halt_pending"), False, (None, "active"))
      and res["(contrast) spend to a junk script"][1] is True
      and res["(contrast) spend to a junk script"][2] == (None, "contested_burned")
      and not norm_hits and vb07["inputs"].get("expect_slot_states") == {"1": "halt_pending"})
if ok:
    print("CONFIRMED: a disposer's lawful mempool fast-halt writes no closure and the halted guardian is 'active' again after eviction "
          "(normative text: permanent termination on first mempool observation, eviction never reopens); `halt_pending` exists only in "
          "the reference and a vector")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
