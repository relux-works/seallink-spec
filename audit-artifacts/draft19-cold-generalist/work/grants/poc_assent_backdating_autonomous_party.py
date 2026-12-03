#!/usr/bin/env python3
"""GRANTS-01 PoC: an autonomous contract party can be "bound without assenting" by a key that is
already rotated out (or already declared compromised by 0x0b), because a historical
seallink-assent/1 of an AUTONOMOUS party is never bound in time.

Claim
-----
For an anchored contract the verifier evaluates every assent "at h_anchor" (party link.grant
policy at h_anchor, `h_anchor < h_c survives`).  For WARD parties the spec closes the obvious
back-dating hole by REQUIRING an on-chain 0x01/0x02 commitment of content_addr(assent) at
h_assent <= h_anchor.  For AUTONOMOUS parties nothing binds the assent to that height:

* the 0x07 anchor commits only to `contract_id` (hash of the unsigned contract) and can be
  broadcast by ANYBODY (no party signature / no party input is checked);
* the assent's `issued_at`/`expires_at` are signer-claimed and only compared with the anchor's
  block time;
* `contract.assent_output` (the only on-chain proof of mutual assent for autonomous contracts) is
  optional AND is never read by the reference verifier.

So whoever obtains a party's RETIRED `link.grant` key at any later time can fabricate that party's
assent to any contract whose `contract_id` was 0x07-anchored (by anyone) while the key was still
current.  A later 0x0b(role="grant", h_c) does not help unless h_c <= that anchor height, which
would also kill every genuine contract of the victim concluded since.

The same gap needs no compromised key at all (variant D): a counterparty who 0x07-anchors a proposal inside the
first signer's validity window can "accept" it months later by simply back-dating `issued_at`/`expires_at` of
his own assent - the 72 h TTL of SPEC-05 §2.2 does not bound when a contract is actually concluded.

Normative citations
-------------------
* spec/SPEC-05-contracts-and-credentials.md:27   autonomous name_pin party: signing_policy must match link.grant "at the contract anchor height"
* spec/SPEC-05-contracts-and-credentials.md:41   contract is concluded when every party_id is covered by a valid assent
* spec/SPEC-05-contracts-and-credentials.md:45   assents verified "at h_anchor"; "h_anchor < h_c survives"
* spec/SPEC-05-contracts-and-credentials.md:46   freshness evaluated against the anchor block time only
* spec/SPEC-05-contracts-and-credentials.md:59   on-chain 0x01/0x02 assent binding is mandatory for WARD parties only
                                                 ("preventing former guardians from backdating a forged ward assent");
                                                 autonomous `assent_output` is merely "MAY"
* schemas/contract.schema.json                   `assent_output` description: "spent by the 0x07 contract anchor transaction"
* tools/seallink_verifier.py:7459-7477           0x07 anchor: only frame + Profile W are checked (no party binding)
* tools/seallink_verifier.py:7563-7623           autonomous path: link.grant at anchor height + signature, nothing else
* tools/seallink_verifier.py (whole file)        the string "assent_output" does not occur

Scenario
--------
h=749000  id/alice link.grant = K_old.
h=749500  Mallory (counterparty, key-only party) 0x07-anchors contract C naming id/alice as
          party `client-1` (signing_policy = K_old).  Alice never signs.
h=749800  Alice rotates link.grant K_old -> K_new (variant B: the same update carries
          0x0b(role=grant, compromised_policy=K_old, h_c=749800)).
h=750010  Mallory, now holding K_old, signs "Alice's" assent with issued_at just before the
          anchor block time and presents it.  verify_contract_assents -> ADMIT.
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
H_ANCHOR, H_ROT = 749500, 749800


def build(with_0x0b: bool, with_assent_output: bool = False, h_c: int = H_ROT):
    f = rm._contract_fx()
    k_old = f["_keys"]["alice_gr"]
    k_new = rm._kp("alice-grant-NEW")
    mal = rm._kp("mallory-counterparty")
    alice_pin = {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}
    c = copy.deepcopy(f["bundle"]["contract"])
    c["parties"] = [
        {"party_id": "client-1", "role": "client", "name_pin": alice_pin, "signing_policy": {"m": 1, "pks": [k_old["xonly"]]}},
        {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [mal["xonly"]]}},
    ]
    c.pop("machine_clause_indices", None)
    c.pop("config_sha256", None)
    ao_pol = {"kind": "multisig", "m": 2, "pks": sorted([rm._kp("ao-alice")["comp"], rm._kp("ao-mallory")["comp"]])}
    if with_assent_output:
        c["assent_output"] = {"script_policy": ao_pol, "txid": rm._h32("assent-output-tx"), "vout": 0}
    cid = sl.object_id(c)

    ch = copy.deepcopy(f["chain"])
    man_h = sl.content_addr(f["_alice_man"])
    val_old = {"link": {"grant": k_old["xonly"]}, "m": {"h": man_h, "s": 1}}
    val_new = {"link": {"grant": k_new["xonly"]}, "m": {"h": man_h, "s": 1}}
    base = sv.make_name_history("id/alice", f["_alice_reg"], f["_alice_owner_pol"], val_old, first_height=748000, update_height=749000)
    rot = {"txid": rm._h32("alice-rot-tx"), "confirmed_height": H_ROT, "value": val_new}
    if with_0x0b:
        prev_u = base["updates"][-1]
        brk = {
            "compromised_policy": {"m": 1, "pks": [k_old["xonly"]]},
            "genesis": G,
            "h_c": h_c,
            "issuer": {"name": "id/alice", "registration": f["_alice_reg"]},
            "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
            "role": "grant",
            "type": "seallink-credential-break/1",
        }
        rot["opreturn_hex"] = sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), 0x00, h_c=h_c).hex()
    ch["names"]["id/alice"] = sv.make_name_history(
        "id/alice", f["_alice_reg"], f["_alice_owner_pol"], val_old, first_height=748000, update_height=749000, extra_updates=[rot]
    )
    anchor = rm._h32("mallory-0x07-anchor")
    # The 0x07 anchor is funded by Mallory alone; it does NOT spend contract.assent_output.
    ch["txs"][anchor] = {
        "confirmed_height": H_ANCHOR,
        "inputs": [sv.make_segwit_input(rm._h32("mallory-fund"), 0)],
        "opreturn_hex": sl.encode_opreturn(0x07, cid, 0x00).hex(),
        "outputs": {},
    }
    if with_assent_output:
        ch["txs"][rm._h32("assent-output-tx")] = {
            "confirmed_height": H_ANCHOR - 10,
            "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(ao_pol)}},  # still UNSPENT
        }
    rm.normalize_chain_fixture(ch)
    return f, c, cid, ch, anchor, k_old, mal


def assent(cid, pid, role, sk, iat, exp, name=None):
    p = {
        "expires_at": exp, "genesis": G, "issued_at": iat, "network": "main", "nonce": rm._h32("n-" + pid + str(iat)),
        "party_id": pid, "party_role": role, "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    if name:
        p["party_name"] = name
    return sl.sign_envelope(p, [sk])


def run(label, with_0x0b, with_assent_output=False, h_c=H_ROT):
    f, c, cid, ch, anchor, k_old, mal = build(with_0x0b, with_assent_output, h_c)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(rm._h32("poc-assent-j-" + label), chain_scope=("main", G))
    chain = sv.ChainView(ch)
    bt = ch["txs"][anchor]["block_time"]
    upd = ch["names"]["id/alice"]["updates"]
    print(f"--- {label}")
    print(f"    id/alice link.grant history: h={upd[1]['confirmed_height']} K_old ; h={upd[2]['confirmed_height']} K_new"
          + ("  (+ 0x0b role=grant compromised_policy=K_old h_c=%d)" % h_c if with_0x0b else ""))
    print(f"    0x07 anchor of contract_id {cid[:16]}.. by a third party at h={H_ANCHOR} (block_time={bt}); tip={ch['tip_height']} now={ch['now']}")
    if with_assent_output:
        ao = c["assent_output"]
        out = ch["txs"][ao["txid"]]["outputs"]["0"]
        spends = [(i["prev_txid"], i["prev_vout"]) for i in ch["txs"][anchor]["inputs"]]
        print(f"    contract.assent_output = {ao['txid'][:16]}..:{ao['vout']} spent_by={out.get('spent_by_txid')} ; 0x07 tx inputs={[(a[:16] + '..', b) for a, b in spends]}")
    forged = assent(cid, "client-1", "client", k_old["sk"], bt - 100, bt + 3600, "id/alice")  # signed NOW with the retired key
    own = assent(cid, "worker-1", "worker", mal["sk"], bt - 100, bt + 3600)
    r_hist = v.verify_contract_assents(c, [forged, own], None, chain, contract_anchor_txid=anchor, journal=j)
    print(f"    back-dated assent by RETIRED key, evaluated at the 0x07 anchor  -> {r_hist.verdict} {r_hist.refusal_code}")
    live_f = assent(cid, "client-1", "client", k_old["sk"], ch["now"] - 10, ch["now"] + 3600, "id/alice")
    live_o = assent(cid, "worker-1", "worker", mal["sk"], ch["now"] - 10, ch["now"] + 3600)
    r_live = v.verify_contract_assents(c, [live_f, live_o], None, chain, journal=j)
    print(f"    control: same retired key, live (unanchored) evaluation at tip   -> {r_live.verdict} {r_live.refusal_code}")
    return r_hist.verdict, r_live.verdict


def late_acceptance():
    """Variant D - no key compromise at all: the 72 h assent TTL does not bound WHEN the last party accepts."""
    f, c, cid, ch, anchor, k_old, mal = build(False)
    bt = ch["txs"][anchor]["block_time"]
    # Alice's GENUINE one-hour offer, signed while K_old was her link.grant key; Mallory 0x07-anchors the proposal himself.
    offer = assent(cid, "client-1", "client", k_old["sk"], bt - 100, bt + 3600, "id/alice")
    later = copy.deepcopy(ch)
    for key in ("now", "tip_header_time", "tip_first_sight", "clock_watermark", "tip_median_time_past"):
        if key in later:
            later[key] += 30 * 86400                      # 30 days pass; Mallory has not signed anything yet
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(rm._h32("poc-assent-j-late"), chain_scope=("main", G))
    honest = assent(cid, "worker-1", "worker", mal["sk"], later["now"] - 10, later["now"] + 3600)
    backdated = assent(cid, "worker-1", "worker", mal["sk"], bt - 100, bt + 3600)
    r_honest = v.verify_contract_assents(c, [offer, honest], None, sv.ChainView(later), contract_anchor_txid=anchor, journal=j)
    r_back = v.verify_contract_assents(c, [offer, backdated], None, sv.ChainView(later), contract_anchor_txid=anchor, journal=j)
    print("--- D: late acceptance, no compromised key (Alice's offer expired 30 days ago; counterparty signs today)")
    print(f"    Alice's offer: issued_at={bt - 100} expires_at={bt + 3600}; 0x07 anchor block_time={bt}; now={later['now']} (+30 d)")
    print(f"    counterparty assent dated truthfully (issued_at = now - 10)      -> {r_honest.verdict} {r_honest.refusal_code}")
    print(f"    same counterparty assent with back-dated issued_at/expires_at  -> {r_back.verdict} {r_back.refusal_code}")
    return (r_honest.verdict, r_honest.refusal_code), (r_back.verdict, r_back.refusal_code)


def main() -> int:
    src = open(os.path.join(REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    n_ao = src.count("assent_output")
    print(f"occurrences of 'assent_output' in tools/seallink_verifier.py: {n_ao}")
    a = run("A: routine rotation K_old -> K_new after the anchor (no 0x0b)", with_0x0b=False)
    b = run("B: rotation + 0x0b(role=grant, K_old, h_c=rotation height > anchor height)", with_0x0b=True)
    b2 = run("B2 (control): 0x0b with h_c == anchor height -> break is recognised, but only by also killing every genuine assent since", with_0x0b=True, h_c=H_ANCHOR)
    c = run("C: contract declares assent_output, the 0x07 anchor never spends it", with_0x0b=False, with_assent_output=True)
    d = late_acceptance()
    ok = (a == ("ADMIT", "REFUSE") and b == ("ADMIT", "REFUSE") and b2[0] == "REFUSE" and c[0] == "ADMIT" and n_ao == 0
          and d == (("REFUSE", "CONTRACT_ASSENT_INVALID"), ("ADMIT", None)))
    if ok:
        print("CONFIRMED: autonomous-party assents are not time-bound - a rotated-out (even 0x0b-broken) link.grant key, or simply a late "
              "counterparty, back-dates an assent to any contract_id that anyone 0x07-anchored earlier; assent_output is never verified")
        return 0
    print(f"NOT REPRODUCED: got A={a} B={b} B2={b2} C={c} D={d} assent_output_refs={n_ao}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
