#!/usr/bin/env python3
"""
PoC ORIG-04 (LOW) — `0x10 RECOVERY_CANCEL` of a pending `0x0c` is honoured from ANY current holder
of the name UTXO: `_check_0x10_at_h` only checks that the `0x10` update is signed by the policy of
the immediately preceding update. It never verifies that this policy is `B_k.owner_policy` or an
owner-authored (SIGHASH_ALL) successor of it. A party that obtained the name output through a
NON-owner-authored update (the case SL-LDGR-007 exists for: a non-`SIGHASH_ALL` owner signature
whose outputs were rewritten by a third party) vetoes the governed recovery, and is additionally
promoted to `effective_binding.owner_policy` of the origin-certified subject.

Normative text
  * SPEC-04 §6 `SL-ORIG-014` (spec/SPEC-04-origin-and-guardianship.md:202): "the live binding
    `B_k`'s exact `(name, registration, owner_policy)` MAY broadcast an owner-authored
    (`SIGHASH_ALL`) `OP_NAME_UPDATE` containing `OP_RETURN 0x10`" ... "Observing a valid confirmed
    `0x10` cryptographically proves the old keys are alive".
  * SPEC-02 §3.3 `SL-LDGR-007` (spec/SPEC-02-ledger-and-names.md:135-137): an ownership transfer is
    authored by `owner_policy` only if every authorizing signature is `SIGHASH_ALL`; "Receiving a
    name output proves neither authorship nor consent."
  * SPEC-04 §6.1 Step 2 (line 225-226): the sibling `0x13` path requires the complete
    owner-authored chain from the binding anchor and cancels only "under `eff_pol_1`".

Verifier (tools/seallink_verifier.py)
  * `_check_0x10_at_h` l.4398-4409: `_is_owner_authored_update(u_c, upds_c[u_idx - 1])` only; the
    chain-of-custody pin `exp_prev_spk_hex` is passed for `0x13` cancels (l.4585-4590) but NOT for
    `0x0c` cancels (l.4569).
  * `verify_origin_and_status` l.4995-5007: for origins without `guardian_policy` the effective
    owner is whatever `resolve_name` reports for the last self-update (no custody walk either).

Scenario (adult origin, `name_recovery.mode = dual_party_delayed`)
  h=749000  the owner's name update carries a non-SIGHASH_ALL signature (0x83) -> a third party X
            rewrites the name output to X's script (not owner-authored: `writer_verified = false`).
  h=749600  disposer + arbiter open the governed recovery `0x0c` to the subject's fresh name.
  h=749610  X broadcasts a clean SIGHASH_ALL self-update carrying `0x10(id(B_2))`.

Controls
  * POSITIVE 1: no `0x10` -> recovery promotes (`autonomous:id/adult-2`).
  * POSITIVE 2: the real `B_1` owner's `0x10` -> `cancelled_restored` (designed live-owner veto).
  * NEGATIVE: a `0x10` frame placed in a non-SIGHASH_ALL update is inert -> recovery promotes.

Exit status: 0 iff the hijacker's `0x10` cancels the recovery (controls as stated).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
H_REC = 749600
NAME = "id/adult"


def name_update(prev: dict[str, Any], pol: dict[str, Any], value: dict[str, Any], height: int, tag: str, *, sighash: int = 0x01, opret: str | None = None) -> dict[str, Any]:
    spk = sl.compile_script_policy(pol)[0]
    u: dict[str, Any] = {
        "confirmed_height": height, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=NAME.encode(), value=sl.jcs_encode(value)).hex(),
        "owner_policy": pol,
        # the input is always signed by the PREVIOUS holder's policy; only the sighash flag / outputs differ
        "prev_input": {"sighash_bytes": [sighash], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"]},
        "txid": rm._h32(f"orig04-{tag}"), "vout": 0,
    }
    if opret is not None:
        u["opreturn_hex"] = opret
    return u


def setup() -> dict[str, Any]:
    fx = rm._base_origin_fixture()  # reused only for the trusted issuer (id/civil-registry) and chain scaffold
    reg_cred = fx["_keys"]["reg_cred"]
    issuer_pin = fx["origin_bundle"]["origin"]["payload"]["issuer"]
    owner_pol = {"kind": "key", "pk": rm._kp("orig04-own")["comp"]}
    rd, ra = rm._kp("orig04-rd"), rm._kp("orig04-ra")
    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(rd["comp"], ra["comp"])}
    bs_pol = {"kind": "key", "pk": rm._kp("orig04-bs")["comp"]}
    ss_pol = {"kind": "key", "pk": rm._kp("orig04-ss")["comp"]}
    op = {
        "binding_seal": {"script_policy": bs_pol, "txid": rm._h32("orig04-bs-tx"), "vout": 0},
        "claims": {"intended_name": NAME, "intended_owner_policy": owner_pol}, "genesis": G, "issuer": issuer_pin,
        "name_recovery": {"arbiter_pk": ra["comp"], "delay_blocks": 144, "disposer_pk": rd["comp"], "mode": "dual_party_delayed",
                          "recovery_seal": {"script_policy": rec_pol, "txid": rm._h32("orig04-rs-tx"), "vout": 0}},
        "network": "main", "origin_class": "person", "request_sha256": rm._h32("orig04-req"),
        "status_seal": {"script_policy": ss_pol, "txid": rm._h32("orig04-ss-tx"), "vout": 0},
        "subject_initial_key": rm._kp("orig04-init")["xonly"], "type": "seallink-origin/1",
    }
    env = sl.sign_envelope(op, [reg_cred["sk"]])
    oid = sl.object_id(op)
    reg = {"txid": rm._h32("orig04-reg"), "vout": 0}
    b1 = {"binding_mode": "initial", "genesis": G, "name": NAME, "network": "main", "origin_id": oid,
          "owner_policy": owner_pol, "registration": reg, "seq": 1, "type": "seallink-name-binding/1"}
    ch = fx["chain"]
    atx, btx, rtx = rm._h32("orig04-anchor"), rm._h32("orig04-bind"), rm._h32("orig04-rtx")
    ch["names"][NAME] = sv.make_name_history(NAME, reg, owner_pol, {"link": {"origin": oid}}, first_height=748710, update_height=748715)
    ch["txs"][atx] = {"confirmed_height": 748700, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(env)).hex(), "outputs": {}}
    ch["txs"][op["binding_seal"]["txid"]] = {"confirmed_height": 748700, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(bs_pol), "spent_by_txid": btx}}}
    ch["txs"][btx] = {"confirmed_height": 748720, "inputs": [sv.make_segwit_input(op["binding_seal"]["txid"], 0)],
                      "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b1)).hex(), "outputs": {}}
    ch["txs"][op["status_seal"]["txid"]] = {"confirmed_height": 748700, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(ss_pol)}}}
    # governed recovery to the subject's fresh registration
    new_pol = {"kind": "key", "pk": rm._kp("orig04-new")["comp"]}
    new_reg = {"txid": rm._h32("orig04-newreg"), "vout": 0}
    b2 = {"binding_mode": "recovery", "genesis": G, "name": "id/adult-2", "network": "main", "next_recovery_policy": rec_pol,
          "next_recovery_vout": 0, "origin_id": oid, "owner_policy": new_pol, "registration": new_reg, "seq": 2,
          "supersedes_binding_id": sl.object_id(b1), "type": "seallink-name-binding/1"}
    ch["txs"][rm._h32("orig04-rs-tx")] = {"confirmed_height": 748700, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(rec_pol), "spent_by_txid": rtx}}}
    ch["txs"][rtx] = {"confirmed_height": H_REC, "inputs": [sv.make_segwit_input(rm._h32("orig04-rs-tx"), 0)],
                      "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
                      "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(rec_pol)}}}
    ch["names"]["id/adult-2"] = sv.make_name_history("id/adult-2", new_reg, new_pol, {"link": {"origin": oid}}, first_height=H_REC - 10, update_height=H_REC + 2)
    bundle = {"origin": env, "origin_anchor_txid": atx, "name_binding": b1, "name_binding_txid": btx, "recovery_bindings": [b2]}
    return {"fx": fx, "bundle": bundle, "b2": b2, "owner_pol": owner_pol, "oid": oid}


def evaluate(s: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    fx = s["fx"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(s["bundle"], sv.ChainView(fx["chain"]))
    if err:
        return err, None
    assert st is not None
    outcomes = ",".join(e["outcome"] for e in st["recovery_events"])
    return f"{st['capacity']}:{st['binding']['name']} [{outcomes}]", st


def main() -> int:
    ok = True

    def expect(label: str, got: str, want: str) -> None:
        nonlocal ok
        good = got == want
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:78s} observed={got}")

    cancel_frame = lambda s: sl.encode_opreturn(0x10, sl.object_id(s["b2"])).hex()  # noqa: E731
    val = lambda s: {"link": {"origin": s["oid"]}}  # noqa: E731

    s = setup()
    expect("POSITIVE 1: governed 0x0c recovery, nobody cancels", evaluate(s)[0], "autonomous:id/adult-2 [promoted]")

    s = setup()
    u = s["fx"]["chain"]["names"][NAME]["updates"]
    u.append(name_update(u[-1], s["owner_pol"], val(s), H_REC + 10, "legit-0x10", opret=cancel_frame(s)))
    expect("POSITIVE 2: real B_1 owner (SIGHASH_ALL) 0x10 in window", evaluate(s)[0], "autonomous:id/adult [cancelled_restored]")

    s = setup()
    u = s["fx"]["chain"]["names"][NAME]["updates"]
    u.append(name_update(u[-1], s["owner_pol"], val(s), H_REC + 10, "nonall-0x10", sighash=0x83, opret=cancel_frame(s)))
    expect("NEGATIVE: 0x10 frame inside a non-SIGHASH_ALL update is inert", evaluate(s)[0], "autonomous:id/adult-2 [promoted]")

    # ATTACK
    s = setup()
    x_pol = {"kind": "key", "pk": rm._kp("orig04-hijacker")["comp"]}
    u = s["fx"]["chain"]["names"][NAME]["updates"]
    # (1) not owner-authored: owner's signature is SIGHASH_SINGLE|ANYONECANPAY (0x83); output rewritten to X
    u.append(name_update(u[-1], x_pol, val(s), 749000, "hijack", sighash=0x83))
    # (2) X's own clean SIGHASH_ALL self-update carrying 0x10(id(B_2)) inside the recovery window
    u.append(name_update(u[-1], x_pol, val(s), H_REC + 10, "hijacker-0x10", opret=cancel_frame(s)))
    got, st = evaluate(s)
    vuln = got == "autonomous:id/adult [cancelled_restored]"
    print(f"  [{'VULN' if vuln else 'safe'}] {'ATTACK: hijacker X (never B_1.owner_policy, no owner-authored transfer) sends 0x10':78s} observed={got}"
          "\n         spec-expected=autonomous:id/adult-2 [promoted]  (X's 0x10 does not prove the old keys are alive)")
    eff_is_hijacker = bool(st) and st["effective_binding"]["owner_policy"] == x_pol
    print(f"  [{'VULN' if eff_is_hijacker else 'info'}] effective_binding.owner_policy of the origin-certified subject is now the hijacker's policy: {eff_is_hijacker}")

    reproduced = ok and vuln
    print("\nRESULT:", "VULNERABLE — 0x10 recovery veto honoured without chain of custody from B_k.owner_policy" if reproduced else "not reproduced")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
