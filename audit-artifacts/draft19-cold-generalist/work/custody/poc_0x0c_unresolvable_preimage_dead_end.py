#!/usr/bin/env python3
"""CUSTODY-04 — the 42/74-byte `0x0c` frame is not self-describing, so the "100% chain-only" automaton is not
chain-only for recovery, and a matured 0x0c whose off-chain preimage is unknown or fails ANY off-chain
invariant is a permanent, unrecoverable dead end in the reference.

Claim
-----
`0x13` was widened to an 82-byte self-describing frame precisely so that `(active_id, active_seq, active_reg)`
can be derived from the ledger alone. `0x0c` still commits only `id(seallink-name-binding/1)`; `active_reg` after a
0x0c promotion exists only in off-chain JSON. Consequences in the reference:

 A. An on-chain-valid T_rec committing a digest with no (or a withheld) preimage that is not cancelled inside
    `[h_rec, h_rec+D)` -> `ORIGIN_STATUS_INCOMPLETE` forever. A later, fully valid 0x0c (`supersedes = H`,
    `seq = k+2`), which the prose state table allows from `active_binding(H, seq = k+1)`, is never evaluated.
 B. A T_rec whose preimage is presented but violates an off-chain-only invariant (here: target FIRSTUPDATE
    confirmed ONE block after T_rec) -> `ORIGIN_BINDING_INVALID` forever; same for a later valid 0x0c.
 C. Race: an honest rescue T_rec (`supersedes = B_1`, `seq = 2`) aimed at intercepting a pending 0x13 that
    confirms one block late (at `h_13 + D` instead of `h_13 + D - 1`) -> `ORIGIN_BINDING_INVALID` forever.
 D. Contrast (published vector): a matured 0x13 with a forged/withheld B_2 IS rescued by a 0x0c without any
    intermediate JSON, because the 0x13 frame carries `b2_reg` on chain.
 E. Normative prose contradicts itself on this very outcome: SPEC-04 §2.2(3) (line 62) still says a recovery whose
    target FIRSTUPDATE is absent / non-self-funded / mismatched is handled by "burning recovery on recovery_seal"
    (table row line 226: "B_k continues admitting normally"), ADR-021 lines 25/36 call "Refusing
    ORIGIN_BINDING_INVALID on malformed 0x0c (instead of burn recovery)" a REJECTED alternative because it "gave a
    hostile arbiter a unilateral kill-switch over the owner's live identity" - yet SPEC-04 §6 (lines 208, 225) and
    published vectors (`d17-b02-recovery-firstupdate-non-self-funded-burns`, `d14-b10-0x0c-candidate-firstupdate-
    after-hr-burned`) demand exactly that: REFUSE ORIGIN_BINDING_INVALID, B_k superseded, no burn.

Honest recovery ceremonies (owner keys lost = nobody can 0x10) therefore have exactly one shot; in State 3
nobody holds a veto at all (SPEC-04 line 192).

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:208  "(active_id, active_seq, active_reg, awaiting_activation,
                                                recovery_seal, recovery_burned) MUST be a 100% pure function of
                                                blockchain data alone - presenting or withholding any off-chain
                                                seallink-name-binding/1 JSON NEVER changes any automaton transition"
* spec/SPEC-04-origin-and-guardianship.md:207  next recovery uses "supersedes_binding_id = active_id [whether B_k
                                                entered via 0x0c OR via a matured self-describing 0x13]"
* spec/SPEC-04-origin-and-guardianship.md:223,225  table rows: active_binding(B_k) + valid 0x0c ->
                                                pending_recovery; maturity -> active_binding(H, seq = k+1)
* spec/SPEC-04-origin-and-guardianship.md:248  "Self-sufficient active B_k ... requires ONLY origin/1 + the current
                                                active B_k JSON ... superseded intermediate B_2 JSON is NOT required"
* spec/SPEC-02-ledger-and-names.md:212-216     standard 0x0c payload = version || commitment || loc_type [|| pointer]
* registry/opreturn-actions.json               0x0c "commitment": "id(seallink-name-binding/1)" (no registration)
* decisions/ADR-021-...md:19                   "Ensure a defective or hostile 0x0c spent by a buggy arbiter cannot
                                                brick the honest owner's active binding B_k."
* tools/seallink_verifier.py:5723-5725         withheld cand -> "ORIGIN_STATUS_INCOMPLETE"
* tools/seallink_verifier.py:5732-5766         off-chain invariant failure -> "ORIGIN_BINDING_INVALID"
* tools/seallink_verifier.py:6282-6285         Phase 2: `if perr is not None: return None, perr` (automaton aborts)
* vectors/security-conformance.json            d17-dec2-0x13-forged-b2-rescued-by-0x0c-hidden-admit (contrast);
                                                no vector covers a 0x0c that follows an unresolved matured 0x0c.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_draft11_suite as bd11  # noqa: E402
import build_security_suite as bss  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(("custody-03-" + label).encode()).hex()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def key_pol(label: str) -> dict[str, Any]:
    return {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-03:" + label))}


def run(inputs: dict[str, Any]) -> tuple[str, str | None]:
    inp = copy.deepcopy(rm._strip_private(inputs))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=False)
    return bss.execute_security_case({"runner": "origin_status", "inputs": inp})


def base(tip: int, *, keep_0x13: bool = False) -> dict[str, Any]:
    fx = bd11._build_autonomous_origin_rebind_fixture("c03", h_offer=749450, h_13=749500, h_act=None, tip_h=tip)
    if not keep_0x13:
        fx["chain"]["names"]["id/alice-v1"]["updates"].pop()
        fx["chain"]["txs"].pop(fx["_t_rebind_txid"])
        fx["chain"]["txs"][fx["_t_offer_txid"]]["outputs"]["2"].pop("spent_by_txid", None)
        fx["origin_bundle"]["voluntary_rebind_bindings"] = []
    return fx


def add_rec(fx: dict[str, Any], seal_txid: str, txid: str, h: int, commitment: str) -> None:
    fx["chain"]["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = txid
    fx["chain"]["txs"][txid] = {
        "confirmed_height": h, "inputs": [rm.make_policy_input(seal_txid, 0, fx["_rec_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x0C, commitment).hex(),
        "outputs": {"0": {"script_pubkey_hex": spk(fx["_rec_pol"])}},
    }
    fx["chain"]["block_times"][str(h + 144)] = 1795214900 + (h - 749600)


def rec_binding(fx: dict[str, Any], name: str, reg: dict[str, Any], pol: dict[str, Any], seq: int, supersedes: str) -> dict[str, Any]:
    return {
        "binding_mode": "recovery", "genesis": GEN, "name": name, "network": "main",
        "next_recovery_policy": fx["_rec_pol"], "next_recovery_vout": 0, "origin_id": fx["_oid"],
        "owner_policy": pol, "registration": reg, "seq": seq, "supersedes_binding_id": supersedes,
        "type": "seallink-name-binding/1",
    }


def inp(fx: dict[str, Any], **kw: Any) -> dict[str, Any]:
    d = {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}
    d.update(kw)
    return d


def main() -> int:
    ok = True
    pol3, reg3 = key_pol("b3"), {"txid": h32("b3-reg"), "vout": 0}

    print("== A: T_rec#1 commits a digest nobody can open; not cancelled; valid T_rec#2 supersedes it ==")
    fx = base(749950)
    h1 = h32("digest-without-preimage")
    t1, t2 = h32("trec1"), h32("trec2")
    add_rec(fx, fx["_rec_seal_tx"], t1, 749600, h1)                      # matures at 749744
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg3, pol3, {"link": {"origin": fx["_oid"]}}, first_height=749700, update_height=749710)
    b3 = rec_binding(fx, "id/alice-rescue", reg3, pol3, 3, h1)            # seq = k+2, supersedes = on-chain active_id H1
    add_rec(fx, t1, t2, 749760, sl.object_id(b3))                         # matures at 749904
    fx["origin_bundle"]["recovery_bindings"] = [b3]
    r_a = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("   chain: 0x0c(H1=garbage)@749600 matured@749744 ; 0x0c(H2=id(B_3), supersedes H1, seq 3)@749760 matured@749904 ; tip 749950")
    print("   prose table (SPEC-04:223-225): active_binding(H1,2) -> pending_recovery(H2,3) -> active_binding(B_3) ; reference:", r_a)
    sweep = {ah: run(inp(fx, at_height=ah)) for ah in (749599, 749743, 749744, 749904)}
    print("   at_height sweep:", sweep)
    ok = ok and r_a == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and sweep[749599] == ("ADMIT_AUTONOMOUS", None) and sweep[749904] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")

    print("== B: T_rec#1 preimage is known but its target FIRSTUPDATE confirmed one block AFTER T_rec ==")
    fx = base(749950)
    pol2, reg2 = key_pol("b2-late"), {"txid": h32("b2-late-reg"), "vout": 0}
    fx["chain"]["names"]["id/alice-late"] = sv.make_name_history(
        "id/alice-late", reg2, pol2, {"link": {"origin": fx["_oid"]}}, first_height=749601, update_height=749610)
    b2 = rec_binding(fx, "id/alice-late", reg2, pol2, 2, fx["_b1_id"])
    add_rec(fx, fx["_rec_seal_tx"], t1, 749600, sl.object_id(b2))
    fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
        "id/alice-rescue", reg3, pol3, {"link": {"origin": fx["_oid"]}}, first_height=749700, update_height=749710)
    b3 = rec_binding(fx, "id/alice-rescue", reg3, pol3, 3, sl.object_id(b2))
    add_rec(fx, t1, t2, 749760, sl.object_id(b3))
    fx["origin_bundle"]["recovery_bindings"] = [b2, b3]
    r_b1 = run(inp(fx, expect_active_name="id/alice-rescue"))
    fx["origin_bundle"]["recovery_bindings"] = [b3]
    r_b2 = run(inp(fx, expect_active_name="id/alice-rescue"))
    print("   bundle = {B_2 (FIRSTUPDATE@749601 > h_rec=749600), B_3}:", r_b1)
    print("   bundle = {B_3} (B_2 JSON withheld)                     :", r_b2, " <- verdict depends on presented JSON, never recoverable")
    ok = ok and r_b1 == ("REFUSE", "ORIGIN_BINDING_INVALID") and r_b2 == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")

    print("== C: honest rescue of a pending 0x13 (h_13=749500, D=144): T_rec(supersedes B_1, seq 2) one block late ==")
    res_c: dict[int, tuple[str, str | None]] = {}
    for h_rec in (749643, 749644):
        fx = base(749950, keep_0x13=True)
        fx["chain"]["names"]["id/alice-rescue"] = sv.make_name_history(
            "id/alice-rescue", reg3, pol3, {"link": {"origin": fx["_oid"]}}, first_height=749600, update_height=749610)
        b3 = rec_binding(fx, "id/alice-rescue", reg3, pol3, 2, fx["_b1_id"])
        add_rec(fx, fx["_rec_seal_tx"], t1, h_rec, sl.object_id(b3))
        fx["origin_bundle"]["recovery_bindings"] = [b3]
        res_c[h_rec] = run(inp(fx, expect_active_name="id/alice-rescue"))
        print(f"   T_rec confirmed @{h_rec} ({'last block of the 0x13 window -> intercept' if h_rec == 749643 else 'h_13+D: 0x13 matured first'}):", res_c[h_rec])
    ok = ok and res_c[749643] == ("ADMIT_AUTONOMOUS", None) and res_c[749644] == ("REFUSE", "ORIGIN_BINDING_INVALID")

    print("== D: contrast - self-describing 0x13 with forged/withheld B_2 is rescued by 0x0c without intermediate JSON ==")
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    cd = cases["d17-dec2-0x13-forged-b2-rescued-by-0x0c-hidden-admit"]
    r_d = bss.execute_security_case(cd)
    print("   published d17-dec2-0x13-forged-b2-rescued-by-0x0c-hidden-admit:", r_d)
    ok = ok and r_d == ("ADMIT_AUTONOMOUS", None)

    print("== E: SPEC-04:62 says 'burning recovery' (B_k keeps admitting); published vectors say ORIGIN_BINDING_INVALID ==")
    line62 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").splitlines()[61]
    adr = (REPO / "decisions" / "ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md").read_text(encoding="utf-8").splitlines()
    has_62 = "burning recovery on `recovery_seal` if absent, non-self-funded, or mismatched" in line62
    has_adr25 = "Refusing `ORIGIN_BINDING_INVALID` on malformed `0x0c` (instead of burn recovery)" in adr[24] and "kill-switch" in adr[24]
    has_adr36 = "`FIRSTUPDATE > h_r`, invalid preimage" in adr[35] and "burns only `recovery_seal`" in adr[35]
    print("   SPEC-04:62 contains 'burning recovery on recovery_seal if absent, non-self-funded, or mismatched':", has_62)
    print("   ADR-021:25 lists 'Refusing ORIGIN_BINDING_INVALID ... (instead of burn recovery)' as rejected kill-switch:", has_adr25)
    print("   ADR-021:36 still says FIRSTUPDATE > h_r / invalid preimage 'burns only recovery_seal':", has_adr36)
    for cid in ("d17-b02-recovery-firstupdate-non-self-funded-burns", "d14-b10-0x0c-candidate-firstupdate-after-hr-burned"):
        cv = cases[cid]
        got = bss.execute_security_case(cv)
        print(f"   published {cid}: expected {cv['expected_verdict']} {cv['expected_refusal']} | reference {got}")
        ok = ok and got == ("REFUSE", "ORIGIN_BINDING_INVALID") and cv["expected_refusal"] == "ORIGIN_BINDING_INVALID"
    ok = ok and has_62 and has_adr25 and has_adr36

    print()
    if ok:
        print("CONFIRMED: a matured 0x0c with an unknown/invalid off-chain preimage (or a one-block-late rescue) dead-ends the origin permanently (INCOMPLETE / BINDING_INVALID depending on the presented JSON); no later 0x0c can supersede it, unlike the self-describing 0x13")
        return 0
    print("NOT REPRODUCED: reference behaviour differs from the claim (see output)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
