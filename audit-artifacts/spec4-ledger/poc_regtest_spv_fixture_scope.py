#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
what the Trace 07 "real mined Tier-2 SPV" fixture does and does not demonstrate.

Claims under test
  * conformance/traces-regtest/README.md:10-11  "**Cold Observer Input Boundary (`tools/nc_rpc_adapter.py`):** From Node B RPC ONLY: ...
      real `CAuxPow` + `SegWitNameUpdateProof` block extraction via `getblock`"
  * conformance/traces-regtest/README.md:26     "... + `TrustedHeaderCheckpoint` (`recent_11_times` MTP(11)) + 11 contiguous real mined
      `CAuxPow` block headers ... (plus 2-page cursor split chaining BOTH `next_cursor.owner_policy -> cursor_owner_policy` AND
      `next_header_checkpoint -> trusted_checkpoint` ...)" -> "`ADMIT`"; "2-page ... cursor + `next_header_checkpoint` pagination" -> "`ADMIT` / `ADMIT`"
What holds (positive controls)
  * the committed fixture is internally consistent and verifies with the shipped verifier exactly as recorded: full page, page_1,
    page_2 (cursor + verifier-computed next_header_checkpoint), owner_authored=[False, True, False, True].
What does not
  A. tools/nc_rpc_adapter.py contains no AuxPoW / SegWitNameUpdateProof / Tier-2 code at all; the page, its Merkle branches and the
     AuxPoW objects are assembled by harness-local helpers (run_traces_regtest.py L3366-3378, L3725-3796).
  B. On the regtest-pinned verifier used by the trace the checkpoint is not load-bearing: the same pages ADMIT with no checkpoint,
     with a garbage `epoch_start_time`, and with `minimum_chainwork = 2**255`; page_2 ADMITs without the "chained" checkpoint.
     The harness has no negative control for any of these, so the recorded ADMITs do not evidence checkpoint / chainwork enforcement.
  C. All 11 "real mined CAuxPow" objects are the regtest `CAuxPow::initAuxPow` stub: empty chain/coinbase branches, merkle size 1,
     parent nBits 0; nBits is 0x207fffff throughout (target ~ 2^255), heights 651-661 cross no retarget boundary.
  D. A page fabricated in pure Python (no namecoind, seconds of CPU) is admitted by the identical verifier configuration, so
     "real mined" is a property only SHA256SUMS could carry - and no gate checks SHA256SUMS (see poc_regtest_evidence_ungated.py).

Nothing in the audited checkout is modified and nothing is written. Exit status: 0 iff A-D reproduce and the positive controls hold.
"""
from __future__ import annotations

import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TR = ROOT / "conformance" / "traces-regtest"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import spv_kit as kit  # noqa: E402  (shared audit builders; imports the unmodified tools/ of this checkout)

results: list[bool] = []


def check(ok: bool, msg: str) -> bool:
    print(f"   [{'CONFIRMED' if ok else 'NOT-REPRODUCED'}] {msg}")
    results.append(ok)
    return ok


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def verifier(genesis: str) -> sv.Tier1Verifier:
    # exactly `v_art` of run_trace_07 (run_traces_regtest.py L3566-3570)
    return sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=genesis, operator_min_depth=1, require_jsonschema=True,
                            require_observation_bracket=True, enabled_modules=["core", "artifact-notarization"])


def vd(r) -> str:
    return r.verdict + (f"/{r.refusal_code}" if r.refusal_code else "")


def main() -> int:
    print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.\n")
    fx = json.loads((TR / "trace-07-tier2-spv-fixture.json").read_text(encoding="utf-8"))
    obs = json.loads((TR / "observed-traces.json").read_text(encoding="utf-8"))
    t7 = obs["trace_07_transparency_log_0x14_gatekeeper_and_real_mined_spv"]
    pol0, pol1, tc = fx["expected_initial_owner_policy"], fx["expected_final_owner_policy"], fx["trusted_checkpoint"]
    full, p1, p2 = fx["full_page"], fx["page_1"], fx["page_2"]
    v = verifier(fx["genesis"])

    print("== 0. Positive controls: the committed fixture verifies exactly as recorded ==")
    r_full = v.verify_tier2_name_history_page(copy.deepcopy(full), pol0, trusted_checkpoint=tc)
    r_p1 = v.verify_tier2_name_history_page(copy.deepcopy(p1), pol0, trusted_checkpoint=tc)
    r_p2 = v.verify_tier2_name_history_page(copy.deepcopy(p2), pol1, trusted_checkpoint=r_p1.details["next_header_checkpoint"])
    oa = [u["owner_authored"] for u in r_full.details["verified_updates"]]
    ids = [sl.parse_raw_tx(bytes.fromhex(u["tx_hex"]))["txid"] for u in full["updates"]]
    print(f"   full_page -> {vd(r_full)}  owner_authored={oa}  final_owner_policy ok={r_full.details['final_owner_policy'] == pol1}")
    print(f"   page_1 -> {vd(r_p1)}   page_2 (cursor + next_header_checkpoint from page_1) -> {vd(r_p2)}")
    rec = t7["verdicts"]
    consistent = (ids[0] == t7["real_mined_spv_firstupdate_txid"] and ids[1] == t7["real_mined_spv_txid"] and ids[2:] == t7["notary_cold_rotation_p2wsh_2of2_txids"]
                  and [full["updates"][0]["block_height"], full["updates"][-1]["block_height"]] == t7["real_mined_spv_block_range"]
                  and len(full["headers"]) == t7["real_mined_spv_headers_verified"] and fx["genesis"] == obs["node_meta"]["regtest_genesis_hash"])
    check(r_full.verdict == r_p1.verdict == r_p2.verdict == "ADMIT" and oa == fx["expected_owner_authored"] == t7["real_mined_spv_owner_authored"]
          and rec["real_mined_nc28_4step_p2wsh_tier2_spv_page"]["verdict"] == "ADMIT" and rec["real_mined_nc28_2page_p2wsh_tier2_pagination"] == {"page1": "ADMIT", "page2": "ADMIT"}
          and consistent, "fixture is self-consistent, matches observed-traces.json (txids, block range, 11 headers, genesis) and verifies as claimed")
    print()

    print("== A. Who builds the Tier-2 page? ==")
    adapter = (ROOT / "tools" / "nc_rpc_adapter.py").read_text(encoding="utf-8").lower()
    needles = ["auxpow", "segwitnameupdateproof", "coinbase_merkle_branch", "wtxid_branch", "tier2", "chainmerklebranch", "parent_coinbase"]
    hits = {n: adapter.count(n) for n in needles}
    runner = (TR / "run_traces_regtest.py").read_text(encoding="utf-8")
    local = [n for n in ("def _extract_header_proof(", "def _extract_spv_proof(", "def _btc_merkle_branches_from_hashes_le(") if n in runner]
    readme = (TR / "README.md").read_text(encoding="utf-8")
    claim = "**Cold Observer Input Boundary (`tools/nc_rpc_adapter.py`):**" in readme and "real `CAuxPow` + `SegWitNameUpdateProof` block extraction via `getblock`" in readme
    print(f"   occurrences in tools/nc_rpc_adapter.py: {hits}")
    print(f"   harness-local builders present in run_traces_regtest.py: {local}")
    check(claim and not any(hits.values()) and len(local) == 3,
          "README attributes CAuxPow + SegWitNameUpdateProof extraction to the cold-observer adapter; the adapter has none - the harness hand-assembles the page")
    print()

    print("== B. Is the TrustedHeaderCheckpoint load-bearing on the regtest-pinned verifier? ==")
    cases = [
        ("full_page, NO trusted_checkpoint", full, pol0, {}),
        ("full_page, trusted_checkpoint.epoch_start_time := 1", full, pol0, {"trusted_checkpoint": {**tc, "epoch_start_time": 1}}),
        ("full_page, NO checkpoint, minimum_chainwork := 2**255", full, pol0, {"minimum_chainwork": 2**255}),
        ("page_2, NO trusted_checkpoint (the 'next_header_checkpoint -> trusted_checkpoint' chain dropped)", p2, pol1, {}),
    ]
    all_admit = True
    for label, pg, pol, kw in cases:
        r = v.verify_tier2_name_history_page(copy.deepcopy(pg), pol, **kw)
        all_admit &= r.verdict == "ADMIT"
        print(f"   {label:98s} -> {vd(r)}")
    work = sum((1 << 256) // (sl.bits_to_target(struct.unpack_from("<I", bytes.fromhex(h["header_hex"]), 72)[0]) + 1) for h in full["headers"])
    r_badhash = v.verify_tier2_name_history_page(copy.deepcopy(full), pol0, trusted_checkpoint={**tc, "block_hash": "00" * 32})
    r_main = sv.Tier1Verifier(pinned_network="main", require_jsonschema=True, enabled_modules=["core", "artifact-notarization"]).verify_tier2_name_history_page(
        copy.deepcopy(full), pol0, trusted_checkpoint=tc, current_time=2**31)
    print(f"   total chainwork of the 11 headers = {work} (vs. the ignored minimum 2**255)")
    print(f"   controls: wrong checkpoint block_hash -> {vd(r_badhash)};  same page on a main-pinned verifier -> {vd(r_main)}")
    src_t7 = runner[runner.index("def run_trace_07("): runner.index("def _parse_sshsig_armored(")]
    neg_controls = [s for s in ("minimum_chainwork", "current_time", 'trusted_checkpoint=None') if s in src_t7]
    print(f"   Tier-2 negative controls in run_trace_07 (minimum_chainwork / current_time / missing checkpoint): {neg_controls or 'none'}")
    check(all_admit and r_badhash.verdict == "REFUSE" and r_main.verdict == "REFUSE" and not neg_controls,
          "on regtest every recorded Tier-2 ADMIT is independent of the checkpoint / chainwork inputs, and the trace has no negative control for them")
    print()

    print("== C. Shape of the 'real mined CAuxPow' headers ==")
    bits, shapes = set(), set()
    for h in full["headers"]:
        raw = bytes.fromhex(h["header_hex"])
        bits.add(struct.unpack_from("<I", raw, 72)[0])
        ap = h["auxpow"]
        ph = bytes.fromhex(ap["parent_header_hex"])
        shapes.add((len(ap["chain_branch"]), len(ap["coinbase_branch"]), ap["chain_merkle_size"], ap["chain_merkle_nonce"],
                    struct.unpack_from("<I", ph, 72)[0], ph[4:36] == bytes(32), struct.unpack_from("<I", ph, 68)[0]))
    hs = [h["height"] for h in full["headers"]]
    frac = sl.bits_to_target(0x207FFFFF) / 2**256
    print(f"   heights {hs[0]}..{hs[-1]} (retarget boundary inside: {any(x % 2016 == 0 for x in hs[1:])}); distinct nBits: {[hex(b) for b in bits]}; P(random hash meets target) = {frac:.3f}")
    print(f"   distinct (len(chain_branch), len(coinbase_branch), chain_merkle_size, chain_merkle_nonce, parent nBits, parent prev==0, parent nTime): {shapes}")
    check(bits == {0x207FFFFF} and shapes == {(0, 0, 1, 0, 0, True, 0)} and not any(x % 2016 == 0 for x in hs[1:]),
          "regtest-difficulty only: every AuxPoW is the branch-less initAuxPow stub; no retarget, no Merkle-branch or chain-index path is exercised by real data")
    print()

    print("== D. A page fabricated without any node is admitted by the same verifier configuration ==")
    name, rand = "id/t7-notary-1", b"\x07" * 20
    fsk, fpk = kit.key("poc-fabricated-funder")
    sk1, pk1 = kit.key("poc-fabricated-owner-1")
    sk2, pk2 = kit.key("poc-fabricated-owner-2")
    spk1, spk2 = kit.p2wpkh_spk(pk1), kit.p2wpkh_spk(pk2)
    nn = kit.name_new_tx(kit.p2wpkh_spk(fpk), name, rand)
    fu = kit.firstupdate_tx(nn, fsk, fpk, spk1, name, rand, b"{}")       # registered by a third key -> owner_authored False
    u1 = kit.update_tx(fu, 0, sk1, pk1, spk1, name, b"{}")               # owner self-update     -> True
    u2 = kit.update_tx(u1, 0, sk1, pk1, spk2, name, b"{}")               # rotation K1 -> K2     -> False
    u3 = kit.update_tx(u2, 0, sk2, pk2, spk2, name, b"{}")               # new owner self-update -> True
    chain = kit.regtest_chain_start(650)
    kit.extend(chain, 11, step_s=7, txs_at={651: [fu], 652: [u1], 659: [u2], 661: [u3]})
    blk = {b.height: b for b in chain}
    hdrs = [blk[h].header_entry() for h in range(651, 662)]
    ups = [blk[651].proof(0, nn), blk[652].proof(0, fu), blk[659].proof(0, u1), blk[661].proof(0, u2)]
    reg = {"txid": sl.parse_raw_tx(fu)["txid"], "vout": 0}
    forged = kit.page(name, reg, hdrs, ups, genesis=fx["genesis"], limit=10)
    t0 = blk[651].ntime
    ftc = {"block_hash": blk[651].hash_hex, "epoch_start_time": tc["epoch_start_time"], "height": 651, "nbits_hex": "207fffff",
           "recent_11_times": [t0 - 7 * k for k in range(10, -1, -1)]}
    rf = v.verify_tier2_name_history_page(forged, {"kind": "key", "pk": pk1}, trusted_checkpoint=ftc)
    foa = [u["owner_authored"] for u in rf.details.get("verified_updates", [])] if rf.verdict == "ADMIT" else None
    print(f"   fabricated 4-step history for {name!r} at heights 651..661 with a fabricated TrustedHeaderCheckpoint -> {vd(rf)}  owner_authored={foa}")
    check(rf.verdict == "ADMIT" and foa == [False, True, False, True] and rf.details["final_owner_policy"] == {"kind": "key", "pk": pk2},
          "the verifier (correctly, for regtest) admits an offline fabrication of the same shape - authenticity of the fixture rests on SHA256SUMS alone")
    print()

    ok = all(results)
    print("RESULT:", "[CONFIRMED] fixture valid but regtest-scope only; adapter claim wrong; checkpoint/chainwork not evidenced; fabrication indistinguishable" if ok
          else "[NOT-REPRODUCED] at least one expectation above did not hold")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
