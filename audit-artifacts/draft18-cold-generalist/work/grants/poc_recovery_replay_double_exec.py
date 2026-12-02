#!/usr/bin/env python3
"""PoC: SPEC-06 §6.5 attended recovery ("start anew") + unbounded invocation lifetime => a single_use
grant (and any nonce-protected invocation) is executed TWICE by the same executor.

Normative facts checked mechanically below:
  * schemas/invocation.schema.json Invocation.payload: `iat`, `exp` are bare Uint53 -- no bound on exp - iat.
  * SPEC-06 §2.1: only `[iat, exp)` with `iat <= now < exp` (no maximum lifetime anywhere in spec/).
  * SPEC-06 §6.5: "Attended recovery (start anew): Record `recovery` entry with `fenced_at`, wait for a confirmed
    ledger block `boundary` whose `header_time > fenced_at + 7200s` ..., and conservatively treat all pre-fencing
    uncertain reservations as consumed."  The only published recovery fixture
    (security-conformance `d8-g7-11-replay-without-witness-fails-closed-journal-lost`) puts `recovery` at pos 1 of
    a fresh journal, i.e. nonces / SINGLE_USE_CONSUMED closures / terminal receipts of the lost journal are gone.
  * The 7200 s wait therefore only protects invocations whose exp <= fenced_at + 7200; nothing forces that.

Scenario driven through the real reference verifier (tools/seallink_verifier.py):
  1. single_use grant (0x11 branch-0 spend committing content_addr(invocation)), invocation exp = iat + 30 days;
  2. journal J1: Phase 1 + Phase 2 -> ADMIT executed, SINGLE_USE_CONSUMED recorded; replay on J1 -> cached receipt;
  3. J1's store is lost (JOURNAL_LOST); operator performs the normative attended recovery on J2
     (`recovery` at pos 1, `boundary` with header_time > fenced_at + 7200);
  4. the SAME invocation bytes + SAME use_txid are replayed 2 h later -> reference ADMITs a fresh Phase-1
     reservation (single_use: true) and commits a second executed settlement => second effect.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_recovery_replay_double_exec.py
"""
from __future__ import annotations

import copy
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_draft10_suite as bd10  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
_h32 = rm._h32

# ---------------------------------------------------------------- normative text checks
inv_schema = json.loads((ROOT / "schemas/invocation.schema.json").read_text())["$defs"]["Invocation"]["properties"]["payload"]
iat_s, exp_s = inv_schema["properties"]["iat"], inv_schema["properties"]["exp"]
print(f"[schema] Invocation.iat = {iat_s}  Invocation.exp = {exp_s}")
spec_corpus = "".join(p.read_text() for p in (ROOT / "spec").glob("*.md"))
ttl_hits = re.findall(r"exp\s*(?:-|<=)\s*iat|exp\s*<=\s*iat\s*\+|iat\s*\+\s*\d+", spec_corpus)
print(f"[spec] any max-lifetime rule for seallink-invocation/1 (exp - iat / exp <= iat + N): {ttl_hits or 'NONE'}")
s06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text()
rec_line = next(line for line in s06.splitlines() if line.startswith("5. **Attended recovery"))
print(f"[spec] SPEC-06 §6.5: {rec_line[:250]}...")
sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
rec_case = next(c for c in sec if c["id"] == "d8-g7-11-replay-without-witness-fails-closed-journal-lost")
print(f"[vector] only recovery fixture: first entry kind={rec_case['inputs']['entries'][0]['kind']} pos={rec_case['inputs']['entries'][0]['pos']} (fresh journal)")

# ---------------------------------------------------------------- build single_use grant + long-lived invocation
fx = rm._base_invocation_fixture()
now0 = int(fx["chain"]["now"])
inv_p = copy.deepcopy(fx["invocation"]["payload"])
inv_p["exp"] = inv_p["iat"] + 30 * 86400          # 30-day invocation: schema-valid, nothing forbids it
fx["invocation"] = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])
su_pol = {"kind": "branch", "template": "single_use_1_of_2",
          "keys": {"grantee": fx["_keys"]["agent_own"]["comp"], "issuer": fx["_keys"]["alice_seal"]["comp"]}}
su_spk, su_ws = sl.compile_script_policy(su_pol)
su_tx = _h32("poc-rec-su-seal")
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": su_pol, "txid": su_tx, "vout": 0}}
_, gid = bd10._reanchor(fx, gp)
iss_txid = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
fx["chain"]["txs"][su_tx] = {"confirmed_height": 749995, "inputs": [sv.make_segwit_input(_h32("poc-rec-f"), 0)],
                             "outputs": {"0": {"script_pubkey_hex": su_spk.hex()}, "1": {"script_pubkey_hex": rm._spk_hex(fx["_alice_owner_pol"])}}}
fx["chain"]["txs"][iss_txid]["inputs"] = [sv.make_segwit_input(su_tx, 1)]
use_txid = _h32("poc-rec-use")
fx["chain"]["txs"][su_tx]["outputs"]["0"]["spent_by_txid"] = use_txid
fx["chain"]["txs"][use_txid] = {"confirmed_height": 750002,
                                "inputs": [{"prev_txid": su_tx, "prev_vout": 0, "script_sig_hex": "",
                                            "witness": ["30440220" + "11" * 32 + "0220" + "22" * 32 + "01", "", su_ws.hex()]}],
                                "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(fx["invocation"])).hex(), "outputs": {}}
rm.normalize_chain_fixture(fx["chain"])
inv_id = sl.object_id(fx["invocation"]["payload"])


def receipt(chain: dict) -> dict:
    return sl.sign_envelope({"action": "mail/read", "executor_name": "id/mail-host-a", "genesis": GEN, "grant_id": gid,
                             "invocation_id": inv_id, "network": "main", "outcome": "executed", "recorded_at": chain["now"],
                             "result_sha256": _h32("poc-rec-res"), "settlements": [], "tip_hash": chain["tip_hash"],
                             "tip_height": chain["tip_height"], "type": "seallink-receipt/1"}, [fx["_keys"]["host_rcpt"]["sk"]])


v = sv.Tier1Verifier(require_jsonschema=True)
amm = {"folder": "Invoices"}

# ---------------------------------------------------------------- 1st execution on journal J1
ch1 = sv.ChainView(copy.deepcopy(fx["chain"]))
j1 = sv.FencedJournal(_h32("poc-rec-j1"), chain_scope=("main", GEN))
r1 = v.verify_invocation(fx["invocation"], fx["bundle"], ch1, j1, fx["executor_cfg"], use_txid=use_txid,
                         receipt_env_for_cache=receipt(fx["chain"]), actual_message_meta=amm)
kinds1 = [e["kind"] for e in j1.entries]
su_closed = any(e["kind"] == "settlement" and e["body"].get("single_use_consumed") for e in j1.entries)
print(f"\n[J1] first execution: {r1.verdict} outcome={r1.outcome} entries={kinds1} single_use_consumed={su_closed}")
r1b = v.verify_invocation(fx["invocation"], fx["bundle"], ch1, j1, fx["executor_cfg"], use_txid=use_txid, actual_message_meta=amm)
print(f"[J1] replay on intact journal: {r1b.verdict} cached_receipt={r1b.details.get('cached_receipt')} (zero second effect)")

# ---------------------------------------------------------------- storage loss -> normative attended recovery on J2
fenced_at = now0 + 60
later = copy.deepcopy(fx["chain"])
later["now"] = fenced_at + 7300
later["tip_header_time"] = later["now"] - 30
later["tip_first_sight"] = later["now"] - 20
later["tip_median_time_past"] = later["now"] - 600
later["clock_watermark"] = later["now"] - 100
new_tip_h, new_tip_hash = later["tip_height"] + 13, _h32("poc-rec-tip-after-2h")
rm.sync_chain_tip(later, new_tip_h, new_tip_hash)
later["blocks"][new_tip_hash] = new_tip_h
j2 = sv.FencedJournal(_h32("poc-rec-j2"), chain_scope=("main", GEN), write_token=2)
j2.append("recovery", {"fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1})
print(f"\n[J2] after `recovery` entry: check_continuity -> {j2.check_continuity()} (attended wait active)")
j2.append("boundary", {"block_hash": new_tip_hash, "block_height": new_tip_h, "header_time": later["tip_header_time"]})
print(f"[J2] after `boundary` header_time - fenced_at = {later['tip_header_time'] - fenced_at} s > 7200: check_continuity -> {j2.check_continuity()}")
print(f"[J2] invocation still inside its window: iat={inv_p['iat']} <= now={later['now']} < exp={inv_p['exp']}")

ch2 = sv.ChainView(later)
r2 = v.verify_invocation(fx["invocation"], fx["bundle"], ch2, j2, fx["executor_cfg"], use_txid=use_txid,
                         receipt_env_for_cache=receipt(later), actual_message_meta=amm)
res2 = [e for e in j2.entries if e["kind"] == "reservation"]
set2 = [e for e in j2.entries if e["kind"] == "settlement"]
print(f"[J2] replay of the SAME invocation + SAME use_txid: {r2.verdict} {r2.refusal_code} outcome={r2.outcome}")
print(f"[J2] new Phase-1 reservation: {res2[0]['body'] if res2 else None}")
print(f"[J2] second settlement single_use_consumed={set2[0]['body'].get('single_use_consumed') if set2 else None}")

ok = (r1.verdict == "ADMIT" and su_closed and r1b.details.get("cached_receipt") and r2.verdict == "ADMIT"
      and res2 and res2[0]["body"].get("single_use") is True and set2 and not ttl_hits
      and "maximum" not in str(exp_s).lower())
if ok:
    print("\nCONFIRMED: no maximum invocation lifetime exists, so the SPEC-06 §6.5 'start anew' recovery (7200 s wait) lets the same "
          "single_use invocation (same 0x11 use_txid) be admitted and executed a second time by the same executor")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
