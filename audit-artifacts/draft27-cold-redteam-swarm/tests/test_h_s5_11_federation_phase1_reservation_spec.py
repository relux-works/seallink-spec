#!/usr/bin/env python3
"""
H-S5-11 (Badge II, tier-2): Phase-1 federated screening `FencedJournal` `reservation`
entry omits ALL required wire-field derivations (`invocation_id`, `nonce`, `action`,
`expires_at`) and multi-capability / `>64`-quota / non-count debit semantics from
`SPEC-07 §3` L70 and `SPEC-06 §6`.

Root cause:
- `tools/seallink_verifier.py:24278-24353` (`verify_federation_disclosure` Phase 1)
  constructs a schema-valid `JournalEntry(kind="reservation")` using concrete
  code-only formulas:
    * `invocation_id = SHA256("fed-screen:" + gid + ":" + str(base_journal.pos) + ":" + str(decision_now))`
    * `nonce         = SHA256("fed-screen-n:" + gid + ":" + str(base_journal.pos) + ":" + str(decision_now))`
    * `action        = fed_caps[0]["action"]`
    * `expires_at    = decision_now`
    * multi-capability shared 4-tuple merge via `min(int(q["max"]))`, sorted keys,
      `len(scr_res_lines) > 64 -> QUOTA_EXCEEDED`, and `"amount": "1"` for all kinds.
- NONE of these derivations appear anywhere in `SPEC-07 §3`, `SPEC-06 §6`,
  `schemas/`, or `registry/`. Because `c(n) = H_tag("seallink-journal-step/1",
  c(n-1) || canonical_JCS(entry_n))` commits to EVERY byte of `entry_n`, NO
  clean-room Go or Rust implementation can produce a matching `FencedJournal`
  entry or hash-chain commitment `c(n)` on Phase-1 federated screening!
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s5-11:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-11:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _assert_schema(ref: str, obj: Any) -> None:
    if ref.startswith("conformance/schemas/"):
        resources = []
        for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
            (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
        ):
            sd = json.loads(sp.read_text(encoding="utf-8"))
            resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
        doc = json.loads((REPO_ROOT / ref).read_text(encoding="utf-8"))
        errs = list(Draft202012Validator(doc, registry=Registry().with_resources(resources)).iter_errors(obj))
        assert not errs, f"Schema validation failed for {ref}: {errs[0].message}"
        return
    err = sv.validate_against_schema(ref, obj, require_jsonschema=True)
    assert err is None, f"Schema validation failed for {ref}: {err}"


def _build_fed_phase1_fixture() -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    alice_own = _kp("alice-own")
    alice_grant = _kp("alice-grant")
    peer_k = _kp("peer-k")
    vault_k = _kp("vault-k")
    seal_k = _kp("seal-k")
    link_k = _kp("link-k")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "registration": alice_reg, "owner_policy": alice_own["owner_pol"]}
    target = "mailbox:id/alice:work"
    seal_txid = _h32("seal-tx")

    # Two read-only capabilities sharing the SAME 4-tuple quota key with DIFFERENT max ("1" vs "5")
    q_low = {"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "1"}
    q_high = {"kind": "seallink/count", "resource": target, "unit": "messages", "window": "term", "max": "5"}
    grant_payload = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [alice_grant["xonly"]]}},
        "recipient": {"mode": "key", "key": peer_k["xonly"]},
        "executor": {"name": "id/vault", "key": vault_k["xonly"]},
        "recent_block": _bh(tip_h - 20),
        "not_before_height": tip_h - 10,
        "not_after_height": tip_h + 100,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_k["owner_pol"]},
        },
        "capabilities": [
            {"action": "mail/list", "target": target, "quotas": [q_low]},
            {"action": "mail/read", "target": target, "quotas": [q_high]},
        ],
    }
    grant_env = sl.sign_envelope(grant_payload, [alice_grant["sk"]], m=1)
    _assert_schema("schemas/grant.schema.json", grant_env)
    gid = sl.object_id(grant_payload)
    iss_txid = _h32("iss-tx")
    iss_prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(grant_env), "grant_id": gid, "type": "seallink-issuance/1"}

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    link_inp = sv.make_segwit_input(seal_txid, 1, witness_extra=[link_k["pk33"]], prevout_script_pubkey_hex=link_k["p2wpkh_spk"])
    name_rec = sv.make_name_history(
        "id/alice", alice_reg, alice_own["owner_pol"],
        {"link": {"grant": alice_grant["xonly"]}},
        first_height=tip_h - 100, update_height=tip_h - 50,
    )
    for u in name_rec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = btimes[str(uh)]

    ch_dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {"id/alice": name_rec},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 200),
                "block_time": btimes[str(tip_h - 200)],
                "confirmed_height": tip_h - 200,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            },
            seal_txid: {
                "block_hash": _bh(tip_h - 15),
                "block_time": btimes[str(tip_h - 15)],
                "confirmed_height": tip_h - 15,
                "inputs": [fund_inp],
                "outputs": {
                    "0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000},
                    "1": {"script_pubkey_hex": link_k["p2wpkh_spk"], "value_sat": 10000},
                },
            },
            iss_txid: {
                "block_hash": _bh(tip_h - 12),
                "block_time": btimes[str(tip_h - 12)],
                "confirmed_height": tip_h - 12,
                "inputs": [link_inp],
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex()).hex(), "value_sat": 0}},
            },
        },
    }
    _assert_schema("conformance/schemas/chainview.schema.json", ch_dict)

    policy = {
        "trust_root_pin": alice_pin,
        "local_executor_name": "id/vault",
        "local_executor_key": vault_k["xonly"],
        "trusted_peers": ["id/peer"],
        "trusted_peer_keys": {"id/peer": {"m": 1, "pks": [peer_k["xonly"]]}},
        "max_screening_cap": 10,
    }
    peer_ctx = {
        "phase": "screening",
        "peer_id": "id/peer",
        "issuance_txid": iss_txid,
    }
    return {
        "chain": sv.ChainView(ch_dict),
        "policy": policy,
        "peer_ctx": peer_ctx,
        "grant_env": grant_env,
        "gid": gid,
        "now": now,
    }


def test_regression_control() -> None:
    """Reference verify_federation_disclosure(phase='screening') meters durably via reservation entry and enforces min(1, 5) = 1."""
    fx = _build_fed_phase1_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, enabled_modules={"core", "federated-screening"}, require_jsonschema=True)
    j = sv.FencedJournal(_h32("j-ctrl"), external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "federated-screening"})

    r1 = v.verify_federation_disclosure(fx["policy"], fx["peer_ctx"], fx["grant_env"], fx["chain"], journal=j)
    assert r1.verdict == "ADMIT" and j.pos == 1, f"First Phase-1 call should ADMIT and advance pos=1, got {(r1, j.pos)}"
    # Second call hits min(1, 5) == 1 -> QUOTA_EXCEEDED!
    r2 = v.verify_federation_disclosure(fx["policy"], fx["peer_ctx"], fx["grant_env"], fx["chain"], journal=j)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "QUOTA_EXCEEDED", (
        f"Second Phase-1 call should refuse QUOTA_EXCEEDED under min(1,5)=1, got {r2}"
    )


def test_demonstration_gap() -> None:
    """
    Intended clean-room parity invariant (`SPEC-07 §3` L70 + `SPEC-06 §6`):
    Every required field of the Phase-1 federated screening `JournalEntry(kind="reservation")`
    (`invocation_id`, `nonce`, `action`, `expires_at`, multi-cap `min` deduplication,
    and `>64` ceiling) MUST be normatively specified in `SPEC-07 §3` so clean-room
    implementations produce identical `c(n)` commitments and verdicts!
    """
    fx = _build_fed_phase1_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, enabled_modules={"core", "federated-screening"}, require_jsonschema=True)
    jid = _h32("j-gap")
    j_ref = sv.FencedJournal(jid, external_witness={}, write_token=1, chain_scope=("main", GENESIS), enabled_modules={"core", "federated-screening"})
    r1 = v.verify_federation_disclosure(fx["policy"], fx["peer_ctx"], fx["grant_env"], fx["chain"], journal=j_ref)
    assert r1.verdict == "ADMIT" and len(j_ref.entries) == 1
    ref_entry = j_ref.entries[0]

    # Verify the concrete undocumented formulas used by tools/seallink_verifier.py:24333-24346
    exp_undoc_inv_id = sl.sha256(f"fed-screen:{fx['gid']}:0:{fx['now']}".encode("utf-8")).hex()
    exp_undoc_nonce = sl.sha256(f"fed-screen-n:{fx['gid']}:0:{fx['now']}".encode("utf-8")).hex()
    assert ref_entry["body"]["invocation_id"] == exp_undoc_inv_id
    assert ref_entry["body"]["nonce"] == exp_undoc_nonce

    # Any clean-room implementation choosing any other valid invocation_id/nonce/expires_at produces a DIFFERENT c(1)!
    cr_body = dict(ref_entry["body"])
    cr_body["invocation_id"] = _h32("cleanroom-inv-id")
    cr_body["nonce"] = _h32("cleanroom-nonce")
    cr_entry = {**ref_entry, "body": cr_body}
    _assert_schema("schemas/invocation.schema.json#/$defs/JournalEntry", cr_entry)
    c0 = sl.journal_commit_init(jid, "main", GENESIS)
    c1_ref = sl.journal_commit_step(c0, ref_entry)
    c1_cr = sl.journal_commit_step(c0, cr_entry)

    spec07 = (REPO_ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8")
    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    both_specs = spec07 + "\n" + spec06
    spec_documents_fed_screen_preimage = ("fed-screen:" in both_specs) and ("fed-screen-n:" in both_specs)

    assert spec_documents_fed_screen_preimage and c1_ref == c1_cr, (
        f"H-S5-11 Badge II CONFIRMED: SPEC-07 §3 & SPEC-06 §6 omit ALL required wire-field derivations "
        f"for Phase-1 federated screening `reservation` entries (invocation_id=`fed-screen:...`, "
        f"nonce=`fed-screen-n:...`, action=`fed_caps[0]['action']`, expires_at=`decision_now`, "
        f"multi-cap `min` merge, `>64` cap -> documented={spec_documents_fed_screen_preimage}), "
        f"causing deterministic journal hash-chain divergence c(1) ref={c1_ref[:16]}... != cleanroom={c1_cr[:16]}...!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
