#!/usr/bin/env python3
"""PoC for BLOCKER-01: 3-Way Irreversible Wire-Format Contradiction on FencedJournal c(0).

Demonstrates that three normative sources define three mutually incompatible
initial hash-chain commitment formulas c(0) for FencedJournal (SL-GRNT-014):
  1. spec/SPEC-06-grants-and-delegation.md:199
     H_tag("seallink-journal/1", journal_id_32B || UTF8(network) || 0x00 || genesis_32B)
  2. vectors/RUNNERS.md:70,210
     SHA256("seallink/journal-init/v1" || journal_id_32B || UTF8(network) || genesis_32B)
  3. tools/seallink_ref.py:168-171 + golden vectors (wire-jcs-and-hashes.json, trace-01, trace-03)
     H_tag("seallink-journal/1", journal_id_32B || genesis_32B || UTF8(network))
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402


def main() -> None:
    vec_path = ROOT / "vectors" / "wire-jcs-and-hashes.json"
    jcv = json.loads(vec_path.read_text(encoding="utf-8"))["journal_commit_vectors"]

    jid = bytes.fromhex(jcv["journal_id"])
    gen = bytes.fromhex(jcv["genesis"])
    net = jcv["network"].encode("utf-8")

    # 1. Normative formula in spec/SPEC-06-grants-and-delegation.md:199
    c0_spec06 = sl.tagged_hash("seallink-journal/1", jid + net + b"\x00" + gen).hex()

    # 2. Normative formula in vectors/RUNNERS.md:70,210
    c0_runners = hashlib.sha256(b"seallink/journal-init/v1" + jid + net + gen).hexdigest()

    # 3. Reference implementation in tools/seallink_ref.py:162-171
    c0_ref = sl.journal_commit_init(jcv["journal_id"], jcv["network"], jcv["genesis"])
    c0_ref_manual = sl.tagged_hash("seallink-journal/1", jid + gen + net).hex()
    c0_vector = jcv["c0"]

    print(f"journal_id = {jcv['journal_id']}")
    print(f"network    = {jcv['network']!r}")
    print(f"genesis    = {jcv['genesis']}")
    print()
    print(f"[1] SPEC-06:199 formula  : {c0_spec06}")
    print(f"[2] RUNNERS.md:70,210    : {c0_runners}")
    print(f"[3] seallink_ref.py:171  : {c0_ref}")
    print(f"[=] wire-jcs vector c0   : {c0_vector}")

    assert c0_ref == c0_ref_manual == c0_vector
    assert len({c0_spec06, c0_runners, c0_ref}) == 3, "Expected 3 distinct c(0) digests"

    # Also verify downstream step-1 commitment diverges under SPEC-06 and RUNNERS.md
    step1_entry = jcv["steps"][0]["entry"]
    assert step1_entry["prev_commitment"] == c0_vector
    step1_expected = jcv["steps"][0]["c_after"]
    step1_from_ref = sl.journal_commit_step(c0_ref, step1_entry)
    step1_from_spec06 = sl.journal_commit_step(
        c0_spec06, {**step1_entry, "prev_commitment": c0_spec06}
    )
    assert step1_from_ref == step1_expected
    assert step1_from_spec06 != step1_expected

    # Check trace-01 step-0 expected_journal_commitment starts from seallink_ref.py c(0) (not SPEC-06)
    import seallink_verifier as sv  # noqa: E402
    t1 = json.loads((ROOT / "vectors" / "trace-01-mail-offline-revoke.json").read_text(encoding="utf-8"))
    t1_j = t1["initial_journal_state"]
    t1_net = t1["initial_chain_state"]["network"]
    t1_gen = t1["initial_chain_state"]["genesis"]
    t1_c0_ref = sl.journal_commit_init(t1_j["journal_id"], t1_net, t1_gen)
    t1_c0_spec06 = sl.tagged_hash(
        "seallink-journal/1",
        bytes.fromhex(t1_j["journal_id"]) + t1_net.encode("utf-8") + b"\x00" + bytes.fromhex(t1_gen),
    ).hex()
    fj = sv.FencedJournal(t1_j["journal_id"], chain_scope=(t1_net, t1_gen))
    assert fj.commitment == t1_c0_ref
    assert fj.commitment != t1_c0_spec06

    print()
    print("CONFIRMED BLOCKER-01: 3-way cryptographic divergence in FencedJournal c(0).")
    print(f"  step-1 c_after (ref/vector): {step1_from_ref}")
    print(f"  step-1 c_after (SPEC-06)   : {step1_from_spec06}")
    print(f"  trace-01 initial_commitment matches seallink_ref.py ({t1_c0_ref[:16]}...), NOT SPEC-06 ({t1_c0_spec06[:16]}...).")


if __name__ == "__main__":
    main()
