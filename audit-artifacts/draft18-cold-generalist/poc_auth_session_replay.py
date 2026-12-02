#!/usr/bin/env python3
"""Observe unchanged positive fixtures through the stock reference entrypoints.

Use a Python environment with the repository CI requirements installed.
"""
import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as suite
import seallink_verifier as verifier


def observe_accepted_requests(case):
    # Observe the journal returned by the regular read-only conformance run.
    original = verifier.Tier1Verifier.verify_session_open
    rows = []

    def observe(self, envelope, bundle, chain, journal, executor_cfg, **kwargs):
        result = original(self, envelope, bundle, chain, journal, executor_cfg, **kwargs)
        if result.verdict == "ADMIT":
            payload = envelope["payload"]
            body = result.journal_writes[-1]["entry"]["body"]
            key = (body["grant_id"], payload["nonce"])
            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            request_id = hashlib.sha256(encoded).hexdigest()
            rows.append((payload["op"], request_id, journal.nonces[key]))
            state = verifier.FencedJournal.replay_persisted_entries(
                journal.journal_id, journal.entries, chain_scope=journal.chain_scope,
                witness_pos=journal.pos, witness_commitment=journal.commitment,
            )
            assert state.check_continuity() is None
            assert state.nonces[key] == journal.nonces[key]
        return result

    with patch.object(verifier.Tier1Verifier, "verify_session_open", observe):
        assert suite.execute_security_case(case, require_jsonschema=True) == ("ADMIT", None)
    assert [op for op, _, _ in rows] == ["open", "extend", "close"]
    for op, request_id, stored_id in rows:
        print(f"{op} signed_request={request_id} live_and_replayed_nonce_value={stored_id}")
        assert (request_id == stored_id) == (op == "open")


def main():
    cases = {c["id"]: c for c in json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]}
    observe_accepted_requests(cases["d7-obj-session-open-full-lifecycle-admit"])
    positive_cases = (
        "d18-dec6-migration-label-matched-admit",
        "d8-mk-2a-federation-screening-exact-nb-admit",
        "d16-q5-contract-bound-name-recipient-fido2-uv-admit",
        "d17-mut-fido2-service-host-port-1-admit",
        "d17-mut-fido2-service-host-port-65535-admit",
    )
    for case_id in positive_cases:
        actual = suite.execute_security_case(cases[case_id], require_jsonschema=True)
        assert actual == ("ADMIT", None), (case_id, actual)
        print(f"CONTROL {case_id} ADMIT")


if __name__ == "__main__":
    main()
