#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-08 (Badge II, tier-2):
`SPEC-03 §3.1` L95 defines `canonicalize_endpoint(s.endpoint)` (hashed into
`statement-head` `scope_key`, which directly enters `FencedJournal` commitment `c(n)`
and governs `MANIFEST_ROLLBACK` anti-rollback) with an open-ended default-port phrase
("stripping scheme default ports such as `:443` for `https`/`wss`/`blossom` and `:22`
for `ssh`/`sftp`") and a blanket "per RFC 3986 / RFC 5952" reference.
  - Meanwhile `tools/seallink_verifier.py:362-368,505-536` hardcodes a closed 5-entry
    default-port table (omitting built-in `xmpp:5222`) and performs ZERO RFC 3986
    §6.2.2.1 percent-encoding uppercase normalization (`%2f` != `%2F`) and ZERO
    §6.2.2.2 unreserved-character decoding (`%7E` != `~`).
  - A clean-room verifier applying RFC 3986 §6.2.2 / §6.2.3 (e.g. stripping `:5222` on
    `xmpp://example.com:5222/room` or uppercasing `%2f` -> `%2F`) computes a DIFFERENT
    `scope_key`, DIFFERENT `FencedJournal` `c(n)`, and DIFFERENT `MANIFEST_ROLLBACK`
    verdict from `tools/seallink_verifier.py`!
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _make_tb_statement_payload(transport: str, endpoint: str, seq: int = 1) -> dict:
    pk_owner_c = sl.compressed_pubkey(bytes.fromhex("00" * 31 + "01"))
    pk_ed = sl.ed25519_pubkey(bytes.fromhex("00" * 31 + "04"))
    key_alg = "sha256-spki" if transport == "https-tls-spki" else "ed25519"
    key_hex = ("aa" * 32) if key_alg == "sha256-spki" else pk_ed
    payload = {
        "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        "issuer": {
            "name": "id/alice",
            "owner_policy": {"kind": "key", "pk": pk_owner_c},
            "registration": {"txid": "11" * 32, "vout": 0},
        },
        "network": "main",
        "not_after": 1700001000,
        "not_before": 1700000000,
        "seq": seq,
        "statement_kind": "transport-binding",
        "subject": {"endpoint": endpoint, "key_alg": key_alg, "key_hex": key_hex, "transport": transport},
        "type": "seallink-statement/1",
    }
    sk_grant = bytes.fromhex("00" * 31 + "03")
    env = sl.sign_envelope(payload, [sk_grant])
    v = sv.Tier1Verifier(enabled_modules={"core"})
    assert v.verify_wire_bytes(sl.jcs_encode(env))[0] is True, f"Expected wire-valid statement for ({transport}, {endpoint})"
    return payload


def test_regression_control() -> None:
    """Verify Badge II precondition: unmodified tools/seallink_verifier.py canonically collapses
    https:443, trailing '/', and RFC 5952 IPv6 on schema-valid transport-binding statements."""
    p1 = _make_tb_statement_payload("https-tls-spki", "HTTPS://example.com:443/")
    p2 = _make_tb_statement_payload("https-tls-spki", "https://example.com")
    assert sv._statement_subject_scope_key(p1) == sv._statement_subject_scope_key(p2)

    p3 = _make_tb_statement_payload("ssh", "[2606:4700:4700:0:0:0:0:1111]:22")
    p4 = _make_tb_statement_payload("ssh", "[2606:4700:4700::1111]:22")
    assert sv._statement_subject_scope_key(p3) == sv._statement_subject_scope_key(p4)


def test_demonstration_gap() -> None:
    """Assert rulebook precision: SPEC-03 §3.1 L95 must specify a closed default-port table
    (not open-ended 'such as') AND must match RFC 3986 §6.2.2 normalization semantics (or
    explicitly specify that percent-escapes and xmpp:5222 are preserved verbatim)."""
    # Wire-valid built-in xmpp & https statements whose scope_keys diverge under RFC 3986 §6.2.2/§6.2.3
    p_xmpp_port = _make_tb_statement_payload("xmpp", "xmpp://example.com:5222/room")
    p_xmpp_bare = _make_tb_statement_payload("xmpp", "xmpp://example.com/room")
    p_pct_lo = _make_tb_statement_payload("https-tls-spki", "https://example.com/a%2fb")
    p_pct_hi = _make_tb_statement_payload("https-tls-spki", "https://example.com/a%2Fb")
    p_unres_enc = _make_tb_statement_payload("https-tls-spki", "https://example.com/%7Ealice")
    p_unres_raw = _make_tb_statement_payload("https-tls-spki", "https://example.com/~alice")

    # Confirm tools/ produces distinct scope_keys on all three pairs
    assert sv._statement_subject_scope_key(p_xmpp_port) != sv._statement_subject_scope_key(p_xmpp_bare)
    assert sv._statement_subject_scope_key(p_pct_lo) != sv._statement_subject_scope_key(p_pct_hi)
    assert sv._statement_subject_scope_key(p_unres_enc) != sv._statement_subject_scope_key(p_unres_raw)

    spec03 = (REPO_ROOT / "spec" / "SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
    tb_line = next(ln for ln in spec03.splitlines() if "canonicalize_endpoint(s.endpoint)" in ln)
    assert "such as `:443`" not in tb_line, (
        "H-S1-08 CONFIRMED (Badge II): SPEC-03 §3.1 L95 uses open-ended 'stripping scheme default ports "
        "such as `:443` for `https`/`wss`/`blossom` and `:22` for `ssh`/`sftp`' and blanket 'per RFC 3986', "
        "whereas tools/seallink_verifier.py:362-368,505-536 hardcodes ONLY those 5 ports (preserving xmpp:5222) "
        "and skips RFC 3986 §6.2.2.1/§6.2.2.2 (%2f vs %2F, %7E vs ~), causing clean-room scope_key / c(n) divergence!"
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
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)
