#!/usr/bin/env python3
"""H-08 PoC (LOW): transport endpoint/address validation (SPEC-01:235, D24-FIX-13 F-09).  For transports other than
https/https-tls-spki/nostr the text requires only "a non-forbidden scheme and validated public host" for authority-bearing
`<scheme>://` values (and permits `ssh://` on ssh transports "with a validated public host").  The reference additionally
applies the full HttpsUri/RelayUri grammar to any https:// / wss:// value and refuses userinfo/'#' in every `://` value, so it
refuses e.g. the common honest form `ssh://git@example.org/repo` (public host); the extra checks depend on scheme case.
Built as full wire validation of a signed transport-binding statement (no canonical row covers these forms).
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import sys
from pathlib import Path
try:
    ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
    sys.path.insert(0, str(ROOT / "tools"))
    import seallink_ref as sl, seallink_verifier as sv
    s01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()[234]
    t1 = "with `ssh://` permitted strictly on `transport == \"ssh\"` transport-binding / card transport entries with a validated public host" in s01
    t2 = "any other authority-bearing `<scheme>://` transport endpoint/address MUST carry a non-forbidden scheme and validated public host" in s01
    GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    sk = sl.deterministic_privkey("h08-tb"); own = sl.deterministic_privkey("h08-owner")
    ed = sl.ed25519_pubkey(sl.deterministic_ed25519_seed("h08-ed"))
    v = sv.Tier1Verifier()
    def wire(transport, endpoint, key_alg="ed25519"):
        env = sl.sign_envelope({"genesis": GEN, "issuer": {"name": "id/alice", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(own)},
                                "registration": {"txid": sl.sha256(b"h08-reg").hex(), "vout": 0}}, "network": "main", "not_after": 2000,
                                "not_before": 1000, "seq": 1, "statement_kind": "transport-binding",
                                "subject": {"endpoint": endpoint, "key_alg": key_alg, "key_hex": ed, "transport": transport},
                                "type": "seallink-statement/1"}, [sk])
        ok, res = v.verify_wire_bytes(sl.jcs_encode(env))
        return ("ADMIT", None) if ok else ("REFUSE", res)
    probes = [  # (transport, endpoint, text-literal outcome)
        ("ssh", "ssh://example.org:22", ("ADMIT", None)),
        ("ssh", "ssh://git@example.org/repo", ("ADMIT", None)),          # public host, ssh on ssh transport
        ("matrix", "https://matrix.example.org/_matrix#x", ("ADMIT", None)),
        ("matrix", "https://matrix.example.org/a{b}", ("ADMIT", None)),
        ("matrix", "HTTPS://matrix.example.org/a{b}", ("ADMIT", None)),   # same value, upper-case scheme
        ("ssh", "ssh://10.0.0.5:22", ("REFUSE", "WIRE_STRING")),          # control (canonical d24 vector class)
    ]
    div = 0
    for tr, ep, txt in probes:
        got = wire(tr, ep)
        div += got != txt
        print(f"{'DIVERGE' if got != txt else 'same   '} transport={tr:7s} endpoint={ep:40s} reference={got} text-literal={txt}")
    if t1 and t2 and div:
        print(f"RESULT: CONFIRMED -- {div} transport endpoints refused by the reference under rules the text does not state (incl. honest ssh://git@host); outcome depends on scheme case")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- reference matches text-literal outcomes")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
