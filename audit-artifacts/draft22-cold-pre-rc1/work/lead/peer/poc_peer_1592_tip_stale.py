#!/usr/bin/env python3
"""Peer-corroborated row 1: `d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse` (vectors/security-conformance.json:1592).
Go and Rust clean-room (audit/draft22-cleanroom-{go,rust}) both return REFUSE CHAIN_TIP_STALE; vector expects
REFUSE ORIGIN_STATUS_INCOMPLETE. Text: SPEC-02:183-188 tip_age = max(now - header_time, now - first_sight_time) <= 3600 s
(Class 1 default) else CHAIN_TIP_STALE; RUNNERS:167 runs check_chain_observation BEFORE origin/status logic.
This PoC (a) computes tip_age from the vector, (b) runs the reference on the published case and on controls.
RESULT CONFIRMED = text-derived first refusal (CHAIN_TIP_STALE) != expected row, i.e. the canonical row is not
derivable from the corpus."""
import sys
from ref_probe_lib import cases, run, variant
cid = "d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse"
c = cases()[cid]; ch = c["inputs"]["chain"]
tip_age = max(ch["now"] - ch["tip_header_time"], ch["now"] - ch["tip_first_sight"])
print(f"now={ch['now']} tip_header_time={ch['tip_header_time']} tip_first_sight={ch['tip_first_sight']} clock_watermark={ch.get('clock_watermark')} -> tip_age={tip_age}s (cutoff Class1 3600s)")
print("expected:", c["expected_verdict"], c.get("expected_refusal"))
ref = run(c); print("reference on published case:", ref)
r_fresh = variant(cid, lambda x: x["inputs"]["chain"].__setitem__("tip_first_sight", x["inputs"]["chain"]["now"]))
print("reference with tip_first_sight=now:", r_fresh)
r_stale_hdr = variant(cid, lambda x: x["inputs"]["chain"].__setitem__("tip_header_time", x["inputs"]["chain"]["now"] - 3601))
print("reference with header_time = now-3601 (header-based staleness):", r_stale_hdr)
text_first = "CHAIN_TIP_STALE" if tip_age > 3600 else None
conf = text_first is not None and c.get("expected_refusal") != text_first
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} text-derived first refusal={text_first} vs row expectation {c.get('expected_refusal')}; reference ignores first_sight here: {ref}")
sys.exit(0 if conf else 1)
