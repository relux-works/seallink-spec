#!/usr/bin/env python3
"""Re-check of draft.24 D-04 (log_root_height scoping vectors vacuous; TEA/warm lrh untested) on draft.25.
Mutant M1 = reference with post-break log_root_height scoping removed: Tier1Verifier._log_seal_freeze_for_issuer is
called with log_root_height=None (both the break scan cut-off and the h_cp1 >= h_seg / min_log_root_height scoping are
dropped, so every applicable 0x0b(log_seal) freezes regardless of the log's root height; SPEC-05:105/:110).
In-process monkeypatch, no file edits; the reference is used only as an execution oracle. Every security case whose
verdict flips under M1 discriminates the scoping rule; flips are classified by the path that supplies log_root_height
(cold UTXO spine / TrustedEpochAnchor / warm journal log-head).
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402
import seallink_verifier as SV  # noqa: E402

ATTR = "_log_seal_freeze_for_issuer"
orig = getattr(SV.Tier1Verifier, ATTR)
def unscoped(self, issuer_pin, log_id, chain, journal=None, *, at_height=None, persist_to_journal=False, log_root_height=None):
    return orig(self, issuer_pin, log_id, chain, journal, at_height=at_height, persist_to_journal=persist_to_journal, log_root_height=None)

flips = []; n = 0
for sh, ln, c in C.iter_cases(root):
    s = json.dumps(c["inputs"])
    if "6a05534c4e4b0b" not in s:          # only cases that carry a 0x0b frame somewhere
        continue
    n += 1
    setattr(SV.Tier1Verifier, ATTR, orig)
    r0 = B.execute_security_case(copy.deepcopy(c))
    setattr(SV.Tier1Verifier, ATTR, unscoped)
    try:
        r1 = B.execute_security_case(copy.deepcopy(c))
    finally:
        setattr(SV.Tier1Verifier, ATTR, orig)
    if r0 != r1:
        inp = c["inputs"]
        path = ("TEA" if "trusted_epoch_anchor" in s else "") + ("+warm" if '"log-head"' in s or '"log_heads"' in s else "")
        flips.append((sh, ln, c["id"], c["runner"], r0, r1, path or "cold"))
print("cases carrying a 0x0b frame: %d; verdict flips under M1 (scoping removed): %d" % (n, len(flips)))
for f in flips:
    print("  FLIP %s:%d %-70s [%s] ref=%s M1=%s path=%s" % f)
paths = sorted({f[6] for f in flips})
print("paths covered by discriminating vectors:", paths)
d24ids = {"d24-fix07-pre-theft-log-survives-post-break-0x0b-cold-admit", "d24-fix07-pre-theft-log-survives-post-break-0x0b-tea-admit",
          "d24-fix07-post-break-log-0x0b-freezes-refuse", "d24-fix07-f11-two-custody-breaks-earliest-hseg-admit"}
print("draft.24 D24-FIX-07 vectors among the flips:", sorted(d24ids & {f[2] for f in flips}))
tea = any("TEA" in p for p in paths); warm = any("warm" in p for p in paths)
C.result(not (tea and warm), "TEA-path discriminating=%s, warm-path discriminating=%s, %d flipping vectors" % (tea, warm, len(flips)))
