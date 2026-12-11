"""D2 PoC (D27-FIX-08, RUNNERS.md:182 'non-FIDO2' removal): device_proof supplied with ANY expected_policy -> DEVICE_UNAUTHORIZED.

Base row: S1 d25m-d-st-device-with-nonfido-exp-policy-refuse (BIP-340 expected_policy + device_proof -> DEVICE_UNAUTHORIZED).
Counterexample: swap expected_policy for a FIDO2 (fido2-es256 + rp_id) policy. Under the removed draft.26 wording a FIDO2
expected_policy escaped step (4); SPEC-03:102 (4) and RUNNERS.md:182 now both require DEVICE_UNAUTHORIZED. No pinned row
covers the FIDO2 variant (missing negative coverage only).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

d2lib.assert_text("vectors/RUNNERS.md", 182, "`root-rotate`/`root-cancel`/`migration-*`/ward/`expected_policy` paths (unconditionally for ANY `expected_policy`, `D27-FIX-08`)")
d2lib.assert_text("spec/SPEC-03-identity-and-custody.md", 102, "ANY `expected_policy` (unconditionally, including FIDO2 `expected_policy`, `D26-FIX-04` / `F-12`)")
t182 = d2lib.text_line("vectors/RUNNERS.md", 182)
assert "non-FIDO2" not in t182

base = d2lib.case(1, "d25m-d-st-device-with-nonfido-exp-policy-refuse")
print("base pinned", d2lib.pinned(base), "got", d2lib.run(base))
fido = copy.deepcopy(base)
# compressed P-256 generator point as a syntactically valid fido2-es256 key
fido["inputs"]["expected_policy"] = {"alg": "fido2-es256", "m": 1, "pks": ["036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"], "rp_id": "example.com"}
got = d2lib.run(fido)
print("FIDO2 expected_policy + device_proof: text DEVICE_UNAUTHORIZED, reference", got)
fido_rows = [c["id"] for c in d2lib.shard(1)["cases"] if c["runner"] == "statement" and "device_proof" in c["inputs"]
             and isinstance(c["inputs"].get("expected_policy"), dict) and str(c["inputs"]["expected_policy"].get("alg", "")).startswith("fido2")]
print("pinned statement rows with FIDO2 expected_policy + device_proof:", fido_rows)
d2lib.verdict(got != ("REFUSE", "DEVICE_UNAUTHORIZED"), "reference matches SPEC-03:102/RUNNERS.md:182 for FIDO2 expected_policy" if got == ("REFUSE", "DEVICE_UNAUTHORIZED") else "divergence")
