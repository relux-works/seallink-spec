"""H-S6-02 - Badge II - tier-3.

The gate accepts a `chain-tested` maturity claim that it cannot check, and that the rulebook says
cannot be earned yet. The rulebook sets these conditions:
- `chain-tested` requires traces 01-09 to run across BOTH clean-room implementations, under regtest
  AND production/mainnet conditions (CONFORMANCE.md:69, SPEC-00:120).
- OQ-006 is still `open` with `Blocks: chain-tested`, and "mainnet propagation remain[s] required
  before `chain-tested` maturity" (OPEN-QUESTIONS.md:16).
- Readers MUST fail closed on open constructs (SPEC-00:115).
- The clean-room allowlist holds vector traces only for trace-01..04 (CONFORMANCE.md:82-84). Traces
  05-09 exist only as reference-tool evidence in conformance/traces-regtest/, so a clean-room Go or
  Rust implementation cannot run them from the allowlist.
- The closed manifest schema and the 11-field attestation payload have no field for chain-tested
  evidence.
CONFORMANCE.md:76 still says the gate "accepts `dual-impl` or `chain-tested`". So for an RC where all
11 decided documents say `chain-tested`, one reading accepts (:76) and the other refuses (:69 bar +
OQ-006 + SPEC-00:115). The reference accepts with only dual-impl/regtest evidence. Tier-3: the
accept outcome is pinned by the explicit sentence at :76 (the text-vs-text conflict is H-S6-01), and
the damage is a maturity label that cannot be verified. No wire verdict changes.

Rulebook: CONFORMANCE.md:69, :76, :82, :84; OPEN-QUESTIONS.md:16; spec/SPEC-00-architecture.md:115, :120;
conformance/schemas/independent-verification.schema.json:72-112, :113-170 (closed attestation + manifest), CONFORMANCE.md:110 (payload fields).
Code: tools/verify_rc1_gate.py:1263 (label check only), :1575; :966-993 (`canonical_attestation_payload`, no
maturity evidence field).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import json
import tempfile

import s6_rc_fixture as fx
import verify_rc1_gate as gate

h.assert_text("CONFORMANCE.md", 69, "All end-to-end traces (`trace-01`–`trace-09`) are executed")
h.assert_text("CONFORMANCE.md", 69, "production/mainnet propagation and fee-competition conditions across **both** independent implementations")
h.assert_text("CONFORMANCE.md", 76, "The gate accepts `dual-impl` or `chain-tested` maturity")
h.assert_text("CONFORMANCE.md", 82, "Clean-room reader allowlist: all 41 files above, all 11 `vectors/*.json` files below")
h.assert_text("OPEN-QUESTIONS.md", 16, "| `OQ-006` | `SPEC-02 §6.3` (`SL-LDGR-013`) | `open` | `chain-tested` |")
h.assert_text("OPEN-QUESTIONS.md", 16, "mainnet propagation remain required before `chain-tested` maturity")
h.assert_text("spec/SPEC-00-architecture.md", 115, "readers MUST fail closed on any unprofiled open construct")
h.assert_text("spec/SPEC-00-architecture.md", 120, "requires all end-to-end traces (`trace-01`–`trace-09`)")

# Traces 05-09 are not part of the clean-room vector corpus; they exist only as reference regtest evidence.
vec_traces = sorted(n for n in gate.PINNED_VECTOR_SUITES if n.startswith("trace-"))
obs = h.load_json("conformance/traces-regtest/observed-traces.json")
obs_traces = sorted(k for k in obs if k.startswith("trace_"))
h.check(
    [n[:8] for n in vec_traces] == ["trace-01", "trace-02", "trace-03", "trace-04"] and len(obs_traces) == 9,
    "SETUP",
    f"allowlisted vector traces = {[n[:8] for n in vec_traces]}; reference-only regtest evidence holds {len(obs_traces)} traces",
)
# The closed manifest has no slot for chain-tested (mainnet / both-implementation trace) evidence.
iv = h.load_json("conformance/schemas/independent-verification.schema.json")["$defs"]
fields = set(iv["IndependentVerificationManifest"]["properties"]) | set(iv["ImplementerAttestation"]["properties"])
EXPECTED_FIELDS = {"tag", "normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "vector_suite_sha256",
                   "live_traces_sha256", "implementations", "language", "status", "repo_commit", "toolchain", "total_cases",
                   "canonical_ndjson_sha256", "attestation_principal", "attestation_sig"}
h.check(fields == EXPECTED_FIELDS and iv["IndependentVerificationManifest"]["additionalProperties"] is False, "SETUP",
        f"closed manifest fields carry no chain-tested evidence: {sorted(fields)}")

with tempfile.TemporaryDirectory(prefix="s6-02-") as td:
    base = pathlib.Path(td)
    root = fx.build_tree(base, "chain-tested")
    rc = fx.SignedRC(base, root)
    ok_ct, why_ct = fx.gate_outcome(lambda: rc.run_gate())
    h.check(
        ok_ct,
        "DEMONSTRATION",
        "RC whose 11/11 decided docs claim `chain-tested` (OQ-006 still open, no mainnet / traces 05-09 Go+Rust evidence "
        f"anywhere in the manifest) PASSES verify_rc1_gate -> {why_ct}",
    )
    for rel in gate.PINNED_MATURITY_DOCS:
        fx.set_maturity(root, rel, "prose")
    ok_p, why_p = fx.gate_outcome(lambda: rc.run_gate())
    h.check(not ok_p and "0/11 passed" in why_p, "CONTROL", "the same RC with `prose` headers is refused (0/11)")
    for rel in gate.PINNED_MATURITY_DOCS:
        fx.set_maturity(root, rel, "dual-impl")
    ok_d, why_d = fx.gate_outcome(lambda: rc.run_gate())
    h.check(ok_d, "CONTROL", f"the same RC with the earned `dual-impl` label passes ({why_d})")

h.done("H-S6-02")
