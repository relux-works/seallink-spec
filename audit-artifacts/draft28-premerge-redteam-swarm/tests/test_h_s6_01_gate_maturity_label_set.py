"""H-S6-01 - Badge I - tier-2.

The rulebook states two different maturity label sets for the RC/final promotion gate.
CONFORMANCE.md:70 says every non-draft tag MUST carry `- **Evidence / Maturity:** `dual-impl``
and that `tools/verify_rc1_gate.py` "mechanically enforces `11/11` `dual-impl` headers on every
non-draft (`rc` and final) tag". CONFORMANCE.md:76 says "The gate accepts `dual-impl` or
`chain-tested` maturity on each required non-draft document". Take a complete, correctly signed
synthetic `v1.0.0-rc1` tree in which one decided document (SPEC-02) carries `chain-tested`. Under
:70 the gate must refuse it. Under :76 it must accept it. The reference gate accepts it, which is
the reading :70 forbids. This is a contradiction on a release-gate pass/fail outcome, and SPEC-00:113
calls such a release defective. Two smaller points from the same code: the header regex also accepts
any trailing ` (...)` text and tab or multi-space separators after the label, while :70 quotes the
exact header line.

Rulebook: CONFORMANCE.md:70, CONFORMANCE.md:76, spec/SPEC-00-architecture.md:113, :120.
Code: tools/verify_rc1_gate.py:68-71 (MD_MATURITY_LINE_RE), :1263 (`tok not in ("dual-impl", "chain-tested")`),
:1575 (called by verify_rc1_gate on every non-draft tag), :1381-1382 (promotion path); self-test
:2314 deliberately exercises `chain-tested`.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import tempfile

import s6_rc_fixture as fx

h.assert_text("CONFORMANCE.md", 70, "mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag")
h.assert_text("CONFORMANCE.md", 70, "MUST carry `` - **Evidence / Maturity:** `dual-impl` `` at `v1.0.0-rc1`")
h.assert_text("CONFORMANCE.md", 76, "The gate accepts `dual-impl` or `chain-tested` maturity on each required non-draft document")
h.assert_text("spec/SPEC-00-architecture.md", 113, "If prose, schemas, registries, and test vectors disagree, the specification release is defective.")

SPEC02 = "spec/SPEC-02-ledger-and-names.md"

with tempfile.TemporaryDirectory(prefix="s6-01-") as td:
    base = pathlib.Path(td)
    root = fx.build_tree(base, "dual-impl")
    rc = fx.SignedRC(base, root)

    ok_all, why_all = fx.gate_outcome(lambda: rc.run_gate())
    h.check(ok_all, "CONTROL", f"11/11 `dual-impl` signed RC passes the gate ({why_all})")

    fx.set_maturity(root, SPEC02, "chain-tested")
    ok_ct, why_ct = fx.gate_outcome(lambda: rc.run_gate())
    h.check(
        ok_ct,
        "DEMONSTRATION",
        "RC with SPEC-02 `chain-tested` (10/11 `dual-impl`) PASSES verify_rc1_gate, although CONFORMANCE.md:70 says "
        f"the gate enforces 11/11 `dual-impl` (the reference follows :76) -> {why_ct}",
    )

    fx.set_maturity(root, SPEC02, "vectors")
    ok_v, why_v = fx.gate_outcome(lambda: rc.run_gate())
    h.check(not ok_v and "found 'vectors'" in why_v, "CONTROL", "RC with SPEC-02 `vectors` is refused by the gate (both readings agree)")

    fx.set_maturity(root, SPEC02, "dual-impl")
    spec00 = root / "spec/SPEC-00-architecture.md"
    orig = spec00.read_bytes()
    header = b"- **Evidence / Maturity:** `dual-impl`\n"
    h.check(orig.count(header) == 1, "SETUP", "SPEC-00 carries exactly the bare `dual-impl` header line")
    spec00.write_bytes(orig.replace(header, b"- **Evidence / Maturity:**\t`dual-impl` (not yet qualified)\n", 1))
    ok_tr, why_tr = fx.gate_outcome(lambda: rc.run_gate())
    h.check(ok_tr, "DEMONSTRATION", f"secondary: TAB separator + free-form trailing `(...)` text after the label also passes ({why_tr})")
    spec00.write_bytes(orig.replace(header, b"- **Evidence / Maturity:** `dual-impl` -- not yet qualified\n", 1))
    ok_tr2, why_tr2 = fx.gate_outcome(lambda: rc.run_gate())
    h.check(not ok_tr2 and "SPEC-00" in why_tr2, "CONTROL", "a non-parenthesised suffix after the label is still refused")
    spec00.write_bytes(orig)

h.done("H-S6-01")
