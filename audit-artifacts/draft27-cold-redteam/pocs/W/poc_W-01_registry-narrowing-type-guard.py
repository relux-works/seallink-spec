#!/usr/bin/env python3
"""W-01 / X-01 — registry/constraints.json prefix/suffix `narrowing_rule` omits the D27-FORK-2 schema-type guard.

Class II (spec-only / clean-room divergence).

Normative prose (SPEC-01 §6.2 table rows `prefix`/`suffix` + D27-FORK-2 note, spec/SPEC-01-wire-and-crypto.md:180-185):
  "eq(x) / in(S') ... strictly when the target argument's declared schema type is `string` — NEVER on
   `uint53` or unknown/untyped fields" ... "MUST fail closed (false / GRANT_CHILD_WIDER) on "uint53" arguments
   ... or on unknown/unregistered argument types".
Machine-readable registry (registry/constraints.json, op=prefix / op=suffix):
  "narrowing_rule": "(child.op == 'prefix' and ...) or (child.op == 'eq' and isinstance(child.operand, str) and
   child.operand.startswith(parent.operand)) or (child.op == 'in' and all(v.startswith(parent.operand) ...))"
  -> no argument-type condition at all.
SL-ARCH-010 (spec/SPEC-00-architecture.md:113): prose/registry disagreement = defective release.

(1) NEGATIVE CONTROL — unmodified reference refuses (tools/seallink_ref.py:3420-3437 narrows_predicate guard,
    tools/seallink_verifier.py:18980-19004 per-action arg_types, unknown -> None -> fail closed):
      * published vector d27-sbug001-uint53-eq-prefix-narrowing-refuse          -> GRANT_CHILD_WIDER
      * rebuilt, signed variants: in-child, suffix-parent, untyped `page`        -> GRANT_CHILD_WIDER
(2) POSITIVE — a spec-literal model that evaluates the registry `narrowing_rule` / `match_rule` strings
    verbatim (pocs/W/_util.py RegistryModel) accepts the very same child capability and then matches the
    JSON integer argument, although the parent template formally matches no integer at all
    => child strictly wider than parent (SL-ARCH-005 / SL-WIRE-017), and admit/refuse split vs. reference.
(3) CONTROL (verifier-LOCAL config, NOT attacker input): declaring `page` as "string" in the executor's own
    action profile removes the guard and the reference ADMITS the identical signed bytes -> the refusal in
    (1) is caused solely by the D27-FORK-2 guard that the registry rule lacks.
(4) Coverage / severity calibration: the registry-literal model fails exactly the two `uint53` rows of
    vectors/constraints-and-schemas.json predicate_narrowing (a port that runs the suite is caught), but NO row or
    invocation vector covers the untyped/unknown case, and RUNNERS.md even defaults `arg_type` to "string".
    The widening is bounded: the child only gains integers whose canonical decimal string satisfies the
    parent's string predicate. => LOW security impact; SL-ARCH-010 release-consistency defect.
Also recorded: Variant 2 (per-argument allowed_where_predicates) is enforced by the reference; Variant 1 (untyped
integer coercion) shows the reference itself follows the registry, not the prose's "schema-typed" condition.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("W-01")
M = U.RegistryModel()

ARGS = {"folder": "Invoices", "page": 10}

# ---------------------------------------------------------------- (0) registry text really lacks the guard
pre = M.rules["prefix"]["narrowing_rule"]
suf = M.rules["suffix"]["narrowing_rule"]
R.check("registry prefix narrowing_rule mentions no arg type", any(t in pre for t in ("arg_type", "uint53", "schema")), False)
R.check("registry suffix narrowing_rule mentions no arg type", any(t in suf for t in ("arg_type", "uint53", "schema")), False)

# ---------------------------------------------------------------- (1) negative controls: reference refuses
pub = H.case("d27-sbug001-uint53-eq-prefix-narrowing-refuse")
R.check("REF published uint53 eq<=prefix", H.run(pub), ("REFUSE", "GRANT_CHILD_WIDER"))

variants = [
    ("uint53 in(['10','12']) <= prefix('1')", {"page": {"prefix": "1"}}, {"page": {"in": ["10", "12"]}}, None),
    ("uint53 eq('10') <= suffix('0')", {"page": {"suffix": "0"}}, {"page": {"eq": "10"}}, None),
    ("UNTYPED page eq('10') <= prefix('1')", {"page": {"prefix": "1"}}, {"page": {"eq": "10"}}, {"folder": "string"}),
]
for i, (lbl, pw, cw, at) in enumerate(variants):
    prof = U.paged_read_profile(at) if at is not None else None
    c = U.depth2_local(pw, cw, ARGS, profile=prof, tag=f"w01-v{i}")
    R.check(f"REF {lbl}", H.run(c), ("REFUSE", "GRANT_CHILD_WIDER"))

# direct library calls (same guard)
R.check("REF narrows_predicate(eq'10' <= prefix'1', uint53)", sl.narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type="uint53"), False)
R.check("REF narrows_predicate(eq'10' <= prefix'1', None)", sl.narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type=None), False)

# ---------------------------------------------------------------- (2) positive: registry-literal model admits
for lbl, pw, cw, _ in [("published", {"page": {"prefix": "1"}}, {"page": {"eq": "10"}}, None)] + variants:
    pcap = {"action": U.PAGED_READ, "target": "t", "where": pw}
    ccap = {"action": U.PAGED_READ, "target": "t", "where": cw}
    narrows = M.capability_narrows(ccap, pcap)
    child_admits = M.where_matches(ccap, ARGS)
    parent_admits = M.where_matches(pcap, ARGS)
    R.check(f"MODEL {lbl}: registry narrowing accepts child", narrows, True)
    R.check(f"MODEL {lbl}: child where admits integer page=10", child_admits, True)
    R.check(f"MODEL {lbl}: parent template admits integer page=10", parent_admits, False)
R.note("=> registry-literal verifier: no GRANT_CHILD_WIDER, Step 11e ADMIT of page=10 that the parent template "
       "itself refuses (INVOKE_CONSTRAINT_FAILED at depth 1) -> child wider than parent; reference: GRANT_CHILD_WIDER")

# ---------------------------------------------------------------- (3) control: guard removed via LOCAL config -> ADMIT
ctl = U.depth2_local({"page": {"prefix": "1"}}, {"page": {"eq": "10"}}, ARGS,
                     profile=U.paged_read_profile({"folder": "string", "page": "string"}), tag="w01-ctl")
R.check("CTRL same signed chain, executor-local arg_types.page='string' (guard off)", H.run(ctl), ("ADMIT", None))
str_ok = H.case("d27-sbug001-string-eq-prefix-narrowing-admit")
R.check("CTRL published string eq<=prefix admits", H.run(str_ok), ("ADMIT", None))

# ---------------------------------------------------------------- conformance-vector coverage of the divergence
import copy  # noqa: E402
import json  # noqa: E402

with open(os.path.join(U.REPO, "vectors", "constraints-and-schemas.json"), encoding="utf-8") as _f:
    _rows = json.load(_f)["predicate_narrowing"]
_model_fail = sorted(r["id"] for r in _rows if M.narrows(r["child"], r["parent"]) is not r["expected"])
R.check("registry-literal model FAILS exactly the uint53 predicate_narrowing rows (suite catches that port)",
        _model_fail, ["d27-sbug001-uint53-eq-prefix-refuse", "d27-sbug001-uint53-in-suffix-refuse"])
R.check("no predicate_narrowing row covers an untyped/unknown arg_type (RUNNERS.md default arg_type='string')",
        sorted({r.get("arg_type", "<default string>") for r in _rows}), ["<default string>", "uint53"])

# ---------------------------------------------------------------- Variant 2: per-argument allowed_where_predicates

_gp = copy.deepcopy(U.rm._base_invocation_fixture()["bundle"]["grants"][0]["payload"])
for where, want in [({"page": {"eq": "1"}}, ("REFUSE", "WIRE_CONSTRAINT")), ({"page": {"prefix": "1"}}, ("REFUSE", "WIRE_CONSTRAINT")),
                    ({"folder": {"prefix": "In"}}, ("ADMIT", None))]:
    g = copy.deepcopy(_gp)
    g["capabilities"] = [{"action": "mail/list", "target": "mailbox:id/alice:work", "where": where}]
    env = sl.sign_envelope(g, [U.rm._kp("alice-grant")["sk"]])
    R.check(f"V2 REF mail/list where={where} (per-argument operator list)",
            H.run({"runner": "raw_wire", "inputs": {"object": env, "expected_type": "seallink-grant/1"}}), want)

# ---------------------------------------------------------------- Variant 1: untyped integer coercion (reference = registry != prose)
_lp = {"org.example/flag": U.local_mailbox_profile()}           # executor-local, argument `n` untyped
_c = U.depth1_inv([{"action": "org.example/flag", "target": "mailbox:id/alice:work", "where": {"n": {"eq": "1"}}}],
                  "org.example/flag", {"n": 1}, local_profiles=_lp, nonce_tag="w01-v1")
R.check("V1 REF matches UNTYPED integer n=1 against eq('1') (prose: only 'schema-typed uint53' -> FAIL)", H.run(_c), ("ADMIT", None))
R.check("V1 registry match_rule agrees with REF (no schema-type condition)", M.match({"eq": "1"}, 1), True)

# Latent library hazard: the reference helper defaults to "string" when no type map is supplied.
R.check("NOTE capability_narrows(arg_types=None) defaults to 'string' (fail-open default, unreachable from verifier)",
        sl.capability_narrows({"action": "a", "target": "t", "where": {"n": {"eq": "10"}}},
                              {"action": "a", "target": "t", "where": {"n": {"prefix": "1"}}}, arg_types=None), True)

R.finish("CLASS II LOW CONFIRMED")
