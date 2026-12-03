#!/usr/bin/env python3
"""DOCS PoC: nine ADR "Decision" statements at tag v1.0.0-draft.19 contradict the normative text / registries /
schemas / tools / vectors of the same tag (commit message of HEAD: "docs(adr): sync ADR-005..ADR-038 ... with
v1.0.0-draft.19").

Each item prints the ADR sentence and the normative counterpart(s) with path:line; items 2 and 5 are additionally
exercised through the reference (registry lookup / published vector).

 1. ADR-010:32  - "the 4 ward-signable envelopes (`contract`, `grant`, `manifest`, `statement`)" at 131,072 B.
                  registry/object-types.json + SPEC-01 §7 Step 7: grant / assent / statement / termination
                  (contract and manifest are 65536).
 2. ADR-006:30  - missing `0x13` `b2_reg_txid` lookups "fail closed `CHAIN_DATA_MISSING`".
                  That code is not in registry/refusal-codes.json; SPEC-04 §6.1 says `ORIGIN_STATUS_INCOMPLETE`.
 3. ADR-020:30  - "Spending a slot seal via `challenger_pk` or `disposer + arbiter` transitions the slot to a
                  durable `halted` state".  SPEC-04 §3.4(4) / SPEC-02 §3.1: the active seal is
                  `either_of_2(guardian, disposer)`; the halt is by `guardian` OR `disposer_pk` alone, and
                  `challenger_pk` "has zero power once activated".
 4. ADR-022:32,37 - statement `seq` anti-rollback "tracked in the caller's local anti-rollback cache rather than
                  bloating `FencedJournal`".  SPEC-03 §3.1 / SPEC-06 §6 / invocation.schema.json: durable
                  `JournalEntry(kind = "statement-head")`.
 5. ADR-028:30  - stale gossip is superseded once `head_state_seq >= gossip.state_seq`.
                  PROFILE-artifact-v1 §2(2) + CONFORMANCE §1.1 + reference: strictly `>`; published vector
                  `d19-mc4-ticket-gossip-state-seq-equal-head-refuse` mandates REFUSE at equality.
 6. ADR-031:29  - `seallink-journal-entry/1` has `wire_role = "local_journal"`.  Registry: `journal_record`.
 7. ADR-014:30  - runner-contract schema "excluded from the embedded normative Markdown bundle (which contains
                  strictly the 14 normative wire schemas)".  tools/build_bundle.py embeds runner-contract AND
                  chainview under "Part V ... (Normative SSOT)".
 8. ADR-005:34  - 240-sat P2A dust floor "plus `< 240`-sat negative control" verified in conformance/p2a-regtest/.
                  That artifact records a 100000-sat anchor and no negative control.
 9. ADR-007:31  - locator registry "Enforces a closed 7-scheme allowlist".  SPEC-01 §7 Step 9b.2 and the registry
                  `$comment`: unrecognized non-forbidden future schemes PASS wire validation (never auto-fetched);
                  the reference accepts `futurescheme://...` (a closed allowlist would refuse `WIRE_STRING`).
"""
import argparse
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))


def adr(n: int) -> str:
    return str(next((ROOT / "decisions").glob(f"ADR-{n:03d}-*.md")).relative_to(ROOT))


def cite(rel: str, pat: str, before: int = 40, after: int = 160) -> int:
    hits = 0
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            print(f"    {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            hits += 1
    return hits


def jline(rel: str, needle: str, start: int = 1) -> int:
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        if n >= start and needle in line:
            return n
    return -1


results = {}
types_rel = "registry/object-types.json"
types = {t["type"]: t for t in json.loads((ROOT / types_rel).read_text(encoding="utf-8"))["types"]}

print("1. ADR-010 ward-envelope list vs registry")
h = cite(adr(10), r"4 ward-signable envelopes \(`contract`, `grant`, `manifest`, `statement`\)", 30, 60)
at131 = sorted(t for t, v in types.items() if v["max_bytes"] == 131072)
for t in ("seallink-contract/1", "seallink-manifest/1", "seallink-grant/1", "seallink-assent/1", "seallink-statement/1", "seallink-termination/1"):
    print(f"    {types_rel}:{jline(types_rel, 'max_bytes', jline(types_rel, chr(34) + t + chr(34)))}: {t} max_bytes={types[t]['max_bytes']}")
cite("spec/SPEC-01-wire-and-crypto.md", r"`131072` for ward-signable", 5, 120)
results[1] = bool(h) and at131 == ["seallink-assent/1", "seallink-grant/1", "seallink-statement/1", "seallink-termination/1"] \
    and types["seallink-contract/1"]["max_bytes"] == 65536 and types["seallink-manifest/1"]["max_bytes"] == 65536

print("2. ADR-006 refusal code for missing b2_reg")
h = cite(adr(6), r"fail closed `CHAIN_DATA_MISSING`", 70, 60)
codes = {c["code"] for c in json.loads((ROOT / "registry/refusal-codes.json").read_text(encoding="utf-8"))["codes"]}
print(f"    registry/refusal-codes.json: 'CHAIN_DATA_MISSING' registered = {'CHAIN_DATA_MISSING' in codes} ({len(codes)} codes)")
h2 = cite("spec/SPEC-04-origin-and-guardianship.md", r"\*\*fail closed `ORIGIN_STATUS_INCOMPLETE`\*\*!", 190, 5)
results[2] = bool(h) and bool(h2) and "CHAIN_DATA_MISSING" not in codes

print("3. ADR-020 who can halt an active guardian slot")
h = cite(adr(20), r"Spending a slot seal via `challenger_pk` or `disposer \+ arbiter` transitions the slot to a \*\*durable `halted`\*\* state", 5, 20)
h2 = cite("spec/SPEC-04-origin-and-guardianship.md", r"Either `guardian` resigns OR `disposer_pk` halts immediately by spending the active slot seal \(`either_of_2`\)", 5, 60)
h3 = cite("spec/SPEC-04-origin-and-guardianship.md", r"`challenger_pk` is absent from `active_policy` and has zero power once activated", 5, 5)
h4 = cite("spec/SPEC-02-ledger-and-names.md", r"active guardian slot \(`guardian OR disposer`\)", 30, 20)
results[3] = bool(h and h2 and h3 and h4)

print("4. ADR-022 statement seq anti-rollback storage")
h = cite(adr(22), r"tracked in the caller's local anti-rollback cache rather than bloating `FencedJournal`", 60, 5)
hb = cite(adr(22), r"`statement\.seq` anti-rollback is caller-maintained outside `FencedJournal`", 60, 5)
h2 = cite("spec/SPEC-03-identity-and-custody.md", r"as \*\*`JournalEntry\(kind = \"statement-head\"\)`\*\*", 150, 60)
h3 = cite("schemas/invocation.schema.json", r'"kind": \{ "const": "statement-head" \}', 5, 5)
results[4] = bool(h and hb and h2 and h3)

print("5. ADR-028 gossip supersession boundary")
h = cite(adr(28), r"`head_state_seq >= gossip\.state_seq`", 110, 20)
h2 = cite("profiles/PROFILE-artifact-v1.md", r"\*\*`head_state_seq > gossip\.state_seq`\*\*", 110, 20)
h3 = cite("CONFORMANCE.md", r"`head_state_seq > gossip\.state_seq`", 60, 5)
h4 = cite("tools/seallink_verifier.py", r"head_sseq is not None and head_sseq > g_sseq", 5, 5)
import build_security_suite as sec  # noqa: E402
suite = {c["id"]: c for c in json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]}
case = suite["d19-mc4-ticket-gossip-state-seq-equal-head-refuse"]
got = sec.execute_security_case(case)
print(f"    vectors/security-conformance.json case {case['id']}: note={case['note'][:120]!r}")
print(f"    oracle verdict at head_state_seq == gossip.state_seq: {got} (expected {(case['expected_verdict'], case['expected_refusal'])})")
results[5] = bool(h and h2 and h3 and h4) and got == ("REFUSE", "ARTIFACT_POLICY_DENIED")

print("6. ADR-031 wire_role of seallink-journal-entry/1")
h = cite(adr(31), r'`wire_role = "local_journal"`', 80, 20)
je = types["seallink-journal-entry/1"]
print(f"    {types_rel}:{jline(types_rel, 'wire_role', jline(types_rel, chr(34) + 'seallink-journal-entry/1' + chr(34)))}: wire_role={je['wire_role']!r}; "
      f"all wire_role values in registry: {sorted({t['wire_role'] for t in types.values()})}")
results[6] = bool(h) and je["wire_role"] == "journal_record"

print("7. ADR-014 bundle schema set")
h = cite(adr(14), r"excluded from the embedded normative Markdown bundle \(which contains strictly the 14 normative wire schemas\)", 80, 5)
h2 = cite("tools/build_bundle.py", r'root / "schemas" / "runner-contract\.schema\.json",', 5, 5)
h3 = cite("tools/build_bundle.py", r'root / "conformance" / "schemas" / "chainview\.schema\.json",', 5, 5)
h4 = cite("tools/build_bundle.py", r"Part V — Formal Wire & Conformance JSON Schemas \(Normative SSOT\)", 15, 5)
results[7] = bool(h and h2 and h3 and h4)

print("8. ADR-005 what conformance/p2a-regtest/ proves")
h = cite(adr(5), r"verified live at the exact `240`-sat dust floor plus `< 240`-sat negative control on two-node `nc28\.0` in `conformance/p2a-regtest/`", 5, 40)
p2a = json.loads((ROOT / "conformance/p2a-regtest/observed-result.json").read_text(encoding="utf-8"))
print(f"    conformance/p2a-regtest/observed-result.json: p2a_value_sat={p2a['p2a_value_sat']}; keys={sorted(p2a)}")
results[8] = bool(h) and p2a["p2a_value_sat"] != 240 and not any("dust" in k or "239" in k or "negative" in k for k in p2a)

print("9. ADR-007 'closed' locator allowlist")
h = cite(adr(7), r"Enforces a closed 7-scheme allowlist", 50, 90)
h2 = cite("spec/SPEC-01-wire-and-crypto.md", r"unrecognized non-forbidden future schemes MUST match strict RFC 3986 lowercase scheme", 5, 110)
h3 = cite("registry/locator-schemes.json", r"unrecognized future schemes pass wire validation but MUST NEVER be auto-fetched", 60, 30)
import seallink_ref as sl  # noqa: E402
probe = {u: sl.validate_locator_uri(u) for u in ("futurescheme://example.org/x", "https://example.org/x", "gopher://example.org/x")}
print(f"    seallink_ref.validate_locator_uri: {probe}")
results[9] = bool(h and h2 and h3) and probe["futurescheme://example.org/x"] is True and probe["gopher://example.org/x"] is False

print("\nper-item:", results)
if all(results.values()):
    print("CONFIRMED: 9 ADR decision statements (ADR-005/006/007/010/014/020/022/028/031) state normative facts that differ from "
          "the registries, schemas, spec prose, tools and a published vector of the same tag")
    sys.exit(0)
print("NOT REPRODUCED: " + str([k for k, v in results.items() if not v]))
sys.exit(1)
