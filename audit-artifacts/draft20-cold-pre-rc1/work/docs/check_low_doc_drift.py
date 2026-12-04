#!/usr/bin/env python3
"""Mechanical evidence for the LOW findings DOCS-03 / DOCS-04 / DOCS-05 (read-only, offline).
Each item asserts that the quoted sentence exists AND that the normative artefact / tool / git history says
otherwise. Prints one line per item and a final CONFIRMED / NOT REPRODUCED line.
Usage: python3 -B check_low_doc_drift.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import subprocess
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


ap = argparse.ArgumentParser()
ap.add_argument("--repo")
args = ap.parse_args()
R = Path(args.repo).resolve() if args.repo else find_repo(Path(__file__).resolve().parent)


def t(rel: str) -> str:
    return (R / rel).read_text(encoding="utf-8")


def adr(n: int) -> str:
    return Path(glob.glob(str(R / "decisions" / f"ADR-{n:03d}-*.md"))[0]).relative_to(R).as_posix()


def ln(rel: str, needle: str) -> int:
    for i, line in enumerate(t(rel).splitlines(), 1):
        if needle in line:
            return i
    return 0


items: dict[str, bool] = {}


def item(key: str, ok: bool, msg: str) -> None:
    items[key] = ok
    print(f"[{'X' if ok else ' '}] {key}: {msg}")


inv = json.loads(t("schemas/invocation.schema.json"))
cs = inv["$defs"]["ClosureSubject"]["oneOf"]
role_enum = next(a["properties"]["role"]["enum"] for a in cs if a["properties"]["subject_kind"].get("const") == "role")
has_logseal_kind = any(a["properties"]["subject_kind"].get("const") == "log_seal" for a in cs)
sh = next(a for a in inv["$defs"]["JournalEntry"]["oneOf"] if a["properties"]["kind"].get("const") == "statement-head")
sh_props = sorted(sh["properties"]["body"]["properties"])
a31 = adr(31)
item("DOCS-03a", ln(a31, 'ClosureSubject(role="log_seal")') > 0 and "log_seal" not in role_enum and has_logseal_kind,
     f"{a31}:{ln(a31, 'ClosureSubject(role=')} says ClosureSubject(role=\"log_seal\"); schema role enum={role_enum}, separate subject_kind='log_seal' alternative={has_logseal_kind}")
item("DOCS-03b", ln(a31, "subject_scope_key") > 0 and "subject_scope_key" not in sh_props and "statement_content_addr" not in sh_props
     and ln(adr(22), "`scope_key`, `statement_id`") > 0,
     f"{a31}:{ln(a31, 'subject_scope_key')} statement-head fields subject_scope_key/statement_content_addr; schema statement-head body={sh_props}; "
     f"{adr(22)}:{ln(adr(22), '`scope_key`, `statement_id`')} says scope_key/statement_id")
src = t("tools/seallink_verifier.py")
item("DOCS-03c", ln(adr(11), "verify_auth_entry") > 0 and "def verify_auth_entry" not in src and "def verify_owner_command" in src
     and "verify_owner_command" not in t(adr(11)),
     f"{adr(11)}:{ln(adr(11), 'verify_auth_entry')} lists non-existent entrypoint verify_auth_entry and omits verify_owner_command")
cl = t("CHANGELOG.md").splitlines()[:30]
lab = {
    "ADR-026 FIX-12=seq4096 (CHANGELOG: DEC-3)": ln(adr(26), "`D20-FIX-12` `seq == 4096` MUST `terminal: true`") and any("`D20-DEC-3` (Hard `seq <= 4096` Cap" in x for x in cl),
    "ADR-025 FIX-22=window_only ban (CHANGELOG/SPEC-06: DEC-6; SPEC-03/ADR-022: FIX-22=own-host)": ln(adr(25), "`D20-FIX-22` `window_only` `issuance_txid` ban") and ln("spec/SPEC-06-grants-and-delegation.md", "(`WIRE_MEMBER`, `D20-DEC-6`)") and ln("spec/SPEC-03-identity-and-custody.md", "three exact equalities (`D20-FIX-22`)"),
    "ADR-024/026 DEC-7=16,384 B (CHANGELOG/ADR-010: DEC-9)": ln(adr(24), "`D20-DEC-7` `16,384 B`") and ln(adr(26), "`D20-DEC-7` `16,384 B`") and ln(adr(10), "`D20-DEC-9` `16,384 B`"),
    "FIX-12: ADR-011 rp_id vs ADR-022 trust_root_pin": ln(adr(11), "`D20-FIX-12` unified `expected_rp_id`") and ln(adr(22), "`D20-FIX-12` mandatory local `trust_root_pin`"),
    "FIX-29: GUIDE-01 buried coins vs ADR-033 federated screening": ln("guides/GUIDE-01-custody-and-signers.md", "(`D20-FIX-29`)") and ln(adr(33), "`D20-FIX-29`/`D20-FIX-30` unconditional"),
}
fix_defs = [x for x in cl if re.search(r"`D20-FIX-\d\d`\s*[:(]", x)]
item("DOCS-03d", all(lab.values()), f"conflicting decision-ID labels: {[k for k, v in lab.items() if v]}; CHANGELOG defines D20-FIX ids only as ranges (no per-id list)")
p2a = json.loads(t("conformance/p2a-regtest/observed-result.json"))
item("DOCS-03e", ln(adr(5), "`< 240`-sat negative control") > 0 and p2a.get("p2a_value_sat") == 100000,
     f"{adr(5)}:{ln(adr(5), '`< 240`-sat negative control')} credits conformance/p2a-regtest/ with 240/<240-sat controls; its observed-result.json has p2a_value_sat={p2a.get('p2a_value_sat')}")
rcs = t("schemas/runner-contract.schema.json")
item("DOCS-03g", ln(adr(33), "len(hops) == 1") > 0 and '"route_hops"' in rcs and '"hops"' not in rcs and ln("spec/SPEC-07-services-and-portability.md", "len(route_hops) == 1") > 0,
     f"{adr(33)}:{ln(adr(33), 'len(hops) == 1')} uses field `hops`; SPEC-07:{ln('spec/SPEC-07-services-and-portability.md', 'len(route_hops) == 1')}, CONFORMANCE.md:{ln('CONFORMANCE.md', 'len(route_hops) == 1')} and runner-contract.schema.json use `route_hops`")
ot = json.loads(t("registry/object-types.json"))["types"]
mb = sorted(x["max_bytes"] for x in ot)
item("DOCS-03f", ln("decisions/README.md", "Closed Schemas (`16–128 KB` Ceilings)") > 0 and (mb[0] < 16384 or mb[-1] > 131072),
     f"decisions/README.md:{ln('decisions/README.md', '16–128 KB')} titles ADR-010 '16–128 KB ceilings'; registry max_bytes range {mb[0]}..{mb[-1]} (invocation 1048576, ticket 524288, log-fraud 262144, tier2 4194304)")

# DOCS-04
item("DOCS-04a", ln("CHANGELOG.md", "closing **100%** of all confirmed findings") == 7 and ln("README.md", "closing all confirmed findings from all 10 independent") == 5,
     "CHANGELOG.md:7 / README.md:5 claim 100% closure of draft.19 findings (see FINDINGS §5 for draft.19 items still reproducing: poc_adr_contradicts_normative C/D/E, stale-ADR 8/9, L-10 c/f/h, L-11 L4)")
flo_now = json.loads(t("conformance/floor.json"))["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"]
flo_old = json.loads(subprocess.check_output(["git", "-C", str(R), "show", "v1.0.0-draft.19:conformance/floor.json"], text=True))["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"]
cl_txt = "\n".join(cl)
item("DOCS-04b", ln(adr(38), "get the same killing coverage as the Python reference") > 0 and "`82.7%` (`2973/3596`" in cl_txt and "`42.2%` (`516/1223`" in cl_txt,
     f"{adr(38)}:{ln(adr(38), 'same killing coverage')} says portable vectors give clean-room impls 'the same killing coverage as the Python reference'; CHANGELOG:7 vectors-only = 82.7% verifier / 42.2% ref vs 100% full")
item("DOCS-04c", ln(adr(38), "ratchet strictly upward") > 0 and flo_now < flo_old and not re.search(r"(lower|reduc|decreas)\w*[^.\n]{0,80}floor|floor[^.\n]{0,80}(lower|reduc|decreas)", cl_txt, re.I),
     f"{adr(38)}:{ln(adr(38), 'ratchet strictly upward')} 'floors ratchet strictly upward'; floor.json vectors_only.verifier.all {flo_old} (draft.19) -> {flo_now} (draft.20) with no CHANGELOG statement of the lowering")
bb = t("tools/build_bundle.py")
item("DOCS-04d", ln(".github/workflows/release.yml", "12 Non-Normative Exploratory Draft Profiles") > 0 and "drafts" not in bb and "payment-schemes" not in bb,
     f".github/workflows/release.yml:{ln('.github/workflows/release.yml', '12 Non-Normative Exploratory')}/{ln('.github/workflows/release.yml', 'payment-schemes.json')} advertise drafts + payment-schemes.json in the compiled editions; tools/build_bundle.py includes neither ({adr(14)}:{ln(adr(14), 'Keep the normative release bundle')}, {adr(34)}:{ln(adr(34), 'excluded from the normative bundle')})")

# DOCS-05
item("DOCS-05a", ln("CHANGELOG.md", "renamed `80-byte -> 82-byte`") == 28 and not glob.glob(str(R / "decisions" / "ADR-021-82-byte*")),
     f"CHANGELOG.md:28 'ADR-021 renamed 80-byte -> 82-byte'; actual file {adr(21)}")
item("DOCS-05b", ln("CHANGELOG.md", "0 < (nSequence & 0xFFFF) >= delay_blocks") == 13, "CHANGELOG.md:13 garbled CSV rule '0 < (nSequence & 0xFFFF) >= delay_blocks'")
prof_rows = [l for l in t("profiles/README.md").splitlines() if l.startswith("| [`PROFILE-")]
hdrs = [ [l for l in t(f"profiles/{p}").splitlines()[:8] if "**Status:**" in l][0] for p in ("PROFILE-mail-v1.md", "PROFILE-agent-v1.md", "PROFILE-artifact-v1.md")]
item("DOCS-05c", all("| `decided` |" in r for r in prof_rows) and all("`draft`" in h for h in hdrs),
     "profiles/README.md:7-9 Status `decided` vs PROFILE-*.md headers Status `draft` (README.md:42-49 uses `draft` for all specs)")

print("\nper-item:", {k: v for k, v in items.items()})
if all(items.values()):
    print(f"CONFIRMED: all {len(items)} LOW documentation-drift items reproduce on this tree")
    sys.exit(0)
print(f"NOT REPRODUCED: {[k for k, v in items.items() if not v]}")
sys.exit(1)
