#!/usr/bin/env python3
"""poc_runners_order_rows_d20.py - RUN-03: RUNNERS.md §3.3 "fixed normative validation order" rows (draft.20 text)
vs SPEC-03 §5 / PROFILE-artifact-v1 §2 / published vectors / the reference.

Unlike the draft.19 PoC (which hard-coded draft.19 row predictions), every "RUNNERS prediction" here is DERIVED from
the draft.20 row text by comparing the positions of the stage tokens in the row.

Probes = published case + one extra defect (constructions as in the draft.19 docs PoC):
  A owner_command foreign verifier + wrong genesis      B owner_command expired + nonce consumed
  C statement(config-section) foreign + expired          D auth_challenge reused nonce
  E auth_challenge provisional + zero peers              F auth_challenge named + zero peers + unknown nonce
  G artifact_ticket fenced journal + schema-invalid ticket   H artifact_ticket bootstrap expired + wrong target_sha256
Plus: entrypoints that have NO §3.3 row although vectors pin a stage choice (verify_origin_and_status never runs
check_chain_observation; 7 published vectors depend on that).

Usage: python3 -B poc_runners_order_rows_d20.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root; pass --repo")


def row_line(lines, head):
    for n, l in enumerate(lines, 1):
        if l.startswith(head):
            return n, l
    raise SystemExit(f"row not found: {head}")


def first(row: str, stages: list[tuple[str, str]]) -> str:
    """stages = [(token_in_row, code)]: return the code of the stage whose token appears first in the row."""
    pos = [(row.index(tok), code) for tok, code in stages]
    return min(pos)[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_security_suite as sec  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    lines = (repo / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()
    n_prec = next(n for n, l in enumerate(lines, 1) if "authoritative over this summary table" in l)
    n_auth, r_auth = row_line(lines, "| **`verify_auth_challenge` / `verify_auth_upgrade`")
    n_own, r_own = row_line(lines, "| **`verify_owner_command` / `verify_statement`")
    n_art, r_art = row_line(lines, "| **`verify_artifact_ticket`")
    s03 = (repo / "spec" / "SPEC-03-identity-and-custody.md").read_text(encoding="utf-8").splitlines()
    n_s03 = next(n for n, l in enumerate(s03, 1) if "checks **unconditional `clock_watermark` monotonicity even on provisional key-only auth**" in l)
    s03_178 = s03[n_s03 - 1]
    print(f"vectors/RUNNERS.md:{n_prec}: '... the owning spec/SPEC-*.md and profiles/PROFILE-*.md sections are authoritative over this summary table'")
    print(f"vectors/RUNNERS.md:{n_auth}: {r_auth[:330]}...")
    print(f"vectors/RUNNERS.md:{n_own}: {r_own[:300]}...")
    print(f"vectors/RUNNERS.md:{n_art}: {r_art[:300]}...")
    print(f"spec/SPEC-03-identity-and-custody.md:{n_s03} (auth-challenge) mentions check_chain_observation: {'check_chain_observation' in s03_178}; "
          f"'unknown/reused nonce' -> AUTH_CHALLENGE_INVALID: {'unknown/reused nonce' in s03_178}")

    # RUNNERS predictions derived from the draft.20 row text
    pred = {
        "A": first(r_own, [("`is_foreign_service` (`DEVICE_UNAUTHORIZED`)", "DEVICE_UNAUTHORIZED"), ("`network`/`genesis` (`CHAIN_MISMATCH`)", "CHAIN_MISMATCH")]),
        "B": first(r_own, [("`nonce` replay (`INVOKE_REPLAY`)", "INVOKE_REPLAY"), ("(`INVOKE_TIME_INVALID`)", "INVOKE_TIME_INVALID")]),
        "C": first(r_own, [("`is_foreign_service` (`DEVICE_UNAUTHORIZED`)", "DEVICE_UNAUTHORIZED"), ("(`INVOKE_TIME_INVALID`)", "INVOKE_TIME_INVALID")]),
        "D": "INVOKE_REPLAY" if "nonce anti-replay (`INVOKE_REPLAY`)" in r_auth else "AUTH_CHALLENGE_INVALID",
        "E": "CHAIN_UNHEALTHY" if "& `check_chain_observation`" in r_auth else "ADMIT",
        "F": first(r_auth, [("& `check_chain_observation`", "CHAIN_UNHEALTHY"), ("`expires_at > issued_at` (`AUTH_CHALLENGE_INVALID`)", "AUTH_CHALLENGE_INVALID")]),
        "G": first(r_art, [("`journal.check_continuity()`", "JOURNAL_FENCED"), ("Wire (`seallink-ticket/1`)", "WIRE_MEMBER")]),
        "H": first(r_art, [("`bootstrap_expires_at`", "ARTIFACT_POLICY_DENIED"), ("`target_sha256 == artifact_target_id`", "TICKET_PROOF_INVALID")]),
    }
    prose = {"A": "DEVICE_UNAUTHORIZED (SPEC-03:190)", "B": "INVOKE_REPLAY (SPEC-03:190)", "C": "(not stated)",
             "D": "AUTH_CHALLENGE_INVALID (SPEC-03:178)", "E": "ADMIT (SPEC-03 §5.3: clock_watermark only)",
             "F": "AUTH_CHALLENGE_INVALID (SPEC-03:178, no chain observation)", "G": "JOURNAL_FENCED (PROFILE-artifact §2: journal FIRST)",
             "H": "ARTIFACT_POLICY_DENIED (PROFILE-artifact §2(1))"}

    suite = {c["id"]: c for c in json.loads((repo / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]}
    run = lambda c: sec.execute_security_case(c, require_jsonschema=True)  # noqa: E731
    probes = {}
    a_ = copy.deepcopy(suite["branch-oc-chain-mismatch"]); a_["inputs"]["is_foreign_service"] = True; probes["A"] = a_
    b_ = copy.deepcopy(suite["branch-oc-expired"]); b_["inputs"]["journal"]["nonces"] = {b_["inputs"]["command"]["payload"]["nonce"]: "owner-command"}; probes["B"] = b_
    c_ = copy.deepcopy(suite["d7-bnd-stmt-not-after-eq-not-before-refuse"]); c_["inputs"]["is_foreign_service"] = True; probes["C"] = c_
    d_ = copy.deepcopy(suite["bnd-auth-challenge-ttl-exact-120-admit"]); nn = next(iter(d_["inputs"]["journal"]["auth_nonces"])); d_["inputs"]["journal"]["auth_nonces"][nn]["used"] = True; probes["D"] = d_
    e_ = copy.deepcopy(suite["bnd-auth-challenge-ttl-exact-120-admit"]); e_["inputs"]["chain"]["comparison_peers"] = []; probes["E"] = e_
    f_ = copy.deepcopy(suite["d13-c2-auth-salted-bip340-audience-admit"]); f_["inputs"]["chain"]["comparison_peers"] = []; f_["inputs"]["journal"]["auth_nonces"] = {}; probes["F"] = f_
    tk = next(c for c in suite.values() if c["runner"] == "artifact_ticket" and c["expected_verdict"] == "ADMIT"
              and c["inputs"]["policy"]["mode"] == "standard" and "journal" not in c["inputs"])
    g_ = copy.deepcopy(tk); g_["inputs"]["journal"] = {"journal_id": "ab" * 32, "write_token_active": False}; g_["inputs"]["ticket"].pop("target_sha256"); probes["G"] = g_
    h_ = copy.deepcopy(tk); h_["inputs"]["policy"]["bootstrap_expires_at"] = h_["inputs"]["chain"]["now"]; h_["inputs"]["ticket"]["target_sha256"] = "00" * 32; probes["H"] = h_

    print("\nprobe | RUNNERS.md (draft.20 row) | normative prose | reference")
    diverge = []
    for k in "ABCDEFGH":
        got = run(probes[k])
        g = got[1] or got[0]
        flag = "consistent" if g == pred[k] else "DIVERGES"
        if g != pred[k]:
            diverge.append(k)
        print(f"  {k}: {pred[k]:24s} | {prose[k]:52s} | {g:24s} {flag}")

    m = {c["code"]: c for c in json.loads((repo / "vectors" / "refusal-coverage-matrix.json").read_text(encoding="utf-8"))["cases"]}
    mc = m["AUTH_CHALLENGE_INVALID"]
    used = [v.get("used") for v in mc["inputs"]["journal"]["auth_nonces"].values()]
    print(f"\npublished refusal-coverage-matrix case AUTH_CHALLENGE_INVALID: auth_nonces used={used}, expected_refusal={mc['expected_refusal']}; "
          f"RUNNERS row's nonce anti-replay stage code: {pred['D']}")
    ver = (repo / "tools" / "seallink_verifier.py").read_text(encoding="utf-8").splitlines()
    s = next(i for i, l in enumerate(ver) if l.startswith("    def verify_auth_challenge("))
    e = next(i for i in range(s + 1, len(ver)) if ver[i].startswith("    def "))
    body = ver[s:e]
    obs = [s + 1 + i for i, l in enumerate(body) if "check_chain_observation" in l]
    print(f"tools/seallink_verifier.py:{s + 1}-{e}: verify_auth_challenge returns INVOKE_REPLAY: {any('INVOKE_REPLAY' in l for l in body)}; "
          f"check_chain_observation at line(s) {obs} guarded by: {ver[obs[0] - 2].strip() if obs else '-'}")

    # entrypoints without a row: origin status
    s2 = next(i for i, l in enumerate(ver) if l.startswith("    def verify_origin_and_status("))
    e2 = next(i for i in range(s2 + 1, len(ver)) if ver[i].startswith("    def "))
    calls = any("check_chain_observation" in l for l in ver[s2:e2])
    v = sv.Tier1Verifier()
    pinned = []
    for fn in ("refusal-coverage-matrix.json", "security-conformance.json"):
        for c in json.loads((repo / "vectors" / fn).read_text(encoding="utf-8"))["cases"]:
            if c["runner"] != "origin_status" or not isinstance(c["inputs"].get("chain"), dict):
                continue
            try:
                err = v.check_chain_observation(sv.ChainView(c["inputs"]["chain"]), risk_class=2)
            except Exception:  # noqa: BLE001
                continue
            if err is not None and c.get("expected_refusal") != err:
                pinned.append((c.get("id") or c["code"], err, c.get("expected_verdict", "REFUSE"), c.get("expected_refusal")))
    print(f"\nverify_origin_and_status (tools/seallink_verifier.py:{s2 + 1}-{e2}) calls check_chain_observation: {calls}; §3.3 has no row for it; "
          f"published origin_status vectors whose chain FAILS observation (even at Class 2) yet expect another outcome: {len(pinned)}")
    for p in pinned:
        print(f"    {p[0]}: chain observation -> {p[1]}; vector expects ({p[2]}, {p[3]})")

    still = [k for k in diverge if k in "CDEFGH"]
    if still and used == [True] and mc["expected_refusal"] == "AUTH_CHALLENGE_INVALID" and pinned:
        print(f"\nCONFIRMED: on draft.20 the §3.3 rows still disagree with SPEC-03/PROFILE-artifact and/or the reference in probes {diverge} "
              f"(owner_command probes A/B are now consistent), the auth row's 'nonce anti-replay (INVOKE_REPLAY)' contradicts SPEC-03:178 and the "
              f"published matrix case AUTH_CHALLENGE_INVALID, and {len(pinned)} origin_status vectors pin an unstated 'no chain observation' rule.")
        return 0
    print("\nNOT REPRODUCED: " + str(diverge))
    return 1


if __name__ == "__main__":
    sys.exit(main())
