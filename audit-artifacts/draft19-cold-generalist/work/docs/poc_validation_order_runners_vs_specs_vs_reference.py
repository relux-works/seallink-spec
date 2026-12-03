#!/usr/bin/env python3
"""DOCS PoC: vectors/RUNNERS.md §3.3 "fixed normative validation order" for the SPEC-03 entrypoints contradicts
SPEC-03 §5/§6, the registry and the reference - different FIRST refusal code on multi-defect inputs, and a different
refusal code for a reused auth nonce.

Claim
-----
vectors/RUNNERS.md:116 - "every domain entrypoint MUST evaluate stages in this fixed order (returning the first
refusal)".
vectors/RUNNERS.md:122 (`verify_auth_challenge` / `verify_auth_upgrade`):
    Wire -> network/genesis (CHAIN_MISMATCH) -> check_chain_observation -> _check_journal ->
    service_id/audience/channel_binding/issued_at..expires_at (AUTH_CHALLENGE_EXPIRED) ->
    nonce anti-replay (INVOKE_REPLAY) -> name + origin gate -> sets.auth proof + signature -> commit
vectors/RUNNERS.md:123 (`verify_owner_command` / `verify_statement`):
    Wire -> network/genesis -> check_chain_observation -> _check_journal -> foreign-verifier ban
    (DEVICE_UNAUTHORIZED) -> time window (INVOKE_TIME_INVALID) -> name ... -> signature ... ->
    statement-cache seq (MANIFEST_ROLLBACK) / nonce (INVOKE_REPLAY) -> commit

spec/SPEC-03-identity-and-custody.md:190 (§6, owner command, "exact deterministic order"): wire -> is_foreign_service
(DEVICE_UNAUTHORIZED) -> (network, genesis) (CHAIN_MISMATCH) -> target_executor -> check_chain_observation -> journal
-> replay (INVOKE_REPLAY) -> window (INVOKE_TIME_INVALID) -> trust_root_pin ...
spec/SPEC-03-identity-and-custody.md:178 (§5, auth challenge): ... network/genesis -> clock_watermark only
(CHAIN_CLOCK_ERROR) -> journal -> stored-challenge equality "AUTH_CHALLENGE_INVALID on any mismatch or unknown/reused
nonce" -> issued_at <= now < expires_at (AUTH_CHALLENGE_EXPIRED) -> signature ...
registry/refusal-codes.json (`AUTH_CHALLENGE_INVALID`): "... reused/unknown nonce ...".
CONFORMANCE.md:40 requires the exact first refusal code.

Second entrypoint family (optional module `artifact-notarization`):
vectors/RUNNERS.md:126 (`verify_artifact_ticket`): Optional-module gate -> journal.check_continuity() ->
    check_chain_observation() -> closed GatekeeperPolicy + bootstrap_expires_at + duplicate trusted_notaries ->
    Wire (seallink-ticket/1) -> target_sha256 == artifact_target_id -> ...
profiles/PROFILE-artifact-v1.md:29 (§2 item 1): "If `journal` is supplied, `journal.check_continuity()` MUST run
    FIRST (JOURNAL_LOST / JOURNAL_FENCED), followed immediately by `check_chain_observation()` ..."; the same item
    places the `bootstrap_expires_at` / duplicate-notary policy refusals (ARTIFACT_POLICY_DENIED) before the proofs.
The reference runs ticket wire + policy schema first, and `target_sha256` before the bootstrap check - here the
REFERENCE disagrees with both normative documents.

Scenario: published security-conformance cases are deep-copied and given a SECOND defect so the order decides the
code; the reference result is compared with what each document's order yields.
"""
import argparse
import copy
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
import build_security_suite as sec  # noqa: E402


def cite(rel: str, pat: str, before: int = 5, after: int = 330) -> int:
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            print(f"  {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            return n
    return 0


print("== RUNNERS.md §3.3 (normative runner contract)")
r0 = cite("vectors/RUNNERS.md", r"every domain entrypoint MUST evaluate stages in this fixed order", 60, 30)
r1 = cite("vectors/RUNNERS.md", r"^\| \*\*`verify_auth_challenge` / `verify_auth_upgrade` \(`SPEC-03 §5`\)\*\*", 0, 420)
r2 = cite("vectors/RUNNERS.md", r"^\| \*\*`verify_owner_command` / `verify_statement` \(`SPEC-03 §3, §6`\)\*\*", 0, 470)
print("== SPEC-03 / registry / CONFORMANCE")
s1 = cite("spec/SPEC-03-identity-and-custody.md", r"checking in exact deterministic order: wire validation", 5, 560)
s2 = cite("spec/SPEC-03-identity-and-custody.md", r"\(`AUTH_CHALLENGE_INVALID` on any mismatch or unknown/reused nonce\), verifies `issued_at <= now < expires_at` \(`AUTH_CHALLENGE_EXPIRED`\)", 5, 5)
s3 = cite("spec/SPEC-03-identity-and-custody.md", r"checks \*\*unconditional `clock_watermark` monotonicity even on provisional key-only auth\*\*", 60, 60)
g1 = cite("registry/refusal-codes.json", r'"code": "AUTH_CHALLENGE_INVALID"', 5, 230)
c1 = cite("CONFORMANCE.md", r"MUST emit the exact first refusal code", 40, 60)

suite = {c["id"]: c for c in json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]}
run = sec.execute_security_case
rows = []


def probe(label, case, runners_says, spec_says):
    got = run(case)
    rows.append((label, got, runners_says, spec_says))
    print(f"  {label}\n      reference -> {got} | RUNNERS §3.3 order -> {runners_says} | normative prose -> {spec_says}")


print("\n== Multi-defect probes (published case + one extra defect)")
a = copy.deepcopy(suite["branch-oc-chain-mismatch"])          # wrong genesis
a["inputs"]["is_foreign_service"] = True                       # + foreign verifier
probe("A owner_command: foreign verifier + wrong genesis", a, "CHAIN_MISMATCH", "DEVICE_UNAUTHORIZED")

b = copy.deepcopy(suite["branch-oc-expired"])                  # expired command
b["inputs"]["journal"]["nonces"] = {b["inputs"]["command"]["payload"]["nonce"]: "owner-command"}   # + nonce already consumed
probe("B owner_command: expired + nonce already consumed", b, "INVOKE_TIME_INVALID", "INVOKE_REPLAY")

c = copy.deepcopy(suite["d7-bnd-stmt-not-after-eq-not-before-refuse"])   # expired own-host-only config-section
c["inputs"]["is_foreign_service"] = True                                # + foreign verifier
probe("C statement(config-section): foreign verifier + expired", c, "DEVICE_UNAUTHORIZED", "(order not stated)")

d = copy.deepcopy(suite["bnd-auth-challenge-ttl-exact-120-admit"])
n = next(iter(d["inputs"]["journal"]["auth_nonces"]))
d["inputs"]["journal"]["auth_nonces"][n]["used"] = True                 # nonce already used
probe("D auth_challenge: reused nonce", d, "INVOKE_REPLAY", "AUTH_CHALLENGE_INVALID")

e = copy.deepcopy(suite["bnd-auth-challenge-ttl-exact-120-admit"])      # provisional (no name)
e["inputs"]["chain"]["comparison_peers"] = []                           # chain observation would be CHAIN_UNHEALTHY
probe("E auth_challenge (provisional): zero comparison peers", e, "CHAIN_UNHEALTHY", "ADMIT (clock_watermark only)")

f = copy.deepcopy(suite["d13-c2-auth-salted-bip340-audience-admit"])    # named mode
f["inputs"]["chain"]["comparison_peers"] = []
f["inputs"]["journal"]["auth_nonces"] = {}                              # + unknown nonce
probe("F auth_challenge (named): zero comparison peers + unknown nonce", f, "CHAIN_UNHEALTHY", "AUTH_CHALLENGE_INVALID")

print("\n== verify_artifact_ticket: RUNNERS.md §3.3 + PROFILE-artifact-v1 §2(1) vs reference")
r3 = cite("vectors/RUNNERS.md", r"^\| \*\*`verify_artifact_ticket` \(`PROFILE-artifact-v1 §2`\)\*\*", 0, 330)
p1 = cite("profiles/PROFILE-artifact-v1.md", r"`journal\.check_continuity\(\)` MUST run FIRST", 40, 150)
p2 = cite("profiles/PROFILE-artifact-v1.md", r"if `now >= bootstrap_expires_at`, refuse \*\*`ARTIFACT_POLICY_DENIED`\*\*", 60, 5)
tk = next(c for c in suite.values() if c["runner"] == "artifact_ticket" and c["expected_verdict"] == "ADMIT"
          and c["inputs"]["policy"]["mode"] == "standard" and "journal" not in c["inputs"])
print(f"  base published case {tk['id']} -> {run(tk)}")
g = copy.deepcopy(tk)
g["inputs"]["journal"] = {"journal_id": "ab" * 32, "write_token_active": False}     # fenced replica
g["inputs"]["ticket"].pop("target_sha256")                                          # + schema-invalid ticket
probe("G artifact_ticket: fenced journal + schema-invalid ticket", g, "JOURNAL_FENCED", "JOURNAL_FENCED (journal FIRST)")
h = copy.deepcopy(tk)
h["inputs"]["policy"]["bootstrap_expires_at"] = h["inputs"]["chain"]["now"]          # bootstrap window over
h["inputs"]["ticket"]["target_sha256"] = "00" * 32                                   # + wrong target id
probe("H artifact_ticket: bootstrap expired + wrong target_sha256", h, "ARTIFACT_POLICY_DENIED", "ARTIFACT_POLICY_DENIED (§2 item 1 before proofs)")

exp = {
    "A": ("REFUSE", "DEVICE_UNAUTHORIZED"), "B": ("REFUSE", "INVOKE_REPLAY"), "C": ("REFUSE", "INVOKE_TIME_INVALID"),
    "D": ("REFUSE", "AUTH_CHALLENGE_INVALID"), "E": ("ADMIT", None), "F": ("REFUSE", "AUTH_CHALLENGE_INVALID"),
    "G": ("REFUSE", "WIRE_MEMBER"), "H": ("REFUSE", "TICKET_PROOF_INVALID"),
}
ok = all((r0, r1, r2, r3, p1, p2, s1, s2, s3, g1, c1)) and all(exp[label[0]] == got for label, got, _, _ in rows) \
    and all(got[1] != runners or (got[0] == "ADMIT") for _, got, runners, _ in rows)
diverging = [label[0] for label, got, runners, _ in rows if (got[1] or "ADMIT") != runners]
if ok and len(diverging) == 8:
    print("CONFIRMED: RUNNERS.md §3.3's MUST-order for verify_auth_challenge/upgrade and verify_owner_command/statement yields a "
          "different first refusal (or a different code: INVOKE_REPLAY vs AUTH_CHALLENGE_INVALID) than SPEC-03 §5/§6 and the "
          "reference (probes A-F), and for verify_artifact_ticket the reference runs wire/target checks before the "
          f"journal-FIRST / policy steps mandated by PROFILE-artifact-v1 §2(1) and RUNNERS.md §3.3 (probes G-H): {diverging}")
    sys.exit(0)
print("NOT REPRODUCED: " + str(rows))
sys.exit(1)
