#!/usr/bin/env python3
"""PoC: remaining contradictions between profiles/drafts/* and SealLink Core v1.0.0-draft.16.

Read-only. Takes no arguments. Locates the repo root from its own path, imports the
reference code without patching it, and for every listed contradiction:

  * re-reads the exact draft line (so a text drift turns the check into NOT-REPRODUCED),
  * runs the draft's literal shape / claim through the real Core schema, the reference
    wire pipeline, or the reference verifier (negative), and
  * runs the Core-correct shape next to it (positive control).

Output: one line per check
    [CONFIRMED|NOT-REPRODUCED] <id> <draft file:line> — <what> || negative: ... | control: ...
followed by informational [VERIFIED-CLEAN|CLEAN-BROKEN] lines for areas checked and found
consistent. Exit status is 0 iff every listed contradiction reproduces AND every control
(including the clean-area checks) passes.

Run:
    .temp/spec4-ledger/venv/bin/python -B audit-artifacts/spec4-ledger/poc_drafts_profile_contradictions.py
"""
import sys

sys.dont_write_bytecode = True

import copy
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as sec  # noqa: E402  (the repo's own vector runner; import has no side effects)

D = "profiles/drafts/"
SSH, SSO, PAY = D + "PROFILE-ssh-v1.md", D + "PROFILE-sso-v1.md", D + "PROFILE-payment-v1.md"
RENT, WAL, COMP = D + "PROFILE-rental-v1.md", D + "PROFILE-wallet-v1.md", D + "PROFILE-compute-v1.md"
SOC, DOM, E2EE = D + "PROFILE-social-v1.md", D + "PROFILE-domain-binding-v1.md", D + "PROFILE-e2ee-messaging-v1.md"
XMPP, BLOB, NAMES = D + "PROFILE-xmpp-v1.md", D + "PROFILE-blob-v1.md", D + "PROFILE-names-v1.md"
README, PSCHEMES = D + "README.md", D + "registry/payment-schemes.json"
ALL_DRAFT_MD = [SSH, SSO, PAY, DOM, E2EE, SOC, RENT, XMPP, WAL, COMP, BLOB, NAMES, README]

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
TXID = "11" * 32
HEX64 = "ab" * 32
SK = [bytes([i]) * 32 for i in range(1, 9)]
CPK = sorted(sl.compressed_pubkey(k) for k in SK)  # valid secp256k1 points, pairwise distinct x
XONLY = sl.xonly_pubkey(SK[0])
ED = sl.ed25519_pubkey(SK[1])
NP = {"name": "id/alice", "owner_policy": {"kind": "key", "pk": CPK[0]}, "registration": {"txid": TXID, "vout": 0}}

V = sv.validate_against_schema
_cache: dict[str, list[str]] = {}
results: list[tuple[bool, str]] = []


def lines(rel: str) -> list[str]:
    if rel not in _cache:
        _cache[rel] = (ROOT / rel).read_text(encoding="utf-8").splitlines()
    return _cache[rel]


def at(rel: str, n: int, *needles: str) -> bool:
    """True iff line n (1-based) of rel contains every needle verbatim."""
    ls = lines(rel)
    return 0 < n <= len(ls) and all(nd in ls[n - 1] for nd in needles)


def jload(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def md_json_blocks(rel: str) -> list[tuple[int, str]]:
    text = (ROOT / rel).read_text(encoding="utf-8")
    return [(text[: m.start()].count("\n") + 2, m.group(1)) for m in re.finditer(r"```json\n(.*?)```", text, re.S)]


def section(rel: str, start_prefix: str, stop_prefixes: tuple[str, ...]) -> str:
    out, on = [], False
    for ln in lines(rel):
        if ln.startswith(start_prefix):
            on = True
        elif on and ln.startswith(stop_prefixes):
            break
        if on:
            out.append(ln)
    return "\n".join(out)


def compile_res(policy) -> str | None:
    try:
        sl.compile_script_policy(policy)
        return None
    except ValueError as exc:
        return str(exc)


WIRE = sv.Tier1Verifier()


def wire(payload: dict) -> str:
    """Reference wire pipeline (SPEC-01 §7) on a validly BIP-340-signed envelope -> 'OK' or refusal code."""
    ok, res = WIRE.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(payload, [SK[0]])))
    return "OK" if ok else str(res)


def report(cid: str, where: str, what: str, neg_ok: bool, neg: str, ctl_ok: bool, ctl: str) -> None:
    ok = bool(neg_ok and ctl_ok)
    tag = "CONFIRMED" if ok else "NOT-REPRODUCED"
    results.append((ok, cid))
    print("[%s] %s %s — %s || negative: %s%s | control: %s%s" % (
        tag, cid, where, what, neg, "" if neg_ok else " (UNEXPECTED)", ctl, "" if ctl_ok else " (CONTROL FAILED)"))


def clean(cid: str, what: str, ok: bool, detail: str = "") -> None:
    results.append((bool(ok), cid))
    print("[%s] %s — %s%s" % ("VERIFIED-CLEAN" if ok else "CLEAN-BROKEN", cid, what, (" || " + detail) if detail else ""))


def profile_section(subject: dict, **extra) -> dict:
    p = {"type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": NP,
         "statement_kind": "profile-section", "subject": subject, "seq": 1, "not_before": 1, "not_after": 2}
    p.update(extra)
    return p


VECTORS = {c["id"]: c for c in jload("vectors/security-conformance.json")["cases"]}


def run_vector(case: dict) -> tuple[str, str | None]:
    return sec.execute_security_case(copy.deepcopy(case))


# =============================================================================================
# D-01  PROFILE-ssh-v1 examples: multisig owner_policy.pks share an x-coordinate (02X / 03X pair)
# =============================================================================================
blk = md_json_blocks(SSH)
l1, raw1 = blk[0]
stmt = json.loads(raw1.replace('"<64hex>"', '"%s"' % TXID)
                      .replace('"02<disposable_csprng_pk>"', '"%s"' % CPK[5])
                      .replace('"<64hex_host_ed25519_pubkey>"', '"%s"' % ED)
                      .replace('"<64hex_host_grant_key>"', '"%s"' % XONLY)
                      .replace('"<128hex_bip340>"', '"%s"' % ("00" * 64)))
pks = stmt["payload"]["issuer"]["owner_policy"]["pks"]
l2, raw2 = blk[1]
host_policy = json.loads(raw2.replace('"<64hex>"', '"%s"' % TXID))
org_pin = host_policy["trusted_orgs"][0]["org_pin"]
neg_compile = compile_res(stmt["payload"]["issuer"]["owner_policy"])
neg_wire = wire(stmt["payload"])
neg_compile2 = compile_res(org_pin["owner_policy"])
fixed = copy.deepcopy(stmt["payload"])
fixed["issuer"]["owner_policy"]["pks"] = [pks[0], pks[1], "03" + "07" * 32]  # proposed replacement key (distinct x)
ctl_wire = wire(fixed)
report(
    "D-01", "%s:43,45 (again :127,129)" % SSH,
    "example multisig owner_policy lists 0201..01 and 0301..01 (same x-coordinate); Core SL-LDGR-004 requires pairwise distinct x",
    at(SSH, 43, "0201010101") and at(SSH, 45, "0301010101") and at(SSH, 127, "0201010101") and at(SSH, 129, "0301010101")
    and len({p[2:] for p in pks}) < len(pks)
    and neg_compile == "CHAIN_SCRIPT_UNSUPPORTED" and neg_wire == "CHAIN_SCRIPT_UNSUPPORTED" and neg_compile2 == "CHAIN_SCRIPT_UNSUPPORTED",
    "compile_script_policy=%s, wire pipeline on signed §2.1 example=%s, §3.2 org_pin compile=%s" % (neg_compile, neg_wire, neg_compile2),
    V("schemas/manifest.schema.json#/$defs/Statement", sl.sign_envelope(stmt["payload"], [SK[0]])) is None and ctl_wire == "OK",
    "same example with 3rd key 0307..07 -> wire pipeline %s (rest of the example is schema-valid)" % ctl_wire,
)

# =============================================================================================
# D-02  PROFILE-ssh-v1: unpinned bare names accepted for root-grant issuers / host resolution
# =============================================================================================
agf = host_policy["allow_grants_from"]
neg_np = [V("schemas/common.schema.json#/$defs/NamePin", n) for n in agf]
neg_ns = [V("schemas/common.schema.json#/$defs/NameStr", n) for n in agf]
report(
    "D-02", "%s:142 (and :93)" % SSH,
    "allow_grants_from[] authorizes root-grant issuers by bare mutable name and KnownHostsCommand treats the registration/owner_policy pin as optional; Core pins (name, registration, owner_policy) everywhere an issuer/provider is trusted",
    at(SSH, 142, '"allow_grants_from": ["id/acme", "id/acme-oncall-lead"]')
    and at(SSH, 93, "optional `registration`/`owner_policy` pin")
    and all(r == "WIRE_MEMBER" for r in neg_np) and all(r is None for r in neg_ns),
    "allow_grants_from=%s -> NamePin schema %s (they are bare NameStr)" % (agf, neg_np),
    V("schemas/common.schema.json#/$defs/NamePin", org_pin) is None
    and at("spec/SPEC-00-architecture.md", 46, "Pins MUST come from local verifier configuration")
    and at("spec/SPEC-07-services-and-portability.md", 15, "an expired and re-registered provider spelling cannot hijack")
    and at("profiles/PROFILE-agent-v1.md", 49, "station_slot_bindings[target]` (`NamePin[]`)"),
    "sibling trusted_orgs[0].org_pin in the same example IS a schema-valid NamePin; Core cites present (SPEC-00:46, SPEC-07:15, PROFILE-agent:49)",
)

# =============================================================================================
# D-03  PROFILE-ssh-v1 Model B: sets.members roles[] confer SSH principals without any grant
# =============================================================================================
core_roles = "`roles[]` is strictly informational metadata conferring zero protocol authorization without an explicit grant or contract"
member_rule = {"mode": "member_class", "operators": [NP]}
report(
    "D-03", "%s:113 (mapping :136-137, direct path :189)" % SSH,
    "role-mapped principals (sre/deploy/audit) are admitted from MemberEntryProof roles[] + identity-link + AuthEntryProof with no seallink-grant/1; Core: roles[] confer zero authorization without an explicit grant or contract",
    at(SSH, 113, "for routine role-mapped principals (`sre`, `audit`)", "`MemberEntryProof`", "`AuthEntryProof`")
    and "seallink-grant" not in lines(SSH)[112]
    and at(SSH, 136, '"ssh.prod.sre": { "principals": ["sre", "deploy"]')
    and at(SSH, 189, "logins without a quota-consuming grant", "`MemberEntryProof`")
    and at("spec/SPEC-03-identity-and-custody.md", 88, core_roles)
    and at("spec/SPEC-03-identity-and-custody.md", 169, "confers zero authority", "bypass grant checks"),
    "draft text present at :113/:136/:189; Core SPEC-03:88 + SPEC-03:169 text present",
    V("schemas/grant.schema.json#/$defs/RecipientRule", member_rule) is None
    and at("spec/SPEC-06-grants-and-delegation.md", 113, "`member_class`", "`MemberEntryProof`"),
    "Core-sanctioned member path = depth-2 grant with RecipientRule(member_class) (schema-valid; SPEC-06:113)",
)

# =============================================================================================
# D-04  PROFILE-ssh-v1 §2.2: Tier-2 SPV offered for a flow that requires an unspent seal
# =============================================================================================
core_only = sv.Tier1Verifier(enabled_modules=["core"]).verify_wire_bytes(sl.jcs_encode({"type": "seallink-tier2-name-history/1"}))
with_mod = sv.Tier1Verifier(enabled_modules=["core", "artifact-notarization"]).verify_wire_bytes(sl.jcs_encode({"type": "seallink-tier2-name-history/1"}))
report(
    "D-04", "%s:94-96" % SSH,
    "KnownHostsCommand may run on a Tier-2 SPV client yet must prove an unspent statement.seal with 'zero possibility of MITM'; Core Tier 2 cannot prove absence of a newer seal spend/name update, is profiled only for artifact-notarization, and its page type is module-gated",
    at(SSH, 94, "or Tier-2 SPV client with `seallink-tier2-name-history/1`")
    and at(SSH, 95, "**unspent `statement.seal`**")
    and at(SSH, 96, "zero possibility of MITM")
    and at("spec/SPEC-02-ledger-and-names.md", 29, "Cannot cryptographically prove", "withhold a newer seal spend or name update", "Profiled for `artifact-notarization`")
    and core_only == (False, "ACTION_UNSUPPORTED"),
    "SPEC-02:29 boundary text present; core-only reference verifier on seallink-tier2-name-history/1 -> %s" % (core_only[1],),
    at("spec/SPEC-02-ledger-and-names.md", 28, "absence of spends or name updates in the active chain and its locally observed mempool")
    and with_mod[1] != "ACTION_UNSUPPORTED",
    "Tier 1 row (SPEC-02:28) does guarantee absence-of-spend; type is recognised only with module artifact-notarization (-> %s on the stub)" % (with_mod[1],),
)

# =============================================================================================
# D-05 / D-06 / D-07  PROFILE-rental-v1 vs the Core contract-bound named-recipient vector
# =============================================================================================
Q5 = VECTORS["d16-q5-contract-bound-name-recipient-fido2-uv-admit"]
ctl_q5 = run_vector(Q5)

c5 = copy.deepcopy(Q5)
g5 = c5["inputs"]["bundle"]["grants"][0]["payload"]
r5 = g5["recipient"]
g5["recipient"] = {"mode": "name", "name_pin": {"name": r5["name"], "registration": r5["registration"], "owner_policy": r5["owner_policy"]}, "min_presence": "uv"}
neg5 = sec.execute_security_case(c5)
neg5_schema = V("schemas/grant.schema.json#/$defs/GrantPayload/properties/recipient", g5["recipient"])
report(
    "D-05", "%s:16" % RENT,
    'literal recipient = {"mode": "name", "name_pin": NamePin, "min_presence": "uv"}; Core recipient(mode=name) is the flat closed object {mode, name, registration, owner_policy, min_presence?}',
    at(RENT, 16, '`recipient = {"mode": "name", "name_pin": NamePin(id/tenant), "min_presence": "uv"}`')
    and neg5 == ("REFUSE", "WIRE_MEMBER") and neg5_schema == "WIRE_MEMBER",
    "Core vector with the draft shape -> %s/%s (schema: %s)" % (neg5[0], neg5[1], neg5_schema),
    ctl_q5 == ("ADMIT", None),
    "unmodified Core vector d16-q5-contract-bound-name-recipient-fido2-uv-admit (flat shape) -> %s" % ctl_q5[0],
)

c6 = copy.deepcopy(Q5)
ct6 = c6["inputs"]["bundle"]["contract"]
ct6["termination"] = {"seal": ct6.pop("seal")}
neg6 = sec.execute_security_case(c6)
cdef = jload("schemas/contract.schema.json")["$defs"]["Contract"]
report(
    "D-06", "%s:18 (2 occurrences)" % RENT,
    "path contract.termination.seal does not exist; the closed Core Contract carries the termination seal at contract.seal (SPEC-05 §2.3/§5)",
    lines(RENT)[17].count("`contract.termination.seal`") == 2
    and neg6 == ("REFUSE", "WIRE_MEMBER")
    and cdef.get("additionalProperties") is False and "termination" not in cdef["properties"],
    "Core vector with contract.termination.seal -> %s/%s; Contract schema has no 'termination' member" % neg6,
    ctl_q5 == ("ADMIT", None) and "seal" in cdef["properties"]
    and at("spec/SPEC-05-contracts-and-credentials.md", 125, "NEVER replaces spending `contract.seal` on chain"),
    "same vector with contract.seal -> %s; SPEC-05:125 names `contract.seal`" % ctl_q5[0],
)

D05 = VECTORS["d7-d05-grant-recipient-not-contract-party-refuse"]
neg7 = run_vector(D05)
parties = Q5["inputs"]["bundle"]["contract"]["parties"]
tenant = Q5["inputs"]["bundle"]["grants"][0]["payload"]["recipient"]
guest = dict(tenant, name="id/guest-cleaner", registration={"txid": "77" * 32, "vout": 0})
match = sv.Tier1Verifier._party_matches_actor
guest_is_party = any(match(p, guest, is_recipient=True) for p in parties)
tenant_is_party = any(match(p, tenant, is_recipient=True) for p in parties)
report(
    "D-07", "%s:19" % RENT,
    "sub-access for a guest/cleaner via depth-2 delegation: the child grant must keep the parent's contract_id, and Core requires the leaf recipient of every contract-bound grant to be a contract party -> CONTRACT_TERMS_MISMATCH for a non-party guest",
    at(RENT, 19, "temporary guest/cleaner code", "uses depth-2 delegation (`SPEC-06 §3`)")
    and at("spec/SPEC-05-contracts-and-credentials.md", 29, "BOTH the grant's `issuer` and its `recipient` MUST correspond to distinct parties listed in `contract.parties[]`")
    and at("spec/SPEC-06-grants-and-delegation.md", 107, "`C.contract_id == P.contract_id`")
    and neg7 == ("REFUSE", "CONTRACT_TERMS_MISMATCH") and not guest_is_party,
    "Core vector d7-d05-grant-recipient-not-contract-party-refuse -> %s/%s; reference _party_matches_actor(guest NamePin)=%s" % (neg7[0], neg7[1], guest_is_party),
    tenant_is_party and ctl_q5 == ("ADMIT", None),
    "tenant (a listed party) matches=%s and its contract-bound grant -> %s" % (tenant_is_party, ctl_q5[0]),
)

# =============================================================================================
# D-08  PROFILE-payment-v1 §1: `subject.body_sha256`
# =============================================================================================
neg8 = wire(profile_section({"section_kind": "org.seallink.payment/endpoints", "visibility": "private", "body_sha256": HEX64}))
ctl8 = wire(profile_section({"section_kind": "org.seallink.payment/endpoints", "visibility": "private"}, body_sha256=HEX64))
report(
    "D-08", "%s:23" % PAY,
    "`subject.body_sha256`: the closed profile-section subject is {section_kind, visibility?}; body_sha256 is a required sibling member of payload",
    at(PAY, 23, "**`subject.body_sha256` MUST be salted**") and neg8 == "WIRE_MEMBER",
    "statement with subject.body_sha256 -> %s" % neg8,
    ctl8 == "OK" and at("spec/SPEC-03-identity-and-custody.md", 100, '`{section_kind: "<reverse-domain>/<slug>", visibility?: "public"\\|"private"}` + `body_sha256`'),
    "payload.body_sha256 + subject{section_kind, visibility:private} -> %s (SPEC-03:100)" % ctl8,
)

# =============================================================================================
# D-09  PROFILE-payment-v1 §4.2: arbiter_or_both with m-of-n party BranchKeySpec
# =============================================================================================
OSP = "schemas/common.schema.json#/$defs/ContractSealScriptPolicy"
mofn = {"m": 2, "pks": sorted(CPK[3:6])}
bad9 = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": mofn, "b": CPK[0], "arbiter": CPK[1]}}
ok9a = {"kind": "branch", "template": "both_of_2", "keys": {"a": CPK[0], "b": mofn}}
ok9b = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": CPK[0], "b": CPK[1], "arbiter": mofn}}
report(
    "D-09", "%s:90-91" % PAY,
    "each party may pick an m-of-n BranchKeySpec (seal_spec_A/B) and the contract_seal may be `arbiter_or_both`; Core arbiter_or_both takes single compressed keys for a and b (only `arbiter` is a BranchKeySpec)",
    at(PAY, 90, "`BranchKeySpec` (`key` or `m-of-n` `P2WSH` with `n <= 5`", "`seal_spec_A` and `seal_spec_B`")
    and at(PAY, 91, "(`both_of_2(seal_spec_A, seal_spec_B)` or `arbiter_or_both`")
    and V(OSP, bad9) == "WIRE_MEMBER" and compile_res(bad9) == "CHAIN_SCRIPT_UNSUPPORTED",
    "arbiter_or_both(a = 2-of-3 seal_spec) -> schema %s, compile %s" % (V(OSP, bad9), compile_res(bad9)),
    V(OSP, ok9a) is None and compile_res(ok9a) is None and V(OSP, ok9b) is None and compile_res(ok9b) is None
    and at("spec/SPEC-02-ledger-and-names.md", 95, "`a, b` single keys; `arbiter` is `BranchKeySpec`"),
    "both_of_2(key, 2-of-3) and arbiter_or_both(key, key, arbiter = 2-of-3) validate and compile (SPEC-02:95)",
)

# =============================================================================================
# D-10  PROFILE-payment-v1 §2 prose vs profiles/drafts/registry/payment-schemes.json
# =============================================================================================
reg = jload(PSCHEMES)
schemes = {s["scheme"]: s for s in reg["traditional_schemes"]}
m10 = re.search(r"New national payment schemes \(([^)]+)\) are modeled in the exploratory companion registry", lines(PAY)[61])
claimed = m10.group(1).split(", ") if m10 else []
norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
hay = [norm(k) + "|" + norm(s["description"]) for k, s in schemes.items()]
present = {n: any(norm(n) in h for h in hay) for n in claimed}
rd = re.search(r"traditional rails \(([^)]*?) via exploratory", lines(README)[12])
readme_ids = sorted(re.findall(r"`([a-z]+)`", rd.group(1).replace("`bank_ids[]`", ""))) if rd else []
report(
    "D-10", "%s:62" % PAY,
    "prose says SEPA Instant, FedNow and FPS 'are modeled' in payment-schemes.json; the registry has no such scheme ids (FedNow is absent altogether)",
    claimed == ["SEPA Instant", "FedNow", "FPS", "Pix", "M-Pesa", "Alipay"]
    and not present.get("FedNow", True) and not present.get("SEPA Instant", True) and not present.get("FPS", True)
    and not any(k in schemes for k in ("fednow", "fps", "sepa-instant", "sepa_instant", "sepainstant")),
    "modeled?: %s; registry scheme ids=%s" % (present, sorted(schemes)),
    all(present.get(n) for n in ("Pix", "M-Pesa", "Alipay")) and readme_ids == sorted(schemes),
    "Pix/M-Pesa/Alipay are present and the drafts README:13 list equals the registry ids",
)

# =============================================================================================
# D-11  PROFILE-wallet-v1: wallet/balance flags vs Core wallet invariants
# =============================================================================================
HDR = ["external_mutation", "discloses_data", "quota_consuming", "allows_executor_ref", "allows_bearer_session", "requires_contract", "require_seal", "risk"]


def action_rows(rel: str) -> dict[str, tuple[int, dict[str, bool | str]]]:
    out = {}
    for n, ln in enumerate(lines(rel), 1):
        m = re.match(r"^\| `([a-z0-9._-]+/[a-z0-9._/-]+)` \|(.*)\|\s*$", ln)
        if not m:
            continue
        cells = [c.strip() for c in m.group(2).split("|")]
        if len(cells) != 8:
            continue
        row: dict[str, bool | str] = {k: c.startswith("`true`") for k, c in zip(HDR[:7], cells[:7])}
        row["risk"] = cells[7]
        out[m.group(1)] = (n, row)
    return out


svc = {s["service_type"]: s for s in jload("registry/service-types.json")["standard_types"]}
wrows = action_rows(WAL)
bal_line, bal = wrows["wallet/balance"]
spend = wrows["wallet/spend"][1]
xrow = action_rows(XMPP)["xmpp/read-archive"][1]
report(
    "D-11", "%s:23" % WAL,
    "wallet/balance sets allows_bearer_session=true, allows_executor_ref=true, require_seal=false; Core: 'MUST NOT enable bearer sessions for wallets', wallet supports_executor_ref=false ('strictly concrete executor and UTXO seal'), 'no bearer sessions'",
    bal_line == 23 and bal["allows_bearer_session"] is True and bal["allows_executor_ref"] is True and bal["require_seal"] is False
    and at("spec/SPEC-06-grants-and-delegation.md", 182, "executors MUST NOT enable bearer sessions for wallets, name updates, or irreversible financial transfers")
    and svc["wallet"]["supports_executor_ref"] is False and "strictly concrete executor and UTXO seal" in svc["wallet"]["description"]
    and at("OPEN-QUESTIONS.md", 46, "`wallet`", "concrete executor, UTXO seal, no bearer sessions")
    and at(README, 23, "concrete `executor`, mandatory UTXO seal, no bearer sessions")
    and at(WAL, 13, "**NO Bearer Sessions (`allows_bearer_session = false`):**"),
    "row: bearer=%s executor_ref=%s require_seal=%s; registry wallet.supports_executor_ref=%s; SPEC-06:182 / OPEN-QUESTIONS:46 / drafts README:23 text present"
    % (bal["allows_bearer_session"], bal["allows_executor_ref"], bal["require_seal"], svc["wallet"]["supports_executor_ref"]),
    spend["allows_bearer_session"] is False and spend["allows_executor_ref"] is False and spend["require_seal"] is True
    and xrow["allows_executor_ref"] is True and svc["xmpp"]["supports_executor_ref"] is True,
    "wallet/spend row (false/false/true) is consistent; xmpp/read-archive executor_ref=true matches registry xmpp.supports_executor_ref=true",
)

# =============================================================================================
# D-12  PROFILE-compute-v1 / PROFILE-wallet-v1: argument names vs Core per-kind quota bindings
# =============================================================================================
def debit(action: str, args: dict, kind: str) -> str:
    try:
        return str(sv.compute_quota_debit(action, args, {"kind": kind})[0])
    except ValueError as exc:
        return str(exc)


n12 = [debit("compute/infer", {"max_output_tokens": "1000", "max_cost_microusd": "500"}, "seallink/cost"),
       debit("compute/infer", {"max_output_tokens": "1000", "max_cost_microusd": "500"}, "seallink/tokens"),
       debit("wallet/spend", {"amount_atomic": "1000", "max_fee_atomic": "10"}, "seallink/coins")]
c12 = [debit("compute/infer", {"max_tokens": "1000", "max_cost": "500"}, "seallink/cost"),
       debit("compute/infer", {"max_tokens": "1000", "max_cost": "500"}, "seallink/tokens"),
       debit("wallet/spend", {"amount": "1000"}, "seallink/coins")]
qk = {q["kind"]: q for q in jload("registry/constraints.json")["standard_quota_kinds"]}
report(
    "D-12", "%s:27 (formula :14); %s:29" % (COMP, WAL),
    "candidate arguments max_cost_microusd / max_output_tokens / amount_atomic (and reserve = max_tokens * max_rate_microusd) do not feed Core's fixed bindings seallink/cost -> max_cost, seallink/tokens -> max_tokens, seallink/coins -> amount (absent argument fails closed QUOTA_EXCEEDED)",
    at(COMP, 27, "`max_output_tokens` (`range`)", "`max_cost_microusd` (`range`)")
    and at(COMP, 14, "reserves upper-bound cost/tokens (`max_tokens * max_rate_microusd`)")
    and at(WAL, 29, "`amount_atomic` (`range`)")
    and n12 == ["QUOTA_EXCEEDED"] * 3,
    "reference compute_quota_debit with the drafts' argument names (cost, tokens, coins) -> %s" % n12,
    c12 == ["500", "1000", "1000"]
    and at("spec/SPEC-06-grants-and-delegation.md", 69, "`seallink/tokens -> max_tokens`, `seallink/cost -> max_cost`, `seallink/coins -> amount`, failing closed with `QUOTA_EXCEEDED`")
    and qk["seallink/cost"]["reserve_formula"] == "parse_uint64_str(arguments['max_cost'])"
    and qk["seallink/coins"]["reserve_formula"] == "parse_uint64_str(arguments['amount'])",
    "Core argument names max_cost / max_tokens / amount reserve %s (SPEC-06:69, registry/constraints.json)" % c12,
)

# =============================================================================================
# D-13  PROFILE-social-v1: shorthand section_kind `career/resume`
# =============================================================================================
neg13 = wire(profile_section({"section_kind": "career/resume"}, body_sha256=HEX64))
ctl13 = wire(profile_section({"section_kind": "org.seallink.career/resume"}, body_sha256=HEX64))
report(
    "D-13", "%s:22" % SOC,
    "`career/resume` `profile-section`: section_kind must be reverse-domain (<reverse-domain>/<slug>)",
    at(SOC, 22, "their `career/resume` `profile-section`") and neg13 == "WIRE_MEMBER",
    "section_kind 'career/resume' -> %s" % neg13,
    ctl13 == "OK" and at(SOC, 16, "`org.seallink.career/resume`"),
    "'org.seallink.career/resume' (as spelled at :16) -> %s" % ctl13,
)

# =============================================================================================
# D-14  PROFILE-domain-binding-v1 §2.3: identity.json is neither content-addressed nor signed
# =============================================================================================
CH2 = re.compile(r"^/\.well-known/seallink/[a-z0-9-]+/(<sha256>|[0-9a-f]{64})$")
p38 = re.search(r"`(/\.well-known/[^`]+)`", lines(DOM)[37])
p48 = re.search(r"`(/\.well-known/[^`]+)`", lines(DOM)[47])
p49 = re.search(r"`(/\.well-known/[^`]+)`", lines(DOM)[48])
ident = json.loads(md_json_blocks(DOM)[0][1].replace('"<64hex>"', '"%s"' % TXID))
loc = jload("registry/locator-schemes.json")
report(
    "D-14", "%s:37-38 (hardening claim :50, principle :12)" % DOM,
    "reverse claim /.well-known/seallink/identity.json is a mutable, unsigned, non-content-addressed document authenticated by WebPKI; Core Channel 2 is hash-pinned only, automatic fetches MUST verify SHA-256 before parsing, and HTTPS is availability-only (SL-ARCH-007)",
    bool(p38) and p38.group(1) == "/.well-known/seallink/identity.json" and not CH2.match(p38.group(1))
    and at(DOM, 37, "provides WebPKI-level reverse correlation")
    and at(DOM, 50, "Clients fetching Channel 2 `.well-known` URLs MUST", "verify `SHA256(bytes) == expected_sha256` before JSON parsing")
    and at(DOM, 12, "NEVER from HTTPS CA trust alone")
    and sorted(ident) == ["genesis", "name", "network", "registration"]
    and at("spec/SPEC-03-identity-and-custody.md", 155, "Any client or verifier performing automatic off-chain fetches MUST", "verify SHA-256 content addressing before parsing")
    and at("spec/SPEC-03-identity-and-custody.md", 150, "`https://<domain>/.well-known/seallink/<object>/<sha256>`")
    and at("OPEN-QUESTIONS.md", 15, "`OQ-004`", "Channel 2 is optional and hash-pinned only")
    and at("spec/SPEC-00-architecture.md", 52, "`SL-ARCH-007`", "trusted for availability only")
    and loc["syntax_invariants"]["require_content_hash_verification"] is True,
    "path %s does not fit the Core Channel-2 template .../<object>/<sha256>; example members=%s (no hash, no signature)" % (p38.group(1) if p38 else None, sorted(ident)),
    bool(p48 and p49) and bool(CH2.match(p48.group(1))) and bool(CH2.match(p49.group(1))),
    "the two content-addressed endpoints at :48-49 do fit the template",
)

# =============================================================================================
# D-15  PROFILE-sso-v1 Mode A2: channel_binding repurposed
# =============================================================================================
report(
    "D-15", "%s:48" % SSO,
    "`channel_binding` is filled with an application value (redirect_uri + CSRF state hash); Core defines the member as the RFC 9266 TLS channel binding digest",
    at(SSO, 48, "`channel_binding` bound to the RP's authenticated browser session (`redirect_uri` + CSRF state hash)")
    and at("spec/SPEC-03-identity-and-custody.md", 165, "optional RFC 9266 TLS `channel_binding` 32-byte SHA-256 digest", "(`tls-exporter`, [RFC9266])"),
    "draft :48 vs SPEC-03:165 text present (semantic conflict; any Hex64 is wire-valid)",
    at(SSO, 60, "binding RFC 9266 `tls-exporter` into `channel_binding`") and at(SSO, 29, "channel_binding=tls_exporter_sha256"),
    "Mode A1 (:29) and Mode B (:60) of the same draft use the Core meaning",
)

# =============================================================================================
# D-16  PROFILE-sso-v1 Mode A2: cross-site rp_id is refused by the Core reference verifier
# =============================================================================================
BASE = VECTORS["d15-hw-auth-challenge-fido2-es256-uv-admit"]["inputs"]
PASSKEY = sl.deterministic_privkey("drafts-audit:mode-a2-passkey")


def auth_challenge(service_id: str, rp_id: str, expected_rp_id: str | None) -> tuple[str, str | None]:
    """Key-only seallink-auth-challenge/1 signed with a real fido2-es256 assertion (UP|UV), origin https://<rp_id>."""
    now = BASE["chain"]["now"]
    nonce = sl.sha256(("drafts-audit-nonce:%s:%s:%s" % (service_id, rp_id, expected_rp_id)).encode()).hex()
    payload = {"type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS, "service_id": service_id,
               "nonce": nonce, "issued_at": now - 10, "expires_at": now + 100, "auth_alg": "fido2-es256",
               "auth_pubkey": sl.p256_compressed_pubkey(PASSKEY), "rp_id": rp_id}
    env = sl.sign_envelope(payload, [PASSKEY], alg="fido2-es256", rp_id=rp_id, origin="https://" + rp_id)
    jd = copy.deepcopy(BASE["journal"])
    jd.setdefault("auth_nonces", {})[nonce] = {"service_id": service_id, "issued_at": now - 10, "expires_at": now + 100}
    v = sv.Tier1Verifier(enabled_modules=["core", "webauthn-fido2"])
    res = v.verify_auth_challenge(env, sv.ChainView(copy.deepcopy(BASE["chain"])), sv.FencedJournal.from_dict(jd),
                                  service_id, {}, expected_rp_id=expected_rp_id)
    return res.verdict, res.refusal_code


neg16 = auth_challenge("shop.example", "auth.alice.me", "auth.alice.me")
ctl16a = auth_challenge("auth.alice.me", "auth.alice.me", "auth.alice.me")
ctl16b = auth_challenge("login.auth.alice.me", "auth.alice.me", "auth.alice.me")
vsrc = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8").splitlines()
report(
    "D-16", "%s:48,53 (claim :44)" % SSO,
    'Mode A2 challenge (service_id = "shop.example", rp_id = "auth.alice.me", expected_rp_id = "auth.alice.me") is refused AUTH_CHALLENGE_INVALID by the Core reference verifier, which always requires rp_id to match the service_id host even when expected_rp_id is set',
    at(SSO, 48, '`service_id = "shop.example"`, `rp_id = "auth.alice.me"`')
    and at(SSO, 53, 'explicit **`expected_rp_id = "auth.alice.me"`**')
    and at(SSO, 44, "strictly under Core's `expected_rp_id` opt-in rule (`SPEC-03 §5`)")
    and neg16 == ("REFUSE", "AUTH_CHALLENGE_INVALID")
    and "or not _rp_id_matches_service(sig_rp_id, service_id)" in vsrc[3015]
    and "(expected_rp_id is not None and sig_rp_id != expected_rp_id)" in vsrc[3014],
    "reference verify_auth_challenge(...) -> %s/%s (tools/seallink_verifier.py:3015-3016 applies BOTH checks)" % neg16,
    ctl16a == ("ADMIT", None) and ctl16b == ("ADMIT", None)
    and at("spec/SPEC-03-identity-and-custody.md", 165, "verifying `rp_id` strictly against explicit `expected_rp_id` if configured, or strictly matching the parsed ASCII hostname of `service_id`"),
    "same passkey/assertion with service_id = auth.alice.me -> %s, service_id = login.auth.alice.me -> %s; Core prose (SPEC-03:165) reads 'expected_rp_id if configured, or ... hostname of service_id'" % (ctl16a[0], ctl16b[0]),
)

# =============================================================================================
# D-17  Cross-references to Core sections that do not say what the draft attributes to them
# =============================================================================================
s07_4 = section("spec/SPEC-07-services-and-portability.md", "## 4. Extension Rules", ("## 5.",))
report(
    "D-17a", "%s:31" % PAY,
    "'Extension payloads MUST NOT claim the reserved `seallink-*/1` Core namespace (`SPEC-07 §4`)': SPEC-07 §4 contains no such rule (it requires SLIP registration or reverse-DNS namespacing)",
    at(PAY, 31, "MUST NOT claim the reserved `seallink-*/1` Core namespace (`SPEC-07 §4`)")
    and "seallink-" not in s07_4 and "reserved" not in s07_4.lower(),
    "SPEC-07 §4 text: occurrences of 'seallink-' = %d, of 'reserved' = %d" % (s07_4.count("seallink-"), s07_4.lower().count("reserved")),
    "namespaced under reverse-DNS (`com.example/<name>`)" in s07_4 and len(s07_4) > 2000,
    "SPEC-07 §4 was extracted (%d chars) and does carry the reverse-DNS rule" % len(s07_4),
)
s06_14 = section("spec/SPEC-06-grants-and-delegation.md", "### 1.4 ", ("### 1.5", "## 2."))
s06_12 = section("spec/SPEC-06-grants-and-delegation.md", "### 1.2 ", ("### 1.3",))
report(
    "D-17b", "%s:14" % RENT,
    "optional `min_presence` is attributed to `SPEC-06 §1.4` (validity window / revocation modes); it is defined in SPEC-06 §1.2 (recipient modes)",
    at(RENT, 14, 'supports optional **`min_presence: "up" | "uv"`** (`SPEC-06 §1.4`)') and "min_presence" not in s06_14,
    "SPEC-06 §1.4 mentions of min_presence = %d" % s06_14.count("min_presence"),
    "min_presence" in s06_12 and "not_after_unix" in s06_14,
    "SPEC-06 §1.2 mentions of min_presence = %d" % s06_12.count("min_presence"),
)

# =============================================================================================
# LINT  Tooling blind spot: tools/speclint.py never reads profiles/drafts/
# =============================================================================================
lint = (ROOT / "tools/speclint.py").read_text(encoding="utf-8")
lint_lines = lint.splitlines()
normative = sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted((ROOT / "profiles").glob("PROFILE-*.md"))
report(
    "LINT-BLIND", "tools/speclint.py:1376-1378 (registry glob :1255)",
    "the CI lint scans spec/SPEC-*.md + profiles/PROFILE-*.md (non-recursive) and registry/*.json only; none of the 12 drafts, the drafts README, or payment-schemes.json is ever parsed, so none of D-01..D-17 can be caught by existing tooling",
    "drafts" not in lint
    and 'normative_files = sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted(' in lint_lines[1375]
    and '(ROOT / "profiles").glob("PROFILE-*.md")' in lint_lines[1376]
    and 'sorted((ROOT / "registry").glob("*.json"))' in lint_lines[1254]
    and not any("drafts" in p.parts for p in normative),
    "occurrences of 'drafts' in speclint.py = %d; draft files matched by its globs = %d" % (lint.count("drafts"), sum("drafts" in p.parts for p in normative)),
    len(normative) == 11 and len(list((ROOT / D).glob("PROFILE-*.md"))) == 12,
    "the same globs do match the 11 normative documents; profiles/drafts/ holds 12 PROFILE-*.md",
)

# =============================================================================================
# Areas verified and found consistent (informational; they also gate the exit status)
# =============================================================================================
# C-01 e2ee §2 table == Core TransportBindingSubject matrix for every listed transport
tbs = jload("schemas/manifest.schema.json")["$defs"]["TransportBindingSubject"]
core_matrix = {}
for clause in tbs["allOf"]:
    t = clause["if"]["properties"].get("transport", {}).get("const")
    if t:
        ka = clause["then"]["properties"]["key_alg"]
        core_matrix[t] = sorted(ka.get("enum", [ka.get("const")]))
rows = {}
for ln in lines(E2EE):
    m = re.match(r"^\| `([a-z0-9-]+)` \| ([^|]+) \|", ln)
    if m and m.group(1) != "transport":
        rows[m.group(1)] = sorted(re.findall(r"`([a-z0-9-]+)`", m.group(2)))
clean("C-01", "PROFILE-e2ee-messaging §2 table equals the Core (transport, key_alg) matrix for all %d listed transports" % len(rows),
      len(rows) == 9 and all(core_matrix.get(t) == a for t, a in rows.items()),
      "Core transports not listed by the draft (no claim made): %s" % sorted(set(core_matrix) - set(rows)))

# C-02 every refusal code / seallink-*/1 type / SL- rule / 0x action-locator byte cited in drafts is registered
rc = jload("registry/refusal-codes.json")
codes = set()
for v_ in rc.values():
    if isinstance(v_, list) and v_ and isinstance(v_[0], dict) and "code" in v_[0]:
        codes |= {c["code"] for c in v_}
ot_text = json.dumps(jload("registry/object-types.json"))
spec_text = "\n".join((ROOT / p).read_text(encoding="utf-8") for p in
                      [str(x.relative_to(ROOT)) for x in normative] + ["OPEN-QUESTIONS.md"])
opr = jload("registry/opreturn-actions.json")
bytes_ok = {a["code"] for a in opr["actions"]} | {l["code"] for l in opr["locator_types"]}
NOT_CODES = {"SIGHASH_ALL", "OP_RETURN", "OP_NAME_UPDATE", "OP_NAME_NEW", "OP_NAME_FIRSTUPDATE", "SINGLE_USE_CONSUMPTION", "OP_CTV", "OP_1"}
unknown = []
for rel in ALL_DRAFT_MD:
    for n, ln in enumerate(lines(rel), 1):
        for tok in re.findall(r"`([^`]+)`", ln):
            unknown += [(rel, n, c) for c in re.findall(r"\b[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+\b", tok) if c not in codes and c not in NOT_CODES]
            unknown += [(rel, n, t) for t in re.findall(r"(?<![a-z-])(seallink-[a-z0-9-]+/\d+)\b", tok) if t not in ot_text and not tok.startswith("x-") and "x-" + t not in tok]
            unknown += [(rel, n, r) for r in re.findall(r"\bSL-[A-Z]{4}-\d{3}\b", tok) if r not in spec_text]
            unknown += [(rel, n, q) for q in re.findall(r"\bOQ-\d{3}\b", tok) if q not in spec_text]
            unknown += [(rel, n, b) for b in re.findall(r"\b0x[0-9a-f]{2}\b", tok) if b not in bytes_ok and b != "0x7100"]
clean("C-02", "every refusal code, seallink-*/1 type, SL- rule id, OQ id and 0x action/locator byte cited in the 12 drafts + README exists in Core",
      not unknown, "unregistered tokens: %s" % unknown)

# C-03 payment §2 example: CAIP-2 ids, uint64 strings, scheme field coverage; registry internal shape
body = json.loads(md_json_blocks(PAY)[0][1])
chain_ids = [c.get("chain_id") for c in body["crypto_addresses"] if "chain_id" in c] + [c["chain_id"] for c in body["silent_payments"]["chains"]]
amounts = [c["antispam_min_atomic"] for c in body["crypto_addresses"]] + [c["antispam_min_atomic"] for c in body["silent_payments"]["chains"]]
BTC_GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
SOL_GENESIS_B58 = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
caip_ok = ("bip122:" + GENESIS[:32] in chain_ids and "bip122:" + BTC_GENESIS[:32] in chain_ids
           and "solana:" + SOL_GENESIS_B58[:32] in chain_ids and "eip155:1" in chain_ids and len(chain_ids) == 4)
fields_ok = all(set(schemes[t["scheme"]]["required_fields"]) <= set(t["details"])
                and set(t["details"]) <= set(schemes[t["scheme"]]["required_fields"]) | set(schemes[t["scheme"]].get("optional_fields", []))
                for t in body["traditional"])
protos = {p["protocol"]: p for p in reg["protocols"]}
sp = {p["protocol"] for p in reg["silent_payment_protocols"]}
reg_ok = (reg["version"] == "1.0.0-draft.16" and reg["status"] == "exploratory-draft"
          and len(schemes) == len(reg["traditional_schemes"]) and len(protos) == len(reg["protocols"])
          and all(isinstance(s.get("required_fields"), list) and s["required_fields"] and isinstance(s.get("description"), str) for s in list(schemes.values()) + list(protos.values()))
          and all(not (set(s["required_fields"]) & set(s.get("optional_fields", []))) for s in schemes.values())
          and all(c["protocol"] in sp for c in body["silent_payments"]["chains"])
          and all(c["protocol"] in protos and set(protos[c["protocol"]]["required_fields"]) <= set(c) for c in body["crypto_addresses"] if "protocol" in c))
clean("C-03", "PROFILE-payment §2 example: CAIP-2 ids match real genesis hashes (Namecoin = Core genesis, Bitcoin, Solana, eip155:1), all amounts are canonical uint64_str, every traditional entry satisfies payment-schemes.json; registry has unique ids and well-formed entries",
      caip_ok and all(V("schemas/common.schema.json#/$defs/Uint64Str", a) is None for a in amounts) and fields_ok and reg_ok
      and V("schemas/common.schema.json#/$defs/Network", body["network"]) is None)

# C-04 SSH wire facts: 103-byte SSHSIG preimage, config-section/policy-apply shapes, recipient shapes, target grammar
d32 = bytes(range(32))
pre = (b"SSHSIG" + (11).to_bytes(4, "big") + b"seallink-v1" + (0).to_bytes(4, "big") + (6).to_bytes(4, "big") + b"sha512"
       + (64).to_bytes(4, "big") + hashlib.sha512(d32).digest())
RECIP = "schemas/grant.schema.json#/$defs/GrantPayload/properties/recipient"
cfg = {"type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": NP, "statement_kind": "config-section",
       "subject": {"host_id": "id/prod-eu-01", "section": "ssh-access"}, "seq": 1, "not_before": 1, "not_after": 2, "body_sha256": HEX64}
su = {"mode": "seal", "construction": "W", "kind": "single_use",
      "seal": {"txid": TXID, "vout": 0, "script_policy": {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": CPK[0], "grantee": CPK[1]}}}}
clean("C-04", "PROFILE-ssh wire facts: 103-byte SSHSIG preimage formula, config-section subject, ssh-ed25519 key recipient without presence, name recipient + min_presence, single_use seal, ssh transport key_algs, target example vs own grammar",
      len(pre) == 103 and pre == sl.sshsig_preimage(d32) and wire(cfg) == "OK"
      and V(RECIP, {"mode": "key", "alg": "ssh-ed25519", "key": ED}) is None
      and V(RECIP, {"mode": "key", "alg": "ssh-ed25519", "key": ED, "presence": "up"}) == "WIRE_MEMBER"
      and V(RECIP, dict(NP, mode="name", min_presence="uv")) is None
      and V("schemas/grant.schema.json#/$defs/GrantPayload/properties/revocation", su) is None
      and core_matrix["ssh"] == ["ed25519", "p256"]
      and re.match(r"^ssh:id/[a-z0-9][a-z0-9._-]{0,63}:[a-z_][a-z0-9_-]{0,31}$", "ssh:id/prod-eu-01:deploy") is not None
      and V("schemas/common.schema.json#/$defs/ServiceTypeStr", "org.seallink/ssh") is None)

# C-05 action-leaf matrices: SPEC-07 §4.1 executor_ref rule, risk-class seconds, ActionStr, bearer bans for names/*
all_rows = {}
for rel in (SSH, RENT, XMPP, WAL, COMP, BLOB, NAMES):
    all_rows.update({k: v[1] for k, v in action_rows(rel).items()})
ACTION_RE = re.compile(jload("schemas/common.schema.json")["$defs"]["ActionStr"]["pattern"])
flag_ok = all(not (r["allows_executor_ref"] and (r["external_mutation"] or r["quota_consuming"])) for r in all_rows.values())
risk_ok = all(("Class 1 (`3600s`)" in r["risk"]) or ("Class 2 (`5400s`)" in r["risk"]) for r in all_rows.values()) and all(
    "Class 1" in r["risk"] for r in all_rows.values() if r["external_mutation"])
clean("C-05", "all %d proposed action leaves: ActionStr-valid, obey SPEC-07 §4.1 (executor_ref only when external_mutation=false and quota_consuming=false), use Core risk-class cut-offs 3600s/5400s, rental/* all requires_contract, names/* never bearer; only wallet/balance (D-11) deviates from its registry row" % len(all_rows),
      len(all_rows) == 19 and all(ACTION_RE.match(a) for a in all_rows) and flag_ok and risk_ok
      and all(r["requires_contract"] for a, r in all_rows.items() if a.startswith("rental/"))
      and all(not r["allows_bearer_session"] for a, r in all_rows.items() if a.startswith("names/"))
      and all(not (r["allows_executor_ref"] and not svc[a.split("/")[0]]["supports_executor_ref"])
              for a, r in all_rows.items() if a.split("/")[0] in svc and a != "wallet/balance")
      and at("spec/SPEC-02-ledger-and-names.md", 169, "`tip_age <= 3600s`") and at("spec/SPEC-02-ledger-and-names.md", 170, "`tip_age <= 5400s`"))

# C-06 numeric bounds / schema facts quoted by drafts
man = jload("schemas/manifest.schema.json")
inv = jload("schemas/invocation.schema.json")["$defs"]
card = jload("schemas/card.schema.json")
grant = jload("schemas/grant.schema.json")["$defs"]["GrantPayload"]
bks = jload("schemas/common.schema.json")["$defs"]["BranchKeySpec"]["oneOf"][1]["properties"]["pks"]
clean("C-06", "numeric bounds quoted by drafts match Core: set depths 16/16/20/34, BranchKeySpec n<=5, MigrationInventory.items<=4096, window_only<=12 blocks, session<=3600s, auth challenge TTL<=120s, 8 avatars / 32 links, 520-byte name value, D=36000, 42B/74B frames, loc_type 0x01-0x04",
      "auth (D=16), devices (D=16), certs (D=20), or members (D=34)" in man["$defs"]["SetHead"]["description"]
      and bks["maxItems"] == 5 and inv["MigrationInventory"]["properties"]["items"]["maxItems"] == 4096
      and "<= 12 blocks" in grant["properties"]["revocation"]["oneOf"][2]["description"]
      and at("spec/SPEC-06-grants-and-delegation.md", 173, "`exp <= now + 3600`")
      and at("spec/SPEC-03-identity-and-custody.md", 165, "`issued_at < expires_at <= issued_at + 120`")
      and card["properties"]["avatars"].get("maxProperties") == 8 and card["properties"]["links"]["maxItems"] == 32
      and at("spec/SPEC-03-identity-and-custody.md", 13, "**at most `520` bytes**")
      and at("spec/SPEC-02-ledger-and-names.md", 46, "`D = 36000` blocks", "Taproot inactive")
      and at("spec/SPEC-02-ledger-and-names.md", 201, "total script **42 bytes**", "total script **74 bytes**")
      and {l["code"]: l["name"] for l in opr["locator_types"]} == {"0x00": "none", "0x01": "content_sha256", "0x02": "bt_v2", "0x03": "ipfs_cidv1_dag_pb", "0x04": "bt_v2_private", "0x05": "nostr_event_id"}
      and opr["reserved_sibling_prefixes"][0]["magic_hex"] == "534c5343")

# C-07 other literal shapes used by drafts
IL = "schemas/manifest.schema.json#/$defs/IdentityLinkSubject"
TBS = "schemas/manifest.schema.json#/$defs/TransportBindingSubject"
salt = "00" * 31 + "01"
t = hashlib.sha256(b"seallink-clause/1").digest()
clean("C-07", "other literal shapes validate: identity-link same-controller / member-of+roles, nostr/bip340 and https-tls-spki bindings, sso service with actions=[], providers[sso] NamePin, salted body commitment formula, d/ value with unknown 'seallink' member, auth-entry fido2 uv, owner-command policy-apply L2 arguments, contract-ruling act kind, arbiter_or_both(lessor, lessee, arbiter)",
      V(IL, {"relation": "same-controller", "peer": NP}) is None
      and V(IL, {"relation": "member-of", "peer": NP, "roles": ["staff-engineer"]}) is None
      and V(TBS, {"transport": "nostr", "endpoint": "wss://relay.relux.works", "key_alg": "bip340", "key_hex": XONLY}) is None
      and V(TBS, {"transport": "https-tls-spki", "endpoint": "https://alice.bit", "key_alg": "sha256-spki", "key_hex": HEX64}) is None
      and V("schemas/manifest.schema.json#/properties/service", {"service_type": "sso", "actions": [], "receipt_key": XONLY, "endpoint": "https://auth.acme.example"}) is None
      and V("schemas/manifest.schema.json#/properties/providers", [{"service_type": "sso", "label": "portal", "provider": NP}]) is None
      and sl.clause_commit(salt, body) == hashlib.sha256(t + t + bytes.fromhex(salt) + sl.jcs_encode(body)).hexdigest()
      and V("schemas/name-value.schema.json", {"seallink": {"network": "main", "name": "id/alice", "registration": {"txid": TXID, "vout": 0}}}) is None
      and V("schemas/manifest.schema.json#/$defs/AuthEntry", {
          "type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice", "salt": HEX64, "label": "passkey",
          "alg": "fido2-es256", "key": sl.p256_compressed_pubkey(SK[2]), "rp_id": "auth.alice.me", "presence": "uv",
          "seal": {"txid": TXID, "vout": 0, "script_policy": {"kind": "key", "pk": CPK[5]}}}) is None
      and V("schemas/invocation.schema.json#/$defs/OwnerCommand/properties/payload", {
          "type": "seallink-owner-command/1", "network": "main", "genesis": GENESIS, "owner": "id/alice",
          "target_executor": "id/prod-eu-01", "level": 2, "command": "policy-apply",
          "arguments": {"statement_id": HEX64, "config_sha256": HEX64}, "nonce": HEX64, "iat": 1, "exp": 2}) is None
      and "contract-ruling" in json.dumps(jload("schemas/credential.schema.json")["$defs"]["NotaryAct"])
      and compile_res({"kind": "branch", "template": "arbiter_or_both", "keys": {"a": CPK[0], "b": CPK[1], "arbiter": CPK[2]}}) is None)

# ---------------------------------------------------------------------------------------------
bad = [cid for ok, cid in results if not ok]
n_find = sum(1 for _, cid in results if cid.startswith("D-"))
print("\nSUMMARY: %d contradiction checks + 1 tooling check + %d clean-area checks; failed/not reproduced: %s" % (
    n_find, sum(1 for _, cid in results if cid.startswith("C-")), bad or "none"))
sys.exit(1 if bad else 0)
