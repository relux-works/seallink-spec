#!/usr/bin/env python3
"""Slice C PoC: every confirmed ADR-vs-normative-corpus contradiction in SealLink v1.0.0-draft.21, as assertions.

Claim under test (CHANGELOG.md:17, D21-DEC-10 / D21-FIX-32): "synchronized all contradicting ADR *Decision*
lines across `decisions/`".

For each item the script:
  1. asserts the ADR quote is an exact substring of the cited ADR line, and that every corpus quote is an exact
     substring of the cited line (spec/, schemas/, registry/, decided profiles, CONFORMANCE.md, OPEN-QUESTIONS.md,
     vectors/RUNNERS.md, vectors/*.json; published claims: CHANGELOG.md, observed-traces.json);
  2. runs an item-specific predicate where the conflict is mechanical (set difference, registry/schema lookup,
     vector expectation, byte arithmetic, census);
  3. prints both quotes, the predicate result, and CONFIRMED / NOT-CONFIRMED.
Behavioural corroboration through the reference verifier is in poc_adr_behavior.py (C-01, C-11/C-12, C-14).

Usage (from repo root):
  <venv-python> audit-artifacts/draft21-cold-pre-rc1/work/C-adr-coherence/check_adr_claims.py [--only C-01,C-02] [--list]
Ends with exactly one line `RESULT: CONFIRMED|NOT-CONFIRMED <reason>`.
Exit code: 0 if every selected item is confirmed, 1 if any is not, 2 on error.
"""
import glob
import json
import os
import re
import sys

_C = {}


def text(path):
    if path not in _C:
        with open(path, encoding="utf-8") as f:
            _C[path] = f.read()
    return _C[path]


def line(path, n):
    return text(path).split("\n")[n - 1]


def jload(path):
    k = "json:" + path
    if k not in _C:
        with open(path, encoding="utf-8") as f:
            _C[k] = json.load(f)  # security-conformance.json (~75 MB) is parsed at most once
    return _C[k]


def sec_case(cid):
    if "sec_idx" not in _C:
        _C["sec_idx"] = {c["id"]: c for c in jload("vectors/security-conformance.json")["cases"]}
    return _C["sec_idx"][cid]


def find_case(path, cid):
    def walk(n):
        if isinstance(n, dict):
            if n.get("id") == cid:
                return n
            for v in n.values():
                r = walk(v)
                if r is not None:
                    return r
        elif isinstance(n, list):
            for v in n:
                r = walk(v)
                if r is not None:
                    return r
        return None
    return walk(jload(path))


NORM_FILES = (sorted(glob.glob("spec/SPEC-0*.md")) + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md",
              "profiles/PROFILE-mail-v1.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md",
              "conformance/schemas/chainview.schema.json"] + sorted(glob.glob("schemas/*.json")) + sorted(glob.glob("registry/*.json")))


def corpus_has_token(tok, include_vectors=True):
    files = NORM_FILES + (sorted(glob.glob("vectors/*.json")) if include_vectors else [])
    pat = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(tok) + r"(?![A-Za-z0-9_])")
    return [f for f in files if pat.search(text(f))]


# --------------------------------------------------------------------------- predicates
def p_templates():
    adr = line("decisions/ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md", 32)
    tbl = "\n".join(text("spec/SPEC-02-ledger-and-names.md").split("\n")[92:101])
    spec_branch = set(re.findall(r'"template":"([a-z_0-9]+)"', tbl))
    adr_branch = {"either_of_2", "arbiter_or_both", "guardian_slot_pending"}  # "0x0e CSV template" == guardian_slot_pending
    missing = sorted(spec_branch - adr_branch)
    self_ref = ("`0x11`" in adr) and ("`0x0c`" in adr)
    return missing == ["both_of_2", "single_use_1_of_2"] and self_ref, (
        f"SPEC-02 §3.1 branch templates {sorted(spec_branch)}; omitted by ADR-005: {missing}; the same ADR line requires "
        f"Profile W on 0x11 (single_use_1_of_2 seals) and 0x0c (both_of_2 recovery_seal): {self_ref}")


def p_legacy_scriptsig():
    p = line("profiles/PROFILE-artifact-v1.md", 75)
    legacy = p[p.index("For **`LegacyFirstUpdateProof`**"):]
    no_rule = not re.search(r"scriptSig|script_sig|sighash|signature", legacy, re.I)
    src = text("tools/seallink_ref.py")
    a = src.index("def verify_legacy_firstupdate_proof(")
    body = src[a:src.index("\ndef ", a + 10)]
    impl_none = not re.search(r"\b\w*(ecdsa|sighash|bip143|checksig|verify_sig|der_sig)\w*\s*\(|\[\"script_sig\"\]|\.get\(\"script_sig\"", body, re.I)
    return no_rule and impl_none, (f"profile LegacyFirstUpdateProof text defines a scriptSig/sighash/signature check: {not no_rule}; "
                                   f"reference verify_legacy_firstupdate_proof calls a signature routine: {not impl_none} (corroboration)")


def p_tip_age():
    ids = [c["id"] for c in jload("vectors/security-conformance.json")["cases"]
           if c["runner"] == "tier2_name_history" and c["expected_verdict"] == "ADMIT"
           and (c["inputs"].get("page") or {}).get("network") == "regtest"
           and (c["inputs"].get("page") or {}).get("has_more") is False and c["inputs"].get("current_time") is None]
    return len(ids) > 0, f"{len(ids)} published ADMIT vectors are terminal regtest pages with no current_time (no tip-age check possible), e.g. {ids[:2]}"


def p_sk_slot():
    reg = jload("registry/crypto-algorithms.json")
    reserved = [a["id"] for a in reg["algorithms"] if a["status"] == "reserved_optional_module"]
    sk = [a["id"] for a in reg["algorithms"] if "sk-" in a["id"] or a["id"].startswith("sk")]
    return not sk, f"registry reserved slots {reserved}; any sk-* id: {sk or 'none'}"


def p_wire_number():
    out, ok = [], True
    for cid, exp in (("d17-wire07-malformed-number-null-precedence-refuse", "WIRE_VALUE"),
                     ("d17-wire07-malformed-number-duplicate-precedence-refuse", "WIRE_DUPLICATE")):
        c = sec_case(cid)
        raw = bytes.fromhex(c["inputs"]["raw_bytes_hex"]).decode()
        ok &= c["expected_refusal"] == exp and ":01" in raw
        out.append(f"{cid}: {raw} -> {c['expected_refusal']} (ADR Step-2 rule would give WIRE_NUMBER)")
    return ok, "; ".join(out)


def p_window_only():
    c = sec_case("bnd-window-only-forbidden-on-require-seal-action-even-when-allowed")
    s = json.dumps(c["inputs"])
    acts = jload("registry/actions.json")["actions"]
    rs = [a["action"] for a in acts if a.get("require_seal") is True]
    ok = c["inputs"].get("allow_window_only") is True and '"mail/send"' in s and c["expected_refusal"] == "GRANT_SEAL_REQUIRED"
    return ok, (f"vector {c['id']}: allow_window_only=true, action mail/send -> {c['expected_refusal']}; "
                f"require_seal=true on {len(rs)}/{len(acts)} registered actions {rs}")


def p_wire_string():
    out, ok = [], True
    for cid, cp in (("neg-del-char", 0x7F), ("neg-c1-control", 0x85)):
        c = find_case("vectors/wire-jcs-and-hashes.json", cid)
        s = bytes.fromhex(c["input_hex"]).decode("utf-8")
        has = chr(cp) in s
        in_adr_set = cp < 0x20 or 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE
        ok &= c["expected_refusal"] == "WIRE_STRING" and has and not in_adr_set
        out.append(f"{cid}: contains U+{cp:04X}={has}, in ADR-009 set={in_adr_set}, expected {c['expected_refusal']}")
    return ok, "; ".join(out)


def p_locators():
    reg = jload("registry/locator-schemes.json")
    d = {s["scheme"]: s["description"] for s in reg["allowed_schemes"]}
    a = "NEVER auto-fetched" in d["sftp"]
    b = "never direct network fetch" in d["seallink"]
    return a and b, f"registry: sftp 'NEVER auto-fetched ...'={a}; seallink 'never direct network fetch'={b}; allowed_schemes={sorted(d)}"


def p_majority():
    out, ok = [], True
    for cid in ("d10-h5-post-majority-0x0c-handover-admits-autonomous", "d11-bnd-p2maj-exact-boundary-admit"):
        c = sec_case(cid)
        ob = c["inputs"].get("origin_bundle", {})
        has_open = "opened_majority_unix" in ob
        cap = "capacity_record" in ob
        no10 = "534c4e4b10" not in json.dumps(c["inputs"]["chain"])
        ok &= c["expected_verdict"] == "ADMIT_AUTONOMOUS" and has_open and not cap and no10
        out.append(f"{cid}: {c['expected_verdict']}, opened_majority_unix presented={has_open}, capacity_record={cap}, no SLNK 0x10 frame={no10}")
    return ok, "; ".join(out) + " (withholding the opening flips these to ORIGIN_STATUS_INCOMPLETE: poc_adr_behavior.py)"


def p_foreign_stmt():
    c = sec_case("d17-mut-stmt-foreign-own-host-kind-refuse")
    s = json.dumps(c["inputs"])
    ok = (c["inputs"].get("is_foreign_service") is True and '"statement_kind": "config-section"' in s
          and "device_proof" not in c["inputs"] and c["expected_refusal"] == "DEVICE_UNAUTHORIZED")
    return ok, (f"vector {c['id']}: is_foreign_service=true, config-section, no device_proof (link.grant-signed) -> "
                f"{c['expected_refusal']} (same object ADMITs at a local verifier: poc_adr_behavior.py)")


def p_termination():
    out, ok = [], True
    for cid in ("d7-obj-termination-party-signed-0x08-admit", "d17-dec6d-termination-0x08-seal-spend-profile-w-admit",
                "d19-mc4-term-p2wpkh-key-seal-len-2-admit"):
        c = sec_case(cid)
        con = c["inputs"]["contract"].get("payload", c["inputs"]["contract"])
        term = c["inputs"]["termination"]
        br = term.get("payload", term).get("termination_branch")
        arb = set(con.get("arbiter_signing_policy", {}).get("pks", []))
        if "moderation" in con:
            arb.add(con["moderation"]["moderator_key"])
        signer = set(term.get("signatures", {}).get("policy", {}).get("pks", []))
        not_arb_signed = bool(signer) and not (signer & arb)
        ok &= c["expected_verdict"] == "ADMIT" and "spend_txid" in c["inputs"] and br != "arbiter" and not_arb_signed
        out.append(f"{cid}: spend_txid supplied, branch={br}, arbiter/moderator keys declared={len(arb)}, "
                   f"signed by a non-arbiter/non-moderator policy={not_arb_signed} -> {c['expected_verdict']}")
    return ok, "; ".join(out)


def p_link_nostr():
    nv = jload("schemas/name-value.schema.json")
    link = nv["properties"]["link"]
    closed = link.get("additionalProperties") is False and "nostr" not in link.get("properties", {})
    top = "nostr" in nv["properties"]
    nowhere = not [f for f in NORM_FILES + sorted(glob.glob("vectors/*.json")) if "link.nostr" in text(f)]
    return closed and top and nowhere, (f"name-value.schema.json: link closed without nostr={closed}, top-level nostr={top}; "
                                        f"'link.nostr' absent from the whole corpus incl. vectors={nowhere}")


def p_bytes():
    h = "a" * 64
    jcs = lambda o: json.dumps(o, separators=(",", ":"), sort_keys=True)
    direct, pin = len(jcs({"grant": h})), len(jcs({"grant": {"p": h}}))
    full = {"link": {"cred": {"p": h}, "grant": {"p": h}, "notary": {"p": h}, "origin": h, "release": {"p": h}}, "m": {"h": h, "s": 9007199254740991}}
    n = len(jcs(full))
    return pin - direct == 6 and n == 510, (f"JCS bytes: 64-hex member {direct} B vs {{\"p\":H}} member {pin} B -> saving {pin - direct} B/role "
                                            f"(ADR says ~14); cross-check: all-4 pins + origin + m = {n} B (SPEC-03:40 says 510)")


def p_cred_break():
    cb = jload("schemas/credential.schema.json")["$defs"]["CredentialBreak"]
    s = json.dumps(cb.get("allOf"))
    ok = '"const": "log_seal"' in s and '"not": {"required": ["compromised_policy"]}' in s
    return ok, "credential.schema.json $defs/CredentialBreak: if role == log_seal then compromised_policy must be absent"


def p_absent_notary():
    d = jload("schemas/profile-artifact.schema.json")["$defs"]["AbsentNotaryProof"]
    props = set(d.get("properties", {}))
    need = {"head_inclusion_proof", "head_consistency_proof", "reorg_prev_checkpoint", "reorg_prev_checkpoint_txid",
            "reorg_prev_checkpoints_proof", "reorg_prev_consistency_proof"}
    return need <= props, f"profile-artifact.schema.json $defs/AbsentNotaryProof carries all 6 catch-up fields: {sorted(need & props)}"


def p_entry_key():
    hits = corpus_has_token("entry_key")
    tools_hits = [f for f in glob.glob("tools/*.py") if re.search(r"(?<![A-Za-z0-9_])entry_key(?![A-Za-z0-9_])", text(f))]
    lr = jload("schemas/log.schema.json")["$defs"]["LogRevocation"]
    dk = "denial_key" in json.dumps(lr)
    return not hits and not tools_hits and dk, f"'entry_key' in corpus+vectors: {hits or 'none'}; in tools/: {tools_hits or 'none'}; LogRevocation carries denial_key: {dk}"


def p_replay_fn():
    hits = corpus_has_token("check_local_replay_or_crash")
    tools_hits = [f for f in glob.glob("tools/*.py") + glob.glob("conformance/*/*.py") if "check_local_replay_or_crash" in text(f)]
    return not hits and not tools_hits, f"'check_local_replay_or_crash' in corpus+vectors: {hits or 'none'}; in tools/ or conformance/: {tools_hits or 'none'}"


def p_zero_debit():
    k = [q for q in jload("registry/constraints.json")["standard_quota_kinds"] if q["kind"] == "seallink/count"][0]
    ok = "unit == 'starts'" in k["reserve_formula"]
    return ok, f"registry seallink/count reserve_formula: {k['reserve_formula']}"


def p_migration():
    c = sec_case("d21-fix23-migration-return-a-to-b-to-a-admit")
    entries = c["inputs"]["journal"]["initial_entries"]
    prior = [e["body"] for e in entries if e.get("kind") == "migration-applied"]
    p = c["inputs"]["migration"]["payload"]
    key_adr = (p["service_type"], p["label"])
    hw = max(b["source_journal_pos"] for b in prior if (b["service_type"], b["label"]) == key_adr)
    key4 = (p["holder"]["name"], p["service_type"], p["label"], p["source_executor"]["name"])
    hw4 = [b["source_journal_pos"] for b in prior if (b["holder_name"], b["service_type"], b["label"], b["source_name"]) == key4]
    adr_refuses = p["journal_pos"] <= hw
    ok = c["expected_verdict"] == "ADMIT" and adr_refuses and not hw4
    return ok, (f"vector {c['id']} expects {c['expected_verdict']}: new journal_pos={p['journal_pos']} from {p['source_executor']['name']}; "
                f"ADR key {key_adr} high-water={hw} -> stale under ADR-032; spec 4-tuple key {key4} has no prior entry")


def p_module_tags():
    w = jload("vectors/wire-jcs-and-hashes.json")
    l = jload("vectors/ledger-scripts-and-opreturn.json")
    untagged = {"wire-jcs-and-hashes.json:jcs_negative": sum("module" not in x for x in w["jcs_negative"]),
                "wire-jcs-and-hashes.json:jcs_positive": sum("module" not in x for x in w["jcs_positive"]),
                "ledger-scripts-and-opreturn.json:opreturn_frames": sum("module" not in x for x in l["opreturn_frames"])}
    return all(v > 0 for v in untagged.values()), f"vector cases without a 'module' tag: {untagged}"


def p_trace_counts():
    d = jload("conformance/traces-regtest/observed-traces.json")
    verdicts = sum(len(v["verdicts"]) for k, v in d.items() if k.startswith("trace_") and isinstance(v.get("verdicts"), dict))
    offline = sum(len(v.get("offline_supplementary_checks", {})) for k, v in d.items() if k.startswith("trace_"))
    txs = sum(d["live_opreturn_action_counts"].values())
    ok = (verdicts, offline, txs) == (110, 4, 78) and d["spec_version"] == "1.0.0-draft.21"
    return ok, f"observed-traces.json (spec_version {d['spec_version']}): {verdicts} live verdicts + {offline} offline checks, {txs} decoded SLNK txs (ADR says 108 / 75)"


def p_site_builder():
    s = text("tools/build_site.py")
    ok = "zero historical-tag code execution" in s and "NEVER extract or execute tools/ from historical tags!" in s
    return ok, "tools/build_site.py renders historical archives with the current trusted builder ('zero historical-tag code execution')"


# --------------------------------------------------------------------------- items
A021, A027 = "decisions/ADR-021-self-describing-0x13-and-0x0c-recovery.md", "decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md"
S01, S02, S03, S04, S05, S06, S07 = ("spec/SPEC-01-wire-and-crypto.md", "spec/SPEC-02-ledger-and-names.md", "spec/SPEC-03-identity-and-custody.md",
                                     "spec/SPEC-04-origin-and-guardianship.md", "spec/SPEC-05-contracts-and-credentials.md",
                                     "spec/SPEC-06-grants-and-delegation.md", "spec/SPEC-07-services-and-portability.md")
PA = "profiles/PROFILE-artifact-v1.md"


def item(id_, sev, sec, title, adr, corpus, why, fn=None):
    return {"id": id_, "sev": sev, "adr_section": sec, "title": title, "adr": adr, "corpus": corpus, "why": why, "extra": fn}


ITEMS = [
    item("C-01", "LOW", "Decision", "ADR-033: bearer-session executor_ref binding 'fail-closed if presented_manifests is None'",
         ("decisions/ADR-033-federated-screening-contour-a-and-bearer-sessions.md", 28, "`executor_ref` provider binding (fail-closed if `presented_manifests is None`)"),
         [(S06, 190, "`presented_manifests = None` defaults to `{}`"),
          (S03, 166, "without falling back to `chain.manifests` or local cache"),
          ("vectors/RUNNERS.md", 117, "(3) `chain.manifests` fallback by `m.h` then `name`")],
         "None defaults to {} and the non-exclusive cascade then resolves the holder/provider manifests (chain.manifests / local cache); "
         "only an explicitly present inline key fails closed. The ADR makes None itself fail closed (reference ADMITs: poc_adr_behavior.py)."),
    item("C-02", "LOW", "Decision", "ADR-005: Profile W 'legal' witnessScript list omits both_of_2 and single_use_1_of_2",
         ("decisions/ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md", 32, "a legal SealLink single-key, `m-of-n` multisig, `either_of_2`, `arbiter_or_both`, or `0x0e` CSV template"),
         [(S02, 205, "one of the 5 canonical SealLink branch templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending` per `§3.1`"),
          (S02, 98, "`<clause_verify(a)> <clause(b)>`"),
          (S02, 100, "`OP_IF <issuer> OP_CHECKSIG OP_ELSE <grantee> OP_CHECKSIG OP_ENDIF`")],
         "The ADR's closed list drops both_of_2 (BranchKeySpec form, used by recovery_seal/roster_seal/vacant slots) and single_use_1_of_2 "
         "(0x11 grant seals), so an ADR-built parser rejects valid 0x11 and BranchKeySpec 0x0c spends.", p_templates),
    item("C-03", "LOW", "Decision", "ADR-027: LegacyFirstUpdateProof 'verifying legacy input scriptSig'",
         (A027, 31, "verifying legacy input `scriptSig` + `OP_NAME_NEW` prevout tx"),
         [(PA, 75, "authenticates strictly via `txid_branch` + `coinbase_merkle_branch`"),
          (PA, 75, "ALWAYS marks **`owner_authored = false`**"),
          (PA, 81, "allow any consensus-valid registrar script")],
         "The profile authenticates the witnessless legacy registrar FIRSTUPDATE only by Merkle inclusion plus the OP_NAME_NEW commitment and "
         "defines no legacy sighash/scriptSig verification; the ADR describes a check that does not exist.", p_legacy_scriptsig),
    item("C-04", "LOW", "Decision", "ADR-027: max_tip_age_seconds 'enforced unconditionally'",
         (A027, 31, "Tip `NAME_EXPIRED` and `max_tip_age_seconds` (default `5400s`, `OQ-013`) are enforced unconditionally"),
         [(PA, 70, "On terminal pages (`has_more == false`), whenever `current_time` is supplied (mandatory on non-`regtest`), enforce **`current_time - headers[-1].nTime <= max_tip_age_seconds`**")],
         "The tip-age bound applies only on terminal pages and only when current_time is supplied (optional on regtest). "
         "(The profile's own bullet heading at PROFILE-artifact-v1.md:70 says 'on EVERY post-registration page' and should be fixed too.)", p_tip_age),
    item("C-05", "LOW", "Consequences", "ADR-011: OpenSSH sk-* 'slots already reserved in registry/crypto-algorithms.json'",
         ("decisions/ADR-011-four-core-mti-algorithms-and-webauthn-module.md", 42,
          "OpenSSH `sk-*` hardware keys and PQC suites wait for post-v1.0 SLIPs (slots already reserved in `registry/crypto-algorithms.json`)"),
         [(S01, 105, "equal-footing `reserved_optional_module` slots (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`)")],
         "The registry reserves 5 PQC/national slots and no OpenSSH sk-* slot.", p_sk_slot),
    item("C-06", "LOW", "Decision", "ADR-013: 'WIRE_NUMBER checked deterministically in Step 2'",
         ("decisions/ADR-013-portable-three-stage-wire-pipeline.md", 30, "numbers (`WIRE_NUMBER` checked deterministically in Step 2)"),
         [(S01, 202, "execute whole-tree precedence strictly: **Step 3 (`WIRE_DUPLICATE`) -> Step 4a (`WIRE_SIZE`) -> Step 4b (`null` -> `WIRE_VALUE`) -> Step 4c (any replaced malformed numeric token"),
          (S01, 207, "Any replaced lexical malformed numeric token, floating-point number, negative integer, or integer `> 9007199254740991` (`SL-WIRE-007`) -> `WIRE_NUMBER`")],
         "Step 2 only partitions malformed numeric tokens; the WIRE_NUMBER refusal is Step 4c, behind WIRE_DUPLICATE and WIRE_VALUE. "
         "Two pinned vectors flip under the ADR rule.", p_wire_number),
    item("C-07", "LOW", "Decision", "ADR-004: window_only allowed whenever the executor opts in (drops require_seal override)",
         ("decisions/ADR-004-utxo-seals-and-typed-opreturn-actions.md", 30, "refused by default with `GRANT_SEAL_REQUIRED` unless local executor policy explicitly opts in"),
         [(S06, 46, "an action profile's `require_seal = true` (`registry/actions.json`) **always overrides** local executor `window_only` opt-in (`GRANT_SEAL_REQUIRED`)"),
          ("decisions/ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md", 34, "disabled unless executor opts in and `actions.json` `require_seal == false`")],
         "Executor opt-in is not sufficient: require_seal=true actions still refuse GRANT_SEAL_REQUIRED. ADR-030 states the rule correctly, "
         "so ADR-004 also contradicts its own cited sibling.", p_window_only),
    item("C-08", "LOW", "Decision", "ADR-009: SL-WIRE-005 forbidden-code-point set omits DEL, C1 controls and unpaired surrogates",
         ("decisions/ADR-009-restricted-jcs-canonical-wire-encoding.md", 32,
          "control characters `< U+0020` except `\\n` (`U+000A`) in permitted multiline strings AND Unicode noncharacters `U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF` (`SL-WIRE-005` -> `WIRE_STRING`"),
         [(S01, 21, "excluding `U+007F` (DEL), the C1 control block `U+0080..U+009F`, unpaired surrogates, and all Unicode noncharacters"),
          (S01, 208, "Any forbidden string code point (`< U+0020`, `U+007F..U+009F`, unpaired surrogate, or Unicode noncharacter")],
         "The ADR restates SL-WIRE-005 as a closed set that leaves out three classes the spec forbids; pinned negatives exist for two of them.", p_wire_string),
    item("C-09", "LOW", "Decision", "ADR-006: 'any unknown opcode in 0x15-0x1f ... fails closed' drops the owner-authored precondition",
         ("decisions/ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md", 29, "any unknown opcode in `0x15`–`0x1f` confirmed at `h_frame` fails closed (**`ORIGIN_STATUS_INCOMPLETE`**)"),
         [(S02, 266, "any `SLNK` frame placed inside a non-`SIGHASH_ALL` or non-owner-authored transaction is **completely inert** and MUST NOT trigger a compromise break, cancel, or `ORIGIN_STATUS_INCOMPLETE`"),
          (S02, 151, "malformed or reserved `0x15`–`0x1f` frames")],
         "For a reserved-range frame on a non-owner-authored update the spec mandates inertness (MUST NOT fail closed); 'any ... fails closed' says the opposite."),
    item("C-10", "LOW", "Decision", "ADR-007: sftp and seallink listed in the 'allowlist for automatic off-chain fetch'",
         ("decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md", 31,
          "Enforces a closed 7-scheme allowlist for automatic off-chain fetch (`https`, `blossom`, `ipfs`, `magnet`, `nostr`, `sftp`, `seallink`"),
         [(S03, 168, "`sftp` [never auto-fetched]"),
          ("registry/locator-schemes.json", 83, "NEVER auto-fetched without explicit operator configuration"),
          ("registry/locator-schemes.json", 90, "(never direct network fetch)")],
         "The 7 allowed_schemes are syntax-allowed locator schemes, not an auto-fetch allowlist: sftp is never auto-fetched by default and "
         "seallink is never fetched over the network.", p_locators),
    item("C-11", "LOW", "Decision", "ADR-019: State-4 adults never need the majority_unix opening (except the 0x10 rule)",
         ("decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md", 29,
          "adult verifications remain **permanently autonomous without requiring `OQ-001` time intervals or disclosing `majority_unix`** — with the single narrow disambiguation rule (`D20-FIX-04`)"),
         [(S04, 40, "Once sticky State-4 emancipation completes via `capacity/1` + handover or post-`capacity/1` `0x0c`, adult verifiers MUST NOT require opening `majority_unix`"),
          (S04, 177, "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`"),
          (S04, 193, "a childhood `0x0c` promoted before `T` MUST NEVER auto-emancipate when `T` arrives and MUST remain `GUARDIAN_TRANSFER_PENDING`")],
         "The opening exemption covers only capacity/1 paths. Calendar-majority 0x0c emancipation still needs T to tell a childhood 0x0c from a "
         "post-majority one; an ADR-guided verifier that skips T fails open.", p_majority),
    item("C-12", "LOW", "Decision", "ADR-020: same majority_unix opt-out restated in Decision 4",
         ("decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md", 33,
          "Once confirmed in sticky adult `State 4`, autonomous evaluations omit `OQ-001` and `majority_unix` unless a historical `0x10` cancellation occurred"),
         [(S04, 40, "Once sticky State-4 emancipation completes via `capacity/1` + handover or post-`capacity/1` `0x0c`, adult verifiers MUST NOT require opening `majority_unix`"),
          (S04, 177, "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`")],
         "Same conflict as C-11 in a second ADR.", p_majority),
    item("C-13", "LOW", "Decision", "ADR-020: guardian signer-key disjointness placed in Pass 2",
         ("decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md", 31, "Pass 2 (authoritative `link.grant`, `0x0b`, and `seen_signer_pks` disjointness)"),
         [(S04, 104, "AND all verifying signing public keys (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots -> **`GUARDIAN_INACTIVE`**"),
          (S04, 105, "Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2 `CRED_ISSUER_CLOSED`")],
         "Signer-key disjointness is a Pass-1 check; moving it to Pass 2 changes the refusal (CRED_ISSUER_CLOSED instead of GUARDIAN_INACTIVE) when a shared key and a 0x0b(grant) break coincide."),
    item("C-14", "LOW", "Decision", "ADR-022: foreign verifiers accept any link.grant-signed statement",
         ("decisions/ADR-022-statement-model-foreign-devices-and-salted-profiles.md", 30,
          "— accepting only `link.grant` (or `guardian_approvals[]` for ward `identity-link`, or `service.receipt_key` for `migration-fence`/`migration-accept`)"),
         [(S03, 103, "AND **EVERY** own-host-only `statement_kind ∈ {\"config-section\", \"root-rotate\", \"root-cancel\"}` (even when `link.grant`-signed) with **`DEVICE_UNAUTHORIZED`**")],
         "Own-host-only kinds are refused at foreign verifiers even when link.grant-signed; the ADR's signer matrix omits that ban.", p_foreign_stmt),
    item("C-15", "LOW", "Decision", "ADR-025: every 0x08 termination with spend_txid must be arbiter/moderator-signed",
         ("decisions/ADR-025-script-derived-termination-and-ward-assent-anchoring.md", 27,
          "and is signed off-chain by an explicit BIP-340 `arbiter_signing_policy` / `moderation.moderator_key` whose public-key set is strictly disjoint from all party keys"),
         [(S05, 71, "When `termination_branch == \"arbiter\"`: MUST be signed **strictly** under explicit BIP-340 `contract.arbiter_signing_policy`"),
          (S05, 72, "When `termination_branch ∈ {\"issuer_only\", \"either_party\", \"both_together\"}`: signed EITHER under an autonomous party's `signing_policy`")],
         "Arbiter/moderator signing applies to the arbiter branch only; party branches are party-signed. Pinned ADMIT vectors supply spend_txid with no arbiter policy at all.", p_termination),
    item("C-16", "LOW", "Decision", "ADR-018: cites field path link.nostr (also in the H1 title and Drivers)",
         ("decisions/ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md", 31, "**Zero-authority `link.nostr`:** `nostr` confers zero authorization anywhere in Core."),
         [(S03, 21, "Authority & origin root object: closed subset of `{cred, grant, notary, release, origin}`."),
          (S03, 23, "| `nostr` | Yes | Optional non-authoritative Nostr transport/discovery key"),
          ("decisions/README.md", 67, "& Zero-Authority `nostr`")],
         "nostr is a top-level name-value member; link is closed to {cred, grant, notary, release, origin}. The README index title is right; the ADR title/body are stale.", p_link_nostr),
    item("C-17", "LOW", "Decision", "ADR-017: 64-hex role key 'saving ~14 B/role' (exact JCS saving is 6 B)",
         ("decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md", 29, "compact 64-hex strings for 1-of-1 BIP-340 keys (saving ~14 B/role)"),
         [(S03, 21, "Each of `cred`, `grant`, `notary`, `release` is either a single `xonly_64hex` key or an on-chain threshold pin `{\"p\":\"<sha256_of_JCS(ThresholdPolicy)>\"}`."),
          (S03, 40, "canonical Restricted JCS occupies at most **510 bytes**")],
         "Under Restricted JCS the two corpus encodings differ by exactly 6 bytes per role (`{\"p\":` + `}`).", p_bytes),
    item("C-18", "LOW", "Decision", "ADR-023: credential-break tuple includes compromised_policy for every role incl. log_seal",
         ("decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md", 31,
          "`seallink-credential-break/1` commits `(genesis, issuer: {name, registration}, role, compromised_policy, h_c, name_input)` with `role ∈ {\"cred\", \"notary\", \"grant\", \"release\", \"log_seal\"}` (plus optional `log_id` for `role = \"log_seal\"`)"),
         [(S05, 107, "For **`role == \"log_seal\"`**: `compromised_policy` is FORBIDDEN")],
         "A log_seal break must omit compromised_policy; an ADR-shaped digest would never match the cold-reconstructed candidate and the freeze would be missed.", p_cred_break),
    item("C-19", "LOW", "Decision", "ADR-026: RFC 9162 catch-up 'across all 4 stateful sites' (spec: 5, incl. AbsentNotaryProof)",
         ("decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md", 35,
          "uniformly across all 4 stateful sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `ArtifactTicket`)"),
         [(S05, 195, "are propagated uniformly across **ALL 5** head/handover sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` `release_*`)"),
          (PA, 38, "mandatory 5-site stateful catch-up")],
         "The closed list drops AbsentNotaryProof, one of the draft.21 D21-DEC-2 sites; a checklist built from the ADR skips consistency proofs on absent-notary proofs.", p_absent_notary),
    item("C-20", "LOW", "Decision", "ADR-026: cites a non-existent field `entry_key` (corpus: denial_key)",
         ("decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md", 33, "mandatory `rec_b` signature & `entry_key` check"),
         [(S05, 201, "Key hash `k = SHA256(UTF8(denial_key))`")],
         "No schema, spec, registry, vector or tool defines entry_key; the SMT key field is denial_key.", p_entry_key),
    item("C-21", "LOW", "Decision", "ADR-030: cites a non-existent step function check_local_replay_or_crash()",
         ("decisions/ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md", 31, "`check_local_replay_or_crash()`"),
         [(S06, 147, "5.6. **Local journal replay & crash-recovery check (ALL recipient modes):**")],
         "Dangling identifier: the name exists nowhere in the repository except this ADR; the corpus step is Step 5.6.", p_replay_fn),
    item("C-22", "LOW", "Decision", "ADR-030: 'zero-debit agent/session checkpoint/halt' drops the unit == starts condition",
         ("decisions/ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md", 33, "and zero-debit `agent/session` `checkpoint`/`halt`"),
         [(S06, 69, "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == \"starts\"`, else `1`"),
          ("registry/constraints.json", 75, "\"reserve_formula\": \"0 if (action == 'agent/session' and unit == 'starts' and arguments.get('op') in ('checkpoint', 'halt')) else 1\"")],
         "Only seallink/count quotas in unit 'starts' are zero-debit; other units and kinds still debit, so the ADR under-debits.", p_zero_debit),
    item("C-23", "LOW", "Decision", "ADR-032: source_journal_pos anti-replay keyed per (service_type, label) (spec: 4-tuple)",
         ("decisions/ADR-032-four-proof-service-migration-and-receipt-key-parity.md", 33, "per-`(service_type, label)` monotonic `source_journal_pos` anti-replay"),
         [(S07, 43, "strictly monotonic `source_journal_pos` keyed per 4-tuple **`(holder_name, service_type, label, source_name)`**"),
          (S06, 212, "enforcing per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos` exclusivity")],
         "ADR-032 keeps the pre-D21-FIX-23 keying; it refuses the pinned A->B->A return migration that the spec admits.", p_migration),
    item("C-24", "LOW", "Decision", "ADR-034: 'every vector case in vectors/ carries an explicit module tag'",
         ("decisions/ADR-034-five-optional-modules-and-exploratory-draft-profiles.md", 29, "every vector case in `vectors/` carries an explicit `\"module\"` tag"),
         [("CONFORMANCE.md", 26, "Every vector case in `vectors/` belongs to `module = \"core\"` unless tagged with one of the five optional module tags below"),
          ("CONFORMANCE.md", 63, "with every case in `vectors/refusal-coverage-matrix.json` and `vectors/security-conformance.json` tagged with `\"module\"`")],
         "Only refusal-coverage-matrix, security-conformance and fido2_wire_checks are tagged; other suites rely on the implicit core default.", p_module_tags),
    item("C-25", "LOW", "Decision", "ADR-037: stale live-trace evidence numbers (108 verdicts / 75 txs; draft.21 evidence: 110 / 78)",
         ("decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md", 31, "(**108** live cold-observed `Tier1Verifier` verdicts + 4 offline checks"),
         [("CHANGELOG.md", 7, "(**`110` live cold-observed verdicts** + **`4` offline supplementary checks**"),
          ("CHANGELOG.md", 7, "dynamically decoded across `78` Node B raw txs"),
          ("decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md", 31, "dynamically decoded across 75 Node B raw txs")],
         "The Decision line still carries draft.20 numbers; the draft.21 evidence file and CHANGELOG say 110 verdicts and 78 txs.", p_trace_counts),
    item("C-26", "LOW", "Decision", "ADR-038: historical bundles rebuilt 'via each SSH-verified tag's own builder' (removed by D21-FIX-30)",
         ("decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md", 34, "verbatim via each SSH-verified tag's own builder or verified release assets"),
         [("CHANGELOG.md", 16, "with zero historical-tag Python execution"),
          ("tools/build_site.py", 864, "NEVER extract or execute tools/ from historical tags!")],
         "Published supply-chain claim, not normative: draft.21 renders historical archives with the current trusted builder; executing a tag's own builder is the removed behaviour.", p_site_builder),
]


def check(it):
    ok = True
    p, n, q = it["adr"]
    have = q in line(p, n)
    ok &= have
    print(f"[{it['id']}] {it['sev']} ({it['adr_section']}) {it['title']}")
    print(f"   ADR    {p}:{n}: \"{q}\"  [{'present' if have else 'MISSING'}]")
    for cp, cn, cq in it["corpus"]:
        h = cq in line(cp, cn)
        ok &= h
        print(f"   CORPUS {cp}:{cn}: \"{cq}\"  [{'present' if h else 'MISSING'}]")
    if it.get("extra"):
        r, msg = it["extra"]()
        ok &= bool(r)
        print(f"   CHECK  {msg}  [{'holds' if r else 'FAILS'}]")
    print(f"   WHY    {it['why']}")
    print(f"   => {'CONFIRMED' if ok else 'NOT-CONFIRMED'}")
    return ok


def main():
    if not os.path.isdir("decisions") or not os.path.isdir("spec"):
        print("RESULT: NOT-CONFIRMED error: run from repo root")
        return 2
    if "--list" in sys.argv:
        for it in ITEMS:
            print(it["id"], it["sev"], it["adr_section"], it["adr"][0] + ":" + str(it["adr"][1]), "-", it["title"])
        print(f"RESULT: CONFIRMED listed {len(ITEMS)} items (not executed)")
        return 0
    sel = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
    items = [it for it in ITEMS if sel is None or it["id"] in sel]
    if not items:
        print("RESULT: NOT-CONFIRMED no matching items")
        return 1
    res = [(it, check(it)) for it in items]
    bad = [it["id"] for it, ok in res if not ok]
    if bad:
        print(f"RESULT: NOT-CONFIRMED {len(res) - len(bad)}/{len(res)} confirmed; not confirmed: {bad}")
        return 1
    dec = sum(1 for it, _ in res if it["adr_section"] == "Decision")
    adrs = sorted({os.path.basename(it["adr"][0])[:7] for it, _ in res if it["adr_section"] == "Decision"})
    print(f"RESULT: CONFIRMED {len(res)}/{len(res)} ADR contradictions ({dec} in Decision sections of {len(adrs)} ADRs); "
          f"'synchronized all contradicting ADR Decision lines' does not hold")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"ERROR: {type(e).__name__}: {e}")
        print("RESULT: NOT-CONFIRMED error while running checks")
        sys.exit(2)
