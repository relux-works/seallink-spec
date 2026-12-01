#!/usr/bin/env python3
"""Draft.17 review slice: M1 (avatar context label), M2 (named-recipient refusal codes),
L1 (migration vocabulary) and the two draft.17 Implementation Notes.

Offline and deterministic. Inputs are published, legitimate fixtures; every mutation is a
single, named change. The code under test is executed; the oracle is the published prose,
registry text and (where relevant) the externally cited Namecoin Core nc28.0 source.
"""
from __future__ import annotations

import copy
import inspect
import re
from typing import Any

from _common import Repo, h32, main_for

# ---------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------


def _sec(r: Repo):
    return r.mod("build_security_suite")


def _run_case(r: Repo, case_id: str, inputs: dict | None = None, **over: Any) -> dict:
    """Execute a published case (optionally with replaced inputs) without exposing expected_* fields."""
    c = r.security_cases[case_id]
    case = {k: v for k, v in c.items() if not k.startswith("expected")}
    case = copy.deepcopy(case)
    if inputs is not None:
        case["inputs"] = inputs
    case.update(over)
    v, code = _sec(r).execute_security_case(case)
    return {"verdict": v, "code": code}


def _src_lines(fn) -> list[int]:
    ls, start = inspect.getsourcelines(fn)
    return [start, start + len(ls) - 1]


def _grep(path, pattern: str) -> list[dict]:
    out = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if re.search(pattern, line):
            out.append({"line": i, "text": line.strip()[:240]})
    return out


# ---------------------------------------------------------------------------------------
# M1 — application-defined avatar context labels must not select the optional FIDO module
# ---------------------------------------------------------------------------------------

M1_LABELS = [
    "developer",  # draft.16 ordinary control
    "client_data_hex",  # draft.16 witness
    "authenticator_data_hex",
    "sigs",
    "alg",
    "auth_alg",
    "presence",
    "min_presence",
    "webauthn",
    "fido2-es256",
    "uv",
]


def m1_avatar_labels(r: Repo) -> dict:
    sl, sv = r.sl, r.sv
    card = r.case_inputs("d13-c2-card-avatar-and-links-admit")["object"]
    core = sv.Tier1Verifier()  # default: core only
    fido = sv.Tier1Verifier(enabled_modules=["core", "webauthn-fido2"])
    rows = {}
    for lab in M1_LABELS:
        c = copy.deepcopy(card)
        c["avatars"] = {lab: copy.deepcopy(card["avatar"])}
        serr = sv.validate_against_schema("schemas/card.schema.json", c, require_jsonschema=True)
        ok_c, res_c = core.verify_wire_bytes(sl.jcs_encode(c))
        ok_f, res_f = fido.verify_wire_bytes(sl.jcs_encode(c))
        rows[lab] = {
            "schema_pass": serr is None,
            "core_only_wire": "ADMIT" if ok_c else res_c,
            "with_fido_module_wire": "ADMIT" if ok_f else res_f,
        }
    # Negative controls: genuine FIDO constructs must still be gated on a core-only verifier.
    q5 = r.case_inputs("d16-q5-contract-bound-name-recipient-fido2-uv-admit")
    inv_raw = sl.jcs_encode(q5["invocation"])
    ok_ic, res_ic = core.verify_wire_bytes(inv_raw)
    ok_if, res_if = fido.verify_wire_bytes(inv_raw)
    controls = {
        "fido2_signed_invocation_core_only_wire": "ADMIT" if ok_ic else res_ic,
        "fido2_signed_invocation_with_module_wire": "ADMIT" if ok_if else res_if,
        "d16-q1-fido2-disabled-auth-challenge-action-unsupported": _run_case(
            r, "d16-q1-fido2-disabled-auth-challenge-action-unsupported"
        ),
        "d16-q1-core-only-refuses-grant-min-presence-uv-action-unsupported": _run_case(
            r, "d16-q1-core-only-refuses-grant-min-presence-uv-action-unsupported"
        ),
    }
    return {
        "labels": rows,
        "controls": controls,
        "detector_source_lines": {
            "_is_opaque_user_map": _src_lines(sv._is_opaque_user_map),
            "_uses_webauthn_fido2": _src_lines(sv._uses_webauthn_fido2),
        },
    }


# ---------------------------------------------------------------------------------------
# M2 — named-recipient refusal codes: invocation (and session-open, same helper) vs login
# ---------------------------------------------------------------------------------------

# What the published text says, verbatim anchors at the reviewed commit.
M2_TEXT = {
    "SPEC-06:24": "missing or mismatched `recipient_auth_proof` refuses AUTH_KEY_UNPINNED; "
    "verifies `invocation.signatures.policy` equals the enrolled AuthEntry key (alg, key, rp_id?, WIRE_SIGNATURE)",
    "SPEC-06:145 (Step 5.5)": "1-of-1 policy (WIRE_SIGNATURE) BEFORE checking entry.seal; resolve name; origin gate; "
    "manifest + recipient_auth_proof -> MANIFEST_UNAVAILABLE / MANIFEST_MISMATCH / AUTH_KEY_UNPINNED / SEAL_SPENT / "
    "SEAL_UNAVAILABLE; policy equals enrolled AuthEntry key + expected_rp_id + presence (WIRE_SIGNATURE)",
    "SPEC-03:87": "domain-level set_kind or step-count mismatches map per set: auth -> AUTH_KEY_UNPINNED",
    "SPEC-03:179 (login)": "head MUST match manifest.sets.auth, entry MUST match (network, owner, auth_alg, auth_pubkey, rp_id?), "
    "proof exactly 16 steps + inclusion (AUTH_KEY_UNPINNED on mismatch)",
    "registry AUTH_KEY_UNPINNED": "Manifest lacks sets.auth pin, required auth proof is missing, set-head/Merkle proof fails "
    "verification, or disclosed auth entry mismatches alg/key/rp_id.",
    "registry MANIFEST_MISMATCH": "Manifest or set bytes fail SHA-256 pin, name, network, or seq equality.",
}


def _q5(r: Repo) -> dict:
    return r.case_inputs("d16-q5-contract-bound-name-recipient-fido2-uv-admit")


def _drop_manifests_of(store: dict | None, name: str) -> int:
    if not isinstance(store, dict):
        return 0
    ks = [k for k, v in store.items() if isinstance(v, dict) and v.get("owner") == name]
    for k in ks:
        store.pop(k)
    return len(ks)


def _drop_recipient_manifests(inp: dict, name: str) -> None:
    """Remove the recipient manifest from the presentation AND from the configured ChainView store."""
    b = inp["bundle"]
    b.pop("recipient_manifest", None)
    _drop_manifests_of(b.get("manifests"), name)
    _drop_manifests_of(inp["chain"].get("manifests"), name)


def m2_named_recipient_codes(r: Repo) -> dict:
    base_id = "d16-q5-contract-bound-name-recipient-fido2-uv-admit"
    name = _q5(r)["bundle"]["grants"][0]["payload"]["recipient"]["name"]
    inv: dict[str, dict] = {}

    inv["positive"] = _run_case(r, base_id)

    x = _q5(r)
    _drop_recipient_manifests(x, name)
    inv["absent_manifest"] = _run_case(r, base_id, x)

    x = _q5(r)
    good = copy.deepcopy(x["bundle"]["recipient_manifest"])
    _drop_recipient_manifests(x, name)
    good["sets"]["auth"]["sha256"] = h32("audit-wrong-auth-head")
    x["bundle"]["recipient_manifest"] = good
    inv["wrong_manifest_commitment"] = _run_case(r, base_id, x)

    x = _q5(r)
    x["bundle"].pop("recipient_auth_proof")
    inv["missing_auth_proof"] = _run_case(r, base_id, x)

    # A genuinely enrolled, unspent, *different* entry (the ssh-ed25519 key) while the FIDO2 key signs.
    x = _q5(r)
    x["bundle"]["recipient_auth_proof"] = r.case_inputs("d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse")[
        "bundle"
    ]["recipient_auth_proof"]
    inv["wrong_disclosed_key_valid_entry"] = _run_case(r, base_id, x)

    x = _q5(r)
    pf = x["bundle"]["recipient_auth_proof"]["proof"]
    pf["steps"] = pf["steps"] + [{"hash": h32("audit-extra-step"), "side": "L"}]  # 17 steps: schema-valid 16..34
    inv["proof_17_steps"] = _run_case(r, base_id, x)

    x = _q5(r)
    x["bundle"]["recipient_auth_proof"]["proof"]["steps"][0]["hash"] = h32("audit-tampered-sibling")
    inv["proof_tampered_sibling"] = _run_case(r, base_id, x)

    x = _q5(r)
    x["bundle"]["recipient_auth_proof"]["head"]["set_kind"] = "devices"
    inv["head_wrong_set_kind"] = _run_case(r, base_id, x)

    inv["spent_auth_seal (published)"] = _run_case(r, "d16-q5-name-recipient-spent-auth-seal-refuse")
    inv["min_presence_unmet (published)"] = _run_case(r, "d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse")
    inv["policy_2of2 (published)"] = _run_case(r, "d16-mut-named-recipient-2of2-sig-policy-refuse")

    x = r.case_inputs("d16-mut-named-recipient-2of2-sig-policy-refuse")
    rname = x["bundle"]["recipient_manifest"]["owner"]
    _drop_recipient_manifests(x, rname)
    inv["precedence_2of2_and_absent_manifest"] = _run_case(r, "d16-mut-named-recipient-2of2-sig-policy-refuse", x)

    x = _q5(r)
    sig = x["invocation"]["signatures"]["sigs"][0]
    s = sig["sig"]
    sig["sig"] = s[:-2] + ("00" if s[-2:] != "00" else "01")
    inv["bad_signature_bytes"] = _run_case(r, base_id, x)

    # Login (SPEC-03 named auth challenge) — published cases and the same proof mutations.
    login = {
        cid: _run_case(r, cid)
        for cid in (
            "d13-c2-auth-salted-bip340-audience-admit",
            "d13-c2-auth-challenge-missing-proof-refuse",
            "d13-c2-auth-proof-steps-over-16-refuse",
            "d13-c2-auth-proof-tampered-sibling-refuse",
            "d13-c2-auth-proof-wrong-head-type-refuse",
            "bnd-auth-named-wrong-key-with-valid-seal-refuse",
        )
    }
    li = r.case_inputs("d13-c2-auth-salted-bip340-audience-admit")
    li2 = copy.deepcopy(li)
    li2["manifests"] = {}
    _drop_manifests_of(li2["chain"].get("manifests"), li2["challenge"]["payload"]["name"])
    login["absent_manifest (mutation of d13-c2-auth-salted-bip340-audience-admit)"] = _run_case(
        r, "d13-c2-auth-salted-bip340-audience-admit", li2
    )
    li3 = copy.deepcopy(li)
    owner = li3["challenge"]["payload"]["name"]
    k = next(k for k, v in li3["manifests"].items() if v.get("owner") == owner)
    m = li3["manifests"].pop(k)
    m["sets"]["auth"]["sha256"] = h32("audit-wrong-auth-head-login")
    li3["manifests"] = {k: m}
    login["wrong_manifest_commitment (mutation)"] = _run_case(r, "d13-c2-auth-salted-bip340-audience-admit", li3)

    # Unified verify_set_entry (SPEC-03:87 promises a per-set mapping for domain-level mismatches:
    # auth -> AUTH_KEY_UNPINNED, devices -> DEVICE_UNAUTHORIZED, certs/members -> MANIFEST_MISMATCH).
    set_entry = {}
    for kind in ("auth", "devices"):
        cid = f"d16-h07-verify-set-entry-{kind}-admit"
        set_entry[f"{kind}: unmodified"] = _run_case(r, cid)
        y = r.case_inputs(cid)
        pf = y["entry_proof"]["proof"]
        pf["steps"] = pf["steps"] + [{"hash": h32("audit-extra-step-" + kind), "side": "L"}]
        set_entry[f"{kind}: 17 steps (step-count mismatch)"] = _run_case(r, cid, y)
        y = r.case_inputs(cid)
        y["entry_proof"]["head"]["set_kind"] = "members" if kind == "auth" else "auth"
        set_entry[f"{kind}: head.set_kind changed (set_kind mismatch)"] = _run_case(r, cid, y)

    sv = r.sv
    call_sites = {}
    src = (r.root / "tools/seallink_verifier.py").read_text().splitlines()
    for i, line in enumerate(src, 1):
        if "unpinned_err=" in line and "unpinned_err=unpinned_err" not in line:
            call_sites[i] = {"unpinned_err": line.split("=", 1)[1].strip().strip(",").strip('"'),
                             "pin_mismatch_err": src[i].split("=", 1)[1].strip().strip(",").strip('"')}
    helper_callers = [i for i, line in enumerate(src, 1) if "self._verify_named_recipient_auth(" in line]
    return {
        "invocation_surface": inv,
        "login_surface": login,
        "verify_set_entry_per_set_mapping": set_entry,
        "published_text": M2_TEXT,
        "verifier_error_mapping_call_sites": call_sites,
        "named_helper_lines": _src_lines(sv.Tier1Verifier._verify_named_recipient_auth),
        "named_helper_callers(invocation, session-open)": helper_callers,
        "proof_core_lines": _src_lines(sv.Tier1Verifier._verify_set_entry_proof_core),
        "stale_step_11a_refs": _grep(r.root / "profiles/PROFILE-mail-v1.md", r"Step 11a"),
    }


# ---------------------------------------------------------------------------------------
# L1 — migration vocabulary
# ---------------------------------------------------------------------------------------


def l1_migration_modes(r: Repo) -> dict:
    cid = "d9-m8-migration-stage-before-fencing-admit"
    out = {
        "runners_md": _grep(r.root / "vectors/RUNNERS.md", r"Migration verification mode|fence \| activate"),
        "spec07": _grep(r.root / "spec/SPEC-07-services-and-portability.md", r'mode = "stage"')[:2],
        "verifier_mode_gate": _grep(r.root / "tools/seallink_verifier.py", r'mode not in \("stage", "activate"\)'),
        "published_stage_case": _run_case(r, cid),
    }
    x = r.case_inputs(cid)
    mode_key = "mode" if "mode" in x else None
    if mode_key:
        for m in ("fence", "Stage", "activate "):
            y = copy.deepcopy(x)
            y["mode"] = m
            out[f"mode={m!r}"] = _run_case(r, cid, y)
    out["case_inputs_mode"] = x.get("mode")
    return out


# ---------------------------------------------------------------------------------------
# Implementation Notes (SPEC-02 `-prune=1`, PROFILE-artifact-v1 `trusted_checkpoint`)
# ---------------------------------------------------------------------------------------

# External citation (fetched read-only from the public namecoin-core repository, tag nc28.0):
NC28_INIT = {
    "url": "https://github.com/namecoin/namecoin-core/blob/nc28.0/src/init.cpp#L979-L986",
    "text": 'if (args.GetIntArg("-prune", 0)) { if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) '
    'return InitError(_("Prune mode is incompatible with -txindex.")); ... -namehashindex ... }',
    "help_L513_L515": "-prune=<n> ... This mode is incompatible with -txindex. (default: 0 = disable pruning blocks, "
    "1 = allow manual pruning via RPC, >=550 = automatically prune ...)",
}
NC28_GETRAWTX = {
    "url": "https://github.com/namecoin/namecoin-core/blob/nc28.0/src/rpc/rawtransaction.cpp#L268-L270",
    "text": "By default, this call only returns a transaction if it is in the mempool. If -txindex is enabled "
    "and no blockhash argument is passed, it will return the transaction if it is in the mempool or any block.",
}

BCP14 = re.compile(r"\b(MUST NOT|MUST|REQUIRED|SHALL NOT|SHALL|SHOULD NOT|SHOULD|RECOMMENDED|MAY|OPTIONAL)\b")


def impl_notes(r: Repo) -> dict:
    sv = r.sv
    notes = {}
    for rel in ("spec/SPEC-02-ledger-and-names.md", "profiles/PROFILE-artifact-v1.md"):
        for i, line in enumerate((r.root / rel).read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("> **Implementation Note"):
                notes[f"{rel}:{i}"] = {
                    "non_normative_label": "non-normative" in line,
                    "bcp14_keywords": BCP14.findall(line),
                    "text": line[:900],
                }
    normative_txindex = {
        "SPEC-02:28 (Tier 1 table)": _grep(r.root / "spec/SPEC-02-ledger-and-names.md", r"tx-indexed full node")[:1],
        "SPEC-02:63 (ChainView health)": _grep(r.root / "spec/SPEC-02-ledger-and-names.md", r"`txindex == true` \(verified via `getindexinfo`\)"),
        "SPEC-02:167": _grep(r.root / "spec/SPEC-02-ledger-and-names.md", r"real `txindex=1` verified via `getindexinfo` or equivalent"),
        "SPEC-06:138 (Step 4c)": _grep(r.root / "spec/SPEC-06-grants-and-delegation.md", r"4c\. Reading node health"),
    }
    # Executable consequence 1: the reference adapter on a node without txindex (what -prune=1 forces).
    nca = r.mod("nc_rpc_adapter")

    def rpc_no_txindex(method, *a):
        if method == "getindexinfo":
            return {}  # nc28.0 returns an empty object when no index is enabled
        raise RuntimeError("not needed for this probe")

    obs = nca.ColdNamecoinObserver(rpc_no_txindex, [], network="regtest", clock_mode="regtest_deterministic")
    adapter_txindex = obs._check_txindex()
    # Executable consequence 2: the verifier on an otherwise admitted request whose ChainView says txindex=false.
    cid = "d13-c2-auth-salted-bip340-audience-admit"
    x = r.case_inputs(cid)
    x["chain"]["txindex"] = False
    verdict_no_txindex = _run_case(r, cid, x)
    return {
        "notes": notes,
        "normative_txindex_requirements": normative_txindex,
        "nc28_source_citations": {"init": NC28_INIT, "getrawtransaction": NC28_GETRAWTX},
        "reference_adapter_getrawtransaction_calls": _grep(r.root / "tools/nc_rpc_adapter.py", r'read_rpc\("getrawtransaction", \w+, True\)'),
        "adapter__check_txindex_when_getindexinfo_empty": adapter_txindex,
        f"{cid} with chain.txindex=false": verdict_no_txindex,
        f"{cid} unmodified": _run_case(r, cid),
    }


PROBES = {
    "m1_avatar_labels": m1_avatar_labels,
    "m2_named_recipient_codes": m2_named_recipient_codes,
    "l1_migration_modes": l1_migration_modes,
    "impl_notes": impl_notes,
}

if __name__ == "__main__":
    main_for(PROBES, __doc__)
