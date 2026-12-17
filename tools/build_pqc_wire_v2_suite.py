#!/usr/bin/env python3
"""Deterministic public PQ wire fixtures and their verification-only runner.

Signing is confined to ``build_suite`` and ``full_kat_self_test``.  Neither
``execute_case`` nor its metadata checks derives keys or signs messages.
The published deterministic test seeds are fixtures, never operational keys.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seallink_ref as sl

ROOT = Path(__file__).resolve().parent.parent
SUITE_NAME = "pqc-wire-v2.json"
VERSION = "1.0.0-draft.29"
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
MANDATORY = ("ml-dsa-65", "slh-dsa-sha2-192s")
SECTIONS = ("primitive_kats", "golden_envelopes", "threshold_envelopes",
            "hybrid_envelopes", "boundary_cases", "helper_cases")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def h(label: str) -> str:
    return hashlib.sha256(("seallink-v2-fixture:" + label).encode("ascii")).hexdigest()


def canonical(value: Any) -> bytes:
    return sl.jcs_encode(value)


def fixture_json_bytes(value: Any) -> bytes:
    """Construct fixture inputs independently of the JCS implementation tested.

    These preconstructed objects use ASCII member names and JSON scalar values;
    compact sorted JSON therefore supplies their exact bytes without validating
    or scoring the production serializer before the real verifier sees them.
    """
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def policy_id(policy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(policy)).hexdigest()


def crypto_policy_refusal_fixture() -> dict[str, Any]:
    """Classical application authority is denied before key/signature decoding."""
    policy = {"alg": "ed25519", "m": 1, "pks": [b64(b"\x01" + b"\x00" * 31)]}
    payload = dict(_payloads(policy, policy, "ed25519"))["grant"]
    return {"payload": payload, "policy": policy, "sigs": [{"i": 0, "sig": b64(b"\x00" * 64)}]}


def fixture_seeds(alg: str, label: str) -> tuple[bytes, ...]:
    """Expand only harness seeds; NIST seeds are passed to keygen unchanged."""
    n = 24 if alg == "slh-dsa-sha2-192s" else 16
    size = 3 * n if alg.startswith("slh-") else 32
    raw = hashlib.shake_256(("seallink-test-seed/2:" + alg + ":" + label).encode("ascii")).digest(size)
    return tuple(raw[i:i + n] for i in range(0, size, n)) if alg.startswith("slh-") else (raw,)


def iter_cases(suite: dict[str, Any]):
    """Emit section order and fixture array order, without signing or keygen."""
    for section in SECTIONS:
        for case in suite.get(section, []):
            yield case


def _find(suite: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in iter_cases(suite) if case["id"] == case_id)


def resolve_envelope(case: dict[str, Any], suite: dict[str, Any]) -> dict[str, Any]:
    """Apply bounded declarative edits to a public signed fixture."""
    env = copy.deepcopy(case.get("envelope") if "envelope" in case else _find(suite, case["base_id"])["envelope"])
    for edit in case.get("edits", []):
        path = edit["path"]
        node = env
        for part in path[:-1]:
            node = node[part]
        key = path[-1]
        operation = edit["op"]
        if operation == "set":
            node[key] = copy.deepcopy(edit["value"])
        elif operation == "delete":
            del node[key]
        elif operation == "repeat_string":
            node[key] = edit.get("character", "x") * edit["count"]
        elif operation == "flip_b64":
            raw = bytearray(unb64(node[key]))
            raw[edit.get("offset", 0)] ^= edit.get("mask", 1)
            node[key] = b64(raw)
        elif operation == "b64_suffix":
            node[key] += edit["suffix"]
        elif operation == "append":
            node[key].append(copy.deepcopy(edit["value"]))
        elif operation == "reverse":
            node[key].reverse()
        elif operation == "copy":
            source = env
            for part in edit["source"]:
                source = source[part]
            node[key] = copy.deepcopy(source)
        elif operation == "slice_b64":
            node[key] = b64(unb64(node[key])[:edit["length"]])
        elif operation == "high_s":
            raw = unb64(node[key])
            order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
            node[key] = b64(raw[:32] + (order - int.from_bytes(raw[32:64], "big")).to_bytes(32, "big") + raw[64:])
        elif operation == "trailing_bits":
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            node[key] = node[key][:-1] + alphabet[alphabet.index(node[key][-1]) | 1]
        elif operation == "as_tuple":
            node[key] = tuple(node[key])
        elif operation == "as_set":
            node[key] = set(node[key])
        elif operation == "as_bytes":
            node[key] = node[key].encode("ascii")
        elif operation == "nonstring_key":
            node[key][edit["key"]] = edit["value"]
        elif operation == "unicode_scalar":
            node[key] = chr(edit["codepoint"])
        elif operation == "unicode_key":
            node[chr(edit["codepoint"])] = node.pop(key)
        elif operation == "nested_arrays":
            value = node[key]
            for _ in range(edit["depth"]):
                value = [value]
            node[key] = value
        elif operation == "power_integer":
            node[key] = 10 ** edit["exponent"]
        else:
            raise ValueError("Unknown public fixture edit: " + operation)
    return env


def execute_case(case: dict[str, Any], suite: dict[str, Any] | None = None) -> tuple[str, str]:
    """Return the observed public verification result; never read expectations."""
    if suite is None:
        suite = json.loads((ROOT / "vectors" / SUITE_NAME).read_text(encoding="utf-8"))
    kind = case["kind"]
    if kind == "ingress":
        import seallink_verifier as sv
        profiles = frozenset(case.get("enabled_profiles", ["seallink_v2"]))
        modules = {"core", "devices-auth-v1", "artifact-release-v1"} if "seallink_v2" in profiles else {"core"}
        verifier = sv.Tier1Verifier(enabled_profiles=profiles, enabled_modules=case.get("enabled_modules", modules))
        if "base_id" in case:
            value = fixture_json_bytes(resolve_envelope(case, suite))
        elif "repeat_raw" in case:
            value = case["repeat_raw"]["character"].encode("ascii") * case["repeat_raw"]["count"]
        elif "raw_hex" in case:
            value = bytes.fromhex(case["raw_hex"])
        else:
            value = copy.deepcopy(case["input_value"])
            if case.get("value_edits"):
                value = resolve_envelope({"envelope": value, "edits": case["value_edits"]}, suite)
            if case.get("raw_from_value"):
                value = fixture_json_bytes(value)
        functions = {"raw": verifier.verify_v2_wire_bytes, "object": verifier.verify_wire_v2, "legacy": verifier.verify_wire_bytes}
        observed = functions[case["entrypoint"]](value, expected_type=case.get("expected_type"))
        return ("PASS", "") if observed[0] else ("REFUSE", observed[1])
    if kind == "signing_api":
        observed, _ = _execute_signing_api(case)
        return observed
    if kind == "key_inventory":
        observed = sl.validate_v2_key_set(case["keys"])
        return ("PASS", "") if observed[0] else ("REFUSE", observed[1])
    if kind == "primitive_verify":
        import seallink_pqc as pq
        source_case = case if "siggen" in case else _find(suite, case["base_id"])
        rows = source_case["siggen"] if not case.get("negative") else [next(row for row in source_case["siggen"] if row["interface"] == "external")]
        valid = True
        for source in rows:
            pk, msg, ctx, sig = (bytes.fromhex(source[name]) for name in ("pk_hex", "message_hex", "context_hex", "signature_hex"))
            if case.get("negative") == "bitflip":
                sig = bytes([sig[0] ^ 1]) + sig[1:]
            elif case.get("negative") == "wrong_context":
                ctx += b"wrong-context"
            observed = (pq.verify(source_case["alg"], pk, msg, ctx, sig) if source["interface"] == "external"
                        else pq.verify_internal(source_case["alg"], pk, msg, sig))
            valid = observed and valid
        return ("PASS", "") if valid else ("REFUSE", "WIRE_SIGNATURE")
    if kind == "helper":
        return "PASS", ""
    if kind == "signer_boundary":
        # 14A reserves this profile.  This assertion does not claim a live
        # Curator implementation or use its response as authority verification.
        return "PASS", ""
    env = resolve_envelope(case, suite)
    import seallink_verifier as sv
    profiles = frozenset(case.get("enabled_profiles", ["seallink_v2"]))
    modules = {"core", "devices-auth-v1", "artifact-release-v1"} if "seallink_v2" in profiles else {"core"}
    verifier = sv.Tier1Verifier(enabled_profiles=profiles, enabled_modules=case.get("enabled_modules", modules))
    before = copy.deepcopy(case.get("journal", {}))
    observed = verifier.verify_wire_v2(env, expected_type=case.get("expected_type"), policy_cfg=case.get("policy_cfg"))
    # This stateless wire boundary has no journal argument and cannot write it.
    assert before == case.get("journal", {})
    return ("PASS", "") if observed[0] else ("REFUSE", observed[1])


def _execute_helper(case: dict[str, Any], suite: dict[str, Any]) -> bool:
    name = case["helper"]
    if name == "module_constructors":
        import seallink_verifier as sv
        if not case["checks"]:
            return False
        for control in case["checks"]:
            kwargs = {}
            if "enabled_modules" in control:
                kwargs["enabled_modules"] = control["enabled_modules"]
            if "profiles" in control:
                kwargs["enabled_profiles"] = frozenset(control["profiles"])
            try:
                if control["api"] == "verifier":
                    instance = sv.Tier1Verifier(**kwargs)
                elif control["api"] == "journal":
                    instance = sv.FencedJournal(h("module-helper"), **kwargs)
                else:
                    return False
            except (ValueError, TypeError) as exc:
                if type(exc) is not ValueError or control.get("expected_error") != str(exc):
                    return False
                continue
            if "expected_error" in control or instance.enabled_modules != frozenset(control["expected_legacy_modules"]):
                return False
            if control["api"] == "verifier" and instance.enabled_v2_wire_modules != frozenset(control["expected_v2_wire_modules"]):
                return False
        return True
    if name == "profile_constructor":
        import seallink_verifier as sv
        profiles = frozenset(case["profiles"]) if case["representation"] == "frozenset" else case["profiles"]
        try:
            verifier = sv.Tier1Verifier(enabled_profiles=profiles)
        except (ValueError, TypeError) as exc:
            return type(exc) is ValueError and case.get("expected_error") == str(exc)
        return "expected_error" not in case and verifier.enabled_profiles == profiles
    if name == "seed_lengths":
        return [len(x) for x in fixture_seeds(case["alg"], case["label"])] == case["expected_lengths"]
    if name == "controller_rotation":
        old, new = (_find(suite, i)["envelope"]["payload"] for i in case["records"])
        return (new["prev_ctrl_id"] == sl.object_id(old) and new["actor_id"] == old["actor_id"]
                and new["controller_epoch"] == old["controller_epoch"] == 1
                and new["controller_policy_sha256"] == policy_id(case["new_policy"])
                and old["controller_policy_sha256"] != new["controller_policy_sha256"])
    if name == "composite_preimages":
        digest = bytes.fromhex(case["digest_hex"])
        functions = {"v2_sshsig_preimage": sl.v2_sshsig_preimage, "v2_composite_preimage": sl.v2_composite_preimage}
        return (set(case["expected"]) == set(functions)
                and all(functions[func](digest).hex() == expected for func, expected in case["expected"].items()))
    raise ValueError("Unknown public helper fixture: " + name)


def _execute_signing_api(case: dict[str, Any]):
    """Fast producer API controls use published harness seeds only.

    These explicitly named producer controls are separate from all normal
    verification rows.  Expensive NIST signing KATs remain in the full self-test.
    """
    import seallink_pqc as pq
    _, sk = pq.keygen("ml-dsa-65", *fixture_seeds("ml-dsa-65", case["seed_label"]))
    indices = case["signer_indices"]
    signers = {i: sk for i in indices} if isinstance(indices, list) else indices
    try:
        env = sl.sign_v2_envelope(case["payload"], case["policy"], signers)
    except ValueError as exc:
        return ("REFUSE", str(exc)), None
    return ("PASS", ""), env


def check_case_metadata(case: dict[str, Any], suite: dict[str, Any] | None = None) -> bool:
    """Check published byte commitments without deriving any expected signature."""
    if case["kind"] == "signing_api":
        if case["seed_derivation"] != "SHAKE256(seallink-test-seed/2:ml-dsa-65:" + case["seed_label"] + ",32)":
            return False
        observed, env = _execute_signing_api(case)
        return (env is None if case["expected_verdict"] == "REFUSE" else
                env is not None and hashlib.sha256(canonical(env)).hexdigest() == case["expected_envelope_sha256"])
    if case["kind"] == "helper":
        return _execute_helper(case, suite)
    if case["kind"] == "signer_boundary":
        source = _find(suite, case["base_id"])
        return (case["request"] == source["custody_signer"]["request"]
                and case["response"] == {"verdict": "refuse", "refusal_code": "MODULE_UNSUPPORTED", "reason": "module_unimplemented"}
                and execute_case(source, suite) == ("PASS", "") and check_case_metadata(source, suite))
    if "envelope" not in case:
        if "bare_signing_digest_hex" in case:
            env = resolve_envelope(case, suite)
            digest = sl.signing_digest(env["payload"])
            pk, sig = unb64(env["policy"]["pks"][0]), unb64(env["sigs"][0]["sig"])
            return (case["bare_profile"] == "seallink_v1" and case["bare_signing_digest_hex"] == digest.hex()
                    and sl.p256_verify_low_s(digest, pk[:33].hex(), sig[:64].hex()))
        if "signed_with_sshsig_preimage_hex" in case:
            import seallink_pqc as pq
            env = resolve_envelope(case, suite)
            digest = sl.signing_digest_v2(env["payload"])
            expected = b"SSHSIG" + sl._ssh_string(b"seallink-v1") + sl._ssh_string(b"") + sl._ssh_string(b"sha512") + sl._ssh_string(hashlib.sha512(digest).digest())
            preimage = bytes.fromhex(case["signed_with_sshsig_preimage_hex"])
            composite = b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\x00" + hashlib.sha512(preimage).digest()
            pk, sig = unb64(env["policy"]["pks"][0]), unb64(env["sigs"][0]["sig"])
            return (preimage == expected and pq.verify("ml-dsa-44", pk[:1312], composite, b"COMPSIG-MLDSA44-Ed25519-SHA512", sig[:2420])
                    and sl.ed25519_verify(composite, pk[1312:].hex(), sig[2420:].hex()))
        if "signed_with_context_hex" in case:
            import seallink_pqc as pq
            env = resolve_envelope(case, suite)
            alg = env["policy"]["alg"]
            context = bytes.fromhex(case["signed_with_context_hex"])
            return (context != ("seallink-v2:" + alg).encode("ascii")
                    and pq.verify(alg, unb64(env["policy"]["pks"][0]), sl.signing_digest_v2(env["payload"]), context, unb64(env["sigs"][0]["sig"])))
        if case["kind"] == "ingress" and "measured_raw_bytes" in case:
            if "base_id" in case:
                raw = fixture_json_bytes(resolve_envelope(case, suite))
            elif "repeat_raw" in case:
                raw = case["repeat_raw"]["character"].encode("ascii") * case["repeat_raw"]["count"]
            else:
                raw = bytes.fromhex(case["raw_hex"])
            return len(raw) == case["measured_raw_bytes"]
        if "expected_payload_bytes" in case:
            env = resolve_envelope(case, suite)
            return (len(fixture_json_bytes(env["payload"])) == case["expected_payload_bytes"]
                    and len(fixture_json_bytes(env)) == case["expected_envelope_bytes"])
        return True
    env = case["envelope"]
    payload = env["payload"]
    checks = {
        "payload_jcs": canonical(payload).decode("utf-8"),
        "envelope_jcs": canonical(env).decode("utf-8"),
        "object_id": sl.object_id(payload),
        "content_addr": sl.content_addr(env),
        "signing_digest_hex": sl.signing_digest_v2(payload).hex(),
        "payload_bytes": len(fixture_json_bytes(payload)),
        "envelope_bytes": len(fixture_json_bytes(env)),
    }
    if any(case.get(key) != value for key, value in checks.items()):
        return False
    alg = env["policy"]["alg"]
    context = b"COMPSIG-MLDSA44-Ed25519-SHA512" if alg == "ssh-mldsa44-ed25519" else ("seallink-v2:" + alg).encode("ascii")
    if case.get("ctx_hex") != context.hex():
        return False
    digest = bytes.fromhex(checks["signing_digest_hex"])
    if alg == "p256+ml-dsa-65" and case.get("family") == "hybrid-invocation":
        expected = context + digest
        if case.get("component_preimage_hex") != expected.hex() or case.get("component_preimage_bytes") != len(expected):
            return False
    if alg == "ssh-mldsa44-ed25519" and case.get("family") == "hybrid-invocation":
        ssh, component = sl.v2_sshsig_preimage(digest), sl.v2_composite_preimage(digest)
        if (case.get("component_preimage_hex") != component.hex() or case.get("component_preimage_bytes") != len(component)
                or case.get("sshsig_preimage_hex") != ssh.hex() or case.get("sshsig_preimage_bytes") != len(ssh)):
            return False
    signer = case.get("custody_signer")
    if case["id"].startswith("B-") and case.get("family") == "invocation" and not isinstance(signer, dict):
        return False
    if case["id"].startswith("B-") and case.get("family") == "controller-rotation":
        if not isinstance(case.get("new_controller_policy"), dict) or policy_id(case["new_controller_policy"]) != payload["controller_policy_sha256"]:
            return False
    if signer:
        request = signer["request"]
        raw = base64.b64decode(request["jcs_payload_b64"], validate=True)
        if raw != canonical(payload) or len(raw) > 196608 or len(request["jcs_payload_b64"]) > 262144:
            return False
        if base64.b64encode(raw).decode("ascii") != request["jcs_payload_b64"]:
            return False
        key_id = "seallink-" + alg + "-caller"
        expected_request = {"operation_id": h("signer-op-" + alg), "key_id": key_id,
                            "profile": "seallink_v2", "key_role": "invocation", "algorithm": alg,
                            "object_type": payload["type"], "domain_separator": "seallink-v2", "preimage_mode": "h_tag512_64",
                            "jcs_payload_b64": request["jcs_payload_b64"],
                            "authorization_context": {"subject": payload["actor_id"], "audience": payload["target"], "action": payload["action"]}}
        expected_response = {"key_id": key_id, "profile": "seallink_v2", "alg": alg,
                             "signature": env["sigs"][0]["sig"], "signature_encoding": "base64url", "custody_tier": "tier0_ephemeral_memory"}
        if request != expected_request or signer["response"] != expected_response:
            return False
        if signer["signing_digest_hex"] != checks["signing_digest_hex"] or signer["ctx_hex"] != case["ctx_hex"]:
            return False
        grant = _find(suite, "B-" + alg + "-grant")["envelope"]["payload"]
        if (payload["actor_id"] != grant["recipient"]["actor_id"] or payload["controller_epoch"] != grant["recipient"]["controller_epoch"]
                or payload["caller_policy_sha256"] != grant["recipient"]["policy_sha256"]
                or payload["grant_id"] != sl.object_id(grant)):
            return False
    if case["id"].startswith("B-") and case.get("family") == "receipt":
        invocation = _find(suite, "B-" + alg + "-invocation")["envelope"]["payload"]
        if payload["invocation_id"] != sl.object_id(invocation):
            return False
    return True


def _record(case_id: str, env: dict[str, Any], *, family: str, **extra) -> dict[str, Any]:
    payload = env["payload"]
    alg = env["policy"]["alg"]
    return {"id": case_id, "kind": "wire_verify", "family": family, "alg": alg,
            "envelope": env, "payload_jcs": canonical(payload).decode(),
            "envelope_jcs": canonical(env).decode(), "object_id": sl.object_id(payload),
            "content_addr": sl.content_addr(env), "signing_digest_hex": sl.signing_digest_v2(payload).hex(),
            "ctx_hex": (b"COMPSIG-MLDSA44-Ed25519-SHA512" if alg == "ssh-mldsa44-ed25519" else ("seallink-v2:" + alg).encode("ascii")).hex(),
            "payload_bytes": len(fixture_json_bytes(payload)), "envelope_bytes": len(fixture_json_bytes(env)),
            "expected_verdict": "PASS", "expected_refusal": "", **extra}


def signer_handoff(suite: dict[str, Any]) -> bytes:
    """The handoff is a projection; no local signer, timestamps, or live claims."""
    projection = {"format": "seallink-joint-interop-v2-signer/1",
                  "status": "signed_wire_fixtures_not_live_controller_or_curator_qualification",
                  "source_suite": SUITE_NAME,
                  "golden_envelopes": suite["golden_envelopes"],
                  "signer_cases": [c for c in suite["boundary_cases"] if c.get("signer_case")]}
    return (json.dumps(projection, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _payloads(policy: dict[str, Any], next_policy: dict[str, Any], alg: str):
    pid = policy_id(policy)
    genesis = {"controller_policy_sha256": pid, "created_at": 1765756800, "genesis": GENESIS,
               "genesis_nonce": h("nonce-" + alg), "network": "namecoin:main", "recovery_policy_sha256": h("recovery-" + alg)}
    actor = sl.derive_actor_id_v2(genesis)
    common = {"actor_id": actor, "controller_epoch": 1, "genesis": GENESIS, "network": "namecoin:main"}
    controller = {**genesis, **common, "role_policies_sha256": h("roles-" + alg), "type": "seallink-controller-record/2"}
    yield "controller-genesis", controller
    yield "controller-rotation", {**controller, "controller_policy_sha256": policy_id(next_policy), "prev_ctrl_id": sl.object_id(controller)}
    yield "invocation", {**common, "type": "seallink-invocation/2", "caller_policy_sha256": pid,
                         "grant_id": h("grant"), "action": "mail/read", "target": "mailbox/inbox/42",
                         "arguments_sha256": h("arguments"), "nonce": h("invoke-nonce"), "issued_at": 1765756801}
    yield "receipt", {**common, "type": "seallink-receipt/2", "executor_policy_sha256": pid,
                      "invocation_id": h("invocation"), "result_sha256": h("result"), "verdict": "ADMIT", "issued_at": 1765756802}
    identity = {"scheme": "works.relux.curator/dir-tree-sha256", "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"}
    yield "release", {**common, "type": "seallink-release/2", "role_policy_sha256": pid,
                      "artifact": identity, "target_sha256": "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105",
                      "product": "curator", "version": "14B", "sequence": 1}
    yield "notary", {**common, "type": "seallink-notary/2", "role_policy_sha256": pid,
                     "target_sha256": h("notary-target"), "act_kind": "artifact-review", "claims": ["build-repro"]}
    yield "grant", {**common, "type": "seallink-grant/2", "role_policy_sha256": pid,
                    "recipient": {"actor_id": h("recipient"), "controller_epoch": 1, "policy_sha256": pid},
                    "capabilities": [{"action": "mail/read", "target": "mailbox/inbox/*"}],
                    "not_before_height": 749900, "not_after_height": 750432, "recent_block": h("recent-block"),
                    "revocation": {"txid": h("revoke"), "vout": 0}}
    yield "credential-break", {**common, "type": "seallink-credential-break/2", "authorizing_policy_sha256": pid,
                               "role": "grant", "broken_policy_sha256": h("broken-policy"), "cutoff_height": 750000}


def build_suite(official_kats: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Generate real deterministic signatures from explicit public test seeds."""
    import seallink_pqc as pq
    suite: dict[str, Any] = {"suite": "pqc-wire-v2", "version": VERSION,
                            "description": "Public FIPS KATs and signed seallink_v2 wire controls; no live controller, ledger, or Curator qualification.",
                            **{section: [] for section in SECTIONS}}
    if official_kats is None:
        source = ROOT / "vectors" / SUITE_NAME
        if source.exists():
            official_kats = json.loads(source.read_text())["primitive_kats"]
        else:
            raise ValueError("Initial generation requires --official-kats with pinned NIST public fixtures")
    suite["primitive_kats"] = copy.deepcopy(official_kats)
    for row in suite["primitive_kats"]:
        row.update(kind="primitive_verify", expected_verdict="PASS", expected_refusal="")
        for negative in ("bitflip", "wrong_context"):
            suite["boundary_cases"].append({"id": row["id"] + "-" + negative, "kind": "primitive_verify",
                                             "base_id": row["id"], "negative": negative,
                                             "expected_verdict": "REFUSE", "expected_refusal": "WIRE_SIGNATURE"})
    keys: dict[tuple[str, str], tuple[bytes, Any]] = {}

    def key(alg: str, label: str):
        if (alg, label) not in keys:
            keys[(alg, label)] = pq.keygen(alg, *fixture_seeds(alg, label))
        return keys[(alg, label)]

    for alg in MANDATORY:
        pk, sk = key(alg, "policy-a")
        next_pk, _ = key(alg, "policy-b")
        policy = {"alg": alg, "m": 1, "pks": [b64(pk)]}
        next_policy = {"alg": alg, "m": 1, "pks": [b64(next_pk)]}
        caller_pk, caller_sk = key(alg, "caller-device")
        caller_policy = {"alg": alg, "pk": b64(caller_pk)}
        payloads = dict(_payloads(policy, next_policy, alg))
        payloads["grant"]["recipient"]["policy_sha256"] = policy_id(caller_policy)
        payloads["invocation"]["actor_id"] = payloads["grant"]["recipient"]["actor_id"]
        payloads["invocation"]["controller_epoch"] = payloads["grant"]["recipient"]["controller_epoch"]
        payloads["invocation"]["caller_policy_sha256"] = policy_id(caller_policy)
        payloads["invocation"]["grant_id"] = sl.object_id(payloads["grant"])
        payloads["receipt"]["invocation_id"] = sl.object_id(payloads["invocation"])
        for family, payload in payloads.items():
            selected_policy, selected_sk = (caller_policy, caller_sk) if family == "invocation" else (policy, sk)
            record = _record("B-" + alg + "-" + family, sl.sign_v2_envelope(payload, selected_policy, {0: selected_sk}), family=family)
            if family == "controller-rotation":
                record["new_controller_policy"] = next_policy
            if family == "invocation":
                key_id = "seallink-" + alg + "-caller"
                record["custody_signer"] = {"status": "proposed_curator14B_operation_payload_not_live_14A_signing",
                                            "request": {"operation_id": h("signer-op-" + alg), "key_id": key_id,
                                                        "profile": "seallink_v2", "key_role": "invocation", "algorithm": alg,
                                                        "object_type": payload["type"], "domain_separator": "seallink-v2",
                                                        "preimage_mode": "h_tag512_64",
                                                        "jcs_payload_b64": base64.b64encode(canonical(payload)).decode("ascii"),
                                                        "authorization_context": {"subject": payload["actor_id"], "audience": payload["target"], "action": payload["action"]}},
                                            "signing_digest_hex": record["signing_digest_hex"], "ctx_hex": record["ctx_hex"],
                                            "response": {"key_id": key_id, "profile": "seallink_v2", "alg": alg,
                                                         "signature": record["envelope"]["sigs"][0]["sig"], "signature_encoding": "base64url",
                                                         "custody_tier": "tier0_ephemeral_memory"}}
            suite["golden_envelopes"].append(record)
        suite["helper_cases"].append({"id": "H-" + alg + "-controller-rotation", "kind": "helper", "helper": "controller_rotation",
                                      "records": ["B-" + alg + "-controller-genesis", "B-" + alg + "-controller-rotation"],
                                      "new_policy": next_policy, "expected_verdict": "PASS", "expected_refusal": ""})
        count = 16 if alg == "ml-dsa-65" else 4
        pairs = sorted((b64(key(alg, "threshold-" + str(i))[0]), key(alg, "threshold-" + str(i))[1]) for i in range(count))
        threshold = {"alg": alg, "m": count, "pks": [pk_i for pk_i, _ in pairs]}
        payload = dict(_payloads(threshold, next_policy, alg))["grant"]
        env = sl.sign_v2_envelope(payload, threshold, dict(enumerate(sk_i for _, sk_i in pairs)))
        record = _record("C-" + alg + "-" + str(count) + "-of-" + str(count), env, family="grant-threshold")
        assert record["envelope_bytes"] <= 131072
        suite["threshold_envelopes"].append(record)
    _build_hybrids(suite, key)
    _build_boundaries(suite, key)
    _build_helper_controls(suite, key)
    return suite


def _build_helper_controls(suite, key):
    cases = suite["helper_cases"]
    for label, profiles, representation, error in (("both", ["seallink_v1", "seallink_v2"], "frozenset", None),
            ("v2-only", ["seallink_v2"], "frozenset", None), ("empty", [], "frozenset", None),
            ("unknown", ["unknown"], "frozenset", "invalid enabled_profiles"),
            ("list-invalid", ["seallink_v2"], "value", "invalid enabled_profiles"),
            ("string-invalid", "seallink_v2", "value", "invalid enabled_profiles")):
        case = {"id": "H-profile-constructor-" + label, "kind": "helper", "helper": "profile_constructor",
                "profiles": profiles, "representation": representation, "expected_verdict": "PASS", "expected_refusal": ""}
        if error is not None:
            case["expected_error"] = error
        cases.append(case)
    _, sk = key("ml-dsa-65", "public-sign-api")
    policy = {"alg": "ml-dsa-65", "m": 1, "pks": [b64(key("ml-dsa-65", "public-sign-api")[0])]}
    payload = dict(_payloads(policy, policy, "ml-dsa-65"))["grant"]
    expected = sl.sign_v2_envelope(payload, policy, {0: sk})
    seed = {"kind": "signing_api", "seed_label": "public-sign-api", "seed_derivation": "SHAKE256(seallink-test-seed/2:ml-dsa-65:public-sign-api,32)",
            "payload": payload, "policy": policy, "signer_indices": [0], "expected_verdict": "PASS", "expected_refusal": "",
            "expected_envelope_sha256": hashlib.sha256(canonical(expected)).hexdigest()}
    cases.append({**copy.deepcopy(seed), "id": "H-sign-api-valid-index0"})
    for label, indices in (("upper-bound", [1]), ("negative", [-1]), ("boolean", [False]), ("string", ["0"]), ("nondict", "not-a-dict")):
        row = {**copy.deepcopy(seed), "id": "H-sign-api-" + label, "signer_indices": indices,
               "expected_verdict": "REFUSE", "expected_refusal": "WIRE_INTEGER"}
        cases.append(row)
    for label, policy_value, code in (("malformed-policy", {"alg": "ml-dsa-65"}, "WIRE_MEMBER"),
                                      ("classical-policy", {"alg": "ed25519", "m": 1, "pks": [b64(b"\x01" + b"\x00" * 31)]}, "CRYPTO_POLICY_DENIED")):
        cases.append({**copy.deepcopy(seed), "id": "H-sign-api-" + label, "policy": policy_value,
                      "expected_verdict": "REFUSE", "expected_refusal": code})
    p256 = _find(suite, "D-p256+ml-dsa-65-valid")["envelope"]["policy"]["pks"][0]
    ssh = _find(suite, "D-ssh-mldsa44-ed25519-valid")["envelope"]["policy"]["pks"][0]
    ml65 = b64(unb64(p256)[33:])
    classic_p256 = b64(unb64(p256)[:33])
    ed = b64(unb64(ssh)[1312:])
    inventory = [{"alg": "p256+ml-dsa-65", "pk": p256}, {"alg": "ssh-mldsa44-ed25519", "pk": ssh}]
    inventory24 = [{"alg": "ml-dsa-65", "pk": b64(key("ml-dsa-65", "inventory-" + str(i))[0])} for i in range(25)]
    controls = [("distinct-hybrids", inventory, ""),
                ("maximum24", inventory24[:24], ""),
                ("over-maximum25", inventory24, "WIRE_MEMBER"),
                ("repeated-hybrid", inventory + [inventory[0]], "WIRE_KEY"),
                ("pure-ml-vs-hybrid", inventory + [{"alg": "ml-dsa-65", "pk": ml65}], "WIRE_KEY"),
                ("bare-p256-vs-hybrid", inventory + [{"alg": "p256", "pk": classic_p256}], "WIRE_KEY"),
                ("bare-ed-vs-ssh", inventory + [{"alg": "ed25519", "pk": ed}], "WIRE_KEY"),
                ("malformed-member", [{"alg": "ml-dsa-65", "pk": ml65, "extra": "x"}], "WIRE_MEMBER"),
                ("malformed-base64", [{"alg": "ml-dsa-65", "pk": ml65 + "="}], "WIRE_KEY"),
                ("off-curve-p256", [{"alg": "p256", "pk": b64(b"\x02" + b"\xff" * 32)}], "WIRE_KEY"),
                ("small-order-ed25519", [{"alg": "ed25519", "pk": b64(b"\x01" + b"\x00" * 31)}], "WIRE_KEY"),
                ("bare-components-unique", [{"alg": "p256", "pk": classic_p256}, {"alg": "ed25519", "pk": ed}, {"alg": "ml-dsa-65", "pk": ml65}], "")]
    for label, keys, code in controls:
        cases.append({"id": "H-key-inventory-" + label, "kind": "key_inventory", "keys": keys,
                      "expected_verdict": "REFUSE" if code else "PASS", "expected_refusal": code})
    cases.extend(module_helper_cases())


def module_helper_cases() -> list[dict[str, Any]]:
    """Paired public constructor contracts keep v2 wire selectors out of v1 state."""
    legacy = sorted(["core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"])
    # The original selector row is a compatibility fixture with exactly two tags.
    active = ["devices-auth-v1", "artifact-release-v1"]
    products = active + ["contracts-v1", "mail-v1", "agent-rental-v1", "transparency-v1",
                         "delegation-pools-v1", "notarization-v1"]

    def accepted(api, modules, profiles=None, wire=()):
        control = {"api": api, "enabled_modules": modules,
                   "expected_legacy_modules": [m for m in (modules or ["core"]) if m not in products]}
        if api == "verifier":
            control["expected_v2_wire_modules"] = list(wire)
        if profiles is not None:
            control["profiles"] = profiles
        return control

    def rejected(api, modules, profiles=None, error=None):
        control = {"api": api, "enabled_modules": modules,
                   "expected_error": error or f"invalid enabled_modules: {sorted(modules)}"}
        if profiles is not None:
            control["profiles"] = profiles
        return control

    def row(label, checks):
        return {"id": "H-modules-" + label, "kind": "helper", "helper": "module_constructors",
                "checks": checks, "expected_verdict": "PASS", "expected_refusal": ""}

    # Exact legacy-set success detects a strict-subset boundary regression.
    rows = [row("legacy-verifier-full", [accepted("verifier", legacy), accepted("verifier", legacy, ["seallink_v1"])]),
            row("legacy-journal-full", [accepted("journal", legacy)])]
    checks = []
    for tag in products:
        checks.append(rejected("journal", ["core", tag]))
        for profiles in (None, ["seallink_v1"], []):
            checks.append(rejected("verifier", ["core", tag], profiles))
    rows.append(row("v1-rejects-v2-tags", checks))
    checks = []
    for profiles in (["seallink_v2"], ["seallink_v1", "seallink_v2"]):
        checks.extend([accepted("verifier", None, profiles),
                       accepted("verifier", ["core", active[0]], profiles, [active[0]]),
                       accepted("verifier", ["core", active[1]], profiles, [active[1]]),
                       accepted("verifier", ["core", *active], profiles, active),
                       accepted("verifier", [*legacy, *active], profiles, active)])
    rows.append(row("v2-explicit-wire-selectors", checks))
    checks = []
    for profiles in (["seallink_v2"], ["seallink_v1", "seallink_v2"]):
        # Four accepted selections cover all eight tags. Rental alone lacks contracts.
        for selected in (["notarization-v1"], ["transparency-v1"], ["contracts-v1", "agent-rental-v1"],
                         [*active, "mail-v1", "delegation-pools-v1"]):
            checks.append(accepted("verifier", ["core", *selected], profiles, selected))
        checks.append(rejected("verifier", ["core", "agent-rental-v1"], profiles))
    # New profile opt-in retains the original collection/type/core checks.
    for modules, error in (("core", "enabled_modules must be a collection of registered module names"),
                           ({"core": True}, "enabled_modules must be a collection of registered module names"),
                           (["core", 1], "invalid enabled_modules"),
                           (["core", []], "invalid enabled_modules"),
                           ([active[0]], "invalid enabled_modules: []")):
        checks.append(rejected("verifier", modules, ["seallink_v2"], error))
    for profiles in (["seallink_v2"], ["seallink_v1", "seallink_v2"]):
        for tag in ("slip-spv", "slip-civil", "slip-arbitration", "unknown-v1"):
            checks.append(rejected("verifier", ["core", tag], profiles))
    rows.append(row("v2-defers-future-and-invalid-modules", checks))
    return rows


def _build_hybrids(suite, key):
    for alg in ("p256+ml-dsa-65", "ssh-mldsa44-ed25519"):
        ml_alg = "ml-dsa-65" if alg.startswith("p256") else "ml-dsa-44"
        ml_pk, ml_sk = key(ml_alg, "hybrid")
        if alg.startswith("p256"):
            classical_sk = sl.deterministic_p256_privkey("seallink-test-seed/2:" + alg + ":hybrid")
            pk = bytes.fromhex(sl.p256_compressed_pubkey(classical_sk)) + ml_pk
            sk = (classical_sk, ml_sk)
        else:
            seed = hashlib.shake_256(b"seallink-test-seed/2:ssh-mldsa44-ed25519:hybrid").digest(32)
            pk = ml_pk + bytes.fromhex(sl.ed25519_pubkey(seed))
            sk = (ml_sk, seed)
        policy = {"alg": alg, "m": 1, "pks": [b64(pk)]}
        payload = dict(_payloads(policy, policy, alg))["invocation"]
        record = _record("D-" + alg + "-valid", sl.sign_v2_envelope(payload, policy, {0: sk}), family="hybrid-invocation")
        digest = bytes.fromhex(record["signing_digest_hex"])
        if alg.startswith("p256"):
            record["component_preimage_hex"] = (b"seallink-v2:p256+ml-dsa-65" + digest).hex()
            record["component_preimage_bytes"] = 90
        else:
            record["sshsig_preimage_hex"] = sl.v2_sshsig_preimage(digest).hex()
            record["sshsig_preimage_bytes"] = 103
            record["component_preimage_hex"] = sl.v2_composite_preimage(digest).hex()
            record["component_preimage_bytes"] = 127
            suite["helper_cases"].append({"id": "H-ssh-composite-preimages", "kind": "helper", "helper": "composite_preimages",
                                          "digest_hex": digest.hex(), "expected": {"v2_sshsig_preimage": record["sshsig_preimage_hex"],
                                                                                 "v2_composite_preimage": record["component_preimage_hex"]},
                                          "expected_verdict": "PASS", "expected_refusal": ""})
        suite["hybrid_envelopes"].append(record)


def _build_boundaries(suite, key):
    import seallink_pqc as pq
    cases = suite["boundary_cases"]

    def add(name, code, edits=None, *, base="B-ml-dsa-65-grant", **extra):
        cases.append({"id": "E-" + name, "kind": "wire_verify", "base_id": base,
                      "edits": edits or [], "expected_verdict": "REFUSE" if code else "PASS", "expected_refusal": code, **extra})

    def set_(path, value):
        return {"op": "set", "path": path, "value": value}

    def ingress(name, code, **data):
        cases.append({"id": "E-ingress-" + name, "kind": "ingress", "expected_verdict": "REFUSE" if code else "PASS",
                      "expected_refusal": code, **data})

    ingress("raw-valid", "", entrypoint="raw", base_id="B-ml-dsa-65-grant")
    # The same genuine signed bytes reject duplicate members and whitespace
    # before signature processing; raw-valid is their nearby positive control.
    signed_grant = _find(suite, "B-ml-dsa-65-grant")["envelope"]
    raw_grant = fixture_json_bytes(signed_grant)
    duplicate = raw_grant[:-1] + b',"policy":' + fixture_json_bytes(signed_grant["policy"]) + b"}"
    ingress("raw-duplicate-member", "WIRE_DUPLICATE", entrypoint="raw", raw_hex=duplicate.hex())
    ingress("raw-noncanonical-whitespace", "WIRE_NOT_CANONICAL", entrypoint="raw", raw_hex=(b"{ " + raw_grant[1:]).hex())
    ingress("bytes-through-wrapper", "", entrypoint="object", base_id="B-ml-dsa-65-grant")
    ingress("raw-disabled-profile", "ACTION_UNSUPPORTED", entrypoint="raw", raw_hex="7b", enabled_profiles=["seallink_v1"])
    ingress("wrapper-disabled-null", "ACTION_UNSUPPORTED", entrypoint="object", input_value=None, enabled_profiles=["seallink_v1"])
    ingress("wrapper-enabled-null", "WIRE_JSON", entrypoint="object", input_value=None)
    ingress("raw-nonbytes", "WIRE_JSON", entrypoint="raw", input_value="not-bytes")
    ingress("malformed-json", "WIRE_JSON", entrypoint="raw", raw_hex="7b")
    ingress("v2-through-legacy", "ACTION_UNSUPPORTED", entrypoint="legacy", base_id="B-ml-dsa-65-grant")
    ingress("wrong-expected-type", "WIRE_TYPE", entrypoint="raw", base_id="B-ml-dsa-65-grant", expected_type="seallink-receipt/2")
    parity_cases = (("negative-and-null", {"a": -1, "b": None}, "WIRE_VALUE", []),
                    ("newline-and-null", {"a": "a\n", "b": None}, "WIRE_VALUE", []),
                    ("newline-and-negative", {"a": "\n", "b": -1}, "WIRE_NUMBER", []),
                    ("negative-and-size", {"a": -1, "b": ""}, "WIRE_SIZE", [{"op": "repeat_string", "path": ["b"], "count": 140000}]))
    for label, value, code, edits in parity_cases:
        for entrypoint in ("object", "raw"):
            ingress("parity-" + label + "-" + entrypoint, code, entrypoint=entrypoint,
                    input_value=value, value_edits=edits, raw_from_value=entrypoint == "raw")
    for label, value in (("zero", 0), ("boolean", False), ("array", []), ("string", "")):
        ingress("object-nondict-" + label, "WIRE_JSON", entrypoint="object", input_value=value)
    python_inputs = (("nested-tuple", {"a": []}, [{"op": "as_tuple", "path": ["a"]}], "WIRE_JSON"),
                     ("nested-set", {"a": []}, [{"op": "as_set", "path": ["a"]}], "WIRE_JSON"),
                     ("nested-bytes", {"a": "value"}, [{"op": "as_bytes", "path": ["a"]}], "WIRE_JSON"),
                     ("nonstring-key", {"a": {}}, [{"op": "nonstring_key", "path": ["a"], "key": 1, "value": "value"}], "WIRE_JSON"),
                     ("surrogate-value", {"a": ""}, [{"op": "unicode_scalar", "path": ["a"], "codepoint": 55296}], "WIRE_STRING"),
                     ("surrogate-key", {"placeholder": "value"}, [{"op": "unicode_key", "path": ["placeholder"], "codepoint": 55296}], "WIRE_STRING"),
                     ("deep-value", {"a": 0}, [{"op": "nested_arrays", "path": ["a"], "depth": 1100}], "WIRE_SIZE"),
                     ("giant-integer-with-null", {"a": 0, "b": None}, [{"op": "power_integer", "path": ["a"], "exponent": 5000}], "WIRE_VALUE"),
                     ("utf16-key-order", {"\ue000": 1, "\U00010000": 2}, [], "WIRE_TYPE"))
    for label, value, edits, code in python_inputs:
        ingress(label, code, entrypoint="object", input_value=value, value_edits=edits)
    probe = copy.deepcopy(_find(suite, "B-ml-dsa-65-grant")["envelope"])
    probe["padding"] = ""
    for size in (262143, 262144, 262145):
        ingress("parseable-size-" + str(size), "WIRE_SIZE" if size > 262144 else "WIRE_MEMBER", entrypoint="raw",
                base_id="B-ml-dsa-65-grant", edits=[{"op": "repeat_string", "path": ["padding"], "count": size - len(fixture_json_bytes(probe))}],
                measured_raw_bytes=size)
    for maximum, expected_type in ((131072, None), (262144, "seallink-grant/2")):
        for delta in (-1, 0, 1):
            code = "WIRE_SIZE" if delta == 1 else "WIRE_JSON"
            ingress("raw-size-" + str(maximum + delta), code, entrypoint="raw", expected_type=expected_type,
                    repeat_raw={"character": "x", "count": maximum + delta}, measured_raw_bytes=maximum + delta)

    add("disabled-profile", "ACTION_UNSUPPORTED", enabled_profiles=["seallink_v1"], journal={"entries": [], "closures": {}})
    add("v1-type-no-fallback", "WIRE_TYPE", [set_(["payload", "type"], "seallink-grant/1")])
    add("missing-payload-member", "WIRE_MEMBER", [{"op": "delete", "path": ["payload", "actor_id"]}])
    add("unknown-payload-member", "WIRE_MEMBER", [set_(["payload", "unknown"], "value")])
    add("nonstring-key", "WIRE_MEMBER", [set_(["policy", "pks", 0], 1)])
    add("nonstring-signature", "WIRE_MEMBER", [set_(["sigs", 0, "sig"], 1)])
    add("role-hash-binding", "WIRE_SIGNATURE", [set_(["payload", "role_policy_sha256"], h("wrong-policy"))])
    add("controller-genesis-hash-binding", "WIRE_SIGNATURE", [set_(["payload", "controller_policy_sha256"], h("wrong-policy"))], base="B-ml-dsa-65-controller-genesis")
    add("break-authorizing-hash-binding", "WIRE_SIGNATURE", [set_(["payload", "authorizing_policy_sha256"], h("wrong-policy"))], base="B-ml-dsa-65-credential-break")
    add("caller-hash-binding", "WIRE_SIGNATURE", [set_(["payload", "caller_policy_sha256"], h("wrong-policy"))], base="B-ml-dsa-65-invocation")
    add("executor-hash-binding", "WIRE_SIGNATURE", [set_(["payload", "executor_policy_sha256"], h("wrong-policy"))], base="B-ml-dsa-65-receipt")
    add("tampered-payload", "WIRE_SIGNATURE", [set_(["payload", "not_after_height"], 750433)])
    add("tampered-signature", "WIRE_SIGNATURE", [{"op": "flip_b64", "path": ["sigs", 0, "sig"]}])
    add("index-out-of-range", "WIRE_INTEGER", [set_(["sigs", 0, "i"], 1)])
    add("index-negative", "WIRE_NUMBER", [set_(["sigs", 0, "i"], -1)])
    add("index-boolean", "WIRE_MEMBER", [set_(["sigs", 0, "i"], True)])
    add("threshold-over-key-count", "WIRE_INTEGER", [set_(["policy", "m"], 2)])
    add("threshold-maximum-uint53", "WIRE_INTEGER", [set_(["policy", "m"], 9007199254740991)])
    add("slh-threshold5-key-count4", "WIRE_INTEGER", [set_(["policy", "m"], 5)], base="C-slh-dsa-sha2-192s-4-of-4")
    add("unmet-threshold", "WIRE_SIGNATURE", [set_(["sigs"], [])])
    for field, path, code in (("key", ["policy", "pks", 0], "WIRE_KEY"), ("signature", ["sigs", 0, "sig"], "WIRE_SIGNATURE")):
        for name, suffix in (("padding", "="), ("plus", "+"), ("slash", "/"), ("whitespace", " ")):
            add(field + "-" + name, code, [{"op": "b64_suffix", "path": path, "suffix": suffix}])
        add(field + "-wrong-length", code, [{"op": "slice_b64", "path": path, "length": 31}])
        if field == "key":
            add(field + "-nonzero-pad-bits", code, [{"op": "trailing_bits", "path": path}])
    add("hash-family-denies-lattice", "CRYPTO_POLICY_DENIED", policy_cfg={"allowed_role_crypto_families": ["hash"]})
    add("lattice-family-allows-lattice", "", policy_cfg={"allowed_role_crypto_families": ["lattice"]})
    add("algorithm-cutoff-at-height", "CRYPTO_POLICY_DENIED", policy_cfg={"observed_height": 750000, "algorithm_cutoff_heights": {"ml-dsa-65": 750000}})
    add("algorithm-cutoff-before-height", "", policy_cfg={"observed_height": 749999, "algorithm_cutoff_heights": {"ml-dsa-65": 750000}})
    add("min-category3-allows-ml65", "", policy_cfg={"min_role_pq_category": 3})
    add("min-category5-denies-ml65", "CRYPTO_POLICY_DENIED", policy_cfg={"min_role_pq_category": 5})
    add("classical-v2-forbidden", "CRYPTO_POLICY_DENIED", [set_(["policy", "alg"], "bip340")])
    add("policy-before-key-decode", "CRYPTO_POLICY_DENIED", [set_(["policy", "pks", 0], "malformed+")], policy_cfg={"allowed_role_crypto_families": ["hash"]})
    add("invalid-policy-config", "CRYPTO_POLICY_DENIED", policy_cfg={"min_role_pq_category": True})
    invalid_cfgs = {
        "not-object": [], "unknown-member": {"unknown": 1}, "invalid-category": {"min_role_pq_category": 4},
        "device-category-type": {"min_device_pq_category": "3"},
        "role-families-type": {"allowed_role_crypto_families": "hash"},
        "device-families-unknown": {"allowed_device_crypto_families": ["unknown"]},
        "cutoff-not-object": {"algorithm_cutoff_heights": []},
        "cutoff-unknown-algorithm": {"algorithm_cutoff_heights": {"unknown": 1}},
        "cutoff-negative": {"algorithm_cutoff_heights": {"ml-dsa-65": -1}},
        "cutoff-boolean": {"algorithm_cutoff_heights": {"ml-dsa-65": True}},
        "unrelated-cutoff-negative": {"algorithm_cutoff_heights": {"ml-dsa-44": -1}},
        "unrelated-cutoff-boolean": {"algorithm_cutoff_heights": {"ml-dsa-44": True}},
        "unrelated-cutoff-over-uint53": {"algorithm_cutoff_heights": {"ml-dsa-44": 9007199254740992}},
        "height-type": {"observed_height": True}, "height-negative": {"observed_height": -1},
        "height-over-uint53": {"observed_height": 9007199254740992},
        "cutoff-without-observation": {"algorithm_cutoff_heights": {"ml-dsa-65": 750000}},
        "role-families-empty": {"allowed_role_crypto_families": []},
    }
    for label, cfg in invalid_cfgs.items():
        add("policy-config-" + label, "CRYPTO_POLICY_DENIED", policy_cfg=cfg)
    add("policy-config-empty-default", "", policy_cfg={})
    add("unrelated-device-policy-does-not-gate-role", "", policy_cfg={"min_device_pq_category": 5, "allowed_device_crypto_families": []})
    add("unrelated-role-policy-does-not-gate-device", "", base="B-ml-dsa-65-invocation", policy_cfg={"min_role_pq_category": 5, "allowed_role_crypto_families": []})
    add("policy-config-all-allowed-fields", "", policy_cfg={"min_role_pq_category": 3, "min_device_pq_category": 5,
        "allowed_role_crypto_families": ["lattice"], "allowed_device_crypto_families": ["hash"],
        "observed_height": 0, "algorithm_cutoff_heights": {"ml-dsa-87": 9007199254740991, "slh-dsa-sha2-128s": 0}})
    add("policy-config-observed-max", "", policy_cfg={"observed_height": 9007199254740991})
    add("policy-config-zero-category", "", policy_cfg={"min_role_pq_category": 0, "min_device_pq_category": 0})
    add("device-policy-denies-hash", "CRYPTO_POLICY_DENIED", base="B-slh-dsa-sha2-192s-invocation", policy_cfg={"allowed_device_crypto_families": ["lattice"]})
    add("device-policy-allows-hash", "", base="B-slh-dsa-sha2-192s-invocation", policy_cfg={"allowed_device_crypto_families": ["hash"], "min_device_pq_category": 3})
    add("device-policy-category5-denies", "CRYPTO_POLICY_DENIED", base="B-ml-dsa-65-invocation", policy_cfg={"min_device_pq_category": 5})
    for alg in ("ml-dsa-44", "slh-dsa-sha2-128s"):
        pk, sk = key(alg, "role-min-category")
        policy = {"alg": alg, "m": 1, "pks": [b64(pk)]}
        payload = dict(_payloads(policy, policy, alg))["grant"]
        env = sl.sign_v2_envelope(payload, policy, {0: sk})
        record = _record("E-" + alg + "-category3-denied", env, family="category-boundary", policy_cfg={"min_role_pq_category": 3})
        record.update(expected_verdict="REFUSE", expected_refusal="CRYPTO_POLICY_DENIED")
        cases.append(record)
        add(alg + "-category1-allowed", "", base=record["id"], policy_cfg={"min_role_pq_category": 1})
        if alg == "ml-dsa-44":
            add("signature-nonzero-pad-bits", "WIRE_SIGNATURE", [{"op": "trailing_bits", "path": ["sigs", 0, "sig"]}],
                base=record["id"], policy_cfg={"min_role_pq_category": 1})
    for alg in MANDATORY:
        original = _find(suite, "B-" + alg + "-grant")["envelope"]
        _, sk = key(alg, "policy-a")
        digest = sl.signing_digest_v2(original["payload"])
        for label, ctx in (("v1-context", ("seallink-v1:" + alg).encode()), ("swapped-algorithm-context", b"seallink-v2:ml-dsa-87")):
            sig = b64(pq.sign(alg, sk, digest, ctx))
            add(alg + "-" + label, "WIRE_SIGNATURE", [set_(["sigs", 0, "sig"], sig)], base="B-" + alg + "-grant",
                signed_with_context_hex=ctx.hex(), signer_case=True)
        # A direct key form is a separately signed policy commitment, not an edit
        # of a threshold policy with a carried-over signature.
        direct = {"alg": alg, "pk": original["policy"]["pks"][0]}
        payload = dict(_payloads(direct, direct, alg))["invocation"]
        cases.append(_record("E-" + alg + "-direct-key", sl.sign_v2_envelope(payload, direct, {0: sk}), family="direct-key"))
        base = "C-" + alg + ("-16-of-16" if alg == "ml-dsa-65" else "-4-of-4")
        add(alg + "-indices-unsorted", "WIRE_INTEGER", [{"op": "reverse", "path": ["sigs"]}], base=base)
        add(alg + "-indices-duplicate", "WIRE_INTEGER", [set_(["sigs", 1, "i"], 0)], base=base)
        add(alg + "-threshold-one-missing", "WIRE_SIGNATURE", [{"op": "delete", "path": ["sigs", 0]}], base=base)
    base_env = _find(suite, "B-ml-dsa-65-grant")["envelope"]
    add("signature-count25-precrypto", "WIRE_SIGNATURE", [set_(["sigs"], [{"i": i, "sig": "AA"} for i in range(25)])])
    add("signature-count24-reaches-indices", "WIRE_INTEGER", [set_(["sigs"], [{"i": 0, "sig": "AA"} for _ in range(24)])])
    add("grant-inverted-window", "WIRE_INTEGER", [set_(["payload", "not_before_height"], 750433)])
    equal = copy.deepcopy(_find(suite, "B-ml-dsa-65-grant")["envelope"])
    equal["payload"]["not_after_height"] = equal["payload"]["not_before_height"]
    equal = sl.sign_v2_envelope(equal["payload"], equal["policy"], {0: key("ml-dsa-65", "policy-a")[1]})
    cases.append(_record("E-grant-equal-height-window", equal, family="window-boundary"))
    add("index-out-of-range-before-key", "WIRE_INTEGER", [set_(["sigs", 0, "i"], 1), set_(["policy", "pks", 0], "AA")])
    add("index-out-of-range-before-binding", "WIRE_INTEGER", [set_(["sigs", 0, "i"], 1), set_(["payload", "role_policy_sha256"], h("wrong-policy"))])
    add("controller-nongenesis-epoch-without-predecessor", "WIRE_INTEGER", [set_(["payload", "controller_epoch"], 2)], base="B-ml-dsa-65-controller-genesis")
    for alg, count in (("ml-dsa-65", 16), ("ml-dsa-87", 12), ("slh-dsa-sha2-128s", 8), ("slh-dsa-sha2-192s", 4)):
        add(alg + "-policy-key-count-over-limit", "WIRE_MEMBER", [set_(["policy", "alg"], alg), set_(["policy", "pks"], ["AA"] * (count + 1))])
    add("oversized-grant-payload", "WIRE_SIZE", [{"op": "repeat_string", "path": ["payload", "terms_text"], "count": 196609}])
    original = _find(suite, "B-ml-dsa-65-grant")["envelope"]
    exact_size_record = None
    smaller_signature = None
    smaller_env_size = None
    for size in (196607, 196608):
        payload = copy.deepcopy(original["payload"])
        payload["terms_text"] = ""
        payload["terms_text"] = "x" * (size - len(fixture_json_bytes(payload)))
        assert len(fixture_json_bytes(payload)) == size
        env = sl.sign_v2_envelope(payload, original["policy"], {0: key("ml-dsa-65", "policy-a")[1]})
        if size == 196608:
            exact_size_record = _record("E-grant-exact-payload-bytes-196608", env, family="payload-size-boundary")
            cases.append(exact_size_record)
        else:
            smaller_signature = env["sigs"][0]["sig"]
            smaller_env_size = len(fixture_json_bytes(env))
    count = len(exact_size_record["envelope"]["payload"]["terms_text"])
    add("grant-exact-payload-bytes-196607", "", [{"op": "repeat_string", "path": ["payload", "terms_text"], "count": count - 1},
        set_(["sigs", 0, "sig"], smaller_signature)], base=exact_size_record["id"], expected_payload_bytes=196607, expected_envelope_bytes=smaller_env_size)
    add("grant-exact-payload-bytes-196609", "WIRE_SIZE", [{"op": "repeat_string", "path": ["payload", "terms_text"], "count": count + 1}],
        base=exact_size_record["id"], expected_payload_bytes=196609, expected_envelope_bytes=exact_size_record["envelope_bytes"] + 1)
    add("oversized-envelope", "WIRE_SIZE", [{"op": "repeat_string", "path": ["payload", "release_notes"], "count": 131073}], base="B-ml-dsa-65-release")
    # Paired precedence controls establish size before schema and index before crypto.
    add("size-before-type", "WIRE_SIZE", [set_(["payload", "type"], "unknown/2"), {"op": "repeat_string", "path": ["payload", "terms_text"], "count": 196609}])
    add("member-before-crypto", "WIRE_MEMBER", [set_(["payload", "unknown"], "value"), {"op": "flip_b64", "path": ["sigs", 0, "sig"]}])
    add("index-before-crypto", "WIRE_INTEGER", [set_(["sigs", 0, "i"], 1), {"op": "flip_b64", "path": ["sigs", 0, "sig"]}])
    for alg in ("p256+ml-dsa-65", "ssh-mldsa44-ed25519"):
        base = "D-" + alg + "-valid"
        for half, offset in (("classical", 0 if alg.startswith("p256") else 2420), ("pq", 64 if alg.startswith("p256") else 0)):
            add(alg + "-invalid-" + half + "-half", "WIRE_SIGNATURE", [{"op": "flip_b64", "path": ["sigs", 0, "sig"], "offset": offset}], base=base)
        if alg.startswith("p256"):
            add("hybrid-p256-high-s", "WIRE_SIGNATURE", [{"op": "high_s", "path": ["sigs", 0, "sig"]}], base=base)
            original = _find(suite, base)["envelope"]
            raw_pk = unb64(original["policy"]["pks"][0])
            add("hybrid-p256-off-curve", "WIRE_KEY", [set_(["policy", "pks", 0], b64(b"\x02" + b"\xff" * 32 + raw_pk[33:]))], base=base)
            raw_sig = unb64(original["sigs"][0]["sig"])
            classical_sk = sl.deterministic_p256_privkey("seallink-test-seed/2:" + alg + ":hybrid")
            digest = sl.signing_digest_v2(original["payload"])
            bare_digest = sl.signing_digest(original["payload"])
            bare = bytes.fromhex(sl.p256_sign_low_s(bare_digest, classical_sk))
            add("bare-p256-cross-profile", "WIRE_SIGNATURE", [set_(["sigs", 0, "sig"], b64(bare + raw_sig[64:]))], base=base,
                bare_profile="seallink_v1", bare_signing_digest_hex=bare_digest.hex())
            other_pk, other_sk = key("ml-dsa-65", "hybrid-other")
            duplicate = {"alg": alg, "m": 2, "pks": sorted([b64(raw_pk), b64(raw_pk[:33] + other_pk)])}
            payload = dict(_payloads(duplicate, duplicate, alg))["invocation"]
            ml_sk = key("ml-dsa-65", "hybrid")[1]
            lookup = {b64(raw_pk): (classical_sk, ml_sk), b64(raw_pk[:33] + other_pk): (classical_sk, other_sk)}
            env = sl.sign_v2_envelope(payload, duplicate, {i: lookup[p] for i, p in enumerate(duplicate["pks"])})
            row = _record("E-hybrid-duplicate-p256-component", env, family="duplicate-component")
            row.update(expected_verdict="REFUSE", expected_refusal="WIRE_KEY")
            cases.append(row)
        else:
            original = _find(suite, base)["envelope"]
            raw_pk = unb64(original["policy"]["pks"][0])
            add("hybrid-small-order-ed25519", "WIRE_KEY", [set_(["policy", "pks", 0], b64(raw_pk[:1312] + b"\x01" + b"\x00" * 31))], base=base)
            digest = sl.signing_digest_v2(original["payload"])
            ssh = b"SSHSIG" + sl._ssh_string(b"seallink-v1") + sl._ssh_string(b"") + sl._ssh_string(b"sha512") + sl._ssh_string(hashlib.sha512(digest).digest())
            composite = b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\x00" + hashlib.sha512(ssh).digest()
            ml_sk = key("ml-dsa-44", "hybrid")[1]
            ed_seed = hashlib.shake_256(b"seallink-test-seed/2:ssh-mldsa44-ed25519:hybrid").digest(32)
            sig = pq.sign("ml-dsa-44", ml_sk, composite, b"COMPSIG-MLDSA44-Ed25519-SHA512") + bytes.fromhex(sl.ed25519_sign(composite, ed_seed))
            add("hybrid-wrong-sshsig-namespace", "WIRE_SIGNATURE", [set_(["sigs", 0, "sig"], b64(sig))], base=base, signed_with_sshsig_preimage_hex=ssh.hex())
            add("ssh-device-module-disabled", "ACTION_UNSUPPORTED", base=base, enabled_modules=["core"])
    for alg in MANDATORY:
        original = _find(suite, "B-" + alg + "-invocation")
        cases.append({"id": "E-curator14A-reserved-profile-" + alg, "kind": "signer_boundary", "signer_case": True,
                      "assertion_only": "Pinned Curator 14A reservation contract plus live SealLink wire verification; not live Curator execution.",
                      "base_id": original["id"], "request": original["custody_signer"]["request"],
                      "response": {"verdict": "refuse", "refusal_code": "MODULE_UNSUPPORTED", "reason": "module_unimplemented"},
                      "expected_verdict": "PASS", "expected_refusal": ""})


def full_kat_self_test(suite: dict[str, Any]) -> None:
    """Explicit expensive official key-generation/signing checks, outside scoring."""
    import seallink_pqc as pq
    pq.self_test()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official-kats", type=Path)
    parser.add_argument("--write", action="store_true", help="Generate only the new suite and its projection")
    parser.add_argument("--full-kat", action="store_true")
    args = parser.parse_args()
    if args.write:
        official = json.loads(args.official_kats.read_text()) if args.official_kats else None
        suite = build_suite(official)
        content = (json.dumps(suite, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
        assert len(content) <= 20 * 1024 * 1024
        (ROOT / "vectors" / SUITE_NAME).write_bytes(content)
        (ROOT / "conformance" / "joint-interop-v2-signer.json").write_bytes(signer_handoff(suite))
    else:
        suite = json.loads((ROOT / "vectors" / SUITE_NAME).read_text())
    if args.full_kat:
        full_kat_self_test(suite)
    failures = []
    for case in iter_cases(suite):
        actual = execute_case(case, suite)
        expected = case["expected_verdict"], case.get("expected_refusal", "")
        if actual != expected or not check_case_metadata(case, suite):
            failures.append((case["id"], actual, expected))
    for failure in failures:
        print(failure)
    print(f"pqc-wire-v2: {sum(1 for _ in iter_cases(suite))} cases, {len(failures)} failures")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
