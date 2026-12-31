"""Joint ADRs 2–3. Use the same unmodified bytes at each reader."""

from __future__ import annotations

import hashlib
import json

import build_controller_continuity_v2_suite as history
import build_pqc_wire_v2_suite as wire
import seallink_pqc as pq
import seallink_ref as sl
import seallink_verifier as sv
from joint_common import (
    COMPONENT,
    DOMAIN,
    ROOT,
    SSH,
    J,
    Results,
    decision,
    digest,
    equal,
    local,
    observed,
    require,
    sha,
    upstream,
)
from joint_host import Host

PURE = ("ml-dsa-65", "slh-dsa-sha2-192s")
PROFILE = frozenset({"seallink_v2"})


def names(host: Host, results: Results) -> None:
    # This whole source suite also contains intentionally malformed numbers.
    suite = json.loads((ROOT / "vectors/controller-continuity-v2.json").read_bytes())
    cases = {c["id"]: c for c in suite["cases"]}
    boundaries = {
        98: ("", "WIRE_MEMBER"),
        181: ("", ""),
        196: ("", ""),
        520: ("", ""),
        521: ("NAME_VALUE_INVALID", "WIRE_SIZE"),
    }
    plan = {f"A-name-{size}": codes for size, codes in boundaries.items()}
    aliases = [name for name in cases if name.startswith("A-fold-")]
    equal(len(aliases), 87, "P1 alias inventory")
    plan.update(dict.fromkeys(aliases, ("WIRE_DUPLICATE", "WIRE_DUPLICATE")))
    legacy = sv.Tier1Verifier(enabled_profiles=frozenset({"seallink_v1"}))
    for name, (a, b) in plan.items():
        expected = dict(A=upstream(a), B=local(b))
        q = history.unpack(cases[name], suite)
        upd = q["chain"]["names"][q["name"]]["updates"][-1]
        raw = sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))["value_bytes"]
        code, state, _ = history.observe(q, {})
        response = host.cli(
            "eval-authority-v2",
            dict(
                action="v2_name_resolve", name_value=raw.decode(), enabled_modules=["core", "seallink-authority-v1"]
            ),
        )
        details = dict(size=len(raw), raw_sha256=sha(raw), consumer=response["outputs"])
        if name.startswith("A-name-"):
            equal(len(raw), int(name.rsplit("-", 1)[1]), name + " bytes")
            value = json.loads(raw)
            require(sl.jcs_encode(value) == raw, name + " JCS")
            link = value["link"]
            equal(link, dict(v=2, c="r", ctrl=link["ctrl"]), name + " nested link")
            require(len(bytes.fromhex(link["ctrl"])) == 32, name + " controller")
            if not a:
                equal(state["active_ctrl_id"], link["ctrl"], name + " controller")
                equal(state["active_manifest_head"], value.get("m"), name + " manifest")
                if not b:
                    manifest = value["m"]
                    equal(manifest["s"], 2**53 - 1 if len(raw) == 196 else 1, name + " sequence")
                    equal(
                        response["outputs"],
                        dict(
                            controller_id=state["active_ctrl_id"],
                            manifest_sha256=manifest["h"],
                            sequence=state["max_manifest_seq"],
                            writes=0,
                        ),
                        name + " resolution",
                    )
                # This separate legacy call never participates in v2 dispatch.
                details["legacy_schema"] = sv.validate_against_schema("schemas/name-value.schema.json", value)
                details["legacy_reader"] = legacy._parse_update_value(upd, q["name"])[1]
                equal(
                    [details["legacy_schema"], details["legacy_reader"]],
                    ["WIRE_MEMBER", "NAME_VALUE_INVALID"],
                    name + " legacy isolation",
                )
                details["link"] = link
                details["manifest"] = state["active_manifest_head"]
        results.add("P1", name, expected, dict(A=upstream(code), B=observed(response)), **details)


def preimage(payload: J) -> bytes:
    tag = hashlib.sha512(payload["type"].encode("ascii")).digest()
    return hashlib.sha512(tag + tag + sl.jcs_encode(payload)).digest()


def verify_a(verifier, envelope: J) -> J:
    raw = sl.jcs_encode(envelope)
    ok, details = verifier.verify_wire_v2(raw, expected_type=envelope["payload"]["type"])
    return decision("ADMIT" if ok else "REFUSE", None if ok else details)


def verify_c(host, envelope: J) -> J:
    path = host.work / "verify-envelope.json"
    path.write_bytes(sl.jcs_encode(envelope))
    answer = host.go("verify-envelope", "--envelope", path)
    equal(
        [
            answer[k]
            for k in (
                "dispatch_count",
                "effect_count",
                "settlement_count",
                "new_journal_writes",
                "quota_buckets_delta",
                "wal_completed",
            )
        ],
        [0, 0, 0, 0, [], False],
        "F7 standalone side effects",
    )
    return decision(answer["verdict"], answer.get("refusal_code"), answer["new_journal_writes"])


def signer_fields(env: J) -> J:
    alg = env["policy"]["alg"]
    return dict(
        profile="seallink_v2",
        object_id=sha(sl.jcs_encode(env["payload"])),
        content_addr=sha(sl.jcs_encode(env)),
        role_policy_sha256=sha(sl.jcs_encode(env["policy"])),
        signing_digest_hex=preimage(env["payload"]).hex(),
        ctx_hex=COMPONENT if alg == "ssh-mldsa44-ed25519" else ("seallink-v2:" + alg).encode().hex(),
    )


def signatures(host: Host, results: Results, *, initial: bool) -> None:
    suite = json.loads((ROOT / "vectors/pqc-wire-v2.json").read_bytes())
    signed = json.loads((ROOT / "conformance/joint-interop-v2-signer.json").read_bytes())
    cases = json.loads((host.curator / "vectors/security-conformance.json").read_bytes())["cases"]
    other = {c["case_id"]: c for c in cases if c["case_id"].startswith("d14b-p2-")}
    verifier = sv.Tier1Verifier(
        enabled_profiles=PROFILE, enabled_modules=["core", "devices-auth-v1", "artifact-release-v1"]
    )
    core = sv.Tier1Verifier(enabled_profiles=PROFILE, enabled_modules=["core"])
    equal([sum(x["alg"] == alg for x in signed["golden_envelopes"]) for alg in PURE], [8, 8], "P2 pure")
    mismatches = []
    for row in signed["golden_envelopes"] + suite["hybrid_envelopes"]:
        name, env = row["id"], row["envelope"]
        peer_id = "d14b-p2-" + name.lower().replace("+", "-plus-")
        peer = other[peer_id]
        expected = dict(A=upstream(), B=local())
        pure = row["alg"] in PURE
        if pure:
            expected["C"] = upstream()
        require(wire.check_case_metadata(row, suite), name + " signed bytes and preimages")
        require(sl.jcs_encode(peer["inputs"]["envelope"]) == row["envelope_jcs"].encode(), name + " B bytes")
        require(sl.jcs_encode(env["payload"]) == row["payload_jcs"].encode(), name + " payload")
        fields = signer_fields(env)
        for key in ("object_id", "content_addr", "signing_digest_hex", "ctx_hex"):
            equal(fields[key], row[key], name + " " + key)
        response = host.cli("verify-v2", env)
        equal(response, peer["expected"], name + " B vector")
        equal(response, host.api("verify", env), name + " API/CLI")
        measured = dict(A=verify_a(verifier, env), B=observed(response))
        if pure:
            measured["C"] = verify_c(host, env)
        evidence = dict(
            curator_id=peer_id,
            algorithm=row["alg"],
            envelope_bytes=len(sl.jcs_encode(env)),
            payload_bytes=len(sl.jcs_encode(env["payload"])),
            seal=fields,
            curator=response["outputs"],
            signature_indices=[sig["i"] for sig in env["sigs"]],
        )
        if not pure:
            component = (
                sl.v2_composite_preimage(preimage(env["payload"]))
                if name == SSH
                else bytes.fromhex(fields["ctx_hex"] + fields["signing_digest_hex"])
            )
            equal(component.hex(), row["component_preimage_hex"], name + " component")
            evidence["component_preimage_hex"] = component.hex()
        if name == SSH:
            equal(
                [fields["content_addr"], evidence["envelope_bytes"]],
                ["613396782ad39e3d902b5a93b1418077782e523624e3799cf1d62507fb6d8fd5", 5833],
                name,
            )
            equal(verify_a(core, env), upstream("ACTION_UNSUPPORTED"), name + " disabled module")
            evidence["core_only"] = "ACTION_UNSUPPORTED"
            evidence["sshsig_preimage_hex"] = sl.v2_sshsig_preimage(preimage(env["payload"])).hex()
        if response["outputs"]["ctx_hex"] != fields["ctx_hex"]:
            mismatches.append(name)
        # Never rewrite the observation. Only the historical pin has the published mismatch.
        oracle = dict(fields, ctx_hex=DOMAIN) if initial and name == SSH else fields
        equal(response["outputs"], oracle, name + " identity, policy and raw context")
        results.add("P2", name, expected, measured, **evidence)
    equal(mismatches, [SSH] if initial else [], "raw P2 context equality")

    # Wrong contexts have genuine signatures in the other domain, not arbitrary damaged bytes.
    wrong = [row for row in signed["signer_cases"] if row["expected_refusal"] == "WIRE_SIGNATURE"]
    equal(len(wrong), 4, "P2 wrong context controls")
    for row in wrong:
        expected = dict(
            A=upstream("WIRE_SIGNATURE"), B=local("CRYPTO_SIGNATURE_INVALID"), C=upstream("WIRE_SIGNATURE")
        )
        env = wire.resolve_envelope(row, suite)
        require(wire.check_case_metadata(row, suite), row["id"] + " context witness")
        reply = host.cli("verify-v2", env)
        measured = dict(A=verify_a(verifier, env), B=observed(reply), C=verify_c(host, env))
        results.add(
            "P2",
            row["id"],
            expected,
            measured,
            signed_ctx_hex=row["signed_with_context_hex"],
            content_addr=digest(env),
        )
    for alg in PURE:
        grant = next(r for r in signed["golden_envelopes"] if r["id"] == f"B-{alg}-grant")
        env = grant["envelope"]
        for prefix in ("seallink-v2", "curator-v2"):
            name = "d14b-p2-" + ("curator-" if prefix == "curator-v2" else "") + "context-" + alg
            ok = prefix == "seallink-v2"
            expected = dict(
                A=upstream("" if ok else "WIRE_SIGNATURE"), B=local("" if ok else "CRYPTO_SIGNATURE_INVALID")
            )
            data = dict(
                alg=alg,
                min_suite="pqc-only",
                domain_prefix=prefix,
                pubkey=env["policy"]["pks"][0],
                sig=env["sigs"][0]["sig"],
                digest_hex=grant["signing_digest_hex"],
            )
            equal(other[name]["inputs"], data, name + " signature input")
            ctx = (prefix + ":" + alg).encode()
            valid = pq.verify(
                alg, wire.unb64(data["pubkey"]), bytes.fromhex(data["digest_hex"]), ctx, wire.unb64(data["sig"])
            )
            answer = host.api("crypto", data)
            equal(valid, ok, name + " component verification")
            # Also exercise the native wire surface in the opposite direction. A
            # genuine signature in the registry domain cannot authorize this grant.
            test = env
            if not ok:
                pk, sk = pq.keygen(alg, *wire.fixture_seeds(alg, "policy-a"))
                equal(wire.b64(pk), data["pubkey"], "public negative fixture key")
                sig = pq.sign(alg, sk, preimage(env["payload"]), ctx)
                require(pq.verify(alg, pk, preimage(env["payload"]), ctx, sig), "wrong-domain positive control")
                test = dict(env, sigs=[dict(i=0, sig=wire.b64(sig))])
            checked = host.cli("verify-v2", test)
            equal(observed(checked), expected["B"], name + " registry-domain wire")
            results.add(
                "P2",
                name,
                expected,
                dict(A=verify_a(verifier, test), B=observed(answer)),
                ctx_hex=ctx.hex(),
                content_addr=grant["content_addr"],
                wire_content_addr=digest(test),
                component_verified=valid,
                wire_curator=observed(checked),
            )
    downgrade = next(x for x in suite["boundary_cases"] if x["id"] == "E-classical-v2-forbidden")
    env = wire.resolve_envelope(downgrade, suite)
    expected = dict(A=upstream("CRYPTO_POLICY_DENIED"), B=local("CRYPTO_ALG_UNSUPPORTED"))
    results.add(
        "P2",
        downgrade["id"],
        expected,
        dict(A=verify_a(verifier, env), B=observed(host.cli("verify-v2", env))),
        algorithm=env["policy"]["alg"],
        content_addr=digest(env),
    )
