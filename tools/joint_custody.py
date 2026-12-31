"""Operator-bound 14B provider requests and disposable qualification signing keys."""

from __future__ import annotations

import base64
import subprocess
from dataclasses import dataclass
from pathlib import Path

import seallink_ref as sl
from joint_authority import MODULES, actor_ref, principal, verifier
from joint_common import J, digest, encoded, equal, local, observed, require, upstream
from joint_prerequisites import PURE, preimage, signer_fields, verify_a

BROKER = "seallink_invocation_broker"
CUSTODY = "CUSTODY_CALLER_UNAUTHORIZED"
DISABLED = "MODULE_UNSUPPORTED"


def request(role, operation, operation_id, payload, **binding):
    return dict(
        type="curator-provider-envelope/2",
        direction="request",
        operation=operation,
        provider_id="joint-" + role.split("/")[0],
        role=role,
        deadline_ms=15000,
        operation_id=operation_id,
        payload=payload,
        binding=dict(binding, request_digest="sha256:" + digest(dict(operation=operation, payload=payload))),
    )


def broker_request(grant: J, operation_id: str):
    g = grant["payload"]
    fence = dict(session_id="ses-" + operation_id[:16], launch_id=operation_id, fencing_token=1)
    payload = dict(
        **fence,
        operation_id=operation_id,
        broker_kind=BROKER,
        service_id="joint-executor",
        seallink_profile="seallink_v2",
        caller_actor=principal(g["recipient"]),
        executor_ref=actor_ref(g["executor"]),
        transport="uds",
        ephemeral_tls=False,
        dummy_carrier="bearer",
        auth_adapter_digest="sha256:" + digest({"service_id": "joint-executor"}),
        secret_return_channel=dict(channel="inherited_fd", handle_or_ref="fd:0", purpose="gateway_head_cap"),
    )
    if "affiliation_ref" in g:
        payload["affiliation_ref"] = g["affiliation_ref"]
    return request("service-broker/1", "acquire-endpoint", operation_id, payload, **fence)


def signer_request(payload: J, policy: J, operation_id: str, role: str, authorization: J):
    fields = dict(
        operation_id=operation_id,
        key_id="joint-" + role,
        profile="seallink_v2",
        key_role=role,
        algorithm=policy["alg"],
        object_type=payload["type"],
        domain_separator="seallink-v2",
        preimage_mode="h_tag512_64",
        jcs_payload_b64=base64.b64encode(sl.jcs_encode(payload)).decode(),
        authorization_context=authorization,
    )
    return request("custody-signer/1", "sign", operation_id, fields)


def authorize(host, frame: J, policy: J, role: str, *, peer: bool, allowed: bool, modules=MODULES):
    data = frame["payload"]
    return host.api(
        "profile",
        dict(
            op="custody_signer",
            action="sign",
            enabled_modules=modules,
            request_profile=data["profile"],
            request_key_role=data["key_role"],
            request_object_type=data["object_type"],
            request_algorithm=data["algorithm"],
            key_profile="seallink_v2",
            key_role=role,
            key_algorithm=policy["alg"],
            domain_separator=data["domain_separator"],
            preimage_mode=data["preimage_mode"],
            jcs_payload_b64=data["jcs_payload_b64"],
            caller_policy_authorized=allowed,
            caller_peer_cred_matches=peer,
        ),
    )


def wire(host, frame, modules=MODULES):
    return host.api("wire", dict(doc=frame, enabled_modules=modules))


@dataclass
class Key:
    policy: J
    path: Path | None = None

    @classmethod
    def generate(cls, directory: Path, alg: str):
        require(alg in PURE, "signing algorithm")
        # No private key bytes enter a Python object, command line, capture or log.
        key = directory / (alg + ".pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", alg, "-out", key], check=True, capture_output=True, timeout=30
        )
        key.chmod(0o600)
        der = subprocess.run(
            ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout
        size = {"ml-dsa-65": 1952, "slh-dsa-sha2-192s": 48}[alg]
        return cls(dict(alg=alg, pk=sl.base64url_nopad(der[-size:])), key)


class Signer:
    """Replay exact signed envelopes. Fresh signing is a separate, mandatory control."""

    def __init__(self, host, op, folder, saved=None):
        self.host, self.op = host, op
        self.saved = saved
        self.captures = {}
        self.authorizations = {}
        self.fresh = {}
        self.keys = {role: Key.generate(folder, alg) for role, alg in zip(("invocation", "receipt"), PURE)}
        self.policies = (
            dict(invocation=saved["invocation"]["policy"], receipt=saved["admit"]["policy"])
            if saved is not None
            else {role: key.policy for role, key in self.keys.items()}
        )
        self.calls = 0

    def envelope(self, label, role, payload, authorization, *, peer, allowed):
        policy = self.policies[role]
        frame = signer_request(payload, policy, self.op, role, authorization)
        equal(observed(wire(self.host, frame)), local(), label + " custody request")
        answer = authorize(self.host, frame, policy, role, peer=peer, allowed=allowed)
        equal(observed(answer), local(), label + " custody")
        expected_digest = preimage(payload).hex()
        equal(
            answer["outputs"],
            dict(
                sign_admitted=True,
                profile="seallink_v2",
                preimage_bytes=64,
                preimage_digest=expected_digest,
                signing_digest_hex=expected_digest,
                alg=policy["alg"],
                ctx_hex=("seallink-v2:" + policy["alg"]).encode().hex(),
            ),
            label + " signer input",
        )
        if self.saved is None:
            envelope = self._sign(self.keys[role], payload)
        else:
            envelope = self.saved[label]
        equal(envelope["policy"], policy, label + " exact policy")
        equal(envelope["payload"], payload, label + " captured payload")
        self.check(envelope, label)
        self.authorizations[label] = dict(
            request_sha256=digest(frame),
            binding=frame["binding"],
            role=role,
            operation_id=self.op,
            authorization=authorization,
            response=answer,
            content_addr=digest(envelope),
        )
        self.captures[label] = envelope
        return envelope

    def _sign(self, key, payload):
        self.calls += 1
        return self.host.cli(
            "sign-v2", dict(payload=payload, algorithm=key.policy["alg"], policy=key.policy), "--key-pem", key.path
        )

    def check(self, env, label):
        require(sl.jcs_encode(env) == encoded(env), label + " signing bytes")
        equal([x["i"] for x in env["sigs"]], [0], label + " signer index")
        equal(verify_a(verifier(), env), upstream(), label + " verified by SealLink")
        reply = self.host.cli("verify-v2", env)
        equal(observed(reply), local(), label + " verified by Curator")
        equal(reply["outputs"], signer_fields(env), label + " digest agreement")
