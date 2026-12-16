#!/usr/bin/env python3
"""Generate and replay portable, signed SPEC-03 controller histories.

Signing is confined to fixture generation. A reader resolves the content table
and consumes the supplied ChainView and proofs verbatim, without a signing key.
"""
from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_pqc_wire_v2_suite as wire
import build_refusal_matrix as matrix
import seallink_pqc as pq
import seallink_ref as sl
import seallink_verifier as sv

ROOT = Path(__file__).resolve().parent.parent
SUITE_NAME = "controller-continuity-v2.json"
VERSION = "1.0.0-draft.29"
NAME = "id/continuity"
NETWORK = "namecoin:regtest"
GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
ROLES = ("manifest", "grant", "cred", "notary", "release")
MAPS = ("controller_records", "detached_proofs", "role_policy_maps", "manifests", "credential_breaks")
MISSING = "CONTROLLER_PROOF_UNAVAILABLE"
INVALID = "CONTROLLER_CONTINUITY_INVALID"
CLOSED = "CRED_ISSUER_CLOSED"
ENDED = "SUBJECT_ENDED"
BAD_SIG = "WIRE_SIGNATURE"
BAD_VALUE = "NAME_VALUE_INVALID"
BAD_FRAME = "CHAIN_FRAME_INVALID"
BAD_HISTORY = "NAME_HISTORY_UNAVAILABLE"
BAD_WRITER = "NAME_WRITER_UNVERIFIED"
UNSUPPORTED = "ACTION_UNSUPPORTED"
J = dict[str, Any]


def h(label: str) -> str:
    return hashlib.sha256(("sl-pr3/" + label).encode()).hexdigest()


def digest(obj: Any) -> str:
    # All fixture keys are ASCII. Use a second encoder to compute expected pins.
    return hashlib.sha256(wire.fixture_json_bytes(obj)).hexdigest()


def corrupt(envelope: J) -> J:
    bad = copy.deepcopy(envelope)
    sig = bad["sigs"][0]["sig"]
    bad["sigs"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    return bad


@functools.cache
def key(alg: str, label: str) -> tuple[J, bytes]:
    pk, sk = pq.keygen(alg, *wire.fixture_seeds(alg, "controller-" + label))
    return {"alg": alg, "m": 1, "pks": [wire.b64(pk)]}, sk


@functools.cache
def signed(alg: str, label: str, raw: bytes) -> J:
    policy, sk = key(alg, label)
    return sl.sign_v2_envelope(json.loads(raw), policy, {0: sk})


def name_value(ctrl: str, m: J | None = None) -> J:
    value = {"link": {"v": 2, "c": "r", "ctrl": ctrl}}
    if m is not None:
        value["m"] = m
    return value


def frame(bid: str, cutoff: int, version: int = 2) -> str:
    # This calculation is independent of encode_opreturn.
    return "6a05534c4e4b0b2a" + bytes([version]).hex() + bid + cutoff.to_bytes(8, "little").hex() + "00"


class Scenario:
    """A deterministic generator for one registration and its proof maps."""

    def __init__(self, alg: str, *, network: str = NETWORK, genesis: str = GENESIS, **genesis_edits: Any) -> None:
        self.alg = alg
        self.proofs: J = {k: {} for k in MAPS}
        self.roles = {role: self.pid(role) for role in ROLES}
        assert len(wire.fixture_json_bytes(self.roles)) == 381
        preimage = {"network": network, "genesis": genesis, "genesis_nonce": h("nonce-" + alg),
                    "created_at": 1765756800, "controller_policy_sha256": self.pid("A"),
                    "recovery_policy_sha256": self.pid("R")}
        tag = hashlib.sha256(b"seallink-actor-id/2").digest()
        self.actor = hashlib.sha256(tag + tag + wire.fixture_json_bytes(preimage)).hexdigest()
        self.common = {"actor_id": self.actor, "controller_epoch": 1, "network": network, "genesis": genesis}
        self.first = self.record(None, **{**preimage, **self.common, **genesis_edits})
        self.updates: list[J] = []
        self.txs: J = {}

    def pid(self, label: str) -> str:
        return digest(key(self.alg, label)[0])

    def sign(self, label: str, payload: J) -> J:
        return signed(self.alg, label, wire.fixture_json_bytes(payload))

    def record(self, prev: str | None, signer: str = "A", *, control: str | None = None,
               recovery: str | None = None, roles: J | None = None, **edits: Any) -> str:
        p = {"type": "seallink-controller-record/2"}
        if prev is not None:
            p.update(self.proofs["controller_records"][prev]["payload"], prev_ctrl_id=prev)
        if roles is not None or prev is None:
            supplied = self.roles if roles is None else roles
            p["role_policies_sha256"] = digest(supplied)
            self.proofs["role_policy_maps"][digest(supplied)] = supplied
        if control is not None:
            p["controller_policy_sha256"] = self.pid(control)
        if recovery is not None:
            p["recovery_policy_sha256"] = self.pid(recovery)
        p.update(edits)
        ctrl = digest(p)
        self.proofs["controller_records"][ctrl] = self.sign(signer, p)
        return ctrl

    def detached(self, ctrl: str, label: str, capacity: str = "successor_acceptance",
                 *, bad: bool = False, other: str | None = None) -> None:
        p = self.proofs["controller_records"][other or ctrl]["payload"]
        env = self.sign(label, p)
        proof = {k: env[k] for k in ("policy", "sigs")}
        self.proofs["detached_proofs"].setdefault(ctrl, {})[capacity] = corrupt(proof) if bad else proof

    def role(self, role: str, *, signer: str | None = None, **edits: Any) -> J:
        signer = signer or role
        p = {**self.common, "role_policy_sha256": self.pid(signer), "type": "seallink-" + role + "/2"}
        if role == "grant":
            p.update(recipient={"actor_id": h("recipient"), "controller_epoch": 1, "policy_sha256": h("recipient-key")},
                     capabilities=[{"action": "mail/read", "target": "mailbox/42"}],
                     not_before_height=100, not_after_height=160, recent_block=h("block100"),
                     revocation={"txid": h("seal"), "vout": 0})
        elif role == "release":
            p.update(product="example", version="1", sequence=1, artifact={"scheme": "sha256", "digest": h("artifact")},
                     target_sha256=h("target"))
        elif role == "notary":
            p.update(act_kind="artifact-review", claims=["reproducible"], target_sha256=h("review"))
        elif role == "manifest":
            p.update(seq=1, mirror_endpoints=[{"url": "https://mirror.example/proofs", "tls_spki_sha256": h("tls")}],
                     sets={"auth": {"root_sha256": h("root"), "seq": 1}})
        return self.sign(signer, {**p, **edits})

    def manifest(self, seq: int = 1, *, bad: bool = False, **edits: Any) -> J:
        env = self.role("manifest", seq=seq, **edits)
        if bad:
            env = corrupt(env)
        self.proofs["manifests"][digest(env)] = env
        return {"h": digest(env), "s": seq}

    def brk(self, role: str = "release", cutoff: int = 102, *, signer: str = "A",
            broken: str | None = None, **edits: Any) -> str:
        target = broken or ("A" if role == "control" else role)
        p = {**self.common, "type": "seallink-credential-break/2", "role": role,
             "cutoff_height": cutoff, "broken_policy_sha256": self.pid(target),
             "authorizing_policy_sha256": self.pid(signer), **edits}
        self.proofs["credential_breaks"][digest(p)] = self.sign(signer, p)
        return frame(digest(p), cutoff)

    def standalone(self, script: str, height: int = 104, *, sighash: int = 1, present: bool = True) -> str:
        txid = h(f"standalone{height}-{script}")
        self.txs[txid] = {"confirmed_height": height, "block_hash": h(f"block{height}"),
                          "inputs": [sv.make_segwit_input(h("fund" + txid), 0, sighash=sighash)],
                          "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 0}}}
        if present:
            self.proofs.setdefault("break_txids", []).append(txid)
        return txid

    def put(self, ctrl: str | None = None, m: J | None = None, *, height: int | None = None,
            value: J | bytes | None = None, keep: bool = False, sighash: int = 1, script: str | None = None,
            self_funded: bool = True) -> J:
        i = len(self.updates)
        if height is None:
            height = 100 + 2 * i
        op = "NAME_UPDATE" if i else "NAME_FIRSTUPDATE"
        if value is None:
            value = name_value(ctrl or self.first, m)
        raw = value if isinstance(value, bytes) else wire.fixture_json_bytes(value)
        pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey(f"pr3-owner-{i}"))}
        if keep:
            pol = self.updates[-1]["owner_policy"]
        spk = sl.compile_script_policy(pol)[0]
        out = sl.encode_name_output(op, spk, name=NAME.encode(), value=raw, rand=bytes.fromhex(h("rand")[:40]))
        txid = h(f"name-{i}-{height}-{out.hex()}-{script}")
        prev = self.updates[-1] if i else {"txid": h("name-new"), "vout": 0, "owner_policy": pol}
        upd = {"op": op, "txid": txid, "vout": 0, "confirmed_height": height, "block_hash": h(f"block{height}"),
               "version": 0x7100, "owner_policy": pol, "output_script_hex": out.hex(),
               "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "sighash_bytes": [sighash],
                              "witness_policy": prev["owner_policy"]}}
        if not i:
            upd["firstupdate_self_funded"] = self_funded
        if script is not None:
            upd["opreturns"] = [{"script_pubkey_hex": script, "vout": 1, "value_sat": 0}]
        self.updates.append(upd)
        return upd

    def transactions(self) -> J:
        """Materialize the registration, indexed outputs and SegWit witness summaries.

        These are deterministic ChainView fixtures. Only the separate two-node
        trace claims mined transactions and consensus-checked input signatures.
        """
        txs = copy.deepcopy(self.txs)
        first = self.updates[0]
        owner = first["owner_policy"]
        if not first.get("firstupdate_self_funded"):
            owner = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("pr3-registrar"))}
        salt = bytes.fromhex(h("rand")[:40])
        script = sl.encode_name_output("NAME_NEW", sl.compile_script_policy(owner)[0],
                                       hash20=sl.hash160(salt + NAME.encode())).hex()
        height = first["confirmed_height"] - 12
        prev = h("name-new")
        txs[prev] = {"confirmed_height": height, "block_hash": h(f"block{height}"), "version": 0x7100,
                     "inputs": [sv.make_segwit_input(h("fund-new"), 0)],
                     "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000000}}}
        for upd in self.updates:
            parent = txs[prev]["outputs"]["0"]
            parent["spent_by_txid"] = upd["txid"]
            flags = upd.get("prev_input", {}).get("sighash_bytes", [1])
            vin = sv.make_segwit_input(prev, 0, witness_extra=[owner["pk"]], sighash=flags[0],
                                       prevout_script_pubkey_hex=parent["script_pubkey_hex"])
            outputs = {"0": {"value_sat": 1000000, "script_pubkey_hex": upd["output_script_hex"]}}
            for op in upd.get("opreturns", []):
                outputs[str(op["vout"])] = {k: op[k] for k in ("script_pubkey_hex", "value_sat")}
            prev, owner = upd["txid"], upd["owner_policy"]
            txs[prev] = {"confirmed_height": upd["confirmed_height"], "block_hash": upd["block_hash"],
                         "version": 0x7100, "inputs": [vin], "outputs": outputs}
        return txs

    def inputs(self, tip: int | None = None, **options: Any) -> J:
        first = self.updates[0]
        record = {"registration": {"txid": first["txid"], "vout": first["vout"]}, "updates": self.updates}
        txs = self.transactions()
        blocks = {u["block_hash"]: u["confirmed_height"] for u in txs.values()}
        height = max(blocks.values()) if tip is None else tip
        blocks[h(f"block{height}")] = height
        network, genesis = self.common["network"], self.common["genesis"]
        clock = "regtest_deterministic" if network == NETWORK else "operational_memory"
        chain = matrix.sync_chain_tip({"network": network, "genesis": genesis, "names": {NAME: record},
                                       "txs": txs, "now": 1765756800, "blocks": blocks,
                                       "clock_source": clock}, height, h(f"block{height}"))
        return copy.deepcopy({"name": NAME, "chain": chain, "proof_bundle": self.proofs,
                              "pinned_network": network, "pinned_genesis": genesis, **options})

    def fact(self, script: str, txid: str) -> J:
        bid = script[18:82]
        p = self.proofs["credential_breaks"][bid]["payload"]
        height = next(u["confirmed_height"] for u in self.updates if u["txid"] == txid) if txid not in self.txs else (
            self.txs[txid]["confirmed_height"])
        return {f"v2_role_break:{self.actor}:{p['role']}:{p['broken_policy_sha256']}:{bid}":
                {"actor_id": self.actor, "role": p["role"], "broken_policy_sha256": p["broken_policy_sha256"],
                 "cutoff_height": p["cutoff_height"], "confirmation_height": height, "break_id": bid, "txid": txid}}


def matrix_inputs():
    missing = Scenario(wire.MANDATORY[0])
    missing.put()
    missing.proofs["controller_records"].clear()
    yield MISSING, missing.inputs()
    wrong = Scenario(wire.MANDATORY[0], actor_id=h("wrong-actor"))
    wrong.put()
    yield INVALID, wrong.inputs()


class Corpus:
    """Store repeated PQ envelopes once. Cases remain declarative, including expected journal state."""

    def __init__(self):
        self.data: J = {"suite": "controller-continuity-v2", "version": VERSION, "objects": {}, "cases": []}

    def intern(self, obj: J) -> str:
        addr = digest(obj)
        self.data["objects"].setdefault(addr, obj)
        return addr

    def pack(self, inputs: J) -> J:
        inp = copy.deepcopy(inputs)
        bundle = inp.get("proof_bundle", {})
        for kind in MAPS:
            if isinstance(bundle.get(kind), dict):
                bundle[kind] = {k: self.intern(v) for k, v in bundle[kind].items()}
        if "envelope" in inp:
            inp["envelope"] = self.intern(inp["envelope"])
        return inp

    def add(self, cid: str, inp: J, refusal: str = "", *, state: J | None = None,
            closures: J | None = None, prior: J | None = None) -> J:
        case = {"id": cid, "inputs": self.pack(inp), "expected_verdict": "REFUSE" if refusal else "PASS",
                "expected_refusal": refusal, "expected_state": state or {}, "expected_closures": closures or {}}
        if prior:
            case["prior"] = {k: v for k, v in prior.items() if k != "id"}
        self.data["cases"].append(case)
        return case


def build_boundaries(c: Corpus) -> None:
    alg = wire.MANDATORY[0]
    f = Scenario(alg)
    m = f.manifest()
    # Restricted JCS boundaries use actual resolvable controller and manifest pins.
    for size, value in ((98, name_value(f.first)), (181, name_value(f.first, m)),
                        (196, name_value(f.first, f.manifest(2**53 - 1))),
                        (520, {**name_value(f.first, m), "x": "x" * 332}),
                        (521, {**name_value(f.first, m), "x": "x" * 333})):
        assert len(wire.fixture_json_bytes(value)) == size
        f.updates.clear()
        f.put(value=value)
        c.add(f"A-name-{size}", f.inputs(measured_bytes=size), BAD_VALUE if size > 520 else "")
    base = name_value(f.first)
    for label, value, code in (
        ("flat", base["link"], BAD_VALUE), ("legacy-grant", {"link": {"grant": h("v1")}}, BAD_VALUE),
        ("legacy-extra", {"link": {**base["link"], "grant": h("v1")}}, BAD_VALUE),
        ("empty", {}, BAD_VALUE), ("op-zero", b"", BAD_VALUE), ("null", b'{"link":null}', BAD_VALUE),
        ("json", b'{"link":', BAD_VALUE), ("noncanonical", b'{ "a": 2 }', BAD_VALUE),
        ("duplicate", b'{"link":{},"link":{}}', "WIRE_DUPLICATE"),
        ("version", {"link": {**base["link"], "v": 1}}, BAD_VALUE),
        ("custody", {"link": {**base["link"], "c": "a"}}, BAD_VALUE),
        ("missing-ctrl", {"link": {"v": 2, "c": "r"}}, BAD_VALUE),
        ("origin", {"link": {**base["link"], "origin": h("origin")}}, UNSUPPORTED),
        ("link-scalar", {"link": 1}, BAD_VALUE), ("bad-ctrl", {"link": {**base["link"], "ctrl": "abc"}}, BAD_VALUE),
        ("extra-m", {**base, "m": {**m, "url": "https://example.org/"}}, BAD_VALUE),
        ("zero-seq", {**base, "m": {**m, "s": 0}}, BAD_VALUE),
        ("nostr-invalid", {**base, "nostr": "f" * 64}, BAD_VALUE),
        ("nostr", {**base, "nostr": sl.xonly_pubkey(sl.deterministic_privkey("discovery"))}, ""),
    ):
        f.updates.clear()
        f.put(value=value)
        c.add("A-name-" + label, f.inputs(), code)
    aliases = json.loads((ROOT / "schemas/name-value.schema.json").read_text())["propertyNames"]["not"]["enum"]
    assert len(set(aliases)) == 87
    for i, alias in enumerate(aliases):
        f.updates.clear()
        f.put(value={**base, alias: 1})
        c.add(f"A-fold-{i:02d}", f.inputs(), "WIRE_DUPLICATE")
    c.add("A-legacy-schema", {"legacy_schema": base}, "WIRE_MEMBER")
    c.add("A-legacy-control", {"legacy_schema": {"link": {"grant": h("x")}}})
    f = Scenario(alg)
    f.put()
    c.add("A-last-live", f.inputs(tip=129))
    c.add("A-first-expired", f.inputs(tip=130), "NAME_EXPIRED")
    # A direct wire control separates aliases from a valid but foreign chain.
    for network in ("main", "regtest", "namecoin:unknown"):
        c.add("A-wire-" + network.replace(":", "-"), f.inputs(envelope=f.role("grant", network=network),
                                                              role="grant"), "WIRE_MEMBER")
        pre = {k: f.proofs["controller_records"][f.first]["payload"][k] for k in
               ("controller_policy_sha256", "created_at", "genesis_nonce", "genesis", "recovery_policy_sha256")}
        c.add("A-actor-" + network.replace(":", "-"), {"genesis_preimage": {**pre, "network": network}}, "WIRE_VALUE")
    script = frame(h("break"), 100)
    for label, raw, enabled, code in (("v2", script, True, ""), ("v1", frame(h("break"), 100, 1), False, ""),
                                      ("no-fallback", script, False, BAD_FRAME),
                                      ("old-layout", frame(h("break"), 100, 1), True, BAD_FRAME),
                                      ("locator", script[:-2] + "01", True, BAD_FRAME),
                                      ("foreign-opcode", script[:12] + "01" + script[14:], True, BAD_FRAME)):
        c.add("A-decode-" + label, {"decode": raw, "allow_v2": enabled}, code,
              state={} if code else {"version": 2 if enabled else 1, "commitment": h("break"), "h_c": 100})
    for act, ver in ((11, 2), (11, 1), (11, 3), (11, True), (1, 2)):
        ok = act == 11 and type(ver) is int and ver in (1, 2)
        c.add(f"A-encode-{act}-{ver}", {"encode": {"action": act, "commitment_hex": h("break"), "version": ver,
                                                    **({"h_c": 100} if act == 11 else {})}},
              "" if ok else BAD_FRAME, state={"script_hex": frame(h("break"), 100, ver)} if ok else {})


def build_lifecycle(c: Corpus, alg: str) -> None:
    def case(label: str, f: Scenario, refusal: str = "", *, state: J | None = None,
             closures: J | None = None, prior: J | None = None, **options: Any) -> J:
        section = "B" if label[0].isdigit() else "C"
        if not refusal and state is None:
            state = {"actor_id": f.actor, "controller_epoch": 1}
        return c.add(f"{section}-{alg}-{label}", f.inputs(**options), refusal, state=state, closures=closures, prior=prior)

    # Rows 1 and 2. A real predecessor authorizes activation. Only later updates must roll.
    f = Scenario(alg)
    f.put()
    genesis = {"actor_id": f.actor, "controller_epoch": 1, "active_ctrl_id": f.first,
               "role_policies": f.roles, "active_manifest_head": None, "max_manifest_seq": 0}
    case("1a", f, state=genesis)
    for label, edits in (("registrar", {"self_funded": False}), ("sighash", {"sighash": 129})):
        f = Scenario(alg)
        f.put(**edits)
        case("1a-" + label, f, BAD_WRITER)
    legacy = {"link": {"grant": sl.xonly_pubkey(sl.deterministic_privkey("v1-grant"))}}
    for label, keep, sighash, origin, code in (("keep", True, 1, False, ""), ("roll", False, 1, False, ""),
                                               ("registrar", False, 129, False, BAD_WRITER),
                                               ("origin", False, 1, True, UNSUPPORTED)):
        f = Scenario(alg)
        f.put(value={"link": {"origin": h("civil")}} if origin else legacy)
        f.put(keep=keep, sighash=sighash)
        case("1b-" + label, f, code)
    f = Scenario(alg)
    f.put(value=legacy)
    f.put(value=legacy, keep=True, script=frame(h("old"), 100, 1))
    f.put()
    case("1b-old-prefix", f)
    f.put(keep=True)
    case("1b-post-activation", f, BAD_WRITER)
    f = Scenario(alg)
    f.put()
    f.put()
    case("2-renew", f, state=genesis)
    f.put(keep=True)
    case("2-suspended", f, BAD_WRITER)
    case("2-before", f, at_height=103)
    f.put()
    case("2-resumed", f, state=genesis)
    case("2-eval-suspended", f, BAD_WRITER, eval_height=104)
    # Neither a new controller nor a manifest can ride a same-script renewal.
    f = Scenario(alg)
    f.put()
    f.put(h("unresolvable"), {"h": h("absent"), "s": 9}, keep=True)
    f.put(m=f.manifest())
    case("2-ignore-unrolled", f, state={**genesis, "active_manifest_head": f.manifest(), "max_manifest_seq": 1})
    for label in ("no-input", "txid", "vout", "witness", "sighash"):
        f = Scenario(alg)
        f.put()
        u = f.put(sighash=2 if label == "sighash" else 1)
        if label == "no-input":
            del u["prev_input"]
        elif label == "txid":
            u["prev_input"]["txid"] = h("foreign")
        elif label == "vout":
            u["prev_input"]["vout"] = 1
        elif label == "witness":
            u["prev_input"]["witness_policy"] = u["owner_policy"]
        case("2-" + label, f, BAD_WRITER if label in ("sighash", "witness") else BAD_HISTORY)

    # Row 3. A pin authenticates exact bytes. Its role, epoch and signature are separate checks.
    f = Scenario(alg)
    f.put()
    m = f.manifest()
    f.put(m=m)
    case("3-publish", f, require_manifest=True, state={**genesis, "active_manifest_head": m, "max_manifest_seq": 1})
    f.put(m=m)
    case("3-carry", f, require_manifest=True)
    f.put()
    case("3-clear", f, state={**genesis, "max_manifest_seq": 1})
    case("3-cleared-required", f, "MANIFEST_UNAVAILABLE", require_manifest=True)
    f.put(m=m)
    case("3-reappear", f, "MANIFEST_ROLLBACK")
    for label, edits, code in (("absent", {}, "MANIFEST_UNAVAILABLE"), ("bytes", {}, "MANIFEST_MISMATCH"),
                               ("sequence", {}, "MANIFEST_MISMATCH"), ("actor", {"actor_id": h("alien")}, "MANIFEST_MISMATCH"),
                               ("epoch", {"controller_epoch": 2}, "MANIFEST_MISMATCH"), ("signature", {"bad": True}, BAD_SIG),
                               ("wrong-role", {"signer": "grant"}, BAD_SIG),
                               ("bad-binding", {"role_policy_sha256": h("bad")}, BAD_SIG)):
        f = Scenario(alg)
        f.put()
        pin = f.manifest(**edits)
        if label == "absent":
            f.proofs["manifests"].clear()
        if label == "bytes":
            f.proofs["manifests"][pin["h"]] = corrupt(f.proofs["manifests"][pin["h"]])
        if label == "sequence":
            pin["s"] = 2
        f.put(m=pin)
        case("3-" + label, f, code, require_manifest=True)
    for seq in (1, 2):
        f = Scenario(alg)
        f.put(m=f.manifest(2))
        f.put(m=f.manifest(seq, sets={}))
        case("3-rollback-" + str(seq), f, "MANIFEST_ROLLBACK")
    for label in ("epoch", "policy"):
        f = Scenario(alg)
        f.put(m=m)
        f.manifest()
        epoch = 2 if label == "epoch" else 1
        signer = "next-manifest" if label == "policy" else "manifest"
        nxt = f.record(f.first, controller_epoch=epoch, control="B", roles={**f.roles, "manifest": f.pid(signer)})
        f.detached(nxt, "B")
        f.put(nxt, m)
        case("3-stale-" + label, f, "MANIFEST_MISMATCH", require_manifest=True)
        case("3-unrelated-" + label, f, require_role="grant", state={"controller_epoch": epoch, "active_manifest_head": None})
        f.put(nxt, f.manifest(2, controller_epoch=epoch, signer=signer))
        case("3-refresh-" + label, f, require_manifest=True, state={"controller_epoch": epoch, "max_manifest_seq": 2})

    # Rows 4 and 5. The successor signs the exact new payload, even in the same epoch.
    f = Scenario(alg)
    f.put()
    nxt = f.record(f.first, control="B")
    f.put(nxt)
    case("4-missing", f, MISSING)
    f.detached(nxt, "B", bad=True)
    case("4-bad", f, BAD_SIG)
    f.detached(nxt, "A")
    case("4-wrong-policy", f, BAD_SIG)
    f.detached(nxt, "B", other=f.first)
    case("4-wrong-record", f, BAD_SIG)
    f.detached(nxt, "B")
    case("4-rotate", f, state={**genesis, "active_ctrl_id": nxt, "controller_policy_sha256": f.pid("B")})
    f.put(f.first)
    case("4-cycle", f, INVALID)
    for label, edits in (("predecessor", {"prev_ctrl_id": h("other")}), ("actor", {"actor_id": h("other")}),
                         ("replace-cold", {"recovery": "R2"})):
        f = Scenario(alg)
        f.put()
        f.put(f.record(f.first, **edits))
        case("4-" + label, f, INVALID)
    f = Scenario(alg)
    f.put()
    changed = {**f.roles, "release": f.pid("new-release")}
    nxt = f.record(f.first, roles=changed)
    f.put(nxt)
    case("5-rotate", f, state={**genesis, "active_ctrl_id": nxt, "role_policies": changed},
         envelope=f.role("grant"), role="grant")
    case("5-obsolete", f, BAD_SIG, envelope=f.role("release"), role="release")
    case("5-successor", f, envelope=f.role("release", signer="new-release"), role="release")


    # Row 6. E uses the policy at E and all relevant closures through H.
    for source in ("name", "standalone", "both", "observed"):
        f = Scenario(alg)
        f.put()
        script = f.brk()
        if source in ("name", "both"):
            txid = f.put(height=104, script=script)["txid"]
        if source != "name":
            other = f.standalone(script, 105 if source == "both" else 104, present=source != "observed")
            if source != "both":
                txid = other
        closures = f.fact(script, txid)
        case("6-" + source, f, CLOSED, require_role="release", closures=closures)
        case("6-at-cutoff-" + source, f, CLOSED, eval_height=102, role="release",
             envelope=f.role("release"), closures=closures)
        case("6-before-cutoff-" + source, f, eval_height=101, require_role="release", closures=closures)
        case("6-before-observation-" + source, f, at_height=103, require_role="release")
        case("6-unrelated-" + source, f, role="grant", envelope=f.role("grant"), closures=closures)
    for role in ROLES:
        f = Scenario(alg)
        f.put(m=f.manifest())
        script = f.brk(role, 100, signer="R")
        txid = f.put(m=f.manifest(), script=script)["txid"]
        closures = f.fact(script, txid)
        case("6-close-" + role, f, CLOSED, closures=closures,
             **({"require_manifest": True} if role == "manifest" else {"require_role": role}))
        case("6-isolate-" + role, f, require_role="grant" if role != "grant" else "release", closures=closures)
        new = f.record(f.first, roles={**f.roles, role: f.pid("new-" + role)})
        f.put(new, f.manifest(2, signer="new-manifest") if role == "manifest" else None)
        case("6-reopen-new-" + role, f, require_role=role, require_manifest=role == "manifest", closures=closures)
    for label, code, args in (("role-signer", BAD_SIG, {"signer": "release"}),
                              ("unproven-key", INVALID, {"broken": "grant"}),
                              ("wrong-epoch", INVALID, {"controller_epoch": 2}),
                              ("wrong-actor", INVALID, {"actor_id": h("wrong-actor")}),
                              ("after-block", BAD_FRAME, {"cutoff": 103}),
                              ("before-activation", BAD_FRAME, {"cutoff": 99})):
        f = Scenario(alg)
        f.put()
        f.put(script=f.brk(**args))
        case("6-" + label, f, code)
    f = Scenario(alg)
    f.put()
    script = f.brk()
    f.put(script=frame(script[18:82], 100))
    case("6-cutoff-disagrees", f, BAD_FRAME)
    f = Scenario(alg)
    f.put()
    f.put(script=frame(h("old"), 100, 1))
    case("6-old-frame", f, BAD_FRAME)
    f = Scenario(alg)
    f.put()
    f.standalone(f.brk(), sighash=2)
    case("6-witness-w", f, "CHAIN_TX_CONSTRUCTION")
    f = Scenario(alg)
    f.put()
    f.proofs["break_txids"] = [h("unresolved")]
    case("6-no-tx", f, MISSING)
    f = Scenario(alg)
    f.put()
    f.standalone(frame(h("unresolved"), 101))
    case("6-no-standalone-proof", f, MISSING)
    f.proofs.pop("break_txids")
    case("6-unattributed", f)
    f = Scenario(alg)
    f.put()
    script = f.brk()
    txid = f.put(keep=True, script=script)["txid"]
    case("6-suspended", f, BAD_WRITER, closures=f.fact(script, txid))
    f.put()
    case("6-after-suspension", f, CLOSED, require_role="release", closures=f.fact(script, txid))

    # Store B=120 once, then query the very same journal at both horizons.
    # E=105 is after C=102 but the earlier horizon cannot see this break.
    f = Scenario(alg)
    f.put()
    script = f.brk()
    txid = f.put(script=script, height=120)["txid"]
    recorded = f.fact(script, txid)
    stored = case("6-horizon-store", f, CLOSED, tip=125, require_role="release", closures=recorded)
    early = case("6-horizon-115", f, tip=125, at_height=115, eval_height=105, require_role="release",
                 closures=recorded, prior=stored, reuse_journal=True)
    case("6-horizon-125", f, CLOSED, tip=125, at_height=125, eval_height=105, require_role="release",
         closures=recorded, prior=early, reuse_journal=True)

    # Two distinct breaks for one policy cannot collapse into a single minimum.
    f = Scenario(alg)
    f.put()
    one = f.brk(cutoff=104)
    two = f.brk(cutoff=101)
    first_tx = f.standalone(one, 105)
    later_tx = f.standalone(two, 110)
    both = {**f.fact(one, first_tx), **f.fact(two, later_tx)}
    prior = case("6-multiple", f, CLOSED, require_role="release", closures=both)
    case("6-multiple-reverse", f, CLOSED, require_role="release", closures=both, reverse=True)
    case("6-multiple-before", f, at_height=105, eval_height=102, require_role="release", closures=both, prior=prior)
    case("6-multiple-later", f, CLOSED, at_height=110, eval_height=102, require_role="release", closures=both, prior=prior)

    # Row 7. Handover and full ownership require different detached capacities.
    f = Scenario(alg)
    f.put()
    b = f.record(f.first, control="B", controller_epoch=2)
    f.put(b)
    case("7a-no-acceptance", f, MISSING)
    f.detached(b, "B")
    handover = {"active_ctrl_id": b, "controller_epoch": 2, "recovery_policy_sha256": f.pid("R"), "actor_id": f.actor}
    case("7a-internal", f, state=handover)
    case("7a-old-grant", f, INVALID, role="grant", envelope=f.role("grant"))
    case("7a-historical", f, role="grant", envelope=f.role("grant"), eval_height=101)
    f.put(f.record(b, signer="B", controller_epoch=1))
    case("7a-decrement", f, INVALID)
    f = Scenario(alg)
    f.put()
    b = f.record(f.first, control="B", controller_epoch=3)
    f.detached(b, "B")
    f.put(b)
    case("7a-jump", f, INVALID)
    f = Scenario(alg)
    f.put()
    b = f.record(f.first, control="B", recovery="R2", controller_epoch=2)
    f.put(b)
    f.detached(b, "B")
    case("7b-missing-consent", f, MISSING)
    f.detached(b, "R", "recovery_consent", bad=True)
    case("7b-invalid-consent", f, BAD_SIG)
    f.detached(b, "R2", "recovery_consent")
    case("7b-wrong-consent", f, BAD_SIG)
    f.detached(b, "R", "recovery_consent")
    transfer = {**handover, "active_ctrl_id": b, "recovery_policy_sha256": f.pid("R2")}
    case("7b-transfer", f, state=transfer)
    case("7b-order", f, state=transfer, reverse=True)
    for terminate in (True, False):
        trial = copy.deepcopy(f)
        nxt = trial.record(b, "R", **({"terminated": True} if terminate else {"control": "C", "controller_epoch": 3}))
        trial.put(nxt)
        case("7b-prior-cold-" + ("retire" if terminate else "recover"), trial, BAD_SIG)
    f.put(script=f.brk("release", 104, signer="R", controller_epoch=2))
    case("7b-prior-cold-break", f, BAD_SIG)

    # An epoch change always has a distinct successor, even if the old policy countersigns.
    for row, primary, cold in (("7a", "A", "R"), ("7b", "A", "R2"), ("8", "R", "R")):
        f = Scenario(alg)
        f.put()
        nxt = f.record(f.first, primary, recovery=cold, controller_epoch=2)
        f.detached(nxt, "A")
        if row == "7b":
            f.detached(nxt, "R", "recovery_consent")
        script = f.brk("control", signer="R") if row == "8" else None
        step = f.put(nxt, script=script)
        case(row + "-unchanged-control", f, INVALID, closures=f.fact(script, step["txid"]) if script else {})
    f = Scenario(alg)
    f.put()
    nxt = f.record(f.first, "R", control="B", controller_epoch=2)
    f.detached(nxt, "B")
    f.put(nxt)
    case("8-no-control-break", f, INVALID)
    f.standalone(f.brk("control", signer="R"), 104)
    case("8-later-control-break", f, INVALID)

    # Row 8. Every break at B precedes the controller update at B, including a separate W transaction.
    for source in ("atomic", "earlier", "same-block"):
        f = Scenario(alg)
        f.put()
        script = f.brk("control", 102, signer="R")
        prior = None
        if source == "earlier":
            txid = f.put(script=script)["txid"]
            prior = case("8-closed", f, CLOSED, closures=f.fact(script, txid))
        if source == "same-block":
            txid = f.standalone(script, height=102)
        trial = copy.deepcopy(f)
        bad = trial.record(f.first, control="B")
        trial.detached(bad, "B")
        blocked = trial.put(bad, script=script if source == "atomic" else None)
        case("8-blocked-" + source, trial, CLOSED,
             closures=trial.fact(script, blocked["txid"] if source == "atomic" else txid))
        recovery = "R2" if source == "atomic" else "R"
        b = f.record(f.first, "R", control="B", controller_epoch=2, recovery=recovery)
        step = f.put(b, script=script if source == "atomic" else None)
        if source == "atomic":
            txid = step["txid"]
        case("8-missing-" + source, f, MISSING)
        f.detached(b, "B")
        case("8-recover-" + source, f, closures=f.fact(script, txid), prior=prior,
             state={**handover, "active_ctrl_id": b, "recovery_policy_sha256": f.pid(recovery)})
        case("8-old-evidence-" + source, f, INVALID, role="grant", envelope=f.role("grant"), closures=f.fact(script, txid))
    f = Scenario(alg)
    f.put()
    f.put(f.record(f.first, "R", control="B"))
    case("8-no-epoch", f, INVALID)

    # Rows 9 and 10. Restart with the same fenced witness and withhold data on the second read.
    f = Scenario(alg)
    f.put()
    f.put(h("missing"))
    case("9-controller", f, MISSING)
    f = Scenario(alg)
    f.put()
    f.proofs["role_policy_maps"].clear()
    case("9-roles", f, MISSING)
    f.proofs["role_policy_maps"][digest(f.roles)] = {}
    case("9-map-substitution", f, INVALID)
    f = Scenario(alg)
    f.put()
    script = f.brk()
    txid = f.put(script=script)["txid"]
    facts = f.fact(script, txid)
    prior = case("9-store-break", f, CLOSED, require_role="release", closures=facts)
    f.proofs["credential_breaks"].clear()
    case("9-no-break", f, MISSING, require_role="release")
    case("9-retain-break", f, CLOSED, require_role="release", prior=prior, closures=facts)
    case("9-retain-other", f, MISSING, require_role="grant", prior=prior, closures=facts)
    f = Scenario(alg)
    f.put()
    f.put(f.record(f.first, terminated=True))
    case("10-hot", f, BAD_SIG)
    f = Scenario(alg)
    f.put()
    f.put(f.record(f.first, "R", terminated=True, controller_epoch=2))
    case("10-epoch", f, INVALID)
    f = Scenario(alg)
    f.put()
    t = f.record(f.first, "R", terminated=True)
    txid = f.put(t)["txid"]
    ended = {f"controller_ended:{f.actor}": {"actor_id": f.actor, "ctrl_id": t, "effective_height": 102, "txid": txid}}
    prior = case("10-retire", f, ENDED, closures=ended)
    case("10-historical", f, eval_height=101, closures=ended, prior=prior)
    case("10-at", f, ENDED, eval_height=102, closures=ended, prior=prior)
    case("10-before", f, at_height=101)
    f.put(f.first)
    case("10-terminal", f, ENDED, closures=ended)
    del f.proofs["controller_records"][t]
    case("9-retain-ended", f, ENDED, closures=ended, prior=prior)
    case("9-retirement-proof", f, MISSING)

    # Even an unused misindexed record invalidates this map. Arrays and duplicate txids are structural errors.
    f = Scenario(alg)
    f.put()
    f.proofs["controller_records"][h("foreign-key")] = f.proofs["controller_records"][f.first]
    case("key-mismatch", f, INVALID)
    del f.proofs["controller_records"][h("foreign-key")]
    f.proofs["break_txids"] = [h("dup"), h("dup")]
    case("duplicate-txids", f, "WIRE_MEMBER")

    # Cross-boundary controls are all public API calls on declarative snapshots.
    f = Scenario(alg)
    f.put()
    for role in ("grant", "release", "notary"):
        env = f.role(role)
        case("authorize-" + role, f, role=role, envelope=env)
        case("raw-" + role, f, role=role, envelope=env, raw=True)
        case("bad-" + role, f, BAD_SIG, role=role, envelope=corrupt(env))
    case("disable-resolve", f, UNSUPPORTED, disabled=True)
    case("disable-role", f, UNSUPPORTED, disabled=True, role="grant", envelope=f.role("grant"))
    case("wrong-role", f, "WIRE_TYPE", role="grant", envelope=f.role("release"))
    case("wrong-actor", f, INVALID, expected_actor_id=h("stranger"))
    case("wrong-epoch", f, INVALID, expected_controller_epoch=2)
    case("wrong-network", f, "CHAIN_MISMATCH", pinned_network="namecoin:main")
    case("wrong-genesis", f, "CHAIN_MISMATCH", pinned_genesis=h("other"))
    case("foreign-envelope", f, "CHAIN_MISMATCH", role="grant", envelope=f.role("grant", network="namecoin:main"))
    case("foreign-actor", f, INVALID, role="grant", envelope=f.role("grant", actor_id=h("other")))
    case("foreign-policy", f, BAD_SIG, role="grant", envelope=f.role("grant", signer="B"))
    case("pq-cutoff", f, "CRYPTO_POLICY_DENIED", policy_cfg={"algorithm_cutoff_heights": {alg: 100}, "observed_height": 100})
    case("no-journal", f, stateless=True)
    f.put(f.record(f.first, "grant", control="B"))
    case("forged-controller", f, BAD_SIG)
    for label, bad_val in (("legacy", legacy), ("flat", name_value(f.first)["link"]), ("empty", {})):
        f = Scenario(alg)
        f.put()
        f.put(value=bad_val)
        case("downgrade-" + label, f, BAD_VALUE)
    for action in (12, 13, 14, 15, 16, 18, 19):
        f = Scenario(alg)
        f.put()
        args = {12: {"reg_txid_hex": h("reg"), "reg_vout": 0},
                19: {"b2_reg_txid_hex": h("reg"), "b2_reg_vout": 0, "delay_blocks": 6}}.get(action, {})
        f.put(script=sl.encode_opreturn(action, h("civil"), **args).hex())
        case(f"civil-{action:02x}", f, UNSUPPORTED)
    for action in (0x15, 0x1f):
        f = Scenario(alg)
        f.put()
        f.put(script=f"6a05534c4e4b{action:02x}0101")
        case(f"critical-{action:02x}", f, MISSING)
        case(f"critical-before-{action:02x}", f, at_height=101)
        case(f"critical-eval-{action:02x}", f, eval_height=101)
    f = Scenario(alg, actor_id=h("alien"))
    f.put()
    case("invalid-genesis", f, INVALID)


def build_controls(c: Corpus) -> None:
    """Non-cryptographic ABI and ledger boundaries use one compact ML fixture."""
    alg = wire.MANDATORY[0]

    def add(label: str, data: J, code: str = "", **kwargs: Any) -> J:
        return c.add("C-view-" + label, data, code, **kwargs)

    f = Scenario(alg)
    f.put()
    add("max-steps", f.inputs(max_history_steps=1))
    add("after-tip", f.inputs(at_height=101), BAD_HISTORY)
    add("eval-after-horizon", f.inputs(eval_height=101), BAD_HISTORY)
    add("eval-before-genesis", f.inputs(eval_height=99), BAD_HISTORY)
    add("invalid-height", f.inputs(at_height=-1), BAD_HISTORY)
    # An integral float is not a protocol integer. The public API must reject it too.
    add("numeric-type", f.inputs(eval_height=100.0), BAD_HISTORY)
    add("bool-height", f.inputs(eval_height=True), BAD_HISTORY)
    add("invalid-epoch", f.inputs(expected_controller_epoch=True), INVALID)
    add("missing-role", f.inputs(require_role="absent"), BAD_SIG)
    add("fenced", f.inputs(fenced=True), "JOURNAL_FENCED")
    add("wrong-family", f.inputs(envelope=f.role("grant"), role="control"), "WIRE_TYPE")
    unqualified = f.inputs(pinned_network="regtest")
    unqualified["chain"]["network"] = "regtest"
    add("bare", unqualified, "CHAIN_MISMATCH")
    missing = f.inputs()
    missing["chain"]["names"].clear()
    add("missing-name", missing, "NAME_NOT_FOUND")
    bad = f.inputs()
    del bad["chain"]["names"][NAME]["registration"]
    add("malformed-view", bad, BAD_HISTORY)
    bad = f.inputs()
    bad["chain"]["unknown"] = True
    add("unexpected-view-field", bad, BAD_HISTORY)
    capped = f.inputs()
    capped["chain"]["names"][NAME].update(history_truncated=True, first_error_height=100)
    add("truncated", capped, BAD_HISTORY)
    mismatched = f.inputs()
    mismatched["chain"]["names"][NAME]["registration"]["vout"] = 1
    add("registration", mismatched, BAD_HISTORY)
    orphan = f.inputs()
    orphan["chain"]["names"][NAME]["updates"][0]["block_hash"] = h("orphan")
    add("orphan", orphan, BAD_HISTORY)
    bad = f.inputs()
    bad["chain"]["names"][NAME]["updates"][0]["version"] = 1
    add("wrong-version", bad, "CHAIN_SCRIPT_UNSUPPORTED")
    duplicate = f.inputs()
    duplicate["proof_bundle"]["controller_records"] = list(f.proofs["controller_records"].values())
    add("records-array", duplicate, "WIRE_MEMBER")
    bad = f.inputs()
    bad["proof_bundle"]["unregistered"] = {}
    add("unknown-member", bad, "WIRE_MEMBER")
    f.put(height=100)
    add("same-block-renewal", f.inputs())
    add("over-cap", f.inputs(max_history_steps=1), BAD_HISTORY)
    f = Scenario(alg)
    f.put()
    f.put(height=130)
    add("gap", f.inputs(), BAD_HISTORY)
    f = Scenario(alg)
    f.put()
    u = f.put(script=frame(h("unknown"), 101))
    u["opreturns"][0]["value_sat"] = 1
    add("nonzero-return", f.inputs(), BAD_FRAME)
    f = Scenario(alg)
    f.put(value={}, script="6a05534c4e4b150101")
    f.put()
    add("critical-prefix", f.inputs(), MISSING)
    f = Scenario(alg)
    f.put()
    f.proofs["break_txids"] = [f.updates[0]["txid"]]
    add("not-standalone", f.inputs(), BAD_FRAME)
    f = Scenario(alg)
    f.put()
    f.standalone(sl.encode_opreturn(1, h("other")).hex())
    add("wrong-standalone", f.inputs(), BAD_FRAME)
    f = Scenario(alg)
    f.put()
    f.standalone(frame(h("old"), 100, 1))
    add("legacy-standalone", f.inputs(), BAD_FRAME)
    f = Scenario(alg)
    f.put()
    script = f.brk()
    txid = f.put(script=script)["txid"]
    f.standalone(frame(script[18:82], 101))
    add("conflicting-cutoffs", f.inputs(), BAD_FRAME, closures=f.fact(script, txid))
    f = Scenario(alg)
    f.put()
    f.standalone(f.brk(cutoff=99), 99)
    add("pre-activation", f.inputs(), BAD_FRAME)
    f = Scenario(alg)
    birth_break = f.brk(cutoff=100)
    birth_tx = f.put(script=birth_break)["txid"]
    add("activation-break", f.inputs(require_role="release"), CLOSED, closures=f.fact(birth_break, birth_tx))
    for label, edits in (("epoch", {"controller_epoch": 2}), ("predecessor", {"prev_ctrl_id": h("prior")}),
                         ("terminal", {"terminated": True}), ("shared-cold", {"recovery_policy_sha256": f.pid("A")})):
        g = Scenario(alg, **edits)
        g.put()
        add("genesis-" + label, g.inputs(), INVALID)
    f = Scenario(alg)
    f.put()
    f.proofs["controller_records"][f.first] = f.sign("B", f.proofs["controller_records"][f.first]["payload"])
    add("genesis-signer", f.inputs(), BAD_SIG)
    f = Scenario(alg)
    f.put(m=f.manifest())
    add("manifest-accepted", f.inputs(role="manifest", envelope=f.role("manifest")))
    add("manifest-raw", f.inputs(role="manifest", raw=True, envelope=f.role("manifest")))
    add("manifest-not-anchored", f.inputs(role="manifest", envelope=f.role("manifest", seq=2)), "MANIFEST_MISMATCH")
    t = f.record(f.first, "R", terminated=True)
    tx = f.put(t)
    ended = {f"controller_ended:{f.actor}": {"actor_id": f.actor, "ctrl_id": t, "txid": tx["txid"], "effective_height": 102}}
    prior = add("retire", f.inputs(), ENDED, closures=ended)
    f.proofs["controller_records"].clear()
    add("withhold-all", f.inputs(expected_actor_id=f.actor), ENDED, prior=prior, closures=ended)
    add("prior-to-retirement", f.inputs(expected_actor_id=f.actor, eval_height=101), MISSING, prior=prior, closures=ended)

    # Draft 2020-12 accepts integral floats as integers. Restricted JCS
    # rejects their spelling before computing controller or manifest hashes.
    f = Scenario(alg)
    pin = f.manifest()
    f.put(m=pin)
    for table, address, field in (("controller_records", f.first, "controller_epoch"),
                                   ("manifests", pin["h"], "seq")):
        add("fractional-token-" + field, f.inputs(fractional_token=[table, address, field]), "WIRE_NUMBER")

    # A valid spend alone cannot repair a conflicting observer summary.
    f = Scenario(alg)
    f.put()
    summary = f.inputs()
    summary["chain"]["names"][NAME]["updates"][0]["prev_input"]["sighash_bytes"] = [2]
    add("first-contradictory-summary", summary, BAD_WRITER)

    # A name commitment and its standalone duplicate at equal height use name provenance.
    f = Scenario(alg)
    f.put()
    script = f.brk()
    name_tx = f.put(script=script)["txid"]
    f.standalone(script, height=102)
    add("same-height-provenance", f.inputs(require_role="release"), CLOSED, closures=f.fact(script, name_tx))

    # The qualified main chain and the exact D boundary use the same API as regtest.
    main = Scenario(alg, network="namecoin:main", genesis=wire.GENESIS)
    main.put(height=750000)
    add("main-live", main.inputs(tip=785999))
    add("main-expired", main.inputs(tip=786000), "NAME_EXPIRED")
    f = Scenario(alg)
    f.put()
    update = f.put()
    view = f.inputs()
    tx = view["chain"]["txs"][update["txid"]]
    tx["inputs"][0]["witness"][0] = tx["inputs"][0]["witness"][0][:-2] + "81"
    add("contradictory-witness", view, BAD_WRITER)
    view = f.inputs()
    tx = view["chain"]["txs"][update["txid"]]
    # This contradictory RPC input has no reciprocal spend annotation. The
    # physical gate still enforces reciprocity on all supplied annotations.
    parent = view["chain"]["txs"][tx["inputs"][0]["prev_txid"]]
    del parent["outputs"]["0"]["spent_by_txid"]
    tx["inputs"][0]["prev_vout"] = 1
    add("contradictory-input", view, BAD_HISTORY)
    view = f.inputs()
    tx = view["chain"]["txs"][update["txid"]]
    tx["outputs"]["0"]["script_pubkey_hex"] = f.updates[0]["output_script_hex"]
    add("contradictory-output", view, BAD_HISTORY)
    view = f.inputs()
    tx = view["chain"]["txs"][update["txid"]]
    tx["block_hash"] = h("foreign-block")
    add("contradictory-block", view, BAD_HISTORY)
    # A still-unspent fresh v0 destination need not reveal its pubkey until spent.
    view = f.inputs()
    view["chain"]["names"][NAME]["updates"][-1]["owner_policy"] = {
        "kind": "unknown_unspent_spk", "spk_hex": sl.compile_script_policy(update["owner_policy"])[0].hex()}
    add("opaque-destination", view)

    # A previously confirmed closure still binds a signed envelope when even the genesis is withheld.
    f = Scenario(alg)
    f.put()
    script = f.brk()
    tid = f.put(height=110, script=script)["txid"]
    fact = f.fact(script, tid)
    prior = add("signed-closed", f.inputs(role="release", envelope=f.role("release")), CLOSED, closures=fact)
    f.proofs["controller_records"].clear()
    add("signed-withheld", f.inputs(role="release", envelope=f.role("release")), CLOSED, closures=fact, prior=prior)
    add("signed-withheld-grant", f.inputs(role="grant", envelope=f.role("grant")), MISSING, closures=fact, prior=prior)
    add("signed-withheld-prior", f.inputs(at_height=109, role="release", envelope=f.role("release")),
        MISSING, closures=fact, prior=prior)

    # A durable future confirmation cannot justify an earlier recovery even if the cutoff predates it.
    f = Scenario(alg)
    f.put()
    script = f.brk("control", 102, signer="R")
    tid = f.standalone(script, height=106)
    fact = f.fact(script, tid)
    prior = add("control-later", f.inputs(), CLOSED, closures=fact)
    nxt = f.record(f.first, "R", control="B", controller_epoch=2)
    f.detached(nxt, "B")
    f.put(nxt, height=104)
    add("future-recovery", f.inputs(), INVALID, prior=prior, closures=fact)

    # Once control closes, the same policy cannot authorize a later break against another role.
    f = Scenario(alg)
    f.put()
    script = f.brk("control", 102, signer="R")
    txid = f.put(script=script)["txid"]
    fact = f.fact(script, txid)
    f.put(script=f.brk("release", 103))
    add("closed-break-signer", f.inputs(), CLOSED, closures=fact)
    # A later bad name value cannot reopen or supersede a verified retirement.
    f = Scenario(alg)
    f.put()
    t = f.record(f.first, "R", terminated=True)
    tx = f.put(t)
    ended = {f"controller_ended:{f.actor}": {"actor_id": f.actor, "ctrl_id": t, "txid": tx["txid"], "effective_height": 102}}
    f.put(value={})
    add("after-terminal-downgrade", f.inputs(), ENDED, closures=ended)
    add("before-terminal-downgrade", f.inputs(eval_height=101), closures=ended)


    # A short locator is still valid hex. The wrong length alone must fail.
    c.add("A-pointer-length", {"encode": {"action": 1, "commitment_hex": h("locator"),
                                         "loc_type": 1, "pointer_hex": "00"}}, BAD_FRAME)
    c.add("A-pointer-control", {"encode": {"action": 1, "commitment_hex": h("locator"),
                                          "loc_type": 1, "pointer_hex": h("pointer")}},
          state={"script_hex": "6a05534c4e4b014201" + h("locator") + "01" + h("pointer")})



def build_suite() -> J:
    c = Corpus()
    build_boundaries(c)
    for alg in wire.MANDATORY:
        build_lifecycle(c, alg)
    build_controls(c)
    return c.data


def unpack(case: J, suite: J) -> J:
    """Expand content references only in the five named maps and the optional role envelope."""
    inp = copy.deepcopy(case["inputs"])
    objects = suite["objects"]
    bundle = inp.get("proof_bundle", {})
    for kind in MAPS:
        if isinstance(bundle.get(kind), dict):
            bundle[kind] = {k: objects[addr] for k, addr in bundle[kind].items()}
    if "fractional_token" in inp:
        table, address, field = inp["fractional_token"]
        record = bundle[table][address] = copy.deepcopy(bundle[table][address])
        record["payload"][field] = float(record["payload"][field])
    if "envelope" in inp:
        inp["envelope"] = objects[inp["envelope"]]
    if inp.get("reverse"):
        for kind in MAPS:
            bundle[kind] = dict(reversed(list(bundle[kind].items())))
        for ctrl, pair in bundle["detached_proofs"].items():
            bundle["detached_proofs"][ctrl] = dict(reversed(list(pair.items())))
        if "break_txids" in bundle:
            bundle["break_txids"].reverse()
    return inp


def observe(inp: J, witness: J, shared: Any = None) -> tuple[str, J, J]:
    """Compute all observations without reading expected fields or generating signatures."""
    if "chain" not in inp:
        try:
            if "legacy_schema" in inp:
                return sv.validate_against_schema("schemas/name-value.schema.json", inp["legacy_schema"]) or "", {}, {}
            if "decode" in inp:
                script = bytes.fromhex(inp["decode"])
                return "", sl.decode_opreturn(script, allow_v2=inp["allow_v2"]), {}
            if "encode" in inp:
                return "", {"script_hex": sl.encode_opreturn(**inp["encode"]).hex()}, {}
            return "", {"actor_id": sl.derive_actor_id_v2(inp["genesis_preimage"])}, {}
        except ValueError as exc:
            return str(exc), {}, {}
    network, genesis = inp["pinned_network"], inp["pinned_genesis"]
    profiles = {"seallink_v1"} if inp.get("disabled") else {"seallink_v2"}
    verifier = sv.Tier1Verifier(pinned_network=network, pinned_genesis=genesis, enabled_profiles=frozenset(profiles),
                                max_history_steps=inp.get("max_history_steps"))
    chain = sv.ChainView(inp["chain"])
    bundle = inp["proof_bundle"]
    j = shared
    if not inp.get("stateless") and j is None:
        j = sv.FencedJournal(h("controller-journal"), chain_scope=(network, genesis), external_witness=witness)
    if inp.get("fenced"):
        witness["active_write_token"] = 2
    before = copy.deepcopy(witness)
    legacy = copy.deepcopy(j.entries) if j else []
    opts = {k: inp[k] for k in ("at_height", "eval_height", "expected_actor_id", "expected_controller_epoch",
                                 "require_role", "require_manifest", "policy_cfg") if k in inp}
    if "envelope" in inp:
        raw = wire.fixture_json_bytes(inp["envelope"]) if inp.get("raw") else inp["envelope"]
        res = verifier.verify_v2_role_authority(raw, inp["name"], chain, bundle, role=inp["role"], journal=j, **opts)
        code, state = res.refusal_code, res.details
        assert res.verdict == ("REFUSE" if code else "ADMIT")
    else:
        state, code = verifier.resolve_controller_v2(inp["name"], chain, bundle, journal=j, **opts)
        assert (state is None) == (code is not None)
    if j:
        assert j.entries == legacy and j.pos == 0, "a controller operation wrote a v1 entry"
        if code in (MISSING, UNSUPPORTED) or inp.get("disabled"):
            assert witness == before, "a disabled or unavailable walk mutated the fenced witness"
    assert chain.raw == inp["chain"], "controller walk changed its input view"
    return code or "", state or {}, copy.deepcopy(j.closures) if j else {}


def execute_case(case: J, suite: J) -> tuple[str, str]:
    """Prior reads must independently match. The second call starts a fresh journal on the same witness."""
    witness: J = {}
    shared = None
    if case["inputs"].get("reuse_journal"):
        shared = sv.FencedJournal(h("controller-journal"), chain_scope=(NETWORK, GENESIS), external_witness=witness)
    reads = [case]
    while "prior" in reads[-1]:
        reads.append(reads[-1]["prior"])
    for item in reversed(reads):
        inp = unpack(item, suite)
        if "measured_bytes" in inp:
            raw = inp["chain"]["names"][inp["name"]]["updates"][0]["output_script_hex"]
            assert len(sl.parse_name_output_raw(bytes.fromhex(raw))["value_bytes"]) == inp["measured_bytes"]
        code, state, closures = observe(inp, witness, shared)
        result = ("REFUSE" if code else "PASS", code)
        if item is not case:
            assert result == (item["expected_verdict"], item["expected_refusal"]), (item["expected_refusal"], result)
        assert closures == item["expected_closures"], (closures, item["expected_closures"])
        for field, expected in item["expected_state"].items():
            assert field in state and state[field] == expected, (field, state.get(field), expected)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate from public seeds before replay")
    args = parser.parse_args()
    path = ROOT / "vectors" / SUITE_NAME
    if args.write:
        path.write_text(json.dumps(build_suite(), indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    suite = json.loads(path.read_text())
    failures = []
    for case in suite["cases"]:
        wanted = case["expected_verdict"], case["expected_refusal"]
        try:
            got = execute_case(case, suite)
            if got != wanted:
                failures.append((case["id"], got, wanted))
        except AssertionError as exc:
            failures.append((case["id"], str(exc)[:500]))
    for failure in failures:
        print(failure)
    print(f"controller-continuity-v2: {len(suite['cases'])} cases, {len(failures)} failures")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
