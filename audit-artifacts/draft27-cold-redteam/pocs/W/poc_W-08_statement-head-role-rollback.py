#!/usr/bin/env python3
"""W-08 — statement-head anti-rollback: an unseen, older owner (`role`) statement rolls back a newer `device`
statement, and bare `host[:22]` endpoint spellings get their own watermark.

Class I (spec permits + reference admits), LOW.

Spec: SPEC-03:102 — role statements only need `seq >= prev_role_seq` ("and at equal seq, statement_id MUST equal the
latest committed head so old role statements cannot roll back a newer device statement"); device statements need
`seq >= max(prev_device_seq, prev_role_seq)`. SPEC-03:93 seq is "a positive monotonic statement sequence number scoped
per (issuer.name, issuer.registration, statement_kind, subject_scope_key)". SPEC-03:95 canonicalize_endpoint strips
scheme default ports only for `<scheme>://` forms. SPEC-03:111: device L>=1 may sign transport-binding on its own host.
Code: tools/seallink_verifier.py:18910-18934 (role branch only compares against prev_role), :505-532 (bare
host:port keeps ':22', bare host has no port; ssh:// form strips :22).

Scenario on a LOCAL verifier V (own host): owner role key signs R6 (host key k6) and later R8 (k8); the owner's L1
device rotates the SSH host key with D10 (k10, seq 10 > 8). V has seen R6 and D10 only. An attacker who captured R8
(still inside its [not_before, not_after) window) replays it: V ADMITS it, the latest committed head becomes R8 (k8),
and the genuine newer D10 is from then on refused MANIFEST_ROLLBACK.
Negative controls: R5 (seq < prev_role) and D9 (seq < device head) are refused; D10 re-presented BEFORE the replay is
idempotently admitted; the scheme form `ssh://host:22` is unified with `ssh://host`.
Every verdict is obtained twice: sequentially on one FencedJournal, and via the shared harness (H.run) with the
journal seeded from that same history.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402
import build_draft14_suite as b14  # noqa: E402  (read-only: deterministic device-key derivation)

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = H.Result("W-08")
BASE = H.case("d14-b06-statement-profile-l1-exact-ceiling-admit")   # id/alice + L1 device proof on own host
INP0 = BASE["inputs"]
ROLE_SK = rm._kp("alice-grant")["sk"]           # id/alice link.grant
DEV_SK = b14._kp("s2-dev-l1")["sk"]             # id/alice sets.devices L1 entry (ceiling 1)
JID = rm._h32("w08-journal")
EP = "ssh://prod.example.org"


def hostkey(tag: str) -> str:
    return sl.ed25519_pubkey(sl.deterministic_ed25519_seed("w08-" + tag))


def stmt(seq: int, sk: bytes, endpoint: str, ktag: str) -> dict:
    p = {k: copy.deepcopy(v) for k, v in INP0["statement"]["payload"].items() if k != "body_sha256"}
    p.update({"statement_kind": "transport-binding", "seq": seq,
              "subject": {"endpoint": endpoint, "key_alg": "ed25519", "key_hex": hostkey(ktag), "transport": "ssh"}})
    return sl.sign_envelope(p, [sk])


R6, R8, D10 = stmt(6, ROLE_SK, EP, "k6"), stmt(8, ROLE_SK, EP, "k8"), stmt(10, DEV_SK, EP, "k10")
R5, D9 = stmt(5, ROLE_SK, EP, "k5"), stmt(9, DEV_SK, EP, "k9")
DEV_KW = {k: INP0[k] for k in ("device_proof", "owner_manifest", "trust_root_pin")}

v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
J = sv.FencedJournal(JID, chain_scope=("main", rm.GENESIS_MAIN))
CH = sv.ChainView(INP0["chain"])


def harness(st: dict, device: bool) -> tuple:
    inp = {"chain": copy.deepcopy(INP0["chain"]), "statement": st,
           "journal": {"journal_id": JID, "chain_scope": ["main", rm.GENESIS_MAIN], "initial_entries": copy.deepcopy(J.entries)}}
    if device:
        inp.update(copy.deepcopy(DEV_KW))
    return H.run({"runner": "statement", "inputs": inp})


def step(label: str, st: dict, device: bool, want: tuple, *, commit: bool = True) -> None:
    R.check(f"[harness] {label}", harness(st, device), want)
    if commit:
        r = v.verify_statement(st, CH, journal=J, **(DEV_KW if device else {}))
        R.check(f"[journal] {label}", (r.verdict, r.refusal_code), want)


def latest() -> tuple:
    (_k, h), = J.statement_head_latest.items()
    return h["seq"], h["signer_class"]


step("R6 owner binds k6 (seq 6)", R6, False, ("ADMIT", None))
step("D10 device rotates host key to k10 (seq 10)", D10, True, ("ADMIT", None))
R.check("latest committed head after D10", latest(), (10, "device"))
step("NEG R5 stale role below prev_role", R5, False, ("REFUSE", "MANIFEST_ROLLBACK"), commit=False)
step("NEG D9 stale device below device head", D9, True, ("REFUSE", "MANIFEST_ROLLBACK"), commit=False)
step("CTRL D10 re-presented before attack (idempotent)", D10, True, ("ADMIT", None), commit=False)
step("EXPLOIT replay unseen stale R8 (k8, seq 8 < 10)", R8, False, ("ADMIT", None))
R.check("latest committed head rolled back to R8", latest(), (8, "role"))
step("EXPLOIT newer genuine D10 now refused", D10, True, ("REFUSE", "MANIFEST_ROLLBACK"), commit=False)

# Scope split: same SSH server (default port 22), three canonical scope keys
step("CTRL ssh://prod.example.org:22 unified with ssh://prod.example.org (stale seq 3)", stmt(3, ROLE_SK, "ssh://prod.example.org:22", "k3"), False,
     ("REFUSE", "MANIFEST_ROLLBACK"), commit=False)
step("SPLIT bare prod.example.org:22 (stale seq 3) has its own fresh watermark", stmt(3, ROLE_SK, "prod.example.org:22", "k3"), False, ("ADMIT", None), commit=False)
step("SPLIT bare prod.example.org (stale seq 3) has its own fresh watermark", stmt(3, ROLE_SK, "prod.example.org", "k3"), False, ("ADMIT", None), commit=False)
keys = {sv._statement_subject_scope_key(stmt(1, ROLE_SK, e, "x")["payload"]) for e in (EP, "prod.example.org:22", "prod.example.org")}
R.check("three spellings of one SSH endpoint -> distinct subject_scope_keys", len(keys), 3)

R.finish("CLASS I LOW CONFIRMED")
