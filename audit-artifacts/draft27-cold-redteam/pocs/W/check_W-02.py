#!/usr/bin/env python3
"""W-02 — blind-signing wrappers (stock `ssh-keygen -Y sign` over a raw digest; unconstrained ssh-agent).

Expected classification: Class III for the verifier (cryptographically valid signatures MUST be admitted; nothing on
the wire distinguishes a blind signature) + a spec-consistency defect: SPEC-01:64 advertises "Directly compatible with
stock OpenSSH `ssh-keygen -Y sign -n seallink-v1` over the raw 32-byte digest" and registry/key-roles.json recommends
"OpenSSH ssh-agent" custody for auth/device keys, while SPEC-01:262 (§8) says signing services MUST "compute the tagged
digest internally — never sign an opaque caller-supplied 32-byte digest". Neither stock tool can honour §8.

This script demonstrates the mechanics with REAL OpenSSH tooling (keys live in a throw-away temp dir):
  (b) a relying party hands the user a 32-byte file = digest of a `seallink-auth-challenge/1` minted for ANOTHER
      service; `ssh-keygen -Y sign -n seallink-v1` signs it without showing anything SealLink-specific;
  (a) the same signature is produced through ssh-agent with no user interaction (what a forwarded-agent holder can do);
and the unmodified reference admits the resulting envelope (auth_challenge runner). Control: a tampered byte refuses.
"""
from __future__ import annotations

import base64
import copy
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("W-02")
KEYGEN, AGENT, ADD = shutil.which("ssh-keygen"), shutil.which("ssh-agent"), shutil.which("ssh-add")
if not (KEYGEN and AGENT and ADD):
    R.check("OpenSSH tooling available", False, True)
    R.finish("CLASS III (design boundary) CONFIRMED")

BASE = H.case("d7-bnd-auth-challenge-now-eq-iat-admit")      # nameless provisional bip340 challenge, core module
R.check("base published vector admits", H.run(BASE), ("ADMIT", None))


def _str(b: bytes, o: int) -> tuple[bytes, int]:
    n = struct.unpack(">I", b[o:o + 4])[0]
    return b[o + 4:o + 4 + n], o + 4 + n


def parse_sshsig(armored: str) -> tuple[str, bytes, bytes]:
    blob = base64.b64decode("".join(l for l in armored.splitlines() if l and not l.startswith("-----")))
    assert blob[:6] == b"SSHSIG"
    o = 10
    pub, o = _str(blob, o)
    ns, o = _str(blob, o)
    _res, o = _str(blob, o)
    halg, o = _str(blob, o)
    sigw, o = _str(blob, o)
    ktype, p2 = _str(pub, 0)
    pk, _ = _str(pub, p2)
    stype, q = _str(sigw, 0)
    sig, _ = _str(sigw, q)
    assert ktype == stype == b"ssh-ed25519"
    return pk.hex(), sig, ns + b"|" + halg


with tempfile.TemporaryDirectory(prefix="w02-") as td:
    key = os.path.join(td, "id_ed25519")
    subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "w02-victim", "-f", key], check=True)
    with open(key + ".pub") as f:
        pub_blob = base64.b64decode(f.read().split()[1])
    _kt, o = _str(pub_blob, 0)
    pk_bytes, _ = _str(pub_blob, o)
    pk_hex = pk_bytes.hex()

    # Relying party "evil" builds a genuine-looking challenge for a DIFFERENT service and hands over its digest.
    c = copy.deepcopy(BASE)
    p = copy.deepcopy(c["inputs"]["challenge"]["payload"])
    p.update({"auth_alg": "ssh-ed25519", "auth_pubkey": pk_hex})
    digest = sl.signing_digest(p)
    blob = os.path.join(td, "login.bin")
    with open(blob, "wb") as f:
        f.write(digest)

    def envelope(sig: bytes) -> dict:
        return {"payload": p, "signatures": {"policy": {"alg": "ssh-ed25519", "m": 1, "pks": [pk_hex]}, "sigs": [{"pk": pk_hex, "sig": sig.hex()}]}}

    # (b) stock ssh-keygen over the raw file
    subprocess.run([KEYGEN, "-q", "-Y", "sign", "-n", "seallink-v1", "-f", key, blob], check=True, capture_output=True)
    with open(blob + ".sig") as f:
        pk_s, sig_b, meta = parse_sshsig(f.read())
    R.check("ssh-keygen SSHSIG namespace|hash", meta, b"seallink-v1|sha512")
    c["inputs"]["challenge"] = envelope(sig_b)
    R.check(f"(b) stock ssh-keygen blind signature admitted for service_id={p['service_id']!r}", H.run(c), ("ADMIT", None))
    bad = copy.deepcopy(c)
    bad["inputs"]["challenge"]["signatures"]["sigs"][0]["sig"] = (sig_b[:-1] + bytes([sig_b[-1] ^ 1])).hex()
    R.check("CTRL tampered signature refused", H.run(bad), ("REFUSE", "WIRE_SIGNATURE"))

    # (a) same digest signed through ssh-agent, no prompt (key added without -c confirmation)
    out = subprocess.run([AGENT, "-s", "-a", os.path.join(td, "agent.sock")], check=True, capture_output=True, text=True).stdout
    env = dict(os.environ)
    pid = None
    for part in out.replace(";", "\n").splitlines():
        part = part.strip()
        if part.startswith("SSH_AUTH_SOCK="):
            env["SSH_AUTH_SOCK"] = part.split("=", 1)[1]
        elif part.startswith("SSH_AGENT_PID="):
            pid = int(part.split("=", 1)[1])
    try:
        subprocess.run([ADD, "-q", key], check=True, env=env, capture_output=True)
        os.remove(blob + ".sig")
        subprocess.run([KEYGEN, "-q", "-Y", "sign", "-n", "seallink-v1", "-f", key + ".pub", blob], check=True, env=env, capture_output=True)
        with open(blob + ".sig") as f:
            _pk2, sig_a, _ = parse_sshsig(f.read())
        c2 = copy.deepcopy(c)
        c2["inputs"]["challenge"] = envelope(sig_a)
        R.check("(a) ssh-agent (unconstrained) signature admitted, zero user interaction", H.run(c2), ("ADMIT", None))
    finally:
        if pid:
            os.kill(pid, signal.SIGTERM)

R.note("Verifier behaviour is correct (valid signature); the gap is signer-side and contradicts SPEC-01 §8.")
R.finish("CLASS III (design boundary) CONFIRMED")
