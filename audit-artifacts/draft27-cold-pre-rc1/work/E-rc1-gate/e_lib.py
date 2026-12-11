"""Independent helper library for the slice-E rc1/final promotion dry-run (draft.27 cold audit).

Written from CONFORMANCE.md §4 / §4.1 and PROTOCOL.sshsig only -- it deliberately does NOT import
tools/verify_rc1_gate.py, so every digest / payload / signature it produces is an independent
cross-check of the gate's own implementation.

Contents:
  * pure-Python Ed25519 (RFC 8032) and NIST P-256 ECDSA signing (only used to forge *valid*
    sk-ssh-ed25519 / sk-ecdsa alias signatures and torsion-shifted keys for negative scenarios);
  * SSH wire helpers, OpenSSH private-key parser, PROTOCOL.sshsig builder + armor;
  * §4.1 tree-digest framing + release-label normalization (independent re-implementation);
  * §4.1 canonical attestation payload (RFC 8785 JCS for the flat 11-field object).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import struct
import subprocess
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------------------------
# Pinned corpora (copied from CONFORMANCE.md §4.1 items 1 and 2; cross-checked at runtime by
# contract_lists_from_conformance()).
# --------------------------------------------------------------------------------------------
NORMATIVE_41 = (
    "CONFORMANCE.md", "OPEN-QUESTIONS.md",
    "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
    "registry/actions.json", "registry/artifact-schemes.json", "registry/constraints.json",
    "registry/crypto-algorithms.json", "registry/key-roles.json", "registry/locator-schemes.json",
    "registry/object-types.json", "registry/opreturn-actions.json", "registry/refusal-codes.json",
    "registry/service-types.json",
    "schemas/card.schema.json", "schemas/common.schema.json", "schemas/contract.schema.json",
    "schemas/credential.schema.json", "schemas/grant.schema.json", "schemas/guardian.schema.json",
    "schemas/invocation.schema.json", "schemas/log.schema.json", "schemas/manifest.schema.json",
    "schemas/name-value.schema.json", "schemas/origin.schema.json", "schemas/profile-agent.schema.json",
    "schemas/profile-artifact.schema.json", "schemas/profile-mail.schema.json",
    "schemas/runner-contract.schema.json",
    "spec/SPEC-00-architecture.md", "spec/SPEC-01-wire-and-crypto.md", "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md", "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md", "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md",
    "vectors/RUNNERS.md",
)
VECTORS_11 = (
    "vectors/constraints-and-schemas.json", "vectors/ledger-scripts-and-opreturn.json",
    "vectors/refusal-coverage-matrix.json", "vectors/security-conformance-01-wire-identity-origin.json",
    "vectors/security-conformance-02-logs-contracts-spv.json",
    "vectors/security-conformance-03-grants-sessions-modules.json",
    "vectors/trace-01-mail-offline-revoke.json", "vectors/trace-02-guardian-succession-assent.json",
    "vectors/trace-03-delegation-pool-single-use.json", "vectors/trace-04-agent-guardian-intake.json",
    "vectors/wire-jcs-and-hashes.json",
)
MATURITY_11 = (
    "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
    "spec/SPEC-00-architecture.md", "spec/SPEC-01-wire-and-crypto.md", "spec/SPEC-02-ledger-and-names.md",
    "spec/SPEC-03-identity-and-custody.md", "spec/SPEC-04-origin-and-guardianship.md",
    "spec/SPEC-05-contracts-and-credentials.md", "spec/SPEC-06-grants-and-delegation.md",
    "spec/SPEC-07-services-and-portability.md",
)
GUIDE01 = "guides/GUIDE-01-custody-and-signers.md"
NAMESPACE = "seallink-rc-attestation-v1"


def contract_lists_from_conformance(conformance_md: str) -> tuple[list[str], list[str]]:
    """Extract the 41-file and 11-file lists literally from CONFORMANCE.md §4.1 items 1/2."""
    m1 = re.search(r"1\. \*\*Exact Pinned 41-File Normative Corpus[^\n]*\n\s*(.+?)\n", conformance_md)
    m2 = re.search(r"2\. \*\*Exact Pinned 11-File Vector Corpus[^\n]*\n\s*(.+?)\n", conformance_md)
    l1 = re.findall(r"`([^`]+)`", m1.group(1)) if m1 else []
    l2 = re.findall(r"`([^`]+)`", m2.group(1)) if m2 else []
    return l1, l2


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------------------------
# §4.1 tree-digest framing and release-label normalization (independent implementation)
# --------------------------------------------------------------------------------------------
class NormError(Exception):
    pass


def tree_digest(pairs: list[tuple[str, bytes]]) -> str:
    stream = "".join(f"{rel}:{sha256_hex(data)}\n" for rel, data in sorted(pairs))
    return sha256_hex(stream.encode("utf-8"))


def normalize(rel: str, raw: bytes, tag: str, *, lenient: bool = False) -> bytes:
    """§4.1 item 4, implemented from the prose (exact single-occurrence replacement, count>=1 for
    conformance-schema $ref prefixes, JSON validity after substitution)."""
    bare = tag[1:]
    text = raw.decode("utf-8")

    def need(cond: bool, msg: str) -> None:
        if not cond and not lenient:
            raise NormError(f"{rel}: {msg}")

    if rel.endswith(".md"):
        old = f"- **Version:** `{bare}`"
        lines = text.split("\n")
        hits = [i for i, ln in enumerate(lines) if ln == old]
        need(len(hits) == 1, f"expected exactly 1 Version line, found {len(hits)}")
        for i in hits[:1]:
            lines[i] = "- **Version:** `<RELEASE_VERSION>`"
        if rel == "vectors/RUNNERS.md":
            suffix = f"(`{tag}`)"
            need(lines[0].endswith(suffix) and lines[0].count(suffix) == 1, "line-1 heading tag mismatch")
            if lines[0].endswith(suffix):
                lines[0] = lines[0][: -len(suffix)] + "(`<RELEASE_TAG>`)"
        return "\n".join(lines).encode("utf-8")
    if rel.startswith("registry/"):
        pat = re.compile(r'^(\s*"version"\s*:\s*")' + re.escape(bare) + r'("\s*,?\s*)$', re.M)
        hits = list(pat.finditer(text))
        need(len(hits) == 1, f"expected exactly 1 version line, found {len(hits)}")
        out = pat.sub(lambda m: m.group(1) + "<RELEASE_VERSION>" + m.group(2), text, count=1)
        try:
            need(json.loads(out).get("version") == "<RELEASE_VERSION>", "normalized registry JSON invalid")
        except ValueError:
            need(False, "normalized registry not JSON")
        return out.encode("utf-8")
    if rel.startswith("schemas/") or rel.startswith("conformance/schemas/"):
        old_id = f"https://seallink.org/releases/{tag}/{rel}"
        try:
            need(json.loads(text).get("$id") == old_id, "root $id mismatch")
        except ValueError:
            need(False, "schema not JSON")
        need(text.count(old_id) == 1, f"$id occurs {text.count(old_id)} times")
        out = text.replace(old_id, f"https://seallink.org/releases/<RELEASE_TAG>/{rel}", 1)
        if rel.startswith("conformance/schemas/"):
            pre = f'"https://seallink.org/releases/{tag}/schemas/'
            need(out.count(pre) >= 1, "conformance schema has 0 release $ref prefixes")
            out = out.replace(pre, '"https://seallink.org/releases/<RELEASE_TAG>/schemas/')
        try:
            json.loads(out)
        except ValueError:
            need(False, "normalized schema not JSON")
        return out.encode("utf-8")
    raise NormError(f"unexpected normative file class {rel}")


def compute_digests(root: Path, tag: str, *, lenient: bool = False) -> dict[str, Any]:
    raw_pairs, norm_pairs = [], []
    for rel in NORMATIVE_41:
        b = (root / rel).read_bytes()
        raw_pairs.append((rel, b))
        try:
            norm_pairs.append((rel, normalize(rel, b, tag, lenient=lenient)))
        except (NormError, UnicodeDecodeError):
            if not lenient:
                raise
            norm_pairs.append((rel, b))
    vec_pairs = [(rel, (root / rel).read_bytes()) for rel in VECTORS_11]
    obs = (root / "conformance/traces-regtest/observed-traces.json").read_bytes()
    return {
        "normative_tree_sha256": tree_digest(raw_pairs),
        "normative_content_sha256": tree_digest(norm_pairs),
        "vectors_tree_sha256": tree_digest(vec_pairs),
        "vector_suite_sha256": {rel.split("/", 1)[1]: sha256_hex(b) for rel, b in vec_pairs},
        "live_traces_sha256": sha256_hex(obs),
    }


# --------------------------------------------------------------------------------------------
# §4.1 canonical attestation payload (RFC 8785 JCS for a flat object of strings/ints)
# --------------------------------------------------------------------------------------------
def jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_flat(obj: dict[str, Any]) -> str:
    def k16(k: str) -> list[int]:
        return list(k.encode("utf-16-be"))
    parts = []
    for k in sorted(obj, key=k16):
        v = obj[k]
        if isinstance(v, bool) or v is None:
            raise TypeError("unsupported")
        vs = str(v) if isinstance(v, int) else jcs_string(v)
        parts.append(jcs_string(k) + ":" + vs)
    return "{" + ",".join(parts) + "}"


def payload_fields(tag: str, lang: str, d: dict[str, Any], *, repo_commit: str, toolchain: str,
                   total_cases: int, ndjson_sha: str) -> dict[str, Any]:
    return {
        "canonical_ndjson_sha256": ndjson_sha,
        "language": lang,
        "live_traces_sha256": d["live_traces_sha256"],
        "normative_content_sha256": d["normative_content_sha256"],
        "normative_tree_sha256": d["normative_tree_sha256"],
        "repo_commit": repo_commit,
        "status": "pass",
        "tag": tag,
        "toolchain": toolchain,
        "total_cases": total_cases,
        "vectors_tree_sha256": d["vectors_tree_sha256"],
    }


def canonical_payload(fields: dict[str, Any]) -> bytes:
    return (jcs_flat(fields) + "\n").encode("utf-8")


# --------------------------------------------------------------------------------------------
# SSH wire helpers
# --------------------------------------------------------------------------------------------
def sstr(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def mpint(x: int) -> bytes:
    if x == 0:
        return sstr(b"")
    b = x.to_bytes((x.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return sstr(b)


def read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, off)
    return buf[off + 4: off + 4 + n], off + 4 + n


def pub_line_blob(pub_line: str) -> tuple[str, bytes]:
    ktype, b64 = pub_line.split()[:2]
    return ktype, base64.b64decode(b64)


def parse_openssh_private(path: Path) -> dict[str, Any]:
    """Parse an unencrypted openssh-key-v1 private key (ed25519 or ecdsa)."""
    txt = path.read_text()
    body = "".join(ln for ln in txt.splitlines() if ln and not ln.startswith("-----"))
    raw = base64.b64decode(body)
    magic = b"openssh-key-v1\x00"
    assert raw.startswith(magic)
    off = len(magic)
    cipher, off = read_str(raw, off)
    kdf, off = read_str(raw, off)
    _kdfopt, off = read_str(raw, off)
    assert cipher == b"none" and kdf == b"none", "encrypted keys unsupported"
    (nkeys,) = struct.unpack_from(">I", raw, off)
    off += 4
    assert nkeys == 1
    pub_blob, off = read_str(raw, off)
    priv, off = read_str(raw, off)
    p = 8
    ktype, p = read_str(priv, p)
    out: dict[str, Any] = {"type": ktype.decode(), "pub_blob": pub_blob}
    if ktype == b"ssh-ed25519":
        pk, p = read_str(priv, p)
        sk, p = read_str(priv, p)
        out.update(pk=pk, seed=sk[:32])
    elif ktype.startswith(b"ecdsa-sha2-"):
        curve, p = read_str(priv, p)
        q, p = read_str(priv, p)
        d, p = read_str(priv, p)
        out.update(curve=curve.decode(), q=q, d=int.from_bytes(d, "big"))
    else:
        raise ValueError(f"unsupported key type {ktype!r}")
    return out


# --------------------------------------------------------------------------------------------
# Ed25519 (RFC 8032) -- extended coordinates
# --------------------------------------------------------------------------------------------
ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)


def _ed_xrecover(y: int, sign: int) -> int | None:
    if y >= ED_P:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P:
        x = x * ED_I % ED_P
    if (x * x - x2) % ED_P:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x


_ED_BY = 4 * pow(5, ED_P - 2, ED_P) % ED_P
_ED_BX = _ed_xrecover(_ED_BY, 0)
ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % ED_P)
ED_O = (0, 1, 1, 0)


def ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % ED_P
    b = (y1 + x1) * (y2 + x2) % ED_P
    c = 2 * ED_D * t1 * t2 % ED_P
    dd = 2 * z1 * z2 % ED_P
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P)


def ed_mul(s: int, P):
    R = ED_O
    while s:
        if s & 1:
            R = ed_add(R, P)
        P = ed_add(P, P)
        s >>= 1
    return R


def ed_encode(P) -> bytes:
    x, y, z, _ = P
    zi = pow(z, ED_P - 2, ED_P)
    x, y = x * zi % ED_P, y * zi % ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_decode(b: bytes):
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed_xrecover(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % ED_P)


def ed_scalar_from_seed(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed_sign_scalar(a: int, prefix: bytes, A_enc: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_L
    R = ed_encode(ed_mul(r, ED_B))
    h = int.from_bytes(hashlib.sha512(R + A_enc + msg).digest(), "little") % ED_L
    s = (r + h * a) % ED_L
    return R + s.to_bytes(32, "little")


def ed_sign_seed(seed: bytes, msg: bytes) -> bytes:
    a, prefix = ed_scalar_from_seed(seed)
    return ed_sign_scalar(a, prefix, ed_encode(ed_mul(a, ED_B)), msg)


def ed_torsion_points() -> list[tuple[str, Any]]:
    """Return the 8 small-order points of Edwards25519 as (label, point)."""
    pts = {}
    # order-2 point (0,-1); order-4 points (+-sqrt(-1), 0)... search via cofactor-clearing a random point
    seen = set()
    k = 2
    while len(seen) < 8 and k < 64:
        yy = (k * 0x1234567) % ED_P
        x = _ed_xrecover(yy, 0)
        k += 1
        if x is None:
            continue
        P = (x, yy, 1, x * yy % ED_P)
        T = ed_mul(ED_L, P)  # L*P lands in the torsion subgroup
        for i in range(8):
            Ti = ed_mul(i, T)
            enc = ed_encode(Ti)
            if enc not in seen:
                seen.add(enc)
                pts[enc] = Ti
    out = []
    for enc, Ti in pts.items():
        order = next(o for o in (1, 2, 4, 8) if ed_encode(ed_mul(o, Ti)) == ed_encode(ED_O))
        out.append((f"order{order}:{enc.hex()[:16]}", Ti))
    return out


# --------------------------------------------------------------------------------------------
# NIST P-256 ECDSA (affine, only for test signing)
# --------------------------------------------------------------------------------------------
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
          0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if P == Q:
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, P256_P - 2, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P256_P - 2, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return (x3, (lam * (x1 - x3) - y1) % P256_P)


def _p256_mul(k: int, P):
    R = None
    while k:
        if k & 1:
            R = _p256_add(R, P)
        P = _p256_add(P, P)
        k >>= 1
    return R


def p256_sign(d: int, msg_hash: bytes) -> tuple[int, int]:
    z = int.from_bytes(msg_hash, "big")
    while True:
        k = secrets.randbelow(P256_N - 1) + 1
        R = _p256_mul(k, P256_G)
        r = R[0] % P256_N
        if r == 0:
            continue
        s = pow(k, P256_N - 2, P256_N) * (z + r * d) % P256_N
        if s:
            return r, s


# --------------------------------------------------------------------------------------------
# PROTOCOL.sshsig construction
# --------------------------------------------------------------------------------------------
def sshsig_signed_data(namespace: str, message: bytes, hash_alg: str = "sha512") -> bytes:
    h = hashlib.sha512(message).digest() if hash_alg == "sha512" else hashlib.sha256(message).digest()
    return b"SSHSIG" + sstr(namespace.encode()) + sstr(b"") + sstr(hash_alg.encode()) + sstr(h)


def sshsig_armor(pub_blob: bytes, namespace: str, sig_blob: bytes, hash_alg: str = "sha512") -> str:
    blob = (b"SSHSIG" + struct.pack(">I", 1) + sstr(pub_blob) + sstr(namespace.encode()) + sstr(b"")
            + sstr(hash_alg.encode()) + sstr(sig_blob))
    b64 = base64.b64encode(blob).decode()
    lines = [b64[i: i + 70] for i in range(0, len(b64), 70)]
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"


def sk_ed25519_pub_blob(pk32: bytes, application: bytes = b"ssh:") -> bytes:
    return sstr(b"sk-ssh-ed25519@openssh.com") + sstr(pk32) + sstr(application)


def sk_ecdsa_pub_blob(q65: bytes, application: bytes = b"ssh:") -> bytes:
    return sstr(b"sk-ecdsa-sha2-nistp256@openssh.com") + sstr(b"nistp256") + sstr(q65) + sstr(application)


def sign_sshsig_ed25519_raw(seed: bytes, pub_blob: bytes, message: bytes, namespace: str = NAMESPACE) -> str:
    sd = sshsig_signed_data(namespace, message)
    sig = sstr(b"ssh-ed25519") + sstr(ed_sign_seed(seed, sd))
    return sshsig_armor(pub_blob, namespace, sig)


def sign_sshsig_sk_ed25519(seed: bytes, application: bytes, message: bytes, namespace: str = NAMESPACE,
                           flags: int = 0x01, counter: int = 1) -> tuple[str, bytes]:
    a, prefix = ed_scalar_from_seed(seed)
    pk = ed_encode(ed_mul(a, ED_B))
    pub_blob = sk_ed25519_pub_blob(pk, application)
    sd = sshsig_signed_data(namespace, message)
    to_sign = (hashlib.sha256(application).digest() + bytes([flags]) + struct.pack(">I", counter)
               + hashlib.sha256(sd).digest())
    sig = ed_sign_scalar(a, prefix, pk, to_sign)
    sig_blob = sstr(b"sk-ssh-ed25519@openssh.com") + sstr(sig) + bytes([flags]) + struct.pack(">I", counter)
    return sshsig_armor(pub_blob, namespace, sig_blob), pub_blob


def sign_sshsig_ecdsa_p256(d: int, q65: bytes, message: bytes, namespace: str = NAMESPACE) -> tuple[str, bytes]:
    pub_blob = sstr(b"ecdsa-sha2-nistp256") + sstr(b"nistp256") + sstr(q65)
    sd = sshsig_signed_data(namespace, message)
    r, s = p256_sign(d, hashlib.sha256(sd).digest())
    sig_blob = sstr(b"ecdsa-sha2-nistp256") + sstr(mpint(r) + mpint(s))
    return sshsig_armor(pub_blob, namespace, sig_blob), pub_blob


def sign_sshsig_sk_ecdsa(d: int, q65: bytes, application: bytes, message: bytes, namespace: str = NAMESPACE,
                         flags: int = 0x01, counter: int = 1) -> tuple[str, bytes]:
    pub_blob = sk_ecdsa_pub_blob(q65, application)
    sd = sshsig_signed_data(namespace, message)
    data = (hashlib.sha256(application).digest() + bytes([flags]) + struct.pack(">I", counter)
            + hashlib.sha256(sd).digest())
    r, s = p256_sign(d, hashlib.sha256(data).digest())
    sig_blob = (sstr(b"sk-ecdsa-sha2-nistp256@openssh.com") + sstr(mpint(r) + mpint(s)) + bytes([flags])
                + struct.pack(">I", counter))
    return sshsig_armor(pub_blob, namespace, sig_blob), pub_blob


def ssh_keygen_sign(key_path: Path, payload: bytes, workdir: Path, namespace: str = NAMESPACE) -> str:
    workdir.mkdir(parents=True, exist_ok=True)
    pf = workdir / f"payload-{secrets.token_hex(6)}.json"
    pf.write_bytes(payload)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key_path), "-n", namespace, str(pf)],
                   check=True, capture_output=True)
    sig = (pf.parent / (pf.name + ".sig")).read_text()
    os.unlink(pf)
    os.unlink(pf.parent / (pf.name + ".sig"))
    return sig


def ssh_keygen_verify(signers_line: str, principal: str, sig: str, payload: bytes, workdir: Path,
                      namespace: str = NAMESPACE) -> tuple[int, str]:
    workdir.mkdir(parents=True, exist_ok=True)
    tok = secrets.token_hex(6)
    sf = workdir / f"signers-{tok}"
    gf = workdir / f"sig-{tok}"
    sf.write_text(signers_line)
    gf.write_text(sig)
    p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(sf), "-I", principal, "-n", namespace, "-s",
                        str(gf)], input=payload, capture_output=True)
    os.unlink(sf)
    os.unlink(gf)
    return p.returncode, (p.stdout + p.stderr).decode(errors="replace").strip()
