"""H-S6-08 - Badge II - tier-3 (narrowed to the base64 pad-bit sub-item; the sk- alias sketch is refuted).

The rulebook requires every `ALLOWED_SIGNERS` and `conformance/implementer-signers` line to follow a
"strict canonical ASCII grammar `<principal> [namespaces="<ns>"] <ssh-key-type> <base64-pubkey>`"
(CONFORMANCE.md:68, :113). It documents verification as stock
`ssh-keygen -Y verify -f implementer-signers ...` (CONFORMANCE.md:124). The grammar does not say
whether `<base64-pubkey>` must be canonical base64 (RFC 4648 section 3.5, zero pad bits). The
reference parser decodes it with `base64.b64decode(..., validate=True)`, which ignores non-zero pad
bits. It then verifies against a sanitized signer file that it re-encodes itself
(tools/verify_rc1_gate.py:1085-1091). So the gate ACCEPTS an implementer-signers file that stock
OpenSSH rejects ("invalid key") and that cannot verify the release's own attestations with the
documented command. Two readings of "strict canonical" give different gate outcomes for the same
signer file: the reference reading accepts, and the OpenSSH-consumable or canonical-base64 reading
refuses. No authority impact: key identity is the decoded blob, so separation and alias checks still
hold. This is under-specification of the grammar.

The hypothesis's headline counterexample (a Go key that is an `sk-ssh-ed25519@openssh.com` alias of an
`ALLOWED_SIGNERS` key) is REFUTED: the gate refuses it (CONTROL below). Compressed ECDSA points and TAB
separators also match OpenSSH (checked in the S6 scratch experiments, not asserted here).

Rulebook: CONFORMANCE.md:68, :113, :124.
Code: tools/verify_rc1_gate.py:950 (`base64.b64decode(b64_tok.encode("ascii"), validate=True)`),
:958 (key identity = decoded blob), :1085-1091 (sanitized re-encoded signer file handed to ssh-keygen),
:1661 (release/implementer separation on canonical key material).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import base64
import struct
import subprocess
import tempfile

import s6_rc_fixture as fx
import verify_rc1_gate as gate

h.assert_text("CONFORMANCE.md", 68, "using strict canonical ASCII signer-file syntax")
h.assert_text("CONFORMANCE.md", 113, "MUST conform to the strict canonical ASCII grammar `<principal> [namespaces=\"<ns>\"] <ssh-key-type> <base64-pubkey>`")
h.assert_text("CONFORMANCE.md", 124, "ssh-keygen -Y verify -f implementer-signers -I example-go@test.invalid -n seallink-rc-attestation-v1")

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def set_pad_bits(b64: str) -> str:
    """Flip the unused low bits of the last data character before '=' (same decoded bytes)."""
    assert b64.endswith("=") and not b64.endswith("=="), b64[-4:]
    idx = B64.index(b64[-2])
    assert idx & 0b11 == 0
    return b64[:-2] + B64[idx | 0b01] + "="


def openssh_verify(signers: pathlib.Path, principal: str, sig: str, payload: bytes, td: pathlib.Path) -> tuple[int, str]:
    sp = td / "att.sig"
    sp.write_text(sig.strip() + "\n", encoding="ascii")
    r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", principal,
                        "-n", gate.ATTESTATION_NAMESPACE, "-s", str(sp)], input=payload, capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()


with tempfile.TemporaryDirectory(prefix="s6-08-") as td:
    base = pathlib.Path(td)
    root = fx.build_tree(base, "dual-impl")

    # --- ECDSA P-256 implementers (104-byte key blob -> one '=' and 2 unused pad bits) ---
    eb = base / "ecdsa"
    eb.mkdir()
    rc = fx.SignedRC(eb, root, key_args=("-t", "ecdsa", "-b", "256"))
    doc = rc.manifest_doc()
    go_entry = next(e for e in doc["implementations"] if e["language"] == "go")
    payload = rc.attestation_payload(doc, "go")
    canonical = rc.implementers.read_text(encoding="ascii")
    go_principal, go_type, go_b64 = rc.lines["go"].split()
    noncanon_b64 = set_pad_bits(go_b64)
    h.check(base64.b64decode(noncanon_b64) == base64.b64decode(go_b64) and noncanon_b64 != go_b64, "SETUP",
            f"same key blob, different base64 text (...{go_b64[-5:]} vs ...{noncanon_b64[-5:]})")

    ok_c, why_c = fx.gate_outcome(lambda: rc.run_gate(doc))
    rc_c, out_c = openssh_verify(rc.implementers, go_principal, go_entry["attestation_sig"], payload, eb)
    h.check(ok_c and rc_c == 0, "CONTROL",
            f"canonical implementer-signers: gate passes and stock OpenSSH verifies the Go attestation ({out_c[:60]})")

    rc.implementers.write_text(canonical.replace(go_b64, noncanon_b64, 1), encoding="ascii")
    ok_n, why_n = fx.gate_outcome(lambda: rc.run_gate(doc))
    rc_n, out_n = openssh_verify(rc.implementers, go_principal, go_entry["attestation_sig"], payload, eb)
    h.check(ok_n and rc_n != 0 and "invalid key" in out_n, "DEMONSTRATION",
            f"non-canonical base64 pad bits: verify_rc1_gate PASSES ({why_n[:30]}) while the documented "
            f"`ssh-keygen -Y verify -f implementer-signers` on the same file fails ({out_n[-60:]!r})")
    rc.implementers.write_text(canonical, encoding="ascii")

    # --- Hypothesis headline sketch: sk-ssh-ed25519 alias of an ALLOWED_SIGNERS key -> refused ---
    ed = base / "ed25519"
    ed.mkdir()
    rc2 = fx.SignedRC(ed, root)
    pk = base64.b64decode(rc2.lines["go"].split()[2])[-32:]
    s = lambda b: struct.pack(">I", len(b)) + b
    sk_blob = s(b"sk-ssh-ed25519@openssh.com") + s(pk) + s(b"ssh:")
    rel_orig = rc2.release.read_text(encoding="ascii")
    rc2.release.write_text(rel_orig + "alias@test.invalid sk-ssh-ed25519@openssh.com "
                           + base64.b64encode(sk_blob).decode("ascii") + "\n", encoding="ascii")
    ok_a, why_a = fx.gate_outcome(lambda: rc2.run_gate())
    h.check(not ok_a and "MUST NOT reuse" in why_a, "CONTROL",
            "Go signing key re-listed in ALLOWED_SIGNERS as an sk-ssh-ed25519 alias is refused (headline sketch refuted)")

h.done("H-S6-08")
