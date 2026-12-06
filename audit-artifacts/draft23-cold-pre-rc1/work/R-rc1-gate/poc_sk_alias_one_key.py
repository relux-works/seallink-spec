#!/usr/bin/env python3
"""PoC (slice R, draft.23): ONE Ed25519 private key attests BOTH go and rust (and a release ALLOWED_SIGNERS key attests
rust) through the real tools/verify_rc1_gate.py, because the D23-FIX-16 key-separation checks compare SSH public-key
*encodings* `(wire_ktype, blob)` while ALLOWED_SSH_KEY_TYPES admits both `ssh-ed25519` and its security-key encoding
`sk-ssh-ed25519@openssh.com` (blob = string type || string pk32 || string application). Whoever holds the software seed
can produce valid sk-format SSHSIG signatures (Ed25519 over SHA256(app) || flags || counter || SHA256(signed data)),
and OpenSSH 10.2 `ssh-keygen -Y verify` accepts them.

Anchors: tools/verify_rc1_gate.py:72-80 (ALLOWED_SSH_KEY_TYPES), :454-464, :471-504 (_extract_sshsig_pubkey returns
(ktype, blob)), :572-574 (signer-file key_id = (wire_ktype, blob)), :897-900, :969-980 (distinctness/disjointness on
blob tuples); CONFORMANCE.md:68 ("distinct extracted signing SSH public keys (go_signing_pubkey != rust_signing_pubkey,
neither appearing in ALLOWED_SIGNERS)"); CHANGELOG.md D23-FIX-16.

Run from the repo root with the venv python. Uses only synthetic keys generated in the scratch work dir.
Prints exactly one final line `RESULT: CONFIRMED|NOT-CONFIRMED ...`; exit 0 confirmed, 1 not confirmed, 2 error.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib23 as L  # noqa: E402
import sshalias as A  # noqa: E402

WORK = Path(os.environ.get("POC_WORK", "/tmp/claude-1001/s/276296953222/scratchpad/R/poc-sk-alias"))
TAG = "v1.0.0-rc1"


def main() -> int:
    WORK.mkdir(parents=True, exist_ok=True)
    clone = L.ensure_clone(WORK)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    L.relabel(clone, L.BASE_TAG, TAG, L.corpus_rels(G, clone))          # label-only rc1 tree (41 files + GUIDE-01)
    nd = L.canonical_ndjson(WORK)
    ndb = nd.read_bytes()
    nsha, ntot = L.sha(ndb), len(ndb.splitlines())
    dig = L.digests(G, clone, TAG)
    kd = WORK / "keys"
    L.gen_keys(kd, ["K", "go", "rust", "release"])
    seed_k = A.load_openssh_ed25519_seed(kd / "K")
    seed_rel = A.load_openssh_ed25519_seed(kd / "release")
    pk_k, pk_rel = A.ed25519_pub(seed_k), A.ed25519_pub(seed_rel)
    rel_text = f'release-dryrun@seallink.invalid namespaces="git" {L.pub(kd, "release")}\n'
    rt = L.stage_runner(WORK, clone, "rt", rel_signers_text=rel_text)
    ns = f'namespaces="{L.NS}"'
    gp, rp = L.IMPL["go"]["principal"], L.IMPL["rust"]["principal"]

    def man(signers: dict) -> dict:
        def signer(lang, p):
            kind, arg = signers[lang]
            if kind == "keygen":
                return L.sign(kd, arg, p)
            seed, keytype, app = arg
            return A.sshsig_sign(seed, p, L.NS, key=keytype, application=app)
        return L.build_manifest(kd, TAG, dig, nsha, ntot, signer=signer)

    def gate(m, signers_text):
        return L.gate_cli(rt, clone, TAG, nd, manifest=m, imp_signers=signers_text)

    res = {}
    # controls
    res["C0-honest"] = gate(man({"go": ("keygen", "go"), "rust": ("keygen", "rust")}),
                            f"{gp} {ns} {L.pub(kd, 'go')}\n{rp} {ns} {L.pub(kd, 'rust')}\n")
    res["C1-plain-one-key"] = gate(man({"go": ("keygen", "K"), "rust": ("keygen", "K")}),
                                   f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {L.pub(kd, 'K')}\n")
    res["C2-plain-release-key"] = gate(man({"go": ("keygen", "go"), "rust": ("keygen", "release")}),
                                       f"{gp} {ns} {L.pub(kd, 'go')}\n{rp} {ns} {L.pub(kd, 'release')}\n")
    # aliases of ONE private key
    sk_line = A.pubkey_line(A.blob_sk_ed25519(pk_k, "ssh:"))
    res["A1-ed25519+sk-alias"] = gate(man({"go": ("keygen", "K"), "rust": ("alias", (seed_k, "sk-ssh-ed25519@openssh.com", "ssh:"))}),
                                      f"{gp} {ns} {L.pub(kd, 'K')}\n{rp} {ns} {sk_line}\n")
    res["A2-two-sk-aliases"] = gate(man({"go": ("alias", (seed_k, "sk-ssh-ed25519@openssh.com", "ssh:go")),
                                         "rust": ("alias", (seed_k, "sk-ssh-ed25519@openssh.com", "ssh:rust"))}),
                                    f"{gp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:go'))}\n"
                                    f"{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_k, 'ssh:rust'))}\n")
    res["A3-release-key-sk-alias"] = gate(man({"go": ("keygen", "go"), "rust": ("alias", (seed_rel, "sk-ssh-ed25519@openssh.com", "ssh:"))}),
                                          f"{gp} {ns} {L.pub(kd, 'go')}\n{rp} {ns} {A.pubkey_line(A.blob_sk_ed25519(pk_rel, 'ssh:'))}\n")
    # what ssh-keygen itself says about one alias signature (UP flag set)
    with tempfile.TemporaryDirectory() as td:
        msg = b"probe\n"
        (Path(td) / "s").write_text(f"{rp} {ns} {sk_line}\n")
        (Path(td) / "sig").write_text(A.sshsig_sign(seed_k, msg, L.NS, key="sk-ssh-ed25519@openssh.com", application="ssh:", flags=0x01))
        p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(Path(td) / "s"), "-I", rp, "-n", L.NS, "-s", str(Path(td) / "sig")],
                           input=msg, capture_output=True)
        keygen_txt = (p.stdout + p.stderr).decode().strip()
    for k, (rc, out) in res.items():
        print(f"{k:28s} exit={rc} :: {L.last_line(out)[:170]}")
    print(f"ssh-keygen -Y verify (sk alias, flags=0x01): exit={p.returncode} :: {keygen_txt[:160]}")
    print(f"same Ed25519 point: ssh-ed25519 {A.fingerprint(A.blob_ed25519(pk_k))} / sk {A.fingerprint(A.blob_sk_ed25519(pk_k, 'ssh:'))}")
    controls_ok = (res["C0-honest"][0] == 0 and res["C1-plain-one-key"][0] != 0 and "distinct SSH public keys" in res["C1-plain-one-key"][1]
                   and res["C2-plain-release-key"][0] != 0 and "MUST NOT reuse" in res["C2-plain-release-key"][1])
    bypass = all(res[k][0] == 0 for k in ("A1-ed25519+sk-alias", "A2-two-sk-aliases", "A3-release-key-sk-alias"))
    if controls_ok and bypass and p.returncode == 0:
        print("RESULT: CONFIRMED -- gate exits 0 when ONE Ed25519 private key signs go+rust as ssh-ed25519 + sk-ssh-ed25519 "
              "(or two sk application strings) and when the release key signs rust via its sk encoding; plain-key controls fail closed")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- controls_ok={controls_ok} bypass={bypass} keygen={p.returncode}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
