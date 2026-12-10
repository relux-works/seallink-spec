#!/usr/bin/env python3
"""PoC (slice R, draft.24): the D24-FIX-18 "canonical underlying key material" check still lets ONE private key
attest both Go and Rust, and lets the release ALLOWED_SIGNERS key attest one language.

`tools/verify_rc1_gate.py::_extract_canonical_ssh_key_material` (:483-536) collapses only the sk- wrappers. It keeps
the raw 32-byte Ed25519 point encoding and the RSA (e, n) pair as the identity. OpenSSH 10.x accepts signatures from
the same private key under other encodings:
  * Ed25519: A' = A + T with T in the 8-torsion subgroup. ssh-keygen verifies cofactorless and accepts mixed-order
    points, so the holder of `a` signs for A' by grinding the nonce until (h mod L)*T == O.
  * RSA: (n, e) and (n, e + lambda(n)) are the same permutation. The SAME signature bytes verify under both; only the
    public key embedded in the SSHSIG blob is swapped.

Scenarios (each runs the real gate CLI exactly like release.yml:133-140, explicit signers, v1.0.0-rc1 synthetic tree):
  C1 control: the same plain Ed25519 key for go and rust                -> must FAIL (it does)
  C2 control: go = K, rust = sk-ssh-ed25519 alias of K (draft.23 BLK-4)  -> must FAIL (it does: fixed)
  A1 go = K, rust = K + T(order 2); both attestations made with K's private scalar
  A2 release ALLOWED_SIGNERS key R signs the rust attestation as R + T(order 2)
  A3 go = (n, e), rust = (n, e + lambda(n)); the rust signature is ssh-keygen's signature with the pubkey swapped
CONFIRMED if C1 and C2 fail closed and A1, A2, A3 all exit 0 ("OK: Non-draft RC/Final gate passed").

Run from the repo root: /tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python -P -s \\
    audit-artifacts/draft25-cold-pre-rc1/work/R-rc1-gate/d24rerun_poc_key_material_alias.py
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import keyalias25 as KA  # noqa: E402
import rc1lib25 as L  # noqa: E402
import sshalias as A  # noqa: E402

WORK = Path(os.environ.get("RC1GATE_POC_WORK", "/tmp/claude-1001/s/813929563205/scratchpad/R/d24rerun-poc-alias"))


def main() -> int:
    try:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        clone = L.ensure_clone(WORK)
        G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
        K = WORK / "keys"
        L.gen_keys(K, ["go", "rust", "K", "release"])
        L.gen_keys(K, ["rsa1"], ktype="rsa")
        tag = "v1.0.0-rc1"
        tree, _ = L.make_tree(WORK, clone, "rc1", L.AUDITED_COMMIT, L.BASE_TAG, tag, G, extras=True, regtest=True)
        nd = L.canonical_ndjson(WORK)
        rel_text = f'release-dryrun@seallink.invalid namespaces="git" {L.pub(K, "release")}\n'
        rt = L.stage_runner(WORK, clone, "rt", rel_signers_text=rel_text)
        dg = L.digests(G, tree, tag)
        ns = f'namespaces="{L.NS}"'
        gp, rp = L.IMPL["go"]["principal"], L.IMPL["rust"]["principal"]

        def manifest(sig_go, sig_rust):
            return L.build_manifest(K, tag, dg, L.CANON_SHA, L.CANON_ROWS, signer=lambda lang, p: (sig_go if lang == "go" else sig_rust)(p))

        def gate(signers: str, man: dict) -> tuple[int, str]:
            return L.gate_cli(rt, tree, tag, nd, manifest=man, imp_signers=signers)
        kg = lambda key: (lambda p: L.sign(K, key, p))  # noqa: E731
        seed_k = A.load_openssh_ed25519_seed(K / "K")
        seed_r = A.load_openssh_ed25519_seed(K / "release")
        t2 = next(T for o, T in KA.torsion_points() if o == 2)
        res = {}
        # C1: same plain key twice
        res["C1"] = gate(f"{gp} {ns} {L.pub(K, 'K')}\n{rp} {ns} {L.pub(K, 'K')}\n", manifest(kg("K"), kg("K")))
        # C2: draft.23 BLK-4 sk alias
        sk_blob = A.blob_sk_ed25519(A.ed25519_pub(seed_k), "ssh:")
        res["C2"] = gate(f"{gp} {ns} {L.pub(K, 'K')}\n{rp} {ns} {A.pubkey_line(sk_blob)}\n",
                         manifest(kg("K"), lambda p: A.sshsig_sign(seed_k, p, L.NS, key="sk-ssh-ed25519@openssh.com", application="ssh:")))
        # A1: Ed25519 torsion alias of ONE key
        blob_kt = A.blob_ed25519(KA.ed25519_alias_pub(seed_k, t2))
        res["A1"] = gate(f"{gp} {ns} {L.pub(K, 'K')}\n{rp} {ns} {A.pubkey_line(blob_kt)}\n",
                         manifest(kg("K"), lambda p: KA.sshsig_ed25519_alias(seed_k, p, L.NS, t2, 2)[0]))
        # A2: release key signs rust through its torsion alias
        blob_rt = A.blob_ed25519(KA.ed25519_alias_pub(seed_r, t2))
        res["A2"] = gate(f"{gp} {ns} {L.pub(K, 'go')}\n{rp} {ns} {A.pubkey_line(blob_rt)}\n",
                         manifest(kg("go"), lambda p: KA.sshsig_ed25519_alias(seed_r, p, L.NS, t2, 2)[0]))
        # A3: RSA (n, e) vs (n, e + lambda(n)) - identical signature bytes
        n, e, _d, p_, q_ = KA.rsa_load(K / "rsa1")
        lam_blob = KA.rsa_blob(n, e + KA.rsa_lambda(p_, q_))
        swapped = {}

        def rsa_alias(p: bytes) -> str:
            s = L.sign(K, "rsa1", p)
            swapped["orig"], swapped["alias"] = s, KA.sshsig_swap_pubkey(s, lam_blob)
            return swapped["alias"]
        res["A3"] = gate(f"{gp} {ns} {L.pub(K, 'rsa1')}\n{rp} {ns} {A.pubkey_line(lam_blob)}\n", manifest(kg("rsa1"), rsa_alias))
        # evidence: the alias keys are distinct encodings (what the gate compares), but one private key each
        def sig_field(armored: str) -> tuple[bytes, bytes]:
            raw = base64.b64decode("".join(armored.strip().splitlines()[1:-1]))
            off = 10
            pk, off = A.read_str(raw, off)
            for _ in range(3):
                _x, off = A.read_str(raw, off)
            sig, off = A.read_str(raw, off)
            return pk, sig
        pk_o, sig_o = sig_field(swapped["orig"])
        pk_a, sig_a = sig_field(swapped["alias"])
        same_sig_bytes = sig_o == sig_a and pk_o != pk_a
        def _canon(bl):  # draft.25 re-run: the tool now RAISES on torsion aliases (that is the fix); record the message
            try:
                return str(G._extract_canonical_ssh_key_material(bl))[:40]
            except Exception as exc:  # noqa: BLE001
                return f"REJECTED: {exc}"
        evidence = {
            "ed25519_K": A.ed25519_pub(seed_k).hex(), "ed25519_K+T2": KA.ed25519_alias_pub(seed_k, t2).hex(),
            "canon_go_vs_rust_A1": [_canon(base64.b64decode(L.pub(K, "K").split()[1])), _canon(blob_kt)],
            "rsa_e": e, "rsa_alias_e_bits": (e + KA.rsa_lambda(p_, q_)).bit_length(), "rsa_signature_tail_identical": same_sig_bytes,
        }
        for k, (rc, out) in res.items():
            print(f"{k}: exit={rc} :: {L.last_line(out)[:200]}")
        print("evidence:", json.dumps(evidence))
        controls_ok = res["C1"][0] != 0 and ("distinct cryptographic SSH public keys" in res["C1"][1] or "share an SSH public key" in res["C1"][1]) and res["C2"][0] != 0
        attacks = [k for k in ("A1", "A2", "A3") if res[k][0] == 0 and "OK: Non-draft RC/Final gate passed for v1.0.0-rc1" in res[k][1]]
        if controls_ok and len(attacks) == 3:
            print("RESULT: CONFIRMED -- one Ed25519 key attests go+rust via its torsion alias (A1), the release key attests rust via its "
                  "torsion alias (A2), and one RSA key attests go+rust via (n,e)/(n,e+lambda) with identical signature bytes (A3); "
                  "the plain/sk- controls fail closed")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- controls_ok={controls_ok} passing_attacks={attacks}")
        return 1
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
