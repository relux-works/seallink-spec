"""Self-check of the independent helper library against CONFORMANCE.md §4.1 goldens and OpenSSH.

Usage: python -I e_lib_selftest.py <spec_worktree> <scratch_dir>
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e_lib as E  # noqa: E402


def main() -> int:
    wt = Path(sys.argv[1]).resolve()
    scratch = Path(sys.argv[2]).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    res: dict[str, object] = {}

    # 1. pinned lists literally from CONFORMANCE.md §4.1
    l41, l11 = E.contract_lists_from_conformance((wt / "CONFORMANCE.md").read_text(encoding="utf-8"))
    assert tuple(l41) == E.NORMATIVE_41, (len(l41), set(l41) ^ set(E.NORMATIVE_41))
    assert tuple(l11) == E.VECTORS_11, l11
    res["contract_lists"] = f"41={len(l41)} 11={len(l11)} match"

    # 2. §4.1 worked mini-goldens
    sch = E.normalize("schemas/common.schema.json",
                      b'{"$id":"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json"}\n',
                      "v0.0.0-example.1")
    md = E.normalize("CONFORMANCE.md", b"- **Version:** `0.0.0-example.1`\n", "v0.0.0-example.1")
    h_sch, h_md = E.sha256_hex(sch), E.sha256_hex(md)
    assert h_sch == "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0", h_sch
    assert h_md == "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f", h_md
    tree = E.sha256_hex(f"a.md:{h_md}\nb.json:{h_sch}\n".encode())
    assert tree == "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a", tree
    run = E.normalize("vectors/RUNNERS.md",
                      b"# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n",
                      "v0.0.0-example.1")
    assert E.sha256_hex(run) == "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"
    res["mini_goldens"] = "4/4 match"

    # 3. golden payload
    gp = E.canonical_payload({
        "canonical_ndjson_sha256": "1" * 64, "language": "go", "live_traces_sha256": "2" * 64,
        "normative_content_sha256": "3" * 64, "normative_tree_sha256": "4" * 64, "repo_commit": "a" * 40,
        "status": "pass", "tag": "v0.0.0-example.1", "toolchain": "go1.24.0 linux/amd64", "total_cases": 3050,
        "vectors_tree_sha256": "5" * 64})
    assert E.sha256_hex(gp) == "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
    res["golden_payload"] = "match"

    # 4. golden SSHSIG verifies with ssh-keygen
    gsig = ("-----BEGIN SSH SIGNATURE-----\n"
            "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgFoPCt0XljmQdY68152mEkqTJ0v\n"
            "PJPDDcRvg70B4bz3gAAAAac2VhbGxpbmstcmMtYXR0ZXN0YXRpb24tdjEAAAAAAAAABnNo\n"
            "YTUxMgAAAFMAAAALc3NoLWVkMjU1MTkAAABAOVO978YnNOHmH3EnMTAvkEwLQeS8ulDZAC\n"
            "2bbIzGiksQWukTw+tLgIYJ+ITLLRSEAnKECt2W2CfEFS11gNpPCg==\n"
            "-----END SSH SIGNATURE-----\n")
    rc, out = E.ssh_keygen_verify(
        "example-go@test.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBaDwrdF5Y5kHWOvNedphJKkydLzyTww3Eb4O9AeG894\n",
        "example-go@test.invalid", gsig, gp, scratch)
    assert rc == 0, out
    res["golden_sshsig"] = out

    # 5. independent digests on the draft tag tree vs the gate's own implementation
    tag = "v1.0.0-draft.27"
    d = E.compute_digests(wt, tag)
    sys.path.insert(0, str(wt / "tools"))
    import verify_rc1_gate as G  # cross-check only
    g_tree = G.compute_normative_tree_sha256(wt)
    g_content = G.compute_normative_content_sha256(wt, tag)
    g_vec, g_suites = G.compute_vectors_digests(wt)
    assert d["normative_tree_sha256"] == g_tree
    assert d["normative_content_sha256"] == g_content, (d["normative_content_sha256"], g_content)
    assert d["vectors_tree_sha256"] == g_vec and d["vector_suite_sha256"] == g_suites
    res["draft27_digests"] = {k: v for k, v in d.items() if k != "vector_suite_sha256"}
    assert tuple(G.PINNED_NORMATIVE_FILES) == E.NORMATIVE_41
    assert tuple(f"vectors/{n}" for n in G.PINNED_VECTOR_SUITES) == E.VECTORS_11
    assert tuple(G.PINNED_MATURITY_DOCS) == E.MATURITY_11

    # 6. Ed25519 / ECDSA / sk signers vs OpenSSH
    kd = scratch / "k"
    kd.mkdir(exist_ok=True)
    for name, args in (("ed", ["-t", "ed25519"]), ("ec", ["-t", "ecdsa", "-b", "256"])):
        kp = kd / name
        if not kp.exists():
            subprocess.run(["ssh-keygen", "-q", *args, "-N", "", "-C", name, "-f", str(kp)], check=True)
    ed = E.parse_openssh_private(kd / "ed")
    ec = E.parse_openssh_private(kd / "ec")
    msg = b'{"x":1}\n'
    # deterministic Ed25519: our signature must be byte-identical to ssh-keygen -Y sign
    ours = E.sign_sshsig_ed25519_raw(ed["seed"], ed["pub_blob"], msg)
    theirs = E.ssh_keygen_sign(kd / "ed", msg, scratch)
    assert ours == theirs, (ours, theirs)
    res["ed25519_signer_matches_ssh_keygen"] = True
    ec_sig, ec_blob = E.sign_sshsig_ecdsa_p256(ec["d"], ec["q"], msg)
    assert ec_blob == ec["pub_blob"]
    rc, out = E.ssh_keygen_verify(f"p ecdsa-sha2-nistp256 {base64.b64encode(ec_blob).decode()}\n", "p", ec_sig, msg, scratch)
    assert rc == 0, out
    sk_sig, sk_blob = E.sign_sshsig_sk_ed25519(ed["seed"], b"ssh:", msg)
    rc, out = E.ssh_keygen_verify(f"p sk-ssh-ed25519@openssh.com {base64.b64encode(sk_blob).decode()}\n", "p", sk_sig, msg, scratch)
    assert rc == 0, out
    res["sk_ed25519_verify"] = out
    ske_sig, ske_blob = E.sign_sshsig_sk_ecdsa(ec["d"], ec["q"], b"ssh:", msg)
    rc, out = E.ssh_keygen_verify(f"p sk-ecdsa-sha2-nistp256@openssh.com {base64.b64encode(ske_blob).decode()}\n", "p", ske_sig, msg, scratch)
    assert rc == 0, out
    res["sk_ecdsa_verify"] = out
    # user-presence flag cleared -> OpenSSH should refuse
    sk0_sig, _ = E.sign_sshsig_sk_ed25519(ed["seed"], b"ssh:", msg, flags=0)
    rc0, out0 = E.ssh_keygen_verify(f"p sk-ssh-ed25519@openssh.com {base64.b64encode(sk_blob).decode()}\n", "p", sk0_sig, msg, scratch)
    res["sk_ed25519_no_user_presence"] = {"rc": rc0, "out": out0}

    # 7. torsion points
    tps = E.ed_torsion_points()
    orders = sorted(int(lbl.split(":")[0][5:]) for lbl, _ in tps)
    assert orders == [1, 2, 4, 4, 8, 8, 8, 8], orders
    res["torsion_orders"] = orders
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
