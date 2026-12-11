#!/usr/bin/env python3
"""PoC for H-62 [Class I — HIGH]:
`tools/verify_rc1_gate.py`:
  (1) Unbound `implementations[].repo_commit` (L1513-1517): checks only `^[0-9a-f]{40}$` — NEVER
      verifies `repo_commit == git rev-parse HEAD` AND NEVER verifies `go.repo_commit == rust.repo_commit`.
      Confirmed end-to-end with real SSH-Ed25519 signatures: `go.repo_commit = "0"*40` and
      `rust.repo_commit = "f"*40` (`!= HEAD`) PASSES `verify_rc1_gate()`!
  (2) Leading-zero RC tag (`L60, L737`): `v1.0.0-rc01` (invalid SemVer 2.0.0 §9) PASSES
      `verify_rc1_gate()` and is selected by `select_latest_rc_tag("v1.0.0", ["v1.0.0-rc01"])`!
  (3) Negative controls: tampered Rust SSH signature FAILS `verify_rc1_gate()`, and `sk-` key
      aliasing / `namespaces` wildcards are rejected by `verify_rc1_gate.py` (L63, L651-675).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import seallink_verifier as sv
import verify_rc1_gate as vrg

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        keys_dir = Path(td) / "keys"
        keys_dir.mkdir()

        def gen_key(name: str) -> tuple[Path, str]:
            p = keys_dir / name
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(p)], check=True)
            pub = p.with_suffix(".pub").read_text(encoding="utf-8").strip().split()
            return p, f"{pub[0]} {pub[1]}"

        _, rel_pub = gen_key("rel")
        go_k, go_pub = gen_key("go")
        rust_k, rust_pub = gen_key("rust")

        def ssh_sign(key_path: Path, namespace: str, payload_bytes: bytes) -> str:
            f = keys_dir / f"msg_{os.urandom(4).hex()}"
            f.write_bytes(payload_bytes)
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", namespace, str(f)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return f.with_suffix(".sig").read_text(encoding="utf-8")

        def make_repo(name: str, tag: str) -> tuple[Path, str]:
            root = Path(td) / name
            root.mkdir()
            for d in ("spec", "profiles", "schemas", "registry", "vectors", "conformance"):
                shutil.copytree(d, root / d)
            for fn in ("CONFORMANCE.md", "OPEN-QUESTIONS.md"):
                shutil.copy2(fn, root / fn)
            ver = tag[1:]
            for rel in vrg._collect_normative_files(root):
                fp = root / rel
                txt = fp.read_text(encoding="utf-8").replace("1.0.0-draft.27", ver)
                txt = re.sub(r"(- \*\*Evidence / Maturity:\*\*\s+)`[^`]+`", r"\1`dual-impl`", txt)
                fp.write_text(txt, encoding="utf-8")
            (root / "ALLOWED_SIGNERS").write_text(f'rel@seallink.org namespaces="git" {rel_pub}\n', encoding="utf-8")
            (root / "conformance/implementer-signers").write_text(
                f'go@impl.org namespaces="{vrg.ATTESTATION_NAMESPACE}" {go_pub}\n'
                f'rust@impl.org namespaces="{vrg.ATTESTATION_NAMESPACE}" {rust_pub}\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@t"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
            head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            return root, head_sha

        ndjson_p = Path(td) / "py.ndjson"
        ndjson_bytes = b'{"case":"c1","verdict":"ADMIT"}\n'
        ndjson_p.write_bytes(ndjson_bytes)
        py_sha = vrg._sha256_bytes(ndjson_bytes)

        def run_gate(root: Path, tag: str, go_commit: str, rust_commit: str, *, tamper_sig: bool = False) -> dict:
            norm_sha = vrg.compute_normative_tree_sha256(root)
            norm_csha = vrg.compute_normative_content_sha256(root, tag)
            vec_sha, suite_shas = vrg.compute_vectors_digests(root)
            live_sha = vrg._sha256_bytes((root / "conformance/traces-regtest/observed-traces.json").read_bytes())
            att_go = vrg.canonical_attestation_payload(
                tag=tag, language="go", repo_commit=go_commit, toolchain="go1.23",
                total_cases=1, canonical_ndjson_sha256=py_sha,
                normative_tree_sha256=norm_sha, normative_content_sha256=norm_csha,
                vectors_tree_sha256=vec_sha, live_traces_sha256=live_sha,
            )
            att_rust = vrg.canonical_attestation_payload(
                tag=tag, language="rust", repo_commit=rust_commit, toolchain="rustc 1.82",
                total_cases=1, canonical_ndjson_sha256=py_sha,
                normative_tree_sha256=norm_sha, normative_content_sha256=norm_csha,
                vectors_tree_sha256=vec_sha, live_traces_sha256=live_sha,
            )
            go_sig = ssh_sign(go_k, vrg.ATTESTATION_NAMESPACE, att_go)
            rust_sig = ssh_sign(rust_k, vrg.ATTESTATION_NAMESPACE, att_rust + (b"X" if tamper_sig else b""))
            doc = {
                "tag": tag,
                "normative_tree_sha256": norm_sha, "normative_content_sha256": norm_csha,
                "vectors_tree_sha256": vec_sha, "vector_suite_sha256": suite_shas, "live_traces_sha256": live_sha,
                "implementations": [
                    {"language": "go", "status": "pass", "repo_commit": go_commit, "toolchain": "go1.23", "total_cases": 1, "canonical_ndjson_sha256": py_sha, "attestation_principal": "go@impl.org", "attestation_sig": go_sig},
                    {"language": "rust", "status": "pass", "repo_commit": rust_commit, "toolchain": "rustc 1.82", "total_cases": 1, "canonical_ndjson_sha256": py_sha, "attestation_principal": "rust@impl.org", "attestation_sig": rust_sig},
                ],
            }
            (root / "conformance/independent-verification.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            return vrg.verify_rc1_gate(
                root=root, tag=tag, ndjson_path=ndjson_p,
                implementer_signers_path=root / "conformance/implementer-signers",
                release_signers_path=root / "ALLOWED_SIGNERS",
            )

        # POSITIVE 1: Unbound & mutually-disagreeing repo_commit ("0"*40 vs "f"*40 != HEAD) PASSES!
        r1, head1 = make_repo("repo1", "v1.0.0-rc1")
        assert head1 not in ("0" * 40, "f" * 40)
        res_bogus = run_gate(r1, "v1.0.0-rc1", "0" * 40, "f" * 40)
        assert res_bogus["tag"] == "v1.0.0-rc1" and res_bogus["verified_principals"] == {"go": "go@impl.org", "rust": "rust@impl.org"}
        print(f"PASS [positive 1 — unbound repo_commit]: verify_rc1_gate PASSED with go='0'*40, rust='f'*40 (real HEAD={head1[:12]})")

        # POSITIVE 2: Non-SemVer leading-zero tag `v1.0.0-rc01` PASSES verify_rc1_gate AND select_latest_rc_tag!
        r2, head2 = make_repo("repo2", "v1.0.0-rc01")
        res_rc01 = run_gate(r2, "v1.0.0-rc01", head2, head2)
        sel = vrg.select_latest_rc_tag("v1.0.0", ["v1.0.0-rc01"])
        assert res_rc01["tag"] == "v1.0.0-rc01" and sel == "v1.0.0-rc01"
        print(f"PASS [positive 2 — leading-zero rc01]: verify_rc1_gate PASSED for 'v1.0.0-rc01' and select_latest_rc_tag returned {sel!r}")

        # NEGATIVE CONTROL: Tampered Rust SSH attestation fails verify_rc1_gate!
        failed = False
        try:
            run_gate(r1, "v1.0.0-rc1", head1, head1, tamper_sig=True)
        except RuntimeError as exc:
            assert "SSH implementer attestation verification failed" in str(exc)
            failed = True
        assert failed, "Expected RuntimeError on tampered SSH attestation signature"
        print("PASS [negative control]: tampered Rust SSH attestation cleanly rejected by verify_rc1_gate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
