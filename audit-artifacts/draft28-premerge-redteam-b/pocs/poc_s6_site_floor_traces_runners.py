#!/usr/bin/env python3
"""Phase 2 Surface S6 Part 2 — Public-API / CLI empirical tests for H-S6-06, H-S6-07, H-S6-08, H-S6-10 & NB-S6."""
from __future__ import annotations

import copy
import hashlib
import html as html_mod
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(WT / "tools"))
sys.path.insert(0, str(OUT))

import build_site as bs  # noqa: E402
import build_security_suite as bss  # noqa: E402
import mutation_audit as ma  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import verify_rc1_gate as gate  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def run_all() -> None:
    assert sv.jsonschema_available() is True, 'Draft 2020-12 jsonschema MUST be active'
    with tempfile.TemporaryDirectory(prefix="p2-s6-part2-") as td_s:
        td = Path(td_s)

        # ====================================================================
        # H-S6-06: build_site.py (§4.1 HTML OpenSSH digest, XSS, archives, CI)
        # ====================================================================
        print("=== H-S6-06: build_site.py (§4.1 OpenSSH digest, XSS, archives, CI isolation) ===")
        site_dir = td / "s6_site_baseline"
        bs.build_site("v1.0.0-draft.28", site_dir, archive_tags="none", root=WT)
        assert (site_dir / "docs" / "CONFORMANCE.html").is_file()
        conf_html = (site_dir / "docs" / "CONFORMANCE.html").read_text(encoding="utf-8")
        full_html = (site_dir / "releases" / "v1.0.0-draft.28" / "seallink-spec-v1.0.0-draft.28.html").read_text(encoding="utf-8")
        golden_sha = "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
        golden_sig_part = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgFoPCt0XljmQdY68152mEkqTJ0v"
        assert golden_sha in conf_html and golden_sha in full_html
        assert golden_sig_part in conf_html and golden_sig_part in full_html
        # Extract the §4.1 JSON payload <pre><code class="language-json">...</code></pre> from CONFORMANCE.html and verify SHA-256!
        m_json = re.search(r'<code class="language-json">(\{&quot;canonical_ndjson_sha256&quot;[^<]+)\n</code>', conf_html)
        assert m_json is not None, "Could not find §4.1 golden JSON in CONFORMANCE.html"
        rendered_payload_bytes = (html_mod.unescape(m_json.group(1)) + "\n").encode("utf-8")
        assert sha256_bytes(rendered_payload_bytes) == golden_sha, sha256_bytes(rendered_payload_bytes)
        print("  [DEFENDED H-S6-06(2)] CONFORMANCE.html §4.1 OpenSSH golden payload unescapes byte-exact to SHA-256", golden_sha[:16])

        # Verify CSP hash in _headers matches window.print()
        headers_txt = (site_dir / "_headers").read_text(encoding="utf-8")
        import base64
        exp_csp_hash = base64.b64encode(hashlib.sha256(b"window.print()").digest()).decode("ascii")
        assert f"'sha256-{exp_csp_hash}'" in headers_txt
        print(f"  [VERIFIED] _headers CSP script-src hash matches window.print(): sha256-{exp_csp_hash}")

        # Test XSS payloads through public markdown_to_html (simulating tampered CHANGELOG.md / README.md)
        xss_md = "\n".join([
            '# Heading <script>alert(1)</script>',
            '<img src=x onerror=alert(1)>',
            '[click1](javascript:alert(1))',
            '[click2](java\tscript:alert(1))',
            '[click3](java&#x73;cript:alert(1))',
            '[click4](//evil.example/x)',
            '[click5](/\\evil.example/x)',
            '[click6](https://example.com/" onclick="alert(1))',
            '```html" onmouseover="alert(1)\n<script>alert(2)</script>\n```',
            'Inline `<script>alert(3)</script>` and **<svg onload=alert(4)>**',
        ])
        rendered_xss, _ = bs.markdown_to_html(xss_md, {})
        assert "<script>" not in rendered_xss
        assert "<img" not in rendered_xss
        assert "<svg" not in rendered_xss
        assert "javascript:" not in rendered_xss
        assert 'href="//evil' not in rendered_xss
        assert 'href="/\\evil' not in rendered_xss
        assert '" onclick="' not in rendered_xss
        assert '" onmouseover="' not in rendered_xss
        print("  [DEFENDED H-S6-06(3)] markdown_to_html neutralizes script/img/svg/javascript:/backslash-redirect/attr-breakout XSS payloads!")

        # Test H-S6-06(4) + H-S6-03(3) via PUBLIC build_site CLI on an isolated git repo with:
        # (a) signed draft tag NOT on trusted-main (non-ancestor draft tag leaks into archive!)
        # (b) signed v1.0.0-rc1 + signed v1.0.0 promoted from rc1, PLUS unsigned v1.0.0-rc999 (DoSes archiving of v1.0.0!)
        # Build a fast minimal git repo with real SSH tag signing!
        git_repo = td / "archive_repo"
        shutil.copytree(WT, git_repo, ignore=shutil.ignore_patterns(".git", "audit-artifacts", "__pycache__"))
        # Initialize git repo on `main`
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "config", "user.email", "rel@test.invalid"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "config", "user.name", "Rel"], cwd=str(git_repo), check=True)
        kp_rel = td / "rel_tag_key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(kp_rel)], check=True)
        ktype, kblob, *_ = kp_rel.with_suffix(".pub").read_text(encoding="ascii").split()
        signers_f = td / "TEST_ALLOWED_SIGNERS"
        signers_f.write_text(f"rel@test.invalid {ktype} {kblob}\n", encoding="ascii")
        subprocess.run(["git", "config", "gpg.format", "ssh"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "config", "user.signingkey", str(kp_rel)], cwd=str(git_repo), check=True)
        subprocess.run(["git", "add", "."], cwd=str(git_repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "main draft.28"], cwd=str(git_repo), check=True)
        # Create trusted-main ref matching deploy-site.yml
        main_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(git_repo), text=True).strip()
        subprocess.run(["git", "update-ref", "refs/seallink/trusted-main", main_sha], cwd=str(git_repo), check=True)
        # Create an OFF-MAIN (non-ancestor) branch with a signed draft tag v1.0.0-draft.27!
        subprocess.run(["git", "checkout", "-q", "-b", "off-main-branch"], cwd=str(git_repo), check=True)
        # Relabel schemas/specs to v1.0.0-draft.27
        for rel in gate.PINNED_NORMATIVE_FILES:
            p = git_repo / rel
            p.write_bytes(gate.relabel(rel, p.read_bytes(), "v1.0.0-draft.28", "v1.0.0-draft.27"))
        subprocess.run(["git", "add", "."], cwd=str(git_repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "off-main draft.27"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "tag", "-s", "-m", "signed off-main draft.27", "v1.0.0-draft.27"], cwd=str(git_repo), check=True)
        # Also create an UNSIGNED draft tag v1.0.0-draft.26 (negative control: MUST be excluded!)
        subprocess.run(["git", "tag", "v1.0.0-draft.26"], cwd=str(git_repo), check=True)
        # Return to main
        subprocess.run(["git", "checkout", "-q", "main"], cwd=str(git_repo), check=True)
        # Confirm v1.0.0-draft.27 is NOT an ancestor of refs/seallink/trusted-main
        anc_chk = subprocess.run(
            ["git", "merge-base", "--is-ancestor", "refs/tags/v1.0.0-draft.27", "refs/seallink/trusted-main"],
            cwd=str(git_repo),
        )
        assert anc_chk.returncode != 0, "Expected off-main draft.27 to NOT be ancestor of trusted-main"
        out_arch = td / "site_arch_test"
        info_arch = bs.build_site(
            "v1.0.0-draft.28",
            out_arch,
            archive_tags="auto",
            root=git_repo,
            verify_signers=str(signers_f),
        )
        # Negative control: unsigned v1.0.0-draft.26 was excluded
        assert "v1.0.0-draft.26" not in info_arch["archived_releases"]
        # Positive defect: off-main non-ancestor draft tag v1.0.0-draft.27 WAS archived!
        assert "v1.0.0-draft.27" in info_arch["archived_releases"], f"archived={info_arch['archived_releases']}"
        print(f"  [CONFIRMED CLASS I NB-S6 / H-S6-06] build_site archived OFF-MAIN non-ancestor draft tag 'v1.0.0-draft.27' (no trusted-main ancestry check on draft archives; unsigned draft.26 cleanly skipped): {info_arch['archived_releases']}")

        # Also test explicit --archive-tags v1.0.0-rc1 bypass of _archive_gate_passes (non-draft tag WITHOUT independent-verification.json!)
        subprocess.run(["git", "checkout", "-q", "-b", "fake-rc1-branch"], cwd=str(git_repo), check=True)
        for rel in gate.PINNED_NORMATIVE_FILES:
            p = git_repo / rel
            p.write_bytes(gate.relabel(rel, p.read_bytes(), "v1.0.0-draft.28", "v1.0.0-rc1"))
        subprocess.run(["git", "add", "."], cwd=str(git_repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fake unverified rc1"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "tag", "-s", "-m", "signed fake rc1", "v1.0.0-rc1"], cwd=str(git_repo), check=True)
        subprocess.run(["git", "checkout", "-q", "main"], cwd=str(git_repo), check=True)
        # Auto mode MUST skip fake unverified rc1 (honest control!)
        out_arch_auto = td / "site_arch_auto"
        info_auto = bs.build_site("v1.0.0-draft.28", out_arch_auto, archive_tags="auto", root=git_repo, verify_signers=str(signers_f))
        assert "v1.0.0-rc1" not in info_auto["archived_releases"]
        print("  [DEFENDED H-S6-06(4)] build_site --archive-tags auto rejected unverified non-draft v1.0.0-rc1!")

        # Positive defect NB-S6 (build_site.py:844): explicit --archive-tags v1.0.0-rc1 BYPASSES _archive_gate_passes AND trusted-main ancestry!
        out_arch_exp = td / "site_arch_explicit"
        info_exp = bs.build_site("v1.0.0-draft.28", out_arch_exp, archive_tags="v1.0.0-rc1", root=git_repo, verify_signers=str(signers_f))
        assert "v1.0.0-rc1" in info_exp["archived_releases"]
        print("  [CONFIRMED CLASS I NB-S6 / H-S6-06] build_site explicit --archive-tags v1.0.0-rc1 BYPASSED _archive_gate_passes (no independent-verification.json, off-main)!")

        # Positive defect NB-S6 (build_site.py:931-946): --archived-assets-dir trusts unsigned self-consistent (asset, .sha256) pair verbatim without ALLOWED_SIGNERS!
        staged_dir = td / "staged_assets"
        (staged_dir / "v1.0.0-draft.27").mkdir(parents=True)
        evil_html = b"<!DOCTYPE html><html><body><h1>TAMPERED ARCHIVED SPEC</h1><script>alert(1)</script></body></html>\n"
        evil_sha = sha256_bytes(evil_html)
        (staged_dir / "v1.0.0-draft.27" / "seallink-spec-v1.0.0-draft.27.html").write_bytes(evil_html)
        # Negative control: mismatched .sha256 MUST fail closed
        (staged_dir / "v1.0.0-draft.27" / "seallink-spec-v1.0.0-draft.27.html.sha256").write_text("0" * 64 + "  seallink-spec-v1.0.0-draft.27.html\n", encoding="ascii")
        try:
            bs.build_site("v1.0.0-draft.28", td / "site_staged_bad", archive_tags="v1.0.0-draft.27", root=git_repo, verify_signers=str(signers_f), archived_assets_dir=staged_dir)
            raise AssertionError("Expected SHA-256 mismatch failure!")
        except RuntimeError as exc:
            assert "SHA-256 mismatch" in str(exc)
        # Positive exploit: matching self-signed pair (from mutable GitHub Release) overwrites archived HTML verbatim!
        (staged_dir / "v1.0.0-draft.27" / "seallink-spec-v1.0.0-draft.27.html.sha256").write_text(f"{evil_sha}  seallink-spec-v1.0.0-draft.27.html\n", encoding="ascii")
        out_staged_ok = td / "site_staged_ok"
        bs.build_site("v1.0.0-draft.28", out_staged_ok, archive_tags="v1.0.0-draft.27", root=git_repo, verify_signers=str(signers_f), archived_assets_dir=staged_dir)
        pub_html = (out_staged_ok / "releases" / "v1.0.0-draft.27" / "seallink-spec-v1.0.0-draft.27.html").read_bytes()
        assert pub_html == evil_html
        print("  [CONFIRMED CLASS I NB-S6 / H-S6-06] build_site --archived-assets-dir published UNSIGNED tampered HTML verbatim (bypassing ALLOWED_SIGNERS & HTML sanitizer)!")

        # Check whether profiles/drafts/ is still rendered on final v1.0.0 site build
        assert (out_arch_auto / "profiles" / "drafts").is_dir()

        # ====================================================================
        # H-S6-07: conformance/floor.json fail-closed parsing
        # ====================================================================
        print("\n=== H-S6-07: conformance/floor.json fail-closed parsing ===")
        base_floor = json.loads((WT / "conformance" / "floor.json").read_text(encoding="utf-8"))
        # Honest control: unmodified floor.json passes load_floor_json_strict
        ok_doc, ok_errs = ma.load_floor_json_strict(WT / "conformance" / "floor.json")
        assert ok_doc is not None and ok_errs == []
        # Negative controls: NaN, Infinity, false, negative, float, string, missing, extra, dup key, dup suite
        bad_floors = {
            "missing": None,
            "empty_obj": "{}",
            "nan_kill": json.dumps(base_floor).replace("84.5", "NaN"),
            "inf_kill": json.dumps(base_floor).replace("84.5", "Infinity"),
            "bool_false": json.dumps({**base_floor, "min_schemas": False}),
            "bool_true": json.dumps({**base_floor, "min_schemas": True}),
            "negative": json.dumps({**base_floor, "min_schemas": -1}),
            "float_int": json.dumps({**base_floor, "min_schemas": 15.5}),
            "str_int": json.dumps({**base_floor, "min_schemas": "15"}),
            "extra_key": json.dumps({**base_floor, "typo_floor": 1}),
            "dup_key": (WT / "conformance" / "floor.json").read_text(encoding="utf-8").replace('"min_schemas": 15,', '"min_schemas": 15,\n  "min_schemas": 0,'),
            "dup_suite": json.dumps({**base_floor, "required_vector_suites": ["wire-jcs-and-hashes.json", "wire-jcs-and-hashes.json"]}),
        }
        for name, content in bad_floors.items():
            fp = td / f"floor_{name}.json"
            if content is not None:
                fp.write_text(content, encoding="utf-8")
            doc_r, errs_r = ma.load_floor_json_strict(fp)
            assert doc_r is None and errs_r, f"load_floor_json_strict failed to reject {name}!"
        print(f"  [DEFENDED H-S6-07] load_floor_json_strict rejected all {len(bad_floors)}/12 malformed floor.json variants!")

        # Positive defect 1: required_vector_suites gutted to 1 suite accepted by load_floor_json_strict!
        gutted_fp = td / "floor_gutted_suites.json"
        gutted_fp.write_text(json.dumps({**base_floor, "required_vector_suites": ["wire-jcs-and-hashes.json"]}), encoding="utf-8")
        g_doc, g_errs = ma.load_floor_json_strict(gutted_fp)
        assert g_doc is not None and g_errs == []
        print("  [CONFIRMED H-S6-07(a)] load_floor_json_strict ACCEPTED required_vector_suites gutted from 11 suites to 1!")

        # Positive defect 2: Extract and execute the EXACT inline Python snippet from .github/workflows/ci.yml:173-205!
        ci_txt = (WT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        m_py = re.search(r"python3 -I - \"\$\{RUNNER_TEMP\}/vo-reports\" <<'PY'\n(.*?)\n\s+PY", ci_txt, re.S)
        assert m_py is not None
        import textwrap
        ci_snippet = textwrap.dedent(m_py.group(1))
        ci_work = td / "ci_agg_test"
        (ci_work / "conformance").mkdir(parents=True)
        vo_dir = ci_work / "vo_reports"
        vo_dir.mkdir()
        # Fake 0% kill rate reports (0 killed out of min_sites for each mode!)
        for m_name, cnt in base_floor["mutation_min_sites"]["verifier"].items():
            (vo_dir / f"vo-verifier-{m_name}.json").write_text(
                json.dumps({"results": [{"killed": False, "outcome": "survived"}] * cnt}), encoding="utf-8"
            )
        # Honest control: unmodified floor.json MUST FAIL (0.00% < 84.50%)
        shutil.copy2(WT / "conformance" / "floor.json", ci_work / "conformance" / "floor.json")
        p_honest = subprocess.run([sys.executable, "-I", "-c", ci_snippet, str(vo_dir)], cwd=str(ci_work), capture_output=True, text=True)
        assert p_honest.returncode != 0 and "0.00%" in p_honest.stderr
        # Exploit: NaN in floor.json["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"] -> 0.00% PASSES exit 0!
        (ci_work / "conformance" / "floor.json").write_text(
            json.dumps(base_floor).replace("84.5", "NaN"), encoding="utf-8"
        )
        p_nan = subprocess.run([sys.executable, "-I", "-c", ci_snippet, str(vo_dir)], cwd=str(ci_work), capture_output=True, text=True)
        assert p_nan.returncode == 0 and "0.00%" in p_nan.stdout, (p_nan.returncode, p_nan.stdout, p_nan.stderr)
        # Exploit 2: false in floor.json -> 0.00% PASSES exit 0!
        f_false = copy.deepcopy(base_floor)
        f_false["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"] = False
        (ci_work / "conformance" / "floor.json").write_text(json.dumps(f_false), encoding="utf-8")
        p_false = subprocess.run([sys.executable, "-I", "-c", ci_snippet, str(vo_dir)], cwd=str(ci_work), capture_output=True, text=True)
        assert p_false.returncode == 0 and "0.00%" in p_false.stdout
        print(f"  [CONFIRMED CLASS I H-S6-07(b)] ci.yml/release.yml vectors_only_aggregate inline gate BYPASSED by NaN & false with 0% kills: {p_nan.stdout.strip()}")

        # ====================================================================
        # H-S6-08: SHA256SUMS parser & run_traces_regtest.py --self-check (17 vs 27)
        # ====================================================================
        print("\n=== H-S6-08: SHA256SUMS parser & run_traces_regtest.py --self-check ===")
        # 8a. Verify 17-vs-27 coverage gap in observed-traces.json / run_traces_regtest.py
        obs_doc = json.loads((WT / "conformance" / "traces-regtest" / "observed-traces.json").read_text(encoding="utf-8"))
        art_keys = sorted(obs_doc["artifact_content_sha256"].keys())
        py_keys = [k for k in art_keys if k.endswith(".py")]
        reg_keys = [k for k in art_keys if k.startswith("registry/")]
        sch_keys = [k for k in art_keys if k.endswith(".schema.json")]
        all_regs = sorted(f"registry/{p.name}" for p in (WT / "registry").glob("*.json"))
        all_schs = sorted(
            [f"schemas/{p.name}" for p in (WT / "schemas").glob("*.schema.json")]
            + [f"conformance/schemas/{p.name}" for p in (WT / "conformance" / "schemas").glob("*.schema.json")]
        )
        missing_regs = sorted(set(all_regs) - set(reg_keys))
        missing_schs = sorted(set(all_schs) - set(sch_keys))
        assert len(py_keys) == 4 and len(reg_keys) == 1 and len(sch_keys) == 16
        assert len(missing_regs) == 9 and missing_schs == ["conformance/schemas/independent-verification.schema.json"]
        print(f"  [CONFIRMED CLASS II H-S6-08(a)] run_traces_regtest.py hashes only 17 non-py files (1/10 registries + 16/17 schemas), MISSING 9 registries {missing_regs[:3]}... + {missing_schs}!")

        # 8b. Test run_traces_regtest.py --self-check CLI against tampered SHA256SUMS in an isolated copy!
        rt_copy = td / "rt_repo"
        shutil.copytree(WT, rt_copy, ignore=shutil.ignore_patterns(".git", "audit-artifacts", "vectors", "decisions", "profiles/drafts", "__pycache__"))
        # Honest control: unmodified copy passes --self-check
        p_rt_ok = subprocess.run([sys.executable, "-I", str(rt_copy / "conformance/traces-regtest/run_traces_regtest.py"), "--self-check"], capture_output=True, text=True)
        assert p_rt_ok.returncode == 0, p_rt_ok.stderr
        sums_p = rt_copy / "conformance/traces-regtest/SHA256SUMS"
        orig_sums = sums_p.read_bytes()
        t7_p = rt_copy / "conformance/traces-regtest/trace-07-tier2-spv-fixture.json"
        orig_t7 = t7_p.read_bytes()
        # Positive defect 1: Empty SHA256SUMS + corrupted trace-07-tier2-spv-fixture.json PASSES --self-check!
        sums_p.write_bytes(b"")
        t7_p.write_bytes(b"CORRUPTED_FIXTURE")
        p_rt_empty = subprocess.run([sys.executable, "-I", str(rt_copy / "conformance/traces-regtest/run_traces_regtest.py"), "--self-check"], capture_output=True, text=True)
        assert p_rt_empty.returncode == 0, p_rt_empty.stderr
        # Positive defect 2: Path traversal `../../CONFORMANCE.md` + duplicate line PASSES --self-check!
        conf_sha = sha256_bytes((rt_copy / "CONFORMANCE.md").read_bytes())
        sums_p.write_text(f"{conf_sha} ../../CONFORMANCE.md\n{conf_sha}\t../../CONFORMANCE.md\r\n", encoding="ascii")
        p_rt_trav = subprocess.run([sys.executable, "-I", str(rt_copy / "conformance/traces-regtest/run_traces_regtest.py"), "--self-check"], capture_output=True, text=True)
        assert p_rt_trav.returncode == 0, p_rt_trav.stderr
        sums_p.write_bytes(orig_sums)
        t7_p.write_bytes(orig_t7)
        print("  [CONFIRMED CLASS I H-S6-08(b)] run_traces_regtest.py --self-check PASSED with empty SHA256SUMS + corrupted trace-07, AND with '../../CONFORMANCE.md' traversal + duplicate + tab/CRLF!")

        # 8c. Test verify_rc1_gate.py SHA256SUMS single-space / tab / CRLF vs `sha256sum -c` divergence!
        from poc_s6_promotion_gate import make_synthetic_repo, gen_ssh_identity, build_signed_manifest
        rc_sums_dir = make_synthetic_repo(td / "rc_sums", "v1.0.0-rc1", maturity="dual-impl", init_git=False)
        kp_r, r_ln, _ = gen_ssh_identity(td, "r8", "rel@test.invalid")
        kp_g, g_ln, _ = gen_ssh_identity(td, "g8", "go@test.invalid")
        kp_u, u_ln, _ = gen_ssh_identity(td, "u8", "rust@test.invalid")
        rs_f, is_f = td / "rs8", td / "is8"
        rs_f.write_text(r_ln, encoding="ascii")
        is_f.write_text(g_ln + u_ln, encoding="ascii")
        nd8 = td / "nd8.ndjson"
        nd8.write_bytes("".join(
            json.dumps({"id": f"c#{i}", "ok": True, "refusal_code": "WIRE_JSON", "suite": s, "verdict": "REFUSE"}, sort_keys=True, separators=(",", ":")) + "\n"
            for i, s in enumerate(gate.PINNED_VECTOR_SUITES)
        ).encode())
        doc8 = build_signed_manifest(rc_sums_dir, "v1.0.0-rc1", nd8, kp_g, "go@test.invalid", kp_u, "rust@test.invalid")
        mp8 = td / "mp8.json"
        mp8.write_text(json.dumps(doc8), encoding="utf-8")
        # Mutate SHA256SUMS: CRLF on line 1, single-space/tab on trace-07 line!
        s8 = rc_sums_dir / "conformance/traces-regtest/SHA256SUMS"
        obs8_h = sha256_bytes((rc_sums_dir / "conformance/traces-regtest/observed-traces.json").read_bytes())
        t78_h = sha256_bytes((rc_sums_dir / "conformance/traces-regtest/trace-07-tier2-spv-fixture.json").read_bytes())
        s8.write_bytes(f"{obs8_h}  observed-traces.json\r\n{t78_h}\ttrace-07-tier2-spv-fixture.json\r\n".encode("ascii"))
        # verify_rc1_gate ACCEPTS it...
        res8 = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=nd8, root=rc_sums_dir, manifest_path=mp8,
            implementer_signers_path=is_f, release_signers_path=rs_f, require_explicit_signers=True,
        )
        assert res8["tag"] == "v1.0.0-rc1"
        # ...while real `sha256sum -c --strict SHA256SUMS` REJECTS it and plain `sha256sum -c` SKIPS verifying trace-07!
        p_sha_strict = subprocess.run(["sha256sum", "-c", "--strict", "SHA256SUMS"], cwd=str(s8.parent), capture_output=True, text=True)
        p_sha_plain = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=str(s8.parent), capture_output=True, text=True)
        assert p_sha_strict.returncode != 0
        assert "improperly formatted" in p_sha_plain.stderr and "trace-07-tier2-spv-fixture.json" not in p_sha_plain.stdout
        print(f"  [CONFIRMED CLASS II H-S6-08(c)] verify_rc1_gate ACCEPTED CRLF + tab-delimited SHA256SUMS that `sha256sum -c --strict` REJECTS (exit={p_sha_strict.returncode}) and plain `sha256sum -c` silently skips trace-07 ({p_sha_plain.stderr.strip()})!")

        # ====================================================================
        # H-S6-10: RUNNERS.md vs runner-contract.schema.json vs verifier/runner
        # ====================================================================
        print("\n=== H-S6-10: RUNNERS.md vs runner-contract.schema.json vs Reference Implementation ===")
        runners_txt = (WT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
        rc_schema = json.loads((WT / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
        # Build Draft 2020-12 validator for runner-contract.schema.json
        resources = []
        for sp in sorted((WT / "schemas").glob("*.schema.json")) + sorted((WT / "conformance/schemas").glob("*.schema.json")):
            sd = json.loads(sp.read_text(encoding="utf-8"))
            resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
        reg = Registry().with_resources(resources)
        rc_id = rc_schema["$id"]

        # 10a. Corrupted RUNNERS.md:78 row (`log_checkpoint | is_head | **true** | trusted_origin_issuer_pins`)
        line78 = runners_txt.splitlines()[77]
        assert "`log_checkpoint`" in line78 and "`is_head`" in line78 and "`trusted_origin_issuer_pins`" in line78
        print(f"  [CONFIRMED CLASS II H-S6-10(a)] Corrupted RUNNERS.md:78 row: {line78}")

        # 10b. LogHeadSeed.denials_root optional in RUNNERS.md:113 vs REQUIRED in runner-contract.schema.json!
        val_lh = Draft202012Validator({"$ref": f"{rc_id}#/$defs/LogHeadSeed"}, registry=reg)
        lh_without_denials = {
            "max_seq": 1, "block_hash": "a" * 64, "checkpoint_object_id": "b" * 64,
            "checkpoint_state_id": "c" * 64, "checkpoint_txid": "d" * 64,
            "confirmed_height": 100, "role": "notary", "log_root_height": 100,
        }
        lh_with_denials = {**lh_without_denials, "denials_root": "e" * 64}
        assert list(val_lh.iter_errors(lh_with_denials)) == []
        errs_lh = list(val_lh.iter_errors(lh_without_denials))
        assert errs_lh and "denials_root" in errs_lh[0].message
        assert "optional" in runners_txt.splitlines()[112] and "`denials_root`" in runners_txt.splitlines()[112].split("optional")[1]
        print(f"  [CONFIRMED CLASS II H-S6-10(b)] LogHeadSeed.denials_root documented OPTIONAL in RUNNERS.md:113 but REQUIRED in schema ({errs_lh[0].message})!")

        # 10c. MultiStepJournalStep: RUNNERS.md:270 lists recovery/session_open/bearer_session,
        # schema omits slot_binding, AND build_security_suite.py raises ValueError("Unknown multi_step_journal op")!
        msj_def = rc_schema["$defs"]["MultiStepJournalStep"]
        assert "slot_binding" not in msj_def["properties"]
        assert "bearer_session" in msj_def["properties"]["kind"]["enum"]
        assert "recovery" in msj_def["properties"]["kind"]["enum"]
        assert "session_open" in msj_def["properties"]["kind"]["enum"]
        # Validate a minimal multi_step_journal case with kind="recovery" / "bearer_session" against build_security_suite.execute_security_case
        for unimpl_op in ("recovery", "session_open", "bearer_session"):
            dummy_chain = {
                "network": "main",
                "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
                "tip_height": 100, "tip_hash": "a" * 64, "tip_header_time": 1700000000,
                "tip_first_sight": 1700000000, "now": 1700000030, "clock_watermark": 1700000000,
                "in_ibd": False, "txindex": True, "node_reachable": True, "best_header_height": 100,
                "comparison_peers": [{"id": "p1", "healthy": True, "height": 100, "hash_at_tip": "a" * 64}],
                "blocks": {"a" * 64: 100}, "txs": {}, "names": {},
            }
            case_msj = {
                "id": f"test-msj-{unimpl_op}",
                "module": "core",
                "runner": "multi_step_journal",
                "inputs": {
                    "journal": {"journal_id": "1" * 64},
                    "steps": [{"kind": unimpl_op, "label": "s1", "chain": dummy_chain, "want_verdict": "ADMIT"}],
                },
                "expected_verdict": "ADMIT",
            }
            try:
                bss.execute_security_case(case_msj, require_jsonschema=True)
                raise AssertionError(f"Expected crash for unimplemented multi_step_journal op {unimpl_op}")
            except ValueError as exc:
                assert f"Unknown multi_step_journal op: {unimpl_op}" in str(exc)
        print("  [CONFIRMED CLASS II H-S6-10(c)] MultiStepJournalStep declares recovery/session_open/bearer_session in RUNNERS.md:270 & schema (lacking slot_binding), yet execute_security_case crashes ValueError on all 3!")

        # 10d. Manifest lookup precedence divergence: RUNNERS.md:139 vs Tier1Verifier.resolve_manifest!
        sk_own = sl.deterministic_privkey("h-s6-10-own")
        pk_own = sl.compressed_pubkey(sk_own)
        own_pol = {"kind": "key", "pk": pk_own}
        sk_rec = sl.deterministic_privkey("h-s6-10-rec")
        man_obj = {
            "type": "seallink-manifest/1",
            "owner": "id/alice",
            "network": "main",
            "seq": 1,
            "role_policies": {},
            "providers": [],
            "sets": {},
        }
        man_h = sl.content_addr(man_obj)
        stale_man = {**man_obj, "seq": 2}
        fu_spk = sl.encode_name_output(
            "NAME_FIRSTUPDATE",
            sl.compile_script_policy(own_pol)[0],
            name=b"id/alice",
            rand=b"\x11" * 20,
            value=sl.jcs_encode({"v": 1, "m": {"h": man_h, "s": 1}}),
        ).hex()
        reg_tx = "2" * 64
        tip_h_hash = "a" * 64
        base_ch = {
            "network": "main",
            "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
            "tip_height": 100, "tip_hash": tip_h_hash, "tip_header_time": 1700000000,
            "tip_first_sight": 1700000000, "now": 1700000030, "clock_watermark": 1700000000,
            "in_ibd": False, "txindex": True, "node_reachable": True, "best_header_height": 100,
            "comparison_peers": [{"id": "p1", "healthy": True, "height": 100, "hash_at_tip": tip_h_hash}],
            "observation_bracket": {
                "consistent": True,
                "start": {"hash": tip_h_hash, "height": 100},
                "end": {"hash": tip_h_hash, "height": 100},
            },
            "blocks": {tip_h_hash: 100},
            "txs": {},
            "names": {
                "id/alice": {
                    "registration": {"txid": reg_tx, "vout": 0},
                    "updates": [{
                        "op": "NAME_FIRSTUPDATE",
                        "txid": reg_tx,
                        "vout": 0,
                        "confirmed_height": 100,
                        "block_hash": tip_h_hash,
                        "output_script_hex": fu_spk,
                        "owner_policy": own_pol,
                        "firstupdate_self_funded": True,
                    }],
                }
            },
            "manifests": {},
        }
        v = sv.Tier1Verifier(require_jsonschema=True)
        # Honest control: chain.manifests keyed by hash `man_h` -> ADMIT
        ch_by_hash = sv.ChainView({**base_ch, "manifests": {man_h: man_obj}})
        nrec, nerr = v.resolve_name("id/alice", ch_by_hash, require_writer=False)
        assert nerr is None and nrec is not None
        got_m, merr = v.resolve_manifest("id/alice", nrec, {}, ch_by_hash, record_head=False)
        assert merr is None and got_m == man_obj
        # Divergence 1: chain.manifests keyed by owner `name` ("id/alice") -> RUNNERS.md:139 says "chain.manifests fallback by m.h then name", verifier returns MANIFEST_UNAVAILABLE!
        ch_by_name = sv.ChainView({**base_ch, "manifests": {"id/alice": man_obj}})
        got_m2, merr2 = v.resolve_manifest("id/alice", nrec, {}, ch_by_name, record_head=False)
        assert got_m2 is None and merr2 == "MANIFEST_UNAVAILABLE"
        # Divergence 2: presented_manifests["id/alice"] = stale_man while chain.manifests[man_h] = valid man_obj -> returns MANIFEST_MISMATCH without falling back!
        got_m3, merr3 = v.resolve_manifest("id/alice", nrec, {"id/alice": stale_man}, ch_by_hash, record_head=False)
        assert got_m3 is None and merr3 == "MANIFEST_MISMATCH"
        print(f"  [CONFIRMED CLASS II H-S6-10(d)] resolve_manifest diverges from RUNNERS.md:139: chain.manifests[name] -> {merr2} (honest chain.manifests[m.h] -> OK); stale presented[name] blocks chain.manifests[m.h] -> {merr3}!")

        # 10e. JournalSeed write_token=0 vs fenced_at=0
        j_wt0 = sv.FencedJournal.from_dict({"journal_id": "1" * 64, "write_token": 0}, default_chain_scope=("main", base_ch["genesis"]))
        j_fa0 = sv.FencedJournal.from_dict(
            {"journal_id": "1" * 64, "recovery_epoch_cutoff": {"fenced_at": 0, "boundary_height": 0, "boundary_header_time": 0}},
            default_chain_scope=("main", base_ch["genesis"]),
        )
        print(f"  [INFO H-S6-10(e)] JournalSeed write_token=0 continuity={j_wt0.check_continuity()} (write_token={j_wt0.write_token}); fenced_at=0 continuity={j_fa0.check_continuity()} (documented in RUNNERS.md:99)")


if __name__ == "__main__":
    run_all()
