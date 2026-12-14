#!/usr/bin/env python3
"""Phase 2 Surface S6 Part 1 — Public-API / CLI empirical tests for H-S6-01..05, H-S6-09 & NB-S6 in verify_rc1_gate.py."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

WT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(WT / "tools"))

import seallink_verifier as sv
import verify_rc1_gate as gate
assert sv.jsonschema_available() is True, 'Draft 2020-12 jsonschema MUST be active'  # noqa: E402


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def make_synthetic_repo(base: Path, dst_tag: str, *, maturity: str = "dual-impl", init_git: bool = False) -> Path:
    """Create a minimal complete 41-normative + 11-vector + traces synthetic repo at dst_tag."""
    dst_bare = dst_tag[1:]
    cur_conf = (WT / "CONFORMANCE.md").read_text(encoding="utf-8")
    src_bare = gate.MD_VERSION_LINE_RE.search(cur_conf).group(2)
    src_tag = f"v{src_bare}"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    for rel in gate.PINNED_NORMATIVE_FILES:
        raw = (WT / rel).read_bytes()
        relabeled = gate.relabel(rel, raw, src_tag, dst_tag)
        if rel in gate.PINNED_MATURITY_DOCS:
            txt = relabeled.decode("utf-8")
            txt = gate.MD_MATURITY_LINE_RE.sub(
                lambda m: m.group(1) + maturity + m.group(3) + m.group(0)[m.end(3) - m.start(0):],
                txt,
                count=1,
            )
            relabeled = txt.encode("utf-8")
        dp = base / rel
        dp.parent.mkdir(parents=True, exist_ok=True)
        dp.write_bytes(relabeled)
    # GUIDE-01
    g1_src = WT / "guides" / "GUIDE-01-custody-and-signers.md"
    g1_dst = base / "guides" / "GUIDE-01-custody-and-signers.md"
    g1_dst.parent.mkdir(parents=True, exist_ok=True)
    g1_txt = gate.MD_VERSION_LINE_RE.sub(rf"\g<1>{dst_bare}\g<3>", g1_src.read_text(encoding="utf-8"), count=1)
    g1_dst.write_bytes(g1_txt.encode("utf-8"))
    # README & CHANGELOG
    (base / "README.md").write_text("# SealLink\n", encoding="utf-8")
    (base / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    # 11 vector files (deterministic stubs)
    for vn in gate.PINNED_VECTOR_SUITES:
        vp = base / "vectors" / vn
        vp.parent.mkdir(parents=True, exist_ok=True)
        vp.write_bytes(f'{{"suite":"{vn}","version":"1.0.0-rc1"}}\n'.encode("utf-8"))
    # traces-regtest
    tr = base / "conformance" / "traces-regtest"
    tr.mkdir(parents=True, exist_ok=True)
    obs_b = b'{"spec_version":"1.0.0-rc1"}\n'
    t7_b = b'{"fixture":"trace-07"}\n'
    (tr / "observed-traces.json").write_bytes(obs_b)
    (tr / "trace-07-tier2-spv-fixture.json").write_bytes(t7_b)
    (tr / "SHA256SUMS").write_text(
        f"{sha256_bytes(obs_b)}  observed-traces.json\n{sha256_bytes(t7_b)}  trace-07-tier2-spv-fixture.json\n",
        encoding="ascii",
    )
    if init_git:
        subprocess.run(["git", "init", "-q"], cwd=str(base), check=True)
        subprocess.run(["git", "config", "user.email", "audit@test.invalid"], cwd=str(base), check=True)
        subprocess.run(["git", "config", "user.name", "Audit"], cwd=str(base), check=True)
        subprocess.run(["git", "add", "."], cwd=str(base), check=True)
        subprocess.run(["git", "commit", "-q", "-m", f"init {dst_tag}"], cwd=str(base), check=True)
    return base


def gen_ssh_identity(scratch: Path, name: str, principal: str) -> tuple[Path, str, str]:
    kp = scratch / f"key_{name}"
    if kp.exists():
        kp.unlink()
    if kp.with_suffix(".pub").exists():
        kp.with_suffix(".pub").unlink()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(kp)], check=True)
    ktype, kblob, *_ = kp.with_suffix(".pub").read_text(encoding="ascii").split()
    return kp, f"{principal} {ktype} {kblob}\n", kblob


def build_signed_manifest(
    root: Path,
    tag: str,
    ndjson_path: Path,
    go_key: Path,
    go_princ: str,
    rust_key: Path,
    rust_princ: str,
    *,
    go_commit: str | None = None,
    rust_commit: str | None = None,
    toolchain: str = "synthetic-1.0",
) -> dict:
    v_tree, v_suites = gate.compute_vectors_digests(root)
    obs = (root / "conformance" / "traces-regtest" / "observed-traces.json").read_bytes()
    nd_b = ndjson_path.read_bytes()
    nd_sha = sha256_bytes(nd_b)
    total_cases = len(nd_b[:-1].split(b"\n")) if nd_b.endswith(b"\n") else len(nd_b.splitlines())
    common = dict(
        tag=tag,
        normative_tree_sha256=gate.compute_normative_tree_sha256(root),
        normative_content_sha256=gate.compute_normative_content_sha256(root, tag),
        vectors_tree_sha256=v_tree,
        live_traces_sha256=sha256_bytes(obs),
    )
    entries = []
    for lang, kp, princ, commit in (
        ("go", go_key, go_princ, go_commit or sha256_bytes(b"go-commit")[:40]),
        ("rust", rust_key, rust_princ, rust_commit or sha256_bytes(b"rust-commit")[:40]),
    ):
        attrs = dict(
            language=lang,
            repo_commit=commit,
            toolchain=toolchain,
            total_cases=total_cases,
            canonical_ndjson_sha256=nd_sha,
        )
        payload = gate.canonical_attestation_payload(**common, **attrs)
        sig = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-n", gate.ATTESTATION_NAMESPACE, "-f", str(kp)],
            input=payload,
            check=True,
            capture_output=True,
        ).stdout.decode("ascii")
        entries.append(
            dict(**attrs, status="pass", attestation_principal=princ, attestation_sig=sig)
        )
    return dict(**common, vector_suite_sha256=v_suites, implementations=entries)


def run_all() -> None:
    with tempfile.TemporaryDirectory(prefix="p2-s6-part1-") as td_s:
        td = Path(td_s)

        print("=== H-S6-01: Bijective <RELEASE_TAG> Normalization in Normative JSON ===")
        # 1a. Verify core BUG-009/BUG-027 defenses (negative controls: non-$ref URL, nested $id, \u003c, \/)
        cs_rel = "conformance/schemas/chainview.schema.json"
        u = "https://seallink.org/releases/v1.0.0-rc1/"
        good_cs = (
            '{"$id":"' + u + cs_rel + '",'
            '"a":{"$ref":"' + u + 'schemas/common.schema.json#/$defs/Hex64"}}\n'
        ).encode()
        assert gate.normalize_normative_file(cs_rel, good_cs, "v1.0.0-rc1") == good_cs.replace(b"v1.0.0-rc1", b"<RELEASE_TAG>")
        for lbl, bad_raw in (
            ("const release URL", ('{"$id":"' + u + cs_rel + '","a":{"$ref":"' + u + 'schemas/common.schema.json"},"const":"' + u + 'schemas/x"}\n').encode()),
            ("nested $id", ('{"$id":"' + u + cs_rel + '","a":{"$ref":"' + u + 'schemas/common.schema.json"},"b":{"$id":"x"}}\n').encode()),
            ("unicode escape <RELEASE_TAG>", ('{"$id":"' + u + cs_rel + '","a":{"$ref":"' + u + 'schemas/common.schema.json"},"description":"\\u003cRELEASE_TAG\\u003e"}\n').encode()),
            ("escaped slash in $ref", ('{"$id":"' + u + cs_rel + '","a":{"$ref":"https:\\/\\/seallink.org\\/releases\\/v1.0.0-rc1\\/schemas\\/common.schema.json"}}\n').encode()),
        ):
            try:
                gate.normalize_normative_file(cs_rel, bad_raw, "v1.0.0-rc1")
                raise AssertionError(f"Expected rejection for {lbl}")
            except RuntimeError as exc:
                print(f"  [DEFENDED] {lbl}: {exc}")

        # 1b. PROBE NEW EDGE CASES on H-S6-01:
        # (i) Non-schema instance literal `"const": {"$ref": "https://seallink.org/releases/v1.0.0-rc1/schemas/foo"}`
        const_ref_rc = (
            '{"$id":"' + u + cs_rel + '",'
            '"a":{"$ref":"' + u + 'schemas/common.schema.json#/$defs/Hex64"},'
            '"properties":{"x":{"const":{"$ref":"' + u + 'schemas/mutated_literal"}}}}\n'
        ).encode()
        const_ref_fin = const_ref_rc.replace(b"v1.0.0-rc1", b"v1.0.0")
        n_rc = gate.normalize_normative_file(cs_rel, const_ref_rc, "v1.0.0-rc1")
        n_fin = gate.normalize_normative_file(cs_rel, const_ref_fin, "v1.0.0")
        assert n_rc == n_fin
        assert gate.relabel(cs_rel, const_ref_rc, "v1.0.0-rc1", "v1.0.0") == const_ref_fin
        assert gate.relabel(cs_rel, const_ref_fin, "v1.0.0", "v1.0.0-rc1") == const_ref_rc
        print("  [FINDING H-S6-01 / NB-1] const:{\"$ref\":...} instance literal mutated across RC->Final with identical normative_content_sha256!")

        # (ii) Escaped "$ref" key (`"\u0024ref"`) accepted (asymmetric with `"\u0024id"` rejection!)
        esc_ref_rc = (
            '{"$id":"' + u + cs_rel + '",'
            '"a":{"\\u0024ref":"' + u + 'schemas/common.schema.json#/$defs/Hex64"}}\n'
        ).encode()
        n_esc = gate.normalize_normative_file(cs_rel, esc_ref_rc, "v1.0.0-rc1")
        assert b"<RELEASE_TAG>" in n_esc
        print("  [FINDING H-S6-01 / NB-2] Escaped \\u0024ref key accepted (whereas \\u0024id is rejected)!")

        # (iii) Duplicate root `$id` with non-string first value (`"$id": null, "$id": "..."`) accepted!
        dup_id_raw = (
            '{"$id":null,"$id":"https://seallink.org/releases/v1.0.0-rc1/schemas/common.schema.json"}\n'
        ).encode()
        n_dupid = gate.normalize_normative_file("schemas/common.schema.json", dup_id_raw, "v1.0.0-rc1")
        assert b'"$id":null' in n_dupid and b"<RELEASE_TAG>" in n_dupid
        print("  [FINDING H-S6-01 / NB-3] Duplicate root $id (null + valid string) accepted by normalize_normative_file (no duplicate-key hook)!")

        # (iv) Duplicate root `"version"` in registry/*.json (`"version": "0.0.0", "version": "1.0.0-rc1"`) accepted!
        dup_reg = b'{\n  "version": "0.0.0",\n  "version": "1.0.0-rc1"\n}\n'
        n_dupreg = gate.normalize_normative_file("registry/actions.json", dup_reg, "v1.0.0-rc1")
        assert b'"version": "0.0.0"' in n_dupreg and b'"version": "<RELEASE_VERSION>"' in n_dupreg
        print("  [FINDING H-S6-01 / NB-4] Duplicate root version in registry/*.json accepted!")

        # (v) Compact registry JSON rejected by REG_VERSION_LINE_RE (fail-closed)
        try:
            gate.normalize_normative_file("registry/actions.json", b'{"version":"1.0.0-rc1"}\n', "v1.0.0-rc1")
            raise AssertionError("Expected compact registry rejection")
        except RuntimeError as exc:
            print(f"  [INFO] Compact registry JSON rejected fail-closed: {exc}")

        print("\n=== H-S6-02: Markdown Placeholder-Line Swap & GUIDE-01 Allowlist ===")
        for lbl, md_raw in (
            ("placeholder swap line", b"- **Version:** `1.0.0-rc1`\n\n- **Version:** `<RELEASE_VERSION>`\n"),
            ("RUNNERS placeholder line 1", b"# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)\n- **Version:** `1.0.0-rc1`\n"),
        ):
            rel_t = "vectors/RUNNERS.md" if "RUNNERS" in lbl else "CONFORMANCE.md"
            try:
                gate.normalize_normative_file(rel_t, md_raw, "v1.0.0-rc1")
                raise AssertionError(f"Expected rejection for {lbl}")
            except RuntimeError as exc:
                print(f"  [DEFENDED] {lbl}: {exc}")
        # Check CRLF on vectors/RUNNERS.md line 1 in normalize_normative_file vs relabel
        run_lf = b"# SealLink Conformance Vector Runner Contract (`v1.0.0-rc1`)\n- **Version:** `1.0.0-rc1`\n"
        run_crlf = b"# SealLink Conformance Vector Runner Contract (`v1.0.0-rc1`)\r\n- **Version:** `1.0.0-rc1`\n"
        norm_lf = gate.normalize_normative_file("vectors/RUNNERS.md", run_lf, "v1.0.0-rc1")
        norm_crlf = gate.normalize_normative_file("vectors/RUNNERS.md", run_crlf, "v1.0.0-rc1")
        print(f"  [INFO] RUNNERS line-1 CRLF collapses in normalize_normative_file: norm_lf==norm_crlf -> {norm_lf == norm_crlf}, relabel preserves CR -> {b'\\r' in gate.relabel('vectors/RUNNERS.md', run_crlf, 'v1.0.0-rc1', 'v1.0.0')}")

        print("\n=== H-S6-03: --promoted-from, Tag Classification, Unsigned RC DoS ===")
        # Check draft/RC tag classification
        for bad_tag in ("v1.0.0-rc1-draft.1", "v1.0.0-rc0", "v1.0.0-rc01", "v1.0.0-rc.0"):
            rc_p = subprocess.run(
                [sys.executable, "-I", str(WT / "tools" / "verify_rc1_gate.py"), "--skip-if-draft", "--tag", bad_tag, "--ndjson", str(td / "missing.ndjson")],
                capture_output=True, text=True,
            )
            assert rc_p.returncode != 0, f"Unexpectedly accepted/skipped {bad_tag}: {rc_p.stdout} {rc_p.stderr}"
            print(f"  [DEFENDED] --skip-if-draft does NOT skip {bad_tag}: exit={rc_p.returncode}")
        # Check v1.0.0-draft.0 (leading/zero draft number!)
        rc_d0 = subprocess.run(
            [sys.executable, "-I", str(WT / "tools" / "verify_rc1_gate.py"), "--skip-if-draft", "--tag", "v1.0.0-draft.0", "--ndjson", str(td / "missing.ndjson")],
            capture_output=True, text=True,
        )
        print(f"  [INFO] --skip-if-draft on v1.0.0-draft.0: exit={rc_d0.returncode} ({rc_d0.stdout.strip()})")
        # Check select_latest_rc_tag with unsigned higher tag v1.0.0-rc999 (positive DoS demonstration)
        chosen_honest = gate.select_latest_rc_tag("v1.0.0", ["v1.0.0-rc1"])
        chosen_spoofed = gate.select_latest_rc_tag("v1.0.0", ["v1.0.0-rc1", "v1.0.0-rc999"])
        assert chosen_honest == "v1.0.0-rc1" and chosen_spoofed == "v1.0.0-rc999"
        print(f"  [CONFIRMED H-S6-03(3)] select_latest_rc_tag selects unverified highest tag: honest={chosen_honest}, with unsigned rc999={chosen_spoofed}")

        print("\n=== H-S6-04, H-S6-05, H-S6-09: Full Synthetic Gate (ok:false, duplicate rows, leading-dash principal, chain-tested, duplicate JSON keys, SSHSIG reserved) ===")
        rc_dir = make_synthetic_repo(td / "rc1", "v1.0.0-rc1", maturity="dual-impl", init_git=True)
        kp_rel, rel_line, _ = gen_ssh_identity(td, "rel", "rel@test.invalid")
        kp_go, go_line, go_b64 = gen_ssh_identity(td, "go", "go@test.invalid")
        kp_rust, rust_line, rust_b64 = gen_ssh_identity(td, "rust", "rust@test.invalid")
        rel_signers = td / "ALLOWED_SIGNERS"
        imp_signers = td / "implementer-signers"
        rel_signers.write_text(rel_line, encoding="ascii")
        imp_signers.write_text(go_line + rust_line, encoding="ascii")

        # Good NDJSON (honest control)
        good_nd_path = td / "good.ndjson"
        good_nd_bytes = "".join(
            json.dumps({"id": f"case#{i}", "ok": True, "refusal_code": "WIRE_JSON", "suite": s, "verdict": "REFUSE"}, sort_keys=True, separators=(",", ":")) + "\n"
            for i, s in enumerate(gate.PINNED_VECTOR_SUITES)
        ).encode("utf-8")
        good_nd_path.write_bytes(good_nd_bytes)
        good_doc = build_signed_manifest(rc_dir, "v1.0.0-rc1", good_nd_path, kp_go, "go@test.invalid", kp_rust, "rust@test.invalid")
        good_mp = td / "good_manifest.json"
        good_mp.write_text(json.dumps(good_doc), encoding="utf-8")
        res_ok = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=good_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_ok["tag"] == "v1.0.0-rc1"
        print("  [HONEST CONTROL] Valid RC1 manifest + ok:true NDJSON PASSED verify_rc1_gate.")

        # --- H-S6-09 POSITIVE EXPLOIT 1: 100% FAILING (`ok: false`) NDJSON ACCEPTED BY verify_rc1_gate! ---
        fail_nd_path = td / "all_false.ndjson"
        fail_nd_bytes = "".join(
            json.dumps({"id": f"case#{i}", "ok": False, "refusal_code": "WIRE_JSON", "suite": s, "verdict": "REFUSE"}, sort_keys=True, separators=(",", ":")) + "\n"
            for i, s in enumerate(gate.PINNED_VECTOR_SUITES)
        ).encode("utf-8")
        fail_nd_path.write_bytes(fail_nd_bytes)
        fail_doc = build_signed_manifest(rc_dir, "v1.0.0-rc1", fail_nd_path, kp_go, "go@test.invalid", kp_rust, "rust@test.invalid")
        fail_mp = td / "fail_manifest.json"
        fail_mp.write_text(json.dumps(fail_doc), encoding="utf-8")
        res_fail_nd = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=fail_nd_path, root=rc_dir, manifest_path=fail_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_fail_nd["py_total"] == 11
        print("  [CONFIRMED CLASS I H-S6-09(1)] verify_rc1_gate ACCEPTED 100% FAILING (ok:false) NDJSON transcript!")

        # --- H-S6-09 POSITIVE EXPLOIT 2: DUPLICATE (suite, id) + OUT-OF-ORDER SUITES ACCEPTED BY verify_rc1_gate! ---
        dup_nd_path = td / "dup_unsorted.ndjson"
        dup_rows = [
            {"id": "dup#0", "ok": True, "refusal_code": "WIRE_JSON", "suite": s, "verdict": "REFUSE"}
            for s in reversed(gate.PINNED_VECTOR_SUITES)
        ] + [
            {"id": "dup#0", "ok": True, "refusal_code": "WIRE_JSON", "suite": gate.PINNED_VECTOR_SUITES[0], "verdict": "REFUSE"}
        ] * 50
        dup_nd_path.write_bytes("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in dup_rows).encode("utf-8"))
        dup_doc = build_signed_manifest(rc_dir, "v1.0.0-rc1", dup_nd_path, kp_go, "go@test.invalid", kp_rust, "rust@test.invalid")
        dup_mp = td / "dup_manifest.json"
        dup_mp.write_text(json.dumps(dup_doc), encoding="utf-8")
        res_dup_nd = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=dup_nd_path, root=rc_dir, manifest_path=dup_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_dup_nd["py_total"] == 61
        print("  [CONFIRMED CLASS I H-S6-09(2)] verify_rc1_gate ACCEPTED reverse-ordered suites + 51 duplicate (suite,id) rows!")

        # --- H-S6-04 POSITIVE DEFECT: Unverified `chain-tested` accepted with zero mainnet evidence + identical Go/Rust repo_commit ---
        ct_dir = make_synthetic_repo(td / "rc1_ct", "v1.0.0-rc1", maturity="chain-tested", init_git=True)
        same_commit = "1234567890abcdef" * 2 + "12345678"
        ct_doc = build_signed_manifest(
            ct_dir, "v1.0.0-rc1", good_nd_path, kp_go, "go@test.invalid", kp_rust, "rust@test.invalid",
            go_commit=same_commit, rust_commit=same_commit,
        )
        ct_mp = td / "ct_manifest.json"
        ct_mp.write_text(json.dumps(ct_doc), encoding="utf-8")
        res_ct = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=ct_dir, manifest_path=ct_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_ct["tag"] == "v1.0.0-rc1"
        print("  [CONFIRMED CLASS II H-S6-04] verify_rc1_gate ACCEPTED 11/11 `chain-tested` with ZERO mainnet evidence + identical Go/Rust repo_commit!")

        # --- NB-S6 Duplicate JSON key in independent-verification.json accepted! ---
        dup_json_txt = good_mp.read_text(encoding="utf-8").replace(
            '{"tag":', '{"tag":"v9.9.9-spoof","tag":', 1
        )
        dup_json_mp = td / "dup_key_manifest.json"
        dup_json_mp.write_text(dup_json_txt, encoding="utf-8")
        res_dup_k = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=dup_json_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_dup_k["tag"] == "v1.0.0-rc1"
        print("  [CONFIRMED NB-S6] verify_rc1_gate ACCEPTED duplicate top-level 'tag' key in independent-verification.json!")

        # --- H-S6-05: Leading-dash principal (`-f` / `-evil`) & SSHSIG non-empty reserved / non-canonical base64 ---
        kp_dash, dash_line, _ = gen_ssh_identity(td, "dash", "-f")
        imp_dash = td / "imp_dash"
        imp_dash.write_text(dash_line + rust_line, encoding="ascii")
        dash_doc = build_signed_manifest(rc_dir, "v1.0.0-rc1", good_nd_path, kp_dash, "-f", kp_rust, "rust@test.invalid")
        dash_mp = td / "dash_manifest.json"
        dash_mp.write_text(json.dumps(dash_doc), encoding="utf-8")
        try:
            res_dash = gate.verify_rc1_gate(
                tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=dash_mp,
                implementer_signers_path=imp_dash, release_signers_path=rel_signers, require_explicit_signers=True,
            )
            print(f"  [INFO H-S6-05] Leading-dash principal '-f' verified cleanly without flag injection: {res_dash['verified_principals']}")
        except RuntimeError as exc:
            print(f"  [DEFENDED H-S6-05] Leading-dash principal '-f' rejected: {exc}")

        # Test SSHSIG non-empty reserved field against verify_rc1_gate
        go_sig_armored = good_doc["implementations"][0]["attestation_sig"]
        sig_lines = [ln.strip() for ln in go_sig_armored.strip().splitlines() if ln.strip()]
        sig_raw = base64.b64decode("".join(sig_lines[1:-1]))
        # Parse fields: magic(6) + ver(4) + pubkey + ns + reserved + hash_alg + sig_blob
        off = 10
        fields = []
        for _ in range(5):
            (slen,) = struct.unpack_from(">I", sig_raw, off)
            off += 4
            fields.append(sig_raw[off : off + slen])
            off += slen
        assert fields[2] == b"", f"Expected empty reserved, got {fields[2]!r}"
        tampered_raw = sig_raw[:10] + ssh_str(fields[0]) + ssh_str(fields[1]) + ssh_str(b"NONEMPTY") + ssh_str(fields[3]) + ssh_str(fields[4])
        tampered_b64 = base64.b64encode(tampered_raw).decode("ascii")
        tampered_armored = "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(tampered_b64[i:i+70] for i in range(0, len(tampered_b64), 70)) + "\n-----END SSH SIGNATURE-----\n"
        resv_doc = copy.deepcopy(good_doc)
        resv_doc["implementations"][0]["attestation_sig"] = tampered_armored
        resv_mp = td / "resv_manifest.json"
        resv_mp.write_text(json.dumps(resv_doc), encoding="utf-8")
        res_resv = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=resv_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_resv["tag"] == "v1.0.0-rc1"
        assert tampered_armored != go_sig_armored
        print("  [CONFIRMED CLASS I H-S6-05(3)] SSHSIG malleability: mutated non-empty reserved=b'NONEMPTY' (NO private key!) ACCEPTED by verify_rc1_gate + ssh-keygen!")

        # Test H-S6-05: Duplicate principal lines with second line colliding with ALLOWED_SIGNERS
        imp_dup_p = td / "imp_dup_p"
        imp_dup_p.write_text(go_line + rust_line + rel_line.replace("rel@test.invalid", "go@test.invalid"), encoding="ascii")
        try:
            gate.verify_rc1_gate(
                tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=good_mp,
                implementer_signers_path=imp_dup_p, release_signers_path=rel_signers, require_explicit_signers=True,
            )
            raise AssertionError("Duplicate-principal shadowing bypassed ALLOWED_SIGNERS check!")
        except RuntimeError as exc:
            print(f"  [DEFENDED H-S6-05] Duplicate-principal ALLOWED_SIGNERS collision rejected: {exc}")

        # Test H-S6-05: SEC1 compressed P-256 point rejected
        p256_comp = b"\x02" + (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296).to_bytes(32, "big")
        ec_comp_blob = ssh_str(b"ecdsa-sha2-nistp256") + ssh_str(b"nistp256") + ssh_str(p256_comp)
        comp_signers = td / "comp_signers"
        comp_signers.write_text(f"go@test.invalid ecdsa-sha2-nistp256 {base64.b64encode(ec_comp_blob).decode('ascii')}\n", encoding="ascii")
        try:
            gate.parse_ssh_allowed_signers(comp_signers, "comp_signers")
            raise AssertionError("Compressed SEC1 point accepted!")
        except RuntimeError as exc:
            print(f"  [DEFENDED H-S6-05] Compressed SEC1 P-256 point rejected: {exc}")

        # Test H-S6-06(1): Non-ASCII & `<>&` toolchain attestation payload (no HTML escaping, ensure_ascii=False!)
        special_tc = "go1.24.0 <linux>&amd64 café"
        tc_doc = build_signed_manifest(
            rc_dir, "v1.0.0-rc1", good_nd_path, kp_go, "go@test.invalid", kp_rust, "rust@test.invalid",
            toolchain=special_tc,
        )
        tc_mp = td / "tc_manifest.json"
        tc_mp.write_text(json.dumps(tc_doc, ensure_ascii=False), encoding="utf-8")
        res_tc = gate.verify_rc1_gate(
            tag="v1.0.0-rc1", ndjson_path=good_nd_path, root=rc_dir, manifest_path=tc_mp,
            implementer_signers_path=imp_signers, release_signers_path=rel_signers, require_explicit_signers=True,
        )
        assert res_tc["tag"] == "v1.0.0-rc1"
        p_check = gate.canonical_attestation_payload(
            tag="v1.0.0-rc1", language="go", repo_commit="a1"*20, toolchain=special_tc,
            total_cases=11, canonical_ndjson_sha256="1"*64, normative_tree_sha256="2"*64,
            normative_content_sha256="3"*64, vectors_tree_sha256="4"*64, live_traces_sha256="5"*64,
        )
        assert special_tc.encode("utf-8") in p_check and b"\\u003c" not in p_check
        print("  [DEFENDED H-S6-06(1)] canonical_attestation_payload preserves raw UTF-8 and <>& with zero HTML escaping!")


if __name__ == "__main__":
    run_all()
