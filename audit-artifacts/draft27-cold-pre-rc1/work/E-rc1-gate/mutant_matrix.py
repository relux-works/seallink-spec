"""Targeted manual mutants of tools/verify_rc1_gate.py: is each contract check killed by the gate's own
--self-test, and by this harness's scenarios? (Scratch copies only; tools/mutation_audit.py is NOT used.)

Usage: python -I mutant_matrix.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1_gate_dryrun27 as D  # noqa: E402
import rc1_gate_sweep27 as S  # noqa: E402
import scenarios27  # noqa: E402,F401

MUTANTS: list[tuple[str, str, str, list[str]]] = [
    ("M01-distinct-principals-off", "    if p_go == p_rust:\n", "    if False:\n", ["I-same-principal-go-and-rust"]),
    ("M02-distinct-keys-off", '    if verified_pubkeys["go"] == verified_pubkeys["rust"] or go_canon == rust_canon:\n', "    if False:\n",
     ["I-same-key-two-principals", "K-sk-ed25519-alias-of-go-key-as-rust"]),
    ("M03-signing-key-vs-ALLOWED_SIGNERS-off", '    if (\n        verified_pubkeys["go"] in rel_keys\n', '    if False and (\n        verified_pubkeys["go"] in rel_keys\n',
     ["K-release-key-as-rust-signer"]),
    ("M04-signer-file-separation-off", "    if (rel_keys & imp_keys) or (rel_canon & imp_canon):\n", "    if False:\n",
     ["K-release-key-listed-third-unused", "K-release-key-as-rust-signer"]),
    ("M05-principal-keyset-disjoint-off", "    if not imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust]) or not go_princ_canon.isdisjoint(rust_princ_canon):\n",
     "    if False:\n", ["I-go-key-also-listed-under-rust", "K-sk-ed25519-alias-listed-not-used"]),
    ("M06-rc-manifest-reverify-off", "            require_rc_manifest=True,\n        )\n\n    return {", "            require_rc_manifest=False,\n        )\n\n    return {",
     ["PR-rc-corrupted-attestation-signature", "PR-rc-manifest-tag-wrong"]),
    ("M07-maturity-off", "    _verify_maturity_headers(root, tag)\n    if require_explicit_signers", "    pass\n    if require_explicit_signers",
     ["M-rc-0of11", "M-rc-10of11"]),
    ("M08-rc-whole-tree-scan-off", "    if not DRAFT_TAG_RE.fullmatch(tag):\n        _scan_whole_tree(root, f\"tag {tag}\")\n",
     "    if False:\n        _scan_whole_tree(root, f\"tag {tag}\")\n", ["T-rc-gitlink-vendor", "T-rc-symlink-root"]),
    ("M09-total-cases-off", "        if isinstance(tot_c, bool) or not isinstance(tot_c, int) or tot_c != py_total:\n", "        if False:\n",
     ["A-total-cases-mismatch-signed-consistently", "A-total-cases-float"]),
    ("M10-ndjson-parity-off", '        if ent.get("canonical_ndjson_sha256") != py_nd_sha:\n', "        if False:\n", ["A-entry-ndjson-sha-differs", "A-entry-ndjson-field-differs-signature-over-live"]),
    ("M11-vectors-tree-off", '    if doc.get("vectors_tree_sha256") != exp_vec_tree_sha:\n', "    if False:\n", ["A-manifest-wrong-vectors_tree_sha256"]),
    ("M12-promo-byte-diffs-off", "    if byte_diffs:\n", "    if False:\n", ["PR-tools-speclint-comment", "PR-floor-json-whitespace"]),
    ("M13-promo-mode-diffs-off", "    if mode_diffs:\n", "    if False:\n", ["PR-mode-readme-755", "PR-mode-tools-seallink_ref-100644-to-100755"]),
    ("M14-promo-added-removed-off", "    if disallowed_added or removed_all:\n", "    if False:\n", ["PR-tools-new-py", "PR-rename-slip-template"]),
    ("M15-promo-guide01-off", "    if _GUIDE01_REL in cur_tree or _GUIDE01_REL in rc_tree:\n", "    if False:\n", ["PR-guide01-prose", "PR-guide01-stale-version"]),
    ("M16-manifest-schema-off", "    _validate_manifest_schema(root, doc)\n\n    if doc.get(\"tag\")", "    pass\n\n    if doc.get(\"tag\")",
     ["A-manifest-top-extra-field", "A-manifest-entry-extra-field"]),
    ("M17-manifest-tag-off", '    if doc.get("tag") != tag:\n', "    if False:\n", ["A-manifest-tag-wrong"]),
    ("M18-ed25519-prime-order-off", "    if not _ed_is_identity(_ed_mul(pt, _ED_L)):\n", "    if False:\n",
     ["K-ed25519-go-plus-T-order8-as-third", "K-ed25519-go-plus-T8-as-rust"]),
    ("M19-ssh-keygen-verify-result-ignored", "        if proc.returncode != 0:\n            err_msg", "        if False:\n            err_msg",
     ["A-payload-tag-wrong", "A-corrupted-armor-byte-in-signature"]),
    ("M20-control-byte-filter-off", "        if bval not in (0x09, 0x0A) and not (0x20 <= bval <= 0x7E):\n", "        if False:\n",
     ["S-cr-hidden-after-comment", "S-vt-hidden-after-comment", "S-nbsp-separator", "S-bel-inside-comment-line", "S-cr-at-end-of-comment-line"]),
    ("M21-final-requires-promoted-from-off", "    if FINAL_TAG_RE.fullmatch(tag) and promoted_from is None and not allow_unpromoted_test:\n", "    if False:\n",
     ["PR-omit-promoted-from"]),
    ("M22-ref-count-check-off", "            if ref_count < 1:\n", "            if False:\n", ["N-rc-conformance-ref-count0"]),
    ("M23-promo-vectors-off", "    if cur_vec_sha != rc_vec_sha or cur_suites != rc_suites:\n", "    if False:\n",
     ["PR-vector-trailing-newline", "PR-vector-version-label-bumped"]),
    ("M24-normative-content-diff-off", "    if diff_files:\n", "    if False:\n", ["PR-spec03-prose-1char", "PR-open-questions-prose"]),
    ("M25-wildcard-check-off", '        if any(ch in line for ch in ("*", "?", "!")):\n', "        if False:\n", ["S-wildcard-star", "S-negation"]),
]


SUBSUMED = {
    "M01-distinct-principals-off": "outcome-equivalent: p_go == p_rust makes imp_by_princ[p_go] == imp_by_princ[p_rust], so the key-set disjointness check (verify_rc1_gate.py:1574-1579) rejects",
    "M02-distinct-keys-off": "outcome-equivalent: an identical signing key must be authorized for both principals, so the key-set disjointness check (1574-1579) rejects",
    "M03-signing-key-vs-ALLOWED_SIGNERS-off": "outcome-equivalent: the signing key must be listed in implementer-signers, which must be disjoint from ALLOWED_SIGNERS (1486-1489)",
    "M19-ssh-keygen-verify-result-ignored": "outcome-equivalent: the fingerprint-in-stdout cross-check (978-981) rejects whenever ssh-keygen fails",
    "M23-promo-vectors-off": "outcome-equivalent: the whole-tree byte diff (1323-1333) also covers vectors/*.json",
    "M24-normative-content-diff-off": "outcome-equivalent: normative_content_sha256 equality (1218-1221) re-checks the same maps",
    "M25-wildcard-check-off": "outcome-equivalent: PRINCIPAL_ASCII_RE / NAMESPACES_OPT_RE / key-type allowlist / strict base64 reject * ? ! in every non-comment token",
}


def main() -> int:
    src_gate = D.SRC_WT / "tools/verify_rc1_gate.py"
    src = src_gate.read_text(encoding="utf-8")
    base = D.RUN / "mutants"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    # repo copy for the self-test (needs ROOT with the real corpus + sibling tools)
    wt = base / "wt"
    D.git(D.DEV, "worktree", "prune")
    D.git(D.DEV, "worktree", "add", "-q", "--detach", str(wt), D.SRC_COMMIT)
    out = []
    orig_trusted = D.TRUSTED
    for name, old, new, scen_names in MUTANTS:
        assert src.count(old) == 1, (name, src.count(old))
        msrc = src.replace(old, new)
        (wt / "tools/verify_rc1_gate.py").write_text(msrc, encoding="utf-8")
        p = subprocess.run([str(D.PY["312"]), "-I", str(wt / "tools/verify_rc1_gate.py"), "--self-test"],
                           capture_output=True, env=D.base_env(), timeout=600)
        st_killed = p.returncode != 0
        # harness: point the "trusted" gate to the mutant
        mt = base / f"trusted-{name}"
        (mt / "tools").mkdir(parents=True)
        (mt / "tools/verify_rc1_gate.py").write_text(msrc, encoding="utf-8")
        for f in ("implementer-signers", "ALLOWED_SIGNERS"):
            shutil.copy(orig_trusted / f, mt / f)
        D.TRUSTED = mt
        S.TRUSTED = mt
        ctx = S.Ctx()
        killers = []
        for sn in scen_names:
            sc = next(s for s in S.SCN if s.name == sn)
            r = sc.fn(ctx)
            actual = "PASS" if r["rc"] == 0 else "FAIL"
            if actual != sc.expect:
                killers.append(sn)
        D.TRUSTED = orig_trusted
        S.TRUSTED = orig_trusted
        rec = {"mutant": name, "killed_by_gate_self_test": st_killed,
               "self_test_tail": (p.stdout + p.stderr).decode(errors="replace").strip().splitlines()[-1][:200] if (p.stdout or p.stderr) else "",
               "harness_scenarios": scen_names, "killed_by_harness": bool(killers), "harness_killers": killers,
               "equivalence_note": SUBSUMED.get(name, "")}
        out.append(rec)
        print(f"{name:45} self-test={'KILLED' if st_killed else 'survived':8} harness={'KILLED' if killers else 'survived'} {killers}", flush=True)
    (wt / "tools/verify_rc1_gate.py").write_text(src, encoding="utf-8")
    D.git(D.DEV, "worktree", "remove", "--force", str(wt))
    (D.RESULTS / "mutant_matrix.json").write_text(json.dumps({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                              "mutants": out}, indent=1) + "\n")
    ne = [r for r in out if not r["equivalence_note"]]
    print(f"self-test kills {sum(r['killed_by_gate_self_test'] for r in out)}/{len(out)} "
          f"(non-equivalent: {sum(r['killed_by_gate_self_test'] for r in ne)}/{len(ne)}); "
          f"harness kills {sum(r['killed_by_harness'] for r in out)}/{len(out)} (non-equivalent: {sum(r['killed_by_harness'] for r in ne)}/{len(ne)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
