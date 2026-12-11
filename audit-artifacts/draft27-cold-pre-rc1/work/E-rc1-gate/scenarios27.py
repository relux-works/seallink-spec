"""Scenario catalogue for the slice-E sweep (registered into rc1_gate_sweep27.SCN on import)."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import e_lib as E
import rc1_gate_dryrun27 as D
from rc1_gate_dryrun27 import AttSpec, DEV, DRY, FINAL, KEYS, ORIGIN, P_GO, P_RUST, RC, SRC_TAG, WT_BUILD, WT_RC, git, rd, wr
from rc1_gate_sweep27 import (NSOPT, RX, b64, default_lines, ec_signer, ed_blob, ed_line, go_pk, hashalg_signer, line,
                              m_add, m_append, m_chmod, m_delete, m_rename, m_replace, m_seq, m_symlink,
                              neg_point_signer, ns_signer, post_gitlink, scn, set_mat, sk_ec_line, sk_ec_signer,
                              sk_ed_line, sk_ed_signer)

CV = "conformance/schemas/chainview.schema.json"
IV = "conformance/schemas/independent-verification.schema.json"
PFX = lambda tag: f'"https://seallink.org/releases/{tag}/schemas/'  # noqa: E731
PH = '"https://seallink.org/releases/<RELEASE_TAG>/schemas/'
S03 = "spec/SPEC-03-identity-and-custody.md"
A_GO = lambda **kw: AttSpec("go", P_GO, "go", **kw)  # noqa: E731
A_RU = lambda **kw: AttSpec("rust", P_RUST, "rust", **kw)  # noqa: E731
ANCH_GATE = "CONFORMANCE.md:64-68 (§4 vectors->dual-impl gate)"
ANCH_PROMO = "CONFORMANCE.md:70 (§4 rcN->v1.0.0 promotion allowlist)"
ANCH_MAT = "CONFORMANCE.md:70 (D26-FORK-7 11/11 dual-impl on rc+final)"
ANCH_NORM = "CONFORMANCE.md:86-91 (§4.1 item 4 normalization)"
ANCH_GRAM = "CONFORMANCE.md:107 (§4.1 canonical ASCII signer grammar)"
ANCH_PAY = "CONFORMANCE.md:101-105 (§4.1 attestation payload)"
ANCH_WF = "CONFORMANCE.md:68,70 (trusted-main pinning, numeric RC selection)"


def ST(c, k):
    return c.st[k]


def rc1(c):
    return c.st["rc1"]


def fin(c):
    return c.st["final"]


def orig_tok(rel: str, base: str) -> str:
    t = git(DEV, "show", f"{base}:{rel}")
    return D.MAT_RE.search(t).group(2)


def signers_with(c, name: str, extra: list[str], base_lines: list[str] | None = None) -> Path:
    return c.signers_file(name, D.signers_text((base_lines if base_lines is not None else default_lines()) + extra))


# ============================================================================================
# G0 positive controls
# ============================================================================================
@scn("P0-rc1-py312", "positive", "PASS", "", ANCH_GATE)
def _(c):
    return c.g_rc(rc1(c))


@scn("P0-final-promoted-py312", "positive", "PASS", "", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c))


@scn("P0-rc1-py311", "positive", "PASS", "", ANCH_GATE)
def _(c):
    return c.g_rc(rc1(c), py="311")


@scn("P0-final-promoted-py311", "positive", "PASS", "", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c), py="311")


@scn("P0-draft-tag-skip-if-draft", "positive", "PASS", "", "CONFORMANCE.md:70 (drafts skipped)")
def _(c):
    D.checkout_clean(WT_BUILD, c.st["base"])
    return D.run_gate(SRC_TAG, WT_BUILD, nd=c.nd, signers=None, allowed=c.allowed, explicit=False,
                      extra=("--skip-if-draft",))


@scn("P0-ecdsa-p256-go", "positive", "PASS", "", ANCH_GRAM + " 6 strong key types")
def _(c):
    k = c.variant("pos-ecdsa-go", rc1(c), RC, atts=[AttSpec("go", P_GO, "ec_go"), A_RU()])
    return c.g_rc(k, signers=c.signers_file("pos-ecdsa-go", D.signers_text([line(P_GO, "ec_go"), line(P_RUST, "rust")])))


@scn("P0-ecdsa-p384-go", "positive", "PASS", "", ANCH_GRAM + " 6 strong key types")
def _(c):
    k = c.variant("pos-ecdsa384-go", rc1(c), RC, atts=[AttSpec("go", P_GO, "ec384"), A_RU()])
    return c.g_rc(k, signers=c.signers_file("pos-ecdsa384-go", D.signers_text([line(P_GO, "ec384"), line(P_RUST, "rust")])))


@scn("P0-sk-ed25519-distinct-rust", "positive", "PASS", "", ANCH_GRAM + " sk keys allowed")
def _(c):
    k = c.variant("pos-sked-rust2", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, custom=sk_ed_signer("rust2"))])
    return c.g_rc(k, signers=c.signers_file("pos-sked-rust2", D.signers_text([line(P_GO, "go"), sk_ed_line(P_RUST, "rust2")])))


@scn("P0-sk-ecdsa-distinct-rust", "positive", "PASS", "", ANCH_GRAM + " sk keys allowed")
def _(c):
    k = c.variant("pos-skec-rust", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, custom=sk_ec_signer("ec_rust"))])
    return c.g_rc(k, signers=c.signers_file("pos-skec-rust", D.signers_text([line(P_GO, "go"), sk_ec_line(P_RUST, "ec_rust")])))


@scn("P0-signers-without-namespaces-option", "positive", "PASS", "", ANCH_GRAM + " [namespaces=] optional")
def _(c):
    return c.g_rc(rc1(c), signers=c.signers_file("pos-nons", D.signers_text([line(P_GO, "go", ns=False), line(P_RUST, "rust", ns=False)])))


def _tc(lang_tc: str):
    def fm(f):
        f["toolchain"] = lang_tc

    def em(e):
        e["toolchain"] = lang_tc
    return fm, em


@scn("P0-toolchain-html-chars-canonical", "positive", "PASS", "", ANCH_PAY + " no HTML escaping")
def _(c):
    fm, em = _tc("go1.24.0 linux/amd64 <cgo> & race")
    k = c.variant("pos-tc-html", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()])
    return c.g_rc(k)


@scn("P0-toolchain-nonascii-canonical", "positive", "PASS", "", ANCH_PAY + " RFC 8785 UTF-8")
def _(c):
    fm, em = _tc("rustc 1.83.0 (µarch — test)")
    k = c.variant("pos-tc-utf8", rc1(c), RC, atts=[A_GO(), A_RU(field_mut=fm, entry_mut=em)])
    return c.g_rc(k)


@scn("P0-sshsig-hashalg-sha256", "positive", "EITHER", "", "PROTOCOL.sshsig permits sha256/sha512",
     note="contract silent on SSHSIG hash_alg")
def _(c):
    k = c.variant("pos-sha256", rc1(c), RC, atts=[AttSpec("go", P_GO, custom=hashalg_signer("go", "sha256")), A_RU()])
    return c.g_rc(k)


@scn("P0-final-readme-changelog-extra-edits", "positive", "PASS", "", ANCH_PROMO + " (4) README/CHANGELOG allowed")
def _(c):
    k = c.variant("pos-fin-readme", fin(c), FINAL, m_seq(m_append("README.md", "\nfinal release notes\n"),
                                                          m_append("CHANGELOG.md", "\n## v1.0.0\n- promoted\n")))
    return c.g_final(k)


@scn("P0-final-manifest-reformatted", "positive", "PASS", "", ANCH_PROMO + " (3) fresh manifest allowed")
def _(c):
    def post(wt):
        p = wt / "conformance/independent-verification.json"
        wr(p, json.dumps(json.loads(rd(p)), indent=4) + "\n")
        git(wt, "add", "-A")
    k = c.variant("pos-fin-manifest-fmt", fin(c), FINAL, post=post)
    return c.g_final(k)


@scn("P0-final-promoted-from-tag-autodetect", "positive", "EITHER", "", ANCH_PROMO,
     note="--promoted-from-tag omitted: RC tag auto-detected from RC manifest")
def _(c):
    D.checkout_clean(WT_BUILD, fin(c))
    if c.wt_rc_at != rc1(c):
        D.checkout_clean(WT_RC, rc1(c))
        c.wt_rc_at = rc1(c)
    return D.run_gate(FINAL, WT_BUILD, nd=c.nd, signers=c.signers, allowed=c.allowed, promoted_from=WT_RC)


# ============================================================================================
# G1 maturity headers (D26-FORK-7)
# ============================================================================================
def _all_orig(c):
    base = c.st["base"]
    toks = {rel: orig_tok(rel, base) for rel in E.MATURITY_11}
    return lambda wt: [D.set_maturity(wt, rel, tok) for rel, tok in toks.items()]


@scn("M-rc-0of11", "maturity", "FAIL", RX["mat"] + r".*0/11", ANCH_MAT)
def _(c):
    return c.g_rc(c.variant("mat-rc-0of11", rc1(c), RC, _all_orig(c)))


@scn("M-rc-10of11", "maturity", "FAIL", RX["mat"] + r".*10/11", ANCH_MAT)
def _(c):
    return c.g_rc(c.variant("mat-rc-10of11", rc1(c), RC, set_mat("spec/SPEC-07-services-and-portability.md", "vectors")))


@scn("M-final-0of11", "maturity", "FAIL", RX["mat"] + r".*0/11", ANCH_MAT)
def _(c):
    return c.g_final(c.variant("mat-fin-0of11", fin(c), FINAL, _all_orig(c)))


@scn("M-final-10of11", "maturity", "FAIL", RX["mat"] + r".*10/11", ANCH_MAT)
def _(c):
    return c.g_final(c.variant("mat-fin-10of11", fin(c), FINAL, set_mat("profiles/PROFILE-agent-v1.md", "vectors")))


@scn("M-rc-duplicate-header", "maturity", "FAIL", r"exactly 1 Evidence", ANCH_MAT)
def _(c):
    def mut(wt):
        t = rd(wt / S03)
        m = D.MAT_RE.search(t)
        eol = t.index("\n", m.start())
        wr(wt / S03, t[: eol + 1] + "- **Evidence / Maturity:** `dual-impl`\n" + t[eol + 1:])
    return c.g_rc(c.variant("mat-rc-dup", rc1(c), RC, mut))


@scn("M-rc-header-missing", "maturity", "FAIL", r"found 0", ANCH_MAT)
def _(c):
    def mut(wt):
        t = rd(wt / S03)
        m = D.MAT_RE.search(t)
        eol = t.index("\n", m.start())
        wr(wt / S03, t[: m.start()] + t[eol + 1:])
    return c.g_rc(c.variant("mat-rc-missing", rc1(c), RC, mut))


@scn("M-rc-uppercase-token", "maturity", "FAIL", RX["mat"], ANCH_MAT)
def _(c):
    return c.g_rc(c.variant("mat-rc-upper", rc1(c), RC, set_mat(S03, "DUAL-IMPL")))


@scn("M-rc-token-trailing-space", "maturity", "FAIL", RX["mat"], ANCH_MAT)
def _(c):
    return c.g_rc(c.variant("mat-rc-trail", rc1(c), RC, set_mat(S03, "dual-impl ")))


@scn("M-rc-token-underscore", "maturity", "FAIL", RX["mat"], ANCH_MAT)
def _(c):
    return c.g_rc(c.variant("mat-rc-underscore", rc1(c), RC, set_mat(S03, "dual_impl")))


@scn("M-rc-header-tab-separator", "maturity", "EITHER", "", ANCH_MAT, note="contract shows one space; regex accepts [ \\t]+")
def _(c):
    return c.g_rc(c.variant("mat-rc-tab", rc1(c), RC, m_replace(S03, "- **Evidence / Maturity:** `", "- **Evidence / Maturity:**\t`")))


@scn("M-rc-header-only-inside-html-comment", "maturity", "EITHER", "", ANCH_MAT,
     note="header text present only inside <!-- --> (invisible when rendered)")
def _(c):
    def mut(wt):
        t = rd(wt / S03)
        m = D.MAT_RE.search(t)
        eol = t.index("\n", m.start())
        wr(wt / S03, t[: m.start()] + "<!--\n" + t[m.start(): eol + 1] + "-->\n" + t[eol + 1:])
    return c.g_rc(c.variant("mat-rc-htmlcomment", rc1(c), RC, mut))


# ============================================================================================
# G2 whole-tree: gitlinks / symlinks / modes
# ============================================================================================
for _nm, _path in (("vendor", "vendor/sub"), ("archive", "archive/sub"), ("github", ".github/sub"),
                   ("deep", "profiles/drafts/registry/sub"), ("tools", "tools/sub")):
    def _mk(nm=_nm, path=_path):
        @scn(f"T-rc-gitlink-{nm}", "tree", "FAIL", RX["gitlink"] + ("|" + RX["tools"] if nm == "tools" else ""),
             "CONFORMANCE.md:70 + ADR-038 (160000 banned on every non-draft tag)")
        def _(c):
            return c.g_rc(c.variant(f"gl-rc-{nm}", rc1(c), RC, post=post_gitlink(path, c.st["base"])))
    _mk()


@scn("T-final-gitlink", "tree", "FAIL", RX["gitlink"], ANCH_PROMO)
def _(c):
    return c.g_final(c.variant("gl-fin", fin(c), FINAL, post=post_gitlink("vendor/sub", c.st["base"])))


for _nm, _mut in (("root", m_symlink("NOTES.md", "README.md")),
                  ("abs-outside", m_symlink("archive/passwd", "/etc/passwd")),
                  ("workflow", m_symlink(".github/workflows/evil.yml", "release.yml")),
                  ("dir", m_symlink("archive-link", "archive"))):
    def _mk(nm=_nm, mut=_mut):
        @scn(f"T-rc-symlink-{nm}", "tree", "FAIL", RX["symlink"], "CONFORMANCE.md:70 + ADR-038 (120000 banned)")
        def _(c):
            return c.g_rc(c.variant(f"sl-rc-{nm}", rc1(c), RC, mut))
    _mk()


@scn("T-rc-symlink-normative-file", "tree", "FAIL", RX["symlink"], "CONFORMANCE.md:66 (41 regular non-symlink)")
def _(c):
    def mut(wt):
        (wt / "archive" / "SPEC-03-copy.md").write_bytes((wt / S03).read_bytes())
        (wt / S03).unlink()
        (wt / S03).symlink_to("../archive/SPEC-03-copy.md")
    return c.g_rc(c.variant("sl-rc-normative", rc1(c), RC, mut, lenient=True))


@scn("T-final-symlink", "tree", "FAIL", RX["symlink"], ANCH_PROMO)
def _(c):
    return c.g_final(c.variant("sl-fin", fin(c), FINAL, m_symlink("NOTES.md", "README.md")))


@scn("T-rc-normative-mode-100755", "tree", "FAIL", r"executable|100644", "CONFORMANCE.md:66 (0o100644)")
def _(c):
    return c.g_rc(c.variant("mode-rc-spec", rc1(c), RC, m_chmod(S03, 0o755)))


@scn("T-rc-vector-mode-100755", "tree", "FAIL", r"executable|100644", "CONFORMANCE.md:67 (pinned vectors)")
def _(c):
    return c.g_rc(c.variant("mode-rc-vec", rc1(c), RC, m_chmod("vectors/wire-jcs-and-hashes.json", 0o755)))


@scn("T-rc-nonnormative-mode-100755", "tree", "PASS", "", "CONFORMANCE.md:70 (RC rule bans 120000/160000 only)")
def _(c):
    return c.g_rc(c.variant("mode-rc-license", rc1(c), RC, m_chmod("LICENSE.md", 0o755)))


# ============================================================================================
# G3 §4.1 normalization edge cases
# ============================================================================================
@scn("N-rc-conformance-ref-count0", "normalize", "FAIL", RX["refcount"], ANCH_NORM + " count>=1")
def _(c):
    return c.g_rc(c.variant("norm-rc-count0", rc1(c), RC, m_replace(CV, PFX(RC), '"https://seallink.org/schemas/', 0), lenient=True))


@scn("N-rc-iv-ref-count0", "normalize", "FAIL", RX["refcount"] + "|Unresolvable|PointerToNowhere", ANCH_NORM + " count>=1")
def _(c):
    return c.g_rc(c.variant("norm-rc-iv-count0", rc1(c), RC, m_replace(IV, PFX(RC), '"https://seallink.org/schemas/', 0), lenient=True))


@scn("N-rc-ref-partial-stale-draft", "normalize", "FAIL", RX["unnorm"], ANCH_NORM)
def _(c):
    return c.g_rc(c.variant("norm-rc-partial", rc1(c), RC, m_replace(CV, PFX(RC), PFX(SRC_TAG), 10), lenient=True))


@scn("N-rc-ref-partial-http", "normalize", "FAIL", RX["unnorm"], ANCH_NORM)
def _(c):
    return c.g_rc(c.variant("norm-rc-http", rc1(c), RC, m_replace(CV, PFX(RC), PFX(RC).replace("https:", "http:"), 1), lenient=True))


@scn("N-rc-ref-json-escaped-slashes", "normalize", "FAIL", RX["unnorm"], ANCH_NORM)
def _(c):
    esc = PFX(RC).replace("/", "\\/")
    return c.g_rc(c.variant("norm-rc-escslash", rc1(c), RC, m_replace(CV, PFX(RC), esc, 1), lenient=True))


@scn("N-rc-ref-unicode-escaped-label", "normalize", "FAIL", RX["unnorm"], ANCH_NORM + " (every $ref prefix; fail closed on un-normalized label)",
     note="JSON-equivalent escape \\u0076\\u0031 of 'v1' hides the rc1 release label from the textual leak checks")
def _(c):
    esc = '"https://seallink.org/releases/\\u0076\\u0031.0.0-rc1/schemas/'
    return c.g_rc(c.variant("norm-rc-uesc", rc1(c), RC, m_replace(CV, PFX(RC), esc, 1), lenient=True))


@scn("N-rc-root-id-json-escaped", "normalize", "FAIL", r"\$id", ANCH_NORM + " root $id")
def _(c):
    rel = "schemas/card.schema.json"
    old = f'"https://seallink.org/releases/{RC}/{rel}"'
    return c.g_rc(c.variant("norm-rc-idesc", rc1(c), RC, m_replace(rel, old, old.replace("/", "\\/")), lenient=True))


@scn("N-rc-registry-duplicate-version-key", "normalize", "EITHER", "", ANCH_NORM + " registry single version line",
     note="escaped duplicate key 'versi\\u006fn' carrying the stale draft label survives normalization (last-wins JSON)")
def _(c):
    rel = "registry/actions.json"
    return c.g_rc(c.variant("norm-rc-regdup", rc1(c), RC, m_replace(rel, '"version": "1.0.0-rc1"',
                                                                         '"versi\\u006fn": "1.0.0-draft.27",\n  "version": "1.0.0-rc1"'), lenient=True))


@scn("N-final-placeholder-literal-ref", "normalize", "FAIL", RX["unnorm"] + "|" + RX["promo"], ANCH_PROMO + " + " + ANCH_NORM,
     note="final writes the literal <RELEASE_TAG> placeholder into a conformance-schema $ref; normalization is not injective")
def _(c):
    return c.g_final(c.variant("norm-fin-placeholder1", fin(c), FINAL, m_replace(CV, PFX(FINAL), PH, 1)))


@scn("N-final-placeholder-literal-55of56", "normalize", "FAIL", RX["unnorm"] + "|" + RX["promo"], ANCH_PROMO + " + " + ANCH_NORM)
def _(c):
    def mut(wt):
        t = rd(wt / CV)
        n = t.count(PFX(FINAL))
        wr(wt / CV, t.replace(PFX(FINAL), PH, n - 1))
    return c.g_final(c.variant("norm-fin-placeholder55", fin(c), FINAL, mut))


@scn("N-final-placeholder-literal-iv", "normalize", "FAIL", RX["unnorm"] + "|" + RX["promo"], ANCH_PROMO + " + " + ANCH_NORM)
def _(c):
    return c.g_final(c.variant("norm-fin-placeholder-iv", fin(c), FINAL, m_replace(IV, PFX(FINAL), PH, 1)))


@scn("N-final-unicode-escaped-ref", "normalize", "FAIL", RX["unnorm"], ANCH_PROMO)
def _(c):
    esc = '"https://seallink.org/releases/\\u0076\\u0031.0.0/schemas/'
    return c.g_final(c.variant("norm-fin-uesc", fin(c), FINAL, m_replace(CV, PFX(FINAL), esc, 1), lenient=True))


@scn("N-final-stale-rc-ref", "normalize", "FAIL", RX["unnorm"], ANCH_PROMO)
def _(c):
    return c.g_final(c.variant("norm-fin-stale", fin(c), FINAL, m_replace(CV, PFX(FINAL), PFX(RC), 1), lenient=True))


# ============================================================================================
# G4 signer-file grammar (implementer-signers variants against the unmodified rc1 tree)
# ============================================================================================
def _gram(c, name: str, content: str | bytes):
    return c.g_rc(rc1(c), signers=c.signers_file(f"gram-{name}", content))


def _cert_line(c) -> str:
    ca = KEYS / "ca"
    if not ca.exists():
        D.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ca", "-f", str(ca)])
    cert = KEYS / "go-cert.pub"
    if not cert.exists():
        D.sh(["cp", str(KEYS / "go.pub"), str(KEYS / "gocert.pub")])
        D.sh(["ssh-keygen", "-q", "-s", str(ca), "-I", "go", "-n", P_GO, str(KEYS / "gocert.pub")])
        D.sh(["mv", str(KEYS / "gocert-cert.pub"), str(cert)])
    t, b = cert.read_text().split()[:2]
    return f"{P_GO} {NSOPT}{t} {b}"


_L = None


def L():
    return default_lines()


_GRAM_FAIL: list[tuple[str, Any]] = [
    ("rsa-go", lambda c: f"{P_GO} {NSOPT}{D.pub('rsa')}\n{L()[1]}\n"),
    ("rsa-third-line", lambda c: D.signers_text(L() + [f"third@test.invalid {D.pub('rsa')}"])),
    ("cert-type", lambda c: _cert_line(c) + "\n" + L()[1] + "\n"),
    ("cert-authority-option", lambda c: f"{P_GO} cert-authority {D.pub('go')}\n{L()[1]}\n"),
    ("at-cert-authority-prefix", lambda c: f"@cert-authority {P_GO} {D.pub('go')}\n{L()[1]}\n"),
    ("wildcard-star", lambda c: f"*@test.invalid {NSOPT}{D.pub('go')}\n{L()[1]}\n"),
    ("wildcard-star-suffix", lambda c: f"go*@test.invalid {NSOPT}{D.pub('go')}\n{L()[1]}\n"),
    ("wildcard-qmark", lambda c: f"go@test.invalid? {NSOPT}{D.pub('go')}\n{L()[1]}\n"),
    ("negation", lambda c: f"!evil@test.invalid,{P_GO} {NSOPT}{D.pub('go')}\n{L()[1]}\n"),
    ("comma-multi-principal", lambda c: f"{P_GO},{P_RUST} {NSOPT}{D.pub('go')}\n{L()[1]}\n"),
    ("crlf-line-endings", lambda c: "\r\n".join(L()) + "\r\n"),
    ("cr-hidden-after-comment", lambda c: f"# note\r{L()[0]}\n{L()[1]}\n"),
    ("vt-separator", lambda c: L()[0].replace(" ", "\x0b", 1) + "\n" + L()[1] + "\n"),
    ("vt-hidden-after-comment", lambda c: f"# note\x0b{L()[0]}\n{L()[1]}\n"),
    ("ff-hidden-after-comment", lambda c: f"# note\x0c{L()[0]}\n{L()[1]}\n"),
    ("fs-hidden-after-comment", lambda c: f"# note\x1c{L()[0]}\n{L()[1]}\n"),
    ("gs-hidden-after-comment", lambda c: f"# note\x1d{L()[0]}\n{L()[1]}\n"),
    ("rs-hidden-after-comment", lambda c: f"# note\x1e{L()[0]}\n{L()[1]}\n"),
    ("us-separator", lambda c: L()[0].replace(" ", "\x1f", 1) + "\n" + L()[1] + "\n"),
    ("nbsp-separator", lambda c: L()[0].replace(" ", " ", 1) + "\n" + L()[1] + "\n"),
    ("nel-hidden-after-comment", lambda c: f"# note\u0085{L()[0]}\n{L()[1]}\n"),
    ("u2028-hidden-after-comment", lambda c: f"# note {L()[0]}\n{L()[1]}\n"),
    ("nul-byte", lambda c: L()[0] + "\x00\n" + L()[1] + "\n"),
    ("del-byte", lambda c: L()[0] + "\x7f\n" + L()[1] + "\n"),
    ("utf8-bom", lambda c: "﻿" + "\n".join(L()) + "\n"),
    ("ns-git", lambda c: f'{P_GO} namespaces="git" {D.pub("go")}\n{L()[1]}\n'),
    ("ns-multi-list", lambda c: f'{P_GO} namespaces="{E.NAMESPACE},git" {D.pub("go")}\n{L()[1]}\n'),
    ("ns-unquoted", lambda c: f'{P_GO} namespaces={E.NAMESPACE} {D.pub("go")}\n{L()[1]}\n'),
    ("ns-uppercase-option", lambda c: f'{P_GO} NAMESPACES="{E.NAMESPACE}" {D.pub("go")}\n{L()[1]}\n'),
    ("ns-single-quotes", lambda c: f"{P_GO} namespaces='{E.NAMESPACE}' {D.pub('go')}\n{L()[1]}\n"),
    ("ns-empty", lambda c: f'{P_GO} namespaces="" {D.pub("go")}\n{L()[1]}\n'),
    ("ns-quote-decoy", lambda c: f'{P_GO} namespaces="{E.NAMESPACE} ssh-ed25519 AAAA" {D.pub("go")}\n{L()[1]}\n'),
    ("opt-valid-before", lambda c: f'{P_GO} valid-before="20991231" {D.pub("go")}\n{L()[1]}\n'),
    ("opt-two-options", lambda c: f'{P_GO} {NSOPT}valid-after="20000101" {D.pub("go")}\n{L()[1]}\n'),
    ("trailing-comment", lambda c: f"{L()[0]} go-key-comment\n{L()[1]}\n"),
    ("principal-double-quoted", lambda c: f'"{P_GO}" {NSOPT}{D.pub("go")}\n{L()[1]}\n'),
    ("keytype-header-mismatch", lambda c: f'{P_GO} {NSOPT}ecdsa-sha2-nistp256 {D.pub("go").split()[1]}\n{L()[1]}\n'),
    ("unknown-keytype-dss", lambda c: f'{P_GO} {NSOPT}ssh-dss {D.pub("go").split()[1]}\n{L()[1]}\n'),
    ("base64-garbage", lambda c: f'{P_GO} {NSOPT}ssh-ed25519 AAAA$$$$\n{L()[1]}\n'),
    ("base64-trailing-bytes", lambda c: f'{P_GO} {NSOPT}ssh-ed25519 {b64(ed_blob(go_pk()) + bytes(1))}\n{L()[1]}\n'),
    ("bel-inside-comment-line", lambda c: "# note \x07 bell\n" + "\n".join(L()) + "\n"),
    ("cr-at-end-of-comment-line", lambda c: "# note\r\n" + "\n".join(L()) + "\n"),
    ("empty-file", lambda c: ""),
    ("comments-only", lambda c: "# nothing here\n"),
]
for _nm, _fn in _GRAM_FAIL:
    def _mk(nm=_nm, fn=_fn):
        @scn(f"S-{nm}", "grammar", "FAIL", RX["grammar"], ANCH_GRAM)
        def _(c):
            return _gram(c, nm, fn(c))
    _mk()

_GRAM_EITHER = [
    ("tabs-between-fields", lambda c: "\n".join(l.replace(" ", "\t") for l in L()) + "\n",
     "0x09 permitted by contract; separators unspecified"),
    ("double-spaces", lambda c: "\n".join(l.replace(" ", "  ") for l in L()) + "\n", "separators unspecified"),
    ("leading-trailing-whitespace", lambda c: "\n".join("  \t" + l + " \t" for l in L()) + "\n", "unspecified"),
    ("duplicate-identical-line", lambda c: "\n".join([L()[0], L()[0], L()[1]]) + "\n", "unspecified"),
]
for _nm, _fn, _note in _GRAM_EITHER:
    def _mk(nm=_nm, fn=_fn, note=_note):
        @scn(f"S-{nm}", "grammar", "EITHER", "", ANCH_GRAM, note=note)
        def _(c):
            return _gram(c, nm, fn(c))
    _mk()


@scn("S-allowed-signers-rsa-line", "grammar", "FAIL", RX["grammar"], ANCH_GRAM + " (applies to ALLOWED_SIGNERS too)")
def _(c):
    a = c.signers_file("allowed-rsa", D.default_allowed_signers() + f'x@test.invalid namespaces="git" {D.pub("rsa")}\n')
    return c.g_rc(rc1(c), allowed=a)


@scn("S-allowed-signers-wildcard", "grammar", "FAIL", RX["grammar"], ANCH_GRAM + " (applies to ALLOWED_SIGNERS too)")
def _(c):
    a = c.signers_file("allowed-wild", D.default_allowed_signers().replace("release@test.invalid", "*@test.invalid"))
    return c.g_rc(rc1(c), allowed=a)


# ============================================================================================
# G5 key material: Ed25519 canonical/prime-order, ECDSA on-curve, cross-type aliases
# ============================================================================================
def _bad_ed_points() -> list[tuple[str, bytes]]:
    P = E.ED_P
    out = [("y-eq-p", P.to_bytes(32, "little")), ("y-eq-p-plus-1-identity-alias", (P + 1).to_bytes(32, "little")),
           ("x0-sign1-noncanonical", (1 | (1 << 255)).to_bytes(32, "little")),
           ("identity", (1).to_bytes(32, "little"))]
    for y0 in range(2, 19):
        if E._ed_xrecover(y0, 0) is not None:
            out.append((f"y-plus-p-alias-of-y{y0}", (y0 + P).to_bytes(32, "little")))
            break
    for y0 in range(2, 1000):
        if E._ed_xrecover(y0, 0) is None:
            out.append(("off-curve", y0.to_bytes(32, "little")))
            break
    for i, (lbl, T) in enumerate(E.ed_torsion_points()):
        if lbl.startswith("order1"):
            continue
        out.append((f"torsion-{lbl.split(':')[0]}-pt{i}-{E.ed_encode(T).hex()[-4:]}", E.ed_encode(T)))
    G = E.ed_decode(go_pk())
    seen = set()
    for lbl, T in E.ed_torsion_points():
        o = lbl.split(":")[0]
        if o == "order1" or o in seen:
            continue
        seen.add(o)
        out.append((f"go-plus-T-{o}", E.ed_encode(E.ed_add(G, T))))
    return out


for _nm, _pk in _bad_ed_points():
    def _mk(nm=_nm, pk=_pk):
        @scn(f"K-ed25519-{nm}-as-third", "keys", "FAIL", RX["edpoint"], ANCH_GRAM + " (y<p, P!=O, l*P==O)")
        def _(c):
            return _gram(c, f"ed-{nm}", D.signers_text(L() + [ed_line("third@test.invalid", pk)]))
    _mk()


@scn("K-ed25519-go-plus-T8-as-rust", "keys", "FAIL", RX["edpoint"], ANCH_GRAM + " torsion-shifted alias")
def _(c):
    G = E.ed_decode(go_pk())
    T8 = next(T for lbl, T in E.ed_torsion_points() if lbl.startswith("order8"))
    return _gram(c, "ed-go-plus-t8-rust", D.signers_text([L()[0], ed_line(P_RUST, E.ed_encode(E.ed_add(G, T8)))]))


@scn("K-sk-ed25519-alias-of-go-key-as-rust", "keys", "FAIL", RX["keys"] + "|" + RX["share"], ANCH_GRAM + " cross-type alias")
def _(c):
    k = c.variant("alias-sked-go-as-rust", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, custom=sk_ed_signer("go"))])
    return c.g_rc(k, signers=c.signers_file("alias-sked-go", D.signers_text([line(P_GO, "go"), sk_ed_line(P_RUST, "go")])))


@scn("K-sk-ed25519-alias-listed-not-used", "keys", "FAIL", RX["share"], ANCH_GRAM + " cross-type alias")
def _(c):
    return _gram(c, "alias-sked-listed", D.signers_text(L() + [sk_ed_line(P_RUST, "go")]))


@scn("K-sk-ed25519-two-apps-same-key", "keys", "FAIL", RX["keys"] + "|" + RX["share"], ANCH_GRAM + " cross-type alias")
def _(c):
    k = c.variant("alias-sked-2apps", rc1(c), RC, atts=[AttSpec("go", P_GO, custom=sk_ed_signer("go", b"ssh:go")),
                                                         AttSpec("rust", P_RUST, custom=sk_ed_signer("go", b"ssh:rust"))])
    return c.g_rc(k, signers=c.signers_file("alias-sked-2apps", D.signers_text([sk_ed_line(P_GO, "go", b"ssh:go"),
                                                                                  sk_ed_line(P_RUST, "go", b"ssh:rust")])))


@scn("K-sk-ecdsa-alias-of-go-ecdsa-as-rust", "keys", "FAIL", RX["keys"] + "|" + RX["share"], ANCH_GRAM + " cross-type alias")
def _(c):
    k = c.variant("alias-skec-go", rc1(c), RC, atts=[AttSpec("go", P_GO, custom=ec_signer("ec_go")),
                                                      AttSpec("rust", P_RUST, custom=sk_ec_signer("ec_go"))])
    return c.g_rc(k, signers=c.signers_file("alias-skec-go", D.signers_text([line(P_GO, "ec_go"), sk_ec_line(P_RUST, "ec_go")])))


@scn("K-ecdsa-off-curve-third", "keys", "FAIL", RX["edpoint"], ANCH_GRAM + " ECDSA on-curve")
def _(c):
    q = D.priv("ec_go")["q"]
    bad = q[:-1] + bytes([q[-1] ^ 1])
    blob = E.sstr(b"ecdsa-sha2-nistp256") + E.sstr(b"nistp256") + E.sstr(bad)
    return _gram(c, "ec-offcurve", D.signers_text(L() + [f"third@test.invalid ecdsa-sha2-nistp256 {b64(blob)}"]))


@scn("K-ecdsa-compressed-point-third", "keys", "FAIL", RX["edpoint"], ANCH_GRAM + " ECDSA canonical")
def _(c):
    q = D.priv("ec_go")["q"]
    comp = bytes([2 + (q[-1] & 1)]) + q[1:33]
    blob = E.sstr(b"ecdsa-sha2-nistp256") + E.sstr(b"nistp256") + E.sstr(comp)
    return _gram(c, "ec-compressed", D.signers_text(L() + [f"third@test.invalid ecdsa-sha2-nistp256 {b64(blob)}"]))


@scn("K-release-key-as-rust-signer", "keys", "FAIL", RX["sep"], ANCH_GATE + " key separation from ALLOWED_SIGNERS")
def _(c):
    k = c.variant("sep-release-as-rust", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, "release")])
    return c.g_rc(k, signers=c.signers_file("sep-release", D.signers_text([line(P_GO, "go"), line(P_RUST, "release")])))


@scn("K-release-key-sk-alias-as-rust-signer", "keys", "FAIL", RX["sep"], ANCH_GATE + " key separation (sk alias)")
def _(c):
    k = c.variant("sep-release-sk", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, custom=sk_ed_signer("release"))])
    return c.g_rc(k, signers=c.signers_file("sep-release-sk", D.signers_text([line(P_GO, "go"), sk_ed_line(P_RUST, "release")])))


@scn("K-release-key-listed-third-unused", "keys", "FAIL", RX["sep"], ANCH_GATE + " key separation")
def _(c):
    return _gram(c, "sep-release-third", D.signers_text(L() + [line("third@test.invalid", "release")]))


@scn("K-allowed-signers-contains-go-key", "keys", "FAIL", RX["sep"], ANCH_GATE + " key separation")
def _(c):
    a = c.signers_file("allowed-go", D.default_allowed_signers() + f'x@test.invalid namespaces="git" {D.pub("go")}\n')
    return c.g_rc(rc1(c), allowed=a)


@scn("K-allowed-signers-contains-sk-alias-of-go", "keys", "FAIL", RX["sep"], ANCH_GATE + " key separation (sk alias)")
def _(c):
    a = c.signers_file("allowed-sk-go", D.default_allowed_signers() + sk_ed_line("x@test.invalid", "go").replace(NSOPT, 'namespaces="git" ') + "\n")
    return c.g_rc(rc1(c), allowed=a)


@scn("K-negated-point-same-secret-as-rust", "keys", "EITHER", "", ANCH_GATE + " distinct signing keys",
     note="-A signed with scalar l-a: one secret controls two 'distinct' prime-order keys (key distinctness != party distinctness)")
def _(c):
    signer, A2 = neg_point_signer("go")
    k = c.variant("neg-point-rust", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, custom=signer)])
    return c.g_rc(k, signers=c.signers_file("neg-point", D.signers_text([line(P_GO, "go"), ed_line(P_RUST, A2)])))


# ============================================================================================
# G6 principal / key identity
# ============================================================================================
@scn("I-same-principal-go-and-rust", "identity", "FAIL", RX["princ"], ANCH_GATE + " distinct principals")
def _(c):
    k = c.variant("id-same-princ", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_GO, "rust")])
    return c.g_rc(k, signers=c.signers_file("id-same-princ", D.signers_text([line(P_GO, "go"), line(P_GO, "rust"), line(P_RUST, "rust")])))


@scn("I-same-key-two-principals", "identity", "FAIL", RX["keys"], ANCH_GATE + " distinct signing keys")
def _(c):
    k = c.variant("id-same-key", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, "go")])
    return c.g_rc(k, signers=c.signers_file("id-same-key", D.signers_text([line(P_GO, "go"), line(P_RUST, "go")])))


@scn("I-go-key-also-listed-under-rust", "identity", "FAIL", RX["share"], ANCH_GATE + " disjoint principal key sets")
def _(c):
    return _gram(c, "id-shared-listing", D.signers_text(L() + [line(P_RUST, "go")]))


@scn("I-principal-not-declared", "identity", "FAIL", r"not declared", ANCH_GATE)
def _(c):
    return c.g_rc(c.variant("id-undeclared", rc1(c), RC, atts=[A_GO(), AttSpec("rust", "nobody@test.invalid", "rust")]))


@scn("I-signing-key-not-authorized", "identity", "FAIL", r"not authorized", ANCH_GATE)
def _(c):
    return c.g_rc(c.variant("id-unauth", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_RUST, "rust2")]))


@scn("I-swapped-signatures", "identity", "FAIL", RX["sig"], ANCH_GATE)
def _(c):
    def top(doc):
        a, b = doc["implementations"]
        a["attestation_sig"], b["attestation_sig"] = b["attestation_sig"], a["attestation_sig"]
    return c.g_rc(c.variant("id-swap", rc1(c), RC, top_mut=top))


@scn("I-go-attestation-replayed-as-rust", "identity", "FAIL", RX["princ"] + "|" + RX["sig"], ANCH_GATE)
def _(c):
    def fm(f):
        f["language"] = "go"
    return c.g_rc(c.variant("id-replay", rc1(c), RC, atts=[A_GO(), AttSpec("rust", P_GO, "go", field_mut=fm)]))


# ============================================================================================
# G7 attestation payload / manifest fields
# ============================================================================================
def _both(field_val=None, entry_val=None, key=None):
    def fm(f):
        f[key] = field_val

    def em(e):
        e[key] = entry_val
    return fm, em


@scn("A-manifest-tag-wrong", "attest", "FAIL", RX["tag"], ANCH_GATE)
def _(c):
    return c.g_rc(c.variant("att-mtag", rc1(c), RC, top_mut=lambda d: d.__setitem__("tag", "v1.0.0-rc2")))


@scn("A-payload-tag-wrong", "attest", "FAIL", RX["sig"], ANCH_PAY)
def _(c):
    return c.g_rc(c.variant("att-ptag", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.__setitem__("tag", "v1.0.0-rc2")), A_RU()]))


@scn("A-payload-repo-commit-differs", "attest", "FAIL", RX["sig"], ANCH_PAY)
def _(c):
    return c.g_rc(c.variant("att-pcommit", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.__setitem__("repo_commit", "0" * 40)), A_RU()]))


@scn("A-repo-commit-uppercase", "attest", "FAIL", RX["schema"] + "|40-lowercase", "CONFORMANCE.md:65")
def _(c):
    up = D.REPO_COMMIT["go"].upper()
    fm, em = _both(up, up, "repo_commit")
    return c.g_rc(c.variant("att-commit-upper", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()]))


@scn("A-repo-commit-39-hex", "attest", "FAIL", RX["schema"] + "|40-lowercase", "CONFORMANCE.md:65")
def _(c):
    v = D.REPO_COMMIT["go"][:39]
    fm, em = _both(v, v, "repo_commit")
    return c.g_rc(c.variant("att-commit-39", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()]))


@scn("A-total-cases-mismatch-signed-consistently", "attest", "FAIL", RX["total"], "CONFORMANCE.md:65 + §4 parity")
def _(c):
    fm, em = _both(4583, 4583, "total_cases")
    return c.g_rc(c.variant("att-total-both", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU(field_mut=fm, entry_mut=em)]))


@scn("A-total-cases-signed-differs", "attest", "FAIL", RX["sig"], ANCH_PAY)
def _(c):
    return c.g_rc(c.variant("att-total-signed", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.__setitem__("total_cases", 4585)), A_RU()]))


@scn("A-total-cases-float", "attest", "FAIL", RX["total"] + "|" + RX["schema"], "CONFORMANCE.md:65")
def _(c):
    return c.g_rc(c.variant("att-total-float", rc1(c), RC, atts=[A_GO(entry_mut=lambda e: e.__setitem__("total_cases", 4584.0)), A_RU()]))


@scn("A-total-cases-zero", "attest", "FAIL", RX["schema"] + "|" + RX["total"], "CONFORMANCE.md:65 total_cases>0")
def _(c):
    fm, em = _both(0, 0, "total_cases")
    return c.g_rc(c.variant("att-total-zero", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU(field_mut=fm, entry_mut=em)]))


@scn("A-total-cases-bool", "attest", "FAIL", RX["schema"] + "|" + RX["total"], "CONFORMANCE.md:65")
def _(c):
    return c.g_rc(c.variant("att-total-bool", rc1(c), RC, atts=[A_GO(entry_mut=lambda e: e.__setitem__("total_cases", True)), A_RU()]))


@scn("A-toolchain-empty", "attest", "FAIL", RX["schema"] + "|" + RX["toolchain"], "CONFORMANCE.md:65 non-empty toolchain")
def _(c):
    fm, em = _both("", "", "toolchain")
    return c.g_rc(c.variant("att-tc-empty", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()]))


@scn("A-toolchain-whitespace", "attest", "FAIL", RX["toolchain"], "CONFORMANCE.md:65 non-empty toolchain")
def _(c):
    fm, em = _both("   ", "   ", "toolchain")
    return c.g_rc(c.variant("att-tc-ws", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()]))


@scn("A-toolchain-newline", "attest", "FAIL", RX["schema"], "CONFORMANCE.md:101 single-line")
def _(c):
    fm, em = _both("go1.24\nlinux", "go1.24\nlinux", "toolchain")
    return c.g_rc(c.variant("att-tc-nl", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em), A_RU()]))


@scn("A-status-fail-in-manifest", "attest", "FAIL", RX["schema"] + "|passing", ANCH_PAY)
def _(c):
    return c.g_rc(c.variant("att-status-m", rc1(c), RC, atts=[A_GO(entry_mut=lambda e: e.__setitem__("status", "fail")), A_RU()]))


@scn("A-status-fail-in-signed-payload", "attest", "FAIL", RX["sig"], ANCH_PAY)
def _(c):
    return c.g_rc(c.variant("att-status-p", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.__setitem__("status", "fail")), A_RU()]))


def _pm(fn):
    return lambda f: fn(f)


@scn("A-payload-noncanonical-key-order", "attest", "FAIL", RX["sig"], ANCH_PAY + " JCS sorted")
def _(c):
    def pm(f):
        ordered = {"tag": f["tag"], **{k: v for k, v in f.items() if k != "tag"}}
        return (json.dumps(ordered, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    return c.g_rc(c.variant("att-keyorder", rc1(c), RC, atts=[A_GO(payload_mut=pm), A_RU()]))


@scn("A-payload-pretty-printed", "attest", "FAIL", RX["sig"], ANCH_PAY + " compact")
def _(c):
    return c.g_rc(c.variant("att-pretty", rc1(c), RC, atts=[A_GO(payload_mut=lambda f: (json.dumps(f, indent=1, sort_keys=True) + "\n").encode()), A_RU()]))


@scn("A-payload-default-separators", "attest", "FAIL", RX["sig"], ANCH_PAY + " compact")
def _(c):
    return c.g_rc(c.variant("att-seps", rc1(c), RC, atts=[A_GO(payload_mut=lambda f: (json.dumps(f, sort_keys=True) + "\n").encode()), A_RU()]))


@scn("A-payload-html-escaped-go-style", "attest", "FAIL", RX["sig"], ANCH_PAY + " forbids HTML escaping")
def _(c):
    fm, em = _tc_pair("go1.24.0 linux/amd64 <cgo> & race")

    def pm(f):
        s = E.jcs_flat(f).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        return (s + "\n").encode()
    return c.g_rc(c.variant("att-html", rc1(c), RC, atts=[A_GO(field_mut=fm, entry_mut=em, payload_mut=pm), A_RU()]))


def _tc_pair(v):
    def fm(f):
        f["toolchain"] = v

    def em(e):
        e["toolchain"] = v
    return fm, em


@scn("A-payload-ascii-escaped-nonascii", "attest", "FAIL", RX["sig"], ANCH_PAY + " UTF-8 JCS")
def _(c):
    fm, em = _tc_pair("rustc 1.83.0 (µarch)")
    return c.g_rc(c.variant("att-asciiesc", rc1(c), RC, atts=[A_GO(), A_RU(field_mut=fm, entry_mut=em,
                                                                           payload_mut=lambda f: (json.dumps(f, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode())]))


@scn("A-payload-missing-trailing-lf", "attest", "FAIL", RX["sig"], ANCH_PAY + " single LF")
def _(c):
    return c.g_rc(c.variant("att-nolf", rc1(c), RC, atts=[A_GO(payload_mut=lambda f: E.jcs_flat(f).encode()), A_RU()]))


@scn("A-payload-crlf", "attest", "FAIL", RX["sig"], ANCH_PAY + " single LF")
def _(c):
    return c.g_rc(c.variant("att-crlf", rc1(c), RC, atts=[A_GO(payload_mut=lambda f: (E.jcs_flat(f) + "\r\n").encode()), A_RU()]))


@scn("A-payload-double-lf", "attest", "FAIL", RX["sig"], ANCH_PAY + " single LF")
def _(c):
    return c.g_rc(c.variant("att-2lf", rc1(c), RC, atts=[A_GO(payload_mut=lambda f: (E.jcs_flat(f) + "\n\n").encode()), A_RU()]))


@scn("A-payload-extra-field", "attest", "FAIL", RX["sig"], ANCH_PAY + " exactly 11 fields")
def _(c):
    return c.g_rc(c.variant("att-extra", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.__setitem__("note", "x")), A_RU()]))


@scn("A-payload-missing-field", "attest", "FAIL", RX["sig"], ANCH_PAY + " exactly 11 fields")
def _(c):
    return c.g_rc(c.variant("att-missing", rc1(c), RC, atts=[A_GO(field_mut=lambda f: f.pop("toolchain")), A_RU()]))


@scn("A-manifest-entry-extra-field", "attest", "FAIL", RX["schema"], "CONFORMANCE.md:64 closed schema")
def _(c):
    return c.g_rc(c.variant("att-entry-extra", rc1(c), RC, atts=[A_GO(entry_mut=lambda e: e.__setitem__("note", "x")), A_RU()]))


@scn("A-manifest-top-extra-field", "attest", "FAIL", RX["schema"], "CONFORMANCE.md:64 closed schema")
def _(c):
    return c.g_rc(c.variant("att-top-extra", rc1(c), RC, top_mut=lambda d: d.__setitem__("note", "x")))


@scn("A-entry-ndjson-sha-differs", "attest", "FAIL", RX["nd"], ANCH_GATE + " byte-identical NDJSON")
def _(c):
    fm, em = _both("0" * 64, "0" * 64, "canonical_ndjson_sha256")
    return c.g_rc(c.variant("att-nd", rc1(c), RC, atts=[A_GO(), A_RU(field_mut=fm, entry_mut=em)]))


@scn("A-entry-ndjson-field-differs-signature-over-live", "attest", "FAIL", RX["nd"], ANCH_GATE + " byte-identical NDJSON",
     note="manifest entry records a different canonical_ndjson_sha256 than the one actually signed")
def _(c):
    return c.g_rc(c.variant("att-nd-field-only", rc1(c), RC, atts=[A_GO(), A_RU(entry_mut=lambda e: e.__setitem__("canonical_ndjson_sha256", "0" * 64))]))


@scn("A-duplicate-go-entries", "attest", "FAIL", RX["schema"], "CONFORMANCE.md:64 Go AND Rust")
def _(c):
    return c.g_rc(c.variant("att-dup-go", rc1(c), RC, atts=[A_GO(), A_GO()]))


@scn("A-third-implementation-entry", "attest", "FAIL", RX["schema"], "CONFORMANCE.md:64 closed schema")
def _(c):
    return c.g_rc(c.variant("att-third", rc1(c), RC, atts=[A_GO(), A_RU(), AttSpec("c", P_GO, "go")]))


@scn("A-signature-namespace-git", "attest", "FAIL", RX["sig"], "CONFORMANCE.md:68 namespace seallink-rc-attestation-v1")
def _(c):
    return c.g_rc(c.variant("att-ns-git", rc1(c), RC, atts=[AttSpec("go", P_GO, custom=ns_signer("go", "git")), A_RU()]))


@scn("A-armor-crlf", "attest", "EITHER", "", "CONFORMANCE.md:118-126 armor", note="schema pattern requires LF")
def _(c):
    return c.g_rc(c.variant("att-armor-crlf", rc1(c), RC, atts=[A_GO(entry_mut=lambda e: e.__setitem__("attestation_sig", e["attestation_sig"].replace("\n", "\r\n"))), A_RU()]))


def _corrupt(line_idx: int, pos: int):
    def em(e):
        lines = e["attestation_sig"].split("\n")
        ln = lines[line_idx]
        lines[line_idx] = ln[:pos] + ("A" if ln[pos] != "A" else "B") + ln[pos + 1:]
        e["attestation_sig"] = "\n".join(lines)
    return em


@scn("A-corrupted-armor-byte-in-embedded-pubkey", "attest", "FAIL", RX["sig"] + "|" + RX["edpoint"] + r"|base64|Truncated|Trailing", ANCH_GATE)
def _(c):
    return c.g_rc(c.variant("att-corrupt", rc1(c), RC, atts=[A_GO(entry_mut=_corrupt(2, 10)), A_RU()]))


@scn("A-corrupted-armor-byte-in-signature", "attest", "FAIL", RX["sig"], ANCH_GATE)
def _(c):
    return c.g_rc(c.variant("att-corrupt-sig", rc1(c), RC, atts=[A_GO(entry_mut=_corrupt(4, 20)), A_RU()]))


for _k in ("normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256"):
    def _mk(k=_k):
        @scn(f"A-manifest-wrong-{k}", "attest", "FAIL", k.replace("_sha256", ""), "CONFORMANCE.md:66-67")
        def _(c):
            return c.g_rc(c.variant(f"att-wrong-{k}", rc1(c), RC, top_mut=lambda d: d.__setitem__(k, "0" * 64)))
    _mk()


@scn("A-manifest-wrong-vector-suite-map", "attest", "FAIL", r"vector_suite_sha256", "CONFORMANCE.md:67 per-suite digests")
def _(c):
    def top(d):
        d["vector_suite_sha256"]["wire-jcs-and-hashes.json"] = "0" * 64
    return c.g_rc(c.variant("att-wrong-suite", rc1(c), RC, top_mut=top))


@scn("A-rc-sha256sums-disagrees-with-observed-traces", "attest", "EITHER", "", "CONFORMANCE.md:67,85 (live_traces 'listed in' SHA256SUMS)",
     note="RC-mode gate never reads SHA256SUMS; only the promotion path and the post-gate lint job do")
def _(c):
    def mut(wt):
        p = wt / "conformance/traces-regtest/SHA256SUMS"
        t = rd(p)
        h = t.split()[0]
        wr(p, t.replace(h, "0" * 64, 1))
    return c.g_rc(c.variant("att-sums-mismatch", rc1(c), RC, mut))


# ============================================================================================
# G8 promotion allowlist (final variants re-signed; --promoted-from rc1)
# ============================================================================================
def _first(dirrel: str) -> str:
    d = WT_BUILD / dirrel
    return sorted(p.relative_to(WT_BUILD).as_posix() for p in d.iterdir() if p.is_file())[0]


_PROMO_FAIL = [
    ("vector-trailing-newline", lambda: m_append("vectors/wire-jcs-and-hashes.json", "\n")),
    ("vector-version-label-bumped", lambda: m_replace("vectors/trace-01-mail-offline-revoke.json", '"version": "1.0.0-draft.27"', '"version": "1.0.0"')),
    ("floor-json-whitespace", lambda: m_append("conformance/floor.json", "\n")),
    ("tools-speclint-comment", lambda: m_append("tools/speclint.py", "# tamper\n")),
    ("tools-gate-comment", lambda: m_append("tools/verify_rc1_gate.py", "# tamper\n")),
    ("tools-requirements-comment", lambda: m_append("tools/requirements-ci.txt", "# tamper\n")),
    ("tools-version-constant-bumped", lambda: m_replace("tools/build_security_suite.py", 'VERSION = "1.0.0-draft.27"', 'VERSION = "1.0.0"')),
    ("tools-new-py", lambda: m_add("tools/helper_new.py", "X = 1\n")),
    ("tools-native-so", lambda: m_add("tools/seallink_verifier.cpython-312-x86_64-linux-gnu.so", b"\x7fELF\x02\x01\x01")),
    ("tools-pth", lambda: m_add("tools/evil.pth", "import os\n")),
    ("tools-package-shadow", lambda: m_add("tools/seallink_verifier/__init__.py", "X = 1\n")),
    ("decisions-edit", lambda: m_append("decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md", "\nextra\n")),
    ("decisions-add", lambda: m_add("decisions/ADR-039-new.md", "# ADR-039\n")),
    ("github-release-yml-edit", lambda: m_append(".github/workflows/release.yml", "# tamper\n")),
    ("github-ci-yml-edit", lambda: m_append(".github/workflows/ci.yml", "# tamper\n")),
    ("github-workflow-add", lambda: m_add(".github/workflows/evil.yml", "name: x\non: push\njobs: {}\n")),
    ("allowed-signers-add-key", lambda: m_append("ALLOWED_SIGNERS", f'evil@test.invalid namespaces="git" {D.pub("evil")}\n')),
    ("implementer-signers-comment", lambda: m_append("conformance/implementer-signers", "# tamper\n")),
    ("traces-observed-and-sums", lambda: _mut_traces),
    ("traces-runner-comment", lambda: m_append("conformance/traces-regtest/run_traces_regtest.py", "# tamper\n")),
    ("traces-readme", lambda: m_append("conformance/traces-regtest/README.md", "\nx\n")),
    ("p2a-readme", lambda: m_append("conformance/p2a-regtest/README.md", "\nx\n")),
    ("archive-edit", lambda: (lambda wt: wr(wt / _first("archive"), rd(wt / _first("archive")) + "\nx\n"))),
    ("profiles-drafts-edit", lambda: m_append("profiles/drafts/PROFILE-ssh-v1.md", "\nx\n")),
    ("profiles-readme-edit", lambda: m_append("profiles/README.md", "\nx\n")),
    ("license-edit", lambda: m_append("LICENSE.md", "\nx\n")),
    ("gitignore-edit", lambda: m_append(".gitignore", "x\n")),
    ("slip-template-edit", lambda: m_append("SLIP-TEMPLATE.md", "\nx\n")),
    ("open-questions-prose", lambda: m_append("OPEN-QUESTIONS.md", "\nextra prose\n")),
    ("spec03-prose-1char", lambda: m_replace(S03, " MUST ", " SHOULD ", 1)),
    ("spec01-maturity-parenthetical", lambda: m_replace("spec/SPEC-01-wire-and-crypto.md", "`dual-impl` (", "`dual-impl` (Go+Rust; ")),
    ("registry-nonlabel", lambda: m_replace("registry/refusal-codes.json", '"description": "', '"description": "X', 1)),
    ("schema-nonlabel", lambda: m_replace("schemas/common.schema.json", '"description": "', '"description": "X', 1)),
    ("runners-prose", lambda: m_append("vectors/RUNNERS.md", "\nextra\n")),
    ("guide01-prose", lambda: m_append("guides/GUIDE-01-custody-and-signers.md", "\nextra prose\n")),
    ("guide01-stale-version", lambda: m_replace("guides/GUIDE-01-custody-and-signers.md", "- **Version:** `1.0.0`", "- **Version:** `1.0.0-rc1`")),
    ("guide01-deleted", lambda: m_delete("guides/GUIDE-01-custody-and-signers.md")),
    ("rename-slip-template", lambda: m_rename("SLIP-TEMPLATE.md", "SLIP-TEMPLATE-v1.md")),
    ("rename-archive-file", lambda: (lambda wt: (wt / _first("archive")).rename(wt / (_first("archive") + ".old")))),
    ("mode-tools-speclint-100755-to-100644", lambda: m_chmod("tools/speclint.py", 0o644)),
    ("mode-tools-seallink_ref-100644-to-100755", lambda: m_chmod("tools/seallink_ref.py", 0o755)),
    ("mode-readme-755", lambda: m_chmod("README.md", 0o755)),
    ("mode-license-755", lambda: m_chmod("LICENSE.md", 0o755)),
    ("delete-archive-file", lambda: (lambda wt: (wt / _first("archive")).unlink())),
    ("add-root-file", lambda: m_add("NOTICE.md", "x\n")),
    ("add-vectors-subdir-json", lambda: m_add("vectors/extra/evil.json", "{}\n")),
    ("add-hidden-dotfile", lambda: m_add(".seallink-override", "x\n")),
    ("add-github-codeowners", lambda: m_add(".github/CODEOWNERS", "* @nobody\n")),
]


def _mut_traces(wt: Path) -> None:
    p = wt / "conformance/traces-regtest/observed-traces.json"
    d = json.loads(rd(p))
    d["elapsed_seconds"] = (d.get("elapsed_seconds") or 0) + 1
    wr(p, json.dumps(d, indent=2, sort_keys=True) + "\n")
    s = wt / "conformance/traces-regtest/SHA256SUMS"
    lines = []
    for ln in rd(s).splitlines():
        h, f = ln.split()
        if f == "observed-traces.json":
            h = E.sha256_hex(p.read_bytes())
        lines.append(f"{h}  {f}")
    wr(s, "\n".join(lines) + "\n")


for _nm, _mf in _PROMO_FAIL:
    def _mk(nm=_nm, mf=_mf):
        reason = RX["promo"] + "|" + RX["tools"] + "|" + RX["mat"] + "|vectors_tree|live_traces|SHA256SUMS|L04|GUIDE-01|Version"
        @scn(f"PR-{nm}", "promotion", "FAIL", reason, ANCH_PROMO)
        def _(c):
            return c.g_final(c.variant(f"promo-{nm}", fin(c), FINAL, mf(), lenient=True))
    _mk()


@scn("PR-rc-without-manifest", "promotion", "FAIL", r"manifest|added=", ANCH_PROMO + " re-verify RC manifest")
def _(c):
    rcv = c.variant("promo-rc-nomanifest", rc1(c), RC, m_delete("conformance/independent-verification.json"), manifest=False)
    return c.g_final(fin(c), rc_commit=rcv)


@scn("PR-rc-corrupted-attestation-signature", "promotion", "FAIL", RX["sig"], ANCH_PROMO + " re-verify RC manifest")
def _(c):
    rcv = c.variant("promo-rc-badsig2", rc1(c), RC, atts=[A_GO(entry_mut=_corrupt(4, 20)), A_RU()])
    return c.g_final(fin(c), rc_commit=rcv)


@scn("PR-rc-maturity-10of11", "promotion", "FAIL", RX["mat"], ANCH_MAT)
def _(c):
    rcv = c.variant("promo-rc-mat10", rc1(c), RC, set_mat("spec/SPEC-07-services-and-portability.md", "vectors"))
    return c.g_final(fin(c), rc_commit=rcv)


@scn("PR-rc-manifest-tag-wrong", "promotion", "FAIL", RX["tag"], ANCH_PROMO)
def _(c):
    rcv = c.variant("promo-rc-mtag", rc1(c), RC, top_mut=lambda d: d.__setitem__("tag", "v1.0.0-rc2"))
    return c.g_final(fin(c), rc_commit=rcv)


@scn("PR-semver-core-mismatch", "promotion", "FAIL", r"core mismatch", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c), rc_tag="v1.0.1-rc1")


@scn("PR-promoted-from-draft", "promotion", "FAIL", r"valid RC tag", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c), rc_commit=c.st["base"], rc_tag=SRC_TAG)


@scn("PR-promoted-from-tag-lies", "promotion", "FAIL", r"mismatch|Version", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c), rc_tag="v1.0.0-rc2")


@scn("PR-promoted-from-final-itself", "promotion", "FAIL", r"mismatch|Version", ANCH_PROMO)
def _(c):
    return c.g_final(fin(c), rc_commit=fin(c), rc_tag=RC)


@scn("PR-omit-promoted-from", "promotion", "FAIL", RX["l23"], ANCH_PROMO + " REQUIRED, fail closed if omitted")
def _(c):
    return c.g_final(fin(c), promoted=False)


@scn("PR-omit-promoted-from-with-allow-unpromoted-test", "promotion", "FAIL", RX["l23"], ANCH_PROMO + " REQUIRED, fail closed if omitted",
     note="CLI flag documented 'Self-test only'; not used by workflows")
def _(c):
    return c.g_final(fin(c), promoted=False, extra=("--allow-unpromoted-test",))


@scn("PR-promotion-only-mode-legit", "promotion", "EITHER", "", ANCH_PROMO, note="--promotion-only skips manifests")
def _(c):
    D.checkout_clean(WT_BUILD, fin(c))
    if c.wt_rc_at != rc1(c):
        D.checkout_clean(WT_RC, rc1(c))
        c.wt_rc_at = rc1(c)
    return D.run_gate(FINAL, WT_BUILD, nd=c.nd, signers=None, allowed=None, explicit=False, promoted_from=WT_RC,
                      promoted_tag=RC, extra=("--promotion-only",))


@scn("PR-require-explicit-signers-missing-path", "promotion", "FAIL", r"require-explicit-signers", "CONFORMANCE.md:68 trust root")
def _(c):
    D.checkout_clean(WT_BUILD, rc1(c))
    return D.run_gate(RC, WT_BUILD, nd=c.nd, signers=None, allowed=c.allowed, explicit=True)


# ============================================================================================
# G9 CLI tag selection helpers (--select-rc-tag / --select-latest-tag)
# ============================================================================================
def _sel(c, args: list[str], tags: list[str], expect_out: str | None) -> dict[str, Any]:
    p = subprocess.run([str(D.PY["312"]), "-I", str(D.TRUSTED / "tools/verify_rc1_gate.py"), *args],
                       input=("\n".join(tags) + "\n").encode(), capture_output=True, env=D.base_env())
    out = (p.stdout + p.stderr).decode().strip()
    rc = p.returncode
    if rc == 0 and expect_out is not None and p.stdout.decode().strip() != expect_out:
        rc = 2
        out = f"unexpected selection {p.stdout.decode().strip()!r} != {expect_out!r}"
    if rc == 0 and expect_out is None:
        rc = 3
        out = f"selection succeeded unexpectedly: {p.stdout.decode().strip()!r}"
    return {"rc": rc, "out": out}


for _nm, _args, _tags, _exp, _want in (
        ("rc.10-over-rc9", ["--select-rc-tag", FINAL], ["v1.0.0-rc9", "v1.0.0-rc.10"], "v1.0.0-rc.10", "PASS"),
        ("rc10-over-rc9-rc2", ["--select-rc-tag", FINAL], ["v1.0.0-rc2", "v1.0.0-rc10", "v1.0.0-rc9"], "v1.0.0-rc10", "PASS"),
        ("dup-rc1-rc.1", ["--select-rc-tag", FINAL], ["v1.0.0-rc1", "v1.0.0-rc.1"], None, "FAIL"),
        ("dup-rc1-rc01", ["--select-rc-tag", FINAL], ["v1.0.0-rc1", "v1.0.0-rc01"], None, "FAIL"),
        ("dup-rc2-rc.02", ["--select-rc-tag", FINAL], ["v1.0.0-rc2", "v1.0.0-rc.02"], None, "FAIL"),
        ("rc0", ["--select-rc-tag", FINAL], ["v1.0.0-rc0"], None, "FAIL"),
        ("other-core-ignored", ["--select-rc-tag", FINAL], ["v1.0.0-rc2", "v1.0.1-rc5"], "v1.0.0-rc2", "PASS"),
        ("uppercase-ignored", ["--select-rc-tag", FINAL], ["v1.0.0-RC9", "v1.0.0-rc2"], "v1.0.0-rc2", "PASS"),
        ("suffix-not-rc", ["--select-rc-tag", FINAL], ["v1.0.0-rc1-hotfix"], "", "PASS"),
        ("latest-final-over-rc", ["--select-latest-tag"], ["v1.0.0-rc.10", "v1.0.0", "v1.0.0-draft.27"], "v1.0.0", "PASS"),
        ("latest-dup-rc", ["--select-latest-tag"], ["v1.0.0-rc1", "v1.0.0-rc.1"], None, "FAIL")):
    def _mk(nm=_nm, args=_args, tags=_tags, exp=_exp, want=_want):
        @scn(f"C-select-{nm}", "select", want, r"Ambiguous|Invalid RC|unexpected|succeeded unexpectedly" if want == "FAIL" else "",
             ANCH_WF + " numeric RC selection, duplicates fail closed")
        def _(c):
            return _sel(c, args, tags, exp)
    _mk()


import scenarios27_wf  # noqa: E402,F401  (workflow-level scenarios)
