"""
ID(s): S6-NEW-3 (brand-new; surface: tools/build_site.py archive discovery + deploy-site.yml)
Class: I (release-gate bypass for site deployment of non-draft versions)
Severity: MEDIUM (needs a tag signed by an ALLOWED_SIGNERS key - i.e. a maintainer, or simply a
          failed/abandoned signed RC/final tag left in the repository - followed by ANY later deploy)

Claim:
  CONFORMANCE.md:64/:70 make tools/verify_rc1_gate.py the gate for every non-draft (rc and final)
  tag "invoked automatically by BOTH release.yml and deploy-site.yml", and deploy-site.yml's header
  promises that unverified content never mutates /releases/<tag>/. But every deploy runs
  build_site.py with --archive-tags auto, and _discover_archive_tags() republishes EVERY v* tag that
  (1) is SSH-signed by ALLOWED_SIGNERS and (2) carries its own /releases/<tag>/schemas/ $id - with no
  check that a non-draft tag ever passed verify_rc1_gate (no independent-verification.json, no
  dual-impl headers, no Go/Rust attestations, no GitHub Release). A signed v1.0.0-rc1 (or v1.0.0)
  whose release run FAILED the gate is therefore deployed on the next deploy of any other version,
  including its normative JSON Schemas at the canonical https://seallink.org/releases/<tag>/schemas/
  $id URLs and an "Archived Immutable Releases" entry linking to a GitHub Release that does not exist.

Spec anchors: CONFORMANCE.md:64 (gate for v1.0.0-rcN), CONFORMANCE.md:70 (enforced on every non-draft
  tag by both workflows), .github/workflows/deploy-site.yml:3-6 (immutable /releases/<tag>/ policy)
Code anchors: tools/build_site.py:706-777 (_discover_archive_tags: signature + $id only),
  tools/build_site.py:780-940 (_extract_archived_release publishes schemas/registry/vectors/bundles),
  .github/workflows/deploy-site.yml:221-231 (--archive-tags auto on every deploy; the gate at :149-202
  runs only for the version being deployed)

Method (offline temp repo, public APIs): commit an RC tree that FAILS the public verify_rc1_gate
  (draft maturity headers, no manifest), SSH-sign tag v1.0.0-rc1 with a key in a temp ALLOWED_SIGNERS,
  then deploy a later draft with build_site.build_site(..., archive_tags="auto", verify_signers=...)
  exactly as deploy-site.yml does.
Paired controls: (a) verify_rc1_gate refuses that RC tree (it is genuinely unqualified); (b) the same
  RC content signed by a key NOT in ALLOWED_SIGNERS is not archived (the filter that exists works);
  (c) the regular signed draft tag is archived as expected (drafts are meant to be published).

Proposed minimal fix: in _discover_archive_tags(), require for every non-draft tag the same evidence
  as a direct deploy (e.g. re-run verify_rc1_gate / --promoted-from on the archived tag tree, or at
  least require a valid conformance/independent-verification.json + existing GitHub Release), or
  archive only tags recorded in a signed, main-resident list of published releases.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_site as bs  # noqa: E402
import verify_rc1_gate as g  # noqa: E402

ID = "S6-NEW-3"
AUDITED = "a44447f97031510dd9544755fee681aa3a399fed"
SRC, RC, ROGUE_RC, CUR = "v1.0.0-draft.28", "v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0-draft.29"
GIT = ["git", "-c", "user.name=PoC", "-c", "user.email=poc@test.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]


def sh(args, cwd):
    return subprocess.run(args, cwd=str(cwd), check=True, capture_output=True)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="poc-new3-") as tdir:
        td = Path(tdir)
        repo = td / "repo"
        repo.mkdir()
        tar = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", AUDITED], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(repo)], input=tar, check=True)
        sh(GIT + ["init", "-q"], repo)
        sh(GIT + ["add", "-A"], repo)
        sh(GIT + ["commit", "-q", "-m", "draft.28"], repo)
        key, rogue = td / "release_key", td / "rogue_key"
        for k in (key, rogue):
            sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k.name, "-f", str(k)], td)
        allowed = td / "ALLOWED_SIGNERS"
        allowed.write_text('release@test.invalid namespaces="git" ' + " ".join(key.with_suffix(".pub").read_text().split()[:2]) + "\n")

        def sign_tag(tag: str, signer: Path) -> None:
            sh(GIT + ["-c", "gpg.format=ssh", "-c", f"user.signingkey={signer}", "tag", "-s", tag, "-m", tag], repo)

        def relabel_commit(src: str, dst: str) -> None:
            for rel in g.PINNED_NORMATIVE_FILES:
                p = repo / rel
                p.write_bytes(g.relabel(rel, p.read_bytes(), src, dst))
            sh(GIT + ["commit", "-q", "-am", dst], repo)

        sign_tag(SRC, key)                      # ordinary signed draft (control c)
        relabel_commit(SRC, RC)                 # RC tree: draft maturity headers, no independent-verification.json
        sign_tag(RC, key)                       # maintainer-signed RC whose release run would FAIL the gate
        rc_tree = td / "rc_tree"
        rc_tree.mkdir()
        rc_tar = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", RC], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(rc_tree)], input=rc_tar, check=True)
        relabel_commit(RC, ROGUE_RC)            # same content as rc2, signed by a key NOT in ALLOWED_SIGNERS (control b)
        sign_tag(ROGUE_RC, rogue)
        relabel_commit(ROGUE_RC, CUR)           # the version actually being deployed later

        try:
            g.verify_rc1_gate(tag=RC, ndjson_path=td / "py.ndjson", root=rc_tree)
            ctl_a, why = False, "accepted"
        except RuntimeError as exc:
            ctl_a, why = True, str(exc)[:110]
        print(f"[control a] public verify_rc1_gate refuses the {RC} tree: {ctl_a} ({why})")

        out = td / "site"
        info = bs.build_site(CUR, out, archive_tags="auto", root=repo, verify_signers=str(allowed))
        archived = info["archived_releases"]
        sch = out / "releases" / RC / "schemas" / "common.schema.json"
        live_id = json.loads(sch.read_text(encoding="utf-8"))["$id"] if sch.is_file() else None
        index_html = (out / "index.html").read_text(encoding="utf-8")
        defect = RC in archived and live_id == f"https://seallink.org/releases/{RC}/schemas/common.schema.json" \
            and (out / "releases" / RC / f"seallink-spec-{RC}.html").is_file() and RC in index_html
        print(f"[defect] deploy of {CUR} archived={archived}; ungated {RC} schemas live at $id {live_id}; "
              f"HTML edition published: {(out / 'releases' / RC / f'seallink-spec-{RC}.html').is_file()}; listed on index: {RC in index_html}")
        ctl_b = ROGUE_RC not in archived
        ctl_c = SRC in archived
        print(f"[control b] same content signed by a key outside ALLOWED_SIGNERS ({ROGUE_RC}) not archived: {ctl_b}")
        print(f"[control c] signed draft {SRC} archived as intended: {ctl_c}")

    if defect and ctl_a and ctl_b and ctl_c:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
