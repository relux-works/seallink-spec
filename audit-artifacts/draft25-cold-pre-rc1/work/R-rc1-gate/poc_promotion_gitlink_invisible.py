#!/usr/bin/env python3
"""PoC (slice R, draft.25, LOW): the D25-FIX-02 "strict whole-tree" `--promoted-from` allowlist cannot see gitlinks.

CONFORMANCE.md:70 says `--promoted-from` "diffs the **entire repository tree** between `rcN` and `v1.0.0`, failing closed
on ANY added, deleted, renamed, symlinked, mode-changed, or byte-modified file EXCEPT ..." and the verify_promoted_from()
docstring says "ZERO added ... files anywhere in the tree". `_scan_whole_tree()` (tools/verify_rc1_gate.py:999-1060) builds
the compared set from `os.walk()` of the WORKING TREE; `git ls-files -s` is consulted only for modes/symlinks/bytecode.
A gitlink (tree entry mode 160000) materializes as an EMPTY directory (actions/checkout default `submodules: false`,
`git checkout`, `git worktree add`), so it contributes no entry and is never compared.

Scenario (synthetic rc1 + label-only v1.0.0 built from the draft.25 tree; fresh valid v1.0.0 attestations; trusted gate CLI
exactly as both workflows call it):
  P1: final commit ADDS a gitlink `decisions/vendored` -> an arbitrary commit id (no .gitmodules);
  P2: rc1 already carries a gitlink `vendored` -> commit A; the final RE-POINTS it to commit B (rc1 re-qualified with it);
  control: the same final adding a regular file `decisions/vendored.md` must fail closed.
CONFIRMED if the control fails closed and P1 and P2 pass `--promoted-from` although `git diff --raw rc1 v1.0.0` lists the
gitlink change. Impact is limited (no .gitmodules -> nothing is fetched; adding .gitmodules itself is caught), hence LOW.

Usage: poc_promotion_gitlink_invisible.py [<checkout>]   (venv3.12 python, -P -s)
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if len(sys.argv) > 1:
    os.environ["SEALLINK_CHECKOUT"] = sys.argv[1]
import rc1lib25 as L  # noqa: E402

WORK = Path(os.environ.get("RC1GATE_POC_WORK", "/tmp/claude-1001/s/813929563205/scratchpad/R/poc-gitlink"))


def main() -> int:
    try:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        clone = L.ensure_clone(WORK)
        G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
        K = WORK / "keys"
        L.gen_keys(K, ["go", "rust", "release"])
        nd = L.canonical_ndjson(WORK)
        rt = L.stage_runner(WORK, clone, "rt", rel_signers_text=f'release@seallink.invalid namespaces="git" {L.pub(K, "release")}\n')
        H = L.honest_signers(K)
        rc_tag, fin = "v1.0.0-rc1", "v1.0.0"
        rc_root, _ = L.make_tree(WORK, clone, "rc", L.AUDITED_COMMIT, L.BASE_TAG, rc_tag, G, extras=True, regtest=True)
        fin_root, _ = L.make_tree(WORK, rc_root, "final", L.git(rc_root, "rev-parse", "HEAD"), rc_tag, fin, G, extras=False, regtest=False)
        (rc_root / "conformance/independent-verification.json").write_text(
            json.dumps(L.build_manifest(K, rc_tag, L.digests(G, rc_root, rc_tag), L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")

        def gate(root: Path, rcdir: Path) -> tuple[int, str]:
            man = L.build_manifest(K, fin, L.digests(G, root, fin), L.CANON_SHA, L.CANON_ROWS)
            return L.gate_cli(rt, root, fin, nd, manifest=man, imp_signers=H, extra=["--promoted-from", str(rcdir), "--promoted-from-tag", rc_tag])
        base = L.git(fin_root, "rev-parse", "HEAD")
        r0 = gate(fin_root, rc_root)
        print(f"baseline label-only promotion: exit={r0[0]} :: {L.last_line(r0[1])[:160]}")

        def add_gitlink(repo: Path, path: str, target: str) -> None:
            L.git(repo, "update-index", "--add", "--cacheinfo", f"160000,{target},{path}")
            (repo / path).mkdir(parents=True, exist_ok=True)      # what checkout materializes for an uninitialized submodule
            L.git(repo, "commit", "-q", "-m", f"gitlink {path} -> {target[:12]}")
        # control: a regular file at the same place
        (fin_root / "decisions/vendored.md").write_text("x\n")
        L.git(fin_root, "add", "-A")
        L.git(fin_root, "commit", "-q", "-m", "regular file")
        ctl = gate(fin_root, rc_root)
        print(f"CONTROL final adds decisions/vendored.md: exit={ctl[0]} :: {L.last_line(ctl[1])[:200]}")
        L.git(fin_root, "reset", "-q", "--hard", base)
        # P1: final adds a gitlink
        add_gitlink(fin_root, "decisions/vendored", "1" * 40)
        p1 = gate(fin_root, rc_root)
        raw1 = L.git(fin_root, "diff", "--raw", L.git(rc_root, "rev-parse", "HEAD"), "HEAD", "--", "decisions")
        print(f"P1 final adds gitlink decisions/vendored (160000 -> 1111...): exit={p1[0]} :: {L.last_line(p1[1])[:200]}\n   git diff --raw rc1..v1.0.0 -- decisions: {raw1}")
        L.git(fin_root, "reset", "-q", "--hard", base)
        shutil.rmtree(fin_root / "decisions/vendored", ignore_errors=True)
        # P2: rc1 carries gitlink vendored -> A; final re-points it to B
        add_gitlink(rc_root, "vendored", "a" * 40)
        (rc_root / "conformance/independent-verification.json").write_text(
            json.dumps(L.build_manifest(K, rc_tag, L.digests(G, rc_root, rc_tag), L.CANON_SHA, L.CANON_ROWS), indent=2) + "\n")
        rc_gate = L.gate_cli(rt, rc_root, rc_tag, nd, manifest="keep", imp_signers=H)
        L.git(fin_root, "fetch", "-q", str(rc_root), "HEAD")
        add_gitlink(fin_root, "vendored", "b" * 40)
        p2 = gate(fin_root, rc_root)
        raw2 = L.git(fin_root, "diff", "--raw", "FETCH_HEAD", "HEAD", "--", "vendored")
        print(f"P2 rc1 gate with gitlink vendored->aaaa: exit={rc_gate[0]}; final re-points vendored -> bbbb: exit={p2[0]} :: {L.last_line(p2[1])[:200]}\n"
              f"   git diff --raw rc1..v1.0.0 -- vendored: {raw2}")
        ok = r0[0] == 0 and ctl[0] != 0 and p1[0] == 0 and p2[0] == 0 and "160000" in raw1
        if ok:
            print("RESULT: CONFIRMED -- gitlink additions/retargets between rc1 and v1.0.0 pass the 'whole-tree' --promoted-from allowlist "
                  "(walk of the working tree sees only an empty directory); the equivalent regular-file change fails closed")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- baseline={r0[0]} control={ctl[0]} p1={p1[0]} p2={p2[0]}")
        return 1
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
