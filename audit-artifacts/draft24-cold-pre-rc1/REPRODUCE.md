# Reproduction notes

Use a fresh clone and private, absolute scratch directories. The conformance runtime here was CPython 3.12.16 on Linux. The optional documentation link/render checks used the host's markdown-it-py 3.0.0 separately from that pinned runtime. The network observations are snapshots in time.

```bash
set -euo pipefail
# Set SOURCE to a checkout containing the immutable tag and AUDIT to this report's directory.
SOURCE=$(cd "$SOURCE" && pwd -P)
A=$(cd "$AUDIT" && pwd -P)
TAG=v1.0.0-draft.24
SHA=58ab5b5af4d1a8c1994647e9202e23e1111e4b3e
R=$(mktemp -d)
R=$(cd "$R" && pwd -P)
mkdir -p "$R"/{home,config,cache,tmp,repo,reader,blind-output}
export HOME="$R/home" USERPROFILE="$R/home" XDG_CONFIG_HOME="$R/config" XDG_CACHE_HOME="$R/cache"
export TMPDIR="$R/tmp" TMP="$R/tmp" TEMP="$R/tmp" PIP_CACHE_DIR="$R/cache/pip" PYTHONDONTWRITEBYTECODE=1
unset PYTHONHOME PYTHONPATH
test "$(git -C "$SOURCE" rev-parse "$TAG^{commit}")" = "$SHA"
git -C "$SOURCE" archive "$SHA" | tar -xf - -C "$R/repo"
cd "$R/repo"
python3.12 -m venv "$R/venv"
P="$R/venv/bin/python"
"$P" -I -m pip install --require-hashes -r tools/requirements-ci.txt
# Export the reader corpus by Git pathname only. No tools or reference transcript are in its cwd.
git -C "$SOURCE" archive "$SHA" CONFORMANCE.md OPEN-QUESTIONS.md spec 'profiles/PROFILE-*' schemas registry conformance/schemas vectors conformance/traces-regtest/SHA256SUMS conformance/floor.json | tar -xf - -C "$R/reader"
(cd "$R/reader" && "$P" -IB "$A/checks/reconstruct.py" "$R/blind-output")
(cd "$R/reader" && "$P" -IB "$A/checks/semantics.py")
PYTHONHASHSEED=1  "$P" -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson "$R/full.ndjson"
PYTHONHASHSEED=42 "$P" -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$R/vo.ndjson"
"$P" -I "$A/checks/rowcheck.py" "$R/full.ndjson" "$R/vo.ndjson" "$R/blind-output/expected.ndjson"
"$P" -I "$A/checks/chain_read.py" --self-check
"$P" -I "$A/checks/chain_read.py" --json "$R/chain-exceptions.json"
"$P" "$A/checks/reverse_edges.py"
"$P" -I "$A/checks/trace_read.py"
"$P" -I conformance/traces-regtest/run_traces_regtest.py --self-check
(cd conformance/traces-regtest && sha256sum -c SHA256SUMS)
(cd conformance/p2a-regtest && sha256sum -c SHA256SUMS)
"$P" -I tools/verify_rc1_gate.py --self-test
# To reproduce the two complete campaigns, bound --workers to the available resources.
"$P" -I tools/mutation_audit.py --target all --mode all --strict-semantic --workers 4 --json-out "$R/full-mut.json"
"$P" -I tools/mutation_audit.py --target all --mode all --strict-semantic --vectors-only --workers 3 --json-out "$R/vo-mut.json"
```

The independent semantic checker reports disagreement and explicitly unadjudicated cases as data. Likewise the ChainView classifier reports materialized, partial, explicitly exempt and deliberately schema-invalid inputs separately. Inspect their reports as well as exit codes.

For the full gate drill, use the same pinned runtime and fresh isolated root. These commands create synthetic signed **manifests** in two disposable worktrees; they do not sign or publish Git release tags. The first checkout contains the unchanged gate. No production key or credential is needed.

```bash
mkdir -p "$R/drill"
cd "$R/drill"
git clone --no-local "$SOURCE" fixture
git -C fixture checkout --detach "$SHA"
git -C fixture worktree add --detach ../rc "$SHA"
git -C fixture worktree add --detach ../final "$SHA"
"$P" -I "$A/checks/promotion.py" prepare
"$P" -I "$A/checks/promotion.py" lint rc
"$P" -I "$A/checks/promotion.py" lint final
(cd rc && "$P" -I conformance/traces-regtest/run_traces_regtest.py --self-check)
(cd final && "$P" -I conformance/traces-regtest/run_traces_regtest.py --self-check)
"$P" -I "$A/checks/promotion.py" gate
"$P" -I "$A/checks/promotion.py" signers
"$P" -I "$A/checks/promotion.py" guide
```

The floor controls used a separate fresh export for a top-level extra key and the JSON array `[]`. For each edit, run `tools/speclint.py --strict --require-jsonschema` and `tools/mutation_audit.py --target adapter --mode logic --list-sites` with that export as cwd. Require exit 1 and the named schema error as recorded in [floor.txt](evidence/floor.txt).

For local Markdown links use `python3 -I "$A/checks/links.py" "$R/repo"` with markdown-it-py installed. Point it at a *tag export* so it does not count audit documents. For the archive comparison, download the GitHub REST releases list (`/repos/relux-works/seallink-spec/releases?per_page=100`) as JSON, then run `python3 -I "$A/checks/archive.py" "$SOURCE" "$R/releases.json" historical` (or `current` for draft.24 schemas and any published assets). It reads Git blobs, downloads official assets, and records the HTTP status, lengths, SHA-256s and comparison outcome. A missing release never supplies a reference digest. Build current bundle references with the tagged `tools/build_site.py --version v1.0.0-draft.24 --archive-tags none --out "$R/site"` from the exact source. The draft.2/17 fallback build used those two explicit archive tags, `--verify-signers` with the target ALLOWED_SIGNERS and `--archived-assets-dir` containing the verified draft.2 Markdown and its sidecar.
