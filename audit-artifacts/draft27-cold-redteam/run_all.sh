#!/usr/bin/env bash
# Replay published conformance vectors on an isolated copy of the exact target.
# Requires git, tar, Python 3.11 or 3.12 with venv, and access to pinned wheels.
set -euo pipefail
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
repo=$(cd "$repo" && pwd -P)
base="$repo/.temp/draft27-cold-redteam"
mkdir -p "$base"
scratch=$(mktemp -d "$base/run.XXXXXXXX")
mkdir -p "$scratch"/{work,home,config,cache,tmp}
python_bin=$(command -v "${PYTHON_BIN:-python3.11}")
python_bin=$("$python_bin" -I -c 'import os,sys; print(os.path.abspath(sys.executable))')
pin=bff37882bcfdc0c13a3f72920d9c4699480a575b
tree=d42d7b36c3cc271510377954d7864dadacdca163
tag=v1.0.0-draft.27
test "$(git -C "$repo" rev-parse "refs/tags/$tag")" = bfe237e62be322fdf6a524f5bbb31b9d22abd28e
test "$(git -C "$repo" rev-parse "$tag^{commit}")" = "$pin"
test "$(git -C "$repo" rev-parse "$tag^{tree}")" = "$tree"
git -C "$repo" archive "$pin" | tar -xf - -C "$scratch/work"
echo "tag=$tag commit=$pin tree=$tree"
echo "scratch=$scratch" >&2
env -i HOME="$scratch/home" USERPROFILE="$scratch/home" XDG_CONFIG_HOME="$scratch/config" \
  XDG_CACHE_HOME="$scratch/cache" TMPDIR="$scratch/tmp" TMP="$scratch/tmp" TEMP="$scratch/tmp" \
  PATH=/usr/bin:/bin LC_ALL=C.UTF-8 PIP_CONFIG_FILE=/dev/null \
  /bin/bash -s -- "$scratch" "$python_bin" "$tag" <<'RUN'
set -euo pipefail
scratch=$1
cd "$scratch/work"
"$2" -I -c 'import sys; assert sys.version_info[:2] in ((3,11),(3,12)); print(sys.version)'
"$2" -I -m venv "$scratch/venv"
py="$scratch/venv/bin/python"
"$py" -I -m pip --disable-pip-version-check install --only-binary=:all: --quiet --require-hashes -r tools/requirements-ci.txt
"$py" -I - <<'PY'
from importlib.metadata import version
from jsonschema import Draft202012Validator
for pkg in ("attrs","jsonschema","jsonschema-specifications","referencing","rpds-py"):
    print(f"{pkg}=={version(pkg)}")
print("validator:", Draft202012Validator.META_SCHEMA["$id"])
PY
# Verify the bytes of prior observations; these are not new live observations.
(cd conformance/traces-regtest && sha256sum --check SHA256SUMS)
(cd conformance/p2a-regtest && sha256sum --check SHA256SUMS)
"$py" -I - "$scratch" <<'GATE'
from pathlib import Path
import runpy, sys
g = runpy.run_path("tools/verify_rc1_gate.py")
check = g["_verify_maturity_headers"]
docs = sorted([*Path("spec").glob("SPEC-*.md"), *Path("profiles").glob("PROFILE-*.md")])
assert len(docs) == 11
fixture = Path(sys.argv[1]) / "maturity-only"
for rel in docs:
    p = fixture / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("- **Evidence / Maturity:** `dual-impl`\n", encoding="utf-8")
# The RC header check accepts all eleven correct declarations and identifies one stale declaration.
assert set(check(fixture, "v1.0.0-rc1")) == set(map(str, docs))
(fixture / docs[-1]).write_text("- **Evidence / Maturity:** `vectors`\n", encoding="utf-8")
try:
    check(fixture, "v1.0.0-rc1")
except RuntimeError as err:
    assert "10/11 passed" in str(err) and str(docs[-1]) + ": found 'vectors'" in str(err)
else:
    raise AssertionError("10/11 unexpectedly passed the RC header check")
print("RC header fixture: 11/11 accepted; 10/11 rejected at the expected document")
# Count actual declarations separately. This does not evaluate an RC or attest either implementer.
from collections import Counter
import re
maturity = Counter()
for rel in docs:
    (label,) = re.findall(r"^- \*\*Evidence / Maturity:\*\* `([^`]+)`", rel.read_text(encoding="utf-8"), re.M)
    maturity[label] += 1
print("draft maturity:", dict(sorted(maturity.items())))
print("attestation manifest present:", Path("conformance/independent-verification.json").is_file())
GATE
echo 'speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson rows.ndjson'
"$py" -I tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$scratch/rows.ndjson"
"$py" -I - "$scratch/rows.ndjson" <<'PY'
from collections import Counter
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1])
rows = [json.loads(x) for x in p.read_bytes().splitlines()]
suites = {x.name for x in pathlib.Path("vectors").glob("*.json")}
counts = Counter(x["suite"] for x in rows)
if len(suites) != 11 or set(counts) != suites or any(x["ok"] is not True for x in rows):
    sys.exit("Published-suite inventory or an expected outcome did not match.")
print("total_rows:", len(rows))
for s, n in sorted(counts.items()):
    print(f"  {s}: {n}")
print("ndjson_sha256:", hashlib.sha256(p.read_bytes()).hexdigest())
PY
"$py" -I tools/verify_rc1_gate.py --tag "$3" --skip-if-draft
echo 'replay_exit=0'
RUN
