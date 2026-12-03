#!/usr/bin/env bash
# Run in a clean checkout of the independent commit. Exit 1 for a failed gate.
set -eu
rust_dir=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$rust_dir" rev-parse --show-toplevel)
destination=${1:?supply an evidence output directory}
implementation=$(git -C "$root" rev-parse HEAD)
mkdir -p "$destination"
cargo test --locked --release --manifest-path "$rust_dir/Cargo.toml" > "$destination/tests.log" 2>&1
rc=0
cargo run --quiet --locked --release --manifest-path "$rust_dir/Cargo.toml" -- --json > "$destination/cases.ndjson" || rc=$?
case "$rc" in 0|1) ;; *) exit "$rc";; esac
jq -s 'group_by(.suite)|map({suite:.[0].suite,rows:length,pass:map(select(.status=="pass"))|length,fail:map(select(.status=="fail"))|length,unimplemented:map(select(.status=="unimplemented"))|length})' "$destination/cases.ndjson" > "$destination/suites.json"
jq -s 'map(select(.runner!=null))|group_by([.suite,.runner])|map({suite:.[0].suite,runner:.[0].runner,rows:length,pass:map(select(.status=="pass"))|length,fail:map(select(.status=="fail"))|length,unimplemented:map(select(.status=="unimplemented"))|length})' "$destination/cases.ndjson" > "$destination/runners.json"
(cd "$root" && shasum -a 256 vectors/*.json) > "$destination/vectors.sha256"
# Source coordinates are diagnostic metadata and never enter verdict computation.
{ for spec in security-conformance refusal-coverage-matrix; do
    awk -F'"' -v s="$spec" '/^      "id":/ && s=="security-conformance" || /^      "code":/ && s=="refusal-coverage-matrix" {print s "\t" $4 "\t" NR}' "$root/vectors/$spec.json"
  done
  for path in "$root"/vectors/trace-*.json; do
    suite=$(basename "$path" .json)
    awk -v s="$suite" '/^  "suite":/ {print s "\t" s "\t" NR}' "$path"
  done
} | jq -Rn '[inputs|split("\t")|{key:(.[0]+"/"+.[1]),value:(.[2]|tonumber)}]|from_entries' > "$destination/.source-lines.tmp"
jq -r --slurpfile lines "$destination/.source-lines.tmp" 'select(.status!="pass") | ["vectors/"+.suite+".json:"+($lines[0][.suite+"/"+.id] // 1 |tostring),.id,(.runner//"trace"),.status,(.actual|tojson),(.expected|tojson)]|@tsv' "$destination/cases.ndjson" > "$destination/discrepancies.tsv"
rm "$destination/.source-lines.tmp"
physics_rc=0
cargo run --quiet --release --locked --manifest-path "$rust_dir/Cargo.toml" --example physical_inventory > "$destination/physical.ndjson" || physics_rc=$?
case "$physics_rc" in 0|1) ;; *) exit "$physics_rc";; esac
cargo run --quiet --release --locked --manifest-path "$rust_dir/Cargo.toml" --example name_input_census > "$destination/name-inputs.ndjson"
count=$(jq -s 'length' "$destination/cases.ndjson")
jq -e '.|length==9 and all(.rows>0)' "$destination/suites.json" >/dev/null
jq -e '.[]|select(.suite=="security-conformance" and .rows==2405)' "$destination/suites.json" >/dev/null
jq -e '.[]|select(.suite=="refusal-coverage-matrix" and .rows==90)' "$destination/suites.json" >/dev/null
ndjson_digest=$(shasum -a 256 "$destination/cases.ndjson" | awk '{print $1}')
jq -n --arg implementation "$implementation" --arg rustc "$(rustc -V)" --arg cargo "$(cargo -V)" --arg target "$(rustc -vV | awk '/^host:/{print $2}')" --arg digest "$ndjson_digest" --argjson rows "$count" --argjson status "$rc" --rawfile hashes "$destination/vectors.sha256" \
'{base_commit:"fe8cc226fa1f4105bb15206e7299936c70227b0c",base_tree:"efbe61b3b3217a58894163782efe01b04629dc6e",implementation_commit:$implementation,rustc:$rustc,cargo:$cargo,host:$target,suite_count:9,row_count:$rows,runner_exit_code:$status,cases_ndjson_sha256:$digest,vector_sha256:($hashes|split("\n")|map(select(length>0)|split("  ")|{key:.[1],value:.[0]})|from_entries)}' > "$destination/independent-verification.json"
exit "$rc"
