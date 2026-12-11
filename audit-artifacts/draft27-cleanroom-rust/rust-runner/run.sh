#!/bin/sh
set -eu
crate_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
if ! command -v cargo >/dev/null 2>&1 && [ -x "${CARGO_HOME:-$HOME/.cargo}/bin/cargo" ]; then
    PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"; export PATH
fi
mkdir -p "$crate_dir/target"
TMPDIR=$(mktemp -d "$crate_dir/target/run.XXXXXXXX")
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT
cargo run --quiet --locked --release --manifest-path "$crate_dir/Cargo.toml" -- "$@"
