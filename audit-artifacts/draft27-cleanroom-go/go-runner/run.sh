#!/bin/sh
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
scratch=$(mktemp -d "$module/.run.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
export CGO_ENABLED=0 TMPDIR="$scratch" GOTMPDIR="$scratch" GOWORK=off
(cd "$module" && go build -o "$scratch/seallink" ./cmd/seallink)
"$scratch/seallink" --root "$module/../../.." "$@"
