#!/bin/sh
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
caller=$(pwd -P)
# Keep output paths relative to the caller, even when invoked from outside the module.
if [ "$#" -eq 2 ] && [ "$1" = "--out" ]; then
  case "$2" in -|/*) ;; *) set -- --out "$caller/$2";; esac
fi
cd "$module"
export CGO_ENABLED=0
exec go run ./cmd/seallink "$@"
