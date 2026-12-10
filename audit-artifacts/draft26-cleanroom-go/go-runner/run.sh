#!/bin/sh
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
caller=$(pwd -P)
# Keep output paths relative to the caller, even when invoked from outside the module.
if [ "$#" -eq 2 ] && [ "$1" = "--out" ]; then
  case "$2" in -|/*) ;; *) set -- --out "$caller/$2";; esac
fi
cd "$module"
# Each concurrent invocation gets a directory inside this checkout.
scratch=$(mktemp -d "$module/.run.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
export CGO_ENABLED=0 TMPDIR="$scratch" GOTMPDIR="$scratch" GOWORK=off
go run ./cmd/seallink "$@"
