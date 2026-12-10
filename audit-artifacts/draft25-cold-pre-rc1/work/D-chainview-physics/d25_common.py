#!/usr/bin/env python3
"""Shared helpers for slice D (draft.25, session 1fd89b). No tools/ imports.
Checkout path: argv[1] or default below. Cases are one-per-line in the 3 shards (line = 1-based file line)."""
import json, os, sys

DEFAULT_ROOT = "/home/agent/seallink-spec-d25-cold-1fd89b-d"
SHARDS = ["security-conformance-01-wire-identity-origin.json",
          "security-conformance-02-logs-contracts-spv.json",
          "security-conformance-03-grants-sessions-modules.json"]
SHORT = {SHARDS[0]: "S1", SHARDS[1]: "S2", SHARDS[2]: "S3"}
POSITIVE = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "PASS"}


def root_from_argv(argv=None):
    argv = sys.argv if argv is None else argv
    r = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else DEFAULT_ROOT
    if not os.path.isfile(os.path.join(r, "vectors", "RUNNERS.md")):
        print("ERROR: not a seallink-spec checkout: %s" % r)
        sys.exit(2)
    return os.path.abspath(r)


def iter_cases(root, shards=SHARDS, want=None, prefix=None):
    """Yield (shard_short, line_no, case). want: set of ids; prefix: tuple of id prefixes."""
    for sh in shards:
        with open(os.path.join(root, "vectors", sh), "r", encoding="utf-8") as f:
            for ln, line in enumerate(f, 1):
                s = line.strip()
                if not s.startswith('{"'):
                    continue
                if want is not None or prefix is not None:
                    i = s.find('"id":"')
                    if i < 0:
                        continue
                    j = s.find('"', i + 6)
                    cid = s[i + 6:j]
                    if not ((want is not None and cid in want) or (prefix is not None and cid.startswith(prefix))):
                        continue
                if s.endswith(","):
                    s = s[:-1]
                c = json.loads(s)
                yield SHORT[sh], ln, c


def get_cases(root, ids):
    out = {}
    for sh, ln, c in iter_cases(root, want=set(ids)):
        out[c["id"]] = (sh, ln, c)
    return out


def result(confirmed, msg):
    print("RESULT: %s %s" % ("CONFIRMED" if confirmed else "NOT-CONFIRMED", msg))
    sys.exit(0 if confirmed else 1)
