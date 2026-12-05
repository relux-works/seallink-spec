#!/usr/bin/env python3
"""Survey every JournalSeed instance in the vectors and compare the serialized shapes the
vectors actually use with (a) RUNNERS.md §2.2 prose and (b) runner-contract JournalSeed schema.

Collects `inputs.journal` from refusal-coverage-matrix.json and security-conformance.json cases
(plus any nested `journal` objects inside step arrays) and traces' initial_journal_state.
Run from repo root with the venv python. Prints a JSON summary.
"""
import collections
import json
import re
import sys

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def walk_journals(obj, path, out, depth=0):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("journal", "initial_journal_state") and isinstance(v, dict):
                out.append((path + "." + k, v))
            if depth < 6:
                walk_journals(v, path + "." + k, out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            if depth < 6:
                walk_journals(v, "%s[%d]" % (path, i), out, depth + 1)


def tname(v):
    return {dict: "object", list: "array", str: "string", int: "integer", bool: "boolean", type(None): "null"}.get(type(v), type(v).__name__)


def keyfmt(k):
    if HEX64.match(k):
        return "hex64"
    if "|" in k:
        return "pipe:%d-parts" % (k.count("|") + 1)
    return "other"


def main():
    journals = []
    for f in ("vectors/refusal-coverage-matrix.json", "vectors/security-conformance.json"):
        d = json.load(open(f, encoding="utf-8"))
        for c in d["cases"]:
            cid = c.get("id") or c.get("code")
            walk_journals(c["inputs"], "%s:%s:%s" % (f.split("/")[-1], c["runner"], cid), journals)
        del d
    for f in ("trace-01-mail-offline-revoke", "trace-02-guardian-succession-assent",
              "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake"):
        d = json.load(open("vectors/%s.json" % f, encoding="utf-8"))
        walk_journals(d, f, journals)
    summary = {"journal_instances": len(journals)}
    field_types = collections.defaultdict(collections.Counter)
    key_formats = collections.defaultdict(collections.Counter)
    entry_fields = collections.defaultdict(collections.Counter)
    examples = {}
    no_journal_id = []
    for p, j in journals:
        if "journal_id" not in j:
            no_journal_id.append(p)
        for k, v in j.items():
            field_types[k][tname(v)] += 1
            if isinstance(v, dict):
                for kk, vv in v.items():
                    key_formats[k][keyfmt(kk)] += 1
                    if isinstance(vv, dict):
                        for f2 in vv:
                            entry_fields[k][f2] += 1
                    else:
                        entry_fields[k]["<value:%s>" % tname(vv)] += 1
                    examples.setdefault((k, keyfmt(kk)), (p, kk, vv if not isinstance(vv, (dict, list)) else json.dumps(vv)[:200]))
            elif isinstance(v, list):
                for it in v:
                    if isinstance(it, dict):
                        for f2 in it:
                            entry_fields[k][f2] += 1
                        examples.setdefault((k, "item-object"), (p, json.dumps(it)[:240]))
                    else:
                        entry_fields[k]["<item:%s>" % tname(it)] += 1
                        examples.setdefault((k, "item-" + tname(it)), (p, json.dumps(it)[:200]))
    summary["journals_without_journal_id"] = len(no_journal_id)
    summary["journals_without_journal_id_examples"] = no_journal_id[:5]
    summary["field_types"] = {k: dict(v) for k, v in sorted(field_types.items())}
    summary["map_key_formats"] = {k: dict(v) for k, v in sorted(key_formats.items())}
    summary["entry_fields"] = {k: dict(v) for k, v in sorted(entry_fields.items())}
    summary["examples"] = {"%s/%s" % k: v for k, v in sorted(examples.items())}
    print(json.dumps(summary, indent=1, default=str))


if __name__ == "__main__":
    main()
