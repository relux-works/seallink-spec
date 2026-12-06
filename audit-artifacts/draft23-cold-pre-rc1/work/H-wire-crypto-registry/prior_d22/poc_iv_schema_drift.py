#!/usr/bin/env python3
"""PoC (slice H, LOW): drift between the new closed schema conformance/schemas/independent-verification.schema.json,
CONFORMANCE.md §4/§4.1, OPEN-QUESTIONS.md and CHANGELOG.md for the seallink-rc-attestation-v1 contract.

 a. §4.1 template says `"language":"<go|rust>"` and §4 requires distinct Go vs Rust principals, but the closed schema
    accepts implementations [go, go] or [go, python] (no enum, no uniqueness/contains);
 b. `PrincipalStr` uses `^[^\\s]+$`, whose meaning differs between Python re / ECMA-262 (Unicode whitespace) and Go
    RE2 (ASCII whitespace only): measured with the three engines on NBSP/U+2028/VT;
 c. §4.1 fixes the payload as "lexicographically sorted compact JSON" without naming RFC 8785 / Restricted JCS, while
    `toolchain` (SingleLineText: any chars but LF) may legitimately contain non-ASCII or HTML-special characters:
    three common "compact sorted JSON" serializers give different signed bytes;
 d. CHANGELOG D22-FIX-14 says "10-field", CONFORMANCE §4.1 says 11 (and the template has 11);
 e. OPEN-QUESTIONS.md:21 clean-room corpus list and digest list omit independent-verification.schema.json and
    normative_content_sha256 (CONFORMANCE §4 and CHANGELOG: 41 files incl. the new schema; dual digests).
RESULT: CONFIRMED iff all five drifts are observed.
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import read_text, validator, LOGDIR, write_json, result

HERE = os.path.dirname(os.path.abspath(__file__))
T = "conformance/schemas/independent-verification.schema.json"
H = "1" * 64
base = {"tag": "v1.0.0-rc1", "normative_tree_sha256": H, "normative_content_sha256": H, "vectors_tree_sha256": H,
        "live_traces_sha256": H,
        "vector_suite_sha256": {k: H for k in ["constraints-and-schemas.json", "ledger-scripts-and-opreturn.json",
                                               "refusal-coverage-matrix.json", "security-conformance.json",
                                               "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
                                               "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json",
                                               "wire-jcs-and-hashes.json"]}}


def impl(lang, who):
    return {"language": lang, "status": "pass", "repo_commit": "a" * 40, "toolchain": "x", "total_cases": 3148,
            "canonical_ndjson_sha256": H, "attestation_principal": who,
            "attestation_sig": "-----BEGIN SSH SIGNATURE-----\n" + "A" * 70 + "\n-----END SSH SIGNATURE-----\n"}


v = validator(T)
go_go = dict(base, implementations=[impl("go", "a@x"), impl("go", "b@x")])
go_py = dict(base, implementations=[impl("go", "a@x"), impl("python", "b@x")])
a_ok = v.is_valid(go_go) and v.is_valid(go_py)
print(f"a. schema accepts [go, go]: {v.is_valid(go_go)}; [go, python]: {v.is_valid(go_py)}")

# b. PrincipalStr across engines (reuses regex_engines/ binaries)
D = os.path.join(HERE, "regex_engines")
probes = ["a b", "a b", "a\x0bb", "alice@example"]
items = [{"id": "0", "re": "^[^\\s]+$", "probes": probes}]
pj = os.path.join(D, "principal_probe.json")
json.dump(items, open(pj, "w"), ensure_ascii=False)
gb = os.path.join(D, "re2check")
if not os.path.exists(gb):
    subprocess.run(["go", "build", "-o", "re2check", "."], cwd=D, check=True, env=dict(os.environ, GOFLAGS="-mod=mod"))
subprocess.run([gb, pj, os.path.join(D, "principal_go.json")], check=True)
subprocess.run(["node", os.path.join(D, "run.js"), pj, os.path.join(D, "principal_js.json")], check=True)
g = json.load(open(os.path.join(D, "principal_go.json")))[0]["matches"]
j = json.load(open(os.path.join(D, "principal_js.json")))[0]["matches"]
py = [bool(re.search("^[^\\s]+$", s)) for s in probes]
b_ok = any(py[i] != g[i] or j[i] != g[i] for i in range(len(probes)))
for i, s in enumerate(probes):
    print(f"b. PrincipalStr on {s!r}: python={py[i]} go(RE2)={g[i]} ecma={j[i]}")

# c. "lexicographically sorted compact JSON" is not a byte-exact rule
pay = {"canonical_ndjson_sha256": H, "language": "rust", "live_traces_sha256": H, "normative_content_sha256": H,
       "normative_tree_sha256": H, "repo_commit": "a" * 40, "status": "pass", "tag": "v1.0.0-rc1",
       "toolchain": "rustc 1.83.0 (x86_64-unknown-linux-gnu) <stable> — München", "total_cases": 3148,
       "vectors_tree_sha256": H}
s1 = json.dumps(pay, sort_keys=True, separators=(",", ":"))                        # Python default (ASCII-escaped)
s2 = json.dumps(pay, sort_keys=True, separators=(",", ":"), ensure_ascii=False)    # UTF-8 literal (RFC 8785-like)
s3 = s2.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")    # Go encoding/json default HTML escape
c_ok = len({s1, s2, s3}) == 3
print(f"c. three sorted-compact serializations of one payload differ: {c_ok}")
print(f"   python-default: ...{s1[s1.index('toolchain') - 1:s1.index('total_cases') - 2]}")
print(f"   utf8-literal  : ...{s2[s2.index('toolchain') - 1:s2.index('total_cases') - 2]}")
print(f"   go-html-escape: ...{s3[s3.index('toolchain') - 1:s3.index('total_cases') - 2]}")
conf = read_text("CONFORMANCE.md")
c_ok = c_ok and "RFC 8785" not in conf[conf.index("### 4.1"):] and "JCS" not in conf[conf.index("### 4.1"):]

# d. 10 vs 11 fields
ch = read_text("CHANGELOG.md")
sec22 = ch[ch.index("## [1.0.0-draft.22]"):ch.index("## [1.0.0-draft.21]")]
m10 = re.search(r"`seallink-rc-attestation-v1` (\d+)-field", sec22)
m11 = re.search(r"containing all \*\*(\d+)\*\* fields", conf)
d_ok = bool(m10 and m11 and m10.group(1) != m11.group(1))
print(f"d. CHANGELOG draft.22 says {m10.group(1) if m10 else '?'}-field; CONFORMANCE §4.1 says {m11.group(1) if m11 else '?'}")

# e. OPEN-QUESTIONS corpus list
oq = read_text("OPEN-QUESTIONS.md")
line = [l for l in oq.splitlines() if "Blind Dual-Impl Gate" in l][0]
e_ok = "independent-verification.schema.json" not in line and "normative_content_sha256" not in line and \
    "chainview.schema.json" in line
print(f"e. OPEN-QUESTIONS rc1-gate paragraph lists chainview.schema.json but not independent-verification.schema.json "
      f"nor normative_content_sha256: {e_ok}")
write_json(os.path.join(LOGDIR, "poc_iv_schema_drift.json"), {"a": a_ok, "b": b_ok, "c": c_ok, "d": d_ok, "e": e_ok})
result(a_ok and b_ok and c_ok and d_ok and e_ok, "attestation-contract drift a-e observed")
