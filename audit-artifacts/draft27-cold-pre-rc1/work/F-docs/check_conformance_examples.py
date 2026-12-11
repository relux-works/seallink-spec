#!/usr/bin/env python3
"""Slice F / claim 2: CONFORMANCE.md §4/§4.1 — CommonMark/GFM rendering and byte-exact recomputation of the worked
examples from the *rendered* code-span / code-block text (pandoc JSON AST for -f commonmark and -f gfm), plus the
OpenSSH golden verification exactly as the text instructs.

Usage: python3 -I check_conformance_examples.py [REPO_ROOT]
Requires /home/agent/.local/bin/pandoc and ssh-keygen (OpenSSH >= 8.2).
Prints every digest under both readings of the in-span "\\n" (LF vs literal backslash-n) and ends with
RESULT: REFUTED (all goldens reproduce under the documented LF convention, renderings agree, no swallowed text)
or RESULT: CONFIRMED (problem list).
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
PANDOC = "/home/agent/.local/bin/pandoc"
problems = []
H = lambda b: hashlib.sha256(b).hexdigest()

md = (ROOT / "CONFORMANCE.md").read_text("utf-8")
sec = md[md.index("## 4. Interoperability Bar"):]


def ast(fmt):
    out = subprocess.run([PANDOC, "-f", fmt, "-t", "json"], input=sec.encode(), capture_output=True, check=True).stdout
    return json.loads(out)


def walk(node, acc):
    if isinstance(node, dict):
        t = node.get("t")
        if t in ("Code", "CodeBlock"):
            acc.append((t, node["c"][0][1], node["c"][1]))
        elif t in ("RawInline", "RawBlock"):
            acc.append((t, [node["c"][0]], node["c"][1]))
        for v in node.values():
            walk(v, acc)
    elif isinstance(node, list):
        for v in node:
            walk(v, acc)
    return acc


els = {fmt: walk(ast(fmt), []) for fmt in ("commonmark", "gfm")}
print(f"[render] code/raw elements in §4..end: commonmark={len(els['commonmark'])} gfm={len(els['gfm'])} identical={els['commonmark'] == els['gfm']}")
if els["commonmark"] != els["gfm"]:
    problems.append("commonmark vs gfm code text differs")
for fmt, e in els.items():
    raw = [x for x in e if x[0].startswith("Raw")]
    print(f"[render:{fmt}] RawInline/RawBlock (text swallowed as HTML): {len(raw)} {raw[:3]}")
    if raw:
        problems.append(f"{fmt}: raw HTML in §4/§4.1: {raw}")
E = els["commonmark"]
spans = [x[2] for x in E if x[0] == "Code"]
blocks = [(x[1], x[2]) for x in E if x[0] == "CodeBlock"]

# normalization-rule code spans must survive rendering verbatim (backticks inside double-backtick spans)
for needle in ["- **Version:** `<bare>`", "- **Version:** `<RELEASE_VERSION>`", "(`v<bare>`)", "(`<RELEASE_TAG>`)",
               "- **Evidence / Maturity:** `dual-impl`", '"version": "<bare>"', '"version": "<RELEASE_VERSION>"',
               "https://seallink.org/releases/v<bare>/<path>", "https://seallink.org/releases/<RELEASE_TAG>/<path>",
               '"https://seallink.org/releases/v<bare>/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/',
               "rel:sha256\\n", 'f"{rel_path}:{sha256_lower_hex(content_bytes)}\\n"']:
    ok = needle in spans
    print(f"[render] code span {needle!r}: {'present' if ok else 'MISSING'}")
    if not ok:
        problems.append(f"code span missing after rendering: {needle}")

# nested list structure of §4.1 item 4 (5 category bullets + worked-example bullets nested 2 levels)
doc = ast("commonmark")


def find_ordered(blocks_):
    for b in blocks_:
        if b.get("t") == "OrderedList":
            return b
        if b.get("t") in ("Div",):
            r = find_ordered(b["c"][1])
            if r:
                return r
    return None


ol = find_ordered(doc["blocks"])
items = ol["c"][1]
print(f"[render] §4.1 ordered list items: {len(items)} (expected 4)")
it4 = items[3]
bl = [b for b in it4 if b["t"] == "BulletList"]
cat = bl[0]["c"] if bl else []
print(f"[render] item 4 category bullets: {len(cat)} (expected 6 = 5 rules + 1 mini-golden + 1 RUNNERS example? see below)")
nested = [[b for b in li if b["t"] == "BulletList"] for li in cat]
print(f"[render] item 4 bullets carrying a nested list: {[i for i, n in enumerate(nested) if n]} with sizes {[len(n[0]['c']) for n in nested if n]}")
if len(items) != 4 or not bl:
    problems.append("§4.1 ordered/nested list structure not as authored")


def span_starting(prefix):
    return next(s for s in spans if s.startswith(prefix))


ex = {
    "schema_in": span_starting('{"$id":"https://seallink.org/releases/v0.0.0-example.1/'),
    "schema_out": span_starting('{"$id":"https://seallink.org/releases/<RELEASE_TAG>/'),
    "md_in": span_starting("- **Version:** `0.0.0-example.1`"),
    "md_out": span_starting("- **Version:** `<RELEASE_VERSION>`\\n"),
    "manifest": span_starting("a.md:"),
    "run_in": span_starting("# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)"),
    "run_out": span_starting("# SealLink Conformance Vector Runner Contract (`<RELEASE_TAG>`)"),
}
for k, s in ex.items():
    print(f"[span] {k}: {s!r}")

lf = lambda s: s.replace("\\n", "\n").encode()
lit = lambda s: s.encode()
claims = {"schema_out": "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0",
          "md_out": "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f",
          "manifest": "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a",
          "run_out": "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2"}
for key, want in claims.items():
    a, b = H(lf(ex[key])), H(lit(ex[key]))
    print(f"[digest] {key}: LF-reading={a} | literal-'\\n'-reading={b} | claimed={want} -> LF {'MATCH' if a == want else 'no'}, literal {'MATCH' if b == want else 'no'}")
    if a != want:
        problems.append(f"{key} golden does not reproduce under the LF reading")
man = f"a.md:{H(lf(ex['md_out']))}\nb.json:{H(lf(ex['schema_out']))}\n".encode()
print(f"[digest] manifest re-framed from sub-goldens per item 3: {H(man)} == claimed: {H(man) == claims['manifest']}; equals span bytes: {lf(ex['manifest']) == man}")

# documented rule applied by an independent implementation to the input snippets
tag, bare = "v0.0.0-example.1", "0.0.0-example.1"
n_schema = re.sub(r'("\$id"\s*:\s*"https://seallink\.org/releases/)' + re.escape(tag) + "/", r"\1<RELEASE_TAG>/", ex["schema_in"], count=1)
n_md = ex["md_in"].replace(f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`", 1)
n_run = ex["run_in"].replace(f"(`{tag}`)", "(`<RELEASE_TAG>`)", 1).replace(f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`", 1)
for name, got, want in (("schema", n_schema, ex["schema_out"]), ("md", n_md, ex["md_out"]), ("runners", n_run, ex["run_out"])):
    print(f"[rule] documented rule maps {name} input -> documented output: {got == want}")
    if got != want:
        problems.append(f"documented rule does not map {name} input to output")
json.loads(lf(n_schema))

# auditor-only cross-check against the reference gate (clean-room readers never see tools/)
sys.path.insert(0, str(ROOT / "tools"))
import verify_rc1_gate as g  # noqa: E402
for k, rel, src in (("schema_out", "schemas/common.schema.json", ex["schema_in"]), ("md_out", "spec/SPEC-01-wire-and-crypto.md", ex["md_in"]),
                    ("run_out", "vectors/RUNNERS.md", ex["run_in"])):
    v = g.normalize_normative_file(rel, lf(src), tag)
    print(f"[reference] verify_rc1_gate.normalize_normative_file({rel}) -> {H(v)} == claimed: {H(v) == claims[k]}")
    if H(v) != claims[k]:
        problems.append(f"reference normalization disagrees for {k}")

# payload golden + OpenSSH verification exactly as instructed
signer = next(t for c, t in blocks if t.startswith("example-go@test.invalid"))
payload_line = next(t for c, t in blocks if "json" in c and t.startswith('{"canonical_ndjson_sha256":"1111'))
sig = next(t for c, t in blocks if t.startswith("-----BEGIN SSH SIGNATURE-----"))
print(f"[payload] rendered block is a single line: {chr(10) not in payload_line}")
pb = payload_line.encode() + b"\n"  # "1 line + trailing \n" per CONFORMANCE.md:114
want_p = "4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6"
print(f"[payload] sha256(line+LF)={H(pb)} claimed={want_p} match={H(pb) == want_p}; sha256(line without LF)={H(payload_line.encode())}")
obj = json.loads(pb)
jcs = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
print(f"[payload] JCS-sorted compact + LF: {jcs == pb}; fields={len(obj)} (doc: 11); keys match template order: {list(obj) == sorted(obj)}")
if H(pb) != want_p or jcs != pb or len(obj) != 11:
    problems.append("payload golden mismatch")
tmpl = next(t for c, t in blocks if t.startswith('{"canonical_ndjson_sha256":"<Hex64>"'))
tkeys = re.findall(r'"([a-z_0-9]+)":', tmpl)
print(f"[payload] template keys == golden keys: {tkeys == list(obj)}")
if tkeys != list(obj):
    problems.append("payload template keys differ from golden")


def verify(td, sigfile, payload_bytes, signers="implementer-signers"):
    (td / "p.bin").write_bytes(payload_bytes)
    with open(td / "p.bin", "rb") as fh:
        return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signers, "-I", "example-go@test.invalid",
                               "-n", "seallink-rc-attestation-v1", "-s", sigfile], stdin=fh, cwd=td, capture_output=True, text=True)


with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    (td / "implementer-signers").write_text(signer + "\n")
    (td / "payload.sig").write_text(sig + "\n")
    r = verify(td, "payload.sig", pb)
    print(f"[ssh-keygen -Y verify] rc={r.returncode} stdout={r.stdout.strip()!r} stderr={r.stderr.strip()!r}")
    if r.returncode != 0:
        problems.append("ssh-keygen -Y verify failed on the rendered golden")
    r2 = verify(td, "payload.sig", payload_line.encode())
    print(f"[negative control] payload without trailing LF: rc={r2.returncode} (expected non-zero)")
    r3 = verify(td, "payload.sig", pb.replace(b'"tag":"v0.0.0-example.1"', b'"tag":"v0.0.0-example.2"'))
    print(f"[negative control] tampered tag: rc={r3.returncode} (expected non-zero)")
    (td / "wrong-ns.sh").write_text("")
    r4 = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "implementer-signers", "-I", "example-go@test.invalid", "-n", "seallink-v1",
                         "-s", "payload.sig"], stdin=open(td / "p.bin", "rb"), cwd=td, capture_output=True, text=True)
    print(f"[negative control] wrong namespace seallink-v1: rc={r4.returncode} (expected non-zero)")
    if r2.returncode == 0 or r3.returncode == 0 or r4.returncode == 0:
        problems.append("negative control unexpectedly verified")
    ver = subprocess.run(["ssh", "-V"], capture_output=True, text=True)
    print(f"[env] {ver.stderr.strip() or ver.stdout.strip()}")

print("\nPROBLEMS:" if problems else "\nPROBLEMS: none")
for p in problems:
    print("  -", p)
print("RESULT: CONFIRMED" if problems else "RESULT: REFUTED")
