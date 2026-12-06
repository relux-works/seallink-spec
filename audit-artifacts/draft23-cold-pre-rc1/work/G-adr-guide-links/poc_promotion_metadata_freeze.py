#!/usr/bin/env python3
"""Slice G (draft.23), clean-room: CONFORMANCE.md §4.1 digest framing + release-label normalization, implemented
ONLY from the CONFORMANCE.md text (no tools/ code), then a simulated label-only `v1.0.0-draft.23 -> v1.0.0` promotion.

Checks:
  A. §4.1 item 1/2 file lists: 41 + 9 entries, ASCII-sorted, unique, regular files.
  B. Worked mini-golden (667bcef1..., 0895f8d5..., 34687cd6...) reproduces.
  C. All 41 files satisfy the `count == 1` label rules for tag v1.0.0-draft.23 (fail-closed precondition).
  D. Digests of the current tree (normative_tree / normative_content / vectors_tree / live_traces vs SHA256SUMS).
  E. observed-traces.json `artifact_sha256` / `artifact_content_sha256` for the 17 normative JSON artifacts equal
     raw sha256 / §4.1-normalized sha256 of the current files (tools/*.py entries are NOT hashed: clean-room).
  F. Simulated promotion: rewrite exactly the §4.1 label positions to `1.0.0` / `v1.0.0`; confirm
     normative_content_sha256 unchanged and normative_tree_sha256 changed; then list the release-state metadata that
     a label-only promotion CANNOT change (any other byte change alters normative_content_sha256 and, per
     SPEC-00:121 / CONFORMANCE.md:70, MUST cut rc(N+1)): `Status: draft` headers, `Evidence / Maturity` headers,
     and OPEN-QUESTIONS OQ-006 `open` / Blocks `v1.0.0`.
Prints one RESULT line. CONFIRMED (exit 0) = a label-only promotion necessarily ships v1.0.0 documents that still
declare `Status: draft` / pre-dual-impl maturity / an open item blocking v1.0.0. NOT-CONFIRMED (exit 1). Error: 2.
Run from repo root with the venv python (-P -s). Read-only; nothing is written.
"""
import hashlib, json, re, sys

H = lambda b: hashlib.sha256(b).hexdigest()
LITERAL_MISSES = set()


def tree_digest(pairs):
    return H("".join(f"{p}:{H(b)}\n" for p, b in sorted(pairs)).encode("utf-8"))


def parse_lists(conf):
    m1 = re.search(r"1\. \*\*Exact Pinned 41-File Normative Corpus.*?\n\s+(.*?)\n", conf)
    m2 = re.search(r"2\. \*\*Exact Pinned 9-File Vector Corpus.*?\n\s+(.*?)\n", conf)
    return re.findall(r"`([^`]+)`", m1.group(1)), re.findall(r"`([^`]+)`", m2.group(1))


def normalize(path, data, bare, out_version="<RELEASE_VERSION>", out_tag="<RELEASE_TAG>"):
    """§4.1 item 4, as written. Returns new bytes; raises on any count != 1 / invalid JSON."""
    s = data.decode("utf-8")
    tag = "v" + bare

    def rep1(old, new, s):
        c = s.count(old)
        if c != 1:
            raise ValueError(f"{path}: expected exactly 1 occurrence of {old!r}, found {c}")
        return s.replace(old, new)
    if path == "vectors/RUNNERS.md":
        first, rest = s.split("\n", 1)
        # §4.1 says `(v<bare>)` -> `(<RELEASE_TAG>)`; the file's line 1 ends with "(`v<bare>`)" (backticks), so the
        # literal token occurs 0 times. Same ambiguity the lead confirmed (lead/poc_runners_title_normalization.log);
        # here we apply the keep-backticks reading (the one the lead found the gate uses) and record the literal miss.
        LITERAL_MISSES.add(path) if first.count(f"({tag})") != 1 else None
        if first.endswith(f"(`{tag}`)"):
            first = first[: -len(f"(`{tag}`)")] + f"(`{out_tag}`)"
        elif first.endswith(f"({tag})"):
            first = first[: -len(f"({tag})")] + f"({out_tag})"
        else:
            raise ValueError(f"{path}: line 1 does not end with the release tag")
        s = first + "\n" + rest
        s = rep1(f"- **Version:** `{bare}`\n", f"- **Version:** `{out_version}`\n", s)
    elif path.endswith(".md"):
        s = rep1(f"- **Version:** `{bare}`\n", f"- **Version:** `{out_version}`\n", s)
    elif path.startswith("registry/"):
        s = rep1(f'"version": "{bare}"', f'"version": "{out_version}"', s)
        json.loads(s)
    elif path.startswith("schemas/"):
        s = rep1(f'"$id": "https://seallink.org/releases/{tag}/{path}"', f'"$id": "https://seallink.org/releases/{out_tag}/{path}"', s)
        json.loads(s)
    elif path.startswith("conformance/schemas/"):
        s = rep1(f'"$id": "https://seallink.org/releases/{tag}/{path}"', f'"$id": "https://seallink.org/releases/{out_tag}/{path}"', s)
        s = s.replace(f'"$ref": "https://seallink.org/releases/{tag}/', f'"$ref": "https://seallink.org/releases/{out_tag}/')
        if tag in s:
            raise ValueError(f"{path}: un-normalized release tag remains")
        json.loads(s)
    else:
        raise ValueError(f"no rule for {path}")
    return s.encode("utf-8")


def main():
    conf = open("CONFORMANCE.md", encoding="utf-8").read()
    norm, vec = parse_lists(conf)
    issues, notes = [], []
    print(f"A. §4.1 item 1: {len(norm)} files (sorted={norm == sorted(norm)}, unique={len(set(norm)) == len(norm)}); "
          f"item 2: {len(vec)} files (sorted={vec == sorted(vec)})")
    if len(norm) != 41 or norm != sorted(norm) or len(vec) != 9 or vec != sorted(vec):
        issues.append("§4.1 lists malformed")
    data = {p: open(p, "rb").read() for p in norm + vec}
    # B. worked mini-golden
    g1 = b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n'
    g2 = b"- **Version:** `<RELEASE_VERSION>`\n"
    gt = tree_digest([("a.md", g2), ("b.json", g1)])
    seg = conf[conf.index("Worked mini-golden"):conf.index("Attestation Payload")]
    want = re.findall(r"(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])", seg)
    want = [want[0], want[1], want[-1]] if len(want) >= 3 else want
    print(f"B. mini-golden: schema {H(g1)[:16]}.. md {H(g2)[:16]}.. tree {gt[:16]}.. stated {[w[:16] for w in want]}")
    if [H(g1), H(g2), gt] != want:
        issues.append("worked mini-golden does not reproduce")
    # C/D. normalization preconditions and digests
    bare = "1.0.0-draft.23"
    normed = {}
    for p in norm:
        normed[p] = normalize(p, data[p], bare)
    print(f"C. count==1 label rule holds for {41 - len(LITERAL_MISSES)}/41 files byte-literally at tag v1.0.0-draft.23; "
          f"literal-token misses (keep-backticks repair applied): {sorted(LITERAL_MISSES)}")
    nt = tree_digest([(p, data[p]) for p in norm])
    nc = tree_digest([(p, normed[p]) for p in norm])
    vt = tree_digest([(p, data[p]) for p in vec])
    lt = H(open("conformance/traces-regtest/observed-traces.json", "rb").read())
    sums = dict(reversed(l.split()) for l in open("conformance/traces-regtest/SHA256SUMS").read().split("\n") if l.strip())
    print(f"D. normative_tree_sha256={nt}\n   normative_content_sha256={nc}\n   vectors_tree_sha256={vt}\n"
          f"   live_traces_sha256={lt} (SHA256SUMS match: {sums.get('observed-traces.json') == lt})")
    if sums.get("observed-traces.json") != lt:
        issues.append("SHA256SUMS does not match observed-traces.json")
    # E. regtest artifact hashes for normative JSON artifacts
    ot = json.load(open("conformance/traces-regtest/observed-traces.json"))
    sv = ot.get("spec_version")
    ok_raw = ok_norm = 0
    arts = [a for a in ot["artifact_sha256"] if not a.endswith(".py")]
    for a in arts:
        raw = open(a, "rb").read()
        ok_raw += ot["artifact_sha256"][a] == H(raw)
        ok_norm += ot["artifact_content_sha256"][a] == H(normalize(a, raw, bare))
    print(f"E. observed-traces spec_version={sv!r}; non-.py artifacts {len(arts)}: raw sha256 match {ok_raw}/{len(arts)}, "
          f"§4.1-normalized sha256 match {ok_norm}/{len(arts)}; .py artifacts {sum(a.endswith('.py') for a in ot['artifact_sha256'])} (not hashed, clean-room)")
    if ok_raw != len(arts) or ok_norm != len(arts):
        issues.append("regtest artifact digests disagree with current files / §4.1 normalization")
    # F. simulated label-only promotion
    promoted = {}
    for p in norm:
        s = normalize(p, data[p], bare, out_version="1.0.0", out_tag="v1.0.0")
        promoted[p] = s
    pc = tree_digest([(p, normalize(p, promoted[p], "1.0.0")) for p in norm])
    pt = tree_digest([(p, promoted[p]) for p in norm])
    print(f"F. promoted v1.0.0: normative_content_sha256 unchanged={pc == nc}; normative_tree_sha256 changed={pt != nt}")
    frozen = []
    for p in norm:
        if not p.endswith(".md"):
            continue
        for i, line in enumerate(promoted[p].decode().split("\n"), 1):
            if re.match(r"- \*\*Status:\*\* `draft`", line):
                frozen.append((p, i, line[:70]))
            elif line.startswith("- **Evidence / Maturity:**"):
                frozen.append((p, i, line[:70]))
            elif line.startswith("| `OQ-006`"):
                cells = [c.strip() for c in line.split("|")]
                frozen.append((p, i, f"OQ-006 status {cells[3]} blocks {cells[4]}"))
    st = sum(1 for f in frozen if "Status:" in f[2])
    mt = sum(1 for f in frozen if "Maturity" in f[2])
    oq = [f for f in frozen if f[2].startswith("OQ-006")]
    for f in frozen:
        print(f"   frozen in promoted v1.0.0: {f[0]}:{f[1]}: {f[2]}")
    # demonstrate that changing any of them alters normative_content_sha256 (=> SPEC-00:121 'MUST cut a new RC')
    p0 = "spec/SPEC-02-ledger-and-names.md"
    alt = dict(promoted)
    alt[p0] = promoted[p0].replace(b"- **Status:** `draft`", b"- **Status:** `final`", 1)
    alt_c = tree_digest([(p, normalize(p, alt[p], "1.0.0")) for p in norm])
    print(f"   editing SPEC-02 `Status: draft` -> `final` changes normative_content_sha256: {alt_c != nc}")
    if issues:
        print("RESULT: NOT-CONFIRMED error/inconsistency in §4.1 machinery: " + "; ".join(issues))
        return 2
    if st or mt or oq:
        print(f"RESULT: CONFIRMED label-only rcN->v1.0.0 promotion (CONFORMANCE §4/§4.1, SPEC-00 §5.1(5)) must ship "
              f"{st} normative docs still declaring `Status: draft`, {mt} `Evidence / Maturity` headers frozen at pre-dual-impl "
              f"values, and OQ-006 `open`/Blocks `v1.0.0`; changing any of them alters normative_content_sha256 => rc(N+1)")
        return 0
    print("RESULT: NOT-CONFIRMED promoted tree carries no draft-state metadata")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
