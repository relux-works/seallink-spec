#!/usr/bin/env python3
"""G-0x PoC (residue of draft.23 H-2 / slice-G G-01): D24-FIX-03 flipped Status to `decided` and narrowed OQ-006,
but the 11 `Evidence / Maturity` headers stay at pre-dual-impl values (`prose`/`vectors`). The rc1 gate certifies
`dual-impl` (SPEC-00 §5.1(4)/(5), CONFORMANCE §4), yet label-only promotion (CONFORMANCE §4.1 item 4) cannot touch
these lines, so a v1.0.0 promoted from an rc cut from this text must ship `vectors`/`prose`. Implements the §4.1
normalization from the text (clean-room) to show that editing one maturity header changes normative_content_sha256.
Exit 0 CONFIRMED / 1 / 2."""
import hashlib, json, re, sys
H = lambda b: hashlib.sha256(b).hexdigest()
FILES = sorted(["CONFORMANCE.md", "OPEN-QUESTIONS.md", "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
    "profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"] +
    [f"registry/{n}.json" for n in ["actions", "artifact-schemes", "constraints", "crypto-algorithms", "key-roles", "locator-schemes", "object-types", "opreturn-actions", "refusal-codes", "service-types"]] +
    [f"schemas/{n}.schema.json" for n in ["card", "common", "contract", "credential", "grant", "guardian", "invocation", "log", "manifest", "name-value", "origin", "profile-agent", "profile-artifact", "profile-mail", "runner-contract"]] +
    [f"spec/SPEC-0{k}-{n}.md" for k, n in enumerate(["architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody", "origin-and-guardianship", "contracts-and-credentials", "grants-and-delegation", "services-and-portability"])] + ["vectors/RUNNERS.md"])
def normalize(path, text, bare):
    def rep(t, a, b):
        assert t.count(a) == 1, (path, a, t.count(a)); return t.replace(a, b)
    if path.endswith(".md"):
        t = rep(text, f"- **Version:** `{bare}`", "- **Version:** `<RELEASE_VERSION>`")
        if path == "vectors/RUNNERS.md": t = rep(t, f"(`v{bare}`)", "(`<RELEASE_TAG>`)")
        return t
    if path.startswith("registry/"):
        t = re.sub(r'"version": "' + re.escape(bare) + '"', '"version": "<RELEASE_VERSION>"', text, count=1); json.loads(t); return t
    if path.startswith("schemas/"):
        t = text.replace(f"https://seallink.org/releases/v{bare}/", "https://seallink.org/releases/<RELEASE_TAG>/", 1); json.loads(t); return t
    # conformance/schemas: root "$id" release tag (path .../conformance/schemas/...) AND every ".../v<bare>/schemas/ prefix
    t = text.replace(f'"https://seallink.org/releases/v{bare}/conformance/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/conformance/schemas/', 1)
    t = t.replace(f'"https://seallink.org/releases/v{bare}/schemas/', '"https://seallink.org/releases/<RELEASE_TAG>/schemas/'); json.loads(t); return t
def tree(contents):
    return H("".join(f"{p}:{H(contents[p].encode())}\n" for p in FILES).encode())
try:
    assert len(FILES) == 41
    raw = {p: open(p, encoding="utf-8").read() for p in FILES}
    bare = "1.0.0-draft.24"
    base = tree({p: normalize(p, raw[p], bare) for p in FILES})
    mats = {}
    for p in FILES:
        if p.endswith(".md"):
            m = re.search(r"^- \*\*Evidence / Maturity:\*\* `([^`]+)`", raw[p], re.M)
            if m: mats[p] = m.group(1)
    conf = open("CONFORMANCE.md", encoding="utf-8").read()
    label_rules = re.search(r"4\. \*\*Exact Release-Label Metadata Normalization.*?\n((?:   - .*\n)+)", conf).group(1)
    in_labels = "Evidence / Maturity" in label_rules or "Status" in label_rules
    s0 = open("spec/SPEC-00-architecture.md", encoding="utf-8").read()
    tracks = "Each specification document independently tracks its empirical maturity" in s0
    gate = "Go and Rust required by the `v1.0.0-rc1` release gate" in s0
    mod = dict(raw); mod["spec/SPEC-01-wire-and-crypto.md"] = mod["spec/SPEC-01-wire-and-crypto.md"].replace("- **Evidence / Maturity:** `vectors`", "- **Evidence / Maturity:** `dual-impl`", 1)
    after = tree({p: normalize(p, mod[p], bare) for p in FILES})
    print(f"Evidence / Maturity headers in the 41 files: {len(mats)} -> {sorted(set(mats.values()))} {mats}")
    print(f"§4.1 item 4 label set mentions Evidence/Maturity or Status lines: {in_labels}")
    print(f"SPEC-00 §5.1(4) 'each document independently tracks its empirical maturity': {tracks}; dual-impl = rc1 gate: {gate}")
    print(f"normative_content_sha256 (clean-room §4.1 implementation) at draft.24: {base}")
    print(f"... after flipping SPEC-01 maturity `vectors` -> `dual-impl`:          {after}  (changed: {after != base})")
    if len(mats) == 11 and set(mats.values()) <= {"prose", "vectors"} and not in_labels and after != base:
        print("RESULT: CONFIRMED 11/11 Evidence/Maturity headers are pre-dual-impl (`prose`/`vectors`), are outside the §4.1 label set, and changing one changes normative_content_sha256 (forces rc(N+1)); a v1.0.0 promoted from an rc cut from this text cannot state the `dual-impl` maturity its own gate certifies")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED"); sys.exit(1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
