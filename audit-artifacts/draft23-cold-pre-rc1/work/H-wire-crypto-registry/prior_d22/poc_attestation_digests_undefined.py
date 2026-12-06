#!/usr/bin/env python3
"""PoC (slice H, task 4): the rc1 attestation digests are not computable from the 41-file corpus.

CONFORMANCE.md §4.1 requires each clean-room implementer to SIGN `normative_tree_sha256`, `normative_content_sha256`,
`vectors_tree_sha256` and `live_traces_sha256` (11-field `seallink-rc-attestation-v1` payload), and §4 has the gate
verify them.  This PoC
 1. collects every sentence of the 41 normative files that mentions each digest and searches it for any construction
    detail (file list/order, path encoding, separators, hash-of-hashes, normalisation placeholder, inclusion of
    vectors/RUNNERS.md, meaning of "cycle-free");
 2. computes five reasonable constructions of a 41-file tree digest and of a vectors-tree digest over the actual
    checkout and shows they all differ (two conforming implementers can sign different values);
 3. simulates the CONFORMANCE §4 rc1 -> v1.0.0 promotion (release labels only) and shows that any vectors-tree
    digest that includes vectors/RUNNERS.md (a normative file living in vectors/) changes, although §4 requires
    `vectors_tree_sha256` to stay identical across promotion;
 4. checks that `py_total` (gate check listed in CONFORMANCE §4) cannot appear in the closed schema.
RESULT: CONFIRMED iff no construction is specified in the corpus and the constructions disagree.
"""
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import CORPUS, MD_FILES, read_text, rp, schema_docs, write_json, LOGDIR, result, RELEASE

DIGESTS = ["normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256",
           "vector_suite_sha256", "canonical_ndjson_sha256"]
DETAIL = re.compile(r"(?i)(concatenat|sorted|lexicograph|path|separator|newline|\bLF\b|sha256sum|git |tree object|"
                    r"hash of|hashes of|placeholder|replace|byte order|merkle|leaf|cycle-free means|exclud|"
                    r"SHA-256 digest of the complete)")
mentions = {d: [] for d in DIGESTS}
for rel in CORPUS:
    t = read_text(rel)
    for sent in re.split(r"(?<=[.;])\s+|\n", t):
        for d in DIGESTS:
            if d in sent:
                definitional = bool(re.search(r"`?%s`?[^.]{0,40}(=|is defined|is the SHA-256|:=)" % d, sent) or
                                    re.search(r"SHA-256[^.()]{0,90}\(`%s`\)" % d, sent))
                mentions[d].append({"file": rel, "has_construction_detail": definitional and bool(DETAIL.search(sent)),
                                    "text": sent.strip()[:300]})
spec_status = {}
for d in DIGESTS:
    det = [m for m in mentions[d] if m["has_construction_detail"]]
    spec_status[d] = {"mentions": len(mentions[d]), "with_detail_keywords": len(det),
                      "detail_samples": [m["file"] + ": " + m["text"][:160] for m in det[:3]]}
    print(f"{d:26s} mentions={len(mentions[d]):2d} with-construction-keywords={len(det)}")
    for s in spec_status[d]["detail_samples"]:
        print("      ", s)


def b(rel):
    with open(rp(rel), "rb") as f:
        return f.read()


def constructions(files, reader=b):
    files = sorted(files)
    out = {}
    out["concat_sorted"] = hashlib.sha256(b"".join(reader(f) for f in files)).hexdigest()
    out["sha256sum_manifest"] = hashlib.sha256("".join(f"{hashlib.sha256(reader(f)).hexdigest()}  {f}\n" for f in files).encode()).hexdigest()
    out["len_prefixed_path_content"] = hashlib.sha256(b"".join(len(f).to_bytes(8, "big") + f.encode() + len(reader(f)).to_bytes(8, "big") + reader(f) for f in files)).hexdigest()
    out["hash_of_file_hashes"] = hashlib.sha256(b"".join(hashlib.sha256(reader(f)).digest() for f in files)).hexdigest()

    def gitblob(data):
        return hashlib.sha256(b"blob %d\x00" % len(data) + data).hexdigest()
    out["git_sha256_blob_manifest"] = hashlib.sha256("".join(f"{gitblob(reader(f))} {f}\n" for f in files).encode()).hexdigest()
    return out


norm = constructions(CORPUS)
vec_files = sorted("vectors/" + f for f in os.listdir(rp("vectors")) if f.endswith(".json"))
vec_with_runners = vec_files + ["vectors/RUNNERS.md"]
vt_json = constructions(vec_files)
vt_all = constructions(vec_with_runners)
print("41-file tree digest, 5 constructions:", sorted(set(norm.values())) and len(set(norm.values())), "distinct values")
for k, v in norm.items():
    print(f"   {k:28s} {v}")
print("vectors tree: json-only vs json+RUNNERS.md (concat_sorted):", vt_json["concat_sorted"][:16], vt_all["concat_sorted"][:16])


# promotion simulation: rewrite ONLY the release labels CONFORMANCE §4 lists (here: RUNNERS.md line 1 + Version line)
def promoted_reader(rel):
    data = b(rel)
    if rel == "vectors/RUNNERS.md":
        data = data.replace(("v" + RELEASE).encode(), b"v1.0.0").replace(("`" + RELEASE + "`").encode(), b"`1.0.0`")
    return data


vt_prom = constructions(vec_with_runners, promoted_reader)
changed = [k for k in vt_all if vt_all[k] != vt_prom[k]]
print(f"promotion (labels only) changes a RUNNERS-inclusive vectors digest under {len(changed)}/5 constructions")
iv = schema_docs()["conformance/schemas/independent-verification.schema.json"]


def all_props(n):
    if isinstance(n, dict):
        for k, v in n.get("properties", {}).items():
            yield k
        for v in n.values():
            yield from all_props(v)
    elif isinstance(n, list):
        for v in n:
            yield from all_props(v)


props = set(all_props(iv))
py_total_in_schema = "py_total" in props
conf = read_text("CONFORMANCE.md")
py_total_cited = "py_total" in conf
print(f"`py_total` cited by CONFORMANCE §4 gate checks: {py_total_cited}; property anywhere in the closed schema: {py_total_in_schema}")
write_json(os.path.join(LOGDIR, "poc_attestation_digests_undefined.json"),
           {"spec_status": spec_status, "normative_tree_constructions": norm, "vectors_tree_json_only": vt_json,
            "vectors_tree_with_runners": vt_all, "vectors_tree_with_runners_promoted": vt_prom,
            "py_total_in_schema": py_total_in_schema})
undefined = [d for d in ("normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256")
             if spec_status[d]["with_detail_keywords"] == 0]
result(bool(undefined) and len(set(norm.values())) == 5,
       f"no construction specified for {undefined}; 5 plausible 41-file constructions give 5 different digests; "
       f"RUNNERS-inclusive vectors digest changes on label-only promotion ({len(changed)}/5); py_total not in schema")
