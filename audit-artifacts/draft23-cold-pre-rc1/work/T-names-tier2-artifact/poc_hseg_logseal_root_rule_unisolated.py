#!/usr/bin/env python3
"""PoC T-11: the D23-FIX-07b cold-path rule "any post-break 0x0b(role = "log_seal", h_c >= h_seg) MUST NOT freeze
logs whose genesis/anchoring root height log_root_height < h_seg" (SPEC-05:105) has no discriminating vector, and
`log_root_height` occurs exactly once in the 41-file corpus (undefined for handover lineages).
Model (SPEC-05:110 (a)/(b)): a checkpoint is frozen iff h_cp >= h_c [and, with the D23 rule, log_root_height >= h_seg];
the last checkpoint with h_cp < h_c is an EOL-equivalent frozen head (admitted).
Derives both cold-path vectors with and without the D23 rule.  CONFIRMED iff both readings give the expected
verdicts on every cold-path vector (rule not isolated)."""
import json, gzip, os, sys, glob
W = os.path.dirname(os.path.abspath(__file__))
s05 = open("spec/SPEC-05-contracts-and-credentials.md").read().split("\n")[104]
anchor = "MUST NOT freeze logs whose genesis/anchoring root height `log_root_height < h_seg`" in s05
occ = sum(open(f).read().count("log_root_height") - open(f).read().count("min_log_root_height")
          for f in glob.glob("spec/*.md") + glob.glob("profiles/PROFILE-*.md") + glob.glob("schemas/*.json") + ["vectors/RUNNERS.md", "CONFORMANCE.md"])
print("anchor SPEC-05:105 present:", anchor, "| bare `log_root_height` occurrences in corpus:", occ)
L05 = open("spec/SPEC-05-contracts-and-credentials.md").read().split("\n")
s6 = [i for i, l in enumerate(L05) if l.startswith("## 6")][0]; s7 = [i for i, l in enumerate(L05) if l.startswith("## 7")][0]
sites = [i + 1 for i in range(s6, s7) if 'log_seal' in L05[i] and ('freeze' in L05[i] or 'frozen' in L05[i])]
sites_hseg = [n for n in sites if 'h_seg' in L05[n - 1] or 'min_log_root_height' in L05[n - 1]]
anc = "a `0x0b(role = \"log_seal\")` freeze on **ANY** ancestor freezes all descendants confirmed at `>= h_c`!" in L05[159]
cl = "SPEC-05 §4.1 & §6" in open("CHANGELOG.md").read()
print("SPEC-05 §6 log_seal freeze sites:", sites, "| of which mention h_seg/min_log_root_height:", sites_hseg,
      "| :160 'freeze on ANY ancestor freezes all descendants':", anc, "| CHANGELOG claims §6 updated:", cl)
cs = {c["id"]: c for c in json.load(gzip.open(os.path.join(W, "d23_scope_cases.json.gz"), "rt"))}
rows = []
for cid in ("d23-fix07b-post-theft-0x0b-log-seal-pre-hseg-root-inert-admit", "d23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse"):
    c = cs[cid]; ch = c["inputs"]["chain"]; lin = ch["names"]["id/d23-hs-log-op"]["updates"]
    h_cp = ch["txs"][c["inputs"]["checkpoint_txid"]]["confirmed_height"]
    root = ch["txs"][c["inputs"]["genesis_seal"]["txid"]]["confirmed_height"]
    h_seg = next(u["confirmed_height"] for u in lin[1:] if (u.get("prev_input") or {}).get("sighash_bytes") not in ([1], None))
    h_c = [int.from_bytes(bytes.fromhex(u["opreturn_hex"])[41:49], "little") for u in lin if u.get("opreturn_hex")][-1]
    exp = (c["expected_verdict"], c.get("expected_refusal"))
    no_rule = ("REFUSE", "CRED_ISSUER_CLOSED") if h_cp >= h_c else ("ADMIT", None)
    with_rule = ("REFUSE", "CRED_ISSUER_CLOSED") if (h_cp >= h_c and root >= h_seg) else ("ADMIT", None)
    rows.append((cid, exp, no_rule, with_rule))
    print("%-68s root=%d h_seg=%d h_c=%d h_cp=%d expected=%s without-rule=%s with-rule=%s" % (cid, root, h_seg, h_c, h_cp, exp, no_rule, with_rule))
iso = any(r[2] != r[3] for r in rows)
both_ok = all(r[1] == r[2] == r[3] for r in rows)
print("discriminating condition needed: root < h_seg <= h_c <= h_cp ; present in vectors:", iso)
conf = anchor and occ == 1 and both_ok and not iso and sites and not sites_hseg
print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED", "a verifier that omits the post-break log_root_height exemption reproduces both cold-path log_seal vectors; `log_root_height` is defined nowhere else and no SPEC-05 §6 freeze site carries the h_seg scoping" if conf else ""))
sys.exit(0 if conf else 1)
