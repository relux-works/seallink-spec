#!/usr/bin/env python3
"""Item 4 (draft.25): closed-schema pins.
 A. 11-suite pin: conformance/schemas/independent-verification.schema.json VectorSuiteDigests, schemas/runner-contract.schema.json
    (CanonicalNdjsonRow.suite enum, SecurityConformanceDocument.suite enum, RefusalMatrixDocument.suite const) vs vectors/*.json on disk,
    conformance/floor.json required_vector_suites, CONFORMANCE.md §4.1 item 2, and each file's own "suite" field.
 B. Five draft.25 constraints: schema constraint present + enclosing object closed; prose line(s) stating the rule; vectors
    exercising it (positive and negative), by a full structural scan of all 11 suites.
Usage: python -I check_closed_schemas_d25.py [<checkout>]  (itemized; exit 0 all pass / 1 some FAIL or GAP / 2 error)"""
import collections, glob, json, os, re, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
os.chdir(ROOT)
R = []
def chk(name, ok, det=""):
    R.append((name, ok)); print(f"[{'PASS' if ok is True else ('GAP ' if ok == 'gap' else 'FAIL')}] {name}" + (f" :: {det}" if det else ""))
def J(p): return json.load(open(p, encoding="utf-8"))
def lines_with(path, *needles):
    out = []
    for i, l in enumerate(open(path, encoding="utf-8"), 1):
        if all(n in l for n in needles): out.append(f"{path}:{i}")
    return out
def closed(o): return o.get("additionalProperties") is False or o.get("unevaluatedProperties") is False
try:
    print("== A. 11-suite pins")
    disk = sorted(os.path.basename(p) for p in glob.glob("vectors/*.json"))
    iv = J("conformance/schemas/independent-verification.schema.json")["$defs"]["VectorSuiteDigests"]
    rc = J("schemas/runner-contract.schema.json")["$defs"]
    fl = J("conformance/floor.json")["required_vector_suites"]
    conf = open("CONFORMANCE.md", encoding="utf-8").read().split("\n")
    item2 = [l for l in conf if l.strip().startswith("`vectors/constraints-and-schemas.json`")][0]
    c41 = [os.path.basename(x) for x in re.findall(r"`(vectors/[^`]+\.json)`", item2)]
    sets = {"vectors/*.json on disk": disk, "independent-verification VectorSuiteDigests.required": sorted(iv["required"]),
            "independent-verification VectorSuiteDigests.properties": sorted(iv["properties"]),
            "runner-contract CanonicalNdjsonRow.suite.enum": sorted(rc["CanonicalNdjsonRow"]["properties"]["suite"]["enum"]),
            "conformance/floor.json required_vector_suites": sorted(fl), "CONFORMANCE.md §4.1 item 2": sorted(c41)}
    for k, v in sets.items(): chk(f"{k}: 11 names == disk", len(v) == 11 and v == disk, f"n={len(v)} extra={sorted(set(v)-set(disk))} missing={sorted(set(disk)-set(v))}")
    chk("VectorSuiteDigests closed (additionalProperties:false)", iv.get("additionalProperties") is False)
    chk("CanonicalNdjsonRow closed", closed(rc["CanonicalNdjsonRow"]))
    sec = sorted(rc["SecurityConformanceDocument"]["properties"]["suite"]["enum"])
    chk("SecurityConformanceDocument.suite enum == 3 shard stems on disk", sec == sorted(d[:-5] for d in disk if d.startswith("security-conformance-")), str(sec))
    chk("RefusalMatrixDocument.suite const == refusal-coverage-matrix", rc["RefusalMatrixDocument"]["properties"]["suite"].get("const") == "refusal-coverage-matrix")
    own = {}
    for d in disk:
        doc = J("vectors/" + d); own[d] = (doc.get("suite"), doc.get("version"), doc.get("total_cases"), len(doc["cases"]) if "cases" in doc else None)
    chk("every suite file's own 'suite' == file stem", all(v[0] == k[:-5] for k, v in own.items()), str({k: v[0] for k, v in own.items() if v[0] != k[:-5]}))
    chk("every suite file version == 1.0.0-draft.25", all(v[1] == "1.0.0-draft.25" for v in own.values()))
    chk("total_cases == len(cases) where total_cases present", all(v[2] == v[3] for v in own.values() if v[2] is not None), str({k: v[2:] for k, v in own.items() if v[3] is not None}))
    run_inv = [l for l in open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")[:60] if "security-conformance-0" in l or "trace-0" in l]
    print(f"   RUNNERS.md §1 inventory lines naming suites: {len(run_inv)}")
    # ---------------- B. structural vector scan
    print("\n== B. vector scan (all 11 suites)")
    hits = collections.defaultdict(list)
    def walk(o, path, case):
        if isinstance(o, dict):
            for key in ("predecessor_terminal_denials_root", "release_predecessor_terminal_denials_root"):
                if key in o:
                    carrier = ("LogCheckpoint.payload" if path.endswith("/payload") else "TrustedEpochAnchor" if path.endswith("trusted_epoch_anchor") else
                               "LogCtx" if path.endswith("log_ctx") else "StateRecordInclusion" if re.search(r"(state_record_inclusion|rec_b_inclusion|act_state_inclusion|release_state_inclusion)$", path) else
                               "NotarizationTicketEntry" if re.search(r"notarizations/\d+$", path) else "ArtifactTicket" if path.endswith("ticket") else "other:" + path)
                    hits["ptdr:" + carrier].append(case)
            if o.get("type") == "seallink-log-fraud/1" and o.get("fraud_mode") == "invalid_checkpoint_chain" and "cp_prev" not in o:
                seq = (o.get("cp_next") or {}).get("payload", {}).get("seq") if isinstance(o.get("cp_next"), dict) else None
                hits["m4_noprev_seq1" if seq == 1 else "m4_noprev_seqne1"].append(case + (seq, "raw" if "cp_next_raw_hex" in o else "struct"))
            if "last_block_hash" in o and "last_tx_index" in o: hits["cursor"].append(case)
            if "at_height_snapshot" in o: hits["snapshot"].append(case)
            if {"txid", "vout", "script_policy"} <= set(o) and isinstance(o.get("vout"), int):
                if o["vout"] >= 4294967295: hits["seal_vout_over"].append(case + (o["vout"],))
                elif o["vout"] == 4294967294: hits["seal_vout_max"].append(case)
                else: hits["seal_vout_ok"].append(case)
            for k, v in o.items(): walk(v, path + "/" + k, case)
        elif isinstance(o, list):
            for i, v in enumerate(o): walk(v, f"{path}/{i}", case)
    for d in disk:
        doc = J("vectors/" + d)
        if "cases" in doc:
            for c in doc["cases"]:
                case = (d, c.get("id"), c.get("expected_verdict"), c.get("expected_refusal"))
                walk(c, "", case)
                inp = c.get("inputs", {}) if isinstance(c.get("inputs"), dict) else {}
                if c.get("runner") == "tier2_name_history" or inp.get("runner") == "tier2_name_history":
                    if "at_height" in inp: hits["t2_at_height"].append(case)
                    if inp.get("expect_stopped_at_h_seg") is not None: hits["t2_stopped"].append(case + (inp["expect_stopped_at_h_seg"],))
        else:
            for k, v in doc.items():
                for c in (v if isinstance(v, list) else []):
                    if isinstance(c, dict): walk(c, "", (d + ":" + k, c.get("id"), "valid" if c.get("expected_valid", True) and not c.get("expected_refusal") else "invalid", c.get("expected_refusal")))
    def pn(key):
        h = hits[key]; pos = [x for x in h if x[2] in ("ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "valid")]; neg = [x for x in h if x not in pos]
        return h, pos, neg
    print("   hit counts:", {k: len(v) for k, v in sorted(hits.items())})
    # B1 predecessor_terminal_denials_root
    print("\n== B1. predecessor_terminal_denials_root (D25-FIX-04 / FORK #1)")
    L = J("schemas/log.schema.json")["$defs"]; A = J("schemas/profile-artifact.schema.json")["$defs"]
    carriers = {"log StateRecordInclusion": (L["StateRecordInclusion"], "predecessor_terminal_denials_root"),
                "runner-contract LogCtx": (rc["LogCtx"], "predecessor_terminal_denials_root"),
                "profile-artifact NotarizationTicketEntry": (A["NotarizationTicketEntry"], "predecessor_terminal_denials_root"),
                "profile-artifact ArtifactTicket": (A["ArtifactTicket"], "release_predecessor_terminal_denials_root")}
    for k, (o, f) in carriers.items():
        chk(f"{k}.{f} present (Hex64) and object closed", f in o.get("properties", {}) and closed(o), json.dumps(o["properties"].get(f)))
    print("   'LogInclusionProof' type defined in any schema:", any("LogInclusionProof" in open(p, encoding="utf-8").read() for p in glob.glob("schemas/*.json") + glob.glob("conformance/schemas/*.json")))
    print("   prose:", lines_with("spec/SPEC-05-contracts-and-credentials.md", "predecessor_terminal_denials_root: Hex64", "strictly iff"), lines_with("vectors/RUNNERS.md", "predecessor_terminal_denials_root", "strictly REQUIRED iff"))
    for car in ["LogCtx", "StateRecordInclusion", "NotarizationTicketEntry", "ArtifactTicket"]:
        h = hits["ptdr:" + car]; pos = [x for x in h if x[2] == "ADMIT"]; neg = [x for x in h if x[2] != "ADMIT"]
        print(f"   vectors carrying the field on {car}: {len(h)} (ADMIT {len(pos)}: {[x[1] for x in pos][:3]}; REFUSE {len(neg)}: {[x[1]+'/'+str(x[3]) for x in neg][:4]})")
        chk(f"{car}: >=1 positive and >=1 negative vector carry the field", "gap" if not (pos and neg) else True, f"pos={len(pos)} neg={len(neg)}")
    # B2 LogFraudProof Mode 4 cp_prev omitted => cp_next.seq == 1
    print("\n== B2. LogFraudProof invalid_checkpoint_chain: cp_prev omitted => cp_next.payload.seq == 1 (D25-FIX-06 / H12)")
    m4 = J("schemas/log.schema.json")["$defs"]["LogFraudProof"]["oneOf"][2]
    rule = [x for x in m4.get("allOf", []) if x.get("if") == {"not": {"required": ["cp_prev"]}}]
    ok = bool(rule) and rule[0]["then"]["properties"]["cp_next"]["properties"]["payload"]["properties"]["seq"] == {"const": 1} and "cp_next" in rule[0]["then"].get("required", [])
    chk("schema: oneOf[2] (invalid_checkpoint_chain) if not cp_prev then required cp_next & seq const 1; closed", ok and closed(m4), json.dumps(rule[0]["then"]) if rule else "absent")
    chk("schema: dependentRequired cp_next_raw_hex -> cp_prev, cp_prev_txid", m4["dependentRequired"].get("cp_next_raw_hex") == ["cp_prev", "cp_prev_txid"])
    pr = lines_with("spec/SPEC-05-contracts-and-credentials.md", "When `cp_prev` is omitted, structured `cp_next` is REQUIRED and **MUST satisfy `cp_next.payload.seq == 1`**")
    pr2 = lines_with("vectors/RUNNERS.md", "`cp_prev` omitted => `cp_next.payload.seq == 1` -> `WIRE_MEMBER`")
    chk("prose states the rule (SPEC-05, RUNNERS)", bool(pr) and bool(pr2), f"{pr} {pr2}")
    alt = lines_with("spec/SPEC-05-contracts-and-credentials.md", "or `CHAIN_FRAME_INVALID` if schema validation is disabled")
    print(f"   note: SPEC-05 names an alternative outcome 'CHAIN_FRAME_INVALID if schema validation is disabled' at {alt}")
    s1 = hits["m4_noprev_seq1"]; ne1 = hits["m4_noprev_seqne1"]
    print(f"   vectors cp_prev omitted, structured seq==1: {len(s1)} ({sum(1 for x in s1 if x[2]=='ADMIT')} ADMIT); seq!=1 or raw: {[(x[1], x[3], x[4], x[5]) for x in ne1]}")
    chk("positive (seq==1) and negative (seq!=1 -> WIRE_MEMBER) vectors", bool([x for x in s1 if x[2] == "ADMIT"]) and bool([x for x in ne1 if x[4] not in (None, 1) and x[3] == "WIRE_MEMBER"]))
    # B3 NameHistoryCursor.last_block_hash
    print("\n== B3. NameHistoryCursor.last_block_hash (D25-FIX-11/12 / B03)")
    nhc = A["NameHistoryCursor"]
    chk("schema: last_block_hash Hex64, required, cursor closed", "last_block_hash" in nhc["required"] and nhc["properties"]["last_block_hash"].get("$ref", "").endswith("Hex64") and closed(nhc))
    pr = lines_with("profiles/PROFILE-artifact-v1.md", "**`updates[0].block_hash == expected_cursor.last_block_hash`**")
    chk("prose: PROFILE-artifact same-height continuation rule", bool(pr), str(pr))
    neg = [x for x in hits["cursor"] if x[2] == "REFUSE" and "last-block-hash" in (x[1] or "")]
    pos = [x for x in hits["cursor"] if x[2] == "ADMIT"]
    chk("positive and last_block_hash-specific negative vectors", bool(pos) and bool(neg), f"pos={len(pos)} neg={[x[1] for x in neg]}")
    # B4 tier2 at_height / stopped_at_h_seg
    print("\n== B4. tier2_name_history at_height / at_height_snapshot / stopped_at_h_seg")
    snap = nhc["properties"]["at_height_snapshot"]
    chk("schema: NameHistoryCursor.at_height_snapshot closed with required at_height", closed(snap) and "at_height" in snap["required"])
    t2 = [x for x in rc["SecurityCase"]["allOf"] if x.get("if", {}).get("properties", {}).get("runner", {}).get("const") == "tier2_name_history"]
    ti = t2[0]["then"]["properties"]["inputs"] if t2 else {}
    chk("runner-contract tier2_name_history inputs closed, declare at_height + expect_stopped_at_h_seg", closed(ti) and "at_height" in ti["properties"] and "expect_stopped_at_h_seg" in ti["properties"])
    print(f"   'stopped_at_h_seg' in schemas/profile-artifact.schema.json: {'stopped_at_h_seg' in open('schemas/profile-artifact.schema.json').read()} (it is a verifier return value, only the runner expectation is schematized)")
    pr = lines_with("profiles/PROFILE-artifact-v1.md", "stopped_at_h_seg = h_seg")
    chk("prose: PROFILE-artifact at_height stop-at-h_seg rule", bool(pr), str(pr))
    ah = hits["t2_at_height"]; st = hits["t2_stopped"]
    chk("tier2 at_height positive and negative vectors", bool([x for x in ah if x[2] == "ADMIT"]) and bool([x for x in ah if x[2] == "REFUSE"]), f"ADMIT={sum(1 for x in ah if x[2]=='ADMIT')} REFUSE={sum(1 for x in ah if x[2]=='REFUSE')}")
    chk("stop-at-h_seg asserted by >=1 vector (expect_stopped_at_h_seg)", bool(st), str([(x[1], x[4]) for x in st]))
    sn = hits["snapshot"]
    chk("at_height_snapshot positive and negative vectors", bool([x for x in sn if x[2] == "ADMIT"]) and bool([x for x in sn if x[2] == "REFUSE"]), f"{[(x[1], x[2]) for x in sn]}")
    # B5 SealVout
    print("\n== B5. Seal.vout <= 4294967294 (SealVout)")
    cm = J("schemas/common.schema.json")["$defs"]
    sv = cm["SealVout"]; users = [k for k, v in cm.items() if json.dumps(v).count('"#/$defs/SealVout"')]
    chk("schema: SealVout integer 0..4294967294", sv.get("maximum") == 4294967294 and sv.get("minimum") == 0 and sv.get("type") == "integer")
    chk("schema: Seal/RevocableSeal/P2wpkhSeal use SealVout and are closed", sorted(users) == ["P2wpkhSeal", "RevocableSeal", "Seal"] and all(closed(cm[u]) for u in users), str(users))
    print(f"   SealVout description cites: {re.findall(r'D25-FIX-\d+', sv.get('description',''))}; CHANGELOG lists it under: {[l.split(':')[0]+':'+l.split(':')[1] for l in lines_with('CHANGELOG.md', 'SealVout <= 4294967294')]} (D25-FIX-09 bullet)")
    pr = lines_with("spec/SPEC-06-grants-and-delegation.md", "`0 <= seal.vout < 0xFFFFFFFF` REQUIRED")
    gen = [p for p in glob.glob("spec/*.md") + glob.glob("profiles/PROFILE-*-v1.md") + ["vectors/RUNNERS.md", "CONFORMANCE.md"] if re.search(r"4294967294|0xFFFFFFFE|SealVout", open(p, encoding="utf-8").read())]
    chk("prose states the bound", "gap" if not gen else True, f"only SPEC-06 parent-seal clause {pr}; universal SealVout bound in prose files: {gen or 'none'}")
    over, mx = hits["seal_vout_over"], hits["seal_vout_max"]
    print(f"   vectors vout >= 2^32-1: {[(x[0], x[1], x[3]) for x in over]}; vout == 4294967294 (boundary admit): {len(mx)}; ordinary seals: {len(hits['seal_vout_ok'])}")
    chk("negative (0xFFFFFFFF -> WIRE_MEMBER) and boundary positive (0xFFFFFFFE accepted) vectors", True if (over and mx) else "gap", f"neg={len(over)} boundary-pos={len(mx)}")
    nf = [n for n, ok in R if ok is not True]
    print(f"\nSUMMARY: {len(R) - len(nf)}/{len(R)} PASS; not-pass: {nf}")
    sys.exit(0 if not nf else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"ERROR {e}"); sys.exit(2)
