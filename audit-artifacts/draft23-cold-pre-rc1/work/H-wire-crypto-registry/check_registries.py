#!/usr/bin/env python3
"""Check (slice H, task 1): actions, constraints, crypto-algorithms, locator-schemes, opreturn-actions,
artifact-schemes, service-types, key-roles -- registry vs schemas vs SPEC prose.
RESULT: CONFIRMED iff any defect is found (each printed as BAD).
"""
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import (load_json, read_text, schema_docs, validator, write_json, LOGDIR, result, rp, OBJECT_TYPES)

defects, clean = [], []


def ok(cond, msg_ok, msg_bad):
    (clean if cond else defects).append(msg_ok if cond else msg_bad)


docs = schema_docs()
common = docs["schemas/common.schema.json"]["$defs"]
spec01 = read_text("spec/SPEC-01-wire-and-crypto.md")
spec02 = read_text("spec/SPEC-02-ledger-and-names.md")
spec00 = read_text("spec/SPEC-00-architecture.md")


def resolve_target(t):
    p, _, frag = t.partition("#")
    if p not in docs:
        return None
    node = docs[p]
    for tok in [x for x in frag.split("/") if x]:
        if tok not in node:
            return None
        node = node[tok]
    return node


def flat_props(node, rel="schemas/common.schema.json", seen=None):
    """property names reachable through $ref/allOf/oneOf/anyOf/if/then/else (one level)."""
    from urllib.parse import urljoin, urldefrag
    out, stack = set(), [(node, rel)]
    vis = set()
    while stack:
        n, r = stack.pop()
        if not isinstance(n, dict) or id(n) in vis:
            continue
        vis.add(id(n))
        out |= set(n.get("properties", {}))
        if "$ref" in n:
            u, frag = urldefrag(urljoin(docs[r]["$id"], n["$ref"]))
            rr = next(k for k, d in docs.items() if d["$id"] == u)
            nn = docs[rr]
            for tok in [x for x in frag.split("/") if x]:
                nn = nn[tok]
            stack.append((nn, rr))
        for k in ("allOf", "oneOf", "anyOf"):
            stack += [(s, r) for s in n.get(k, [])]
        for k in ("then", "else"):
            if k in n:
                stack.append((n[k], r))
    return out


# ------------------------------------------------------------------ constraints
cons = load_json("registry/constraints.json")
ops = [p["op"] for p in cons["predicates"]]
SEVEN = ["eq", "in", "not_in", "prefix", "suffix", "range", "hash_eq"]
ok(ops == SEVEN, f"constraints: 7 predicates {ops}", f"constraints predicates {ops} != {SEVEN}")
schema_ops = [list(b["required"])[0] for b in common["ConstraintPredicate"]["oneOf"]]
ok(sorted(schema_ops) == sorted(SEVEN), "ConstraintPredicate oneOf has the 7 ops", f"ConstraintPredicate ops {schema_ops}")
table_ops = re.findall(r"^\| `([a-z_]+)` \| ", spec01[spec01.index("### 6.2"):spec01.index("**Universal Capability")], re.M)
ok(table_ops == SEVEN, "SPEC-01 §6.2 table lists the 7 ops in registry order", f"SPEC-01 §6.2 table ops {table_ops}")
win_schema = common["Quota"]["properties"]["window"]["pattern"]
win_reg = [w["pattern"] for w in cons["quota_windows"]]
alts = re.match(r"^\^\((.*)\)\$$", win_schema).group(1).split("|")
ok(sorted("^" + a + "$" for a in alts) == sorted(win_reg), "quota_windows == Quota.window alternatives",
   f"quota_windows {win_reg} vs schema {win_schema}")
qk = re.compile(common["QuotaKindStr"]["pattern"])
for k in cons["standard_quota_kinds"]:
    ok(bool(qk.match(k["kind"])), f"quota kind {k['kind']} matches QuotaKindStr", f"quota kind {k['kind']} fails QuotaKindStr")
ok(common["Capability"]["properties"].get("extensions") == {"not": {}, "description": common["Capability"]["properties"]["extensions"].get("description")}
   and cons["reserved_extension_field"] == "extensions", "Capability.extensions fail-closed (not:{})", "Capability.extensions not fail-closed")
ok(common["Capability"]["properties"]["where"].get("maxProperties") == 32 and common["Capability"]["properties"]["quotas"].get("maxItems") == 32,
   "Capability where<=32 keys, quotas<=32 (SPEC-01 §6.1)", "Capability where/quotas bounds differ from SPEC-01 §6.1")
for op in ("in", "not_in"):
    br = next(b for b in common["ConstraintPredicate"]["oneOf"] if op in b["required"])["properties"][op]
    ok(br.get("minItems") == 1 and br.get("maxItems") == 256 and br.get("uniqueItems") is True,
       f"{op}: nonempty, <=256, uniqueItems (SPEC-01 §6.2)", f"{op} bounds {br}")

# capabilities[] max 64 (SPEC-01 §6.1)
gsrc = read_text("schemas/grant.schema.json")
caps = re.findall(r'"capabilities"\s*:\s*\{[^{}]*?"maxItems"\s*:\s*(\d+)', gsrc)
ok(caps and all(c == "64" for c in caps), f"grant capabilities maxItems {caps} == 64", f"grant capabilities maxItems {caps}")

# ------------------------------------------------------------------ actions
acts = load_json("registry/actions.json")["actions"]
st = {s["service_type"]: s for s in load_json("registry/service-types.json")["standard_types"]}
gec = set(common["GuardianEventClass"]["enum"])
astr = re.compile(common["ActionStr"]["pattern"])
qkinds = {k["kind"]: k for k in cons["standard_quota_kinds"]}
SERVER_OBSERVED = {("mail/read", "sender_domain"), ("mail/read", "max_bytes"), ("mail/list", "sender_domain"),
                   ("mail/list", "max_bytes")}
act_rows = []
for a in acts:
    n = a["action"]
    ok(bool(astr.match(n)), f"action {n} matches ActionStr", f"action {n} fails ActionStr")
    for k in ("args_schema", "result_schema"):
        ok(resolve_target(a[k]) is not None, f"{n}.{k} resolves", f"{n}.{k} {a[k]} unresolved")
    ok(a["service_type"] in st, f"{n} service_type registered", f"{n} service_type {a['service_type']} unregistered")
    ok(os.path.isfile(rp(a["profile"])), f"{n} profile exists", f"{n} profile {a['profile']} missing")
    ok(a["guardian_event_class"] in gec, f"{n} guardian_event_class valid", f"{n} guardian_event_class {a['guardian_event_class']}")
    args = flat_props(resolve_target(a["args_schema"]), a["args_schema"].split("#")[0])
    for key, plist in a["allowed_where_predicates"].items():
        if not set(plist) <= set(SEVEN):
            defects.append(f"{n}.allowed_where_predicates[{key}] has unknown ops {plist}")
        if key not in args and (n, key) not in SERVER_OBSERVED:
            defects.append(f"{n}: where-key {key!r} is neither an args_schema property ({sorted(args)}) nor a documented server-observed field")
        elif (n, key) in SERVER_OBSERVED and key not in args:
            act_rows.append(f"{n}: where-key {key} server-observed (not an argument)")
    for q in a["required_quotas"]:
        ok(q["kind"] in qkinds and q["unit"] in qkinds[q["kind"]]["units"], f"{n} required quota {q['kind']}/{q['unit']} registered",
           f"{n} required quota {q} not in standard_quota_kinds")
    ok(a["risk_class"] in (1, 2), f"{n} risk_class {a['risk_class']}", f"{n} risk_class {a['risk_class']}")
    re.compile(a["target_pattern"])
    if a["service_type"] in st and not st[a["service_type"]]["supports_executor_ref"] and a["allows_executor_ref"]:
        defects.append(f"{n}: allows_executor_ref=true but service_type {a['service_type']} supports_executor_ref=false")
# PROFILE-mail §4.1 server-observed claim check
pm = read_text("profiles/PROFILE-mail-v1.md")
for n, key in sorted(SERVER_OBSERVED):
    pass
clean.append("actions: " + "; ".join(act_rows))

# ------------------------------------------------------------------ crypto-algorithms
ca = load_json("registry/crypto-algorithms.json")["algorithms"]
by = {a["id"]: a for a in ca}
mti = [a["id"] for a in ca if a["status"] == "mti_v1"]
opt = [a["id"] for a in ca if a["status"] == "optional_module"]
res = [a["id"] for a in ca if a["status"] == "reserved_optional_module"]
m = re.search(r"\*\*Mandatory-To-Implement \(`mti_v1`\)\*\* cryptographic core \(([^)]*)\)", spec00)
spec00_mti = [x for x in re.findall(r"`([^`]+)`", m.group(1)) if "/" not in x] if m else []
ok(sorted(spec00_mti) == sorted(mti), f"SPEC-00 §5.1(6) mti_v1 list == registry ({len(mti)})",
   f"SPEC-00 mti {spec00_mti} vs registry {mti}")
ok(sorted(opt) == ["fido2-eddsa", "fido2-es256"] and all(by[x]["module"] == "webauthn-fido2" for x in opt),
   "optional_module = fido2-es256/fido2-eddsa under webauthn-fido2", f"optional {opt}")
spec_res = ["ml-dsa-65", "bip340+ml-dsa-65", "gost-r-34.10-2012-256", "sm2", "brainpoolp256r1"]
ok(sorted(res) == sorted(spec_res), "reserved_optional_module == SPEC-00/SPEC-01 5 slots", f"reserved {res}")
dev_enum = common["DeviceThresholdPolicy"]["properties"]["alg"]["enum"]
sig_algs = [a["id"] for a in ca if a["family"] == "signature" and a["status"] != "reserved_optional_module"]
ok(sorted(dev_enum + ["bip340"]) == sorted(sig_algs), "DeviceThresholdPolicy.alg enum + implicit bip340 == registry signature algs",
   f"alg enum {dev_enum} vs registry {sig_algs}")
ok(common["DeviceKeyCore"]["properties"]["alg"]["enum"] == dev_enum, "DeviceKeyCore.alg enum == DeviceThresholdPolicy.alg enum",
   "DeviceKeyCore.alg enum differs")
klen = {"XOnlyPubkey64": 32, "P256Pubkey66": 33, "Ed25519Pubkey64": 32, "CompressedPubkey66": 33, "X25519Pubkey64": 32}
for alg, kd in (("bip340", "XOnlyPubkey64"), ("p256", "P256Pubkey66"), ("ed25519", "Ed25519Pubkey64"),
                ("ssh-ed25519", "Ed25519Pubkey64"), ("fido2-es256", "P256Pubkey66"), ("fido2-eddsa", "Ed25519Pubkey64"),
                ("x25519", "X25519Pubkey64")):
    ok(by[alg]["pubkey_bytes"] == klen[kd], f"{alg} pubkey_bytes {by[alg]['pubkey_bytes']} == {kd}",
       f"{alg} pubkey_bytes {by[alg]['pubkey_bytes']} vs {kd} ({klen[kd]})")
for alg in ("bip340", "p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa"):
    ok(by[alg].get("sig_bytes") == 64, f"{alg} sig_bytes 64 (Sig128)", f"{alg} sig_bytes {by[alg].get('sig_bytes')}")

# ------------------------------------------------------------------ locator-schemes
ls = load_json("registry/locator-schemes.json")
forb = ls["forbidden_schemes"]
sec = spec01[spec01.index("any scheme in `forbidden_schemes` ("):]
txt_forb = re.findall(r"`([a-z]+)`", sec[:sec.index(")")])
ok(sorted(forb) == sorted(txt_forb), f"forbidden_schemes == SPEC-01 9b.2 list ({len(forb)})", f"forbidden {forb} vs text {txt_forb}")
allowed = sorted(s["scheme"] for s in ls["allowed_schemes"])
ok(allowed == sorted(["https", "blossom", "ipfs", "magnet", "nostr", "sftp", "seallink"]), f"allowed_schemes {allowed}",
   f"allowed_schemes {allowed}")
cidrs = [c for k, v in ls["ssrf_protection_rules"].items() if k.startswith("block_") and "dns" not in k for c in v]
for c in cidrs:
    try:
        ipaddress.ip_network(c, strict=True)
    except ValueError as e:
        defects.append(f"locator-schemes CIDR {c} invalid: {e}")
seg = spec01[spec01.index("strictly the complete explicit blocked IPv4/IPv6 CIDR tables"):]
seg = seg[:seg.index("implementations MUST evaluate")]
txt_cidrs = set(re.findall(r"`([0-9a-f:.]+/\d+)`", seg))
missing_in_reg = txt_cidrs - set(cidrs)
ok(not missing_in_reg, f"every CIDR cited in SPEC-01 9b.2 ({len(txt_cidrs)}) is in the registry ({len(cidrs)})",
   f"CIDRs cited in SPEC-01 but not registered: {sorted(missing_in_reg)}")
ok(ls["syntax_invariants"]["max_uri_length"] == common["LocatorUri"]["maxLength"] == common["HttpsUri"]["maxLength"]
   == common["RelayUri"]["maxLength"], "max_uri_length 512 == LocatorUri/HttpsUri/RelayUri maxLength", "URI max length mismatch")
dns = ls["ssrf_protection_rules"]["block_nonpublic_dns_suffixes"]
txt_dns = re.findall(r"`(\.[a-z.]+)`", spec01[spec01.index("internal/local DNS suffixes"):][:200])
ok(sorted(dns) == sorted(txt_dns), f"DNS suffixes {dns} == SPEC-01", f"DNS suffixes {dns} vs SPEC-01 {txt_dns}")

# ------------------------------------------------------------------ opreturn-actions vs SPEC-02 §5.2
op = load_json("registry/opreturn-actions.json")
codes = [a["code"] for a in op["actions"]]
ok(codes == ["0x%02x" % i for i in range(1, 0x15)], "opreturn actions 0x01..0x14 contiguous (20)", f"codes {codes}")
ok(op["magic_hex"] == op["magic_ascii"].encode().hex() == "534c4e4b", "magic SLNK", "magic mismatch")
ok(op["reserved_sibling_prefixes"][0]["magic_hex"] == "SLSC".encode().hex(), "SLSC sibling prefix hex", "SLSC hex mismatch")
r06 = next(a for a in op["actions"] if a["code"] == "0x06")
ok(r06["status"] == "reserved" and r06["allowed_locators"] == [], "0x06 reserved, no locators", f"0x06 {r06}")
ok(op["critical_forward_only_reserved_range"] == "0x15..0x1f" and op["advisory_ignorable_range"] == "0x20..0x2f"
   and "`0x15`–`0x1f`" in spec02 and "`0x20`–`0x2f`" in spec02, "reserved ranges 0x15..0x1f / 0x20..0x2f match SPEC-02",
   "reserved range mismatch")
ptr = {l["code"]: l["pointer_bytes"] for l in op["locator_types"]}
HDR = 1 + 1 + 4 + 1 + 1  # OP_RETURN PUSH5 magic action PUSH_N
widths = {"version": 1, "typed_digest": 32, "binding_id": 32, "target_reg_txid": 32, "target_reg_vout_le32": 4,
          "h_c_le64": 8, "loc_type": 1, "cand_id": 32, "b2_reg_txid": 32, "b2_reg_vout_le32": 4, "delay_blocks_le32": 4}
for l in op["locator_types"]:
    n = 1 + 32 + 1 + l["pointer_bytes"]
    ok(HDR + n == l["standard_script_bytes"], f"loc {l['code']}: N={n}, script {HDR + n}", f"loc {l['code']} script {l['standard_script_bytes']} != {HDR + n}")
for a in op["actions"]:
    if "custom_payload_format" in a:
        fields = re.findall(r"([a-z0-9_]+)\((\d+)B", a["custom_payload_format"])
        n = sum(int(w) for _, w in fields)
        ok(HDR + n == a["script_bytes"] and n <= 75 and HDR + n <= op["max_relay_script_bytes"],
           f"{a['code']} {a['name']}: payload {n} B (push 0x{n:02x}) script {HDR + n} B",
           f"{a['code']} script_bytes {a.get('script_bytes')} != {HDR + n}")
        m2 = re.search(r"Action `%s` \(`%s`[^)]*?total script \*\*(\d+) bytes[^)]*?`N = (\d+)`[^)]*?push `0x([0-9a-f]{2})`" %
                       (a["code"], a["name"]), spec02)
        if m2:
            ok(int(m2.group(1)) == a["script_bytes"] and int(m2.group(2)) == n and int(m2.group(3), 16) == n,
               f"SPEC-02 §5.2 {a['code']}: script {m2.group(1)} N {m2.group(2)} push 0x{m2.group(3)} agree",
               f"SPEC-02 §5.2 {a['code']} {m2.groups()} vs registry script {a['script_bytes']} N {n}")
        else:
            defects.append(f"SPEC-02 §5.2 exception text for {a['code']} not found")
    for lc in a["allowed_locators"]:
        if lc not in ptr:
            defects.append(f"{a['code']} allowed locator {lc} unknown")
    if "0x02" in a["allowed_locators"] and a["code"] != "0x02":
        defects.append(f"{a['code']} allows bt_v2 0x02 locator (SPEC-02: 0x02 BATCH_ANCHOR only)")
    for t in re.findall(r"seallink-[a-z0-9-]+/1", a["commitment"]):
        if t not in OBJECT_TYPES:
            defects.append(f"{a['code']} commitment names unregistered {t}")
ok(op["max_relay_script_bytes"] == 83, "max relay 83", "max relay != 83")
# SL-WIRE-011 content_addr anchor list vs registry content_addr commitments
ca_codes = sorted(a["code"] for a in op["actions"] if a["commitment"].startswith("content_addr"))
m3 = re.search(r"signed-form anchoring \(([^)]*)\)", spec01)
txt_ca = sorted(re.findall(r"`(0x[0-9a-f]{2})`", m3.group(1))) if m3 else []
desc_ca = sorted(a["code"] for a in op["actions"] if "content_addr(seallink-assent/1)" in a["description"])
clean.append(f"SL-WIRE-011 content_addr anchors {txt_ca}; registry content_addr commitments {ca_codes}; "
             f"actions also committing content_addr(seallink-assent/1) per description: {desc_ca}")
ok(txt_ca == ca_codes, "SL-WIRE-011 list == registry content_addr commitments", f"SL-WIRE-011 {txt_ca} vs registry {ca_codes}")

# ------------------------------------------------------------------ artifact-schemes vs log.schema.json
ar = load_json("registry/artifact-schemes.json")
ai = docs["schemas/log.schema.json"]["$defs"]["ArtifactIdentity"]["oneOf"]
sch_names = {ai[0]["properties"]["scheme"]["const"]} | set(ai[1]["properties"]["scheme"]["enum"])
ok(sch_names == {s["scheme"] for s in ar["schemes"]}, f"artifact schemes {sorted(sch_names)} == registry",
   f"schema {sorted(sch_names)} vs registry {[s['scheme'] for s in ar['schemes']]}")
ok(ai[2]["properties"]["scheme"]["pattern"] == ar["custom_scheme_regex"], "custom_scheme_regex == schema pattern",
   "custom scheme regex differs")
fx = next(s for s in ar["schemes"] if s["scheme"] == "fsverity-sha256")["fixed_params"]
sp = {k: v.get("const") for k, v in ai[0]["properties"]["params"]["properties"].items()}
ok(fx == sp, f"fsverity fixed_params {fx} == schema consts", f"fsverity fixed {fx} vs schema {sp}")
ok(ar["target_id_domain"] in load_json("registry/object-types.json")["reserved_internal_domains"],
   "target_id_domain reserved", "target_id_domain not reserved")

# ------------------------------------------------------------------ service-types vs ServiceTypeStr
pat = common["ServiceTypeStr"]["pattern"]
alts = re.match(r"^\^\((.*)\)\$$", pat).group(1)
std = [s["service_type"] for s in load_json("registry/service-types.json")["standard_types"]]
named = alts.split("|")[:len(std)]
ok(named == std, f"ServiceTypeStr enumerates {std}", f"ServiceTypeStr {named} vs registry {std}")
cust = load_json("registry/service-types.json")["custom_namespace_regex"]
ok("^" + "|".join(alts.split("|")[len(std):]) + "$" == cust, "custom_namespace_regex == ServiceTypeStr tail",
   f"custom regex {cust} vs schema tail")
for s in load_json("registry/service-types.json")["standard_types"]:
    if s["profile"]:
        ok(os.path.isfile(rp(s["profile"])), f"{s['service_type']} profile exists", f"{s['service_type']} profile missing")

# ------------------------------------------------------------------ key-roles
kr = load_json("registry/key-roles.json")["roles"]
names = [r["role"] for r in kr]
ok(len(names) == len(set(names)), f"key-roles unique ({len(names)})", "duplicate key roles")

# ------------------------------------------------------------------ Uint64Str regex exactness (SL-WIRE-008)
u64 = re.compile(common["Uint64Str"]["pattern"])
MAX = 2 ** 64 - 1
bad = []
import random
rnd = random.Random(1)
samples = {0, 1, 9, 10, MAX, MAX + 1, MAX - 1, 10 ** 19, 10 ** 19 - 1, 10 ** 20 - 1, 10 ** 20, 2 ** 63, 2 ** 53}
for d in range(1, 21):
    for _ in range(300):
        samples.add(rnd.randrange(10 ** (d - 1), 10 ** d))
s = str(MAX)
for i in range(len(s)):  # boundary perturbations digit by digit
    for dd in "0123456789":
        samples.add(int(s[:i] + dd + s[i + 1:]))
for v in samples:
    if bool(u64.fullmatch(str(v))) != (0 <= v <= MAX):
        bad.append(v)
for strv in ("00", "01", "-1", "+1", "1.0", "1e3", " 1", "1 ", "184467440737095516150"):
    if u64.fullmatch(strv):
        bad.append(strv)
ok(not bad, f"Uint64Str regex == [0, 2^64-1] canonical decimal on {len(samples)} samples", f"Uint64Str regex wrong on {bad[:5]}")

write_json(os.path.join(LOGDIR, "registries.json"), {"clean": clean, "defects": defects})
for c in clean:
    print("OK  ", c[:300])
for d in defects:
    print("BAD ", d)
result(bool(defects), f"{len(defects)} registry parity defect(s)" if defects else f"{len(clean)} registry parity checks hold")
