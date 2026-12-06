#!/usr/bin/env python3
"""Clean-room Tier-2 SPV name-history page verifier (slice T).

Derived ONLY from PROFILE-artifact-v1.md §3/§3.1/§3.2, SPEC-02 §3.2/§3.3/§5.2, SPEC-01 §7,
vectors/RUNNERS.md §2/§4.5 and schemas/*.json.  Never reads tools/.

Each rule application is tagged with the PROFILE line it implements so that a divergence
from a vector can be traced back to the text.  `verify(inputs, module)` returns
(verdict, refusal_code, result) where result carries next_cursor, final_owner_policy, the
per-update authorship trace, and the internally tracked h_seg (not on the wire).
"""
import json, os, glob, copy
import t2lib as L
import jsonschema, referencing

ROOT = os.getcwd()
MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
POWLIMIT = {"main": 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
            "regtest": 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff}
NAME_EXPIRY = {"main": 36000, "regtest": 30}
AUX_START = {"main": 19200, "regtest": 0}
LEGACY_BEFORE = {"main": 19200, "regtest": 0}

class Refuse(Exception):
    def __init__(self, code, why):
        super().__init__(code, why); self.code = code; self.why = why

# ----------------------------------------------------------------------------- schemas
_REG = None
def registry():
    global _REG
    if _REG is None:
        res = []
        for p in sorted(glob.glob(os.path.join(ROOT, "schemas", "*.schema.json"))):
            d = json.load(open(p))
            res.append((d["$id"], referencing.Resource.from_contents(d)))
        _REG = referencing.Registry().with_resources(res)
    return _REG

def schema_validator(file, defname=None):
    d = json.load(open(os.path.join(ROOT, "schemas", file)))
    sch = {"$ref": d["$id"] + ("#/$defs/" + defname if defname else "")} if defname else {"$ref": d["$id"]}
    return jsonschema.Draft202012Validator(sch, registry=registry())

_V = {}
def valid(file, defname, obj):
    k = (file, defname)
    if k not in _V: _V[k] = schema_validator(file, defname)
    return _V[k].is_valid(obj)

# ----------------------------------------------------------------------------- headers
def median_time(win):
    s = sorted(win[-11:]); return s[len(s) // 2]

def retarget_ancestor_height(H, net):
    # PROFILE §3.1: nBlocksBack = 2016 if (H-1) >= nAuxpowStartHeight and H > 2016 else 2015
    back = 2016 if ((H - 1) >= AUX_START[net] and H > 2016) else 2015
    return H - 1 - back  # nHeightFirst

def check_auxpow(net, h, hdr, ap):
    """PROFILE §3.1 AuxPoW bullet + §3.2 items 3-4."""
    if h < AUX_START[net]: raise Refuse("TICKET_PROOF_INVALID", "auxpow below start height")
    if (hdr["version"] >> 16) != 1: raise Refuse("TICKET_PROOF_INVALID", "auxpow chain id")
    ph = bytes.fromhex(ap["parent_header_hex"]); p = L.parse_header(ph)
    if p["version"] & 0x100: raise Refuse("TICKET_PROOF_INVALID", "recursive auxpow parent")
    if (p["version"] >> 16) == 1: raise Refuse("TICKET_PROOF_INVALID", "parent has our chain id")
    if len(ap["chain_branch"]) > 30: raise Refuse("TICKET_PROOF_INVALID", "chain branch too long")
    tgt = L.bits_to_target(hdr["bits"])
    if tgt <= 0 or tgt > POWLIMIT[net]: raise Refuse("TICKET_PROOF_INVALID", "aux target range")
    if int.from_bytes(p["hash_le"], "little") > tgt: raise Refuse("TICKET_PROOF_INVALID", "parent pow")
    try:
        pcb = L.parse_tx(bytes.fromhex(ap["parent_coinbase_hex"]))
    except L.ParseError:
        raise Refuse("TICKET_PROOF_INVALID", "parent coinbase parse")
    if not pcb["vin"]: raise Refuse("TICKET_PROOF_INVALID", "parent coinbase vin empty")
    root = L.merkle_branch_root(L.sha256d(pcb["nonwit"]), 0, ap["coinbase_branch"])
    if root is None or root != p["merkle_le"]: raise Refuse("TICKET_PROOF_INVALID", "parent coinbase branch")
    msize = 1 << len(ap["chain_branch"])
    if ap["chain_merkle_size"] != msize: raise Refuse("TICKET_PROOF_INVALID", "merkle size != 1<<len(chain_branch)")
    idx = L.expected_index(ap["chain_merkle_nonce"], 1, msize)
    cur = hdr["hash_le"]; i = idx
    for hb in ap["chain_branch"]:
        sib = bytes.fromhex(hb)[::-1]
        cur = L.sha256d(sib + cur) if (i & 1) else L.sha256d(cur + sib); i >>= 1
    aux_root_be = cur[::-1]
    ss = pcb["vin"][0]["script_sig"]
    pc = ss.find(aux_root_be)
    if pc < 0: raise Refuse("TICKET_PROOF_INVALID", "aux root not in parent coinbase")
    M = bytes.fromhex("fabe6d6d"); mpos = ss.find(M)
    if mpos >= 0:
        if ss.find(M, mpos + 4) != -1: raise Refuse("TICKET_PROOF_INVALID", "duplicate mm magic")
        if mpos + 4 != pc: raise Refuse("TICKET_PROOF_INVALID", "mm magic not before root")
    elif pc > 20: raise Refuse("TICKET_PROOF_INVALID", "root beyond 20 bytes")
    if len(ss) < pc + 40: raise Refuse("TICKET_PROOF_INVALID", "missing size/nonce")
    gs = int.from_bytes(ss[pc+32:pc+36], "little"); gn = int.from_bytes(ss[pc+36:pc+40], "little")
    if gs != ap["chain_merkle_size"] or gn != ap["chain_merkle_nonce"]: raise Refuse("TICKET_PROOF_INVALID", "size/nonce mismatch")

def verify_headers(net, pinned_genesis, headers, tc, current_time, minimum_chainwork):
    out = []; win = []; work = 0
    pinned_est = tc["epoch_start_time"] if tc else None
    if tc is None and headers:
        # unseeded: epoch_start_time := nTime(nHeightFirst) of the next retarget boundary (PROFILE :58),
        # resolvable from the page only when that header is present (e.g. headers[0].height == 0)
        h0 = headers[0]["height"]; B = (h0 // 2016 + 1) * 2016
        first = retarget_ancestor_height(B, "main")
        for H in headers:
            if H["height"] == first: pinned_est = L.parse_header(bytes.fromhex(H["header_hex"]))["time"]
    for k, H in enumerate(headers):
        h = H["height"]; raw = bytes.fromhex(H["header_hex"]); hdr = L.parse_header(raw)
        if k > 0:
            if h != headers[k-1]["height"] + 1: raise Refuse("TICKET_PROOF_INVALID", "non-contiguous heights")
            if hdr["prev"] != out[-1]["hash"]: raise Refuse("TICKET_PROOF_INVALID", "prev hash mismatch")
        if k == 0 and tc is not None:
            if h != tc["height"] or hdr["hash"] != tc["block_hash"] or ("%08x" % hdr["bits"]) != tc["nbits_hex"]:
                raise Refuse("TICKET_PROOF_INVALID", "trusted_checkpoint binding")
            r11 = tc["recent_11_times"]
            if len(r11) != min(h + 1, 11) or r11[-1] != hdr["time"]: raise Refuse("TICKET_PROOF_INVALID", "recent_11_times")
            win = list(r11[:-1])
        if h == 0:
            if hdr["hash"] != pinned_genesis or hdr["version"] != 1: raise Refuse("TICKET_PROOF_INVALID", "genesis")
        else:
            base = hdr["version"] & 0xff; chain_id = hdr["version"] >> 16
            if net == "main" and h < 19200 and hdr["version"] == 1:
                pass
            elif h >= max(1, LEGACY_BEFORE[net]) and chain_id != 1:
                raise Refuse("TICKET_PROOF_INVALID", "chain id")
            minv = 4 if (net == "regtest" or h >= 335000) else (3 if h >= 250000 else 1)
            if base < minv and not (net == "main" and h < 19200 and hdr["version"] == 1):
                raise Refuse("TICKET_PROOF_INVALID", "base version")
            if hdr["version"] & 0x100:
                if "auxpow" not in H: raise Refuse("TICKET_PROOF_INVALID", "auxpow flag without proof")
                check_auxpow(net, h, hdr, H["auxpow"])
            else:
                tgt = L.bits_to_target(hdr["bits"])
                if tgt < 1 or tgt > POWLIMIT[net]: raise Refuse("TICKET_PROOF_INVALID", "target range")
                if int.from_bytes(hdr["hash_le"], "little") > tgt: raise Refuse("TICKET_PROOF_INVALID", "pow")
        # MTP on every header h_idx > 0
        if k > 0:
            if not win or hdr["time"] <= median_time(win): raise Refuse("TICKET_PROOF_INVALID", "MTP")
        if current_time is not None and hdr["time"] > current_time + 7200: raise Refuse("TICKET_PROOF_INVALID", "future +2h")
        if k > 0:
            prev = out[-1]
            if net == "regtest":
                if hdr["bits"] != prev["bits"]: raise Refuse("TICKET_PROOF_INVALID", "regtest nbits change")
                if h > 0 and h % 2016 == 0 and hdr["time"] < prev["time"] - 600: raise Refuse("TICKET_PROOF_INVALID", "BIP94 timewarp")
            else:
                if h % 2016 != 0:
                    if hdr["bits"] != prev["bits"]: raise Refuse("TICKET_PROOF_INVALID", "non-retarget nbits")
                else:
                    first = retarget_ancestor_height(h, "main")
                    tf = None
                    for q in out:
                        if q["height"] == first: tf = q["time"]
                    if tf is None:
                        if pinned_est is None: raise Refuse("TICKET_PROOF_INVALID", "retarget epoch start unknown")
                        tf = pinned_est
                    ts = prev["time"] - tf; ts = max(302400, min(4838400, ts))
                    nt = min(POWLIMIT["main"], (L.bits_to_target(prev["bits"]) * ts) // 1209600)
                    if hdr["bits"] != L.target_to_bits(nt): raise Refuse("TICKET_PROOF_INVALID", "retarget bits")
        if net == "main" and h > 0 and h % 2016 == 0:
            nah = retarget_ancestor_height(h + 2016, "main")
            pinned_est = (out[-1]["time"] if (nah == h - 1 and out) else hdr["time"])
        tgt = L.bits_to_target(hdr["bits"])
        if tgt > 0: work += (1 << 256) // (tgt + 1)
        win.append(hdr["time"])
        out.append({"height": h, "hash": hdr["hash"], "bits": hdr["bits"], "time": hdr["time"], "merkle_le": hdr["merkle_le"], "raw": raw})
    if minimum_chainwork and work < minimum_chainwork: raise Refuse("TICKET_PROOF_INVALID", "minimum_chainwork")
    nhc = {"height": out[-1]["height"], "block_hash": out[-1]["hash"], "nbits_hex": "%08x" % out[-1]["bits"],
           "epoch_start_time": pinned_est, "recent_11_times": win[-11:]}
    return out, nhc

# ----------------------------------------------------------------------------- update proofs
def verify_update_proof(u, hdrs_by_h, net, legacy_allowed):
    """PROFILE §3 consensus checks 1-5 (inclusion).  Returns parsed tx/ptx."""
    legacy = u.get("proof_kind") == "legacy_firstupdate"
    if legacy and not legacy_allowed: raise Refuse("TICKET_PROOF_INVALID", "legacy proof outside page-1 updates[0]")
    hb = hdrs_by_h.get(u["block_height"])
    if hb is None or hb["hash"] != u["block_hash"]: raise Refuse("TICKET_PROOF_INVALID", "update block not in headers")
    bh = bytes.fromhex(u["block_header_hex"])
    if L.sha256d(bh)[::-1].hex() != u["block_hash"]: raise Refuse("TICKET_PROOF_INVALID", "block_header_hex hash")
    mroot = bh[36:68]
    try:
        tx = L.parse_tx(bytes.fromhex(u["tx_hex"])); ptx = L.parse_tx(bytes.fromhex(u["prevout_tx_hex"]))
        cb = L.parse_tx(bytes.fromhex(u["coinbase_tx_hex"]))
    except L.ParseError as e:
        raise Refuse("TICKET_PROOF_INVALID", "tx parse: %s" % e)
    # check 1
    for t in (cb, tx, ptx):
        if len(t["nonwit"]) == 64: raise Refuse("TICKET_PROOF_INVALID", "64-byte tx")
    if len(tx["full"]) == 64: raise Refuse("TICKET_PROOF_INVALID", "64-byte tx full")
    if tx["version"] != 0x7100: raise Refuse("TICKET_PROOF_INVALID", "nVersion != 0x7100")
    if legacy:
        if tx["segwit"]: raise Refuse("TICKET_PROOF_INVALID", "legacy proof with witness tx")
    else:
        if not tx["segwit"]: raise Refuse("TICKET_PROOF_INVALID", "segwit proof without marker")
    # check 2
    if len(cb["vin"]) != 1 or cb["vin"][0]["prev_txid"] != "00" * 32 or cb["vin"][0]["prev_vout"] != 0xffffffff:
        raise Refuse("TICKET_PROOF_INVALID", "coinbase structure")
    D = len(u["coinbase_merkle_branch"])
    if not (1 <= D <= 32): raise Refuse("TICKET_PROOF_INVALID", "D_tree")
    if L.merkle_branch_root(L.sha256d(cb["nonwit"]), 0, u["coinbase_merkle_branch"]) != mroot:
        raise Refuse("TICKET_PROOF_INVALID", "coinbase merkle branch")
    # check 3
    ti = u["tx_index"]
    if not (1 <= ti < (1 << D)): raise Refuse("TICKET_PROOF_INVALID", "tx_index bound")
    if len(u["txid_branch"]) != D: raise Refuse("TICKET_PROOF_INVALID", "txid branch depth")
    if not legacy and (len(u["wtxid_branch"]) != D or len(u["wtxid_coinbase_branch"]) != D):
        raise Refuse("TICKET_PROOF_INVALID", "wtxid branch depth")
    if L.merkle_branch_root(L.sha256d(tx["nonwit"]), ti, u["txid_branch"]) != mroot:
        raise Refuse("TICKET_PROOF_INVALID", "txid merkle")
    if not legacy:
        # check 4
        com = None
        for o in cb["vout"]:
            if len(o["spk"]) >= 38 and o["spk"][:6] == bytes.fromhex("6a24aa21a9ed"): com = o["spk"][6:38]
        if com is None: raise Refuse("TICKET_PROOF_INVALID", "no witness commitment")
        wit = cb["vin"][0]["witness"]
        if len(wit) != 1 or len(wit[0]) != 32: raise Refuse("TICKET_PROOF_INVALID", "witness reserved value")
        # check 5
        wr = L.merkle_branch_root(L.sha256d(tx["full"]), ti, u["wtxid_branch"])
        wr2 = L.merkle_branch_root(b"\x00" * 32, 0, u["wtxid_coinbase_branch"])
        if wr is None or wr != wr2: raise Refuse("TICKET_PROOF_INVALID", "wtxid root")
        if L.sha256d(wr + wit[0]) != com: raise Refuse("TICKET_PROOF_INVALID", "witness commitment mismatch")
    return tx, ptx, legacy

def name_outputs(tx):
    res = []
    for j, o in enumerate(tx["vout"]):
        p = L.spec_cnamescript(o["spk"])
        if p is not None: res.append((j, p, o))
    return res

def witness_auth(tx, idx, prev_out, prev_tail):
    """Verify the spent name input witness against prev_tail (stripped scriptCode, BIP-143).
    Returns (policy_from_witness, sighash_all_bool).  Raises on invalid signature."""
    x = tx["vin"][idx]; w = x["witness"]
    if x["script_sig"] != b"": raise Refuse("TICKET_PROOF_INVALID", "non-empty scriptSig on name input")
    kind = L.classify_spk(prev_tail)
    if kind == "p2wpkh":
        if len(w) != 2: raise Refuse("TICKET_PROOF_INVALID", "p2wpkh witness shape")
        sig, pk = w
        if L.hash160(pk) != prev_tail[2:]: raise Refuse("TICKET_PROOF_INVALID", "p2wpkh pk hash")
        sc = b"\x76\xa9\x14" + L.hash160(pk) + b"\x88\xac"
        if not L.ecdsa_verify(pk, L.bip143_sighash(tx, idx, sc, prev_out["value"], sig[-1]), sig):
            raise Refuse("TICKET_PROOF_INVALID", "p2wpkh signature")
        return {"kind": "key", "pk": pk.hex()}, sig[-1] == 0x01
    if kind == "p2wsh":
        if len(w) < 2: raise Refuse("TICKET_PROOF_INVALID", "p2wsh witness shape")
        ws = w[-1]
        if L.sha256(ws) != prev_tail[2:]: raise Refuse("TICKET_PROOF_INVALID", "p2wsh script hash")
        pol = L.parse_ms_script(ws)
        if pol is None: raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "non-multisig witnessScript (Tier-2 scope)")
        items = w[:-1]
        if not items or items[0] != b"": raise Refuse("TICKET_PROOF_INVALID", "NULLDUMMY")
        sigs = items[1:]
        if len(sigs) != pol["m"]: raise Refuse("TICKET_PROOF_INVALID", "multisig sig count")
        # consensus CHECKMULTISIG ordering
        pks = [bytes.fromhex(p) for p in pol["pks"]]; ki = 0; all_ok = True; sh_all = True
        for sg in sigs:
            if not L.is_valid_der(sg): raise Refuse("TICKET_PROOF_INVALID", "DER")
            h = L.bip143_sighash(tx, idx, ws, prev_out["value"], sg[-1])
            while ki < len(pks) and not L.ecdsa_verify(pks[ki], h, sg): ki += 1
            if ki >= len(pks): all_ok = False; break
            ki += 1
            if sg[-1] != 0x01: sh_all = False
        if not all_ok: raise Refuse("TICKET_PROOF_INVALID", "multisig signature")
        return pol, sh_all
    raise Refuse("TICKET_PROOF_INVALID", "prev tail not native segwit v0")

# ----------------------------------------------------------------------------- values / SLNK
def parse_value(vb):
    """Owner-authored value parse: UTF-8, <=520, JSON object, Restricted JCS canonical."""
    if len(vb) == 0: return {}
    if len(vb) > 520: raise Refuse("TICKET_PROOF_INVALID", "value > 520")
    try:
        s = vb.decode("utf-8")
    except UnicodeDecodeError:
        raise Refuse("TICKET_PROOF_INVALID", "value not utf-8")
    try:
        obj = json.loads(s, object_pairs_hook=_no_dups, parse_float=_nofloat, parse_constant=_nofloat)
    except Exception:
        raise Refuse("TICKET_PROOF_INVALID", "value not json")
    if not isinstance(obj, dict): raise Refuse("TICKET_PROOF_INVALID", "value not object")
    if L.jcs(obj) != s: raise Refuse("TICKET_PROOF_INVALID", "value not canonical JCS")
    return obj

def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d: raise ValueError("dup")
        d[k] = v
    return d
def _nofloat(x): raise ValueError("float")

def xonly_of(pk66): return pk66[2:]

def disjointness_ok(value, owner_policy):
    """SL-IDEN-003 (subset sufficient for Tier-2): pairwise-disjoint x-coordinates across
    owner_policy keys, link.{grant,cred,notary,release} direct keys and nostr (direct or names._);
    no two roles share a {"p":H}; no {"p":H} equals SHA256(JCS({"m":1,"pks":[k]})) of a known key."""
    xs = []
    if owner_policy["kind"] == "key": xs.append(xonly_of(owner_policy["pk"]))
    else: xs += [xonly_of(p) for p in owner_policy["pks"]]
    pins = []
    link = value.get("link", {}) if isinstance(value.get("link"), dict) else {}
    for r in ("grant", "cred", "notary", "release"):
        v = link.get(r)
        if isinstance(v, str): xs.append(v)
        elif isinstance(v, dict) and "p" in v: pins.append(v["p"])
    n = value.get("nostr")
    if isinstance(n, str): xs.append(n)
    elif isinstance(n, dict) and isinstance(n.get("names"), dict) and "_" in n["names"]: xs.append(n["names"]["_"])
    if len(set(xs)) != len(xs): return False
    if len(set(pins)) != len(pins): return False
    for k in xs:
        h = L.sha256(L.jcs({"m": 1, "pks": [k]}).encode()).hex()
        if h in pins: return False
    return True

import ipaddress, re as _re
_SSRF = None
def _ssrf_tables():
    global _SSRF
    if _SSRF is None:
        r = json.load(open(os.path.join(ROOT, "registry", "locator-schemes.json")))["ssrf_protection_rules"]
        nets = []
        for k, v in r.items():
            if k.startswith("block_") and isinstance(v, list) and k not in ("block_nonpublic_dns_names", "block_nonpublic_dns_suffixes"):
                nets += [ipaddress.ip_network(x) for x in v]
        _SSRF = (nets, r["block_nonpublic_dns_names"], r["block_nonpublic_dns_suffixes"], _re.compile(r["public_dns_hostname_pattern"]))
    return _SSRF

def relay_ok(url):
    """RelayUri + SSRF (SPEC-03:168, registry/locator-schemes.json ssrf_protection_rules)."""
    nets, names, sufs, pat = _ssrf_tables()
    m = _re.match(r"^wss://(\[[^\]]+\]|[^/:]+)(:([0-9]+))?(/.*)?$", url)
    if not m: return False
    host = m.group(1)
    if m.group(3) is not None and (m.group(3).startswith("0") or not (1 <= int(m.group(3)) <= 65535)): return False
    if host.startswith("["):
        try: ip = ipaddress.ip_address(host[1:-1])
        except ValueError: return False
        if ip.ipv4_mapped: ip = ip.ipv4_mapped
        return not any(ip in n for n in nets if n.version == ip.version)
    if _re.match(r"^[0-9.]+$", host):
        parts = host.split(".")
        if len(parts) != 4 or any((not x) or (len(x) > 1 and x[0] == "0") or int(x) > 255 for x in parts): return False
        ip = ipaddress.ip_address(host)
        return not any(ip in n for n in nets if n.version == 4)
    if not pat.match(host) or host in names or any(host.endswith(x) for x in sufs): return False
    return True

def relays_ok(value):
    n = value.get("nostr")
    if isinstance(n, dict) and isinstance(n.get("relays"), dict):
        for _, arr in n["relays"].items():
            for u in (arr if isinstance(arr, list) else []):
                if not isinstance(u, str) or not relay_ok(u): return False
    return True

def slnk_frames(tx):
    fr = []
    for j, o in enumerate(tx["vout"]):
        s = o["spk"]
        if len(s) >= 6 and s[0] == 0x6a and s[1] == 0x05 and s[2:6] == b"SLNK": fr.append((j, o))
    return fr

def eval_slnk(tx, reg_h, block_h, allow_13, custody_broken=False, variant=None):
    """SPEC-02 §5.2 outer+known decode on an owner-authored update (Tier-2 maps frame defects to
    TICKET_PROOF_INVALID per PROFILE §3 :71 "0x0b requires reg_h <= h_c <= block_height ...
    (TICKET_PROOF_INVALID)")."""
    fr = slnk_frames(tx); out = []
    if len(fr) > 1: raise Refuse("TICKET_PROOF_INVALID", "duplicate SLNK")
    for j, o in fr:
        s = o["spk"]
        if o["value"] != 0 or not (9 <= len(s) <= 83): raise Refuse("TICKET_PROOF_INVALID", "SLNK outer")
        act = s[6]; n = s[7]
        if not (1 <= n <= 75) or len(s) != 8 + n: raise Refuse("TICKET_PROOF_INVALID", "SLNK push")
        body = s[8:]
        if 0x15 <= act <= 0x1f: raise Refuse("ORIGIN_STATUS_INCOMPLETE", "critical forward-only frame")
        if 0x20 <= act <= 0x2f:
            if len(body) not in (34, 66): raise Refuse("TICKET_PROOF_INVALID", "advisory framing")
            continue
        if act == 0x06 or act > 0x2f or act == 0: raise Refuse("TICKET_PROOF_INVALID", "unknown action")
        if body[0] != 1: raise Refuse("TICKET_PROOF_INVALID", "SLNK version")
        if act == 0x0b:
            if len(body) != 42 or body[41] != 0: raise Refuse("TICKET_PROOF_INVALID", "0x0b length/loc")
            hc = int.from_bytes(body[33:41], "little")
            if (variant or {}).get("spec02_153_precedence") and custody_broken and hc < reg_h:
                # SPEC-02:153 reading: post-break frame with h_c < h_seg (reg_h <= h_seg) is strictly inert
                out.append(("0x0b-inert", hc)); continue
            if not (reg_h <= hc <= block_h): raise Refuse("TICKET_PROOF_INVALID", "0x0b h_c range")
            out.append(("0x0b", hc))
        elif act == 0x13:
            if len(body) != 74: raise Refuse("TICKET_PROOF_INVALID", "0x13 length")
            if not allow_13: raise Refuse("ORIGIN_STATUS_INCOMPLETE", "0x13 active")
            out.append(("0x13", None))
        elif act == 0x0c:
            if len(body) != 70: raise Refuse("TICKET_PROOF_INVALID", "0x0c length")
            out.append(("0x0c", None))
        else:
            if len(body) not in (34, 66): raise Refuse("TICKET_PROOF_INVALID", "frame length")
            out.append(("0x%02x" % act, None))
    return out

# ----------------------------------------------------------------------------- main
def compile_eq(a, b):
    try:
        return L.compile_policy(a) == L.compile_policy(b)
    except Exception:
        return False

def verify(inputs, module, variant=None):
    """variant: dict of alternative-reading switches used by the PoCs (default = literal text)."""
    variant = variant or {}
    res = {"trace": []}
    try:
        return _verify(inputs, module, variant, res) + (res,)
    except Refuse as r:
        res["why"] = r.why
        return ("REFUSE", r.code, res)

def _verify(inp, module, V, res):
    en = inp.get("enabled_modules")
    if en is None: en = ["core"] if module == "core" else ["core", module]
    page = inp["page"]
    # Step 7b
    if "artifact-notarization" not in en: raise Refuse("ACTION_UNSUPPORTED", "module gate")
    # Step 8
    if not valid("profile-artifact.schema.json", "Tier2NameHistoryPage", page): raise Refuse("WIRE_MEMBER", "page schema")
    # Step 9b.6
    for k in ("cursor_owner_policy", "final_owner_policy"):
        if k in page and page[k]["kind"] not in ("key", "multisig"): raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", k)
    if "next_cursor" in page and page["next_cursor"]["owner_policy"]["kind"] not in ("key", "multisig"):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "next_cursor.owner_policy")
    pinned_net = inp["pinned_network"]; pinned_gen = inp.get("pinned_genesis", MAIN_GENESIS)
    net = page["network"]
    if net not in ("main", "regtest") or net != pinned_net or page["genesis"] != pinned_gen:
        raise Refuse("CHAIN_MISMATCH", "network/genesis")
    eop = inp["expected_owner_policy"]
    if not isinstance(eop, dict) or eop.get("kind") not in ("key", "multisig"):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "expected_owner_policy kind")
    ec = inp.get("expected_cursor")
    if ec is not None and isinstance(ec, dict) and isinstance(ec.get("owner_policy"), dict) and ec["owner_policy"].get("kind") not in ("key", "multisig"):
        raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "expected_cursor.owner_policy kind")
    tc = inp.get("trusted_checkpoint"); ct = inp.get("current_time")
    if tc is not None and not (isinstance(tc, dict) and valid("profile-artifact.schema.json", "TrustedHeaderCheckpoint", tc)):
        raise Refuse("TICKET_PROOF_INVALID", "trusted_checkpoint schema")
    if net != "regtest" and (tc is None or ct is None): raise Refuse("TICKET_PROOF_INVALID", "non-regtest needs tc+current_time")
    if ec is not None and not valid("profile-artifact.schema.json", "NameHistoryCursor", ec):
        raise Refuse("TICKET_PROOF_INVALID", "expected_cursor schema")
    D = NAME_EXPIRY[net]
    hdrs, nhc = verify_headers(net, pinned_gen, page["headers"], tc, ct, inp.get("minimum_chainwork", 0))
    hb = {h["height"]: h for h in hdrs}
    has_more = page["has_more"]; ups = page["updates"]
    if len(ups) > page["limit"]: raise Refuse("TICKET_PROOF_INVALID", "len(updates) > limit")
    er = inp.get("expected_registration")
    if er is not None and page["registration"] != er: raise Refuse("TICKET_PROOF_INVALID", "expected_registration")
    if has_more and not ups and tc is None and ec is None:
        pass
    if tc is None and has_more and len(page["headers"]) < min(page["headers"][-1]["height"] + 1, 11):
        raise Refuse("TICKET_PROOF_INVALID", "unseeded has_more short headers")
    if "next_header_checkpoint" in page and page["next_header_checkpoint"] != nhc:
        raise Refuse("TICKET_PROOF_INVALID", "next_header_checkpoint mismatch")
    res["computed_nhc"] = nhc
    cursor_keys = ("cursor_txid", "cursor_vout", "cursor_height", "cursor_owner_policy")
    maxsteps = inp.get("max_history_steps", 16384)
    if ec is None:
        if any(k in page for k in cursor_keys): raise Refuse("TICKET_PROOF_INVALID", "page1 cursor fields")
        if not ups:
            if not has_more: raise Refuse("TICKET_PROOF_INVALID", "empty page1 no more")
            if "next_cursor" in page or "final_owner_policy" in page: raise Refuse("TICKET_PROOF_INVALID", "bridge forbids cursor")
            if "next_header_checkpoint" not in page: raise Refuse("TICKET_PROOF_INVALID", "bridge needs nhc")
            res.update({"bridged_pre_registration": True, "next_cursor": None, "final_owner_policy": None})
            return ("ADMIT", None)
        st = {"owner_policy": None, "registration_height": ups[0]["block_height"], "entries_seen": 0,
              "writer_verified": False, "tip_value_validated": False, "custody_broken": False,
              "txid": None, "vout": None, "height": None, "h_seg": ups[0]["block_height"]}
    else:
        for a, b in (("name", "name"), ("registration", "registration")):
            if page[a] != ec[b]: raise Refuse("TICKET_PROOF_INVALID", "cursor %s" % a)
        if page.get("cursor_txid") != ec["txid"] or page.get("cursor_vout") != ec["vout"] or page.get("cursor_height") != ec["height"]:
            raise Refuse("TICKET_PROOF_INVALID", "cursor position mismatch")
        if "cursor_owner_policy" in page and not compile_eq(page["cursor_owner_policy"], ec["owner_policy"]):
            raise Refuse("TICKET_PROOF_INVALID", "cursor_owner_policy mismatch")
        st = {k: copy.deepcopy(ec[k]) for k in ("owner_policy", "registration_height", "entries_seen", "writer_verified",
                                               "tip_value_validated", "custody_broken", "txid", "vout", "height")}
        st["h_seg"] = None  # not carried on the wire (see finding analysis)
    prev = None; trace = res["trace"]
    for i, u in enumerate(ups):
        first_of_page1 = (ec is None and i == 0)
        tx, ptx, legacy = verify_update_proof(u, hb, net, first_of_page1)
        nos = name_outputs(tx)
        if len(nos) != 1: raise Refuse("TICKET_PROOF_INVALID", "name output count")
        nvout, npar, nout = nos[0]
        # locate spent name input
        nin = None
        for k, x in enumerate(tx["vin"]):
            if x["prev_txid"] == ptx["txid"]:
                po = ptx["vout"][x["prev_vout"]] if x["prev_vout"] < len(ptx["vout"]) else None
                if po is not None and L.spec_cnamescript(po["spk"]) is not None: nin = (k, x, po)
        if nin is None: raise Refuse("TICKET_PROOF_INVALID", "no spent name input from prevout_tx")
        k, x, po = nin; ppar = L.spec_cnamescript(po["spk"])
        new_tail = npar["tail"]; prev_tail = ppar["tail"]
        if L.classify_spk(new_tail) == "unsupported":
            # PROFILE §3 scope: non-SegWit / unsupported hops -> mandatory Tier-1 fallback
            raise Refuse("TICKET_PROOF_INVALID", "unsupported new trailing script in Tier-2")
        if first_of_page1:
            if npar["op"] != "NAME_FIRSTUPDATE": raise Refuse("TICKET_PROOF_INVALID", "page1 updates[0] not FIRSTUPDATE")
            if tx["txid"] != page["registration"]["txid"] or nvout != page["registration"]["vout"]:
                raise Refuse("TICKET_PROOF_INVALID", "updates[0] != registration")
            if ppar["op"] != "NAME_NEW": raise Refuse("TICKET_PROOF_INVALID", "FIRSTUPDATE input not NAME_NEW")
            name_b, rand_b, val_b = npar["args"]
            if L.hash160(rand_b + name_b) != ppar["args"][0]: raise Refuse("TICKET_PROOF_INVALID", "HASH160(rand||name)")
            if name_b != page["name"].encode(): raise Refuse("TICKET_PROOF_INVALID", "name mismatch")
            if legacy:
                oa, sh_all, rot = False, False, None
            elif prev_tail == new_tail:
                wpol, sh_all = witness_auth(tx, k, po, prev_tail)
                oa = sh_all; rot = False
            else:
                # registrar-funded: verify BIP-143 when native SegWit, owner_authored = false
                if L.classify_spk(prev_tail) != "unsupported":
                    witness_auth(tx, k, po, prev_tail)
                oa, sh_all, rot = False, None, None
            kind_rec = "firstupdate"
        else:
            if npar["op"] != "NAME_UPDATE": raise Refuse("TICKET_PROOF_INVALID", "not NAME_UPDATE")
            if legacy: raise Refuse("TICKET_PROOF_INVALID", "legacy proof on update")
            if ppar["op"] not in ("NAME_FIRSTUPDATE", "NAME_UPDATE"): raise Refuse("TICKET_PROOF_INVALID", "prev not update")
            if npar["args"][0] != page["name"].encode() or ppar["args"][0] != page["name"].encode():
                raise Refuse("TICKET_PROOF_INVALID", "name mismatch")
            if prev is None:
                if (x["prev_txid"], x["prev_vout"]) != (st["txid"], st["vout"]): raise Refuse("TICKET_PROOF_INVALID", "updates[0] does not spend cursor")
                if not (st["height"] <= u["block_height"] < st["height"] + D): raise Refuse("TICKET_PROOF_INVALID", "cursor height window")
            else:
                if (x["prev_txid"], x["prev_vout"]) != (prev["txid"], prev["vout"]): raise Refuse("TICKET_PROOF_INVALID", "unlinked update")
                if not (prev["height"] <= u["block_height"] < prev["height"] + D): raise Refuse("TICKET_PROOF_INVALID", "expiry gap / order")
                if u["block_height"] == prev["height"]:
                    if u["block_hash"] != prev["block_hash"] or u["tx_index"] <= prev["tx_index"]:
                        raise Refuse("TICKET_PROOF_INVALID", "same-height ordering")
            cur = st["owner_policy"]
            wpol, sh_all = witness_auth(tx, k, po, prev_tail)
            if cur is None:
                # registration-time / post-rotation policy derived from this update's spending witness
                cur = wpol
                if trace: trace[-1]["pending_policy"] = False
                st["owner_policy"] = cur
            if prev_tail != L.compile_policy(cur): raise Refuse("TICKET_PROOF_INVALID", "prev tail != compile(cur_owner_policy)")
            rot = (new_tail != prev_tail)
            oa = (not rot) and sh_all
            kind_rec = "update"
        # ---- authorship state machine (SPEC-02 §3.3 / PROFILE :68 :71)
        st["entries_seen"] += 1
        if st["entries_seen"] > maxsteps: raise Refuse("NAME_HISTORY_UNAVAILABLE", "entries_seen > max")
        rec = {"i": i, "op": npar["op"], "owner_authored": oa, "rotated": rot, "sighash_all": sh_all, "tail": new_tail,
               "height": u["block_height"], "pending_policy": False}
        if kind_rec == "update" and rot:
            st["writer_verified"] = False; st["tip_value_validated"] = False
            if not sh_all:
                if not st["custody_broken"] or V.get("hseg_latest"):
                    st["h_seg"] = u["block_height"]
                st["custody_broken"] = True
            # new owner policy: derived from next witness / next_cursor / final_owner_policy
            st["owner_policy"] = None; rec["pending_policy"] = True
        elif oa:
            st["writer_verified"] = True
            val = parse_value(npar["args"][-1])  # <=520 + utf-8 + Restricted JCS (superseded rule)
            frames = eval_slnk(tx, st["registration_height"], u["block_height"], inp.get("allow_unresolved_voluntary_rebind", False),
                               st["custody_broken"], V)
            rec["frames"] = frames; rec["value"] = val
            st["tip_value_validated"] = None  # decided below (needs owner_policy for disjointness)
        else:
            st["writer_verified"] = False; st["tip_value_validated"] = False
        if kind_rec == "firstupdate":
            if (not legacy) and prev_tail == new_tail:
                st["owner_policy"] = wpol  # self-funded: witness reveals the registration-time policy
            else:
                st["owner_policy"] = None; rec["pending_policy"] = True
        trace.append(rec)
        prev = {"txid": tx["txid"], "vout": nvout, "height": u["block_height"], "block_hash": u["block_hash"], "tx_index": u["tx_index"]}
        st["txid"], st["vout"], st["height"] = prev["txid"], prev["vout"], prev["height"]
        # tip value validation for an owner-authored latest update
        if st["tip_value_validated"] is None:
            ok = valid("name-value.schema.json", None, rec["value"]) and disjointness_ok(rec["value"], st["owner_policy"]) and relays_ok(rec["value"])
            rec["value_schema_ok"] = ok
            st["tip_value_validated"] = bool(ok)
    # resolve a pending (rotated / registrar-funded) owner policy at the end of the page
    if ups and st["owner_policy"] is None:
        last = trace[-1]
        cand = None
        if has_more and "next_cursor" in page: cand = page["next_cursor"]["owner_policy"]
        elif not has_more and "final_owner_policy" in page: cand = page["final_owner_policy"]
        elif not has_more: cand = eop  # final owner compared by compiled spk (SPEC-02 §3.1 'On-chain vs off-chain policy identity')
        if cand is None: raise Refuse("TICKET_PROOF_INVALID", "cannot derive owner_policy for last update")
        if L.compile_policy(cand) != last["tail"]: raise Refuse("TICKET_PROOF_INVALID", "derived policy != new tail")
        st["owner_policy"] = cand
    res["state"] = copy.deepcopy(st)
    # ---- terminal-value check (superseded vs terminal) is applied at terminal only
    # ---- tip liveness / expiry (PROFILE :70)
    prev_h = hdrs[-1]["height"]
    prev_h_u = st["height"]
    if prev_h < prev_h_u: raise Refuse("TICKET_PROOF_INVALID", "tip below cursor/update height")
    if not (prev_h < prev_h_u + D): raise Refuse("NAME_EXPIRED", "tip expired")
    nc = {"name": page["name"], "registration": page["registration"], "txid": st["txid"], "vout": st["vout"], "height": st["height"],
          "owner_policy": st["owner_policy"], "registration_height": st["registration_height"], "entries_seen": st["entries_seen"],
          "writer_verified": st["writer_verified"], "tip_value_validated": st["tip_value_validated"], "custody_broken": st["custody_broken"]}
    res["computed_next_cursor"] = nc
    if not has_more:
        if ct is not None and ct - hdrs[-1]["time"] > inp.get("max_tip_age_seconds", 5400):
            raise Refuse("CHAIN_TIP_STALE", "tip age")
        final = st["owner_policy"]
        if "final_owner_policy" in page and not compile_eq(page["final_owner_policy"], final):
            raise Refuse("TICKET_PROOF_INVALID", "final_owner_policy != derived")
        if not compile_eq(final, eop): raise Refuse("TICKET_PROOF_INVALID", "final owner policy != expected_owner_policy")
        if st["writer_verified"] and not st["tip_value_validated"]: raise Refuse("TICKET_PROOF_INVALID", "terminal tip value invalid")
        if inp.get("require_writer", False) and not st["writer_verified"]: raise Refuse("NAME_WRITER_UNVERIFIED", "require_writer")
        if inp.get("require_custody_chain", False) and st["custody_broken"]: raise Refuse("NAME_WRITER_UNVERIFIED", "require_custody_chain")
        res["next_cursor"] = None
        res["final_owner_policy"] = final
    else:
        if "next_cursor" not in page: raise Refuse("TICKET_PROOF_INVALID", "has_more without next_cursor")
        pnc = page["next_cursor"]
        cmp_nc = dict(nc)
        mism = [k for k in cmp_nc if k != "owner_policy" and pnc.get(k) != cmp_nc[k]]
        if not compile_eq(pnc["owner_policy"], cmp_nc["owner_policy"]): mism.append("owner_policy")
        if mism:
            res["cursor_mismatch"] = mism
            raise Refuse("TICKET_PROOF_INVALID", "next_cursor mismatch: %s" % mism)
        res["next_cursor"] = pnc
        res["final_owner_policy"] = None
    return ("ADMIT", None)
