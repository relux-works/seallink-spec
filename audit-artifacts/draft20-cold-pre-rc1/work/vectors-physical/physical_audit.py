#!/usr/bin/env python3
"""physical_audit.py - independent physical-consistency audit of every ChainView embedded in vectors/*.json

Slice `vectors-physical`, cold pre-rc1 review of SealLink v1.0.0-draft.20.

This checker was written from `conformance/schemas/chainview.schema.json`, `spec/SPEC-02 §2.2/§4/§6` and
Bitcoin/Namecoin consensus facts ONLY - *before* reading the repository's own gate in `tools/speclint.py`.
It never imports anything from `tools/` and never writes inside the repository (output goes to --out).

Invariants (written down before looking at the repository gate)
----------------------------------------------------------------
ABI
  ABI-SCHEMA            ChainView validates against the closed chainview schema (Draft 2020-12, $ref -> schemas/).
  ABI-DUPKEY            no duplicate JSON member names inside a vector file (txid / block-hash uniqueness at byte level).
Blocks / tip
  BLK-HEIGHT-DUP        `blocks` (hash -> height) is injective: one active block per height.
  BLK-ABOVE-TIP         no block height above tip_height.
  BLK-TIP-MISMATCH      blocks[tip_hash] == tip_height and no other hash sits at tip_height.
  BLK-GENESIS           genesis hash <-> height 0.
  BLK-HEADER-BELOW-TIP  best_header_height >= tip_height (a node's best header is never behind its own active tip).
  BLK-HASH-CONFLICT     every (block_hash, height) fact in the snapshot (blocks, txs, name updates, tip) is one bijection.
Median-time-past (BIP-113 MTP(11); block_time / block_times / tip_median_time_past are all MTP per SPEC-02:68)
  MTP-CONFLICT          one MTP value per height.
  MTP-DECREASING        MTP(h1) <= MTP(h2) for h1 < h2.
  MTP-ABOVE-TIP         MTP(h) <= tip_median_time_past for h <= tip_height.
  MTP-TIP-GT-HEADER     tip_median_time_past <= tip_header_time  (consensus: time(h) > MTP(h-1) implies MTP(h) <= time(h)).
  MTP-GT-TIP-HEADER     MTP(h) <= tip_header_time for every h <= tip_height (MTP(h) <= MTP(tip) <= time(tip)).
  MTP-EQ-TIP-HEADER     ... and strictly below it for h < tip_height (time(tip) > MTP(tip-1) >= MTP(h)); equality is a
                        strictness-only (second-order) violation.
  MTP-STALL             MTP(h2) - MTP(h1) >= floor((h2-h1)/6)  (6 consecutive blocks each have time > MTP(h1), so the
                        11-window median strictly advances at least once every 6 blocks).  Second-order mineability.
Clock
  CLK-WATERMARK         now >= clock_watermark.
  CLK-FIRSTSIGHT        tip_first_sight <= now.
  CLK-FUTURE            tip_header_time - now <= S (600 s verifier bound; 7200 s consensus bound).
Observation
  OBS-BRACKET           observation_bracket.consistent and start == end == (tip_hash, tip_height).
  OBS-REBRACKET         rebracket_tip == (tip_hash, tip_height) when present.
  OBS-PEER              >= 1 healthy peer; every healthy peer reports hash_at_tip == tip_hash and height <= tip_height.
  OBS-PEER-BEHIND       healthy peer with height < tip_height cannot hold a block at tip_height.
  OBS-HEALTH            node_reachable, !in_ibd, txindex, best_header_height - tip_height <= LAG (1).
Transactions / spends
  TX-ABOVE-TIP          confirmed_height <= tip_height.
  TX-BLOCK-UNBOUND      confirmed tx carries block_hash and blocks[block_hash] == confirmed_height.
  TX-STATE              a tx is not both confirmed and flagged mempool; unconfirmed tx has no block_hash / block_time.
  TX-ABSENT-PRESENT     txid is not simultaneously in txs and in absent_txids.
  SPEND-NO-INPUT        output.spent_by_txid = S  =>  S lists that outpoint among its inputs.
  SPEND-DANGLING        output.spent_by_txid = S but S is not materialised in txs (informational).
  SPEND-REVERSE-MISSING tx S consumes (P, v), P.outputs[v] is materialised, but carries no spent_by_txid
                        (outpoint simultaneously listed unspent and spent).
  SPEND-REVERSE-OTHER   P.outputs[v].spent_by_txid names a different tx than the one consuming it.
  SPEND-DOUBLE          one outpoint is consumed by two different transactions (confirmed/confirmed, confirmed/mempool, ...).
  SPEND-DUP-INPUT       a tx lists the same outpoint twice.
  SPEND-BEFORE-OUTPUT   h_spender >= h_output.
  SPEND-CONF-OF-UNCONF  a confirmed tx never spends an output of an unconfirmed (mempool) tx.
  SPEND-OF-ABSENT       no tx spends an output of a txid listed in absent_txids.
  SPEND-OPRETURN        an OP_RETURN (0x6a...) output is never spent.
  SPEND-UTXO-FLAG       absent_from_utxo == false contradicts a confirmed spender.
  SPEND-PREVOUT-SPK     input.prevout_script_pubkey_hex equals the materialised funding output script.
  SPEND-MISSING-VOUT    input references an output index the materialised funding tx does not list (informational).
  SPEND-CYCLE           the spend graph is acyclic.
  COINBASE-MATURITY     no non-coinbase tx can confirm below height 101 and nothing can spend a height-0 (genesis) output.
  TX-EMPTY-INPUTS       a transaction never has an explicitly empty input list (bad-txns-vin-empty).
  WIT-PROGRAM-MISMATCH  a native SegWit v0 spend commits to its prevout: P2WPKH HASH160(witness[-1]) / P2WSH SHA256(witness[-1])
                        equals the witness program of the spent output (OP_NAME_* prefix stripped).
  WIT-SCRIPTSIG         a native SegWit v0 spend carries an empty scriptSig.
  BIP68-IMMATURE        an input with a relative block lock (sequence bit 31 clear) confirms >= delay blocks after its prevout.
  VALUE-INFLATION       listed output values never exceed the sum of the (fully known) input values.
Name histories
  NAME-ORDER            updates[] ordered by non-decreasing confirmed_height.
  NAME-FIRSTOP          updates[0] is NAME_FIRSTUPDATE, later entries NAME_UPDATE (unless history_truncated).
  NAME-REG              registration == (updates[0].txid, updates[0].vout).
  NAME-LINEAR           updates[i].prev_input == outpoint of updates[i-1] (name-coin linearity).
  NAME-EXPIRED-GAP      consecutive updates are < D blocks apart (a name cannot be updated after expiry).
  NAME-ABOVE-TIP        update confirmed_height <= tip_height.
  NAME-BLOCK-UNBOUND    update block_hash bound to its confirmed_height in `blocks`.
  NAME-TX-MISMATCH      update agrees with txs[txid] on height / block hash / MTP / output script.
  NAME-TX-INPUT         materialised update tx lists prev_input among its inputs.
  NAME-COIN-SPENT       a name output is only ever spent by the next update of the same lineage.
  NAME-COIN-UNSPENT     a superseded name output (materialised) is marked spent by the next update.
  NAME-SCRIPT           output_script_hex parses as the stated OP_NAME_* for this very name.
  NAME-MULTI            a txid does not appear in two lineages / twice in one lineage.
  NAME-EXPFLAG          expired / expires_at_height agree with last update + D and the tip.
  NAME-MEMPOOL          mempool_updates carry no confirmation fields and chain from the active name output.
  NAME-REGS             name_registrations are sequential, non-overlapping lineages.
  NAME-FIRSTUPDATE-NO-NAMENEW  a materialised NAME_FIRSTUPDATE tx spends an OP_NAME_NEW output (Namecoin CheckNameTransaction).
  NAME-TX-VERSION       a tx creating or spending a name output is a Namecoin-version (0x7100) tx.
  NAME-COIN-BURNED      a name output found in txs is only ever spent (confirmed) by a NAME_UPDATE of the same name.
  NAME-GREEDY           a name output locks >= 0.01 NMC (1,000,000 base units).

Usage:  python3 -B physical_audit.py [--repo PATH] [--out DIR] [--no-schema] [--jobs N] [--quiet]
Exit status is always 0 (this is a measuring tool); the PoCs in this directory turn its output into verdicts.
"""
import argparse
import collections
import copy
import json
import os
import re
import sys
import time

HEX64 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED = ["network", "genesis", "tip_height", "tip_hash", "tip_header_time", "tip_first_sight", "now",
            "clock_watermark", "best_header_height", "in_ibd", "txindex", "node_reachable", "observation_bracket",
            "comparison_peers", "blocks", "txs", "names"]
REQSET = set(REQUIRED)
POSITIVE = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS"}
SUITES = ["constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "refusal-coverage-matrix.json",
          "security-conformance.json", "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
          "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json", "wire-jcs-and-hashes.json"]
NAME_EXPIRY = {"main": 36000, "regtest": 30}
LAG = 1
S_FUTURE = 600
# informational rules: not physical impossibilities, reported separately
INFO_RULES = {"SPEND-DANGLING", "SPEND-MISSING-VOUT", "BLK-TIP-MISSING", "MTP-MISSING", "NAME-PREV-MISSING",
              "NAME-TX-ABSENT", "TX-NO-OUTPUTS", "NAME-TX-VOUT-UNLISTED"}
# second-order mineability facts (true consensus consequences that the prose does not state)
SECOND_ORDER = {"MTP-STALL", "MTP-EQ-TIP-HEADER", "COINBASE-MATURITY"}
# invariants that SPEC-02 §2.2 (line 68) states verbatim as adapter/verifier MUSTs
SPEC_STATED = {"ABI-SCHEMA", "BLK-HEIGHT-DUP", "BLK-ABOVE-TIP", "BLK-HASH-CONFLICT", "TX-ABOVE-TIP", "TX-BLOCK-UNBOUND",
               "MTP-CONFLICT", "MTP-DECREASING", "MTP-ABOVE-TIP", "SPEND-BEFORE-OUTPUT", "SPEND-CONF-OF-UNCONF",
               "NAME-ABOVE-TIP", "NAME-BLOCK-UNBOUND", "NAME-ORDER"}
MIN_NAME_COIN = 1000000
NAMECOIN_TX_VERSION = 0x7100
# observation-level conditions: these are what the verifier itself refuses on; in REFUSE fixtures they are the test
OBS_RULES = {"OBS-BRACKET", "OBS-REBRACKET", "OBS-PEER", "OBS-PEER-BEHIND", "OBS-HEALTH", "CLK-WATERMARK",
             "CLK-FIRSTSIGHT", "CLK-FUTURE"}


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            return None
        d = nd


# ---------------------------------------------------------------------------------------------------------------
# loading with duplicate-key detection
# ---------------------------------------------------------------------------------------------------------------
class DupTracker:
    def __init__(self):
        self.dups = []

    def hook(self, pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                self.dups.append(k)
            d[k] = v
        return d


def load_json(path, tracker=None):
    with open(path, "rb") as fh:
        raw = fh.read()
    if tracker is None:
        return json.loads(raw)
    return json.loads(raw, object_pairs_hook=tracker.hook)


# ---------------------------------------------------------------------------------------------------------------
# RFC 7396 merge patch (vectors/RUNNERS.md §6)
# ---------------------------------------------------------------------------------------------------------------
def merge_patch(target, patch):
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(target, dict):
        target = {}
    out = dict(target)
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge_patch(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


# ---------------------------------------------------------------------------------------------------------------
# structural discovery
# ---------------------------------------------------------------------------------------------------------------
def is_chainview(o, threshold=9):
    return isinstance(o, dict) and len(REQSET.intersection(o.keys())) >= threshold


def walk_find(o, path, found, partial):
    if isinstance(o, dict):
        n = len(REQSET.intersection(o.keys()))
        if n >= 9:
            found.append((path, o))
            return
        if 5 <= n < 9:
            partial.append((path, sorted(REQSET.intersection(o.keys()))))
        for k, v in o.items():
            walk_find(v, path + (k,), found, partial)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk_find(v, path + (i,), found, partial)


class CV:
    __slots__ = ("suite", "case_id", "runner", "path", "step", "verdict", "refusal", "obj", "derived", "note", "module",
                 "case_verdict", "case_refusal", "inputs")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    @property
    def klass(self):
        if self.verdict in POSITIVE:
            return "POSITIVE"
        if self.verdict == "REFUSE":
            return "REFUSE"
        if self.verdict == "UNCERTAIN":
            return "UNCERTAIN"
        return "OTHER"

    @property
    def ref(self):
        s = "%s::%s" % (self.suite.replace(".json", ""), self.case_id)
        if self.step is not None:
            s += "#%s" % (self.step,)
        return s


def collect_runner_suite(suite, doc):
    out, partial_all, odd_paths = [], [], []
    for idx, case in enumerate(doc.get("cases", [])):
        cid = case.get("id") or case.get("code") or ("#%d" % idx)
        found, partial = [], []
        walk_find(case, (), found, partial)
        partial_all.extend((cid, p, k) for p, k in partial)
        cverd = case.get("expected_verdict") or ("REFUSE" if case.get("expected_refusal") else None)
        cref = case.get("expected_refusal")
        for path, obj in found:
            verdict, refusal, step = cverd, cref, None
            if len(path) == 4 and path[0] == "inputs" and path[1] in ("steps", "pre_restart_steps", "post_restart_steps") \
                    and path[3] == "chain":
                st = case["inputs"][path[1]][path[2]]
                verdict, refusal = st.get("want_verdict"), st.get("want_refusal")
                step = "%s[%d]%s" % (path[1], path[2], (":" + str(st.get("label"))) if st.get("label") else "")
            elif path != ("inputs", "chain"):
                odd_paths.append((cid, path))
            out.append(CV(suite=suite, case_id=cid, runner=case.get("runner"), path=path, step=step, verdict=verdict,
                          refusal=refusal, obj=obj, derived=False, note=case.get("note") or case.get("rule"),
                          module=case.get("module"), case_verdict=cverd, case_refusal=cref, inputs=case.get("inputs")))
    return out, partial_all, odd_paths


def collect_trace(suite, doc):
    """Sequential traces: materialise the ChainView every step is evaluated against (initial state + cumulative
    RFC 7396 chain_patch objects, RUNNERS.md §6)."""
    out = []
    tid = suite.split("-")[0] + "-" + suite.split("-")[1]

    def add(cid, step, verdict, refusal, obj, derived, path):
        out.append(CV(suite=suite, case_id=cid, runner="trace", path=path, step=step, verdict=verdict, refusal=refusal,
                      obj=obj, derived=derived, note=None, module=None, case_verdict=verdict, case_refusal=refusal))

    if suite.startswith("trace-01") or suite.startswith("trace-04"):
        state = doc["initial_chain_state"]
        for i, st in enumerate(doc.get("steps", [])):
            derived = False
            if isinstance(st.get("chain_patch"), dict):
                state = merge_patch(state, st["chain_patch"])
                derived = True
            verdict = st.get("expected_verdict")
            refusal = st.get("expected_refusal") or st.get("expected_seal_refusal")
            if verdict is None and refusal:
                verdict = "REFUSE"
            add(tid, "step-%d:%s" % (i + 1, st.get("name")), verdict, refusal, state, derived or i > 0,
                ("steps", i))
    elif suite.startswith("trace-02"):
        add(tid, "chain_state", "ADMIT", None, doc["chain_state"], False, ("chain_state",))
        for k, v in (doc.get("name_recovery_positive_traces") or {}).items():
            if isinstance(v, dict) and is_chainview(v.get("chain_state")):
                add(tid, "name_recovery:" + k, "ADMIT", None, v["chain_state"], False,
                    ("name_recovery_positive_traces", k, "chain_state"))
    elif suite.startswith("trace-03"):
        state = doc["initial_chain_state"]
        c1 = doc.get("child_1_trace", {})
        sa = c1.get("step_a_mempool_unconfirmed", {})
        add(tid, "initial(step_a)", sa.get("expected_verdict"), sa.get("expected_refusal"), state, False,
            ("initial_chain_state",))
        if isinstance(doc.get("confirm_use_tx_patch"), dict):
            state = merge_patch(state, doc["confirm_use_tx_patch"])
            sc = c1.get("step_c_confirmed_execute", {})
            add(tid, "after confirm_use_tx_patch(step_c)", sc.get("expected_verdict"), sc.get("expected_refusal"), state,
                True, ("confirm_use_tx_patch",))
        sf = c1.get("step_f_new_nonce_replay", {})
        if isinstance(sf.get("chain_patch"), dict):
            state = merge_patch(state, sf["chain_patch"])
            add(tid, "after step_f chain_patch", sf.get("expected_verdict"), sf.get("expected_refusal"), state, True,
                ("child_1_trace", "step_f_new_nonce_replay", "chain_patch"))
    return out


def collect_negative_abi(suite, doc):
    out = []
    for i, fx in enumerate(doc.get("negative_chainview_schema_fixtures", []) or []):
        obj = fx.get("object")
        out.append(CV(suite=suite, case_id="negative_chainview_schema_fixtures#%s" % (fx.get("id") or i), runner="abi_negative",
                      path=("negative_chainview_schema_fixtures", i, "object"), step=None, verdict="REFUSE",
                      refusal=fx.get("expected_refusal") or fx.get("expected"), obj=obj, derived=False,
                      note=fx.get("note") or fx.get("description"), module=None, case_verdict="REFUSE",
                      case_refusal=fx.get("expected_refusal")))
    return out


# ---------------------------------------------------------------------------------------------------------------
# schema validation
# ---------------------------------------------------------------------------------------------------------------
_VALIDATOR = None


def build_validator(repo):
    import jsonschema
    from referencing import Registry, Resource
    resources = []
    for d in ("schemas", os.path.join("conformance", "schemas")):
        for fn in sorted(os.listdir(os.path.join(repo, d))):
            if fn.endswith(".json"):
                s = json.load(open(os.path.join(repo, d, fn)))
                if "$id" in s:
                    resources.append((s["$id"], Resource.from_contents(s)))
    registry = Registry().with_resources(resources)
    schema = json.load(open(os.path.join(repo, "conformance", "schemas", "chainview.schema.json")))
    return jsonschema.Draft202012Validator(schema, registry=registry)


def _schema_worker(args):
    global _VALIDATOR
    repo, items = args
    if _VALIDATOR is None:
        _VALIDATOR = build_validator(repo)
    res = []
    for idx, obj in items:
        errs = []
        for e in _VALIDATOR.iter_errors(obj):
            errs.append("%s: %s" % ("/".join(str(p) for p in e.absolute_path)[:120], e.message[:160]))
            if len(errs) >= 3:
                break
        res.append((idx, errs))
    return res


# ---------------------------------------------------------------------------------------------------------------
# small script helpers
# ---------------------------------------------------------------------------------------------------------------
def read_push(b, i):
    """Return (data, next_index) for one script push at b[i], or (None, i) if not a push."""
    if i >= len(b):
        return None, i
    op = b[i]
    if op == 0x00:
        return b"", i + 1
    if 1 <= op <= 0x4b:
        if i + 1 + op > len(b):
            return None, i
        return b[i + 1:i + 1 + op], i + 1 + op
    if op == 0x4c:
        if i + 2 > len(b):
            return None, i
        n = b[i + 1]
        if i + 2 + n > len(b):
            return None, i
        return b[i + 2:i + 2 + n], i + 2 + n
    if op == 0x4d:
        if i + 3 > len(b):
            return None, i
        n = b[i + 1] | (b[i + 2] << 8)
        if i + 3 + n > len(b):
            return None, i
        return b[i + 3:i + 3 + n], i + 3 + n
    return None, i


def parse_name_script(hexs):
    """Return (op, name_bytes, trailing_spk_hex) or None."""
    try:
        b = bytes.fromhex(hexs)
    except Exception:
        return None
    if not b:
        return None
    if b[0] == 0x52:  # NAME_FIRSTUPDATE <name> <rand> <value> 2DROP 2DROP
        name, i = read_push(b, 1)
        if name is None:
            return None
        rand, i = read_push(b, i)
        if rand is None:
            return None
        val, i = read_push(b, i)
        if val is None:
            return None
        if b[i:i + 2] != b"\x6d\x6d":
            return None
        return "NAME_FIRSTUPDATE", name, b[i + 2:].hex()
    if b[0] == 0x53:  # NAME_UPDATE <name> <value> 2DROP DROP
        name, i = read_push(b, 1)
        if name is None:
            return None
        val, i = read_push(b, i)
        if val is None:
            return None
        if b[i:i + 2] != b"\x6d\x75":
            return None
        return "NAME_UPDATE", name, b[i + 2:].hex()
    return None


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse_name_new(hexs):
    """OP_NAME_NEW <20B> OP_2DROP <spk> -> trailing spk hex, else None."""
    try:
        b = bytes.fromhex(hexs)
    except Exception:
        return None
    if len(b) >= 23 and b[0] == 0x51 and b[1] == 0x14 and b[22] == 0x6d:
        return b[23:].hex()
    return None


def trailing_spk(hexs):
    """Strip a consensus OP_NAME_* prefix; return (kind, trailing_spk_hex)."""
    if not isinstance(hexs, str):
        return None, None
    t = parse_name_new(hexs)
    if t is not None and (t.startswith("0014") or t.startswith("0020")):
        return "NAME_NEW", t
    ps = parse_name_script(hexs)
    if ps is not None:
        return ps[0], ps[2]
    return "plain", hexs


def hash160(b):
    import hashlib
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def sha256(b):
    import hashlib
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------------------------------------------------------
# the physical audit of one ChainView
# ---------------------------------------------------------------------------------------------------------------
def audit_chainview(cv):
    """Return list of (rule, detail). Robust against malformed (negative) inputs."""
    V = []

    def add(rule, detail):
        V.append((rule, detail))

    if not isinstance(cv, dict):
        add("ABI-NOT-OBJECT", "ChainView is %s" % type(cv).__name__)
        return V
    tip_h = cv.get("tip_height") if is_int(cv.get("tip_height")) else None
    tip_hash = cv.get("tip_hash") if isinstance(cv.get("tip_hash"), str) else None
    genesis = cv.get("genesis") if isinstance(cv.get("genesis"), str) else None
    network = cv.get("network")
    blocks = cv.get("blocks") if isinstance(cv.get("blocks"), dict) else {}
    txs = cv.get("txs") if isinstance(cv.get("txs"), dict) else {}
    names = cv.get("names") if isinstance(cv.get("names"), dict) else {}
    absent = set(x for x in (cv.get("absent_txids") or []) if isinstance(x, str)) if isinstance(cv.get("absent_txids"), list) else set()
    tip_mtp = cv.get("tip_median_time_past") if is_int(cv.get("tip_median_time_past")) else None
    tip_time = cv.get("tip_header_time") if is_int(cv.get("tip_header_time")) else None
    now = cv.get("now") if is_int(cv.get("now")) else None

    # ---- blocks / tip -----------------------------------------------------------------------------------------
    by_height = collections.defaultdict(set)
    for bh, h in blocks.items():
        if is_int(h):
            by_height[h].add(bh)
    for h, hs in sorted(by_height.items()):
        if len(hs) > 1:
            add("BLK-HEIGHT-DUP", "height %d has %d hashes %s" % (h, len(hs), sorted(x[:10] for x in hs)))
    if tip_h is not None:
        for bh, h in blocks.items():
            if is_int(h) and h > tip_h:
                add("BLK-ABOVE-TIP", "blocks[%s]=%d > tip_height=%d" % (bh[:10], h, tip_h))
        if tip_hash is not None:
            if tip_hash in blocks:
                if blocks[tip_hash] != tip_h:
                    add("BLK-TIP-MISMATCH", "blocks[tip_hash]=%r != tip_height=%d" % (blocks[tip_hash], tip_h))
            else:
                add("BLK-TIP-MISSING", "tip_hash not listed in blocks")
            for bh in by_height.get(tip_h, ()):
                if bh != tip_hash:
                    add("BLK-TIP-MISMATCH", "blocks lists %s at tip_height=%d but tip_hash=%s" % (bh[:10], tip_h, tip_hash[:10]))
    if genesis is not None:
        if genesis in blocks and blocks[genesis] != 0:
            add("BLK-GENESIS", "blocks[genesis]=%r != 0" % (blocks[genesis],))
        for bh in by_height.get(0, ()):
            if bh != genesis:
                add("BLK-GENESIS", "blocks lists %s at height 0 but genesis=%s" % (bh[:10], genesis[:10]))
        if tip_h == 0 and tip_hash is not None and tip_hash != genesis:
            add("BLK-GENESIS", "tip_height=0 but tip_hash != genesis")
        if tip_hash == genesis and tip_h not in (0, None):
            add("BLK-GENESIS", "tip_hash == genesis but tip_height=%d" % tip_h)
    bhh = cv.get("best_header_height")
    if is_int(bhh) and tip_h is not None and bhh < tip_h:
        add("BLK-HEADER-BELOW-TIP", "best_header_height=%d < tip_height=%d" % (bhh, tip_h))

    # union of all (hash, height) facts
    hash_heights = collections.defaultdict(set)   # hash -> heights
    height_hashes = collections.defaultdict(set)  # height -> hashes
    def fact(bh, h, src):
        if isinstance(bh, str) and is_int(h):
            hash_heights[bh].add(h)
            height_hashes[h].add(bh)
    for bh, h in blocks.items():
        fact(bh, h, "blocks")
    fact(tip_hash, tip_h, "tip")

    # ---- MTP facts ----------------------------------------------------------------------------------------------
    mtp = collections.defaultdict(set)  # height -> set of MTP values

    def mtp_fact(h, t):
        if is_int(h) and is_int(t):
            mtp[h].add(t)
    if tip_h is not None and tip_mtp is not None:
        mtp_fact(tip_h, tip_mtp)
    bt = cv.get("block_times")
    if isinstance(bt, dict):
        for k, t in bt.items():
            if isinstance(k, str) and k.isdigit():
                mtp_fact(int(k), t)
            elif isinstance(k, str) and HEX64.match(k) and is_int(blocks.get(k)):
                mtp_fact(blocks[k], t)

    # ---- transactions -------------------------------------------------------------------------------------------
    conf_h = {}       # txid -> confirmed height
    unconf = set()
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            add("ABI-TX-NOT-OBJECT", "tx %s" % txid[:12])
            continue
        h = tx.get("confirmed_height")
        flagged_mempool = (tx.get("in_mempool") is True) or (tx.get("mempool") is True)
        if is_int(h):
            conf_h[txid] = h
            if flagged_mempool:
                add("TX-STATE", "tx %s has confirmed_height=%d and a mempool flag" % (txid[:12], h))
            if tip_h is not None and h > tip_h:
                add("TX-ABOVE-TIP", "tx %s confirmed_height=%d > tip_height=%d" % (txid[:12], h, tip_h))
            bh = tx.get("block_hash")
            if not isinstance(bh, str):
                add("TX-BLOCK-UNBOUND", "tx %s confirmed at %d without block_hash" % (txid[:12], h))
            else:
                if bh not in blocks:
                    add("TX-BLOCK-UNBOUND", "tx %s block_hash %s (h=%d) not in blocks" % (txid[:12], bh[:10], h))
                elif blocks[bh] != h:
                    add("TX-BLOCK-UNBOUND", "tx %s blocks[%s]=%r != confirmed_height=%d" % (txid[:12], bh[:10], blocks[bh], h))
                fact(bh, h, "tx")
            if "block_time" in tx:
                mtp_fact(h, tx.get("block_time"))
            else:
                add("MTP-MISSING", "confirmed tx %s has no block_time" % txid[:12])
        else:
            unconf.add(txid)
            if "block_hash" in tx or "block_time" in tx:
                add("TX-STATE", "unconfirmed tx %s carries %s" % (txid[:12], [k for k in ("block_hash", "block_time") if k in tx]))
        if txid in absent:
            add("TX-ABSENT-PRESENT", "txid %s is in txs and in absent_txids" % txid[:12])

    # spends
    consumers = collections.defaultdict(list)  # (ptxid, vout) -> [spender txid,...]
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        ins = tx.get("inputs")
        if not isinstance(ins, list):
            continue
        if not ins:
            add("TX-EMPTY-INPUTS", "tx %s carries an explicitly empty inputs[] list" % txid[:12])
        seen = set()
        in_value, in_value_known = 0, bool(ins)
        tver = tx.get("version") if is_int(tx.get("version")) else None
        for i, inp in enumerate(ins):
            if not isinstance(inp, dict):
                in_value_known = False
                continue
            p, v = inp.get("prev_txid"), inp.get("prev_vout")
            if not isinstance(p, str) or not is_int(v):
                in_value_known = False
                continue
            # resolve the spent output script / value / height
            pspk_decl = inp.get("prevout_script_pubkey_hex") if isinstance(inp.get("prevout_script_pubkey_hex"), str) else None
            ptx0 = txs.get(p)
            po0 = None
            if isinstance(ptx0, dict) and isinstance(ptx0.get("outputs"), dict) and isinstance(ptx0["outputs"].get(str(v)), dict):
                po0 = ptx0["outputs"][str(v)]
            spk_res = po0.get("script_pubkey_hex") if (po0 is not None and isinstance(po0.get("script_pubkey_hex"), str)) else pspk_decl
            if po0 is not None and is_int(po0.get("value_sat")):
                in_value += po0["value_sat"]
            else:
                in_value_known = False
            if isinstance(spk_res, str) and is_int(tx.get("confirmed_height")):
                kind, tspk = trailing_spk(spk_res)
                wit = inp.get("witness") if isinstance(inp.get("witness"), list) else None
                try:
                    if tspk is not None and len(tspk) == 44 and tspk.startswith("0014"):
                        if inp.get("script_sig_hex"):
                            add("WIT-SCRIPTSIG", "tx %s in[%d] spends native P2WPKH with non-empty scriptSig" % (txid[:12], i))
                        if wit is None or len(wit) != 2 or not all(isinstance(x, str) for x in wit):
                            add("WIT-PROGRAM-MISMATCH", "tx %s in[%d] P2WPKH spend with %s witness items" % (txid[:12], i, len(wit) if wit is not None else "no"))
                        elif hash160(bytes.fromhex(wit[1])).hex() != tspk[4:]:
                            add("WIT-PROGRAM-MISMATCH", "tx %s in[%d] HASH160(witness pk) != P2WPKH program of %s:%d" % (txid[:12], i, p[:12], v))
                    elif tspk is not None and len(tspk) == 68 and tspk.startswith("0020"):
                        if inp.get("script_sig_hex"):
                            add("WIT-SCRIPTSIG", "tx %s in[%d] spends native P2WSH with non-empty scriptSig" % (txid[:12], i))
                        if wit is None or len(wit) < 1 or not all(isinstance(x, str) for x in wit):
                            add("WIT-PROGRAM-MISMATCH", "tx %s in[%d] P2WSH spend without witness" % (txid[:12], i))
                        elif sha256(bytes.fromhex(wit[-1])).hex() != tspk[4:]:
                            add("WIT-PROGRAM-MISMATCH", "tx %s in[%d] SHA256(witnessScript) != P2WSH program of %s:%d" % (txid[:12], i, p[:12], v))
                except ValueError:
                    add("WIT-PROGRAM-MISMATCH", "tx %s in[%d] witness is not hex" % (txid[:12], i))
                if kind in ("NAME_FIRSTUPDATE", "NAME_UPDATE", "NAME_NEW") and tver is not None and tver != NAMECOIN_TX_VERSION:
                    add("NAME-TX-VERSION", "tx %s (version %d) spends a %s output %s:%d - only Namecoin-version (0x7100) txs may" % (txid[:12], tver, kind, p[:12], v))
            seq = inp.get("sequence")
            if is_int(seq) and seq < 0x80000000 and not (seq & (1 << 22)) and (tver is None or tver >= 2):
                d_blocks = seq & 0xffff
                sh_, ph_ = tx.get("confirmed_height"), (ptx0.get("confirmed_height") if isinstance(ptx0, dict) else None)
                if is_int(sh_) and is_int(ph_) and sh_ - ph_ < d_blocks:
                    add("BIP68-IMMATURE", "tx %s (h=%d) in[%d] sequence=%d needs %d blocks but prevout %s:%d confirmed at %d (%d blocks)" % (
                        txid[:12], sh_, i, seq, d_blocks, p[:12], v, ph_, sh_ - ph_))
            if (p, v) in seen:
                add("SPEND-DUP-INPUT", "tx %s lists outpoint %s:%d twice" % (txid[:12], p[:12], v))
            seen.add((p, v))
            consumers[(p, v)].append(txid)
            if p == txid:
                add("SPEND-CYCLE", "tx %s spends its own output %d" % (txid[:12], v))
            if p in absent:
                add("SPEND-OF-ABSENT", "tx %s spends %s:%d but that txid is in absent_txids" % (txid[:12], p[:12], v))
            ptx = txs.get(p)
            if isinstance(ptx, dict):
                sh, ph = conf_h.get(txid), conf_h.get(p)
                if sh is not None:
                    if ph is None:
                        add("SPEND-CONF-OF-UNCONF", "confirmed tx %s (h=%d) spends %s:%d of unconfirmed tx" % (txid[:12], sh, p[:12], v))
                    elif ph > sh:
                        add("SPEND-BEFORE-OUTPUT", "tx %s confirmed at %d spends %s:%d confirmed at %d" % (txid[:12], sh, p[:12], v, ph))
                    if ph == 0:
                        add("COINBASE-MATURITY", "tx %s (h=%d) spends %s:%d confirmed at height 0 (genesis coinbase is unspendable)" % (txid[:12], sh, p[:12], v))
                pouts = ptx.get("outputs")
                if isinstance(pouts, dict):
                    po = pouts.get(str(v))
                    if not isinstance(po, dict):
                        add("SPEND-MISSING-VOUT", "tx %s spends %s:%d which the funding tx does not list" % (txid[:12], p[:12], v))
                    else:
                        spk = po.get("script_pubkey_hex")
                        if isinstance(spk, str) and spk.startswith("6a"):
                            add("SPEND-OPRETURN", "tx %s spends OP_RETURN output %s:%d" % (txid[:12], p[:12], v))
                        pspk = inp.get("prevout_script_pubkey_hex")
                        if isinstance(pspk, str) and isinstance(spk, str) and pspk != spk:
                            add("SPEND-PREVOUT-SPK", "tx %s in[%d] prevout_script_pubkey_hex != %s:%d script" % (txid[:12], i, p[:12], v))
                        sb = po.get("spent_by_txid")
                        if sb is None:
                            add("SPEND-REVERSE-MISSING", "%s tx %s consumes %s:%d but that output has no spent_by_txid" % (
                                "confirmed" if sh is not None else "unconfirmed", txid[:12], p[:12], v))
                        elif sb != txid:
                            add("SPEND-REVERSE-OTHER", "tx %s consumes %s:%d but output says spent_by_txid=%s" % (txid[:12], p[:12], v, str(sb)[:12]))
        outs_v = tx.get("outputs")
        if in_value_known and isinstance(outs_v, dict):
            out_value = sum(o["value_sat"] for o in outs_v.values() if isinstance(o, dict) and is_int(o.get("value_sat")))
            if out_value > in_value:
                add("VALUE-INFLATION", "tx %s outputs %d sat > inputs %d sat" % (txid[:12], out_value, in_value))
        if is_int(tx.get("confirmed_height")) and tx["confirmed_height"] <= 100 and len(ins) >= 1:
            add("COINBASE-MATURITY", "non-coinbase tx %s confirmed at height %d <= 100 (no spendable coin can exist before height 101)" % (txid[:12], tx["confirmed_height"]))
    for (p, v), sp in consumers.items():
        d = sorted(set(sp))
        if len(d) > 1:
            kinds = sorted("confirmed" if s in conf_h else "unconfirmed" for s in d)
            add("SPEND-DOUBLE", "outpoint %s:%d consumed by %d txs (%s): %s" % (p[:12], v, len(d), "/".join(kinds), [s[:12] for s in d]))
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs")
        if not isinstance(outs, dict):
            if is_int(tx.get("confirmed_height")):
                add("TX-NO-OUTPUTS", "tx %s has no outputs map" % txid[:12])
            continue
        for vk, o in outs.items():
            if not isinstance(o, dict):
                continue
            sb = o.get("spent_by_txid")
            if sb is None:
                continue
            spk = o.get("script_pubkey_hex")
            if isinstance(spk, str) and spk.startswith("6a"):
                add("SPEND-OPRETURN", "OP_RETURN output %s:%s carries spent_by_txid" % (txid[:12], vk))
            if sb == txid:
                add("SPEND-CYCLE", "output %s:%s spent_by its own tx" % (txid[:12], vk))
                continue
            stx = txs.get(sb)
            if not isinstance(stx, dict):
                add("SPEND-DANGLING", "output %s:%s spent_by_txid=%s not materialised in txs" % (txid[:12], vk, str(sb)[:12]))
                if isinstance(sb, str) and sb in absent:
                    add("SPEND-OF-ABSENT", "output %s:%s spent_by_txid=%s which is in absent_txids" % (txid[:12], vk, sb[:12]))
                continue
            sins = stx.get("inputs")
            if isinstance(sins, list):
                ok = any(isinstance(i, dict) and i.get("prev_txid") == txid and str(i.get("prev_vout")) == str(vk) for i in sins)
                if not ok:
                    add("SPEND-NO-INPUT", "output %s:%s spent_by_txid=%s but that tx has no such input" % (txid[:12], vk, sb[:12]))
            sh, oh = conf_h.get(sb), conf_h.get(txid)
            if sh is not None and oh is not None and sh < oh:
                add("SPEND-BEFORE-OUTPUT", "output %s:%s (h=%d) spent_by %s confirmed at %d" % (txid[:12], vk, oh, sb[:12], sh))
            if sh is not None and oh is None:
                add("SPEND-CONF-OF-UNCONF", "output %s:%s of unconfirmed tx spent_by confirmed %s (h=%d)" % (txid[:12], vk, sb[:12], sh))
            if sh is not None and o.get("absent_from_utxo") is False:
                add("SPEND-UTXO-FLAG", "output %s:%s has absent_from_utxo=false but a confirmed spender" % (txid[:12], vk))
    # name outputs found in txs
    name_out_index = {}  # (txid, vout_str) -> (op, name_bytes)
    for txid, tx in txs.items():
        if not isinstance(tx, dict) or not isinstance(tx.get("outputs"), dict):
            continue
        for vk, o in tx["outputs"].items():
            if not isinstance(o, dict) or not isinstance(o.get("script_pubkey_hex"), str):
                continue
            ps = parse_name_script(o["script_pubkey_hex"])
            if ps is None:
                continue
            name_out_index[(txid, str(vk))] = (ps[0], ps[1])
            if is_int(tx.get("version")) and tx["version"] != NAMECOIN_TX_VERSION:
                add("NAME-TX-VERSION", "tx %s (version %d) creates a %s output - consensus requires version 0x7100" % (txid[:12], tx["version"], ps[0]))
            if is_int(o.get("value_sat")) and o["value_sat"] < MIN_NAME_COIN and is_int(tx.get("confirmed_height")):
                add("NAME-GREEDY", "name output %s:%s locks %d < %d base units" % (txid[:12], vk, o["value_sat"], MIN_NAME_COIN))
    # cycles in the spend graph (edges child -> parent)
    graph = {t: set(i.get("prev_txid") for i in (tx.get("inputs") or []) if isinstance(i, dict) and i.get("prev_txid") in txs)
             for t, tx in txs.items() if isinstance(tx, dict) and isinstance(tx.get("inputs"), list)}
    color = {}
    for root in graph:
        if color.get(root):
            continue
        stack = [(root, iter(graph.get(root, ())))]
        color[root] = 1
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                color[node] = 2
                stack.pop()
                continue
            c = color.get(nxt)
            if c == 1:
                add("SPEND-CYCLE", "cyclic spend dependency through %s -> %s" % (node[:12], nxt[:12]))
            elif c is None:
                color[nxt] = 1
                stack.append((nxt, iter(graph.get(nxt, ()))))

    # ---- names ----------------------------------------------------------------------------------------------------
    D = NAME_EXPIRY.get(network)
    name_tx_owner = {}

    def audit_lineage(name, lin, label, is_current):
        if not isinstance(lin, dict):
            return
        ups = lin.get("updates")
        if not isinstance(ups, list):
            return
        trunc = lin.get("history_truncated") is True
        prev = None
        for i, u in enumerate(ups):
            if not isinstance(u, dict):
                continue
            utx, uv, uh, ubh, uop = u.get("txid"), u.get("vout"), u.get("confirmed_height"), u.get("block_hash"), u.get("op")
            key = (label, name)
            if isinstance(utx, str):
                if utx in name_tx_owner and name_tx_owner[utx] != (key, i):
                    add("NAME-MULTI", "name tx %s appears in %s[%d] and %s" % (utx[:12], label + ":" + name, i, name_tx_owner[utx]))
                name_tx_owner.setdefault(utx, (key, i))
            if is_int(uh):
                if tip_h is not None and uh > tip_h:
                    add("NAME-ABOVE-TIP", "%s update[%d] confirmed_height=%d > tip_height=%d" % (name, i, uh, tip_h))
                if isinstance(ubh, str):
                    if ubh not in blocks:
                        add("NAME-BLOCK-UNBOUND", "%s update[%d] block_hash %s (h=%d) not in blocks" % (name, i, ubh[:10], uh))
                    elif blocks[ubh] != uh:
                        add("NAME-BLOCK-UNBOUND", "%s update[%d] blocks[%s]=%r != confirmed_height=%d" % (name, i, ubh[:10], blocks[ubh], uh))
                    fact(ubh, uh, "name")
                if "block_time" in u:
                    mtp_fact(uh, u.get("block_time"))
            if i == 0 and not trunc:
                if uop != "NAME_FIRSTUPDATE":
                    add("NAME-FIRSTOP", "%s updates[0].op=%r (history not truncated)" % (name, uop))
                reg = lin.get("registration")
                if isinstance(reg, dict) and (reg.get("txid"), reg.get("vout")) != (utx, uv):
                    add("NAME-REG", "%s registration %s:%s != updates[0] %s:%s" % (name, str(reg.get("txid"))[:12], reg.get("vout"), str(utx)[:12], uv))
            if i > 0 and uop == "NAME_FIRSTUPDATE":
                add("NAME-FIRSTOP", "%s updates[%d] is a second NAME_FIRSTUPDATE inside one lineage" % (name, i))
            ps = parse_name_script(u.get("output_script_hex")) if isinstance(u.get("output_script_hex"), str) else None
            if ps is None:
                add("NAME-SCRIPT", "%s update[%d] output_script_hex is not a parseable OP_NAME_FIRSTUPDATE/UPDATE script" % (name, i))
            else:
                if ps[0] != uop:
                    add("NAME-SCRIPT", "%s update[%d] op=%r but script is %s" % (name, i, uop, ps[0]))
                try:
                    nm = ps[1].decode("utf-8")
                except Exception:
                    nm = None
                if nm != name:
                    add("NAME-SCRIPT", "%s update[%d] script names %r" % (name, i, nm if nm is not None else ps[1].hex()))
            pi = u.get("prev_input")
            if prev is not None:
                ph_ = prev.get("confirmed_height")
                if is_int(uh) and is_int(ph_):
                    if uh < ph_:
                        add("NAME-ORDER", "%s update[%d] h=%d < update[%d] h=%d" % (name, i, uh, i - 1, ph_))
                    if D is not None and uh - ph_ >= D:
                        add("NAME-EXPIRED-GAP", "%s update[%d] h=%d is %d >= D=%d blocks after update[%d] h=%d (name had expired)" % (name, i, uh, uh - ph_, D, i - 1, ph_))
                if isinstance(pi, dict):
                    if (pi.get("txid"), pi.get("vout")) != (prev.get("txid"), prev.get("vout")):
                        add("NAME-LINEAR", "%s update[%d].prev_input %s:%s != update[%d] outpoint %s:%s" % (
                            name, i, str(pi.get("txid"))[:12], pi.get("vout"), i - 1, str(prev.get("txid"))[:12], prev.get("vout")))
                elif uop == "NAME_UPDATE":
                    add("NAME-PREV-MISSING", "%s update[%d] NAME_UPDATE without prev_input" % (name, i))
                # the superseded output must be spent by this update
                ptx = txs.get(prev.get("txid")) if isinstance(prev.get("txid"), str) else None
                if isinstance(ptx, dict) and isinstance(ptx.get("outputs"), dict):
                    po = ptx["outputs"].get(str(prev.get("vout")))
                    if isinstance(po, dict):
                        sb = po.get("spent_by_txid")
                        if sb is None:
                            if po.get("absent_from_utxo") is not True:
                                add("NAME-COIN-UNSPENT", "%s update[%d] output %s:%s is superseded by update[%d] but not marked spent" % (
                                    name, i - 1, str(prev.get("txid"))[:12], prev.get("vout"), i))
                        elif sb != utx:
                            add("NAME-COIN-SPENT", "%s update[%d] output %s:%s spent_by %s, not by the next update %s" % (
                                name, i - 1, str(prev.get("txid"))[:12], prev.get("vout"), str(sb)[:12], str(utx)[:12]))
            # agreement with materialised tx
            mtx = txs.get(utx) if isinstance(utx, str) else None
            if isinstance(mtx, dict):
                if is_int(uh) and mtx.get("confirmed_height") != uh:
                    add("NAME-TX-MISMATCH", "%s update[%d] h=%d but txs[%s].confirmed_height=%r" % (name, i, uh, utx[:12], mtx.get("confirmed_height")))
                if isinstance(ubh, str) and mtx.get("block_hash") != ubh:
                    add("NAME-TX-MISMATCH", "%s update[%d] block_hash differs from txs[%s].block_hash" % (name, i, utx[:12]))
                if "block_time" in u and "block_time" in mtx and u["block_time"] != mtx["block_time"]:
                    add("NAME-TX-MISMATCH", "%s update[%d] block_time=%r but txs[%s].block_time=%r" % (name, i, u["block_time"], utx[:12], mtx["block_time"]))
                mo = (mtx.get("outputs") or {}).get(str(uv)) if isinstance(mtx.get("outputs"), dict) else None
                if isinstance(mo, dict):
                    if isinstance(u.get("output_script_hex"), str) and mo.get("script_pubkey_hex") != u["output_script_hex"]:
                        add("NAME-TX-MISMATCH", "%s update[%d] output_script_hex != txs[%s].outputs[%s].script_pubkey_hex" % (name, i, utx[:12], uv))
                elif isinstance(mtx.get("outputs"), dict):
                    add("NAME-TX-VOUT-UNLISTED", "%s update[%d] names vout %s which txs[%s] does not list" % (name, i, uv, utx[:12]))
                if uop == "NAME_FIRSTUPDATE" and isinstance(mtx.get("inputs"), list) and mtx["inputs"] and is_int(uh):
                    has_new = False
                    for x in mtx["inputs"]:
                        if not isinstance(x, dict):
                            continue
                        xs = x.get("prevout_script_pubkey_hex")
                        xp = txs.get(x.get("prev_txid"))
                        if isinstance(xp, dict) and isinstance(xp.get("outputs"), dict) and isinstance(xp["outputs"].get(str(x.get("prev_vout"))), dict):
                            xs = xp["outputs"][str(x.get("prev_vout"))].get("script_pubkey_hex", xs)
                        if isinstance(xs, str) and parse_name_new(xs) is not None:
                            has_new = True
                            nh = xp.get("confirmed_height") if isinstance(xp, dict) else None
                            if is_int(nh) and uh - nh < 12:
                                add("NAME-FIRSTUPDATE-NO-NAMENEW", "%s NAME_FIRSTUPDATE at %d spends a NAME_NEW only %d < 12 blocks old" % (name, uh, uh - nh))
                    if not has_new:
                        add("NAME-FIRSTUPDATE-NO-NAMENEW", "%s NAME_FIRSTUPDATE tx %s (h=%d, firstupdate_self_funded=%r) lists %d input(s), none spends an OP_NAME_NEW output" % (
                            name, utx[:12], uh, u.get("firstupdate_self_funded"), len(mtx["inputs"])))
                if isinstance(pi, dict) and isinstance(mtx.get("inputs"), list):
                    if not any(isinstance(x, dict) and x.get("prev_txid") == pi.get("txid") and x.get("prev_vout") == pi.get("vout") for x in mtx["inputs"]):
                        add("NAME-TX-INPUT", "%s update[%d] prev_input %s:%s not among txs[%s].inputs" % (name, i, str(pi.get("txid"))[:12], pi.get("vout"), utx[:12]))
            prev = u
        # the active name output may only be spent by a (missing) later update: a confirmed foreign spender is impossible
        if prev is not None and is_current:
            ltx = txs.get(prev.get("txid")) if isinstance(prev.get("txid"), str) else None
            if isinstance(ltx, dict) and isinstance(ltx.get("outputs"), dict):
                lo = ltx["outputs"].get(str(prev.get("vout")))
                if isinstance(lo, dict) and isinstance(lo.get("spent_by_txid"), str):
                    sb = lo["spent_by_txid"]
                    if sb in conf_h:
                        add("NAME-COIN-SPENT", "%s active name output %s:%s is spent by confirmed tx %s which is not in the name history" % (
                            name, str(prev.get("txid"))[:12], prev.get("vout"), sb[:12]))
            lh = prev.get("confirmed_height")
            if D is not None and is_int(lh) and tip_h is not None:
                exp_at = lh + D
                if is_int(lin.get("expires_at_height")) and lin["expires_at_height"] != exp_at:
                    add("NAME-EXPFLAG", "%s expires_at_height=%d != last update %d + D=%d" % (name, lin["expires_at_height"], lh, D))
                if isinstance(lin.get("expired"), bool) and lin["expired"] != (tip_h >= exp_at):
                    add("NAME-EXPFLAG", "%s expired=%r but tip=%d, last update=%d, D=%d" % (name, lin["expired"], tip_h, lh, D))
        mus = lin.get("mempool_updates")
        if isinstance(mus, list):
            mprev = prev
            for j, mu in enumerate(mus):
                if not isinstance(mu, dict) or mu.get("unparseable") is True:
                    continue
                if "confirmed_height" in mu or "block_hash" in mu or "block_time" in mu:
                    add("NAME-MEMPOOL", "%s mempool_updates[%d] carries confirmation fields" % (name, j))
                pi = mu.get("prev_input")
                if isinstance(pi, dict) and mprev is not None and (pi.get("txid"), pi.get("vout")) != (mprev.get("txid"), mprev.get("vout")):
                    add("NAME-MEMPOOL", "%s mempool_updates[%d].prev_input %s:%s does not spend the preceding name output %s:%s" % (
                        name, j, str(pi.get("txid"))[:12], pi.get("vout"), str(mprev.get("txid"))[:12], mprev.get("vout")))
                if isinstance(mu.get("txid"), str) and mu["txid"] in conf_h:
                    add("NAME-MEMPOOL", "%s mempool_updates[%d] txid %s is a confirmed tx in txs" % (name, j, mu["txid"][:12]))
                mprev = mu

    for name, lin in names.items():
        audit_lineage(name, lin, "names", True)
    nregs = cv.get("name_registrations")
    if isinstance(nregs, dict):
        for name, lst in nregs.items():
            if not isinstance(lst, list):
                continue
            last_end = None
            for k, lin in enumerate(lst):
                cur = names.get(name)
                same_as_current = isinstance(cur, dict) and isinstance(lin, dict) and cur.get("registration") == lin.get("registration")
                if not same_as_current:
                    audit_lineage(name, lin, "name_registrations[%d]" % k, k == len(lst) - 1)
                ups = lin.get("updates") if isinstance(lin, dict) else None
                if isinstance(ups, list) and ups and all(isinstance(u, dict) and is_int(u.get("confirmed_height")) for u in ups):
                    first, last = ups[0]["confirmed_height"], ups[-1]["confirmed_height"]
                    if last_end is not None and D is not None and first < last_end + D:
                        add("NAME-REGS", "%s registration[%d] starts at h=%d before registration[%d] expired (last update %d + D=%d)" % (
                            name, k, first, k - 1, last_end, D))
                    last_end = last

    # name outputs that no lineage lists: a confirmed spender must still be a NAME_UPDATE of the same name
    lineage_outpoints = set()
    lineage_txids = collections.defaultdict(set)
    def _collect(nm, lin):
        if isinstance(lin, dict) and isinstance(lin.get("updates"), list):
            for u in lin["updates"]:
                if isinstance(u, dict) and isinstance(u.get("txid"), str):
                    lineage_outpoints.add((u["txid"], str(u.get("vout"))))
                    lineage_txids[nm].add(u["txid"])
    for nm, lin in names.items():
        _collect(nm, lin)
    if isinstance(nregs, dict):
        for nm, lst in nregs.items():
            if isinstance(lst, list):
                for lin in lst:
                    _collect(nm, lin)
    for (txid, vk), (nop, nbytes) in name_out_index.items():
        if (txid, vk) in lineage_outpoints:
            continue
        o = txs[txid]["outputs"][vk]
        sb = o.get("spent_by_txid")
        if not isinstance(sb, str) or sb not in conf_h:
            continue
        try:
            nm = nbytes.decode("utf-8")
        except Exception:
            nm = None
        if nm is not None and sb in lineage_txids.get(nm, ()):
            continue
        stx = txs.get(sb)
        relists = False
        if isinstance(stx, dict) and isinstance(stx.get("outputs"), dict):
            for so in stx["outputs"].values():
                if isinstance(so, dict) and isinstance(so.get("script_pubkey_hex"), str):
                    sps = parse_name_script(so["script_pubkey_hex"])
                    if sps is not None and sps[0] == "NAME_UPDATE" and sps[1] == nbytes:
                        relists = True
        if not relists:
            add("NAME-COIN-BURNED", "%s output %s:%s (name %r, not in any lineage) is spent by confirmed tx %s which carries no NAME_UPDATE of that name" % (
                nop, txid[:12], vk, nm, sb[:12]))

    # ---- block-hash bijection over all facts -------------------------------------------------------------------
    for bh, hs in sorted(hash_heights.items()):
        if len(hs) > 1:
            add("BLK-HASH-CONFLICT", "block %s referenced at heights %s" % (bh[:10], sorted(hs)))
    for h, hs in sorted(height_hashes.items()):
        if len(hs) > 1:
            add("BLK-HASH-CONFLICT", "height %d referenced with hashes %s" % (h, sorted(x[:10] for x in hs)))

    # ---- MTP ----------------------------------------------------------------------------------------------------
    single = {}
    for h, ts in sorted(mtp.items()):
        if len(ts) > 1:
            add("MTP-CONFLICT", "height %d carries MTP values %s" % (h, sorted(ts)))
        single[h] = (min(ts), max(ts))
    hs = sorted(single)
    worst_dec = None
    worst_stall = None
    for a in range(len(hs)):
        for b in range(a + 1, len(hs)):
            h1, h2 = hs[a], hs[b]
            lo1, hi1 = single[h1]
            lo2, hi2 = single[h2]
            if lo1 > hi2:  # even the most favourable reading decreases
                d = lo1 - hi2
                if worst_dec is None or d > worst_dec[0]:
                    worst_dec = (d, h1, lo1, h2, hi2)
            else:
                need = (h2 - h1) // 6
                have = hi2 - lo1
                if have < need:
                    if worst_stall is None or (need - have) > worst_stall[0]:
                        worst_stall = (need - have, h1, lo1, h2, hi2, need)
    if worst_dec:
        add("MTP-DECREASING", "MTP(%d)=%d > MTP(%d)=%d (decreases by %d s with height)" % (worst_dec[1], worst_dec[2], worst_dec[3], worst_dec[4], worst_dec[0]))
    if worst_stall:
        add("MTP-STALL", "MTP(%d)=%d, MTP(%d)=%d: advance %d s < %d s minimum over %d blocks" % (
            worst_stall[1], worst_stall[2], worst_stall[3], worst_stall[4], worst_stall[4] - worst_stall[2], worst_stall[5], worst_stall[3] - worst_stall[1]))
    if tip_h is not None:
        if tip_mtp is not None:
            over = [(h, single[h][1]) for h in hs if h <= tip_h and single[h][1] > tip_mtp and h != tip_h]
            if over:
                h, t = max(over, key=lambda x: x[1])
                add("MTP-ABOVE-TIP", "MTP(%d)=%d > tip_median_time_past=%d at tip %d (%d heights)" % (h, t, tip_mtp, tip_h, len(over)))
            if tip_time is not None and tip_mtp > tip_time:
                add("MTP-TIP-GT-HEADER", "tip_median_time_past=%d > tip_header_time=%d" % (tip_mtp, tip_time))
        else:
            add("MTP-MISSING", "tip_median_time_past absent")
        if tip_time is not None:
            gt = [(h, single[h][0]) for h in hs if h < tip_h and single[h][0] > tip_time]
            if gt:
                h, t = max(gt, key=lambda x: x[1])
                add("MTP-GT-TIP-HEADER", "MTP(%d)=%d > tip_header_time=%d although %d < tip_height=%d (%d heights)" % (h, t, tip_time, h, tip_h, len(gt)))
            eq = [(h, single[h][0]) for h in hs if h < tip_h and single[h][0] == tip_time]
            if eq:
                h, t = min(eq)
                add("MTP-EQ-TIP-HEADER", "MTP(%d)=%d == tip_header_time although %d < tip_height=%d: time(tip) must exceed MTP(tip-1) (%d heights)" % (h, t, h, tip_h, len(eq)))

    # ---- clock --------------------------------------------------------------------------------------------------
    cw = cv.get("clock_watermark")
    if now is not None and is_int(cw) and now < cw:
        add("CLK-WATERMARK", "now=%d < clock_watermark=%d" % (now, cw))
    fs = cv.get("tip_first_sight")
    if now is not None and is_int(fs) and fs > now:
        add("CLK-FIRSTSIGHT", "tip_first_sight=%d > now=%d" % (fs, now))
    if now is not None and tip_time is not None and tip_time - now > S_FUTURE:
        add("CLK-FUTURE", "tip_header_time - now = %d > S=%d%s" % (tip_time - now, S_FUTURE, " (also > 7200 consensus bound)" if tip_time - now > 7200 else ""))
    cui = cv.get("credible_utc_interval")
    if isinstance(cui, list) and len(cui) == 2 and all(is_int(x) for x in cui) and cui[0] > cui[1]:
        add("CLK-INTERVAL", "credible_utc_interval low %d > high %d" % (cui[0], cui[1]))

    # ---- observation --------------------------------------------------------------------------------------------
    ob = cv.get("observation_bracket")
    if not isinstance(ob, dict):
        add("OBS-BRACKET", "observation_bracket missing / not an object")
    else:
        st, en = ob.get("start"), ob.get("end")
        tipref = {"hash": tip_hash, "height": tip_h}

        def core(x):
            return {"hash": x.get("hash"), "height": x.get("height")} if isinstance(x, dict) else x
        if ob.get("consistent") is not True:
            add("OBS-BRACKET", "consistent=%r" % (ob.get("consistent"),))
        if core(st) != core(en):
            add("OBS-BRACKET", "start != end")
        if core(st) != tipref or core(en) != tipref:
            add("OBS-BRACKET", "bracket start/end != (tip_hash, tip_height)")
        for k in ("pre_effect_start", "pre_effect_end", "pre_effect_tip"):
            if k in ob and core(ob[k]) != tipref:
                add("OBS-BRACKET", "%s != (tip_hash, tip_height)" % k)
    rb = cv.get("rebracket_tip")
    if isinstance(rb, dict):
        if rb.get("hash") != tip_hash or rb.get("height") != tip_h:
            add("OBS-REBRACKET", "rebracket_tip (%s, %r) != tip (%s, %r)" % (str(rb.get("hash"))[:10], rb.get("height"), str(tip_hash)[:10], tip_h))
    peers = cv.get("comparison_peers")
    healthy = [p for p in peers if isinstance(p, dict) and p.get("healthy") is True] if isinstance(peers, list) else []
    if not healthy:
        add("OBS-PEER", "no healthy comparison peer")
    for p in healthy:
        if p.get("hash_at_tip") != tip_hash:
            add("OBS-PEER", "healthy peer %r hash_at_tip != tip_hash" % (p.get("id"),))
        if is_int(p.get("height")) and tip_h is not None:
            if p["height"] > tip_h:
                add("OBS-PEER", "healthy peer %r height %d > tip_height %d" % (p.get("id"), p["height"], tip_h))
            elif p["height"] < tip_h and p.get("hash_at_tip") == tip_hash:
                add("OBS-PEER-BEHIND", "healthy peer %r at height %d < tip %d yet reports the tip hash at tip height" % (p.get("id"), p["height"], tip_h))
    if cv.get("node_reachable") is not True:
        add("OBS-HEALTH", "node_reachable=%r" % (cv.get("node_reachable"),))
    if cv.get("in_ibd") is not False:
        add("OBS-HEALTH", "in_ibd=%r" % (cv.get("in_ibd"),))
    if cv.get("txindex") is not True:
        add("OBS-HEALTH", "txindex=%r" % (cv.get("txindex"),))
    if is_int(bhh) and tip_h is not None and bhh - tip_h > LAG:
        add("OBS-HEALTH", "best_header_height - tip_height = %d > LAG=%d" % (bhh - tip_h, LAG))
    return V


# ---------------------------------------------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------------------------------------------
def run_audit(repo, do_schema=True, jobs=4, quiet=False, log=sys.stderr):
    t0 = time.time()
    allcv, per_suite, dupkeys, partials, odd = [], collections.OrderedDict(), {}, {}, {}
    for suite in SUITES:
        path = os.path.join(repo, "vectors", suite)
        tr = DupTracker()
        doc = load_json(path, tr)
        dupkeys[suite] = list(tr.dups)
        cvs = []
        if suite in ("refusal-coverage-matrix.json", "security-conformance.json"):
            cvs, partial, oddp = collect_runner_suite(suite, doc)
            partials[suite] = partial
            odd[suite] = oddp
        elif suite.startswith("trace-"):
            cvs = collect_trace(suite, doc)
            found, partial = [], []
            walk_find(doc, (), found, partial)
            partials[suite] = [(None, p, k) for p, k in partial]
            raw_paths = set(p for p, _ in found)
            per_suite.setdefault(suite, {})["raw_embedded"] = len(found)
            per_suite[suite]["raw_paths"] = sorted("/".join(str(x) for x in p) for p in raw_paths)
        elif suite == "constraints-and-schemas.json":
            cvs = collect_negative_abi(suite, doc)
            found, partial = [], []
            walk_find(doc, (), found, partial)
            per_suite.setdefault(suite, {})["raw_embedded"] = len(found)
        else:
            found, partial = [], []
            walk_find(doc, (), found, partial)
            per_suite.setdefault(suite, {})["raw_embedded"] = len(found)
            partials[suite] = [(None, p, k) for p, k in partial]
        per_suite.setdefault(suite, {})["chainviews"] = len(cvs)
        allcv.extend(cvs)
        del doc
        if not quiet:
            print("[load] %-45s chainviews=%d dupkeys=%d (%.1fs)" % (suite, len(cvs), len(dupkeys[suite]), time.time() - t0), file=log)

    # schema validation (deduplicate identical objects by id())
    schema_errs = {}
    if do_schema:
        uniq = {}
        for i, c in enumerate(allcv):
            uniq.setdefault(id(c.obj), (i, c.obj))
        items = [(k, o) for k, (_, o) in uniq.items()]
        res = {}
        if jobs > 1:
            import multiprocessing as mp
            chunks = [items[i::jobs] for i in range(jobs)]
            with mp.get_context("fork").Pool(jobs) as pool:
                for part in pool.map(_schema_worker, [(repo, ch) for ch in chunks]):
                    for k, errs in part:
                        res[k] = errs
        else:
            for k, errs in _schema_worker((repo, items)):
                res[k] = errs
        for i, c in enumerate(allcv):
            schema_errs[i] = res.get(id(c.obj), [])
        if not quiet:
            print("[schema] validated %d distinct ChainView objects (%.1fs)" % (len(items), time.time() - t0), file=log)

    results = []
    for i, c in enumerate(allcv):
        v = audit_chainview(c.obj)
        if do_schema and schema_errs.get(i):
            v = [("ABI-SCHEMA", "; ".join(schema_errs[i]))] + v
        results.append(v)
    if not quiet:
        print("[audit] %d ChainViews audited (%.1fs)" % (len(allcv), time.time() - t0), file=log)
    return allcv, results, per_suite, dupkeys, partials, odd


def summarise(allcv, results, per_suite, dupkeys, partials, odd, out=sys.stdout, max_list=12):
    P = lambda *a: print(*a, file=out)
    P("=" * 110)
    P("1. ChainViews found per suite (structural discovery: object carrying >= 9 of the 17 required ChainView members)")
    P("=" * 110)
    by_suite = collections.defaultdict(lambda: collections.Counter())
    for c, v in zip(allcv, results):
        by_suite[c.suite]["total"] += 1
        by_suite[c.suite][c.klass] += 1
        if c.derived:
            by_suite[c.suite]["derived_by_patch"] += 1
        if any(r == "ABI-SCHEMA" for r, _ in v):
            by_suite[c.suite]["schema_invalid"] += 1
    P("%-46s %6s %9s %7s %10s %6s %8s %8s" % ("suite", "total", "POSITIVE", "REFUSE", "UNCERTAIN", "OTHER", "patched", "sch-bad"))
    tot = collections.Counter()
    for s in SUITES:
        b = by_suite.get(s, collections.Counter())
        P("%-46s %6d %9d %7d %10d %6d %8d %8d" % (s, b["total"], b["POSITIVE"], b["REFUSE"], b["UNCERTAIN"], b["OTHER"], b["derived_by_patch"], b["schema_invalid"]))
        tot.update(b)
    P("%-46s %6d %9d %7d %10d %6d %8d %8d" % ("ALL", tot["total"], tot["POSITIVE"], tot["REFUSE"], tot["UNCERTAIN"], tot["OTHER"], tot["derived_by_patch"], tot["schema_invalid"]))
    P("duplicate JSON member names per suite: %s" % {s: len(v) for s, v in dupkeys.items()})
    P("partial ChainView-like objects (5..8 required members): %s" % {s: len(v) for s, v in partials.items() if v})
    P("ChainViews at unexpected runner paths: %s" % {s: v[:5] for s, v in odd.items() if v})

    def table(title, rules_filter):
        P("")
        P("=" * 110)
        P(title)
        P("=" * 110)
        cnt = collections.defaultdict(lambda: collections.Counter())
        cases = collections.defaultdict(lambda: collections.defaultdict(set))
        for c, v in zip(allcv, results):
            for r in set(r for r, _ in v):
                if rules_filter(r):
                    cnt[r][c.klass] += 1
                    cases[r][c.klass].add((c.suite, c.case_id))
        P("%-24s | %-22s | %-22s | %-18s | %s" % ("rule", "POSITIVE cv / cases", "REFUSE cv / cases", "UNCERTAIN cv/cases", "OTHER"))
        for r in sorted(cnt):
            P("%-24s | %9d / %-10d | %9d / %-10d | %7d / %-8d | %d" % (
                r, cnt[r]["POSITIVE"], len(cases[r]["POSITIVE"]), cnt[r]["REFUSE"], len(cases[r]["REFUSE"]),
                cnt[r]["UNCERTAIN"], len(cases[r]["UNCERTAIN"]), cnt[r]["OTHER"]))
        return cnt, cases

    hard = lambda r: r not in INFO_RULES and r not in SECOND_ORDER and r not in OBS_RULES
    table("2a. Tier A - invariants SPEC-02 §2.2 states verbatim (ABI schema, blocks 1:1 <= tip, block binding, MTP non-decreasing <= tip MTP, h_spender >= h_output, no mempool parent)", lambda r: r in SPEC_STATED)
    table("2b. Tier B - first-order consensus facts not spelled out in SPEC-02 (spend linkage, double spend, MTP(tip) <= time(tip), name-coin rules, witness binding, BIP68, value)", lambda r: hard(r) and r not in SPEC_STATED)
    table("3. Observation-level conditions (verifier-refused by design; must be absent from POSITIVE fixtures)", lambda r: r in OBS_RULES)
    table("4. Tier C - second-order (strictness-only) mineability facts", lambda r: r in SECOND_ORDER)
    table("5. Informational (incomplete materialisation, not impossibilities)", lambda r: r in INFO_RULES)

    P("")
    P("=" * 110)
    P("6. POSITIVE (ADMIT-class) ChainViews with hard violations - every one is a finding candidate")
    P("=" * 110)
    n = 0
    for c, v in zip(allcv, results):
        if c.klass != "POSITIVE":
            continue
        hv = [(r, d) for r, d in v if hard(r) or r in OBS_RULES]
        if not hv:
            continue
        n += 1
        P("- %s [%s] expected=%s" % (c.ref, c.runner, c.verdict))
        seen = collections.Counter()
        for r, d in hv:
            seen[r] += 1
            if seen[r] <= 2:
                P("      %-22s %s" % (r, d))
        extra = {r: k for r, k in seen.items() if k > 2}
        if extra:
            P("      (+ more: %s)" % extra)
    P("total POSITIVE ChainViews with hard violations: %d" % n)

    P("")
    P("=" * 110)
    P("7. REFUSE / UNCERTAIN ChainViews with hard violations: rule x expected_refusal (is the violation the tested cause?)")
    P("=" * 110)
    pair = collections.defaultdict(list)
    for c, v in zip(allcv, results):
        if c.klass == "POSITIVE":
            continue
        for r in sorted(set(r for r, _ in v if hard(r))):
            pair[(r, c.refusal if c.klass == "REFUSE" else c.klass)].append(c.ref)
    for (r, code), refs in sorted(pair.items()):
        P("%-24s %-28s %4d  e.g. %s" % (r, code, len(refs), "; ".join(refs[:3])[:230]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--out", help="directory for physical_audit.json (default: none written)")
    ap.add_argument("--no-schema", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    repo = a.repo or find_repo(os.path.dirname(os.path.abspath(__file__)))
    if not repo or not os.path.isfile(os.path.join(repo, "tools", "seallink_verifier.py")):
        print("cannot locate repo root (use --repo)", file=sys.stderr)
        return 2
    allcv, results, per_suite, dupkeys, partials, odd = run_audit(repo, not a.no_schema, a.jobs, a.quiet)
    summarise(allcv, results, per_suite, dupkeys, partials, odd)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        rows = []
        for c, v in zip(allcv, results):
            rows.append({"suite": c.suite, "case": c.case_id, "runner": c.runner, "step": c.step, "path": [str(p) for p in c.path],
                         "class": c.klass, "expected_verdict": c.verdict, "expected_refusal": c.refusal,
                         "derived_by_patch": bool(c.derived), "violations": [{"rule": r, "detail": d} for r, d in v]})
        with open(os.path.join(a.out, "physical_audit.json"), "w") as fh:
            json.dump({"chainviews": rows, "duplicate_keys": dupkeys}, fh, indent=0)
        print("\n[written] %s" % os.path.join(a.out, "physical_audit.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
