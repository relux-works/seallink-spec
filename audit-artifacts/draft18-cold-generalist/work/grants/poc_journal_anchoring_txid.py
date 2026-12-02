#!/usr/bin/env python3
"""PoC: trace-01 journal commitments are not reproducible from the normative text alone.

Claim under test
  * The c(0)/c(n) formulas themselves are unambiguous (recomputed here with an independent
    stdlib-only JCS + BIP-340 tagged hash and matched against every published journal write).
  * BUT trace-01's first published journal write is at pos 4 (c_before = 1ea5bb...), preceded by
    three UNPUBLISHED `manifest-head` entries (pos 1..3) whose body contains `anchoring_txid`.
  * `anchoring_txid` is never defined in spec/, profiles/, CONFORMANCE.md or vectors/RUNNERS.md
    (only used in SPEC-03 §3.2 + the schema). Two natural readings exist:
        A = txid of the name's current (latest confirmed) update            (what the reference does)
        B = txid of the first update that anchored the current `m` pin      (the literal word "anchoring")
    In trace-01 every name re-publishes the same `m` pin in a later NAME_UPDATE, so A != B and only
    reading A reproduces the published c_before.  A clean-room implementation choosing B fails trace-01.
  * Additionally, SPEC-03 §3.2 says manifest-head writes are skipped only when
    "(seq, manifest_sha256, anchoring_txid) is unchanged", while the reference skip rule ignores
    anchoring_txid: under reading A a routine renewal NAME_UPDATE (same `m`) changes the triple, so a
    spec-literal implementation appends a manifest-head entry the reference never writes -> diverging
    journal commitments for identical inputs (demonstrated by driving the real reference verifier).

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_journal_anchoring_txid.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))


# ---------------------------------------------------------------- independent primitives (prose only)
def jcs(o) -> str:
    """Minimal RFC 8785 for the int/str/bool/null/list/dict subset used by journal entries."""
    if o is None:
        return "null"
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, int):
        return str(o)
    if isinstance(o, str):
        out = ['"']
        for ch in o:
            c = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif c < 0x20:
                out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(c, "\\u%04x" % c))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(o, list):
        return "[" + ",".join(jcs(x) for x in o) + "]"
    if isinstance(o, dict):
        ks = sorted(o, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs(k) + ":" + jcs(o[k]) for k in ks) + "}"
    raise TypeError(type(o))


def h_tag(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(t + t + msg).digest()


def c0(journal_id: str, network: str, genesis: str) -> str:
    return h_tag("seallink-journal-init/1", jcs({"genesis": genesis, "journal_id": journal_id, "network": network}).encode()).hex()


def step(prev_hex: str, entry: dict) -> str:
    return h_tag("seallink-journal-step/1", bytes.fromhex(prev_hex) + jcs(entry).encode("utf-8")).hex()


def pushes(script: bytes) -> list:
    """Return list of opcodes / pushdata from a raw script (only what Namecoin name prefixes use)."""
    i, out = 0, []
    while i < len(script):
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            out.append(script[i:i + op]); i += op
        elif op == 0x4C:
            n = script[i]; i += 1; out.append(script[i:i + n]); i += n
        elif op == 0x4D:
            n = int.from_bytes(script[i:i + 2], "little"); i += 2; out.append(script[i:i + n]); i += n
        else:
            out.append(op)
    return out


def m_pin_of(update: dict):
    p = pushes(bytes.fromhex(update["output_script_hex"]))
    if p[0] == 0x52:      # NAME_FIRSTUPDATE: OP_2 name rand value
        val = p[3]
    elif p[0] == 0x53:    # NAME_UPDATE: OP_3 name value
        val = p[2]
    else:
        return None
    return json.loads(val.decode()).get("m")


# ---------------------------------------------------------------- part 1: formula sanity
fails = []
wv = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text())["journal_commit_vectors"]
cc = c0(wv["journal_id"], wv["network"], wv["genesis"])
print(f"[1] wire journal_commit_vectors c0 recomputed independently: {cc == wv['c0']}")
for s in wv["steps"]:
    cc = step(cc, s["entry"])
    print(f"    {s['id']}: c_after match = {cc == s['c_after']}")
    if cc != s["c_after"]:
        fails.append(s["id"])

t3 = json.loads((ROOT / "vectors/trace-03-delegation-pool-single-use.json").read_text())
net3, gen3 = t3["initial_chain_state"]["network"], t3["initial_chain_state"]["genesis"]
ok3 = []
for path, jid in (("step_b_crash_in_effect_window/crash_journal_writes", t3["station_a_crash_journal_id"]),
                  ("step_c_confirmed_execute/journal_chain", None)):
    a, b = path.split("/")
    for w in t3["child_1_trace"][a][b]:
        e = w["entry"]["object"]
        start = c0(e["journal_id"], net3, gen3) if e["pos"] == 1 else None
        ok3.append((start is None or start == w["c_before"]) and step(w["c_before"], e) == w["c_after"] and e["prev_commitment"] == w["c_before"])
w = t3["child_2_issuer_revocation"]["closure_journal_write"]
e = w["entry"]["object"]
ok3.append(c0(e["journal_id"], net3, gen3) == w["c_before"] and step(w["c_before"], e) == w["c_after"])
print(f"[1] trace-03 published journal writes recomputed from prose: {all(ok3)} ({len(ok3)} writes)")
t4 = json.loads((ROOT / "vectors/trace-04-agent-guardian-intake.json").read_text())
net4, gen4 = t4["initial_chain_state"]["network"], t4["initial_chain_state"]["genesis"]
s4 = t4["steps"][3]
e4 = s4["journal_write"]["entry"]["object"]
ok4 = (c0(e4["journal_id"], net4, gen4) == s4["journal_write"]["c_before"]
       and step(s4["journal_write"]["c_before"], e4) == s4["journal_write"]["c_after"]
       and step(s4["settlement_journal_write"]["c_before"], s4["settlement_journal_write"]["entry"]["object"]) == s4["settlement_journal_write"]["c_after"])
print(f"[1] trace-04 published journal writes recomputed from prose: {ok4}")

# ---------------------------------------------------------------- part 2: trace-01 hidden entries
t1 = json.loads((ROOT / "vectors/trace-01-mail-offline-revoke.json").read_text())
cs = t1["initial_chain_state"]
net, gen = cs["network"], cs["genesis"]
jid = t1["initial_journal_state"]["journal_id"]
first = t1["steps"][0]["journal_write"]
print(f"\n[2] trace-01 initial_journal_state = {t1['initial_journal_state']}")
print(f"    first published write: kind={first['entry']['object']['kind']} pos={first['entry']['object']['pos']} c_before={first['c_before'][:16]}..")
print(f"    c(0) for this journal         = {c0(jid, net, gen)[:16]}..  (pos 0)")
raw_t1 = (ROOT / "vectors/trace-01-mail-offline-revoke.json").read_text()
print(f"    'manifest-head' occurrences in trace-01 vector: {raw_t1.count('manifest-head')}  (entries pos 1..3 are NOT published)")

ls = t1["ledger_state"]
order = [("id/alice-acct-agent", ls["recipient_manifest"]["object"]),   # Step 5.5 caller manifest, post-auth
         ("id/alice", ls["alice_manifest"]["object"]),                 # Step 10d holder manifest (executor_ref)
         ("id/mail-host-a", ls["host_manifest"]["object"])]            # Step 10d provider manifest (receipt_key)


def anchoring(name: str, reading: str) -> str:
    ups = [u for u in cs["names"][name]["updates"] if u.get("confirmed_height") is not None]
    cur_m = m_pin_of(ups[-1])
    if reading == "A":
        return ups[-1]["txid"]
    return next(u["txid"] for u in ups if m_pin_of(u) == cur_m)


results = {}
for reading in ("A", "B"):
    c = c0(jid, net, gen)
    for pos, (nm, man) in enumerate(order, start=1):
        body = {"anchoring_txid": anchoring(nm, reading),
                "manifest_sha256": hashlib.sha256(jcs(man).encode()).hexdigest(),
                "name": nm, "registration": cs["names"][nm]["registration"], "seq": man["seq"]}
        if man.get("sets"):
            body["sets"] = man["sets"]
        ent = {"body": body, "journal_id": jid, "kind": "manifest-head", "pos": pos, "prev_commitment": c, "type": "seallink-journal-entry/1"}
        c = step(c, ent)
    results[reading] = c
    print(f"    reading {reading}: anchoring_txids = {[anchoring(n, reading)[:8] for n, _ in order]} -> c(3) = {c[:16]}..  match vector c_before: {c == first['c_before']}")

for nm, _ in order:
    ups = [u for u in cs["names"][nm]["updates"] if u.get("confirmed_height") is not None]
    print(f"    {nm}: same m-pin in {sum(1 for u in ups if m_pin_of(u) == m_pin_of(ups[-1]))} confirmed updates {[u['txid'][:8] for u in ups]}")

# ---------------------------------------------------------------- part 3: normative text never defines anchoring_txid
corpus = ""
for p in list((ROOT / "spec").glob("*.md")) + list((ROOT / "profiles").glob("*.md")) + [ROOT / "CONFORMANCE.md", ROOT / "vectors/RUNNERS.md"]:
    corpus += p.read_text()
defs = re.findall(r"anchoring_txid`?\s*(?:=|:=|is the|is defined|means|denotes|refers to)", corpus)
uses = [m.start() for m in re.finditer("anchoring_txid", corpus)]
print(f"\n[3] 'anchoring_txid' mentions in spec/profiles/CONFORMANCE/RUNNERS: {len(uses)}; defining phrases found: {defs}")
for u in uses:
    print("    ..." + corpus[max(0, u - 60):u + 70].replace("\n", " ") + "...")

# ---------------------------------------------------------------- part 4: skip-rule divergence on a routine renewal (drive the reference)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

v = sv.Tier1Verifier(require_jsonschema=True)
ch = sv.ChainView(copy.deepcopy(cs))
jr = sv.FencedJournal.from_dict(dict(t1["initial_journal_state"]))
bundle = {"grants": [t1["grant"]["object"]],
          "manifests": {sl.content_addr(m): m for _, m in order},
          "recipient_manifest": ls["recipient_manifest"]["object"],
          "recipient_auth_proof": ls["recipient_auth_proof"]}
st0 = t1["steps"][0]
r0 = v.verify_invocation(st0["invocation"]["object"], bundle, ch, jr, t1["executor_config"],
                         receipt_env_for_cache=st0["receipt"]["object"], actual_message_meta=st0["actual_message_meta"])
pos_after_0 = jr.pos
mh0 = [e for e in jr.entries if e["kind"] == "manifest-head" and e["body"]["name"] == "id/alice-acct-agent"][0]["body"]
# Routine renewal: owner re-publishes the identical value (same m pin) one block later.
nm = "id/alice-acct-agent"
last = ch.raw["names"][nm]["updates"][-1]
ren_txid = hashlib.sha256(b"renewal-same-m").hexdigest()
ren = copy.deepcopy(last)
ren.update({"txid": ren_txid, "confirmed_height": cs["tip_height"], "block_hash": cs["tip_hash"],
            "prev_input": {**last["prev_input"], "txid": last["txid"], "vout": last["vout"]}})
ch.raw["names"][nm]["updates"].append(ren)
if "txs" in ch.raw:
    ch.raw["txs"][ren_txid] = {"block_hash": cs["tip_hash"], "confirmed_height": cs["tip_height"], "outputs": {}}
ar = v.resolve_name(nm, ch)
print(f"\n[4] reference after step-0 ADMIT: journal pos={pos_after_0}; recorded alice-acct-agent anchoring_txid={mh0['anchoring_txid'][:8]}")
print(f"    after renewal update {ren_txid[:8]} (same m pin): resolve_name ok={ar[1] is None}, latest update txid={ar[0]['updates'][-1]['txid'][:8] if ar[0] else None}")
man_r, err_r = v.resolve_manifest(nm, ar[0], bundle["manifests"], ch, jr, record_head=True)
print(f"    reference resolve_manifest(record_head=True) -> err={err_r}; journal pos {pos_after_0} -> {jr.pos} (writes: {jr.pos - pos_after_0})")
spec_triple_changed = mh0["anchoring_txid"] != ar[0]["updates"][-1]["txid"]
print(f"    SPEC-03 §3.2 skip rule under reading A: triple (seq, manifest_sha256, anchoring_txid) changed = {spec_triple_changed} -> spec-literal impl MUST append 1 entry")

ok_formula = not fails and all(ok3) and ok4
ok_ambig = results["A"] == first["c_before"] and results["B"] != first["c_before"] and not defs
ok_skip = spec_triple_changed and jr.pos == pos_after_0 and err_r is None
print(f"\nformula_consistent={ok_formula} trace01_depends_on_undefined_anchoring_txid={ok_ambig} skip_rule_divergence={ok_skip}")
if ok_formula and ok_ambig and ok_skip:
    print("CONFIRMED: journal c(0)/c(n) formulas are consistent, but trace-01's published commitments depend on 3 unpublished "
          "manifest-head entries whose `anchoring_txid` is undefined in normative text (reading B -> different c_before), and the "
          "spec's (seq, sha256, anchoring_txid) skip rule diverges from the reference on a same-m renewal (spec: +1 write, ref: 0)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
