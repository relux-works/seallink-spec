#!/usr/bin/env python3
"""CUSTODY-01 PoC — one standard, relayable NAME_UPDATE with a non-canonical DROP run on B_1 permanently blocks 0x0c recovery.

Namecoin Core nc28.0 `CNameScript` (src/script/names.cpp) recognises a name operation as
    <OP_NAME_*> <push>{1|3|2}  (OP_DROP | OP_2DROP | OP_NOP)+  <address script>
i.e. ANY run of DROP/2DROP/NOP opcodes, whereas SPEC-02 §3.2 and the reference parser `sl.parse_name_output_raw`
accept only the exact `OP_2DROP OP_DROP` (0x6d75) / `OP_2DROP OP_2DROP` (0x6d6d) forms.

Evidence chain (all offline; the live part is a recorded transcript of a private nc28.0 regtest node, see evidence/):
  A. the three prose promises/rules are present in the tag;
  B. the scriptPubKey mined on nc28.0 (`... OP_DROP OP_2DROP <P2WPKH>`) IS a name_update under a line-by-line port of
     CNameScript, but `sl.parse_name_output_raw` returns None;
  C. replaying the recorded nc28.0 RPC transcript through the REAL `ColdNamecoinObserver.build_chain_view` yields
     `history_truncated = True`, `first_error_height = <height of that update>` and silently drops the update;
  D. feeding exactly that adapter outcome for B_1 into the D20 vector `d20-dec5-unsupported-script-b1-does-not-brick-0x0c-admit`
     turns ADMIT_WARD(B_2 recovered) into REFUSE ORIGIN_STATUS_INCOMPLETE at every tip >= h_rec, forever
     (SPEC-04 §6 "Zero truncation waivers"), no matter what disposer+arbiter or the subject do afterwards.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
import nc_rpc_adapter as nca  # noqa: E402  (tools/ is on sys.path via _custody_lib)

HERE = Path(__file__).resolve().parent
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


# ---------------------------------------------------------------------------------------------
print("A. Prose in the tag")
spec02 = (REPO / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").split("\n")
spec04 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").split("\n")


def find(lines: list[str], needle: str) -> int:
    for i, ln in enumerate(lines, 1):
        if needle in ln:
            return i
    return 0


n1 = find(spec02, "MUST match one of the three exact prefix forms")
n2 = find(spec02, "`OP_NAME_UPDATE <name> <value> OP_2DROP OP_DROP <scriptPubKey>`")
n3 = find(spec02, "Observed consensus-valid hostile scripts (`unsupported_script`) MUST remain present in `updates[]` with `history_truncated = false`")
n4 = find(spec04, "MUST **NEVER** block maturation/promotion of a valid `0x0c` recovery")
n5 = find(spec04, "**Zero truncation waivers:**")
n6 = find(spec04, "so a hostile former guardian cannot block handover recovery")
check(n1 > 0 and n2 > 0, f"SPEC-02:{n1}/{n2} normative grammar = three EXACT prefix forms (NAME_UPDATE = OP_2DROP OP_DROP only)")
check(n3 > 0, f"SPEC-02:{n3} 'Observed consensus-valid hostile scripts ... MUST remain present in updates[] with history_truncated = false'")
check(n4 > 0, f"SPEC-04:{n4} hostile B_1 'MUST NEVER block maturation/promotion of a valid 0x0c recovery'")
check(n5 > 0, f"SPEC-04:{n5} 'Zero truncation waivers' -> truncated B_k history inside pending_rec ALWAYS ORIGIN_STATUS_INCOMPLETE")
check(n6 > 0, f"SPEC-04:{n6} State 3: 'so a hostile former guardian cannot block handover recovery'")

# ---------------------------------------------------------------------------------------------
print("\nB. Namecoin consensus grammar vs reference parser")


def cnamescript(script: bytes) -> dict | None:
    """Line-by-line port of Namecoin Core nc28.0 src/script/names.cpp CNameScript::CNameScript (name-op recognition)."""
    n = len(script)

    def get_op(pc: int):
        if pc >= n:
            return None
        op = script[pc]
        pc += 1
        data = b""
        if op <= 0x4E:
            if op < 0x4C:
                ln = op
            elif op == 0x4C:
                if pc + 1 > n:
                    return None
                ln = script[pc]
                pc += 1
            elif op == 0x4D:
                if pc + 2 > n:
                    return None
                ln = int.from_bytes(script[pc:pc + 2], "little")
                pc += 2
            else:
                if pc + 4 > n:
                    return None
                ln = int.from_bytes(script[pc:pc + 4], "little")
                pc += 4
            if pc + ln > n:
                return None
            data = script[pc:pc + ln]
            pc += ln
        return op, data, pc

    r = get_op(0)
    if r is None:
        return None
    name_op, _, pc = r
    args: list[bytes] = []
    while True:
        r = get_op(pc)
        if r is None:
            return None
        opcode, vch, pc = r
        if opcode in (0x75, 0x6D, 0x61):          # OP_DROP, OP_2DROP, OP_NOP
            break
        if not (0 <= opcode <= 0x4E):             # must be a push (OP_0 .. OP_PUSHDATA4)
            return None
        args.append(vch)
    while opcode in (0x75, 0x6D, 0x61):           # "Move the pc to after any DROP or NOP."
        r = get_op(pc)
        if r is None:
            break
        opcode, _, pc = r
    pc -= 1
    want = {0x51: 1, 0x52: 3, 0x53: 2}.get(name_op)
    if want is None or len(args) != want:
        return None
    return {"op": {0x51: "name_new", 0x52: "name_firstupdate", 0x53: "name_update"}[name_op], "args": args, "address": script[pc:]}


tr = json.loads((HERE / "evidence" / "nc28_regtest_noncanonical_drop_transcript.json").read_text(encoding="utf-8"))
replay: dict[str, dict] = {c["key"]: c for c in tr["calls"]}
hist = replay[json.dumps(["name_history", ["id/victim"]], sort_keys=True, separators=(",", ":"))]["result"]
print("  nc28.0 name_history('id/victim') heights:", [h["height"] for h in hist])
bad = None
for h in hist:
    txd = replay[json.dumps(["getrawtransaction", [h["txid"], True]], sort_keys=True, separators=(",", ":"))]["result"]
    spk = next(o for o in txd["vout"] if o["n"] == h["vout"])["scriptPubKey"]["hex"]
    cns = cnamescript(bytes.fromhex(spk))
    ref = sl.parse_name_output_raw(bytes.fromhex(spk))
    print(f"    h={h['height']} spk={spk}")
    print(f"       nc28.0 CNameScript -> {cns['op'] if cns else None} (address {cns['address'].hex() if cns else '-'}) | sl.parse_name_output_raw -> {(ref or {}).get('op')}")
    if cns is not None and ref is None:
        bad = (h["height"], h["txid"], spk)
check(bad is not None, "a name_update that nc28.0 mined, lists in name_history and treats as the live name coin is unparseable for the reference")
assert bad is not None
bad_h, bad_txid, bad_spk = bad
check(bad_spk[-48:-44] == "756d" and bad_spk[-44:-40] == "0014", "its only deviation is the DROP order: ... OP_DROP OP_2DROP <P2WPKH> (0x756d instead of 0x6d75)")
live_log = json.loads((HERE / "evidence" / "live_nc28_noncanonical_drop_756d.out.json").read_text(encoding="utf-8"))
check(live_log["testmempoolaccept"][0]["allowed"] is True and live_log["sendrawtransaction"] == bad_txid,
      "live log: testmempoolaccept allowed=true under -acceptnonstdtxn=0 (standard relay), then mined; follow-up canonical name_update spent it")

# ---------------------------------------------------------------------------------------------
print("\nC. REAL ColdNamecoinObserver.build_chain_view on the recorded nc28.0 transcript")


def replay_rpc(method: str, *args, **_kw):
    key = json.dumps([method, list(args)], sort_keys=True, separators=(",", ":"))
    ent = replay.get(key)
    if ent is None:
        raise RuntimeError(f"replay miss: {key}")
    if "error" in ent:
        raise RuntimeError(ent["error"])
    return copy.deepcopy(ent["result"])


obs = nca.ColdNamecoinObserver(replay_rpc, [("peer-1", replay_rpc)], network="regtest", clock_mode="regtest_deterministic",
                               allow_local_clock_for_testing=True)
cv = obs.build_chain_view(extra_names=["id/victim"])
lin = cv["names"]["id/victim"]
print("  adapter lineage: history_truncated =", lin.get("history_truncated"), "| first_error_height =", lin.get("first_error_height"),
      "| update heights =", [u["confirmed_height"] for u in lin["updates"]], "| node_reachable =", cv["node_reachable"])
check(lin.get("history_truncated") is True and lin.get("first_error_height") == bad_h, "adapter marks the lineage history_truncated=True with first_error_height = height of the hostile update")
check(all(u["txid"] != bad_txid for u in lin["updates"]), "the hostile update is dropped from updates[] (prose: 'never silently dropped', 'MUST remain present ... history_truncated = false')")

# ---------------------------------------------------------------------------------------------
print("\nD. Consequence in Tier1Verifier.verify_origin_and_status (vector d20-dec5-unsupported-script-b1-does-not-brick-0x0c-admit)")
case = L.load_case("d20-dec5-unsupported-script-b1-does-not-brick-0x0c-admit")
inp = case["inputs"]
ch0 = inp["chain"]
st, err = L.run_origin(inp)
ctrl = L.verdict(st, err)
print("  control (hostile B_1 update observed as unsupported_script, as shipped):", ctrl, L.outcomes(st))
check(err is None and st["binding"]["name"] == "id/child-leo-rescued", "control: recovery promotes B_2 despite a hostile B_1 (the D20-DEC-5 guarantee)")

b1 = "id/child-leo"
rec_tx = next(t for t in ch0["txs"].values() if t.get("confirmed_height") == 749100)
h_rec, delay = 749100, inp["origin_bundle"]["origin"]["payload"]["name_recovery"]["delay_blocks"]
deadline = h_rec + delay
assert rec_tx is not None


def poisoned(h_poison: int) -> dict:
    """B_1 lineage exactly as the reference adapter emits it when the hostile update at h_poison uses OP_DROP OP_2DROP."""
    ch = copy.deepcopy(ch0)
    rec = ch["names"][b1]
    rec["updates"] = [u for u in rec["updates"] if u["confirmed_height"] != 749050]   # hostile entry is dropped by the adapter
    rec["history_truncated"] = True
    rec["first_error_height"] = h_poison
    return ch


rows = []
for label, h_poison, tips in [
    ("poison 50 blocks BEFORE T_rec (pre-emptive)", 749050, [h_rec - 1, h_rec, deadline, 750100]),
    ("poison INSIDE the delay window", h_rec + 40, [h_rec + 39, h_rec + 40, deadline, 750100]),
    ("poison at deadline-1 (last block of the window)", deadline - 1, [deadline - 2, deadline, 750100]),
    ("poison at the deadline height (too late)", deadline, [deadline, 750100]),
]:
    for tip in tips:
        ch = poisoned(h_poison)
        # heights below the fixture tip are evaluated historically (at_height) on the full snapshot; 750100 is the live tip
        s, e = L.run_origin(inp, chain=ch, at_height=(tip if tip < ch["tip_height"] else None))
        rows.append((label, h_poison, tip, L.verdict(s, e)))
        how = "at_height" if tip < ch["tip_height"] else "live tip "
        print(f"  {label:48s} first_error_height={h_poison} {how}={tip}: {L.verdict(s, e)}")

# far future: B_2 kept renewed by the honest subject; still INCOMPLETE
ch = poisoned(h_rec + 40)
far = 749100 + 30000
L.set_tip(ch, far)
L.append_update(ch, "id/child-leo-rescued", far - 10)
s, e = L.run_origin(inp, chain=ch)
print(f"  poison inside window, tip={far} (~7 months later, B_2 renewed by the subject): {L.verdict(s, e)}")
far_incomplete = (e == "ORIGIN_STATUS_INCOMPLETE")

inside = [r for r in rows if r[1] < deadline and r[2] >= max(r[1], h_rec)]
late = [r for r in rows if r[1] >= deadline]
check(all(r[3] == "REFUSE ORIGIN_STATUS_INCOMPLETE" for r in inside) and far_incomplete,
      "every evaluation at tip >= max(h_rec, h_poison) with h_poison < h_rec + delay refuses ORIGIN_STATUS_INCOMPLETE — forever")
check(all(r[3].startswith("ADMIT_WARD active=id/child-leo-rescued") for r in late),
      "only a poison confirmed at/after the deadline is harmless (so the hostile holder has >= delay_blocks, i.e. >= 144 blocks, to land ONE tx)")

print()
L.finish(ok, "one standard nc28.0 NAME_UPDATE with a non-canonical DROP run on B_1 makes the reference observer emit history_truncated, and "
             "the custody automaton then refuses ORIGIN_STATUS_INCOMPLETE forever instead of promoting the 0x0c recovery (hostile B_1 holder keeps a permanent veto).")
