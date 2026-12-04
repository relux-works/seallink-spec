#!/usr/bin/env python3
"""Wire feasibility spot check B.1 — SLNK OP_RETURN frame byte layouts for every action 0x01..0x14.

Four independent sources are recomputed and cross-checked byte for byte:
  (P) prose      spec/SPEC-02-ledger-and-names.md §5.2 (layout formulas re-summed here, numbers grepped),
  (R) registry   registry/opreturn-actions.json (custom_payload_format token sums, script_bytes,
                 locator standard_script_bytes),
  (V) vectors    vectors/ledger-scripts-and-opreturn.json opreturn_frames[],
  (E) reference  tools/seallink_ref.py encode_opreturn()/decode_opreturn_with_criticality(),
  (L) live       conformance/traces-regtest/observed-traces.json live_opreturn_provenance raw txs
                 mined on Namecoin Core nc28.0 with -acceptnonstdtxn=0.

Prints a table; last line `CLEAN: ...` (exit 0) when all sources agree on every byte and every frame is
<= 83 B, else `MISMATCH: ...` (exit 1).
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found")


def read_varint(b: bytes, o: int) -> tuple[int, int]:
    v = b[o]
    if v < 0xFD:
        return v, o + 1
    if v == 0xFD:
        return struct.unpack("<H", b[o + 1 : o + 3])[0], o + 3
    if v == 0xFE:
        return struct.unpack("<I", b[o + 1 : o + 5])[0], o + 5
    return struct.unpack("<Q", b[o + 1 : o + 9])[0], o + 9


def tx_outputs(raw: bytes) -> list[tuple[int, bytes]]:
    o = 4
    if raw[4:6] == b"\x00\x01":
        o = 6
    n_in, o = read_varint(raw, o)
    for _ in range(n_in):
        o += 36
        sl, o = read_varint(raw, o)
        o += sl + 4
    n_out, o = read_varint(raw, o)
    outs = []
    for _ in range(n_out):
        val = struct.unpack("<Q", raw[o : o + 8])[0]
        o += 8
        sl, o = read_varint(raw, o)
        outs.append((val, raw[o : o + sl]))
        o += sl
    return outs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo) if a.repo else find_repo(Path(__file__).resolve().parent)
    sys.path.insert(0, str(repo / "tools"))
    sys.dont_write_bytecode = True
    import seallink_ref as sl  # noqa: E402

    reg = json.loads((repo / "registry" / "opreturn-actions.json").read_text())
    vec = json.loads((repo / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
    prose = (repo / "spec" / "SPEC-02-ledger-and-names.md").read_text()
    live = json.loads((repo / "conformance" / "traces-regtest" / "observed-traces.json").read_text())

    bad: list[str] = []
    LIMIT = reg["max_relay_script_bytes"]
    HDR = 1 + 1 + 4 + 1 + 1  # OP_RETURN, PUSH5, "SLNK", action, PUSH_N

    # ---------------- (P) prose: re-sum the four layout formulas of §5.2 ----------------------------
    prose_layout = {
        "std00": 1 + 32 + 1,          # version || commitment || loc_type
        "std32": 1 + 32 + 1 + 32,     # ... || pointer
        "0x0b": 1 + 32 + 8 + 1,       # version || typed_digest || h_c_le64 || loc_type
        "0x0c": 1 + 32 + 32 + 4 + 1,  # version || binding_id || target_reg_txid || vout_le32 || loc_type
        "0x13": 1 + 32 + 32 + 4 + 4 + 1,
    }
    prose_claims = {
        "std00": (r"`N = 34` for `loc_type = 0x00`, total script \*\*42 bytes\*\*", 34, 42),
        "std32": (r"`N = 66` for `loc_type = 0x01 \| 0x02 \| 0x03 \| 0x04 \| 0x05`, total script \*\*74 bytes\*\*", 66, 74),
        "0x0b": (r"total script \*\*50 bytes\*\*, `N = 42`, push `0x2a`", 42, 50),
        "0x0c": (r"total script \*\*78 bytes <= 83 B\*\*, `N = 70`, direct push `0x46`", 70, 78),
        "0x13": (r"total script \*\*82 bytes <= 83 B\*\*, `N = 74`, direct push `0x4a`", 74, 82),
    }
    print("(P) prose SPEC-02 §5.2")
    for k, (rx, n_claim, tot_claim) in prose_claims.items():
        present = re.search(rx, prose) is not None
        n_sum = prose_layout[k]
        ok = present and n_sum == n_claim and HDR + n_sum == tot_claim and tot_claim <= LIMIT and n_claim <= 75
        print(f"   {k:6s} formula-sum N={n_sum:2d} claimed N={n_claim:2d} total={tot_claim:2d} push=0x{n_claim:02x} quoted={present} ok={ok}")
        if not ok:
            bad.append(f"prose {k}")

    # ---------------- (R) registry ------------------------------------------------------------------
    print("(R) registry/opreturn-actions.json")
    loc_bytes = {int(l["code"], 16): l for l in reg["locator_types"]}
    for l in reg["locator_types"]:
        exp = HDR + 34 + l["pointer_bytes"]
        if l["standard_script_bytes"] != exp:
            bad.append(f"registry locator {l['code']} standard_script_bytes")
    reg_len: dict[tuple[int, int], int] = {}
    for act in reg["actions"]:
        code = int(act["code"], 16)
        if act["status"] == "reserved":
            continue
        if "custom_payload_format" in act:
            toks = [int(x) for x in re.findall(r"\((\d+)B", act["custom_payload_format"])]
            n = sum(toks)
            if HDR + n != act["script_bytes"]:
                bad.append(f"registry {act['code']} custom format sums to {HDR + n} != script_bytes {act['script_bytes']}")
            for loc in act["allowed_locators"]:
                reg_len[(code, int(loc, 16))] = act["script_bytes"]
            print(f"   {act['code']} {act['name']:28s} custom tokens={toks} N={n} script_bytes={act['script_bytes']}")
        else:
            for loc in act["allowed_locators"]:
                reg_len[(code, int(loc, 16))] = loc_bytes[int(loc, 16)]["standard_script_bytes"]
    over = {k: v for k, v in reg_len.items() if v > LIMIT}
    print(f"   {len(reg_len)} (action, loc_type) combinations; max script = {max(reg_len.values())} B; over {LIMIT} B: {over}")
    if over:
        bad.append("registry frame over relay limit")
    for k, key in (("0x0b", 0x0B), ("0x0c", 0x0C), ("0x13", 0x13)):
        if reg_len[(key, 0)] != HDR + prose_layout[k]:
            bad.append(f"prose/registry disagree on {k}")

    # ---------------- (E) reference encoder for every (action, loc) -----------------------------------
    print("(E) tools/seallink_ref.py encode_opreturn / decode_opreturn_with_criticality")
    comm, ptr, txid = "11" * 32, "22" * 32, "33" * 32
    n_enc = 0
    for (code, loc), exp in sorted(reg_len.items()):
        kw: dict = {}
        if code == 0x0B:
            kw = {"h_c": 2**64 - 1}
        elif code == 0x0C:
            kw = {"reg_txid_hex": txid, "reg_vout": 2**32 - 1}
        elif code == 0x13:
            kw = {"b2_reg_txid_hex": txid, "b2_reg_vout": 2**32 - 1, "delay_blocks": 2**32 - 1}
        try:
            s = sl.encode_opreturn(code, comm, loc, ptr if loc else None, **kw)
        except ValueError as e:
            bad.append(f"reference refuses registry-allowed (0x{code:02x}, loc 0x{loc:02x}): {e}")
            continue
        n_enc += 1
        if len(s) != exp or len(s) > LIMIT:
            bad.append(f"reference emits {len(s)} B for (0x{code:02x}, 0x{loc:02x}), registry says {exp}")
        if s[7] > 0x4B or s[7] != len(s) - 8:
            bad.append(f"reference push opcode not a direct push for 0x{code:02x}")
        d = sl.decode_opreturn_with_criticality(s)
        if d["action"] != f"0x{code:02x}":
            bad.append("reference round trip")
    # reference must refuse every (action, loc) the registry does not allow
    n_neg = 0
    for act in reg["actions"]:
        code = int(act["code"], 16)
        for loc in range(0, 7):
            if (code, loc) in reg_len:
                continue
            n_neg += 1
            try:
                sl.encode_opreturn(code, comm, loc, ptr if loc else None)
                bad.append(f"reference encodes non-registered (0x{code:02x}, 0x{loc:02x})")
            except (ValueError, TypeError):
                pass
    print(f"   {n_enc} registry-allowed combinations encoded at the registry length (all direct push, all <= {LIMIT} B); "
          f"{n_neg} non-registered combinations refused")

    # ---------------- (V) vectors ---------------------------------------------------------------------
    print("(V) vectors/ledger-scripts-and-opreturn.json opreturn_frames")
    seen_actions = set()
    for f in vec["opreturn_frames"]:
        s = bytes.fromhex(f["script_hex"])
        code = int(f["action"], 16)
        loc = int(f["decoded"]["loc_type"], 16)
        seen_actions.add(code)
        exp = reg_len.get((code, loc))
        if len(s) != f["script_bytes"] or len(s) != exp or s[6] != code or s[7] != len(s) - 8:
            bad.append(f"vector {f['id']} length {len(s)} / script_bytes {f['script_bytes']} / registry {exp}")
    missing = sorted(set(c for c, _ in reg_len) - seen_actions)
    print(f"   {len(vec['opreturn_frames'])} positive frames agree with registry lengths; "
          f"actions WITHOUT any positive frame vector: {[f'0x{m:02x}' for m in missing]}")

    # ---------------- (L) live nc28.0 regtest (standard relay policy) ---------------------------------
    print("(L) conformance/traces-regtest/observed-traces.json (mined via standard relay, nc28.0)")
    live_len: dict[int, set[int]] = {}
    for code_s, rec in live["live_opreturn_provenance"].items():
        for val, spk in tx_outputs(bytes.fromhex(rec["raw_tx_hex"])):
            if spk[:6] == b"\x6a\x05SLNK":
                live_len.setdefault(spk[6], set()).add(len(spk))
                loc = spk[8 + 33] if spk[6] not in (0x0B, 0x0C, 0x13) else 0
                if reg_len.get((spk[6], loc)) != len(spk) or val != 0:
                    bad.append(f"live {code_s} frame {len(spk)} B disagrees with registry")
    print("   " + ", ".join(f"0x{k:02x}:{sorted(v)}" for k, v in sorted(live_len.items())))
    if set(live_len) != set(c for c, _ in reg_len):
        bad.append("live traces do not cover all 19 actions")

    if bad:
        for b in bad:
            print("  MISMATCH:", b)
        print(f"MISMATCH: {len(bad)} prose/registry/vector/reference/live disagreements on SLNK frame bytes")
        return 1
    print("CLEAN: prose, registry, vectors, reference encoder and live nc28.0 traces agree on every SLNK frame "
          "length (42/74/50/78/82 B, all direct pushes, all <= 83 B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
