#!/usr/bin/env python3
"""DOCS PoC: two release documents still present the superseded 80-byte `0x13` wire layout as current.

Claim
-----
draft.19 (D19-DEC-2A) widened `0x13 VOLUNTARY_REBIND` to an 82-byte script / 74-byte payload with a 4-byte
`b2_reg_vout_le32` (spec/SPEC-02-ledger-and-names.md §5.2 "Exception 2", registry/opreturn-actions.json `0x13`
`script_bytes: 82`).  The live-evidence description and the operator guide of the same tag still say:

  * conformance/traces-regtest/README.md:25 (Trace 06): "80-byte self-describing `0x13` `OP_RETURN` (`72 B` payload:
    `cand_id[32] || b2_reg_txid[32] || b2_reg_vout[2] || delay_blocks[4] || loc_type=0x00`, `80 B <= 83 B` relayed
    live ...)" - a layout with a 2-byte vout and no version byte accounted for;
  * guides/GUIDE-01-custody-and-signers.md:56: cold observers follow "80-byte `0x13` `b2_reg_txid`/`b2_reg_vout`
    payloads";
  * the ADR that records the decision is still named `ADR-021-80-byte-self-describing-0x13-...md`.

The recorded evidence itself (`observed-traces.json`, integrity-pinned by SHA256SUMS) contains an 82-byte frame, so
the README contradicts both the normative text and the artifact it documents.  A legacy 80-byte frame is refused by
the reference (`CHAIN_FRAME_INVALID`), so an implementer building Trace 06 from the README produces invalid frames.
The same README also mis-states two per-trace verdict counts.

Scenario: mechanical - quote the three documents, decode the Trace 06 raw transaction recorded in the evidence, and
build both layouts with the reference encoder/decoder.
"""
import argparse
import json
import pathlib
import re
import struct
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402


def cite(rel: str, pat: str, before: int = 40, after: int = 230) -> int:
    hits = 0
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        for m in re.finditer(pat, line):
            print(f"  {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            hits += 1
    return hits


print("== Normative layout (draft.19)")
n1 = cite("spec/SPEC-02-ledger-and-names.md", r"Exception 2 — Action `0x13`", 0, 190)
n2 = cite("spec/SPEC-02-ledger-and-names.md", r"<b2_reg_vout_le32:4B>", 70, 60)
reg = json.loads((ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8"))
a13 = next(a for a in reg["actions"] if a["code"] == "0x13")
reg_lines = (ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8").splitlines()
ln13 = next(i for i, l in enumerate(reg_lines, 1) if '"name": "VOLUNTARY_REBIND"' in l)
print(f"  registry/opreturn-actions.json:{ln13}: script_bytes={a13['script_bytes']} custom_payload_format={a13['custom_payload_format']}")

print("== Documents of the same tag that still describe the 80-byte layout as current")
s1 = cite("conformance/traces-regtest/README.md", r"\*\*80-byte self-describing `0x13` `OP_RETURN`", 0, 215)
s2 = cite("guides/GUIDE-01-custody-and-signers.md", r"80-byte `0x13` `b2_reg_txid`/`b2_reg_vout` payloads", 60, 40)
adr_name = [p.name for p in (ROOT / "decisions").glob("ADR-021-*.md")][0]
print(f"  decisions/{adr_name}  <- file name (title inside says '82-Byte')")

print("== The evidence the README documents")
obs = json.loads((ROOT / "conformance" / "traces-regtest" / "observed-traces.json").read_text(encoding="utf-8"))
t6 = obs["trace_06_voluntary_rebind_0x13_and_alien_p2pkh_hijack"]
raw = bytes.fromhex(t6["t_rebind_raw_hex"])
idx = raw.find(bytes.fromhex("6a05534c4e4b13"))
script_len = raw[idx - 1]
push = raw[idx + 7]
payload = raw[idx + 8: idx + 8 + push]
ver = payload[0]
cand, regtxid = payload[1:33], payload[33:65]
vout_le32, delay_le32 = struct.unpack("<II", payload[65:73])
loc = payload[73]
print(f"  conformance/traces-regtest/observed-traces.json: t_rebind_0x13_spk_bytes={t6['t_rebind_0x13_spk_bytes']}")
print(f"  decoded T_rebind {t6['t_rebind_txid'][:16]}...: script_len={script_len} push=0x{push:02x} ({push} B payload) "
      f"version=0x{ver:02x} b2_reg_vout_le32={vout_le32} delay_blocks_le32={delay_le32} loc_type=0x{loc:02x}")

print("== Reference encoder / decoder on both layouts")
new_frame = sl.encode_opreturn(0x13, cand.hex(), b2_reg_txid_hex=regtxid.hex(), b2_reg_vout=vout_le32, delay_blocks=delay_le32)
legacy_payload = b"\x01" + cand + regtxid + struct.pack("<H", vout_le32) + struct.pack("<I", delay_le32) + b"\x00"
legacy_frame = bytes.fromhex("6a05534c4e4b13") + bytes([len(legacy_payload)]) + legacy_payload
print(f"  seallink_ref.encode_opreturn(0x13, ...) -> {len(new_frame)} bytes (equals on-chain frame: {new_frame == raw[idx:idx + script_len]})")
try:
    dec_legacy = sl.decode_opreturn(legacy_frame)
    legacy_res = f"decoded?! {dec_legacy}"
    legacy_rejected = False
except ValueError as e:
    legacy_res = f"ValueError({e})"
    legacy_rejected = True
print(f"  README-layout frame (version||cand[32]||txid[32]||vout[2]||delay[4]||loc) = {len(legacy_frame)} bytes / "
      f"{len(legacy_payload)} B payload -> seallink_ref.decode_opreturn: {legacy_res}")

print("== Per-trace verdict counts: README vs evidence")
readme = (ROOT / "conformance" / "traces-regtest" / "README.md").read_text(encoding="utf-8").splitlines()
count_mismatch = []
for key, label in (("trace_07_transparency_log_0x14_gatekeeper_and_real_mined_spv", "Trace 07"),
                   ("trace_08_draft17_csv65535_cred0x14_0x0b_sets_fido2_spv", "Trace 08"),
                   ("trace_09_draft18_19of19_opcodes_stopcoin_handover_migration_aborted0x13", "Trace 09")):
    n_obs = len(obs[key]["verdicts"])
    row_no, row = next((i, l) for i, l in enumerate(readme, 1) if l.startswith(f"| **{label}**"))
    m = re.search(r"\(\*\*(\d+) live verdicts\*\*", row)
    n_doc = int(m.group(1))
    print(f"  conformance/traces-regtest/README.md:{row_no}: {label} says {n_doc} live verdicts; observed-traces.json has {n_obs}")
    if n_doc != n_obs:
        count_mismatch.append(label)

ok = (n1 and n2 and s1 and s2 and a13["script_bytes"] == 82 and script_len == 82 and push == 74 and len(new_frame) == 82
      and len(legacy_frame) == 80 and legacy_rejected and "80-byte" in adr_name)
if ok:
    print(f"CONFIRMED: traces-regtest/README.md (Trace 06) and GUIDE-01 §2 describe an 80-byte/72B/uint16-vout 0x13 frame while "
          f"SPEC-02 §5.2, the registry, the reference and the recorded evidence are 82-byte/74B/uint32-vout (README-layout frame "
          f"is refused); README per-trace verdict counts also stale for {count_mismatch}")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
