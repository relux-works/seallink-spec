#!/usr/bin/env python3
"""Tier-2 SPV probes (PROFILE-artifact-v1 §3) for draft.16 findings B5 (MTP context) and H1 (bootstrap / work).

Offline and deterministic. Inputs:
  * genuine Namecoin mainnet headers 0-12, 4999, 5000 (fixtures/namecoin-mainnet-headers.json), re-verified
    here before use (double-SHA256, prev-hash linkage, pinned genesis, PoW, Core mediantime, chainwork deltas);
  * the real mined nc28.0 regtest Trace 07 fixture shipped in the checkout
    (conformance/traces-regtest/trace-07-tier2-spv-fixture.json). Only the tip-expiry scenario appends
    synthetic regtest headers (trivial regtest PoW) after the real mined header 661, and says so.

Every scenario records verdict/code, the deciding `return` line of verify_tier2_name_history_page and the
source line evaluated just before it, plus every MTP comparison actually executed (height, window length,
median). Mainnet medians are compared with Namecoin Core's own `mediantime` of the parent header.
"""
from __future__ import annotations

import copy
import hashlib
import inspect
import json
import re
import struct
import sys
from typing import Any, Callable

from _common import GENESIS_MAIN, HERE, Repo, main_for

FIXTURE = HERE.parent / "fixtures" / "namecoin-mainnet-headers.json"
T7_FIXTURE = "conformance/traces-regtest/trace-07-tier2-spv-fixture.json"
MAIN_TEMPLATE_CASE = "d16-b09-tier2-mainnet-height0-exact-work-admit"


# ---------------------------------------------------------------- independent consensus primitives
def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def bits_target(bits: int) -> int:
    exp, mant = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("negative compact target")
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


def block_proof(bits: int) -> int:
    """Core GetBlockProof: (~target / (target + 1)) + 1 == 2**256 // (target + 1)."""
    return (1 << 256) // (bits_target(bits) + 1)


def core_mtp(times_ending_at_h: list[int]) -> int:
    """Core CBlockIndex::GetMedianTimePast: sort up to 11 ancestor times (fewer near genesis), take [n / 2]."""
    w = sorted(times_ending_at_h[-11:])
    return w[len(w) // 2]


def hdr_fields(raw: bytes) -> dict[str, int]:
    ver, = struct.unpack("<I", raw[0:4])
    t, bits, nonce = struct.unpack("<III", raw[68:80])
    return {"version": ver, "time": t, "bits": bits, "nonce": nonce}


# ---------------------------------------------------------------- fixture verification
def load_mainnet(r: Repo) -> tuple[dict[int, dict], dict[str, Any]]:
    d = json.loads(FIXTURE.read_text())
    hs = {int(h["h"]): h for h in d["headers"]}
    spec02 = (r.root / "spec/SPEC-02-ledger-and-names.md").read_text()
    m = re.search(r"`main`: genesis `([0-9a-f]{64})`", spec02)
    pinned = m.group(1) if m else None
    times: list[int] = []
    rep: dict[str, Any] = {"spec02_pinned_main_genesis": pinned, "heights_checked": []}
    for k in range(13):
        raw = bytes.fromhex(hs[k]["hex"])
        f = hdr_fields(raw)
        h = dsha(raw)[::-1].hex()
        assert len(raw) == 80 and h == hs[k]["hash"], k
        if k == 0:
            assert h == GENESIS_MAIN == pinned, "genesis mismatch"
        else:
            assert raw[4:36][::-1].hex() == hs[k - 1]["hash"], k
        assert f["time"] == hs[k]["time"] and f"{f['bits']:08x}" == hs[k]["bits"], k
        assert not f["version"] & 0x100, "pre-AuxPoW header expected"
        assert int.from_bytes(dsha(raw), "little") <= bits_target(f["bits"]), k
        times.append(f["time"])
        assert core_mtp(times) == hs[k]["mediantime"], k
        prev_cw = int(hs[k - 1]["chainwork"], 16) if k else 0
        assert int(hs[k]["chainwork"], 16) - prev_cw == block_proof(f["bits"]), k
        rep["heights_checked"].append(k)
    d5000 = int(hs[5000]["chainwork"], 16) - int(hs[4999]["chainwork"], 16)
    assert d5000 == block_proof(int(hs[5000]["bits"], 16))
    rep.update(
        all_checks_pass=True,
        checks=[
            "dsha256(header)==hash",
            "prev-hash linkage 0..12",
            "hash(0)==GENESIS_MAIN==SPEC-02 pin",
            "PoW<=target(bits)",
            "mediantime==Core GetMedianTimePast",
            "chainwork(h)-chainwork(h-1)==GetBlockProof(bits_h) for 0..12 and 5000",
        ],
        chainwork_4999=hs[4999]["chainwork"],
        chainwork_5000=hs[5000]["chainwork"],
    )
    return hs, rep


# ---------------------------------------------------------------- tracing the code under test
class Trace:
    """Record executed MTP comparisons and the deciding return inside verify_tier2_name_history_page."""

    def __init__(self, r: Repo) -> None:
        fn = r.sv.Tier1Verifier.verify_tier2_name_history_page
        self.code = fn.__code__
        src, start = inspect.getsourcelines(fn)
        self.src = {start + i: s.strip() for i, s in enumerate(src)}
        self.mtp_line = next(n for n, s in self.src.items() if s.startswith("if ntime <= win[len(win) // 2]"))

    def run(self, call: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
        mtp: list[dict[str, int]] = []
        lines: list[int] = []
        ret: list[int] = []

        def tr(frame, event, arg):  # noqa: ANN001
            if frame.f_code is not self.code:
                return None
            if event == "line":
                lines.append(frame.f_lineno)
                if frame.f_lineno == self.mtp_line:
                    w = frame.f_locals["win"]
                    mtp.append(
                        {"height": frame.f_locals["h_num"], "ntime": frame.f_locals["ntime"], "window_len": len(w), "median": w[len(w) // 2]}
                    )
            elif event == "return":
                ret.append(frame.f_lineno)
            return tr

        prior = sys.gettrace()
        sys.settrace(tr)
        try:
            res = call()
        finally:
            sys.settrace(prior)
        rl = ret[-1] if ret else None
        before = None
        for ln in reversed(lines[:-1] if lines and lines[-1] == rl else lines):
            if self.src.get(ln, "") not in (")", "):", ""):
                before = ln
                break
        return res, {
            "verdict": res.verdict,
            "code": res.refusal_code,
            "decided_at": f"tools/seallink_verifier.py:{rl}",
            "condition_line": f"tools/seallink_verifier.py:{before}" if before else None,
            "condition": self.src.get(before) if before else None,
            "mtp_checks": mtp,
        }


def verifier(r: Repo, network: str, genesis: str):
    return r.sv.Tier1Verifier(
        pinned_network=network,
        pinned_genesis=genesis,
        enabled_modules=["core", "artifact-notarization"],
        enforce_schemas=True,
        require_jsonschema=True,
    )


# ---------------------------------------------------------------- mainnet scenarios (genuine headers)
class Main:
    def __init__(self, r: Repo) -> None:
        self.r = r
        self.hs, self.fixture_report = load_mainnet(r)
        self.v = verifier(r, "main", GENESIS_MAIN)
        self.t = Trace(r)
        i = r.case_inputs(MAIN_TEMPLATE_CASE)
        self.tpl = i["page"]
        self.tpl.pop("next_header_checkpoint", None)  # recomputed by the verifier; optional with cursor fields
        self.pol = i["expected_owner_policy"]
        self.cursor = i["expected_cursor"]
        self.now = self.hs[12]["time"] + 3600

    def times(self, lo: int, hi: int) -> list[int]:
        return [self.hs[k]["time"] for k in range(lo, hi + 1)]

    def ckpt(self, h: int, r11: list[int] | None = None) -> dict[str, Any]:
        return {
            "height": h,
            "block_hash": self.hs[h]["hash"],
            "nbits_hex": self.hs[h]["bits"],
            "epoch_start_time": self.hs[0]["time"],  # first retarget (H=2016) uses nHeightFirst = 0
            "recent_11_times": r11 if r11 is not None else self.times(max(0, h - 10), h),
        }

    def page(self, lo: int, hi: int) -> dict[str, Any]:
        p = copy.deepcopy(self.tpl)
        p["headers"] = [{"height": k, "header_hex": self.hs[k]["hex"]} for k in range(lo, hi + 1)]
        return p

    def run(self, lo, hi, *, tc=None, ec="default", now="default", minwork=0, page=None) -> tuple[Any, dict]:
        p = page if page is not None else self.page(lo, hi)
        ecv = copy.deepcopy(self.cursor) if ec == "default" else ec
        nowv = self.now if now == "default" else now
        res, o = self.t.run(
            lambda: self.v.verify_tier2_name_history_page(
                p, self.pol, trusted_checkpoint=tc, expected_cursor=ecv, current_time=nowv, minimum_chainwork=minwork
            )
        )
        for c in o["mtp_checks"]:  # Core compares time(H) > MTP(H-1)
            c["core_mediantime_parent"] = self.hs[c["height"] - 1]["mediantime"]
            c["core_exact"] = c["median"] == c["core_mediantime_parent"]
        o["page_heights"] = [lo, hi]
        return res, o


def _mtp_summary(o: dict) -> dict:
    return {
        "n_mtp_checks": len(o["mtp_checks"]),
        "all_core_exact": all(c.get("core_exact") for c in o["mtp_checks"]) if o["mtp_checks"] else None,
        "window_lens": [c["window_len"] for c in o["mtp_checks"]],
    }


def mainnet_fixture(r: Repo) -> dict:
    return Main(r).fixture_report


def b5_mtp_context(r: Repo) -> dict:
    """B5: mature checkpoint needs the full 11-time window; near genesis min(h+1,11); medians must be Core-exact."""
    m = Main(r)
    out: dict[str, Any] = {}
    full = m.ckpt(10)
    _, o = m.run(10, 12, tc=full)
    out["mature_h10_full_11"] = {**o, **_mtp_summary(o)}
    for label, r11 in (
        ("mature_h10_only_1_time", m.times(10, 10)),
        ("mature_h10_10_times", m.times(1, 10)),
        ("mature_h10_12_times", [m.hs[0]["time"]] + m.times(0, 10)),
        ("mature_h10_last_time_wrong", m.times(0, 9) + [m.hs[10]["time"] + 1]),
    ):
        _, o = m.run(10, 12, tc=m.ckpt(10, r11))
        out[label] = {**o, "recent_11_times_len": len(r11)}
    _, o = m.run(11, 12, tc=m.ckpt(11))
    out["mature_h11_full_11"] = {**o, **_mtp_summary(o)}
    # near genesis: checkpoint h=5 requires exactly 6 times (Core shorter window), windows grow 6..11
    _, o = m.run(5, 12, tc=m.ckpt(5))
    out["near_genesis_h5_exact_6"] = {**o, **_mtp_summary(o)}
    for label, r11 in (("near_genesis_h5_short_5", m.times(1, 5)), ("near_genesis_h5_long_7", [m.hs[0]["time"]] + m.times(0, 5))):
        _, o = m.run(5, 12, tc=m.ckpt(5, r11))
        out[label] = {**o, "recent_11_times_len": len(r11)}
    _, o = m.run(0, 12, tc=m.ckpt(0))
    out["genesis_checkpoint_h0_page_0_12"] = {**o, **_mtp_summary(o)}
    # the median is really executed with the supplied context: median == time(11) must refuse, time(11)-1 admits
    t10, t11 = m.hs[10]["time"], m.hs[11]["time"]
    _, o = m.run(10, 12, tc=m.ckpt(10, [t11] * 10 + [t10]))
    out["median_eq_next_time_refuse"] = {**o, "supplied_median": t11, "next_header_time": t11}
    _, o = m.run(10, 12, tc=m.ckpt(10, [t11 - 1] * 10 + [t10]))
    out["median_next_time_minus_1_admit"] = {**o, "supplied_median": t11 - 1, "next_header_time": t11}
    return out


def nonregtest_genesis_mode(r: Repo) -> dict:
    """Single-page genesis sync on main: without checkpoint (refused) vs with a height-0 checkpoint (record)."""
    m = Main(r)
    cw12 = int(m.hs[12]["chainwork"], 16)
    out: dict[str, Any] = {}
    _, out["main_page_0_12_no_checkpoint"] = m.run(0, 12, tc=None)
    _, out["main_page_0_12_no_checkpoint_min_work_set"] = m.run(0, 12, tc=None, minwork=cw12)
    _, out["main_missing_current_time"] = m.run(10, 12, tc=m.ckpt(10), now=None)
    _, out["main_future_time_plus_7201"] = m.run(10, 12, tc=m.ckpt(10), now=m.hs[12]["time"] - 7201)
    _, out["main_future_time_exact_7200"] = m.run(10, 12, tc=m.ckpt(10), now=m.hs[12]["time"] - 7200)
    res, o = m.run(0, 1, tc=m.ckpt(0), minwork=0)
    out["main_genesis_checkpoint_page_0_1_default_min_work"] = {
        **o,
        "page_work": block_proof(int(m.hs[0]["bits"], 16)) + block_proof(int(m.hs[1]["bits"], 16)),
        "result_detail_keys": sorted((res.details or {}).keys()),
    }
    out["published_vector_admitting_height0_checkpoint_on_main"] = {
        "case": MAIN_TEMPLATE_CASE,
        "expected_verdict": r.security_cases[MAIN_TEMPLATE_CASE]["expected_verdict"],
        "trusted_checkpoint_height": r.security_cases[MAIN_TEMPLATE_CASE]["inputs"]["trusted_checkpoint"]["height"],
        "minimum_chainwork": r.security_cases[MAIN_TEMPLATE_CASE]["inputs"]["minimum_chainwork"],
    }
    return out


def h1_work_semantics(r: Repo) -> dict:
    """H1: is any cumulative work floor expressible across pages? (minimum_chainwork is per page; not carried)."""
    m = Main(r)
    cw2 = int(m.hs[2]["chainwork"], 16)  # Core cumulative chainwork at height 2 (3 blocks)
    out: dict[str, Any] = {"core_cumulative_chainwork_h2": cw2}
    _, out["page_0_2_min_cw2"] = m.run(0, 2, tc=m.ckpt(0), minwork=cw2)
    res01, out["page_0_1_min_cw2"] = m.run(0, 1, tc=m.ckpt(0), minwork=cw2)
    res01b, out["page_0_1_min_0"] = m.run(0, 1, tc=m.ckpt(0), minwork=0)
    nhc = (res01b.details or {}).get("next_header_checkpoint")
    out["nhc_from_page_0_1"] = nhc
    out["nhc_carries_chainwork"] = bool(nhc and any("work" in k for k in nhc))
    _, out["page_1_2_from_nhc_min_cw2"] = m.run(1, 2, tc=nhc, minwork=cw2)
    _, out["page_1_2_from_nhc_min_0"] = m.run(1, 2, tc=nhc, minwork=0)
    cw4999, cw5000 = int(m.hs[4999]["chainwork"], 16), int(m.hs[5000]["chainwork"], 16)
    out["max_first_page_work_from_genesis_lt_core_cw5000"] = cw4999 < cw5000
    out["max_headers_per_page_schema"] = 5000
    return out


def continuation(r: Repo) -> dict:
    """Two genuine pages 10..11 -> 11..12 carried by verifier outputs (next_header_checkpoint, next_cursor)."""
    m = Main(r)
    out: dict[str, Any] = {}
    single, o1 = m.run(10, 12, tc=m.ckpt(10))
    out["single_page_10_12"] = {**o1, **_mtp_summary(o1)}
    ra, oa = m.run(10, 11, tc=m.ckpt(10))
    out["page_a_10_11"] = {**oa, **_mtp_summary(oa)}
    nhc_a = ra.details["next_header_checkpoint"]
    nc_a = ra.details.get("next_cursor")
    out["page_a_returned"] = {"next_header_checkpoint": nhc_a, "next_cursor": nc_a}
    rb, ob = m.run(11, 12, tc=nhc_a, ec=nc_a)
    out["page_b_11_12_carried"] = {**ob, **_mtp_summary(ob)}
    out["two_pages_equal_single_page"] = (
        rb.verdict == single.verdict == "ADMIT"
        and rb.details["next_header_checkpoint"] == single.details["next_header_checkpoint"]
        and rb.details["verified_tip_height"] == single.details["verified_tip_height"]
        and [c["median"] for c in oa["mtp_checks"] + ob["mtp_checks"]] == [c["median"] for c in o1["mtp_checks"]]
    )
    _, out["page_b_expected_cursor_missing"] = m.run(11, 12, tc=nhc_a, ec=None)
    bad = {**copy.deepcopy(nc_a), "txid": "11" * 32}
    _, out["page_b_expected_cursor_wrong_txid"] = m.run(11, 12, tc=nhc_a, ec=bad)
    bad_h = {**copy.deepcopy(nc_a), "height": 1}
    _, out["page_b_expected_cursor_wrong_height"] = m.run(11, 12, tc=nhc_a, ec=bad_h)
    _, out["page_b_checkpoint_wrong_hash"] = m.run(11, 12, tc={**nhc_a, "block_hash": m.hs[10]["hash"]}, ec=nc_a)
    _, out["page_b_without_checkpoint"] = m.run(11, 12, tc=None, ec=nc_a)
    pg = m.page(10, 11)
    pg["next_header_checkpoint"] = {**nhc_a, "recent_11_times": nhc_a["recent_11_times"][:-1] + [nhc_a["recent_11_times"][-1] + 1]}
    _, out["page_a_presenter_nhc_tampered"] = m.run(10, 11, tc=m.ckpt(10), page=pg)
    return out


# ---------------------------------------------------------------- regtest Trace 07 (real mined nc28.0)
class T7:
    def __init__(self, r: Repo) -> None:
        self.r = r
        self.fx = json.loads((r.root / T7_FIXTURE).read_text())
        self.v = verifier(r, "regtest", self.fx["genesis"])
        self.t = Trace(r)
        self.pol0 = self.fx["expected_initial_owner_policy"]
        self.tc = self.fx["trusted_checkpoint"]
        # Core-exact medians: real times 641..651 (checkpoint window) + real header times 652..661
        hdr_t = {h["height"]: hdr_fields(bytes.fromhex(h["header_hex"]))["time"] for h in self.fx["full_page"]["headers"]}
        self.times = dict(zip(range(651 - len(self.tc["recent_11_times"]) + 1, 652), self.tc["recent_11_times"]))
        self.times.update(hdr_t)

    def core_mtp_parent(self, h: int) -> int | None:
        ks = [k for k in range(h - 11, h) if k in self.times]
        return core_mtp([self.times[k] for k in ks]) if len(ks) == 11 else None

    def run(self, page, pol=None, *, tc="default", ec=None) -> tuple[Any, dict]:
        tcv = copy.deepcopy(self.tc) if tc == "default" else tc
        res, o = self.t.run(
            lambda: self.v.verify_tier2_name_history_page(page, pol or self.pol0, trusted_checkpoint=tcv, expected_cursor=ec)
        )
        for c in o["mtp_checks"]:
            cm = self.core_mtp_parent(c["height"])
            c["core_mtp_parent"], c["core_exact"] = cm, (None if cm is None else c["median"] == cm)
        o["details_summary"] = (
            {
                "final_owner_policy": (res.details or {}).get("final_owner_policy"),
                "n_verified_updates": len((res.details or {}).get("verified_updates", [])),
                "owner_authored": [u["owner_authored"] for u in (res.details or {}).get("verified_updates", [])],
                "verified_tip_height": (res.details or {}).get("verified_tip_height"),
                "has_next_cursor": "next_cursor" in (res.details or {}),
            }
            if res.verdict == "ADMIT"
            else None
        )
        return res, o


def _mine_regtest(prev_hash_hex: str, prev_time: int, label: str) -> bytes:
    """Synthetic regtest header (nVersion 0x00010004: chain_id 1, base 4, no AuxPoW; bits 0x207fffff)."""
    ver, bits, merkle = 0x00010004, 0x207FFFFF, hashlib.sha256(label.encode()).digest()
    t = prev_time + 60
    for nonce in range(1 << 20):
        hdr = struct.pack("<I", ver) + bytes.fromhex(prev_hash_hex)[::-1] + merkle + struct.pack("<III", t, bits, nonce)
        if int.from_bytes(dsha(hdr), "little") <= bits_target(bits):
            return hdr
    raise RuntimeError("no nonce")


def regtest_trace07(r: Repo) -> dict:
    """Real mined Trace 07: positive paths, FIRSTUPDATE on page 1, header-only page 1, cursor, tip expiry, genesis mode."""
    t7 = T7(r)
    fx = t7.fx
    out: dict[str, Any] = {
        "fixture": T7_FIXTURE,
        "full_page_update_heights": [u["block_height"] for u in fx["full_page"]["updates"]],
        "full_page_header_heights": [fx["full_page"]["headers"][0]["height"], fx["full_page"]["headers"][-1]["height"]],
    }
    res, o = t7.run(copy.deepcopy(fx["full_page"]))
    out["full_page_with_checkpoint"] = {
        **o,
        "matches_expected_owner_authored": (o["details_summary"] or {}).get("owner_authored") == fx["expected_owner_authored"],
        "matches_expected_final_owner_policy": (o["details_summary"] or {}).get("final_owner_policy") == fx["expected_final_owner_policy"],
    }
    r1, o1 = t7.run(copy.deepcopy(fx["page_1"]))
    out["page_1_with_checkpoint"] = o1
    nhc1, nc1 = r1.details["next_header_checkpoint"], r1.details.get("next_cursor")
    r2, o2 = t7.run(copy.deepcopy(fx["page_2"]), tc=nhc1, ec=nc1)
    out["page_2_carried"] = {**o2, "final_matches_expected": r2.details and r2.details.get("final_owner_policy") == fx["expected_final_owner_policy"]}
    _, out["page_2_expected_cursor_missing"] = t7.run(copy.deepcopy(fx["page_2"]), tc=nhc1, ec=None)
    # page 1 that starts with OP_NAME_UPDATE (FIRSTUPDATE dropped)
    p = copy.deepcopy(fx["page_1"])
    p["updates"] = p["updates"][1:]
    _, out["page_1_without_firstupdate"] = t7.run(p)
    # page 1 header-only bridging (updates == [], has_more == true): PROFILE-artifact-v1 §3 says MUST refuse
    hp = copy.deepcopy(fx["page_1"])
    hp["updates"] = []
    hp.pop("next_cursor", None)
    hp["next_header_checkpoint"] = copy.deepcopy(nhc1)
    _, out["page_1_header_only_correct_policy"] = t7.run(copy.deepcopy(hp))
    # unrelated but valid compressed secp256k1 point (the generator G): nobody's key in the fixture
    stranger = {"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
    _, out["page_1_header_only_unrelated_expected_policy"] = t7.run(copy.deepcopy(hp), pol=stranger)
    out["page_1_header_only_unrelated_expected_policy"]["unrelated_policy"] = stranger
    # regtest without trusted_checkpoint (no anchor): allowed? and how wide are the MTP windows?
    _, out["regtest_full_page_no_checkpoint"] = t7.run(copy.deepcopy(fx["full_page"]), tc=None)
    out["regtest_full_page_no_checkpoint"]["mtp_window_lens"] = [c["window_len"] for c in out["regtest_full_page_no_checkpoint"]["mtp_checks"]]
    # tip expiry: real mined 651..661 + synthetic regtest headers 662..(661+30); last update at 661, D = 30
    last_u = fx["full_page"]["updates"][-1]["block_height"]
    base = copy.deepcopy(fx["full_page"])
    prev_hash = dsha(bytes.fromhex(base["headers"][-1]["header_hex"]))[::-1].hex()
    prev_t = hdr_fields(bytes.fromhex(base["headers"][-1]["header_hex"]))["time"]
    ext = []
    for h in range(base["headers"][-1]["height"] + 1, last_u + 30 + 1):
        raw = _mine_regtest(prev_hash, prev_t, f"spv-probe-{h}")
        ext.append({"height": h, "header_hex": raw.hex()})
        prev_hash, prev_t = dsha(raw)[::-1].hex(), hdr_fields(raw)["time"]
    for tip in (last_u + 29, last_u + 30):
        pg = copy.deepcopy(base)
        pg["headers"] = base["headers"] + [e for e in ext if e["height"] <= tip]
        _, oo = t7.run(pg)
        oo.pop("mtp_checks")
        out[f"tip_expiry_tip_{tip}_last_update_{last_u}"] = {**oo, "synthetic_headers_appended": sum(1 for e in ext if e["height"] <= tip)}
    return out


if __name__ == "__main__":
    main_for(
        {
            "mainnet_fixture": mainnet_fixture,
            "b5_mtp_context": b5_mtp_context,
            "nonregtest_genesis_mode": nonregtest_genesis_mode,
            "h1_work_semantics": h1_work_semantics,
            "continuation": continuation,
            "regtest_trace07": regtest_trace07,
        },
        __doc__,
    )
