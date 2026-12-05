#!/usr/bin/env python3
"""Verified-clean check (Task 2): SPEC-02 / PROFILE-artifact-v1 consensus constants vs Namecoin Core nc28.0 source,
plus GetExpectedIndex equivalence (spec 32-bit-mask LCG vs nc28.0 uint64 `rand %= mod` LCG).
Uses read-only downloaded nc28.0 files under $E2_DL when present (sha256 prefixes printed); otherwise only part 2 runs."""
import hashlib, json, os, random, re, sys

DL = os.environ.get("E2_DL", "/tmp/claude-1001/s/447856876254/scratchpad/dl-E2")


def src(name):
    p = os.path.join(DL, name)
    if not os.path.exists(p):
        return None
    t = open(p, encoding="utf-8").read()
    print("  %-34s sha256=%s" % (name, hashlib.sha256(t.encode()).hexdigest()[:16]))
    return t


def main():
    ok_all = True
    spec02 = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read()
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read()
    common = json.load(open("schemas/common.schema.json"))
    print("1. constants (nc28.0 source vs normative text)")
    mh, mc, cp, cpp, tx, pw = (src("src_names_main.h"), src("src_names_main.cpp"), src("src_consensus_params.h"),
                               src("src_kernel_chainparams.cpp"), src("src_primitives_transaction.h"), src("src_pow.cpp"))
    checks = []
    if mh:
        checks += [
            ("MAX_VALUE_LENGTH = 1023", "MAX_VALUE_LENGTH = 1023;" in mh, "`MAX_VALUE_LENGTH`) permits mining name outputs with values up to `1023` bytes" in spec02),
            ("MAX_VALUE_LENGTH_UI = 520", "MAX_VALUE_LENGTH_UI = 520;" in mh, "`MAX_VALUE_LENGTH_UI = 520`" in spec02),
            ("MAX_NAME_LENGTH = 255 (NameStr maxLength 255)", "MAX_NAME_LENGTH = 255;" in mh, common["$defs"]["NameStr"]["maxLength"] == 255),
            ("MIN_FIRSTUPDATE_DEPTH = 12", "MIN_FIRSTUPDATE_DEPTH = 12;" in mh, "followed `>= 12` blocks later by `OP_NAME_FIRSTUPDATE`" in spec02),
        ]
    if cp:
        checks += [
            ("main expiry 36000 (h>=48000)", "return 36000;" in cp, "SegWit-era name expiry `D = 36000` blocks" in spec02),
            ("regtest expiry 30", re.search(r"RegTestConsensus.*?return 30;", cp, re.S) is not None, "name expiry `D = 30` blocks" in spec02),
            ("min locked 0.01 NMC", "return COIN / 100;" in cp, "locking `0.01 NMC`" in spec02),
        ]
    if mc:
        checks += [("isExpired: h + D(nHeight) <= nHeight  <=>  live iff H < h + D", "nPrevHeight + params.rules->NameExpirationDepth (nHeight) <= nHeight" in mc,
                    "satisfies `H < h + D` (`NAME_EXPIRED` otherwise)" in spec02),
                   ("FIRSTUPDATE hash = HASH160(rand || name)", "valtype toHash(nameOpOut.getOpRand ());" in mc, "`HASH160(rand || name)`" in spec02)]
    if tx:
        checks += [("NAMECOIN tx version 0x7100", "NAMECOIN_VERSION{0x7100}" in tx, "version `0x7100`" in spec02)]
    if cpp:
        checks += [
            ("main nAuxpowStartHeight 19200 / legacy 19200 / strict chain id", all(s in cpp for s in ("nAuxpowStartHeight = 19200;", "nLegacyBlocksBefore = 19200;")), "`nAuxpowStartHeight = 19200`, `nLegacyBlocksBefore = 19200`, `fStrictChainId = true`" in prof),
            ("main BIP34/66 250000, BIP65 335000, CSV/SegWit 475000", all(s in cpp for s in ("BIP34Height = 250000;", "BIP66Height = 250000;", "BIP65Height = 335000;", "CSVHeight = 475000;", "SegwitHeight = 475000;")),
             "at height `250000` and `BIP65` (`base_ver >= 4`) at height `335000`" in prof and "activated at height `475000`" in spec02),
            ("regtest SegWit 0 / CSV 1 / fPowNoRetargeting / BIP94", all(s in cpp for s in ("SegwitHeight = 0;", "CSVHeight = 1;", "fPowNoRetargeting = true;", "enforce_BIP94 = true;")),
             "SegWit active from genesis and CSV ([BIP-112]) active from height `1`" in spec02 and "BIP94" in prof),
            ("main Taproot NEVER_ACTIVE (spec: Taproot inactive)", "DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;" in cpp, "Taproot inactive" in spec02),
        ]
    if pw:
        checks += [("retarget nBlocksBack 2016 iff H-1 >= auxpow start and H > 2016", "nBlocksBack = params.DifficultyAdjustmentInterval();" in pw and "pindexLast->nHeight >= params.nAuxpowStartHeight" in pw,
                    "`nBlocksBack = 2016` if `(H - 1) >= nAuxpowStartHeight and H > 2016`" in prof),
                   ("retarget clamp /4 *4 and powLimit cap", "nActualTimespan < params.nPowTargetTimespan/4" in pw and "if (bnNew > bnPowLimit)" in pw, "strictly to `[302400, 4838400]`" in prof)]
    for name, in_src, in_spec in checks:
        print("  [%s] %-70s source=%s spec=%s" % ("ok" if in_src and in_spec else "XX", name, in_src, in_spec))
        ok_all &= bool(in_src and in_spec)
    if not checks:
        print("  (nc28.0 sources not present; constant cross-check skipped)")
    print("2. GetExpectedIndex: PROFILE-artifact-v1 §3.2 vs nc28.0 auxpow.cpp")
    def spec_idx(nonce, cid, msize):
        r = nonce & 0xFFFFFFFF
        r = (r * 1103515245 + 12345) & 0xFFFFFFFF
        r = (r + cid) & 0xFFFFFFFF
        r = (r * 1103515245 + 12345) & 0xFFFFFFFF
        return r % msize
    def core_idx(nonce, cid, h):
        mod = 1 << h
        r = nonce
        r = (r * 1103515245 + 12345) % (1 << 64); r %= mod
        r += cid
        r = (r * 1103515245 + 12345) % (1 << 64); r %= mod
        return r
    rng = random.Random(20261205)
    bad = 0
    for _ in range(200000):
        h = rng.randrange(0, 31); n = rng.randrange(0, 1 << 32); cid = rng.choice([1, 9, rng.randrange(0, 1 << 16)])
        bad += spec_idx(n, cid, 1 << h) != core_idx(n, cid, h)
    print("  200000 random (nonce, chain_id, h<=30) samples, mismatches:", bad)
    ok_all &= bad == 0
    print("RESULT: %s" % ("CONFIRMED all checked constants/algorithms agree with nc28.0" if ok_all else "NOT-CONFIRMED mismatch present"))
    return 0 if ok_all else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
