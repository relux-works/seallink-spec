"""D1 check (SBUG-002): dormant {"p": H} subset sizes for |R| >= 9 (up to 32) and own-slot exclusion.

Text (SPEC-03:43, draft.27): proper subsets S of each key set R: all sizes 2..|R|-1 when |R| <= 8; ONLY size-2 and
size-(|R|-1) subsets for all |R| >= 9 up to ThresholdPolicy max 32; thresholds 1 <= m' <= len(S); own-slot pin excluded
when checking that slot's own disclosed preimage.
Hypothesis tested (divergence): code enumerates a different subset family or refuses the own-slot preimage.
RESULT: REFUTED (= no finding) iff the code's _dormant_pin_collides matches the text on |R| in {8, 9, 20, 32} and
resolve_role_policy's revealed-pin check excludes only the own role (code inspection anchor printed).
"""
import inspect
import itertools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

sl = pc.sv.sl
T = pc.sv.Tier1Verifier


def keys(n):
    return sorted(sl.sha256(f"d1-k{i}".encode()).hex() for i in range(n))


def h(m, pks):
    return sl.sha256(sl.jcs_encode({"m": m, "pks": sorted(pks)})).hex()


def text_family(n):
    return range(2, n) if n <= 8 else (2, n - 1)


ok = True
for n in (8, 9, 20, 32):
    R = keys(n)
    for sz in range(2, n):
        expect = sz in text_family(n)
        sub = R[:sz]
        for m in (1, sz):
            got = T._dormant_pin_collides({h(m, sub)}, [set(R)])
            if got != expect:
                ok = False
                print(f"MISMATCH n={n} size={sz} m'={m}: code={got} text={expect}")
    assert T._dormant_pin_collides({h(1, [R[0]])}, [set(R)])  # singleton
    assert T._dormant_pin_collides({h(n, R)}, [set(R)])  # full set
    print(f"|R|={n}: subset family matches text: {ok}")

src = inspect.getsource(T.resolve_role_policy)
own_excl = "if r_other != role:" in src
print(f"resolve_role_policy excludes only the own role's pin from other_pin_hashes: {own_excl}")
pc.verdict(not (ok and own_excl), "divergence hypothesis; observed subset family + own-slot exclusion match SPEC-03:43")
