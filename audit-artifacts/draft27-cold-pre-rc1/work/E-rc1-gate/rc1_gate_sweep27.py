"""Scenario sweep for rc1_gate_dryrun27.py (slice E, draft.27 cold pre-rc1 audit).

Every scenario states the outcome required by the NORMATIVE contract (CONFORMANCE.md §4/§4.1),
the regex the failure reason should match (fail for the RIGHT reason), and the contract anchor.
Scenarios that mutate a tree re-sign fresh Go/Rust attestations over the mutated tree so that the
check under test (not a stale manifest digest) is what decides the outcome.
"""
from __future__ import annotations

import base64
import json
import re
import struct
import subprocess
import sys
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e_lib as E  # noqa: E402
import rc1_gate_dryrun27 as D  # noqa: E402
from rc1_gate_dryrun27 import (AttSpec, DEV, DRY, FINAL, KEYS, ORIGIN, P_GO, P_RUST, RC, RUN, SRC_TAG,  # noqa: E402
                               TRUSTED, WT_BUILD, WT_RC, git, rd, wr)

SIG_DIR = RUN / "signers"


@dataclass
class Scn:
    name: str
    group: str
    expect: str        # PASS | FAIL | EITHER
    reason: str        # regex expected in failure output
    anchor: str
    fn: Callable[["Ctx"], dict[str, Any]]
    note: str = ""


SCN: list[Scn] = []


def scn(name: str, group: str, expect: str, reason: str, anchor: str, note: str = ""):
    def deco(fn):
        SCN.append(Scn(name, group, expect, reason, anchor, fn, note))
        return fn
    return deco


class Ctx:
    def __init__(self) -> None:
        self.st = D.load_state()
        self.nd = D.PRE_ND
        self.signers = TRUSTED / "implementer-signers"
        self.allowed = TRUSTED / "ALLOWED_SIGNERS"
        self.cache: dict[str, str] = {}
        self.wt_rc_at: str | None = None
        SIG_DIR.mkdir(parents=True, exist_ok=True)
        for ln in git(DEV, "for-each-ref", "--format=%(refname) %(objectname)", "refs/scen").splitlines():
            r, o = ln.split()
            self.cache[r[len("refs/scen/"):]] = o

    # ---- builders ------------------------------------------------------------------------
    def variant(self, key: str, parent: str, tag: str, mutate: Callable[[Path], None] | None = None, *,
                atts: list[AttSpec] | None = None, post: Callable[[Path], None] | None = None,
                lenient: bool = False, top_mut: Callable[[dict[str, Any]], None] | None = None,
                manifest: bool = True, digests_tag: str | None = None) -> str:
        if key in self.cache:
            return self.cache[key]
        D.checkout_clean(WT_BUILD, parent)
        if mutate:
            mutate(WT_BUILD)
        if manifest:
            D.build_manifest(WT_BUILD, tag, self.nd, atts, lenient=lenient, top_mut=top_mut, digests_tag=digests_tag)
        c = D.commit_all(WT_BUILD, f"scenario {key}", post=post)
        git(DEV, "update-ref", f"refs/scen/{key}", c)
        self.cache[key] = c
        return c

    def signers_file(self, name: str, text: str | bytes) -> Path:
        p = SIG_DIR / name
        p.write_bytes(text.encode() if isinstance(text, str) else text)
        return p

    # ---- gate runners --------------------------------------------------------------------
    def g_rc(self, commit: str, *, signers: Path | None = None, allowed: Path | None = None, py: str = "312",
             tag: str = RC, extra: tuple[str, ...] = (), explicit: bool = True) -> dict[str, Any]:
        D.checkout_clean(WT_BUILD, commit)
        return D.run_gate(tag, WT_BUILD, nd=self.nd, signers=signers or self.signers, allowed=allowed or self.allowed,
                          py=py, extra=extra, explicit=explicit)

    def g_final(self, commit: str, *, rc_commit: str | None = None, rc_tag: str | None = RC,
                signers: Path | None = None, allowed: Path | None = None, py: str = "312",
                extra: tuple[str, ...] = (), promoted: bool = True, rc_root: Path | None = None) -> dict[str, Any]:
        D.checkout_clean(WT_BUILD, commit)
        rcc = rc_commit or self.st["rc1"]
        if rc_root is None and self.wt_rc_at != rcc:
            D.checkout_clean(WT_RC, rcc)
            self.wt_rc_at = rcc
        return D.run_gate(FINAL, WT_BUILD, nd=self.nd, signers=signers or self.signers,
                          allowed=allowed or self.allowed, promoted_from=(rc_root or WT_RC) if promoted else None,
                          promoted_tag=rc_tag if promoted else None, py=py, extra=extra)


# ---------------------------------------------------------------------------------------------
# small mutation helpers
# ---------------------------------------------------------------------------------------------
def m_append(rel: str, s: str) -> Callable[[Path], None]:
    return lambda wt: wr(wt / rel, rd(wt / rel) + s)


def m_replace(rel: str, old: str, new: str, count: int = 1) -> Callable[[Path], None]:
    def f(wt: Path) -> None:
        t = rd(wt / rel)
        assert old in t, (rel, old[:80])
        wr(wt / rel, t.replace(old, new, count) if count > 0 else t.replace(old, new))
    return f


def m_add(rel: str, content: bytes | str, mode: int | None = None) -> Callable[[Path], None]:
    def f(wt: Path) -> None:
        p = wt / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content.encode() if isinstance(content, str) else content)
        if mode is not None:
            p.chmod(mode)
    return f


def m_chmod(rel: str, mode: int) -> Callable[[Path], None]:
    return lambda wt: (wt / rel).chmod(mode)


def m_symlink(rel: str, target: str, replace: bool = False) -> Callable[[Path], None]:
    def f(wt: Path) -> None:
        p = wt / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if replace and (p.exists() or p.is_symlink()):
            if p.is_dir() and not p.is_symlink():
                import shutil
                shutil.rmtree(p)
            else:
                p.unlink()
        p.symlink_to(target)
    return f


def m_rename(a: str, b: str) -> Callable[[Path], None]:
    return lambda wt: (wt / a).rename(wt / b)


def m_delete(rel: str) -> Callable[[Path], None]:
    return lambda wt: (wt / rel).unlink()


def m_seq(*fs: Callable[[Path], None]) -> Callable[[Path], None]:
    def f(wt: Path) -> None:
        for g in fs:
            g(wt)
    return f


def post_gitlink(path: str, sha: str) -> Callable[[Path], None]:
    def f(wt: Path) -> None:
        (wt / path).mkdir(parents=True, exist_ok=True)
        git(wt, "update-index", "--add", "--cacheinfo", f"160000,{sha},{path}")
    return f


def set_mat(rel: str, tok: str) -> Callable[[Path], None]:
    return lambda wt: D.set_maturity(wt, rel, tok)


# ---------------------------------------------------------------------------------------------
# key / signer-line helpers
# ---------------------------------------------------------------------------------------------
NSOPT = f'namespaces="{E.NAMESPACE}" '


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def line(principal: str, keyname: str, ns: bool = True) -> str:
    return f"{principal} {NSOPT if ns else ''}{D.pub(keyname)}"


def ed_blob(pk32: bytes) -> bytes:
    return E.sstr(b"ssh-ed25519") + E.sstr(pk32)


def ed_line(principal: str, pk32: bytes) -> str:
    return f"{principal} {NSOPT}ssh-ed25519 {b64(ed_blob(pk32))}"


def sk_ed_line(principal: str, keyname: str, app: bytes = b"ssh:") -> str:
    pk = D.priv(keyname)["pk"]
    return f"{principal} {NSOPT}sk-ssh-ed25519@openssh.com {b64(E.sk_ed25519_pub_blob(pk, app))}"


def sk_ec_line(principal: str, keyname: str, app: bytes = b"ssh:") -> str:
    q = D.priv(keyname)["q"]
    return f"{principal} {NSOPT}sk-ecdsa-sha2-nistp256@openssh.com {b64(E.sk_ecdsa_pub_blob(q, app))}"


def default_lines() -> list[str]:
    return [line(P_GO, "go"), line(P_RUST, "rust")]


def go_pk() -> bytes:
    return D.priv("go")["pk"]


def go_point():
    return E.ed_decode(go_pk())


def sk_ed_signer(keyname: str, app: bytes = b"ssh:") -> Callable[[bytes], str]:
    seed = D.priv(keyname)["seed"]
    return lambda payload: E.sign_sshsig_sk_ed25519(seed, app, payload)[0]


def ec_signer(keyname: str) -> Callable[[bytes], str]:
    k = D.priv(keyname)
    return lambda payload: E.sign_sshsig_ecdsa_p256(k["d"], k["q"], payload)[0]


def sk_ec_signer(keyname: str, app: bytes = b"ssh:") -> Callable[[bytes], str]:
    k = D.priv(keyname)
    return lambda payload: E.sign_sshsig_sk_ecdsa(k["d"], k["q"], app, payload)[0]


def ns_signer(keyname: str, ns: str) -> Callable[[bytes], str]:
    return lambda payload: E.ssh_keygen_sign(KEYS / keyname, payload, DRY / "tmp" / "sign", namespace=ns)


def hashalg_signer(keyname: str, alg: str) -> Callable[[bytes], str]:
    def f(payload: bytes) -> str:
        d = DRY / "tmp" / "sign"
        d.mkdir(parents=True, exist_ok=True)
        pf = d / f"p-{time.time_ns()}.json"
        pf.write_bytes(payload)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-O", f"hashalg={alg}", "-f", str(KEYS / keyname), "-n",
                        E.NAMESPACE, str(pf)], check=True, capture_output=True)
        s = (d / (pf.name + ".sig")).read_text()
        pf.unlink()
        (d / (pf.name + ".sig")).unlink()
        return s
    return f


def neg_point_signer(keyname: str) -> tuple[Callable[[bytes], str], bytes]:
    """Sign as -A with scalar (L - a): one private key controlling a second, 'distinct' Ed25519 key."""
    seed = D.priv(keyname)["seed"]
    a, prefix = E.ed_scalar_from_seed(seed)
    a2 = (E.ED_L - a) % E.ED_L
    A2 = E.ed_encode(E.ed_mul(a2, E.ED_B))
    blob = ed_blob(A2)

    def f(payload: bytes) -> str:
        sd = E.sshsig_signed_data(E.NAMESPACE, payload)
        sig = E.sstr(b"ssh-ed25519") + E.sstr(E.ed_sign_scalar(a2, prefix, A2, sd))
        return E.sshsig_armor(blob, E.NAMESPACE, sig)
    return f, A2


# ---------------------------------------------------------------------------------------------
# scenario runner
# ---------------------------------------------------------------------------------------------
RX = {
    "mat": r"dual-impl",
    "gitlink": r"160000",
    "symlink": r"[Ss]ymlink",
    "refcount": r"at least 1 release-tagged \$ref",
    "unnorm": r"Un-normalized|un-normalized|Unresolvable|normative_content_sha256|Promotion diff",
    "grammar": r"Forbidden|forbidden|Invalid principal|Non-canonical entry|Namespace option mismatch|malformed option|wildcard|cert-authority|Invalid base64|key type|zero valid|Malformed|Truncated|Empty SSH",
    "edpoint": r"prime-order|on-canonical|identity point|Invalid or non-canonical|Malformed ssh-ed25519|Off-curve|Malformed uncompressed",
    "sep": r"MUST NOT reuse|MUST NOT be signed by any release",
    "princ": r"distinct principals",
    "keys": r"distinct cryptographic",
    "share": r"share an SSH public key",
    "schema": r"schema validation",
    "sig": r"verification failed|not authorized|namespace mismatch",
    "tag": r"tag mismatch",
    "total": r"total_cases",
    "nd": r"canonical_ndjson_sha256",
    "toolchain": r"toolchain",
    "promo": r"[Pp]romotion|allowlist|added=|removed=|mode changes",
    "tools": r"Forbidden binary|shadowing|Forbidden non-\.pyc",
    "l23": r"--promoted-from",
    "shadow": r"shadow tag",
    "duprc": r"Ambiguous duplicate RC",
    "anc": r"not an ancestor",
    "tagv": r"(?i)signature|principal|non-tag object|cannot verify|error",
    "replay": r"replay",
}


def verdict(expect: str, actual: str, reason_ok: bool) -> str:
    if expect == "EITHER":
        return "INFO"
    if expect == actual:
        return "OK" if (actual == "PASS" or reason_ok) else "OK-WRONG-REASON"
    return "MISMATCH"


def phase_sweep(args: Any) -> None:
    ctx = Ctx()
    import scenarios27  # noqa: F401  (registers SCN)
    res_path = D.RESULTS / "sweep_results.json"
    D.RESULTS.mkdir(exist_ok=True)
    prev = json.loads(res_path.read_text()) if res_path.exists() else {"scenarios": []}
    by_name = {r["name"]: r for r in prev["scenarios"]}
    sel = [s for s in SCN if (not args.only or re.search(args.only, s.name))
           and (not args.group or re.search(args.group, s.group))]
    print(f"running {len(sel)}/{len(SCN)} scenarios", flush=True)
    for s in sel:
        t0 = time.time()
        try:
            r = s.fn(ctx)
        except Exception as exc:  # harness error, not a gate verdict
            r = {"rc": None, "out": "HARNESS-ERROR: " + "".join(traceback.format_exception(exc))[-2500:]}
        if r.get("rc") is None:
            actual, reason_ok = "HARNESS-ERROR", False
        else:
            actual = "PASS" if r["rc"] == 0 else "FAIL"
            reason_ok = bool(re.search(s.reason, r.get("out", ""))) if (actual == "FAIL" and s.reason) else (actual == "FAIL")
        v = verdict(s.expect, actual, reason_ok) if actual != "HARNESS-ERROR" else "HARNESS-ERROR"
        out_lines = [ln for ln in str(r.get("out", "")).splitlines() if ln.strip()]
        rec = {"name": s.name, "group": s.group, "expect": s.expect, "actual": actual, "verdict": v,
               "reason_regex": s.reason, "reason_ok": reason_ok, "anchor": s.anchor, "note": s.note,
               "rc": r.get("rc"), "secs": round(time.time() - t0, 1),
               "gate_message": (out_lines[-1] if out_lines else "")[:1500],
               "detail": {k: v2 for k, v2 in r.items() if k not in ("out",)}}
        by_name[s.name] = rec
        print(f"[{v:15}] {s.group:10} {s.name:55} expect={s.expect:6} actual={actual:6} {rec['secs']:6.1f}s  "
              f"{rec['gate_message'][:150]}", flush=True)
        order = [x.name for x in SCN]
        allrecs = sorted(by_name.values(), key=lambda x: order.index(x["name"]) if x["name"] in order else 9999)
        totals: dict[str, int] = {}
        for x in allrecs:
            totals[x["verdict"]] = totals.get(x["verdict"], 0) + 1
        res_path.write_text(json.dumps({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                        "ndjson_injected": str(ctx.nd), "ndjson_sha256": D.nd_info(ctx.nd)[0],
                                        "trusted_gate": str(TRUSTED / "tools/verify_rc1_gate.py"),
                                        "trusted_gate_sha256": ctx.st.get("trusted_gate_sha256"),
                                        "totals": totals, "scenarios": allrecs}, indent=1) + "\n")
