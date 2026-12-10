#!/usr/bin/env python3
"""H-04 PoC: non-auth FIDO2 entry points (owner-command, device-signed statement; same code shape in invocation/session-open
recipient checks) apply an UNSTATED implicit expected_hosts = {expected_rp_id} (apex host, default port) when no
expected_hosts is configured. SPEC-01:93 lists only three host sources (executor_cfg.expected_hosts, parsed service_id,
expected_rp_id strictly when service_id is a NameStr); none exists for these objects, so the text-literal verifier applies only
the rp_id-suffix rule and ADMITs a subdomain origin that the reference refuses WIRE_SIGNATURE.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import copy, sys
from pathlib import Path
try:
    HERE = Path(__file__).resolve().parent
    sys.path.insert(0, str(HERE))
    import hharness as H
    sl, sv = H.sl, H.sv
    ROOT = H.ROOT
    s01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()[92]
    anchor = ("derived from `executor_cfg.expected_hosts`, parsed `service_id` origin stripping any `/path` per `SPEC-03 §5`, or `expected_rp_id` strictly when `service_id` is a `NameStr`" in s01
              and 'equals `rp_id` or ends with `"." + rp_id`' in s01)
    p256_sk = sl.deterministic_p256_privkey("d15-hw-p256")      # key labels from tools/build_draft15_suite.py:76-81
    ed_seed = sl.deterministic_ed25519_seed("d15-hw-ed")
    cs = H.load_cases(["d15-hw-owner-command-fido2-uv-admit", "d15-hw-statement-fido2-up-admit"])
    results = []
    for cid, key_field, alg, sk, flags in (("d15-hw-owner-command-fido2-uv-admit", "command", "fido2-es256", p256_sk, 0x05),
                                           ("d15-hw-statement-fido2-up-admit", "statement", "fido2-eddsa", ed_seed, 0x01)):
        base = cs[cid]
        rp = base["inputs"]["expected_rp_id"]
        print(f"{cid}: baseline={H.run(base)} expected={H.expected(base)} rp_id={rp} expected_hosts input={base['inputs'].get('expected_hosts')}")
        for origin in (f"https://{rp}", f"https://evil.{rp}", f"https://{rp}:8443"):
            c = copy.deepcopy(base)
            env = c["inputs"][key_field]
            c["inputs"][key_field] = sl.sign_envelope(env["payload"], [sk], alg=alg, rp_id=rp, origin=origin, fido2_flags=flags)
            ref = H.run(c)
            # text-literal: rule 3(b) rp-suffix check only (no expected_hosts source exists for this object type)
            sig = c["inputs"][key_field]["signatures"]["sigs"][0]
            ok_txt, _ = sl.fido2_verify_entry(alg, sl.signing_digest(env["payload"]), sig["pk"], sig["sig"], sig["authenticator_data_hex"], sig["client_data_hex"], rp, expected_hosts=None)
            txt = ("ADMIT", None) if ok_txt else ("REFUSE", "WIRE_SIGNATURE")
            results.append((cid, origin, ref, txt))
            print(f"   origin={origin:34s} reference={ref} text-literal(rule 3b, no host source)={txt}{'  <-- DIVERGE' if ref != txt else ''}")
    div = [r for r in results if r[2] != r[3]]
    import subprocess
    try:
        d23 = subprocess.run(["git", "-C", str(ROOT), "show", "945e99c:spec/SPEC-01-wire-and-crypto.md"], capture_output=True, text=True, check=True).stdout
        d23_src = "(`expected_hosts`, derived from `executor_cfg.expected_hosts`, `expected_rp_id`, or parsed `service_id` host)" in d23
    except Exception:
        d23_src = None
    print(f"draft.23 SPEC-01 listed expected_rp_id as a general expected_hosts source (git show 945e99c): {d23_src}")
    print(f"SPEC-01:93 anchor present={anchor}; owner-command/statement payloads carry no service_id field: "
          f"{'service_id' not in cs['d15-hw-owner-command-fido2-uv-admit']['inputs']['command']['payload'] and 'service_id' not in cs['d15-hw-statement-fido2-up-admit']['inputs']['statement']['payload']}")
    if anchor and div:
        print(f"RESULT: CONFIRMED -- {len(div)} origin(s) where the reference's unstated implicit expected_hosts={{expected_rp_id}} refuses what the text admits: {[(r[0][:22], r[1]) for r in div]}")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- reference and text-literal agree")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
