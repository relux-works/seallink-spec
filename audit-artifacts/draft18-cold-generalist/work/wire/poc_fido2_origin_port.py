#!/usr/bin/env python3
"""PoC W-FIDO2-PORT: SPEC-01 §4.1 rule 3 admits FIDO2 origins with an explicit port
(`https://<host>[:<port>]`, `http://localhost[:<1..65535>]`) and compares only the HOST
against `expected_hosts`; the reference domain verifiers instead derive
`expected_hosts = {expected_rp_id}` and compare (host, effective port), so every
non-default-port origin is refused WIRE_SIGNATURE.

Runs the real conformance case `d15-hw-owner-command-fido2-uv-admit` through the
reference runner (`build_security_suite.execute_security_case`), then re-signs ONLY the
FIDO2 assertion (same device key, same authenticatorData, same digest) with origin
`https://seallink.local:8443` and re-runs it.
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_fido2_origin_port.py
"""
import copy
import json
import re
import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import build_security_suite as bss  # noqa: E402

spec = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
assert "optional port strictly in `1..65535`" in spec
assert "`http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`" in spec
assert "`<ascii-host>` MUST belong to `expected_hosts`" in spec
assert "(`expected_hosts`, derived from `expected_rp_id` or parsed `service_id` host)" in spec
print("[prose] SPEC-01 §4.1 rule 3: origin may carry port 1..65535; only <ascii-host> must belong to expected_hosts (derived from expected_rp_id)")

vsrc = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
hard = [i + 1 for i, ln in enumerate(vsrc.splitlines()) if re.search(r"expected_hosts=frozenset\(\{eff_rp\}\)|exp_hosts_(nr|kg|so|st) = frozenset\(\{(exp_rp|eff_rp)\}\)", ln)]
print(f"[code] seallink_verifier.py hard-codes expected_hosts = {{expected_rp_id}} at lines {hard}")
rsrc = (ROOT / "tools/seallink_ref.py").read_text(encoding="utf-8")
assert 'eh_port = 443 if scheme == "https" else 80' in rsrc
print("[code] seallink_ref._expected_host_matches_origin: bare-host entry => port must be 443 (https) / 80 (http)")

suite = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
case = next(c for c in suite["cases"] if c["id"] == "d15-hw-owner-command-fido2-uv-admit")
base = bss.execute_security_case(case)
print(f"[run] original case (origin https://seallink.local): {base}  expected=({case['expected_verdict']}, {case['expected_refusal']})")

priv = sl.deterministic_p256_privkey("d15-hw-p256")  # label used by tools/build_draft15_suite.py
mut = copy.deepcopy(case)
env = mut["inputs"]["command"]
ent = env["signatures"]["sigs"][0]
assert sl.p256_compressed_pubkey(priv) == ent["pk"]
digest = sl.signing_digest(env["payload"])
ad = bytes.fromhex(ent["authenticator_data_hex"])
rp_id = env["signatures"]["policy"]["rp_id"]
origin = f"https://{rp_id}:8443"
cd = sl.fido2_make_client_data(digest, origin)
ent["client_data_hex"] = cd.hex()
ent["sig"] = sl.p256_sign_low_s(sl.sha256(ad + sl.sha256(cd)), priv)

# Prose-level checks of rule 2/3 on the mutated assertion (no expected_hosts) all pass:
ok_rule, flags = sl.fido2_verify_entry("fido2-es256", digest, ent["pk"], ent["sig"], ent["authenticator_data_hex"], ent["client_data_hex"], rp_id)
print(f"[ref primitive] fido2_verify_entry(origin={origin}, rp_id={rp_id}, expected_hosts=None) -> {ok_rule} (flags=0x{flags:02x}; UP+UV set)")
ok_host, _ = sl.fido2_verify_entry("fido2-es256", digest, ent["pk"], ent["sig"], ent["authenticator_data_hex"], ent["client_data_hex"], rp_id, expected_hosts=frozenset({rp_id}))
print(f"[ref primitive] same with expected_hosts={{'{rp_id}'}} (as every domain verifier passes) -> {ok_host}")

res = bss.execute_security_case(mut)
print(f"[run] mutated case (origin {origin}): {res}")
print(f"[prose] host '{rp_id}' == rp_id, port 8443 in 1..65535, host in expected_hosts={{'{rp_id}'}} => rule 3 satisfied => expected ADMIT")

# localhost dev origin at the primitive level, exactly as the domain verifiers call it
lpriv = sl.deterministic_p256_privkey("poc-localhost")
lpk = sl.p256_compressed_pubkey(lpriv)
d2 = sl.sha256(b"poc-digest")
le = sl.fido2_sign_entry("fido2-es256", d2, lpriv, "localhost", origin="http://localhost:3000")
l_noh, _ = sl.fido2_verify_entry("fido2-es256", d2, lpk, le["sig"], le["authenticator_data_hex"], le["client_data_hex"], "localhost")
l_h, _ = sl.fido2_verify_entry("fido2-es256", d2, lpk, le["sig"], le["authenticator_data_hex"], le["client_data_hex"], "localhost", expected_hosts=frozenset({"localhost"}))
print(f"[ref primitive] http://localhost:3000, rp_id=localhost: rule-3 only -> {l_noh}; with expected_hosts={{'localhost'}} -> {l_h}")

# The conformance suite itself pins the (host, port) semantics, contradicting rule 3's host-only wording
vcase = next(c for c in suite["cases"] if c["id"] == "d18-h01-fido2-port-mismatch-refuse")
v_origin = json.loads(bytes.fromhex(vcase["inputs"]["challenge"]["signatures"]["sigs"][0]["client_data_hex"]))["origin"]
v_rp = vcase["inputs"]["challenge"]["signatures"]["policy"]["rp_id"]
v_svc = vcase["inputs"]["service_id"]
v_res = bss.execute_security_case(vcase)
print(f"[vector] d18-h01-fido2-port-mismatch-refuse: origin={v_origin} rp_id={v_rp} service_id={v_svc} expected=({vcase['expected_verdict']}, {vcase['expected_refusal']}) ref={v_res}")
print(f"[prose] host 'sso.example.org' == rp_id, port 8443 in range, host == parsed service_id host => rule 3 satisfied; a prose-faithful verifier fails this vector")
vec_contra = (v_origin == "https://sso.example.org:8443" and v_rp == "sso.example.org" and vcase["expected_refusal"] == "WIRE_SIGNATURE")

if base == ("ADMIT", None) and res == ("REFUSE", "WIRE_SIGNATURE") and ok_rule and not ok_host and l_noh and not l_h and vec_contra:
    print("CONFIRMED: prose admits FIDO2 origins with explicit ports (host-only expected_hosts match) but every reference domain verifier refuses them WIRE_SIGNATURE (implicit port 443/80) -> conformant implementations split on admission; vector d18-h01-fido2-port-mismatch-refuse encodes the reference semantics against the prose")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
