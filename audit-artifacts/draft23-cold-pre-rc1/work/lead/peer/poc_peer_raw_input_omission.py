#!/usr/bin/env python3
"""PoC (lead, draft.23): two canonical ADMIT rows exist only because the reference SKIPS the mandatory
agent/tool host payload binding when the runner omits `raw_input_hex` / `executed_resource_path` --
an omission default that no normative file states (RUNNERS §2 "Zero Hidden Implicit Behavior" lists none),
while SPEC-06:194 calls the binding "mandatory" and PROFILE-agent-v1:50 says the host "MUST verify".
The independent Rust clean-room (origin/audit/draft23-cleanroom-rust@b4a67f4) derives REFUSE for both rows.

Rows: NDJSON 883  d10-b2-bearer-depth2-stop-coin-spent-refuse              (canonical ADMIT; Rust REFUSE INVOKE_CONSTRAINT_FAILED)
      NDJSON 3051 d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit (canonical ADMIT; Rust REFUSE CHAIN_FRAME_INVALID,
                                                                             and INVOKE_CONSTRAINT_FAILED once the TEA question is set aside)
Usage (repo root): python poc_peer_raw_input_omission.py .
"""
from __future__ import annotations
import hashlib, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ref_probe_lib as rp  # noqa: E402

ROOT = rp.ROOT
ok = True
def say(*a): print(*a)

# 1. text: RUNNERS §2/§2.0 defaults tables mention none of the host-payload keys; SPEC-06 says "mandatory"
runners = (ROOT / "vectors/RUNNERS.md").read_text("utf-8")
sec2 = runners.split("## 2. Explicit Verifier Defaults", 1)[1].split("### 2.1", 1)[0] if "### 2.1" in runners else runners.split("## 2. Explicit Verifier Defaults", 1)[1].split("\n## 3", 1)[0]
keys = ["raw_input_hex", "executed_resource_path", "raw_body_hex", "raw_brief_hex", "raw_message_hex"]
in_defaults = {k: (k in sec2) for k in keys}
say(f"RUNNERS §2/§2.0 defaults mention host-payload keys: {in_defaults}")
spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text("utf-8").splitlines()
l194 = next(i for i, l in enumerate(spec06, 1) if "mandatory raw-payload digest/size bindings" in l)
say(f"SPEC-06:{l194} contains 'mandatory raw-payload digest/size bindings' ... 'agent/tool raw_input_bytes vs input_sha256 and executed_resource_path vs arguments.resource_path -> INVOKE_CONSTRAINT_FAILED'")
prof = (ROOT / "profiles/PROFILE-agent-v1.md").read_text("utf-8").splitlines()
l50 = next(i for i, l in enumerate(prof, 1) if "Mandatory host payload-to-digest" in l)
say(f"PROFILE-agent-v1:{l50}: 'before executing agent/tool, the host MUST verify that supplied raw tool input bytes satisfy SHA256(raw_input_bytes) == arguments.input_sha256 AND that the actual executed canonical path equals arguments.resource_path'")
ok &= not any(in_defaults.values())

# 2. corpus convention: every OTHER ADMIT-expecting agent/tool invocation supplies raw_input_hex
inv_admit = [c for c in rp.cases().values() if c["runner"] == "invocation" and c["expected_verdict"] == "ADMIT"
             and json.dumps(c["inputs"].get("invocation", {})).find('"agent/tool"') >= 0]
with_raw = [c["id"] for c in inv_admit if "raw_input_hex" in c["inputs"]]
without = [c["id"] for c in inv_admit if "raw_input_hex" not in c["inputs"]]
say(f"invocation ADMIT agent/tool cases: {len(inv_admit)}; supply raw_input_hex: {len(with_raw)}; omit: {without}")

# 3. reference behaviour
C1 = "d10-b2-bearer-depth2-stop-coin-spent-refuse"
C2 = "d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit"
r = rp.run(rp.cases()[C1]); say(f"[ref] {C1} as published -> {r}")
ok &= r == ("ADMIT", None)
def c1_wrong(c):
    c["inputs"]["steps"][1]["raw_input_hex"] = "01"
r = rp.variant(C1, c1_wrong); say(f"[ref] {C1} + steps[1].raw_input_hex='01' (any supplied bytes; corpus has no preimage of {rp.cases()[C1]['inputs']['steps'][1]['arguments']['input_sha256'][:16]}..) -> {r}")
ok &= r[0] != "ADMIT"
r = rp.run(rp.cases()[C2]); say(f"[ref] {C2} as published -> {r}")
ok &= r == ("ADMIT", None)
pre = bytes.fromhex("7b22636d64223a22707974657374222c2261726773223a5b222d71225d7d")
dig = rp.cases()[C2]["inputs"]["invocation"]["payload"]["arguments"]["input_sha256"]
say(f"preimage from security-conformance.json (other case) sha256 = {hashlib.sha256(pre).hexdigest()} ; invocation input_sha256 = {dig}")
def c2_wrong(c): c["inputs"]["raw_input_hex"] = "01"
def c2_right(c): c["inputs"]["raw_input_hex"] = pre.hex(); c["inputs"]["executed_resource_path"] = "/workspace/tests"
def c2_wrongpath(c): c["inputs"]["raw_input_hex"] = pre.hex(); c["inputs"]["executed_resource_path"] = "/workspace/other"
r_w = rp.variant(C2, c2_wrong); r_r = rp.variant(C2, c2_right); r_p = rp.variant(C2, c2_wrongpath)
say(f"[ref] {C2} + raw_input_hex='01' -> {r_w}; + correct preimage & path -> {r_r}; + correct preimage & wrong path -> {r_p}")
ok &= r_w == ("REFUSE", "INVOKE_CONSTRAINT_FAILED") and r_p == ("REFUSE", "INVOKE_CONSTRAINT_FAILED")
src = (ROOT / "tools/seallink_verifier.py").read_text("utf-8")
skips = len(re.findall(r"if raw_input_bytes is not None:", src))
say(f"tools/seallink_verifier.py: 'if raw_input_bytes is not None:' guards = {skips} (binding skipped when bytes omitted)")
if ok:
    print("RESULT: CONFIRMED - canonical ADMIT for NDJSON 883/3051 depends on an unstated 'skip host payload binding when raw bytes are omitted' default; supplying any bytes flips the reference to INVOKE_CONSTRAINT_FAILED")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED"); sys.exit(1)
