#!/usr/bin/env python3
"""Read the published contracts, source and existing fixtures. No transactions or proofs are constructed."""
import ast
import json
from pathlib import Path

root = Path(__file__).resolve().parents[2]
def src(p):
    return (root / p).read_text()
def doc(p):
    return json.loads(src(p))
def check(name, *facts):
    if not all(facts):
        raise SystemExit("not established: " + name)
    print(name)

s4 = src("spec/SPEC-04-origin-and-guardianship.md"); s5 = src("spec/SPEC-05-contracts-and-credentials.md")
ref = src("tools/seallink_verifier.py"); primitive = src("tools/seallink_ref.py")
def section(start, end):
    return ref[ref.index(start):ref.index(end,ref.index(start)+len(start))]
ops = {a["code"]: a for a in doc("registry/opreturn-actions.json")["actions"]}
check("B1: recovery commits to a binding ID; target registration comes from a supplied document",
      ops["0x0c"]["commitment"] == "id(seallink-name-binding/1)", "0x00" in ops["0x0c"]["allowed_locators"],
      "b2_reg_txid" in str(ops["0x13"]), "active_seq, active_reg" in s4,
      'origin_bundle.get("recovery_bindings"' in ref, 'cand = rec_by_id.get(cand_id)' in ref,
      'active_reg = copy.deepcopy(cand["registration"])' in ref, 'if cand is None:\n                return "ORIGIN_STATUS_INCOMPLETE"' in ref)
tree = ast.parse(ref)
f13 = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_validate_0x13_onchain")
v13 = "\n".join(ref.splitlines()[f13.lineno-1:f13.end_lineno])
check("H1: W/height defects and missing known rebind tx share the inert result",
      'not tx13' in v13, 'return None, False' in v13[v13.index('not tx13'):v13.index('not tx13')+380],
      'if oc13_inc:' in ref, 'if oc13 is None:' in ref)
check("H1: first qualifying consent input is selected, then compared with the single document field",
      'for inp13 in tx13.get("inputs", [])' in v13,
      'matched_b2_spk = b2_spk_offer\n                break' in v13, 'cand_fin.get("consent_outpoint") != active_onchain_reb["consent_outpoint"]' in ref)
check("H1: 257 seen registrations and 1024 event heights are different limits",
      'len(seen_binding_regs) >= min(257' in v13, 'MAX_AUTOMATON_STEPS = 1024' in s4)
defs = doc("schemas/log.schema.json")["$defs"]
mode = next(x for x in defs["LogFraudProof"]["oneOf"] if "cp_next_raw_hex" in x["properties"])
check("B2: Mode 4 includes a raw-first branch without an authenticated issuer in its wire shape",
      mode["additionalProperties"] is False, "issuer" not in mode["properties"],
      not {"cp_prev", "cp_next"}.intersection(mode["required"]),
      {"required":["cp_next_raw_hex"]} in mode["anyOf"] if "anyOf" in mode else {"required":["cp_next_raw_hex"]} in mode["oneOf"],
      "_verify_0x14_tx_layout_and_spend" in section("gen_tx_r = ", "if ok_raw_cp:"),
      "compute_log_id" not in section("gen_tx_r = ", "if ok_raw_cp:"),
      '{"log_id": log_id, "role": role, "subject_kind": "log"}' in ref)
check("H2: unmatched anchor can become None at traversal; only expected_log_id has the membership check",
      "expected_log_id is not None and expected_log_id not in known_lineage_lids" in ref,
      "trusted_epoch_anchor=trusted_epoch_anchor if anchor_matches_this_log else None" in ref,
      'else log_ctx.get("trusted_epoch_anchor")' in ref, "or `TrustedEpochAnchor`" in s5)
cases = {c["id"]: c for c in doc("vectors/security-conformance.json")["cases"]}
c = cases["d12-b8-unchanged-rec-after-rotation-not-fraud-refuse"]
f = c["inputs"]["fraud"]
check("H3: identical occupied record at adjacent checkpoints is a shipped non-fraud control",
      f["cp_a"]["payload"]["seq"] + 1 == f["cp_b"]["payload"]["seq"], f["rec_a"] == f["rec_b"],
      c["expected_refusal"] == "CHAIN_FRAME_INVALID", "if rec_b_ca != rec_a_ca" in ref,
      "at `delta == 1`: `rec_b.state_seq != rec_a.state_seq + 1`" in s5)
q = cases["d19-mc5-fraud-m4b-seq4096-to-4097-admit"]
cpf = q["inputs"]["fraud"]
seq = defs["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]
check("H4: ordinary checkpoint cap and typed evidence of an over-cap checkpoint have different domains",
      "maximum" not in seq, seq["$ref"].endswith("PositiveUint53"),
      doc("schemas/common.schema.json")["$defs"]["PositiveUint53"]["maximum"] > 4096,
      (cpf["cp_prev"]["payload"]["seq"], cpf["cp_next"]["payload"]["seq"]) == (4096,4097),
      q["expected_verdict"] == "ADMIT", cases["d19-dec1a-log-seq-4097-refuse"]["expected_verdict"]=="REFUSE")
sart = src("profiles/PROFILE-artifact-v1.md")
check("H5: registrar exception coexists with an unconditional witness marker rule",
      "MUST carry SegWit marker/flag" in sart, "any consensus-valid registrar script" in sart,
      "legacy / non-SegWit-v0 registrar" in primitive)
check("H6: federation config requirement becomes optional exactly when local config evidence is missing",
      "local runtime `runtime_config_sha256` MUST be supplied" in s5,
      'require_runtime_config=isinstance(policy.get("runtime_config_sha256"), str) or isinstance(policy.get("executor_cfg"), dict)' in ref,
      '(require_runtime_config and rt_cfg is None)' in ref)
ad = doc("schemas/profile-artifact.schema.json")["$defs"]
required = {"reorg_prev_checkpoint","reorg_prev_checkpoint_txid","reorg_prev_checkpoints_proof"}
check("H8: none of the three closed ticket carriers exposes the journal head continuity proof",
      all(ad[k]["additionalProperties"] is False and not required.intersection(ad[k]["properties"]) for k in ("ArtifactTicket","NotarizationTicketEntry","AbsentNotaryProof")),
      all(s in ref for s in required), "Stateful jump rule on ANY jump" in ref)
veto = cases["d19-mc4-ticket-gossip-state-seq-equal-head-refuse"]
check("M3: deferred gossip veto returns after normal journal-writing head evaluation",
      "without mutating durable" in sart, veto["expected_refusal"] == "ARTIFACT_POLICY_DENIED",
      'journal=journal, is_head=True' in ref, '_append_journal_checked(journal, "log-head", lh_body)' in ref,
      'valid_gossip_vetoes.append' in ref, 'head_sseq is not None and head_sseq > g_sseq' in ref)
print("Published compatible controls: ordinary 4096 admission; cold rotation admission and stale tip refusal; migration label accept/reject.")
for key, expected in (("d19-dec1a-log-seq-4096-admit","ADMIT"),("d19-dec9a-tier2-page1-cold-rotation-admit","ADMIT"),("d19-dec9b-tier2-tip-age-stale-5401-refuse","REFUSE"),("d18-dec6-migration-label-matched-admit","ADMIT"),("d18-dec6-migration-inventory-label-mismatch-refuse","REFUSE")):
    check(key, cases[key]["expected_verdict"].startswith(expected))
