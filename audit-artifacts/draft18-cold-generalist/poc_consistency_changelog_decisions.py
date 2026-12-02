#!/usr/bin/env python3
"""PoC: the draft.18 decision record (CHANGELOG.md) contradicts the normative artifacts and the other decision
records (release.yml notes, ADRs, vectors):
  D18-DEC-1: CHANGELOG states c(0)=H_tag("seallink-journal-init/1", UTF8(jid)||0x00||UTF8(network)||0x00||raw32(genesis)),
             c(k)=H_tag("seallink-journal/1", c(k-1)||uint64_be(k)||JCS(entry_k)); SPEC-06 §6 / ADR-031 / code / vectors use
             JCS({"genesis","journal_id","network"}) and H_tag("seallink-journal-step/1", c(n-1)||JCS(entry_n)).
  D18-DEC-5: CHANGELOG = 'Closed NameValue schema (additionalProperties:false, rejecting unknown top-level members)';
             release.yml + ADR-027 + tests = 'Tier-2 SPV Page-1 bridge'; schema + SPEC-03 §1.1 keep the name value OPEN.
  D18-DEC-7: CHANGELOG = '0x14 predecessor re-authentication'; release.yml + ADR-021/025 + tests = 'MTP(11) assent freshness / 0x10 veto'.
"""
import argparse, json, os, sys, re
ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv
R = lambda p: open(os.path.join(args.repo, p), encoding='utf-8').read()
chg = R('CHANGELOG.md'); rel = R('.github/workflows/release.yml')
d18 = chg.split('## [1.0.0-draft.18]')[1].split('## [1.0.0-draft.17]')[0]
def dec(text, n):
    m = re.search(r'D18-DEC-%d` \(([^)]*?)[,)]' % n, text)
    return m.group(1) if m else None
for n in (1, 5, 7):
    m_rel = re.search(r'([^,\[]{5,90}) \[\\`D18-DEC-%d\\`\]' % n, rel)
    print(f'D18-DEC-{n}: CHANGELOG title = {dec(d18, n)!r}; release.yml = {m_rel.group(1).strip() if m_rel else None!r}')
# 1) DEC-1 formula: CHANGELOG formula vs code/vectors
jid, net, gen = '11' * 32, 'main', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'
c0_spec = sl.journal_commit_init(jid, net, gen)
c0_chg = sl.tagged_hash('seallink-journal-init/1', jid.encode() + b'\x00' + net.encode() + b'\x00' + bytes.fromhex(gen)).hex()
entry = {"body": {"x": 1}, "kind": "nonce", "pos": 1, "prev_commitment": c0_spec, "recorded_at": 1, "type": "seallink-journal-entry/1"}
c1_spec = sl.journal_commit_step(c0_spec, entry)
c1_chg = sl.tagged_hash('seallink-journal/1', bytes.fromhex(c0_spec) + (1).to_bytes(8, 'big') + sl.jcs_encode(entry)).hex()
print('c(0) SPEC-06/code =', c0_spec, '| CHANGELOG formula =', c0_chg, '| equal:', c0_spec == c0_chg)
print('c(1) SPEC-06/code =', c1_spec, '| CHANGELOG formula =', c1_chg, '| equal:', c1_spec == c1_chg)
vec = json.load(open(os.path.join(args.repo, 'vectors/wire-jcs-and-hashes.json')))
jv = vec['journal_commit_vectors']
H = sl.tagged_hash
c0v = H('seallink-journal-init/1', sl.jcs_encode({"genesis": jv['genesis'], "journal_id": jv['journal_id'], "network": jv['network']})).hex()
c0c = H('seallink-journal-init/1', jv['journal_id'].encode() + b'\x00' + jv['network'].encode() + b'\x00' + bytes.fromhex(jv['genesis'])).hex()
print('golden journal_commit_vectors.c0 =', jv['c0'], '| SPEC-06 formula matches:', c0v == jv['c0'], '| CHANGELOG formula matches:', c0c == jv['c0'])
prev = jv['c0']; ok_spec = ok_chg = True
for k, st in enumerate(jv['steps'], 1):
    cs = H('seallink-journal-step/1', bytes.fromhex(prev) + sl.jcs_encode(st['entry'])).hex()
    cc = H('seallink-journal/1', bytes.fromhex(prev) + k.to_bytes(8, 'big') + sl.jcs_encode(st['entry'])).hex()
    ok_spec &= cs == st['c_after']; ok_chg &= cc == st['c_after']; prev = st['c_after']
print('golden steps (%d): SPEC-06 formula matches all: %s | CHANGELOG formula matches all: %s' % (len(jv['steps']), ok_spec, ok_chg))
# 2) DEC-5 claim: name value closed?  Schema + reference reader
nv_schema = json.load(open(os.path.join(args.repo, 'schemas/name-value.schema.json')))
print('name-value.schema.json additionalProperties =', nv_schema.get('additionalProperties'))
v = sv.Tier1Verifier()
owner_policy = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey('poc-nv-owner'))}
spk, _ = sl.compile_script_policy(owner_policy)
val = sl.jcs_encode({"email": "ops@example.org", "link": {"grant": sl.xonly_pubkey(sl.deterministic_privkey('poc-nv-grant'))}})
script = sl.encode_name_output('NAME_UPDATE', spk, name=b'id/poc', value=val)
obj, err = v._parse_update_value({"output_script_hex": script.hex(), "owner_policy": owner_policy}, 'id/poc')
print('reference name-value reader on {"email":...,"link":{...}} ->', 'ACCEPTED' if obj is not None else err)
adr10 = R('decisions/ADR-010-three-object-hashes-and-closed-json-schemas.md')
print('ADR-010 claims "All 14 wire schemas enforce additionalProperties: false":', 'All 14 wire schemas enforce `additionalProperties: false`' in adr10)
ok = (c0_spec != c0_chg and c1_spec != c1_chg and nv_schema.get('additionalProperties') is True and obj is not None
      and 'Closed' in (dec(d18, 5) or '') and 'Tier-2' in rel.split('D18-DEC-5')[0][-120:])
print('RESULT: CONFIRMED CHANGELOG draft.18 decision record misstates D18-DEC-1 preimages and mislabels/misdescribes D18-DEC-5/-7' if ok else 'RESULT: NOT CONFIRMED')
