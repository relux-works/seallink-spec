#!/usr/bin/env python3
"""Enumerate every ChainView snapshot in the 11 vectors/*.json suites of draft.25 (clean-room; no tools/ imports).
draft.25 adaptation (slice D, session 1fd89b): security-conformance.json was split into 3 shards
(security-conformance-0{1,2,3}-*.json, D25-FIX-15); each shard has the same SecurityCase layout.

Snapshot sources (RUNNERS.md §1, §4, §6; runner-contract.schema.json ChainViewSnapshot refs):
  security-conformance.json : cases[].inputs.chain, inputs.steps[].chain, inputs.pre_restart_steps[].chain,
                              inputs.post_restart_steps[].chain
  refusal-coverage-matrix.json : cases[].inputs.chain
  trace-01..04 : initial_chain_state / chain_state (+ RFC 7396 chain_patch per RUNNERS.md §6)
  constraints-and-schemas.json : negative_chainview_schema_fixtures[].object (schema negatives, out of §2.3 scope)
Also records JSON duplicate keys (a vout collision inside an 'outputs' map would only be visible this way).
"""
import json, os, copy, collections

FILES = ["wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json",
         "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
         "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json",
         "refusal-coverage-matrix.json",
         "security-conformance-01-wire-identity-origin.json",
         "security-conformance-02-logs-contracts-spv.json",
         "security-conformance-03-grants-sessions-modules.json"]
SHARDS = FILES[-3:]

POSITIVE = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "PASS"}

DUPKEYS = collections.defaultdict(list)  # file -> list of duplicated keys (with small context)

def _hook_factory(fn):
    def hook(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen:
                DUPKEYS[fn].append(k)
            seen[k] = v
        return seen
    return hook

def load_json(path, fn):
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw, object_pairs_hook=_hook_factory(fn)), raw

def merge_patch(target, patch):
    """RFC 7396 §2 exactly as RUNNERS.md §6 states it."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(target, dict):
        target = {}
    out = dict(target)
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict):
            out[k] = merge_patch(out.get(k) if isinstance(out.get(k), dict) else {}, v)
        else:
            out[k] = copy.deepcopy(v)
    return out

def scope_of(verdict):
    if verdict in POSITIVE:
        return "positive"
    if verdict == "UNCERTAIN":
        return "uncertain"
    return "negative"

class Snap:
    __slots__ = ("file", "case_id", "locator", "runner", "case_verdict", "case_refusal", "verdict", "refusal",
                 "scope", "exempt", "chain", "ctx", "case_ctx", "line", "note")
    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
    def key(self):
        return "%s::%s::%s" % (self.file, self.case_id, self.locator)

def _line_index(raw):
    """Return function(id_string) -> 1-based line of first occurrence of '"id":"<id>"' or '"id": "<id>"'."""
    text = raw.decode("utf-8")
    lines_start = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            lines_start.append(i + 1)
    import bisect
    def find(needle):
        p = text.find(needle)
        if p < 0:
            return None
        return bisect.bisect_right(lines_start, p)
    return find

def load_all(root, want=None):
    """Yield Snap objects for every ChainView snapshot. want: optional set of file names to restrict."""
    vec = os.path.join(root, "vectors")
    snaps = []
    meta = {}
    for fn in FILES:
        if want and fn not in want:
            continue
        d, raw = load_json(os.path.join(vec, fn), fn)
        meta[fn] = {"size": len(raw), "doc": d}
        if fn in SHARDS:
            find = _line_index(raw)
            for idx, c in enumerate(d["cases"]):
                inp = c.get("inputs", {})
                cv = c.get("expected_verdict"); cr = c.get("expected_refusal")
                ex = c.get("allow_malformed_chain") is True
                line = find('"id":"%s"' % c["id"]) or find('"id": "%s"' % c["id"])
                if isinstance(inp.get("chain"), dict):
                    snaps.append(Snap(file=fn, case_id=c["id"], locator="inputs.chain", runner=c["runner"],
                                      case_verdict=cv, case_refusal=cr, verdict=cv, refusal=cr, scope=scope_of(cv),
                                      exempt=ex, chain=inp["chain"], ctx=inp, case_ctx=inp, line=line))
                for sk in ("steps", "pre_restart_steps", "post_restart_steps"):
                    for i, st in enumerate(inp.get(sk) or []):
                        if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                            sv = st.get("want_verdict"); sr = st.get("want_refusal")
                            snaps.append(Snap(file=fn, case_id=c["id"], locator="inputs.%s[%d].chain" % (sk, i),
                                              runner=c["runner"], case_verdict=cv, case_refusal=cr, verdict=sv,
                                              refusal=sr, scope=scope_of(sv), exempt=ex, chain=st["chain"], ctx=st,
                                              case_ctx=inp, line=line))
        elif fn == "refusal-coverage-matrix.json":
            find = _line_index(raw)
            for idx, c in enumerate(d["cases"]):
                inp = c.get("inputs", {})
                if isinstance(inp.get("chain"), dict):
                    cid = "%s#%d" % (c.get("code"), idx)
                    snaps.append(Snap(file=fn, case_id=cid, locator="inputs.chain", runner=c.get("runner"),
                                      case_verdict="REFUSE", case_refusal=c.get("expected_refusal"), verdict="REFUSE",
                                      refusal=c.get("expected_refusal"), scope="negative",
                                      exempt=c.get("allow_malformed_chain") is True, chain=inp["chain"], ctx=inp,
                                      case_ctx=inp, line=None))
        elif fn == "constraints-and-schemas.json":
            for i, fx in enumerate(d.get("negative_chainview_schema_fixtures", [])):
                if isinstance(fx.get("object"), dict):
                    snaps.append(Snap(file=fn, case_id=fx.get("id", "#%d" % i), locator="negative_chainview_schema_fixtures[%d].object" % i,
                                      runner="chainview_schema", case_verdict="REFUSE", case_refusal=fx.get("expected_refusal"),
                                      verdict="REFUSE", refusal=fx.get("expected_refusal"), scope="schema-negative",
                                      exempt=False, chain=fx["object"], ctx=fx, case_ctx=fx, line=None))
        elif fn == "trace-01-mail-offline-revoke.json" or fn == "trace-04-agent-guardian-intake.json":
            state = d["initial_chain_state"]
            for st in d["steps"]:
                if "chain_patch" in st:
                    state = merge_patch(state, st["chain_patch"])
                if "expected_verdict" in st:
                    v = st["expected_verdict"]; r = st.get("expected_refusal")
                else:
                    v = "REFUSE"; r = st.get("expected_seal_refusal")
                snaps.append(Snap(file=fn, case_id="%s#step-%d" % (fn.split("-")[0] + "-" + fn.split("-")[1], st["step"]),
                                  locator="state@step-%d" % st["step"], runner="trace", case_verdict=v, case_refusal=r,
                                  verdict=v, refusal=r, scope=scope_of(v), exempt=False, chain=state, ctx=st, case_ctx=d,
                                  line=None))
        elif fn == "trace-02-guardian-succession-assent.json":
            base = d["chain_state"]
            for i, av in enumerate(d["assent_verdicts"]):
                v = av.get("expected_verdict"); r = av.get("expected_refusal")
                snaps.append(Snap(file=fn, case_id="trace-02#step-%d" % (i + 1), locator="chain_state", runner="trace",
                                  case_verdict=v, case_refusal=r, verdict=v, refusal=r, scope=scope_of(v), exempt=False,
                                  chain=base, ctx=av, case_ctx=d, line=None))
            ct = d["co_tenant_same_role_contract"]
            v = ct.get("expected_verdict")
            snaps.append(Snap(file=fn, case_id="trace-02#step-4", locator="chain_state", runner="trace", case_verdict=v,
                              case_refusal=None, verdict=v, refusal=None, scope=scope_of(v), exempt=False, chain=base,
                              ctx=ct, case_ctx=d, line=None))
            nr = d["name_recovery_positive_traces"]
            for step, bk, vkey, rkey in ((5, "branch_a_timely_0x10_cancel_restores_b1", "expected_verdict", None),
                                         (6, "branch_a_timely_0x10_cancel_restores_b1", None, "expected_cancelled_b2_refusal"),
                                         (7, "branch_b_post_delay_recovery_promotes_b3", "expected_verdict", None),
                                         (8, "branch_b_post_delay_recovery_promotes_b3", None, "expected_superseded_b1_refusal")):
                br = nr[bk]
                if vkey:
                    v = br.get(vkey); r = None
                else:
                    v = "REFUSE"; r = br.get(rkey)
                snaps.append(Snap(file=fn, case_id="trace-02#step-%d" % step, locator="name_recovery_positive_traces.%s.chain_state" % bk,
                                  runner="trace", case_verdict=v, case_refusal=r, verdict=v, refusal=r, scope=scope_of(v),
                                  exempt=False, chain=br["chain_state"], ctx=br, case_ctx=d, line=None))
        elif fn == "trace-03-delegation-pool-single-use.json":
            init = d["initial_chain_state"]
            patched = merge_patch(init, d["confirm_use_tx_patch"])
            t = d["child_1_trace"]
            plan = [(1, init, t["step_a_mempool_unconfirmed"].get("expected_verdict"), t["step_a_mempool_unconfirmed"].get("expected_refusal")),
                    (2, patched, t["step_b_crash_in_effect_window"].get("expected_verdict_after_restart"), None),
                    (3, patched, t["step_c_confirmed_execute"].get("expected_verdict"), None),
                    (4, patched, t["step_d_unauthenticated_replay_rejected"].get("expected_verdict"), t["step_d_unauthenticated_replay_rejected"].get("expected_refusal")),
                    (5, patched, t["step_e_authenticated_replay_same_invocation_id"].get("expected_verdict"), None),
                    (6, merge_patch(patched, t["step_f_new_nonce_replay"].get("chain_patch") or {}), t["step_f_new_nonce_replay"].get("expected_verdict"), t["step_f_new_nonce_replay"].get("expected_refusal")),
                    (7, patched, d["atomic_quota_rollback"].get("expected_verdict"), d["atomic_quota_rollback"].get("expected_refusal")),
                    (8, patched, "REFUSE", d["child_2_issuer_revocation"].get("first_observation_refusal")),
                    (9, patched, "REFUSE", d["child_2_issuer_revocation"].get("subsequent_request_refusal"))]
            for step, ch, v, r in plan:
                snaps.append(Snap(file=fn, case_id="trace-03#step-%d" % step, locator="state@step-%d" % step, runner="trace",
                                  case_verdict=v, case_refusal=r, verdict=v, refusal=r, scope=scope_of(v), exempt=False,
                                  chain=ch, ctx={}, case_ctx=d, line=None))
    return snaps, meta
