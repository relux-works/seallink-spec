package services

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"seallink.audit/go/internal/algebra"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

func qkey(q M) [4]string {
	return [4]string{s(q["kind"]), s(q["resource"]), s(q["unit"]), s(q["window"])}
}
func hasQuota(rows []any, key [4]string) M {
	for _, x := range rows {
		if qkey(m(x)) == key {
			return m(x)
		}
	}
	return nil
}
func validQuotas(cap M, session []any, reg M) bool {
	for _, x := range a(reg["required_quotas"]) {
		r := m(x)
		has := func(rows []any) bool {
			for _, y := range rows {
				q := m(y)
				if q["kind"] == r["kind"] && q["unit"] == r["unit"] && q["resource"] == cap["target"] {
					return true
				}
			}
			return false
		}
		if !has(session) || !has(a(cap["quotas"])) {
			return false
		}
	}
	return true
}
func (v verifier) recipient(rec, envelope, bundle M) string {
	required := s(rec["presence"])
	var policy M
	switch rec["mode"] {
	case "key":
		policy = keyPolicy(rec["key"])
		for _, k := range []string{"alg", "rp_id"} {
			if rec[k] != nil {
				policy[k] = rec[k]
			}
		}
	case "group":
		policy = m(rec["threshold"])
	case "name":
		_, _, c := v.resolve(rec, true, true)
		if c != "" {
			return c
		}
		proof := m(bundle["recipient_auth_proof"])
		entry := m(proof["entry"])
		if entry == nil {
			return "AUTH_KEY_UNPINNED"
		}
		if c = v.callCode("set_entry", M{"set_kind": "auth", "entry_proof": proof, "owner_manifest": bundle["recipient_manifest"], "owner_name": rec["name"], "expected_registration": rec["registration"], "expected_owner_policy": rec["owner_policy"]}); c != "" {
			return c
		}
		policy = keyPolicy(entry["key"])
		for _, k := range []string{"alg", "rp_id"} {
			if entry[k] != nil {
				policy[k] = entry[k]
			}
		}
		required = s(entry["presence"])
		if rec["min_presence"] == "uv" && required != "uv" || rec["min_presence"] == "up" && required != "up" && required != "uv" {
			return "WIRE_SIGNATURE"
		}
	default:
		return "SESSION_INVALID"
	}
	cfg := copyM(v.cfg, M{"required_presence": required, "expected_policy": policy})
	v.cfg = cfg
	return v.wire(envelope, "seallink-session-open/1", policy)
}
func (v verifier) sessionOpen() protocol.Observation {
	const bad = "SESSION_INVALID"
	i := v.i
	doc := m(i["session_open"])
	if c := v.wire(doc, "seallink-session-open/1", nil); c != "" {
		return obs(c)
	}
	p := m(doc["payload"])
	op := s(p["op"])
	bundle := m(i["bundle"])
	grants := a(bundle["grants"])
	path := a(p["proof_path"])
	if len(grants) == 0 || len(grants) != len(path) {
		return obs("SESSION_INVALID")
	}
	leaf := m(grants[len(grants)-1])
	lp := m(leaf["payload"])
	if c := v.wire(leaf, "seallink-grant/1", nil); c != "" {
		return obs(c)
	}
	id := hash(lp)
	for j, g := range grants {
		if hash(m(m(g)["payload"])) != m(path[j])["grant_id"] {
			return obs("SESSION_INVALID")
		}
	}
	j, e := v.open()
	if e != nil {
		return obs(e.Error())
	}
	st := j.Snapshot()
	sessionID := s(p["session_id"])
	prior := m(m(st["sessions"])[sessionID])
	if op != "open" && (prior == nil || prior["closed"] == true || prior["grant_id"] != id || prior["slot_binding"] != p["slot_binding"]) {
		return obs(bad)
	}
	if !v.fresh(p, "iat", "exp") || n(p["exp"])-v.now() > 3600 {
		return obs(bad)
	}
	if m(st["nonces"])[s(p["nonce"])] != nil {
		return obs("INVOKE_REPLAY")
	}
	cfg := m(i["executor_cfg"])
	if cfg == nil || m(p["executor"])["name"] != cfg["name"] || m(p["executor"])["key"] != cfg["key"] {
		return obs("GRANT_EXECUTOR_MISMATCH")
	}
	if c := v.recipient(m(lp["recipient"]), doc, bundle); c != "" {
		if op != "close" || c != "WIRE_SIGNATURE" {
			return obs(c)
		}
		issuer := m(m(m(grants[0])["payload"])["issuer"])
		if c = domain.Issuer(v.root, v.ch, issuer, doc, "grant", -1, copyM(v.cfg, i)); c != "" {
			return obs(c)
		}
		if _, _, c = v.resolve(issuer, false, true); c != "" {
			return obs(c)
		}
	}
	if op != "close" {
		for _, x := range grants {
			p2 := m(m(x)["payload"])
			if cutoff := p2["not_after_unix"]; cutoff != nil && n(p["exp"]) > n(cutoff) {
				return obs(bad)
			}
		}
		for _, k := range []string{"contract", "framework_contract"} {
			window := m(m(bundle[k])["window"])
			if end := window["not_after_unix"]; end != nil && n(p["exp"]) > n(end) {
				return obs(bad)
			}
		}
		if len(grants) != 1 {
			return protocol.Missing("live delegated session chain must verify parent allocation and stop seal")
		}
		if c := v.backing(leaf, m(path[0]), st, copyM(i, bundle), true); c != "" {
			return obs(c)
		}
		if c := v.executor(lp, cfg); c != "" {
			return obs(c)
		}
		session := a(p["quotas"])
		existing := a(prior["quotas"])
		bounded := map[[4]string]uint64{}
		for _, x := range a(lp["capabilities"]) {
			cap := m(x)
			reg := v.action(s(cap["action"]))
			if reg == nil || reg["allows_bearer_session"] != true {
				return obs(bad)
			}
			if !validQuotas(cap, session, reg) {
				return obs("QUOTA_EXCEEDED")
			}
			for _, y := range a(cap["quotas"]) {
				q := m(y)
				k := qkey(q)
				maxv, ok := bounded[k]
				if !ok || n(q["max"]) < maxv {
					bounded[k] = n(q["max"])
				}
			}
		}
		for _, x := range session {
			q := m(x)
			cap, exists := bounded[qkey(q)]
			if !exists || n(q["max"]) > cap {
				return obs(bad)
			}
			if op == "extend" {
				old := hasQuota(existing, qkey(q))
				if old == nil || n(q["max"]) > n(old["max"]) {
					return obs(bad)
				}
			}
		}
	}
	extra := M{}
	var digest string
	if op == "open" {
		var rawToken, rawID [32]byte
		if _, e = rand.Read(rawID[:]); e != nil {
			return protocol.Missing(e.Error())
		}
		if _, e = rand.Read(rawToken[:]); e != nil {
			return protocol.Missing(e.Error())
		}
		sessionID = hex.EncodeToString(rawID[:])
		token := hex.EncodeToString(rawToken[:])
		ch := sha256.Sum256([]byte(token))
		digest = hex.EncodeToString(ch[:])
		extra["bearer_token"] = token
		extra["session_id"] = sessionID
	}
	body := M{"session_id": sessionID, "grant_id": id, "slot_binding": p["slot_binding"], "op": op, "nonce": p["nonce"], "expires_at": p["exp"], "recorded_at": v.ch["now"], "quotas": p["quotas"], "proof_path": p["proof_path"]}
	if digest != "" {
		body["token_sha256"] = digest
	}
	if h := m(v.ch["blocks"])[s(m(m(grants[0])["payload"])["recent_block"])]; h != nil {
		body["root_recent_height"] = h
	}
	if e = j.Append("session-state", body); e != nil {
		return obs(e.Error())
	}
	return change(j, st, extra)
}
func (v verifier) bearer() protocol.Observation {
	const bad = "SESSION_INVALID"
	i := v.i
	token := s(i["token"])
	if len(token) != 64 || strings.ToLower(token) != token {
		return obs(bad)
	}
	if _, err := hex.DecodeString(token); err != nil {
		return obs(bad)
	}
	reg := v.action(s(i["action"]))
	if reg == nil {
		return obs("INVOKE_ACTION_DENIED")
	}
	if c := v.callCode("chain_obs", M{"risk_class": reg["risk_class"]}); c != "" {
		return obs(c)
	}
	j, e := v.open()
	if e != nil {
		return obs(e.Error())
	}
	st := j.Snapshot()
	var row M
	var id string
	for key, x := range m(st["sessions"]) {
		ses := m(x)
		if constantToken(token, ses["token_sha256"]) {
			row = ses
			id = key
			break
		}
	}
	if row == nil || row["closed"] == true || row["slot_binding"] != i["slot_binding"] || v.now() >= n(row["exp"]) {
		return obs(bad)
	}
	if m(st["closures"])[s(row["grant_id"])] != nil {
		return obs("GRANT_CLOSED")
	}
	grant := m(i["grant_env"])
	gp := m(grant["payload"])
	if gp == nil || hash(gp) != row["grant_id"] {
		return obs(bad)
	}
	path := a(row["proof_path"])
	if len(path) > 1 || gp["parent"] != nil {
		parent := m(i["parent_grant_env"])
		if parent == nil {
			return obs(bad)
		}
		if c := v.window(m(parent["payload"])); c != "" {
			return obs(c)
		}
		return protocol.Missing("delegated bearer backing parent authority/stop-seal and row-allocation checks")
	}
	var p M
	if len(path) == 1 {
		p = m(path[0])
		if p["grant_id"] != row["grant_id"] {
			return obs(bad)
		}
	}
	if c := v.backing(grant, p, st, i, true); c != "" {
		return obs(c)
	}
	cfg := m(i["executor_cfg"])
	if cfg == nil {
		return obs("GRANT_EXECUTOR_MISMATCH")
	}
	if c := v.executor(gp, cfg); c != "" {
		return obs(c)
	}
	if reg["allows_bearer_session"] != true {
		return obs(bad)
	}
	if !member(cfg["actions"], s(i["action"])) {
		return obs("INVOKE_ACTION_DENIED")
	}
	args := m(i["arguments"])
	if wire.ValidateSchema(v.root, s(reg["args_schema"]), args) != nil {
		return obs("WIRE_MEMBER")
	}
	var cap M
	for _, x := range a(gp["capabilities"]) {
		q := m(x)
		if q["action"] == i["action"] && q["target"] == i["target"] {
			cap = q
			break
		}
	}
	if cap == nil {
		return obs("INVOKE_ACTION_DENIED")
	}
	if !validQuotas(cap, a(row["quotas"]), reg) {
		return obs("QUOTA_EXCEEDED")
	}
	for k, x := range m(cap["where"]) {
		arg, ok := args[k]
		if i["action"] == "mail/read" {
			if k == "max_bytes" {
				arg, ok = m(i["actual_message_meta"])["size_bytes"]
			} else if k == "folder" || k == "sender_domain" {
				arg, ok = m(i["actual_message_meta"])[k]
			}
		}
		if !ok || !algebra.Match(m(x), arg) {
			return obs("INVOKE_CONSTRAINT_FAILED")
		}
	}
	// Name-backed mail resources require the holder to pin this exact provider.
	target := s(i["target"])
	if strings.HasPrefix(target, "mailbox:") {
		parts := strings.Split(target, ":")
		if len(parts) != 3 || parts[1] != m(gp["issuer"])["name"] {
			return obs("GRANT_TARGET_UNAUTHORIZED")
		}
		_, manifest, c := v.resolve(m(gp["issuer"]), true, true)
		if c != "" {
			return obs(c)
		}
		bound := false
		for _, x := range a(manifest["providers"]) {
			p := m(x)
			if p["service_type"] == "mail" && p["label"] == parts[2] && equal(p["provider"], cfg["pin"]) {
				bound = true
			}
		}
		if !bound {
			return obs("SERVICE_PROVIDER_UNBOUND")
		}
	} else if strings.HasPrefix(target, "station:") {
		parts := strings.Split(target, ":")
		if len(parts) != 3 || parts[1] != m(gp["issuer"])["name"] || cfg["name"] != parts[1] {
			return obs("GRANT_TARGET_UNAUTHORIZED")
		}
	} else {
		return protocol.Missing("target authority check for service profile " + s(reg["profile"]))
	}
	var lines []any
	for _, x := range a(cap["quotas"]) {
		q := m(x)
		k := qkey(q)
		sq := hasQuota(a(row["quotas"]), k)
		if sq == nil {
			continue
		}
		amount, ok := quotaAmount(k[0], s(i["action"]), k[2], args)
		if !ok {
			return obs("QUOTA_EXCEEDED")
		}
		bucket := "term"
		if k[3] != "term" {
			mode, period, _ := strings.Cut(k[3], ":")
			size, _ := strconv.ParseUint(period, 10, 64)
			if size == 0 {
				return obs("WIRE_MEMBER")
			}
			if mode == "seconds" {
				if n(m(st["quota_watermarks"])[strings.Join(k[:], "|")]) > v.now() {
					return obs("QUOTA_CLOCK_REGRESSION")
				}
				bucket = fmt.Sprintf("sec:%d", v.now()/size*size)
			} else {
				bh := n(gp["not_before_height"])
				bucket = fmt.Sprintf("blk:%d", bh+(n(v.ch["tip_height"])-bh)/size*size)
			}
		}
		for _, account := range []string{"session", "own"} {
			limit := n(q["max"])
			scope := account + ":" + s(row["grant_id"])
			if account == "session" {
				limit = n(sq["max"])
				scope = account + ":" + id
			}
			used := j.Balance(scope, strings.Join(k[:], "|"), bucket)
			if amount > limit || used > limit-amount {
				return obs("QUOTA_EXCEEDED")
			}
			lines = append(lines, M{"account": account, "grant_id": row["grant_id"], "quota_kind": k[0], "resource": k[1], "unit": k[2], "window": k[3], "bucket_id": bucket, "amount": strconv.FormatUint(amount, 10)})
		}
	}
	if lines == nil {
		lines = []any{}
	}
	body := M{"session_id": id, "grant_id": row["grant_id"], "action": i["action"], "recorded_at": v.ch["now"], "debits": lines}
	if e = j.Append("session-use", body); e != nil {
		return obs(e.Error())
	}
	return change(j, st, M{"debit_count": len(lines)})
}
