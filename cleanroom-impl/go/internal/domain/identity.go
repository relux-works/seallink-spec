package domain

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/wire"
	"strings"
)

func (e env) openJ() (*journal.Journal, string) {
	state := obj(e.i["journal"])
	if _, provided := e.i["journal"]; !provided && (e.i["command"] != nil || e.i["upgrade"] != nil) {
		var id [32]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, "JOURNAL_LOST"
		}
		state = M{"journal_id": hex.EncodeToString(id[:])}
	}
	if state == nil {
		return nil, "JOURNAL_LOST"
	}
	cfg := copyM(e.cfg)
	for _, k := range []string{"external_witness", "write_token", "write_race"} {
		if x, ok := e.i[k]; ok {
			cfg[k] = x
		}
	}
	j, er := journal.Open(e.root, state, cfg)
	if er != nil {
		return nil, er.Error()
	}
	return j, ""
}
func perKey(alg, key, rp any) M {
	p := single(key)
	if a := s(alg); a != "" && a != "bip340" {
		p["alg"] = a
	}
	if rp != nil {
		p["rp_id"] = rp
	}
	return p
}
func serviceRP(sid, rp string) bool {
	if strings.ContainsAny(sid, "?#@") || rp == "" || !strings.Contains(rp, ".") {
		return false
	}
	if !strings.Contains(sid, "://") {
		sid = "https://" + sid
	}
	u, er := url.Parse(sid)
	if er != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == rp || strings.HasSuffix(h, "."+rp)
}
func presence(doc M, which any) bool {
	if which != "up" && which != "uv" {
		return true
	}
	for _, x := range arr(obj(doc["signatures"])["sigs"]) {
		b := hexBytes(obj(x)["authenticator_data_hex"])
		if len(b) < 37 || b[32]&1 == 0 || which == "uv" && b[32]&4 == 0 {
			return false
		}
	}
	return true
}
func (e env) nonceCommit(scope string, p M, j *journal.Journal, expiry any) (M, string) {
	if er := j.Append("nonce", M{"scope": scope, "nonce": p["nonce"], "invocation_id": ca(p), "expires_at": expiry}); er != nil {
		return nil, er.Error()
	}
	snap := j.Snapshot()
	return M{"journal": snap, "journal_writes": 1, "zero_writes": false, "zero_closures": true}, ""
}
func (e env) auth(upgrade bool) (M, string) {
	field, typ := "challenge", "seallink-auth-challenge/1"
	if upgrade {
		field, typ = "upgrade", "seallink-auth-upgrade/1"
	}
	doc := obj(e.i[field])
	p := obj(doc["payload"])
	if c := e.wire(doc, typ); c != "" {
		return nil, c
	}
	j, c := e.openJ()
	if c != "" {
		return nil, c
	}
	if c = e.network(p); c != "" {
		return nil, c
	}
	sid := e.i["service_id"]
	if upgrade {
		sid = e.i["expected_service_id"]
	}
	if sid != p["service_id"] {
		return nil, "AUTH_CHALLENGE_INVALID"
	}
	record := obj(obj(obj(e.i["journal"])["auth_nonces"])[s(p["nonce"])])
	if record == nil || record["used"] == true {
		return nil, "AUTH_CHALLENGE_INVALID"
	}
	for _, k := range []string{"service_id", "issued_at", "expires_at", "audience", "channel_binding"} {
		if !eq(record[k], p[k]) && !(p[k] == nil && record[k] == nil) {
			return nil, "AUTH_CHALLENGE_INVALID"
		}
	}
	for _, k := range []string{"audience", "channel_binding"} {
		if exp, ok := e.i["expected_"+k]; ok && !eq(exp, p[k]) {
			return nil, "AUTH_CHALLENGE_INVALID"
		}
	}
	t1, t2, now := n(p["issued_at"], 0), n(p["expires_at"], -1), n(e.c["now"], -1)
	if now < t1 || now >= t2 || t2-t1 > 120 || t2 <= t1 {
		return nil, "AUTH_CHALLENGE_EXPIRED"
	}
	if !eq(perKey(p["auth_alg"], p["auth_pubkey"], p["rp_id"]), obj(doc["signatures"])["policy"]) {
		return nil, "WIRE_SIGNATURE"
	}
	if strings.HasPrefix(s(p["auth_alg"]), "fido2-") {
		if expected := s(e.i["expected_rp_id"]); expected != "" {
			if expected != p["rp_id"] {
				return nil, "AUTH_CHALLENGE_INVALID"
			}
		} else if !serviceRP(s(sid), s(p["rp_id"])) {
			return nil, "AUTH_CHALLENGE_INVALID"
		}
	}
	if upgrade {
		if e.opt("expected_provisional_auth_alg", "bip340") != p["auth_alg"] || e.i["expected_provisional_auth_pubkey"] != p["auth_pubkey"] || e.i["expected_provisional_rp_id"] != p["rp_id"] || e.i["expected_account_id"] != nil && e.i["expected_account_id"] != p["account_id"] {
			return nil, "AUTH_CHALLENGE_INVALID"
		}
	}
	if name := s(p["name"]); name != "" {
		st, c := e.name(name, obj(e.i["expected_registration"]), nil, -1)
		if c != "" {
			return nil, c
		}
		if upgrade {
			if p["firstupdate_txid"] != st.registration["txid"] {
				return nil, "AUTH_CHALLENGE_INVALID"
			}
			if n(e.c["tip_height"], -1)-st.history[0].height+1 < e.depth() {
				return nil, "CHAIN_DEPTH_INSUFFICIENT"
			}
		}
		if c = e.checkOriginFor(st, true); c != "" {
			return nil, c
		}
		if obj(e.i["auth_proof"]) == nil {
			return nil, "AUTH_KEY_UNPINNED"
		}
		en, c := e.set(name, "auth", obj(e.i["auth_proof"]), nil, st.registration, st.owner, st)
		if c != "" {
			return nil, c
		}
		if !eq(perKey(en["alg"], en["key"], en["rp_id"]), obj(doc["signatures"])["policy"]) {
			return nil, "AUTH_KEY_UNPINNED"
		}
		if !presence(doc, en["presence"]) {
			return nil, "WIRE_SIGNATURE"
		}
	}
	return e.nonceCommit("auth", p, j, p["expires_at"])
}
func (e env) command() (M, string) {
	doc := obj(e.i["command"])
	p := obj(doc["payload"])
	if c := e.wire(doc, "seallink-owner-command/1"); c != "" {
		return nil, c
	}
	if e.i["is_foreign_service"] == true || e.i["expected_target_executor"] != nil && !eq(e.i["expected_target_executor"], p["target_executor"]) {
		return nil, "DEVICE_UNAUTHORIZED"
	}
	j, c := e.openJ()
	if c != "" {
		return nil, c
	}
	if c = e.network(p); c != "" {
		return nil, c
	}
	if now := n(e.c["now"], -1); now < n(p["iat"], 0) || now >= n(p["exp"], 0) {
		return nil, "INVOKE_TIME_INVALID"
	}
	st, c := e.name(s(p["owner"]), nil, nil, -1)
	if c != "" {
		return nil, c
	}
	if c = e.checkOriginFor(st, true); c != "" {
		return nil, c
	}
	if e.i["device_proof"] == nil {
		return nil, "DEVICE_UNAUTHORIZED"
	}
	en, c := e.set(st.name, "devices", obj(e.i["device_proof"]), obj(e.i["owner_manifest"]), st.registration, st.owner, st)
	if c != "" {
		return nil, c
	}
	if !eq(perKey(en["alg"], en["key"], en["rp_id"]), obj(doc["signatures"])["policy"]) || n(en["ceiling"], -1) < n(p["level"], 0) {
		return nil, "DEVICE_UNAUTHORIZED"
	}
	if !presence(doc, en["presence"]) {
		return nil, "WIRE_SIGNATURE"
	}
	return e.nonceCommit("owner-command", p, j, p["exp"])
}
func (e env) statement() string {
	doc := obj(e.i["statement"])
	p := obj(doc["payload"])
	if c := e.wire(doc, "seallink-statement/1"); c != "" {
		return c
	}
	if c := e.network(p); c != "" {
		return c
	}
	now := n(e.c["now"], -1)
	if now < n(p["not_before"], 0) || now >= n(p["not_after"], 0) {
		return "INVOKE_TIME_INVALID"
	}
	kind := s(p["statement_kind"])
	sign := obj(doc["signatures"])
	pol := obj(sign["policy"])
	device := e.i["device_proof"] != nil || pol["alg"] != nil
	if device && (e.i["is_foreign_service"] == true || kind == "root-rotate" || kind == "root-cancel" || strings.HasPrefix(kind, "migration-")) {
		return "DEVICE_UNAUTHORIZED"
	}
	if kind == "profile-section" && obj(p["subject"])["visibility"] == "private" && (e.i["private_body_hex"] != nil || e.i["private_body_salt_hex"] != nil) {
		body, er := hex.DecodeString(s(e.i["private_body_hex"]))
		if er != nil || !validHex(e.i["private_body_salt_hex"], 64) || s(p["body_sha256"]) != hex.EncodeToString(tag("seallink-clause/1", append(hexBytes(e.i["private_body_salt_hex"]), body...))) {
			return "MANIFEST_MISMATCH"
		}
	}
	pin := obj(p["issuer"])
	st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), -1)
	if c != "" {
		return c
	}
	if c = e.checkOriginFor(st, doc["guardian_approvals"] == nil); c != "" {
		return c
	}
	if device {
		en, c := e.set(st.name, "devices", obj(e.i["device_proof"]), obj(e.i["owner_manifest"]), st.registration, st.owner, st)
		if c != "" {
			return c
		}
		if !eq(pol, perKey(en["alg"], en["key"], en["rp_id"])) || n(en["ceiling"], -1) < 1 {
			return "DEVICE_UNAUTHORIZED"
		}
		if !presence(doc, en["presence"]) {
			return "WIRE_SIGNATURE"
		}
	} else {
		if doc["guardian_approvals"] != nil {
			return incomplete + "statement guardian authority"
		}
		if kind == "migration-fence" {
			return incomplete + "source receipt-key derivation"
		}
		pol, c = e.role(st, "grant", pol, -1, true)
		if c != "" {
			return c
		}
		if c = e.breaks(st, "grant", pol, -1); c != "" {
			return c
		}
	}
	if v := e.i["expected_policy"]; v != nil && !eq(pol, v) {
		return "WIRE_SIGNATURE"
	}
	if st.missingEvidence {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	if seal := obj(p["seal"]); seal != nil {
		c, _ = e.seal(seal, false)
		if c != "" {
			return c
		}
	}
	return ""
}
func canonicalObj(o any) []byte { b, _ := wire.Canonical(o); return b }
