package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

func contentID(v any) string {
	b, err := Canonical(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func docPayload(v M) M {
	if p, ok := v["payload"]; ok {
		return Obj(p)
	}
	return v
}
func checkedDoc(root string, v any, typ string, modules []string, in M) (M, string) {
	var raw []byte
	var err error
	switch x := v.(type) {
	case string:
		raw = []byte(x)
	case []byte:
		raw = x
	default:
		raw, err = Canonical(v)
	}
	if err != nil {
		return nil, "WIRE_MEMBER"
	}
	code := ValidateWireOpts(root, raw, typ, modules, CryptoOptions{AllowHTTPLocalhost: in["allow_localhost_fido2"] == true, FIDO: slices.Contains(modules, "webauthn-fido2"), AllowedOrigins: stringsIn(in["allowed_fido2_origins"])})
	if code != "" {
		return nil, code
	}
	if m := Obj(v); m != nil {
		return m, ""
	}
	return ParseJCS(raw)
}
func stringsIn(v any) []string {
	a := Arr(v)
	if a == nil {
		return nil
	}
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = Str(x)
	}
	return s
}
func defaultString(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	return Str(v)
}
func sameDoc(a, b any) bool {
	return a != nil && b != nil && contentID(a) != "" && contentID(a) == contentID(b)
}
func scoped(p M, scope ChainScope) bool {
	if n, ok := p["network"]; ok && n != scope.Network {
		return false
	}
	if g, ok := p["genesis"]; ok && g != scope.Genesis {
		return false
	}
	return true
}
func expectedSigner(alg, key, rp string) M {
	p := M{"m": 1, "pks": []any{key}}
	if alg != "bip340" {
		p["alg"] = alg
	}
	if rp != "" {
		p["rp_id"] = rp
	}
	return p
}
func signatureOptions(in M, mods []string) CryptoOptions {
	hosts := in["expected_hosts"]
	if hosts == nil {
		hosts = in["expected_origin_hosts"]
	}
	cfg := Obj(in["executor_cfg"])
	if hosts == nil {
		hosts = cfg["expected_hosts"]
	}
	rp := defaultString(in["expected_rp_id"], Str(cfg["expected_rp_id"]))
	return CryptoOptions{AllowHTTPLocalhost: in["allow_localhost_fido2"] == true, FIDO: slices.Contains(mods, "webauthn-fido2"), Domain: true, ExpectedRP: rp, ExpectedHosts: stringsIn(hosts), AllowedOrigins: stringsIn(in["allowed_fido2_origins"])}
}

var serviceNamePin = regexp.MustCompile(`^(?:id|d|p)/[a-z0-9][a-z0-9._-]{0,251}$`)

func authorizeAuthRP(o *CryptoOptions, service, rp string) bool {
	explicitRP := o.ExpectedRP != ""
	if explicitRP && o.ExpectedRP != rp || !validRP(rp) {
		return false
	}
	if strings.ContainsAny(service, "?#@\\") {
		return false
	}
	address := service
	if !strings.HasPrefix(address, "https://") && !strings.HasPrefix(address, "http://") {
		if strings.Contains(address, "/") {
			// Provider NamePins have no transport authority; use the explicit RP.
			if !explicitRP || !serviceNamePin.MatchString(address) {
				return false
			}
			if o.ExpectedHosts == nil {
				o.ExpectedHosts = []string{rp}
			}
			return true
		}
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost" && o.AllowHTTPLocalhost) {
		return false
	}
	host := u.Hostname()
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	} else if u.Scheme == "https" {
		port = "443"
	} else {
		port = "80"
	}
	if !validRP(host) || !(host == rp || rp != "localhost" && strings.HasSuffix(host, "."+rp)) {
		return false
	}
	if !explicitRP && host != rp {
		return false
	}
	o.ExpectedRP = rp
	if o.ExpectedHosts == nil {
		o.ExpectedHosts = []string{u.Scheme + "://" + host + ":" + port}
	}
	return true
}

type serviceRegistry struct {
	actions map[string]M
	err     error
}

var registryCache sync.Map

func actionProfile(root, action string) (M, error) {
	var loaded serviceRegistry
	if v, ok := registryCache.Load(root); ok {
		loaded = v.(serviceRegistry)
	} else {
		b, err := os.ReadFile(filepath.Join(root, "registry", "actions.json"))
		loaded.err = err
		if err == nil {
			var reg struct{ Actions []M }
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber()
			loaded.err = dec.Decode(&reg)
			loaded.actions = map[string]M{}
			for _, v := range reg.Actions {
				loaded.actions[Str(v["action"])] = v
			}
		}
		registryCache.Store(root, loaded)
	}
	return loaded.actions[action], loaded.err
}
func authWithJournal(runner string, in M, mods []string, root string, j *FencedJournal) (result Result) {
	purpose, field, service := "auth-challenge", "challenge", Str(in["service_id"])
	if runner == "auth_upgrade" {
		purpose, field, service = "auth-upgrade", "upgrade", Str(in["expected_service_id"])
	}
	env, code := checkedDoc(root, in[field], "seallink-"+purpose+"/1", mods, in)
	if code != "" {
		return refused(code)
	}
	p := docPayload(env)
	ch := Obj(in["chain"])
	scope := journalRunnerScope(in)
	if !scoped(p, scope) || !scoped(ch, scope) {
		return refused("CHAIN_MISMATCH")
	}
	if ch["clock_watermark"] == nil || ch["now"] == nil || Int(ch["now"]) < Int(ch["clock_watermark"]) {
		return refused("CHAIN_CLOCK_ERROR")
	}
	if rb := Obj(ch["rebracket_tip"]); rb != nil {
		now := defaultNum(rb, "now", Int(ch["now"]))
		if now < Int(ch["clock_watermark"]) || now < Int(ch["now"]) || defaultNum(rb, "header_time", Int(ch["tip_header_time"]))-now > 600 {
			return refused("CHAIN_CLOCK_ERROR")
		}
		br := Obj(ch["observation_bracket"])
		sameTip := func(v M) bool { return v["hash"] == ch["tip_hash"] && Int(v["height"]) == Int(ch["tip_height"]) }
		if !sameTip(rb) || ((br != nil || in["require_observation_bracket"] != false) && (br["consistent"] != true || !sameTip(Obj(br["start"])) || !sameTip(Obj(br["end"])))) {
			return refused("CHAIN_OBSERVATION_VOID")
		}
	}
	if j == nil && in["journal"] == nil {
		return refused("JOURNAL_LOST")
	}
	if j == nil {
		j, code = JournalFromSeed(Obj(in["journal"]), scope, root)
	} else {
		code = j.Check(scope)
	}
	if code != "" {
		return refused(code)
	}
	after := observeJournal(j, in)
	defer func() { result = after(result) }()
	if runner == "auth_challenge" && p["name"] == nil && in["account_upgraded"] == true {
		return refused("AUTH_CHALLENGE_INVALID")
	}
	nonce := Str(p["nonce"])
	record := j.Nonce("auth", nonce)
	if runner == "auth_upgrade" && (in["expected_account_id"] == nil || in["expected_account_id"] != p["account_id"]) {
		return refused("AUTH_CHALLENGE_INVALID")
	}
	if record == nil || record["purpose"] != purpose || record["used"] == true || p["service_id"] != service || record["service_id"] != service {
		return refused("AUTH_CHALLENGE_INVALID")
	}
	for _, k := range []string{"issued_at", "expires_at", "audience", "channel_binding"} {
		if record[k] != p[k] {
			return refused("AUTH_CHALLENGE_INVALID")
		}
	}
	for _, k := range []string{"audience", "channel_binding"} {
		if v, ok := in["expected_"+k]; ok && p[k] != v {
			return refused("AUTH_CHALLENGE_INVALID")
		}
	}
	start, end, now := Int(p["issued_at"]), Int(p["expires_at"]), sessionNow(ch)
	if end <= start {
		return refused("AUTH_CHALLENGE_INVALID")
	}
	alg, key, rp := Str(p["auth_alg"]), Str(p["auth_pubkey"]), Str(p["rp_id"])
	if runner == "auth_upgrade" && (key != Str(in["expected_provisional_auth_pubkey"]) || alg != defaultString(in["expected_provisional_auth_alg"], "bip340") || in["expected_provisional_rp_id"] != nil && rp != Str(in["expected_provisional_rp_id"])) {
		return refused("AUTH_KEY_UNPINNED")
	}
	if end-start > 120 || now < start || now >= end {
		return refused("AUTH_CHALLENGE_EXPIRED")
	}
	opts := signatureOptions(in, mods)
	opts.ExpectedPolicy = expectedSigner(alg, key, rp)
	if strings.HasPrefix(alg, "fido2-") && !authorizeAuthRP(&opts, service, rp) {
		return refused("AUTH_CHALLENGE_INVALID")
	}
	if runner == "auth_upgrade" && strings.HasPrefix(alg, "fido2-") && in["expected_provisional_rp_id"] == nil {
		return refused("AUTH_KEY_UNPINNED")
	}
	if c := CryptoEnvelope(env, opts); c != "" {
		return refused(c)
	}
	if p["name"] != nil {
		if code := ObserveChain(ch, in); code != "" {
			return refused(code)
		}
		i := maps.Clone(in)
		i["name"] = p["name"]
		i["record_head"] = false
		n, _ := ResolveName(i, mods, root, j)
		if n.Verdict != "ADMIT" {
			return n
		}
		lineage := Obj(Obj(ch["names"])[Str(p["name"])])
		if runner == "auth_upgrade" {
			if Obj(lineage["registration"])["txid"] != p["firstupdate_txid"] {
				return refused("NAME_OWNER_MISMATCH")
			}
			ups := Arr(lineage["updates"])
			if len(ups) == 0 {
				return refused("NAME_HISTORY_UNAVAILABLE")
			}
			if Int(ch["tip_height"])-Int(Obj(ups[0])["confirmed_height"])+1 < max(int64(1), Int(in["operator_min_depth"])) {
				return refused("CHAIN_DEPTH_INSUFFICIENT")
			}
		}
		authenticate := func(entry M) string {
			if defaultString(entry["alg"], "bip340") != alg || entry["key"] != key || Str(entry["rp_id"]) != rp {
				return "AUTH_KEY_UNPINNED"
			}
			opts.Presence = Str(entry["presence"])
			return CryptoEnvelope(env, opts)
		}
		if _, res := verifyLiveSetContext(i, mods, root, j, "auth", Str(p["name"]), Obj(in["auth_proof"]), nil, false, true, authenticate); res.Verdict != "ADMIT" {
			return res
		}
	}
	if name := Str(p["name"]); name != "" {
		if r := postAuthManifest(in, name, nil, mods, root, j); r.Verdict != "ADMIT" {
			return r
		}
	}
	body := M{"scope": "auth", "nonce": nonce, "invocation_id": contentID(p), "expires_at": p["expires_at"]}
	return ledgerVerdict(j.Append(scope, "nonce", body, root))
}

func serviceRun(runner string, in M, mods []string, root string) (Result, bool) {
	switch runner {
	case "auth_challenge", "auth_upgrade":
		return authWithJournal(runner, in, mods, root, nil), true
	case "invocation":
		return invocation(in, mods, root, nil), true
	case "owner_command", "statement", "set_entry", "member_entry_proof", "cert_entry_proof":
		return identityRun(runner, in, mods, root), true
	}
	return domainRun(runner, in, mods, root)
}
