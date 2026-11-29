package identity

import (
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/slcrypto"
)

// AuthReq is one verify_auth_challenge / verify_auth_upgrade call (SPEC-03 §5).
type AuthReq struct {
	Env                    map[string]any // the signed auth-challenge / auth-upgrade envelope
	ServiceID              string         // the verifier's own service identity
	AuthProof              any            // AuthEntryProof (nil when absent)
	ExpectedAudience       *string
	ExpectedChannelBinding *string
	ExpectedRpID           *string
	ExpectedRegistration   map[string]any

	// auth-upgrade only: the provisional cell binding.
	ExpectedAccountID       *string
	ExpectedProvAlg         string
	ExpectedProvPubkey      *string
	ExpectedProvRpID        *string
}

const maxAuthTTL = 120

// ServiceHost parses the ASCII hostname of a service_id ("host[:port]" or
// "https://host[:port][/path]"), rejecting '?', '#', '@', '\', bare TLDs and bad ports.
func ServiceHost(sid string) (string, bool) {
	if strings.ContainsAny(sid, "?#@\\ \t") || sid == "" {
		return "", false
	}
	rest := sid
	if i := strings.Index(sid, "://"); i >= 0 {
		scheme := sid[:i]
		rest = sid[i+3:]
		if scheme != "https" && !(scheme == "http" && (rest == "localhost" || strings.HasPrefix(rest, "localhost:") || strings.HasPrefix(rest, "localhost/"))) {
			return "", false
		}
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			rest = rest[:j]
		}
	} else if strings.ContainsRune(sid, '/') {
		return "", false
	}
	host := rest
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		host = rest[:j]
		if !validPort(rest[j+1:]) {
			return "", false
		}
	}
	if host != "localhost" && !slcrypto.ValidRpID(host) {
		return "", false
	}
	return host, true
}

func validPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return false
	}
	v := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		v = v*10 + int(p[i]-'0')
	}
	return v >= 1 && v <= 65535
}

// rpIDMatchesService implements the FIDO2 rp_id binding of SPEC-03 §5 item 1.
func rpIDMatchesService(rpID, serviceID string, expected *string) bool {
	if expected != nil {
		return rpID == *expected
	}
	host, ok := ServiceHost(serviceID)
	if !ok || !slcrypto.ValidRpID(rpID) {
		return false
	}
	return host == rpID || strings.HasSuffix(host, "."+rpID)
}

func optEq(p map[string]any, rec map[string]any, k string) bool {
	a, ha := p[k].(string)
	b, hb := rec[k].(string)
	return ha == hb && a == b
}

// checkRecord compares the payload against the service's own durable challenge record.
func (e *Env) checkRecord(r *AuthReq, p map[string]any) string {
	nonce := chain.S(p, "nonce")
	if chain.S(p, "service_id") != r.ServiceID {
		return "AUTH_CHALLENGE_INVALID"
	}
	rec := e.Journal.AuthNonces[nonce]
	if rec == nil {
		return "AUTH_CHALLENGE_INVALID"
	}
	if used, _ := rec["used"].(bool); used {
		return "AUTH_CHALLENGE_INVALID"
	}
	if _, consumed := e.Journal.Nonces[nonce]; consumed {
		return "AUTH_CHALLENGE_INVALID"
	}
	if chain.S(rec, "service_id") != r.ServiceID {
		return "AUTH_CHALLENGE_INVALID"
	}
	ri, _ := chain.I(rec, "issued_at")
	re, _ := chain.I(rec, "expires_at")
	pi, _ := chain.I(p, "issued_at")
	pe, _ := chain.I(p, "expires_at")
	if ri != pi || re != pe {
		return "AUTH_CHALLENGE_INVALID"
	}
	if !optEq(p, rec, "audience") || !optEq(p, rec, "channel_binding") {
		return "AUTH_CHALLENGE_INVALID"
	}
	if r.ExpectedAudience != nil && chain.S(p, "audience") != *r.ExpectedAudience {
		return "AUTH_CHALLENGE_INVALID"
	}
	if r.ExpectedChannelBinding != nil && chain.S(p, "channel_binding") != *r.ExpectedChannelBinding {
		return "AUTH_CHALLENGE_INVALID"
	}
	return ""
}

// VerifyAuthChallenge implements verify_auth_challenge (SPEC-03 §5 items 1-3).
func (e *Env) VerifyAuthChallenge(r *AuthReq) string {
	return e.verifyAuth(r, false)
}

// VerifyAuthUpgrade implements verify_auth_upgrade (SPEC-03 §5 item 4).
func (e *Env) VerifyAuthUpgrade(r *AuthReq) string {
	return e.verifyAuth(r, true)
}

func (e *Env) verifyAuth(r *AuthReq, upgrade bool) string {
	typ := "seallink-auth-challenge/1"
	if upgrade {
		typ = "seallink-auth-upgrade/1"
	}
	if c := wireVerify(r.Env, e.wireOpts(typ)); c != "" {
		return c
	}
	p := chain.Mp(r.Env, "payload")
	if c := e.Journal.CheckContinuity(); c != "" {
		return c
	}
	if c := e.V.CheckObservation(e.Obs); c != "" {
		return c
	}
	if c := e.chainID(p); c != "" {
		return c
	}
	if c := e.checkRecord(r, p); c != "" {
		return c
	}
	iat, _ := chain.I(p, "issued_at")
	exp, _ := chain.I(p, "expires_at")
	now := e.V.Now()
	if upgrade {
		// SPEC-GAP G-AUTH-TTL: auth-upgrade vectors classify expires_at <= issued_at as an
		// invalid (never issuable) challenge record, auth-challenge vectors as EXPIRED.
		if exp <= iat {
			return "AUTH_CHALLENGE_INVALID"
		}
	}
	if !(iat < exp && exp-iat <= maxAuthTTL) {
		return "AUTH_CHALLENGE_EXPIRED"
	}
	if !(iat <= now && now < exp) {
		return "AUTH_CHALLENGE_EXPIRED"
	}
	alg := chain.S(p, "auth_alg")
	pub := chain.S(p, "auth_pubkey")
	rpID := chain.S(p, "rp_id")
	// Authoritative policy binding: the signing policy is exactly (auth_alg, auth_pubkey, rp_id?).
	if !names.SamePolicy(chain.Mp(chain.Mp(r.Env, "signatures"), "policy"), keyPolicy(alg, pub, rpID)) {
		return "WIRE_SIGNATURE"
	}
	if strings.HasPrefix(alg, "fido2-") && !rpIDMatchesService(rpID, chain.S(p, "service_id"), r.ExpectedRpID) {
		return "AUTH_CHALLENGE_INVALID"
	}
	name := chain.S(p, "name")
	if upgrade {
		if alg != r.ExpectedProvAlg || r.ExpectedProvPubkey == nil || pub != *r.ExpectedProvPubkey {
			return "AUTH_KEY_UNPINNED"
		}
		if r.ExpectedProvRpID != nil && rpID != *r.ExpectedProvRpID {
			return "AUTH_KEY_UNPINNED"
		}
		if r.ExpectedAccountID != nil && chain.S(p, "account_id") != *r.ExpectedAccountID {
			return "AUTH_KEY_UNPINNED"
		}
	}
	if name != "" {
		res, code := e.resolve(name, r.ExpectedRegistration, nil)
		if code != "" {
			return code
		}
		if upgrade {
			if chain.S(p, "firstupdate_txid") != chain.S(res.Registration, "txid") {
				return "NAME_OWNER_MISMATCH"
			}
			if len(res.Updates) == 0 || !res.Updates[0].Confirmed || e.V.Depth(res.Updates[0].Height) < e.sealDepth() {
				return "CHAIN_DEPTH_INSUFFICIENT"
			}
		}
		if _, code := e.gate(res, true); code != "" {
			return code
		}
		if r.AuthProof == nil {
			if _, code := e.manifest(res, nil); code != "" {
				return code
			}
			return "AUTH_KEY_UNPINNED"
		}
		req := &SetEntryReq{
			Kind: merkle.SetKindAuth, OwnerName: name, Proof: r.AuthProof, Res: res,
			Unpinned: "AUTH_KEY_UNPINNED", Mismatch: "AUTH_KEY_UNPINNED",
			Check: func(entry map[string]any) string {
				if chain.S(entry, "network") != chain.S(p, "network") || chain.S(entry, "owner") != name ||
					entryAlg(entry) != alg || chain.S(entry, "key") != pub || chain.S(entry, "rp_id") != rpID {
					return "AUTH_KEY_UNPINNED"
				}
				return ""
			},
			Post: func(entry map[string]any) string { return e.verifyPresence(r.Env, entry) },
		}
		if _, code := e.VerifySetEntry(req); code != "" {
			return code
		}
	} else if upgrade {
		return "AUTH_KEY_UNPINNED"
	}
	return e.appendNonce("auth", chain.S(p, "nonce"), r.Env, exp)
}
