package names

import (
	"encoding/hex"
	"encoding/json"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/wire"
)

// RoleAt returns the link.<role> pin carried by the latest considered update at height <= h.
func (r *Resolution) RoleAt(role string, h int64) (RolePin, *Update) {
	var u *Update
	for _, x := range r.Updates {
		if x.Height <= h {
			u = x
		}
	}
	if u == nil {
		return RolePin{}, nil
	}
	return Role(u.Value, role), u
}

// RolePolicy implements resolve_role_policy: returns the authoritative ThresholdPolicy of
// link.<role> at tip with continuity since recentHeight (nil = no continuity walk).
func (r *Resolution) RolePolicy(role string, presented map[string]any, recentHeight *int64) (map[string]any, string) {
	pin := Role(r.Value, role)
	if !pin.Present {
		return nil, "NAME_ROLE_CHANGED"
	}
	if pin.Bad {
		return nil, "NAME_VALUE_INVALID"
	}
	var pol map[string]any
	if pin.Key != "" {
		pol = SingleKeyPolicy(pin.Key)
		if presented != nil && !samePolicy(presented, pol) {
			return nil, "WIRE_SIGNATURE"
		}
	} else {
		if presented == nil || PolicyHash(presented) != pin.PinHash {
			return nil, "WIRE_SIGNATURE"
		}
		pol = presented
	}
	if recentHeight != nil {
		if c := r.Continuity(role, *recentHeight); c != "" {
			return nil, c
		}
	}
	if c := r.MempoolRoleCheck(role); c != "" {
		return nil, c
	}
	return pol, ""
}

// Continuity checks that owner_policy and the canonical policy hash of link.<role> are
// unchanged from recentHeight through tip (SL-IDEN-004).
func (r *Resolution) Continuity(role string, recentHeight int64) string {
	base, bu := r.RoleAt(role, recentHeight)
	if bu == nil {
		return "NAME_ROLE_CHANGED"
	}
	for _, u := range r.Updates {
		if u.Height <= recentHeight {
			continue
		}
		if !samePolicy(u.OwnerPolicy, bu.OwnerPolicy) {
			return "NAME_OWNER_MISMATCH"
		}
		p := Role(u.Value, role)
		if p.Bad {
			return "NAME_VALUE_INVALID"
		}
		if p.Present != base.Present || p.CanonHash() != base.CanonHash() {
			return "NAME_ROLE_CHANGED"
		}
	}
	return ""
}

// MempoolRoleCheck inspects locally observed mempool updates (always, SL-IDEN-004).
func (r *Resolution) MempoolRoleCheck(role string) string {
	cur := r.Current
	if cur == nil {
		return ""
	}
	for _, u := range r.Mempool {
		if u.Unparseable {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if !authored(u, cur) {
			continue
		}
		if u.ScriptErr != "" {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if u.ValueErr != "" {
			return "NAME_VALUE_INVALID"
		}
		a, b := Role(cur.Value, role), Role(u.Value, role)
		if a.Present != b.Present || a.CanonHash() != b.CanonHash() {
			return "NAME_ROLE_CHANGED"
		}
	}
	return ""
}

// ManifestHead is a journal manifest-head watermark.
type ManifestHead struct {
	Seq    int64
	SHA256 string
	Sets   map[string]any
}

// RegKey returns "<txid>:<vout>" for the resolved registration.
func (r *Resolution) RegKey() string {
	v, _ := chain.I(r.Registration, "vout")
	return chain.S(r.Registration, "txid") + ":" + itoa(v)
}

// Manifest implements resolve_manifest (SL-IDEN-006/008, SPEC-03 §4).
// manifests may be keyed by content address or owner name. heads (may be nil) are the
// journal manifest_heads watermarks for this (name, registration).
func (r *Resolution) Manifest(v *chain.View, manifests map[string]any, heads []map[string]any) (map[string]any, string) {
	mp, _ := r.Value["m"].(map[string]any)
	if mp == nil {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	h, _ := mp["h"].(string)
	s, _ := mp["s"].(json.Number)
	var cand map[string]any
	for _, src := range []map[string]any{manifests, chain.Mp(v.M, "manifests")} {
		if src == nil {
			continue
		}
		if m, ok := src[h].(map[string]any); ok {
			cand = m
			break
		}
		if m, ok := src[r.Name].(map[string]any); ok {
			cand = m
			break
		}
	}
	if cand == nil {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	if res := wire.VerifyObject(cand, &wire.Options{ExpectedType: "seallink-manifest/1"}); res.Code != "" {
		return nil, "MANIFEST_MISMATCH"
	}
	ca := hex.EncodeToString(hashes.SHA256(jcs.MustCanonical(cand)))
	if ca != h {
		return nil, "MANIFEST_MISMATCH"
	}
	if seq, _ := cand["seq"].(json.Number); seq != s {
		return nil, "MANIFEST_MISMATCH"
	}
	if chain.S(cand, "owner") != r.Name || chain.S(cand, "network") != v.Network() {
		return nil, "MANIFEST_MISMATCH"
	}
	if _, code := r.NextHead(cand, ca, heads); code != "" {
		return nil, code
	}
	// role_policies preimages participate in SL-IDEN-003 disjointness
	rp := map[string]map[string]any{}
	for k, x := range chain.Mp(cand, "role_policies") {
		if m, ok := x.(map[string]any); ok {
			rp[k] = m
		}
	}
	if c := Disjoint(r.Value, r.OwnerPolicy, rp, nil); c != "" {
		return nil, c
	}
	return cand, ""
}

func headSha(h map[string]any) string {
	if s := chain.S(h, "sha256"); s != "" {
		return s
	}
	return chain.S(h, "manifest_sha256")
}

func (r *Resolution) headMatches(h map[string]any) bool {
	if chain.S(h, "name") != r.Name {
		return false
	}
	if rk := chain.S(h, "reg_key"); rk != "" {
		return rk == r.RegKey()
	}
	if reg := chain.Mp(h, "registration"); reg != nil {
		v, _ := chain.I(reg, "vout")
		return chain.S(reg, "txid")+":"+itoa(v) == r.RegKey()
	}
	return true
}

// NextHead enforces SL-IDEN-008 monotonicity / removal marks against journal heads and returns
// the new manifest-head body (nil when the observed manifest equals the latest head).
func (r *Resolution) NextHead(cand map[string]any, ca string, heads []map[string]any) (map[string]any, string) {
	var prev map[string]any
	removed := map[string]int64{}
	for _, h := range heads {
		if !r.headMatches(h) {
			continue
		}
		prev = h
		for k, x := range chain.Mp(h, "removed_sets") {
			n, _ := x.(json.Number).Int64()
			if n > removed[k] {
				removed[k] = n
			}
		}
	}
	seqN, _ := chain.I(cand, "seq")
	nsets := chain.Mp(cand, "sets")
	if prev != nil {
		ps, _ := chain.I(prev, "seq")
		if seqN < ps || (seqN == ps && headSha(prev) != ca) {
			return nil, "MANIFEST_ROLLBACK"
		}
		if seqN == ps {
			return nil, ""
		}
		for k, x := range chain.Mp(prev, "sets") {
			xm, _ := x.(map[string]any)
			ns := chain.Mp(nsets, k)
			if ns == nil {
				a, _ := chain.I(xm, "seq")
				if a > removed[k] {
					removed[k] = a
				}
				continue
			}
			a, _ := chain.I(xm, "seq")
			b, _ := chain.I(ns, "seq")
			if b < a || (b == a && chain.S(xm, "sha256") != chain.S(ns, "sha256")) {
				return nil, "MANIFEST_ROLLBACK"
			}
		}
	}
	for k, x := range nsets {
		xm, _ := x.(map[string]any)
		if rs, ok := removed[k]; ok {
			b, _ := chain.I(xm, "seq")
			if b <= rs {
				return nil, "MANIFEST_ROLLBACK"
			}
			delete(removed, k)
		}
	}
	body := map[string]any{"name": r.Name, "registration": r.Registration, "seq": cand["seq"], "manifest_sha256": ca}
	if r.Current != nil {
		body["anchoring_txid"] = r.Current.Txid
	}
	if len(nsets) > 0 {
		body["sets"] = nsets
	}
	if len(removed) > 0 {
		rm := map[string]any{}
		for k, v := range removed {
			rm[k] = jsonNum(v)
		}
		body["removed_sets"] = rm
	}
	return body, ""
}
