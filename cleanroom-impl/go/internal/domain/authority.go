package domain

import (
	"encoding/hex"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/wire"
	"strconv"
)

const incomplete = "incomplete: "

func (e env) originBundle(oid string) M {
	for _, v := range []any{obj(e.i["origin_bundles_by_oid"])[oid], e.i["origin_bundle"], e.i["issuer_origin_bundle"]} {
		b := obj(v)
		if p := obj(obj(b["origin"])["payload"]); p != nil && ca(p) == oid {
			return b
		}
	}
	return nil
}
func (e env) originID(st *nameState) string {
	key := s(st.registration["txid"]) + ":" + strconv.FormatInt(n(st.registration["vout"], 0), 10)
	o := s(obj(e.c["registered_bindings"])[key])
	for _, h := range st.history {
		if h.authored {
			if id := s(obj(h.v["link"])["origin"]); id != "" {
				o = id
			}
		}
	}
	return o
}
func (e env) checkOriginFor(st *nameState, forbid bool) string {
	oid := e.originID(st)
	if oid == "" {
		return ""
	}
	b := e.originBundle(oid)
	if b == nil {
		return "ORIGIN_UNVERIFIED"
	}
	capacity, c := e.origin(b)
	if c != "" {
		return c
	}
	if forbid && capacity == "ward" {
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if obj(b["name_binding"])["name"] != st.name {
		return "ORIGIN_BINDING_INVALID"
	}
	return ""
}
func (e env) network(p M) string {
	if p["network"] != e.c["network"] || p["genesis"] != e.c["genesis"] {
		return "CHAIN_MISMATCH"
	}
	return ""
}
func (e env) issuer(pin, doc M, role string, at int64, origin bool) string {
	p := obj(doc["payload"])
	st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), at)
	if c != "" {
		return c
	}
	pol, c := e.role(st, role, obj(pin["role_policy"]), -1, at < 0)
	if c != "" {
		return c
	}
	if !eq(pol, obj(doc["signatures"])["policy"]) {
		return "WIRE_SIGNATURE"
	}
	if c = e.breaks(st, role, pol, at); c != "" {
		return c
	}
	if origin {
		if c = e.checkOriginFor(st, false); c != "" {
			return c
		}
	}
	if st.missingEvidence {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	return e.network(p)
}
func (e env) breaks(st *nameState, role string, pol M, at int64) string {
	if at < 0 {
		at = n(e.c["tip_height"], -1)
	}
	var prev M
	for j, v := range arr(st.lineage["updates"]) {
		u := obj(v)
		if j == 0 {
			prev = u
			continue
		}
		linked, ok := authored(u, nil, prev)
		if !linked {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if ok {
			f, c := e.historyFrame(u)
			if c != "" && n(u["confirmed_height"], 0) <= at {
				return c
			}
			if f["action"] == "0x0b" {
				hc, ok := f["h_c"].(uint64)
				if !ok || hc > uint64(n(u["confirmed_height"], 0)) {
					return "CHAIN_FRAME_INVALID"
				}
				b := M{"type": "seallink-credential-break/1", "genesis": e.c["genesis"], "issuer": M{"name": st.name, "registration": st.registration}, "role": role, "compromised_policy": pol, "name_input": M{"txid": prev["txid"], "vout": prev["vout"]}, "h_c": int64(hc)}
				if tagObj(b) == s(f["commitment"]) && uint64(at) >= hc {
					if !e.confirmed(e.tx(u["txid"])) {
						return "NAME_HISTORY_UNAVAILABLE"
					}
					return "CRED_ISSUER_CLOSED"
				}
			}
		}
		prev = u
	}
	return ""
}
func (e env) initVerifier() string {
	for _, pin := range arr(e.opt("trusted_origin_issuer_pins", nil)) {
		if wire.ValidateSchema(e.root, "schemas/common.schema.json#/$defs/NamePin", pin) != nil {
			return "ORIGIN_UNVERIFIED"
		}
	}
	return ""
}
func (e env) origin(b M) (string, string) {
	doc := obj(b["origin"])
	p := obj(doc["payload"])
	if doc == nil || p == nil {
		return "", "ORIGIN_UNVERIFIED"
	}
	if c := e.wire(doc, "seallink-origin/1"); c != "" {
		return "", c
	}
	if c := e.observation(false); c != "" {
		return "", c
	}
	if c := e.network(p); c != "" {
		return "", c
	}
	pin := obj(p["issuer"])
	trusted := false
	for _, x := range arr(e.opt("trusted_origin_issuer_pins", nil)) {
		if samePin(obj(x), pin) {
			trusted = true
			break
		}
	}
	if !trusted {
		return "", "ORIGIN_UNVERIFIED"
	}
	tx, c := Anchor(e.c, s(b["origin_anchor_txid"]), "0x09", ca(doc), e.depth())
	if c != "" {
		if c == "CRED_ANCHOR_MISSING" || c == "CHAIN_FRAME_INVALID" {
			return "", "ORIGIN_UNVERIFIED"
		}
		return "", c
	}
	h := n(tx["confirmed_height"], -1)
	at := n(e.i["at_height"], n(e.c["tip_height"], -1))
	if h > at {
		return "", "ORIGIN_UNVERIFIED"
	}
	if c = e.issuer(pin, doc, "cred", h, false); c != "" {
		return "", c
	}
	if claims := obj(p["claims"]); claims["majority_commitment"] != nil && e.i["historical_existence_only"] != true {
		salt := b["majority_salt_hex"]
		T := b["opened_majority_unix"]
		if salt == nil || T == nil {
			return "", "ORIGIN_STATUS_INCOMPLETE"
		}
		raw, er := wire.Canonical(M{"majority_unix": T})
		if er != nil || !validHex(salt, 64) || hex.EncodeToString(tag("seallink-clause/1", append(hexBytes(salt), raw...))) != s(claims["majority_commitment"]) {
			return "", "ORIGIN_UNVERIFIED"
		}
		if _, ok := num(e.c["tip_median_time_past"]); !ok {
			return "", "GUARDIAN_TIME_BOUNDARY"
		}
	}
	gp := obj(p["guardian_policy"])
	seals := []any{p["binding_seal"], p["status_seal"], gp["roster_seal"], obj(p["name_recovery"])["recovery_seal"]}
	for _, x := range arr(gp["slots"]) {
		seals = append(seals, obj(x)["vacant_utxo"])
	}
	seen := map[string]bool{}
	for _, v := range seals {
		if v == nil {
			continue
		}
		sl := obj(v)
		idx := s(sl["txid"]) + ":" + strconv.FormatInt(n(sl["vout"], -1), 10)
		if seen[idx] {
			return "", "ORIGIN_UNVERIFIED"
		}
		seen[idx] = true
		t, ok := Confirmed(e.c, s(sl["txid"]))
		if !ok || n(t["confirmed_height"], 0) > at {
			return "", "ORIGIN_STATUS_INCOMPLETE"
		}
		spk, _, er := ledger.Compile(obj(sl["script_policy"]))
		if er != nil {
			return "", "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if s(index(t["outputs"], n(sl["vout"], -1))["script_pubkey_hex"]) != hex.EncodeToString(spk) {
			return "", "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	hist := e.i["historical_existence_only"] == true
	bind := obj(b["name_binding"])
	if bind == nil {
		if hist {
			return "historical", ""
		}
		return "", "ORIGIN_BINDING_INVALID"
	}
	if c = e.wire(bind, "seallink-name-binding/1"); c != "" {
		return "", c
	}
	if bind["binding_mode"] != "initial" || bind["origin_id"] != ca(p) || bind["name"] != obj(p["claims"])["intended_name"] || !eq(bind["owner_policy"], obj(p["claims"])["intended_owner_policy"]) {
		return "", "ORIGIN_BINDING_INVALID"
	}
	bt, c := Anchor(e.c, s(b["name_binding_txid"]), "0x0c", ca(bind), e.depth())
	if c != "" {
		return "", "ORIGIN_BINDING_INVALID"
	}
	spent := false
	bindingSeal := obj(p["binding_seal"])
	for _, v := range arr(bt["inputs"]) {
		in := obj(v)
		if in["prev_txid"] == bindingSeal["txid"] && eq(in["prev_vout"], bindingSeal["vout"]) {
			spent = true
		}
	}
	if !spent || n(bt["confirmed_height"], 0) <= h {
		return "", "ORIGIN_BINDING_INVALID"
	}
	st, c := e.name(s(bind["name"]), obj(bind["registration"]), obj(bind["owner_policy"]), n(bt["confirmed_height"], 0))
	if c != "" {
		return "", c
	}
	if st.missingEvidence {
		return "", "NAME_HISTORY_UNAVAILABLE"
	}
	if len(st.history) == 0 || obj(st.history[0].v["link"])["origin"] != ca(p) || st.history[0].height <= h {
		return "", "ORIGIN_BINDING_INVALID"
	}
	if hist {
		return "historical", ""
	}
	if c, _ := e.seal(obj(p["status_seal"]), false); c != "" {
		if c == "SEAL_SPENT" {
			return "", incomplete + "authenticated status spine transition"
		}
		return "", c
	}
	if gp != nil || obj(p["name_recovery"])["mode"] != "none" {
		return "", incomplete + "guardian roster, recovery and rebind continuation"
	}
	if len(arr(b["voluntary_rebind_bindings"])) > 0 || len(arr(b["recovery_bindings"])) > 0 {
		return "", incomplete + "successor binding verification"
	}
	live, c := e.name(s(bind["name"]), obj(bind["registration"]), nil, n(e.i["at_height"], -1))
	if c != "" {
		return "", c
	}
	if live.missingEvidence {
		return "", "NAME_HISTORY_UNAVAILABLE"
	}
	if e.originID(live) != ca(p) {
		return "", "ORIGIN_BINDING_INVALID"
	}
	if card := obj(b["card"]); card != nil {
		if c = e.wire(card, "seallink-card/1"); c != "" {
			return "", c
		}
		if card["name"] != live.name || card["kind"] != p["origin_class"] {
			return "", "ORIGIN_UNVERIFIED"
		}
	}
	return "autonomous", ""
}
func contains(v any, x any) bool {
	for _, j := range arr(v) {
		if eq(j, x) {
			return true
		}
	}
	return false
}
func (e env) credential(r string) string {
	i := e.i
	k := r
	typ := r
	if r == "notary_act" {
		k = "notary"
		if i[k] == nil {
			k = "notary_act"
		}
		typ = "notary"
	}
	doc := obj(i[k])
	p := obj(doc["payload"])
	if c := e.wire(doc, "seallink-"+typ+"/1"); c != "" {
		return c
	}
	if r == "credential" && i["supported_kinds"] != nil && !contains(i["supported_kinds"], p["credential_kind"]) {
		return "WIRE_TYPE"
	}
	if c := e.observation(false); c != "" {
		return c
	}
	if c := e.network(p); c != "" {
		return c
	}
	if p["lifecycle"] == "log_tracked" {
		if v := i["expected_log_id"]; v != nil && p["log_id"] != v {
			return incomplete + "expected_log_id differs from presented log; refusal mapping unspecified"
		}
		return incomplete + "authenticated log checkpoint and denial state required"
	}
	a := "0x09"
	role := "cred"
	pin := obj(p["issuer"])
	if r == "notary_act" {
		a = "0x04"
		role = "notary"
		pin = obj(p["notary"])
	} else if r == "release" {
		role = "release"
	}
	t, c := Anchor(e.c, s(i["anchor_txid"]), a, ca(doc), e.depth())
	if c != "" {
		if c == "CHAIN_FRAME_INVALID" {
			return "CRED_ANCHOR_MISSING"
		}
		return c
	}
	h := n(t["confirmed_height"], -1)
	at := h
	if p["lifecycle"] == "revocable" {
		at = -1
	}
	sub := obj(p["subject"])
	if sub["mode"] == "name" {
		px := obj(sub["name_pin"])
		st, c := e.name(s(px["name"]), obj(px["registration"]), obj(px["owner_policy"]), at)
		if c != "" {
			return c
		}
		if st.missingEvidence {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if c = e.checkOriginFor(st, false); c != "" {
			return c
		}
	}
	if sub["mode"] == "origin" {
		ob := e.originBundle(s(sub["origin_id"]))
		if ob == nil {
			return "ORIGIN_UNVERIFIED"
		}
		ne := e
		ne.i = copyM(i)
		ne.i["at_height"] = h
		ne.i["historical_existence_only"] = at >= 0
		if _, c = ne.origin(ob); c != "" {
			return c
		}
	}
	if c = e.issuer(pin, doc, role, at, true); c != "" {
		return c
	}
	H, now := n(e.c["tip_height"], -1), n(e.c["now"], -1)
	if H < n(p["not_before_height"], 0) || H >= n(p["not_after_height"], 9007199254740991) || now >= n(p["not_after_unix"], 9007199254740991) {
		return "CRED_WINDOW_CLOSED"
	}
	if sl := obj(p["revocation_seal"]); sl != nil {
		if c, _ := e.seal(sl, false); c != "" {
			if c == "SEAL_SPENT" {
				return incomplete + "revocation cause and journal closure"
			}
			return c
		}
	}
	if r == "notary_act" || r == "release" {
		return incomplete + "act/release-specific policy verification"
	}
	return ""
}

// RoleAt verifies an independently pinned historical issuer policy; no detached
// payload is taken as proof of current or historical signing authority.
func RoleAt(root string, chain, pin M, role string, height int) string {
	e := env{root: root, c: chain, i: M{}, cfg: M{}}
	st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), int64(height))
	if c != "" {
		return c
	}
	pol, c := e.role(st, role, obj(pin["role_policy"]), -1, height < 0)
	if c != "" {
		return c
	}
	if c = e.breaks(st, role, pol, int64(height)); c != "" {
		return c
	}
	if c = e.checkOriginFor(st, false); c != "" {
		return c
	}
	if st.missingEvidence {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	return ""
}
