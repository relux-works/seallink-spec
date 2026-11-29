package domain

import (
	"encoding/hex"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

type nameState struct {
	name                                        string
	registration, owner, value, update, lineage M
	history                                     []nameStep
	missingEvidence                             bool
}
type nameStep struct {
	u, p, v, f M
	authored   bool
	height     int64
}

func single(k any) M { return M{"m": 1, "pks": []any{k}} }
func roleHash(v any) string {
	if s(v) != "" {
		return ca(single(v))
	}
	return s(obj(v)["p"])
}
func ownerKeys(v any) []string {
	var r []string
	switch t := v.(type) {
	case string:
		if validHex(t, 66) {
			r = append(r, t[2:])
		}
	case map[string]any:
		for _, k := range []string{"pk", "a", "b", "guardian", "issuer", "grantee", "disposer", "challenger", "arbiter", "pks", "keys"} {
			r = append(r, ownerKeys(t[k])...)
		}
	case []any:
		for _, a := range t {
			r = append(r, ownerKeys(a)...)
		}
	}
	return r
}

// disjoint checks all visible role preimages as well as opaque pins whose
// preimages are a known singleton key, including a disclosed auth/device key.
func disjoint(v, p, policies M, extra string) bool {
	seen := map[string]string{}
	pins := map[string]string{}
	add := func(k, r string) bool {
		if k == "" {
			return true
		}
		if behind := seen[k]; behind != "" && behind != r {
			return false
		}
		seen[k] = r
		return true
	}
	for _, k := range ownerKeys(p) {
		if !add(k, "owner") {
			return false
		}
	}
	ns := s(v["nostr"])
	if ns == "" {
		ns = s(obj(obj(v["nostr"])["names"])["_"])
	}
	if !add(ns, "nostr") || !add(extra, "disclosed") {
		return false
	}
	for _, r := range []string{"grant", "notary", "cred", "release"} {
		value := obj(v["link"])[r]
		if value == nil {
			continue
		}
		d := roleHash(value)
		if d == "" || pins[d] != "" {
			return false
		}
		pins[d] = r
		if !add(s(value), r) {
			return false
		}
		for _, k := range arr(obj(policies[r])["pks"]) {
			if !add(s(k), r) {
				return false
			}
		}
	}
	for k, role := range seen {
		if has := pins[ca(single(k))]; has != "" && has != role {
			return false
		}
	}
	return true
}
func (e env) parseUpdate(u M, name string) (M, M, string) {
	raw, er := hex.DecodeString(s(u["output_script_hex"]))
	if er != nil || len(raw) == 0 {
		return nil, nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	pr, er := ledger.ParseName(raw)
	if er != nil || pr == nil {
		return nil, nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if s(pr["name"]) != name || s(pr["op"]) != s(u["op"]) {
		return nil, nil, "NAME_HISTORY_UNAVAILABLE"
	}
	p := obj(u["owner_policy"])
	spk, _, er := ledger.Compile(p)
	if er != nil || s(pr["trailing_script_pubkey"]) != hex.EncodeToString(spk) {
		return nil, nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	rawval := []byte(s(pr["value"]))
	if len(rawval) > 520 {
		return nil, nil, "NAME_VALUE_INVALID"
	}
	v, er := wire.Parse(rawval)
	if er != nil {
		if er.Error() == "WIRE_DUPLICATE" {
			return nil, nil, "WIRE_DUPLICATE"
		}
		return nil, nil, "NAME_VALUE_INVALID"
	}
	for key := range v {
		for _, k := range []string{"link", "m", "nostr"} {
			if key != k && strings.EqualFold(k, key) {
				return nil, nil, "WIRE_DUPLICATE"
			}
		}
	}
	if wire.ValidateSchema(e.root, "schemas/name-value.schema.json", v) != nil || !disjoint(v, p, nil, "") {
		return nil, nil, "NAME_VALUE_INVALID"
	}
	return v, p, ""
}
func authored(u, p, prev M) (bool, bool) {
	a := obj(u["prev_input"])
	if !sameOut(a, prev) {
		return false, false
	}
	sig := arr(a["sighash_bytes"])
	if len(sig) == 0 || !eq(a["witness_policy"], prev["owner_policy"]) {
		return true, false
	}
	for _, j := range sig {
		if n(j, 0) != 1 {
			return true, false
		}
	}
	return true, true
}
func (e env) name(name string, reg, owner M, height int64) (*nameState, string) {
	if c := e.observation(false); c != "" {
		return nil, c
	}
	lin := obj(obj(e.c["names"])[name])
	live := height < 0
	if live {
		height = n(e.c["tip_height"], -1)
	}
	if reg != nil && !sameOut(reg, obj(lin["registration"])) {
		if !live {
			for _, x := range arr(obj(e.c["name_registrations"])[name]) {
				l := obj(x)
				if sameOut(reg, obj(l["registration"])) {
					lin = l
					break
				}
			}
		}
		if !sameOut(reg, obj(lin["registration"])) {
			if lin == nil {
				return nil, "NAME_NOT_FOUND"
			}
			return nil, "NAME_OWNER_MISMATCH"
		}
	}
	if lin == nil {
		return nil, "NAME_NOT_FOUND"
	}
	us := arr(lin["updates"])
	r := obj(lin["registration"])
	if len(us) == 0 || int64(len(us)) > n(e.opt("max_history_steps", 4096), 4096) {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	if lin["history_truncated"] == true {
		feh, ok := num(lin["first_error_height"])
		if !ok || height >= feh || !live && height < n(obj(us[0])["confirmed_height"], 0) {
			return nil, "NAME_HISTORY_UNAVAILABLE"
		}
	}
	if !sameOut(obj(us[0]), r) || obj(us[0])["op"] != "NAME_FIRSTUPDATE" {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	st := &nameState{name: name, registration: r, lineage: lin}
	var prev M
	lastH := int64(-1)
	writer := false
	origin := ""
	for j, item := range us {
		u := obj(item)
		h, ok := num(u["confirmed_height"])
		if !ok || h < lastH || h > n(e.c["tip_height"], -1) {
			return nil, "NAME_HISTORY_UNAVAILABLE"
		}
		if h > height {
			break
		}
		v, p, c := e.parseUpdate(u, name)
		if c != "" {
			return nil, c
		}
		auth := u["firstupdate_self_funded"] == true
		if j != 0 {
			linked, a := authored(u, p, prev)
			if !linked || u["op"] != "NAME_UPDATE" {
				return nil, "NAME_HISTORY_UNAVAILABLE"
			}
			auth = a
			writer = auth && eq(p, prev["owner_policy"])
		} else {
			writer = auth
		}
		// Domain correctness never relies on a presenter's height alone.
		t := e.tx(u["txid"])
		if !e.confirmed(t) || n(t["confirmed_height"], -1) != h || s(index(t["outputs"], n(u["vout"], -1))["script_pubkey_hex"]) != s(u["output_script_hex"]) {
			st.missingEvidence = true
		}
		if j > 0 && e.confirmed(t) {
			linkedInput := false
			for _, iv := range arr(t["inputs"]) {
				q := obj(iv)
				if q["prev_txid"] == prev["txid"] && eq(q["prev_vout"], prev["vout"]) {
					linkedInput = true
				}
			}
			if !linkedInput {
				st.missingEvidence = true
			}
		}
		var f M
		if auth {
			f, c = e.historyFrame(u)
			if c != "" {
				return nil, c
			}
			if f != nil {
				act, _ := strconv.ParseUint(strings.TrimPrefix(s(f["action"]), "0x"), 16, 8)
				if act == 11 {
					hc, ok := f["h_c"].(uint64)
					if !ok || hc > uint64(h) {
						return nil, "CHAIN_FRAME_INVALID"
					}
				}
				if act == 19 || act >= 21 && act <= 31 {
					return nil, "ORIGIN_STATUS_INCOMPLETE"
				}
			}
		}
		if writer {
			if o := s(obj(v["link"])["origin"]); o != "" {
				if origin != "" && o != origin {
					return nil, "ORIGIN_UNVERIFIED"
				}
				origin = o
			}
		}
		prev = u
		lastH = h
		st.owner = p
		st.value = v
		st.update = u
		st.history = append(st.history, nameStep{u, p, v, f, auth, h})
	}
	if prev == nil {
		return nil, "NAME_NOT_FOUND"
	}
	D := int64(36000)
	if e.c["network"] == "regtest" {
		D = 30
	}
	if height >= lastH+D || height >= n(lin["expires_at_height"], 9007199254740991) || live && lin["expired"] == true {
		return nil, "NAME_EXPIRED"
	}
	if owner != nil {
		if _, _, er := ledger.Compile(owner); er != nil {
			return nil, "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if !eq(owner, st.owner) {
			return nil, "NAME_OWNER_MISMATCH"
		}
	}
	if e.opt("require_writer", true) != false && !writer {
		return nil, "NAME_WRITER_UNVERIFIED"
	}
	return st, ""
}
func (e env) role(st *nameState, role string, present M, recent int64, live bool) (M, string) {
	item := obj(st.value["link"])[role]
	if item == nil {
		return nil, "WIRE_SIGNATURE"
	}
	p := present
	if k := s(item); k != "" {
		if p == nil {
			p = single(k)
		}
	}
	if p == nil || ca(p) != roleHash(item) {
		return nil, "WIRE_SIGNATURE"
	}
	if !disjoint(st.value, st.owner, M{role: p}, "") {
		return nil, "NAME_VALUE_INVALID"
	}
	if recent >= 0 {
		start := 0
		for j, q := range st.history {
			if q.height <= recent {
				start = j
			}
		}
		for _, q := range st.history[start:] {
			if !eq(q.p, st.owner) {
				return nil, "NAME_OWNER_MISMATCH"
			}
			if q.authored && roleHash(obj(q.v["link"])[role]) != ca(p) {
				return nil, "NAME_ROLE_CHANGED"
			}
		}
	}
	if live && role == "grant" {
		for _, x := range arr(st.lineage["mempool_updates"]) {
			u := obj(x)
			if u["unparseable"] == true {
				return nil, "NAME_HISTORY_UNAVAILABLE"
			}
			linked, a := authored(u, nil, st.update)
			if !linked || !a {
				continue
			}
			v, pn, c := e.parseUpdate(u, st.name)
			if c != "" {
				return nil, c
			}
			if !eq(pn, st.owner) || roleHash(obj(v["link"])[role]) != ca(p) {
				return nil, "NAME_ROLE_CHANGED"
			}
		}
	}
	return p, ""
}
func (e env) manifest(st *nameState, explicit M) (M, string) {
	pin := obj(st.value["m"])
	if pin == nil {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	h := s(pin["h"])
	m := explicit
	if m == nil {
		for _, src := range []M{obj(e.i["manifests"]), obj(e.c["manifests"])} {
			for _, key := range []string{h, st.name} {
				if x := obj(src[key]); x != nil {
					m = x
					break
				}
			}
			if m != nil {
				break
			}
		}
	}
	if m == nil {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	if ca(m) != h || s(m["owner"]) != st.name || m["network"] != e.c["network"] || !eq(pin["s"], m["seq"]) {
		return nil, "MANIFEST_MISMATCH"
	}
	if c := e.wire(m, "seallink-manifest/1"); c != "" {
		return nil, c
	}
	if !disjoint(st.value, st.owner, obj(m["role_policies"]), "") {
		return nil, "NAME_VALUE_INVALID"
	}
	for r, p := range obj(m["role_policies"]) {
		if ca(p) != roleHash(obj(st.value["link"])[r]) {
			return nil, "WIRE_SIGNATURE"
		}
	}
	regKey := s(st.registration["txid"]) + ":" + strconv.FormatInt(n(st.registration["vout"], -1), 10)
	for _, v := range arr(obj(e.i["journal"])["manifest_heads"]) {
		j := obj(v)
		if j["name"] != st.name || j["reg_key"] != regKey {
			continue
		}
		if id := s(j["anchoring_txid"]); id != "" && !e.confirmed(e.tx(id)) {
			continue
		}
		ns, os := n(m["seq"], 0), n(j["seq"], 0)
		if ns < os || ns == os && s(j["sha256"]) != h {
			return nil, "MANIFEST_ROLLBACK"
		}
	}
	return m, ""
}
func (e env) nameRunner() string {
	st, c := e.name(s(e.i["name"]), obj(e.i["expected_registration"]), obj(e.i["expected_owner_policy"]), n(e.i["at_height"], -1))
	if c != "" {
		return c
	}
	if r := s(e.i["check_role"]); r != "" {
		_, c = e.role(st, r, obj(e.i["presented_role_policy"]), n(e.i["recent_block_height"], -1), e.i["at_height"] == nil)
		if c != "" {
			return c
		}
	}
	if e.i["check_manifest"] == true {
		_, c = e.manifest(st, nil)
		if c != "" {
			return c
		}
	}
	if st.missingEvidence {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	return ""
}

// ResolvePin resolves a current NamePin without promoting a height-only history
// to authority. cfg may provide origin_bundle, manifests, forbid_ward,
// require_manifest and normal verifier configuration.
func ResolvePin(root string, chain, pin, cfg M) (value, manifest M, code string) {
	e := env{root: root, c: chain, i: cfg, cfg: cfg}
	st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), -1)
	if c != "" {
		return nil, nil, c
	}
	if c = e.checkOriginFor(st, cfg["forbid_ward"] == true); c != "" {
		return nil, nil, c
	}
	if cfg["require_manifest"] == true {
		manifest, c = e.manifest(st, nil)
		if c != "" {
			return nil, nil, c
		}
	}
	if st.missingEvidence {
		return nil, nil, "NAME_HISTORY_UNAVAILABLE"
	}
	return st.value, manifest, ""
}
