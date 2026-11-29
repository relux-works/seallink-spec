package domain

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"seallink.audit/go/internal/algebra"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
	"sync"
)

var registryCache sync.Map

func (e env) action(id string) M {
	if a, ok := registryCache.Load(e.root); ok {
		return a.(map[string]M)[id]
	}
	raw, er := os.ReadFile(filepath.Join(e.root, "registry", "actions.json"))
	if er != nil {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var reg M
	if dec.Decode(&reg) != nil {
		return nil
	}
	res := map[string]M{}
	for _, v := range arr(reg["actions"]) {
		a := obj(v)
		res[s(a["action"])] = a
	}
	registryCache.Store(e.root, res)
	return res[id]
}
func (e env) spentClosure(grants, path []any) string {
	cls := obj(obj(e.i["journal"])["closures"])
	for _, g := range grants {
		p := obj(obj(g)["payload"])
		id := ca(p)
		for _, key := range []string{"grant:" + id, id} {
			if cl := obj(cls[key]); cl != nil {
				if cl["cause"] == "SINGLE_USE_CONSUMED" {
					return "INVOKE_REPLAY"
				}
				return "GRANT_CLOSED"
			}
		}
	}
	for _, g := range grants {
		p := obj(obj(g)["payload"])
		pin := obj(p["issuer"])
		reg := obj(pin["registration"])
		rp := "role:" + s(pin["name"]) + ":" + s(reg["txid"]) + ":" + strconv.FormatInt(n(reg["vout"], -1), 10) + ":grant:" + ca(pin["role_policy"])
		if cl := obj(cls[rp]); cl != nil {
			cause := s(cl["cause"])
			if cause == "CRED_ISSUER_CLOSED" {
				return cause
			}
			if cause == "NAME_ROLE_CHANGED" {
				cut := n(obj(cl["subject"])["retired_before_height"], 9007199254740991)
				r := n(obj(e.c["blocks"])[s(p["recent_block"])], -1)
				if r < cut {
					return cause
				}
			}
		}
		for _, typ := range []string{"contract", "framework"} {
			id := s(p[typ+"_id"])
			if id != "" && cls[typ+":"+id] != nil {
				return "SEAL_SPENT"
			}
		}
		seal := obj(obj(p["revocation"])["seal"])
		key := s(seal["txid"]) + ":" + strconv.FormatInt(n(seal["vout"], -1), 10)
		if cls[key] != nil || cls["seal:"+key] != nil {
			return "SEAL_SPENT"
		}
	}
	return ""
}
func (e env) issuance(doc, path M) string {
	p := obj(doc["payload"])
	rev := obj(p["revocation"])
	if rev["mode"] == "window_only" {
		if e.opt("allow_window_only", false) != true {
			return "GRANT_SEAL_REQUIRED"
		}
		return ""
	}
	if rev["construction"] != "W" {
		return "CHAIN_TX_CONSTRUCTION"
	}
	prep := M{"type": "seallink-issuance/1", "grant_id": ca(p), "genesis": p["genesis"], "grant_content_addr": ca(doc)}
	if id := p["contract_id"]; id != nil {
		prep["contract_id"] = id
	}
	tx, ok := Confirmed(e.c, s(path["issuance_txid"]))
	if !ok {
		return "CHAIN_FRAME_INVALID"
	}
	fr, c := authenticatedFrame(tx)
	if c != "" {
		return c
	}
	if fr["action"] == "0x02" {
		return incomplete + "batch grant leaf linkage and membership"
	}
	if fr["action"] != "0x01" || fr["commitment"] != tagObj(prep) {
		return "CHAIN_FRAME_INVALID"
	}
	h := n(tx["confirmed_height"], -1)
	R := n(obj(e.c["blocks"])[s(p["recent_block"])], -1)
	if R < 0 || R >= h || h > R+432 {
		return "CHAIN_RECENCY_INVALID"
	}
	se := obj(rev["seal"])
	t, ok := Confirmed(e.c, s(se["txid"]))
	if !ok {
		return "SEAL_UNAVAILABLE"
	}
	link := false
	for iz, z := range []M{t, tx} {
		xs := arr(z["inputs"])
		if len(xs) == 0 {
			return "CHAIN_TX_CONSTRUCTION"
		}
		for _, v := range xs {
			in := obj(v)
			pt, ok := Confirmed(e.c, s(in["prev_txid"]))
			if !ok || in["script_sig_hex"] != "" {
				return "CHAIN_TX_CONSTRUCTION"
			}
			slot := n(in["prev_vout"], -1)
			out := index(pt["outputs"], slot)
			sp := s(out["script_pubkey_hex"])
			wit := arr(in["witness"])
			if len(wit) == 0 {
				return "CHAIN_TX_CONSTRUCTION"
			}
			if strings.HasPrefix(sp, "0014") && len(sp) == 44 {
				if len(wit) != 2 || !strictSig(wit[0]) {
					return "CHAIN_TX_CONSTRUCTION"
				}
				compiled, _, err := ledger.Compile(M{"kind": "key", "pk": wit[1]})
				if err != nil || hex.EncodeToString(compiled) != sp {
					return "CHAIN_TX_CONSTRUCTION"
				}
			} else if strings.HasPrefix(sp, "0020") && len(sp) == 68 {
				if len(wit) < 2 || hash(hexBytes(wit[len(wit)-1])) != sp[4:] {
					return "CHAIN_TX_CONSTRUCTION"
				}
				return incomplete + "Profile W funding witness-script authority"
			} else {
				return "CHAIN_TX_CONSTRUCTION"
			}
			if iz == 1 {
				if in["prev_txid"] == se["txid"] && slot == n(se["vout"], -2)+1 {
					link = true
				} else if n(pt["confirmed_height"], h) >= h {
					return "CHAIN_TX_CONSTRUCTION"
				}
			}
		}
	}
	if !link {
		return "CHAIN_TX_CONSTRUCTION"
	}
	depth := max(e.depth(), n(p["min_depth"], 1))
	if n(e.c["tip_height"], 0)-h+1 < depth {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	x := e
	x.i = copyM(e.i)
	x.i["required_depth"] = depth
	x.i["invocation_content_addr"] = ca(e.i["invocation"])
	c, _ = x.seal(se, rev["kind"] == "single_use")
	return c
}
func (e env) invocation() (M, string) {
	i := e.i
	d := obj(i["invocation"])
	p := obj(d["payload"])
	if c := e.wire(d, "seallink-invocation/1"); c != "" {
		return nil, c
	}
	if a := e.action(s(p["action"])); a != nil {
		if er := wire.ValidateSchema(e.root, s(a["args_schema"]), p["arguments"]); er != nil {
			return nil, "WIRE_MEMBER"
		}
	}
	now := n(e.c["now"], -1)
	if now < n(p["iat"], 0) || now >= n(p["exp"], 0) {
		return nil, "INVOKE_TIME_INVALID"
	}
	cfg := obj(i["executor_cfg"])
	exec := obj(p["executor"])
	if exec["name"] != cfg["name"] || exec["key"] != cfg["key"] {
		return nil, "GRANT_EXECUTOR_MISMATCH"
	}
	b := obj(i["bundle"])
	gs := arr(b["grants"])
	path := arr(p["proof_path"])
	if len(gs) == 0 || len(gs) != len(path) {
		return nil, "GRANT_CLOSED"
	}
	if len(gs) > 2 {
		return nil, "GRANT_NOT_DELEGABLE"
	}
	for ix, v := range gs {
		doc := obj(v)
		if c := e.wire(doc, "seallink-grant/1"); c != "" {
			return nil, c
		}
		if ca(doc["payload"]) != obj(path[ix])["grant_id"] {
			return nil, "GRANT_CLOSED"
		}
	}
	for _, k := range []string{"contract", "framework_contract"} {
		if v := b[k]; v != nil {
			if c := e.wire(v, "seallink-contract/1"); c != "" {
				return nil, c
			}
		}
	}
	for _, v := range obj(b["manifests"]) {
		if c := e.wire(v, "seallink-manifest/1"); c != "" {
			return nil, c
		}
	}
	root, leaf := obj(obj(gs[0])["payload"]), obj(obj(gs[len(gs)-1])["payload"])
	rec := obj(leaf["recipient"])
	pol := obj(obj(d["signatures"])["policy"])
	if rec["mode"] == "group" && (!eq(pol, rec["threshold"]) || !presence(d, rec["presence"])) || rec["mode"] == "key" && (!eq(pol, perKey(rec["alg"], rec["key"], rec["rp_id"])) || !presence(d, rec["presence"])) {
		return nil, "WIRE_SIGNATURE"
	}
	if rec["mode"] == "key" || rec["mode"] == "group" {
		if effects, code, hit := e.replay(p, cfg); hit {
			return effects, code
		}
	}
	decision := e
	decision.i = copyM(i)
	action := e.action(s(p["action"]))
	if action != nil {
		decision.i["risk_class"] = action["risk_class"]
	}
	if c := decision.observation(false); c != "" {
		return nil, c
	}
	if c := e.network(p); c != "" {
		return nil, c
	}
	j, c := e.openJ()
	if c != "" {
		return nil, c
	}
	if c = e.spentClosure(gs, path); c != "" {
		return nil, c
	}
	issuer := obj(root["issuer"])
	ri := n(obj(e.c["blocks"])[s(root["recent_block"])], -1)
	st, c := e.name(s(issuer["name"]), obj(issuer["registration"]), obj(issuer["owner_policy"]), -1)
	if c != "" {
		return nil, c
	}
	if obj(gs[0])["guardian_approvals"] == nil {
		if _, c = e.role(st, "grant", obj(issuer["role_policy"]), ri, true); c != "" {
			return nil, c
		}
		if !eq(issuer["role_policy"], obj(obj(gs[0])["signatures"])["policy"]) {
			return nil, "WIRE_SIGNATURE"
		}
	}
	if c = e.checkOriginFor(st, obj(gs[0])["guardian_approvals"] == nil); c != "" {
		return nil, c
	}
	if st.missingEvidence {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	if obj(gs[0])["guardian_approvals"] != nil {
		return nil, incomplete + "issuer guardian quorum"
	}
	if action["requires_contract"] == true && leaf["contract_id"] == nil {
		return nil, "GRANT_CONTRACT_REQUIRED"
	}
	if id := s(leaf["contract_id"]); id != "" {
		ct := obj(b["contract"])
		if ct == nil {
			return nil, "CONTRACT_NOT_PRESENTED"
		}
		if ca(ct) != id {
			return nil, "CONTRACT_ID_MISMATCH"
		}
		return nil, incomplete + "contract machine-clause and framework nesting"
	}
	if len(gs) == 2 {
		if _, c = e.budget(obj(gs[0])); c != "" {
			return nil, c
		}
		return nil, incomplete + "delegation row/narrowing and quota pools"
	}
	H := n(e.c["tip_height"], -1)
	if H < n(root["not_before_height"], 0) || H >= n(root["not_after_height"], 0) || now >= n(root["not_after_unix"], 9007199254740991) {
		return nil, "GRANT_WINDOW_CLOSED"
	}
	if c = e.network(root); c != "" {
		return nil, c
	}
	if ri < 0 {
		return nil, "CHAIN_RECENCY_INVALID"
	}
	if c = e.breaks(st, "grant", obj(issuer["role_policy"]), -1); c != "" {
		return nil, c
	}
	if obj(root["revocation"])["mode"] == "window_only" && (action["require_seal"] == true || root["delegate"] != nil || root["parent"] != nil || n(root["not_after_height"], 0)-n(root["not_before_height"], 0) > 12) {
		return nil, "GRANT_SEAL_REQUIRED"
	}
	if c = e.issuance(obj(gs[0]), obj(path[0])); c != "" {
		return nil, c
	}
	if ref := obj(root["executor_ref"]); ref != nil {
		if root["delegate"] != nil || obj(root["revocation"])["kind"] == "single_use" {
			return nil, "GRANT_EXECUTOR_REF_FORBIDDEN"
		}
		for _, v := range arr(root["capabilities"]) {
			cp := obj(v)
			a := e.action(s(cp["action"]))
			if a == nil || a["allows_executor_ref"] != true || a["external_mutation"] == true || len(arr(cp["quotas"])) != 0 {
				return nil, "GRANT_EXECUTOR_REF_FORBIDDEN"
			}
		}
		if ref["provider_of"] != issuer["name"] {
			return nil, "GRANT_TARGET_UNAUTHORIZED"
		}
		if c = e.provider(st, s(ref["service_type"]), s(ref["label"]), cfg); c != "" {
			return nil, c
		}
	} else if !eq(root["executor"], exec) {
		return nil, "GRANT_EXECUTOR_MISMATCH"
	}
	if rec["mode"] == "name" {
		ent, c := e.set(s(rec["name"]), "auth", obj(b["recipient_auth_proof"]), obj(b["recipient_manifest"]), obj(rec["registration"]), obj(rec["owner_policy"]), nil)
		if c != "" {
			return nil, c
		}
		if !eq(perKey(ent["alg"], ent["key"], ent["rp_id"]), pol) || presenceLevel(ent["presence"]) < presenceLevel(rec["min_presence"]) || !presence(d, rec["min_presence"]) || !presence(d, ent["presence"]) {
			return nil, "WIRE_SIGNATURE"
		}
	}
	if action == nil || !contains(cfg["actions"], p["action"]) {
		return nil, "INVOKE_ACTION_DENIED"
	}
	var cap M
	hasAction := false
	for _, v := range arr(leaf["capabilities"]) {
		cp := obj(v)
		if cp["action"] != p["action"] {
			continue
		}
		hasAction = true
		if cp["target"] == p["target"] {
			cap = cp
			break
		}
	}
	if !hasAction {
		return nil, "INVOKE_ACTION_DENIED"
	}
	if action["mechanical"] == true && root["terms_text"] != nil {
		return nil, "GRANT_TEXT_FORBIDDEN"
	}
	re, er := regexp.Compile(s(action["target_pattern"]))
	if er != nil {
		return nil, incomplete + "invalid target pattern in registry"
	}
	match := re.FindStringSubmatch(s(p["target"]))
	if len(match) < 2 {
		return nil, "GRANT_TARGET_UNAUTHORIZED"
	}
	if action["target_authority"] == "mailbox_owner" {
		if match[1] != s(issuer["name"]) {
			return nil, "GRANT_TARGET_UNAUTHORIZED"
		}
		if c = e.provider(st, "mail", match[2], cfg); c != "" {
			return nil, c
		}
	}
	if action["target_authority"] == "station_host" {
		if match[1] != s(exec["name"]) {
			return nil, "GRANT_TARGET_UNAUTHORIZED"
		}
		host := obj(cfg["pin"])
		allowed := false
		if samePin(issuer, host) && s(host["name"]) == match[1] {
			allowed = true
		}
		for _, v := range arr(obj(cfg["station_slot_bindings"])[s(p["target"])]) {
			if samePin(obj(v), issuer) {
				allowed = true
			}
		}
		if !allowed {
			return nil, "GRANT_TARGET_UNAUTHORIZED"
		}
	} else if action["target_authority"] != "mailbox_owner" {
		return nil, incomplete + "ward delivery authority"
	}
	if cap == nil {
		return nil, "INVOKE_CONSTRAINT_FAILED"
	}
	args := obj(p["arguments"])
	for k, v := range obj(cap["where"]) {
		if p["action"] == "mail/read" && (k == "folder" || k == "sender_domain" || k == "max_bytes") {
			mk := k
			if k == "max_bytes" {
				mk = "size_bytes"
			}
			meta := obj(i["actual_message_meta"])
			if meta == nil || !algebra.Match(obj(v), meta[mk]) {
				return nil, "INVOKE_CONSTRAINT_FAILED"
			}
		}
		if !algebra.Match(obj(v), args[k]) {
			return nil, "INVOKE_CONSTRAINT_FAILED"
		}
	}
	ob := obj(e.c["observation_bracket"])
	if ob["pre_effect_rechecked"] != true || obj(ob["pre_effect_start"]) == nil || obj(ob["pre_effect_end"]) == nil {
		return nil, "CHAIN_OBSERVATION_VOID"
	}
	if c = decision.observation(true); c != "" {
		return nil, c
	}
	dt := n(obj(e.c["rebracket_tip"])["now"], now)
	if dt >= n(p["exp"], 0) {
		return nil, "INVOKE_TIME_INVALID"
	}
	if dt >= n(root["not_after_unix"], 9007199254740991) {
		return nil, "GRANT_WINDOW_CLOSED"
	}
	if rec["mode"] == "name" {
		if ef, code, hit := e.replay(p, cfg); hit {
			return ef, code
		}
	}
	if obj(root["revocation"])["mode"] == "seal" {
		a, valid := Confirmed(e.c, s(obj(path[0])["issuance_txid"]))
		if !valid {
			return nil, "CHAIN_FRAME_INVALID"
		}
		h := n(a["confirmed_height"], -1)
		last := int64(-1)
		for _, r := range st.history {
			if r.height <= h {
				last = r.height
			}
		}
		D := int64(36000)
		if e.c["network"] == "regtest" {
			D = 30
		}
		if last < 0 || n(root["not_after_height"], 0) > last+D {
			return nil, "GRANT_WINDOW_CLOSED"
		}
	}
	if (p["action"] != "agent/brief" && p["action"] != "mail/read" && p["action"] != "mail/list") || root["delegate"] != nil || obj(root["revocation"])["kind"] == "single_use" {
		return nil, incomplete + "profile-specific target and recipient authority"
	}
	if ri > n(root["not_before_height"], 0) || (obj(root["revocation"])["mode"] == "window_only" && H-ri > 432) {
		return nil, "CHAIN_RECENCY_INVALID"
	}
	return e.reserve(j, p, root, action, cap, dt)
}

// replay is meaningful only after authenticating the original recipient.
func (e env) replay(p, cfg M) (M, string, bool) {
	j := obj(e.i["journal"])
	id := ca(p)
	rc := obj(obj(j["receipts"])[id])
	rv := obj(obj(j["reservations"])[id])
	nn := obj(obj(j["nonces"])[s(p["nonce"])])
	ef := M{"zero_writes": true, "zero_closures": true, "journal_writes": 0}
	var terminal M
	for _, v := range arr(j["entries"]) {
		en := obj(v)
		body := obj(en["body"])
		if en["kind"] == "settlement" && body["invocation_id"] == id {
			terminal = body
		}
	}
	if terminal != nil {
		blob := obj(obj(j["receipt_store"])[s(terminal["receipt_sha256"])])
		if blob == nil || ca(blob) != s(terminal["receipt_sha256"]) {
			return nil, "INVOKE_REPLAY", true
		}
	}
	if terminal != nil && (rc == nil || ca(rc) != s(terminal["receipt_sha256"])) {
		return nil, "INVOKE_REPLAY", true
	}
	if rc != nil && terminal == nil {
		return nil, "JOURNAL_LOST", true
	}
	if rc != nil {
		rp := obj(rc["payload"])
		if rp["invocation_id"] != id || !eq(obj(rc["signatures"])["policy"], single(cfg["key"])) || e.wire(rc, "seallink-receipt/1") != "" {
			return nil, "JOURNAL_LOST", true
		}
		if rp["outcome"] == "uncertain" {
			return ef, "~uncertain", true
		}
		ef["cached_receipt_ca"] = ca(rc)
		ef["receipt"] = rc
		return ef, "", true
	}
	if rv != nil {
		return ef, "~uncertain", true
	}
	if nn != nil && nn["invocation_id"] != id {
		return nil, "INVOKE_REPLAY", true
	}
	return nil, "", false
}

// Issuance checks the seal and exact issuance proof for service callers.
func Issuance(root string, chain, grant, path, cfg M) string {
	e := env{root: root, c: chain, i: cfg, cfg: cfg}
	if c := e.observation(false); c != "" {
		return c
	}
	return e.issuance(grant, path)
}

// Issuer verifies a signed envelope against a pinned role and its chain history.
func Issuer(root string, chain, pin, envelope M, role string, at int, cfg M) string {
	e := env{root: root, c: chain, i: cfg, cfg: cfg}
	if c := e.wire(envelope, s(obj(envelope["payload"])["type"])); c != "" {
		return c
	}
	return e.issuer(pin, envelope, role, int64(at), true)
}

// provider resolves both ends of a resource binding: the holder's pinned
// NamePin and the provider's own signed-role-independent receipt key.
func (e env) provider(holder *nameState, service, label string, cfg M) string {
	p := e
	p.i = copyM(e.i)
	if v := obj(e.i["bundle"])["manifests"]; v != nil {
		p.i["manifests"] = v
	}
	m, c := p.manifest(holder, nil)
	if c != "" {
		return c
	}
	var pin M
	for _, v := range arr(m["providers"]) {
		b := obj(v)
		if b["label"] == label && b["service_type"] == service {
			if pin != nil {
				return "MANIFEST_MISMATCH"
			}
			pin = obj(b["provider"])
		}
	}
	if pin == nil || !samePin(pin, obj(cfg["pin"])) {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	st, c := p.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), -1)
	if c != "" {
		return c
	}
	if c = p.checkOriginFor(st, true); c != "" {
		return c
	}
	pm, c := p.manifest(st, nil)
	if c != "" {
		return c
	}
	decl := obj(pm["service"])
	if st.missingEvidence {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	if decl["service_type"] != service || s(cfg["name"]) != st.name || cfg["key"] != decl["receipt_key"] {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	return ""
}
func presenceLevel(x any) int {
	switch x {
	case "uv":
		return 3
	case "up":
		return 2
	}
	return 0
}
