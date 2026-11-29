package exec

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/slcrypto"
	"seallink-cleanroom/internal/wire"
)

// ContractCheck is the Step 8 contract/framework verifier hook (internal/contracts).
// Arguments: chain, journal-closure query, grant payload, bundle, now. Returns refusal code.
var ContractCheck func(v *chain.View, r *Request, grant map[string]any, grantEnv map[string]any) string

func (s *state) contracts() string {
	if s.actReg != nil {
		if rc, _ := chain.B(s.actReg, "requires_contract"); rc && chain.S(s.root, "contract_id") == "" && chain.S(s.leaf, "contract_id") == "" {
			return "GRANT_CONTRACT_REQUIRED"
		}
	}
	cid := chain.S(s.leaf, "contract_id")
	if cid == "" {
		cid = chain.S(s.root, "contract_id")
	}
	if cid == "" {
		return ""
	}
	if s.r.ContractCheck != nil {
		return s.r.ContractCheck(s.v, s.r, s.leaf, s.grants[len(s.grants)-1])
	}
	if ContractCheck != nil {
		return ContractCheck(s.v, s.r, s.leaf, s.grants[len(s.grants)-1])
	}
	c, ok := s.r.Bundle["contract"].(map[string]any)
	if !ok {
		return "CONTRACT_NOT_PRESENTED"
	}
	if hex.EncodeToString(wire.ObjectID(c)) != cid {
		return "CONTRACT_ID_MISMATCH"
	}
	return ""
}

// ---- Step 10 ----

func issuancePrep(g map[string]any, genesis string) map[string]any {
	p := chain.Mp(g, "payload")
	prep := map[string]any{"type": "seallink-issuance/1", "genesis": genesis, "grant_id": hex.EncodeToString(wire.ObjectID(g)), "grant_content_addr": hex.EncodeToString(wire.ContentAddr(g))}
	if cid := chain.S(p, "contract_id"); cid != "" {
		prep["contract_id"] = cid
	}
	return prep
}

// IssuanceDigest is typed_digest(seallink-issuance/1).
func IssuanceDigest(g map[string]any, genesis string) []byte {
	return hashes.Tagged("seallink-issuance/1", jcs.MustCanonical(issuancePrep(g, genesis)))
}

func (s *state) windowSealExecutor() string {
	tip := s.v.TipHeight()
	for i, p := range s.payloads {
		nb, na := pnum(p, "not_before_height"), pnum(p, "not_after_height")
		if !(nb <= tip && tip < na) {
			return "GRANT_WINDOW_CLOSED"
		}
		if nau, ok := chain.I(p, "not_after_unix"); ok && s.now >= nau {
			return "GRANT_WINDOW_CLOSED"
		}
		rv := chain.Mp(p, "revocation")
		if chain.S(rv, "mode") == "window_only" {
			if !s.r.O.AllowWindowOnly {
				return "GRANT_SEAL_REQUIRED"
			}
			for _, cp := range chain.A(p, "capabilities") {
				cm, _ := cp.(map[string]any)
				if a := actionReg(chain.S(cm, "action")); a != nil {
					if rs, _ := chain.B(a, "require_seal"); rs {
						return "GRANT_SEAL_REQUIRED"
					}
				}
			}
			continue
		}
		if c := s.issuance(i); c != "" {
			return c
		}
		if c := s.sealState(i); c != "" {
			return c
		}
	}
	return s.executorBinding()
}

func actionReg(a string) map[string]any {
	if r, ok := regActions()[a]; ok {
		return r
	}
	return nil
}

func (s *state) issuance(i int) string {
	p := s.payloads[i]
	pp, _ := chain.A(s.invP, "proof_path")[i].(map[string]any)
	txid := chain.S(pp, "issuance_txid")
	ah, ok := s.v.Confirmed(txid)
	if !ok {
		return "CHAIN_FRAME_INVALID"
	}
	tx := s.v.Tx(txid)
	var frame *ledger.Frame
	n := 0
	for _, o := range chain.TxOpReturns(tx) {
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		n++
		f, err := ledger.DecodeOpReturn(o.Script)
		if err != nil || f == nil || (o.HasVal && o.Value != 0) {
			return "CHAIN_FRAME_INVALID"
		}
		frame = f
	}
	if n != 1 || frame == nil {
		return "CHAIN_FRAME_INVALID"
	}
	dig := IssuanceDigest(s.grants[i], s.v.Genesis())
	switch frame.Action {
	case 0x01:
		if !bytes.Equal(frame.Commitment, dig) {
			return "CHAIN_FRAME_INVALID"
		}
	case 0x02:
		if i > 0 {
			return "CHAIN_FRAME_INVALID"
		}
		bp := chain.Mp(pp, "batch_proof")
		if bp == nil {
			return "CHAIN_FRAME_INVALID"
		}
		mp, err := merkle.ParseMerkleProof(bp)
		if err != nil {
			return "CHAIN_FRAME_INVALID"
		}
		root, err := merkle.VerifyBatchProof(mp)
		if err != nil || !bytes.Equal(root, frame.Commitment) || !bytes.Equal(mp.LeafDigest, dig) {
			return "CHAIN_FRAME_INVALID"
		}
	default:
		return "CHAIN_FRAME_INVALID"
	}
	// recency
	rh, ok := chain.I(chain.Mp(s.v.M, "blocks"), chain.S(p, "recent_block"))
	if !ok {
		return "CHAIN_RECENCY_INVALID"
	}
	if !(rh < ah && ah <= rh+chain.RecencyK) {
		return "CHAIN_RECENCY_INVALID"
	}
	// Witness profile W and exact linkage
	if c := s.witnessW(i, tx, ah); c != "" {
		return c
	}
	if s.v.Depth(ah) < s.depth(p) {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	// issuer name expiry at issuance
	if i == 0 && s.rootRes != nil {
		var last int64 = -1
		for _, u := range s.rootRes.Updates {
			if u.Height <= ah {
				last = u.Height
			}
		}
		if last >= 0 && pnum(p, "not_after_height") > last+s.profile().NameExpiry {
			return "GRANT_WINDOW_CLOSED"
		}
	}
	s.anchorH = append(s.anchorH, ah)
	return ""
}

func isDERSig(h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 9 {
		return false
	}
	_, _, ht, ok := slcrypto.ParseStrictDERWithHashType(b)
	return ok && ht == 0x01
}

// witnessW enforces Witness Profile W (SPEC-02 §5.1) on anchoring tx A of grant i.
func (s *state) witnessW(i int, tx map[string]any, ah int64) string {
	p := s.payloads[i]
	seal := chain.Mp(chain.Mp(p, "revocation"), "seal")
	st, sv := chain.S(seal, "txid"), pnum(seal, "vout")
	link := [2]any{st, sv + 1}
	// (the linkage output's existence is implied by a confirmed A spending it)
	ins := chain.A(tx, "inputs")
	if len(ins) == 0 {
		return "CHAIN_TX_CONSTRUCTION"
	}
	var rowOut [2]any
	if i == 1 {
		rowOut = s.rowCoin()
	}
	sawLink, sawRow := false, false
	for _, in := range ins {
		im, _ := in.(map[string]any)
		if chain.S(im, "script_sig_hex") != "" {
			return "CHAIN_TX_CONSTRUCTION"
		}
		wit := chain.A(im, "witness")
		if len(wit) == 0 {
			return "CHAIN_TX_CONSTRUCTION"
		}
		items := []string{}
		for _, w := range wit {
			ws, _ := w.(string)
			items = append(items, ws)
		}
		// P2WPKH [sig, pk]; P2WSH [..., witnessScript]
		cands := items[:len(items)-1]
		for _, it := range cands {
			b, _ := hex.DecodeString(it)
			if len(b) <= 1 {
				continue // NULLDUMMY / selector
			}
			if !isDERSig(it) {
				return "CHAIN_TX_CONSTRUCTION"
			}
		}
		pt, pv := chain.S(im, "prev_txid"), pnum(im, "prev_vout")
		if pt == link[0] && pv == link[1] {
			sawLink = true
			// an unconfirmed seal-creation tx T is judged by the seal state machine (SEAL_UNAVAILABLE)
			if ph, ok := s.v.Confirmed(pt); ok && ph > ah {
				return "CHAIN_TX_CONSTRUCTION"
			}
			continue
		}
		if i == 1 && pt == rowOut[0] && pv == rowOut[1] {
			sawRow = true
			continue
		}
		ph, ok := s.v.Confirmed(pt)
		if !ok || ph >= ah {
			return "CHAIN_TX_CONSTRUCTION"
		}
	}
	if !sawLink {
		return "CHAIN_TX_CONSTRUCTION"
	}
	if i == 1 && !sawRow {
		return "GRANT_ROW_INVALID"
	}
	return ""
}

func (s *state) sealState(i int) string {
	p := s.payloads[i]
	seal := chain.Mp(chain.Mp(p, "revocation"), "seal")
	kind := chain.S(chain.Mp(p, "revocation"), "kind")
	d := s.depth(p)
	if kind == "single_use" {
		ca := hex.EncodeToString(wire.ContentAddr(s.r.Inv))
		r := s.v.EvaluateSingleUseSeal(seal, s.r.UseTxid, ca, d)
		if r.Code == "" && r.Spend != nil {
			s.useTxid = r.Spend.Txid
		}
		if r.Code != "" {
			if r.Closing {
				s.writeGrantClosure(s.ids[i], r)
			}
			if r.Code == "SEAL_SPENT" && s.r.J != nil {
				if prev, ok := s.r.J.SingleUse[s.ids[i]]; ok && prev != s.invID {
					return "INVOKE_REPLAY"
				}
			}
			return r.Code
		}
		return ""
	}
	r := s.v.EvaluateSeal(seal, d)
	if r.Code != "" {
		if r.Closing {
			s.writeGrantClosure(s.ids[i], r)
		}
		return r.Code
	}
	return ""
}

func (s *state) writeGrantClosure(id string, r chain.SealResult) {
	if s.r.J == nil {
		return
	}
	extra := map[string]any{"observed_height": jnum(s.v.TipHeight())}
	if r.Spend != nil && r.Spend.Txid != "" {
		extra["spend_txid"] = r.Spend.Txid
	}
	s.r.J.AddClosure(map[string]any{"subject_kind": "grant", "subject_id": id}, "SEAL_SPENT", s.now, extra)
}

func (s *state) executorBinding() string {
	cfgName, cfgKey := chain.S(s.r.Cfg, "name"), chain.S(s.r.Cfg, "key")
	leaf := s.leaf
	if er := chain.Mp(leaf, "executor_ref"); er != nil {
		if _, ok := leaf["delegate"]; ok {
			return "GRANT_EXECUTOR_REF_FORBIDDEN"
		}
		if chain.S(chain.Mp(leaf, "revocation"), "kind") == "single_use" {
			return "GRANT_EXECUTOR_REF_FORBIDDEN"
		}
		for _, c := range chain.A(leaf, "capabilities") {
			cm, _ := c.(map[string]any)
			if len(chain.A(cm, "quotas")) > 0 {
				return "GRANT_EXECUTOR_REF_FORBIDDEN"
			}
			if a := actionReg(chain.S(cm, "action")); a != nil {
				em, _ := chain.B(a, "external_mutation")
				ar, _ := chain.B(a, "allows_executor_ref")
				if em || !ar {
					return "GRANT_EXECUTOR_REF_FORBIDDEN"
				}
			}
		}
		if chain.S(er, "provider_of") != chain.S(chain.Mp(s.root, "issuer"), "name") {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		man, code := s.rootRes.Manifest(s.v, chain.Mp(s.r.Bundle, "manifests"), s.manifestHeads())
		if code != "" {
			return code
		}
		var pin map[string]any
		for _, pr := range chain.A(man, "providers") {
			pm, _ := pr.(map[string]any)
			if chain.S(pm, "service_type") == chain.S(er, "service_type") && chain.S(pm, "label") == chain.S(er, "label") {
				pin = chain.Mp(pm, "provider")
			}
		}
		if pin == nil {
			return "SERVICE_PROVIDER_UNBOUND"
		}
		pres, code := names.Resolve(s.v, chain.S(pin, "name"), names.Opts{ExpectedRegistration: chain.Mp(pin, "registration"), ExpectedOwnerPolicy: chain.Mp(pin, "owner_policy"), MaxHistorySteps: s.r.O.MaxHistorySteps, RequireWriter: true, Profile: s.profile()})
		if code != "" {
			return code
		}
		pman, code := pres.Manifest(s.v, chain.Mp(s.r.Bundle, "manifests"), nil)
		if code != "" {
			return code
		}
		rk := chain.S(chain.Mp(pman, "service"), "receipt_key")
		if chain.S(pin, "name") != cfgName || rk != cfgKey {
			return "GRANT_EXECUTOR_MISMATCH"
		}
		return ""
	}
	ex := chain.Mp(leaf, "executor")
	if chain.S(ex, "name") != cfgName || chain.S(ex, "key") != cfgKey {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	return ""
}

func (s *state) manifestHeads() []map[string]any {
	if s.r.J == nil {
		return nil
	}
	return s.r.J.ManifestHeads
}

// ---- Step 11 ----

func (s *state) namedRecipient(rec map[string]any) string {
	name := chain.S(rec, "name")
	res, code := names.Resolve(s.v, name, names.Opts{ExpectedRegistration: chain.Mp(rec, "registration"), MaxHistorySteps: s.r.O.MaxHistorySteps, RequireWriter: true, Profile: s.profile(), HasOriginBundle: s.r.Bundle["origin_bundles_by_oid"] != nil})
	if code != "" {
		return code
	}
	if !names.SamePolicy(rec["owner_policy"], res.OwnerPolicy) {
		return "NAME_OWNER_MISMATCH"
	}
	if res.Has0x13 {
		oid := linkOrigin(res)
		if _, ok := chain.Mp(s.r.Bundle, "origin_bundles_by_oid")[oid]; !ok {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	mans := map[string]any{}
	for k, v := range chain.Mp(s.r.Bundle, "manifests") {
		mans[k] = v
	}
	if rm, ok := s.r.Bundle["recipient_manifest"].(map[string]any); ok {
		mans[name] = rm
	}
	man, code := res.Manifest(s.v, mans, s.manifestHeads())
	if code != "" {
		return code
	}
	if chain.Mp(chain.Mp(man, "sets"), "auth") == nil {
		return "MANIFEST_UNAVAILABLE"
	}
	proof, ok := s.r.Bundle["recipient_auth_proof"].(map[string]any)
	if !ok {
		return "WIRE_SIGNATURE"
	}
	entry, code := VerifyAuthProofNoSeal(s.v, proof, man, name)
	if code != "" {
		return code
	}
	if c := names.Disjoint(res.Value, res.OwnerPolicy, nil, bip340Key(entry)); c != "" {
		return c
	}
	s.recipientEntry = entry
	// invocation.signatures.policy must equal the enrolled key
	pol := map[string]any{"m": jnum(1), "pks": []any{entry["key"]}}
	if a, ok := entry["alg"]; ok {
		pol["alg"] = a
	}
	if rp, ok := entry["rp_id"]; ok {
		pol["rp_id"] = rp
	}
	sigs := chain.Mp(s.r.Inv, "signatures")
	if !names.SamePolicy(chain.Mp(sigs, "policy"), pol) {
		return "WIRE_SIGNATURE"
	}
	presence := "up"
	ep := chain.S(entry, "presence")
	mp := chain.S(rec, "min_presence")
	if rank(ep) < rank(mp) {
		return "WIRE_SIGNATURE"
	}
	if ep == "uv" || mp == "uv" {
		presence = "uv"
	}
	if !wire.VerifySignatureSet(sigs, wire.Digest(s.invP), &wire.Options{AllowedFido2Origins: s.r.O.AllowedFido2Origins}, presence) {
		return "WIRE_SIGNATURE"
	}
	// SPEC-GAP: vectors (d16-mut-named-recipient-2of2-sig-policy-refuse) require the policy /
	// signature check BEFORE the auth-entry seal check, contrary to the SPEC-06 §4 Step 11a listing.
	return AuthSealCheck(s.v, s.r.J, entry, s.r.O.OperatorMinDepth)
}

func rank(p string) int {
	switch p {
	case "none":
		return 0
	case "declared":
		return 1
	case "up":
		return 2
	case "uv":
		return 3
	}
	return -1
}

func bip340Key(entry map[string]any) []string {
	if _, ok := entry["alg"]; ok {
		return nil
	}
	if k := chain.S(entry, "key"); k != "" {
		return []string{k}
	}
	return nil
}

func linkOrigin(res *names.Resolution) string {
	for _, o := range res.Origins {
		return o
	}
	return ""
}

// VerifyAuthProofNoSeal verifies an AuthEntryProof against manifest.sets.auth (no seal check).
func VerifyAuthProofNoSeal(v *chain.View, proof map[string]any, man map[string]any, owner string) (map[string]any, string) {
	return verifyAuthProof(v, nil, proof, man, owner, 0, 0, false)
}

// AuthSealCheck evaluates the auth entry seal with the fenced journal.
func AuthSealCheck(v *chain.View, j interface{ SealClosed(string, int64) bool }, entry map[string]any, minDepth int64) string {
	seal := chain.Mp(entry, "seal")
	if j != nil && !isNil(j) && j.SealClosed(chain.S(seal, "txid"), pnum(seal, "vout")) {
		return "SEAL_SPENT"
	}
	d := minDepth
	if d < 1 {
		d = 1
	}
	return v.EvaluateSeal(seal, d).Code
}

// VerifyAuthProof verifies an AuthEntryProof against manifest.sets.auth and its seal.
func VerifyAuthProof(v *chain.View, j interface {
	SealClosed(string, int64) bool
}, proof map[string]any, man map[string]any, owner string, minDepth int64, now int64) (map[string]any, string) {
	return verifyAuthProof(v, j, proof, man, owner, minDepth, now, true)
}

func verifyAuthProof(v *chain.View, j interface {
	SealClosed(string, int64) bool
}, proof map[string]any, man map[string]any, owner string, minDepth int64, now int64, withSeal bool) (map[string]any, string) {
	head := chain.Mp(proof, "head")
	entry := chain.Mp(proof, "entry")
	if head == nil || entry == nil {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if w := wire.VerifyObject(head, &wire.Options{ExpectedType: "seallink-set-head/1"}); w.Code != "" {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if w := wire.VerifyObject(entry, &wire.Options{ExpectedType: "seallink-auth-entry/1", Modules: map[string]bool{"core": true, "webauthn-fido2": true}}); w.Code != "" {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if err := merkle.CheckSetHeadPin(head, "auth", man); err != nil {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if chain.S(entry, "owner") != owner || chain.S(entry, "network") != v.Network() {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if _, err := merkle.VerifySetEntryProof("auth", proof); err != nil {
		return nil, "AUTH_KEY_UNPINNED"
	}
	if !withSeal {
		return entry, ""
	}
	if c := AuthSealCheck(v, j, entry, minDepth); c != "" {
		return nil, c
	}
	return entry, ""
}

func isNil(j any) bool {
	type nilable interface{ SealClosed(string, int64) bool }
	if x, ok := j.(nilable); ok {
		return x == nil
	}
	return true
}

var mailboxRe = regexp.MustCompile(`^mailbox:([a-z0-9][a-z0-9./_-]{0,254}):([a-z0-9][a-z0-9._-]{0,63})$`)

func (s *state) actionTargetConstraints() string {
	// 11b action registered, supported, granted
	if s.actReg == nil {
		return "INVOKE_ACTION_DENIED"
	}
	// SPEC-GAP: executor_cfg is undocumented; an omitted `actions` list is treated as
	// "every registered action supported".
	supported := s.r.Cfg["actions"] == nil
	for _, a := range chain.A(s.r.Cfg, "actions") {
		if a == s.action {
			supported = true
		}
	}
	if !supported {
		return "INVOKE_ACTION_DENIED"
	}
	target := chain.S(s.invP, "target")
	var matched map[string]any
	granted := false
	for _, c := range chain.A(s.leaf, "capabilities") {
		cm, _ := c.(map[string]any)
		if chain.S(cm, "action") == s.action {
			granted = true
			if chain.S(cm, "target") == target && matched == nil {
				matched = cm
			}
		}
	}
	if !granted {
		return "INVOKE_ACTION_DENIED"
	}
	// 11c text ban
	if mech, _ := chain.B(s.actReg, "mechanical"); mech {
		for _, p := range s.payloads {
			if _, ok := p["terms_text"]; ok {
				return "GRANT_TEXT_FORBIDDEN"
			}
		}
	}
	// 11d target authority
	if c := s.targetAuthority(target); c != "" {
		return c
	}
	// 11e target match + where predicates + profile server-side checks
	if matched == nil {
		return "INVOKE_CONSTRAINT_FAILED"
	}
	s.cap = matched
	args := chain.Mp(s.invP, "arguments")
	for k, pred := range chain.Mp(matched, "where") {
		pm, _ := pred.(map[string]any)
		v, present := args[k]
		if !present && (s.action == "mail/read" || s.action == "mail/list") && (k == "sender_domain" || k == "max_bytes") {
			continue // server-observed message metadata (PROFILE-mail-v1 §4.1), checked below
		}
		if !constraints.Match(pm, v, present) {
			return "INVOKE_CONSTRAINT_FAILED"
		}
	}
	return s.profileChecks(matched, args)
}

func (s *state) targetAuthority(target string) string {
	pat := chain.S(s.actReg, "target_pattern")
	if pat != "" {
		re, err := regexp.Compile(pat)
		if err != nil || !re.MatchString(target) {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
	}
	issuer := chain.Mp(s.root, "issuer")
	switch chain.S(s.actReg, "target_authority") {
	case "mailbox_owner":
		m := mailboxRe.FindStringSubmatch(target)
		if m == nil {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		owner, label := m[1], m[2]
		if owner != chain.S(issuer, "name") {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		pin := chain.Mp(s.r.Cfg, "pin")
		if pin == nil {
			return "SERVICE_PROVIDER_UNBOUND"
		}
		man, code := s.rootRes.Manifest(s.v, chain.Mp(s.r.Bundle, "manifests"), s.manifestHeads())
		if code != "" {
			if code == "MANIFEST_UNAVAILABLE" || code == "MANIFEST_MISMATCH" {
				return "SERVICE_PROVIDER_UNBOUND"
			}
			return code
		}
		ok := false
		for _, pr := range chain.A(man, "providers") {
			pm, _ := pr.(map[string]any)
			if chain.S(pm, "service_type") == "mail" && chain.S(pm, "label") == label && eqPin(chain.Mp(pm, "provider"), pin) {
				ok = true
			}
		}
		if !ok {
			return "SERVICE_PROVIDER_UNBOUND"
		}
	case "station_host":
		parts := strings.SplitN(strings.TrimPrefix(target, "station:"), ":", 2)
		if len(parts) != 2 || parts[0] != chain.S(s.r.Cfg, "name") {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		ok := false
		for _, b := range chain.A(chain.Mp(s.r.Cfg, "station_slot_bindings"), target) {
			bm, _ := b.(map[string]any)
			if eqPin(bm, issuerPin(issuer)) {
				ok = true
			}
		}
		if pin := chain.Mp(s.r.Cfg, "pin"); pin != nil && eqPin(pin, issuerPin(issuer)) {
			ok = true
		}
		if !ok {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
	case "pinned_ward":
		pinned := chain.S(s.r.Cfg, "pinned_ward_origin_id")
		if pinned == "" {
			return "ORIGIN_UNVERIFIED"
		}
		if target != "ward:"+pinned {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		if !s.ward || s.originCtx == nil {
			return "WARD_AUTONOMOUS_FORBIDDEN"
		}
		if s.originCtx.OID != pinned {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
	}
	return ""
}

func issuerPin(iss map[string]any) map[string]any {
	return map[string]any{"name": iss["name"], "registration": iss["registration"], "owner_policy": iss["owner_policy"]}
}

func eqPin(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	return chain.S(a, "name") == chain.S(b, "name") && names.SamePolicy(a["registration"], b["registration"]) && names.SamePolicy(a["owner_policy"], b["owner_policy"])
}

func (s *state) profileChecks(cap, args map[string]any) string {
	switch s.action {
	case "mail/read", "mail/list":
		where := chain.Mp(cap, "where")
		needs := false
		for _, k := range []string{"folder", "sender_domain", "max_bytes"} {
			if _, ok := where[k]; ok {
				needs = true
			}
		}
		if !needs {
			return ""
		}
		if !s.r.HasMeta {
			return "INVOKE_CONSTRAINT_FAILED"
		}
		meta := s.r.ActualMeta
		if p, ok := where["folder"].(map[string]any); ok {
			v, present := meta["folder"]
			if !constraints.Match(p, v, present) {
				return "INVOKE_CONSTRAINT_FAILED"
			}
		}
		if p, ok := where["sender_domain"].(map[string]any); ok {
			v, present := meta["sender_domain"]
			if !constraints.Match(p, v, present) {
				return "INVOKE_CONSTRAINT_FAILED"
			}
		}
		if p, ok := where["max_bytes"].(map[string]any); ok {
			v, present := meta["size_bytes"]
			if !present {
				return "INVOKE_CONSTRAINT_FAILED"
			}
			// max_bytes constrains the actual stored message size (strictly below the ceiling).
			r := chain.A(p, "range")
			if len(r) == 2 {
				hi, _ := constraints.Uint64Str(r[1])
				n, ok := constraints.Uint64Str(v)
				if !ok {
					if vn, ok2 := v.(interface{ String() string }); ok2 {
						n, ok = constraints.Uint64Str(vn.String())
					}
				}
				if !ok || hi == nil || n.Cmp(hi) > 0 {
					return "INVOKE_CONSTRAINT_FAILED"
				}
			}
		}
	case "agent/guardian-message":
		pinned := chain.S(s.r.Cfg, "pinned_ward_origin_id")
		if chain.S(args, "origin_id") != pinned {
			return "INVOKE_CONSTRAINT_FAILED"
		}
		if s.originCtx != nil {
			if chain.S(args, "subject_ward_name") != chain.S(s.originCtx.ActiveBinding, "name") {
				return "INVOKE_CONSTRAINT_FAILED"
			}
			if rv, _ := chain.I(args, "revision"); rv != s.originCtx.Revision {
				return "GUARDIAN_QUORUM_UNMET"
			}
		}
		if !s.r.HasRaw || hex.EncodeToString(hashes.SHA256(s.r.RawMessage)) != chain.S(args, "message_sha256") {
			return "INVOKE_CONSTRAINT_FAILED"
		}
	case "agent/session":
		op := chain.S(args, "op")
		if op == "start" {
			c, _ := s.r.Bundle["contract"].(map[string]any)
			want := chain.S(c, "config_sha256")
			rt := chain.S(s.r.Cfg, "runtime_config_sha256")
			if want == "" || chain.S(args, "config_sha256") != want || (rt != "" && rt != want) {
				return "CONTRACT_CONFIG_MISMATCH"
			}
		}
	}
	return ""
}

// MechanicalTextBan applies the Step 11c text ban to a grant payload in isolation (the
// constraints-and-schemas semantic fixture `grant-terms-text-on-mechanical-mail`).
func MechanicalTextBan(p map[string]any) string {
	if p == nil {
		return ""
	}
	if _, ok := p["terms_text"]; !ok {
		return ""
	}
	for _, c := range chain.A(p, "capabilities") {
		cm, _ := c.(map[string]any)
		if a := actionReg(chain.S(cm, "action")); a != nil {
			if mech, _ := chain.B(a, "mechanical"); mech {
				return "GRANT_TEXT_FORBIDDEN"
			}
		}
	}
	return ""
}
