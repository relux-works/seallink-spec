package origin

import (
	"encoding/hex"
	"encoding/json"
	"strconv"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// Ctx carries one verify_origin_and_status evaluation.
type Ctx struct {
	V        *chain.View
	O        GateOpts
	Bundle   map[string]any
	Origin   map[string]any // envelope
	P        map[string]any // origin payload
	OID      string
	HOrigin  int64
	EvalH    int64
	Hist     bool
	Steps    int64
	St       *Status
	Detail   string
	// outputs for post-condition checks
	ActiveBinding   map[string]any
	ActiveBindingID string
	RecoveryBurned  bool
	RecoveryOutcome string
	RecoverySeal    map[string]any // current (unspent / last walked) recovery seal outpoint
	RebindOutcome   string
	CapH            int64 // capacity anchor height (0 if none)
	CapRecord       map[string]any
	Ended           bool
	Revision        int64
	RevisionSize    int64
	Roster          map[string]any // effective roster state (guardian_policy-like)
	revs            []*RosterRev
	effRev          *RosterRev
	Slots           map[int64]*SlotState
	traceRev        *RosterRev
	promotions      []promotion
	held            []map[string]any // every binding the origin has held, in order
	aborted         []string
	superseded      []string
}

func idOf(obj map[string]any) string { return hex.EncodeToString(wire.ObjectID(obj)) }
func caOf(obj map[string]any) string { return hex.EncodeToString(wire.ContentAddr(obj)) }

func outpoint(m map[string]any) (string, int64) {
	v, _ := chain.I(m, "vout")
	return chain.S(m, "txid"), v
}

// spendsOutpoint reports whether tx has an input spending (txid, vout).
func spendsOutpoint(tx map[string]any, txid string, vout int64) bool {
	for _, in := range chain.A(tx, "inputs") {
		im, _ := in.(map[string]any)
		pv, _ := chain.I(im, "prev_vout")
		if chain.S(im, "prev_txid") == txid && pv == vout {
			return true
		}
	}
	return false
}

// slnkFrame returns the unique valid SLNK frame of tx (nil if none / malformed).
func slnkFrame(tx map[string]any) (*ledger.Frame, string) {
	var found *ledger.Frame
	n := 0
	for _, o := range chain.TxOpReturns(tx) {
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		n++
		f, err := ledger.DecodeOpReturn(o.Script)
		if err != nil || (o.HasVal && o.Value != 0) {
			return nil, "CHAIN_FRAME_INVALID"
		}
		found = f
	}
	if n > 1 {
		return nil, "CHAIN_FRAME_INVALID"
	}
	return found, ""
}

func (c *Ctx) depthOK(h int64) bool {
	d := c.O.OperatorMinDepth
	if d < 1 {
		d = 1
	}
	return c.V.Depth(h) >= d
}

func eqNamePin(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	ta, va := outpoint(chain.Mp(a, "registration"))
	tb, vb := outpoint(chain.Mp(b, "registration"))
	return chain.S(a, "name") == chain.S(b, "name") && ta == tb && va == vb && names.SamePolicy(a["owner_policy"], b["owner_policy"])
}

func pinOnly(p map[string]any) map[string]any {
	return map[string]any{"name": p["name"], "registration": p["registration"], "owner_policy": p["owner_policy"]}
}

func (c *Ctx) wireOK(obj any, typ string) string {
	r := wire.VerifyObject(obj, &wire.Options{ExpectedType: typ})
	if r.Code != "" {
		return r.Code
	}
	if g := chain.S(r.Payload, "genesis"); g != "" && g != c.V.Genesis() {
		return "CHAIN_MISMATCH"
	}
	if n := chain.S(r.Payload, "network"); n != "" && n != c.V.Network() {
		return "CHAIN_MISMATCH"
	}
	return ""
}

// issuerRoleAt verifies envelope signed by issuer pin's link.cred at height h.
func (c *Ctx) issuerRoleAt(pin map[string]any, env map[string]any, h int64) string {
	hh := h
	_, code := authz.VerifyIssuerRole(c.V, pin, env, "cred", &hh, authz.IssuerOpts{MaxHistorySteps: c.O.MaxHistorySteps, Profile: c.profile(), RequireWriter: false, VerifyEnvelope: true})
	return code
}

func (c *Ctx) profile() chain.Profile {
	if p, ok := chain.Profiles[c.V.Network()]; ok {
		return p
	}
	return chain.Profiles["main"]
}

func trustedPin(pins []any, issuer map[string]any) bool {
	for _, p := range pins {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if eqNamePin(pm, issuer) {
			return true
		}
	}
	return false
}

func init() {
	VerifyStatus = verifyStatus
}

func verifyStatus(v *chain.View, bundle map[string]any, o GateOpts) (*Status, string) {
	c := &Ctx{V: v, O: o, Bundle: bundle, St: &Status{}}
	code := c.run()
	return c.St, code
}

// Run exposes the context for runners needing post-condition data.
func Run(v *chain.View, bundle map[string]any, o GateOpts) (*Ctx, string) {
	c := &Ctx{V: v, O: o, Bundle: bundle, St: &Status{}}
	code := c.run()
	return c, code
}

func (c *Ctx) run() string {
	v := c.V
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	c.EvalH = v.TipHeight()
	if c.O.AtHeight != nil {
		c.EvalH = *c.O.AtHeight
		c.Hist = true
	}
	env, ok := c.Bundle["origin"].(map[string]any)
	if !ok {
		return "ORIGIN_UNVERIFIED"
	}
	c.Origin = env
	if code := c.wireOK(env, "seallink-origin/1"); code != "" {
		return code
	}
	c.P = chain.Mp(env, "payload")
	c.OID = idOf(env)
	c.St.OriginID = c.OID
	c.St.Origin = c.P
	c.St.Class = chain.S(c.P, "origin_class")
	if code := OriginConsistency(c.P); code != "" {
		return code
	}
	// trusted issuer pins (full NamePin)
	if len(c.O.TrustedPins) == 0 || !trustedPin(c.O.TrustedPins, chain.Mp(c.P, "issuer")) {
		return "ORIGIN_UNVERIFIED"
	}
	// eternal 0x09 anchor committing content_addr(origin)
	atx := chain.S(c.Bundle, "origin_anchor_txid")
	h, ok := v.Confirmed(atx)
	if !ok {
		return "ORIGIN_UNVERIFIED"
	}
	f, _ := slnkFrame(v.Tx(atx))
	if f == nil || f.Action != 0x09 || hex.EncodeToString(f.Commitment) != caOf(env) {
		return "ORIGIN_UNVERIFIED"
	}
	if !c.depthOK(h) {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	if h > c.EvalH {
		return "ORIGIN_UNVERIFIED"
	}
	c.HOrigin = h
	// issuer link.cred at h_origin
	if code := c.issuerRoleAt(chain.Mp(c.P, "issuer"), env, h); code != "" {
		switch code {
		case "NAME_NOT_FOUND", "NAME_OWNER_MISMATCH", "NAME_HISTORY_UNAVAILABLE", "NAME_EXPIRED":
			return "ORIGIN_UNVERIFIED"
		}
		return code
	}
	// persisted origin closure
	if c.O.Journal != nil {
		if cause, ok := c.O.Journal.Closed("origin", c.OID); ok && cause == "SUBJECT_ENDED" {
			return "SUBJECT_ENDED"
		}
	}
	// majority disclosure (person with majority_commitment)
	if code := c.checkMajorityOpening(); code != "" {
		return code
	}
	// status spine first (capacity trigger height feeds recovery lockout / emancipation),
	// reported after binding errors.
	statusCode := c.statusSpine()
	if c.O.HistoricalOnly {
		bt, _ := outpoint(chain.Mp(c.P, "binding_seal"))
		if h, ok := v.Confirmed(bt); !ok || h > c.EvalH {
			return "ORIGIN_BINDING_INVALID"
		}
		stt, _ := outpoint(chain.Mp(c.P, "status_seal"))
		if h, ok := v.Confirmed(stt); !ok || h > c.EvalH {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if h, ok := v.Confirmed(chain.S(c.Bundle, "name_binding_txid")); ok && h > c.EvalH {
			// not yet bound at the historical evaluation height
			if statusCode != "" {
				return statusCode
			}
			c.St.Certified = true
			c.St.Ward = c.CapH == 0 && chain.Mp(c.P, "guardian_policy") != nil
			return ""
		}
	}
	// name binding (initial + recovery + voluntary automaton)
	if code := c.bindings(); code != "" {
		return code
	}
	if code := c.governance(); code != "" {
		if code == "RECOVERY_FORBIDDEN" || code == "ORIGIN_BINDING_INVALID" {
			if id := c.O.AssertBindingID; id != "" && id != c.ActiveBindingID {
				for _, s := range c.superseded {
					if s == id {
						return "ORIGIN_BINDING_INVALID"
					}
				}
				return "RECOVERY_FORBIDDEN"
			}
		}
		return code
	}
	if id := c.O.AssertBindingID; id != "" && id != c.ActiveBindingID {
		for _, s := range c.superseded {
			if s == id {
				return "ORIGIN_BINDING_INVALID"
			}
		}
		return "RECOVERY_FORBIDDEN"
	}
	if lin, _ := names.Lineage(v, chain.S(c.ActiveBinding, "name"), chain.Mp(c.ActiveBinding, "registration")); lin != nil {
		if t, _ := chain.B(lin, "history_truncated"); t {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	// card cross-check
	if card, has := c.Bundle["card"]; has {
		cm, ok := card.(map[string]any)
		if !ok {
			return "ORIGIN_UNVERIFIED"
		}
		if chain.S(cm, "kind") != c.St.Class || chain.S(cm, "name") != chain.S(c.ActiveBinding, "name") {
			return "ORIGIN_UNVERIFIED"
		}
	}
	if statusCode != "" {
		return statusCode
	}
	gp := chain.Mp(c.P, "guardian_policy")
	if gp == nil {
		c.St.Ward = false
		c.St.Certified = true
		c.finish()
		return ""
	}
	if c.O.HistoricalOnly {
		c.St.Certified = true
		c.St.Ward = c.CapH == 0
		c.finish()
		return ""
	}
	// roster + slots
	if code := c.rosterSpine(gp); code != "" {
		return code
	}
	// capacity / majority state machine
	code := c.capacityState()
	c.St.Certified = true
	c.finish()
	return code
}

func (c *Ctx) finish() {
	c.St.EffectiveName = chain.S(c.ActiveBinding, "name")
	if c.St.EffectiveOwnerPolicy == nil {
		c.St.EffectiveOwnerPolicy, _ = c.ActiveBinding["owner_policy"].(map[string]any)
	}
}

// ---- majority ----

func (c *Ctx) majorityT() (int64, bool) {
	claims := chain.Mp(c.P, "claims")
	if chain.S(claims, "majority_commitment") == "" {
		return 0, false
	}
	t, ok := chain.I(c.Bundle, "opened_majority_unix")
	return t, ok
}

func (c *Ctx) checkMajorityOpening() string {
	claims := chain.Mp(c.P, "claims")
	mc := chain.S(claims, "majority_commitment")
	if mc == "" {
		return ""
	}
	t, ok := chain.I(c.Bundle, "opened_majority_unix")
	salt := chain.S(c.Bundle, "majority_salt_hex")
	if !ok || salt == "" {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	sb, err := hex.DecodeString(salt)
	if err != nil || len(sb) != 32 {
		return "ORIGIN_UNVERIFIED"
	}
	obj := map[string]any{"majority_unix": json.Number(strconv.FormatInt(t, 10))}
	got := hashes.Tagged("seallink-clause/1", sb, jcs.MustCanonical(obj))
	if hex.EncodeToString(got) != mc {
		return "ORIGIN_UNVERIFIED"
	}
	return ""
}

// ---- status spine ----

func (c *Ctx) statusSpine() string {
	v := c.V
	seal := chain.Mp(c.P, "status_seal")
	txid, vout := outpoint(seal)
	h, ok := v.Confirmed(txid)
	if !ok || v.Output(txid, vout) == nil {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	if h > c.EvalH {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	for step := 0; step <= 256; step++ {
		sp, spent := v.SpendOf(txid, vout)
		if !spent {
			return ""
		}
		if !sp.Known || sp.Tx == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if sp.Confirmed && c.Hist && sp.Height > c.EvalH {
			return ""
		}
		if !sp.Confirmed {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		f, _ := slnkFrame(sp.Tx)
		if f == nil || f.Action != 0x09 {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		commit := hex.EncodeToString(f.Commitment)
		var rec map[string]any
		kind := ""
		if er, ok := c.Bundle["end_record"].(map[string]any); ok && caOf(er) == commit {
			rec, kind = er, "end"
		} else if cr, ok := c.Bundle["capacity_record"].(map[string]any); ok && caOf(cr) == commit {
			rec, kind = cr, "capacity"
		}
		if rec == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		typ := "seallink-end/1"
		if kind == "capacity" {
			typ = "seallink-capacity/1"
		}
		if code := c.wireOK(rec, typ); code != "" {
			if code == "CHAIN_MISMATCH" {
				return code
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		rp := chain.Mp(rec, "payload")
		if chain.S(rp, "origin_id") != c.OID {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		auth := c.authority(kind)
		if !eqNamePin(pinOnly(chain.Mp(rp, "issuer")), auth) {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		pt, pv := outpoint(chain.Mp(rp, "status_prev_outpoint"))
		if pt != txid || pv != vout {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if code := c.issuerRoleAt(chain.Mp(rp, "issuer"), rec, sp.Height); code != "" {
			if code == "CRED_ISSUER_CLOSED" {
				return code
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if !c.depthOK(sp.Height) {
			return "CHAIN_DEPTH_INSUFFICIENT"
		}
		if kind == "end" {
			c.Ended = true
			if c.O.Journal != nil {
				c.O.Journal.AddClosure(map[string]any{"subject_kind": "origin", "subject_id": c.OID}, "SUBJECT_ENDED", c.V.Now(), map[string]any{"observed_height": json.Number(strconv.FormatInt(c.V.TipHeight(), 10))})
			}
			return "SUBJECT_ENDED"
		}
		// capacity: successor status seal
		if c.CapH != 0 {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		c.CapH = sp.Height
		c.CapRecord = rp
		nv, ok := chain.I(rp, "next_status_vout")
		if !ok {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		spk, ok := v.OutputScript(sp.Txid, nv)
		want, _, err := ledger.CompilePolicy(chain.Mp(rp, "next_status_policy"))
		if !ok || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		txid, vout = sp.Txid, nv
	}
	return "ORIGIN_STATUS_INCOMPLETE"
}

func (c *Ctx) authority(kind string) map[string]any {
	iss := pinOnly(chain.Mp(c.P, "issuer"))
	ca := chain.Mp(c.P, "capacity_authority")
	ea := chain.Mp(c.P, "end_authority")
	switch kind {
	case "capacity":
		if ca != nil {
			return ca
		}
		return iss
	case "end":
		if ea != nil {
			return ea
		}
		if ca != nil {
			return ca
		}
		return iss
	}
	return iss
}
