package names

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
)

func jsonNum(i int64) json.Number { return json.Number(itoa(i)) }

func itoa(i int64) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// Frame is one SLNK frame observed in name history.
type Frame struct {
	F      *ledger.Frame
	Err    string // outer/decode error (CHAIN_FRAME_INVALID)
	Height int64
}

// Update is one parsed name history entry.
type Update struct {
	M              map[string]any
	Op             string
	Txid           string
	Vout           int64
	Height         int64
	Confirmed      bool
	BlockTime      int64
	HasBlockTime   bool
	OwnerPolicy    map[string]any
	ScriptErr      string
	Script         *ledger.NameScript
	Value          map[string]any
	ValueErr       string
	Authored       bool // spent previous output under the previous owner policy with strict SIGHASH_ALL
	SelfUpdate     bool // owner policy unchanged
	WriterVerified bool
	Frames         []Frame
	FrameErr       string
	Mempool        bool
	Unparseable    bool
}

// Opts configures resolve_name.
type Opts struct {
	ExpectedRegistration map[string]any
	ExpectedOwnerPolicy  map[string]any
	AtHeight             *int64
	MaxHistorySteps      int64
	RequireWriter        bool
	RequireHistory       bool
	HasOriginBundle      bool // 0x13 frames may be resolved through an origin bundle
	Profile              chain.Profile
}

// Resolution is the result of resolve_name.
type Resolution struct {
	Name         string
	Lineage      map[string]any
	Registration map[string]any
	Updates      []*Update // considered confirmed updates (<= at_height, < first_error_height)
	All          []*Update
	Mempool      []*Update
	Current      *Update
	Value        map[string]any
	OwnerPolicy  map[string]any
	Origins      []string
	Has0x13      bool
	H13          int64
	Breaks       []Frame
}

func outpointEq(a map[string]any, txid string, vout int64) bool {
	v, _ := chain.I(a, "vout")
	return chain.S(a, "txid") == txid && v == vout
}

// Lineage selects the lineage of name matching registration (or the current one).
func Lineage(v *chain.View, name string, reg map[string]any) (map[string]any, string) {
	cur := chain.Mp(chain.Mp(v.M, "names"), name)
	if reg == nil {
		if cur == nil {
			// fall back to the latest registered lineage in name_registrations
			regs := chain.A(chain.Mp(v.M, "name_registrations"), name)
			if len(regs) == 0 {
				return nil, "NAME_NOT_FOUND"
			}
			l, _ := regs[len(regs)-1].(map[string]any)
			return l, ""
		}
		return cur, ""
	}
	txid := chain.S(reg, "txid")
	vout, _ := chain.I(reg, "vout")
	if cur != nil && outpointEq(chain.Mp(cur, "registration"), txid, vout) {
		return cur, ""
	}
	for _, l := range chain.A(chain.Mp(v.M, "name_registrations"), name) {
		lm, _ := l.(map[string]any)
		if outpointEq(chain.Mp(lm, "registration"), txid, vout) {
			return lm, ""
		}
	}
	if cur == nil && len(chain.A(chain.Mp(v.M, "name_registrations"), name)) == 0 {
		return nil, "NAME_NOT_FOUND"
	}
	return nil, "NAME_OWNER_MISMATCH"
}

func samePolicy(a, b any) bool {
	x, e1 := jcs.CanonicalLenient(a)
	y, e2 := jcs.CanonicalLenient(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

func parseUpdate(m map[string]any, name string, mempool bool) *Update {
	u := &Update{M: m, Mempool: mempool}
	if un, _ := chain.B(m, "unparseable"); un {
		u.Unparseable = true
		return u
	}
	u.Op = chain.S(m, "op")
	u.Txid = chain.S(m, "txid")
	u.Vout, _ = chain.I(m, "vout")
	u.Height, u.Confirmed = chain.I(m, "confirmed_height")
	u.BlockTime, u.HasBlockTime = chain.I(m, "block_time")
	u.OwnerPolicy, _ = m["owner_policy"].(map[string]any)
	sh, ok := m["output_script_hex"].(string)
	if !ok {
		u.ScriptErr = "CHAIN_SCRIPT_UNSUPPORTED"
		return u
	}
	spk, err := hex.DecodeString(sh)
	if err != nil {
		u.ScriptErr = "CHAIN_SCRIPT_UNSUPPORTED"
		return u
	}
	ns, err := ledger.ParseNameOutput(spk)
	if err != nil {
		// SPEC-GAP: SPEC-02 §3.2 caps value pushes at OP_PUSHDATA2 256..520B, while nc28.0
		// consensus allows 1023B values; vectors expect NAME_VALUE_INVALID (not
		// CHAIN_SCRIPT_UNSUPPORTED) for an otherwise well-formed >520B value push.
		if lv, ok := oversizeValue(spk, name); ok {
			u.Value, u.ValueErr = nil, "NAME_VALUE_INVALID"
			_ = lv
			return u
		}
	}
	if err != nil || ns.Op == "NAME_NEW" || string(ns.Name) != name {
		u.ScriptErr = "CHAIN_SCRIPT_UNSUPPORTED"
		return u
	}
	u.Script = ns
	// owner policy must compile to the trailing scriptPubKey
	if k := chain.S(u.OwnerPolicy, "kind"); k == "unsupported_script" || k == "unknown_unspent_spk" || k == "" {
		u.ScriptErr = "CHAIN_SCRIPT_UNSUPPORTED"
	} else if spk2, _, err := ledger.CompilePolicy(u.OwnerPolicy); err != nil || !bytes.Equal(spk2, ns.Trailing) {
		u.ScriptErr = "CHAIN_SCRIPT_UNSUPPORTED"
	}
	u.Value, u.ValueErr = ParseValue(ns.Value)
	// SLNK frames
	var ops []chain.OpRet
	if ors := chain.A(m, "opreturns"); ors != nil {
		ops = chain.TxOpReturns(map[string]any{"opreturns": ors})
	} else if s := chain.S(m, "opreturn_hex"); s != "" {
		b, _ := hex.DecodeString(s)
		ops = []chain.OpRet{{Script: b, HasVal: true}}
	}
	slnk := 0
	for _, o := range ops {
		if ledger.IsSLSC(o.Script) {
			continue
		}
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		slnk++
		f, err := ledger.DecodeOpReturn(o.Script)
		fr := Frame{F: f, Height: u.Height}
		if err != nil {
			fr.Err = err.Error()
		} else if o.HasVal && o.Value != 0 {
			fr.Err = "CHAIN_FRAME_INVALID"
		} else if f.Action == 0x0b && f.HC > uint64(u.Height) {
			fr.Err = "CHAIN_FRAME_INVALID"
		}
		u.Frames = append(u.Frames, fr)
	}
	if slnk > 1 {
		u.FrameErr = "CHAIN_FRAME_INVALID"
	}
	for _, f := range u.Frames {
		if f.Err != "" && u.FrameErr == "" {
			u.FrameErr = "CHAIN_FRAME_INVALID"
		}
	}
	return u
}

// authored determines whether update u spent prev under prevPolicy with strict SIGHASH_ALL.
func authored(u *Update, prev *Update) bool {
	pi := chain.Mp(u.M, "prev_input")
	if pi == nil || prev == nil {
		return false
	}
	if !outpointEq(pi, prev.Txid, prev.Vout) {
		return false
	}
	sb := chain.A(pi, "sighash_bytes")
	if len(sb) == 0 {
		return false
	}
	for _, x := range sb {
		n, _ := x.(json.Number)
		if string(n) != "1" {
			return false
		}
	}
	return samePolicy(pi["witness_policy"], prev.OwnerPolicy)
}

// Resolve implements resolve_name.
func Resolve(v *chain.View, name string, o Opts) (*Resolution, string) {
	if v == nil {
		return nil, "CHAIN_UNHEALTHY"
	}
	if o.ExpectedOwnerPolicy != nil {
		if _, _, err := ledger.CompilePolicy(o.ExpectedOwnerPolicy); err != nil {
			return nil, "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	lin, code := Lineage(v, name, o.ExpectedRegistration)
	if code != "" {
		return nil, code
	}
	r := &Resolution{Name: name, Lineage: lin, Registration: chain.Mp(lin, "registration")}
	if t, _ := chain.B(lin, "history_truncated"); t {
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	ups := chain.A(lin, "updates")
	if len(ups) == 0 {
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	if o.MaxHistorySteps > 0 && int64(len(ups)) > o.MaxHistorySteps {
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	regTx := chain.S(r.Registration, "txid")
	regV, _ := chain.I(r.Registration, "vout")
	var prev *Update
	for i, x := range ups {
		m, _ := x.(map[string]any)
		u := parseUpdate(m, name, false)
		if i == 0 {
			if u.Op != "NAME_FIRSTUPDATE" || u.Txid != regTx || u.Vout != regV {
				return r, "NAME_HISTORY_UNAVAILABLE"
			}
			sf, _ := chain.B(m, "firstupdate_self_funded")
			u.Authored = sf
			u.SelfUpdate = true
			u.WriterVerified = sf
		} else {
			pi := chain.Mp(m, "prev_input")
			if pi == nil || !outpointEq(pi, prev.Txid, prev.Vout) {
				return r, "NAME_HISTORY_UNAVAILABLE"
			}
			u.Authored = authored(u, prev)
			u.SelfUpdate = samePolicy(u.OwnerPolicy, prev.OwnerPolicy)
			u.WriterVerified = u.Authored && u.SelfUpdate
		}
		r.All = append(r.All, u)
		prev = u
	}
	feh, hasFeh := chain.I(lin, "first_error_height")
	if o.AtHeight != nil && hasFeh && *o.AtHeight >= feh {
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	for _, u := range r.All {
		if !u.Confirmed {
			continue
		}
		if hasFeh && u.Height >= feh {
			break
		}
		if o.AtHeight != nil && u.Height > *o.AtHeight {
			break
		}
		r.Updates = append(r.Updates, u)
	}
	if len(r.Updates) == 0 {
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	if hasFeh && o.AtHeight == nil {
		// live evaluation over a lineage with a corrupted interval
		return r, "NAME_HISTORY_UNAVAILABLE"
	}
	last := len(r.Updates) - 1
	for i, u := range r.Updates {
		if u.ScriptErr != "" {
			if i == last {
				return r, u.ScriptErr
			}
			return r, "NAME_HISTORY_UNAVAILABLE"
		}
		if u.ValueErr != "" {
			if i == last {
				return r, u.ValueErr
			}
			return r, u.ValueErr
		}
	}
	// SLNK criticality (owner-authored updates only; forward-only)
	for _, u := range r.Updates {
		if !u.Authored {
			continue
		}
		if u.FrameErr != "" {
			return r, "CHAIN_FRAME_INVALID"
		}
		for _, f := range u.Frames {
			switch {
			case f.F.Action == 0x13:
				r.Has0x13 = true
				r.H13 = u.Height
				if !o.HasOriginBundle {
					return r, "ORIGIN_STATUS_INCOMPLETE"
				}
			case f.F.Action >= 0x15 && f.F.Action <= 0x1f:
				return r, "ORIGIN_STATUS_INCOMPLETE"
			case f.F.Action == 0x0b:
				r.Breaks = append(r.Breaks, f)
			}
		}
	}
	// origin detection
	seenO := map[string]bool{}
	for _, u := range r.Updates {
		if lo := linkOrigin(u.Value); lo != "" && !seenO[lo] {
			seenO[lo] = true
			r.Origins = append(r.Origins, lo)
		}
	}
	if len(r.Origins) > 1 {
		return r, "ORIGIN_UNVERIFIED"
	}
	cur := r.Updates[last]
	r.Current = cur
	r.Value = cur.Value
	r.OwnerPolicy = cur.OwnerPolicy
	if o.RequireWriter && !cur.WriterVerified {
		return r, "NAME_WRITER_UNVERIFIED"
	}
	if o.ExpectedOwnerPolicy != nil && !samePolicy(o.ExpectedOwnerPolicy, cur.OwnerPolicy) {
		return r, "NAME_OWNER_MISMATCH"
	}
	if c := Disjoint(cur.Value, cur.OwnerPolicy, nil, nil); c != "" {
		return r, c
	}
	// liveness
	evalH := v.TipHeight()
	if o.AtHeight != nil {
		evalH = *o.AtHeight
	}
	D := o.Profile.NameExpiry
	if D == 0 {
		D = 36000
	}
	if !(evalH < cur.Height+D) {
		return r, "NAME_EXPIRED"
	}
	if exp, _ := chain.B(lin, "expired"); exp && o.AtHeight == nil {
		return r, "NAME_EXPIRED"
	}
	for _, x := range chain.A(lin, "mempool_updates") {
		m, _ := x.(map[string]any)
		r.Mempool = append(r.Mempool, parseUpdate(m, name, true))
	}
	return r, ""
}

func linkOrigin(v map[string]any) string {
	l, _ := v["link"].(map[string]any)
	s, _ := l["origin"].(string)
	return s
}

// oversizeValue recognizes NAME_UPDATE / NAME_FIRSTUPDATE scripts whose value push is an
// OP_PUSHDATA2 of 521..1023 bytes (otherwise canonical).
func oversizeValue(spk []byte, name string) ([]byte, bool) {
	i := 0
	read := func() ([]byte, bool) {
		if i >= len(spk) {
			return nil, false
		}
		op := spk[i]
		i++
		var n int
		switch {
		case op == 0x00:
			return []byte{}, true
		case op >= 0x01 && op <= 0x4b:
			n = int(op)
		case op == 0x4c:
			if i >= len(spk) {
				return nil, false
			}
			n = int(spk[i])
			i++
		case op == 0x4d:
			if i+1 >= len(spk) {
				return nil, false
			}
			n = int(spk[i]) | int(spk[i+1])<<8
			i += 2
		default:
			return nil, false
		}
		if i+n > len(spk) {
			return nil, false
		}
		b := spk[i : i+n]
		i += n
		return b, true
	}
	if len(spk) == 0 {
		return nil, false
	}
	op := spk[0]
	i = 1
	nm, ok := read()
	if !ok || string(nm) != name {
		return nil, false
	}
	if op == 0x52 {
		if _, ok := read(); !ok {
			return nil, false
		}
	} else if op != 0x53 {
		return nil, false
	}
	val, ok := read()
	if !ok || len(val) <= MaxValueBytes || len(val) > 1023 {
		return nil, false
	}
	return val, true
}

// History parses every listed update of a lineage that chains correctly from the registration
// (ignoring history_truncated / first_error_height), returning the parsed updates, the
// first_error_height bound (if any) and whether the lineage is truncated.
func History(v *chain.View, name string, reg map[string]any) (all []*Update, feh int64, hasFeh bool, truncated bool, ok bool) {
	lin, code := Lineage(v, name, reg)
	if code != "" || lin == nil {
		return nil, 0, false, false, false
	}
	truncated, _ = chain.B(lin, "history_truncated")
	feh, hasFeh = chain.I(lin, "first_error_height")
	r := chain.Mp(lin, "registration")
	regTx := chain.S(r, "txid")
	regV, _ := chain.I(r, "vout")
	var prev *Update
	for i, x := range chain.A(lin, "updates") {
		m, _ := x.(map[string]any)
		u := parseUpdate(m, name, false)
		if i == 0 {
			if u.Op != "NAME_FIRSTUPDATE" || u.Txid != regTx || u.Vout != regV {
				return all, feh, hasFeh, truncated, true
			}
			sf, _ := chain.B(m, "firstupdate_self_funded")
			u.Authored, u.SelfUpdate, u.WriterVerified = sf, true, sf
		} else {
			pi := chain.Mp(m, "prev_input")
			if pi == nil || !outpointEq(pi, prev.Txid, prev.Vout) {
				return all, feh, hasFeh, true, true
			}
			u.Authored = authored(u, prev)
			u.SelfUpdate = samePolicy(u.OwnerPolicy, prev.OwnerPolicy)
			u.WriterVerified = u.Authored && u.SelfUpdate
		}
		all = append(all, u)
		prev = u
	}
	return all, feh, hasFeh, truncated, true
}
