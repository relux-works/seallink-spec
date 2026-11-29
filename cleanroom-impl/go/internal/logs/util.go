// Package logs implements the SealLink 0x14 transparency/denial logs (SPEC-05 §6),
// log-tracked credentials / notary acts / releases (SPEC-05 §4, §5, §7), the 3-mode
// log fraud proof (SPEC-05 §6 item 4) and the PROFILE-artifact-v1 Gatekeeper (§2).
package logs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// Refusal codes used in this package.
const (
	cFrame       = "CHAIN_FRAME_INVALID"
	cAnchor      = "CRED_ANCHOR_MISSING"
	cDepth       = "CHAIN_DEPTH_INSUFFICIENT"
	cMismatch    = "CHAIN_MISMATCH"
	cUnhealthy   = "CHAIN_UNHEALTHY"
	cCompromised = "LOG_COMPROMISED"
	cRevoked     = "LOG_ENTRY_REVOKED"
	cWindow      = "CRED_WINDOW_CLOSED"
	cIssuerClose = "CRED_ISSUER_CLOSED"
	cForCause    = "CRED_REVOKED_FOR_CAUSE"
	cSealSpent   = "SEAL_SPENT"
	cWireMember  = "WIRE_MEMBER"
	cWireType    = "WIRE_TYPE"
	cOrigin      = "ORIGIN_UNVERIFIED"
	cTicket      = "TICKET_PROOF_INVALID"
	cPolicy      = "ARTIFACT_POLICY_DENIED"
)

// Ctx is the per-call verifier context shared by every log verification
// (one verification call == one cumulative 0x14 cold-walk budget).
type Ctx struct {
	V                *chain.View
	J                *journal.Journal
	OperatorMinDepth int64
	RequiredDepth    int64 // raw required_depth (0 = absent)
	MaxSteps         int64 // max_total_0x14_steps
	Steps            int64
	MaxHistorySteps  int64
	RequireWriter    bool
	Profile          chain.Profile
	Modules          map[string]bool
	PinNet           string
	PinGenesis       string
}

// EffDepth = max(required_depth, operator_min_depth, 1).
func (x *Ctx) EffDepth() int64 {
	d := x.RequiredDepth
	if x.OperatorMinDepth > d {
		d = x.OperatorMinDepth
	}
	if d < 1 {
		d = 1
	}
	return d
}

// ---- JSON helpers ----

func mp(v any) map[string]any { m, _ := v.(map[string]any); return m }
func arr(v any) []any         { a, _ := v.([]any); return a }
func str(v any) string        { s, _ := v.(string); return s }

func num(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func numOr(v any, def int64) int64 {
	if i, ok := num(v); ok {
		return i
	}
	return def
}

func jnum(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

func hx(b []byte) string { return hex.EncodeToString(b) }

func canon(v any) []byte { b, _ := jcs.CanonicalLenient(v); return b }

func sameJSON(a, b any) bool { return bytes.Equal(canon(a), canon(b)) }

// outpoint is a decoded {txid, vout}.
type outpoint struct {
	Txid string
	Vout int64
	OK   bool
}

func opOf(v any) outpoint {
	m := mp(v)
	if m == nil {
		return outpoint{}
	}
	t := str(m["txid"])
	vo, ok := num(m["vout"])
	if t == "" || !ok {
		return outpoint{}
	}
	return outpoint{Txid: t, Vout: vo, OK: true}
}

func (o outpoint) eq(p outpoint) bool { return o.OK && p.OK && o.Txid == p.Txid && o.Vout == p.Vout }

func (o outpoint) json() map[string]any {
	return map[string]any{"txid": o.Txid, "vout": jnum(o.Vout)}
}

// objectID = SHA256(JCS(payload)) for signed envelopes.
func objectID(env map[string]any) string { return hx(wire.ObjectID(env)) }

// contentAddr = SHA256(JCS(signed envelope)).
func contentAddr(env map[string]any) string { return hx(wire.ContentAddr(env)) }

// stateID = SHA256(JCS(payload minus prev_log_outpoint)).
func stateID(payload map[string]any) string {
	cp := map[string]any{}
	for k, v := range payload {
		if k != "prev_log_outpoint" {
			cp[k] = v
		}
	}
	return hx(hashes.SHA256(canon(cp)))
}

// ---- chain helpers ----

// confirmedTx reports active-chain confirmation of txid: confirmed_height present, <= tip,
// and (when the snapshot carries blocks[block_hash]) consistent with confirmed_height.
// SPEC-GAP L-01: vectors omit blocks[block_hash] for most confirmed 0x14 transactions.
func (x *Ctx) confirmedTx(txid string) (int64, bool) {
	tx := x.V.Tx(txid)
	if tx == nil {
		return 0, false
	}
	h, ok := chain.I(tx, "confirmed_height")
	if !ok || h > x.V.TipHeight() || h < 0 {
		return 0, false
	}
	if bh := chain.S(tx, "block_hash"); bh != "" {
		if bhh, ok := chain.I(chain.Mp(x.V.M, "blocks"), bh); ok && bhh != h {
			return 0, false
		}
	}
	return h, true
}

func inMempool(tx map[string]any) bool {
	if b, _ := chain.B(tx, "in_mempool"); b {
		return true
	}
	if b, _ := chain.B(tx, "mempool"); b {
		return true
	}
	return false
}

// txOut is one output of a ChainView tx.
type txOut struct {
	Script []byte
	Value  int64
	HasVal bool
}

// txLayout reconstructs the vout -> scriptPubKey map of a tx from `outputs`, `opreturns[]`
// and `opreturn_hex` (implicitly vout 0). conflict reports an OP_RETURN whose position
// collides with a different non-OP_RETURN output.
func txLayout(tx map[string]any) (map[int64]txOut, bool) {
	out := map[int64]txOut{}
	conflict := false
	for k, o := range chain.Mp(tx, "outputs") {
		vo, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			continue
		}
		om := mp(o)
		b, _ := hex.DecodeString(chain.S(om, "script_pubkey_hex"))
		val, hv := chain.I(om, "value_sat")
		out[vo] = txOut{Script: b, Value: val, HasVal: hv}
	}
	if ors := chain.A(tx, "opreturns"); ors != nil {
		next := int64(0)
		for _, o := range ors {
			om := mp(o)
			b, _ := hex.DecodeString(chain.S(om, "script_pubkey_hex"))
			val, hv := chain.I(om, "value_sat")
			vo, ok := chain.I(om, "vout")
			if !ok {
				for {
					if _, used := out[next]; !used {
						break
					}
					next++
				}
				vo = next
			}
			if ex, used := out[vo]; used && !bytes.Equal(ex.Script, b) {
				conflict = true
				continue
			}
			out[vo] = txOut{Script: b, Value: val, HasVal: hv}
		}
		return out, conflict
	}
	if s := chain.S(tx, "opreturn_hex"); s != "" {
		b, _ := hex.DecodeString(s)
		if ex, used := out[0]; used {
			if !bytes.Equal(ex.Script, b) {
				conflict = true
			}
		} else {
			out[0] = txOut{Script: b, HasVal: true}
		}
	}
	return out, conflict
}

// frameIn returns the decoded SLNK frame of a given action committing `commit` (hex) in tx,
// with its vout (-1 when the position is unknown/conflicting).
func frameIn(tx map[string]any, action byte, commit string) (*ledger.Frame, int64, bool) {
	lay, _ := txLayout(tx)
	for vo, o := range lay {
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		f, err := ledger.DecodeOpReturn(o.Script)
		if err != nil || f == nil || f.Action != action {
			continue
		}
		if commit == "" || hx(f.Commitment) == commit {
			return f, vo, true
		}
	}
	// opreturn_hex hidden behind a conflicting outputs["0"]
	if s := chain.S(tx, "opreturn_hex"); s != "" {
		b, _ := hex.DecodeString(s)
		if f, err := ledger.DecodeOpReturn(b); err == nil && f != nil && f.Action == action && (commit == "" || hx(f.Commitment) == commit) {
			return f, -1, true
		}
	}
	for _, o := range chain.A(tx, "opreturns") {
		b, _ := hex.DecodeString(chain.S(mp(o), "script_pubkey_hex"))
		if f, err := ledger.DecodeOpReturn(b); err == nil && f != nil && f.Action == action && (commit == "" || hx(f.Commitment) == commit) {
			return f, -1, true
		}
	}
	return nil, -1, false
}

// is0x14Tx reports whether tx carries a valid 0x14 frame at vout 0.
func is0x14Tx(tx map[string]any) bool {
	lay, conflict := txLayout(tx)
	if conflict {
		return false
	}
	o, ok := lay[0]
	if !ok || !ledger.IsSLNK(o.Script) {
		return false
	}
	f, err := ledger.DecodeOpReturn(o.Script)
	return err == nil && f != nil && f.Action == ledger.ActionLogCheckpoint
}

// spendsOutpoint reports whether tx has an input spending op.
func spendsOutpoint(tx map[string]any, op outpoint) bool {
	for _, in := range chain.A(tx, "inputs") {
		im := mp(in)
		pv, _ := chain.I(im, "prev_vout")
		if chain.S(im, "prev_txid") == op.Txid && pv == op.Vout {
			return true
		}
	}
	return false
}

// AnchorFrame verifies a presenter-supplied confirmed anchor tx carrying an SLNK `action`
// frame committing `commit` and returns its confirmed height.
func (x *Ctx) AnchorFrame(txid string, action byte, commit string) (int64, string) {
	if txid == "" {
		return 0, cAnchor
	}
	h, ok := x.confirmedTx(txid)
	if !ok {
		return 0, cAnchor
	}
	if _, _, ok := frameIn(x.V.Tx(txid), action, commit); !ok {
		return 0, cAnchor
	}
	return h, ""
}

// ---- issuer role ----

// issuerPinOf builds the NamePin of a RoleIssuerPin.
func issuerName(p map[string]any) string { return str(mp(p["issuer"])["name"]) }

// sameIssuer compares (name, registration) of two issuer pins / log-head identities.
func sameIssuer(nameA string, regA any, nameB string, regB any) bool {
	return nameA == nameB && opOf(regA).eq(opOf(regB))
}

// policyHash helper.
func policyHash(p map[string]any) string { return names.PolicyHash(p) }

// logClosed reports a durable LOG_COMPROMISED closure on log_id.
func (x *Ctx) logClosed(logID string) bool {
	if x.J == nil || logID == "" {
		return false
	}
	_, ok := x.J.Closed("log", logID)
	return ok
}

// TraceFrames, when non-nil, receives the source location of every CHAIN_FRAME_INVALID
// produced by this package (diagnostics only).
var TraceFrames func(loc string)

// frame returns CHAIN_FRAME_INVALID, recording the caller location when tracing.
func frame() string {
	if TraceFrames != nil {
		_, file, line, _ := runtime.Caller(1)
		TraceFrames(filepath.Base(file) + ":" + strconv.Itoa(line))
	}
	return cFrame
}

// traced returns code, recording the caller location when tracing.
func traced(code string) string {
	if TraceFrames != nil {
		_, file, line, _ := runtime.Caller(1)
		TraceFrames(code + "@" + filepath.Base(file) + ":" + strconv.Itoa(line))
	}
	return code
}
