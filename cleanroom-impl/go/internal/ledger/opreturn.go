package ledger

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

// SLNK framing constants (SPEC-02 §5.2, registry/opreturn-actions.json).
var (
	SLNKMagic = []byte("SLNK") // 534c4e4b
	SLSCMagic = []byte("SLSC") // 534c5343 (reserved sibling prefix, ignored)
)

const (
	// MaxOpReturnRelayBytes is MAX_OP_RETURN_RELAY (83 bytes).
	MaxOpReturnRelayBytes = 83
	// minSLNKScriptBytes: 6a 05 SLNK action len payload(>=1).
	minSLNKScriptBytes = 9

	ActionGrantIssuance           = 0x01
	ActionBatchAnchor             = 0x02
	ActionGrantViolation          = 0x03
	ActionNotaryAct               = 0x04
	ActionNotaryWithdrawal        = 0x05
	ActionReserved06              = 0x06
	ActionContractAnchor          = 0x07
	ActionContractTermination     = 0x08
	ActionCredentialOrOrigin      = 0x09
	ActionCredentialWithdrawal    = 0x0a
	ActionKeyCompromiseBreak      = 0x0b
	ActionNameBinding             = 0x0c
	ActionGuardianAppointment     = 0x0d
	ActionGuardianActivation      = 0x0e
	ActionGuardianRosterTrans     = 0x0f
	ActionRecoveryCancel          = 0x10
	ActionSingleUseConsumption    = 0x11
	ActionGuardianInitialActivate = 0x12
	ActionVoluntaryRebind         = 0x13
	ActionLogCheckpoint           = 0x14

	LocNone            = 0x00
	LocContentSHA256   = 0x01
	LocBTv2            = 0x02
	LocIPFSCIDv1DagPB  = 0x03
	LocBTv2Private     = 0x04
	LocNostrEventID    = 0x05
	maxLocType         = 0x05
	frameVersion1      = 0x01
	stdPayloadNoPtr    = 34 // version || commitment || loc_type
	stdPayloadWithPtr  = 66 // ... || pointer
	breakPayloadLength = 42 // version || typed_digest || h_c_le64 || loc_type
)

// Criticality scopes reported in Frame.CriticalScope.
const (
	ScopeKnown        = ""
	ScopeForwardOnly  = "forward_only"       // 0x15..0x1f
	ScopeAdvisoryOnly = "advisory_ignorable" // 0x20..0x2f
)

// actionInfo mirrors registry/opreturn-actions.json allowed_locators.
var allowedLocators = map[byte][]byte{
	0x01: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x02: {0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
	0x03: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x04: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x05: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x07: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x08: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x09: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x0a: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x0b: {0x00},
	0x0c: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x0d: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x0e: {0x00},
	0x0f: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x10: {0x00},
	0x11: {0x00},
	0x12: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x13: {0x00, 0x01, 0x03, 0x04, 0x05},
	0x14: {0x00, 0x01, 0x03, 0x04, 0x05},
}

// ActionAllowsLocator reports whether loc is in the action's normative
// allowed_locators (false for unknown/reserved actions).
func ActionAllowsLocator(action, loc byte) bool {
	for _, l := range allowedLocators[action] {
		if l == loc {
			return true
		}
	}
	return false
}

// IsKnownAction reports whether action is a v1.0 decided action (0x01..0x05,
// 0x07..0x14).
func IsKnownAction(action byte) bool { _, ok := allowedLocators[action]; return ok }

// IsForwardOnlyAction reports 0x15 <= action <= 0x1f.
func IsForwardOnlyAction(action byte) bool { return action >= 0x15 && action <= 0x1f }

// IsAdvisoryAction reports 0x20 <= action <= 0x2f.
func IsAdvisoryAction(action byte) bool { return action >= 0x20 && action <= 0x2f }

// Frame is a decoded SLNK OP_RETURN frame.
type Frame struct {
	Action        byte
	Version       byte
	Commitment    []byte // 32B commitment (typed_digest for 0x0b)
	LocType       byte
	Pointer       []byte // nil for loc_type 0x00
	TypedDigest   []byte // 0x0b only (same bytes as Commitment)
	HC            uint64 // 0x0b only: compromise height h_c
	CriticalScope string // "" (known v1.0), "forward_only", "advisory_ignorable"
	Raw           []byte // full script
	Payload       []byte // raw pushed payload
}

// IsSLNK reports whether script is an SLNK-prefixed OP_RETURN output
// (6a 05 534c4e4b ...). Such outputs are subject to the outer envelope check.
func IsSLNK(script []byte) bool {
	return len(script) >= 6 && script[0] == OP_RETURN && script[1] == 0x05 && bytes.Equal(script[2:6], SLNKMagic)
}

// IsSLSC reports whether script is a reserved-sibling SLSC OP_RETURN output
// (6a 05 534c5343 ...), which every SLNK parser MUST ignore.
func IsSLSC(script []byte) bool {
	return len(script) >= 6 && script[0] == OP_RETURN && script[1] == 0x05 && bytes.Equal(script[2:6], SLSCMagic)
}

// IsOpReturn reports whether script starts with OP_RETURN.
func IsOpReturn(script []byte) bool { return len(script) > 0 && script[0] == OP_RETURN }

// DecodeOpReturn implements the decode_opreturn runner semantics (SPEC-02
// §5.2 precedence rules 1-5):
//
//   - not an SLNK output (including SLSC and any other OP_RETURN / script):
//     returns (nil, nil) — the output MUST be ignored by SLNK parsers;
//   - rule 1 outer envelope (always first): 9 <= len <= 83, 6a 05 SLNK
//     <action> <direct push 0x01..0x4b> payload reaching end-of-script;
//   - rule 2 known v1.0 actions: strict body decode (version 0x01, 42B/74B,
//     50B for 0x0b, allowed loc_type);
//   - rule 3 0x15..0x1f: payload internals NOT parsed; CriticalScope =
//     "forward_only" (callers refuse ORIGIN_STATUS_INCOMPLETE on live or
//     at_height >= confirmed_height evaluation);
//   - rule 4 0x20..0x2f: standard 42B/74B v1 framing verified, then
//     CriticalScope = "advisory_ignorable" (callers ignore it);
//   - rule 5 reserved 0x06 or any other action: CHAIN_FRAME_INVALID.
//
// The h_c <= confirmed_height check for 0x0b needs chain context: see
// Frame.ValidateAt.
func DecodeOpReturn(script []byte) (*Frame, error) {
	if !IsSLNK(script) {
		return nil, nil
	}
	// Rule 1: outer envelope.
	if len(script) < minSLNKScriptBytes || len(script) > MaxOpReturnRelayBytes {
		return nil, ErrFrameInvalid
	}
	action := script[6]
	push := script[7]
	if push < 0x01 || push > 0x4b {
		return nil, ErrFrameInvalid
	}
	if len(script) != 8+int(push) {
		return nil, ErrFrameInvalid
	}
	payload := script[8:]
	f := &Frame{Action: action, Raw: append([]byte{}, script...), Payload: append([]byte{}, payload...)}
	switch {
	case IsKnownAction(action):
		if err := f.decodeKnown(payload); err != nil {
			return nil, err
		}
		return f, nil
	case IsForwardOnlyAction(action):
		f.CriticalScope = ScopeForwardOnly
		return f, nil
	case IsAdvisoryAction(action):
		if err := f.decodeStandard(payload, nil); err != nil {
			return nil, err
		}
		f.CriticalScope = ScopeAdvisoryOnly
		return f, nil
	default:
		return nil, ErrFrameInvalid
	}
}

// decodeStandard decodes version || commitment || loc_type || [pointer].
// allowed == nil accepts any registered loc_type 0x00..0x05.
func (f *Frame) decodeStandard(p []byte, allowed []byte) error {
	if len(p) != stdPayloadNoPtr && len(p) != stdPayloadWithPtr {
		return ErrFrameInvalid
	}
	if p[0] != frameVersion1 {
		return ErrFrameInvalid
	}
	f.Version = p[0]
	f.Commitment = append([]byte{}, p[1:33]...)
	f.LocType = p[33]
	if f.LocType > maxLocType {
		return ErrFrameInvalid
	}
	if f.LocType == LocNone {
		if len(p) != stdPayloadNoPtr {
			return ErrFrameInvalid
		}
	} else {
		if len(p) != stdPayloadWithPtr {
			return ErrFrameInvalid
		}
		f.Pointer = append([]byte{}, p[34:66]...)
	}
	if allowed != nil {
		ok := false
		for _, l := range allowed {
			if l == f.LocType {
				ok = true
			}
		}
		if !ok {
			return ErrFrameInvalid
		}
	}
	return nil
}

func (f *Frame) decodeKnown(p []byte) error {
	if f.Action == ActionKeyCompromiseBreak {
		if len(p) != breakPayloadLength || p[0] != frameVersion1 || p[41] != LocNone {
			return ErrFrameInvalid
		}
		f.Version = p[0]
		f.TypedDigest = append([]byte{}, p[1:33]...)
		f.Commitment = f.TypedDigest
		f.HC = binary.LittleEndian.Uint64(p[33:41])
		f.LocType = LocNone
		return nil
	}
	return f.decodeStandard(p, allowedLocators[f.Action])
}

// ValidateAt applies the confirmed-height dependent rule-2 check: for 0x0b,
// h_c <= confirmed_height (CHAIN_FRAME_INVALID otherwise).
func (f *Frame) ValidateAt(confirmedHeight uint64) error {
	if f.Action == ActionKeyCompromiseBreak && f.HC > confirmedHeight {
		return ErrFrameInvalid
	}
	return nil
}

// EvaluateCriticality applies rule 3 for a confirmed frame: a forward-only
// frame confirmed at confirmedHeight refuses ORIGIN_STATUS_INCOMPLETE on live
// evaluation (atHeight == nil) or when *atHeight >= confirmedHeight; it is
// inert for strictly earlier historical evaluations. Other frames return nil.
func (f *Frame) EvaluateCriticality(confirmedHeight uint64, atHeight *uint64) error {
	if f.CriticalScope != ScopeForwardOnly {
		return nil
	}
	if atHeight == nil || *atHeight >= confirmedHeight {
		return ErrOriginIncomplete
	}
	return nil
}

func hexByte(b byte) string { return fmt.Sprintf("0x%02x", b) }

// ToMap returns the vectors' `decoded` shape:
//   - known actions: {action, commitment, loc_type, version[, pointer][, h_c]}
//   - 0x15..0x1f: {action, critical_scope: "forward_only"}
//   - 0x20..0x2f: {action, advisory: true, commitment, loc_type, version[, pointer]}
func (f *Frame) ToMap() map[string]any {
	m := map[string]any{"action": hexByte(f.Action)}
	if f.CriticalScope == ScopeForwardOnly {
		m["critical_scope"] = ScopeForwardOnly
		return m
	}
	m["commitment"] = hex.EncodeToString(f.Commitment)
	m["loc_type"] = hexByte(f.LocType)
	m["version"] = json.Number(strconv.Itoa(int(f.Version)))
	if f.Pointer != nil {
		m["pointer"] = hex.EncodeToString(f.Pointer)
	}
	if f.Action == ActionKeyCompromiseBreak {
		m["h_c"] = json.Number(strconv.FormatUint(f.HC, 10))
	}
	if f.CriticalScope == ScopeAdvisoryOnly {
		m["advisory"] = true
	}
	return m
}

// BuildStandardFrame builds a standard SLNK script (42B for loc 0x00, 74B
// with a 32-byte pointer).
func BuildStandardFrame(action byte, commitment []byte, loc byte, pointer []byte) []byte {
	payload := []byte{frameVersion1}
	payload = append(payload, commitment...)
	payload = append(payload, loc)
	payload = append(payload, pointer...)
	out := []byte{OP_RETURN, 0x05}
	out = append(out, SLNKMagic...)
	out = append(out, action, byte(len(payload)))
	return append(out, payload...)
}

// BuildBreakFrame builds a 50-byte 0x0b KEY_COMPROMISE_BREAK script.
func BuildBreakFrame(typedDigest []byte, hc uint64) []byte {
	payload := []byte{frameVersion1}
	payload = append(payload, typedDigest...)
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], hc)
	payload = append(payload, le[:]...)
	payload = append(payload, LocNone)
	out := []byte{OP_RETURN, 0x05}
	out = append(out, SLNKMagic...)
	out = append(out, ActionKeyCompromiseBreak, byte(len(payload)))
	return append(out, payload...)
}

// TxOutput is the minimal output view used by ExtractSLNK.
type TxOutput struct {
	Value        int64
	ScriptPubKey []byte
}

// ExtractSLNK applies the per-transaction outer envelope rules (SPEC-02
// §5.2): at most ONE SLNK output (SLSC outputs are ignored and never counted),
// strictly value == 0, then DecodeOpReturn. It returns (nil, -1, nil) when the
// transaction carries no SLNK output.
func ExtractSLNK(outputs []TxOutput) (*Frame, int, error) {
	idx := -1
	for i, o := range outputs {
		if !IsSLNK(o.ScriptPubKey) {
			continue
		}
		if idx >= 0 {
			return nil, -1, ErrFrameInvalid
		}
		idx = i
	}
	if idx < 0 {
		return nil, -1, nil
	}
	if outputs[idx].Value != 0 {
		return nil, -1, ErrFrameInvalid
	}
	f, err := DecodeOpReturn(outputs[idx].ScriptPubKey)
	if err != nil {
		return nil, -1, err
	}
	return f, idx, nil
}
