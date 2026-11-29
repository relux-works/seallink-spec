package ledger

import "encoding/hex"

// Name operation names (vector "op" field).
const (
	NameNew         = "NAME_NEW"
	NameFirstUpdate = "NAME_FIRSTUPDATE"
	NameUpdate      = "NAME_UPDATE"
)

// MaxNameValueBytes is the SealLink protocol limit on name values (SPEC-02
// §2.1, below nc28.0 MAX_VALUE_LENGTH = 1023).
const MaxNameValueBytes = 520

// NameScript is a parsed Namecoin name output (SPEC-02 §3.2).
type NameScript struct {
	Op       string // NAME_NEW | NAME_FIRSTUPDATE | NAME_UPDATE
	Hash20   []byte // NAME_NEW only: HASH160(rand || name)
	Name     []byte // FIRSTUPDATE / UPDATE
	Rand     []byte // FIRSTUPDATE only
	Value    []byte // FIRSTUPDATE / UPDATE (may be empty, pushed as OP_0)
	Trailing []byte // trailing native SegWit v0 scriptPubKey (P2WPKH 22B / P2WSH 34B)
}

// ToMap returns the vectors' `parsed` object shape: {op, hash20 | name, rand,
// value, trailing_script_pubkey}; name/value are strings, hash20/rand/
// trailing_script_pubkey lowercase hex.
func (n *NameScript) ToMap() map[string]any {
	m := map[string]any{
		"op":                     n.Op,
		"trailing_script_pubkey": hex.EncodeToString(n.Trailing),
	}
	switch n.Op {
	case NameNew:
		m["hash20"] = hex.EncodeToString(n.Hash20)
	case NameFirstUpdate:
		m["name"] = string(n.Name)
		m["rand"] = hex.EncodeToString(n.Rand)
		m["value"] = string(n.Value)
	case NameUpdate:
		m["name"] = string(n.Name)
		m["value"] = string(n.Value)
	}
	return m
}

// Build re-serializes the name script in canonical form.
func (n *NameScript) Build() []byte {
	var out []byte
	switch n.Op {
	case NameNew:
		out = append(out, OP_NAME_NEW)
		out = append(out, PushData(n.Hash20)...)
		out = append(out, OP_2DROP)
	case NameFirstUpdate:
		out = append(out, OP_NAME_FIRSTUPDATE)
		out = append(out, PushData(n.Name)...)
		out = append(out, PushData(n.Rand)...)
		out = append(out, PushData(n.Value)...)
		out = append(out, OP_2DROP, OP_2DROP)
	case NameUpdate:
		out = append(out, OP_NAME_UPDATE)
		out = append(out, PushData(n.Name)...)
		out = append(out, PushData(n.Value)...)
		out = append(out, OP_2DROP, OP_DROP)
	}
	return append(out, n.Trailing...)
}

// IsNameScriptCandidate reports whether spk starts with an OP_NAME_* opcode
// and is NOT a standard witness program (SPEC-02 §3.2 exclusion), i.e.
// whether a parse failure must be treated as a malformed name output.
func IsNameScriptCandidate(spk []byte) bool {
	if len(spk) == 0 || IsStandardWitnessProgram(spk) {
		return false
	}
	return spk[0] == OP_NAME_NEW || spk[0] == OP_NAME_FIRSTUPDATE || spk[0] == OP_NAME_UPDATE
}

// ParseNameOutput parses a Namecoin name output scriptPubKey under the exact
// SPEC-02 §3.2 grammars with nc28.0 minimal-push strictness and a mandatory
// trailing native SegWit v0 scriptPubKey (P2WPKH 22B or P2WSH 34B).
//
// Scripts that are not name outputs at all (not starting with 0x51..0x53, or
// standard witness programs such as P2A 51024e73 / Taproot 5120<32B>) return
// an error matching errors.Is(err, ErrNotNameOutput) whose Error() string is
// still CHAIN_SCRIPT_UNSUPPORTED. Every malformed name script returns
// ErrScriptUnsupported.
func ParseNameOutput(script []byte) (*NameScript, error) {
	if !IsNameScriptCandidate(script) {
		if IsStandardWitnessProgram(script) {
			return nil, &notNameOutput{reason: "standard witness program"}
		}
		return nil, &notNameOutput{reason: "no OP_NAME_* prefix"}
	}
	ns := &NameScript{}
	pc := 1
	// nargs is the number of data pushes; cleanup opcodes follow.
	var nargs int
	var cleanup []byte
	switch script[0] {
	case OP_NAME_NEW:
		ns.Op, nargs, cleanup = NameNew, 1, []byte{OP_2DROP}
	case OP_NAME_FIRSTUPDATE:
		ns.Op, nargs, cleanup = NameFirstUpdate, 3, []byte{OP_2DROP, OP_2DROP}
	case OP_NAME_UPDATE:
		ns.Op, nargs, cleanup = NameUpdate, 2, []byte{OP_2DROP, OP_DROP}
	}
	args := make([][]byte, 0, nargs)
	for i := 0; i < nargs; i++ {
		data, _, next, minimal, err := readPush(script, pc)
		if err != nil || !minimal || len(data) > MaxScriptElementSize {
			return nil, ErrScriptUnsupported
		}
		args = append(args, append([]byte{}, data...))
		pc = next
	}
	for _, op := range cleanup {
		if pc >= len(script) || script[pc] != op {
			return nil, ErrScriptUnsupported
		}
		pc++
	}
	tail := script[pc:]
	if !IsP2WPKH(tail) && !IsP2WSH(tail) {
		return nil, ErrScriptUnsupported
	}
	ns.Trailing = append([]byte{}, tail...)
	switch ns.Op {
	case NameNew:
		if len(args[0]) != 20 {
			return nil, ErrScriptUnsupported
		}
		ns.Hash20 = args[0]
	case NameFirstUpdate:
		ns.Name, ns.Rand, ns.Value = args[0], args[1], args[2]
	case NameUpdate:
		ns.Name, ns.Value = args[0], args[1]
	}
	return ns, nil
}

// NameNewCommitment returns HASH160(rand || name), the OP_NAME_NEW hash20.
func NameNewCommitment(rand, name []byte) []byte {
	b := append(append([]byte{}, rand...), name...)
	return Hash160(b)
}

// StripNamePrefix returns the trailing scriptPubKey of a name output, or spk
// unchanged when spk is not a name script candidate. It fails with
// CHAIN_SCRIPT_UNSUPPORTED on malformed name scripts.
func StripNamePrefix(spk []byte) ([]byte, error) {
	if !IsNameScriptCandidate(spk) {
		return spk, nil
	}
	ns, err := ParseNameOutput(spk)
	if err != nil {
		return nil, err
	}
	return ns.Trailing, nil
}
