package merkle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"sync"

	"seallink-cleanroom/internal/hashes"
)

// Canonical Fixed-Depth-256 Logical Binary SMT (SPEC-05 §6 item 3):
//
//	k        = SHA256(UTF8(denial_key))
//	D[0]     = H_tag("seallink-smt-empty/1", b"")
//	D[h]     = H_tag("seallink-smt-node/1", D[h-1] || D[h-1])
//	L(k, v)  = H_tag("seallink-smt-leaf/1", k || v_32B)
//	node     = H_tag("seallink-smt-node/1", left || right)
//
// Bit order is MSB-first: depth d = 0 is the root branch and selects with bit 0
// (MSB of k[0]); d = 255 selects the leaf. Bit value 0 descends left, 1 right.
// A node at depth d has height h = 256 - d.

// SmtDepth is the fixed tree depth.
const SmtDepth = 256

// SMT proof states.
const (
	SmtIncluded = "included"
	SmtAbsent   = "absent"
)

var denialKeyRe = regexp.MustCompile(`^(act|rel|cred|target):[0-9a-f]{64}\|\*$`)

// ValidDenialKey reports whether s matches log.schema.json#/$defs/DenialKeyStr.
func ValidDenialKey(s string) bool { return len(s) <= 80 && denialKeyRe.MatchString(s) }

var (
	smtDefOnce sync.Once
	smtDef     [SmtDepth + 1][]byte
)

func smtDefaults() *[SmtDepth + 1][]byte {
	smtDefOnce.Do(func() {
		smtDef[0] = hashes.Tagged(TagSmtEmpty)
		for h := 1; h <= SmtDepth; h++ {
			smtDef[h] = hashes.Tagged(TagSmtNode, smtDef[h-1], smtDef[h-1])
		}
	})
	return &smtDef
}

// SmtDefault returns D[h] for 0 <= h <= 256.
func SmtDefault(h int) []byte {
	if h < 0 || h > SmtDepth {
		panic("merkle: SMT height out of range")
	}
	return append([]byte(nil), smtDefaults()[h]...)
}

// SmtEmptyRoot returns D[256] (SMT_EMPTY_ROOT).
func SmtEmptyRoot() []byte { return SmtDefault(SmtDepth) }

// SmtKey returns k = SHA256(UTF8(denial_key)).
func SmtKey(denialKey string) []byte { return hashes.SHA256([]byte(denialKey)) }

// SmtLeaf returns L(k, v) = H_tag("seallink-smt-leaf/1", k || v_32B).
func SmtLeaf(k, v []byte) []byte { return hashes.Tagged(TagSmtLeaf, k, v) }

// SmtNode returns H_tag("seallink-smt-node/1", l || r).
func SmtNode(l, r []byte) []byte { return hashes.Tagged(TagSmtNode, l, r) }

func keyBit(k []byte, d int) byte { return (k[d>>3] >> (7 - uint(d&7))) & 1 }

type smtLeaf struct {
	k []byte
	v []byte
}

// SMT is an in-memory canonical fixed-depth-256 SMT.
type SMT struct {
	byKey  map[string]smtLeaf // key hash -> leaf
	names  map[string]string  // key hash -> denial key string (when known)
	sorted []smtLeaf          // nil = dirty
}

// NewSMT returns an empty tree (root D[256]).
func NewSMT() *SMT { return &SMT{byKey: map[string]smtLeaf{}, names: map[string]string{}} }

// Set stores value v (32 bytes) under denial key string keyStr. The key string
// must match DenialKeyStr.
func (t *SMT) Set(keyStr string, v []byte) error {
	if !ValidDenialKey(keyStr) {
		return malformed("invalid denial key %q", keyStr)
	}
	k := SmtKey(keyStr)
	if err := t.SetHashed(k, v); err != nil {
		return err
	}
	t.names[string(k)] = keyStr
	return nil
}

// SetHashed stores v under an already-hashed 32-byte key k.
func (t *SMT) SetHashed(k, v []byte) error {
	if len(k) != 32 || len(v) != 32 {
		return malformed("SMT key and value must be 32 bytes")
	}
	t.byKey[string(k)] = smtLeaf{k: append([]byte(nil), k...), v: append([]byte(nil), v...)}
	t.sorted = nil
	return nil
}

// Get returns the value stored for keyStr.
func (t *SMT) Get(keyStr string) ([]byte, bool) {
	l, ok := t.byKey[string(SmtKey(keyStr))]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), l.v...), true
}

// Len returns the number of non-empty leaves.
func (t *SMT) Len() int { return len(t.byKey) }

func (t *SMT) leaves() []smtLeaf {
	if t.sorted == nil {
		t.sorted = make([]smtLeaf, 0, len(t.byKey))
		for _, l := range t.byKey {
			t.sorted = append(t.sorted, l)
		}
		sort.Slice(t.sorted, func(i, j int) bool { return bytes.Compare(t.sorted[i].k, t.sorted[j].k) < 0 })
	}
	return t.sorted
}

// subtree hashes the node at depth d whose (sorted) leaves are ls.
func smtSubtree(d int, ls []smtLeaf) []byte {
	if len(ls) == 0 {
		return smtDefaults()[SmtDepth-d]
	}
	if d == SmtDepth {
		return SmtLeaf(ls[0].k, ls[0].v)
	}
	split := sort.Search(len(ls), func(i int) bool { return keyBit(ls[i].k, d) == 1 })
	return SmtNode(smtSubtree(d+1, ls[:split]), smtSubtree(d+1, ls[split:]))
}

// Root returns the tree root.
func (t *SMT) Root() []byte { return append([]byte(nil), smtSubtree(0, t.leaves())...) }

// SmtRoot returns the root of a tree holding kv (denial key string -> 32-byte value).
func SmtRoot(kv map[string][]byte) ([]byte, error) {
	t := NewSMT()
	for k, v := range kv {
		if err := t.Set(k, v); err != nil {
			return nil, err
		}
	}
	return t.Root(), nil
}

// SmtProof is the typed form of log.schema.json#/$defs/SmtProof.
type SmtProof struct {
	Root     []byte
	KeyStr   string
	State    string // "included" | "absent"
	Value    []byte // present iff State == "included"
	Bitmap   [32]byte
	Siblings [][]byte // bottom-up: d = 255 .. 0 (only 1-bits)
}

// Prove returns the canonical SmtProof for keyStr against the current root.
func (t *SMT) Prove(keyStr string) (*SmtProof, error) {
	if !ValidDenialKey(keyStr) {
		return nil, malformed("invalid denial key %q", keyStr)
	}
	k := SmtKey(keyStr)
	ls := t.leaves()
	p := &SmtProof{Root: t.Root(), KeyStr: keyStr, State: SmtAbsent}
	if l, ok := t.byKey[string(k)]; ok {
		p.State = SmtIncluded
		p.Value = append([]byte(nil), l.v...)
	}
	// Walk top-down collecting siblings, then reverse to bottom-up.
	var topDown [][]byte
	cur := ls
	for d := 0; d < SmtDepth; d++ {
		split := sort.Search(len(cur), func(i int) bool { return keyBit(cur[i].k, d) == 1 })
		var self, sib []smtLeaf
		if keyBit(k, d) == 0 {
			self, sib = cur[:split], cur[split:]
		} else {
			self, sib = cur[split:], cur[:split]
		}
		if len(sib) > 0 {
			p.Bitmap[d>>3] |= 0x80 >> uint(d&7)
			topDown = append(topDown, smtSubtree(d+1, sib))
		}
		cur = self
	}
	for i := len(topDown) - 1; i >= 0; i-- {
		p.Siblings = append(p.Siblings, topDown[i])
	}
	return p, nil
}

// ParseSmtProof decodes a wire-form SmtProof (closed member set,
// value present iff state == "included").
func ParseSmtProof(m map[string]any) (*SmtProof, error) {
	for k := range m {
		switch k {
		case "root", "key_str", "state", "value", "bitmap_hex", "siblings":
		default:
			return nil, malformed("unknown SmtProof member %q", k)
		}
	}
	p := &SmtProof{}
	var err error
	if p.Root, err = hex32Field(m, "root"); err != nil {
		return nil, err
	}
	if p.KeyStr, err = stringField(m, "key_str"); err != nil {
		return nil, err
	}
	if !ValidDenialKey(p.KeyStr) {
		return nil, malformed("invalid key_str %q", p.KeyStr)
	}
	if p.State, err = stringField(m, "state"); err != nil {
		return nil, err
	}
	_, hasValue := m["value"]
	switch p.State {
	case SmtIncluded:
		if p.Value, err = hex32Field(m, "value"); err != nil {
			return nil, err
		}
	case SmtAbsent:
		if hasValue {
			return nil, malformed("value forbidden when state == absent")
		}
	default:
		return nil, malformed("state %q not in {included, absent}", p.State)
	}
	bm, err := hex32Field(m, "bitmap_hex")
	if err != nil {
		return nil, err
	}
	copy(p.Bitmap[:], bm)
	raw, ok := m["siblings"].([]any)
	if !ok {
		return nil, malformed("siblings is not an array")
	}
	if len(raw) > SmtDepth {
		return nil, malformed("too many siblings")
	}
	for i, sv := range raw {
		s, ok := sv.(string)
		if !ok {
			return nil, malformed("siblings[%d] is not a string", i)
		}
		b, err := DecodeHex32(s)
		if err != nil {
			return nil, err
		}
		p.Siblings = append(p.Siblings, b)
	}
	return p, nil
}

// JSON returns the wire form of the proof.
func (p *SmtProof) JSON() map[string]any {
	sibs := make([]any, len(p.Siblings))
	for i, s := range p.Siblings {
		sibs[i] = hex.EncodeToString(s)
	}
	m := map[string]any{
		"root":       hex.EncodeToString(p.Root),
		"key_str":    p.KeyStr,
		"state":      p.State,
		"bitmap_hex": hex.EncodeToString(p.Bitmap[:]),
		"siblings":   sibs,
	}
	if p.State == SmtIncluded {
		m["value"] = hex.EncodeToString(p.Value)
	}
	return m
}

// ComputeRoot recomputes the root implied by the proof, enforcing
// len(siblings) == popcount(bitmap) and the canonical rule sib != D[h-1] for
// every 1-bit (ErrNonCanonical).
func (p *SmtProof) ComputeRoot() ([]byte, error) {
	if !ValidDenialKey(p.KeyStr) {
		return nil, malformed("invalid key_str %q", p.KeyStr)
	}
	if popcount(p.Bitmap[:]) != len(p.Siblings) {
		return nil, malformed("len(siblings) %d != popcount(bitmap) %d", len(p.Siblings), popcount(p.Bitmap[:]))
	}
	def := smtDefaults()
	k := SmtKey(p.KeyStr)
	var cur []byte
	switch p.State {
	case SmtIncluded:
		if len(p.Value) != 32 {
			return nil, malformed("value must be 32 bytes")
		}
		cur = SmtLeaf(k, p.Value)
	case SmtAbsent:
		if p.Value != nil {
			return nil, malformed("value forbidden when absent")
		}
		cur = def[0]
	default:
		return nil, malformed("state %q not in {included, absent}", p.State)
	}
	idx := 0
	for d := SmtDepth - 1; d >= 0; d-- {
		h := SmtDepth - d // height of the parent node being formed
		sib := def[h-1]
		if keyBit(p.Bitmap[:], d) == 1 {
			s := p.Siblings[idx]
			idx++
			if len(s) != 32 {
				return nil, malformed("sibling must be 32 bytes")
			}
			if bytesEqual(s, def[h-1]) {
				return nil, fmt.Errorf("%w: sibling at d=%d equals D[%d]", ErrNonCanonical, d, h-1)
			}
			sib = s
		}
		if keyBit(k, d) == 0 {
			cur = SmtNode(cur, sib)
		} else {
			cur = SmtNode(sib, cur)
		}
	}
	return cur, nil
}

// VerifySmtProof recomputes the root of p and requires it to equal p.Root,
// returning the recomputed root. The caller compares p.Root with the
// checkpoint's denials_root.
func VerifySmtProof(p *SmtProof) ([]byte, error) {
	root, err := p.ComputeRoot()
	if err != nil {
		return nil, err
	}
	if !bytesEqual(root, p.Root) {
		return root, ErrRootMismatch
	}
	return root, nil
}

// VerifySmtProofJSON parses and verifies a wire-form SmtProof.
func VerifySmtProofJSON(m map[string]any) (*SmtProof, []byte, error) {
	p, err := ParseSmtProof(m)
	if err != nil {
		return nil, nil, err
	}
	root, err := VerifySmtProof(p)
	return p, root, err
}
