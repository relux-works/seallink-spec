package merkle

import (
	"encoding/binary"
	"fmt"
	"sort"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
)

// SetHeadType is the unified set head object type (SPEC-03 §3.1).
const SetHeadType = "seallink-set-head/1"

// Set kinds (SetHead.set_kind).
const (
	SetKindAuth    = "auth"
	SetKindDevices = "devices"
	SetKindCerts   = "certs"
	SetKindMembers = "members"
)

type setKindInfo struct {
	depth     int
	entryType string
}

var setKinds = map[string]setKindInfo{
	SetKindAuth:    {16, "seallink-auth-entry/1"},
	SetKindDevices: {16, "seallink-device-entry/1"},
	SetKindCerts:   {20, "seallink-cert-entry/1"},
	SetKindMembers: {34, "seallink-member-entry/1"},
}

// MaxSetDepth bounds the generic construction (64-bit slot/prefix encoding).
const MaxSetDepth = 63

// SetDepth returns the fixed depth D pinned for a set kind
// (auth/devices 16, certs 20, members 34).
func SetDepth(kind string) (int, error) {
	k, ok := setKinds[kind]
	if !ok {
		return 0, malformed("unknown set_kind %q", kind)
	}
	return k.depth, nil
}

// SetEntryType returns the entry object type committed by a set kind.
func SetEntryType(kind string) (string, error) {
	k, ok := setKinds[kind]
	if !ok {
		return "", malformed("unknown set_kind %q", kind)
	}
	return k.entryType, nil
}

// SetKindOfEntryType maps an entry type back to its set kind.
func SetKindOfEntryType(entryType string) (string, error) {
	for kind, k := range setKinds {
		if k.entryType == entryType {
			return kind, nil
		}
	}
	return "", malformed("unknown set entry type %q", entryType)
}

func checkDepth(depth int) error {
	if depth < 1 || depth > MaxSetDepth {
		return malformed("set depth %d out of range [1,%d]", depth, MaxSetDepth)
	}
	return nil
}

func checkSeed(seed []byte) error {
	if len(seed) != 32 {
		return malformed("mask_seed must be 32 bytes, got %d", len(seed))
	}
	return nil
}

// EntryLeafDigest returns leaf_digest = H_tag(entry.type, canonical_JCS(entry))
// for one of the four registered set entry types.
func EntryLeafDigest(entry map[string]any) ([]byte, error) {
	t, err := stringField(entry, "type")
	if err != nil {
		return nil, err
	}
	if _, err := SetKindOfEntryType(t); err != nil {
		return nil, err
	}
	b, err := jcs.Canonical(entry)
	if err != nil {
		return nil, err
	}
	return hashes.Tagged(t, b), nil
}

// SlotPRF returns
//
//	slot(entry, ctr) = big_endian_uint64(H_tag("seallink-set-slot/1",
//	    mask_seed_32B || leaf_digest_32B || uint32_be(ctr))[0:8]) & ((1 << D) - 1)
func SlotPRF(depth int, maskSeed, leafDigest []byte, ctr uint32) (uint64, error) {
	if err := checkDepth(depth); err != nil {
		return 0, err
	}
	if err := checkSeed(maskSeed); err != nil {
		return 0, err
	}
	if len(leafDigest) != 32 {
		return 0, malformed("leaf_digest must be 32 bytes")
	}
	h := hashes.Tagged(TagSetSlot, maskSeed, leafDigest, hashes.Uint32BE(ctr))
	return binary.BigEndian.Uint64(h[:8]) & ((uint64(1) << uint(depth)) - 1), nil
}

// SetMask returns the positional mask
//
//	M(level, prefix) = H_tag("seallink-set-mask/1", mask_seed_32B || uint8(level) || uint64_be(prefix))
//
// for 0 <= level <= D (level 0 = leaf slot) and 0 <= prefix < 2^(D-level).
func SetMask(maskSeed []byte, level int, prefix uint64) ([]byte, error) {
	if err := checkSeed(maskSeed); err != nil {
		return nil, err
	}
	if level < 0 || level > 255 {
		return nil, malformed("mask level %d out of range", level)
	}
	return hashes.Tagged(TagSetMask, maskSeed, []byte{byte(level)}, uint64BE(prefix)), nil
}

// EmptySetRoot returns M(D, 0), the root of an empty set.
func EmptySetRoot(depth int, maskSeed []byte) ([]byte, error) {
	if err := checkDepth(depth); err != nil {
		return nil, err
	}
	return SetMask(maskSeed, depth, 0)
}

// SlotFromSteps derives the slot index authenticated by an audit path: bit l
// of the index is 1 iff steps[l].side == "L" (the current node is a right child).
func SlotFromSteps(steps []Step) (uint64, error) {
	if len(steps) > 64 {
		return 0, malformed("too many steps")
	}
	var slot uint64
	for l, s := range steps {
		switch s.Side {
		case "L":
			slot |= uint64(1) << uint(l)
		case "R":
		default:
			return 0, malformed("steps[%d].side %q not in {L,R}", l, s.Side)
		}
	}
	return slot, nil
}

// SparseSet is a publisher-side sparse masked salted Merkle set of depth D.
type SparseSet struct {
	depth  int
	seed   []byte
	slots  map[uint64][]byte // slot -> leaf digest
	byLeaf map[string]uint64 // leaf digest -> slot
	sorted []uint64          // cached sorted occupied slots (nil = dirty)
}

// NewSparseSet creates an empty set. maskSeed MUST be a fresh 32-byte CSPRNG
// value per publication (never derived from the entries, never disclosed).
func NewSparseSet(depth int, maskSeed []byte) (*SparseSet, error) {
	if err := checkDepth(depth); err != nil {
		return nil, err
	}
	if err := checkSeed(maskSeed); err != nil {
		return nil, err
	}
	return &SparseSet{
		depth:  depth,
		seed:   append([]byte(nil), maskSeed...),
		slots:  map[uint64][]byte{},
		byLeaf: map[string]uint64{},
	}, nil
}

// Depth returns D.
func (s *SparseSet) Depth() int { return s.depth }

// Len returns the number of real entries.
func (s *SparseSet) Len() int { return len(s.slots) }

// Add places a leaf digest at the first collision-free PRF slot
// slot(entry, ctr), ctr = 0, 1, ... and returns that slot.
func (s *SparseSet) Add(leafDigest []byte) (uint64, error) {
	if len(leafDigest) != 32 {
		return 0, malformed("leaf_digest must be 32 bytes")
	}
	if _, dup := s.byLeaf[string(leafDigest)]; dup {
		return 0, malformed("duplicate set entry")
	}
	capacity := uint64(1) << uint(s.depth)
	if uint64(len(s.slots)) >= capacity {
		return 0, malformed("set full (2^%d entries)", s.depth)
	}
	for ctr := uint32(0); ; ctr++ {
		slot, err := SlotPRF(s.depth, s.seed, leafDigest, ctr)
		if err != nil {
			return 0, err
		}
		if _, used := s.slots[slot]; !used {
			s.put(slot, leafDigest)
			return slot, nil
		}
		if ctr == ^uint32(0) {
			return 0, malformed("slot counter exhausted")
		}
	}
}

// AddAt places a leaf digest at an explicit slot (the "equivalent CSPRNG
// sampling without replacement" alternative of SPEC-03 §3.1).
func (s *SparseSet) AddAt(slot uint64, leafDigest []byte) error {
	if len(leafDigest) != 32 {
		return malformed("leaf_digest must be 32 bytes")
	}
	if slot >= uint64(1)<<uint(s.depth) {
		return malformed("slot %d out of range for depth %d", slot, s.depth)
	}
	if _, used := s.slots[slot]; used {
		return malformed("slot %d already occupied", slot)
	}
	if _, dup := s.byLeaf[string(leafDigest)]; dup {
		return malformed("duplicate set entry")
	}
	s.put(slot, leafDigest)
	return nil
}

// AddEntry computes EntryLeafDigest(entry) and places it via Add.
func (s *SparseSet) AddEntry(entry map[string]any) (uint64, error) {
	d, err := EntryLeafDigest(entry)
	if err != nil {
		return 0, err
	}
	return s.Add(d)
}

func (s *SparseSet) put(slot uint64, d []byte) {
	c := append([]byte(nil), d...)
	s.slots[slot] = c
	s.byLeaf[string(c)] = slot
	s.sorted = nil
}

// SlotOf returns the slot of a leaf digest.
func (s *SparseSet) SlotOf(leafDigest []byte) (uint64, bool) {
	v, ok := s.byLeaf[string(leafDigest)]
	return v, ok
}

func (s *SparseSet) occupied() []uint64 {
	if s.sorted == nil {
		s.sorted = make([]uint64, 0, len(s.slots))
		for k := range s.slots {
			s.sorted = append(s.sorted, k)
		}
		sort.Slice(s.sorted, func(i, j int) bool { return s.sorted[i] < s.sorted[j] })
	}
	return s.sorted
}

func (s *SparseSet) mask(level int, prefix uint64) []byte {
	return hashes.Tagged(TagSetMask, s.seed, []byte{byte(level)}, uint64BE(prefix))
}

// subtree hashes the subtree at (level, prefix); sl are the sorted occupied
// slots lying inside it.
func (s *SparseSet) subtree(level int, prefix uint64, sl []uint64) []byte {
	if len(sl) == 0 {
		return s.mask(level, prefix)
	}
	if level == 0 {
		return MerkleLeaf(s.slots[sl[0]])
	}
	bit := uint(level - 1)
	split := sort.Search(len(sl), func(i int) bool { return (sl[i]>>bit)&1 == 1 })
	return MerkleNode(
		s.subtree(level-1, prefix<<1, sl[:split]),
		s.subtree(level-1, prefix<<1|1, sl[split:]),
	)
}

// within returns the sorted occupied slots inside subtree (level, prefix).
func (s *SparseSet) within(level int, prefix uint64) []uint64 {
	occ := s.occupied()
	lo := prefix << uint(level)
	hi := (prefix + 1) << uint(level)
	i := sort.Search(len(occ), func(i int) bool { return occ[i] >= lo })
	j := sort.Search(len(occ), func(i int) bool { return occ[i] >= hi })
	return occ[i:j]
}

// Root returns the set root (M(D, 0) when empty). Runs in O(N * D).
func (s *SparseSet) Root() []byte {
	return s.subtree(s.depth, 0, s.occupied())
}

// SubtreeHash returns the hash of the subtree at (level, prefix).
func (s *SparseSet) SubtreeHash(level int, prefix uint64) ([]byte, error) {
	if level < 0 || level > s.depth || prefix >= uint64(1)<<uint(s.depth-level) {
		return nil, malformed("subtree (%d,%d) out of range", level, prefix)
	}
	return s.subtree(level, prefix, s.within(level, prefix)), nil
}

// Proof returns the exact-length-D SetEntryMerkleProof for leafDigest, plus its slot.
func (s *SparseSet) Proof(leafDigest []byte) (*MerkleProof, uint64, error) {
	slot, ok := s.byLeaf[string(leafDigest)]
	if !ok {
		return nil, 0, malformed("entry not in set")
	}
	steps := make([]Step, s.depth)
	for l := 0; l < s.depth; l++ {
		self := slot >> uint(l)
		sib := self ^ 1
		h := s.subtree(l, sib, s.within(l, sib))
		side := "R"
		if self&1 == 1 {
			side = "L"
		}
		steps[l] = Step{Side: side, Hash: h}
	}
	return &MerkleProof{Root: s.Root(), LeafDigest: append([]byte(nil), leafDigest...), Steps: steps}, slot, nil
}

// SetRoot builds a depth-D set from entries (placed in the given order via
// the PRF with counter-skipping) and returns its root.
func SetRoot(depth int, maskSeed []byte, entries ...map[string]any) ([]byte, error) {
	s, err := NewSparseSet(depth, maskSeed)
	if err != nil {
		return nil, err
	}
	for i, e := range entries {
		if _, err := s.AddEntry(e); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return s.Root(), nil
}

// VerifySetProof verifies a SetEntryMerkleProof of exact length depth: it
// recomputes the root from proof.LeafDigest and requires equality with
// proof.Root. It returns the recomputed root and the authenticated slot index.
func VerifySetProof(depth int, proof *MerkleProof) (root []byte, slot uint64, err error) {
	if err := checkDepth(depth); err != nil {
		return nil, 0, err
	}
	if proof == nil {
		return nil, 0, malformed("nil proof")
	}
	if len(proof.Steps) != depth {
		return nil, 0, fmt.Errorf("%w: got %d, want %d", ErrStepCount, len(proof.Steps), depth)
	}
	root, err = FoldSteps(proof.LeafDigest, proof.Steps)
	if err != nil {
		return nil, 0, err
	}
	slot, _ = SlotFromSteps(proof.Steps)
	if !bytesEqual(root, proof.Root) {
		return root, slot, ErrRootMismatch
	}
	return root, slot, nil
}

// VerifySetProofJSON is VerifySetProof over the wire-form proof object.
func VerifySetProofJSON(depth int, proof map[string]any) ([]byte, uint64, error) {
	p, err := ParseMerkleProof(proof)
	if err != nil {
		return nil, 0, err
	}
	return VerifySetProof(depth, p)
}

// ---- entry proofs (AuthEntryProof / DeviceEntryProof / CertEntryProof / MemberEntryProof)

// SetHead is the typed form of manifest.schema.json#/$defs/SetHead.
type SetHead struct {
	Type       string
	Network    string
	Owner      string
	SetKind    string
	Seq        uint64
	MerkleRoot []byte
}

// ParseSetHead decodes a seallink-set-head/1 object (closed member set).
func ParseSetHead(m map[string]any) (*SetHead, error) {
	for k := range m {
		switch k {
		case "type", "network", "owner", "set_kind", "seq", "merkle_root":
		default:
			return nil, malformed("unknown set head member %q", k)
		}
	}
	h := &SetHead{}
	var err error
	if h.Type, err = stringField(m, "type"); err != nil {
		return nil, err
	}
	if h.Network, err = stringField(m, "network"); err != nil {
		return nil, err
	}
	if h.Owner, err = stringField(m, "owner"); err != nil {
		return nil, err
	}
	if h.SetKind, err = stringField(m, "set_kind"); err != nil {
		return nil, err
	}
	sv, ok := m["seq"]
	if !ok {
		return nil, malformed("missing \"seq\"")
	}
	if h.Seq, err = asUint64(sv); err != nil {
		return nil, err
	}
	if h.MerkleRoot, err = hex32Field(m, "merkle_root"); err != nil {
		return nil, err
	}
	return h, nil
}

// SetEntryProof is the typed form of {head, entry, proof}.
type SetEntryProof struct {
	HeadJSON map[string]any
	Head     *SetHead
	Entry    map[string]any
	Proof    *MerkleProof
}

// ParseSetEntryProof decodes an AuthEntryProof / DeviceEntryProof /
// CertEntryProof / MemberEntryProof object.
func ParseSetEntryProof(m map[string]any) (*SetEntryProof, error) {
	for k := range m {
		switch k {
		case "head", "entry", "proof":
		default:
			return nil, malformed("unknown entry proof member %q", k)
		}
	}
	hm, ok := m["head"].(map[string]any)
	if !ok {
		return nil, malformed("head is not an object")
	}
	em, ok := m["entry"].(map[string]any)
	if !ok {
		return nil, malformed("entry is not an object")
	}
	pm, ok := m["proof"].(map[string]any)
	if !ok {
		return nil, malformed("proof is not an object")
	}
	head, err := ParseSetHead(hm)
	if err != nil {
		return nil, err
	}
	p, err := ParseMerkleProof(pm)
	if err != nil {
		return nil, err
	}
	return &SetEntryProof{HeadJSON: hm, Head: head, Entry: em, Proof: p}, nil
}

// SetEntryResult reports a successful set-entry proof verification.
type SetEntryResult struct {
	Kind            string
	Depth           int
	LeafDigest      []byte
	Root            []byte // recomputed root == head.merkle_root == proof.root
	Slot            uint64
	HeadContentAddr []byte // content_addr(head), to compare with manifest.sets[kind].sha256
}

// Verify checks the Merkle part of verify_set_entry (SPEC-03 §3.1):
// head.type == "seallink-set-head/1", head.set_kind == expectedKind,
// entry.type matches the kind, entry.(network, owner) == head.(network, owner),
// leaf_digest == H_tag(entry.type, JCS(entry)), exact step count D, and the
// recomputed root equals both proof.root and head.merkle_root.
//
// Chain anchoring (resolve_name -> resolve_manifest -> CheckSetHeadPin) and
// seal/statement verification are the caller's responsibility.
func (ep *SetEntryProof) Verify(expectedKind string) (*SetEntryResult, error) {
	depth, err := SetDepth(expectedKind)
	if err != nil {
		return nil, err
	}
	if ep.Head.Type != SetHeadType {
		return nil, fmt.Errorf("%w: head.type %q", ErrHeadMismatch, ep.Head.Type)
	}
	if ep.Head.SetKind != expectedKind {
		return nil, fmt.Errorf("%w: head.set_kind %q != %q", ErrHeadMismatch, ep.Head.SetKind, expectedKind)
	}
	wantType, _ := SetEntryType(expectedKind)
	et, err := stringField(ep.Entry, "type")
	if err != nil {
		return nil, err
	}
	if et != wantType {
		return nil, fmt.Errorf("%w: entry.type %q != %q", ErrHeadMismatch, et, wantType)
	}
	if n, _ := ep.Entry["network"].(string); n != ep.Head.Network {
		return nil, fmt.Errorf("%w: entry.network != head.network", ErrHeadMismatch)
	}
	if o, _ := ep.Entry["owner"].(string); o != ep.Head.Owner {
		return nil, fmt.Errorf("%w: entry.owner != head.owner", ErrHeadMismatch)
	}
	leaf, err := EntryLeafDigest(ep.Entry)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(leaf, ep.Proof.LeafDigest) {
		return nil, ErrLeafMismatch
	}
	root, slot, err := VerifySetProof(depth, ep.Proof)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(root, ep.Head.MerkleRoot) {
		return nil, fmt.Errorf("%w: head.merkle_root", ErrRootMismatch)
	}
	ca, err := ContentAddrUnsigned(ep.HeadJSON)
	if err != nil {
		return nil, err
	}
	return &SetEntryResult{Kind: expectedKind, Depth: depth, LeafDigest: leaf, Root: root, Slot: slot, HeadContentAddr: ca}, nil
}

// VerifySetEntryProof parses and verifies a wire-form entry proof object.
func VerifySetEntryProof(expectedKind string, entryProof map[string]any) (*SetEntryResult, error) {
	ep, err := ParseSetEntryProof(entryProof)
	if err != nil {
		return nil, err
	}
	return ep.Verify(expectedKind)
}

// CheckSetHeadPin enforces the manifest binding of a verified head:
// head.network == manifest.network, head.owner == manifest.owner,
// content_addr(head) == manifest.sets[kind].sha256, head.seq == manifest.sets[kind].seq.
// The manifest itself MUST already be authenticated against the on-chain m pin.
func CheckSetHeadPin(head map[string]any, kind string, manifest map[string]any) error {
	h, err := ParseSetHead(head)
	if err != nil {
		return err
	}
	mn, _ := manifest["network"].(string)
	mo, _ := manifest["owner"].(string)
	if h.Network != mn || h.Owner != mo {
		return fmt.Errorf("%w: head (network, owner) != manifest", ErrHeadMismatch)
	}
	sets, ok := manifest["sets"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: manifest has no sets", ErrHeadMismatch)
	}
	pin, ok := sets[kind].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: manifest.sets.%s missing", ErrHeadMismatch, kind)
	}
	want, err := hex32Field(pin, "sha256")
	if err != nil {
		return err
	}
	seqv, ok := pin["seq"]
	if !ok {
		return malformed("set pin missing seq")
	}
	seq, err := asUint64(seqv)
	if err != nil {
		return err
	}
	ca, err := ContentAddrUnsigned(head)
	if err != nil {
		return err
	}
	if !bytesEqual(ca, want) {
		return fmt.Errorf("%w: content_addr(head) != manifest.sets.%s.sha256", ErrHeadMismatch, kind)
	}
	if h.Seq != seq {
		return fmt.Errorf("%w: head.seq != manifest.sets.%s.seq", ErrHeadMismatch, kind)
	}
	return nil
}
