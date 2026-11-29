package merkle

import (
	"bytes"
	"fmt"
	"sort"

	"seallink-cleanroom/internal/hashes"
)

// MaxBatchItems is the SPEC-02 §5.3 upper bound on 0x02 batch items and the
// SPEC-05 §6 batch_count maximum.
const MaxBatchItems = 65536

// MaxBatchProofSteps is the MerkleProof.steps maxItems bound (common.schema.json).
const MaxBatchProofSteps = 16

// MerkleLeaf returns L = H_tag("seallink-merkle-leaf/1", digest32)
// (SPEC-02 §5.3 step 2, SPEC-03 §3.1).
func MerkleLeaf(digest []byte) []byte { return hashes.Tagged(TagMerkleLeaf, digest) }

// MerkleNode returns node(l, r) = H_tag("seallink-merkle-node/1", l || r)
// (SPEC-02 §5.3 step 3).
func MerkleNode(l, r []byte) []byte { return hashes.Tagged(TagMerkleNode, l, r) }

// Step is one {side, hash} element of a MerkleProof / SetEntryMerkleProof.
// Side "L" means the sibling is on the left (cur = node(hash, cur)); "R" means
// the sibling is on the right (cur = node(cur, hash)).
type Step struct {
	Side string
	Hash []byte
}

// MerkleProof is the typed form of common.schema.json#/$defs/MerkleProof and
// #/$defs/SetEntryMerkleProof (identical member sets: root, leaf_digest, steps).
type MerkleProof struct {
	Root       []byte
	LeafDigest []byte
	Steps      []Step
}

// ParseMerkleProof decodes a {root, leaf_digest, steps[]} JSON object.
// Unknown members are rejected (closed schema).
func ParseMerkleProof(m map[string]any) (*MerkleProof, error) {
	for k := range m {
		switch k {
		case "root", "leaf_digest", "steps":
		default:
			return nil, malformed("unknown proof member %q", k)
		}
	}
	root, err := hex32Field(m, "root")
	if err != nil {
		return nil, err
	}
	leaf, err := hex32Field(m, "leaf_digest")
	if err != nil {
		return nil, err
	}
	raw, ok := m["steps"].([]any)
	if !ok {
		return nil, malformed("steps is not an array")
	}
	steps := make([]Step, 0, len(raw))
	for i, sv := range raw {
		so, ok := sv.(map[string]any)
		if !ok {
			return nil, malformed("steps[%d] is not an object", i)
		}
		if len(so) != 2 {
			return nil, malformed("steps[%d] must have exactly {side, hash}", i)
		}
		side, err := stringField(so, "side")
		if err != nil {
			return nil, fmt.Errorf("steps[%d]: %w", i, err)
		}
		if side != "L" && side != "R" {
			return nil, malformed("steps[%d].side %q not in {L,R}", i, side)
		}
		h, err := hex32Field(so, "hash")
		if err != nil {
			return nil, fmt.Errorf("steps[%d]: %w", i, err)
		}
		steps = append(steps, Step{Side: side, Hash: h})
	}
	return &MerkleProof{Root: root, LeafDigest: leaf, Steps: steps}, nil
}

// JSON returns the wire form of the proof.
func (p *MerkleProof) JSON() map[string]any {
	steps := make([]any, len(p.Steps))
	for i, s := range p.Steps {
		steps[i] = map[string]any{"side": s.Side, "hash": hashes.Hex(s.Hash)}
	}
	return map[string]any{
		"root":        hashes.Hex(p.Root),
		"leaf_digest": hashes.Hex(p.LeafDigest),
		"steps":       steps,
	}
}

// FoldSteps recomputes the root from leaf_digest along steps (SPEC-02 §5.3
// step 5): cur = MerkleLeaf(leaf_digest); "L" => node(hash, cur); "R" =>
// node(cur, hash).
func FoldSteps(leafDigest []byte, steps []Step) ([]byte, error) {
	if len(leafDigest) != 32 {
		return nil, malformed("leaf_digest must be 32 bytes")
	}
	cur := MerkleLeaf(leafDigest)
	for i, s := range steps {
		if len(s.Hash) != 32 {
			return nil, malformed("steps[%d].hash must be 32 bytes", i)
		}
		switch s.Side {
		case "L":
			cur = MerkleNode(s.Hash, cur)
		case "R":
			cur = MerkleNode(cur, s.Hash)
		default:
			return nil, malformed("steps[%d].side %q not in {L,R}", i, s.Side)
		}
	}
	return cur, nil
}

// VerifyBatchProof verifies a SPEC-02 §5.3 MerkleProof (len(steps) <= 16) and
// returns the recomputed root. It fails with ErrRootMismatch when the
// recomputed root differs from proof.Root. The caller additionally compares the
// root with the anchored commitment (op_return.commitment / batch_root).
func VerifyBatchProof(p *MerkleProof) ([]byte, error) {
	if len(p.Steps) > MaxBatchProofSteps {
		return nil, fmt.Errorf("%w: %d > %d", ErrStepCount, len(p.Steps), MaxBatchProofSteps)
	}
	root, err := FoldSteps(p.LeafDigest, p.Steps)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(root, p.Root) {
		return root, ErrRootMismatch
	}
	return root, nil
}

// SortDedupDigests deduplicates and sorts 32-byte digests in strictly
// ascending unsigned byte order (SPEC-02 §5.3 step 1).
func SortDedupDigests(items [][]byte) ([][]byte, error) {
	out := make([][]byte, 0, len(items))
	for i, it := range items {
		if len(it) != 32 {
			return nil, malformed("item %d is not 32 bytes", i)
		}
		out = append(out, append([]byte(nil), it...))
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	w := 0
	for i := range out {
		if w > 0 && bytes.Equal(out[w-1], out[i]) {
			continue
		}
		out[w] = out[i]
		w++
	}
	return out[:w], nil
}

// BatchTree is a built SPEC-02 §5.3 tree (sorted, deduplicated, odd-node
// promotion without duplication).
type BatchTree struct {
	// Items are the sorted, deduplicated item digests d_0 < ... < d_{N-1}.
	Items [][]byte
	// levels[0] are the tagged leaves, levels[len-1] has the single root.
	levels [][][]byte
}

// NewBatchTree builds the tree over 1 <= N <= 65536 distinct item digests
// (duplicates are removed before counting).
func NewBatchTree(items [][]byte) (*BatchTree, error) {
	sorted, err := SortDedupDigests(items)
	if err != nil {
		return nil, err
	}
	if len(sorted) == 0 {
		return nil, malformed("batch must be non-empty")
	}
	if len(sorted) > MaxBatchItems {
		return nil, malformed("batch has %d > %d items", len(sorted), MaxBatchItems)
	}
	lvl := make([][]byte, len(sorted))
	for i, d := range sorted {
		lvl[i] = MerkleLeaf(d)
	}
	levels := [][][]byte{lvl}
	for len(lvl) > 1 {
		next := make([][]byte, 0, (len(lvl)+1)/2)
		for i := 0; i+1 < len(lvl); i += 2 {
			next = append(next, MerkleNode(lvl[i], lvl[i+1]))
		}
		if len(lvl)%2 == 1 {
			next = append(next, lvl[len(lvl)-1]) // promote unchanged
		}
		levels = append(levels, next)
		lvl = next
	}
	return &BatchTree{Items: sorted, levels: levels}, nil
}

// Root returns the tree root (L_0 when N == 1).
func (t *BatchTree) Root() []byte {
	top := t.levels[len(t.levels)-1]
	return append([]byte(nil), top[0]...)
}

// Proof returns the MerkleProof for item digest d (which must be in the tree).
// Promoted (unpaired) nodes contribute no step.
func (t *BatchTree) Proof(d []byte) (*MerkleProof, error) {
	idx := sort.Search(len(t.Items), func(i int) bool { return bytes.Compare(t.Items[i], d) >= 0 })
	if idx >= len(t.Items) || !bytes.Equal(t.Items[idx], d) {
		return nil, malformed("digest not in batch")
	}
	var steps []Step
	pos := idx
	for l := 0; l < len(t.levels)-1; l++ {
		lvl := t.levels[l]
		if pos%2 == 1 {
			steps = append(steps, Step{Side: "L", Hash: lvl[pos-1]})
		} else if pos+1 < len(lvl) {
			steps = append(steps, Step{Side: "R", Hash: lvl[pos+1]})
		}
		pos /= 2
	}
	return &MerkleProof{Root: t.Root(), LeafDigest: append([]byte(nil), d...), Steps: steps}, nil
}

// BatchMerkleRoot returns the SPEC-02 §5.3 root over item digests.
func BatchMerkleRoot(items [][]byte) ([]byte, error) {
	t, err := NewBatchTree(items)
	if err != nil {
		return nil, err
	}
	return t.Root(), nil
}

// ---- 0x14 log batch entries (SPEC-05 §6 item 2) -----------------------------

// Log batch entry kind bytes.
const (
	LogEntryIssue         byte = 0x01
	LogEntryRevocation    byte = 0x02
	LogEntryReinstatement byte = 0x03
)

// LogEntryDigest returns H_tag("seallink-log-entry/1", kind_byte || content_addr_32B).
func LogEntryDigest(kind byte, contentAddr []byte) ([]byte, error) {
	if kind < LogEntryIssue || kind > LogEntryReinstatement {
		return nil, malformed("log entry kind 0x%02x not in {0x01,0x02,0x03}", kind)
	}
	if len(contentAddr) != 32 {
		return nil, malformed("content_addr must be 32 bytes")
	}
	return hashes.Tagged(TagLogEntry, []byte{kind}, contentAddr), nil
}

// BatchEmptyRoot returns H_tag("seallink-batch-empty/1", b"") (batch_count == 0).
func BatchEmptyRoot() []byte { return hashes.Tagged(TagBatchEmpty) }

// LogBatchRoot returns the checkpoint batch_root over log entry digests:
// BatchEmptyRoot() when there are none, otherwise the SPEC-02 §5.3 root with
// the entry digests used as item digests (see SPEC-GAPS-notes.md G-05).
func LogBatchRoot(entryDigests [][]byte) ([]byte, error) {
	if len(entryDigests) == 0 {
		return BatchEmptyRoot(), nil
	}
	return BatchMerkleRoot(entryDigests)
}
