package ledger

import (
	"bytes"
	"sort"

	"seallink-cleanroom/internal/hashes"
)

// Merkle batch 0x02 tags (SPEC-02 §5.3).
const (
	MerkleLeafTag = "seallink-merkle-leaf/1"
	MerkleNodeTag = "seallink-merkle-node/1"
	// MaxBatchItems is the maximum number of distinct items in a 0x02 batch.
	MaxBatchItems = 65536
	// MaxMerkleProofSteps bounds MerkleProof.steps.
	MaxMerkleProofSteps = 16
)

// MerkleStep is one MerkleProof step: Side "L" (sibling on the left) or "R".
type MerkleStep struct {
	Side string
	Hash []byte
}

// MerkleLeaf returns H_tag("seallink-merkle-leaf/1", d).
func MerkleLeaf(d []byte) []byte { return hashes.Tagged(MerkleLeafTag, d) }

// MerkleNode returns H_tag("seallink-merkle-node/1", left || right).
func MerkleNode(left, right []byte) []byte { return hashes.Tagged(MerkleNodeTag, left, right) }

// SortedUniqueDigests deduplicates and sorts 32-byte digests ascending
// (CHAIN_FRAME_INVALID on wrong sizes or an empty / oversized set).
func SortedUniqueDigests(digests [][]byte) ([][]byte, error) {
	set := map[string]bool{}
	var out [][]byte
	for _, d := range digests {
		if len(d) != 32 {
			return nil, ErrFrameInvalid
		}
		if !set[string(d)] {
			set[string(d)] = true
			out = append(out, append([]byte{}, d...))
		}
	}
	if len(out) == 0 || len(out) > MaxBatchItems {
		return nil, ErrFrameInvalid
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out, nil
}

// merkleLevels builds all levels with odd-node promotion (no duplication).
func merkleLevels(sorted [][]byte) [][][]byte {
	level := make([][]byte, len(sorted))
	for i, d := range sorted {
		level[i] = MerkleLeaf(d)
	}
	levels := [][][]byte{level}
	for len(level) > 1 {
		var next [][]byte
		for i := 0; i+1 < len(level); i += 2 {
			next = append(next, MerkleNode(level[i], level[i+1]))
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1])
		}
		levels = append(levels, next)
		level = next
	}
	return levels
}

// MerkleBatchRoot computes the 0x02 batch root: dedupe + ascending sort,
// tagged leaves/nodes, odd promotion; root = L_0 when N == 1.
func MerkleBatchRoot(digests [][]byte) ([]byte, error) {
	sorted, err := SortedUniqueDigests(digests)
	if err != nil {
		return nil, err
	}
	levels := merkleLevels(sorted)
	return levels[len(levels)-1][0], nil
}

// MerkleBatchProof returns the inclusion proof steps for leaf digest d.
func MerkleBatchProof(digests [][]byte, d []byte) ([]MerkleStep, error) {
	sorted, err := SortedUniqueDigests(digests)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i, s := range sorted {
		if bytes.Equal(s, d) {
			idx = i
		}
	}
	if idx < 0 {
		return nil, ErrFrameInvalid
	}
	levels := merkleLevels(sorted)
	var steps []MerkleStep
	for _, level := range levels[:len(levels)-1] {
		if idx%2 == 1 {
			steps = append(steps, MerkleStep{Side: "L", Hash: level[idx-1]})
		} else if idx+1 < len(level) {
			steps = append(steps, MerkleStep{Side: "R", Hash: level[idx+1]})
		} // else: promoted unchanged, no step
		idx /= 2
	}
	return steps, nil
}

// VerifyMerkleProof verifies a MerkleProof (SPEC-02 §5.3 item 5).
func VerifyMerkleProof(leafDigest []byte, steps []MerkleStep, root []byte) bool {
	if len(leafDigest) != 32 || len(root) != 32 || len(steps) > MaxMerkleProofSteps {
		return false
	}
	cur := MerkleLeaf(leafDigest)
	for _, s := range steps {
		if len(s.Hash) != 32 {
			return false
		}
		switch s.Side {
		case "L":
			cur = MerkleNode(s.Hash, cur)
		case "R":
			cur = MerkleNode(cur, s.Hash)
		default:
			return false
		}
	}
	return bytes.Equal(cur, root)
}

// VerifyBatchInclusion verifies the proof AND proof.root == frame commitment
// of a 0x02 frame (CHAIN_FRAME_INVALID on any mismatch).
func VerifyBatchInclusion(leafDigest []byte, steps []MerkleStep, root []byte, frame *Frame) error {
	if frame == nil || frame.Action != ActionBatchAnchor {
		return ErrFrameInvalid
	}
	if !VerifyMerkleProof(leafDigest, steps, root) || !bytes.Equal(root, frame.Commitment) {
		return ErrFrameInvalid
	}
	return nil
}
