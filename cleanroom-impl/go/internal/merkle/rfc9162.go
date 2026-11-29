package merkle

import (
	"fmt"
	"math/bits"

	"seallink-cleanroom/internal/hashes"
)

// RFC 9162 §2.1 Merkle tree over 0x14 checkpoint leaves (SPEC-05 §6 item 2):
//
//	C_i      = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || object_id_32B(cp_{i+1}.payload))
//	M(L, R)  = H_tag("seallink-log-ckpt-node/1", L || R)
//	empty    = H_tag("seallink-log-ckpt-empty/1", b"")   (checkpoints_root at seq == 1)
//
// The functions below operate on leaf hashes C_i (MTH input), so the RFC 9162
// leaf/node prefixes 0x00/0x01 are replaced by the tagged C_i / M(L, R).

// MaxCheckpointsProofHashes bounds CheckpointsInclusionProof.hashes (log.schema.json).
const MaxCheckpointsProofHashes = 64

// CkptLeaf returns C_i for leaf index i (checkpoint seq = i + 1).
func CkptLeaf(index uint64, objectID []byte) ([]byte, error) {
	if len(objectID) != 32 {
		return nil, malformed("checkpoint object_id must be 32 bytes")
	}
	if index == ^uint64(0) {
		return nil, malformed("checkpoint leaf index overflow")
	}
	return hashes.Tagged(TagCkptLeaf, uint64BE(index+1), objectID), nil
}

// CkptNode returns M(L, R).
func CkptNode(l, r []byte) []byte { return hashes.Tagged(TagCkptNode, l, r) }

// CkptEmptyRoot returns H_tag("seallink-log-ckpt-empty/1", b"").
func CkptEmptyRoot() []byte { return hashes.Tagged(TagCkptEmpty) }

// MTH returns the RFC 9162 §2.1.1 Merkle Tree Hash over leaf hashes C_0..C_{n-1}
// (MTH({C}) = C). For n == 0 it returns CkptEmptyRoot().
func MTH(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		return CkptEmptyRoot()
	case 1:
		return append([]byte(nil), leaves[0]...)
	}
	k := splitPoint(uint64(len(leaves)))
	return CkptNode(MTH(leaves[:k]), MTH(leaves[k:]))
}

// splitPoint returns the largest power of two strictly smaller than n (n >= 2).
func splitPoint(n uint64) uint64 {
	return uint64(1) << uint(bits.Len64(n-1)-1)
}

// CheckpointLeaves computes C_0..C_{n-1} from checkpoint object ids in seq order.
func CheckpointLeaves(objectIDs [][]byte) ([][]byte, error) {
	out := make([][]byte, len(objectIDs))
	for i, oid := range objectIDs {
		c, err := CkptLeaf(uint64(i), oid)
		if err != nil {
			return nil, fmt.Errorf("checkpoint %d: %w", i+1, err)
		}
		out[i] = c
	}
	return out, nil
}

// CheckpointsRoot returns checkpoints_root for the checkpoint at seq = k given
// object_id(cp_1.payload) .. object_id(cp_{k-1}.payload): the empty tag root
// for k == 1, otherwise MTH([C_0, ..., C_{k-2}]).
func CheckpointsRoot(prevObjectIDs [][]byte) ([]byte, error) {
	leaves, err := CheckpointLeaves(prevObjectIDs)
	if err != nil {
		return nil, err
	}
	return MTH(leaves), nil
}

// Peaks returns the compact-range peaks of a tree of n = len(leaves) leaves:
// the roots of its maximal perfect subtrees, left to right (largest first),
// popcount(n) entries.
func Peaks(leaves [][]byte) [][]byte {
	var peaks [][]byte
	off := uint64(0)
	n := uint64(len(leaves))
	for b := 63; b >= 0; b-- {
		sz := uint64(1) << uint(b)
		if n&sz == 0 {
			continue
		}
		peaks = append(peaks, MTH(leaves[off:off+sz]))
		off += sz
	}
	return peaks
}

// RootFromPeaks folds peaks right-to-left into the tree root; zero peaks
// yield CkptEmptyRoot().
func RootFromPeaks(peaks [][]byte) []byte {
	if len(peaks) == 0 {
		return CkptEmptyRoot()
	}
	acc := append([]byte(nil), peaks[len(peaks)-1]...)
	for i := len(peaks) - 2; i >= 0; i-- {
		acc = CkptNode(peaks[i], acc)
	}
	return acc
}

// AppendLeaf implements append_rfc9162_leaf(peaks, size, leaf): given the
// popcount(size) peaks of a tree of `size` leaves, it appends `leaf` and returns
// the peaks of the size+1 tree together with its root.
func AppendLeaf(peaks [][]byte, size uint64, leaf []byte) (newPeaks [][]byte, root []byte, err error) {
	if len(peaks) != bits.OnesCount64(size) {
		return nil, nil, malformed("peaks length %d != popcount(%d)", len(peaks), size)
	}
	if len(leaf) != 32 {
		return nil, nil, malformed("leaf must be 32 bytes")
	}
	for i, p := range peaks {
		if len(p) != 32 {
			return nil, nil, malformed("peaks[%d] must be 32 bytes", i)
		}
	}
	np := make([][]byte, len(peaks), len(peaks)+1)
	copy(np, peaks)
	cur := append([]byte(nil), leaf...)
	for s := size; s&1 == 1; s >>= 1 {
		cur = CkptNode(np[len(np)-1], cur)
		np = np[:len(np)-1]
	}
	np = append(np, cur)
	return np, RootFromPeaks(np), nil
}

// InclusionPath returns the RFC 9162 §2.1.3.1 audit path PATH(m, D[n]) for
// leaf index m, bottom-up.
func InclusionPath(leaves [][]byte, m uint64) ([][]byte, error) {
	n := uint64(len(leaves))
	if m >= n {
		return nil, malformed("leaf index %d >= tree size %d", m, n)
	}
	return path(m, leaves), nil
}

func path(m uint64, d [][]byte) [][]byte {
	n := uint64(len(d))
	if n <= 1 {
		return nil
	}
	k := splitPoint(n)
	if m < k {
		return append(path(m, d[:k]), MTH(d[k:]))
	}
	return append(path(m-k, d[k:]), MTH(d[:k]))
}

// CheckpointsInclusionProof is the typed form of
// log.schema.json#/$defs/CheckpointsInclusionProof.
type CheckpointsInclusionProof struct {
	LeafIndex uint64
	TreeSize  uint64
	Hashes    [][]byte
}

// ParseCheckpointsInclusionProof decodes {leaf_index, tree_size, hashes[]}.
func ParseCheckpointsInclusionProof(m map[string]any) (*CheckpointsInclusionProof, error) {
	for k := range m {
		switch k {
		case "leaf_index", "tree_size", "hashes":
		default:
			return nil, malformed("unknown inclusion proof member %q", k)
		}
	}
	li, ok := m["leaf_index"]
	if !ok {
		return nil, malformed("missing leaf_index")
	}
	ts, ok := m["tree_size"]
	if !ok {
		return nil, malformed("missing tree_size")
	}
	p := &CheckpointsInclusionProof{}
	var err error
	if p.LeafIndex, err = asUint64(li); err != nil {
		return nil, err
	}
	if p.TreeSize, err = asUint64(ts); err != nil {
		return nil, err
	}
	raw, ok := m["hashes"].([]any)
	if !ok {
		return nil, malformed("hashes is not an array")
	}
	if len(raw) > MaxCheckpointsProofHashes {
		return nil, malformed("hashes has %d > %d items", len(raw), MaxCheckpointsProofHashes)
	}
	for i, hv := range raw {
		s, ok := hv.(string)
		if !ok {
			return nil, malformed("hashes[%d] is not a string", i)
		}
		b, err := DecodeHex32(s)
		if err != nil {
			return nil, err
		}
		p.Hashes = append(p.Hashes, b)
	}
	return p, nil
}

// RootFromInclusion recomputes the root per RFC 9162 §2.1.3.2 from leaf hash
// C_{leaf_index}. It fails when the path length is inconsistent with
// (leaf_index, tree_size).
func RootFromInclusion(leafHash []byte, leafIndex, treeSize uint64, pathHashes [][]byte) ([]byte, error) {
	if len(leafHash) != 32 {
		return nil, malformed("leaf hash must be 32 bytes")
	}
	if treeSize == 0 || leafIndex >= treeSize {
		return nil, malformed("leaf_index %d not < tree_size %d", leafIndex, treeSize)
	}
	fn, sn := leafIndex, treeSize-1
	r := append([]byte(nil), leafHash...)
	for i, p := range pathHashes {
		if len(p) != 32 {
			return nil, malformed("hashes[%d] must be 32 bytes", i)
		}
		if sn == 0 {
			return nil, malformed("inclusion path too long")
		}
		if fn&1 == 1 || fn == sn {
			r = CkptNode(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = CkptNode(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, malformed("inclusion path too short")
	}
	return r, nil
}

// VerifyCheckpointsInclusion verifies that leafHash is C_{p.LeafIndex} in a
// tree of p.TreeSize leaves with the given root; it returns the recomputed root.
func VerifyCheckpointsInclusion(leafHash []byte, p *CheckpointsInclusionProof, root []byte) ([]byte, error) {
	got, err := RootFromInclusion(leafHash, p.LeafIndex, p.TreeSize, p.Hashes)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(got, root) {
		return got, ErrRootMismatch
	}
	return got, nil
}
