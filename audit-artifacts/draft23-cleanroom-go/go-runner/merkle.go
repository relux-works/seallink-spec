package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
)

func ckNode(l, r []byte) []byte { return taggedBytes("seallink-log-ckpt-node/1", l, r) }
func ckLeaf(i uint64, id []byte) []byte {
	return taggedBytes("seallink-log-ckpt-leaf/1", binary.BigEndian.AppendUint64(nil, i+1), id)
}
func checkpointPeaks(ids [][]byte) [][]byte {
	var peaks [][]byte
	for i, id := range ids {
		c := ckLeaf(uint64(i), id)
		for n := i; n&1 != 0; n >>= 1 {
			c = ckNode(peaks[len(peaks)-1], c)
			peaks = peaks[:len(peaks)-1]
		}
		peaks = append(peaks, c)
	}
	return peaks
}
func CheckpointRoot(ids [][]byte) []byte {
	ps := checkpointPeaks(ids)
	if len(ps) == 0 {
		return taggedBytes("seallink-log-ckpt-empty/1")
	}
	root := ps[len(ps)-1]
	for i := len(ps) - 2; i >= 0; i-- {
		root = ckNode(ps[i], root)
	}
	return root
}
func VerifyCheckpointInclusion(id []byte, index, size uint64, siblings [][]byte, root []byte) bool {
	if len(id) != 32 || index >= size {
		return false
	}
	node := ckLeaf(index, id)
	last := size - 1
	for _, sibling := range siblings {
		if last == 0 || len(sibling) != 32 {
			return false
		}
		if index&1 != 0 || index == last {
			node = ckNode(sibling, node)
			for index != 0 && index&1 == 0 {
				index >>= 1
				last >>= 1
			}
		} else {
			node = ckNode(node, sibling)
		}
		last >>= 1
		index >>= 1
	}
	return last == 0 && bytes.Equal(root, node)
}

// VerifyCheckpointConsistency reconstructs both authenticated roots using RFC
// 9162 §2.1.4.2 and the SealLink checkpoint-node domain. A presented proof
// must have a nonempty authenticated prefix, including when both sizes agree.
func VerifyCheckpointConsistency(first, second int64, path []any, old, next string) bool {
	oldRoot := strictHex(old, 32)
	if first < 1 || first > second || second > (1<<53)-1 || path == nil || len(path) > 64 || oldRoot == nil || strictHex(next, 32) == nil {
		return false
	}
	if first == second {
		return len(path) == 0 && old == next
	}
	f, s := first-1, second-1
	for f&1 == 1 {
		f >>= 1
		s >>= 1
	}
	a := oldRoot
	if f != 0 {
		if len(path) == 0 {
			return false
		}
		a = strictHex(Str(path[0]), 32)
		path = path[1:]
		if a == nil {
			return false
		}
	}
	b := a
	for _, v := range path {
		h := strictHex(Str(v), 32)
		if h == nil || s == 0 {
			return false
		}
		if f&1 == 1 || f == s {
			a = ckNode(h, a)
			b = ckNode(h, b)
			for f != 0 && f&1 == 0 {
				f >>= 1
				s >>= 1
			}
		} else {
			b = ckNode(b, h)
		}
		f >>= 1
		s >>= 1
	}
	return s == 0 && hex.EncodeToString(a) == old && hex.EncodeToString(b) == next
}

func FsverityDigest(data []byte) []byte {
	var desc [256]byte
	desc[0], desc[1], desc[2] = 1, 1, 12
	binary.LittleEndian.PutUint64(desc[8:16], uint64(len(data)))
	if len(data) != 0 {
		for {
			next := make([]byte, 0, 32*((len(data)+4095)/4096))
			for len(data) > 0 {
				var block [4096]byte
				n := copy(block[:], data)
				data = data[n:]
				next = append(next, compactHash(block[:])...)
			}
			if len(next) == 32 {
				copy(desc[16:48], next)
				break
			}
			data = next
		}
	}
	return compactHash(desc[:])
}

type maskedSet struct {
	seed  []byte
	nodes []map[uint64][]byte
	slots map[string]uint64
}

func setNode(left, right []byte) []byte { return taggedBytes("seallink-merkle-node/1", left, right) }
func (s *maskedSet) at(h int, index uint64) []byte {
	if n, exists := s.nodes[h][index]; exists {
		return n
	}
	return taggedBytes("seallink-set-mask/1", s.seed, []byte{byte(h)}, binary.BigEndian.AppendUint64(nil, index))
}
func makeMaskedSet(seed []byte, depth int, entries []any) (*maskedSet, error) {
	if len(seed) != 32 || depth < 1 || depth > 34 || uint64(len(entries)) > uint64(1)<<depth {
		return nil, errors.New("invalid set dimensions")
	}
	s := &maskedSet{seed: seed, nodes: make([]map[uint64][]byte, depth+1), slots: map[string]uint64{}}
	for i := range s.nodes {
		s.nodes[i] = map[uint64][]byte{}
	}
	var digests [][]byte
	for _, entry := range entries {
		b, e := Canonical(entry)
		if e != nil {
			return nil, e
		}
		digests = append(digests, taggedBytes(Str(Obj(entry)["type"]), b))
	}
	sort.Slice(digests, func(i, j int) bool { return bytes.Compare(digests[i], digests[j]) < 0 })
	for _, digest := range digests {
		key := hex.EncodeToString(digest)
		if _, dup := s.slots[key]; dup {
			return nil, errors.New("duplicate set entry")
		}
		for ctr := uint32(0); ; ctr++ {
			p := taggedBytes("seallink-set-slot/1", seed, digest, binary.BigEndian.AppendUint32(nil, ctr))
			slot := binary.BigEndian.Uint64(p) & ((uint64(1) << depth) - 1)
			if _, occupied := s.nodes[0][slot]; !occupied {
				s.nodes[0][slot] = taggedBytes("seallink-merkle-leaf/1", digest)
				s.slots[key] = slot
				break
			}
			if ctr == ^uint32(0) {
				return nil, errors.New("set slot counter exhausted")
			}
		}
	}
	for h := 0; h < depth; h++ {
		for index := range s.nodes[h] {
			p := index >> 1
			if _, ok := s.nodes[h+1][p]; !ok {
				s.nodes[h+1][p] = setNode(s.at(h, p*2), s.at(h, p*2+1))
			}
		}
	}
	return s, nil
}
func VerifySetInclusion(digest []byte, steps []any, depth int, root []byte) bool {
	if len(digest) != 32 || len(steps) != depth || (depth != 16 && depth != 20 && depth != 34) {
		return false
	}
	node := taggedBytes("seallink-merkle-leaf/1", digest)
	for _, step := range steps {
		s := Obj(step)
		other := strictHex(Str(s["hash"]), 32)
		if other == nil {
			return false
		}
		switch s["side"] {
		case "L":
			node = setNode(other, node)
		case "R":
			node = setNode(node, other)
		default:
			return false
		}
	}
	return bytes.Equal(root, node)
}
func smtNode(left, right []byte) []byte { return taggedBytes("seallink-smt-node/1", left, right) }

var smtDefaults = func() [257][]byte {
	var d [257][]byte
	d[0] = taggedBytes("seallink-smt-empty/1")
	for h := 1; h <= 256; h++ {
		d[h] = smtNode(d[h-1], d[h-1])
	}
	return d
}()

func SmtRoot(kv M) ([]byte, bool) {
	nodes := map[[32]byte][]byte{}
	for k, v := range kv {
		key := sha256.Sum256([]byte(k))
		value := strictHex(Str(v), 32)
		if value == nil {
			return nil, false
		}
		nodes[key] = taggedBytes("seallink-smt-leaf/1", key[:], value)
	}
	for h := 0; h < 256; h++ {
		parents := map[[32]byte][]byte{}
		bit := byte(1 << (h % 8))
		offset := 31 - h/8
		for key := range nodes {
			key[offset] &^= bit
			if _, done := parents[key]; done {
				continue
			}
			right := key
			right[offset] |= bit
			l, r := nodes[key], nodes[right]
			if l == nil {
				l = smtDefaults[h]
			}
			if r == nil {
				r = smtDefaults[h]
			}
			parents[key] = smtNode(l, r)
		}
		nodes = parents
	}
	if len(nodes) == 0 {
		return smtDefaults[256], true
	}
	return nodes[[32]byte{}], true
}
func VerifySmtProof(proof M, root []byte) bool {
	key := sha256.Sum256([]byte(Str(proof["key_str"])))
	var cur []byte
	switch proof["state"] {
	case "absent":
		if _, ok := proof["value"]; ok {
			return false
		}
		cur = smtDefaults[0]
	case "included":
		v := strictHex(Str(proof["value"]), 32)
		if v == nil {
			return false
		}
		cur = taggedBytes("seallink-smt-leaf/1", key[:], v)
	default:
		return false
	}
	bitmap := strictHex(Str(proof["bitmap_hex"]), 32)
	siblings := Arr(proof["siblings"])
	if bitmap == nil {
		return false
	}
	for h := 0; h < 256; h++ {
		mask := byte(1 << (h % 8))
		offset := 31 - h/8
		sib := smtDefaults[h]
		if bitmap[offset]&mask != 0 {
			if len(siblings) == 0 {
				return false
			}
			sib = strictHex(Str(siblings[0]), 32)
			siblings = siblings[1:]
			if sib == nil || slices.Equal(sib, smtDefaults[h]) {
				return false
			}
		}
		if key[offset]&mask == 0 {
			cur = smtNode(cur, sib)
		} else {
			cur = smtNode(sib, cur)
		}
	}
	return len(siblings) == 0 && bytes.Equal(cur, root)
}
