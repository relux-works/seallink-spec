package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
)

func wireUint64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// wireFsverity hashes 4 KiB zero-padded data blocks and then 128-way hash blocks.
// The file size is committed separately in the Linux version-1 descriptor.
func wireFsverity(data []byte) []byte {
	desc := make([]byte, 256)
	desc[0], desc[1], desc[2] = 1, 1, 12
	binary.LittleEndian.PutUint64(desc[8:16], uint64(len(data)))
	if len(data) > 0 {
		for {
			level := make([]byte, 0, 32*((len(data)+4095)/4096))
			for len(data) > 0 {
				var block [4096]byte
				n := copy(block[:], data)
				level = append(level, wireSHA(block[:])...)
				data = data[n:]
			}
			if len(level) == 32 {
				copy(desc[16:48], level)
				break
			}
			data = level
		}
	}
	return wireSHA(desc)
}
func wireArtifactID(a map[string]any) []byte {
	return wireTag("seallink-artifact-id/1", wireJCS(map[string]any{"digest": a["digest"], "scheme": a["scheme"]}))
}

const wireMerkleNode = "seallink-merkle-node/1"
const wireCkptNode = "seallink-log-ckpt-node/1"
const wireSmtNode = "seallink-smt-node/1"

func wireSetProofRoot(digest []byte, steps []any, depth int) []byte {
	if len(digest) != 32 || len(steps) != depth {
		return nil
	}
	cur := wireTag("seallink-merkle-leaf/1", digest)
	for _, v := range steps {
		step, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		sib := wireHex(step["hash"])
		if len(sib) != 32 {
			return nil
		}
		switch step["side"] {
		case "L":
			cur = wireTag(wireMerkleNode, sib, cur)
		case "R":
			cur = wireTag(wireMerkleNode, cur, sib)
		default:
			return nil
		}
	}
	return cur
}
func wireMaskedSet(depth int, seed []byte, entries []any) ([]byte, []any) {
	if (depth != 16 && depth != 20 && depth != 34) || len(seed) != 32 || uint64(len(entries)) > uint64(1)<<depth {
		return nil, nil
	}
	levels := make([]map[uint64][]byte, depth+1)
	levels[0] = map[uint64][]byte{}
	digests := make([][]byte, len(entries))
	slots := make([]uint64, len(entries))
	mask := func(level int, prefix uint64) []byte {
		return wireTag("seallink-set-mask/1", seed, []byte{byte(level)}, wireUint64(prefix))
	}
	get := func(level int, prefix uint64) []byte {
		if v, found := levels[level][prefix]; found {
			return v
		}
		return mask(level, prefix)
	}
	for i, v := range entries {
		entry := v.(map[string]any)
		digest := wireTag(entry["type"].(string), wireJCS(entry))
		digests[i] = digest
		for ctr := uint32(0); ; ctr++ {
			proposal := wireTag("seallink-set-slot/1", seed, digest, binary.BigEndian.AppendUint32(nil, ctr))
			slot := binary.BigEndian.Uint64(proposal) & ((uint64(1) << depth) - 1)
			if _, occupied := levels[0][slot]; !occupied {
				levels[0][slot] = wireTag("seallink-merkle-leaf/1", digest)
				slots[i] = slot
				break
			}
			if ctr == ^uint32(0) {
				return nil, nil
			}
		}
	}
	for h := 0; h < depth; h++ {
		parents := map[uint64][]byte{}
		for pos := range levels[h] {
			parent := pos >> 1
			if _, ok := parents[parent]; !ok {
				parents[parent] = wireTag(wireMerkleNode, get(h, parent<<1), get(h, parent<<1|1))
			}
		}
		levels[h+1] = parents
	}
	root := get(depth, 0)
	proofs := make([]any, 0, len(entries))
	for i, pos := range slots {
		steps := make([]any, 0, depth)
		for h := 0; h < depth; h++ {
			side := "R"
			if pos&1 == 1 {
				side = "L"
			}
			steps = append(steps, map[string]any{"hash": hex.EncodeToString(get(h, pos^1)), "side": side})
			pos >>= 1
		}
		proofs = append(proofs, map[string]any{"leaf_digest": hex.EncodeToString(digests[i]), "steps": steps, "root": hex.EncodeToString(root)})
	}
	return root, proofs
}

// RFC 9162 uses the largest power of two strictly smaller than the non-singleton length.
func wireSplit(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }
func wireMTH(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		return wireTag("seallink-log-ckpt-empty/1")
	case 1:
		return leaves[0]
	}
	k := wireSplit(len(leaves))
	return wireTag(wireCkptNode, wireMTH(leaves[:k]), wireMTH(leaves[k:]))
}
func wirePeaks(leaves [][]byte) []any {
	peaks := []any{}
	for len(leaves) > 0 {
		k := 1 << (bits.Len(uint(len(leaves))) - 1)
		peaks = append(peaks, hex.EncodeToString(wireMTH(leaves[:k])))
		leaves = leaves[k:]
	}
	return peaks
}
func wireMTHPath(leaves [][]byte, idx int) []any {
	if idx < 0 || idx >= len(leaves) {
		return nil
	}
	if len(leaves) == 1 {
		return []any{}
	}
	k := wireSplit(len(leaves))
	if idx < k {
		return append(wireMTHPath(leaves[:k], idx), hex.EncodeToString(wireMTH(leaves[k:])))
	}
	return append(wireMTHPath(leaves[k:], idx-k), hex.EncodeToString(wireMTH(leaves[:k])))
}

type wireSmt struct {
	defaults [257][]byte
	// Each node key is its root-to-node prefix, most significant bit first.
	nodes  map[string][]byte
	values map[string]any
}

func wireBitPath(key string) string {
	raw := wireSHA([]byte(key))
	path := make([]byte, 256)
	for i := range path {
		path[i] = '0' + (raw[i>>3]>>(7-i%8))&1
	}
	return string(path)
}
func wireDefaultSMT() [257][]byte {
	var d [257][]byte
	d[0] = wireTag("seallink-smt-empty/1")
	for h := 1; h <= 256; h++ {
		d[h] = wireTag(wireSmtNode, d[h-1], d[h-1])
	}
	return d
}
func (t *wireSmt) get(path string) []byte {
	h := t.nodes[path]
	if h == nil {
		return t.defaults[256-len(path)]
	}
	return h
}
func wireBuildSMT(kv map[string]any) *wireSmt {
	t := &wireSmt{defaults: wireDefaultSMT(), nodes: map[string][]byte{}, values: kv}
	for k, v := range kv {
		path := wireBitPath(k)
		t.nodes[path] = wireTag("seallink-smt-leaf/1", wireSHA([]byte(k)), wireHex(v))
		for len(path) > 0 {
			path = path[:len(path)-1]
			t.nodes[path] = wireTag(wireSmtNode, t.get(path+"0"), t.get(path+"1"))
		}
	}
	return t
}
func (t *wireSmt) proof(k string) map[string]any {
	path := wireBitPath(k)
	siblings := []any{}
	var bitmap [32]byte
	proof := map[string]any{"key_str": k, "root": hex.EncodeToString(t.get("")), "state": "absent"}
	if v, present := t.values[k]; present {
		proof["state"] = "included"
		proof["value"] = v
	}
	for d := 255; d >= 0; d-- {
		sibling := path[:d] + string([]byte{path[d] ^ 1})
		h := t.get(sibling)
		if !bytes.Equal(h, t.defaults[255-d]) {
			bitmap[d>>3] |= 1 << (7 - d%8)
			siblings = append(siblings, hex.EncodeToString(h))
		}
	}
	proof["siblings"] = siblings
	proof["bitmap_hex"] = hex.EncodeToString(bitmap[:])
	return proof
}
func wireSMTRoot(proof map[string]any) []byte {
	key, ok := proof["key_str"].(string)
	if !ok {
		return nil
	}
	bitmap := wireHex(proof["bitmap_hex"])
	siblings, ok := proof["siblings"].([]any)
	if !ok || len(bitmap) != 32 {
		return nil
	}
	d := wireDefaultSMT()
	cur := d[0]
	switch proof["state"] {
	case "included":
		v := wireHex(proof["value"])
		if len(v) != 32 {
			return nil
		}
		cur = wireTag("seallink-smt-leaf/1", wireSHA([]byte(key)), v)
	case "absent":
		if _, ok := proof["value"]; ok {
			return nil
		}
	default:
		return nil
	}
	path := wireBitPath(key)
	for i := 255; i >= 0; i-- {
		sib := d[255-i]
		if bitmap[i>>3]&(1<<(7-i%8)) != 0 {
			if len(siblings) == 0 {
				return nil
			}
			sib = wireHex(siblings[0])
			siblings = siblings[1:]
			if len(sib) != 32 || bytes.Equal(sib, d[255-i]) {
				return nil
			}
		}
		if path[i] == '0' {
			cur = wireTag(wireSmtNode, cur, sib)
		} else {
			cur = wireTag(wireSmtNode, sib, cur)
		}
	}
	if len(siblings) > 0 {
		return nil
	}
	return cur
}
