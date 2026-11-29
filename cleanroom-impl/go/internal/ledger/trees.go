package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

func fsverity(file []byte) []byte {
	desc := make([]byte, 256)
	copy(desc, []byte{1, 1, 12})
	binary.LittleEndian.PutUint64(desc[8:], uint64(len(file)))
	data := file
	for len(data) > 0 {
		var next []byte
		for len(data) > 0 {
			n := len(data)
			if n > 4096 {
				n = 4096
			}
			block := make([]byte, 4096)
			copy(block, data[:n])
			next = append(next, h(block)...)
			data = data[n:]
		}
		if len(next) == 32 {
			copy(desc[16:], next)
			break
		}
		data = next
	}
	return h(desc)
}
func mth(v [][]byte) []byte {
	if len(v) == 0 {
		return tag("seallink-log-ckpt-empty/1")
	}
	if len(v) == 1 {
		return v[0]
	}
	k := 1
	for k*2 < len(v) {
		k *= 2
	}
	return tag("seallink-log-ckpt-node/1", mth(v[:k]), mth(v[k:]))
}
func path(v [][]byte, i int) []string {
	if len(v) <= 1 {
		return nil
	}
	k := 1
	for k*2 < len(v) {
		k *= 2
	}
	if i < k {
		return append(path(v[:k], i), hx(mth(v[k:])))
	}
	return append(path(v[k:], i-k), hx(mth(v[:k])))
}
func peaks(v [][]byte) []string {
	out := []string{}
	for len(v) > 0 {
		k := 1
		for k*2 <= len(v) {
			k *= 2
		}
		out = append(out, hx(mth(v[:k])))
		v = v[k:]
	}
	return out
}
func masked(m obj) bool {
	d := num(m["depth"])
	seed := raw(m["mask_seed_hex"])
	if d < 1 || d > 63 || len(seed) != 32 {
		return false
	}
	entries := arr(m["entries"])
	if uint64(len(entries)) > uint64(1)<<d {
		return false
	}
	layers := make([]map[uint64][]byte, d+1)
	layers[0] = map[uint64][]byte{}
	real := map[string]uint64{}
	mask := func(l int, p uint64) []byte { return tag("seallink-set-mask/1", seed, []byte{byte(l)}, be64(p)) }
	get := func(l int, p uint64) []byte {
		if v := layers[l][p]; v != nil {
			return v
		}
		return mask(l, p)
	}
	for _, v := range entries {
		b, e := wire.Canonical(v)
		if e != nil {
			return false
		}
		di := tag(str(dict(v)["type"]), b)
		if _, duplicate := real[hx(di)]; duplicate {
			return false
		}
		for i := uint32(0); ; i++ {
			n := make([]byte, 4)
			binary.BigEndian.PutUint32(n, i)
			pos := binary.BigEndian.Uint64(tag("seallink-set-slot/1", seed, di, n)) & ((uint64(1) << d) - 1)
			if layers[0][pos] == nil {
				layers[0][pos] = leaf(di)
				real[hx(di)] = pos
				break
			}
			if i == ^uint32(0) {
				return false
			}
		}
	}
	for l := 0; l < d; l++ {
		layers[l+1] = map[uint64][]byte{}
		for pos := range layers[l] {
			idx := pos >> 1
			layers[l+1][idx] = node(get(l, 2*idx), get(l, 2*idx+1))
		}
	}
	root := get(d, 0)
	if hx(root) != str(m["root"]) || len(arr(m["proofs"])) != len(entries) {
		return false
	}
	for _, v := range arr(m["proofs"]) {
		q := dict(v)
		pos, ok := real[str(q["leaf_digest"])]
		if !ok || len(arr(q["steps"])) != d || !proof(q, root, d) {
			return false
		}
		delete(real, str(q["leaf_digest"]))
		for l, v := range arr(q["steps"]) {
			k := dict(v)
			s := "L"
			if pos&1 == 0 {
				s = "R"
			}
			if k["side"] != s || k["hash"] != hx(get(l, pos^1)) {
				return false
			}
			pos >>= 1
		}
	}
	return len(real) == 0
}

type sm struct {
	layers   [257]map[string][]byte
	defaults [257][]byte
}

func newsm(kv obj) (*sm, bool) {
	s := new(sm)
	s.defaults[0] = tag("seallink-smt-empty/1")
	s.layers[0] = map[string][]byte{}
	for key, v := range kv {
		k := h([]byte(key))
		val := raw(v)
		if len(val) != 32 {
			return nil, false
		}
		s.layers[0][new(big.Int).SetBytes(k).Text(16)] = tag("seallink-smt-leaf/1", k, val)
	}
	for l := 0; l < 256; l++ {
		s.defaults[l+1] = tag("seallink-smt-node/1", s.defaults[l], s.defaults[l])
		s.layers[l+1] = map[string][]byte{}
		for idx := range s.layers[l] {
			p, _ := new(big.Int).SetString(idx, 16)
			p.Rsh(p, 1)
			key := p.Text(16)
			p.Lsh(p, 1)
			left := s.get(l, p)
			p.SetBit(p, 0, 1)
			right := s.get(l, p)
			s.layers[l+1][key] = tag("seallink-smt-node/1", left, right)
		}
	}
	return s, true
}
func (s *sm) get(l int, p *big.Int) []byte {
	if v := s.layers[l][p.Text(16)]; v != nil {
		return v
	}
	return s.defaults[l]
}
func (s *sm) check(q obj, kv obj) bool {
	key := str(q["key_str"])
	p := new(big.Int).SetBytes(h([]byte(key)))
	bm := make([]byte, 32)
	ss := []string{}
	v, ok := kv[key]
	if ok {
		if q["state"] != "included" || v != q["value"] {
			return false
		}
	} else if q["state"] != "absent" || q["value"] != nil {
		return false
	}
	for l := 0; l < 256; l++ {
		other := new(big.Int).Xor(p, big.NewInt(1))
		v := s.get(l, other)
		if !bytes.Equal(v, s.defaults[l]) {
			d := 255 - l
			bm[d/8] |= 1 << uint(7-d%8)
			ss = append(ss, hx(v))
		}
		p.Rsh(p, 1)
	}
	return q["bitmap_hex"] == hx(bm) && eq(ss, q["siblings"]) && q["root"] == hx(s.get(256, big.NewInt(0)))
}
func WireSuite(root string, doc obj) []protocol.Check {
	d := dict(doc["artifact_and_log_primitives"])
	var c checks
	for _, v := range arr(d["artifact_target_ids"]) {
		m := dict(v)
		id := dict(m["artifact_identity"])
		b, e := wire.Canonical(obj{"digest": id["digest"], "scheme": id["scheme"]})
		c.put(str(m["id"]), e == nil && m["target_id"] == hx(tag("seallink-artifact-id/1", b)), "artifact identity differs")
	}
	for _, v := range arr(d["fsverity_sha256_linux"]) {
		m := dict(v)
		b := raw(m["data_hex"])
		if p := dict(m["data_pattern"]); p != nil {
			n := num(p["length"])
			if n >= 0 && n <= 1<<24 {
				b = bytes.Repeat([]byte{byte(num(p["byte"]))}, n)
			}
		} else if p := str(m["pattern"]); p != "" {
			for _, part := range strings.Split(p, " || ") {
				var n int
				var x byte
				if nfields, _ := fmt.Sscanf(part, "%d*0x%x", &n, &x); nfields == 2 && n >= 0 && n <= 1<<24 {
					b = append(b, bytes.Repeat([]byte{x}, n)...)
				}
			}
		}
		c.put(str(m["id"]), len(b) == num(m["data_len"]) && hx(fsverity(b)) == str(m["digest"]), "fs-verity descriptor digest differs")
	}
	for _, v := range arr(d["loc_type_frames"]) {
		m := dict(v)
		act, e := strconv.ParseUint(strings.TrimPrefix(str(m["action"]), "0x"), 16, 8)
		b := cat([]byte{1}, raw(m["commitment"]), []byte{byte(num(m["loc_type_byte"]))}, raw(m["locator_hex"]))
		frame := cat([]byte{0x6a, 5, 'S', 'L', 'N', 'K', byte(act), byte(len(b))}, b)
		_, err := Frame(frame)
		c.put(str(m["id"]), e == nil && err == nil && hx(frame) == str(m["script_pubkey_hex"]), "locator frame construction differs")
	}
	for _, k := range []string{"log_id_golden", "log_id_with_predecessor"} {
		m := dict(d[k])
		pre := obj{"network": m["network"], "genesis": m["genesis"], "role": m["role"], "issuer_name": m["name"], "issuer_registration": m["registration"], "genesis_seal_outpoint": m["genesis_seal_outpoint"]}
		for _, key := range []string{"predecessor_log_id", "predecessor_terminal_denials_root"} {
			if v := m[key]; v != nil {
				pre[key] = v
			}
		}
		b, e := wire.Canonical(pre)
		c.put(k, e == nil && hx(tag("seallink-log-id/1", b)) == str(m["log_id"]), "log id projection differs")
	}
	m := dict(d["log_entry_digests"])
	for i := 1; i <= 3; i++ {
		key := fmt.Sprintf("entry_0x%02x", i)
		c.put("log/"+key, m[key] == hx(tag("seallink-log-entry/1", []byte{byte(i)}, raw(m["input_content_addr"]))), "entry commitment differs")
	}
	m = dict(d["rfc9162_checkpoints_tree"])
	var leaves [][]byte
	for i, s := range arr(m["checkpoint_content_addrs"]) {
		leaves = append(leaves, tag("seallink-log-ckpt-leaf/1", be64(uint64(i+1)), raw(s)))
	}
	c.put("rfc9162/empty", m["empty_root"] == hx(mth(nil)), "empty checkpoint root differs")
	for _, n := range []int{3, 4, 5} {
		k := fmt.Sprintf("mth_%d", n)
		c.put("rfc9162/"+k, len(leaves) >= n && m[k] == hx(mth(leaves[:n])), "checkpoint root differs")
	}
	q := dict(m["inclusion_idx2_in_5"])
	i, n := num(q["leaf_index"]), num(q["tree_size"])
	c.put("rfc9162/inclusion", n <= len(leaves) && i >= 0 && i < n && eq(path(leaves[:n], i), q["hashes"]), "audit path differs")
	c.put("rfc9162/peaks", len(leaves) >= 3 && eq(peaks(leaves[:3]), m["peaks_3"]), "checkpoint peaks differ")
	for _, v := range arr(d["salted_set_merkle_construction"]) {
		m := dict(v)
		c.put(str(m["id"]), masked(m), "masked set root or audit path differs")
	}
	for _, k := range []string{"smt256_fixed_depth", "smt256_multi_leaf"} {
		m := dict(d[k])
		kv := dict(m["kv"])
		s, ok := newsm(kv)
		if !ok {
			c.put(k, false, "malformed key-value map")
			continue
		}
		ok = m["root"] == hx(s.get(256, big.NewInt(0)))
		if k == "smt256_fixed_depth" {
			ok = ok && hx(s.defaults[0]) == str(m["D0"]) && hx(s.defaults[1]) == str(m["D1"]) && hx(s.defaults[256]) == str(m["D256_empty_root"])
			for _, q := range []string{"inclusion_proof", "absence_proof"} {
				c.put(k+"/"+q, s.check(dict(m[q]), kv), "SMT audit path differs")
			}
		} else {
			for i, q := range arr(m["proofs"]) {
				c.put(fmt.Sprintf("%s/proof/%d", k, i), s.check(dict(q), kv), "SMT audit path differs")
			}
		}
		c.put(k+"/root", ok, "SMT root or published defaults differ")
	}
	a := dict(d["auxpow_parent_is_auxpow_reject"])
	ep := checkPow(raw(a["header_hex"]), num(a["height"]), str(a["network"]), dict(a["auxpow"]), true)
	c.put("auxpow_parent_is_auxpow_reject", ep == "recursive AuxPoW parent", "wanted rejection specifically for a recursive AuxPoW parent; observed "+ep)
	return c
}

// VerifyBatch binds a directional batch path to both the item and trusted root.
func VerifyBatch(q obj, digest, root string) bool {
	return len(raw(root)) == 32 && q["leaf_digest"] == digest && proof(q, raw(root), 16)
}

// VerifySMT verifies compressed bottom-up siblings against the trusted root,
// without requiring the untrusted presenter to disclose the rest of the map.
func VerifySMT(q obj, key, root string) bool {
	b := raw(q["bitmap_hex"])
	if len(b) != 32 || q["root"] != root || q["key_str"] != key {
		return false
	}
	k := h([]byte(key))
	v := tag("seallink-smt-empty/1")
	d := v
	if q["state"] == "included" {
		val := raw(q["value"])
		if len(val) != 32 {
			return false
		}
		v = tag("seallink-smt-leaf/1", k, val)
	} else if q["state"] != "absent" || q["value"] != nil {
		return false
	}
	ss := arr(q["siblings"])
	j := 0
	for l := 0; l < 256; l++ {
		pos := 255 - l
		bit := byte(1 << uint(7-pos%8))
		sib := d
		if b[pos/8]&bit != 0 {
			if j >= len(ss) {
				return false
			}
			sib = raw(ss[j])
			j++
			if len(sib) != 32 || bytes.Equal(sib, d) {
				return false
			}
		}
		if k[pos/8]&bit == 0 {
			v = tag("seallink-smt-node/1", v, sib)
		} else {
			v = tag("seallink-smt-node/1", sib, v)
		}
		d = tag("seallink-smt-node/1", d, d)
	}
	return j == len(ss) && hx(v) == root
}
