package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"seallink.audit/go/internal/protocol"
	"sort"
	"strconv"
)

type checks []protocol.Check

func (c *checks) put(id string, ok bool, detail string) {
	var e error
	if !ok {
		e = fmt.Errorf("%s", detail)
	}
	*c = append(*c, protocol.Check{ID: id, Err: e})
}
func errCode(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
func node(l, r []byte) []byte { return tag("seallink-merkle-node/1", l, r) }
func leaf(d []byte) []byte    { return tag("seallink-merkle-leaf/1", d) }
func proof(q obj, root []byte, bound int) bool {
	d := raw(q["leaf_digest"])
	if len(d) != 32 || !bytes.Equal(raw(q["root"]), root) || len(arr(q["steps"])) > bound {
		return false
	}
	v := leaf(d)
	for _, s := range arr(q["steps"]) {
		m := dict(s)
		b := raw(m["hash"])
		if len(b) != 32 {
			return false
		}
		switch str(m["side"]) {
		case "L":
			v = node(b, v)
		case "R":
			v = node(v, b)
		default:
			return false
		}
	}
	return bytes.Equal(root, v)
}
func batch(ds []any) ([]string, []byte) {
	seen := map[string]bool{}
	var sorted []string
	for _, s := range ds {
		b := raw(s)
		if len(b) != 32 {
			return nil, nil
		}
		d := hx(b)
		if !seen[d] {
			sorted = append(sorted, d)
			seen[d] = true
		}
	}
	if len(sorted) == 0 || len(sorted) > 65536 {
		return nil, nil
	}
	sort.Strings(sorted)
	xs := make([][]byte, len(sorted))
	for i, s := range sorted {
		xs[i] = leaf(raw(s))
	}
	for len(xs) > 1 {
		ys := [][]byte{}
		for i := 0; i < len(xs); i += 2 {
			v := xs[i]
			if i+1 < len(xs) {
				v = node(v, xs[i+1])
			}
			ys = append(ys, v)
		}
		xs = ys
	}
	return sorted, xs[0]
}
func compact(bits uint32) *big.Int {
	size := bits >> 24
	x := big.NewInt(int64(bits & 0x7fffff))
	if bits&0x800000 != 0 {
		return big.NewInt(-1)
	}
	if size <= 3 {
		return x.Rsh(x, uint(8*(3-size)))
	}
	return x.Lsh(x, uint(8*(size-3)))
}
func toBits(x *big.Int) uint32 {
	size := (x.BitLen() + 7) / 8
	m := new(big.Int).Set(x)
	if size <= 3 {
		m.Lsh(m, uint(8*(3-size)))
	} else {
		m.Rsh(m, uint(8*(size-3)))
	}
	v := uint32(m.Uint64())
	if v&0x800000 != 0 {
		v >>= 8
		size++
	}
	return uint32(size)<<24 | v
}
func ancestor(height int) int {
	if height%2016 != 0 || height < 2016 {
		return -1
	}
	if height > 2016 && height-1 >= 19200 {
		return height - 2017
	}
	return height - 2016
}
func retarget(prev uint32, delta int) uint32 {
	if delta < 302400 {
		delta = 302400
	}
	if delta > 4838400 {
		delta = 4838400
	}
	t := compact(prev)
	t.Mul(t, big.NewInt(int64(delta)))
	t.Div(t, big.NewInt(1209600))
	lim := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 224), big.NewInt(1))
	if t.Cmp(lim) > 0 {
		t = lim
	}
	return toBits(t)
}
func le32(x uint32) []byte { v := make([]byte, 4); binary.LittleEndian.PutUint32(v, x); return v }
func be64(x uint64) []byte { v := make([]byte, 8); binary.BigEndian.PutUint64(v, x); return v }
func Suite(root string, d obj) []protocol.Check {
	var c checks
	for _, group := range []string{"script_policies", "bip68_csv_golden"} {
		for _, v := range arr(d[group]) {
			m := dict(v)
			s, w, e := Compile(dict(m["policy"]))
			ok := e == nil && hx(s) == str(m["script_pubkey_hex"]) && hx(w) == str(m["witness_script_hex"])
			if group == "bip68_csv_golden" {
				ok = ok && hx(scriptNum(num(m["delay_blocks"]))) == str(m["script_int_hex"])
			} else {
				ok = ok && len(s) == num(m["script_pubkey_bytes"])
			}
			c.put(str(m["id"]), ok, "policy byte compilation differs: "+errCode(e))
		}
	}
	for _, g := range []string{"positive", "negative"} {
		for _, v := range arr(dict(d["namecoin_prefix_scripts"])[g]) {
			m := dict(v)
			out, e := ParseName(raw(m["script_hex"]))
			c.put(str(m["id"]), g == "positive" && e == nil && eq(out, m["parsed"]) || g == "negative" && errCode(e) == str(m["expected_refusal"]), "name prefix parse mismatch")
		}
	}
	for _, g := range []string{"opreturn_frames", "opreturn_criticality", "opreturn_negative", "opreturn_ignored"} {
		for _, v := range arr(d[g]) {
			m := dict(v)
			b := raw(m["script_hex"])
			out, e := Frame(b)
			ok := false
			switch g {
			case "opreturn_negative":
				ok = errCode(e) == str(m["expected_refusal"])
			case "opreturn_ignored":
				ok = e == nil && out == nil
			default:
				ok = e == nil && eq(m["decoded"], out)
				if g == "opreturn_frames" {
					ok = ok && len(b) == num(m["script_bytes"]) && out["action"] == m["action"]
				}
			}
			c.put(str(m["id"]), ok, "frame decode mismatch")
		}
	}
	x := dict(d["cpfp_anchor"])
	p2a := []byte{0x51, 2, 0x4e, 0x73}
	parse, e := ParseName(p2a)
	c.put("cpfp_anchor", e == nil && parse == nil && hx(p2a) == str(x["p2a_script_pubkey_hex"]) && num(x["p2a_bytes"]) == len(p2a) && num(x["p2a_dust_floor_base_units"]) == 240 && num(x["nc28_minrelaytxfee_base_units_per_kvb"]) == 100000 && num(x["truc_version"]) == 3 && str(x["forbidden_bare_op_true_hex"]) == "51", "P2A binding facts differ")
	x = dict(d["merkle_batch_0x02"])
	s, rt := batch(arr(x["unsorted_input_digests"]))
	f, e := Frame(raw(x["opreturn_hex"]))
	c.put("merkle_batch_0x02/root", e == nil && eq(s, x["sorted_digests"]) && hx(rt) == str(x["merkle_root"]) && f["commitment"] == hx(rt) && f["action"] == "0x02", "batch root or frame differs")
	for i, v := range arr(x["proofs"]) {
		c.put(fmt.Sprintf("merkle_batch_0x02/proof/%d", i), proof(dict(v), rt, 16), "proof failed")
	}
	c.put("merkle_batch_0x02/negative", !proof(dict(x["negative_tampered_proof"]), rt, 16), "altered proof accepted")
	for _, v := range arr(dict(d["namecoin_consensus_retargets"])["mainnet_archival"]) {
		m := dict(v)
		height := num(m["height"])
		n, e := strconv.ParseUint(str(m["prev_bits_hex"]), 16, 32)
		bits := retarget(uint32(n), num(m["prev_block_time"])-num(m["epoch_start_time"]))
		c.put(fmt.Sprintf("retarget/%d", height), e == nil && ancestor(height) == num(m["ancestor_height"]) && fmt.Sprintf("%08x", bits) == str(m["expected_next_bits_hex"]), "retarget or ancestor mismatch")
	}
	return c
}
