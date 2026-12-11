package seallink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
)

const badSPV = "TICKET_PROOF_INVALID"

type spvHeaders struct {
	byHeight   map[int64][]byte
	checkpoint M
	tip        int64
}

func compactTarget(bits uint32) *big.Int {
	exp := int(bits >> 24)
	mant := bits & 0x007fffff
	if bits&0x800000 != 0 || mant == 0 || exp > 34 || exp > 33 && mant > 0xff || exp > 32 && mant > 0xffff {
		return nil
	}
	n := new(big.Int).SetUint64(uint64(mant))
	if exp > 3 {
		n.Lsh(n, uint((exp-3)*8))
	} else {
		n.Rsh(n, uint((3-exp)*8))
	}
	if n.Sign() <= 0 {
		return nil
	}
	return n
}

func spvTarget(bits uint32, main bool) *big.Int {
	n := compactTarget(bits)
	lim := 255
	if main {
		lim = 224
	}
	if n == nil || n.BitLen() > lim {
		return nil
	}
	return n
}
func spvAux(header []byte, proof M, target *big.Int) bool {
	parent := strictHex(Str(proof["parent_header_hex"]), 80)
	if parent == nil {
		return false
	}
	version := binary.LittleEndian.Uint32(parent)
	if version&0x100 != 0 || version>>16 == 1 || littleInt(doubleSHA(parent)).Cmp(target) > 0 {
		return false
	}
	tx := parseSPVTx(strictHex(Str(proof["parent_coinbase_hex"]), -1))
	if tx == nil || !bytes.Equal(spvBranch(tx.txid, Arr(proof["coinbase_branch"]), 0), parent[36:68]) {
		return false
	}
	branch := Arr(proof["chain_branch"])
	sz, nonce := Int(proof["chain_merkle_size"]), Int(proof["chain_merkle_nonce"])
	if len(branch) > 30 || sz != int64(1)<<len(branch) || nonce < 0 || nonce > 0xffffffff {
		return false
	}
	slot := auxpowIndex(uint32(nonce), 1, uint32(sz))
	root := spvBranch(doubleSHA(header), branch, uint64(slot))
	if root == nil {
		return false
	}
	script := tx.in[0].script
	pos := bytes.Index(script, reverseBytes(root))
	if pos < 0 || len(script)-pos < 40 {
		return false
	}
	magic := []byte{0xfa, 0xbe, 0x6d, 0x6d}
	p := bytes.Index(script, magic)
	if p < 0 && pos > 20 || p >= 0 && (p+4 != pos || bytes.Contains(script[p+4:], magic)) {
		return false
	}
	return uint32(sz) == binary.LittleEndian.Uint32(script[pos+32:]) && uint32(nonce) == binary.LittleEndian.Uint32(script[pos+36:])
}
func verifyHeaders(page, in M, root string) (spvHeaders, string) {
	hdrs := spvHeaders{byHeight: map[int64][]byte{}}
	main := page["network"] == "main"
	tc := Obj(in["trusted_checkpoint"])
	clock, timeSet := in["current_time"]
	if main && (tc == nil || !timeSet || clock == nil) {
		return hdrs, badSPV
	}
	if tc != nil || in["trusted_checkpoint"] != nil {
		if code := ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint", in["trusted_checkpoint"]); code != "" {
			if code == "SCHEMA_UNAVAILABLE" {
				return hdrs, code
			}
			return hdrs, badSPV
		}
	}
	var times []int64
	for _, v := range Arr(tc["recent_11_times"]) {
		times = append(times, Int(v))
	}
	var prevHash []byte
	var prevBits uint32
	var prevTime int64
	epoch := Int(tc["epoch_start_time"])
	work := new(big.Int)
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	genesis := Str(in["pinned_genesis"])
	if genesis == "" {
		genesis = mainGenesis
	}
	for i, v := range Arr(page["headers"]) {
		h := Obj(v)
		height := Int(h["height"])
		b := strictHex(Str(h["header_hex"]), 80)
		if b == nil {
			return hdrs, badSPV
		}
		version := binary.LittleEndian.Uint32(b)
		time := int64(binary.LittleEndian.Uint32(b[68:72]))
		bits := binary.LittleEndian.Uint32(b[72:76])
		hash := doubleSHA(b)
		if i == 0 {
			if tc != nil {
				if Int(tc["height"]) != height || tc["block_hash"] != displayHash(hash) || tc["nbits_hex"] != fmt.Sprintf("%08x", bits) || len(times) != int(min(height+1, 11)) || times[len(times)-1] != time {
					return hdrs, badSPV
				}
				times = times[:len(times)-1]
			} else {
				if height != 0 {
					return hdrs, badSPV
				}
				epoch = time
			}
		} else {
			if height != hdrs.tip+1 || !bytes.Equal(prevHash, b[4:36]) {
				return hdrs, badSPV
			}
			if !main && height%2016 == 0 && time < prevTime-600 {
				return hdrs, badSPV
			}
			expected := prevBits
			if main && height%2016 == 0 {
				_, expected = mainRetarget(height, int64(prevBits), prevTime, epoch)
				epoch = time
				if height >= 18144 {
					epoch = prevTime
				}
			}
			if expected != bits {
				return hdrs, badSPV
			}
			med := slices.Clone(times)
			slices.Sort(med)
			if len(med) > 0 && time <= med[len(med)/2] {
				return hdrs, badSPV
			}
		}
		if timeSet && clock != nil && time > Int(clock)+7200 {
			return hdrs, badSPV
		}
		if height == 0 && (version != 1 || displayHash(hash) != genesis) {
			return hdrs, badSPV
		}
		if height > 0 && (!main || height >= 19200) && version>>16 != 1 {
			return hdrs, badSPV
		}
		base := version & 255
		if height > 0 && (!main || height >= 335000) && base < 4 || main && height >= 250000 && base < 3 {
			return hdrs, badSPV
		}
		target := spvTarget(bits, main)
		if target == nil {
			return hdrs, badSPV
		}
		if version&0x100 != 0 {
			if main && height < 19200 || version>>16 != 1 || !spvAux(b, Obj(h["auxpow"]), target) {
				return hdrs, badSPV
			}
		} else if littleInt(hash).Cmp(target) > 0 {
			return hdrs, badSPV
		}
		if i > 0 {
			work.Add(work, new(big.Int).Quo(two256, new(big.Int).Add(target, big.NewInt(1))))
		}
		hdrs.byHeight[height] = b
		hdrs.tip = height
		prevHash, prevBits, prevTime = hash, bits, time
		times = append(times, time)
		if len(times) > 11 {
			times = times[len(times)-11:]
		}
	}
	var hist []any
	for _, t := range times {
		hist = append(hist, t)
	}
	hdrs.checkpoint = M{"height": hdrs.tip, "block_hash": displayHash(prevHash), "nbits_hex": fmt.Sprintf("%08x", prevBits), "epoch_start_time": epoch, "recent_11_times": hist}
	if work.Cmp(big.NewInt(Int(in["minimum_chainwork"]))) < 0 {
		return hdrs, badSPV
	}
	if p, ok := page["next_header_checkpoint"]; ok && (!lEqual(p, hdrs.checkpoint) || len(hist) != int(min(hdrs.tip+1, 11))) {
		return hdrs, badSPV
	}
	return hdrs, ""
}
