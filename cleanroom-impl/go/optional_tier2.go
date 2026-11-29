package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
)

func optCompact(bits uint32) *big.Int {
	n := new(big.Int).SetUint64(uint64(bits & 0x007fffff))
	exp := bits >> 24
	if bits&0x00800000 != 0 {
		return new(big.Int)
	}
	if exp >= 3 {
		return n.Lsh(n, uint(8*(exp-3)))
	}
	return n.Rsh(n, uint(8*(3-exp)))
}

type optHeaderChain struct {
	raw  map[int64][]byte
	tip  int64
	next optMap
}

func optHeaders(i, p optMap) (optHeaderChain, bool) {
	out := optHeaderChain{raw: map[int64][]byte{}}
	net := optString(p["network"])
	cp := optObj(i["trusted_checkpoint"])
	if cp != nil && !schemaValid("schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint", cp) {
		return out, false
	}
	now := optInt(i["current_time"])
	minimum := new(big.Int)
	if i["minimum_chainwork"] != nil {
		if _, ok := minimum.SetString(fmt.Sprint(i["minimum_chainwork"]), 10); !ok || minimum.Sign() < 0 {
			return out, false
		}
	}
	if net == "main" && (now < 0 || (cp == nil && minimum.Sign() == 0)) {
		return out, false
	}
	var previous []byte
	var lastBits uint32
	var lastTime, epoch int64
	times := []any{}
	stamps := map[int64]int64{}
	work := new(big.Int)
	for j, it := range optList(p["headers"]) {
		h := optObj(it)
		height := optInt(h["height"])
		raw := optHex(h["header_hex"])
		if len(raw) != 80 {
			return out, false
		}
		hash := ledgerSHA256d(raw)
		hashText := optEnc(ledgerReverse(hash))
		bits := binary.LittleEndian.Uint32(raw[72:76])
		stamp := int64(binary.LittleEndian.Uint32(raw[68:72]))
		if j == 0 {
			epoch = stamp
			if net == "main" && cp == nil && height != 0 {
				return out, false
			}
			if cp != nil {
				if optInt(cp["height"]) != height || cp["block_hash"] != hashText || cp["nbits_hex"] != fmt.Sprintf("%08x", bits) {
					return out, false
				}
				epoch = optInt(cp["epoch_start_time"])
				times = append([]any{}, optList(cp["recent_11_times"])...)
				if len(times) > 0 {
					if optInt(times[len(times)-1]) != stamp {
						return out, false
					}
					times = times[:len(times)-1]
				}
			}
		} else {
			if height != out.tip+1 || !bytes.Equal(raw[4:36], previous) {
				return out, false
			}
			first := epoch
			if height%2016 == 0 && net == "main" {
				if s, ok := stamps[int64(ledgerRetargetAncestor(uint64(height)))]; ok {
					first = s
				}
			}
			if ledgerNextBits(lastBits, uint64(height), first, lastTime, net) != bits {
				return out, false
			}
		}
		if height == 0 {
			if hashText != p["genesis"] {
				return out, false
			}
		} else if !ledgerAuxpow(optString(h["header_hex"]), optObj(h["auxpow"]), uint64(height), net) {
			return out, false
		}
		if now >= 0 && stamp > now+7200 {
			return out, false
		}
		if len(times) >= 11 {
			window := make([]int64, 11)
			for k, v := range times[len(times)-11:] {
				window[k] = optInt(v)
			}
			sort.Slice(window, func(a, b int) bool { return window[a] < window[b] })
			if stamp <= window[5] {
				return out, false
			}
		}
		target := optCompact(bits)
		if target.Sign() == 0 {
			return out, false
		}
		den := new(big.Int).Add(target, big.NewInt(1))
		work.Add(work, new(big.Int).Div(new(big.Int).Lsh(big.NewInt(1), 256), den))
		if height%2016 == 0 {
			if net == "main" && ledgerRetargetAncestor(uint64(height)+2016) < uint64(height) {
				// When the new epoch starts at the supplied checkpoint, its
				// trusted epoch reference already contains the preceding time.
				if j > 0 {
					epoch = lastTime
				}
			} else {
				epoch = stamp
			}
		}
		times = append(times, optNum(stamp))
		if len(times) > 11 {
			times = times[len(times)-11:]
		}
		out.raw[height] = raw
		out.tip = height
		stamps[height] = stamp
		previous = hash
		lastTime = stamp
		lastBits = bits
	}
	if len(out.raw) == 0 || work.Cmp(minimum) < 0 {
		return out, false
	}
	out.next = optMap{"height": optNum(out.tip), "block_hash": optEnc(ledgerReverse(previous)), "nbits_hex": fmt.Sprintf("%08x", lastBits), "epoch_start_time": optNum(epoch), "recent_11_times": times}
	if v := optObj(p["next_header_checkpoint"]); v != nil {
		cand := optCopy(out.next)
		if _, ok := v["recent_11_times"]; !ok {
			delete(cand, "recent_11_times")
		}
		if !optEqual(cand, v) {
			return out, false
		}
	}
	return out, true
}

func optPut32(b *bytes.Buffer, n uint32) {
	var v [4]byte
	binary.LittleEndian.PutUint32(v[:], n)
	b.Write(v[:])
}
func optPut64(b *bytes.Buffer, n uint64) {
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], n)
	b.Write(v[:])
}
func optVarBytes(b *bytes.Buffer, p []byte) {
	n := len(p)
	switch {
	case n < 253:
		b.WriteByte(byte(n))
	case n <= 65535:
		b.WriteByte(253)
		b.WriteByte(byte(n))
		b.WriteByte(byte(n >> 8))
	default:
		b.WriteByte(254)
		optPut32(b, uint32(n))
	}
	b.Write(p)
}
func optBIP143(tx *ledgerTx, inIdx int, code []byte, value int64, hashtype byte) []byte {
	var prev, seq, outs, pre bytes.Buffer
	z := make([]byte, 32)
	base := hashtype & 31
	hasPrev := hashtype&0x80 == 0
	hasSeq := hasPrev && base != 2 && base != 3
	for _, in := range tx.Inputs {
		prev.Write(in.PrevHash)
		optPut32(&prev, in.Index)
		optPut32(&seq, in.Sequence)
	}
	for j, o := range tx.Outputs {
		if base != 2 && (base != 3 || inIdx == j) {
			optPut64(&outs, uint64(o.Value))
			optVarBytes(&outs, o.Script)
		}
	}
	optPut32(&pre, uint32(tx.Version))
	if hasPrev {
		pre.Write(ledgerSHA256d(prev.Bytes()))
	} else {
		pre.Write(z)
	}
	if hasSeq {
		pre.Write(ledgerSHA256d(seq.Bytes()))
	} else {
		pre.Write(z)
	}
	in := tx.Inputs[inIdx]
	pre.Write(in.PrevHash)
	optPut32(&pre, in.Index)
	optVarBytes(&pre, code)
	optPut64(&pre, uint64(value))
	optPut32(&pre, in.Sequence)
	if base != 2 && (base != 3 || inIdx < len(tx.Outputs)) {
		pre.Write(ledgerSHA256d(outs.Bytes()))
	} else {
		pre.Write(z)
	}
	optPut32(&pre, tx.Locktime)
	optPut32(&pre, uint32(hashtype))
	return ledgerSHA256d(pre.Bytes())
}
func optWitnessPolicy(spk []byte, wit [][]byte) optMap {
	if len(spk) == 22 && len(wit) == 2 {
		return optMap{"kind": "key", "pk": optEnc(wit[1])}
	}
	if len(spk) != 34 || len(wit) < 3 {
		return nil
	}
	scr := wit[len(wit)-1]
	if len(scr) < 37 || scr[len(scr)-1] != 0xae || (len(scr)-3)%34 != 0 {
		return nil
	}
	n := (len(scr) - 3) / 34
	m := int(scr[0]) - 80
	if n > 15 || m < 1 || m > n || int(scr[len(scr)-2]) != 80+n || m != len(wit)-2 || len(wit[0]) != 0 {
		return nil
	}
	keys := []any{}
	for j := 0; j < n; j++ {
		at := 1 + j*34
		if scr[at] != 33 {
			return nil
		}
		keys = append(keys, optEnc(scr[at+1:at+34]))
	}
	return optMap{"kind": "multisig", "m": optNum(int64(m)), "pks": keys}
}
func optWitness(tx *ledgerTx, idx int, prev ledgerOutput, spk []byte) (optMap, bool, bool) {
	wit := tx.Inputs[idx].Witness
	policy := optWitnessPolicy(spk, wit)
	if policy == nil {
		return nil, false, false
	}
	compiled, redeem, s := ledgerCompile(policy)
	if s != "" || !bytes.Equal(compiled, spk) {
		return nil, false, false
	}
	var keys, sigs [][]byte
	var code []byte
	if policy["kind"] == "key" {
		keys = [][]byte{wit[1]}
		sigs = wit[:1]
		code = append([]byte{0x76, 0xa9, 20}, spk[2:]...)
		code = append(code, 0x88, 0xac)
	} else {
		code = redeem
		if !bytes.Equal(code, wit[len(wit)-1]) {
			return nil, false, false
		}
		for _, k := range optList(policy["pks"]) {
			keys = append(keys, optHex(k))
		}
		sigs = wit[1 : len(wit)-1]
	}
	next := 0
	all := true
	for _, sig := range sigs {
		if len(sig) < 2 {
			return nil, false, false
		}
		typ := sig[len(sig)-1]
		all = all && typ == 1
		digest := optBIP143(tx, idx, code, prev.Value, typ)
		matched := false
		for next < len(keys) {
			key := keys[next]
			next++
			if cryptoLedgerECDSA(key, digest, sig[:len(sig)-1]) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, false, false
		}
	}
	return policy, all, true
}
func optWitnessTrees(u optMap, header []byte, tx, coin *ledgerTx) bool {
	if len(header) != 80 || len(coin.Inputs) != 1 {
		return false
	}
	c := coin.Inputs[0]
	if c.Index != 0xffffffff || !bytes.Equal(c.PrevHash, make([]byte, 32)) || len(c.Witness) != 1 || len(c.Witness[0]) != 32 {
		return false
	}
	d := len(optList(u["coinbase_merkle_branch"]))
	ix := optInt(u["tx_index"])
	if d < 1 || ix <= 0 || ix >= 1<<d {
		return false
	}
	fold := func(key string, leaf []byte, index uint32) []byte {
		branch := optList(u[key])
		if len(branch) != d {
			return nil
		}
		cur := leaf
		for _, v := range branch {
			sibling := ledgerReverse(optHex(v))
			if len(sibling) != 32 {
				return nil
			}
			if index&1 != 0 {
				if bytes.Equal(cur, sibling) {
					return nil
				}
				cur = ledgerSHA256d(append(sibling, cur...))
			} else {
				cur = ledgerSHA256d(append(append([]byte{}, cur...), sibling...))
			}
			index >>= 1
		}
		if index != 0 {
			return nil
		}
		return cur
	}
	if !bytes.Equal(fold("coinbase_merkle_branch", ledgerSHA256d(coin.Stripped), 0), header[36:68]) || !bytes.Equal(fold("txid_branch", ledgerSHA256d(tx.Stripped), uint32(ix)), header[36:68]) {
		return false
	}
	w := fold("wtxid_branch", ledgerSHA256d(tx.Raw), uint32(ix))
	if len(w) != 32 || !bytes.Equal(w, fold("wtxid_coinbase_branch", make([]byte, 32), 0)) {
		return false
	}
	var commitment []byte
	for _, o := range coin.Outputs {
		if len(o.Script) >= 38 && bytes.Equal(o.Script[:6], []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}) {
			commitment = o.Script[6:38]
		}
	}
	return bytes.Equal(commitment, ledgerSHA256d(append(w, c.Witness[0]...)))
}

func optDisjoint(value, owner optMap) bool {
	keys := map[string]bool{}
	pins := map[string]bool{}
	add := func(k string) bool {
		if len(k) == 66 {
			k = k[2:]
		}
		if len(k) != 64 || keys[k] {
			return false
		}
		keys[k] = true
		return true
	}
	if owner["kind"] == "key" {
		if !add(optString(owner["pk"])) {
			return false
		}
	} else {
		for _, k := range optList(owner["pks"]) {
			if !add(optString(k)) {
				return false
			}
		}
	}
	link := optObj(value["link"])
	for _, r := range []string{"cred", "notary", "release", "grant"} {
		if v, ok := link[r]; ok {
			if s, is := v.(string); is {
				if !add(s) {
					return false
				}
			} else {
				h := optString(optObj(v)["p"])
				if h == "" || pins[h] {
					return false
				}
				pins[h] = true
			}
		}
	}
	if v := value["nostr"]; v != nil {
		k := optString(v)
		if k == "" {
			k = optString(optObj(optObj(v)["names"])["_"])
		}
		if k != "" && !add(k) {
			return false
		}
	}
	for k := range keys {
		if pins[optHash(optMap{"m": optNum(1), "pks": []any{k}})] {
			return false
		}
	}
	return true
}

type optCursor struct {
	txid          string
	index, height int64
	script        []byte
	policy        optMap
}

func optTier2(i optMap) string {
	p := optObj(i["page"])
	if s := optWire(i, p); s != "" {
		return s
	}
	if !optNet(i, p) || (p["network"] != "main" && p["network"] != "regtest") {
		return "CHAIN_MISMATCH"
	}
	updates := optList(p["updates"])
	policy := optObj(i["expected_owner_policy"])
	if policy["kind"] == "branch" {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	script, _, s := ledgerCompile(policy)
	if s != "" {
		return s
	}
	if v := p["cursor_owner_policy"]; v != nil && !optEqual(v, policy) {
		return optBadProof
	}
	headers, ok := optHeaders(i, p)
	if !ok || int64(len(updates)) > optInt(p["limit"]) {
		return optBadProof
	}
	reg := optObj(p["registration"])
	cursor := optCursor{optString(reg["txid"]), optInt(reg["vout"]), -1, script, policy}
	if p["cursor_txid"] != nil {
		cursor.txid = optString(p["cursor_txid"])
		cursor.index = optInt(p["cursor_vout"])
		cursor.height = optInt(p["cursor_height"])
	}
	expiry := int64(36000)
	if p["network"] == "regtest" {
		expiry = 30
	}
	auths := []any{}
	lastIndex := int64(-1)
	for j, v := range updates {
		u := optObj(v)
		h := optInt(u["block_height"])
		ix := optInt(u["tx_index"])
		header := headers.raw[h]
		if len(header) != 80 || !bytes.Equal(header, optHex(u["block_header_hex"])) || optEnc(ledgerReverse(ledgerSHA256d(header))) != u["block_hash"] {
			return optBadProof
		}
		if cursor.height >= 0 && (h < cursor.height || h >= cursor.height+expiry || (h == cursor.height && ix <= lastIndex)) {
			return optBadProof
		}
		tx, ok := ledgerParseTx(optHex(u["tx_hex"]))
		if !ok {
			return optBadProof
		}
		prev, ok := ledgerParseTx(optHex(u["prevout_tx_hex"]))
		if !ok {
			return optBadProof
		}
		cb, ok := ledgerParseTx(optHex(u["coinbase_tx_hex"]))
		if !ok {
			return optBadProof
		}
		if len(tx.Stripped) == 64 || len(tx.Raw) == 64 || len(prev.Stripped) == 64 || len(cb.Stripped) == 64 || len(tx.Raw) < 6 || tx.Raw[4] != 0 || tx.Raw[5] != 1 || tx.Version != 0x7100 || !optWitnessTrees(u, header, tx, cb) {
			return optBadProof
		}
		var out optMap
		outIdx := int64(-1)
		for k, o := range tx.Outputs {
			nm, s := ledgerName(o.Script)
			if s != "" {
				return optBadProof
			}
			if nm != nil {
				if nm["name"] != p["name"] || out != nil {
					return optBadProof
				}
				out = nm
				outIdx = int64(k)
			}
		}
		if out == nil {
			return optBadProof
		}
		txid := optEnc(ledgerReverse(ledgerSHA256d(tx.Stripped)))
		prevhash := ledgerSHA256d(prev.Stripped)
		pub := optHex(out["trailing_script_pubkey"])
		first := out["op"] == "NAME_FIRSTUPDATE"
		if first && (j != 0 || p["cursor_txid"] != nil || reg["txid"] != txid || optInt(reg["vout"]) != outIdx || !bytes.Equal(pub, cursor.script)) {
			return optBadProof
		}
		if !first && out["op"] != "NAME_UPDATE" {
			return optBadProof
		}
		matched := false
		var owner optMap
		var all bool
		for k, in := range tx.Inputs {
			if !bytes.Equal(in.PrevHash, prevhash) || int64(in.Index) >= int64(len(prev.Outputs)) {
				continue
			}
			prevout := prev.Outputs[in.Index]
			src, code := ledgerName(prevout.Script)
			if src == nil || code != "" {
				continue
			}
			trailing := optHex(src["trailing_script_pubkey"])
			if first {
				if src["op"] != "NAME_NEW" || optEnc(ledgerHash160(append(optHex(out["rand"]), []byte(optString(out["name"]))...))) != src["hash20"] {
					continue
				}
			} else {
				if src["name"] != p["name"] || optEnc(ledgerReverse(prevhash)) != cursor.txid || int64(in.Index) != cursor.index || !bytes.Equal(trailing, cursor.script) {
					continue
				}
			}
			if len(in.Script) != 0 || matched {
				return optBadProof
			}
			owner, all, ok = optWitness(tx, k, prevout, trailing)
			if !ok {
				return optBadProof
			}
			matched = true
		}
		if !matched {
			return optBadProof
		}
		spk, _, _ := ledgerCompile(owner)
		auth := all && bytes.Equal(spk, pub)
		auths = append(auths, auth)
		val := []byte(optString(out["value"]))
		obj, code := wireParse(val)
		if len(val) > 520 || code != "" || !schemaValid("schemas/name-value.schema.json", obj) || (auth && !optDisjoint(obj, owner)) {
			return optBadProof
		}
		for _, o := range tx.Outputs {
			height := uint64(h)
			frame, err := ledgerFrame(o.Script, o.Value, &height)
			if err != "" {
				if err == "ORIGIN_STATUS_INCOMPLETE" && auth {
					return err
				}
				if err != "ORIGIN_STATUS_INCOMPLETE" {
					return optBadProof
				}
			}
			if auth && frame != nil {
				action := optString(frame["action"])
				if action == "0x13" && i["allow_unresolved_voluntary_rebind"] != true || action >= "0x15" && action <= "0x1f" {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
			}
		}
		cursor = optCursor{txid, outIdx, h, pub, nil}
		if bytes.Equal(pub, spk) {
			cursor.policy = owner
		} else if first {
			cursor.policy = policy
		}
		lastIndex = ix
	}
	if cursor.height >= 0 && headers.tip >= cursor.height+expiry {
		return optBadProof
	}
	next := optObj(p["next_cursor"])
	if next != nil {
		if next["txid"] != cursor.txid || optInt(next["vout"]) != cursor.index || optInt(next["height"]) != cursor.height {
			return optBadProof
		}
	}
	reveal := optObj(p["final_owner_policy"])
	if next != nil {
		reveal = optObj(next["owner_policy"])
	}
	if reveal != nil {
		got, _, code := ledgerCompile(reveal)
		if code != "" || !bytes.Equal(got, cursor.script) {
			return optBadProof
		}
		cursor.policy = reveal
	}
	if !optCompare(i, "expect_owner_authored", auths) || !optCompare(i, "expect_next_cursor_owner_policy", cursor.policy) || !optCompare(i, "expect_final_owner_policy_is_none", cursor.policy == nil) {
		return "HARNESS_ASSERTION_FAILED"
	}
	if want := optObj(i["expect_next_header_checkpoint"]); want != nil {
		cp := optCopy(headers.next)
		if want["recent_11_times"] == nil {
			delete(cp, "recent_11_times")
		}
		return optPost(optEqual(cp, want))
	}
	return "ADMIT"
}
