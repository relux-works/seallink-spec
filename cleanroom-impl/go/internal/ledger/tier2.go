package ledger

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"sort"
	"strings"
)

func has(v any, x string) bool {
	switch ls := v.(type) {
	case []any:
		for _, s := range ls {
			if str(s) == x {
				return true
			}
		}
	case []string:
		for _, s := range ls {
			if s == x {
				return true
			}
		}
	}
	return false
}
func verifyHeaders(root string, i, p obj, display bool) (obj, map[int][]byte, bool) {
	network := str(p["network"])
	tc := dict(i["trusted_checkpoint"])
	workMin := num(i["minimum_chainwork"])
	now := num(i["current_time"])
	hh := arr(p["headers"])
	if len(hh) == 0 {
		return nil, nil, false
	}
	if tc != nil && wire.ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint", tc) != nil {
		return nil, nil, false
	}
	first := num(dict(hh[0])["height"])
	if network == "main" && (now < 0 || tc == nil && (first != 0 || workMin < 1)) {
		return nil, nil, false
	}
	byHeight := map[int][]byte{}
	var prev []byte
	times := []int{}
	epoch := -1
	work := new(big.Int)
	checkpoint := obj{}
	for j, x := range hh {
		m := dict(x)
		height := num(m["height"])
		b := raw(m["header_hex"])
		if len(b) != 80 || height < 0 {
			return nil, nil, false
		}
		hash := hx(reverse(sha2(b)))
		ts := int(binary.LittleEndian.Uint32(b[68:]))
		bits := binary.LittleEndian.Uint32(b[72:])
		hb := fmt.Sprintf("%08x", bits)
		powStatus := checkPow(b, height, network, dict(m["auxpow"]), display)
		if now >= 0 && ts > now+7200 || powStatus != "" && powStatus != auxIndexUnknown {
			return nil, nil, false
		}
		if j == 0 {
			epoch = ts
			if height == 0 && hash != str(p["genesis"]) {
				return nil, nil, false
			}
			if tc != nil {
				if num(tc["height"]) != height || tc["block_hash"] != hash || tc["nbits_hex"] != hb {
					return nil, nil, false
				}
				epoch = num(tc["epoch_start_time"])
				for _, v := range arr(tc["recent_11_times"]) {
					times = append(times, num(v))
				}
				if len(times) > 0 {
					if times[len(times)-1] != ts {
						return nil, nil, false
					}
					times = times[:len(times)-1]
				}
			}
		} else {
			if height != first+j || !bytes.Equal(b[4:36], sha2(prev)) {
				return nil, nil, false
			}
			if len(times) == 11 {
				tmp := append([]int(nil), times...)
				sort.Ints(tmp)
				if ts <= tmp[5] {
					return nil, nil, false
				}
			}
			old := binary.LittleEndian.Uint32(prev[72:])
			if height%2016 == 0 && network == "main" {
				old = retarget(old, int(binary.LittleEndian.Uint32(prev[68:]))-epoch)
				if ancestor(height+2016) == height-1 {
					epoch = int(binary.LittleEndian.Uint32(prev[68:]))
				} else {
					epoch = ts
				}
			}
			if bits != old {
				return nil, nil, false
			}
		}
		times = append(times, ts)
		if len(times) > 11 {
			times = times[1:]
		}
		target := compact(bits)
		if target.Sign() <= 0 {
			return nil, nil, false
		}
		w := new(big.Int).Div(new(big.Int).Lsh(big.NewInt(1), 256), new(big.Int).Add(target, big.NewInt(1)))
		work.Add(work, w)
		byHeight[height] = b
		prev = b
		checkpoint = obj{"height": height, "block_hash": hash, "nbits_hex": hb, "epoch_start_time": epoch, "recent_11_times": append([]int(nil), times...)}
	}
	if tc == nil && network == "main" && work.Cmp(big.NewInt(int64(workMin))) < 0 {
		return nil, nil, false
	}
	if q := dict(p["next_header_checkpoint"]); q != nil {
		c := obj{}
		for k, v := range checkpoint {
			if k != "recent_11_times" || q[k] != nil {
				c[k] = v
			}
		}
		if !eq(c, q) {
			return nil, nil, false
		}
		checkpoint = c
	}
	return checkpoint, byHeight, true
}

type nameStep struct {
	txid             string
	vout, height, ix int
	block            string
	auth             bool
	signer           obj
	trailing         string
	prevID           string
	prevN            int
	first            bool
	value            obj
	frames           []output
}

func checkStep(root string, pr obj, headers map[int][]byte, name string, encoding int) (r nameStep, ok bool) {
	b := raw(pr["block_header_hex"])
	r.height = num(pr["block_height"])
	r.ix = num(pr["tx_index"])
	r.block = str(pr["block_hash"])
	if len(b) != 80 || !bytes.Equal(headers[r.height], b) || r.block != hx(reverse(sha2(b))) {
		return
	}
	tb := raw(pr["tx_hex"])
	t, ok := readTx(tb)
	if !ok || !t.seg || t.ver != 0x7100 || t.strippedLen == 64 || len(tb) == 64 {
		return r, false
	}
	prev, ok := readTx(raw(pr["prevout_tx_hex"]))
	if !ok || prev.strippedLen == 64 {
		return r, false
	}
	cb, ok := readTx(raw(pr["coinbase_tx_hex"]))
	if !ok || cb.strippedLen == 64 || len(cb.vin) != 1 || !bytes.Equal(cb.vin[0].prev, make([]byte, 32)) || cb.vin[0].vout != 0xffffffff {
		return r, false
	}
	dep := len(arr(pr["coinbase_merkle_branch"]))
	if dep < 1 || r.ix < 1 {
		return r, false
	}
	for _, k := range []string{"txid_branch", "wtxid_branch", "wtxid_coinbase_branch"} {
		if len(arr(pr[k])) != dep {
			return r, false
		}
	}
	if !bytes.Equal(hashbranch(cb.id, arr(pr["coinbase_merkle_branch"]), 0, true, encoding&1 != 0), b[36:68]) || !bytes.Equal(hashbranch(t.id, arr(pr["txid_branch"]), r.ix, true, encoding&2 != 0), b[36:68]) {
		return r, false
	}
	if len(cb.vin[0].w) != 1 || len(cb.vin[0].w[0]) != 32 {
		return r, false
	}
	var commitment []byte
	for _, o := range cb.vout {
		if len(o.script) >= 38 && bytes.HasPrefix(o.script, []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}) {
			commitment = o.script[6:38]
		}
	}
	wt := hashbranch(t.wid, arr(pr["wtxid_branch"]), r.ix, true, encoding&4 != 0)
	if len(wt) != 32 || !bytes.Equal(wt, hashbranch(make([]byte, 32), arr(pr["wtxid_coinbase_branch"]), 0, true, encoding&8 != 0)) || !bytes.Equal(sha2(cat(wt, cb.vin[0].w[0])), commitment) {
		return r, false
	}
	var newName obj
	r.vout = -1
	for j, o := range t.vout {
		if len(o.script) > 0 && o.script[0] >= 0x51 && o.script[0] <= 0x53 {
			op, e := ParseName(o.script)
			if e != nil {
				return r, false
			}
			if op != nil {
				if op["name"] != name || newName != nil {
					return r, false
				}
				newName = op
				r.vout = j
			}
		}
		if len(o.script) >= 6 && bytes.Contains(o.script[:min(8, len(o.script))], []byte("SLNK")) && o.script[0] == 0x6a {
			r.frames = append(r.frames, o)
		}
	}
	if newName == nil {
		return r, false
	}
	r.trailing = str(newName["trailing_script_pubkey"])
	r.txid = hx(reverse(t.id))
	r.first = newName["op"] == "NAME_FIRSTUPDATE"
	val := str(newName["value"])
	if len(val) > 520 {
		return r, false
	}
	d := json.NewDecoder(strings.NewReader(val))
	d.UseNumber()
	if e := d.Decode(&r.value); e != nil {
		return r, false
	}
	jcs, e := wire.Canonical(r.value)
	if e != nil || string(jcs) != val || wire.ValidateSchema(root, "schemas/name-value.schema.json", r.value) != nil {
		return r, false
	}
	found := false
	for j, in := range t.vin {
		if !bytes.Equal(in.prev, prev.id) || uint64(in.vout) >= uint64(len(prev.vout)) {
			continue
		}
		o := prev.vout[in.vout]
		if len(o.script) == 0 || o.script[0] < 0x51 || o.script[0] > 0x53 {
			continue
		}
		before, e := ParseName(o.script)
		if e != nil {
			return r, false
		}
		if before == nil {
			continue
		}
		if found || len(in.script) != 0 {
			return r, false
		}
		found = true
		if r.first {
			if before["op"] != "NAME_NEW" || before["hash20"] != hx(h160(cat(raw(newName["rand"]), []byte(name)))) {
				return r, false
			}
		} else if before["op"] == "NAME_NEW" || before["name"] != name {
			return r, false
		}
		pol, all, ok := verifySpend(t, j, o)
		if !ok {
			return r, false
		}
		spk, _, e := Compile(pol)
		if e != nil || hx(spk) != str(before["trailing_script_pubkey"]) {
			return r, false
		}
		r.auth = all && hx(spk) == r.trailing
		r.signer = pol
		r.prevID = hx(reverse(in.prev))
		r.prevN = int(in.vout)
	}
	return r, found
}
func disjointRoles(value, pol obj) bool {
	seen := map[string]bool{}
	pins := map[string]bool{}
	add := func(x string) bool {
		if x == "" || seen[x] {
			return false
		}
		seen[x] = true
		return true
	}
	var keys []any
	if pol["kind"] == "key" {
		keys = []any{pol["pk"]}
	} else {
		keys = arr(pol["pks"])
	}
	for _, v := range keys {
		p := str(v)
		if len(p) != 66 || !add(p[2:]) {
			return false
		}
	}
	link := dict(value["link"])
	for _, r := range []string{"grant", "cred", "release", "notary"} {
		if v := link[r]; v != nil {
			var pin string
			if key := str(v); key != "" {
				if !add(key) {
					return false
				}
				b, e := wire.Canonical(obj{"m": 1, "pks": []any{key}})
				if e != nil {
					return false
				}
				pin = hx(h(b))
			} else {
				pin = str(dict(v)["p"])
			}
			if pin == "" || pins[pin] {
				return false
			}
			pins[pin] = true
		}
	}
	if v := value["nostr"]; v != nil {
		k := str(v)
		if k == "" {
			k = str(dict(dict(v)["names"])["_"])
		}
		if k != "" && !add(k) {
			return false
		}
	}
	return true
}
func tier2Candidate(root string, i, cfg obj, encoding int) protocol.Observation {
	reject := func() protocol.Observation { return protocol.Refuse("TICKET_PROOF_INVALID") }
	mods := cfg["enabled_modules"]
	if v := i["enabled_modules"]; v != nil {
		mods = v
	}
	if !has(mods, "artifact-notarization") {
		return protocol.Refuse("ACTION_UNSUPPORTED")
	}
	p := dict(i["page"])
	if e := wire.ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", p); e != nil {
		if e.Error() == "WIRE_MEMBER" {
			return protocol.Refuse("WIRE_MEMBER")
		}
		return protocol.Missing(e.Error())
	}
	pin := i["pinned_genesis"]
	if pin == nil {
		pin = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
	}
	net := str(p["network"])
	if net != "main" && net != "regtest" || p["network"] != i["pinned_network"] || p["genesis"] != pin || net == "main" && p["genesis"] != "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770" {
		return protocol.Refuse("CHAIN_MISMATCH")
	}
	cp, headers, ok := verifyHeaders(root, i, p, encoding&16 != 0)
	if !ok {
		return reject()
	}
	updates := arr(p["updates"])
	if len(updates) > num(p["limit"]) {
		return reject()
	}
	pol := dict(i["expected_owner_policy"])
	if pol["kind"] != "key" && pol["kind"] != "multisig" {
		return protocol.Refuse("CHAIN_SCRIPT_UNSUPPORTED")
	}
	spk, _, e := Compile(pol)
	if e != nil {
		return protocol.Refuse(e.Error())
	}
	if cursor := dict(p["cursor_owner_policy"]); cursor != nil && !eq(cursor, pol) {
		return reject()
	}
	d := 36000
	if net == "regtest" {
		d = 30
	}
	reg := dict(p["registration"])
	id := str(p["cursor_txid"])
	out := num(p["cursor_vout"])
	lastH := num(p["cursor_height"])
	hasCursor := id != ""
	if !hasCursor {
		id = str(reg["txid"])
		out = num(reg["vout"])
	}
	lastI := -1
	lastBlock := ""
	active := hx(spk)
	auth := []bool{}
	for j, x := range updates {
		r, ok := checkStep(root, dict(x), headers, str(p["name"]), encoding)
		if !ok {
			return reject()
		}
		if r.height < lastH || lastH >= 0 && r.height >= lastH+d || r.height == lastH && lastI >= 0 && (r.ix <= lastI || r.block != lastBlock) {
			return reject()
		}
		if r.first {
			if j != 0 || hasCursor || r.txid != id || r.vout != out || r.trailing != active {
				return reject()
			}
		} else {
			s, _, e := Compile(r.signer)
			if e != nil || hx(s) != active || r.prevID != id || r.prevN != out {
				return reject()
			}
			pol = r.signer
		}
		if r.auth {
			if !disjointRoles(r.value, pol) || len(r.frames) > 1 {
				return reject()
			}
			for _, o := range r.frames {
				f, e := Frame(o.script)
				if e != nil || f == nil || binary.LittleEndian.Uint64(o.value) != 0 || f["h_c"] != nil && num(f["h_c"]) > r.height {
					return reject()
				}
				if f["critical_scope"] != nil || f["action"] == "0x13" && i["allow_unresolved_voluntary_rebind"] != true {
					return protocol.Refuse("ORIGIN_STATUS_INCOMPLETE")
				}
			}
		}
		auth = append(auth, r.auth)
		id = r.txid
		out = r.vout
		lastH = r.height
		lastI = r.ix
		lastBlock = r.block
		if active != r.trailing {
			pol = nil
		}
		active = r.trailing
	}
	if lastH >= 0 && num(cp["height"]) >= lastH+d {
		return reject()
	}
	if q := dict(p["next_cursor"]); q != nil {
		if str(q["txid"]) != id || num(q["vout"]) != out || num(q["height"]) != lastH {
			return reject()
		}
		candidate := dict(q["owner_policy"])
		b, _, e := Compile(candidate)
		if e != nil || hx(b) != active {
			return reject()
		}
		pol = candidate
	}
	if final := dict(p["final_owner_policy"]); final != nil {
		b, _, e := Compile(final)
		if e != nil || hx(b) != active {
			return reject()
		}
		pol = final
	}
	for _, v := range arr(p["headers"]) {
		h := dict(v)
		if len(arr(dict(h["auxpow"])["chain_branch"])) > 0 {
			return protocol.Missing(auxIndexUnknown)
		}
	}
	r := protocol.Admit()
	r.Effects = obj{"owner_authored": auth, "next_header_checkpoint": cp, "next_cursor_owner_policy": pol, "final_owner_policy_is_none": pol == nil}
	return r
}

// Tier2 compares both plausible JSON encodings for each branch field. A
// published verdict never selects the representation used by the verifier.
func Tier2(root string, i, cfg obj) protocol.Observation {
	base := tier2Candidate(root, i, cfg, 31)
	p := dict(i["page"])
	bits := 0
	if len(arr(p["updates"])) > 0 {
		bits |= 15
	}
	for _, v := range arr(p["headers"]) {
		if len(arr(dict(dict(v)["auxpow"])["coinbase_branch"])) > 0 {
			bits |= 16
		}
	}
	for subset := bits; subset != 0; subset = (subset - 1) & bits {
		alt := tier2Candidate(root, i, cfg, 31^subset)
		if base.Verdict != alt.Verdict || base.Code != alt.Code || base.Incomplete != alt.Incomplete || !eq(base.Effects, alt.Effects) {
			return protocol.Missing("PROFILE-artifact §3: JSON Merkle sibling byte order changes the outcome")
		}
	}
	return base
}
