// Package seallink implements SealLink draft.17 conformance operations.
package seallink

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"reflect"
	"strconv"
	"strings"
)

const originIncomplete = "ORIGIN_STATUS_INCOMPLETE"
const bindingInvalid = "ORIGIN_BINDING_INVALID"

type bindingPoint struct {
	Tx string
	N  int64
}

func originPoint(v any) bindingPoint {
	m := Obj(v)
	if _, ok := m["vout"]; !ok {
		return bindingPoint{"", -1}
	}
	return bindingPoint{Str(m["txid"]), Int(m["vout"])}
}

func originScriptHex(pol any) string {
	b, _, code := CompilePolicy(Obj(pol))
	if code != "" {
		return ""
	}
	return hex.EncodeToString(b)
}

func originHistoryScript(u M) (M, string) {
	b, err := hex.DecodeString(Str(u["output_script_hex"]))
	if err != nil {
		return nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	return ParseNameScript(b)
}

func originLink(u M) (M, string) {
	p, code := originHistoryScript(u)
	if code != "" {
		return nil, code
	}
	var fields M
	if err := json.Unmarshal([]byte(Str(p["value"])), &fields); err != nil {
		return nil, bindingInvalid
	}
	return Obj(fields["link"]), ""
}

func originOutput(chain M, p bindingPoint) M {
	tx := Obj(Obj(chain["txs"])[p.Tx])
	return Obj(Obj(tx["outputs"])[strconv.FormatInt(p.N, 10)])
}

func originSpends(tx M, p bindingPoint) bool {
	for _, arg := range Arr(tx["inputs"]) {
		i := Obj(arg)
		n, ok := i["prev_vout"]
		if ok && Str(i["prev_txid"]) == p.Tx && Int(n) == p.N {
			return true
		}
	}
	return false
}

type originLine struct {
	name string
	obj  M
	reg  bindingPoint
}

func (l originLine) updates() []any { return Arr(l.obj["updates"]) }
func (l originLine) first() M {
	u := l.updates()
	if len(u) == 0 {
		return nil
	}
	return Obj(u[0])
}
func (l originLine) complete(h int64) bool {
	if k, ok := l.obj["first_error_height"]; ok {
		return Int(k) > h
	}
	return l.obj["history_truncated"] != true
}
func originLines(chain M) map[bindingPoint]originLine {
	lines := map[bindingPoint]originLine{}
	add := func(n string, v any) {
		m := Obj(v)
		p := originPoint(m["registration"])
		if p.Tx != "" {
			lines[p] = originLine{n, m, p}
		}
	}
	for n, v := range Obj(chain["name_registrations"]) {
		for _, r := range Arr(v) {
			add(n, r)
		}
	}
	for n, v := range Obj(chain["names"]) {
		add(n, v)
	}
	return lines
}
func originAuthor(u, prev M) bool {
	if prev == nil {
		return u["op"] == "NAME_FIRSTUPDATE" && u["firstupdate_self_funded"] == true
	}
	input := Obj(u["prev_input"])
	s := Arr(input["sighash_bytes"])
	if len(s) == 0 || originPoint(input) != originPoint(prev) || !reflect.DeepEqual(input["witness_policy"], prev["owner_policy"]) || !reflect.DeepEqual(u["owner_policy"], prev["owner_policy"]) {
		return false
	}
	for _, x := range s {
		if Int(x) != 1 {
			return false
		}
	}
	p, code := originHistoryScript(u)
	return code == "" && Str(p["trailing_script_pubkey"]) != "" && Str(p["trailing_script_pubkey"]) == originScriptHex(u["owner_policy"])
}

type originBinding struct {
	id  string
	seq int64
	reg bindingPoint
	// The tuple is ledger-derived. A voluntary disclosure is consulted only
	// for live admission and never when looking up a recovery predecessor.
	candidate *rebindProposal
}
type rebindProposal struct {
	start, deadline int64
	target          originBinding
	previous        originBinding
	tx              M
	prev            M
	body            M
	recovery        bool
}
type originWalk struct {
	scope, bundle, chain, nr       M
	root                           string
	modules                        []string
	lines                          map[bindingPoint]originLine
	active                         originBinding
	pending                        *rebindProposal
	seal                           bindingPoint
	recoveryScript                 string
	seen                           map[bindingPoint]bool
	rebindOutcome, recoveryOutcome string
	burned                         bool
	maxHistory                     int64
}

func (w *originWalk) targetBinding(b M) bool {
	return b["type"] == "seallink-name-binding/1" && b["origin_id"] == w.scope["origin_id"] && b["network"] == w.scope["network"] && b["genesis"] == w.scope["genesis"]
}

// A voluntary proposal's admissible registration is encoded in the frame,
// independently of any assertion made by the person presenting the JSON.
func (w *originWalk) propose13(f, tx, prev M, h int64) string {
	if w.pending != nil {
		return ""
	}
	if w.active.candidate != nil {
		if r := w.voluntaryAdmission(w.active.candidate, h); r != "" {
			return ""
		}
	}
	dst := bindingPoint{Str(f["b2_reg_txid"]), Int(f["b2_reg_vout"])}
	delay := Int(f["delay_blocks"])
	l := w.lines[dst]
	first := l.first()
	minD := max(int64(144), Int(w.nr["delay_blocks"]))
	if first == nil || Str(first["op"]) != "NAME_FIRSTUPDATE" || originPoint(first) != dst || Int(first["confirmed_height"]) > h || delay < minD || delay > 35000 || w.seen[dst] {
		w.rebindOutcome = "rejected"
		return ""
	}
	if !l.complete(h) {
		return originIncomplete
	}
	p := &rebindProposal{start: h, deadline: h + delay, previous: w.active, tx: tx, prev: prev}
	p.target = originBinding{id: Str(f["commitment"]), seq: w.active.seq + 1, reg: dst}
	w.pending = p
	return ""
}

func (w *originWalk) disclosure(p *rebindProposal) M {
	for _, v := range Arr(w.bundle["voluntary_rebind_bindings"]) {
		b := Obj(v)
		if objectSHA(b) == p.target.id {
			return b
		}
	}
	return nil
}

func (w *originWalk) voluntaryAdmission(p *rebindProposal, h int64) string {
	b := w.disclosure(p)
	if b == nil {
		return originIncomplete
	}
	line := w.lines[p.target.reg]
	if !line.complete(h) {
		return originIncomplete
	}
	if !w.targetBinding(b) || b["binding_mode"] != "voluntary" || b["name"] != line.name || originPoint(b["registration"]) != p.target.reg || Int(b["seq"]) != p.target.seq || Str(b["supersedes_binding_id"]) != p.previous.id || Int(b["delay_blocks"]) != p.deadline-p.start {
		return bindingInvalid
	}
	validBody, e := Canonical(b)
	if e != nil || ValidateWire(w.root, validBody, "seallink-name-binding/1", w.modules) != "" {
		return bindingInvalid
	}
	consent := originPoint(b["consent_outpoint"])
	offer := Obj(Obj(w.chain["txs"])[consent.Tx])
	prev := originPoint(p.prev)
	offerH := Int(offer["confirmed_height"])
	spk := originScriptHex(b["owner_policy"])
	if spk == "" || offer["confirmed_height"] == nil || offerH >= p.start || Int(offer["version"]) != 0x7100 || Int(p.tx["version"]) != 0x7100 || !originSpends(p.tx, prev) || !originSpends(p.tx, consent) || originOutput(w.chain, consent)["script_pubkey_hex"] != spk {
		return bindingInvalid
	}
	foundOffer, activated := false, false
	previousHeight := int64(-1)
	var previous M
	for _, arg := range line.updates() {
		u := Obj(arg)
		height := Int(u["confirmed_height"])
		if height > h {
			break
		}
		raw, r := originHistoryScript(u)
		if r != "" {
			return originIncomplete
		}
		if Str(raw["name"]) != line.name {
			return bindingInvalid
		}
		if previousHeight >= 0 && height-previousHeight >= 36000 {
			return bindingInvalid
		}
		author := originAuthor(u, previous)
		if u["txid"] == consent.Tx {
			if !author || u["op"] != "NAME_UPDATE" || height != offerH || originPoint(u) == consent {
				return bindingInvalid
			}
			foundOffer = true
		}
		if foundOffer && !activated {
			links, r := originLink(u)
			if r != "" {
				return bindingInvalid
			}
			if Str(raw["trailing_script_pubkey"]) != spk || !author {
				return bindingInvalid
			}
			if pin, has := links["origin"]; has {
				if height < p.deadline || pin != w.scope["origin_id"] || u["op"] != "NAME_UPDATE" {
					return bindingInvalid
				}
				activated = true
			}
		}
		previousHeight, previous = height, u
	}
	if !foundOffer || !activated || h-previousHeight >= 36000 {
		return bindingInvalid
	}
	return ""
}

func (w *originWalk) mature(h int64) {
	p := w.pending
	if p == nil || p.deadline != h {
		return
	}
	// An unknown recovery cannot establish its successor registration.
	if p.recovery && p.body == nil {
		return
	}
	w.active = p.target
	w.seen[w.active.reg] = true
	w.pending = nil
	if p.recovery {
		w.recoveryOutcome = "promoted"
	} else {
		w.active.candidate = p
		w.rebindOutcome = "promoted"
	}
}

func (w *originWalk) cancel(reg bindingPoint, f M, h int64) {
	p := w.pending
	if p == nil || h < p.start || h >= p.deadline || Str(f["commitment"]) != p.target.id {
		return
	}
	if reg != w.active.reg && (p.recovery || reg != p.target.reg) {
		return
	}
	if p.recovery {
		w.recoveryOutcome = "cancelled_restored"
	} else {
		w.rebindOutcome = "cancelled_restored"
	}
	w.pending = nil
}
func (w *originWalk) burnRecovery() {
	w.seal = bindingPoint{}
	w.burned = true
}
func (w *originWalk) proposeRecovery(txid string, tx M, h int64) string {
	old := w.seal
	w.seal = bindingPoint{}
	f, code := txFrame(tx)
	if code != "" || f["action"] != "0x0c" || !originSpends(tx, old) || CheckWitness(w.chain, tx) != "" {
		w.burnRecovery()
		return ""
	}
	if w.pending != nil && w.pending.recovery {
		w.burnRecovery()
		return ""
	}
	cid := Str(f["commitment"])
	var body M
	for _, v := range Arr(w.bundle["recovery_bindings"]) {
		b := Obj(v)
		if objectSHA(b) == cid {
			body = b
			break
		}
	}
	cont := bindingPoint{Tx: txid, N: -1}
	if body == nil {
		n := 0
		for k, v := range Obj(tx["outputs"]) {
			if Str(Obj(v)["script_pubkey_hex"]) == w.recoveryScript {
				idx, e := strconv.ParseInt(k, 10, 64)
				if e != nil {
					return originIncomplete
				}
				n++
				cont.N = idx
			}
		}
		if n != 1 {
			return originIncomplete
		}
	} else {
		reg := originPoint(body["registration"])
		l := w.lines[reg]
		if l.first() == nil || !l.complete(h) {
			return originIncomplete
		}
		bytes, e := Canonical(body)
		validBody := e == nil && ValidateWire(w.root, bytes, "seallink-name-binding/1", w.modules) == ""
		cont.N = Int(body["next_recovery_vout"])
		if !validBody || !w.targetBinding(body) || body["binding_mode"] != "recovery" || body["name"] != l.name || Int(body["seq"]) != w.active.seq+1 || Str(body["supersedes_binding_id"]) != w.active.id || w.seen[reg] || originScriptHex(body["next_recovery_policy"]) != w.recoveryScript || Str(originOutput(w.chain, cont)["script_pubkey_hex"]) != w.recoveryScript || !originBoundLine(w.scope, body, l, h) {
			w.burnRecovery()
			return ""
		}
	}
	if w.pending != nil {
		w.rebindOutcome = "intercepted_by_0x0c"
	}
	w.seal = cont
	w.pending = &rebindProposal{start: h, deadline: h + Int(w.nr["delay_blocks"]), recovery: true, previous: w.active, body: body, target: originBinding{id: cid, seq: w.active.seq + 1, reg: originPoint(body["registration"])}}
	return ""
}

func originBoundLine(scope, b M, l originLine, h int64) bool {
	first := l.first()
	if originPoint(first) != originPoint(b["registration"]) || first["op"] != "NAME_FIRSTUPDATE" || first["firstupdate_self_funded"] != true || Int(first["confirmed_height"]) > h {
		return false
	}
	p, code := originHistoryScript(first)
	if code != "" {
		return false
	}
	spk := originScriptHex(b["owner_policy"])
	link, r := originLink(first)
	return spk != "" && Str(p["trailing_script_pubkey"]) == spk && p["name"] == l.name && r == "" && link["origin"] == scope["origin_id"]
}

type originNameEvent struct {
	reg                 bindingPoint
	update, prev, frame M
	err                 string
}

func (w *originWalk) events(l originLine, start, end int64) (map[int64][]originNameEvent, string) {
	found := map[int64][]originNameEvent{}
	var prev M
	for idx, v := range l.updates() {
		u := Obj(v)
		h := Int(u["confirmed_height"])
		if h > end {
			break
		}
		if int64(idx) >= w.maxHistory {
			return nil, originIncomplete
		}
		if h >= start && (u["opreturns"] != nil || u["opreturn_hex"] != nil) && originAuthor(u, prev) {
			f, code := txFrame(u)
			if code != "" || f["action"] == "0x13" || f["action"] == "0x10" {
				found[h] = append(found[h], originNameEvent{l.reg, u, prev, f, code})
			}
		}
		prev = u
	}
	return found, ""
}

func (w *originWalk) confirmNameAnchor(ev originNameEvent, h int64) string {
	tx := Obj(Obj(w.chain["txs"])[Str(ev.update["txid"])])
	if !activeRecord(w.chain, tx) || Int(tx["confirmed_height"]) != h {
		return originIncomplete
	}
	if code := CheckWitness(w.chain, tx); code != "" {
		return code
	}
	f, code := txFrame(tx)
	if code != "" {
		return code
	}
	if !reflect.DeepEqual(f, ev.frame) || !originSpends(tx, originPoint(ev.prev)) {
		return "CHAIN_TX_CONSTRUCTION"
	}
	return ""
}

// walk orders proposals, deadlines and cancellations by height. Its input
// binding and autonomy must already have been authenticated by the caller.
func (w *originWalk) walk(start, end, maxSteps int64) string {
	after := start - 1
	steps := int64(0)
	for {
		h := int64(math.MaxInt64)
		schedule := func(n int64) {
			if n > after && n <= end && n < h {
				h = n
			}
		}
		if w.pending != nil {
			schedule(w.pending.deadline)
		}
		regs := []bindingPoint{w.active.reg}
		if w.pending != nil && !w.pending.recovery {
			regs = append(regs, w.pending.target.reg)
		}
		byHeight := map[int64][]originNameEvent{}
		for _, reg := range regs {
			ev, code := w.events(w.lines[reg], after+1, end)
			if code != "" {
				return code
			}
			for n, rows := range ev {
				for _, e := range rows {
					if reg != w.active.reg && e.frame["action"] != "0x10" {
						continue
					}
					byHeight[n] = append(byHeight[n], e)
					schedule(n)
				}
			}
		}
		var rec M
		var recID string
		recH := int64(-1)
		if w.seal.Tx != "" {
			out := originOutput(w.chain, w.seal)
			recID = Str(out["spent_by_txid"])
			if out == nil || out["absent_from_utxo"] == true && recID == "" {
				return originIncomplete
			}
			if recID != "" {
				rec = Obj(Obj(w.chain["txs"])[recID])
				if rec["confirmed_height"] == nil {
					return originIncomplete
				}
				recH = Int(rec["confirmed_height"])
				if recH <= after {
					return originIncomplete
				}
				schedule(recH)
			}
		}
		cutoff := min(end, h)
		// A superseded registration is authoritative strictly before maturity.
		if w.pending != nil && cutoff >= w.pending.deadline {
			cutoff = w.pending.deadline - 1
		}
		if !w.lines[w.active.reg].complete(cutoff) {
			return originIncomplete
		}
		if h == math.MaxInt64 {
			break
		}
		if h > start {
			steps++
			if steps > maxSteps {
				return originIncomplete
			}
		}
		w.mature(h)
		// Phase 3/4: a 0x0c recovery has priority over a 0x13 at this height.
		if recH == h {
			if code := w.proposeRecovery(recID, rec, h); code != "" {
				return code
			}
		}
		for _, ev := range byHeight[h] {
			if ev.reg != w.active.reg {
				continue
			}
			if ev.err != "" {
				return ev.err
			}
			if ev.frame["action"] != "0x13" || recH == h {
				continue
			}
			tx := Obj(Obj(w.chain["txs"])[Str(ev.update["txid"])])
			parsed, r := originHistoryScript(ev.update)
			if r != "" {
				return r
			}
			if parsed["value"] != "{}" || Int(tx["version"]) != 0x7100 {
				w.rebindOutcome = "rejected"
				continue
			}
			if c := w.confirmNameAnchor(ev, h); c != "" {
				return c
			}
			if c := w.propose13(ev.frame, tx, ev.prev, h); c != "" {
				return c
			}
		}
		// Newly opened voluntary bindings may be cancelled on the candidate
		// name in the same block. Include that registration exactly once.
		if w.pending != nil && !w.pending.recovery && w.pending.start == h {
			dst := w.pending.target.reg
			ev, c := w.events(w.lines[dst], h, h)
			if c != "" {
				return c
			}
			byHeight[h] = append(byHeight[h], ev[h]...)
		}
		for _, ev := range byHeight[h] {
			if ev.err == "" && ev.frame["action"] == "0x10" {
				if p := w.pending; p != nil && ev.frame["commitment"] == p.target.id &&
					(ev.reg == w.active.reg || !p.recovery && ev.reg == p.target.reg) {
					if code := w.confirmNameAnchor(ev, h); code != "" {
						return code
					}
					w.cancel(ev.reg, ev.frame, h)
				}
			}
		}
		after = h
	}
	if w.pending != nil {
		if w.pending.recovery && w.pending.body == nil {
			return originIncomplete
		}
		return "RECOVERY_FORBIDDEN"
	}
	if w.active.candidate != nil {
		return w.voluntaryAdmission(w.active.candidate, end)
	}
	return ""
}

func newOriginWalk(chain, bundle M, modules []string, root string) *originWalk {
	first := Obj(bundle["name_binding"])
	scope := M{"origin_id": first["origin_id"], "network": first["network"], "genesis": first["genesis"]}
	nr := Obj(Obj(Obj(bundle["origin"])["payload"])["name_recovery"])
	reg := originPoint(first["registration"])
	w := &originWalk{scope: scope, bundle: bundle, chain: chain, nr: nr, root: root, modules: modules, lines: originLines(chain), seen: map[bindingPoint]bool{reg: true}, active: originBinding{id: objectSHA(first), seq: Int(first["seq"]), reg: reg}, maxHistory: 4096}
	if nr["mode"] == "dual_party_delayed" {
		seal := Obj(nr["recovery_seal"])
		w.seal = originPoint(seal)
		w.recoveryScript = originScriptHex(seal["script_policy"])
	}
	return w
}

// OriginRun checks the immutable trust and anchor preconditions before
// entering the live status spine. Partial evaluation never grants authority.
func OriginRun(runner string, in M, modules []string, root string) (Result, bool) {
	if runner != "origin_status" {
		return contractRun(runner, in, modules, root)
	}
	r, _ := VerifyOrigin(in, modules, root)
	return r, true
}

// VerifyOrigin returns the effective chain-derived NamePin only after every
// authority check required by the selected path has succeeded.
func VerifyOrigin(in M, modules []string, root string) (Result, M) {
	return VerifyOriginJournal(in, modules, root, nil)
}

func VerifyOriginJournal(in M, modules []string, root string, j *FencedJournal) (Result, M) {
	refuse := func(code string) (Result, M) { return refused(code), nil }
	chain, b := Obj(in["chain"]), Obj(in["origin_bundle"])
	env := Obj(b["origin"])
	p := Obj(env["payload"])
	issuer := Obj(p["issuer"])
	if p == nil || issuer == nil {
		return refuse("ORIGIN_UNVERIFIED")
	}
	if c := ObserveChain(chain, in); c != "" {
		return refuse(c)
	}
	scope := ChainScope{Network: Str(chain["network"]), Genesis: Str(chain["genesis"])}
	if j == nil && in["journal"] != nil {
		var code string
		j, code = JournalFromSeed(Obj(in["journal"]), scope, root)
		if code != "" {
			return refuse(code)
		}
	}
	if j != nil {
		if c := j.Check(scope); c != "" {
			return refuse(c)
		}
	}
	if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return refuse("CHAIN_MISMATCH")
	}
	trusted := false
	for _, v := range Arr(in["trusted_origin_issuer_pins"]) {
		pin := Obj(v)
		if pin["name"] == issuer["name"] && originPoint(pin["registration"]) == originPoint(issuer["registration"]) && pin["owner_policy"] != nil {
			trusted = true
			break
		}
	}
	if !trusted {
		return refuse("ORIGIN_UNVERIFIED")
	}
	anchor := Obj(Obj(chain["txs"])[Str(b["origin_anchor_txid"])])
	eval := Int(chain["tip_height"])
	if val, ok := in["at_height"]; ok {
		eval = Int(val)
	}
	depth := max(int64(1), Int(in["operator_min_depth"]))
	h := Int(anchor["confirmed_height"])
	if anchor["confirmed_height"] == nil || h > eval || Int(chain["tip_height"])-h+1 < depth {
		return refuse("ORIGIN_UNVERIFIED")
	}
	if c := CheckWitness(chain, anchor); c != "" {
		return refuse(c)
	}
	f, c := txFrame(anchor)
	if c != "" {
		return refuse(c)
	}
	if f["action"] != "0x09" || f["commitment"] != objectSHA(env) {
		return refuse("ORIGIN_UNVERIFIED")
	}
	if raw, e := Canonical(env); e != nil {
		return refuse("WIRE_MEMBER")
	} else if c := ValidateWire(root, raw, "seallink-origin/1", modules); c != "" {
		return refuse(c)
	}
	if c := CryptoEnvelope(env, CryptoOptions{ExpectedPolicy: Obj(issuer["role_policy"])}); c != "" {
		return refuse(c)
	}
	oid, code := authorityHistory(chain, in, issuer, Obj(issuer["role_policy"]), "cred", h, j, modules, root)
	if code != "" {
		if code == "WIRE_SIGNATURE" || strings.HasPrefix(code, "NAME_") {
			code = "ORIGIN_UNVERIFIED"
		}
		return refuse(code)
	}
	if oid != "" {
		return incomplete("recursive origin authority verification"), nil
	}
	w := newOriginWalk(chain, b, modules, root)
	bind := Obj(b["name_binding"])
	bindTx := Obj(Obj(chain["txs"])[Str(b["name_binding_txid"])])
	bindH := Int(bindTx["confirmed_height"])
	if bind != nil || in["historical_existence_only"] != true {
		if _, c := checkedDoc(root, bind, "seallink-name-binding/1", modules, in); c != "" {
			return refuse(bindingInvalid)
		}
		claims := Obj(p["claims"])
		if !w.targetBinding(bind) || bind["origin_id"] != objectSHA(p) || bind["binding_mode"] != "initial" || w.active.seq != 1 || bind["name"] != claims["intended_name"] || !reflect.DeepEqual(bind["owner_policy"], claims["intended_owner_policy"]) || bindH > eval || bindTx["confirmed_height"] == nil {
			return refuse(bindingInvalid)
		}
		initial := w.lines[w.active.reg]
		if initial.first() == nil || !initial.complete(bindH) {
			return refuse(originIncomplete)
		}
		if bindH > Int(chain["tip_height"])-depth+1 || Int(initial.first()["confirmed_height"]) <= h || !originBoundLine(w.scope, bind, initial, bindH) {
			return refuse(bindingInvalid)
		}
		bf, c := txFrame(bindTx)
		if c != "" {
			return refuse(c)
		}
		if bf["action"] != "0x0c" || bf["commitment"] != w.active.id || !originSpends(bindTx, originPoint(p["binding_seal"])) {
			return refuse(bindingInvalid)
		}
		if c = CheckWitness(chain, bindTx); c != "" {
			return refuse(c)
		}
	}
	// Creation of every declared seal is also subject to Witness Profile W.
	seals := []M{Obj(p["binding_seal"]), Obj(p["status_seal"])}
	if s := Obj(w.nr["recovery_seal"]); s != nil {
		seals = append(seals, s)
	}
	guardian := Obj(p["guardian_policy"])
	if guardian != nil {
		seals = append(seals, Obj(guardian["roster_seal"]))
		for _, v := range Arr(guardian["slots"]) {
			slotSeal := maps.Clone(Obj(Obj(v)["vacant_utxo"]))
			if slotSeal == nil {
				return refuse(originIncomplete)
			}
			slotSeal["script_policy"] = Obj(guardian["roster_seal"])["script_policy"]
			seals = append(seals, slotSeal)
		}
	}
	seen := map[bindingPoint]bool{}
	for _, s := range seals {
		key := originPoint(s)
		fund := Obj(Obj(chain["txs"])[key.Tx])
		if key.Tx == "" || seen[key] || fund["confirmed_height"] == nil || Int(fund["confirmed_height"]) > eval {
			return refuse(originIncomplete)
		}
		seen[key] = true
		if c := CheckWitness(chain, fund); c != "" {
			return refuse(c)
		}
		if script := originScriptHex(s["script_policy"]); script == "" || Str(originOutput(chain, key)["script_pubkey_hex"]) != script {
			return refuse(originIncomplete)
		}
	}
	subject := M{"subject_kind": "origin", "subject_id": objectSHA(p)}
	if j != nil && in["historical_existence_only"] != true {
		if closed := j.Closure("SUBJECT_ENDED", subject); len(closed) > 0 {
			return refuse("SUBJECT_ENDED")
		}
	}
	if in["historical_existence_only"] == true {
		if guardian != nil {
			return Result{Verdict: "ADMIT_WARD"}, nil
		}
		return Result{Verdict: "ADMIT_AUTONOMOUS"}, nil
	}
	statusSeal := originPoint(p["status_seal"])
	status := originOutput(chain, statusSeal)
	if spent := Str(status["spent_by_txid"]); spent != "" {
		tx := Obj(Obj(chain["txs"])[spent])
		if tx["confirmed_height"] == nil {
			return refuse(originIncomplete)
		}
		if Int(tx["confirmed_height"]) <= eval {
			end := Obj(b["end_record"])
			f, code := txFrame(tx)
			if code != "" {
				return refuse(originIncomplete)
			}
			if end == nil || f["action"] != "0x09" || f["commitment"] != objectSHA(end) {
				if b["capacity_record"] != nil {
					return incomplete("capacity transition and successor status spine"), nil
				}
				return refuse(originIncomplete)
			}
			if code := CheckWitness(chain, tx); code != "" {
				return refuse(code)
			}
			out := docPayload(end)
			authority := Obj(p["end_authority"])
			if authority == nil {
				authority = Obj(p["capacity_authority"])
			}
			if authority == nil {
				authority = issuer
			}
			signer := Obj(out["issuer"])
			if !scoped(out, scope) {
				return refuse("CHAIN_MISMATCH")
			}
			if _, code = checkedDoc(root, end, "seallink-end/1", modules, in); code != "" {
				return refuse(originIncomplete)
			}
			if !originSpends(tx, statusSeal) || originPoint(out["status_prev_outpoint"]) != statusSeal || out["origin_id"] != subject["subject_id"] || signer["name"] != authority["name"] || originPoint(signer["registration"]) != originPoint(authority["registration"]) || !sameDoc(Obj(end["signatures"])["policy"], signer["role_policy"]) {
				return refuse(originIncomplete)
			}
			if Int(chain["tip_height"])-Int(tx["confirmed_height"])+1 < depth {
				return refuse(originIncomplete)
			}
			if id, c := authorityHistory(chain, in, signer, Obj(signer["role_policy"]), "cred", Int(tx["confirmed_height"]), j, modules, root); c != "" || id != "" {
				return refuse(originIncomplete)
			}
			if j != nil {
				if c := j.RecordClosure(scope, M{"subject": subject, "cause": "SUBJECT_ENDED", "observed_at": chain["now"], "observed_height": tx["confirmed_height"], "spend_txid": spent}, root); c != "" {
					return refuse(c)
				}
			}
			return refuse("SUBJECT_ENDED")
		}
	} else if status["absent_from_utxo"] == true {
		return refuse(originIncomplete)
	}
	if guardian != nil {
		return incomplete("guardian slots, roster and emancipation"), nil
	}
	if val, ok := in["max_history_steps"]; ok {
		w.maxHistory = Int(val)
	}
	budget := int64(1024)
	if val, ok := in["max_automaton_steps"]; ok {
		budget = Int(val)
	}
	if c := w.walk(bindH, eval, budget); c != "" {
		return refuse(c)
	}
	if id := Str(in["assert_binding_id"]); id != "" && id != w.active.id {
		if w.burned || w.rebindOutcome == "cancelled_restored" || w.recoveryOutcome == "cancelled_restored" {
			return refuse("RECOVERY_FORBIDDEN")
		}
		return refuse(bindingInvalid)
	}
	line := w.lines[w.active.reg]
	if !line.complete(eval) {
		return refuse(originIncomplete)
	}
	expiry := int64(36000)
	if chain["network"] == "regtest" {
		expiry = 30
	}
	var previous *historyEntry
	for i, v := range line.updates() {
		u := Obj(v)
		height := Int(u["confirmed_height"])
		if height > eval {
			break
		}
		if int64(i) >= w.maxHistory {
			return refuse(originIncomplete)
		}
		if !activeRecord(chain, u) {
			return refuse("CHAIN_OBSERVATION_VOID")
		}
		if previous != nil && (height < previous.height || height-previous.height >= expiry) {
			return refuse(bindingInvalid)
		}
		entry, c := readHistoryEntry(line.name, u, previous, true, root)
		if c != "" {
			return refuse(c)
		}
		if entry.writer {
			l := Obj(entry.value["link"])
			if id := Str(l["origin"]); id != "" && id != w.scope["origin_id"] {
				return refuse(bindingInvalid)
			}
			f, c := txFrame(u)
			if c != "" {
				return refuse(c)
			}
			if f["critical_scope"] == "forward_only" {
				return refuse(originIncomplete)
			}
		}
		previous = &entry
	}
	if previous == nil || !previous.writer || eval-previous.height >= expiry {
		return refuse(bindingInvalid)
	}
	for _, test := range []struct {
		k string
		v any
	}{{"expect_rebind_outcome", w.rebindOutcome}, {"expect_recovery_outcome", w.recoveryOutcome}, {"expect_recovery_burned", w.burned}, {"expect_active_name", line.name}} {
		if want, ok := in[test.k]; ok && !reflect.DeepEqual(want, test.v) {
			return Result{Verdict: "POSTCONDITION_FAILED", Detail: test.k}, nil
		}
	}
	return Result{Verdict: "ADMIT_AUTONOMOUS"}, M{"name": line.name, "registration": line.obj["registration"], "owner_policy": previous.update["owner_policy"]}
}
