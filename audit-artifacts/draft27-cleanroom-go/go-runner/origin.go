// Package seallink implements SealLink origin and custody operations.
package seallink

import (
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const originIncomplete = "ORIGIN_STATUS_INCOMPLETE"
const bindingInvalid = "ORIGIN_BINDING_INVALID"

var originNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]{0,254}$`)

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
	if p := Obj(pol); p["kind"] == "unknown_unspent_spk" {
		raw, ok := lBytes(p["spk_hex"])
		if ok && v0Program(raw) {
			return lHex(raw)
		}
	}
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
	m, valid := parseConsensusName(b)
	if !valid {
		return nil, badScript
	}
	return m, ""
}

func originLink(u M) (M, string) {
	p, code := originHistoryScript(u)
	if code != "" {
		return nil, code
	}
	if p["value"] == "" {
		return M{}, ""
	}
	fields, err := ParseJCS([]byte(Str(p["value"])))
	if err != "" {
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

// Count the confirmed prefix only. Entries are in ascending block order.
func (l originLine) overCap(h, limit int64) bool {
	u := l.updates()
	return limit >= 0 && int64(len(u)) > limit && Int(Obj(u[limit])["confirmed_height"]) <= h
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
			if earlier, ok := lines[p]; ok && earlier.name != n {
				// One txid:vout commits to one ledger name, regardless of Go map order.
				lines[p] = originLine{"", M{"history_truncated": true, "first_error_height": 0}, p}
				return
			}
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

// Validate evidence needed before classifying an update or custody break.
func incompleteOriginInput(u, prev M) bool {
	if prev == nil {
		return false
	}
	input := Obj(u["prev_input"])
	if !samePoint(input, prev) {
		return true
	}
	previous := Obj(prev["owner_policy"])
	if previous["kind"] == "unsupported_script" {
		return false
	}
	if previous["kind"] == "unknown_unspent_spk" || Obj(input["witness_policy"])["kind"] == "unknown_unspent_spk" {
		return true
	}
	current := Obj(u["owner_policy"])
	return current["kind"] == "unknown_unspent_spk" &&
		(current["spk_hex"] == originScriptHex(previous) || input["witness_policy"] == nil || len(Arr(input["sighash_bytes"])) == 0)
}

func originSignedSpend(u, prev M) bool {
	if prev == nil {
		return u["op"] == "NAME_FIRSTUPDATE" && u["firstupdate_self_funded"] == true
	}
	i := Obj(u["prev_input"])
	sigs := Arr(i["sighash_bytes"])
	if u["op"] != "NAME_UPDATE" || len(sigs) == 0 || originPoint(i) != originPoint(prev) || !sameDoc(i["witness_policy"], prev["owner_policy"]) {
		return false
	}
	for _, v := range sigs {
		if Int(v) != 1 {
			return false
		}
	}
	raw, ok := lBytes(u["output_script_hex"])
	p, _ := parseConsensusName(raw)
	if !ok || p == nil || Obj(prev["owner_policy"])["kind"] == "unsupported_script" {
		return false
	}
	if next := Obj(u["owner_policy"]); next["kind"] == "unsupported_script" {
		// A supported owner can authorize a transfer to a non-profile output.
		// The *next spend* of that unsupported output cannot authenticate custody.
		return next["spk_hex"] == nil || p["trailing_script_pubkey"] == next["spk_hex"]
	}
	return p["trailing_script_pubkey"] == originScriptHex(u["owner_policy"])
}

func originAuthor(u, prev M) bool {
	return originSignedSpend(u, prev) && (prev == nil || sameDoc(u["owner_policy"], prev["owner_policy"]))
}

// A transfer losing authenticated custody breaks the registration even if the
// buyer later signs a clean self-update with the newly acquired key.
func custodyBroken(u, prev M) bool {
	return prev != nil && (Obj(prev["owner_policy"])["kind"] == "unsupported_script" || !sameDoc(u["owner_policy"], prev["owner_policy"]) && !originSignedSpend(u, prev))
}

type originBinding struct {
	id  string
	seq int64
	reg bindingPoint
	// The tuple is ledger-derived. A voluntary disclosure is consulted only
	// for live admission and never when looking up a recovery predecessor.
	candidate          *rebindProposal
	awaitingActivation bool
}
type rebindProposal struct {
	start, deadline, offerHeight int64
	consent                      bindingPoint
	ownerScript                  string
	admissionError               string
	target                       originBinding
	previous                     originBinding
	tx                           M
	prev                         M
	body                         M
	recovery                     bool
}
type originWalk struct {
	eventIndex map[bindingPoint]*originEvents

	lastCancellation, recoveryHops, minDepth int64
	historical                               bool
	recoveryPolicies                         map[bindingPoint]any
	abortedVoluntary                         int
	status                                   *wardStatus
	recoveryPromotion                        int64
	cancelTime                               any
	scope, bundle, chain, nr                 M
	root                                     string
	modules                                  []string
	lines                                    map[bindingPoint]originLine
	active                                   originBinding
	pending                                  *rebindProposal
	seal                                     bindingPoint
	recoveryScript                           string
	seen                                     map[bindingPoint]bool
	rebindOutcome, recoveryOutcome           string
	burned                                   bool
	maxHistory, expiry, maxVoluntaryDelay    int64
}

func (w *originWalk) shallow(h int64) bool {
	return !w.historical && Int(w.chain["tip_height"])-h+1 < w.minDepth
}

func (w *originWalk) verifyInitialOpening(bind, origin M) string {
	if _, c := checkedDoc(w.root, bind, "seallink-name-binding/1", w.modules, nil); c != "" {
		return bindingInvalid
	}
	if bind["network"] != origin["network"] || bind["genesis"] != origin["genesis"] {
		return "CHAIN_MISMATCH"
	}
	if !w.targetBinding(bind) || objectSHA(bind) != w.active.id || bind["binding_mode"] != "initial" || Int(bind["seq"]) != 1 || bind["name"] != Obj(origin["claims"])["intended_name"] || !sameDoc(bind["owner_policy"], Obj(origin["claims"])["intended_owner_policy"]) || originPoint(bind["registration"]) != w.active.reg {
		return bindingInvalid
	}
	return ""
}
func (w *originWalk) targetBinding(b M) bool {
	return b["type"] == "seallink-name-binding/1" && b["origin_id"] == w.scope["origin_id"] && b["network"] == w.scope["network"] && b["genesis"] == w.scope["genesis"]
}

// A voluntary proposal's admissible registration is encoded in the frame,
// independently of any assertion made by the person presenting the JSON.
func (w *originWalk) propose13(f, tx, prev M, h int64) string {
	if w.abortedVoluntary >= 16 {
		return ""
	}
	if w.status != nil {
		phase := w.status.phase(w, h, false, tx["block_time"])
		if phase == originIncomplete && w.status.majority >= 0 {
			return originIncomplete
		}
		eligible := phase == "autonomous"
		if eligible && w.status.emancipatedAt == h && w.status.emancipatedUpdate.Tx != "" {
			// The input predecessor must be the establishing update or a later
			// update in this registration; comparing heights alone loses order.
			established := false
			eligible = false
			for _, raw := range w.lines[w.active.reg].updates() {
				pt := originPoint(raw)
				established = established || pt == w.status.emancipatedUpdate
				if pt == originPoint(prev) {
					eligible = established
					break
				}
			}
		}
		if !eligible {
			w.rebindOutcome = "rejected"
			return ""
		}
	}
	if w.pending != nil || w.active.awaitingActivation {
		w.rebindOutcome = "rejected"
		return ""
	}
	dst := bindingPoint{Str(f["b2_reg_txid"]), Int(f["b2_reg_vout"])}
	delay := Int(f["delay_blocks"])
	minD := max(int64(144), Int(w.nr["delay_blocks"]))
	if delay < minD || delay > w.maxVoluntaryDelay {
		w.rebindOutcome = "rejected"
		return ""
	}
	// A non-name input is an offer only when its originating transaction
	// also creates an authenticated name output. Missing input provenance
	// without positive absence evidence is an incomplete observation.
	l := w.lines[dst]
	first := l.first()
	activeName := w.lines[w.active.reg].name
	targetName := l.name
	invalidTarget := false
	if record := Obj(Obj(w.chain["txs"])[dst.Tx]); activeRecord(w.chain, record) {
		raw, _ := lBytes(originOutput(w.chain, dst)["script_pubkey_hex"])
		n, _ := parseConsensusName(raw)
		invalidTarget = n["op"] != "NAME_FIRSTUPDATE" || !originNamePattern.MatchString(Str(n["name"])) || Int(record["confirmed_height"]) > h
		if raw, _ := lBytes(n["trailing_script_pubkey"]); !v0Program(raw) {
			invalidTarget = true
		}
		if !invalidTarget {
			targetName = Str(n["name"])
		}
	}
	potential := false
	for _, input := range Arr(tx["inputs"]) {
		i := Obj(input)
		point := bindingPoint{Str(i["prev_txid"]), Int(i["prev_vout"])}
		if point == originPoint(prev) {
			continue
		}
		fund := Obj(Obj(w.chain["txs"])[point.Tx])
		if fund == nil {
			if w.chain["txindex"] == true && slices.Contains(Arr(w.chain["absent_txids"]), any(point.Tx)) {
				continue
			}
			return originIncomplete
		}
		if !activeRecord(w.chain, fund) || Int(fund["version"]) != 0x7100 || Int(fund["confirmed_height"]) >= h || CheckWitness(w.chain, fund) != "" {
			continue
		}
		consentScript := Str(originOutput(w.chain, point)["script_pubkey_hex"])
		rawConsent, ok := lBytes(consentScript)
		if !ok || !v0Program(rawConsent) {
			continue
		}
		for k, x := range Obj(fund["outputs"]) {
			if k == strconv.FormatInt(point.N, 10) {
				continue
			}
			raw, _ := lBytes(Obj(x)["script_pubkey_hex"])
			n, _ := parseConsensusName(raw)
			if n != nil && (n["op"] == "NAME_UPDATE" || n["op"] == "NAME_FIRSTUPDATE") &&
				n["trailing_script_pubkey"] == consentScript && originNamePattern.MatchString(Str(n["name"])) &&
				(first != nil || n["name"] != activeName) && (targetName == "" || n["name"] == targetName) {
				potential = true
			}
		}
	}
	if !potential || invalidTarget {
		w.rebindOutcome = "rejected"
		return ""
	}

	// Match a non-name input to an authenticated registration update and its
	// confirmed transaction. A same-owner ordinary payment cannot be T_offer.
	var consent bindingPoint
	var offerHeight int64
	var offerOwner string
	var previous M
	for _, raw := range l.updates() {
		u := Obj(raw)
		ht := Int(u["confirmed_height"])
		if ht >= h {
			break
		}
		if incompleteOriginInput(u, previous) {
			for _, v := range Arr(tx["inputs"]) {
				if Obj(v)["prev_txid"] == u["txid"] && Int(Obj(v)["prev_vout"]) != Int(u["vout"]) {
					return originIncomplete
				}
			}
		}
		if custodyBroken(u, previous) {
			w.rebindOutcome = "rejected"
			return ""
		}
		if originAuthor(u, previous) && activeRecord(w.chain, u) {
			owner := originScriptHex(u["owner_policy"])
			for _, rawInput := range Arr(tx["inputs"]) {
				input := Obj(rawInput)
				point := bindingPoint{Str(input["prev_txid"]), Int(input["prev_vout"])}
				if point.Tx != u["txid"] || point == originPoint(u) || point == originPoint(prev) {
					continue
				}
				fund := Obj(Obj(w.chain["txs"])[point.Tx])
				if w.matchesOffer(fund, u, previous) && activeRecord(w.chain, fund) && Int(fund["confirmed_height"]) == ht && Int(fund["version"]) == 0x7100 && CheckWitness(w.chain, fund) == "" && originOutput(w.chain, point)["script_pubkey_hex"] == owner {
					if consent.Tx != "" && consent != point {
						w.rebindOutcome = "rejected"
						return ""
					}
					consent, offerHeight, offerOwner = point, ht, owner
				}
			}
		}
		previous = u
	}
	if first != nil && (consent.Tx == "" || offerOwner == "") {
		w.rebindOutcome = "rejected"
		return ""
	}
	// The target name is a byte push in the confirmed registration output.
	// An unrelated UTF-8/JSON representation of the lineage is not evidence.
	nameScript := originOutput(w.chain, dst)["script_pubkey_hex"]
	if nameScript == nil {
		nameScript = first["output_script_hex"]
	}
	if raw, ok := lBytes(nameScript); ok {
		if n, _ := parseConsensusName(raw); n != nil && !originNamePattern.MatchString(Str(n["name"])) {
			w.rebindOutcome = "rejected"
			return ""
		}
	}
	if !l.complete(h) {
		return originIncomplete
	}
	if first == nil {
		if w.chain["txindex"] == true && slices.Contains(Arr(w.chain["absent_txids"]), any(dst.Tx)) {
			w.rebindOutcome = "rejected"
			return ""
		}
		record := Obj(Obj(w.chain["txs"])[dst.Tx])
		if record["in_mempool"] == true && record["confirmed_height"] == nil {
			w.rebindOutcome = "rejected"
			return ""
		}
		if !activeRecord(w.chain, record) {
			return originIncomplete
		}
		output := originOutput(w.chain, dst)
		if spk, ok := lBytes(output["script_pubkey_hex"]); ok {
			parsed, _ := ParseNameScript(spk)
			if parsed["op"] == "NAME_FIRSTUPDATE" && Int(record["confirmed_height"]) <= h {
				return originIncomplete
			}
		}
		w.rebindOutcome = "rejected"
		return ""
	}
	if l.overCap(h, w.maxHistory-1) || first["op"] != "NAME_FIRSTUPDATE" || originPoint(first) != dst || Int(first["confirmed_height"]) > h || delay < minD || delay > w.maxVoluntaryDelay || w.seen[dst] {
		w.rebindOutcome = "rejected"
		return ""
	}
	owner, code := w.ownerAt(l, h)
	if code != "" {
		return code
	}
	if consent.Tx == "" || owner == "" || owner != offerOwner {
		w.rebindOutcome = "rejected"
		return ""
	}
	p := &rebindProposal{start: h, deadline: h + delay, previous: w.active, tx: tx, prev: prev, consent: consent, offerHeight: offerHeight, ownerScript: owner}
	p.target = originBinding{id: Str(f["commitment"]), seq: w.active.seq + 1, reg: dst}
	// The offer must still be valid at acceptance, including all same-height
	// operations. Later violations belong to the separate maturity decision.
	if ok, c := w.candidateThrough(p, h); c != "" {
		return c
	} else if !ok {
		w.rebindOutcome = "rejected"
		return ""
	}
	w.pending = p
	return ""
}

// Match the named output and the previous name input against the indexed
// transaction. A history row and a conflicting materialized transaction
// cannot jointly authenticate T_offer.
func (w *originWalk) matchesOffer(tx, update, previous M) bool {
	if out := originOutput(w.chain, originPoint(update)); Str(tx["block_hash"]) != Str(update["block_hash"]) || out != nil && out["script_pubkey_hex"] != update["output_script_hex"] {
		return false
	}
	switch update["op"] {
	case "NAME_UPDATE":
		return previous != nil && originSpends(tx, originPoint(previous))
	case "NAME_FIRSTUPDATE":
		if previous != nil || update["firstupdate_self_funded"] != true {
			return false
		}
		parsed, c := originHistoryScript(update)
		if c != "" {
			return false
		}
		rand, ok := lBytes(parsed["rand"])
		if !ok {
			return false
		}
		commit := lHex(lHash160(append(rand, []byte(Str(parsed["name"]))...)))
		for _, arg := range Arr(tx["inputs"]) {
			i := Obj(arg)
			point := bindingPoint{Str(i["prev_txid"]), Int(i["prev_vout"])}
			fund := Obj(Obj(w.chain["txs"])[point.Tx])
			if !activeRecord(w.chain, fund) || Int(tx["confirmed_height"])-Int(fund["confirmed_height"]) < 12 {
				continue
			}
			raw, _ := lBytes(originOutput(w.chain, point)["script_pubkey_hex"])
			commitment, code := ParseNameScript(raw)
			if code == "" && commitment["op"] == "NAME_NEW" && commitment["hash20"] == commit && commitment["trailing_script_pubkey"] == parsed["trailing_script_pubkey"] {
				return true
			}
		}
		return false
	}
	return false
}

// ownerAt returns the confirmed, unexpired owner script at the inclusive
// height. An absent owner represents an inert proposal.
func (w *originWalk) ownerAt(line originLine, h int64) (string, string) {
	if !line.complete(h) {
		return "", originIncomplete
	}
	var last M
	for i, raw := range line.updates() {
		u := Obj(raw)
		height := Int(u["confirmed_height"])
		if height > h {
			break
		}
		if int64(i) >= w.maxHistory || !activeRecord(w.chain, u) {
			return "", originIncomplete
		}
		if last != nil && height < Int(last["confirmed_height"]) {
			return "", originIncomplete
		}
		if last != nil && height-Int(last["confirmed_height"]) >= w.expiry {
			return "", ""
		}
		last = u
	}
	if last == nil || h-Int(last["confirmed_height"]) >= w.expiry {
		return "", ""
	}
	parsed, code := originHistoryScript(last)
	if code != "" || parsed["name"] != line.name || parsed["trailing_script_pubkey"] != originScriptHex(last["owner_policy"]) {
		return "", originIncomplete
	}
	return Str(parsed["trailing_script_pubkey"]), ""
}

// The maturity decision depends exclusively on registration history. The
// policy immediately before h13 also binds updates at h13 when that name
// already existed, so a same-height owner change cannot escape the interval.
func (w *originWalk) candidateInvariant(p *rebindProposal) (bool, string) {
	return w.candidateThrough(p, p.deadline)
}

func (w *originWalk) candidateThrough(p *rebindProposal, through int64) (bool, string) {
	l := w.lines[p.target.reg]
	if l.overCap(through, w.maxHistory-1) && l.obj["history_truncated"] != true {
		return false, ""
	}
	endOwner, code := w.ownerAt(l, through)
	if code != "" || endOwner == "" {
		return false, code
	}
	var prev M
	for _, raw := range l.updates() {
		u := Obj(raw)
		h := Int(u["confirmed_height"])
		if h > through {
			break
		}
		if incompleteOriginInput(u, prev) {
			return false, originIncomplete
		}
		if custodyBroken(u, prev) || h >= p.offerHeight && originScriptHex(u["owner_policy"]) != p.ownerScript {
			return false, ""
		}
		if originAuthor(u, prev) {
			link, c := originLink(u)
			if c != "" {
				return false, ""
			}
			if id, ok := link["origin"]; ok && (h < p.deadline || id != w.scope["origin_id"]) {
				return false, ""
			}
		}
		prev = u
	}
	return true, ""
}

func (w *originWalk) activationHeight(p *rebindProposal, end int64) (int64, int, string) {
	l := w.lines[p.target.reg]
	var prev M
	for i, raw := range l.updates() {
		u := Obj(raw)
		h := Int(u["confirmed_height"])
		if h > end {
			break
		}
		if int64(i) >= w.maxHistory || !activeRecord(w.chain, u) {
			return h, i, originIncomplete
		}
		if incompleteOriginInput(u, prev) {
			return h, i, originIncomplete
		}
		if custodyBroken(u, prev) || prev != nil && (h < Int(prev["confirmed_height"]) || h-Int(prev["confirmed_height"]) >= w.expiry) {
			return -1, -1, ""
		}
		if h >= p.deadline && u["op"] == "NAME_UPDATE" && originAuthor(u, prev) {
			link, c := originLink(u)
			if c != "" || link["origin"] != nil && link["origin"] != w.scope["origin_id"] {
				return h, i, bindingInvalid
			}
			if link["origin"] == w.scope["origin_id"] {
				parsed, _ := originHistoryScript(u)
				if _, c := parseNameValue(Str(parsed["value"]), Obj(u["owner_policy"]), w.root); c != "" {
					return h, i, bindingInvalid
				}
				if w.shallow(h) {
					return h, i, "CHAIN_DEPTH_INSUFFICIENT"
				}
				return h, i, ""
			}
		}
		prev = u
	}
	return -1, -1, ""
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
	if originPoint(b["consent_outpoint"]) != p.consent || originScriptHex(b["owner_policy"]) != p.ownerScript || w.active.awaitingActivation {
		return bindingInvalid
	}
	return ""
}

// Classify a self-describing recovery target using only facts observed on chain.
func (w *originWalk) recoveryInvariant(p *rebindProposal) (bool, string) {
	reg := p.target.reg
	if w.seen[reg] {
		return false, ""
	}
	l := w.lines[reg]
	first := l.first()
	if first == nil {
		if w.chain["txindex"] == true && slices.Contains(Arr(w.chain["absent_txids"]), any(reg.Tx)) {
			return false, ""
		}
		tx := Obj(Obj(w.chain["txs"])[reg.Tx])
		if tx == nil {
			return false, originIncomplete
		}
		if tx["in_mempool"] == true || Int(tx["confirmed_height"]) > p.start {
			return false, ""
		}
		if !activeRecord(w.chain, tx) {
			return false, originIncomplete
		}
		out := originOutput(w.chain, reg)
		raw, ok := lBytes(out["script_pubkey_hex"])
		parsed, _ := ParseNameScript(raw)
		if ok && parsed["op"] != "NAME_FIRSTUPDATE" || tx["outputs"] != nil && out == nil {
			return false, ""
		}
		return false, originIncomplete
	}
	if l.overCap(p.deadline, w.maxHistory) && l.obj["history_truncated"] != true {
		return false, ""
	}
	if !activeRecord(w.chain, first) || !l.complete(p.deadline) {
		return false, originIncomplete
	}
	if first["op"] != "NAME_FIRSTUPDATE" || Int(first["confirmed_height"]) > p.start || !originBoundLine(w.scope, M{"registration": pointObject(reg), "owner_policy": first["owner_policy"]}, l, p.start) {
		return false, ""
	}
	owner, c := w.ownerAt(l, p.deadline)
	return owner != "", c
}

func (w *originWalk) mature(h int64) string {
	p := w.pending
	if p == nil || p.deadline != h {
		return ""
	}
	if p.recovery {
		ok, c := w.recoveryInvariant(p)
		if c != "" {
			return c
		}
		if !ok {
			w.pending = nil
			w.recoveryOutcome = "aborted_rec_invalid"
			return ""
		}
	} else {
		ok, code := w.candidateInvariant(p)
		if code != "" {
			return code
		}
		if !ok {
			w.pending = nil
			w.abortedVoluntary++
			w.rebindOutcome = "aborted_b2_invalid"
			return ""
		}
	}
	if w.status != nil {
		w.status.phase(w, h, false, nil)
	}
	w.abortedVoluntary = 0
	w.active = p.target
	if p.recovery {
		w.recoveryPromotion = h
		if w.recoveryPolicies == nil {
			w.recoveryPolicies = map[bindingPoint]any{}
		}
		if p.body != nil {
			w.recoveryPolicies[p.target.reg] = p.body["owner_policy"]
		}
	} else {
		w.recoveryPromotion = 0
	}
	w.seen[w.active.reg] = true
	if len(w.seen) > 256 {
		return originIncomplete
	}
	w.pending = nil
	if p.recovery {
		w.recoveryOutcome = "promoted"
		w.active.candidate = p

	} else {
		w.active.candidate = p
		w.active.awaitingActivation = true
		w.rebindOutcome = "promoted"
	}
	return ""
}

func (w *originWalk) cancel(reg bindingPoint, f M, h int64) {
	if w.active.awaitingActivation && reg == w.active.reg {
		return
	}
	if w.status != nil && w.pending != nil && w.pending.recovery && w.status.origin["guardian_policy"] != nil {
		phase := w.status.phase(w, h, false, w.cancelTime)
		if phase != "ward" && (phase != "autonomous" || h <= w.status.emancipatedAt) {
			return
		}
	}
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
		w.abortedVoluntary++
		w.rebindOutcome = "cancelled_restored"
	}
	w.lastCancellation = h
	w.pending = nil
}
func (w *originWalk) burnRecovery() {
	w.seal = bindingPoint{}
	w.burned = true
}
func (w *originWalk) proposeRecovery(txid string, tx M, h int64) string {
	w.recoveryHops++
	if w.recoveryHops > 256 {
		w.burnRecovery()
		return ""
	}
	old := w.seal
	w.seal = bindingPoint{}
	f, code := txFrame(tx)
	if code != "" || f["action"] != "0x0c" || !originSpends(tx, old) || CheckWitness(w.chain, tx) != "" {
		w.burnRecovery()
		return ""
	}
	if w.pending != nil && w.pending.recovery {
		// A second proposal burns the continuation seal. The already-open
		// proposal still follows its original maturity and cancellation rules.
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
	count := 0
	for k, v := range Obj(tx["outputs"]) {
		if Str(Obj(v)["script_pubkey_hex"]) != w.recoveryScript {
			continue
		}
		idx, e := strconv.ParseInt(k, 10, 64)
		if e != nil {
			return originIncomplete
		}
		count++
		cont.N = idx
	}
	if count != 1 {
		w.burnRecovery()
		return ""
	}
	var admissionError string
	if body != nil {
		reg := originPoint(body["registration"])
		l := w.lines[reg]
		bytes, e := Canonical(body)
		if e != nil || ValidateWire(w.root, bytes, "seallink-name-binding/1", w.modules) != "" {
			admissionError = bindingInvalid
		} else if body["network"] != w.scope["network"] || body["genesis"] != w.scope["genesis"] {
			admissionError = "CHAIN_MISMATCH"
		} else if reg != (bindingPoint{Str(f["reg_txid"]), Int(f["reg_vout"])}) || !w.targetBinding(body) || body["binding_mode"] != "recovery" || Int(body["seq"]) != w.active.seq+1 || body["supersedes_binding_id"] != w.active.id || w.seen[reg] || originScriptHex(body["next_recovery_policy"]) != w.recoveryScript || Int(body["next_recovery_vout"]) != cont.N {
			admissionError = bindingInvalid
		} else if l.first() == nil || !l.complete(h) || l.name != body["name"] {
			admissionError = originIncomplete
		} else if !originBoundLine(w.scope, body, l, h) {
			admissionError = bindingInvalid
		}
	}
	if w.pending != nil {
		w.abortedVoluntary++
		w.rebindOutcome = "intercepted_by_0x0c"
	}
	w.seal = cont
	w.pending = &rebindProposal{start: h, deadline: h + Int(w.nr["delay_blocks"]), recovery: true, admissionError: admissionError, previous: w.active, body: body, target: originBinding{id: cid, seq: w.active.seq + 1, reg: bindingPoint{Str(f["reg_txid"]), Int(f["reg_vout"])}}}
	return ""
}

func originBoundLine(scope, b M, l originLine, h int64) bool {
	first := l.first()
	if originPoint(first) != originPoint(b["registration"]) || first["op"] != "NAME_FIRSTUPDATE" || first["firstupdate_self_funded"] != true || Int(first["confirmed_height"]) > h {
		return false
	}
	p, code := originHistoryScript(first)
	if code != "" || !originNamePattern.MatchString(Str(p["name"])) {
		return false
	}
	spk := originScriptHex(b["owner_policy"])
	if kind := Obj(first["owner_policy"])["kind"]; kind != "unknown_unspent_spk" && originScriptHex(first["owner_policy"]) != spk {
		return false
	}
	link, r := originLink(first)
	return spk != "" && Str(p["trailing_script_pubkey"]) == spk && p["name"] == l.name && r == "" && link["origin"] == scope["origin_id"]
}

type originNameEvent struct {
	index               int
	reg                 bindingPoint
	update, prev, frame M
	err                 string
}

type originEvents struct {
	rows    map[int64][]originNameEvent
	heights []int64
}

func (w *originWalk) events(l originLine) *originEvents {
	if w.eventIndex == nil {
		w.eventIndex = map[bindingPoint]*originEvents{}
	}
	if entry := w.eventIndex[l.reg]; entry != nil {
		return entry
	}
	entry := &originEvents{rows: map[int64][]originNameEvent{}}
	found := entry.rows
	var prev M
	clean := true
	for idx, v := range l.updates() {
		u := Obj(v)
		h := Int(u["confirmed_height"])
		if int64(idx) >= w.maxHistory {
			break
		}
		tx := Obj(Obj(w.chain["txs"])[Str(u["txid"])])
		if incompleteOriginInput(u, prev) {
			// No authorization can be inferred for this update; evaluate it at
			// its own height so an unrelated future error cannot block an old pin.
			found[h] = append(found[h], originNameEvent{idx, l.reg, u, prev, nil, originIncomplete})
		}
		clean = clean && !custodyBroken(u, prev)
		if u["opreturns"] != nil || u["opreturn_hex"] != nil || tx != nil {
			f, code := nameFrame(w.chain, u)
			if clean && originAuthor(u, prev) {
				if f["critical_scope"] == "forward_only" {
					code = originIncomplete
				}
				if code != "" || f["action"] == "0x13" || f["action"] == "0x10" {
					found[h] = append(found[h], originNameEvent{idx, l.reg, u, prev, f, code})
				}
			} else if f["action"] == "0x13" {
				// Keep inert proposals visible to runner outcome reporting.
				found[h] = append(found[h], originNameEvent{idx, l.reg, u, prev, f, "inert"})
			}
		}
		prev = u
	}
	for h := range found {
		entry.heights = append(entry.heights, h)
	}
	slices.Sort(entry.heights)
	w.eventIndex[l.reg] = entry
	return entry
}

func (w *originWalk) confirmNameAnchor(ev originNameEvent, h int64) string {
	tx := Obj(Obj(w.chain["txs"])[Str(ev.update["txid"])])
	if !activeRecord(w.chain, tx) || Int(tx["confirmed_height"]) != h {
		return originIncomplete
	}
	if out := originOutput(w.chain, originPoint(ev.update)); out != nil && out["script_pubkey_hex"] != ev.update["output_script_hex"] {
		return badConstruction
	}
	if ev.frame["action"] != "0x10" {
		if code := CheckWitness(w.chain, tx); code != "" {
			return code
		}
	}
	f, code := txFrame(tx)
	if code != "" {
		return code
	}
	if !reflect.DeepEqual(f, ev.frame) || (ev.frame["action"] != "0x10" || len(Arr(tx["inputs"])) != 0) && !originSpends(tx, originPoint(ev.prev)) {
		return "CHAIN_TX_CONSTRUCTION"
	}
	return ""
}

func (w *originWalk) cancelEvents(events []originNameEvent, h int64) string {
	for _, ev := range events {
		p := w.pending
		if p != nil && h >= p.start && h < p.deadline && ev.err != "" && ev.err != "inert" && (ev.reg == w.active.reg || !p.recovery && ev.reg == p.target.reg) {
			// A well-formed cancellation hint without an authoritative matching
			// transaction cannot be counted as either a cancellation or its absence.
			var hint M
			if b, ok := lBytes(ev.update["opreturn_hex"]); ok {
				hint, _ = DecodeFrame(b)
			}
			if hint["action"] == "0x10" && hint["commitment"] == p.target.id {
				return originIncomplete
			}
		}
		if p == nil || p.recovery && p.previous.awaitingActivation || ev.err != "" || ev.frame["action"] != "0x10" || ev.frame["commitment"] != p.target.id || (ev.reg != w.active.reg && (p.recovery || ev.reg != p.target.reg)) {
			continue
		}
		if int64(ev.index) >= w.maxHistory {
			continue
		}
		if code := w.confirmNameAnchor(ev, h); code != "" {
			return code
		}
		if w.shallow(h) {
			return "CHAIN_DEPTH_INSUFFICIENT"
		}
		if p.recovery && w.status != nil && w.status.unopenedMajority && !w.active.awaitingActivation {
			if !w.status.autonomous && h > 0 {
				w.status.phase(w, h-1, false, nil)
			}
			if !w.status.autonomous || w.status.emancipatedAt >= h {
				return originIncomplete
			}
		}
		w.cancelTime = ev.update["block_time"]
		if p.recovery && w.status != nil && w.status.majority >= 0 && w.cancelTime == nil && !(w.status.autonomous && w.status.emancipatedAt < h) {
			return originIncomplete
		}
		if p.recovery && w.status != nil && w.status.phase(w, h, false, w.cancelTime) == originIncomplete {
			return originIncomplete
		}
		w.cancel(ev.reg, ev.frame, h)
	}
	return ""
}

// walk orders proposals, deadlines and cancellations by height. Its input
// binding and autonomy must already have been authenticated by the caller.
func (w *originWalk) walk(start, end, maxSteps int64) string {
	after := start - 1
	steps := int64(0)
	for loops := 0; ; loops++ {
		if loops > 32768 {
			return originIncomplete
		}
		h := int64(math.MaxInt64)
		schedule := func(n int64) {
			if n > after && n <= end && n < h {
				h = n
			}
		}
		if w.pending != nil {
			schedule(w.pending.deadline)
		}
		if p := w.active.candidate; p != nil && w.active.awaitingActivation && (w.pending == nil || !w.pending.recovery) {
			ah, _, _ := w.activationHeight(p, end)
			if ah >= 0 {
				schedule(ah)
			}
		}
		regs := []bindingPoint{w.active.reg}
		if w.pending != nil && !w.pending.recovery {
			regs = append(regs, w.pending.target.reg)
		}
		var eventsAtHeight []originNameEvent
		for _, reg := range regs {
			events := w.events(w.lines[reg])
			first := sort.Search(len(events.heights), func(i int) bool { return events.heights[i] > after })
			for _, n := range events.heights[first:] {
				if n > end || n > h {
					break
				}
				for _, e := range events.rows[n] {
					if reg != w.active.reg && e.frame["action"] != "0x10" && (w.pending == nil || n != w.pending.deadline) {
						continue
					}
					if e.frame["action"] == "0x10" && (w.pending == nil || w.pending.target.id != e.frame["commitment"]) {
						continue
					}
					if e.frame["action"] == "0x13" && reg == w.active.reg && w.abortedVoluntary >= 16 {
						continue
					}
					schedule(n)
					break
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
		for _, reg := range regs {
			for _, e := range w.events(w.lines[reg]).rows[h] {
				if reg == w.active.reg || e.frame["action"] == "0x10" || w.pending != nil && h == w.pending.deadline {
					eventsAtHeight = append(eventsAtHeight, e)
				}
			}
		}
		cutoff := min(end, h)
		activeLine := w.lines[w.active.reg]
		recovering := w.pending != nil && w.pending.recovery || recH >= 0 && recH <= end
		if w.pending != nil && !w.pending.recovery && !w.lines[w.pending.target.reg].complete(min(cutoff, w.pending.deadline-1)) {
			return originIncomplete
		}
		if w.pending != nil {
			// The predecessor matters strictly before the promotion height.
			cutoff = min(cutoff, w.pending.deadline-1)
		}
		if !recovering && activeLine.overCap(cutoff, w.maxHistory) {
			return originIncomplete
		}
		if (!recovering || activeLine.obj["history_truncated"] == true) && !activeLine.complete(cutoff) {
			return originIncomplete
		}
		if h == math.MaxInt64 {
			break
		}
		oldActive, oldPending, oldSeal := w.active, w.pending, w.seal
		if c := w.mature(h); c != "" {
			return c
		}
		// A newly promoted recovery target can contain same-height 0x10/0x13
		// events that were not authoritative when the scheduler entered this block.
		if w.active.reg == oldActive.reg && oldPending != nil && oldPending.deadline == h && !activeLine.complete(h) {
			return originIncomplete
		}
		if w.active.reg != oldActive.reg && (oldPending == nil || oldPending.recovery) {
			eventsAtHeight = append(eventsAtHeight, w.events(w.lines[w.active.reg]).rows[h]...)
		}
		if p := w.active.candidate; p != nil && w.active.awaitingActivation && (w.pending == nil || !w.pending.recovery) {
			ah, idx, c := w.activationHeight(p, h)
			if c != "" && c != bindingInvalid {
				return c
			}
			if c == "" && ah == h {
				w.active.awaitingActivation = false
				eventsAtHeight = slices.DeleteFunc(eventsAtHeight, func(ev originNameEvent) bool {
					return ev.reg == w.active.reg && ev.index <= idx && (ev.frame["action"] == "0x10" || ev.frame["action"] == "0x13")
				})
			}
		}
		// Cancel previously pending transitions before opening same-height
		// proposals. Recovery intercepts an existing voluntary at this point.
		if w.pending != nil && (w.pending.recovery || recH != h) {
			if c := w.cancelEvents(eventsAtHeight, h); c != "" {
				return c
			}
		}
		// Phase 3/4: a 0x0c recovery has priority over a 0x13 at this height.
		if recH == h {
			if code := w.proposeRecovery(recID, rec, h); code != "" {
				return code
			}
		}
		for _, ev := range eventsAtHeight {
			if ev.reg != w.active.reg {
				continue
			}
			if ev.err == "inert" {
				w.rebindOutcome = "rejected"
				continue
			}
			if ev.err != "" {
				if recovering && (ev.err != originIncomplete || ev.frame["critical_scope"] == "forward_only") && activeLine.obj["history_truncated"] != true {
					continue
				}
				return ev.err
			}
			if ev.frame["action"] != "0x13" || w.abortedVoluntary >= 16 {
				continue
			}
			if recH == h || w.active.awaitingActivation || w.pending != nil {
				// An inert second proposal cannot overwrite the outcome of the
				// authoritative pending or already-promoted proposal.
				if w.rebindOutcome == "" {
					w.rebindOutcome = "rejected"
				}
				continue
			}
			tx := Obj(Obj(w.chain["txs"])[Str(ev.update["txid"])])
			parsed, r := originHistoryScript(ev.update)
			if r != "" {
				return r
			}
			if Int(tx["confirmed_height"]) != h {
				return originIncomplete
			}
			if (parsed["value"] != "{}" && parsed["value"] != "") || Int(tx["version"]) != 0x7100 || ev.update["version"] != nil && Int(ev.update["version"]) != 0x7100 {
				w.rebindOutcome = "rejected"
				continue
			}
			if c := w.confirmNameAnchor(ev, h); c != "" {
				if c == badConstruction {
					w.rebindOutcome = "rejected"
					continue
				}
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
			eventsAtHeight = append(eventsAtHeight, w.events(w.lines[dst]).rows[h]...)
		}
		if c := w.cancelEvents(eventsAtHeight, h); c != "" {
			return c
		}
		if h > start && (oldActive != w.active || oldPending != w.pending || oldSeal != w.seal || w.lastCancellation == h) {
			steps++
			if steps > maxSteps {
				return originIncomplete
			}
		}
		after = h
	}
	if w.pending != nil {
		if w.pending.recovery && w.pending.body == nil && end >= w.pending.deadline {
			return originIncomplete
		}
		return "RECOVERY_FORBIDDEN"
	}
	if w.active.candidate != nil {
		if p := w.active.candidate; p.recovery {
			if p.body == nil {
				return originIncomplete
			}
			return p.admissionError
		}
		if w.active.awaitingActivation {
			// A recovery attempt can span a valid Step 3 on its predecessor.
			// Once it aborts, historical Step 3 is available for final admission.
			ah, _, code := w.activationHeight(w.active.candidate, end)
			if code != "" {
				return code
			}
			if ah >= 0 {
				w.active.awaitingActivation = false
			}
		}
		return w.voluntaryAdmission(w.active.candidate, end)
	}
	return ""
}

func newOriginWalk(chain, bundle M, modules []string, root string) *originWalk {
	p := Obj(Obj(bundle["origin"])["payload"])
	scope := M{"network": p["network"], "genesis": p["genesis"], "origin_id": objectSHA(p)}
	nr := Obj(p["name_recovery"])
	tx := Obj(Obj(chain["txs"])[Str(bundle["name_binding_txid"])])
	frame, _ := txFrame(tx)
	reg := bindingPoint{Str(frame["reg_txid"]), Int(frame["reg_vout"])}
	w := &originWalk{scope: scope, bundle: bundle, chain: chain, nr: nr, root: root, modules: modules, lines: originLines(chain), seen: map[bindingPoint]bool{reg: true}, active: originBinding{id: Str(frame["commitment"]), seq: 1, reg: reg}, maxHistory: 16384, expiry: 36000, maxVoluntaryDelay: 35000}
	if chain["network"] == "regtest" {
		w.expiry = 30
	}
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

// A registration pin survives authenticated key rotation, but not re-registration.
func trustedIssuer(_ M, raw any, issuer M, h int64) bool {
	pin := Obj(raw)
	if pin == nil || pin["name"] != issuer["name"] || !samePoint(Obj(pin["registration"]), Obj(issuer["registration"])) {
		return false
	}
	for k := range pin {
		if k != "name" && k != "registration" && k != "valid_from_height" {
			return false
		}
	}
	if floor, ok := pin["valid_from_height"]; ok {
		n := lNum(floor)
		return n >= 0 && n <= h
	}
	return true
}

// VerifyOrigin returns the effective chain-derived NamePin only after every
// authority check required by the selected path has succeeded.
func stripOriginAssertions(in M) {
	for k := range in {
		if strings.HasPrefix(k, "expect_") || k == "assert_binding_id" {
			delete(in, k)
		}
	}
}

// An incomplete proof of the initial binding or status spine carries its
// domain-specific refusal. A void bracket still fails before proof inspection.
type originObservation struct {
	chain, bundle M
	liveStatus    bool
}

func (o originObservation) missingProofBlock(txid string) bool {
	tx := Obj(Obj(o.chain["txs"])[txid])
	if _, known := Obj(o.chain["blocks"])[Str(tx["block_hash"])]; known {
		return false
	}
	origin := docPayload(Obj(o.bundle["origin"]))
	if o.liveStatus && originOutput(o.chain, originPoint(origin["status_seal"]))["spent_by_txid"] == txid {
		return true
	}
	bind := Obj(Obj(o.chain["txs"])[Str(o.bundle["name_binding_txid"])])
	frame, code := txFrame(bind)
	if code != "" || frame["action"] != "0x0c" || !activeRecord(o.chain, bind) {
		return false
	}
	reg := bindingPoint{Str(frame["reg_txid"]), Int(frame["reg_vout"])}
	for _, update := range originLines(o.chain)[reg].updates() {
		if Obj(update)["txid"] == txid {
			return true
		}
	}
	return false
}

func VerifyOrigin(in M, modules []string, root string) (Result, M) {
	return VerifyOriginJournal(in, modules, root, nil)
}

func VerifyOriginJournal(in M, modules []string, root string, j *FencedJournal) (Result, M) {
	refuse := func(code string) (Result, M) { return refused(code), nil }
	chain, b := Obj(in["chain"]), Obj(in["origin_bundle"])
	env := Obj(b["origin"])
	p := Obj(env["payload"])
	issuer := Obj(p["issuer"])
	for _, k := range []string{"guardian_records", "guardian_assents", "roster_records", "recovery_bindings", "voluntary_rebind_bindings"} {
		if v, present := b[k]; present && Arr(v) == nil {
			return refuse(originIncomplete)
		}
	}
	if p == nil || issuer == nil {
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
	originID := contentID(p)
	prior, _ := in["_origin_path"].(map[string]bool)
	if prior[originID] || len(prior) >= 8 {
		return refuse("ORIGIN_UNVERIFIED")
	}
	visited := maps.Clone(prior)
	if visited == nil {
		visited = map[string]bool{}
	}
	visited[originID] = true
	in = maps.Clone(in)
	in["_origin_path"] = visited
	if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return refuse("CHAIN_MISMATCH")
	}
	obs := maps.Clone(in)
	obs["risk_class"] = 1
	obs["_origin_observation"] = originObservation{chain: chain, bundle: b, liveStatus: in["historical_existence_only"] != true}
	if c := ObserveChain(chain, obs); c != "" {
		return refuse(c)
	}
	scope := ChainScope{Network: Str(chain["network"]), Genesis: Str(chain["genesis"])}
	if j == nil && in["journal"] != nil {
		var code string
		j, code = JournalFromSeed(Obj(in["journal"]), scope, root, modules...)
		if code != "" {
			return refuse(code)
		}
	}
	if j != nil {
		if c := j.Check(scope); c != "" {
			return refuse(c)
		}
	}
	anchor := Obj(Obj(chain["txs"])[Str(b["origin_anchor_txid"])])
	h := Int(anchor["confirmed_height"])
	trusted := slices.ContainsFunc(Arr(in["trusted_origin_issuer_pins"]), func(v any) bool { return trustedIssuer(chain, v, issuer, h) })
	if !trusted {
		return refuse("ORIGIN_UNVERIFIED")
	}
	eval := Int(chain["tip_height"])
	if val, ok := in["at_height"]; ok {
		eval = Int(val)
	}
	depth := max(int64(1), Int(in["operator_min_depth"]))
	if anchor["confirmed_height"] == nil || h > eval {
		return refuse("ORIGIN_UNVERIFIED")
	}
	if Int(chain["tip_height"])-h+1 < depth {
		return refuse("CHAIN_DEPTH_INSUFFICIENT")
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
	oid, code := authorityHistory(chain, in, issuer, Obj(issuer["role_policy"]), "cred", h, j, modules, root)
	if code != "" {
		if strings.HasPrefix(code, "NAME_") {
			code = "ORIGIN_UNVERIFIED"
		}
		return refuse(code)
	}
	if oid != "" {
		auth := maps.Clone(in)
		stripOriginAssertions(auth)
		auth["origin_bundle"] = Obj(in["origin_bundles_by_oid"])[oid]
		auth["at_height"] = h
		delete(auth, "historical_existence_only")
		if contentID(docPayload(Obj(Obj(auth["origin_bundle"])["origin"]))) != oid {
			return refuse("ORIGIN_UNVERIFIED")
		}
		r, pin := VerifyOriginJournal(auth, modules, root, j)
		if r.Verdict != "ADMIT_AUTONOMOUS" || !sameNamePolicy(issuer, pin) {
			return refuse("ORIGIN_UNVERIFIED")
		}
	}
	subject := M{"subject_kind": "origin", "subject_id": objectSHA(p)}
	if j != nil && in["historical_existence_only"] != true && in["at_height"] == nil {
		if closed := j.Closure("SUBJECT_ENDED", subject); len(closed) > 0 {
			return refuse("SUBJECT_ENDED")
		}
	}
	w := newOriginWalk(chain, b, modules, root)
	w.minDepth = depth
	w.historical = in["at_height"] != nil
	if w.nr["mode"] == "none" && len(Arr(b["recovery_bindings"])) > 0 {
		return refuse("RECOVERY_FORBIDDEN")
	}
	for _, pol := range []M{Obj(p["guardian_policy"]), w.nr} {
		if !disjointKeys(pol["disposer_pk"], pol["arbiter_pk"]) || !disjointKeys(pol["disposer_pk"], pol["challenger_pk"]) {
			return refuse("ORIGIN_UNVERIFIED")
		}
	}
	bind := Obj(b["name_binding"])
	bindTx := Obj(Obj(chain["txs"])[Str(b["name_binding_txid"])])
	bindH := Int(bindTx["confirmed_height"])
	if bind != nil || in["historical_existence_only"] != true {
		claims := Obj(p["claims"])
		bs := Obj(p["binding_seal"])
		if out := originOutput(chain, originPoint(bs)); out == nil || out["script_pubkey_hex"] != originScriptHex(bs["script_policy"]) {
			return refuse(bindingInvalid)
		}
		bf, c := txFrame(bindTx)
		if c != "" || bf["action"] != "0x0c" || (bindH > eval && in["historical_existence_only"] != true) || bindTx["confirmed_height"] == nil || !originSpends(bindTx, originPoint(p["binding_seal"])) {
			return refuse(bindingInvalid)
		}
		if bindH <= h {
			return refuse(bindingInvalid)
		}
		if c = CheckWitness(chain, bindTx); c != "" {
			return refuse(c)
		}
		initial := w.lines[w.active.reg]
		if initial.first() == nil && initial.complete(bindH) {
			return refuse(bindingInvalid)
		}
		if initial.first() == nil || !initial.complete(bindH) || !activeRecord(chain, initial.first()) {
			return refuse(originIncomplete)
		}
		if bindH > Int(chain["tip_height"])-depth+1 {
			return refuse("CHAIN_DEPTH_INSUFFICIENT")
		}
		ledgerPin := M{"registration": pointObject(w.active.reg), "owner_policy": claims["intended_owner_policy"]}
		if initial.name != claims["intended_name"] || Int(initial.first()["confirmed_height"]) <= h || !originBoundLine(w.scope, ledgerPin, initial, bindH) {
			return refuse(bindingInvalid)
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
			if key == originPoint(p["status_seal"]) {
				return refuse(originIncomplete)
			}
			return refuse(c)
		}
		if out := originOutput(chain, key); out == nil {
			return refuse(originIncomplete)
		} else if script := originScriptHex(s["script_policy"]); script == "" || Str(out["script_pubkey_hex"]) != script {
			if key == originPoint(p["status_seal"]) {
				return refuse(originIncomplete)
			}
			return refuse(badScript)
		}
	}
	if in["historical_existence_only"] == true && bind != nil {
		if c := w.verifyInitialOpening(bind, p); c != "" {
			return refuse(c)
		}
	}
	if in["historical_existence_only"] == true {
		if guardian != nil {
			return Result{Verdict: "ADMIT_WARD"}, nil
		}
		return Result{Verdict: "ADMIT_AUTONOMOUS"}, nil
	}
	check := contractCheck{in: in, chain: chain, scope: scope, journal: j, modules: modules, root: root, height: eval, clock: defaultNum(in, "at_time", Int(chain["now"]))}
	status, code := statusSpine(&check, b, eval)
	if code != "" {
		return refuse(code)
	}
	w.status = status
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
	if w.active.seq == 1 {
		if c := w.verifyInitialOpening(bind, p); c != "" {
			return refuse(c)
		}
	}
	if id := Str(in["assert_binding_id"]); id != "" && id != w.active.id {
		if w.burned || w.rebindOutcome == "cancelled_restored" || w.recoveryOutcome == "cancelled_restored" {
			return refuse("RECOVERY_FORBIDDEN")
		}
		return refuse(bindingInvalid)
	}
	// Test State 3/4 before interpreting the latest B_k as an autonomous
	// binding: an uncompleted transfer cannot grant an already-autonomous key.
	wardPhase := ""
	if guardian != nil {
		clock := in["at_time"]
		if clock == nil && in["at_height"] != nil {
			clock = Obj(chain["block_times"])[strconv.FormatInt(eval, 10)]
		}
		wardPhase = status.phase(w, eval, clock == nil && in["at_height"] == nil, clock)
		if wardPhase == originIncomplete || wardPhase == "CHAIN_DEPTH_INSUFFICIENT" || wardPhase == bindingInvalid {
			return refuse(wardPhase)
		}
		if wardPhase == "GUARDIAN_TRANSFER_PENDING" {
			if status.unopenedMajority {
				return refuse(originIncomplete)
			}
			return refuse(wardPhase)
		}
	}
	line := w.lines[w.active.reg]
	if !line.complete(eval) || line.obj["history_truncated"] == true {
		return refuse(originIncomplete)
	}
	expiry := int64(36000)
	if chain["network"] == "regtest" {
		expiry = 30
	}
	var previous *historyEntry
	targetIndex := -1
	for i, v := range line.updates() {
		if Int(Obj(v)["confirmed_height"]) <= eval {
			targetIndex = i
		}
	}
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
			return refuse(originIncomplete)
		}
		if previous != nil && (height < previous.height || height-previous.height >= expiry) {
			return refuse(bindingInvalid)
		}
		if previous != nil && incompleteOriginInput(u, previous.update) {
			return refuse(originIncomplete)
		}
		if previous != nil && custodyBroken(u, previous.update) {
			return refuse(bindingInvalid)
		}
		// Once the disclosed active binding authenticates a still-unspent
		// registration output, its exact compiled policy resolves the SPK.
		if i == 0 && Obj(u["owner_policy"])["kind"] == "unknown_unspent_spk" {
			if link, c := originLink(u); c != "" {
				return refuse(originIncomplete)
			} else {
				for _, role := range []string{"grant", "cred", "release", "notary"} {
					if link[role] != nil {
						return refuse(originIncomplete)
					}
				}
			}
			disclosed := bind
			if cand := w.active.candidate; cand != nil {
				disclosed = cand.body
				if !cand.recovery {
					disclosed = w.disclosure(cand)
				}
			}
			if disclosed == nil || originScriptHex(disclosed["owner_policy"]) != Obj(u["owner_policy"])["spk_hex"] {
				return refuse(originIncomplete)
			}
			u = maps.Clone(u)
			u["owner_policy"] = disclosed["owner_policy"]
		}
		entry, c := readHistoryEntry(line.name, u, previous, i == targetIndex, root)
		if c != "" {
			if c == "NAME_HISTORY_UNAVAILABLE" {
				return refuse(originIncomplete)
			}
			if w.active.candidate != nil && !w.active.candidate.recovery && c == "NAME_VALUE_INVALID" {
				return refuse(bindingInvalid)
			}
			return refuse(c)
		}
		if entry.writer {
			l := Obj(entry.value["link"])
			f, c := nameFrame(chain, u)
			if c != "" {
				return refuse(c)
			}
			if id := Str(l["origin"]); id != "" && id != w.scope["origin_id"] {
				return refuse(bindingInvalid)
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
	if card := Obj(b["card"]); b["card"] != nil && (card["kind"] != p["origin_class"] || card["name"] != line.name) {
		return refuse("ORIGIN_UNVERIFIED")
	}
	verdict := "ADMIT_AUTONOMOUS"
	if guardian != nil {
		switch phase := wardPhase; phase {
		case "ward":
			roster, c := loadRoster(&check, b)
			if c != "" {
				return refuse(c)
			}
			for _, k := range orderedKeys(Obj(in["expect_slot_states"])) {
				n, e := strconv.ParseInt(k, 10, 64)
				if e != nil || roster.slots[n].state != Obj(in["expect_slot_states"])[k] {
					return assertFailed(Result{Verdict: "ADMIT_WARD"}, "expect_slot_states."+k+" observed "+roster.slots[n].state), nil
				}
			}
			verdict = "ADMIT_WARD"
		case "autonomous":
		default:
			return refuse(phase)
		}
	}
	observed := M{"expect_rebind_outcome": w.rebindOutcome, "expect_recovery_outcome": w.recoveryOutcome, "expect_recovery_burned": w.burned, "expect_active_name": line.name, "expect_emancipated_by_majority": status.emancipatedByMajority}
	for _, k := range orderedKeys(observed) {
		if want, ok := in[k]; ok && !reflect.DeepEqual(want, observed[k]) {
			return assertFailed(Result{Verdict: verdict}, k+" observed "+fmt.Sprint(observed[k])), nil
		}
	}
	return Result{Verdict: verdict}, M{"name": line.name, "registration": line.obj["registration"], "owner_policy": previous.update["owner_policy"]}
}
