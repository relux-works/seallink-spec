package seallink

import (
	"bytes"
	"encoding/binary"

	"slices"
)

type spvHistory struct {
	cursor             M
	owner              M
	spk                []byte
	height, index      int64
	entries            int64
	writer             bool
	tipValidated       bool
	custodyBroken      bool
	registrationHeight int64
	segmentHeight      int64
	authors            []any
	frames             []any
	atHeight           *int64
	previousSigner     M
}

func spvOwner(p M) ([]byte, string) {
	if p["kind"] == "branch" {
		return nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	spk, _, c := CompilePolicy(p)
	if c != "" {
		return nil, badSPV
	}
	return spk, ""
}

// A historical continuation may carry an exact native script commitment when
// the current owner key or witness script has not yet appeared on chain.
func cursorScript(policy, snapshot M, height int64, at any) ([]byte, string) {
	if policy["kind"] != "unknown_unspent_spk" {
		return spvOwner(policy)
	}
	spk := strictHex(Str(policy["spk_hex"]), -1)
	if at == nil || snapshot == nil || Int(snapshot["at_height"]) != Int(at) || height <= Int(at) || !v0Program(spk) {
		return nil, badSPV
	}
	return spk, ""
}

func (p *spvHistory) start(page, in M) string {
	p.cursor = Obj(in["expected_cursor"])
	p.index = -1
	if pin := in["expected_registration"]; pin != nil && !lEqual(pin, page["registration"]) {
		return badSPV
	}
	p.owner = Obj(in["expected_owner_policy"])
	if _, c := spvOwner(p.owner); c != "" {
		return c
	}
	if p.cursor == nil {
		for _, k := range []string{"cursor_height", "cursor_vout", "cursor_txid", "cursor_owner_policy"} {
			if _, ok := page[k]; ok {
				return badSPV
			}
		}
		if len(Arr(page["updates"])) == 0 {
			if page["has_more"] != true || page["next_header_checkpoint"] == nil || page["next_cursor"] != nil || page["final_owner_policy"] != nil {
				return badSPV
			}
			p.owner = nil
			return ""
		}
	} else {
		if p.cursor["name"] != page["name"] || !lEqual(p.cursor["registration"], page["registration"]) {
			return badSPV
		}
		for _, k := range []string{"height", "vout", "txid"} {
			if !lEqual(p.cursor[k], page["cursor_"+k]) {
				return badSPV
			}
		}
		p.entries = Int(p.cursor["entries_seen"])
		p.writer = p.cursor["writer_verified"] == true
		p.tipValidated = p.cursor["tip_value_validated"] == true
		p.custodyBroken = p.cursor["custody_broken"] == true
		p.height = Int(p.cursor["height"])
		p.index = Int(p.cursor["last_tx_index"])
		p.segmentHeight = Int(p.cursor["h_seg"])
		p.registrationHeight = Int(p.cursor["registration_height"])
		if p.cursor["registration_height"] == nil || p.registrationHeight < 0 || p.segmentHeight < p.registrationHeight || p.segmentHeight > p.height || !p.custodyBroken && p.segmentHeight != p.registrationHeight || p.index < 1 {
			return badSPV
		}
		p.owner = Obj(p.cursor["owner_policy"])
	}
	var c string
	p.spk, c = cursorScript(p.owner, Obj(p.cursor["at_height_snapshot"]), p.height, in["at_height"])
	if c != "" {
		return c
	}
	if v, ok := page["cursor_owner_policy"]; ok {
		other, c := cursorScript(Obj(v), Obj(p.cursor["at_height_snapshot"]), p.height, in["at_height"])
		if c != "" || !bytes.Equal(other, p.spk) {
			return badSPV
		}
	}
	return ""
}
func (p *spvHistory) updateFrames(tx *spvTx, height int64, all, rotated, allow bool) string {
	if !all {
		return ""
	}
	future := p.atHeight != nil && height > *p.atHeight
	var found M
	for _, o := range tx.out {
		frame, code := DecodeFrame(o.script)
		if code != "" || frame != nil && (found != nil || binaryValueNonzero(o.value)) {
			if future {
				return ""
			}
			return badSPV
		}
		if frame != nil {
			found = frame
		}
	}
	if found == nil || future && found["action"] != "0x0b" {
		return ""
	}
	if found["action"] == "0x0b" {
		hc := Int(found["h_c"])
		if hc < 0 || hc > height || hc < p.registrationHeight && !p.custodyBroken {
			if future {
				return ""
			}
			return badSPV
		}
		if p.custodyBroken && hc < p.segmentHeight {
			return ""
		}
	}
	if !rotated && (found["critical_scope"] == "forward_only" || found["action"] == "0x13" && !allow) {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	p.frames = append(p.frames, found)
	return ""
}

func binaryValueNonzero(v []byte) bool {
	for _, b := range v {
		if b != 0 {
			return true
		}
	}
	return false
}
func (p *spvHistory) update(page, proof M, hdr []byte, expiry int64, allow bool, root string) string {
	if len(hdr) != 80 || proof["block_hash"] != displayHash(doubleSHA(hdr)) || proof["block_header_hex"] != lHex(hdr) {
		return badSPV
	}
	h, idx := Int(proof["block_height"]), Int(proof["tx_index"])
	if p.cursor != nil && (h < p.height || h >= p.height+expiry || h == p.height && (idx <= p.index || proof["block_hash"] != p.cursor["last_block_hash"])) {
		return badSPV
	}
	tx, prev, ok := parseUpdateProof(proof, hdr)
	if !ok {
		return badSPV
	}
	var newName M
	var strict bool
	vout := -1
	for i, o := range tx.out {
		m, canonical := parseConsensusName(o.script)
		if m != nil {
			strict = canonical
			if vout != -1 {
				return badSPV
			}
			newName = m
			vout = i
		}
	}
	if vout < 0 || newName["name"] != page["name"] {
		return badSPV
	}
	var old M
	inIndex := -1
	prevIndex := uint32(0)
	for i, o := range tx.in {
		if bytes.Equal(o.out[:32], prev.txid) {
			j := binary.LittleEndian.Uint32(o.out[32:])
			if uint64(j) >= uint64(len(prev.out)) {
				return badSPV
			}
			name, _ := parseConsensusName(prev.out[j].script)
			if name == nil {
				continue
			}
			if inIndex != -1 {
				return badSPV
			}
			inIndex, prevIndex, old = i, j, name
		}
	}
	if inIndex < 0 {
		return badSPV
	}
	oldSpk := strictHex(Str(old["trailing_script_pubkey"]), -1)
	newSpk := strictHex(Str(newName["trailing_script_pubkey"]), -1)
	first := p.cursor == nil
	if first {
		p.registrationHeight, p.segmentHeight = h, h
		reg := Obj(page["registration"])
		if reg["txid"] != displayHash(tx.txid) || Int(reg["vout"]) != int64(vout) || newName["op"] != "NAME_FIRSTUPDATE" || old["op"] != "NAME_NEW" || !v0Program(newSpk) {
			return badSPV
		}
		rand := strictHex(Str(newName["rand"]), -1)
		if rand == nil || !cryptEq(lHash160(append(rand, []byte(Str(page["name"]))...)), old["hash20"]) {
			return badSPV
		}
	} else if newName["op"] != "NAME_UPDATE" || (old["op"] != "NAME_UPDATE" && old["op"] != "NAME_FIRSTUPDATE") || old["name"] != page["name"] || p.cursor["txid"] != displayHash(prev.txid) || Int(p.cursor["vout"]) != int64(prevIndex) || !bytes.Equal(oldSpk, p.spk) {
		return badSPV
	}
	var signer M
	var all bool
	if proof["proof_kind"] == "legacy_firstupdate" {
		if !first || v0Program(oldSpk) || bytes.Equal(oldSpk, newSpk) {
			return badSPV
		}
	} else if !first || v0Program(oldSpk) {
		signer, all, ok = verifyUpdateWitness(tx, inIndex, prev.out[prevIndex], oldSpk)
		if !ok {
			// A registrar can use a custom native P2WSH script. Its
			// commitment still has to open, and it proves no authorship.
			input := tx.in[inIndex]
			if !first || bytes.Equal(oldSpk, newSpk) || len(oldSpk) != 34 ||
				len(input.script) != 0 || len(input.stack) == 0 ||
				!bytes.Equal(compactHash(input.stack[len(input.stack)-1]), oldSpk[2:]) {
				return badSPV
			}
			policy, _, _, _ := spvWitnessPolicy(input.stack)
			if policy != nil {
				return badSPV
			}
		}
	}
	p.previousSigner = signer
	rotated := !bytes.Equal(oldSpk, newSpk)
	if !first && rotated && (!all || !v0Program(newSpk)) {
		p.custodyBroken = true
		p.segmentHeight = h
	}
	authored := all && !rotated
	p.tipValidated = false // Only a validated owner-authored value sets this cursor bit.
	withinCut := p.atHeight == nil || h <= *p.atHeight
	if authored && withinCut {
		if !strict {
			return badSPV
		}
		value := Str(newName["value"])
		if value == "" {
			value = "{}"
		}
		if len(value) > 520 {
			return badSPV
		}
		if _, err := ParseJCS([]byte(value)); err != "" {
			return badSPV
		}
		_, check := parseNameValue(value, signer, root)
		p.tipValidated = check == ""
	}
	if c := p.updateFrames(tx, h, authored, rotated, allow); c != "" {
		return c
	}
	if withinCut {
		p.entries++
	}
	p.writer = authored
	if p.entries > 16384 {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	p.authors = append(p.authors, authored)
	p.owner = signer
	if rotated {
		// The new script commitment is resolved by the next spend, the
		// authenticated next cursor, or the terminal policy pin.
		p.owner = nil
	}
	p.spk = newSpk
	p.cursor = M{"name": page["name"], "registration": page["registration"], "registration_height": p.registrationHeight, "h_seg": p.segmentHeight, "last_block_hash": proof["block_hash"], "last_tx_index": idx, "entries_seen": p.entries, "writer_verified": p.writer, "tip_value_validated": p.tipValidated, "custody_broken": p.custodyBroken, "height": h, "txid": displayHash(tx.txid), "vout": vout}
	p.height = h
	p.index = idx
	return ""
}
func (p *spvHistory) finish(page, in M, hdrs spvHeaders, expiry int64) string {
	if p.cursor == nil {
		return "" // Verified pre-registration header bridge carries no name authority.
	}
	tip := hdrs.tip
	if tip < p.height {
		return badSPV
	}
	if tip >= p.height+expiry && p.atHeight == nil {
		return "NAME_EXPIRED"
	}
	if page["has_more"] != true && in["current_time"] != nil {
		age := int64(5400)
		if v, ok := in["max_tip_age_seconds"]; ok {
			age = Int(v)
		}
		time := int64(binary.LittleEndian.Uint32(hdrs.byHeight[tip][68:72]))
		if Int(in["current_time"])-time > age {
			return "CHAIN_TIP_STALE"
		}
	}
	if next, ok := page["next_cursor"]; ok {
		n := Obj(next)
		for _, k := range []string{"height", "vout", "txid", "registration_height", "h_seg", "last_block_hash", "last_tx_index", "name", "registration", "entries_seen", "writer_verified", "tip_value_validated", "custody_broken"} {
			if !lEqual(n[k], p.cursor[k]) {
				return badSPV
			}
		}
		spk, c := cursorScript(Obj(n["owner_policy"]), Obj(n["at_height_snapshot"]), p.height, in["at_height"])
		if c != "" || !bytes.Equal(spk, p.spk) {
			return badSPV
		}
		p.owner = Obj(n["owner_policy"])
	} else if page["has_more"] == true {
		return badSPV
	}
	if v, ok := page["final_owner_policy"]; ok && p.atHeight == nil {
		spk, c := spvOwner(Obj(v))
		if c != "" || !bytes.Equal(spk, p.spk) || !lEqual(v, in["expected_owner_policy"]) {
			return badSPV
		}
		p.owner = Obj(v)
	}
	if page["has_more"] != true && p.atHeight == nil {
		pin := Obj(in["expected_owner_policy"])
		spk, code := spvOwner(pin)
		if code != "" || !bytes.Equal(spk, p.spk) {
			return badSPV
		}
		p.owner = pin
		if p.writer && !p.tipValidated {
			return badSPV
		}
		if in["require_writer"] == true && !p.writer || in["require_custody_chain"] == true && p.custodyBroken {
			return "NAME_WRITER_UNVERIFIED"
		}
	}
	// Never mutate the caller's trusted cursor.
	latest := M{}
	for k, v := range p.cursor {
		latest[k] = v
	}
	latest["owner_policy"] = p.owner
	p.cursor = latest
	return ""
}

// NameHistoryPageResult contains the verified state a caller can carry to the
// next page. A pre-registration bridge authenticates only header continuity.
type NameHistoryPageResult struct {
	HeaderCheckpoint       M
	NextCursor             M
	FinalOwnerPolicy       M
	OwnerAuthored          []any
	BridgedPreRegistration bool
	StoppedAtHSeg          *int64
	SLNKFrames             []any
	WriterVerified         bool
	EntriesSeen            int64
}

func VerifyNameHistoryPage(in M, modules []string, root string) (NameHistoryPageResult, Result) {
	page := Obj(in["page"])
	bad := func(c string) (NameHistoryPageResult, Result) {
		if c == "SCHEMA_UNAVAILABLE" {
			return NameHistoryPageResult{}, incomplete("required SPV schema unavailable")
		}
		return NameHistoryPageResult{}, refused(c)
	}
	serialized, e := Canonical(page)
	if e != nil {
		return bad("WIRE_MEMBER")
	}
	if len(serialized) > 4<<20 {
		return bad("WIRE_SIZE")
	}
	if c := ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage", page); c != "" {
		return bad(c)
	}
	if !slices.Contains(modules, "artifact-notarization") {
		return bad("ACTION_UNSUPPORTED")
	}
	network, genesis := Str(in["pinned_network"]), Str(in["pinned_genesis"])
	if network == "" {
		network = "main"
	}
	if genesis == "" {
		genesis = mainGenesis
	}
	if network != "main" && network != "regtest" || network != Str(page["network"]) || genesis != Str(page["genesis"]) || network == "main" && genesis != mainGenesis {
		return bad("CHAIN_MISMATCH")
	}
	updates := Arr(page["updates"])
	if len(updates) == 0 && page["has_more"] == true && len(Arr(page["headers"])) < 2 {
		return bad(badSPV)
	}
	if int64(len(updates)) > Int(page["limit"]) {
		return bad(badSPV)
	}
	hdrs, c := verifyHeaders(page, in, root)
	if c != "" {
		return bad(c)
	}
	if cursor := in["expected_cursor"]; !lEqual(cursor, nil) {
		if c := ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor", cursor); c != "" {
			if c == "SCHEMA_UNAVAILABLE" {
				return bad(c)
			}
			return bad(badSPV)
		}
	}
	p := spvHistory{authors: []any{}, frames: []any{}}
	if c = p.start(page, in); c != "" {
		return bad(c)
	}
	expiry := int64(36000)
	if network == "regtest" {
		expiry = 30
	}
	atHeight := in["at_height"]
	historical := atHeight != nil
	target := Int(atHeight)
	if p.cursor != nil {
		firstHeight := Int(Obj(Arr(page["headers"])[0])["height"])
		if hdr := hdrs.byHeight[p.height]; (in["trusted_checkpoint"] == nil || p.height >= firstHeight) && (hdr == nil || p.cursor["last_block_hash"] != displayHash(doubleSHA(hdr))) {
			return bad(badSPV)
		}
	}
	var atTarget spvHistory
	if historical {
		if target < 0 || target > hdrs.tip && page["has_more"] != true {
			return bad(badSPV)
		}
		p.atHeight = &target
		if p.cursor != nil {
			snap := Obj(p.cursor["at_height_snapshot"])
			if snap != nil {
				sh := Int(snap["height"])
				if Int(snap["at_height"]) != target || sh < p.registrationHeight || sh > target || sh > p.height {
					return bad(badSPV)
				}
			}
			if p.height <= target {
				atTarget = p
			} else if target >= p.registrationHeight {
				if snap == nil {
					return bad(badSPV)
				}
				atTarget = p
				atTarget.owner = Obj(snap["owner_policy"])
				atTarget.spk, c = spvOwner(atTarget.owner)
				if c != "" {
					return bad(badSPV)
				}
				atTarget.height = Int(snap["height"])
				atTarget.writer = snap["writer_verified"] == true
				atTarget.tipValidated = snap["tip_value_validated"] == true
				atTarget.custodyBroken = snap["custody_broken"] == true
			}
		}
	}
	evaluateHistorical := func() string {
		if atTarget.cursor == nil || target < p.registrationHeight {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if target >= atTarget.height+expiry {
			return "NAME_EXPIRED"
		}
		pin := Obj(in["expected_owner_policy"])
		spk, code := spvOwner(pin)
		if code != "" || !bytes.Equal(spk, atTarget.spk) || atTarget.writer && !atTarget.tipValidated {
			return badSPV
		}
		if in["require_writer"] == true && !atTarget.writer || in["require_custody_chain"] == true && atTarget.custodyBroken {
			return "NAME_WRITER_UNVERIFIED"
		}
		atTarget.owner = pin
		return ""
	}
	stop := func() (NameHistoryPageResult, Result) {
		if code := evaluateHistorical(); code != "" {
			return bad(code)
		}
		h := p.segmentHeight
		return NameHistoryPageResult{HeaderCheckpoint: hdrs.checkpoint, FinalOwnerPolicy: atTarget.owner,
			OwnerAuthored: p.authors, SLNKFrames: p.frames, WriterVerified: atTarget.writer, EntriesSeen: p.entries, StoppedAtHSeg: &h}, admitted()
	}
	if historical && p.custodyBroken && p.segmentHeight > target {
		return stop()
	}
	maxSteps := defaultNum(in, "max_history_steps", 16384)
	for _, raw := range updates {
		u := Obj(raw)
		h := Int(u["block_height"])
		if c = p.update(page, u, hdrs.byHeight[h], expiry, in["allow_unresolved_voluntary_rebind"] == true, root); c != "" {
			return bad(c)
		}
		if p.entries > maxSteps {
			return bad("NAME_HISTORY_UNAVAILABLE")
		}
		if historical && h <= target {
			atTarget = p
		} else if historical {
			if atTarget.owner == nil && p.previousSigner != nil {
				spk, code := spvOwner(p.previousSigner)
				if code == "" && bytes.Equal(spk, atTarget.spk) {
					atTarget.owner = p.previousSigner
				}
			}
			if p.custodyBroken && p.segmentHeight > target {
				return stop()
			}
		}
	}
	if p.entries > maxSteps {
		return bad("NAME_HISTORY_UNAVAILABLE")
	}
	if c = p.finish(page, in, hdrs, expiry); c != "" {
		return bad(c)
	}
	writer := p.writer
	if historical && p.cursor != nil {
		if page["has_more"] != true {
			if code := evaluateHistorical(); code != "" {
				return bad(code)
			}
			if v, ok := page["final_owner_policy"]; ok && !lEqual(v, atTarget.owner) {
				return bad(badSPV)
			}
			p.owner = atTarget.owner
			writer = atTarget.writer
		} else if atTarget.cursor != nil {
			if atTarget.owner == nil && bytes.Equal(atTarget.spk, p.spk) {
				atTarget.owner = p.owner
			}
			if atTarget.owner == nil {
				return bad(badSPV)
			}
			snap := M{"at_height": target, "height": atTarget.height, "owner_policy": atTarget.owner,
				"writer_verified": atTarget.writer, "tip_value_validated": atTarget.tipValidated,
				"custody_broken": atTarget.custodyBroken}
			if claim, ok := Obj(page["next_cursor"])["at_height_snapshot"]; (ok || p.height > target) && !lEqual(claim, snap) {
				return bad(badSPV)
			}
			p.cursor["at_height_snapshot"] = snap
		}
	}
	return NameHistoryPageResult{HeaderCheckpoint: hdrs.checkpoint, NextCursor: p.cursor, FinalOwnerPolicy: p.owner, OwnerAuthored: p.authors, SLNKFrames: p.frames, WriterVerified: writer, EntriesSeen: p.entries, BridgedPreRegistration: p.cursor == nil}, admitted()
}

func SPVRun(runner string, in M, modules []string, root string) (Result, bool) {
	if runner != "tier2_name_history" {
		return Result{}, false
	}
	page, r := VerifyNameHistoryPage(in, modules, root)
	if r.Verdict != "ADMIT" {
		return r, true
	}
	var stop any
	if page.StoppedAtHSeg != nil {
		stop = *page.StoppedAtHSeg
	}
	checks := map[string]any{"expect_slnk_frames": page.SLNKFrames, "expect_stopped_at_h_seg": stop, "expect_entries_seen": page.EntriesSeen, "expect_writer_verified": page.WriterVerified, "expect_final_owner_policy": page.FinalOwnerPolicy, "expect_owner_authored": page.OwnerAuthored, "expect_next_header_checkpoint": page.HeaderCheckpoint, "expect_next_cursor": page.NextCursor, "expect_next_cursor_owner_policy": page.NextCursor["owner_policy"], "expect_final_owner_policy_is_none": page.FinalOwnerPolicy == nil, "expect_bridged_pre_registration": page.BridgedPreRegistration}
	for _, k := range orderedKeys(checks) {
		if want, ok := in[k]; ok && !lEqual(want, checks[k]) {
			return assertFailed(r, k+" disagrees with verified output"), true
		}
	}
	return Result{Verdict: "ADMIT", Evidence: M{
		"stopped_at_h_seg": stop, "slnk_frames": page.SLNKFrames,
		"next_header_checkpoint":   page.HeaderCheckpoint,
		"next_cursor":              page.NextCursor,
		"final_owner_policy":       page.FinalOwnerPolicy,
		"owner_authored":           page.OwnerAuthored,
		"bridged_pre_registration": page.BridgedPreRegistration,
	}}, true
}

// parseRegistrarPrefix accepts the registrar's consensus NAME_NEW prefix,
// including legacy trailing scripts which cannot establish SealLink authorship.
func parseRegistrarPrefix(b []byte) M {
	m, _ := parseConsensusName(b)
	if m["op"] != "NAME_NEW" {
		return nil
	}
	return m
}
