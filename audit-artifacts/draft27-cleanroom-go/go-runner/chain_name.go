package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
)

func objectSHA(v any) string {
	b, e := Canonical(v)
	if e != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return lHex(s[:])
}
func roleID(v any) string {
	if k, ok := v.(string); ok && hex32(k) {
		return objectSHA(M{"m": 1, "pks": []any{k}})
	}
	return lStr(lMap(v)["p"])
}
func ownerKeys(v any, k *[]string) {
	switch x := v.(type) {
	case string:
		b, ok := lBytes(x)
		if ok && len(b) == 33 {
			*k = append(*k, lHex(b[1:]))
		}
	case M:
		for _, e := range x {
			ownerKeys(e, k)
		}
	case []any:
		for _, e := range x {
			ownerKeys(e, k)
		}
	}
}

// Multiple NIP-05 aliases and relay hints may refer to the same Nostr key.
func nostrKeySet(value M) map[string]bool {
	keys := map[string]bool{}
	if key, ok := value["nostr"].(string); ok {
		keys[key] = true
	}
	nostr := Obj(value["nostr"])
	for _, v := range Obj(nostr["names"]) {
		keys[Str(v)] = true
	}
	for key := range Obj(nostr["relays"]) {
		keys[key] = true
	}
	return keys
}

// Compare published policy pins against every threshold and subset defined
// in SL-IDEN-003, including subclauses of script branching policies.
func collidingPolicySet(keys []string, pins map[string]string, ownRole string) bool {
	if len(keys) == 0 || len(pins) == 0 {
		return false
	}
	keys = slices.Clone(keys)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	match := func(group []any) bool {
		for m := 1; m <= len(group); m++ {
			hash := objectSHA(M{"m": m, "pks": group})
			if role, ok := pins[hash]; ok && role != ownRole {
				return true
			}
		}
		return false
	}
	var combinations func([]any, int, int) bool
	combinations = func(group []any, start, remaining int) bool {
		if remaining == 0 {
			return match(group)
		}
		for i := start; i <= len(keys)-remaining; i++ {
			if combinations(append(group, keys[i]), i+1, remaining-1) {
				return true
			}
		}
		return false
	}
	for size := 1; size <= len(keys); size++ {
		if size != 1 && size != len(keys) && len(keys) > 8 && size != 2 && size != len(keys)-1 {
			continue
		}
		if combinations(nil, 0, size) {
			return true
		}
	}
	return false
}
func disjoint(value, policy, manifest M) bool {
	roles := map[string]string{}
	pins := map[string]string{}
	link := Obj(value["link"])
	for _, role := range []string{"grant", "cred", "notary", "release"} {
		entry := link[role]
		if entry == nil {
			continue
		}
		id := roleID(entry)
		if id == "" || roles[id] != "" {
			return false
		}
		roles[id] = role
		if Obj(entry) != nil {
			pins[id] = role
		}
	}
	seen := map[string]bool{}
	add := func(keys []string, role string) bool {
		if collidingPolicySet(keys, pins, role) {
			return false
		}
		for _, k := range keys {
			if seen[k] {
				return false
			}
			seen[k] = true
		}
		return true
	}
	var owner []string
	ownerKeys(policy, &owner)
	slices.Sort(owner)
	if !add(slices.Compact(owner), "") {
		return false
	}
	for _, sub := range Obj(policy["keys"]) {
		var branch []string
		ownerKeys(sub, &branch)
		if collidingPolicySet(branch, pins, "") {
			return false
		}
	}
	var nostr []string
	for key := range nostrKeySet(value) {
		if !CryptoKeyValid("bip340", key) {
			return false
		}
		nostr = append(nostr, key)
	}
	if !add(nostr, "") {
		return false
	}
	if k := Str(Obj(manifest["service"])["receipt_key"]); k != "" && !add([]string{k}, "") {
		return false
	}
	for _, role := range []string{"grant", "cred", "notary", "release"} {
		entry := link[role]
		if key, ok := entry.(string); ok {
			if !CryptoKeyValid("bip340", key) || !add([]string{key}, role) {
				return false
			}
		} else if pol := Obj(Obj(manifest["role_policies"])[role]); pol != nil && objectSHA(pol) == roleID(entry) {
			if !add(stringsIn(pol["pks"]), role) {
				return false
			}
		}
	}
	return true
}
func nameAlias(raw string) bool {
	var top M
	if json.Unmarshal([]byte(raw), &top) != nil {
		return false
	}
	for key := range top {
		folded := strings.NewReplacer("ﬅ", "st", "ﬆ", "st").Replace(key)
		for _, exact := range []string{"link", "m", "nostr"} {
			if key != exact && strings.EqualFold(folded, exact) {
				return true
			}
		}
	}
	return false
}

func parseNameValue(raw string, policy M, root string) (M, string) {
	if raw == "" {
		return M{}, ""
	}
	if len(raw) > 520 {
		return nil, "NAME_VALUE_INVALID"
	}
	// Check the reserved name aliases before the restricted ASCII string checks.
	if nameAlias(raw) {
		return nil, "WIRE_DUPLICATE"
	}
	m, c := ParseJCS([]byte(raw))
	if c == "WIRE_DUPLICATE" {
		return nil, c
	}
	if c != "" || ValidateSchema(root, "schemas/name-value.schema.json", m) != "" || !disjoint(m, policy, nil) {
		return nil, "NAME_VALUE_INVALID"
	}
	for _, relays := range lMap(lMap(m["nostr"])["relays"]) {
		for _, relay := range lList(relays) {
			registry, err := loadWire(root)
			if err != nil || !registry.locators.publicNetworkURI(lStr(relay), "wss") {
				return nil, "NAME_VALUE_INVALID"
			}
		}
	}
	return m, ""
}

func samePoint(a, b M) bool {
	return hex32(a["txid"]) && lStr(a["txid"]) == lStr(b["txid"]) && lNum(a["vout"]) >= 0 && lNum(a["vout"]) == lNum(b["vout"])
}

type historyEntry struct {
	update, value M
	spk           []byte
	writer        bool
	height        int64
}

func readHistoryEntry(name string, u M, previous *historyEntry, live bool, root string) (historyEntry, string) {
	histErr := "NAME_HISTORY_UNAVAILABLE"
	scriptErr := histErr
	if live {
		scriptErr = badScript
	}
	h := historyEntry{update: u, height: lNum(u["confirmed_height"])}
	policy := lMap(u["owner_policy"])
	kind := lStr(policy["kind"])
	b, ok := lBytes(u["output_script_hex"])
	if !ok {
		return h, scriptErr
	}
	parsed, authoredEncoding := parseConsensusName(b)
	if parsed == nil || parsed["name"] != name || parsed["op"] != u["op"] {
		return h, scriptErr
	}
	tail, _ := lBytes(parsed["trailing_script_pubkey"])
	if previous == nil && u["op"] != "NAME_FIRSTUPDATE" || previous != nil && (u["op"] != "NAME_UPDATE" || !samePoint(lMap(u["prev_input"]), previous.update)) {
		return h, histErr
	}
	if kind == "unsupported_script" {
		if p, exists := policy["spk_hex"]; exists && p != lHex(tail) {
			return h, scriptErr
		}
		if live {
			return h, badScript
		}
		h.spk = tail
		h.value = M{}
		return h, ""
	}
	if kind == "unknown_unspent_spk" {
		if !v0Program(tail) || policy["spk_hex"] != lHex(tail) {
			return h, histErr
		}
		h.spk = tail
		h.value = M{}
		if previous == nil {
			if u["firstupdate_self_funded"] == true {
				return h, histErr
			}
			return h, ""
		}
		// An unsupported previous script positively breaks custody. For a
		// supported transfer, its witness must still identify the authority.
		priorKind := Obj(previous.update["owner_policy"])["kind"]
		if priorKind == "unsupported_script" {
			return h, ""
		}
		input := Obj(u["prev_input"])
		witness := Obj(input["witness_policy"])
		if priorKind == "unknown_unspent_spk" || bytes.Equal(previous.spk, tail) ||
			witness == nil || witness["kind"] == "unknown_unspent_spk" || len(Arr(input["sighash_bytes"])) == 0 {
			return h, histErr
		}
		return h, ""
	}
	spk, _, c := CompilePolicy(policy)
	if c != "" || !bytes.Equal(spk, tail) {
		return h, scriptErr
	}
	h.spk = spk
	// Values from transfers and unverified writers cannot establish role or identity facts.
	parseValue := func(raw string) (M, string) {
		if !authoredEncoding {
			return nil, badScript
		}
		if live {
			return parseNameValue(raw, policy, root)
		}
		if raw == "" {
			return M{}, ""
		}
		if len(raw) > 520 {
			return nil, "NAME_VALUE_INVALID"
		}
		if nameAlias(raw) {
			return nil, "WIRE_DUPLICATE"
		}
		m, code := ParseJCS([]byte(raw))
		if code == "WIRE_DUPLICATE" {
			return nil, code
		}
		if code != "" {
			return nil, "NAME_VALUE_INVALID"
		}
		return m, ""
	}
	if previous == nil {
		if u["op"] != "NAME_FIRSTUPDATE" {
			return h, histErr
		}
		h.writer = u["firstupdate_self_funded"] == true
		if h.writer {
			h.value, c = parseValue(lStr(parsed["value"]))
		}
		return h, c
	}
	if u["op"] != "NAME_UPDATE" || !samePoint(lMap(u["prev_input"]), previous.update) {
		return h, histErr
	}
	input := lMap(u["prev_input"])
	oldPolicy := lMap(input["witness_policy"])
	if oldPolicy["kind"] == "unknown_unspent_spk" {
		return h, histErr
	}
	wp, _, c := CompilePolicy(oldPolicy)
	if c != "" || !bytes.Equal(wp, previous.spk) {
		h.value = M{}
		return h, ""
	}
	sighashes := lList(input["sighash_bytes"])
	h.writer = len(sighashes) > 0 && bytes.Equal(spk, previous.spk)
	for _, b := range sighashes {
		if lNum(b) != 1 {
			h.writer = false
		}
	}
	if h.writer {
		h.value, c = parseValue(lStr(parsed["value"]))
	}
	return h, c
}
func checkNameRole(in M, lineage M, history []historyEntry, root string) string {
	role := lStr(in["check_role"])
	recent := lNum(in["recent_block_height"])
	current := history[len(history)-1]
	if recent >= 0 && recent < history[0].height {
		return "NAME_OWNER_MISMATCH"
	}
	var baseline historyEntry
	for idx := len(history) - 1; idx >= 0; idx-- {
		if !bytes.Equal(current.spk, history[idx].spk) {
			break
		}
		if history[idx].writer {
			baseline = history[idx]
			break
		}
	}
	link := lMap(baseline.value["link"])

	key := roleID(link[role])
	if key == "" {
		return "NAME_ROLE_CHANGED"
	}
	presented := lMap(in["presented_role_policy"])
	if presented != nil || lMap(link[role]) != nil {
		if objectSHA(presented) != key {
			return "WIRE_SIGNATURE"
		}
		if !disjoint(current.value, lMap(current.update["owner_policy"]), M{"role_policies": M{role: presented}}) {
			return "NAME_VALUE_INVALID"
		}
	}
	if recent >= 0 {
		// The baseline is the last effective entry at the recent height.
		// Check every update at that height as an intermediate rotation can
		// be reversed in the very same block.
		start := 0
		for idx, entry := range history {
			if entry.height > recent {
				break
			}
			start = idx
			if entry.height == recent {
				break
			}
		}
		lastAtRecent := history[start]
		for _, entry := range history[start:] {
			if entry.height > recent {
				break
			}
			lastAtRecent = entry
		}
		if !bytes.Equal(lastAtRecent.spk, current.spk) {
			return "NAME_OWNER_MISMATCH"
		}
		if !lastAtRecent.writer {
			return "NAME_ROLE_CHANGED"
		}
		for _, e := range history[start:] {
			// A same-block inert update resets the baseline but supplies no policy.
			if e.height == recent && !e.writer {
				continue
			}
			if !bytes.Equal(e.spk, current.spk) {
				return "NAME_OWNER_MISMATCH"
			}
			if e.writer && roleID(lMap(e.value["link"])[role]) != key {
				return "NAME_ROLE_CHANGED"
			}
		}
	}
	if _, historical := in["at_height"]; historical {
		return ""
	}
	for _, v := range lList(lineage["mempool_updates"]) {
		u := lMap(v)
		if u["unparseable"] == true {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		next, c := readHistoryEntry(lStr(in["name"]), u, &current, true, root)
		if c != "" {
			return c
		}
		if !bytes.Equal(next.spk, current.spk) {
			return "NAME_OWNER_MISMATCH"
		}
		if next.writer && roleID(lMap(next.value["link"])[role]) != key {
			return "NAME_ROLE_CHANGED"
		}
		current = next
	}
	return ""
}
func nameManifest(in, lineage M, history []historyEntry, j *FencedJournal, modules []string, root string) string {
	ch := lMap(in["chain"])
	scope := ChainScope{Network: lStr(ch["network"]), Genesis: lStr(ch["genesis"])}
	if j == nil && lMap(in["journal"]) != nil {
		var c string
		j, c = JournalFromSeed(lMap(in["journal"]), scope, root, modules...)
		if c != "" {
			return c
		}
	}
	if j != nil {
		if c := j.Check(scope); c != "" {
			return c
		}
	}
	last := history[len(history)-1]
	pin := lMap(last.value["m"])
	if pin == nil {
		return "MANIFEST_UNAVAILABLE"
	}
	digest := lStr(pin["h"])
	name := lStr(in["name"])
	var manifest M
	for _, store := range []M{lMap(in["manifests"]), lMap(ch["manifests"])} {
		manifest = lMap(store[digest])
		if manifest == nil {
			manifest = lMap(store[name])
		}
		if manifest != nil {
			break
		}
	}
	if manifest == nil {
		return "MANIFEST_UNAVAILABLE"
	}
	if objectSHA(manifest) != digest || manifest["network"] != scope.Network || manifest["owner"] != name || lNum(manifest["seq"]) != lNum(pin["s"]) {
		return "MANIFEST_MISMATCH"
	}
	b, e := Canonical(manifest)
	if e != nil {
		return "MANIFEST_MISMATCH"
	}
	if c := ValidateWire(root, b, "seallink-manifest/1", modules); c != "" {
		return c
	}
	if !disjoint(last.value, lMap(last.update["owner_policy"]), manifest) {
		return "NAME_VALUE_INVALID"
	}
	if j != nil {
		reg := lMap(lineage["registration"])
		prior := j.ManifestHead(name, reg)
		old := lStr(prior["anchoring_txid"])
		anchor := lStr(last.update["txid"])
		for i := len(history) - 1; i >= 0; i-- {
			if !history[i].writer || lStr(lMap(history[i].value["m"])["h"]) != digest {
				break
			}
			// An identical pin can span several renewals. Keep a stored
			// anchor if it still belongs to this uninterrupted sequence.
			if lStr(history[i].update["txid"]) == old && lStr(prior["manifest_sha256"]) == digest {
				anchor = old
				break
			}
		}
		active := old == ""
		for _, e := range history {
			if old == lStr(e.update["txid"]) {
				active = true
			}
		}
		head := M{"name": name, "registration": reg, "anchoring_txid": anchor, "seq": manifest["seq"], "manifest_sha256": digest}
		if sets := lMap(manifest["sets"]); len(sets) != 0 {
			head["sets"] = sets
		}
		return j.RecordManifest(scope, head, active, in["record_head"] != false, root)
	}
	return ""
}

// A fully verified OriginBundle may establish that a 0x13 was cancelled or
// rejected. Only Go callers that have checked the effective NamePin can pass
// this marker; fixture JSON cannot manufacture its dynamic type.
type verifiedOriginBinding struct{}

func ResolveName(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	if seed := lMap(in["journal"]); j == nil && seed != nil {
		chain := lMap(in["chain"])
		var code string
		j, code = JournalFromSeed(seed, ChainScope{lStr(chain["network"]), lStr(chain["genesis"])}, root, modules...)
		if code != "" {
			return refused(code), true
		}
	}
	code := resolveNameCode(in, modules, root, j)
	return ledgerVerdict(code), true
}
func resolveNameCode(in M, modules []string, root string, j *FencedJournal) string {
	return resolveNameWithRole(in, modules, root, j, false)
}

// A historical lookup may stop at the first custody break past the requested
// height, provided every update through that break is present and verified.
func historicalPrefix(chain, lineage M, name string, atHeight, maxSteps int64, root string) ([]any, int64) {
	updates := Arr(lineage["updates"])
	limit := int64(len(updates))
	if limit < 2 || !samePoint(Obj(lineage["registration"]), Obj(updates[0])) {
		return updates, -1
	}
	for i := int64(1); i < limit; i++ {
		row := Obj(updates[i])
		h := lNum(row["confirmed_height"])
		if h <= atHeight || !custodyBroken(row, Obj(updates[i-1])) {
			continue
		}
		if errAt := lNum(lineage["first_error_height"]); (errAt >= 0 && errAt < h) || (lineage["history_truncated"] == true && errAt < 0) {
			break
		}
		prefix := updates[:i+1]
		var prior *historyEntry
		for idx, raw := range prefix {
			u := Obj(raw)
			if lNum(u["confirmed_height"]) <= atHeight && int64(idx) >= maxSteps {
				return updates, -1
			}
			if !activeRecord(chain, u) || prior != nil && lNum(u["confirmed_height"]) < prior.height {
				return updates, -1
			}
			e, c := readHistoryEntry(name, u, prior, false, root)
			if c != "" {
				return updates, -1
			}
			prior = &e
		}
		return prefix, h
	}
	return updates, -1
}

// Only the live invocation path sets authenticatedGrantRole after authenticating
// the issuer signature and ruling out an applicable credential break.
func resolveNameWithRole(in M, modules []string, root string, j *FencedJournal, authenticatedGrantRole bool) string {
	ch := lMap(in["chain"])
	if c := ObserveChain(ch, in); c != "" {
		return c
	}
	name := lStr(in["name"])
	lineage := lMap(lMap(ch["names"])[name])
	reg := lMap(in["expected_registration"])
	if reg != nil && !samePoint(reg, lMap(lineage["registration"])) {
		_, historical := in["at_height"]
		if !historical && lineage != nil {
			return "NAME_OWNER_MISMATCH"
		}
		incompleteArchive := false
		for _, v := range lList(lMap(ch["name_registrations"])[name]) {
			candidate := lMap(v)
			if !historical {
				if candidate["history_truncated"] == true {
					incompleteArchive = true
				}
				continue
			}
			if samePoint(reg, lMap(candidate["registration"])) {
				lineage = candidate
				break
			}
			if candidate["history_truncated"] == true {
				incompleteArchive = true
			}
		}
		if lineage == nil && incompleteArchive {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if lineage != nil && !samePoint(reg, lMap(lineage["registration"])) {
			return "NAME_OWNER_MISMATCH"
		}
	}
	if lineage == nil {
		return "NAME_NOT_FOUND"
	}
	target := defaultNum(in, "at_height", lNum(ch["tip_height"]))
	if target < 0 || target > lNum(ch["tip_height"]) {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	updates := Arr(lineage["updates"])
	stoppedAt := int64(-1)
	maxSteps := min(int64(16384), defaultNum(in, "max_history_steps", defaultNum(Obj(in["binding_profile"]), "max_name_history_entries", 16384)))
	if in["at_height"] != nil {
		updates, stoppedAt = historicalPrefix(ch, lineage, name, target, maxSteps, root)
	}
	if lineage["history_truncated"] == true && stoppedAt < 0 {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	if errHeight := lNum(lineage["first_error_height"]); errHeight >= 0 && target >= errHeight {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	if len(updates) == 0 || !samePoint(lMap(lineage["registration"]), lMap(updates[0])) {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	var history []historyEntry
	var previous *historyEntry
	origin := ""
	segmentStart := int64(-1)
	for i, v := range updates {
		u := lMap(v)
		height := lNum(u["confirmed_height"])
		if height < 0 || previous != nil && height < previous.height {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if height > target {
			// A historical answer still depends on an unbroken outpoint chain
			// through its first later custody break (or through the tip).
			if i > 0 && (!samePoint(Obj(u["prev_input"]), Obj(updates[i-1])) || !activeRecord(ch, u) || height < Int(Obj(updates[i-1])["confirmed_height"])) {
				return "NAME_HISTORY_UNAVAILABLE"
			}
			if stoppedAt >= 0 && height == stoppedAt {
				break
			}
			if lStr(in["check_role"]) != "" && in["recent_block_height"] != nil {
				if lMap(u["owner_policy"])["kind"] == "unsupported_script" {
					return "NAME_OWNER_MISMATCH"
				}
				if _, _, code := CompilePolicy(lMap(u["owner_policy"])); code != "" {
					return badScript
				}
				if lMap(lMap(u["prev_input"])["witness_policy"])["kind"] == "unknown_unspent_spk" {
					return "NAME_HISTORY_UNAVAILABLE"
				}
			}
			if laterBreakCandidate(ch, u) &&
				lMap(lMap(u["prev_input"])["witness_policy"])["kind"] == "unknown_unspent_spk" {
				return "NAME_HISTORY_UNAVAILABLE"
			}
			continue
		}
		if int64(i) >= maxSteps {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if !activeRecord(ch, u) {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		live := i+1 == len(updates) || lNum(lMap(updates[i+1])["confirmed_height"]) > target
		entry, c := readHistoryEntry(name, u, previous, live, root)
		if c != "" {
			return c
		}
		if previous != nil && custodyBroken(u, previous.update) {
			segmentStart = height
		}
		if entry.writer {
			if id := lStr(lMap(entry.value["link"])["origin"]); id != "" {
				if origin != "" && origin != id {
					return "ORIGIN_UNVERIFIED"
				}
				origin = id
			}
			frame, c := nameFrame(ch, u)
			if c != "" {
				return c
			}
			if frame != nil {
				switch frame["action"] {
				case "0x0b":
					hc := Int(frame["h_c"])
					if hc < 0 || hc > height {
						return badFrame
					}
					if segmentStart >= 0 && hc < segmentStart {
						break
					}
					if hc < lNum(lMap(updates[0])["confirmed_height"]) {
						return badFrame
					}
				case "0x13":
					if _, ok := in["_verified_rebind"].(verifiedOriginBinding); !ok {
						return "ORIGIN_STATUS_INCOMPLETE"
					}
				}
				if frame["critical_scope"] == "forward_only" {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
			}
		}
		history = append(history, entry)
		previous = &history[len(history)-1]
	}
	if previous == nil {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	expiry := int64(36000)
	if ch["network"] == "regtest" {
		expiry = 30
	}
	if target >= previous.height+expiry {
		return "NAME_EXPIRED"
	}
	if p, ok := in["expected_owner_policy"]; ok {
		b, _, c := CompilePolicy(lMap(p))
		if c != "" {
			return badScript
		}
		if !bytes.Equal(b, previous.spk) {
			return "NAME_OWNER_MISMATCH"
		}
	}
	// Diagnostic name lookups may inspect an unverified owner update. Its
	// role and manifest values cannot authorize downstream operations.
	if !previous.writer && (in["require_writer"] != false || in["check_manifest"] == true) {
		return "NAME_WRITER_UNVERIFIED"
	}
	if in["require_custody_chain"] == true && segmentStart >= 0 {
		return "NAME_WRITER_UNVERIFIED"
	}
	if authenticatedGrantRole {
		if c := grantRetirement(in, lineage, history, j, root); c != "" {
			return c
		}
	}
	if lStr(in["check_role"]) != "" {
		if c := checkNameRole(in, lineage, history, root); c != "" {
			return c
		}
	}
	if in["check_manifest"] == true {
		return nameManifest(in, lineage, history, j, modules, root)
	}
	return ""
}

// A possible retroactive break requires identifying its writer even when the
// lookup concerns an earlier height. A bare hint can require more evidence,
// but cannot itself authenticate a break.
func laterBreakCandidate(chain, update M) bool {
	f, _ := nameFrame(chain, update)
	if f["action"] == "0x0b" {
		return true
	}
	b, ok := lBytes(update["opreturn_hex"])
	if !ok {
		return false
	}
	f, _ = DecodeFrame(b)
	return f["action"] == "0x0b"
}

func grantRetirement(in, lineage M, history []historyEntry, j *FencedJournal, root string) string {
	ch := lMap(in["chain"])
	scope := ChainScope{lStr(ch["network"]), lStr(ch["genesis"])}
	policy := objectSHA(in["presented_role_policy"])
	subject := M{"subject_kind": "role", "name": in["name"], "registration": lineage["registration"], "role": "grant", "policy_sha256": policy}
	recent := lNum(in["recent_block_height"])
	if recent < 0 {
		return ""
	}
	if j != nil {
		if closure := j.Closure("NAME_ROLE_CHANGED", subject); closure != nil {
			cut := lNum(Obj(closure["subject"])["retired_before_height"])
			if cut < 0 {
				return "JOURNAL_LOST"
			}
			if recent < cut {
				return "NAME_ROLE_CHANGED"
			}
		}
	}
	retired := int64(-1)
	prior := history[0]
	observe := func(next historyEntry, height int64) {
		if next.writer && prior.writer && bytes.Equal(prior.spk, next.spk) && roleID(lMap(prior.value["link"])["grant"]) == policy && roleID(lMap(next.value["link"])["grant"]) != policy {
			retired = height
		}
		prior = next
	}
	for _, next := range history[1:] {
		observe(next, next.height)
	}
	for _, item := range lList(lineage["mempool_updates"]) {
		u := lMap(item)
		if u["unparseable"] == true {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		next, c := readHistoryEntry(lStr(in["name"]), u, &prior, true, root)
		if c != "" {
			return c
		}
		observe(next, lNum(ch["tip_height"])+1)
	}
	if recent >= retired {
		return ""
	}
	subject["retired_before_height"] = retired
	if j != nil {
		body := M{"cause": "NAME_ROLE_CHANGED", "subject": subject, "observed_at": ch["now"], "observed_height": ch["tip_height"]}
		if c := j.RecordClosure(scope, body, root); c != "" {
			return c
		}
	}
	return "NAME_ROLE_CHANGED"
}
