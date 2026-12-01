package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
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
func disjoint(value, policy, manifest M) bool {
	var keys []string
	ownerKeys(policy, &keys)
	link := lMap(value["link"])
	nostr := lStr(value["nostr"])
	if nostr == "" {
		nostr = lStr(lMap(lMap(value["nostr"])["names"])["_"])
	}
	if nostr != "" {
		keys = append(keys, nostr)
	}
	if s := lStr(lMap(manifest["service"])["receipt_key"]); s != "" {
		keys = append(keys, s)
	}
	counts := map[string]bool{}
	roleHashes := map[string]bool{}
	pinByHash := map[string]string{}
	roleKeys := map[string]map[string]bool{}
	for _, role := range []string{"grant", "cred", "notary", "release"} {
		v := link[role]
		if v == nil {
			continue
		}
		hash := roleID(v)
		if hash == "" || roleHashes[hash] {
			return false
		}
		roleHashes[hash] = true
		if k, ok := v.(string); ok {
			keys = append(keys, k)
		} else {
			pinByHash[hash] = role
		}
	}
	for role, raw := range lMap(manifest["role_policies"]) {
		pol := lMap(raw)
		hash := objectSHA(pol)
		if roleID(link[role]) != hash {
			continue
		}
		if _, ok := link[role].(string); ok {
			continue
		}
		own := map[string]bool{}
		roleKeys[role] = own
		for _, it := range lList(pol["pks"]) {
			k := lStr(it)
			keys = append(keys, k)
			own[k] = true
		}
	}
	for _, k := range keys {
		if counts[k] {
			return false
		}
		counts[k] = true
		owner := pinByHash[roleID(k)]
		if owner != "" && !roleKeys[owner][k] {
			return false
		}
	}
	return true
}
func parseNameValue(raw string, policy M, root string) (M, string) {
	if raw == "" {
		return M{}, ""
	}
	if len(raw) > 520 {
		return nil, "NAME_VALUE_INVALID"
	}
	// Check the reserved name aliases before the restricted ASCII string checks.
	var top M
	if json.Unmarshal([]byte(raw), &top) == nil {
		for k := range top {
			s := strings.NewReplacer("ﬅ", "st", "ﬆ", "st").Replace(k)
			for _, exact := range []string{"link", "m", "nostr"} {
				if k != exact && strings.EqualFold(s, exact) {
					return nil, "WIRE_DUPLICATE"
				}
			}
		}
	}
	m, c := ParseJCS([]byte(raw))
	if c == "WIRE_DUPLICATE" {
		return nil, c
	}
	if c != "" || ValidateSchema(root, "schemas/name-value.schema.json", m) != "" || !disjoint(m, policy, nil) {
		return nil, "NAME_VALUE_INVALID"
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
	if kind == "unknown_unspent_spk" {
		return h, histErr
	}
	b, ok := lBytes(u["output_script_hex"])
	if !ok {
		return h, scriptErr
	}
	parsed, c := ParseNameScript(b)
	if c != "" || lStr(parsed["name"]) != name || lStr(parsed["op"]) != lStr(u["op"]) {
		return h, scriptErr
	}
	spk, _, c := CompilePolicy(policy)
	if c != "" || lHex(spk) != lStr(parsed["trailing_script_pubkey"]) {
		return h, scriptErr
	}
	h.spk = spk
	h.value, c = parseNameValue(lStr(parsed["value"]), policy, root)
	if c != "" {
		return h, c
	}
	if previous == nil {
		if u["op"] != "NAME_FIRSTUPDATE" {
			return h, histErr
		}
		h.writer = u["firstupdate_self_funded"] == true
		return h, ""
	}
	if u["op"] != "NAME_UPDATE" || !samePoint(lMap(u["prev_input"]), previous.update) {
		return h, histErr
	}
	input := lMap(u["prev_input"])
	wp, _, c := CompilePolicy(lMap(input["witness_policy"]))
	if c != "" || !bytes.Equal(wp, previous.spk) {
		return h, histErr
	}
	sighashes := lList(input["sighash_bytes"])
	h.writer = len(sighashes) > 0 && bytes.Equal(spk, previous.spk)
	for _, b := range sighashes {
		if lNum(b) != 1 {
			h.writer = false
		}
	}
	return h, ""
}
func checkNameRole(in M, lineage M, history []historyEntry, root string) string {
	role := lStr(in["check_role"])
	recent := lNum(in["recent_block_height"])
	current := history[len(history)-1]
	link := lMap(current.value["link"])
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
		start := 0
		for i, e := range history {
			if e.height <= recent {
				start = i
			}
		}
		for _, e := range history[start:] {
			if !bytes.Equal(e.spk, current.spk) {
				return "NAME_OWNER_MISMATCH"
			}
			if roleID(lMap(e.value["link"])[role]) != key {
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
		j, c = JournalFromSeed(lMap(in["journal"]), scope, root)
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
	manifests := lMap(in["manifests"])
	if manifests == nil {
		manifests = lMap(ch["manifests"])
	}
	manifest := lMap(manifests[digest])
	if manifest == nil {
		manifest = lMap(manifests[name])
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
		anchor := lStr(last.update["txid"])
		for i := len(history) - 2; i >= 0; i-- {
			if lStr(lMap(history[i].value["m"])["h"]) != digest {
				break
			}
			anchor = lStr(history[i].update["txid"])
		}
		reg := lMap(lineage["registration"])
		prior := j.ManifestHead(name, reg)
		old := lStr(prior["anchoring_txid"])
		active := old == ""
		for _, e := range history {
			if old == lStr(e.update["txid"]) {
				active = true
			}
		}
		head := M{"name": name, "registration": reg, "anchoring_txid": anchor, "seq": manifest["seq"], "manifest_sha256": digest}
		if s := lMap(manifest["sets"]); s != nil {
			head["sets"] = s
		} else {
			head["sets"] = M{}
		}
		return j.RecordManifest(scope, head, active, in["record_head"] != false, root)
	}
	return ""
}

func ResolveName(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	code := resolveNameCode(in, modules, root, j)
	return ledgerVerdict(code), true
}
func resolveNameCode(in M, modules []string, root string, j *FencedJournal) string {
	ch := lMap(in["chain"])
	if c := ObserveChain(ch, in); c != "" {
		return c
	}
	name := lStr(in["name"])
	lineage := lMap(lMap(ch["names"])[name])
	reg := lMap(in["expected_registration"])
	if reg != nil && !samePoint(reg, lMap(lineage["registration"])) {
		incompleteArchive := false
		for _, v := range lList(lMap(ch["name_registrations"])[name]) {
			candidate := lMap(v)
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
	if lineage["history_truncated"] == true {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	if errHeight := lNum(lineage["first_error_height"]); errHeight >= 0 && target >= errHeight {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	updates := lList(lineage["updates"])
	if len(updates) == 0 || int64(len(updates)) > defaultNum(in, "max_history_steps", 4096) || !samePoint(lMap(lineage["registration"]), lMap(updates[0])) {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	var history []historyEntry
	var previous *historyEntry
	origin := ""
	for i, v := range updates {
		u := lMap(v)
		height := lNum(u["confirmed_height"])
		if height < 0 || previous != nil && height < previous.height {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		if height > target {
			break
		}
		if !activeRecord(ch, u) {
			return "CHAIN_OBSERVATION_VOID"
		}
		live := i+1 == len(updates) || lNum(lMap(updates[i+1])["confirmed_height"]) > target
		entry, c := readHistoryEntry(name, u, previous, live, root)
		if c != "" {
			return c
		}
		if entry.writer {
			if id := lStr(lMap(entry.value["link"])["origin"]); id != "" {
				if origin != "" && origin != id {
					return "ORIGIN_UNVERIFIED"
				}
				origin = id
			}
			frame, c := txFrame(u)
			if c != "" {
				return c
			}
			if frame != nil {
				switch frame["action"] {
				case "0x0b":
					hc, _ := frame["h_c"].(uint64)
					if hc > uint64(height) || hc < uint64(lNum(lMap(updates[0])["confirmed_height"])) {
						return badFrame
					}
				case "0x13":
					return "ORIGIN_STATUS_INCOMPLETE"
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
	if !previous.writer && in["require_writer"] != false {
		return "NAME_WRITER_UNVERIFIED"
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
