package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
)

type optMap = map[string]any

const optBadProof = "TICKET_PROOF_INVALID"
const optMainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

func optObj(v any) optMap    { m, _ := v.(map[string]any); return m }
func optList(v any) []any    { a, _ := v.([]any); return a }
func optString(v any) string { s, _ := v.(string); return s }
func optInt(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, e := n.Int64()
		if e == nil {
			return i
		}
	case int:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		if n < 1<<63 {
			return int64(n)
		}
	}
	return -1
}
func optNum(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }
func optHex(v any) []byte        { b, _ := hex.DecodeString(optString(v)); return b }
func optEnc(b []byte) string     { return hex.EncodeToString(b) }
func optHash(v any) string       { return optEnc(wireSHA(wireJCS(v))) }
func optEqual(a, b any) bool     { return reflect.DeepEqual(a, b) }
func optCopy(x optMap) optMap {
	m := optMap{}
	for k, v := range x {
		m[k] = v
	}
	return m
}
func optModules(i optMap) map[string]bool {
	m := map[string]bool{}
	for _, v := range optList(i["enabled_modules"]) {
		m[optString(v)] = true
	}
	return m
}
func optNet(i, p optMap) bool {
	n := i["pinned_network"]
	if n == nil {
		n = "main"
	}
	g := i["pinned_genesis"]
	if g == nil {
		g = optMainGenesis
	}
	return p["network"] == n && p["genesis"] == g
}
func optWire(i, doc optMap) string {
	en := optModules(i)
	if s := wireTypeGate(doc, len(wireJCS(doc)), en); s != "" {
		return s
	}
	return wireValidate(doc, en)
}
func optPost(ok bool) string {
	if !ok {
		return "HARNESS_ASSERTION_FAILED"
	}
	return "ADMIT"
}
func optCompare(m optMap, k string, actual any) bool {
	want, ok := m[k]
	return !ok || optEqual(want, actual)
}
func optOutpoint(v optMap) string { return fmt.Sprintf("%s:%d", v["txid"], optInt(v["vout"])) }

func runOptional(runner string, i map[string]any) (string, bool) {
	modules := map[string]string{"tier2_name_history": "artifact-notarization", "artifact_ticket": "artifact-notarization", "migration": "service-migration", "bearer_session": "bearer-sessions", "session_lifecycle": "bearer-sessions", "federation": "federated-screening"}
	mod, ok := modules[runner]
	if !ok {
		return "", false
	}
	if runner != "session_lifecycle" && !optModules(i)[mod] {
		return "ACTION_UNSUPPORTED", true
	}
	var s string
	switch runner {
	case "tier2_name_history":
		s = optTier2(i)
	case "migration":
		s = optMigration(i)
	case "federation":
		s = optFederation(i)
	case "artifact_ticket":
		s = optTicket(i)
	case "bearer_session":
		s = optBearer(i)
	case "session_lifecycle":
		s = optLifecycle(i)
	}
	return s, s != ""
}
