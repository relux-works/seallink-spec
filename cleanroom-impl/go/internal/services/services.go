// Package services composes optional service operations with the same wire,
// ledger and journal verifiers used by the core entrypoints.
package services

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

type M = map[string]any

var m = protocol.Map
var a = protocol.Array
var s = protocol.String

func n(v any) uint64 {
	if x, ok := v.(int64); ok && x >= 0 {
		return uint64(x)
	}
	x, ok := protocol.Uint(v)
	if ok {
		return x
	}
	x, _ = strconv.ParseUint(s(v), 10, 64)
	return x
}
func copyM(ms ...M) M {
	o := M{}
	for _, v := range ms {
		for k, y := range v {
			o[k] = y
		}
	}
	return o
}
func equal(x, y any) bool { return reflect.DeepEqual(x, y) }
func member(items any, key string) bool {
	switch ar := items.(type) {
	case []string:
		for _, x := range ar {
			if x == key {
				return true
			}
		}
	case []any:
		for _, x := range ar {
			if x == key {
				return true
			}
		}
	}
	return false
}
func hash(o any) string {
	b, e := wire.Canonical(o)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func obs(code string) protocol.Observation {
	if strings.HasPrefix(code, "incomplete: ") {
		return protocol.Missing(strings.TrimPrefix(code, "incomplete: "))
	}
	var o protocol.Observation
	if code == "" {
		o = protocol.Admit()
	} else {
		o = protocol.Refuse(code)
	}
	o.Effects = M{"zero_writes": true, "zero_closures": true, "entries_delta": 0, "closures_delta": 0, "journal_writes": 0}
	return o
}
func change(j *journal.Journal, before M, extra M) protocol.Observation {
	st := j.Snapshot()
	delta := int(n(st["pos"])) - int(n(before["pos"]))
	dc := len(m(st["closures"])) - len(m(before["closures"]))
	o := obs("")
	o.Effects = copyM(o.Effects, M{"journal": st, "entries_delta": delta, "closures_delta": dc, "journal_writes": delta, "zero_writes": delta == 0, "zero_closures": dc == 0, "head_commitment": st["commitment"]}, extra)
	return o
}

type verifier struct {
	root       string
	i, cfg, ch M
}

func (v verifier) wire(o M, typ string, policy M) string {
	cfg := copyM(v.cfg, M{"expected_type": typ})
	if policy != nil {
		cfg["expected_policy"] = policy
	}
	b, e := wire.Canonical(o)
	if e == nil {
		e = wire.Verify(v.root, b, cfg)
	}
	if e != nil {
		return e.Error()
	}
	p := m(o["payload"])
	if p == nil {
		p = o
	}
	if p["network"] != nil && p["network"] != v.ch["network"] || p["genesis"] != nil && p["genesis"] != v.ch["genesis"] {
		return "CHAIN_MISMATCH"
	}
	return ""
}
func (v verifier) resolve(pin M, manifest, autonomous bool) (M, M, string) {
	return domain.ResolvePin(v.root, v.ch, pin, copyM(v.cfg, v.i, M{"require_manifest": manifest, "forbid_ward": autonomous}))
}
func keyPolicy(key any) M { return M{"m": json.Number("1"), "pks": []any{key}} }
func (v verifier) call(name string, extra M) protocol.Observation {
	return domain.Run(v.root, name, copyM(v.i, extra, M{"chain": v.ch}), v.cfg)
}
func (v verifier) open() (*journal.Journal, error) {
	return journal.Open(v.root, m(v.i["journal"]), v.cfg)
}
func (v verifier) now() uint64 { return n(v.ch["now"]) }
func (v verifier) callCode(name string, extra M) string {
	o := v.call(name, extra)
	if o.Incomplete != "" {
		return "incomplete: " + o.Incomplete
	}
	return o.Code
}
func (v verifier) action(k string) M {
	f, e := os.Open(filepath.Join(v.root, "registry", "actions.json"))
	if e != nil {
		return nil
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.UseNumber()
	var o M
	if d.Decode(&o) != nil {
		return nil
	}
	for _, x := range a(o["actions"]) {
		if m(x)["action"] == k {
			return m(x)
		}
	}
	return nil
}
func Run(root, name string, i, cfg map[string]any) protocol.Observation {
	module := map[string]string{"migration": "service-migration", "federation": "federated-screening", "session_open": "bearer-sessions", "bearer_session": "bearer-sessions"}[name]
	if module == "" {
		return protocol.Missing("unknown optional service: " + name)
	}
	cfg = copyM(cfg)
	if mods, ok := i["enabled_modules"]; ok {
		cfg["enabled_modules"] = mods
	}
	if !member(cfg["enabled_modules"], module) {
		return obs("ACTION_UNSUPPORTED")
	}
	v := verifier{root, i, cfg, m(i["chain"])}
	switch name {
	case "migration":
		return v.migration()
	case "federation":
		return v.federation()
	case "session_open":
		return v.sessionOpen()
	default:
		return v.bearer()
	}
}
func constantToken(token string, want any) bool {
	if len(token) != 64 || strings.ToLower(token) != token {
		return false
	}
	if _, e := hex.DecodeString(token); e != nil {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	b, e := hex.DecodeString(s(want))
	return e == nil && subtle.ConstantTimeCompare(b, digest[:]) == 1
}
