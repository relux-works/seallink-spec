package seallink

import (
	"maps"
	"sync"
)

type statementLocation struct {
	network, genesis, name, subject string
	registration                    bindingPoint
}
type statementWatermark struct {
	seq    int64
	digest string
}

// StatementCache tracks the high water mark of each immutable statement slot.
type StatementCache struct {
	mu    sync.Mutex
	heads map[statementLocation]statementWatermark
}

func statementLocationOf(p M) statementLocation {
	s := Obj(p["subject"])
	scope := M{}
	add := func(fields ...string) {
		for _, k := range fields {
			if v, ok := s[k]; ok {
				scope[k] = v
			}
		}
	}
	switch p["statement_kind"] {
	case "config-section":
		add("host_id", "section")
	case "transport-binding":
		add("endpoint", "transport")
	case "identity-link":
		peer := Obj(s["peer"])
		scope = M{"peer_name": peer["name"], "peer_registration": peer["registration"], "relation": s["relation"]}
	case "profile-section":
		add("section_kind")
	case "root-rotate":
		add("host_id")
	case "root-cancel":
		add("host_id", "override_id")
	case "migration-accept", "migration-fence":
		add("migration_id")
	}
	issuer := Obj(p["issuer"])
	return statementLocation{Str(p["network"]), Str(p["genesis"]), Str(issuer["name"]), contentID(M{"scope": scope, "statement_kind": p["statement_kind"]}), originPoint(issuer["registration"])}
}

// apply serializes concurrent admissions in the same cache. If authenticated
// manifest persistence fails, no new statement high water mark is published.
func (c *StatementCache) apply(env M, commit func() Result) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := docPayload(env)
	k := statementLocationOf(p)
	next := statementWatermark{Int(p["seq"]), contentID(env)}
	if old, ok := c.heads[k]; ok && (next.seq < old.seq || next.seq == old.seq && next.digest != old.digest) {
		return refused("MANIFEST_ROLLBACK")
	}
	r := commit()
	if r.Verdict == "ADMIT" {
		if c.heads == nil {
			c.heads = map[statementLocation]statementWatermark{}
		}
		c.heads[k] = next
	}
	return r
}

// copyTo carries verifier-local continuity through replacement of its journal
// handle. The inactive replacement has not yet been published to callers.
func (c *StatementCache) copyTo(replacement *StatementCache) {
	c.mu.Lock()
	defer c.mu.Unlock()
	replacement.heads = maps.Clone(c.heads)
}
