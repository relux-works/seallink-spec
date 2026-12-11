package seallink

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type statementLocation struct {
	name, kind, signer, subject string
	registration                bindingPoint
}
type statementWatermark struct {
	seq    int64
	digest string
}

// Canonicalize the scheme and host while preserving path/query octets.
func statementEndpoint(endpoint string) string {
	scheme, rest, hasScheme := strings.Cut(endpoint, "://")
	prefix := ""
	if hasScheme {
		scheme = strings.ToLower(scheme)
		prefix = scheme + "://"
	} else {
		scheme = ""
		rest = endpoint
		if before, after, opaque := strings.Cut(endpoint, ":"); opaque && !bareAuthority(endpoint) {
			return strings.ToLower(before) + ":" + after
		}
	}
	authority := authorityCandidate(rest)
	tail := rest[len(authority):]
	if tail == "/" {
		tail = ""
	}
	u, err := url.Parse("//" + authority)
	if err != nil || u.User != nil {
		return endpoint
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + ip.String() + "]"
	}
	port := u.Port()
	if (scheme == "https" || scheme == "wss" || scheme == "blossom") && port == "443" || (scheme == "ssh" || scheme == "sftp") && port == "22" {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return prefix + host + tail
}

func statementBody(env M) M {
	p := docPayload(env)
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
		scope["endpoint"] = statementEndpoint(Str(s["endpoint"]))
		scope["transport"] = strings.ToLower(Str(s["transport"]))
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
	return M{"signer_class": "role", "issuer_name": issuer["name"], "issuer_registration": issuer["registration"], "statement_kind": p["statement_kind"], "scope_key": contentID(M{"scope": scope, "statement_kind": p["statement_kind"]}), "seq": p["seq"], "statement_id": contentID(p)}
}

func statementKey(body M) statementLocation {
	return statementLocation{Str(body["issuer_name"]), Str(body["statement_kind"]), Str(body["signer_class"]), Str(body["scope_key"]), originPoint(body["issuer_registration"])}
}

func (j *FencedJournal) planStatementHead(body M) (func(), string) {
	k := statementKey(body)
	next := statementWatermark{Int(body["seq"]), Str(body["statement_id"])}
	floor, hasFloor := j.statementHeads[k]
	// The signer-neutral key records the latest committed payload, including
	// a fresh owner statement superseding a higher-sequence device statement.
	activeKey := k
	activeKey.signer = ""
	active := j.statementHeads[activeKey]
	if k.signer == "device" {
		ownerKey := k
		ownerKey.signer = "role"
		if owner, ok := j.statementHeads[ownerKey]; ok && (!hasFloor || owner.seq > floor.seq) {
			floor, hasFloor = owner, true
		}
	}
	if hasFloor && (next.seq < floor.seq || next.seq == floor.seq && next != active) {
		return nil, "MANIFEST_ROLLBACK"
	}
	return func() {
		if j.statementHeads == nil {
			j.statementHeads = make(map[statementLocation]statementWatermark)
		}
		j.statementHeads[k] = next
		j.statementHeads[activeKey] = next
	}, ""
}

// A snapshot indexed by an implementation-specific string key is only usable
// if each value independently binds its issuer, registration, kind and scope.
func (j *FencedJournal) seedStatementHeads(seed M, root string) string {
	raw, ok := seed["statement_heads"]
	if !ok {
		return ""
	}
	heads := Arr(raw)
	if heads == nil {
		return "JOURNAL_LOST"
	}
	for _, item := range heads {
		b := journalClone(Obj(item))
		if ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/StatementHeadSeed", b) != "" {
			return "JOURNAL_LOST"
		}
		if b["reg_key"] != nil {
			h, n, _ := strings.Cut(Str(b["reg_key"]), ":")
			v, e := strconv.ParseUint(n, 10, 32)
			if e != nil {
				return "JOURNAL_LOST"
			}
			point := M{"txid": h, "vout": int64(v)}
			if b["issuer_registration"] != nil && !samePoint(point, Obj(b["issuer_registration"])) {
				return "JOURNAL_LOST"
			}
			b["issuer_registration"] = point
		}
		b["signer_class"] = defaultString(b["signer_class"], "role")
		apply, code := j.planStatementHead(b)
		if code != "" {
			return code
		}
		apply()
	}
	return ""
}

func (j *FencedJournal) checkStatementHead(scope ChainScope, body M) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	_, code := j.planStatementHead(body)
	return code
}

func (j *FencedJournal) recordStatementHead(scope ChainScope, body M, root string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	if _, code := j.planStatementHead(body); code != "" {
		return code
	}
	// Rollback compares both classes, but each signer must persist its own head.
	if old, ok := j.statementHeads[statementKey(body)]; ok && Int(body["seq"]) == old.seq && body["statement_id"] == old.digest {
		return ""
	}
	return j.appendLocked(scope, "statement-head", body, root)
}
