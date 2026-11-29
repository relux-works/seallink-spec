package domain

import (
	"encoding/hex"
	"strconv"
)

var setKind = map[string]struct {
	typ   string
	depth int
}{"auth": {"auth", 16}, "devices": {"device", 16}, "certs": {"cert", 20}, "members": {"member", 34}}

func (e env) set(name, kind string, proof, manif, reg, owner M, st *nameState) (M, string) {
	k, ok := setKind[kind]
	if !ok {
		return nil, "WIRE_MEMBER"
	}
	if proof == nil || len(proof) != 3 || obj(proof["head"]) == nil || obj(proof["proof"]) == nil || obj(proof["entry"]) == nil {
		return nil, "WIRE_MEMBER"
	}
	head, entry, path := obj(proof["head"]), obj(proof["entry"]), obj(proof["proof"])
	if c := e.wire(head, "seallink-set-head/1"); c != "" {
		return nil, c
	}
	if c := e.wire(entry, "seallink-"+k.typ+"-entry/1"); c != "" {
		return nil, c
	}
	if len(arr(path["steps"])) != k.depth || len(path) != 3 {
		return nil, "WIRE_MEMBER"
	}
	var c string
	if st == nil {
		st, c = e.name(name, reg, owner, -1)
		if c != "" {
			return nil, c
		}
	}
	m, c := e.manifest(st, manif)
	if c != "" {
		return nil, c
	}
	mismatch := "MANIFEST_MISMATCH"
	if kind == "auth" {
		mismatch = "AUTH_KEY_UNPINNED"
	}
	if kind == "devices" {
		mismatch = "DEVICE_UNAUTHORIZED"
	}
	pin := obj(obj(m["sets"])[kind])
	if pin == nil || head["owner"] != name || head["network"] != m["network"] || head["set_kind"] != kind || ca(head) != s(pin["sha256"]) || !eq(head["seq"], pin["seq"]) || entry["owner"] != name || entry["network"] != m["network"] {
		return nil, mismatch
	}
	leaf := tagObj(entry)
	if leaf != s(path["leaf_digest"]) || !validHex(path["root"], 64) || path["root"] != head["merkle_root"] {
		return nil, mismatch
	}
	cur := tag("seallink-merkle-leaf/1", hexBytes(leaf))
	for _, step := range arr(path["steps"]) {
		a := obj(step)
		if len(a) != 2 || !validHex(a["hash"], 64) {
			return nil, "WIRE_MEMBER"
		}
		sib := hexBytes(a["hash"])
		switch a["side"] {
		case "L":
			cur = tag("seallink-merkle-node/1", append(sib, cur...))
		case "R":
			cur = tag("seallink-merkle-node/1", append(cur, sib...))
		default:
			return nil, "WIRE_MEMBER"
		}
	}
	if hex.EncodeToString(cur) != s(path["root"]) {
		return nil, mismatch
	}
	if kind == "auth" || kind == "devices" {
		if entry["alg"] == nil || entry["alg"] == "bip340" {
			if !disjoint(st.value, st.owner, obj(m["role_policies"]), s(entry["key"])) {
				return nil, "NAME_VALUE_INVALID"
			}
		}
	}
	if st.missingEvidence {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	if o := s(obj(st.value["link"])["origin"]); o != "" {
		if q := e.checkOriginFor(st, false); q != "" {
			return nil, q
		}
	}
	if seal := obj(entry["seal"]); seal != nil {
		key := "seal:" + s(seal["txid"]) + ":" + strconv.FormatInt(n(seal["vout"], -1), 10)
		if x := obj(obj(e.i["journal"])["closures"])[key]; x != nil {
			return nil, "SEAL_SPENT"
		}
		if c, _ := e.seal(seal, false); c != "" {
			return nil, c
		}
	}
	return entry, ""
}
func (e env) setRunner(runner string) string {
	i := e.i
	switch runner {
	case "member_entry_proof":
		ent, c := e.set(s(i["operator_name"]), "members", obj(i["member_proof"]), obj(i["operator_manifest"]), obj(i["expected_registration"]), obj(i["expected_owner_policy"]), nil)
		if c != "" {
			return c
		}
		if !samePin(ent, obj(i["member_pin"])) {
			return "MANIFEST_MISMATCH"
		}
	case "cert_entry_proof":
		stmt := obj(i["statement"])
		if c := e.wire(stmt, "seallink-statement/1"); c != "" {
			return c
		}
		p := obj(stmt["payload"])
		pin := obj(p["issuer"])
		ent, c := e.set(s(pin["name"]), "certs", obj(i["cert_proof"]), obj(i["owner_manifest"]), obj(pin["registration"]), obj(pin["owner_policy"]), nil)
		if c != "" {
			return c
		}
		if ent["statement_id"] != ca(p) || ent["statement_content_addr"] != ca(stmt) || ent["statement_kind"] != p["statement_kind"] || !eq(ent["seq"], p["seq"]) {
			return "MANIFEST_MISMATCH"
		}
		return e.statement()
	default:
		_, c := e.set(s(i["owner_name"]), s(i["set_kind"]), obj(i["entry_proof"]), obj(i["owner_manifest"]), obj(i["expected_registration"]), obj(i["expected_owner_policy"]), nil)
		return c
	}
	return ""
}
func samePin(a, b M) bool {
	return a != nil && b != nil && s(a["name"]) != "" && a["name"] == b["name"] && sameOut(obj(a["registration"]), obj(b["registration"])) && eq(a["owner_policy"], b["owner_policy"])
}
