package identity

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/schema"
)

// Internal verify_set_entry outcome classes, mapped to entry-point specific refusal codes by
// SetEntryReq.Unpinned / SetEntryReq.Mismatch (SPEC-03 §3.1, §5 item 2, §6 item 1).
const (
	codeUnpinned = "\x00set-unpinned" // owner manifest carries no sets.<kind> pin
	codeMismatch = "\x00set-mismatch" // head / entry / proof do not verify against the pin
)

// SetEntryReq is one chain-anchored verify_set_entry call.
type SetEntryReq struct {
	Kind          string
	OwnerName     string
	Proof         any            // {head, entry, proof}
	OwnerManifest map[string]any // presented owner manifest (nil = resolve via cascade)
	ExpectedReg   map[string]any
	ExpectedOwner map[string]any
	ForbidWard    bool
	Res           *names.Resolution // pre-resolved + gated owner (skips resolve & gate)

	// Refusal codes for the two internal classes ("" = MANIFEST_MISMATCH).
	Unpinned string
	Mismatch string

	// Check runs after Merkle/pin verification (entry/command matching), before the SL-IDEN-003
	// disjointness check. Post runs after disjointness, before the entry seal evaluation.
	Check func(entry map[string]any) string
	Post  func(entry map[string]any) string
}

// SetEntryResult is a verified set entry.
type SetEntryResult struct {
	Res      *names.Resolution
	Status   *origin.Status
	Manifest map[string]any
	Head     map[string]any
	Entry    map[string]any
}

func (r *SetEntryReq) mapCode(c string) string {
	switch c {
	case codeUnpinned:
		if r.Unpinned != "" {
			return r.Unpinned
		}
		return "MANIFEST_MISMATCH"
	case codeMismatch:
		if r.Mismatch != "" {
			return r.Mismatch
		}
		return "MANIFEST_MISMATCH"
	}
	return c
}

// VerifySetEntry implements the unified chain-anchored verify_set_entry (SPEC-03 §3.1):
// wrapper/wire structure -> resolve_name -> origin gate -> resolve_manifest (SL-IDEN-008) ->
// sets.<kind> pin -> head/entry/Merkle (exact depth D) -> caller checks -> SL-IDEN-003
// disjointness of disclosed bip340 keys -> entry seal at >= operator_min_depth with journal.
func (e *Env) VerifySetEntry(r *SetEntryReq) (*SetEntryResult, string) {
	out, c := e.verifySetEntry(r)
	return out, r.mapCode(c)
}

func (e *Env) verifySetEntry(r *SetEntryReq) (*SetEntryResult, string) {
	depth, err := merkle.SetDepth(r.Kind)
	if err != nil {
		return nil, "WIRE_MEMBER"
	}
	entryType, _ := merkle.SetEntryType(r.Kind)
	pm, ok := r.Proof.(map[string]any)
	if !ok {
		return nil, "WIRE_MEMBER"
	}
	for k := range pm {
		if k != "head" && k != "entry" && k != "proof" {
			return nil, "WIRE_MEMBER"
		}
	}
	head, hasH := pm["head"].(map[string]any)
	entry, hasE := pm["entry"].(map[string]any)
	proof, hasP := pm["proof"].(map[string]any)
	if !hasH || !hasE || !hasP {
		return nil, "WIRE_MEMBER"
	}
	if w := e.wireObj(head, merkle.SetHeadType); w != "" {
		return nil, w
	}
	if w := e.wireObj(entry, entryType); w != "" {
		return nil, w
	}
	// SPEC-GAP G-SETPROOF-SCHEMA: the generic SetEntryMerkleProof (16..34 steps) is the
	// wire schema; the per-kind exact depth is a semantic (pin) check.
	if !schema.Valid("schemas/common.schema.json#/$defs/SetEntryMerkleProof", proof) {
		return nil, "WIRE_MEMBER"
	}
	out := &SetEntryResult{Head: head, Entry: entry}
	res := r.Res
	if res == nil {
		var code string
		res, code = e.resolve(r.OwnerName, r.ExpectedReg, r.ExpectedOwner)
		if code != "" {
			return out, code
		}
		st, code := e.gate(res, r.ForbidWard)
		if code != "" {
			return out, code
		}
		out.Status = st
	}
	out.Res = res
	man, code := e.manifest(res, r.OwnerManifest)
	if code != "" {
		return out, code
	}
	out.Manifest = man
	if chain.Mp(chain.Mp(man, "sets"), r.Kind) == nil {
		return out, codeUnpinned
	}
	// head binding (network, owner) to the authenticated owner manifest
	if chain.S(head, "network") != chain.S(man, "network") || chain.S(head, "owner") != chain.S(man, "owner") ||
		chain.S(entry, "network") != chain.S(head, "network") || chain.S(entry, "owner") != chain.S(head, "owner") {
		return out, "MANIFEST_MISMATCH"
	}
	if chain.S(head, "set_kind") != r.Kind {
		return out, codeMismatch
	}
	if n := len(chain.A(proof, "steps")); n != depth {
		return out, codeMismatch
	}
	if _, err := merkle.VerifySetEntryProof(r.Kind, pm); err != nil {
		return out, codeMismatch
	}
	if err := merkle.CheckSetHeadPin(head, r.Kind, man); err != nil {
		return out, codeMismatch
	}
	if r.Check != nil {
		if c := r.Check(entry); c != "" {
			return out, c
		}
	}
	if (r.Kind == merkle.SetKindAuth || r.Kind == merkle.SetKindDevices) && entryAlg(entry) == "bip340" {
		if c := names.Disjoint(res.Value, res.OwnerPolicy, rolePolicies(man), []string{chain.S(entry, "key")}); c != "" {
			return out, c
		}
	}
	if r.Post != nil {
		if c := r.Post(entry); c != "" {
			return out, c
		}
	}
	if seal := chain.Mp(entry, "seal"); seal != nil {
		if c := e.evalSeal(seal); c != "" {
			return out, c
		}
	}
	return out, ""
}

func (e *Env) wireObj(obj map[string]any, typ string) string {
	return wireVerify(obj, e.wireOpts(typ))
}
