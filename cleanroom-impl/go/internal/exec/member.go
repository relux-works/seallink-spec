package exec

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

func init() { MemberCheck = memberCheck }

// memberCheck verifies member_class membership of rec via a chain-anchored depth-34
// MemberEntryProof against at least one pinned operator's confirmed manifest.sets.members.
func memberCheck(s *state, rule, rec map[string]any) bool {
	proofs := chain.Mp(s.r.Bundle, "member_proofs")
	for _, op := range chain.A(rule, "operators") {
		om, _ := op.(map[string]any)
		res, code := names.Resolve(s.v, chain.S(om, "name"), names.Opts{ExpectedRegistration: chain.Mp(om, "registration"), ExpectedOwnerPolicy: chain.Mp(om, "owner_policy"), MaxHistorySteps: s.r.O.MaxHistorySteps, RequireWriter: true, Profile: s.profile()})
		if code != "" {
			continue
		}
		man, code := res.Manifest(s.v, chain.Mp(s.r.Bundle, "manifests"), nil)
		if code != "" {
			continue
		}
		for _, p := range proofs {
			pm, _ := p.(map[string]any)
			head, entry := chain.Mp(pm, "head"), chain.Mp(pm, "entry")
			if wire.VerifyObject(head, &wire.Options{ExpectedType: "seallink-set-head/1"}).Code != "" || wire.VerifyObject(entry, &wire.Options{ExpectedType: "seallink-member-entry/1"}).Code != "" {
				continue
			}
			if merkle.CheckSetHeadPin(head, "members", man) != nil {
				continue
			}
			if chain.S(entry, "owner") != res.Name || chain.S(entry, "network") != s.v.Network() {
				continue
			}
			if chain.S(entry, "name") != chain.S(rec, "name") || !names.SamePolicy(entry["registration"], rec["registration"]) || !names.SamePolicy(entry["owner_policy"], rec["owner_policy"]) {
				continue
			}
			if _, err := merkle.VerifySetEntryProof("members", pm); err != nil {
				continue
			}
			if AuthSealCheck(s.v, s.r.J, entry, s.r.O.OperatorMinDepth) != "" {
				continue
			}
			return true
		}
	}
	return false
}
