package origin

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/names"
)

// GateOpts configures the universal origin/rebind/end gate (SPEC-04, SPEC-06 §4 Step 7b).
type GateOpts struct {
	TrustedPins       []any          // trusted_origin_issuer_pins (NamePin list)
	ForbidWard        bool           // RUNNERS.md §3.2 forbid_ward policy
	AtHeight          *int64         // historical evaluation height (nil = tip)
	Bundle            map[string]any // origin_bundle
	BundlesByOID      map[string]any // origin_bundles_by_oid
	Journal           *journal.Journal
	OperatorMinDepth  int64
	MaxAutomatonSteps int64
	MaxHistorySteps   int64
	HistoricalOnly    bool  // historical_existence_only
	AtTime            int64 // historical at_time (0 = none)
	AssertBindingID   string
}

// Status is the verified origin status of a resolved name.
type Status struct {
	Certified            bool
	OriginID             string
	Class                string // person | agent | organization | "" (unverified)
	Ward                 bool
	Origin               map[string]any // origin payload
	EffectiveOwnerPolicy map[string]any
	EffectiveName        string
	Detail               string
}

// Verdict returns ADMIT_WARD / ADMIT_AUTONOMOUS.
func (s *Status) Verdict() string {
	if s != nil && s.Ward {
		return "ADMIT_WARD"
	}
	return "ADMIT_AUTONOMOUS"
}

// DetectOrigin returns the origin_id bound to a resolved registration via link.origin history
// (subject to registrar-taint rules) or the chain's registered_bindings index.
func DetectOrigin(v *chain.View, res *names.Resolution) string {
	if res == nil {
		return ""
	}
	if rb := chain.Mp(v.M, "registered_bindings"); rb != nil {
		if oid := chain.S(rb, res.RegKey()); oid != "" {
			return oid
		}
	}
	for _, u := range res.All {
		if !u.Confirmed {
			continue
		}
		l, _ := u.Value["link"].(map[string]any)
		oid, _ := l["origin"].(string)
		if oid == "" {
			continue
		}
		// registrar-funded FIRSTUPDATE link.origin takes no effect unless owner-authored
		if u.Op == "NAME_FIRSTUPDATE" && !u.WriterVerified {
			continue
		}
		if !u.Authored && u.Op != "NAME_FIRSTUPDATE" {
			continue
		}
		return oid
	}
	return ""
}

// Gate is the universal origin gate. Implemented in automaton.go (VerifyStatus).
var Gate = func(v *chain.View, res *names.Resolution, o GateOpts) (*Status, string) {
	oid := DetectOrigin(v, res)
	if oid == "" {
		return &Status{}, ""
	}
	if o.Bundle == nil {
		if b, ok := o.BundlesByOID[oid].(map[string]any); ok {
			o.Bundle = b
		}
	}
	if o.Bundle == nil {
		return &Status{OriginID: oid}, "ORIGIN_UNVERIFIED"
	}
	st, code := VerifyStatus(v, o.Bundle, o)
	if code != "" {
		return st, code
	}
	if st.OriginID != oid {
		return st, "ORIGIN_UNVERIFIED"
	}
	if o.ForbidWard && st.Ward {
		return st, "WARD_AUTONOMOUS_FORBIDDEN"
	}
	return st, ""
}

// VerifyStatus implements verify_origin_and_status over an origin bundle (automaton.go).
var VerifyStatus = func(v *chain.View, bundle map[string]any, o GateOpts) (*Status, string) {
	return &Status{}, "ORIGIN_UNVERIFIED"
}
