package exec

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/wire"
)

// BackingRequest asks for the complete SPEC-06 §4 backing-grant chain admission (Steps 3a,
// 4-10 and 11b-11d) without a signed invocation: used by bearer sessions (SPEC-06 §5),
// federated screening (SPEC-07 §3) and migration (SPEC-07 §2).
type BackingRequest struct {
	V                   *Request // V.Inv may be nil
	ProofPath           []any    // [{grant_id, issuance_txid?, batch_proof?}, ...]
	Action              string   // action to authorize ("" = skip 11b-11d)
	Target              string
	Arguments           map[string]any
	Now                 int64 // decision clock (0 = chain.now)
	SkipExecutorBinding bool
}

// Backing is the verified backing-grant chain.
type Backing struct {
	Root, Leaf       map[string]any // payloads
	RootEnv, LeafEnv map[string]any
	IDs              []string
	Cap              map[string]any
	Ward             bool
	state            *state
}

// VerifyBacking runs the shared grant-chain admission. Returns (backing, refusal code).
func VerifyBacking(b *BackingRequest) (*Backing, string) {
	r := b.V
	s := &state{r: r, v: r.V}
	if s.v == nil {
		return nil, "CHAIN_UNHEALTHY"
	}
	s.now = s.v.Now()
	if b.Now != 0 {
		s.now = b.Now
	}
	s.action = b.Action
	s.actReg = registry.Get().Actions[b.Action]
	if prof := chain.Mp(chain.Mp(r.Cfg, "action_profiles"), b.Action); s.actReg == nil && prof != nil {
		s.actReg = prof
	}
	s.invP = map[string]any{"proof_path": b.ProofPath, "action": b.Action, "target": b.Target, "arguments": b.Arguments,
		"genesis": s.v.Genesis(), "network": s.v.Network()}
	if r.Inv != nil {
		s.invID = hex.EncodeToString(wire.ObjectID(r.Inv))
	}
	if c := s.loadGrants(); c != "" {
		return nil, c
	}
	rc := 1
	if s.actReg != nil {
		if n, ok := chain.I(s.actReg, "risk_class"); ok {
			rc = int(n)
		}
	}
	if c := s.v.CheckObservation(chain.ObsConfig{PinnedNetwork: r.O.PinnedNetwork, PinnedGenesis: r.O.PinnedGenesis, RequireBracket: r.O.RequireBracket, RiskClass: rc}); c != "" {
		return nil, c
	}
	if c := s.chainIDs(); c != "" {
		return nil, c
	}
	if s.idMismatch {
		return nil, "WIRE_MEMBER"
	}
	if r.J != nil {
		if (r.J.Network != "" && r.J.Network != s.v.Network()) || (r.J.Genesis != "" && r.J.Genesis != s.v.Genesis()) {
			return nil, "CHAIN_MISMATCH"
		}
		if c := r.J.CheckContinuity(); c != "" {
			return nil, c
		}
	}
	if c := s.closures(); c != "" {
		return nil, c
	}
	if c := s.issuer(); c != "" {
		return nil, c
	}
	if c := s.contracts(); c != "" {
		return nil, c
	}
	if len(s.payloads) == 2 {
		if c := s.delegation(); c != "" {
			return nil, c
		}
	}
	if b.SkipExecutorBinding {
		tip := s.v.TipHeight()
		for i, p := range s.payloads {
			nb, na := pnum(p, "not_before_height"), pnum(p, "not_after_height")
			if !(nb <= tip && tip < na) {
				return nil, "GRANT_WINDOW_CLOSED"
			}
			if nau, ok := chain.I(p, "not_after_unix"); ok && s.now >= nau {
				return nil, "GRANT_WINDOW_CLOSED"
			}
			if chain.S(chain.Mp(p, "revocation"), "mode") == "window_only" {
				continue
			}
			if c := s.issuance(i); c != "" {
				return nil, c
			}
			if c := s.sealState(i); c != "" {
				return nil, c
			}
		}
	} else if c := s.windowSealExecutor(); c != "" {
		return nil, c
	}
	out := &Backing{Root: s.root, Leaf: s.leaf, RootEnv: s.grants[0], LeafEnv: s.grants[len(s.grants)-1], IDs: s.ids, Ward: s.ward, state: s}
	if b.Action != "" {
		if c := s.actionTargetConstraints(); c != "" {
			return out, c
		}
		out.Cap = s.cap
	}
	return out, ""
}

// CheckCapQuotas runs Step 12 quota presence + debit checks for the matched capability
// (without appending a reservation).
func (b *Backing) State() any { return b.state }
