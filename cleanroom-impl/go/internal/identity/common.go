// Package identity implements the SPEC-03 identity / authentication / owner-control /
// statement / set-entry verifiers: verify_set_entry (§3.1), verify_statement (§3.1),
// verify_cert_entry_proof, verify_member_entry_proof, verify_auth_challenge /
// verify_auth_upgrade (§5) and verify_owner_command (§6).
package identity

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

// Env is the verifier configuration shared by every identity entry point (RUNNERS.md §2).
type Env struct {
	V                   *chain.View
	Obs                 chain.ObsConfig
	Modules             map[string]bool
	AllowedFido2Origins []string
	OperatorMinDepth    int64
	RequiredDepth       int64 // optional per-call seal depth (0 = default 1)
	NameOpts            names.Opts
	TrustedPins         []any
	OriginBundle        map[string]any
	BundlesByOID        map[string]any
	MaxAutomatonSteps   int64
	MaxHistorySteps     int64
	Manifests           map[string]any // presenter-supplied manifests (by content address or name)
	ManifestHeads       []map[string]any
	Journal             *journal.Journal
	IsForeignService    bool
}

// DefaultJournalID is the journal_id of a fresh verifier journal when the case supplies none.
var DefaultJournalID = hex.EncodeToString(hashes.SHA256([]byte("seallink-cleanroom/verifier-journal")))

// LoadJournal reconstructs the case journal (fresh when absent; a missing journal_id gets
// the verifier's default id so durable writes remain wire-valid).
func LoadJournal(d map[string]any) *journal.Journal {
	if d == nil {
		return journal.New(DefaultJournalID)
	}
	if _, ok := d["journal_id"].(string); !ok {
		cp := map[string]any{}
		for k, v := range d {
			cp[k] = v
		}
		cp["journal_id"] = DefaultJournalID
		d = cp
	}
	return journal.FromDict(d)
}

func (e *Env) wireOpts(expected string) *wire.Options {
	return &wire.Options{Modules: e.Modules, AllowedFido2Origins: e.AllowedFido2Origins, ExpectedType: expected}
}

// sealDepth returns max(required_depth, operator_min_depth, 1).
func (e *Env) sealDepth() int64 {
	d := e.RequiredDepth
	if e.OperatorMinDepth > d {
		d = e.OperatorMinDepth
	}
	if d < 1 {
		d = 1
	}
	return d
}

func (e *Env) gateOpts(forbidWard bool) origin.GateOpts {
	return origin.GateOpts{
		TrustedPins:       e.TrustedPins,
		ForbidWard:        forbidWard,
		Bundle:            e.OriginBundle,
		BundlesByOID:      e.BundlesByOID,
		Journal:           e.Journal,
		OperatorMinDepth:  e.OperatorMinDepth,
		MaxAutomatonSteps: e.MaxAutomatonSteps,
		MaxHistorySteps:   e.MaxHistorySteps,
	}
}

// resolve runs resolve_name for name with optional expected registration / owner policy.
func (e *Env) resolve(name string, reg, ownerPolicy map[string]any) (*names.Resolution, string) {
	o := e.NameOpts
	if reg != nil {
		o.ExpectedRegistration = reg
	}
	if ownerPolicy != nil {
		o.ExpectedOwnerPolicy = ownerPolicy
	}
	if e.OriginBundle != nil || e.BundlesByOID != nil {
		o.HasOriginBundle = true
	}
	return names.Resolve(e.V, name, o)
}

// NameOptsFor returns the resolve_name options for a pinned (registration, owner_policy).
func (e *Env) NameOptsFor(reg, ownerPolicy map[string]any) names.Opts {
	o := e.NameOpts
	if reg != nil {
		o.ExpectedRegistration = reg
	}
	if ownerPolicy != nil {
		o.ExpectedOwnerPolicy = ownerPolicy
	}
	if e.OriginBundle != nil || e.BundlesByOID != nil {
		o.HasOriginBundle = true
	}
	return o
}

// ResolveFor runs resolve_name for a pinned name (exported for SPEC-07 verifiers).
func (e *Env) ResolveFor(name string, reg, ownerPolicy map[string]any) (*names.Resolution, string) {
	return e.resolve(name, reg, ownerPolicy)
}

// GateOpts exposes the origin gate configuration.
func (e *Env) GateOpts(forbidWard bool) origin.GateOpts { return e.gateOpts(forbidWard) }

// gate runs the universal origin/rebind/end gate.
func (e *Env) gate(res *names.Resolution, forbidWard bool) (*origin.Status, string) {
	return origin.Gate(e.V, res, e.gateOpts(forbidWard))
}

// manifest authenticates the owner manifest against the confirmed on-chain m pin. A presented
// owner manifest (owner_manifest / operator_manifest) is the only candidate when supplied.
func (e *Env) manifest(res *names.Resolution, presented map[string]any) (map[string]any, string) {
	src := e.Manifests
	if presented != nil {
		src = map[string]any{res.Name: presented}
		return res.Manifest(&chain.View{M: viewWithoutManifests(e.V.M)}, src, e.ManifestHeads)
	}
	return res.Manifest(e.V, src, e.ManifestHeads)
}

// viewWithoutManifests hides chain-level manifest caches so that a presented manifest is
// verified on its own (a mismatching presented manifest must never fall back to a cache).
func viewWithoutManifests(m map[string]any) map[string]any {
	cp := make(map[string]any, len(m))
	for k, v := range m {
		if k == "manifests" {
			continue
		}
		cp[k] = v
	}
	return cp
}

// evalSeal evaluates a revocable entry seal (SPEC-02 §6.1) with the fenced journal, writing a
// durable SEAL_SPENT closure before refusing.
func (e *Env) evalSeal(seal map[string]any) string {
	txid := chain.S(seal, "txid")
	vout, _ := chain.I(seal, "vout")
	if e.Journal != nil && e.Journal.SealClosed(txid, vout) {
		return "SEAL_SPENT"
	}
	r := e.V.EvaluateSeal(seal, e.sealDepth())
	if r.Closing && e.Journal != nil {
		extra := map[string]any{"observed_height": num(e.V.TipHeight())}
		if r.Spend != nil && isHex64(r.Spend.Txid) {
			extra["spend_txid"] = r.Spend.Txid
		}
		subj := map[string]any{"subject_kind": "seal", "outpoint": map[string]any{"txid": txid, "vout": num(vout)}}
		if c := e.Journal.AddClosure(subj, "SEAL_SPENT", e.V.Now(), extra); c != "" {
			return c
		}
	}
	return r.Code
}

// appendNonce durably consumes a nonce in the fenced journal.
func (e *Env) appendNonce(scope, nonce string, env map[string]any, expiresAt int64) string {
	if e.Journal == nil {
		return "JOURNAL_LOST"
	}
	body := map[string]any{
		"scope":         scope,
		"nonce":         nonce,
		"invocation_id": hex.EncodeToString(wire.ObjectID(env)),
		"expires_at":    num(expiresAt),
	}
	_, code := e.Journal.Append("nonce", body)
	return code
}

// chainID compares a payload's (network, genesis) with the observed chain (CHAIN_MISMATCH).
func (e *Env) chainID(p map[string]any) string {
	if chain.S(p, "network") != e.V.Network() || chain.S(p, "genesis") != e.V.Genesis() {
		return "CHAIN_MISMATCH"
	}
	return ""
}

// ---- small helpers ----

func wireVerify(obj any, o *wire.Options) string {
	return wire.VerifyObject(obj, o).Code
}

func num(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func mp(v any) map[string]any { m, _ := v.(map[string]any); return m }

// keyPolicy builds the canonical single-key DeviceThresholdPolicy for (alg, key, rp_id).
func keyPolicy(alg, key, rpID string) map[string]any {
	p := map[string]any{"m": num(1), "pks": []any{key}}
	if alg != "" && alg != "bip340" {
		p["alg"] = alg
	}
	if strings.HasPrefix(alg, "fido2-") && rpID != "" {
		p["rp_id"] = rpID
	}
	return p
}

// entryAlg returns the effective algorithm of a DeviceKeySpec / DeviceEntry ("bip340" when omitted).
func entryAlg(entry map[string]any) string {
	if a := chain.S(entry, "alg"); a != "" {
		return a
	}
	return "bip340"
}

// entryPolicy is the authoritative expected signing policy derived from a verified set entry.
func entryPolicy(entry map[string]any) map[string]any {
	return keyPolicy(entryAlg(entry), chain.S(entry, "key"), chain.S(entry, "rp_id"))
}

// verifyPresence re-verifies a FIDO2 DeviceSignatureSet at the entry-required presence
// ("uv" demands the UV flag; "up" is enforced by the wire pipeline). WIRE_SIGNATURE on failure.
func (e *Env) verifyPresence(env map[string]any, entry map[string]any) string {
	pres := chain.S(entry, "presence")
	if !strings.HasPrefix(entryAlg(entry), "fido2-") || (pres != "up" && pres != "uv") {
		return ""
	}
	sigs := chain.Mp(env, "signatures")
	if !wire.VerifySignatureSet(sigs, wire.Digest(chain.Mp(env, "payload")), e.wireOpts(""), pres) {
		return "WIRE_SIGNATURE"
	}
	return ""
}

// rolePolicies extracts manifest.role_policies preimages.
func rolePolicies(man map[string]any) map[string]map[string]any {
	rp := map[string]map[string]any{}
	for k, x := range chain.Mp(man, "role_policies") {
		if m, ok := x.(map[string]any); ok {
			rp[k] = m
		}
	}
	return rp
}
