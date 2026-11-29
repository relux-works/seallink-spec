package identity

import (
	"bytes"
	"encoding/hex"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// StatementReq is one verify_statement call (SPEC-03 §3.1 statements).
type StatementReq struct {
	Statement      map[string]any
	DeviceProof    any
	OwnerManifest  map[string]any
	ExpectedPolicy map[string]any // optional local trust-root pinned signing policy
	PrivateBody    []byte
	PrivateSalt    []byte
	HasPrivateBody bool
}

// privileged statement kinds: link.grant (or receipt_key) bip340 SignatureSet only.
var privilegedKinds = map[string]bool{"root-rotate": true, "root-cancel": true, "migration-accept": true, "migration-fence": true}

// device ceiling / presence requirements per statement_kind (SPEC-03 §3.1 matrix).
func deviceKindOK(kind string, entry map[string]any) bool {
	c, _ := chain.I(entry, "ceiling")
	switch kind {
	case "config-section":
		pr := chain.S(entry, "presence")
		return c == 2 && (pr == "declared" || pr == "up" || pr == "uv")
	case "transport-binding", "identity-link", "profile-section":
		return c >= 1
	}
	return false
}

// VerifyStatement implements verify_statement.
func (e *Env) VerifyStatement(r *StatementReq) string {
	env := r.Statement
	if c := wireVerify(env, e.wireOpts("seallink-statement/1")); c != "" {
		return c
	}
	p := chain.Mp(env, "payload")
	if c := e.Journal.CheckContinuity(); c != "" {
		return c
	}
	if c := e.V.CheckObservation(e.Obs); c != "" {
		return c
	}
	if c := e.chainID(p); c != "" {
		return c
	}
	nb, _ := chain.I(p, "not_before")
	na, _ := chain.I(p, "not_after")
	now := e.V.Now()
	if !(nb < na && nb <= now && now < na) {
		return "INVOKE_TIME_INVALID"
	}
	kind := chain.S(p, "statement_kind")
	issuer := chain.Mp(p, "issuer")
	iname := chain.S(issuer, "name")
	res, code := e.resolve(iname, chain.Mp(issuer, "registration"), chain.Mp(issuer, "owner_policy"))
	if code != "" {
		return code
	}
	_, hasGA := env["guardian_approvals"]
	sigs := chain.Mp(env, "signatures")
	pol := chain.Mp(sigs, "policy")
	switch {
	case hasGA:
		if c := e.wardApprovals(res, env, p); c != "" {
			return c
		}
	case r.DeviceProof != nil:
		if _, c := e.gate(res, true); c != "" {
			return c
		}
		if e.IsForeignService || privilegedKinds[kind] {
			return "DEVICE_UNAUTHORIZED"
		}
		req := &SetEntryReq{
			Kind: merkle.SetKindDevices, OwnerName: iname, Proof: r.DeviceProof, OwnerManifest: r.OwnerManifest, Res: res,
			Unpinned: "DEVICE_UNAUTHORIZED",
			Check: func(entry map[string]any) string {
				if !names.SamePolicy(pol, entryPolicy(entry)) {
					return "DEVICE_UNAUTHORIZED"
				}
				if !deviceKindOK(kind, entry) {
					return "DEVICE_UNAUTHORIZED"
				}
				return ""
			},
			Post: func(entry map[string]any) string { return e.verifyPresence(env, entry) },
		}
		if _, c := e.VerifySetEntry(req); c != "" {
			return c
		}
	default:
		if _, c := e.gate(res, true); c != "" {
			return c
		}
		if _, devAlg := pol["alg"]; devAlg {
			// a non-bip340 DeviceThresholdPolicy without a DeviceEntryProof is a device signer
			// that cannot be authorized (SL-ARCH-006).
			return "DEVICE_UNAUTHORIZED"
		}
		// SPEC-GAP G-MIG-ACCEPT-SIGNER (internal/services/SPEC-GAPS-notes.md): every
		// migration vector signs migration-accept with the destination's confirmed manifest
		// service.receipt_key (SPEC-03 §3.1 matrix says link.grant ONLY).
		if kind == "migration-fence" || kind == "migration-accept" {
			if c := e.receiptKeySigner(res, pol); c != "" {
				return c
			}
		} else if c := e.grantSigner(res, pol); c != "" {
			return c
		}
	}
	if r.ExpectedPolicy != nil && !names.SamePolicy(r.ExpectedPolicy, pol) {
		return "WIRE_SIGNATURE"
	}
	if kind == "profile-section" && r.HasPrivateBody {
		want := chain.S(p, "body_sha256")
		var got []byte
		if chain.S(chain.Mp(p, "subject"), "visibility") == "private" {
			c, err := merkle.ClauseCommitBytes(r.PrivateSalt, r.PrivateBody)
			if err != nil {
				return "MANIFEST_MISMATCH"
			}
			got = c
		} else {
			got = hashes.SHA256(r.PrivateBody)
		}
		w, _ := hex.DecodeString(want)
		if !bytes.Equal(got, w) {
			return "MANIFEST_MISMATCH"
		}
	}
	if seal := chain.Mp(p, "seal"); seal != nil {
		if c := e.evalSeal(seal); c != "" {
			return c
		}
	}
	return ""
}

// grantSigner verifies an issuer link.grant signer: authoritative policy derivation and
// exact equality (WIRE_SIGNATURE), SL-IDEN-003 disjointness of the expanded policy, and the
// 0x0b compromise cutoff evaluated at tip (CRED_ISSUER_CLOSED).
func (e *Env) grantSigner(res *names.Resolution, presented map[string]any) string {
	pol, code := res.RolePolicy("grant", presented, nil)
	if code != "" {
		return code
	}
	if !names.SamePolicy(pol, presented) {
		return "WIRE_SIGNATURE"
	}
	if c := names.Disjoint(res.Value, res.OwnerPolicy, map[string]map[string]any{"grant": pol}, nil); c != "" {
		return c
	}
	bs := authz.Breaks(res, e.V.Genesis(), authz.CandidatePolicies(res, pol))
	if hc, ok := authz.MinHC(bs, "grant", names.PolicyHash(pol)); ok && e.V.TipHeight() >= hc {
		return "CRED_ISSUER_CLOSED"
	}
	return ""
}

// receiptKeySigner verifies a migration-fence (source) / migration-accept (destination)
// signer against the issuer's confirmed manifest service.receipt_key (SPEC-07 §2.2).
func (e *Env) receiptKeySigner(res *names.Resolution, presented map[string]any) string {
	man, code := e.manifest(res, nil)
	if code != "" {
		return code
	}
	rk := chain.S(chain.Mp(man, "service"), "receipt_key")
	if rk == "" || !names.SamePolicy(presented, names.SingleKeyPolicy(rk)) {
		return "WIRE_SIGNATURE"
	}
	return ""
}

// GuardianEventClassIdentityLink is the event class of ward identity-link statements.
const GuardianEventClassIdentityLink = "contract_assent"

// wardApprovals verifies a ward identity-link statement authorized via guardian_approvals[]
// against the active guardian quorum (RUNNERS.md §3.2, SPEC-04).
func (e *Env) wardApprovals(res *names.Resolution, env, p map[string]any) string {
	gc := chain.Mp(p, "guardian_context")
	oid := origin.DetectOrigin(e.V, res)
	if oid == "" {
		return "GUARDIAN_QUORUM_UNMET"
	}
	o := e.gateOpts(false)
	bundle := o.Bundle
	if bundle == nil {
		bundle, _ = o.BundlesByOID[oid].(map[string]any)
	}
	if bundle == nil {
		return "ORIGIN_UNVERIFIED"
	}
	ctx, code := origin.Run(e.V, bundle, o)
	if code != "" {
		return code
	}
	if ctx.St == nil || ctx.St.OriginID != oid {
		return "ORIGIN_UNVERIFIED"
	}
	if !ctx.St.Ward {
		return "GUARDIAN_QUORUM_UNMET"
	}
	if chain.S(gc, "ward_name") != res.Name || chain.S(gc, "origin_id") != oid {
		return "GUARDIAN_QUORUM_UNMET"
	}
	return ctx.VerifyApprovals(env, origin.ApprovalOpts{EventClass: GuardianEventClassIdentityLink})
}

// CertEntryReq is one verify_cert_entry_proof call.
type CertEntryReq struct {
	CertProof any
	Statement StatementReq
}

// VerifyCertEntryProof implements verify_cert_entry_proof: verify_set_entry("certs") against
// the statement issuer's confirmed manifest, exact CertEntry <-> Statement matching, then the
// full verify_statement.
func (e *Env) VerifyCertEntryProof(r *CertEntryReq) string {
	st := r.Statement.Statement
	if c := wireVerify(st, e.wireOpts("seallink-statement/1")); c != "" {
		return c
	}
	if c := e.Journal.CheckContinuity(); c != "" {
		return c
	}
	if c := e.V.CheckObservation(e.Obs); c != "" {
		return c
	}
	p := chain.Mp(st, "payload")
	issuer := chain.Mp(p, "issuer")
	req := &SetEntryReq{
		Kind: merkle.SetKindCerts, OwnerName: chain.S(issuer, "name"), Proof: r.CertProof, OwnerManifest: r.Statement.OwnerManifest,
		ExpectedReg: chain.Mp(issuer, "registration"), ExpectedOwner: chain.Mp(issuer, "owner_policy"),
		Check: func(entry map[string]any) string {
			seq, _ := chain.I(entry, "seq")
			ps, _ := chain.I(p, "seq")
			if chain.S(entry, "network") != chain.S(p, "network") || chain.S(entry, "owner") != chain.S(issuer, "name") ||
				chain.S(entry, "statement_kind") != chain.S(p, "statement_kind") ||
				chain.S(entry, "statement_id") != hex.EncodeToString(wire.ObjectID(st)) ||
				chain.S(entry, "statement_content_addr") != hex.EncodeToString(wire.ContentAddr(st)) || seq != ps {
				return "MANIFEST_MISMATCH"
			}
			return ""
		},
	}
	if _, code := e.VerifySetEntry(req); code != "" {
		return code
	}
	return e.VerifyStatement(&r.Statement)
}

// MemberEntryReq is one verify_member_entry_proof call.
type MemberEntryReq struct {
	OperatorName     string
	OperatorManifest map[string]any
	MemberPin        map[string]any
	MemberProof      any
	ExpectedReg      map[string]any
	ExpectedOwner    map[string]any
}

// VerifyMemberEntryProof implements verify_member_entry_proof: verify_set_entry("members") +
// NamePin equality + member seal at >= operator_min_depth.
func (e *Env) VerifyMemberEntryProof(r *MemberEntryReq) string {
	if c := e.V.CheckObservation(e.Obs); c != "" {
		return c
	}
	if r.MemberPin == nil || !schema.Valid("schemas/common.schema.json#/$defs/NamePin", r.MemberPin) {
		return "WIRE_MEMBER"
	}
	req := &SetEntryReq{
		Kind: merkle.SetKindMembers, OwnerName: r.OperatorName, Proof: r.MemberProof, OwnerManifest: r.OperatorManifest,
		ExpectedReg: r.ExpectedReg, ExpectedOwner: r.ExpectedOwner,
		Check: func(entry map[string]any) string {
			pin := map[string]any{"name": entry["name"], "registration": entry["registration"], "owner_policy": entry["owner_policy"]}
			if !names.SamePolicy(pin, r.MemberPin) {
				return "MANIFEST_MISMATCH"
			}
			return ""
		},
	}
	_, code := e.VerifySetEntry(req)
	return code
}

// ValidateVerifierPins implements the verifier constructor pin validation (init_verifier):
// every trusted_origin_issuer_pins entry MUST be a closed NamePin (ORIGIN_UNVERIFIED).
func ValidateVerifierPins(pins any, pinnedNetwork, pinnedGenesis string) string {
	arr, ok := pins.([]any)
	if !ok {
		return "ORIGIN_UNVERIFIED"
	}
	for _, x := range arr {
		m, ok := x.(map[string]any)
		if !ok || !schema.Valid("schemas/common.schema.json#/$defs/NamePin", m) {
			return "ORIGIN_UNVERIFIED"
		}
	}
	p, ok := chain.Profiles[pinnedNetwork]
	if !ok || (p.Genesis != "" && pinnedGenesis != p.Genesis) {
		return "CHAIN_MISMATCH"
	}
	return ""
}
