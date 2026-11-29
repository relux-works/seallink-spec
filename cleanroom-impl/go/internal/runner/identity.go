package runner

import (
	"encoding/hex"
	"seallink-cleanroom/internal/journal"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/identity"
)

// identityEnv builds the SPEC-03 verifier environment for one case (RUNNERS.md §2, §4.2-§4.3).
func identityEnv(c *Case) *identity.Env {
	g := NewCfg(c)
	v := chain.New(c.Inputs["chain"])
	jd := inMap(c, "journal")
	e := &identity.Env{
		V:                   v,
		Obs:                 g.Obs(0),
		Modules:             g.Modules,
		AllowedFido2Origins: g.AllowedFido2Origins,
		OperatorMinDepth:    g.OperatorMinDepth,
		RequiredDepth:       inInt(c, "required_depth", 0),
		NameOpts:            nameOpts(c, g, v),
		TrustedPins:         g.TrustedOriginPins,
		OriginBundle:        inMap(c, "origin_bundle"),
		BundlesByOID:        inMap(c, "origin_bundles_by_oid"),
		MaxAutomatonSteps:   g.MaxAutomatonSteps,
		MaxHistorySteps:     g.MaxHistorySteps,
		Manifests:           inMap(c, "manifests"),
		ManifestHeads:       sharedHeads(c, JournalManifestHeads(jd)),
		Journal:             sharedOr(c, identity.LoadJournal(jd)),
		IsForeignService:    g.IsForeignService,
	}
	return e
}

func optStr(c *Case, k string) *string {
	if s, ok := c.Inputs[k].(string); ok {
		return &s
	}
	return nil
}

func optAny(c *Case, k string) any {
	if v, ok := c.Inputs[k]; ok {
		return v
	}
	return nil
}

func authReq(c *Case, env map[string]any, serviceID string) *identity.AuthReq {
	return &identity.AuthReq{
		Env:                    env,
		ServiceID:              serviceID,
		AuthProof:              optAny(c, "auth_proof"),
		ExpectedAudience:       optStr(c, "expected_audience"),
		ExpectedChannelBinding: optStr(c, "expected_channel_binding"),
		ExpectedRpID:           optStr(c, "expected_rp_id"),
		ExpectedRegistration:   inMap(c, "expected_registration"),
	}
}

func statementReq(c *Case) identity.StatementReq {
	r := identity.StatementReq{
		Statement:      inMap(c, "statement"),
		DeviceProof:    optAny(c, "device_proof"),
		OwnerManifest:  inMap(c, "owner_manifest"),
		ExpectedPolicy: inMap(c, "expected_policy"),
	}
	if s, ok := c.Inputs["private_body_hex"].(string); ok {
		r.PrivateBody, _ = hex.DecodeString(s)
		r.PrivateSalt, _ = hex.DecodeString(inStr(c, "private_body_salt_hex", ""))
		r.HasPrivateBody = true
	}
	return r
}

func init() {
	Register("auth_challenge", func(c *Case) Outcome {
		e := identityEnv(c)
		return FromCode(e.VerifyAuthChallenge(authReq(c, inMap(c, "challenge"), inStr(c, "service_id", ""))))
	})
	Register("auth_upgrade", func(c *Case) Outcome {
		e := identityEnv(c)
		g := NewCfg(c)
		r := authReq(c, inMap(c, "upgrade"), inStr(c, "expected_service_id", ""))
		r.ExpectedAccountID = optStr(c, "expected_account_id")
		r.ExpectedProvAlg = g.ExpectedProvAuthAlg
		r.ExpectedProvPubkey = optStr(c, "expected_provisional_auth_pubkey")
		r.ExpectedProvRpID = optStr(c, "expected_provisional_rp_id")
		return FromCode(e.VerifyAuthUpgrade(r))
	})
	Register("owner_command", func(c *Case) Outcome {
		e := identityEnv(c)
		return FromCode(e.VerifyOwnerCommand(&identity.OwnerCommandReq{
			Command:                inMap(c, "command"),
			DeviceProof:            optAny(c, "device_proof"),
			OwnerManifest:          inMap(c, "owner_manifest"),
			ExpectedTargetExecutor: optStr(c, "expected_target_executor"),
		}))
	})
	Register("statement", func(c *Case) Outcome {
		e := identityEnv(c)
		r := statementReq(c)
		return FromCode(e.VerifyStatement(&r))
	})
	Register("set_entry", func(c *Case) Outcome {
		e := identityEnv(c)
		if code := e.Journal.CheckContinuity(); code != "" {
			return Refuse(code)
		}
		if code := e.V.CheckObservation(e.Obs); code != "" {
			return Refuse(code)
		}
		_, code := e.VerifySetEntry(&identity.SetEntryReq{
			Kind:          inStr(c, "set_kind", ""),
			OwnerName:     inStr(c, "owner_name", ""),
			Proof:         optAny(c, "entry_proof"),
			OwnerManifest: inMap(c, "owner_manifest"),
		})
		return FromCode(code)
	})
	Register("cert_entry_proof", func(c *Case) Outcome {
		e := identityEnv(c)
		return FromCode(e.VerifyCertEntryProof(&identity.CertEntryReq{CertProof: optAny(c, "cert_proof"), Statement: statementReq(c)}))
	})
	Register("member_entry_proof", func(c *Case) Outcome {
		e := identityEnv(c)
		if code := e.Journal.CheckContinuity(); code != "" {
			return Refuse(code)
		}
		return FromCode(e.VerifyMemberEntryProof(&identity.MemberEntryReq{
			OperatorName:     inStr(c, "operator_name", ""),
			OperatorManifest: inMap(c, "operator_manifest"),
			MemberPin:        inMap(c, "member_pin"),
			MemberProof:      optAny(c, "member_proof"),
		}))
	})
	Register("init_verifier", func(c *Case) Outcome {
		g := NewCfg(c)
		return FromCode(identity.ValidateVerifierPins(c.Inputs["trusted_origin_issuer_pins"], g.PinnedNetwork, g.PinnedGenesis))
	})
}

// sharedOr prefers a journal injected by a multi-step runner.
func sharedOr(c *Case, j *journal.Journal) *journal.Journal {
	if c.J != nil {
		return c.J
	}
	return j
}

func sharedHeads(c *Case, h []map[string]any) []map[string]any {
	if c.J != nil {
		return c.J.ManifestHeads
	}
	return h
}
