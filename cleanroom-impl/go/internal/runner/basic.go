package runner

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

func refusalOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func init() {
	Register("wire_raw", func(c *Case) Outcome {
		g := NewCfg(c)
		b, _ := hex.DecodeString(inStr(c, "raw_hex", ""))
		r := wire.VerifyBytes(b, &wire.Options{MaxBytesOverride: int(inInt(c, "max_bytes", 0)), Modules: g.Modules, AllowedFido2Origins: g.AllowedFido2Origins})
		return FromCode(r.Code)
	})
	Register("raw_wire", runRawWire)
	Register("script_parse", func(c *Case) Outcome {
		_, err := ledger.ParseNameOutput(inHex(c, "script_hex"))
		return FromCode(refusalOf(err))
	})
	Register("opreturn_decode", func(c *Case) Outcome {
		_, err := ledger.DecodeOpReturn(inHex(c, "script_hex"))
		return FromCode(refusalOf(err))
	})
	Register("chain_obs", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		if inBool(c, "rebracket", false) {
			return FromCode(v.CheckRebracket(g.Obs(0)))
		}
		return FromCode(v.CheckObservation(g.Obs(0)))
	})
	Register("seal", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		r := v.EvaluateSeal(inMap(c, "seal"), g.EffDepth(inInt(c, "required_depth", 1)))
		return FromCode(r.Code)
	})
	Register("single_use_seal", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		r := v.EvaluateSingleUseSeal(inMap(c, "seal"), inStr(c, "use_txid", ""), inStr(c, "invocation_content_addr", ""), g.EffDepth(inInt(c, "required_depth", 1)))
		return FromCode(r.Code)
	})
}

func runRawWire(c *Case) Outcome {
	g := NewCfg(c)
	opts := &wire.Options{Modules: g.Modules, ExpectedType: inStr(c, "expected_type", ""), AllowedFido2Origins: g.AllowedFido2Origins,
		MaxBytesOverride: int(inInt(c, "max_bytes_override", 0))}
	var r wire.Result
	if s, ok := c.Inputs["raw_bytes_utf8"].(string); ok {
		r = wire.VerifyBytes([]byte(s), opts)
	} else if _, ok := c.Inputs["raw_bytes_hex"]; ok {
		r = wire.VerifyBytes(inHex(c, "raw_bytes_hex"), opts)
	} else {
		r = wire.VerifyObject(c.Inputs["object"], opts)
		if r.Code == "" {
			if mx := inInt(c, "max_wire_bytes", 0); mx > 0 {
				if b, err := jcs.Canonical(r.Obj); err != nil || int64(len(b)) > mx {
					return Refuse("WIRE_SIZE")
				}
			}
		}
	}
	if r.Code == "" {
		if code := PostWire(r); code != "" {
			return Refuse(code)
		}
	}
	return FromCode(r.Code)
}

// PostWire runs type-specific structural consistency checks that the reference wire
// entry point applies after SPEC-01 §7 (see SPEC-GAPS: `_verify_object_wire` undefined).
var PostWire = func(r wire.Result) string {
	switch r.Type {
	case "seallink-origin/1":
		return origin.OriginConsistency(r.Payload)
	}
	return ""
}
