package seallink

func ledgerInit(in M, root string) Result {
	if raw, specified := in["allowed_fido2_origins"]; specified {
		items, ok := raw.([]any)
		if !ok {
			return refused("ORIGIN_UNVERIFIED")
		}
		for _, item := range items {
			if !validNativeOrigin(Str(item)) {
				return refused("ORIGIN_UNVERIFIED")
			}
		}
	}
	if raw, specified := in["trusted_origin_issuer_pins"]; specified {
		pins, ok := raw.([]any)
		if !ok {
			return refused("ORIGIN_UNVERIFIED")
		}
		for _, pin := range pins {
			if ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/TrustedOriginIssuerPin", pin) != "" {
				return refused("ORIGIN_UNVERIFIED")
			}
			if policy := lMap(lMap(pin)["owner_policy"]); policy != nil {
				if _, _, code := CompilePolicy(policy); code != "" {
					return refused("ORIGIN_UNVERIFIED")
				}
			}
		}
	}
	if raw, specified := in["enabled_modules"]; specified {
		mods, ok := raw.([]any)
		if !ok {
			return refused("ORIGIN_UNVERIFIED")
		}
		core := false
		for _, m := range mods {
			switch lStr(m) {
			case "core":
				core = true
			case "webauthn-fido2", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization":
			default:
				return refused("ORIGIN_UNVERIFIED")
			}
		}
		if !core {
			return refused("ORIGIN_UNVERIFIED")
		}
	}
	net := defaultStr(in, "pinned_network", "main")
	genesis := defaultStr(in, "pinned_genesis", ledgerMainGenesis)
	custom := false
	if raw, ok := in["binding_profile"]; ok {
		p := lMap(raw)
		if defaultNum(p, "max_name_history_entries", 16384) < 1 || defaultNum(p, "block_time_lag_slack_seconds", 7200) < 0 || lNum(p["name_expiry_blocks"]) < 1 || lNum(p["voluntary_rebind_max_delay_blocks"]) < 1 || lNum(p["recency_window_blocks"]) < 1 {
			return refused("ORIGIN_UNVERIFIED")
		}
		if p["is_regtest"] != true && lNum(p["voluntary_rebind_max_delay_blocks"]) > lNum(p["name_expiry_blocks"])-1000 {
			return refused("ORIGIN_UNVERIFIED")
		}
		if p["network"] != net {
			return refused("CHAIN_MISMATCH")
		}
		custom = true
	}
	if !hex32(genesis) || ValidateSchema(root, "schemas/common.schema.json#/$defs/Network", net) != "" || net == "main" && genesis != ledgerMainGenesis || !custom && net != "main" && net != "regtest" {
		return refused("CHAIN_MISMATCH")
	}
	return ledgerVerdict("")
}
func LedgerRun(runner string, in M, modules []string, root string) (Result, bool) {
	var c string
	switch runner {
	case "init_verifier":
		return ledgerInit(in, root), true
	case "chain_obs":
		c = ObserveChain(lMap(in["chain"]), in)
	case "seal", "single_use_seal":
		c = sealCode(in, runner == "single_use_seal")
	case "script_parse":
		b, _ := lBytes(in["script_hex"])
		_, c = ParseNameScript(b)
	case "opreturn_decode":
		v := in["script_hex"]
		if v == nil {
			v = in["script_pubkey_hex"]
		}
		b, ok := lBytes(v)
		if !ok {
			c = badFrame
		} else {
			_, c = DecodeFrame(b)
		}
	case "name_resolve":
		return ResolveName(in, modules, root, nil)
	case "issuer_role":
		var journal *FencedJournal
		if seed := Obj(in["journal"]); seed != nil {
			ch := Obj(in["chain"])
			var code string
			journal, code = JournalFromSeed(seed, ChainScope{Str(ch["network"]), Str(ch["genesis"])}, root, modules...)
			if code != "" {
				return refused(code), true
			}
		}
		after := observeJournal(journal, in)
		return after(VerifyHistoricalIssuer(in, modules, root, journal)), true
	default:
		return Result{}, false
	}
	return ledgerVerdict(c), true
}
