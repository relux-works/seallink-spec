package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/services"
)

func init() {
	// RUNNERS.md §4.6 `federation` (module federated-screening, SPEC-07 §3).
	Register("federation", func(c *Case) Outcome {
		g := NewCfg(c)
		j := CaseJournal(c)
		req := NewRequest(c, g, j)
		req.Cfg = nil
		peer := inMap(c, "peer_ctx")
		id := identityEnv(c)
		id.Journal = j
		id.Manifests = chain.Mp(peer, "manifests")
		id.ManifestHeads = nil
		if j != nil {
			id.ManifestHeads = j.ManifestHeads
		}
		code := services.VerifyFederationDisclosure(&services.FedReq{
			Exec: req, Id: id, Grant: inMap(c, "grant"), Peer: peer, Policy: inMap(c, "policy"),
			Modules: g.Modules, Obs: g.Obs(0), NameOpts: nameOpts(c, g, req.V),
		})
		return FromCode(code)
	})
	// RUNNERS.md §4.6 `migration` (module service-migration, SPEC-07 §2).
	Register("migration", func(c *Case) Outcome {
		id := identityEnv(c)
		before := len(id.Journal.Entries)
		code := services.VerifyMigration(&services.MigReq{
			Id:            id,
			Migration:     inMap(c, "migration"),
			ExportBundle:  optAny(c, "export_bundle"),
			HolderAssent:  inMap(c, "holder_assent"),
			DestAccept:    inMap(c, "dest_accept_stmt"),
			LocalExecutor: inMap(c, "local_executor_pin"),
			Mode:          inStr(c, "mode", "activate"),
		})
		if inBool(c, "expect_zero_writes", false) && len(id.Journal.Entries) != before {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "journal writes"}
		}
		return FromCode(code)
	})
}
