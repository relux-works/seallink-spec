package seallink

import (
	"encoding/binary"
	"testing"
)

// Carry the exact verifier output into the next call. Both pages overlap at a
// valid, locally pinned regtest genesis. The Merkle tree and signatures come
// from the published FIRSTUPDATE, whose proof remains bound to the new header.
func TestBridgeThenFirstUpdateAndMigrationLabels(t *testing.T) {
	const root = "../.."
	suite, err := readSuite(root, "security-conformance")
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]M{}
	for _, x := range Arr(suite["cases"]) {
		c := Obj(x)
		inputs[Str(c["id"])] = Obj(c["inputs"])
	}
	t.Run("pre-registration bridge followed by FIRSTUPDATE", func(t *testing.T) {
		in := moduleInputs(inputs["d12-b4-tier2-firstupdate-only-admit"])
		second := moduleInputs(Obj(in["page"]))
		proof := moduleInputs(Obj(Arr(second["updates"])[0]))
		header := strictHex(Str(proof["block_header_hex"]), 80)
		parent := make([]byte, 80)
		binary.LittleEndian.PutUint32(parent, 1)
		binary.LittleEndian.PutUint32(parent[68:], binary.LittleEndian.Uint32(header[68:])-1)
		copy(parent[72:76], header[72:76])
		mine := func(raw []byte) {
			bits := binary.LittleEndian.Uint32(raw[72:76])
			for nonce := uint32(0); nonce < 1000; nonce++ {
				binary.LittleEndian.PutUint32(raw[76:], nonce)
				if littleInt(doubleSHA(raw)).Cmp(spvTarget(bits, false)) <= 0 {
					return
				}
			}
			t.Fatal("could not mine regtest header")
		}
		mine(parent)
		genesis := displayHash(doubleSHA(parent))
		parentTime := int64(binary.LittleEndian.Uint32(parent[68:72]))
		checkpoint := M{"height": 0, "block_hash": genesis, "nbits_hex": "207fffff", "epoch_start_time": parentTime, "recent_11_times": []any{parentTime}}
		first := moduleInputs(second)
		first["updates"], first["has_more"], first["genesis"] = []any{}, true, genesis
		first["headers"] = []any{M{"height": 0, "header_hex": lHex(parent)}}
		first["next_header_checkpoint"] = checkpoint
		delete(first, "final_owner_policy")
		in["pinned_genesis"], in["page"] = genesis, first
		mods := []string{"artifact-notarization"}
		state, r := VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || !state.BridgedPreRegistration || state.FinalOwnerPolicy != nil || state.NextCursor != nil || !lEqual(state.HeaderCheckpoint, checkpoint) {
			t.Fatalf("pre-registration output: %+v %+v", state, r)
		}
		copy(header[4:36], doubleSHA(parent))
		mine(header)
		proof["block_height"], proof["block_hash"], proof["block_header_hex"] = 1, displayHash(doubleSHA(header)), lHex(header)
		second["genesis"], second["updates"] = genesis, []any{proof}
		second["headers"] = []any{Obj(Arr(first["headers"])[0]), M{"height": 1, "header_hex": lHex(header)}}
		in["page"], in["expected_cursor"], in["trusted_checkpoint"] = second, state.NextCursor, state.HeaderCheckpoint
		state, r = VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || state.BridgedPreRegistration || !lEqual(state.FinalOwnerPolicy, in["expected_owner_policy"]) || state.NextCursor["registration_height"] != int64(1) || state.NextCursor["txid"] != Obj(second["registration"])["txid"] {
			t.Fatalf("FIRSTUPDATE output: %+v %+v", state, r)
		}
	})

	// The published positive bridge starts at height 1 and ends at 2 with
	// only two timestamps. On the next call its checkpoint needs three.
	t.Run("published short checkpoint cannot seed next page", func(t *testing.T) {
		in := moduleInputs(inputs["d18-dec5-tier2-page1-pre-registration-bridge-admit"])
		mods := []string{"artifact-notarization"}
		state, r := VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || !state.BridgedPreRegistration {
			t.Fatalf("bridge: %+v", r)
		}
		page := moduleInputs(Obj(in["page"]))
		headers := Arr(page["headers"])
		page["headers"] = []any{headers[len(headers)-1]}
		in["trusted_checkpoint"], in["page"] = state.HeaderCheckpoint, page
		_, r = VerifyNameHistoryPage(in, mods, root)
		if r.Refusal != badSPV {
			t.Fatalf("short MTP history: %+v", r)
		}
	})

	for _, tc := range []struct{ id, code string }{
		{"d18-dec6-migration-label-matched-admit", ""},
		{"d18-dec6-migration-label-provider-mismatch-refuse", "SERVICE_PROVIDER_UNBOUND"},
		{"d18-dec6-migration-inventory-label-mismatch-refuse", badMigration},
	} {
		t.Run(tc.id, func(t *testing.T) {
			in := inputs[tc.id]
			if in == nil {
				t.Fatal("missing signed migration input")
			}
			view := moduleView{inputs: in, chain: Obj(in["chain"]), root: root, modules: []string{"service-migration"}}
			got := view.migration()
			if tc.code == "" && got.Verdict != "ADMIT" || tc.code != "" && (got.Verdict != "REFUSE" || got.Refusal != tc.code) {
				t.Fatalf("got %+v, expected refusal %q", got, tc.code)
			}
			if got.Verdict == "REFUSE" && view.journal != nil && view.initialPos != view.journal.Coordinate().Pos {
				t.Fatal("refused migration changed journal")
			}
		})
	}
}

func TestAuthChannelHostAndEffectivePort(t *testing.T) {
	for _, c := range []struct{ service, rp, host, port string }{
		{"https://sso.example.org/login", "example.org", "sso.example.org", "443"},
		{"sso.example.org:65535", "example.org", "sso.example.org", "65535"},
		{"id/sso-host", "example.org", "example.org", ""},
		{"http://localhost", "localhost", "localhost", "80"},
	} {
		o := CryptoOptions{Domain: true, ExpectedRP: c.rp}
		if !authorizeAuthRP(&o, c.service, c.rp) || o.ExpectedPort != c.port || len(o.ExpectedHosts) != 1 || o.ExpectedHosts[0] != c.host {
			t.Errorf("service %s: %+v", c.service, o)
		}
	}
}
