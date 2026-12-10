package seallink

import (
	"encoding/binary"
	"testing"
)

// Carry the exact verifier output into the next call. The pages share a verified
// header following the locally pinned regtest genesis. The Merkle tree and signatures come
// from the published FIRSTUPDATE, whose proof remains bound to the new header.
func TestBridgeThenFirstUpdateAndMigrationLabels(t *testing.T) {
	const root = "../../.."
	suite, err := readSecurityCases(root)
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
		bridge := append([]byte(nil), header...)
		copy(bridge[4:36], doubleSHA(parent))
		binary.LittleEndian.PutUint32(bridge[68:72], uint32(parentTime+1))
		mine(bridge)
		checkpoint := M{"height": 1, "block_hash": displayHash(doubleSHA(bridge)), "nbits_hex": "207fffff", "epoch_start_time": parentTime, "recent_11_times": []any{parentTime, parentTime + 1}}
		first := moduleInputs(second)
		first["updates"], first["has_more"], first["genesis"] = []any{}, true, genesis
		first["headers"] = []any{M{"height": 0, "header_hex": lHex(parent)}, M{"height": 1, "header_hex": lHex(bridge)}}
		first["next_header_checkpoint"] = checkpoint
		delete(first, "final_owner_policy")
		in["pinned_genesis"], in["page"] = genesis, first
		delete(in, "trusted_checkpoint") // This synthetic chain starts at its own pinned genesis.
		mods := []string{"artifact-notarization"}
		state, r := VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || !state.BridgedPreRegistration || state.FinalOwnerPolicy != nil || state.NextCursor != nil || !lEqual(state.HeaderCheckpoint, checkpoint) {
			t.Fatalf("pre-registration output: %+v %+v", state, r)
		}
		copy(header[4:36], doubleSHA(bridge))
		binary.LittleEndian.PutUint32(header[68:72], uint32(parentTime+2))
		mine(header)
		proof["block_height"], proof["block_hash"], proof["block_header_hex"] = 2, displayHash(doubleSHA(header)), lHex(header)
		second["genesis"], second["updates"] = genesis, []any{proof}
		second["headers"] = []any{Obj(Arr(first["headers"])[1]), M{"height": 2, "header_hex": lHex(header)}}
		in["page"], in["expected_cursor"], in["trusted_checkpoint"] = second, state.NextCursor, state.HeaderCheckpoint
		state, r = VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || state.BridgedPreRegistration || !lEqual(state.FinalOwnerPolicy, in["expected_owner_policy"]) || state.NextCursor["registration_height"] != int64(2) || state.NextCursor["txid"] != Obj(second["registration"])["txid"] {
			t.Fatalf("FIRSTUPDATE output: %+v %+v", state, r)
		}
	})

	// The draft.19 bridge starts at genesis and exports all three timestamps required by the next page.
	t.Run("published bridge feeds next page", func(t *testing.T) {
		in := moduleInputs(inputs["d18-dec5-tier2-page1-pre-registration-bridge-admit"])
		mods := []string{"artifact-notarization"}
		state, r := VerifyNameHistoryPage(in, mods, root)
		if r.Verdict != "ADMIT" || !state.BridgedPreRegistration {
			t.Fatalf("bridge: %+v", r)
		}
		next := moduleInputs(inputs["d18-dec5-tier2-page2-consumes-pre-registration-bridge-admit"])
		next["trusted_checkpoint"], next["expected_cursor"] = state.HeaderCheckpoint, state.NextCursor
		state, r = VerifyNameHistoryPage(next, mods, root)
		if r.Verdict != "ADMIT" || state.BridgedPreRegistration || state.NextCursor == nil {
			t.Fatalf("consuming verified checkpoint: %+v", r)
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
			if code := view.journalCheck(); code != "" {
				t.Fatal(code)
			}
			initial := view.journal.Coordinate()
			got := view.migration()
			if tc.code == "" && got.Verdict != "ADMIT" || tc.code != "" && (got.Verdict != "REFUSE" || got.Refusal != tc.code) {
				t.Fatalf("got %+v, expected refusal %q", got, tc.code)
			}
			if got.Verdict == "REFUSE" && initial != view.journal.Coordinate() {
				t.Fatal("refused migration changed journal")
			}
		})
	}
}

func TestAuthChannelHostAndEffectivePort(t *testing.T) {
	defaults := CryptoOptions{Domain: true}
	if authorizeAuthRP(&defaults, "login.example.org", "example.org") || authorizeAuthRP(&defaults, "http://localhost", "localhost") {
		t.Fatal("unconfigured auth channel must bind the exact HTTPS host")
	}

	for _, c := range []struct{ service, rp, host, port string }{
		{"https://sso.example.org/login", "example.org", "sso.example.org", "443"},
		{"sso.example.org:65535", "example.org", "sso.example.org", "65535"},
		{"id/sso-host", "example.org", "example.org", ""},
		{"http://localhost", "localhost", "localhost", "80"},
	} {
		o := CryptoOptions{Domain: true, ExpectedRP: c.rp, AllowHTTPLocalhost: c.service == "http://localhost"}
		pin := c.host
		if c.port != "" {
			scheme := "https"
			if o.AllowHTTPLocalhost {
				scheme = "http"
			}
			pin = scheme + "://" + c.host + ":" + c.port
		}
		if !authorizeAuthRP(&o, c.service, c.rp) || len(o.ExpectedHosts) != 1 || o.ExpectedHosts[0] != pin {
			t.Errorf("service %s: %+v", c.service, o)
		}
	}
}

func TestRegistrarPrefixAndSPVTipAge(t *testing.T) {
	// The NAME_NEW commitment may be followed by a registrar's P2PKH script.
	prefix := append([]byte{0x51, 20}, make([]byte, 20)...)
	suffix := append([]byte{0x76, 0xa9, 20}, make([]byte, 20)...)
	suffix = append(suffix, 0x88, 0xac)
	got := parseRegistrarPrefix(append(append(prefix, 0x6d), suffix...))
	if got["op"] != "NAME_NEW" || got["trailing_script_pubkey"] != lHex(suffix) {
		t.Fatalf("registrar prefix = %#v", got)
	}

	policy := M{"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
	script, code := spvOwner(policy)
	if code != "" {
		t.Fatal(code)
	}
	header := make([]byte, 80)
	binary.LittleEndian.PutUint32(header[68:], 100)
	view := spvHeaders{tip: 15, byHeight: map[int64][]byte{15: header}}
	for _, tc := range []struct {
		now  int64
		code string
	}{{5500, ""}, {5501, "CHAIN_TIP_STALE"}} {
		state := spvHistory{cursor: M{"height": int64(14)}, height: 14, spk: script, owner: policy}
		in := M{"current_time": tc.now, "expected_owner_policy": policy}
		if got := state.finish(M{"has_more": false}, in, view, 30); got != tc.code {
			t.Errorf("terminal tip age %d: got %q, want %q", tc.now-100, got, tc.code)
		}
	}
}
