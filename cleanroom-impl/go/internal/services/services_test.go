package services

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strings"
	"testing"
)

// The signed inventory and source receipt key are held fixed. This separately constructed
// ChainView supplies a fully confirmed writer-authorized source registration. Removing its
// block association makes the same stage ineligible. This is not the published vector result.
func TestStagedMigrationSourceAuthority(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	d, e := protocol.Read(filepath.Join(root, "vectors", "security-conformance.json"))
	if e != nil {
		t.Fatal(e)
	}
	var i M
	for _, x := range a(d["cases"]) {
		o := m(x)
		if o["id"] == "d8-2a-migration-stage-zero-writes-admit" {
			i = m(o["inputs"])
			break
		}
	}
	if i == nil {
		t.Fatal("missing fixture")
	}
	src := m(m(m(i["migration"])["payload"])["source_executor"])
	name := s(src["name"])
	var manifest M
	for _, v := range m(i["manifests"]) {
		if m(v)["owner"] == name {
			manifest = m(v)
		}
	}
	if manifest == nil {
		t.Fatal("missing source manifest")
	}
	reg := m(src["registration"])
	chain := m(i["chain"])
	val, e := wire.Canonical(M{"m": M{"h": hash(manifest), "s": manifest["seq"]}})
	if e != nil {
		t.Fatal(e)
	}
	var script bytes.Buffer
	push := func(b []byte) {
		if len(b) > 75 {
			script.WriteByte(0x4c)
		}
		script.WriteByte(byte(len(b)))
		script.Write(b)
	}
	script.WriteByte(0x52)
	push([]byte(name))
	push([]byte{42})
	push(val)
	script.Write([]byte{0x6d, 0x6d})
	sp, _, e := ledger.Compile(m(src["owner_policy"]))
	if e != nil {
		t.Fatal(e)
	}
	script.Write(sp)
	raw := hex.EncodeToString(script.Bytes())
	bh := strings.Repeat("ad", 32)
	u := M{"op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": reg["vout"], "confirmed_height": 750000, "owner_policy": src["owner_policy"], "output_script_hex": raw, "firstupdate_self_funded": true}
	chain["names"] = M{name: M{"registration": reg, "updates": []any{u}}}
	chain["txs"] = M{s(reg["txid"]): M{"confirmed_height": 750000, "block_hash": bh, "outputs": M{"0": M{"script_pubkey_hex": raw}}}}
	m(chain["blocks"])[bh] = 750000
	cfg := M{"enabled_modules": []any{"core", "service-migration"}}
	v := Run(root, "migration", i, cfg)
	if v.Verdict != "ADMIT" || v.Effects["zero_writes"] != true {
		t.Fatalf("stage: %v", v)
	}
	delete(m(chain["blocks"]), bh)
	v = Run(root, "migration", i, cfg)
	if v.Code != "NAME_HISTORY_UNAVAILABLE" || v.Effects["zero_writes"] != true {
		t.Fatalf("unconfirmed source accepted or mutated store: %v", v)
	}
}
func TestInventoryAndTokenControls(t *testing.T) {
	// Secret exclusion tests the documented reference boundaries, not arbitrary substrings in holder data.
	if !portable(M{"path": "notes/history-of-private-keys.md", "media_type": "text/markdown"}) {
		t.Fatal("legitimate holder data rejected")
	}
	for _, x := range []M{{"path": "keys/backup.bin", "media_type": "application/octet-stream"}, {"path": "documents/copy.pem", "media_type": "text/plain"}, {"path": "notes/secret.txt", "media_type": "application/pkcs8"}} {
		if portable(x) {
			t.Fatalf("secret item accepted: %v", x["path"])
		}
	}
	// Case/length are checked before the SHA-256 token digest comparison.
	if constantToken(strings.Repeat("AF", 32), "") || constantToken("not-a-token", "") {
		t.Fatal("invalid token accepted")
	}
}

// A recipient-signed close consumes the nonce and durably closes a previously
// granted matching session. A substituted slot cannot close that session.
func TestRecipientClose(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	d, e := protocol.Read(filepath.Join(root, "vectors", "security-conformance.json"))
	if e != nil {
		t.Fatal(e)
	}
	var sequence, step M
	for _, x := range a(d["cases"]) {
		o := m(x)
		if o["id"] == "d7-obj-session-open-full-lifecycle-admit" {
			sequence = m(o["inputs"])
			for _, z := range a(sequence["steps"]) {
				st := m(z)
				if m(m(st["session_open"])["payload"])["op"] == "close" {
					step = st
				}
			}
		}
	}
	if step == nil {
		t.Fatal("test setup lacks authentic close")
	}
	p := m(m(step["session_open"])["payload"])
	id := s(p["session_id"])
	grant := m(a(m(step["bundle"])["grants"])[0])
	row := M{"closed": false, "grant_id": hash(grant["payload"]), "slot_binding": p["slot_binding"], "exp": p["exp"]}
	state := M{"journal_id": m(sequence["journal"])["journal_id"], "sessions": M{id: row}}
	i := copyM(step, M{"journal": state, "executor_cfg": sequence["executor_cfg"]})
	cfg := M{"enabled_modules": []any{"core", "bearer-sessions"}}
	v := Run(root, "session_open", i, cfg)
	if v.Verdict != "ADMIT" || v.Effects["entries_delta"] != 1 {
		t.Fatalf("signed close: %s/%s/%s", v.Verdict, v.Code, v.Incomplete)
	}
	after := m(v.Effects["journal"])
	if m(m(after["sessions"])[id])["closed"] != true || m(after["nonces"])[s(p["nonce"])] == nil {
		t.Fatal("close not recorded")
	}
	row["slot_binding"] = "other-slot"
	v = Run(root, "session_open", i, cfg)
	if v.Code != "SESSION_INVALID" || v.Effects["zero_writes"] != true {
		t.Fatalf("substituted slot: %v", v)
	}
}

// A module-disabled call cannot touch a journal, and a multi-hop PII route is
// rejected even when presented with a well-formed signed grant and L2 command.
func TestFederationRoute(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	d, e := protocol.Read(filepath.Join(root, "vectors", "security-conformance.json"))
	if e != nil {
		t.Fatal(e)
	}
	var i M
	for _, x := range a(d["cases"]) {
		if m(x)["id"] == "federation-contour-a-p256-l2-admit" {
			i = m(m(x)["inputs"])
			break
		}
	}
	if i == nil {
		t.Fatal("no PII input")
	}
	if r := Run(root, "federation", i, nil); r.Code != "ACTION_UNSUPPORTED" {
		t.Fatal(r.Code)
	}
	peer := m(i["peer_ctx"])
	peer["route_hops"] = append(a(peer["route_hops"]), M{"actor": "id/hub", "role": "relay"})
	r := Run(root, "federation", i, M{"enabled_modules": []any{"core", "federated-screening"}})
	if r.Code != "FEDERATION_POLICY_DENIED" || r.Effects["zero_writes"] != true {
		t.Fatal(r.Code, r.Effects)
	}
}
