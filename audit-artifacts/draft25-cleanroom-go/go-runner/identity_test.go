package seallink

import "testing"

func TestFIDOExpectedOriginAndPort(t *testing.T) {
	for _, tc := range []struct {
		origin, rp, host, port string
		allowed                bool
	}{
		{"https://login.example.org", "example.org", "login.example.org", "443", true},
		{"https://login.example.org:443", "example.org", "login.example.org", "443", true},
		{"https://login.example.org:8443", "example.org", "login.example.org", "443", false},
		{"https://example.org", "example.org", "login.example.org", "443", false},
		{"http://localhost", "localhost", "localhost", "80", false},
		{"http://evil.localhost", "localhost", "evil.localhost", "80", false},
		{"https://evil.localhost", "localhost", "evil.localhost", "443", false},
		{"https://localhost:0443", "localhost", "localhost", "443", false},
		{"https://localhost:65536", "localhost", "localhost", "65536", false},
		{"https://login.example.org/path", "example.org", "login.example.org", "443", false},
	} {
		opts := CryptoOptions{Domain: true, ExpectedRP: tc.rp, ExpectedPort: tc.port, ExpectedHosts: []string{tc.host}}
		if got := fidoOrigin(tc.origin, tc.rp, opts); got != tc.allowed {
			t.Errorf("%s rp %s host %s port %s: %v", tc.origin, tc.rp, tc.host, tc.port, got)
		}
	}
}

func TestStatementHeadReplay(t *testing.T) {
	scope := ChainScope{"main", journalMainGenesis}
	j, c := NewFencedJournal(journalMainGenesis, scope)
	if c != "" {
		t.Fatal(c)
	}
	body := M{"signer_class": "role", "issuer_name": "id/a", "issuer_registration": M{"txid": journalMainGenesis, "vout": 0}, "scope_key": "profile", "statement_kind": "profile-section", "seq": 2, "statement_id": journalMainGenesis}
	check := func(want string) {
		t.Helper()
		if got := j.recordStatementHead(scope, body, "../../.."); got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	check("")
	check("")
	if j.Coordinate().Pos != 1 {
		t.Fatal("duplicate write")
	}
	raw, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	j, c = RestoreJournal(raw, scope, j.witness, "../../..")
	if c != "" {
		t.Fatal(c)
	}
	body["statement_id"] = contentID(M{"different": "envelope"})
	check("MANIFEST_ROLLBACK")
	body["seq"] = 1
	check("MANIFEST_ROLLBACK")
	body["seq"] = 3
	check("")
	body["signer_class"] = "device"
	body["seq"] = 1
	check("MANIFEST_ROLLBACK")
	body["seq"] = 9007199254740991
	body["statement_id"] = contentID(M{"signed": "device"})
	check("")
	body["signer_class"] = "role"
	body["seq"] = 3
	body["statement_id"] = contentID(M{"different": "envelope"})
	check("MANIFEST_ROLLBACK")
	body["seq"] = 4
	check("")
	body["signer_class"] = "device"
	body["seq"] = 9007199254740991
	body["statement_id"] = contentID(M{"signed": "device"})
	check("MANIFEST_ROLLBACK")
}
