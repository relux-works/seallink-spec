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
		{"http://localhost", "localhost", "localhost", "80", true},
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

func TestStatementCacheSlotAndEquivocation(t *testing.T) {
	var cache StatementCache
	p := M{"issuer": M{"name": "id/a", "registration": M{"txid": "registration", "vout": 0}}, "statement_kind": "profile-section", "seq": 2, "subject": M{"section_kind": "profile", "body_sha256": "first"}}
	e := M{"payload": p}
	ok := func() Result { return ledgerVerdict("") }
	if got := cache.apply(e, ok); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
	if got := cache.apply(e, ok); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
	Obj(p["subject"])["body_sha256"] = "second"
	if got := cache.apply(e, ok); got.Refusal != "MANIFEST_ROLLBACK" {
		t.Fatal(got)
	}
	p["seq"] = 3
	if got := cache.apply(e, func() Result { return refused("JOURNAL_FENCED") }); got.Refusal != "JOURNAL_FENCED" {
		t.Fatal(got)
	}
	p["seq"] = 2
	Obj(p["subject"])["body_sha256"] = "first"
	if got := cache.apply(e, ok); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
	p["seq"] = 1
	if got := cache.apply(e, ok); got.Refusal != "MANIFEST_ROLLBACK" {
		t.Fatal(got)
	}
	Obj(p["subject"])["section_kind"] = "news"
	if got := cache.apply(e, ok); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
}
