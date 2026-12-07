package seallink

import "testing"

func TestDraft23ExpectedHostPins(t *testing.T) {
	const rp = "example.org"
	for _, c := range []struct {
		pin, origin string
		allow       bool
	}{
		{"login.example.org", "https://login.example.org", true},
		{"https://login.example.org", "https://login.example.org:443", true},
		{"login.example.org", "https://login.example.org:8443", false},
		{"login.example.org:8443", "https://login.example.org:8443", true},
		{"https://login.example.org:8443", "https://login.example.org:8443", true},
		{"http://login.example.org:443", "https://login.example.org", false},
		{"login.example.org:", "https://login.example.org", false},
		{"login.example.org:0443", "https://login.example.org", false},
		{"https://login.example.org/", "https://login.example.org", false},
		{"https://login.example.org", "https://sibling.example.org", false},
	} {
		opts := CryptoOptions{Domain: true, ExpectedRP: rp, ExpectedHosts: []string{c.pin}}
		if got := fidoOrigin(c.origin, rp, opts); got != c.allow {
			t.Errorf("origin %q with pin %q allowed=%t, want %t", c.origin, c.pin, got, c.allow)
		}
	}
	opts := CryptoOptions{Domain: true, ExpectedRP: rp}
	if fidoOrigin("https://example.org:8443", rp, opts) {
		t.Error("port mismatch with expected RP fallback")
	}
	if !authorizeAuthRP(&opts, "https://login.example.org:8443", rp) ||
		!fidoOrigin("https://login.example.org:8443", rp, opts) || fidoOrigin("https://login.example.org", rp, opts) {
		t.Error("service origin did not bind its non-default port")
	}
	opts.ExpectedHosts = []string{"unrelated.example.org", "https://login.example.org:8443"}
	if !fidoOrigin("https://login.example.org:8443", rp, opts) {
		t.Error("failed to match the second expected host")
	}
	local := CryptoOptions{AllowHTTPLocalhost: true, ExpectedHosts: []string{"http://localhost"}}
	if !fidoOrigin("http://localhost:80", "localhost", local) || fidoOrigin("https://localhost:80", "localhost", local) {
		t.Error("local development scheme or effective port mismatch")
	}
}

func TestDraft23PublicLocatorHosts(t *testing.T) {
	registry, err := loadWire("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.org.", "1.2.3.04", "127.1", "0x7f.0.0.1", "2130706433",
		"app.1test", "ExAmPlE.org", "example.internal", "home.arpa", "x.home.arpa", "localhost",
		"local", "[3fff::1]", "[5f00::1]", "[2001:30::1]", "[::ffff:127.0.0.1]", "[fe80::1%25lo]"} {
		if registry.locators.validLocator("https://"+host+"/") || registry.locators.publicNetworkURI("wss://"+host, "wss") {
			t.Errorf("accepted public host %q", host)
		}
	}
	for _, host := range []string{"example.org", "prod-2.example.abc1", "8.8.8.8", "[2606:4700:4700::1111]"} {
		if !registry.locators.validLocator("https://"+host+"/") || !registry.locators.publicNetworkURI("wss://"+host, "wss") {
			t.Errorf("rejected public host %q", host)
		}
	}
}

// A malformed FIDO assertion tests semantic validation only when the
// authenticator really signed the supplied bytes. Check that premise independently.
func TestDraft23FidoFixtureSignatures(t *testing.T) {
	doc, err := readSuite("../../..", "wire-jcs-and-hashes")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range Arr(doc["fido2_wire_checks"]) {
		c := Obj(row)
		data := strictHex(Str(c["authenticator_data_hex"]), -1)
		client := strictHex(Str(c["client_data_hex"]), -1)
		message := append(data, compactHash(client)...)
		key := strictHex(Str(c["pubkey_hex"]), 32)
		sig := strictHex(Str(c["sig_hex"]), 64)
		if c["alg"] != "fido2-eddsa" || !verifyEd(key, message, sig) {
			t.Errorf("%v cannot independently exercise the claimed FIDO semantics", c["id"])
		}
	}
}

func TestFidoRunnerEnforcesModuleOverrideAndRefusal(t *testing.T) {
	doc, err := readSuite("../../..", "wire-jcs-and-hashes")
	if err != nil {
		t.Fatal(err)
	}
	c := moduleInputs(Obj(Arr(doc["fido2_wire_checks"])[0]))
	c["expected_valid"], c["enabled_modules"], c["expected_refusal"] = false, []any{"core"}, "ACTION_UNSUPPORTED"
	res, _ := CryptoDirect("fido2_wire_checks", []any{c}, "../../..")
	if res[0].Verdict != "PASS" || res[0].Refusal != "ACTION_UNSUPPORTED" {
		t.Fatal(res)
	}
	c["expected_refusal"] = "WIRE_SIGNATURE"
	res, _ = CryptoDirect("fido2_wire_checks", []any{c}, "../../..")
	if res[0].Verdict != "FAIL" || res[0].Refusal != "ACTION_UNSUPPORTED" {
		t.Fatal(res)
	}
}
