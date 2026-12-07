package seallink

import "testing"

func TestHistoricalControlCases(t *testing.T) {
	const root = "../../.."
	d, err := readSuite(root, "security-conformance")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]M{}
	for _, x := range Arr(d["cases"]) {
		c := Obj(x)
		cases[Str(c["id"])] = c
	}
	// The revised framework fixture supplies valid assents, exposing the config
	// mismatch. The FIDO2 text extension exactly consumes its CBOR buffer.
	for _, tc := range []struct{ id, want, code string }{
		{"d19-mc6-fed-issuer-voluntary-rebind-no-origin-refuse", "REFUSE", "ORIGIN_STATUS_INCOMPLETE"},
		{"d19-mc6-cfw-fw-vs-contract-config-mismatch-via-fed-refuse", "REFUSE", "CONTRACT_CONFIG_MISMATCH"},
		{"d21-fix12-unconsented-0x13-truncated-b2-inert-admit", "ADMIT_AUTONOMOUS", ""},
		{"d21-fix15-withheld-majority-opening-0x10-incomplete-refuse", "REFUSE", "ORIGIN_STATUS_INCOMPLETE"},
		{"d20-fix22-own-host-policy-apply-admit", "ADMIT", ""},
		{"d20-fix22-own-host-policy-apply-ca-mismatch-refuse", "REFUSE", "MANIFEST_MISMATCH"},
		{"d21-fix19-policy-apply-missing-paired-statement-refuse", "REFUSE", "MANIFEST_UNAVAILABLE"},
		{"d21-fix28-stmt-override-cancel-ok-before-eff", "ADMIT", ""},
		{"d21-fix28-stmt-override-cancel-exact-eff-h", "REFUSE", "INVOKE_TIME_INVALID"},
		{"d19-mc1-fido2-origin-bad-rp-host", "REFUSE", "AUTH_CHALLENGE_INVALID"},
		{"d19-mc2-ac-fido2-sub-localhost-refuse", "REFUSE", "AUTH_CHALLENGE_INVALID"},
		{"d19-mc2-au-fido2-sub-localhost-refuse", "REFUSE", "AUTH_CHALLENGE_INVALID"},
		{"d21-fix28-fido2-cbor-ext-tstr-exact", "ADMIT", ""},
		{"d21-fix24-bearer-raw-body-digest-mismatch-refuse", "REFUSE", "INVOKE_CONSTRAINT_FAILED"},
		{"d21-fix24-session-extend-rotated-token-superseded-refuse", "ADMIT", ""},
	} {
		t.Run(tc.id, func(t *testing.T) {
			c := cases[tc.id]
			if c == nil {
				t.Fatal("missing input")
			}
			r := dispatch(Str(c["runner"]), Obj(c["inputs"]), suiteModules(c), root)
			if r.Verdict != tc.want || r.Refusal != tc.code {
				t.Fatalf("got %s %s (%s), want %s %s", r.Verdict, r.Refusal, r.Detail, tc.want, tc.code)
			}
		})
	}
}

// Candidate selection distinguishes registration outputs on the same tx;
// the origin verifier must separately authenticate any selected bundle.
func TestDraft21BundleRegistrationScope(t *testing.T) {
	p := bindingPoint{"aaaa", 1}
	b := M{"recovery_bindings": []any{M{"registration": pointObject(p)}}}
	if !bundleReferences(M{}, b, p, 10) || bundleReferences(M{}, b, bindingPoint{p.Tx, 2}, 10) {
		t.Fatal("bundle selected for wrong registration outpoint")
	}
}

// An explicit apex RP does not authorize sibling or apex origins when the
// service has a usable exact host. It cannot convert unsafe schemes to HTTPS.
func TestDraft21RPOverrideExactHost(t *testing.T) {
	opts := CryptoOptions{ExpectedRP: "example.org", Domain: true}
	if !authorizeAuthRP(&opts, "https://login.example.org", "example.org") {
		t.Fatal("valid service binding rejected")
	}
	for _, p := range []struct {
		origin string
		valid  bool
	}{
		{"https://login.example.org", true},
		{"https://other.example.org", false},
		{"https://example.org", false},
		{"http://login.example.org", false},
	} {
		if got := fidoOrigin(p.origin, "example.org", opts); got != p.valid {
			t.Fatalf("origin %s accepted=%v", p.origin, got)
		}
	}
	for _, s := range []string{"ftp://login.example.org", "http://login.example.org", "https://bad..example.org:0", "https://bad..example.org:00443"} {
		bind := CryptoOptions{ExpectedRP: "example.org"}
		if authorizeAuthRP(&bind, s, "example.org") {
			t.Fatalf("invalid service accepted: %s", s)
		}
	}
}
