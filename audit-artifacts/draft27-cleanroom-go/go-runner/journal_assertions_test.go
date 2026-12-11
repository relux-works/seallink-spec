package seallink

import (
	"strings"
	"testing"
)

func TestObservedWritesInvalidateMatchingProtocolVerdict(t *testing.T) {
	j, scope, root := journalTestNew(t)
	r := refused("SEAL_SPENT")
	for _, key := range []string{"expect_zero_writes", "expect_zero_closures"} {
		check := observeJournal(j, M{key: true})
		if got := check(r); got.Verdict != "REFUSE" {
			t.Fatal("unmodified journal", got)
		}
		body := M{"cause": "LOG_COMPROMISED", "subject": M{"subject_kind": "log", "role": "cred", "log_id": strings.Repeat("ab", 32)}, "observed_height": 42, "observed_at": 1}
		if key == "expect_zero_closures" {
			Obj(body["subject"])["log_id"] = strings.Repeat("cd", 32)
		}
		if code := j.RecordClosure(scope, body, root); code != "" {
			t.Fatal(code)
		}
		got := report("security-conformance-03-grants-sessions-modules", "journal-control", "credential", check(r), "REFUSE", r.Refusal)
		if got.Status != "fail" || got.Actual != "REFUSE" || got.Refusal != r.Refusal {
			t.Fatalf("%s after append: %+v", key, got)
		}
	}
}

func TestAuthUsesClosingObservationClock(t *testing.T) {
	in := originFixture(t, "d23-fix06-auth-challenge-rebracket-clock-exact-eq-admit")
	ch := Obj(in["chain"])
	rb := Obj(ch["rebracket_tip"])
	p := docPayload(Obj(in["challenge"]))
	rb["now"] = p["expires_at"]
	if r := authWithJournal("auth_challenge", in, []string{"core"}, "../../..", nil); r.Refusal != "AUTH_CHALLENGE_EXPIRED" {
		t.Fatalf("closing timestamp reached nonce expiry: %+v", r)
	}
	rb["now"] = ch["now"]
	ch["node_reachable"] = false
	if r := authWithJournal("auth_challenge", in, []string{"core"}, "../../..", nil); r.Verdict != "ADMIT" {
		t.Fatalf("provisional key-only auth requires the clock watermark: %+v", r)
	}
	named := originFixture(t, "d25-fix13-l12-auth-challenge-localhost-https-admit")
	Obj(named["chain"])["node_reachable"] = false
	if r := authWithJournal("auth_challenge", named, []string{"core", "webauthn-fido2"}, "../../..", nil); r.Refusal != "CHAIN_UNHEALTHY" {
		t.Fatalf("named auth requires a healthy observer: %+v", r)
	}

}
