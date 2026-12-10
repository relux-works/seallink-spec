package seallink

import (
	"strings"
	"testing"
)

// Compare the release's explicit presented-link exception with the stricter
// all-input inequality, using the same unmodified published transaction.
func TestPublishedLinkageHeightBoundary(t *testing.T) {
	doc, err := readSuite("../../..", "security-conformance-03-grants-sessions-modules")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range Arr(doc["cases"]) {
		c := Obj(raw)
		if c["id"] != "d8-mk-h6-linkage-same-block-admit" {
			continue
		}
		in := Obj(c["inputs"])
		ch := Obj(in["chain"])
		txs := Obj(ch["txs"])
		grant := docPayload(Obj(Arr(Obj(in["bundle"])["grants"])[0]))
		seal := Obj(Obj(grant["revocation"])["seal"])
		hop := Obj(Arr(docPayload(Obj(in["invocation"]))["proof_path"])[0])
		anchor := Obj(txs[Str(hop["issuance_txid"])])
		for _, rawInput := range Arr(anchor["inputs"]) {
			input := Obj(rawInput)
			if input["prev_txid"] != seal["txid"] || Int(input["prev_vout"]) != Int(seal["vout"])+1 {
				continue
			}
			h := Int(anchor["confirmed_height"])
			prev := Obj(txs[Str(input["prev_txid"])])
			if !activeRecord(ch, prev) || Int(prev["confirmed_height"]) != h || confirmedFundingBefore(ch, input, h) {
				t.Fatal("published same-height input no longer separates the two rules")
			}
			actual := dispatch("invocation", in, suiteModules(c), "../../..")
			if actual.Verdict != "ADMIT" {
				t.Fatalf("published exception: %+v", actual)
			}
			t.Logf("presented link at %d; anchor at %d; strict earlier-height predicate is false", h, h)
			return
		}
		t.Fatal("missing presented linkage")
	}
	t.Fatal("missing boundary vector")
}

// At the exact cap the pipeline proceeds to the closed schema; one extra raw
// byte must fail the size stage first for both envelope and unsigned objects.
func TestPublishedPerTypeByteCaps(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		signed bool
		limit  int
	}{
		{"seallink-manifest/1", false, 65536}, {"seallink-contract/1", false, 65536},
		{"seallink-grant/1", true, 131072}, {"seallink-statement/1", true, 131072},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			payload := M{"type": tc.kind, "padding": ""}
			obj := payload
			if tc.signed {
				obj = M{"payload": payload}
			}
			empty, err := Canonical(obj)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{tc.limit, tc.limit + 1} {
				payload["padding"] = strings.Repeat("x", n-len(empty))
				raw, err := Canonical(obj)
				if err != nil || len(raw) != n {
					t.Fatalf("fixture bytes %d: %v", len(raw), err)
				}
				want := "WIRE_MEMBER"
				if n > tc.limit {
					want = "WIRE_SIZE"
				}
				if got := ValidateWire("../../..", raw, tc.kind, []string{"core"}); got != want {
					t.Errorf("%d bytes: got %s, want %s", n, got, want)
				}
			}
		})
	}
}
