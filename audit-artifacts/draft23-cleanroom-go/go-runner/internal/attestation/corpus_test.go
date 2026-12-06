package attestation

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestMiniGolden(t *testing.T) {
	tag := "v0.0.0-example.1"
	md, err := normalize("doc.md", []byte("- **Version:** `0.0.0-example.1`\n"), tag)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := normalize("schemas/common.schema.json",
		[]byte("{\"$id\":\"https://seallink.org/releases/v0.0.0-example.1/schemas/common.schema.json\"}\n"), tag)
	if err != nil {
		t.Fatal(err)
	}
	framed := manifest{"b.json": sha256.Sum256(schema), "a.md": sha256.Sum256(md)}
	if got := framed.digest(); got != "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a" {
		t.Fatalf("mini-golden digest = %s", got)
	}
}

func TestReleaseCorpus(t *testing.T) {
	if len(strings.Fields(normativePaths)) != 41 || len(strings.Fields(vectorPaths)) != 9 {
		t.Fatal("unexpected pinned path count")
	}
	d, err := Compute("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyRelease(); err != nil {
		t.Fatal(err)
	}
}

// Selection follows the JSON member's location; identical strings in unrelated
// fields must survive byte-for-byte. Reformatting alone changes the content hash.
func TestNormalizeOnlyReleaseMetadata(t *testing.T) {
	rel := "conformance/schemas/example.schema.json"
	url := "https://seallink.org/releases/" + Tag + "/"
	input := "{ \"$id\" : \"" + url + rel + "\", \"docs\" : \"" + url + "x\", \"items\" : [{\"$ref\":\"" + url + "x\"}] }\n"
	want := strings.Replace(input, url+rel, "https://seallink.org/releases/<RELEASE_TAG>/"+rel, 1)
	want = strings.Replace(want, `"$ref":"`+url, `"$ref":"https://seallink.org/releases/<RELEASE_TAG>/`, 1)
	b, err := normalize(rel, []byte(input), Tag)
	if err != nil || string(b) != want {
		t.Fatalf("normalized = %q, err = %v", b, err)
	}
	for _, malformed := range []string{
		strings.Replace(input, `"$id"`, `"other"`, 1),
		strings.Replace(input, `"docs"`, `"$id"`, 1),
		strings.Replace(input, `"$ref":"`+url, `"$ref":"https://seallink.org/releases/stale/`, 1),
		strings.Replace(input, url, strings.ReplaceAll(url, "/", `\/`), 1),
	} {
		if _, err := normalize(rel, []byte(malformed), Tag); err == nil {
			t.Fatalf("accepted malformed release metadata %q", malformed)
		}
	}
}
