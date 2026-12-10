package attestation

import (
	"crypto/sha256"
	"fmt"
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
	if got := fmt.Sprintf("%x", framed["a.md"]); got != "0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f" {
		t.Fatalf("normalized Markdown digest = %s", got)
	}
	if got := fmt.Sprintf("%x", framed["b.json"]); got != "667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0" {
		t.Fatalf("normalized schema digest = %s", got)
	}
	if got := framed.digest(); got != "34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a" {
		t.Fatalf("mini-golden digest = %s", got)
	}
}

func TestRunnersHeadingGolden(t *testing.T) {
	tag := "v0.0.0-example.1"
	input := "# SealLink Conformance Vector Runner Contract (`v0.0.0-example.1`)\n- **Version:** `0.0.0-example.1`\n"
	b, err := normalize("vectors/RUNNERS.md", []byte(input), tag)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != "d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2" {
		t.Fatalf("RUNNERS mini-golden digest = %s", got)
	}
}

func TestReleaseCorpus(t *testing.T) {
	if len(strings.Fields(normativePaths)) != 41 || len(strings.Fields(vectorPaths)) != 11 {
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

// The release label and reference change. Unrelated values, property names
// and whitespace must survive byte-for-byte, even if they contain the same URL.
func TestNormalizeOnlyReleaseMetadata(t *testing.T) {
	rel := "conformance/schemas/example.schema.json"
	url := "https://seallink.org/releases/" + Tag + "/"
	input := `{ "$id" : "` + url + rel + `", "docs" : "` + url + `guides/x", "items":[{"$ref":"` + url + `schemas/x"}, "` + url + `schemas/y"], "` + url + `schemas/z":true }` + "\n"
	want := strings.Replace(input, url+rel, releaseURL+"<RELEASE_TAG>/"+rel, 1)
	want = strings.Replace(want, url+"schemas/x", releaseURL+"<RELEASE_TAG>/schemas/x", 1)
	b, err := normalize(rel, []byte(input), Tag)
	if err != nil || string(b) != want {
		t.Fatalf("normalized = %q, err = %v", b, err)
	}
	for _, malformed := range []string{
		strings.Replace(input, `"$id"`, `"other"`, 1),
		strings.Replace(input, `"$ref"`, `"other"`, 1),
		strings.Replace(input, `"docs"`, `"$id"`, 1),
		strings.Replace(input, `"$ref":"`+url, `"$ref":"https://seallink.org/releases/stale/`, 1),
		strings.Replace(input, url, strings.ReplaceAll(url, "/", `\/`), 1),
	} {
		if _, err := normalize(rel, []byte(malformed), Tag); err == nil {
			t.Fatalf("accepted malformed release metadata %q", malformed)
		}
	}
}
