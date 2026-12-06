// Command attest reproduces the draft.23 unsigned implementer signing preimage.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	seallink "seallink.local/cleanroom"
	"seallink.local/cleanroom/internal/attestation"
)

const targetNDJSON = "214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2"
const targetRows = 3261

// Re-execute the complete verifier under the named toolchain, and bind the
// submitted NDJSON file to that execution before allowing status "pass".
func qualify(root, path string) (int, string, error) {
	if err := seallink.ValidateFloor(root); err != nil {
		return 0, "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	fileHash := sha256.New()
	if _, err := io.Copy(fileHash, f); err != nil {
		return 0, "", err
	}
	observed := sha256.New()
	rows := 0
	for _, suite := range seallink.Suites {
		summary, err := seallink.RunSuite(root, suite, func(c seallink.CaseReport) error {
			if c.Status != "pass" {
				return fmt.Errorf("%s/%s: %s", c.Suite, c.ID, c.Status)
			}
			if err := seallink.WriteReleaseRow(observed, root, c); err != nil {
				return err
			}
			rows++
			return nil
		})
		if err != nil {
			return 0, "", err
		}
		if summary.Passed != summary.Total || summary.Incomplete != 0 || summary.Failed != 0 {
			return 0, "", fmt.Errorf("%s: %d/%d passed", suite, summary.Passed, summary.Total)
		}
	}
	if !bytes.Equal(observed.Sum(nil), fileHash.Sum(nil)) {
		return 0, "", fmt.Errorf("on-disk NDJSON differs from verifier execution")
	}
	digest := fmt.Sprintf("%x", observed.Sum(nil))
	if rows != targetRows || digest != targetNDJSON {
		return 0, "", fmt.Errorf("output differs from release target: rows=%d sha256=%s", rows, digest)
	}
	return rows, digest, nil
}

func run() error {
	root := flag.String("root", "../../..", "root of the pinned specification checkout")
	ndjson := flag.String("ndjson", "../out.ndjson", "canonical output to verify against a fresh run")
	commit := flag.String("repo-commit", "", "40-lowercase-hex commit containing the Go implementation")
	out := flag.String("out", "", "unsigned payload file (default stdout)")
	digestsOnly := flag.Bool("digests", false, "compute, verify and print the four corpus digests only")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	d, err := attestation.Compute(*root)
	if err != nil {
		return err
	}
	if err := d.VerifyRelease(); err != nil {
		return err
	}
	if *digestsOnly {
		return json.NewEncoder(os.Stdout).Encode(d)
	}
	if ok, _ := regexp.MatchString(`^[0-9a-f]{40}$`, *commit); !ok {
		return fmt.Errorf("required --repo-commit must identify the implementation")
	}
	rows, digest, err := qualify(*root, *ndjson)
	if err != nil {
		return err
	}
	b, err := seallink.Canonical(seallink.M{
		"language": "go", "repo_commit": *commit, "tag": attestation.Tag, "status": "pass",
		"toolchain":   fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH),
		"total_cases": rows, "canonical_ndjson_sha256": digest, "live_traces_sha256": d.LiveTraces,
		"normative_tree_sha256": d.NormativeTree, "normative_content_sha256": d.NormativeContent,
		"vectors_tree_sha256": d.VectorsTree,
	})
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(b)
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(*out), ".attestation-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), *out)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
