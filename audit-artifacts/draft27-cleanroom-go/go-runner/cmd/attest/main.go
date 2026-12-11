// Command attest reproduces the draft.27 unsigned implementer signing preimage.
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

const targetNDJSON = "78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194"
const targetRows = 4584

type measurement struct {
	rows    int
	digest  string
	matches bool
}

// Re-execute the complete verifier under this toolchain. Always bind the
// saved file to freshly evaluated rows, including every failed assertion.
func measure(root, path string) (measurement, error) {
	var m measurement
	if err := seallink.ValidateFloor(root); err != nil {
		return m, err
	}
	f, err := os.Open(path)
	if err != nil {
		return m, err
	}
	defer f.Close()
	fileHash := sha256.New()
	if _, err := io.Copy(fileHash, f); err != nil {
		return m, err
	}
	observed := sha256.New()
	allPass := true
	for _, suite := range seallink.Suites {
		summary, err := seallink.RunSuite(root, suite, func(c seallink.CaseReport) error {
			if err := seallink.WriteReleaseRow(observed, root, c); err != nil {
				return err
			}
			m.rows++
			return nil
		})
		if err != nil {
			return m, err
		}
		allPass = allPass && summary.Passed == summary.Total && summary.Incomplete == 0 && summary.Failed == 0
	}
	if !bytes.Equal(observed.Sum(nil), fileHash.Sum(nil)) {
		return m, fmt.Errorf("on-disk NDJSON differs from verifier execution")
	}
	m.digest = fmt.Sprintf("%x", observed.Sum(nil))
	m.matches = allPass && m.rows == targetRows && m.digest == targetNDJSON
	return m, nil
}

func (m measurement) status(observation bool) (string, error) {
	if m.matches && observation {
		return "", fmt.Errorf("passing result: omit --observation to emit the unsigned attestation")
	}
	if !m.matches && !observation {
		return "", fmt.Errorf("qualification failed: rows=%d sha256=%s", m.rows, m.digest)
	}
	if observation {
		return "fail", nil
	}
	return "pass", nil
}

func run() error {
	root := flag.String("root", "../../..", "root of the pinned specification checkout")
	ndjson := flag.String("ndjson", "../out.ndjson", "canonical output to verify against a fresh run")
	commit := flag.String("repo-commit", "", "40-lowercase-hex commit containing the Go implementation")
	out := flag.String("out", "", "output file (default stdout)")
	liveStdin := flag.Bool("live-traces-stdin", false, "hash the pinned observed-traces.json bytes from stdin and check SHA256SUMS")
	digestsOnly := flag.Bool("digests", false, "compute, verify and print the four corpus digests only")
	observation := flag.Bool("observation", false, "only on a failed run, emit non-signable diagnostic metadata (status fail)")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	corpus, err := attestation.Compute(*root)
	if err != nil {
		return err
	}
	d := corpus.Digests
	if *liveStdin {
		h := sha256.New()
		if _, err := io.Copy(h, os.Stdin); err != nil {
			return err
		}
		observed := fmt.Sprintf("%x", h.Sum(nil))
		if observed != d.LiveTraces {
			return fmt.Errorf("live trace SHA-256 %s differs from SHA256SUMS", observed)
		}
		d.LiveTraces = observed
	}
	if err := d.VerifyRelease(); err != nil {
		return err
	}
	compiler, manifestID, err := manifestSchema(*root)
	if err != nil {
		return err
	}
	suites, err := compiler.Compile(manifestID + "#/$defs/VectorSuiteDigests")
	if err != nil {
		return err
	}
	if err := suites.Validate(corpus.VectorSuites); err != nil {
		return err
	}
	if *digestsOnly {
		if *observation {
			return fmt.Errorf("--digests and --observation are mutually exclusive")
		}
		return json.NewEncoder(os.Stdout).Encode(d)
	}
	if ok, _ := regexp.MatchString(`^[0-9a-f]{40}$`, *commit); !ok {
		return fmt.Errorf("required --repo-commit must identify the implementation")
	}
	m, err := measure(*root, *ndjson)
	if err != nil {
		return err
	}
	status, err := m.status(*observation)
	if err != nil {
		return err
	}
	fields := seallink.M{
		"language": "go", "repo_commit": *commit, "tag": attestation.Tag, "status": status,
		"toolchain":   fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH),
		"total_cases": m.rows, "canonical_ndjson_sha256": m.digest, "live_traces_sha256": d.LiveTraces,
		"normative_tree_sha256": d.NormativeTree, "normative_content_sha256": d.NormativeContent,
		"vectors_tree_sha256": d.VectorsTree,
	}
	if err := validateMetadata(compiler, manifestID, fields, *observation); err != nil {
		return err
	}
	b, err := seallink.Canonical(fields)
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
