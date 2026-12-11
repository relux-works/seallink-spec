// Command seallink executes the published draft.27 conformance suites.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	seallink "seallink.local/cleanroom"
	"slices"
)

func defaultRoot() string {
	d, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if _, err := os.Stat(filepath.Join(d, "vectors", "RUNNERS.md")); err == nil {
			return d
		}
		p := filepath.Dir(d)
		if p == d {
			return "."
		}
		d = p
	}
}
func run() int {
	root := flag.String("root", defaultRoot(), "repository containing the pinned spec, schemas, registries and vectors")
	suite := flag.String("suite", "", "execute one named suite (default all eleven)")
	asJSON := flag.Bool("json", false, "write deterministic NDJSON, one record per case")
	out := flag.String("out", "", "write canonical NDJSON to this path (or - for stdout)")
	summary := flag.Bool("summary", false, "write one NDJSON record per suite with input SHA-256 and counts")
	flag.Parse()
	if (*summary && *asJSON) || (*out != "" && (*summary || *asJSON)) {
		fmt.Fprintln(os.Stderr, "choose one of --out, --json or --summary")
		return 2
	}
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		return 2
	}
	if e := seallink.ValidateFloor(*root); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	suites := seallink.Suites
	if *suite != "" {
		if !slices.Contains(suites, *suite) {
			fmt.Fprintf(os.Stderr, "unknown suite %q\n", *suite)
			return 2
		}
		suites = []string{*suite}
	}
	dest := os.Stdout
	var tmp *os.File
	if *out != "" && *out != "-" {
		var e error
		tmp, e = os.CreateTemp(filepath.Dir(*out), ".audit-ndjson-*")
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			return 2
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		dest = tmp
	}
	var stream io.Writer = dest
	digest := sha256.New()
	qualify := *out != "" && *suite == ""
	if qualify {
		stream = io.MultiWriter(dest, digest)
	}
	w := bufio.NewWriter(stream)
	enc := json.NewEncoder(w)
	status := 0
	for _, name := range suites {
		sum, err := seallink.RunSuite(*root, name, func(c seallink.CaseReport) error {
			if *summary {
				return nil
			}
			if *out != "" {
				return seallink.WriteReleaseRow(w, *root, c)
			}
			if *asJSON {
				return enc.Encode(c)
			}
			if c.Status != "pass" {
				_, err := fmt.Fprintf(w, "%s %s/%s  %s %s  %s\n", c.Status, c.Suite, c.ID, c.Actual, c.Refusal, c.Detail)
				return err
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			status = 2
			break
		}
		if *summary {
			row := struct {
				seallink.Summary
				GoVersion string `json:"go_version"`
			}{sum, runtime.Version()}
			if err := enc.Encode(row); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
		}
		fmt.Fprintf(os.Stderr, "%s: %d/%d passed, %d failed, %d unimplemented\n", sum.Suite, sum.Passed, sum.Total, sum.Failed, sum.Incomplete)
		if sum.Failed+sum.Incomplete > 0 {
			status = 1
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	// This comparison is strictly downstream of the verifier and encoder.
	// The target cannot determine any row, and a mismatch preserves the file.
	if qualify && status < 2 {
		const requestedDigest = "78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194"
		observed := fmt.Sprintf("%x", digest.Sum(nil))
		fmt.Fprintf(os.Stderr, "canonical_ndjson_sha256=%s target_match=%t\n", observed, observed == requestedDigest)
		if observed != requestedDigest {
			status = 1
		}
	}
	if tmp != nil && status < 2 {
		if err := tmp.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if err := os.Rename(tmp.Name(), *out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	return status
}
func main() { os.Exit(run()) }
