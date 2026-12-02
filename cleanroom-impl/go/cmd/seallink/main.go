// Command seallink executes the published draft.18 conformance suites.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	suite := flag.String("suite", "", "execute one named suite (default all nine)")
	asJSON := flag.Bool("json", false, "write deterministic NDJSON, one record per case")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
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
	w := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(w)
	status := 0
	for _, name := range suites {
		sum, err := seallink.RunSuite(*root, name, func(c seallink.CaseReport) error {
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
		fmt.Fprintf(os.Stderr, "%s: %d/%d passed, %d failed, %d unimplemented\n", sum.Suite, sum.Passed, sum.Total, sum.Failed, sum.Incomplete)
		if sum.Failed+sum.Incomplete > 0 {
			status = 1
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return status
}
func main() { os.Exit(run()) }
