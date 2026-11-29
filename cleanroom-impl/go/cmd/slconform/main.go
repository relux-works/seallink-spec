// Command slconform runs every SealLink conformance suite and prints a pass/fail table.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"seallink-cleanroom/internal/runner"
)

func main() {
	suite := flag.String("suite", "", "substring filter on suite name")
	run := flag.String("runner", "", "only this runner")
	fails := flag.Int("fails", 20, "max failures to print per suite")
	perRunner := flag.Bool("runners", false, "print per-runner pass counts for runner-dispatched suites")
	jsonOut := flag.String("json", "", "write one JSON line per executed case/check to this file")
	flag.Parse()
	total, passed := 0, 0
	var jf *os.File
	if *jsonOut != "" {
		f, err := os.Create(*jsonOut)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		defer f.Close()
		jf = f
	}
	for _, s := range runner.AllSuites() {
		if *suite != "" && !strings.Contains(s.Name, *suite) {
			continue
		}
		var res runner.Result
		if s.Cases != "" {
			res = runner.RunSuite(s.Cases, func(c *runner.Case) bool { return *run == "" || c.Runner == *run })
		} else {
			res = s.Direct()
		}
		total += res.Total
		passed += res.Passed
		if jf != nil {
			enc := json.NewEncoder(jf)
			for _, r := range res.Records {
				_ = enc.Encode(r)
			}
		}
		fmt.Printf("%-42s %5d / %5d  %s\n", s.Name, res.Passed, res.Total, status(res))
		if *run != "" || *fails > 0 {
			keys := make([]string, 0, len(res.ByRunner))
			for k := range res.ByRunner {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				br := res.ByRunner[k]
				if br[0] != br[1] || *perRunner {
					fmt.Printf("    %-28s %4d / %4d\n", k, br[0], br[1])
				}
			}
			for i, f := range res.Failures {
				if i >= *fails {
					fmt.Printf("    ... %d more\n", len(res.Failures)-i)
					break
				}
				fmt.Printf("    FAIL %s\n", f)
			}
		}
	}
	fmt.Printf("%-42s %5d / %5d\n", "TOTAL", passed, total)
	if passed != total {
		os.Exit(1)
	}
}

func status(r runner.Result) string {
	if r.Passed == r.Total {
		return "PASS"
	}
	return "FAIL"
}
