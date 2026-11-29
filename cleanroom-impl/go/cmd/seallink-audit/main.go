// Command seallink-audit compares independent results against the published fixtures.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	auditinputs "seallink.audit/go"
	"seallink.audit/go/internal/driver"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errout io.Writer) int {
	flags := flag.NewFlagSet("seallink-audit", flag.ContinueOnError)
	flags.SetOutput(errout)
	fixtures := flags.String("root", "", "normative input root")
	file := flags.String("json", "", "write per-case results")
	selected := flags.String("suite", "", "run one suite by file stem")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	root, e := driver.Root(*fixtures)
	if e != nil {
		fmt.Fprintln(errout, e)
		return 2
	}
	if e := auditinputs.Verify(root); e != nil {
		fmt.Fprintln(errout, e)
		return 2
	}
	results := driver.Outcome{}
	fails := 0
	errs := 0
	for _, s := range driver.Suites {
		if *selected != "" && *selected != s {
			continue
		}
		r, e := driver.Run(root, s)
		if e != nil {
			fmt.Fprintf(errout, "%s: %v\n", s, e)
			errs++
			continue
		}
		results[s] = r
		fails += r.Failed
		fmt.Fprintf(out, "%s: %d passed, %d failed\n", s, r.Passed, r.Failed)
	}
	if *file != "" {
		b, e := json.MarshalIndent(results, "", "  ")
		if e == nil {
			e = os.WriteFile(*file, append(b, '\n'), 0644)
		}
		if e != nil {
			fmt.Fprintln(errout, e)
			return 2
		}
	}
	if errs != 0 || len(results) == 0 {
		return 2
	}
	if fails != 0 {
		return 1
	}
	return 0
}
