// Compiles every corpus regex with Go regexp (RE2) and evaluates probe strings; reads patterns.json, writes go_out.json.
package main

import (
	"encoding/json"
	"os"
	"regexp"
)

type P struct {
	ID     string   `json:"id"`
	Re     string   `json:"re"`
	Probes []string `json:"probes"`
}
type R struct {
	ID      string `json:"id"`
	Err     string `json:"err"`
	Matches []bool `json:"matches"`
}

func main() {
	b, _ := os.ReadFile(os.Args[1])
	var ps []P
	if err := json.Unmarshal(b, &ps); err != nil {
		panic(err)
	}
	out := []R{}
	for _, p := range ps {
		r := R{ID: p.ID}
		re, err := regexp.Compile(p.Re)
		if err != nil {
			r.Err = err.Error()
		} else {
			for _, s := range p.Probes {
				r.Matches = append(r.Matches, re.MatchString(s))
			}
		}
		out = append(out, r)
	}
	o, _ := json.Marshal(out)
	os.WriteFile(os.Args[2], o, 0644)
}
