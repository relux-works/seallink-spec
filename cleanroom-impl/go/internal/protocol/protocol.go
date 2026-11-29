// Package protocol contains the conformance driver's language-neutral result types.
package protocol

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
)

type Check struct {
	ID  string
	Err error
}

// Incomplete is a driver/evidence diagnostic. It must never become a protocol refusal.
type Observation struct {
	Verdict, Code, Incomplete string
	Effects                   map[string]any
}

func Admit() Observation             { return Observation{Verdict: "ADMIT"} }
func Refuse(code string) Observation { return Observation{Verdict: "REFUSE", Code: code} }
func Missing(why string) Observation { return Observation{Incomplete: why} }

func Read(path string) (map[string]any, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.UseNumber()
	var v map[string]any
	if e = d.Decode(&v); e != nil {
		return nil, e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return nil, fmt.Errorf("invalid trailing input in %s", path)
	}
	return v, nil
}
func Map(v any) map[string]any { m, _ := v.(map[string]any); return m }
func Array(v any) []any        { a, _ := v.([]any); return a }
func String(v any) string      { s, _ := v.(string); return s }
func Uint(v any) (uint64, bool) {
	switch n := v.(type) {
	case json.Number:
		u, e := strconv.ParseUint(n.String(), 10, 64)
		return u, e == nil
	case uint64:
		return n, true
	case int:
		return uint64(n), n >= 0
	}
	return 0, false
}
