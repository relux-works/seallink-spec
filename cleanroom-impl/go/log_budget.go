package seallink

import (
	"maps"
	"sync"
)

// A single operation shares its cold-walk budget with every nested verifier.
// The internal capability can only be created by Go code, never by JSON input.
type logStepBudget struct {
	mu   sync.Mutex
	left int64
}

func logWithBudget(in M) M {
	if _, ok := in["__checkpoint_walk"].(*logStepBudget); ok {
		return in
	}
	opts := maps.Clone(in)
	if opts == nil {
		opts = M{}
	}
	opts["__checkpoint_walk"] = &logStepBudget{left: min(int64(16384), defaultNum(in, "max_total_0x14_steps", 16384))}
	return opts
}

func logCharge(in M, n int64) bool {
	b := in["__checkpoint_walk"].(*logStepBudget)
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || n > b.left {
		return false
	}
	b.left -= n
	return true
}
