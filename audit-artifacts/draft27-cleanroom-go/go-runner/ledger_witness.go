package seallink

import "bytes"

// A clause carries its decoded policy and the exact witness arity of that policy.
type witnessClause struct {
	policy     any
	signatures int
	multi      bool
	verify     bool
}

func readClause(script []byte) (witnessClause, []byte, bool) {
	var cl witnessClause
	if len(script) < 35 {
		return cl, nil, false
	}
	if script[0] == 33 {
		if script[34] != 0xac && script[34] != 0xad {
			return cl, nil, false
		}
		cl.policy = lHex(script[1:34])
		cl.signatures = 1
		cl.verify = script[34] == 0xad
		return cl, script[35:], true
	}
	m := int(script[0]) - 0x50
	if m < 1 || m > 15 {
		return cl, nil, false
	}
	script = script[1:]
	var keys []any
	for len(script) >= 34 && script[0] == 33 && len(keys) < 15 {
		keys = append(keys, lHex(script[1:34]))
		script = script[34:]
	}
	if len(keys) < m || len(script) < 2 || script[0] != byte(0x50+len(keys)) || (script[1] != 0xae && script[1] != 0xaf) {
		return cl, nil, false
	}
	cl.policy = M{"m": m, "pks": keys}
	cl.signatures, cl.multi, cl.verify = m, true, script[1] == 0xaf
	return cl, script[2:], true
}

func (cl witnessClause) take(stack []any) ([]any, bool) {
	n := cl.signatures
	if cl.multi {
		n++
	}
	if len(stack) < n {
		return nil, false
	}
	at := len(stack) - n
	sigs := stack[at:]
	if cl.multi {
		if sigs[0] != "" {
			return nil, false
		}
		sigs = sigs[1:]
	}
	for _, s := range sigs {
		if !strictSigBytes(s) {
			return nil, false
		}
	}
	return stack[:at], true
}
func matchWitnessStack(stack []any, clauses ...witnessClause) bool {
	for _, c := range clauses {
		next, ok := c.take(stack)
		if !ok {
			return false
		}
		stack = next
	}
	return len(stack) == 0
}

func popSelector(stack []any) (rest []any, selected bool, ok bool) {
	if len(stack) == 0 {
		return nil, false, false
	}
	end := len(stack) - 1
	b, ok := lBytes(stack[end])
	if !ok || len(b) > 520 {
		return nil, false, false
	}
	return stack[:end], castToBool(b), true
}

func castToBool(item []byte) bool {
	for i, v := range item {
		if v != 0 {
			return i != len(item)-1 || v != 0x80
		}
	}
	return false
}

func selectorIs(v any, want bool) bool {
	b, ok := lBytes(v)
	return ok && len(b) <= 520 && castToBool(b) == want
}

func readCSVDelay(raw []byte) (int64, []byte) {
	if len(raw) == 0 {
		return 0, nil
	}
	if raw[0] >= 0x51 && raw[0] <= 0x60 {
		return int64(raw[0] - 0x50), raw[1:]
	}
	n := int(raw[0])
	if n < 1 || n > 3 || len(raw) < 1+n {
		return 0, nil
	}
	var delay int64
	for i, v := range raw[1 : 1+n] {
		delay |= int64(v) << uint(8*i)
	}
	if !bytes.Equal(raw[:1+n], lScriptNum(delay)) {
		return 0, nil
	}
	return delay, raw[1+n:]
}

func matchGuardianScript(script, tail []byte, disposer witnessClause, stack []any, sequence int64) bool {
	challenger, rest, ok := readClause(tail)
	if !ok || challenger.verify || len(rest) == 0 || rest[0] != 0x67 {
		return false
	}
	delay, rest := readCSVDelay(rest[1:])
	if delay == 0 || !bytes.HasPrefix(rest, []byte{0xb2, 0x75}) {
		return false
	}
	guardian, rest, ok := readClause(rest[2:])
	if !ok || guardian.multi || guardian.verify || !bytes.Equal(rest, []byte{0x68, 0x68}) {
		return false
	}
	policy := M{"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": delay, "keys": M{"guardian": guardian.policy, "disposer": disposer.policy, "challenger": challenger.policy}}
	if !canonicalWitnessScript(script, policy) {
		return false
	}
	stack, active, ok := popSelector(stack)
	if !ok {
		return false
	}
	if active {
		return matchWitnessStack(stack, disposer)
	}
	stack, active, ok = popSelector(stack)
	if !ok {
		return false
	}
	if active {
		return matchWitnessStack(stack, challenger)
	}
	return sequence >= 0 && sequence <= 0xffffffff && sequence&(1<<31|1<<22) == 0 && sequence&0xffff >= delay && matchWitnessStack(stack, guardian)
}

// Recompilation checks key validity, ordering, x-coordinate disjointness and
// the canonical spelling of each parsed template through the shared compiler.
func canonicalWitnessScript(script []byte, policy M) bool {
	_, compiled, code := CompilePolicy(policy)
	return code == "" && bytes.Equal(compiled, script)
}

func matchWitnessScript(script []byte, stack []any, sequence int64) bool {
	if len(script) == 0 {
		return false
	}
	branch := script[0] == 0x63
	raw := script
	if branch {
		raw = raw[1:]
	}
	a, rest, ok := readClause(raw)
	if !ok {
		return false
	}
	if !branch && len(rest) == 0 {
		if a.verify {
			return false
		}
		if !a.multi {
			pub, _ := lBytes(a.policy)
			return lPubkey(pub) && matchWitnessStack(stack, a)
		}
		p := lMap(a.policy)
		p["kind"] = "multisig"
		return canonicalWitnessScript(script, p) && matchWitnessStack(stack, a)
	}
	if branch {
		if a.verify || len(rest) < 2 || rest[0] != 0x67 {
			return false
		}
		rest = rest[1:]
		if rest[0] == 0x63 {
			return matchGuardianScript(script, rest[1:], a, stack, sequence)
		}
	} else if !a.verify {
		return false
	}
	b, rest, ok := readClause(rest)
	if !ok || b.verify {
		return false
	}
	keys := M{"a": a.policy, "b": b.policy}
	template := "both_of_2"
	if branch {
		if !bytes.Equal(rest, []byte{0x68}) {
			return false
		}
		template = "either_of_2"
		if !a.multi && !b.multi {
			template = "single_use_1_of_2"
			keys = M{"issuer": a.policy, "grantee": b.policy}
		} else if a.multi && a.signatures == 2 && len(lList(lMap(a.policy)["pks"])) == 2 {
			ab := lList(lMap(a.policy)["pks"])
			template = "arbiter_or_both"
			keys = M{"a": ab[0], "b": ab[1], "arbiter": b.policy}
		}
	} else if len(rest) != 0 {
		return false
	}
	if !canonicalWitnessScript(script, M{"kind": "branch", "template": template, "keys": keys}) {
		return false
	}
	if !branch {
		return matchWitnessStack(stack, a, b)
	}
	stack, selected, ok := popSelector(stack)
	if !ok {
		return false
	}
	if selected {
		return matchWitnessStack(stack, a)
	}
	return matchWitnessStack(stack, b)
}
