package algebra

import "testing"

// Near 2^64, a one-unit widening must remain distinguishable from a valid singleton child.
func TestExactUpperInterval(t *testing.T) {
	parent := obj{"range": []any{"18446744073709551614", "18446744073709551614"}}
	narrow := obj{"range": []any{"18446744073709551614", "18446744073709551614"}}
	wide := obj{"range": []any{"18446744073709551614", "18446744073709551615"}}
	if !Narrows(parent, narrow) || Narrows(parent, wide) || !Match(parent, "18446744073709551614") || Match(parent, "18446744073709551615") {
		t.Fatal("upper boundary rounding or incorrect containment")
	}
}
