package seallink

import (
	"strings"
	"testing"
)

type handoffWitness struct {
	*CASWitness
	advances int
}

func (w *handoffWitness) Advance(from JournalCoordinate, commitment string) string {
	w.advances++
	if w.advances == 2 {
		w.Fence()
	}
	return w.CASWitness.Advance(from, commitment)
}

// Check the journal and outside witness across an ownership change while
// flushing previously authenticated writes. Print the visible prefix so the
// batch-atomicity question in REPORT.md can be reproduced independently.
func TestAuthenticatedOverlayWitnessHandoff(t *testing.T) {
	j, scope, root := journalTestNew(t)
	base := j.Coordinate()
	w := &handoffWitness{CASWitness: &CASWitness{head: base}}
	j.witness = w
	stage, code := j.commandPreview(scope)
	if code != "" {
		t.Fatal(code)
	}
	for _, label := range []string{"11", "22"} {
		sub := M{"subject_kind": "grant", "subject_id": strings.Repeat(label, 32)}
		code := stage.RecordClosure(scope, M{"cause": "GRANT_CLOSED", "subject": sub, "observed_at": 100, "observed_height": 10}, root)
		if code != "" {
			t.Fatal(code)
		}
	}
	if j.Coordinate() != base || w.Read() != base {
		t.Fatal("staged writes escaped before authentication")
	}
	retry, code := j.commitSessionPreview(base, stage, admitted(), root)
	local, external := j.Coordinate(), w.Read()
	t.Logf("result=%s local_pos=%d witness_pos=%d durable_closures=%d", code, local.Pos, external.Pos, len(j.closures))
	if retry || code != "JOURNAL_FENCED" || local.Pos != external.Pos || local.Commitment != external.Commitment || int64(len(j.closures)) != local.Pos-base.Pos || local.Pos >= base.Pos+2 {
		t.Fatal("journal or witness advanced past a failed CAS")
	}
}
