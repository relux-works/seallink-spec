package journal

import (
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
)

func Run(root, name string, i, cfg map[string]any) protocol.Observation {
	var j *Journal
	var e error
	before := M{}
	extra := M{}
	switch name {
	case "continuity", "record_closure", "replay_restart":
		st := m(i["journal"])
		before = st
		j, e = Open(root, st, cfg)
		if e == nil {
			before = j.Snapshot()
			switch name {
			case "record_closure":
				body := M{}
				for _, k := range []string{"cause", "subject", "observed_at", "observed_height", "spend_txid"} {
					if v, ok := i[k]; ok {
						body[k] = v
					}
				}
				e = j.RecordClosure(body)
			case "replay_restart":
				var fresh *Journal
				fresh, e = j.Restart()
				if e == nil {
					if !EquivalentState(j.Snapshot(), fresh.Snapshot()) {
						return protocol.Missing("derived indexes changed after replay")
					}
					j = fresh
					extra["replay_restart_check"] = true
				}
			}
		}
	case "replay_journal_tamper":
		j, e = Replay(root, i, cfg)
		if e == nil {
			before = j.Snapshot()
		}
	case "journal_entry_wire":
		j, e = Open(root, M{"journal_id": i["journal_id"]}, cfg)
		if e == nil {
			before = j.Snapshot()
			e = j.Append(s(i["kind"]), m(i["body"]))
			if e == nil {
				st := j.Snapshot()
				es := a(st["entries"])
				b, err := wire.Canonical(es[len(es)-1])
				if err != nil {
					return protocol.Missing(err.Error())
				}
				extra["gt_16384"] = len(b) > 16384
				extra["exact_bytes"] = len(b)
			}
		}
	case "journal_cas_fence":
		j, e = Open(root, M{"journal_id": i["journal_id"]}, cfg)
		if e == nil {
			before = j.Snapshot()
			b := j.Replica()
			b.Fence()
			e = j.Append("recovery", M{"fenced_at": number(100), "prev_write_token": number(1), "new_write_token": number(2)})
		}
	default:
		return protocol.Missing("unsupported journal runner: " + name)
	}
	o := protocol.Admit()
	if e != nil {
		o = protocol.Refuse(e.Error())
	}
	after := before
	if j != nil {
		after = j.Snapshot()
	}
	entries := int(n(after["pos"])) - int(n(before["pos"]))
	closures := len(m(after["closures"])) - len(m(before["closures"]))
	o.Effects = M{"journal": after, "entries_delta": entries, "closures_delta": closures, "journal_writes": entries, "zero_writes": entries == 0, "zero_closures": closures == 0, "head_commitment": after["commitment"], "total_entries": len(a(after["entries"]))}
	for k, v := range extra {
		o.Effects[k] = v
	}
	return o
}
