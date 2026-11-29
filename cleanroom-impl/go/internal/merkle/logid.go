package merkle

import (
	"encoding/json"
	"strconv"
)

// Outpoint is common.schema.json#/$defs/Outpoint ({txid: Hex64, vout}).
type Outpoint struct {
	Txid string
	Vout uint32
}

func (o Outpoint) json() map[string]any {
	return map[string]any{"txid": o.Txid, "vout": json.Number(strconv.FormatUint(uint64(o.Vout), 10))}
}

// ParseOutpoint decodes {txid, vout} (closed member set).
func ParseOutpoint(m map[string]any) (Outpoint, error) {
	if len(m) != 2 {
		return Outpoint{}, malformed("outpoint must be exactly {txid, vout}")
	}
	txid, err := stringField(m, "txid")
	if err != nil {
		return Outpoint{}, err
	}
	if _, err := DecodeHex32(txid); err != nil {
		return Outpoint{}, err
	}
	vv, ok := m["vout"]
	if !ok {
		return Outpoint{}, malformed("missing vout")
	}
	v, err := asUint64(vv)
	if err != nil {
		return Outpoint{}, err
	}
	if v > 0xffffffff {
		return Outpoint{}, malformed("vout out of range")
	}
	return Outpoint{Txid: txid, Vout: uint32(v)}, nil
}

// LogIDInput carries the log_id preimage members (SPEC-05 §6 item 1).
// PredecessorLogID and PredecessorTerminalDenialsRoot (Hex64) are included
// together strictly iff the log hands over from a predecessor.
type LogIDInput struct {
	Genesis                        string // Hex64 genesis block hash
	GenesisSealOutpoint            Outpoint
	IssuerName                     string
	IssuerRegistration             Outpoint
	Network                        string
	Role                           string // "notary" | "release" | "cred"
	PredecessorLogID               string
	PredecessorTerminalDenialsRoot string
}

// LogIDPreimage returns the JCS preimage object of log_id.
func (in LogIDInput) LogIDPreimage() (map[string]any, error) {
	if _, err := DecodeHex32(in.Genesis); err != nil {
		return nil, err
	}
	for _, o := range []Outpoint{in.GenesisSealOutpoint, in.IssuerRegistration} {
		if _, err := DecodeHex32(o.Txid); err != nil {
			return nil, err
		}
	}
	switch in.Role {
	case "notary", "release", "cred":
	default:
		return nil, malformed("log role %q not in {notary, release, cred}", in.Role)
	}
	if in.IssuerName == "" || in.Network == "" {
		return nil, malformed("issuer_name and network are required")
	}
	m := map[string]any{
		"genesis":               in.Genesis,
		"genesis_seal_outpoint": in.GenesisSealOutpoint.json(),
		"issuer_name":           in.IssuerName,
		"issuer_registration":   in.IssuerRegistration.json(),
		"network":               in.Network,
		"role":                  in.Role,
	}
	hasPred, hasRoot := in.PredecessorLogID != "", in.PredecessorTerminalDenialsRoot != ""
	if hasPred != hasRoot {
		return nil, malformed("predecessor_log_id and predecessor_terminal_denials_root must be present together")
	}
	if hasPred {
		if _, err := DecodeHex32(in.PredecessorLogID); err != nil {
			return nil, err
		}
		if _, err := DecodeHex32(in.PredecessorTerminalDenialsRoot); err != nil {
			return nil, err
		}
		m["predecessor_log_id"] = in.PredecessorLogID
		m["predecessor_terminal_denials_root"] = in.PredecessorTerminalDenialsRoot
	}
	return m, nil
}

// ComputeLogID returns
//
//	log_id = H_tag("seallink-log-id/1", JCS({genesis, genesis_seal_outpoint, issuer_name,
//	         issuer_registration, network, role [, predecessor_log_id, predecessor_terminal_denials_root]}))
func ComputeLogID(in LogIDInput) ([]byte, error) {
	m, err := in.LogIDPreimage()
	if err != nil {
		return nil, err
	}
	return TaggedJCS(TagLogID, m)
}
