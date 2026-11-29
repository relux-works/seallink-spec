// Package merkle implements the SealLink v1.0 hash-tree and commitment
// primitives:
//
//   - salted sparse masked Merkle sets (SPEC-03 §3.1, seallink-set-head/1,
//     depths 16/16/20/34, PRF slotting, positional masks M(level, prefix));
//   - the SPEC-02 §5.3 sorted/odd-promotion batch Merkle tree (MerkleProof)
//     and the 0x14 log batch_root / log entry digests (SPEC-05 §6);
//   - the RFC 9162 checkpoints tree over checkpoint leaves C_i (SPEC-05 §6);
//   - the canonical Fixed-Depth-256 SMT denials tree (SPEC-05 §6 item 3);
//   - Linux fs-verity SHA-256 file digests and artifact target ids
//     (SPEC-05 §7, PROFILE-artifact-v1, registry/artifact-schemes.json);
//   - 0x14 log ids (SPEC-05 §6 item 1);
//   - FencedJournal hash-chain commitments (SPEC-06 §6 item 1);
//   - salted clause commitments (SPEC-01 §5).
//
// JSON values follow the module-wide representation: object=map[string]any,
// array=[]any, string, bool, integer=json.Number.
package merkle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strconv"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
)

// Reserved internal domain tags (registry/object-types.json
// reserved_internal_domains).
const (
	TagMerkleLeaf = "seallink-merkle-leaf/1"
	TagMerkleNode = "seallink-merkle-node/1"
	TagSetSlot    = "seallink-set-slot/1"
	TagSetMask    = "seallink-set-mask/1"
	TagArtifactID = "seallink-artifact-id/1"
	TagLogID      = "seallink-log-id/1"
	TagLogEntry   = "seallink-log-entry/1"
	TagBatchEmpty = "seallink-batch-empty/1"
	TagCkptLeaf   = "seallink-log-ckpt-leaf/1"
	TagCkptNode   = "seallink-log-ckpt-node/1"
	TagCkptEmpty  = "seallink-log-ckpt-empty/1"
	TagSmtEmpty   = "seallink-smt-empty/1"
	TagSmtLeaf    = "seallink-smt-leaf/1"
	TagSmtNode    = "seallink-smt-node/1"
	TagJournal    = "seallink-journal/1"
	TagClause     = "seallink-clause/1"
)

// Sentinel errors. Callers map them onto refusal codes appropriate to the
// verification context (e.g. AUTH_KEY_UNPINNED, CHAIN_FRAME_INVALID,
// TICKET_PROOF_INVALID).
var (
	// ErrMalformed reports a structurally invalid input (bad hex, bad length,
	// missing member, wrong type).
	ErrMalformed = errors.New("merkle: malformed input")
	// ErrStepCount reports a set-entry proof whose step count differs from D.
	ErrStepCount = errors.New("merkle: wrong proof step count")
	// ErrRootMismatch reports a recomputed root that differs from the claimed root.
	ErrRootMismatch = errors.New("merkle: root mismatch")
	// ErrLeafMismatch reports a leaf digest that differs from the disclosed entry.
	ErrLeafMismatch = errors.New("merkle: leaf digest mismatch")
	// ErrNonCanonical reports a non-canonical proof encoding (e.g. an SMT
	// sibling equal to the empty default for its height).
	ErrNonCanonical = errors.New("merkle: non-canonical proof")
	// ErrHeadMismatch reports a set head that does not match its expected kind,
	// owner, network, manifest pin, or proof root.
	ErrHeadMismatch = errors.New("merkle: set head mismatch")
)

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// ---- small encoding helpers -------------------------------------------------

func uint64BE(v uint64) []byte {
	return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32),
		byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func uint64LE(v uint64) []byte {
	return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24),
		byte(v >> 32), byte(v >> 40), byte(v >> 48), byte(v >> 56)}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	return x == 0
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DecodeHex32 strictly decodes a Hex64 string (^[0-9a-f]{64}$) into 32 bytes.
func DecodeHex32(s string) ([]byte, error) {
	if len(s) != 64 || !isLowerHex(s) {
		return nil, malformed("not Hex64: %q", s)
	}
	b, _ := hex.DecodeString(s)
	return b, nil
}

func hex32Field(m map[string]any, key string) ([]byte, error) {
	v, ok := m[key]
	if !ok {
		return nil, malformed("missing %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return nil, malformed("%q is not a string", key)
	}
	b, err := DecodeHex32(s)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", key, err)
	}
	return b, nil
}

func stringField(m map[string]any, key string) (string, error) {
	v, ok := m[key]
	if !ok {
		return "", malformed("missing %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", malformed("%q is not a string", key)
	}
	return s, nil
}

// asUint64 accepts json.Number (canonical decimal) or native Go integers.
func asUint64(v any) (uint64, error) {
	switch t := v.(type) {
	case json.Number:
		s := string(t)
		if s == "" || (len(s) > 1 && s[0] == '0') {
			return 0, malformed("non-canonical integer %q", s)
		}
		u, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, malformed("bad integer %q", s)
		}
		return u, nil
	case int:
		if t < 0 {
			return 0, malformed("negative integer")
		}
		return uint64(t), nil
	case int64:
		if t < 0 {
			return 0, malformed("negative integer")
		}
		return uint64(t), nil
	case uint32:
		return uint64(t), nil
	case uint64:
		return t, nil
	default:
		return 0, malformed("not an integer: %T", v)
	}
}

func popcount(b []byte) int {
	n := 0
	for _, x := range b {
		n += bits.OnesCount8(x)
	}
	return n
}

// ---- generic tagged-JCS helper ---------------------------------------------

// TaggedJCS returns H_tag(tag, canonical_JCS(v)).
func TaggedJCS(tag string, v any) ([]byte, error) {
	b, err := jcs.Canonical(v)
	if err != nil {
		return nil, err
	}
	return hashes.Tagged(tag, b), nil
}

// ContentAddrUnsigned returns content_addr of an unsigned pinned object
// (SPEC-01 §3 SL-WIRE-011: SHA256 over the JCS bytes of the full document).
func ContentAddrUnsigned(doc map[string]any) ([]byte, error) {
	b, err := jcs.Canonical(doc)
	if err != nil {
		return nil, err
	}
	return hashes.SHA256(b), nil
}
