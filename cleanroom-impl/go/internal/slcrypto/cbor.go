package slcrypto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Bounded RFC 8949 well-formedness checker for WebAuthn authenticator
// extension outputs (SPEC-01 §4.1 webauthn-fido2 rule 2, ED flag):
// authenticator_data[37:] MUST be "exactly one well-formed, bounded-depth
// CBOR map consuming all remaining bytes with zero trailing bytes".
//
// This checks *well-formedness* in the precise RFC 8949 sense (§1.2 / §3,
// Appendix C), not validity or deterministic encoding. Decisions (see
// SPEC-GAPS-notes.md G-CBOR):
//   - The top-level item MUST be major type 5 (map), definite or indefinite
//     length, and MUST consume every remaining byte.
//   - Nesting depth bound cborMaxDepth = 16: the top-level map is depth 1;
//     every nested array, map, or tag increments the depth.
//   - Reserved additional-information values 28..30 are not well-formed.
//   - Indefinite length (ai = 31) is well-formed for major types 2, 3 (chunks
//     MUST be definite-length strings of the same major type), 4 and 5
//     (terminated by a 0xFF break; an indefinite map MUST contain an even
//     number of items). ai = 31 for major types 0, 1, 6 is not well-formed;
//     a 0xFF break outside an indefinite-length item is not well-formed.
//   - Two-byte simple values (0xF8 xx) with xx < 32 are not well-formed
//     (RFC 8949 §3.3).
//   - NOT rejected, because they are well-formed per RFC 8949 (only invalid or
//     non-deterministic): duplicate map keys, non-preferred ("overlong")
//     integer/length encodings, invalid UTF-8 inside text strings, unknown or
//     semantically invalid tags, float NaN/Infinity, empty map 0xA0.
//
// Every declared length/count is checked against the remaining input before
// it is used, so there is no allocation and work is linear in the input.

const cborMaxDepth = 16

// CheckCBORMapWellFormed reports (as a non-nil error) whether b is NOT
// exactly one well-formed CBOR map of nesting depth <= 16 with no trailing
// bytes.
func CheckCBORMapWellFormed(b []byte) error {
	if len(b) == 0 {
		return errors.New("cbor: empty extension data")
	}
	if b[0]>>5 != 5 {
		return fmt.Errorf("cbor: top-level item is major type %d, not a map", b[0]>>5)
	}
	c := &cborChecker{b: b}
	if err := c.item(1); err != nil {
		return err
	}
	if c.pos != len(c.b) {
		return fmt.Errorf("cbor: %d trailing byte(s) after the map", len(c.b)-c.pos)
	}
	return nil
}

type cborChecker struct {
	b   []byte
	pos int
}

var errCBORTruncated = errors.New("cbor: truncated item")

func (c *cborChecker) remaining() uint64 { return uint64(len(c.b) - c.pos) }

// head reads an initial byte plus its argument. For ai == 31 it returns
// indefinite = true and val = 0.
func (c *cborChecker) head() (major byte, ai byte, val uint64, indefinite bool, err error) {
	if c.pos >= len(c.b) {
		return 0, 0, 0, false, errCBORTruncated
	}
	ib := c.b[c.pos]
	c.pos++
	major, ai = ib>>5, ib&0x1f
	switch {
	case ai < 24:
		return major, ai, uint64(ai), false, nil
	case ai <= 27:
		n := 1 << (ai - 24) // 1, 2, 4, 8 bytes
		if c.remaining() < uint64(n) {
			return 0, 0, 0, false, errCBORTruncated
		}
		arg := c.b[c.pos : c.pos+n]
		c.pos += n
		switch n {
		case 1:
			val = uint64(arg[0])
		case 2:
			val = uint64(binary.BigEndian.Uint16(arg))
		case 4:
			val = uint64(binary.BigEndian.Uint32(arg))
		default:
			val = binary.BigEndian.Uint64(arg)
		}
		return major, ai, val, false, nil
	case ai <= 30:
		return 0, 0, 0, false, fmt.Errorf("cbor: reserved additional information %d", ai)
	default:
		return major, ai, 0, true, nil
	}
}

func (c *cborChecker) item(depth int) error {
	start := c.pos
	major, ai, val, indef, err := c.head()
	if err != nil {
		return err
	}
	switch major {
	case 0, 1: // unsigned / negative integer
		if indef {
			return errors.New("cbor: indefinite length on integer")
		}
		return nil

	case 2, 3: // byte / text string
		if !indef {
			if val > c.remaining() {
				return errCBORTruncated
			}
			c.pos += int(val)
			return nil
		}
		for {
			if c.pos >= len(c.b) {
				return errCBORTruncated
			}
			if c.b[c.pos] == 0xff {
				c.pos++
				return nil
			}
			cm, _, cl, cindef, err := c.head()
			if err != nil {
				return err
			}
			if cm != major || cindef {
				return errors.New("cbor: indefinite-length string chunk of wrong type or indefinite")
			}
			if cl > c.remaining() {
				return errCBORTruncated
			}
			c.pos += int(cl)
		}

	case 4, 5: // array / map
		if depth > cborMaxDepth {
			return fmt.Errorf("cbor: nesting depth exceeds %d", cborMaxDepth)
		}
		perEntry := uint64(1)
		if major == 5 {
			perEntry = 2
		}
		if !indef {
			// Every item needs at least one byte: reject impossible counts
			// up front (also prevents overflow of val*perEntry below).
			if val > c.remaining() || val*perEntry > c.remaining() {
				return errCBORTruncated
			}
			for i := uint64(0); i < val*perEntry; i++ {
				if err := c.item(depth + 1); err != nil {
					return err
				}
			}
			return nil
		}
		for n := uint64(0); ; n++ {
			if c.pos >= len(c.b) {
				return errCBORTruncated
			}
			if c.b[c.pos] == 0xff {
				if major == 5 && n%2 != 0 {
					return errors.New("cbor: indefinite map ends after a key without a value")
				}
				c.pos++
				return nil
			}
			if err := c.item(depth + 1); err != nil {
				return err
			}
		}

	case 6: // tag: exactly one enclosed item
		if indef {
			return errors.New("cbor: indefinite length on tag")
		}
		if depth > cborMaxDepth {
			return fmt.Errorf("cbor: nesting depth exceeds %d", cborMaxDepth)
		}
		return c.item(depth + 1)

	default: // 7: simple values and floats
		if indef {
			return fmt.Errorf("cbor: unexpected break (0xff) at offset %d", start)
		}
		if ai == 24 && val < 32 {
			return errors.New("cbor: two-byte simple value < 32 is not well-formed")
		}
		return nil
	}
}
