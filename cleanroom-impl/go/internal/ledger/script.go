package ledger

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // HASH160 is consensus-mandated
)

// Script opcodes (SPEC-02 §3.4).
const (
	OP_0                   = 0x00
	OP_PUSHDATA1           = 0x4c
	OP_PUSHDATA2           = 0x4d
	OP_PUSHDATA4           = 0x4e
	OP_1NEGATE             = 0x4f
	OP_1                   = 0x51
	OP_2                   = 0x52
	OP_3                   = 0x53
	OP_16                  = 0x60
	OP_IF                  = 0x63
	OP_ELSE                = 0x67
	OP_ENDIF               = 0x68
	OP_RETURN              = 0x6a
	OP_2DROP               = 0x6d
	OP_DROP                = 0x75
	OP_DUP                 = 0x76
	OP_EQUALVERIFY         = 0x88
	OP_HASH160             = 0xa9
	OP_CHECKSIG            = 0xac
	OP_CHECKSIGVERIFY      = 0xad
	OP_CHECKMULTISIG       = 0xae
	OP_CHECKMULTISIGVERIFY = 0xaf
	OP_CHECKSEQUENCEVERIFY = 0xb2

	OP_NAME_NEW         = 0x51
	OP_NAME_FIRSTUPDATE = 0x52
	OP_NAME_UPDATE      = 0x53

	// MaxScriptElementSize is the Bitcoin/Namecoin data-push ceiling.
	MaxScriptElementSize = 520
)

// P2AScriptPubKey is the BIP-433 Pay-to-Anchor output script (SPEC-02 §6.3).
var P2AScriptPubKey = []byte{0x51, 0x02, 0x4e, 0x73}

// P2ADustFloor is the nc28.0 P2A dust floor in base units (SL-LDGR-013).
const P2ADustFloor = 240

// TRUCVersion is the BIP-431 transaction version required for tx_revoke.
const TRUCVersion = 3

// NamecoinTxVersion is the nVersion of OP_NAME_* transactions.
const NamecoinTxVersion = 0x7100

// Hash160 returns RIPEMD160(SHA256(b)).
func Hash160(b []byte) []byte {
	s := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(s[:])
	return r.Sum(nil)
}

// PushData returns the minimal canonical data push for b as used by
// SealLink-compiled scripts and nc28.0 name prefixes: empty -> OP_0, 1..75
// bytes -> direct length prefix (including 1-byte values, never OP_1..OP_16),
// 76..255 -> OP_PUSHDATA1, 256..520 -> OP_PUSHDATA2.
func PushData(b []byte) []byte {
	n := len(b)
	switch {
	case n == 0:
		return []byte{OP_0}
	case n <= 75:
		return append([]byte{byte(n)}, b...)
	case n <= 255:
		return append([]byte{OP_PUSHDATA1, byte(n)}, b...)
	default:
		out := []byte{OP_PUSHDATA2, byte(n), byte(n >> 8)}
		return append(out, b...)
	}
}

// ScriptNum returns the minimal Bitcoin Script CScriptNum push for n:
// 0 -> OP_0, -1 -> OP_1NEGATE, 1..16 -> OP_1..OP_16 (0x51..0x60), otherwise
// a direct push of the minimal little-endian sign-magnitude encoding.
func ScriptNum(n int64) []byte {
	switch {
	case n == 0:
		return []byte{OP_0}
	case n == -1:
		return []byte{OP_1NEGATE}
	case n >= 1 && n <= 16:
		return []byte{byte(OP_1 - 1 + n)}
	}
	return PushData(scriptNumBytes(n))
}

// scriptNumBytes is CScriptNum::serialize.
func scriptNumBytes(n int64) []byte {
	if n == 0 {
		return nil
	}
	neg := n < 0
	var abs uint64
	if neg {
		abs = uint64(-n)
	} else {
		abs = uint64(n)
	}
	var out []byte
	for abs > 0 {
		out = append(out, byte(abs&0xff))
		abs >>= 8
	}
	if out[len(out)-1]&0x80 != 0 {
		if neg {
			out = append(out, 0x80)
		} else {
			out = append(out, 0x00)
		}
	} else if neg {
		out[len(out)-1] |= 0x80
	}
	return out
}

// P2WPKH returns OP_0 PUSH20 <h20>.
func P2WPKH(h20 []byte) []byte { return append([]byte{0x00, 0x14}, h20...) }

// P2WSH returns OP_0 PUSH32 SHA256(witnessScript).
func P2WSH(witnessScript []byte) []byte {
	h := sha256.Sum256(witnessScript)
	return append([]byte{0x00, 0x20}, h[:]...)
}

// P2WPKHScriptCode returns the BIP-143 scriptCode body for a P2WPKH program
// (OP_DUP OP_HASH160 <h20> OP_EQUALVERIFY OP_CHECKSIG), without the
// CompactSize length prefix.
func P2WPKHScriptCode(h20 []byte) []byte {
	out := []byte{OP_DUP, OP_HASH160, 0x14}
	out = append(out, h20...)
	return append(out, OP_EQUALVERIFY, OP_CHECKSIG)
}

// IsP2WPKH reports spk == 00 14 <20B>.
func IsP2WPKH(spk []byte) bool { return len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14 }

// IsP2WSH reports spk == 00 20 <32B>.
func IsP2WSH(spk []byte) bool { return len(spk) == 34 && spk[0] == 0x00 && spk[1] == 0x20 }

// IsP2A reports spk == 51 02 4e 73.
func IsP2A(spk []byte) bool {
	return len(spk) == 4 && spk[0] == 0x51 && spk[1] == 0x02 && spk[2] == 0x4e && spk[3] == 0x73
}

// IsStandardWitnessProgram implements the SPEC-02 §3.2 witness-program
// exclusion: len == 2 + spk[1] with spk[0] == 0x00 or 0x51 <= spk[0] <= 0x60,
// and 2 <= spk[1] <= 40 (BIP-141 / BIP-341 / P2A).
func IsStandardWitnessProgram(spk []byte) bool {
	if len(spk) < 4 || len(spk) > 42 {
		return false
	}
	v := spk[0]
	if v != 0x00 && (v < OP_1 || v > OP_16) {
		return false
	}
	n := int(spk[1])
	return n >= 2 && n <= 40 && len(spk) == 2+n
}

// errPush is an internal push-decoding failure.
var errPush = errors.New("malformed push")

// readPush decodes one data push at script[pc:] (OP_0, direct 0x01..0x4b,
// OP_PUSHDATA1/2/4). It returns the data, the opcode byte, the next pc and
// whether the encoding is minimal under the nc28.0 name-prefix rule (empty
// -> OP_0, 1..75 -> direct, 76..255 -> PUSHDATA1, 256..520 -> PUSHDATA2).
// Non-push opcodes (including OP_1NEGATE and OP_1..OP_16) return errPush.
func readPush(script []byte, pc int) (data []byte, op byte, next int, minimal bool, err error) {
	if pc >= len(script) {
		return nil, 0, pc, false, errPush
	}
	op = script[pc]
	pc++
	var n int
	switch {
	case op == OP_0:
		return []byte{}, op, pc, true, nil
	case op >= 0x01 && op <= 0x4b:
		n = int(op)
	case op == OP_PUSHDATA1:
		if pc+1 > len(script) {
			return nil, op, pc, false, errPush
		}
		n = int(script[pc])
		pc++
	case op == OP_PUSHDATA2:
		if pc+2 > len(script) {
			return nil, op, pc, false, errPush
		}
		n = int(binary.LittleEndian.Uint16(script[pc:]))
		pc += 2
	case op == OP_PUSHDATA4:
		if pc+4 > len(script) {
			return nil, op, pc, false, errPush
		}
		n64 := uint64(binary.LittleEndian.Uint32(script[pc:]))
		if n64 > uint64(len(script)) {
			return nil, op, pc, false, errPush
		}
		n = int(n64)
		pc += 4
	default:
		return nil, op, pc - 1, false, errPush
	}
	if pc+n > len(script) {
		return nil, op, pc, false, errPush
	}
	data = script[pc : pc+n]
	switch {
	case n == 0:
		minimal = false // empty must be OP_0
	case n <= 75:
		minimal = op == byte(n)
	case n <= 255:
		minimal = op == OP_PUSHDATA1
	case n <= MaxScriptElementSize:
		minimal = op == OP_PUSHDATA2
	default:
		minimal = false
	}
	return data, op, pc + n, minimal, nil
}
