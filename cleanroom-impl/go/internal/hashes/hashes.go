// Package hashes implements the SealLink hash primitives (SPEC-01 §3, SL-WIRE-011).
package hashes

import (
	"crypto/sha256"
	"encoding/hex"
)

// SHA256 returns SHA-256(b).
func SHA256(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// DSHA256 returns SHA256(SHA256(b)) (Bitcoin double hash).
func DSHA256(b []byte) []byte { return SHA256(SHA256(b)) }

// Tagged is the BIP-340 tagged hash H_tag(tag, msg) = SHA256(SHA256(tag)||SHA256(tag)||msg).
func Tagged(tag string, parts ...[]byte) []byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// Hex is a convenience lowercase hex encoder.
func Hex(b []byte) string { return hex.EncodeToString(b) }

// MustHex decodes hex or panics (test helper).
func MustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Uint32BE encodes v big-endian.
func Uint32BE(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
