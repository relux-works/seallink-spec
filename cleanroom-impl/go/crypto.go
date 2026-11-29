package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
)

// Public verification only. Scalar arithmetic here never handles signing secrets.
var (
	cryptoK1P = cryptoBigHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	cryptoK1N = cryptoBigHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	cryptoK1G = cryptoPoint{
		cryptoBigHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
		cryptoBigHex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
	}
	cryptoEdP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	cryptoEdD = new(big.Int).Mod(new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), cryptoEdP)), cryptoEdP)
	cryptoEdL = cryptoBigHex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
)

type cryptoPoint struct{ x, y *big.Int }

func cryptoBigHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid curve parameter")
	}
	return n
}

func cryptoHex(s string) []byte {
	if s != strings.ToLower(s) {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func cryptoLittle(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(r)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

func cryptoK1Lift(xBytes []byte, parity uint) (cryptoPoint, bool) {
	if len(xBytes) != 32 {
		return cryptoPoint{}, false
	}
	x := new(big.Int).SetBytes(xBytes)
	if x.Cmp(cryptoK1P) >= 0 {
		return cryptoPoint{}, false
	}
	y2 := new(big.Int).Exp(x, big.NewInt(3), cryptoK1P)
	y2.Add(y2, big.NewInt(7)).Mod(y2, cryptoK1P)
	y := new(big.Int).ModSqrt(y2, cryptoK1P)
	if y == nil {
		return cryptoPoint{}, false
	}
	if y.Bit(0) != parity {
		y.Sub(cryptoK1P, y)
	}
	return cryptoPoint{x, y}, true
}

func cryptoK1Add(a, b cryptoPoint) cryptoPoint {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	var num, den big.Int
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return cryptoPoint{}
		}
		num.Mul(a.x, a.x).Mul(&num, big.NewInt(3))
		den.Lsh(a.y, 1)
	} else {
		num.Sub(b.y, a.y)
		den.Sub(b.x, a.x)
	}
	den.ModInverse(&den, cryptoK1P)
	slope := num.Mul(&num, &den)
	x := new(big.Int).Mul(slope, slope)
	x.Sub(x, a.x).Sub(x, b.x).Mod(x, cryptoK1P)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, slope).Sub(y, a.y).Mod(y, cryptoK1P)
	return cryptoPoint{x, y}
}

func cryptoK1Mul(p cryptoPoint, k *big.Int) cryptoPoint {
	var q cryptoPoint
	for i := k.BitLen() - 1; i >= 0; i-- {
		q = cryptoK1Add(q, q)
		if k.Bit(i) == 1 {
			q = cryptoK1Add(q, p)
		}
	}
	return q
}

func cryptoBIP340(pk, msg, sig []byte) bool {
	if len(sig) != 64 || len(msg) != 32 {
		return false
	}
	point, ok := cryptoK1Lift(pk, 0)
	if !ok {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Cmp(cryptoK1P) >= 0 || s.Cmp(cryptoK1N) >= 0 {
		return false
	}
	tag := sha256.Sum256([]byte("BIP0340/challenge"))
	h := sha256.New()
	for _, part := range [][]byte{tag[:], tag[:], sig[:32], pk, msg} {
		h.Write(part)
	}
	e := new(big.Int).SetBytes(h.Sum(nil))
	e.Neg(e).Mod(e, cryptoK1N)
	R := cryptoK1Add(cryptoK1Mul(cryptoK1G, s), cryptoK1Mul(point, e))
	return R.x != nil && R.y.Bit(0) == 0 && R.x.Cmp(r) == 0
}

func cryptoP256(pk, msg, sig []byte) bool {
	if len(sig) != 64 || len(msg) != 32 {
		return false
	}
	curve := elliptic.P256()
	x, y := elliptic.UnmarshalCompressed(curve, pk)
	if x == nil {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(curve.Params().N), 1)) > 0 {
		return false
	}
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, msg, r, s)
}

// Decode the canonical encoding and reject precisely the 8-torsion subgroup.
// Checking [8]P != identity leaves mixed-order points for the strict signature equation.
func cryptoEdPointValid(raw []byte) bool {
	if len(raw) != 32 {
		return false
	}
	yBytes := bytes.Clone(raw)
	sign := yBytes[31] >> 7
	yBytes[31] &= 127
	y := cryptoLittle(yBytes)
	if y.Cmp(cryptoEdP) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	den := new(big.Int).Mul(cryptoEdD, y2)
	den.Add(den, big.NewInt(1))
	if den.ModInverse(den, cryptoEdP) == nil {
		return false
	}
	x2 := new(big.Int).Sub(y2, big.NewInt(1))
	x2.Mul(x2, den).Mod(x2, cryptoEdP)
	x := new(big.Int).ModSqrt(x2, cryptoEdP)
	if x == nil || (x.Sign() == 0 && sign != 0) {
		return false
	}
	// Edwards doubling in projective coordinates (a = -1).
	z := big.NewInt(1)
	for i := 0; i < 3; i++ {
		a := new(big.Int).Mul(x, x)
		b := new(big.Int).Mul(y, y)
		c := new(big.Int).Mul(z, z)
		c.Lsh(c, 1)
		d := new(big.Int).Neg(a)
		e := new(big.Int).Mul(x, y)
		e.Lsh(e, 1)
		g := new(big.Int).Add(d, b)
		f := new(big.Int).Sub(g, c)
		h := new(big.Int).Sub(d, b)
		x.Mul(e, f).Mod(x, cryptoEdP)
		y.Mul(g, h).Mod(y, cryptoEdP)
		z.Mul(f, g).Mod(z, cryptoEdP)
	}
	return x.Sign() != 0 || y.Cmp(z) != 0
}

func cryptoStrictEd(pk, msg, sig []byte) bool {
	if len(sig) != 64 || !cryptoEdPointValid(pk) || !cryptoEdPointValid(sig[:32]) ||
		cryptoLittle(sig[32:]).Cmp(cryptoEdL) >= 0 {
		return false
	}
	// PureEdDSA; the Go verifier compares the encoded [S]B - [k]A to R.
	return ed25519.Verify(ed25519.PublicKey(pk), msg, sig)
}

func cryptoSSHPreimage(digest []byte) []byte {
	h := sha512.Sum512(digest)
	frame := []byte("SSHSIG")
	for _, field := range [][]byte{[]byte("seallink-v1"), nil, []byte("sha512"), h[:]} {
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(field)))
		frame = append(frame, field...)
	}
	return frame
}

func cryptoKeyValid(alg, key string) bool {
	pk := cryptoHex(key)
	switch alg {
	case "", "bip340":
		_, ok := cryptoK1Lift(pk, 0)
		return ok
	case "secp256k1", "ecdsa-secp256k1-bip66":
		if len(pk) != 33 || (pk[0] != 2 && pk[0] != 3) {
			return false
		}
		_, ok := cryptoK1Lift(pk[1:], uint(pk[0]&1))
		return ok
	case "p256", "fido2-es256":
		x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), pk)
		return x != nil
	case "ed25519", "ssh-ed25519", "fido2-eddsa":
		return cryptoEdPointValid(pk)
	case "sha256-spki", "sha256-fingerprint":
		return len(pk) == 32
	case "x25519":
		if len(pk) != 32 || pk[31]&128 != 0 || cryptoLittle(pk).Cmp(cryptoEdP) >= 0 {
			return false
		}
		// A clamped test scalar produces an all-zero secret exactly for low-order peers.
		curve := ecdh.X25519()
		test, err := curve.NewPrivateKey(make([]byte, 32))
		if err != nil {
			return false
		}
		peer, err := curve.NewPublicKey(pk)
		if err != nil {
			return false
		}
		_, err = test.ECDH(peer)
		return err == nil
	default:
		return false
	}
}

func cryptoString(v any) string { s, _ := v.(string); return s }

func cryptoThreshold(v any) int {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err == nil && i >= 1 && i <= 32 {
			return int(i)
		}
	case int:
		return n
	case int64:
		if n >= 1 && n <= 32 {
			return int(n)
		}
	case float64:
		if n >= 1 && n <= 32 && float64(int(n)) == n {
			return int(n)
		}
	}
	return 0
}

// Validate the signature set supplied in a schema-checked envelope. Binding the policy
// to authoritative state and choosing the correct typed (or guardian) digest belong to the caller.
func cryptoVerifySet(digest []byte, set map[string]any, presence string, origins []string) string {
	policy, _ := set["policy"].(map[string]any)
	alg := cryptoString(policy["alg"])
	if alg == "bip340" {
		return "WIRE_MEMBER"
	}
	if alg == "" {
		alg = "bip340"
	}
	keys, _ := policy["pks"].([]any)
	sigs, _ := set["sigs"].([]any)
	for _, v := range keys {
		if !cryptoKeyValid(alg, cryptoString(v)) {
			return "WIRE_KEY"
		}
	}
	for _, v := range sigs {
		entry, _ := v.(map[string]any)
		if !cryptoKeyValid(alg, cryptoString(entry["pk"])) {
			return "WIRE_KEY"
		}
	}
	m := cryptoThreshold(policy["m"])
	if m < 1 || m > len(keys) || len(keys) > 32 || len(sigs) < m || len(sigs) > len(keys) || len(digest) != 32 {
		return "WIRE_SIGNATURE"
	}
	prev := ""
	members := map[string]bool{}
	for _, v := range keys {
		key := cryptoString(v)
		if key <= prev {
			return "WIRE_SIGNATURE"
		}
		prev = key
		members[key] = true
	}
	prev = ""
	for _, v := range sigs {
		entry, _ := v.(map[string]any)
		key := cryptoString(entry["pk"])
		if key <= prev || !members[key] {
			return "WIRE_SIGNATURE"
		}
		prev = key
		msg := digest
		if strings.HasPrefix(alg, "fido2-") {
			msg = cryptoWebAuthnMessage(digest, entry, cryptoString(policy["rp_id"]), presence, origins)
			if msg == nil {
				return "WIRE_SIGNATURE"
			}
		}
		pk := cryptoHex(key)
		sig := cryptoHex(cryptoString(entry["sig"]))
		var valid bool
		switch alg {
		case "bip340":
			valid = cryptoBIP340(pk, msg, sig)
		case "p256":
			valid = cryptoP256(pk, msg, sig)
		case "fido2-es256":
			h := sha256.Sum256(msg)
			valid = cryptoP256(pk, h[:], sig)
		case "ed25519", "fido2-eddsa":
			valid = cryptoStrictEd(pk, msg, sig)
		case "ssh-ed25519":
			valid = cryptoStrictEd(pk, cryptoSSHPreimage(msg), sig)
		}
		if !valid {
			return "WIRE_SIGNATURE"
		}
	}
	return ""
}

// SegWit v0 ECDSA uses strict BIP66 DER, with no low-S consensus requirement.
// Caller checks the appended sighash selector separately.
func cryptoLedgerECDSA(pk, msg, der []byte) bool {
	if len(pk) != 33 || (pk[0] != 2 && pk[0] != 3) || len(msg) != 32 || len(der) < 8 || len(der) > 72 ||
		der[0] != 0x30 || int(der[1]) != len(der)-2 || der[2] != 2 {
		return false
	}
	rLen := int(der[3])
	sType := 4 + rLen
	if rLen == 0 || sType+2 >= len(der) || der[sType] != 2 || int(der[sType+1]) != len(der)-sType-2 {
		return false
	}
	rb, sb := der[4:sType], der[sType+2:]
	for _, n := range [][]byte{rb, sb} {
		if n[0]&128 != 0 || (len(n) > 1 && n[0] == 0 && n[1]&128 == 0) {
			return false
		}
	}
	r, s := new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(cryptoK1N) >= 0 || s.Cmp(cryptoK1N) >= 0 {
		return false
	}
	point, ok := cryptoK1Lift(pk[1:], uint(pk[0]&1))
	if !ok {
		return false
	}
	w := new(big.Int).ModInverse(s, cryptoK1N)
	u1 := new(big.Int).SetBytes(msg)
	u1.Mul(u1, w).Mod(u1, cryptoK1N)
	u2 := new(big.Int).Mul(r, w)
	u2.Mod(u2, cryptoK1N)
	p := cryptoK1Add(cryptoK1Mul(cryptoK1G, u1), cryptoK1Mul(point, u2))
	return p.x != nil && new(big.Int).Mod(p.x, cryptoK1N).Cmp(r) == 0
}
