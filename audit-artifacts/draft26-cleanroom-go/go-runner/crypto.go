package seallink

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"filippo.io/edwards25519"
)

// CryptoOptions supplies policy known by a verifier independently of the signature.
// A wire-only check omits ExpectedPolicy and Domain; an authorizing caller must
// supply the policy from the active chain, device enrollment or verified grant.
type CryptoOptions struct {
	FIDO, Domain, AllowHTTPLocalhost   bool
	ExpectedPolicy                     M
	ExpectedRP, ExpectedPort, Presence string
	ExpectedHosts, AllowedOrigins      []string
}

func taggedBytes(tag string, parts ...[]byte) []byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
func compactHash(data []byte) []byte { s := sha256.Sum256(data); return s[:] }

var piiName = regexp.MustCompile("^[a-z0-9][a-z0-9./_-]{0,254}$")

func piiFieldsDigest(fields M, holder, recipient, vault string) string {
	if len(fields) == 0 || !piiName.MatchString(holder) || !piiName.MatchString(recipient) || !piiName.MatchString(vault) {
		return ""
	}
	for _, digest := range fields {
		if strictHex(Str(digest), 32) == nil {
			return ""
		}
	}
	preimage := M{"fields": fields, "holder": holder, "recipient": recipient, "vault": vault}
	if !validWireStrings(preimage, false, false) {
		return ""
	}
	wire, err := Canonical(preimage)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(taggedBytes("seallink-pii-disclosure/1", wire))
}

// auxpowIndex uses uint32 arithmetic with intentional wraparound. Callers
// first validate the merkle tree size as a power of two.
func auxpowIndex(nonce, chainID, size uint32) uint32 {
	r := nonce*1103515245 + 12345 + chainID
	return (r*1103515245 + 12345) % size
}
func strictHex(s string, count int) []byte {
	if s != strings.ToLower(s) || count >= 0 && len(s) != count*2 {
		return nil
	}
	b, e := hex.DecodeString(s)
	if e != nil {
		return nil
	}
	return b
}
func bigHex(s string) *big.Int { n, _ := new(big.Int).SetString(s, 16); return n }
func littleInt(b []byte) *big.Int {
	v := slices.Clone(b)
	slices.Reverse(v)
	return new(big.Int).SetBytes(v)
}

var (
	secP            = bigHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
	secN            = bigHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	secG            = secpPoint{bigHex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"), bigHex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")}
	edP             = bigHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
	smallMontgomery = []string{"0", "1", "325606250916557431795983626356110631294008115727848805560023387167927233504", "39382357235489614581723060781553021112529911719440698176882885853963445705823", "57896044618658097711785492504343953926634992332820282019728792003956564819948"}
)

type secpPoint struct{ x, y *big.Int }

func liftEven(b []byte) secpPoint {
	if len(b) != 32 {
		return secpPoint{}
	}
	x := new(big.Int).SetBytes(b)
	if x.Cmp(secP) >= 0 {
		return secpPoint{}
	}
	t := new(big.Int).Exp(x, big.NewInt(3), secP)
	t.Add(t, big.NewInt(7))
	y := new(big.Int).ModSqrt(t, secP)
	if y == nil {
		return secpPoint{}
	}
	if y.Bit(0) != 0 {
		y.Sub(secP, y)
	}
	return secpPoint{x, y}
}

// Public-data affine point addition on secp256k1. No secret scalars are processed.
func secAdd(a, b secpPoint) secpPoint {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	var num, den big.Int
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return secpPoint{}
		}
		num.Mul(a.x, a.x)
		num.Mul(&num, big.NewInt(3))
		den.Lsh(a.y, 1)
	} else {
		num.Sub(b.y, a.y)
		den.Sub(b.x, a.x)
	}
	den.ModInverse(&den, secP)
	num.Mul(&num, &den)
	num.Mod(&num, secP)
	x := new(big.Int).Mul(&num, &num)
	x.Sub(x, a.x)
	x.Sub(x, b.x)
	x.Mod(x, secP)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, &num)
	y.Sub(y, a.y)
	y.Mod(y, secP)
	return secpPoint{x, y}
}
func verifySchnorr(pk, msg, sig []byte) bool {
	if len(sig) != 64 || len(msg) != 32 {
		return false
	}
	pub := liftEven(pk)
	if pub.x == nil {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if r.Cmp(secP) >= 0 || s.Cmp(secN) >= 0 {
		return false
	}
	e := new(big.Int).SetBytes(taggedBytes("BIP0340/challenge", sig[:32], pk, msg))
	e.Neg(e)
	e.Mod(e, secN)
	table := [4]secpPoint{{}, pub, secG, secAdd(pub, secG)}
	var q secpPoint
	for i := 255; i >= 0; i-- {
		q = secAdd(q, q)
		q = secAdd(q, table[s.Bit(i)*2+e.Bit(i)])
	}
	return q.x != nil && q.y.Bit(0) == 0 && q.x.Cmp(r) == 0
}

// A Scalar is reduced modulo L, so use the canonical representative L-1
// and add P once to evaluate [L]P on arbitrary (including mixed-order) points.
var edOrderMinusOne = func() *edwards25519.Scalar {
	var one [32]byte
	one[0] = 1
	s, _ := edwards25519.NewScalar().SetCanonicalBytes(one[:])
	return edwards25519.NewScalar().Negate(s)
}()

func edValidPoint(b []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || !bytes.Equal(b, p.Bytes()) || p.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}
	multiple := new(edwards25519.Point).ScalarMult(edOrderMinusOne, p)
	return multiple.Add(multiple, p).Equal(edwards25519.NewIdentityPoint()) == 1
}

func policyKeysDistinct(alg string, keys []any) bool {
	seen := make(map[string]bool, len(keys))
	for i, v := range keys {
		key := Str(v)
		if i > 0 && Str(keys[i-1]) >= key {
			return false
		}
		point := strictHex(key, -1)
		switch alg {
		case "p256", "fido2-es256":
			if len(point) == 33 {
				point = point[1:]
			}
		case "ed25519", "ssh-ed25519", "fido2-eddsa":
			if len(point) == 32 {
				point[31] &= 0x7f
			}
		}
		id := string(point)
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func CryptoKeyValid(alg, key string) bool {
	b := strictHex(key, -1)
	switch alg {
	case "bip340":
		return liftEven(b).x != nil
	case "compressed-secp256k1":
		return len(b) == 33 && (b[0] == 2 || b[0] == 3) && liftEven(b[1:]).x != nil
	case "p256", "fido2-es256":
		x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), b)
		return x != nil
	case "ed25519", "ssh-ed25519", "fido2-eddsa":
		return edValidPoint(b)
	case "x25519":
		if len(b) != 32 {
			return false
		}
		v := littleInt(b)
		return v.Cmp(edP) < 0 && !slices.Contains(smallMontgomery, v.String())
	case "sha256-spki", "sha256-fingerprint":
		return len(b) == 32
	}
	return false
}
func verifyEd(key, msg, sig []byte) bool {
	return len(sig) == 64 && edValidPoint(key) && edValidPoint(sig[:32]) && ed25519.Verify(key, msg, sig)
}
func verifyP256(pk, msg, sig []byte) bool {
	if len(msg) != 32 || len(sig) != 64 {
		return false
	}
	c := elliptic.P256()
	x, y := elliptic.UnmarshalCompressed(c, pk)
	if x == nil {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	return s.Cmp(new(big.Int).Rsh(c.Params().N, 1)) <= 0 && ecdsa.Verify(&ecdsa.PublicKey{Curve: c, X: x, Y: y}, msg, r, s)
}
func sshMessage(digest []byte) []byte {
	h := sha512.Sum512(digest)
	r := []byte("SSHSIG")
	for _, p := range [][]byte{[]byte("seallink-v1"), {}, []byte("sha512"), h[:]} {
		r = binary.BigEndian.AppendUint32(r, uint32(len(p)))
		r = append(r, p...)
	}
	return r
}

var dnsLabel = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
var dnsLetter = regexp.MustCompile("^[a-z]")

func validRP(rp string) bool {
	if rp == "localhost" {
		return true
	}
	if len(rp) > 253 {
		return false
	}
	labels := strings.Split(rp, ".")
	if len(labels) < 2 || !dnsLetter.MatchString(labels[len(labels)-1]) {
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// WebAuthn authorities have no URL path, userinfo, IP literal or implicit
// non-default port. A scheme-less pin uses the assertion scheme's default.
func webAuthority(authority, scheme string) (host, port string, valid bool) {
	host, port, explicit := strings.Cut(authority, ":")
	if !validRP(host) {
		return "", "", false
	}
	if explicit {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return "", "", false
		}
	} else if scheme == "http" {
		port = "80"
	} else {
		port = "443"
	}
	return host, port, true
}

func expectedWebOrigin(pin, scheme, host, port string) bool {
	authority := pin
	if s, remainder, qualified := strings.Cut(pin, "://"); qualified {
		if s != scheme {
			return false
		}
		authority = remainder
	} else if scheme != "https" {
		return false
	}
	h, p, ok := webAuthority(authority, scheme)
	return ok && h == host && p == port
}

func validNativeOrigin(origin string) bool {
	if !utf8.ValidString(origin) || strings.IndexFunc(origin, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) || noncharacter(c) }) >= 0 {
		return false
	}
	for _, prefix := range []string{"android:apk-key-hash:", "ios:bundle-id:"} {
		if strings.HasPrefix(origin, prefix) && len(origin) > len(prefix) {
			return true
		}
	}
	return false
}

func fidoOrigin(origin, rp string, o CryptoOptions) bool {
	if origin == "" || !validRP(rp) {
		return false
	}
	for _, allowed := range o.AllowedOrigins {
		if !validNativeOrigin(allowed) {
			return false
		}
	}
	lowerOrigin := strings.ToLower(origin)
	scheme, _, hasScheme := strings.Cut(lowerOrigin, ":")
	if strings.IndexFunc(origin, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0 {
		return false
	}
	switch scheme {
	case "ws", "wss", "file", "javascript", "data", "blob", "about", "vbscript", "ftp":
		return false
	case "http", "https": // Web origins always take the web binding path.
	default:
		return hasScheme && validNativeOrigin(origin) && slices.Contains(o.AllowedOrigins, origin)
	}
	authority, ok := strings.CutPrefix(origin, "https://")
	if !ok && rp == "localhost" && o.AllowHTTPLocalhost {
		authority, ok = strings.CutPrefix(origin, "http://")
	}
	if !ok {
		return false
	}
	host, port, valid := webAuthority(authority, scheme)
	if !valid || !(host == rp || rp != "localhost" && strings.HasSuffix(host, "."+rp)) {
		return false
	}
	if o.ExpectedPort != "" && o.ExpectedPort != port {
		return false
	}
	if o.ExpectedHosts != nil {
		for _, pin := range o.ExpectedHosts {
			if expectedWebOrigin(pin, scheme, host, port) {
				return true
			}
		}
		return false
	}
	return !o.Domain || o.ExpectedRP == "" || expectedWebOrigin(o.ExpectedRP, scheme, host, port)
}
func fidoMessage(digest []byte, rp string, entry M, o CryptoOptions) []byte {
	if len(digest) != 32 || !o.FIDO || !validRP(rp) || o.Domain && (o.ExpectedRP == "" || o.ExpectedRP != rp) {
		return nil
	}
	a := strictHex(Str(entry["authenticator_data_hex"]), -1)
	c := strictHex(Str(entry["client_data_hex"]), -1)
	if len(a) < 37 || len(a) > 1024 || len(c) < 2 || len(c) > 2048 || !bytes.Equal(a[:32], compactHash([]byte(rp))) {
		return nil
	}
	flags := a[32]
	if flags&1 == 0 || flags&0x40 != 0 || o.Presence == "uv" && flags&4 == 0 {
		return nil
	}
	if flags&0x80 == 0 && len(a) != 37 || flags&0x80 != 0 && !ValidCBORMap(a[37:]) {
		return nil
	}
	client, err := ParseIJSON(c)
	if err != nil || client["type"] != "webauthn.get" || client["challenge"] != base64.RawURLEncoding.EncodeToString(digest) {
		return nil
	}
	if cross, found := client["crossOrigin"]; found && cross != false {
		return nil
	}
	if _, found := client["topOrigin"]; found || !fidoOrigin(Str(client["origin"]), rp, o) {
		return nil
	}
	return append(a, compactHash(c)...)
}

// VerifyPrimitiveSet verifies the presented threshold signatures. Authorization flows
// must also obtain and bind ExpectedPolicy and all role-specific constraints.
func VerifyPrimitiveSet(typ string, digest []byte, set M, o CryptoOptions) string {
	policy := Obj(set["policy"])
	keys := Arr(policy["pks"])
	sigs := Arr(set["sigs"])
	alg := Str(policy["alg"])
	if _, present := policy["alg"]; !present {
		alg = "bip340"
	} else {
		switch typ {
		case "seallink-owner-command/1", "seallink-statement/1", "seallink-auth-challenge/1", "seallink-auth-upgrade/1", "seallink-invocation/1", "seallink-session-open/1":
		default:
			return "WIRE_MEMBER"
		}
		if alg == "bip340" || alg == "" {
			return "WIRE_MEMBER"
		}
	}
	fido := alg == "fido2-es256" || alg == "fido2-eddsa"
	rp := Str(policy["rp_id"])
	if fido && !o.FIDO {
		return "ACTION_UNSUPPORTED"
	}
	_, hasRP := policy["rp_id"]
	if hasRP != fido || fido && !validRP(rp) {
		return "WIRE_MEMBER"
	}
	if o.ExpectedPolicy != nil {
		want, e1 := Canonical(o.ExpectedPolicy)
		got, e2 := Canonical(policy)
		if e1 != nil || e2 != nil || !bytes.Equal(want, got) {
			return "WIRE_SIGNATURE"
		}
	}
	m := Int(policy["m"])
	if m < 1 || m > int64(len(keys)) || len(keys) > 32 || len(sigs) < int(m) || len(sigs) > len(keys) {
		return "WIRE_SIGNATURE"
	}
	known := map[string]bool{}
	prev := ""
	for _, v := range keys {
		k := Str(v)
		if !CryptoKeyValid(alg, k) {
			return "WIRE_KEY"
		}
		known[k] = true
	}
	if !policyKeysDistinct(alg, keys) {
		return "WIRE_SIGNATURE"
	}
	for _, v := range sigs {
		ent := Obj(v)
		k := Str(ent["pk"])
		if !known[k] || k <= prev {
			return "WIRE_SIGNATURE"
		}
		prev = k
		n := 2
		if fido {
			n = 4
		}
		if len(ent) != n {
			return "WIRE_MEMBER"
		}
		pk, sig := strictHex(k, -1), strictHex(Str(ent["sig"]), 64)
		msg := digest
		var valid bool
		if fido {
			msg = fidoMessage(digest, rp, ent, o)
			if msg == nil {
				return "WIRE_SIGNATURE"
			}
		}
		switch alg {
		case "bip340":
			valid = verifySchnorr(pk, msg, sig)
		case "ssh-ed25519":
			valid = verifyEd(pk, sshMessage(msg), sig)
		case "ed25519", "fido2-eddsa":
			valid = verifyEd(pk, msg, sig)
		case "fido2-es256":
			valid = verifyP256(pk, compactHash(msg), sig)
		case "p256":
			valid = verifyP256(pk, msg, sig)
		}
		if !valid {
			return "WIRE_SIGNATURE"
		}
	}
	return ""
}
func CryptoEnvelope(env M, o CryptoOptions) string {
	p := Obj(env["payload"])
	typ := Str(p["type"])
	wire, e := Canonical(p)
	if e != nil || typ == "" {
		return "WIRE_MEMBER"
	}
	if _, ok := env["guardian_approvals"]; ok {
		return "GUARDIAN_QUORUM_UNMET"
	} // Requires active slot policies.
	set := Obj(env["signatures"])
	policy := Obj(set["policy"])
	if (typ == "seallink-auth-challenge/1" || typ == "seallink-auth-upgrade/1") && !sameDoc(policy, expectedSigner(Str(p["auth_alg"]), Str(p["auth_pubkey"]), Str(p["rp_id"]))) {
		return "WIRE_SIGNATURE"
	}
	return VerifyPrimitiveSet(typ, taggedBytes(typ, wire), set, o)
}
