package wire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"filippo.io/edwards25519"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/fxamacker/cbor/v2"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

func CryptoDigest(tag string, msg []byte) []byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(msg)
	return h.Sum(nil)
}
func strictEdPoint(b []byte) bool {
	p, e := new(edwards25519.Point).SetBytes(b)
	return e == nil && bytes.Equal(p.Bytes(), b) && new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}
func validKey(alg string, b []byte) bool {
	switch alg {
	case "", "bip340":
		_, e := schnorr.ParsePubKey(b)
		return e == nil
	case "secp256k1":
		if len(b) != 33 || (b[0] != 2 && b[0] != 3) {
			return false
		}
		_, e := btcec.ParsePubKey(b)
		return e == nil
	case "ed25519", "ssh-ed25519", "fido2-eddsa":
		return strictEdPoint(b)
	case "p256", "fido2-es256":
		x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), b)
		return x != nil
	case "x25519":
		if len(b) != 32 || b[31] >= 128 {
			return false
		}
		var rev [32]byte
		for i, x := range b {
			rev[31-i] = x
		}
		limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
		if new(big.Int).SetBytes(rev[:]).Cmp(limit) >= 0 {
			return false
		}
		// X25519 rejects all low-order inputs via its all-zero shared-secret test.
		// The scalar is a fixed public test parameter; no secret or protocol DH output is produced.
		var probe [32]byte
		probe[0] = 8
		probe[31] = 64
		priv, e := ecdh.X25519().NewPrivateKey(probe[:])
		if e != nil {
			return false
		}
		pub, e := ecdh.X25519().NewPublicKey(b)
		if e != nil {
			return false
		}
		_, e = priv.ECDH(pub)
		return e == nil
	}
	return false
}
func edverify(pk, message, sig []byte) bool {
	return len(sig) == 64 && strictEdPoint(pk) && strictEdPoint(sig[:32]) && ed25519.Verify(pk, message, sig)
}
func ecdsaVerify(pk, msg, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	curve := elliptic.P256()
	x, y := elliptic.UnmarshalCompressed(curve, pk)
	if x == nil {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if s.Sign() <= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(curve.Params().N), 1)) > 0 {
		return false
	}
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, msg, r, s)
}
func sshMessage(d []byte) []byte {
	h := sha512.Sum512(d)
	p := []byte("SSHSIG")
	for _, x := range [][]byte{[]byte("seallink-v1"), nil, []byte("sha512"), h[:]} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(x)))
		p = append(p, x...)
	}
	return p
}

var originRE = regexp.MustCompile("^(https?)://([a-z0-9.-]+)(:([0-9]+))?$")
var hostRE = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

func fidoOrigin(origin, rp string, cfg obj) bool {
	if origin == "" {
		return false
	}
	if contains(cfg["allowed_origins"], origin) || contains(cfg["allowed_fido2_origins"], origin) {
		return true
	}
	g := originRE.FindStringSubmatch(origin)
	if g == nil {
		return false
	}
	if g[4] != "" {
		p, e := strconv.ParseUint(g[4], 10, 16)
		if e != nil || p == 0 {
			return false
		}
	}
	h := g[2]
	if len(h) > 253 || !hostRE.MatchString(h) {
		return false
	}
	if rp == "localhost" {
		return h == rp
	}
	return g[1] == "https" && (h == rp || strings.HasSuffix(h, "."+rp))
}

var cborMode = func() cbor.DecMode {
	d, e := (cbor.DecOptions{MaxNestedLevels: 16, DupMapKey: cbor.DupMapKeyEnforcedAPF}).DecMode()
	if e != nil {
		panic(e)
	}
	return d
}()

func ijson(v any) bool {
	clean := func(t string) bool {
		for _, r := range t {
			if r >= 0xfdd0 && r <= 0xfdef || r&0xfffe == 0xfffe {
				return false
			}
		}
		return true
	}
	switch x := v.(type) {
	case string:
		return clean(x)
	case []any:
		for _, c := range x {
			if !ijson(c) {
				return false
			}
		}
	case obj:
		for k, c := range x {
			if !clean(k) || !ijson(c) {
				return false
			}
		}
	}
	return true
}
func fidoMessage(entry obj, d []byte, rp string, cfg obj) ([]byte, bool) {
	if len(rp) > 253 || !hostRE.MatchString(rp) || (rp != "localhost" && !strings.Contains(rp, ".")) {
		return nil, false
	}
	auth, client := unhex(entry["authenticator_data_hex"]), unhex(entry["client_data_hex"])
	h := sha256.Sum256([]byte(rp))
	if len(auth) < 37 || !bytes.Equal(auth[:32], h[:]) {
		return nil, false
	}
	flags := auth[32]
	if flags&1 == 0 || flags&64 != 0 || (cfg["required_presence"] == "uv" && flags&4 == 0) {
		return nil, false
	}
	if flags&128 == 0 {
		if len(auth) != 37 {
			return nil, false
		}
	} else {
		if len(auth) <= 37 || auth[37]>>5 != 5 {
			return nil, false
		}
		if e := cborMode.Wellformed(auth[37:]); e != nil {
			return nil, false
		}
	}
	if !utf8.Valid(client) {
		return nil, false
	}
	p := parser{b: client, limit: 2048, general: true}
	v, e := p.value(1)
	p.ws()
	if e != nil || p.i != len(client) || p.dup || p.unpaired || !ijson(v) {
		return nil, false
	}
	cd := m(v)
	if cd == nil || cd["type"] != "webauthn.get" || cd["challenge"] != base64.RawURLEncoding.EncodeToString(d) {
		return nil, false
	}
	if x, ok := cd["crossOrigin"]; ok && x != false {
		return nil, false
	}
	if _, ok := cd["topOrigin"]; ok {
		return nil, false
	}
	if !fidoOrigin(s(cd["origin"]), rp, cfg) {
		return nil, false
	}
	ch := sha256.Sum256(client)
	return append(auth, ch[:]...), true
}
func signature(alg string, pk, d, sig []byte, e obj, rp string, cfg obj) bool {
	switch alg {
	case "", "bip340":
		p, err := schnorr.ParsePubKey(pk)
		if err != nil {
			return false
		}
		q, err := schnorr.ParseSignature(sig)
		return err == nil && q.Verify(d, p)
	case "ed25519":
		return edverify(pk, d, sig)
	case "ssh-ed25519":
		return edverify(pk, sshMessage(d), sig)
	case "p256":
		return ecdsaVerify(pk, d, sig)
	case "fido2-es256", "fido2-eddsa":
		msg, ok := fidoMessage(e, d, rp, cfg)
		if !ok {
			return false
		}
		if alg == "fido2-es256" {
			sum := sha256.Sum256(msg)
			return ecdsaVerify(pk, sum[:], sig)
		}
		return edverify(pk, msg, sig)
	}
	return false
}
func sortedStrings(xs []any) bool {
	for i, x := range xs {
		if _, ok := x.(string); !ok || i > 0 && !less16(s(xs[i-1]), s(x)) {
			return false
		}
	}
	return true
}
func validThreshold(pol obj) bool {
	keys := a(pol["pks"])
	v := num(pol["m"])
	return len(keys) <= 32 && v >= 1 && v <= uint64(len(keys)) && sortedStrings(keys)
}

// VerifySet verifies every signature and the threshold of a schema-validated set.
// If supplied, expected_policy must have been obtained independently of the envelope.
func VerifySet(set obj, digest []byte, cfg obj) error {
	pol := m(set["policy"])
	if !validThreshold(pol) {
		return fail("WIRE_SIGNATURE")
	}
	if want, ok := cfg["expected_policy"]; ok {
		w, e := Canonical(want)
		p, f := Canonical(pol)
		if e != nil || f != nil || !bytes.Equal(w, p) {
			return fail("WIRE_SIGNATURE")
		}
	}
	keys, entries := a(pol["pks"]), a(set["sigs"])
	alg := s(pol["alg"])
	if alg == "bip340" {
		return fail("WIRE_MEMBER")
	}
	for _, k := range keys {
		if !validKey(alg, unhex(k)) {
			return fail("WIRE_KEY")
		}
	}
	var last string
	for _, x := range entries {
		en := m(x)
		pk := s(en["pk"])
		if !validKey(alg, unhex(pk)) {
			return fail("WIRE_KEY")
		}
		if !contains(keys, pk) || pk <= last || !signature(alg, unhex(pk), digest, unhex(en["sig"]), en, s(pol["rp_id"]), cfg) {
			return fail("WIRE_SIGNATURE")
		}
		last = pk
	}
	if uint64(len(entries)) < num(pol["m"]) {
		return fail("WIRE_SIGNATURE")
	}
	return nil
}
