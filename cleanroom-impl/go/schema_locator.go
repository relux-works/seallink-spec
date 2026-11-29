package main

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func schemaPublicHost(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "%") || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		p, e := strconv.ParseUint(port, 10, 16)
		if e != nil || p == 0 {
			return false
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return !strings.Contains(host, ":")
	}
	for k, ranges := range schemaObj(schemaStore.locators["ssrf_protection_rules"]) {
		if strings.HasPrefix(k, "block_") {
			for _, r := range schemaArr(ranges) {
				p, e := netip.ParsePrefix(schemaStr(r))
				if e == nil && p.Contains(ip) {
					return false
				}
			}
		}
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}
func schemaBaseN(s, alphabet string) ([]byte, bool) {
	n := new(big.Int)
	radix := big.NewInt(int64(len(alphabet)))
	zeros := 0
	for i, c := range s {
		v := strings.IndexRune(alphabet, c)
		if v < 0 {
			return nil, false
		}
		if v == 0 && i == zeros {
			zeros++
		}
		n.Mul(n, radix).Add(n, big.NewInt(int64(v)))
	}
	return append(make([]byte, zeros), n.Bytes()...), true
}
func schemaCID(s string) bool {
	if len(s) < 2 {
		return false
	}
	var raw []byte
	var e error
	body := s[1:]
	ok := true
	switch s[0] {
	case 'b', 'B':
		raw, e = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(body))
	case 'v', 'V':
		raw, e = base32.HexEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(body))
	case 'f', 'F':
		raw, e = hex.DecodeString(body)
	case 'z':
		raw, ok = schemaBaseN(body, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
	case 'k', 'K':
		raw, ok = schemaBaseN(strings.ToLower(body), "0123456789abcdefghijklmnopqrstuvwxyz")
	case 'm':
		raw, e = base64.RawStdEncoding.DecodeString(body)
	case 'u':
		raw, e = base64.RawURLEncoding.DecodeString(body)
	default:
		return false
	}
	if !ok || e != nil {
		return false
	}
	for i := 0; i < 4; i++ {
		v, n := binary.Uvarint(raw)
		if n <= 0 || n > 1 && raw[n-1] == 0 {
			return false
		}
		raw = raw[n:]
		if i == 0 && v != 1 || i == 3 && v != uint64(len(raw)) {
			return false
		}
	}
	return true
}

// NIP-19 uses Bech32 (polymod 1), not Bech32m.
func schemaNostr(s string) bool {
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || len(s)-pos < 7 {
		return false
	}
	hrp := s[:pos]
	switch hrp {
	case "npub", "note", "naddr", "nevent", "nprofile":
	default:
		return false
	}
	const chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	gens := [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	mod := uint32(1)
	feed := func(v byte) {
		top := mod >> 25
		mod = (mod&0x1ffffff)<<5 ^ uint32(v)
		for j, g := range gens {
			if top>>j&1 != 0 {
				mod ^= g
			}
		}
	}
	for i := range len(hrp) {
		feed(hrp[i] >> 5)
	}
	feed(0)
	for i := range len(hrp) {
		feed(hrp[i] & 31)
	}
	var buf uint32
	bits := 0
	var raw []byte
	for i := pos + 1; i < len(s); i++ {
		v := strings.IndexByte(chars, s[i])
		if v < 0 {
			return false
		}
		feed(byte(v))
		if i >= len(s)-6 {
			continue
		}
		buf = buf<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			raw = append(raw, byte(buf>>bits))
		}
	}
	if mod != 1 || bits > 4 || (buf&((1<<bits)-1)) != 0 {
		return false
	}
	if hrp == "npub" || hrp == "note" {
		return len(raw) == 32
	}
	zero, author, kind := false, false, false
	for len(raw) > 0 {
		if len(raw) < 2 || int(raw[1]) > len(raw)-2 {
			return false
		}
		t, n := raw[0], int(raw[1])
		v := raw[2 : 2+n]
		raw = raw[2+n:]
		switch t {
		case 0:
			if zero || hrp != "naddr" && n != 32 {
				return false
			}
			zero = true
		case 1:
			u, e := url.Parse(string(v))
			if e != nil || u.Scheme != "wss" || u.User != nil || !schemaPublicHost(u) {
				return false
			}
		case 2:
			if n != 32 {
				return false
			}
			author = true
		case 3:
			if n != 4 {
				return false
			}
			kind = true
		}
	}
	return zero && (hrp != "naddr" || author && kind)
}
func schemaLocator(s string) bool {
	u, e := url.Parse(s)
	if e != nil || u.Scheme == "" || u.User != nil || strings.Contains(s, "\\") {
		return false
	}
	if constraintMember(schemaArr(schemaStore.locators["forbidden_schemes"]), u.Scheme) {
		return false
	}
	switch u.Scheme {
	case "https", "sftp":
		return schemaPublicHost(u)
	case "blossom":
		return schemaPublicHost(u) && u.RawQuery == "" && u.Fragment == "" && schemaRegex("^/[0-9a-f]{64}$").MatchString(u.EscapedPath())
	case "ipfs":
		return u.Port() == "" && schemaCID(u.Host)
	case "nostr":
		return schemaNostr(u.Opaque)
	case "magnet":
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil {
			return false
		}
		for _, k := range []string{"tr", "ws", "xs", "as", "x.pe"} {
			if _, exists := q[k]; exists {
				return false
			}
		}
		for _, v := range q["xt"] {
			if schemaRegex("^urn:(btmh:1220[0-9a-fA-F]{64}|btih:([0-9a-fA-F]{40}|[A-Z2-7]{32}))$").MatchString(v) {
				return true
			}
		}
		return false
	case "seallink":
		return u.Host != "" && u.Port() == ""
	default:
		return true
	}
}
