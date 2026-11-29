package wire

import (
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var hexPath = regexp.MustCompile("^/[0-9a-f]{64}$")
var magnetXT = regexp.MustCompile("^urn:(btmh:1220[0-9a-fA-F]{64}|btih:([0-9a-fA-F]{40}|[A-Za-z2-7]{32}))$")

func publicAuthority(u *url.URL, reg obj) bool {
	h := strings.ToLower(u.Hostname())
	if h == "" || strings.Contains(u.Host, "%") || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return false
		}
	}
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	ip, e := netip.ParseAddr(h)
	if e != nil {
		return hostRE.MatchString(h) && len(h) <= 253 && !numericHost(h)
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	for k, v := range m(reg["ssrf_protection_rules"]) {
		if strings.HasPrefix(k, "block_") {
			for _, r := range a(v) {
				p, e := netip.ParsePrefix(s(r))
				if e == nil && p.Contains(ip) {
					return false
				}
			}
		}
	}
	return true
}
func numericHost(h string) bool {
	for _, p := range strings.Split(h, ".") {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") {
			if _, e := strconv.ParseUint(p[2:], 16, 32); e != nil {
				return false
			}
		} else {
			for _, c := range p {
				if c < '0' || c > '9' {
					return false
				}
			}
		}
	}
	return true
}
func cid1(k string) bool {
	if len(k) < 2 {
		return false
	}
	var b []byte
	var err error
	switch k[0] {
	case 'b', 'B':
		b, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(k[1:]))
	case 'f', 'F':
		b, err = hex.DecodeString(k[1:])
	case 'k', 'K':
		n, ok := new(big.Int).SetString(k[1:], 36)
		if !ok {
			return false
		}
		b = n.Bytes()
	case 'z':
		n := new(big.Int)
		for _, c := range k[1:] {
			i := strings.IndexRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c)
			if i < 0 {
				return false
			}
			n.Mul(n, big.NewInt(58))
			n.Add(n, big.NewInt(int64(i)))
		}
		b = n.Bytes()
	default:
		return false
	}
	if err != nil {
		return false
	}
	next := func() (uint64, bool) {
		x, n := binary.Uvarint(b)
		if n < 1 {
			return 0, false
		}
		b = b[n:]
		return x, true
	}
	v, ok := next()
	if !ok || v != 1 {
		return false
	}
	if _, ok = next(); !ok {
		return false
	}
	if _, ok = next(); !ok {
		return false
	}
	sz, ok := next()
	return ok && sz == uint64(len(b))
}
func nostrEntity(t string, reg obj) bool {
	sep := strings.LastIndexByte(t, '1')
	if sep < 1 || sep+7 >= len(t) {
		return false
	}
	hrp := t[:sep]
	switch hrp {
	case "nevent", "naddr", "note", "npub", "nprofile":
	default:
		return false
	}
	val := uint32(1)
	push := func(c byte) {
		top := val >> 25
		val = (val&0x1ffffff)<<5 ^ uint32(c)
		for i, g := range []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if top&(1<<i) != 0 {
				val ^= g
			}
		}
	}
	for _, c := range hrp {
		push(byte(c >> 5))
	}
	push(0)
	for _, c := range hrp {
		push(byte(c & 31))
	}
	var data []byte
	var acc uint32
	var bits int
	for i, c := range t[sep+1:] {
		x := strings.IndexRune("qpzry9x8gf2tvdw0s3jn54khce6mua7l", c)
		if x < 0 {
			return false
		}
		push(byte(x))
		if i < len(t)-sep-1-6 {
			acc = (acc << 5) | uint32(x)
			bits += 5
			if bits >= 8 {
				bits -= 8
				data = append(data, byte(acc>>bits))
			}
		}
	}
	if val != 1 || bits >= 5 || acc&((1<<bits)-1) != 0 {
		return false
	}
	if hrp == "note" || hrp == "npub" {
		return len(data) == 32
	}
	main := false
	for len(data) > 0 {
		if len(data) < 2 || int(data[1]) > len(data)-2 {
			return false
		}
		typ, n := data[0], int(data[1])
		v := data[2 : 2+n]
		data = data[2+n:]
		switch typ {
		case 0:
			if main || hrp != "naddr" && len(v) != 32 {
				return false
			}
			main = true
		case 1:
			u, e := url.Parse(string(v))
			if e != nil || u.Scheme != "wss" || !publicAuthority(u, reg) {
				return false
			}
		}
	}
	return main
}
func locatorOK(t string, reg obj) bool {
	u, e := url.Parse(t)
	if e != nil || u.Scheme == "" || u.User != nil || strings.ContainsAny(t, "\\ \t\n\r") {
		return false
	}
	if contains(reg["forbidden_schemes"], u.Scheme) {
		return false
	}
	switch u.Scheme {
	case "https", "sftp":
		return publicAuthority(u, reg)
	case "blossom":
		return publicAuthority(u, reg) && hexPath.MatchString(u.EscapedPath()) && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
	case "ipfs":
		return cid1(u.Host) && u.Port() == "" && u.RawQuery == "" && u.Fragment == ""
	case "seallink":
		return u.Host != "" && u.Port() == "" && u.User == nil
	case "nostr":
		return nostrEntity(u.Opaque, reg)
	case "magnet":
		if u.Host != "" || u.Path != "" || u.Opaque != "" || u.Fragment != "" {
			return false
		}
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil {
			return false
		}
		for k := range q {
			switch strings.ToLower(k) {
			case "tr", "ws", "xs", "as", "x.pe":
				return false
			}
		}
		for _, v := range q["xt"] {
			if magnetXT.MatchString(v) {
				return true
			}
		}
		return false
	default:
		return true
	}
}
