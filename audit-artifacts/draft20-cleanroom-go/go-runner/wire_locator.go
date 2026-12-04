package seallink

import (
	"encoding/base32"
	"encoding/binary"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	locatorLabel = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	locatorName  = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]{0,254}$`)
	ipfsPath     = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	blossomPath  = regexp.MustCompile(`^/[0-9a-f]{64}$`)
	magnetHash   = regexp.MustCompile(`^urn:(btmh:1220[0-9a-f]{64}|btih:([A-Fa-f0-9]{40}|[A-Z2-7]{32}))$`)
	magnetKey    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// The protocol's RFC 6890 exclusions supplement IsGlobalUnicast.
var locatorBlocked = func() []netip.Prefix {
	var list []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 ::/96 ::ffff:0:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2001:2::/48 2001:10::/28 2001:20::/28 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8") {
		list = append(list, netip.MustParsePrefix(s))
	}
	return list
}()

func validLocatorHost(u *url.URL, public bool) bool {
	host := strings.ToLower(u.Hostname())
	if host == "" || u.User != nil || strings.HasSuffix(u.Host, ":") || strings.Contains(host, "%") {
		return false
	}
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 || port[0] == '0' {
			return false
		}
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if !ip.Is4() && !strings.HasPrefix(u.Host, "[") {
			return false
		}
		if ip.Is4() && strings.HasPrefix(u.Host, "[") {
			return false
		}
		if !public {
			return true
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() {
			return false
		}
		for _, p := range locatorBlocked {
			if p.Contains(ip) {
				return false
			}
		}
		return true
	}
	if strings.ContainsAny(u.Host, "[]") || len(host) > 253 || strings.Count(u.Host, ":") > 1 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !locatorLabel.MatchString(label) {
			return false
		}
	}
	last := labels[len(labels)-1]
	if public && (len(labels) < 2 || last == "localhost" || strings.Trim(last, "0123456789") == "") {
		return false
	}
	return true
}

// publicNetworkURI validates the embedded NIP-19 hint too: those strings
// never pass through JSON Schema, so apply the RelayUri character grammar.
var relayURI = regexp.MustCompile(`^wss://[A-Za-z0-9._~:\[\]-]+(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$`)

func publicNetworkURI(s, scheme string) bool {
	if scheme == "wss" && (len(s) > 512 || !relayURI.MatchString(s)) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && strings.HasPrefix(s, scheme+"://") && validLocatorHost(u, true)
}
func validCID(s string) bool {
	if len(s) < 2 {
		return false
	}
	var raw []byte
	var e error
	switch s[0] {
	case 'b':
		if strings.ToLower(s) != s {
			return false
		}
		enc := base32.StdEncoding.WithPadding(base32.NoPadding)
		raw, e = enc.DecodeString(strings.ToUpper(s[1:]))
		if e != nil || strings.ToLower(enc.EncodeToString(raw)) != s[1:] {
			return false
		}
	case 'z':
		n := new(big.Int)
		alphabet := "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
		base := big.NewInt(58)
		for _, r := range s[1:] {
			d := strings.IndexRune(alphabet, r)
			if d < 0 {
				return false
			}
			n.Mul(n, base)
			n.Add(n, big.NewInt(int64(d)))
		}
		raw = n.Bytes()
		if s[1] == '1' {
			return false
		}
	default:
		return false
	}
	var parts [4]uint64
	for i := range parts {
		v, n := binary.Uvarint(raw)
		if n <= 0 || len(binary.AppendUvarint(nil, v)) != n {
			return false
		}
		raw = raw[n:]
		parts[i] = v
	}
	return parts[0] == 1 && parts[3] == uint64(len(raw))
}
func validNostr(s string) bool {
	pos := strings.LastIndexByte(s, '1')
	if pos <= 0 || len(s)-pos <= 7 {
		return false
	}
	hrp := s[:pos]
	switch hrp {
	case "npub", "note", "nprofile", "nevent", "naddr":
	default:
		return false
	}
	sum := uint32(1)
	add := func(v byte) {
		hi := sum >> 25
		sum = sum&0x1ffffff<<5 ^ uint32(v)
		for i, g := range [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if hi&(1<<i) != 0 {
				sum ^= g
			}
		}
	}
	for i := range len(hrp) {
		add(hrp[i] >> 5)
	}
	add(0)
	for i := range len(hrp) {
		add(hrp[i] & 31)
	}
	alphabet := "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	var acc uint32
	var bits int
	var payload []byte
	for i := pos + 1; i < len(s); i++ {
		d := strings.IndexByte(alphabet, s[i])
		if d < 0 {
			return false
		}
		add(byte(d))
		if i >= len(s)-6 {
			continue
		}
		acc = acc<<5 | uint32(d)
		bits += 5
		if bits >= 8 {
			bits -= 8
			payload = append(payload, byte(acc>>bits))
		}
	}
	if sum != 1 || bits >= 5 || byte(acc<<(8-bits)) != 0 {
		return false
	}
	if hrp == "npub" || hrp == "note" {
		return len(payload) == 32
	}
	seen := map[byte]bool{}
	for len(payload) > 0 {
		if len(payload) < 2 {
			return false
		}
		t, n := payload[0], int(payload[1])
		if n+2 > len(payload) {
			return false
		}
		v := payload[2 : 2+n]
		payload = payload[2+n:]
		if t != 1 && t <= 3 && seen[t] {
			return false
		}
		seen[t] = true
		switch t {
		case 0:
			if hrp == "naddr" {
				if !utf8.Valid(v) {
					return false
				}
			} else if n != 32 {
				return false
			}
		case 1:
			if !publicNetworkURI(string(v), "wss") {
				return false
			}
		case 2:
			if n != 32 {
				return false
			}
		case 3:
			if n != 4 {
				return false
			}
		}
	}
	return seen[0] && (hrp != "naddr" || seen[2] && seen[3])
}
func validLocator(s string) bool {
	u, e := url.Parse(s)
	if e != nil || u.Scheme == "" || u.User != nil {
		return false
	}
	scheme, rest, _ := strings.Cut(s, ":")
	switch scheme {
	case "http", "ws", "javascript", "data", "file", "ftp", "blob", "vbscript", "gopher", "ldap", "dict", "smb":
		return false
	case "https":
		return strings.HasPrefix(rest, "//") && validLocatorHost(u, true)
	case "sftp":
		return strings.HasPrefix(rest, "//") && validLocatorHost(u, true) && len(u.EscapedPath()) > 1 && !strings.ContainsAny(rest, "?#")
	case "blossom":
		return strings.HasPrefix(rest, "//") && validLocatorHost(u, true) && blossomPath.MatchString(u.EscapedPath()) && !strings.ContainsAny(rest, "?#")
	case "seallink":
		name, ok := strings.CutPrefix(rest, "//")
		if !ok || !locatorName.MatchString(name) || !strings.Contains(name, "/") {
			return false
		}
		for segment := range strings.SplitSeq(name, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return false
			}
		}
		return true
	case "ipfs":
		if !strings.HasPrefix(rest, "//") || strings.ContainsAny(rest, "?#") || !validCID(u.Host) {
			return false
		}
		path := u.EscapedPath()
		if path != "" && !ipfsPath.MatchString(path) {
			return false
		}
		for seg := range strings.SplitSeq(path, "/") {
			if seg == ".." || seg == "." {
				return false
			}
		}
		return true
	case "magnet":
		if !strings.HasPrefix(rest, "?xt=") || strings.ContainsAny(rest, ";#") {
			return false
		}
		for part := range strings.SplitSeq(rest[1:], "&") {
			k, v, ok := strings.Cut(part, "=")
			if !ok || !magnetKey.MatchString(k) {
				return false
			}
			base, _, _ := strings.Cut(strings.ToLower(k), ".")
			if base == "mt" || base == "tr" || base == "ws" || base == "xs" || base == "as" || strings.EqualFold(k, "x.pe") || strings.HasPrefix(strings.ToLower(k), "x.pe.") {
				return false
			}
			if base == "xt" && !magnetHash.MatchString(v) {
				return false
			}
		}
		return true
	case "nostr":
		return validNostr(rest)
	}
	return true
}
