package seallink

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	locatorName = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]{0,254}$`)
	ipfsPath    = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	blossomPath = regexp.MustCompile(`^/[0-9a-f]{64}$`)
	magnetHash  = regexp.MustCompile(`^urn:(btmh:1220[0-9a-f]{64}|btih:([A-Fa-f0-9]{40}|[A-Z2-7]{32}))$`)
	magnetKey   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

type locatorRules struct {
	dns             *regexp.Regexp
	ipv6Global      netip.Prefix
	maxHost         int64
	blocked         []netip.Prefix
	names, suffixes []string
	forbidden       []string
}

func loadLocatorRules(doc M) (locatorRules, error) {
	src := Obj(doc["ssrf_protection_rules"])
	rules := locatorRules{forbidden: stringsIn(doc["forbidden_schemes"]), names: stringsIn(src["block_nonpublic_dns_names"]), suffixes: stringsIn(src["block_nonpublic_dns_suffixes"])}
	pattern := Str(src["public_dns_hostname_pattern"])
	if pattern == "" || len(rules.names) == 0 || len(rules.suffixes) == 0 {
		return rules, fmt.Errorf("incomplete locator registry")
	}
	var err error
	rules.maxHost = Int(src["max_host_length"])
	rules.ipv6Global, err = netip.ParsePrefix(Str(src["require_ipv6_global_unicast_cidr"]))
	if err != nil || rules.maxHost <= 0 {
		return rules, fmt.Errorf("invalid locator host bounds")
	}
	rules.dns, err = regexp.Compile(pattern)
	if err != nil {
		return rules, err
	}
	for k, v := range src {
		if !strings.HasPrefix(k, "block_") || k == "block_nonpublic_dns_names" || k == "block_nonpublic_dns_suffixes" {
			continue
		}
		for _, cidr := range stringsIn(v) {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return rules, err
			}
			rules.blocked = append(rules.blocked, p)
		}
	}
	if len(rules.blocked) == 0 {
		return rules, fmt.Errorf("empty locator CIDR registry")
	}
	return rules, nil
}

func (rules locatorRules) validHost(u *url.URL) bool {
	host := u.Hostname()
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
		if !ip.Is4() && (!strings.HasPrefix(u.Host, "[") || !rules.ipv6Global.Contains(ip)) {
			return false
		}
		if ip.Is4() && strings.HasPrefix(u.Host, "[") {
			return false
		}
		for _, p := range rules.blocked {
			if p.Contains(ip) || p.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	}
	if strings.ContainsAny(u.Host, "[]") || int64(len(host)) > rules.maxHost || !rules.dns.MatchString(host) || slices.Contains(rules.names, host) {
		return false
	}
	for _, suffix := range rules.suffixes {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// publicNetworkURI validates the embedded NIP-19 hint too: those strings
// never pass through JSON Schema, so apply the RelayUri character grammar.
var webURI = regexp.MustCompile(`^(wss|https)://[A-Za-z0-9._~:\[\]-]+(/[A-Za-z0-9._~:/?\[\]@!$&'()*+,;=%-]*)?$`)

func (rules locatorRules) publicNetworkURI(s, scheme string) bool {
	if len(s) > 512 || !webURI.MatchString(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && !strings.Contains(s, "#") && strings.HasPrefix(s, scheme+"://") && rules.validHost(u) && safeURIPath(u)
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
	case 'f':
		raw = strictHex(s[1:], -1)
		if raw == nil {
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
		if n <= 0 || n > 9 || len(binary.AppendUvarint(nil, v)) != n {
			return false
		}
		raw = raw[n:]
		parts[i] = v
	}
	return parts[0] == 1 && parts[3] > 0 && parts[3] == uint64(len(raw))
}
func (rules locatorRules) validNostr(s string) bool {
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
			if !rules.publicNetworkURI(string(v), "wss") {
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

var endpointChars = regexp.MustCompile(`^[A-Za-z0-9._~:/?\[\]@!$&'()*+,;=%-]+$`)
var endpointScheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,15}$`)
var numericHost = regexp.MustCompile(`(?i)^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\.?$`)
var mailAtom = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_" + "`" + "{|}~.-]+$")
var decimalPort = regexp.MustCompile(`^[0-9]+$`)

var ageAddress = regexp.MustCompile(`^age1[a-z0-9]{1,256}$`)

func safeURIPath(u *url.URL) bool {
	if _, err := url.PathUnescape(u.RawQuery); err != nil {
		return false
	}
	path := u.Path
	if strings.Contains(path, "//") {
		return false
	}
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func authorityCandidate(s string) string {
	end := strings.IndexAny(s, "/?")
	if end < 0 {
		return s
	}
	return s[:end]
}
func bareAuthority(s string) bool {
	cand := authorityCandidate(s)
	if strings.HasPrefix(cand, "[") {
		return true
	}
	_, port, ok := strings.Cut(cand, ":")
	return ok && decimalPort.MatchString(port)
}

func numericV6(s string) bool {
	host, _, _ := strings.Cut(authorityCandidate(s), "%")
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is6() || !strings.HasPrefix(host, "[") && strings.Contains(host, "::")
}
func (rules locatorRules) validBareAddress(s string, requirePort bool) bool {
	auth := authorityCandidate(s)
	if strings.Contains(auth, "%") || len(s) > len(auth) && s[len(auth)] != '/' {
		return false
	}
	u, err := url.Parse("//" + s)
	if err != nil || !rules.validHost(u) || !safeURIPath(u) {
		return false
	}
	if requirePort {
		return u.Port() != ""
	}
	return rules.dns.MatchString(u.Host)
}

func (rules locatorRules) transportAddress(transport, address string) bool {
	if len(address) == 0 || len(address) > 512 || strings.ContainsAny(address, "#\\") {
		return false
	}
	for i := range len(address) {
		if address[i] < 0x21 || address[i] > 0x7e {
			return false
		}
	}
	before, rest, colon := strings.Cut(address, ":")
	scheme := strings.ToLower(before)
	uri := scheme + ":" + rest
	transport = strings.ToLower(transport)
	switch transport {
	case "age":
		return ageAddress.MatchString(address)
	case "https", "https-tls-spki":
		return scheme == "https" && rules.publicNetworkURI(uri, "https")
	case "nostr":
		return colon && (scheme == "wss" && rules.publicNetworkURI(uri, "wss") || scheme == "nostr" && rules.validLocator(uri))
	}
	if !colon {
		if local, host, email := strings.Cut(address, "@"); email {
			return (transport == "email" || transport == "openpgp" || transport == "xmpp") && len(local) <= 64 && mailAtom.MatchString(local) && !strings.HasPrefix(local, ".") && !strings.HasSuffix(local, ".") && !strings.Contains(local, "..") && rules.validHost(&url.URL{Host: host})
		}
		return endpointChars.MatchString(address) && rules.validBareAddress(address, false)
	}
	if !endpointChars.MatchString(address) {
		return false
	}
	if strings.HasPrefix(rest, "//") {
		if !endpointScheme.MatchString(scheme) {
			return false
		}
		switch scheme {
		case "ssh":
			if transport != "ssh" || strings.Contains(rest, "?") {
				return false
			}
		case "https", "wss", "blossom", "sftp", "ipfs", "seallink":
			return rules.validLocator(uri)
		default:
			if slices.Contains(rules.forbidden, scheme) {
				return false
			}
		}
		u, err := url.Parse(uri)
		if err != nil || !rules.validHost(u) {
			return false
		}
		return safeURIPath(u)
	}
	if slices.Contains(rules.forbidden, scheme) {
		return false
	}
	switch scheme {
	case "https", "wss", "blossom", "sftp", "ipfs", "seallink":
		return false
	case "nostr", "magnet":
		return rules.validLocator(uri)
	}
	if numericV6(address) || strings.Contains(authorityCandidate(address), "%") {
		return false
	}
	if bareAuthority(address) {
		return rules.validBareAddress(address, true)
	}
	_, err := url.PathUnescape(rest)
	return err == nil && endpointScheme.MatchString(scheme) && rest != "" && !strings.Contains(rest, "@")
}

func (rules locatorRules) validLocator(s string) bool {
	u, e := url.Parse(s)
	if e != nil || u.Scheme == "" || u.User != nil || strings.ContainsAny(s, "#\\") || len(s) > 512 || !endpointChars.MatchString(s) {
		return false
	}
	scheme, rest, _ := strings.Cut(s, ":")
	if slices.Contains(rules.forbidden, scheme) {
		return false
	}
	switch scheme {
	case "https":
		return rules.publicNetworkURI(s, "https")
	case "wss":
		return rules.publicNetworkURI(s, "wss")
	case "sftp":
		if !strings.HasPrefix(rest, "//") || !rules.validHost(u) || strings.ContainsAny(rest, "%?#") {
			return false
		}
		path, ok := strings.CutPrefix(u.Path, "/")
		if !ok {
			return false
		}
		for part := range strings.SplitSeq(path, "/") {
			if part == "" || part == "." || part == ".." {
				return false
			}
		}
		return true
	case "blossom":
		return strings.HasPrefix(rest, "//") && rules.validHost(u) && blossomPath.MatchString(u.EscapedPath()) && !strings.ContainsAny(rest, "?#")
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
		if path != "" {
			for seg := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
				if seg == "" || seg == ".." || seg == "." {
					return false
				}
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
		return rules.validNostr(rest)
	}
	if !endpointScheme.MatchString(scheme) || rest == "" || strings.Contains(s, "@") || numericV6(s) {
		return false
	}
	if _, err := url.PathUnescape(rest); err != nil {
		return false
	}
	if strings.HasPrefix(rest, "//") {
		host := u.Host
		if host == "" || !safeURIPath(u) {
			return false
		}
		// A single-label content identifier is opaque unless it resembles a
		// numeric address or is a specifically blocked DNS name.
		if strings.ContainsAny(host, ":.[]%") || numericHost.MatchString(host) || strings.EqualFold(host, "metadata") || slices.Contains(rules.names, strings.ToLower(host)) {
			return rules.validHost(u)
		}
		return true
	}
	if bareAuthority(s) {
		return rules.validBareAddress(s, true)
	}
	return true
}
