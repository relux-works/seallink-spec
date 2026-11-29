package wire

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/registry"
)

// LocatorOK applies registry/locator-schemes.json (SPEC-01 §7 Step 9b.2, SPEC-03 §4).
// The LocatorUri schema pattern (Step 8) has already enforced printable-ASCII RFC 3986
// shape and forbidden userinfo in the authority.
func LocatorOK(u string) bool {
	i := strings.IndexByte(u, ':')
	if i <= 0 {
		return false
	}
	scheme := u[:i]
	rest := u[i+1:]
	reg := registry.Get().Locators
	for _, f := range arr(reg["forbidden_schemes"]) {
		if str(f) == scheme {
			return false
		}
	}
	known := false
	for _, a := range arr(reg["allowed_schemes"]) {
		am, _ := a.(map[string]any)
		if str(am["scheme"]) == scheme {
			known = true
		}
	}
	if !known {
		// Unrecognized non-forbidden future schemes pass wire validation (never auto-fetched).
		return true
	}
	switch scheme {
	case "https", "sftp", "seallink":
		host, _, ok := authority(rest)
		if !ok {
			return false
		}
		return hostOK(host)
	case "blossom":
		host, path, ok := authority(rest)
		if !ok || !hostOK(host) {
			return false
		}
		return blossomPath.MatchString(path)
	case "ipfs":
		if !strings.HasPrefix(rest, "//") {
			return false
		}
		cid := rest[2:]
		if j := strings.IndexByte(cid, '/'); j >= 0 {
			cid = cid[:j]
		}
		return ipfsCID.MatchString(cid)
	case "nostr":
		return nostrRef.MatchString(rest)
	case "magnet":
		if !strings.HasPrefix(rest, "?") {
			return false
		}
		hasXT := false
		for _, kv := range strings.Split(rest[1:], "&") {
			k := kv
			v := ""
			if j := strings.IndexByte(kv, '='); j >= 0 {
				k, v = kv[:j], kv[j+1:]
			}
			switch k {
			case "tr", "ws", "xs", "as", "x.pe":
				return false
			case "xt":
				if magnetXT.MatchString(v) {
					hasXT = true
				}
			}
		}
		return hasXT
	}
	return true
}

var (
	blossomPath = regexp.MustCompile(`^/[0-9a-f]{64}$`)
	ipfsCID     = regexp.MustCompile(`^b[a-z2-7]{20,}$`)
	nostrRef    = regexp.MustCompile(`^(npub1|nprofile1|note1|nevent1|naddr1)[02-9ac-hj-np-z]+$`)
	magnetXT    = regexp.MustCompile(`^urn:(btmh:1220[0-9a-f]{64}|btih:([0-9a-fA-F]{40}|[A-Z2-7]{32}))$`)
)

// authority splits "//host[:port]/path" returning host, path. Ports must be 1..65535.
func authority(rest string) (string, string, bool) {
	if !strings.HasPrefix(rest, "//") {
		return "", "", false
	}
	s := rest[2:]
	path := ""
	if j := strings.IndexAny(s, "/?#"); j >= 0 {
		path = s[j:]
		s = s[:j]
	}
	if strings.ContainsAny(s, "@\\") || s == "" {
		return "", "", false
	}
	host := s
	if strings.HasPrefix(s, "[") {
		j := strings.IndexByte(s, ']')
		if j < 0 {
			return "", "", false
		}
		host = s[1:j]
		s = s[j+1:]
		if s != "" && !strings.HasPrefix(s, ":") {
			return "", "", false
		}
		if s != "" && !portOK(s[1:]) {
			return "", "", false
		}
		return host, path, true
	}
	if j := strings.LastIndexByte(s, ':'); j >= 0 {
		host = s[:j]
		if !portOK(s[j+1:]) {
			return "", "", false
		}
	}
	if host == "" {
		return "", "", false
	}
	return host, path, true
}

func portOK(p string) bool {
	if p == "" || len(p) > 5 || (len(p) > 1 && p[0] == '0') {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// hostOK rejects loopback / link-local / non-global IP literals and "localhost".
func hostOK(h string) bool {
	if strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost") {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsPrivate() || a.IsUnspecified() || a.IsMulticast() {
			return false
		}
	}
	return true
}
