package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

func cryptoRP(s string) bool {
	if s == "localhost" {
		return true
	}
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func cryptoOrigin(s, rp string, allow []string) bool {
	if s == "" {
		return false
	}
	for _, v := range allow {
		if s == v {
			return true
		}
	}
	host, ok := strings.CutPrefix(s, "https://")
	if !ok {
		host, ok = strings.CutPrefix(s, "http://")
		if !ok || rp != "localhost" {
			return false
		}
	}
	host, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	return cryptoRP(host) && (host == rp || rp != "localhost" && strings.HasSuffix(host, "."+rp))
}

func cryptoWebAuthnMessage(digest []byte, entry map[string]any, rp, presence string, allow []string) []byte {
	auth := cryptoHex(cryptoString(entry["authenticator_data_hex"]))
	client := cryptoHex(cryptoString(entry["client_data_hex"]))
	if !cryptoRP(rp) || len(auth) < 37 || len(auth) > 1024 || len(client) > 2048 || len(digest) != 32 {
		return nil
	}
	rpHash := sha256.Sum256([]byte(rp))
	flags := auth[32]
	if !bytes.Equal(auth[:32], rpHash[:]) || flags&1 == 0 || flags&0x40 != 0 || (presence == "uv" && flags&4 == 0) {
		return nil
	}
	if flags&0x80 == 0 {
		if len(auth) != 37 {
			return nil
		}
	} else if !cryptoCBORMap(auth[37:]) {
		return nil
	}
	data, ok := cryptoClientJSON(client)
	if !ok || data["type"] != "webauthn.get" || data["challenge"] != base64.RawURLEncoding.EncodeToString(digest) ||
		!cryptoOrigin(cryptoString(data["origin"]), rp, allow) {
		return nil
	}
	if _, ok := data["topOrigin"]; ok {
		return nil
	}
	if cross, ok := data["crossOrigin"]; ok && cross != false {
		return nil
	}
	hash := sha256.Sum256(client)
	return append(auth, hash[:]...)
}

// The standard JSON decoder replaces lone surrogate escapes. Reject them at the raw
// string boundary first, preserving the distinction from an encoded replacement rune.
func cryptoScalarEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		unit, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if unit >= 0xdc00 && unit <= 0xdfff {
			return false
		}
		if unit >= 0xd800 && unit <= 0xdbff {
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func cryptoIJSONString(s string) bool {
	for _, r := range s {
		if r >= 0xfdd0 && r <= 0xfdef || r&0xffff >= 0xfffe {
			return false
		}
	}
	return true
}

func cryptoJSONItem(d *json.Decoder) (any, bool) {
	t, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, err := d.Token()
				key, ok := k.(string)
				if err != nil || !ok || !cryptoIJSONString(key) {
					return nil, false
				}
				if _, found := m[key]; found {
					return nil, false
				}
				v, ok := cryptoJSONItem(d)
				if !ok {
					return nil, false
				}
				m[key] = v
			}
			end, err := d.Token()
			return m, err == nil && end == json.Delim('}')
		case '[':
			a := []any{}
			for d.More() {
				v, ok := cryptoJSONItem(d)
				if !ok {
					return nil, false
				}
				a = append(a, v)
			}
			end, err := d.Token()
			return a, err == nil && end == json.Delim(']')
		default:
			return nil, false
		}
	case string:
		return t, cryptoIJSONString(t)
	default:
		return t, true
	}
}

func cryptoClientJSON(data []byte) (map[string]any, bool) {
	if !utf8.Valid(data) || bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) || !cryptoScalarEscapes(data) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, ok := cryptoJSONItem(d)
	m, isMap := v.(map[string]any)
	_, err := d.Token()
	return m, ok && isMap && err == io.EOF
}

// Parse RFC 8949 major types including indefinite-length strings and containers. The
// depth convention is recorded in SPEC-GAPS.md. The outer map is depth one.
type cryptoCBOR struct {
	buf []byte
	off int
}

func (p *cryptoCBOR) read(n uint64) ([]byte, bool) {
	if n > uint64(len(p.buf)-p.off) {
		return nil, false
	}
	data := p.buf[p.off : p.off+int(n)]
	p.off += int(n)
	return data, true
}

func (p *cryptoCBOR) arg(ai byte) (uint64, bool) {
	if ai < 24 {
		return uint64(ai), true
	}
	if ai > 27 {
		return 0, false
	}
	b, ok := p.read(1 << (ai - 24))
	if !ok {
		return 0, false
	}
	switch len(b) {
	case 1:
		return uint64(b[0]), true
	case 2:
		return uint64(binary.BigEndian.Uint16(b)), true
	case 4:
		return uint64(binary.BigEndian.Uint32(b)), true
	default:
		return binary.BigEndian.Uint64(b), true
	}
}

func (p *cryptoCBOR) item(depth int) bool {
	b, ok := p.read(1)
	if !ok {
		return false
	}
	kind, ai := b[0]>>5, b[0]&31
	indef := ai == 31
	if indef && (kind < 2 || kind > 5) {
		return false
	}
	n := uint64(0)
	if !indef {
		n, ok = p.arg(ai)
		if !ok {
			return false
		}
	}
	if (kind == 4 || kind == 5 || kind == 6) && depth > 16 {
		return false
	}
	switch kind {
	case 0, 1:
		return true
	case 2, 3:
		if !indef {
			v, ok := p.read(n)
			return ok && (kind == 2 || utf8.Valid(v))
		}
		for p.off < len(p.buf) && p.buf[p.off] != 255 {
			h := p.buf[p.off]
			if h>>5 != kind || h&31 == 31 || !p.item(depth) {
				return false
			}
		}
	case 4, 5:
		for (indef && p.off < len(p.buf) && p.buf[p.off] != 255) || (!indef && n > 0) {
			if !p.item(depth+1) || kind == 5 && !p.item(depth+1) {
				return false
			}
			if !indef {
				n--
			}
		}
		if !indef {
			return true
		}
	case 6:
		return p.item(depth + 1)
	case 7:
		return ai != 24 || n >= 32
	}
	if p.off >= len(p.buf) || p.buf[p.off] != 255 {
		return false
	}
	p.off++
	return true
}

func cryptoCBORMap(raw []byte) bool {
	if len(raw) == 0 || raw[0]>>5 != 5 {
		return false
	}
	p := cryptoCBOR{buf: raw}
	return p.item(1) && p.off == len(raw)
}
