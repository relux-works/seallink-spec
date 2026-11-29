package slcrypto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// OpenSSH armored signature support (PROTOCOL.sshsig §2/§3). The SealLink wire
// carries only the raw 64-byte Ed25519 signature (SPEC-01 §4.1 `ssh-ed25519`
// row); this parser exists to extract that raw signature from stock
// `ssh-keygen -Y sign -n seallink-v1` output (vector
// artifact_and_log_primitives.sshsig_real_keygen).

const (
	sshArmorBegin  = "-----BEGIN SSH SIGNATURE-----"
	sshArmorEnd    = "-----END SSH SIGNATURE-----"
	sshSigVersion  = 1
	sshKeyTypeEd25 = "ssh-ed25519"
)

// SSHSig is a decoded PROTOCOL.sshsig signature blob restricted to
// ssh-ed25519 keys.
type SSHSig struct {
	PublicKey []byte // 32-byte Ed25519 public key
	Namespace string
	Reserved  []byte
	HashAlg   string
	Signature []byte // 64-byte raw Ed25519 signature
}

// sshReader is a bounds-checked reader of SSH wire `string` fields.
type sshReader struct{ b []byte }

func (r *sshReader) str() ([]byte, error) {
	if len(r.b) < 4 {
		return nil, errors.New("sshsig: truncated length prefix")
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		return nil, errors.New("sshsig: string length exceeds blob")
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v, nil
}

// ParseArmoredSSHSig parses an armored OpenSSH signature
// ("-----BEGIN SSH SIGNATURE-----" ... "-----END SSH SIGNATURE-----", LF or
// CRLF line endings, optional single trailing newline) and returns the
// decoded blob:
//
//	MAGIC "SSHSIG" || uint32 version(=1) || string publickey ||
//	string namespace || string reserved || string hash_algorithm ||
//	string signature
//
// where publickey = string("ssh-ed25519") || string(32B) and
// signature = string("ssh-ed25519") || string(64B). Trailing bytes anywhere
// are rejected. Namespace / hash algorithm are returned, not checked; use
// (*SSHSig).CheckSealLinkFraming for the SealLink-fixed values.
func ParseArmoredSSHSig(armored string) (*SSHSig, error) {
	text := strings.ReplaceAll(armored, "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	if len(lines) < 3 || lines[0] != sshArmorBegin || lines[len(lines)-1] != sshArmorEnd {
		return nil, errors.New("sshsig: missing or malformed armor markers")
	}
	var b64 strings.Builder
	for _, ln := range lines[1 : len(lines)-1] {
		if ln == "" {
			return nil, errors.New("sshsig: empty line inside armor")
		}
		for i := 0; i < len(ln); i++ {
			c := ln[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
				return nil, fmt.Errorf("sshsig: invalid base64 character %q", c)
			}
		}
		b64.WriteString(ln)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("sshsig: base64: %w", err)
	}
	return parseSSHSigBlob(blob)
}

func parseSSHSigBlob(blob []byte) (*SSHSig, error) {
	if len(blob) < len(SSHSIGMagic)+4 || !bytes.HasPrefix(blob, []byte(SSHSIGMagic)) {
		return nil, errors.New("sshsig: bad magic preamble")
	}
	if v := binary.BigEndian.Uint32(blob[6:10]); v != sshSigVersion {
		return nil, fmt.Errorf("sshsig: unsupported version %d", v)
	}
	r := &sshReader{b: blob[10:]}
	pkBlob, err := r.str()
	if err != nil {
		return nil, err
	}
	ns, err := r.str()
	if err != nil {
		return nil, err
	}
	reserved, err := r.str()
	if err != nil {
		return nil, err
	}
	hashAlg, err := r.str()
	if err != nil {
		return nil, err
	}
	sigBlob, err := r.str()
	if err != nil {
		return nil, err
	}
	if len(r.b) != 0 {
		return nil, errors.New("sshsig: trailing bytes after signature blob")
	}
	pk, err := parseSSHTypedBlob(pkBlob, 32)
	if err != nil {
		return nil, fmt.Errorf("sshsig: publickey: %w", err)
	}
	sig, err := parseSSHTypedBlob(sigBlob, 64)
	if err != nil {
		return nil, fmt.Errorf("sshsig: signature: %w", err)
	}
	return &SSHSig{
		PublicKey: pk,
		Namespace: string(ns),
		Reserved:  append([]byte(nil), reserved...),
		HashAlg:   string(hashAlg),
		Signature: sig,
	}, nil
}

// parseSSHTypedBlob parses string("ssh-ed25519") || string(payload) with an
// exact payload length and no trailing bytes.
func parseSSHTypedBlob(b []byte, want int) ([]byte, error) {
	r := &sshReader{b: b}
	kt, err := r.str()
	if err != nil {
		return nil, err
	}
	if string(kt) != sshKeyTypeEd25 {
		return nil, fmt.Errorf("unsupported key type %q", kt)
	}
	v, err := r.str()
	if err != nil {
		return nil, err
	}
	if len(v) != want || len(r.b) != 0 {
		return nil, fmt.Errorf("bad length %d (want %d) or trailing bytes", len(v), want)
	}
	return append([]byte(nil), v...), nil
}

// CheckSealLinkFraming checks the SealLink-fixed SSHSIG parameters
// (SPEC-01 §4.1 `ssh-ed25519` row): namespace "seallink-v1", empty reserved,
// hash algorithm "sha512".
func (s *SSHSig) CheckSealLinkFraming() error {
	switch {
	case s.Namespace != SSHSIGNamespace:
		return fmt.Errorf("sshsig: namespace %q != %q", s.Namespace, SSHSIGNamespace)
	case len(s.Reserved) != 0:
		return errors.New("sshsig: reserved field not empty")
	case s.HashAlg != SSHSIGHashAlg:
		return fmt.Errorf("sshsig: hash algorithm %q != %q", s.HashAlg, SSHSIGHashAlg)
	}
	return nil
}
