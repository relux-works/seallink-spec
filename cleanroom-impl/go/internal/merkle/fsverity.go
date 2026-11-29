package merkle

import (
	"crypto/sha256"
	"io"
	"regexp"

	"seallink-cleanroom/internal/hashes"
)

// fs-verity SHA-256 file digest (SPEC-05 §7, PROFILE-artifact-v1 SL-ARTF-002,
// registry/artifact-schemes.json "fsverity-sha256"): the Linux
// FS_IOC_MEASURE_VERITY digest with hash_algorithm = SHA-256, 4096-byte blocks
// and an empty salt.

// FsVerityBlockSize is the fixed fs-verity Merkle block size (log_blocksize = 12).
const FsVerityBlockSize = 4096

const (
	fsvVersion       = 1
	fsvHashAlgSHA256 = 1
	fsvLogBlockSize  = 12
	fsvDescLen       = 256
)

// FsVerityEmptyDigest is the published empty-file digest.
const FsVerityEmptyDigest = "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95"

// FsVerityDescriptor returns the 256-byte little-endian fsverity_descriptor:
// version=1, hash_algorithm=1, log_blocksize=12, salt_size=0, 4 zero bytes,
// data_size (u64 LE), 32-byte root hash, 208 trailing zero bytes.
func FsVerityDescriptor(dataSize uint64, rootHash []byte) ([]byte, error) {
	if len(rootHash) != 32 {
		return nil, malformed("fs-verity root hash must be 32 bytes")
	}
	d := make([]byte, fsvDescLen)
	d[0] = fsvVersion
	d[1] = fsvHashAlgSHA256
	d[2] = fsvLogBlockSize
	d[3] = 0 // salt_size
	// d[4:8] __reserved_0x04 = 0
	copy(d[8:16], uint64LE(dataSize))
	copy(d[16:48], rootHash)
	// d[48:256] zero
	return d, nil
}

// fsvHashLevel hashes `data` as a sequence of zero-padded 4096-byte blocks.
func fsvHashLevel(data []byte) []byte {
	n := (len(data) + FsVerityBlockSize - 1) / FsVerityBlockSize
	out := make([]byte, 0, n*sha256.Size)
	var block [FsVerityBlockSize]byte
	for i := 0; i < n; i++ {
		end := (i + 1) * FsVerityBlockSize
		if end > len(data) {
			end = len(data)
		}
		c := copy(block[:], data[i*FsVerityBlockSize:end])
		for j := c; j < FsVerityBlockSize; j++ {
			block[j] = 0
		}
		h := sha256.Sum256(block[:])
		out = append(out, h[:]...)
	}
	return out
}

// FsVerityRootHash returns the fs-verity Merkle root hash: 32 zero bytes for an
// empty file; otherwise data blocks are hashed, and each level of concatenated
// hashes is re-blocked (zero-padded) and hashed until a single hash remains.
func FsVerityRootHash(data []byte) []byte {
	if len(data) == 0 {
		return make([]byte, 32)
	}
	level := fsvHashLevel(data)
	for len(level) > sha256.Size {
		level = fsvHashLevel(level)
	}
	return level
}

// FsVeritySHA256 returns the FS_IOC_MEASURE_VERITY SHA-256 digest of data.
func FsVeritySHA256(data []byte) []byte {
	desc, _ := FsVerityDescriptor(uint64(len(data)), FsVerityRootHash(data))
	return hashes.SHA256(desc)
}

// FsVeritySHA256Reader streams r (bounded by memory for the level hashes only)
// and returns its fs-verity SHA-256 digest.
func FsVeritySHA256Reader(r io.Reader) ([]byte, error) {
	var level []byte
	var size uint64
	buf := make([]byte, FsVerityBlockSize)
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			size += uint64(n)
			for j := n; j < FsVerityBlockSize; j++ {
				buf[j] = 0
			}
			h := sha256.Sum256(buf)
			level = append(level, h[:]...)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	var root []byte
	if size == 0 {
		root = make([]byte, 32)
	} else {
		for len(level) > sha256.Size {
			level = fsvHashLevel(level)
		}
		root = level
	}
	desc, _ := FsVerityDescriptor(size, root)
	return hashes.SHA256(desc), nil
}

// ---- artifact target ids ----------------------------------------------------

// Artifact identity schemes (registry/artifact-schemes.json).
const (
	SchemeSHA256      = "sha256"
	SchemeFsVerity    = "fsverity-sha256"
	SchemeOCI         = "oci-digest-sha256"
	SchemeGitTree     = "git-tree-sha256"
	SchemeAppleCDHash = "apple-cdhash-sha256"
)

var customSchemeRe = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+/[a-z0-9][a-z0-9._-]{0,63}$`)

// KnownScheme reports whether scheme is a registered or well-formed custom
// (reverse-DNS) artifact scheme.
func KnownScheme(scheme string) bool {
	switch scheme {
	case SchemeSHA256, SchemeFsVerity, SchemeOCI, SchemeGitTree, SchemeAppleCDHash:
		return true
	}
	return len(scheme) <= 128 && customSchemeRe.MatchString(scheme)
}

// ArtifactTargetIDFrom returns target_id = H_tag("seallink-artifact-id/1",
// JCS({"digest": digestHex, "scheme": scheme})).
func ArtifactTargetIDFrom(scheme, digestHex string) ([]byte, error) {
	if !KnownScheme(scheme) {
		return nil, malformed("unknown artifact scheme %q", scheme)
	}
	if _, err := DecodeHex32(digestHex); err != nil {
		return nil, err
	}
	return TaggedJCS(TagArtifactID, map[string]any{"digest": digestHex, "scheme": scheme})
}

// ArtifactTargetID returns the target_id of an ArtifactIdentity object,
// strictly excluding params. For scheme "fsverity-sha256" the fixed params
// {"version": 1, "hash_alg": "sha256", "block_size": 4096, "salt_hex": ""}
// are enforced (non-empty salt_hex or any deviation -> ErrMalformed).
func ArtifactTargetID(identity map[string]any) ([]byte, error) {
	for k := range identity {
		switch k {
		case "scheme", "digest", "params":
		default:
			return nil, malformed("unknown ArtifactIdentity member %q", k)
		}
	}
	scheme, err := stringField(identity, "scheme")
	if err != nil {
		return nil, err
	}
	digest, err := stringField(identity, "digest")
	if err != nil {
		return nil, err
	}
	if scheme == SchemeFsVerity {
		if err := checkFsVerityParams(identity["params"]); err != nil {
			return nil, err
		}
	}
	return ArtifactTargetIDFrom(scheme, digest)
}

func checkFsVerityParams(v any) error {
	p, ok := v.(map[string]any)
	if !ok {
		return malformed("fsverity-sha256 requires params")
	}
	if len(p) != 4 {
		return malformed("fsverity-sha256 params must be exactly {version, hash_alg, block_size, salt_hex}")
	}
	num := func(key string, want uint64) error {
		raw, ok := p[key]
		if !ok {
			return malformed("params.%s missing", key)
		}
		u, err := asUint64(raw)
		if err != nil || u != want {
			return malformed("params.%s must be the integer %d", key, want)
		}
		return nil
	}
	if err := num("version", 1); err != nil {
		return err
	}
	if err := num("block_size", FsVerityBlockSize); err != nil {
		return err
	}
	if s, ok := p["hash_alg"].(string); !ok || s != "sha256" {
		return malformed("params.hash_alg must be \"sha256\"")
	}
	if s, ok := p["salt_hex"].(string); !ok || s != "" {
		return malformed("params.salt_hex must be \"\"")
	}
	return nil
}
