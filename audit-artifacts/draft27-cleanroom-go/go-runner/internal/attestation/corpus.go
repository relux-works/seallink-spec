// Package attestation computes release digests using CONFORMANCE.md §4.1.
package attestation

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const Tag = "v1.0.0-draft.27"

const normativePaths = `CONFORMANCE.md
OPEN-QUESTIONS.md
conformance/schemas/chainview.schema.json
conformance/schemas/independent-verification.schema.json
profiles/PROFILE-agent-v1.md
profiles/PROFILE-artifact-v1.md
profiles/PROFILE-mail-v1.md
registry/actions.json
registry/artifact-schemes.json
registry/constraints.json
registry/crypto-algorithms.json
registry/key-roles.json
registry/locator-schemes.json
registry/object-types.json
registry/opreturn-actions.json
registry/refusal-codes.json
registry/service-types.json
schemas/card.schema.json
schemas/common.schema.json
schemas/contract.schema.json
schemas/credential.schema.json
schemas/grant.schema.json
schemas/guardian.schema.json
schemas/invocation.schema.json
schemas/log.schema.json
schemas/manifest.schema.json
schemas/name-value.schema.json
schemas/origin.schema.json
schemas/profile-agent.schema.json
schemas/profile-artifact.schema.json
schemas/profile-mail.schema.json
schemas/runner-contract.schema.json
spec/SPEC-00-architecture.md
spec/SPEC-01-wire-and-crypto.md
spec/SPEC-02-ledger-and-names.md
spec/SPEC-03-identity-and-custody.md
spec/SPEC-04-origin-and-guardianship.md
spec/SPEC-05-contracts-and-credentials.md
spec/SPEC-06-grants-and-delegation.md
spec/SPEC-07-services-and-portability.md
vectors/RUNNERS.md`

const vectorPaths = `vectors/constraints-and-schemas.json
vectors/ledger-scripts-and-opreturn.json
vectors/refusal-coverage-matrix.json
vectors/security-conformance-01-wire-identity-origin.json
vectors/security-conformance-02-logs-contracts-spv.json
vectors/security-conformance-03-grants-sessions-modules.json
vectors/trace-01-mail-offline-revoke.json
vectors/trace-02-guardian-succession-assent.json
vectors/trace-03-delegation-pool-single-use.json
vectors/trace-04-agent-guardian-intake.json
vectors/wire-jcs-and-hashes.json`

// A manifest contains hex digests, so large suites can be discarded immediately.
type manifest map[string][sha256.Size]byte

func (m manifest) digest() string {
	paths := make([]string, 0, len(m))
	for rel := range m {
		paths = append(paths, rel)
	}
	slices.Sort(paths)
	h := sha256.New()
	for _, rel := range paths {
		fmt.Fprintf(h, "%s:%x\n", rel, m[rel])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

type Digests struct {
	NormativeTree    string `json:"normative_tree_sha256"`
	NormativeContent string `json:"normative_content_sha256"`
	VectorsTree      string `json:"vectors_tree_sha256"`
	LiveTraces       string `json:"live_traces_sha256"`
}

// VerifyRelease compares only after computing each digest from its own source.
func (d Digests) VerifyRelease() error {
	expected := Digests{
		NormativeTree:    "ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952",
		NormativeContent: "e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b",
		VectorsTree:      "9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249",
		LiveTraces:       "94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc",
	}
	if d != expected {
		return fmt.Errorf("computed digests differ from release pins: %+v", d)
	}
	return nil
}

// regularFile enforces Git's 100644 file type (non-executable regular file)
// and refuses to follow an intermediate directory symlink.
func regularFile(root, rel string) ([]byte, error) {
	path := root
	for _, name := range strings.Split(rel, "/") {
		path = filepath.Join(path, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symlink", path)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 != 0 {
		return nil, fmt.Errorf("%s is not a 100644 file", path)
	}
	return os.ReadFile(path)
}

func checkInventory(root string, expected []string) error {
	patterns := []string{"spec/SPEC-*.md", "profiles/PROFILE-*.md", "registry/*.json", "schemas/*.schema.json", "conformance/schemas/*.schema.json", "vectors/*.json"}
	for _, pattern := range patterns {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return err
		}
		for _, file := range files {
			rel, err := filepath.Rel(root, file)
			if err != nil {
				return err
			}
			if !slices.Contains(expected, filepath.ToSlash(rel)) {
				return fmt.Errorf("unexpected corpus member %s", rel)
			}
		}
	}
	return nil
}

// Corpus keeps the eleven individual suite measurements outside the unsigned
// payload. The manifest schema requires them under vector_suite_sha256.
type Corpus struct {
	Digests
	VectorSuites map[string]any
}

func Compute(root string) (Corpus, error) {
	normative, vectors := strings.Fields(normativePaths), strings.Fields(vectorPaths)
	var d Corpus
	if err := checkInventory(root, append(slices.Clone(normative), vectors...)); err != nil {
		return d, err
	}
	raw, clean, suites := manifest{}, manifest{}, manifest{}
	for _, rel := range normative {
		b, err := regularFile(root, rel)
		if err != nil {
			return d, err
		}
		raw[rel] = sha256.Sum256(b)
		b, err = normalize(rel, b, Tag)
		if err != nil {
			return d, fmt.Errorf("%s: %w", rel, err)
		}
		clean[rel] = sha256.Sum256(b)
	}
	for _, rel := range vectors {
		b, err := regularFile(root, rel)
		if err != nil {
			return d, err
		}
		suites[rel] = sha256.Sum256(b)
	}
	b, err := regularFile(root, "conformance/traces-regtest/SHA256SUMS")
	if err != nil {
		return d, err
	}
	var observed string
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == "observed-traces.json" {
			if observed != "" || !hexDigest.MatchString(fields[0]) {
				return d, fmt.Errorf("ambiguous or malformed observed-traces.json digest")
			}
			observed = fields[0]
		}
	}
	if observed == "" {
		return d, fmt.Errorf("observed-traces.json absent from SHA256SUMS")
	}
	d.Digests = Digests{raw.digest(), clean.digest(), suites.digest(), observed}
	d.VectorSuites = make(map[string]any, len(suites))
	for rel, sum := range suites {
		d.VectorSuites[filepath.Base(rel)] = fmt.Sprintf("%x", sum)
	}
	return d, nil
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
