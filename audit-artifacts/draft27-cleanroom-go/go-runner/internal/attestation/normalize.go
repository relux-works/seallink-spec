package attestation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const releaseURL = "https://seallink.org/releases/"

func normalize(rel string, b []byte, tag string) ([]byte, error) {
	if !utf8.Valid(b) {
		return nil, fmt.Errorf("invalid UTF-8")
	}
	bare := strings.TrimPrefix(tag, "v")
	if strings.HasSuffix(rel, ".md") {
		lines := strings.Split(string(b), "\n")
		if rel == "vectors/RUNNERS.md" {
			suffix := "(`" + tag + "`)"
			if !strings.HasSuffix(lines[0], suffix) {
				return nil, fmt.Errorf("unexpected RUNNERS heading tag")
			}
			lines[0] = strings.TrimSuffix(lines[0], suffix) + "(`<RELEASE_TAG>`)"
		}
		count := 0
		for i, line := range lines {
			if strings.HasPrefix(line, "- **Version:** ") {
				if line != "- **Version:** `"+bare+"`" {
					return nil, fmt.Errorf("unexpected Version header")
				}
				lines[i] = "- **Version:** `<RELEASE_VERSION>`"
				count++
			}
		}
		if count != 1 {
			return nil, fmt.Errorf("found %d Version headers", count)
		}
		return []byte(strings.Join(lines, "\n")), nil
	}

	n := labelEditor{input: b, decoder: json.NewDecoder(bytes.NewReader(b)), key: "$id",
		old: releaseURL + tag + "/" + rel, new: releaseURL + "<RELEASE_TAG>/" + rel}
	if strings.HasPrefix(rel, "registry/") {
		n.key, n.old, n.new = "version", bare, "<RELEASE_VERSION>"
	}
	if strings.HasPrefix(rel, "conformance/schemas/") {
		n.schemaPrefix = releaseURL + tag + "/schemas/"
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("invalid JSON")
	}
	if err := n.value("", 0); err != nil {
		return nil, err
	}
	if n.count != 1 {
		return nil, fmt.Errorf("found %d root %s fields", n.count, n.key)
	}
	if n.schemaPrefix != "" && n.schemaRefs == 0 {
		return nil, fmt.Errorf("no matching schema $ref URL prefixes")
	}
	n.out.Write(n.input[n.copied:])
	if !json.Valid(n.out.Bytes()) {
		return nil, fmt.Errorf("invalid normalized JSON")
	}
	return n.out.Bytes(), nil
}

// A streaming JSON decoder identifies metadata value offsets. Copy all other
// bytes verbatim, including indentation, key order, and the final newline.
type labelEditor struct {
	input                       []byte
	decoder                     *json.Decoder
	out                         bytes.Buffer
	copied                      int
	count                       int
	schemaRefs                  int
	key, old, new, schemaPrefix string
}

func (n *labelEditor) value(key string, depth int) error {
	token, err := n.decoder.Token()
	if err != nil {
		return err
	}
	old, isString := token.(string)
	if depth == 1 && key == n.key {
		if !isString || old != n.old {
			return fmt.Errorf("unexpected root %s release label", key)
		}
		n.count++
		return n.replaceToken(old, n.new)
	}
	if isString {
		if key == "$ref" {
			return n.schemaURL(old)
		}
		return nil
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	for n.decoder.More() {
		childKey := ""
		if delim == '{' {
			name, err := n.decoder.Token()
			if err != nil {
				return err
			}
			childKey = name.(string)
		}
		if err := n.value(childKey, depth+1); err != nil {
			return err
		}
	}
	_, err = n.decoder.Token()
	return err
}

// Rewrite a schema reference at its JSON token offsets, preserving all
// bytes outside the root release label and matching $ref values.
func (n *labelEditor) schemaURL(value string) error {
	if n.schemaPrefix == "" || !strings.HasPrefix(value, releaseURL) {
		return nil
	}
	_, path, found := strings.Cut(strings.TrimPrefix(value, releaseURL), "/")
	if !found || !strings.HasPrefix(path, "schemas/") {
		return nil
	}
	if !strings.HasPrefix(value, n.schemaPrefix) {
		return fmt.Errorf("unexpected schema URL release tag %q", value)
	}
	n.schemaRefs++
	return n.replaceToken(value, releaseURL+"<RELEASE_TAG>/"+path)
}

func (n *labelEditor) replaceToken(old, replacement string) error {
	end := int(n.decoder.InputOffset())
	start := end - len(old) - 2
	if start < n.copied || string(n.input[start:end]) != `"`+old+`"` {
		return fmt.Errorf("escaped metadata value at byte %d", end)
	}
	n.out.Write(n.input[n.copied : start+1])
	n.out.WriteString(replacement)
	n.copied = end - 1
	return nil
}
