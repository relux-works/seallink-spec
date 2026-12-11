package main

import (
	"fmt"
	"os"
	"path/filepath"

	js "github.com/santhosh-tekuri/jsonschema/v6"
)

// §4.1 defines the unsigned preimage as a projection across two objects in
// the signed manifest schema. Reuse the field schemas without fabricating
// the two signatures and principals required in a complete signed manifest.
func manifestSchema(root string) (*js.Compiler, string, error) {
	compiler := js.NewCompiler()
	var manifestID string
	for _, rel := range []string{"schemas/common.schema.json", "conformance/schemas/independent-verification.schema.json"} {
		f, err := os.Open(filepath.Join(root, rel))
		if err != nil {
			return nil, "", err
		}
		doc, err := js.UnmarshalJSON(f)
		f.Close()
		if err != nil {
			return nil, "", err
		}
		object, _ := doc.(map[string]any)
		manifestID, _ = object["$id"].(string)
		if manifestID == "" {
			return nil, "", fmt.Errorf("%s: missing string schema $id", rel)
		}
		if err := compiler.AddResource(manifestID, doc); err != nil {
			return nil, "", err
		}
	}
	return compiler, manifestID, nil
}

func validateMetadata(compiler *js.Compiler, manifestID string, fields map[string]any, observation bool) error {
	properties := map[string]any{}
	var required []any
	for parent, members := range map[string][]string{
		"IndependentVerificationManifest": {"tag", "normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256"},
		"ImplementerAttestation":          {"language", "status", "repo_commit", "toolchain", "total_cases", "canonical_ndjson_sha256"},
	} {
		for _, name := range members {
			properties[name] = map[string]any{"$ref": manifestID + "#/$defs/" + parent + "/properties/" + name}
			required = append(required, name)
		}
	}
	if observation {
		// A local diagnostic deliberately falls outside the signed payload
		// contract. All ten other fields retain the normative restrictions.
		properties["status"] = map[string]any{"const": "fail"}
	}
	const id = "urn:seallink:implementer-metadata-projection"
	schema := map[string]any{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
		"required": required, "properties": properties, "additionalProperties": false}
	if err := compiler.AddResource(id, schema); err != nil {
		return err
	}
	compiled, err := compiler.Compile(id)
	if err != nil {
		return err
	}
	return compiled.Validate(fields)
}
