package seallink

import js "github.com/santhosh-tekuri/jsonschema/v6"

type actionRules struct {
	root string
	cfg  M
}

func (r actionRules) argumentTypes(action string) M {
	if override := Obj(Obj(r.cfg["action_profiles"])[action]); override != nil {
		return Obj(override["arg_types"])
	}
	if r.root == "" {
		return nil
	}
	profile, _ := actionProfile(r.root, action)
	return Obj(profile["arg_types"])
}

// Registered actions reference published schema definitions. Local extensions
// may supply a self-contained JSON Schema in the executor configuration.
func validateActionArguments(root string, profile M, args any) string {
	if path := Str(profile["args_schema"]); path != "" {
		return ValidateSchema(root, path, args)
	}
	doc := Obj(profile["args_schema"])
	if doc == nil {
		return "INVOKE_ACTION_DENIED"
	}
	const id = "urn:seallink:local-action-schema"
	c := js.NewCompiler()
	c.UseLoader(js.SchemeURLLoader{})
	if err := c.AddResource(id, doc); err != nil {
		return "INVOKE_ACTION_DENIED"
	}
	schema, err := c.Compile(id)
	if err != nil {
		return "INVOKE_ACTION_DENIED"
	}
	if schema.Validate(args) != nil {
		return "WIRE_MEMBER"
	}
	return ""
}
