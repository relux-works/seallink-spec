package seallink

import "testing"

func TestHostPayloadBinding(t *testing.T) {
	emptyHash := lHex(compactHash([]byte{}))
	for _, tc := range []struct{ action, raw, hash string }{
		{"agent/tool", "raw_input_hex", "input_sha256"},
		{"agent/brief", "raw_brief_hex", "brief_sha256"},
		{"mail/send", "raw_body_hex", "body_sha256"},
		{"agent/guardian-message", "raw_message_hex", "message_sha256"},
	} {
		args := M{tc.hash: emptyHash, "size_bytes": "0"}
		for _, bad := range []M{nil, {tc.raw: nil}, {tc.raw: 1}, {tc.raw: "x"}, {tc.raw: "ff"}, {"raw_payload_hex": ""}} {
			if code := hostPayloadCheck(tc.action, args, bad); code != "INVOKE_CONSTRAINT_FAILED" {
				t.Fatalf("%s with %v: %q", tc.action, bad, code)
			}
		}
		if code := hostPayloadCheck(tc.action, args, M{tc.raw: ""}); code != "" {
			t.Fatal(tc.action, code)
		}
	}
	args := M{"input_sha256": emptyHash, "resource_path": "/tools/one"}
	in := M{"raw_input_hex": ""}
	for _, path := range []any{nil, "/tools/other", 42} {
		in["executed_resource_path"] = path
		if code := hostPayloadCheck("agent/tool", args, in); code != "INVOKE_CONSTRAINT_FAILED" {
			t.Fatal(path, code)
		}
	}
	delete(in, "executed_resource_path")
	if code := hostPayloadCheck("agent/tool", args, in); code != "INVOKE_CONSTRAINT_FAILED" {
		t.Fatal(code)
	}
	in["executed_resource_path"] = args["resource_path"]
	if code := hostPayloadCheck("agent/tool", args, in); code != "" {
		t.Fatal(code)
	}
	if code := hostPayloadCheck("mail/send", M{"body_sha256": emptyHash, "size_bytes": "1"}, M{"raw_body_hex": ""}); code != "INVOKE_CONSTRAINT_FAILED" {
		t.Fatal(code)
	}
}
