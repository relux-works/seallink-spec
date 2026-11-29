package services_test

import (
	"os"
	"testing"

	"seallink-cleanroom/internal/runner"
	"seallink-cleanroom/internal/services"
)

func TestDebugCase(t *testing.T) {
	services.Debug = t.Logf
	id := os.Getenv("CASE")
	if id == "" {
		t.Skip()
	}
	for _, c := range runner.LoadSuite("vectors/security-conformance.json") {
		if c.ID == id {
			t.Logf("%v", runner.Run(c))
		}
	}
}
