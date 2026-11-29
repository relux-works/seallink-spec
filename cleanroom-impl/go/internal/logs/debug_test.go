package logs

import (
	"fmt"
	"os"
	"testing"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/vecutil"
)

func loadCase(id string) map[string]any {
	for _, f := range []string{"vectors/security-conformance.json", "vectors/refusal-coverage-matrix.json"} {
		d := vecutil.Load(f).(map[string]any)
		for _, c := range d["cases"].([]any) {
			cm := c.(map[string]any)
			if cm["id"] == id || cm["code"] == id {
				return cm
			}
		}
	}
	return nil
}

func TestDebugSubject(t *testing.T) {
	id := os.Getenv("CASE")
	if id == "" {
		t.Skip()
	}
	c := loadCase(id)
	in := c["inputs"].(map[string]any)
	v := chain.New(in["chain"])
	cred := mp(in["credential"])
	p := mp(cred["payload"])
	pin := mp(mp(p["subject"])["name_pin"])
	res, code := names.Resolve(v, str(pin["name"]), names.Opts{ExpectedRegistration: mp(pin["registration"]), ExpectedOwnerPolicy: mp(pin["owner_policy"]), MaxHistorySteps: 4096, RequireWriter: true, Profile: chain.Profiles["main"], HasOriginBundle: true})
	fmt.Println("resolve", code, res != nil && res.Has0x13)
	if res != nil {
		fmt.Println("detect", origin.DetectOrigin(v, res), res.Origins)
	}
	st, code := origin.Gate(v, res, origin.GateOpts{TrustedPins: arr(in["trusted_origin_issuer_pins"]), Bundle: mp(in["origin_bundle"]), OperatorMinDepth: 1})
	fmt.Println("gate", code, st)
}
