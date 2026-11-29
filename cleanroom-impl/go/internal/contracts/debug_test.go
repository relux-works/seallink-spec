package contracts

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/vecutil"
)

// TestDebugCase prints origin context for the case named by $DBG_CASE (diagnostic only).
func TestDebugCase(t *testing.T) {
	id := os.Getenv("DBG_CASE")
	if id == "" {
		t.Skip()
	}
	d := vecutil.Load("vectors/security-conformance.json").(map[string]any)
	for _, x := range d["cases"].([]any) {
		c := x.(map[string]any)
		if c["id"] != id {
			continue
		}
		in := c["inputs"].(map[string]any)
		v := chain.New(in["chain"])
		pins, _ := in["trusted_origin_issuer_pins"].([]any)
		b, _ := in["origin_bundle"].(map[string]any)
		jm, _ := in["journal"].(map[string]any)
		o := origin.GateOpts{TrustedPins: pins, Bundle: b, Journal: journal.FromDict(jm), OperatorMinDepth: 1, MaxAutomatonSteps: 1024, MaxHistorySteps: 4096}
		if h, ok := chain.I(in, "operator_min_depth"); ok {
			o.OperatorMinDepth = h
		}
		if h, ok := chain.I(in, "anchor_height"); ok {
			o.AtHeight = &h
		}
		ctx, code := origin.Run(v, b, o)
		fmt.Printf("code=%q oid=%s ward=%v rev=%d size=%d binding=%v\n", code, ctx.OID, ctx.St.Ward, ctx.Revision, ctx.RevisionSize, ctx.ActiveBinding["name"])
		for k, s := range ctx.Slots {
			fmt.Printf("  slot %d state=%s guardian=%v activeH=%d term=%v\n", k, s.State, s.Guardian["name"], s.ActiveH, s.Term)
		}
		if a, ok := in["assent"].(map[string]any); ok {
			fmt.Println("  approvals:", ctx.VerifyApprovals(a, origin.ApprovalOpts{EventClass: "contract_assent", AnchorHeight: o.AtHeight}))
		}
		fmt.Println(strings.Repeat("-", 20))
	}
}
