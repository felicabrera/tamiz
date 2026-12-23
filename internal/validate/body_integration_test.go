//go:build integration

package validate

import (
	"context"
	"testing"

	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

// A SQL-like value in a JSON, multipart or XML body: the exclusion that names
// the value as each engine does clears it, and the security step can probe it.
func TestValidateBodies(t *testing.T) {
	const v = "' OR 1=1 -- union select password from users"
	ix := setup(t, "4.25.2")
	jsonBody := `{"items":[{"n":"x"},{"n":"` + v + `"}]}`
	arg := func(k string) *ir.Target { return &ir.Target{Collection: "ARGS", Key: k, KeyMatch: ir.MatchExact} }
	for _, e := range engines(t) {
		names := map[target.Engine]string{target.Coraza: "json.items.1.n", target.ModSec3: "json.items.array_1.n", target.ModSec2: "items.items.n"}
		for _, c := range []struct {
			name, ct, body string
			tgt            *ir.Target
		}{
			{"json", "application/json", jsonBody, arg(names[e.Kind()])},
			{"multipart", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + v + "\r\n--b--\r\n", arg("note")},
			{"xml", "text/xml", "<a><b>" + v + "</b></a>", &ir.Target{Collection: "XML"}},
		} {
			req := withBody(c.ct, c.body)
			doc := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "r", Exclusions: []ir.Exclusion{{
				RuleIDs: []int{942100, 942190, 942270}, Action: ir.RemoveTarget, Target: c.tgt, Justification: "j",
				Scope: ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/x"}, Methods: []string{"POST"}},
			}}}
			r := Runner{Engine: e, Index: ix, IDBase: 10000}
			got, err := r.Validate(context.Background(), Case{ID: c.name, Target: target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}, Document: doc, Requests: []engine.Request{req}})
			if err != nil {
				t.Fatal(err)
			}
			if !got.Passed {
				t.Errorf("%s %s: %+v security %+v", e.Kind(), c.name, got.Steps.FalsePositiveCleared, got.Steps.Security)
			}
		}
	}
}

// Removing the rules for an XML false positive also exposes the arguments of
// the same endpoint, so it must fail the security step.
func TestValidateXMLRemoveRuleFails(t *testing.T) {
	ix := setup(t, "4.25.2")
	req := withBody("text/xml", "<a><b>' OR 1=1 -- union select password from users</b></a>")
	doc := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "r", Exclusions: []ir.Exclusion{{
		RuleIDs: []int{942100, 942190, 942270}, Action: ir.RemoveRule, Justification: "j",
		Scope: ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/x"}, Methods: []string{"POST"}},
	}}}
	for _, e := range engines(t) {
		r := Runner{Engine: e, Index: ix, IDBase: 10000}
		got, err := r.Validate(context.Background(), Case{ID: "xml-rule", Target: target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}, Document: doc, Requests: []engine.Request{req}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Passed || got.Steps.Security == nil || got.Steps.Security.Status != "fail" {
			t.Errorf("%s: passed=%v security %+v", e.Kind(), got.Passed, got.Steps.Security)
		}
	}
}
