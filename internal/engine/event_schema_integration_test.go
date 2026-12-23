//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/schemas"
)

// The events of the in-process engine follow the event schema, like those
// parsed from audit logs.
func TestCorazaEventFollowsSchema(t *testing.T) {
	c, err := NewCoraza(CorazaOptions{HarnessDir: "../../harness"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx := context.Background()
	tg := target.Target{Engine: target.Coraza, CRSVersion: "4.25.2", Paranoia: 1}
	if errs, err := c.Load(ctx, []Load{{Slot: 0, Target: tg}}); err != nil || errs[0] != nil {
		t.Fatal(err, errs)
	}
	r, err := c.Send(ctx, 0, Request{Method: "GET", URI: "/?q=%3Cscript%3Ealert(1)%3C/script%3E", Headers: []auditlog.Header{{Name: "Host", Value: "a.example"}}})
	if err != nil || r.Event == nil {
		t.Fatal(err, r)
	}
	b, err := json.Marshal(r.Event)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.Validate(schemas.Event, b); err != nil {
		t.Fatal(err)
	}
}
