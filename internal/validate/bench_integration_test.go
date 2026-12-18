//go:build integration

package validate

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

// BenchmarkSend measures one request through CRS 4.25.2 at PL1 on each
// engine: a benign request and the false positive. Run with
//
//	go test -tags integration -run '^$' -bench Send -benchtime 500x ./internal/validate
func BenchmarkSend(b *testing.B) {
	setup(b, "4.25.2")
	benign := engine.Request{Method: "GET", URI: "/search?q=hello+world", Headers: fpRequest.Headers[:1]}
	for _, e := range engines(b) {
		tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
		errs, err := e.Load(context.Background(), []engine.Load{{Slot: 0, Target: tg}})
		if err != nil || errs[0] != nil {
			b.Fatalf("%s: load: %v %v", e.Kind(), err, errs)
		}
		for _, rc := range []struct {
			name string
			req  engine.Request
		}{{"benign", benign}, {"blocked", fpRequest}} {
			b.Run(fmt.Sprintf("%s/%s", e.Kind(), rc.name), func(b *testing.B) {
				lat := make([]time.Duration, 0, b.N)
				for b.Loop() {
					t0 := time.Now()
					if _, err := e.Send(context.Background(), 0, rc.req); err != nil {
						b.Fatal(err)
					}
					lat = append(lat, time.Since(t0))
				}
				sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
				b.ReportMetric(float64(lat[len(lat)/2].Microseconds())/1000, "p50-ms")
				b.ReportMetric(float64(lat[len(lat)*99/100].Microseconds())/1000, "p99-ms")
			})
		}
	}
}

// BenchmarkValidate measures full validation of a batch of candidates (one
// load per Slots()-1 candidates, then replay, security and minimality; no
// regression step) and reports candidates per second. Each iteration is a
// batch of 14 candidates, so keep the count small, and run nothing else on the
// harness at the same time:
//
//	go test -tags integration -run '^$' -bench Validate -benchtime 3x ./internal/validate
func BenchmarkValidate(b *testing.B) {
	ix := setup(b, "4.25.2")
	for _, e := range engines(b) {
		tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
		r := &Runner{Engine: e, Index: ix}
		cases := make([]Case, 14)
		for i := range cases {
			d := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "r", Exclusions: []ir.Exclusion{{
				RuleIDs: []int{941100, 941110, 941160, 941390}, Action: ir.RemoveTarget,
				Target: &ir.Target{Collection: "ARGS", Key: "comment", KeyMatch: ir.MatchExact},
				Scope:  ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/comments"}, Methods: []string{"POST"}}, Justification: "j"}}}
			cases[i] = Case{ID: fmt.Sprint(i), Target: tg, Document: d, Requests: []engine.Request{fpRequest}}
		}
		b.Run(string(e.Kind()), func(b *testing.B) {
			var n int
			t0 := time.Now()
			for b.Loop() {
				vs, err := r.ValidateBatch(context.Background(), cases)
				if err != nil {
					b.Fatal(err)
				}
				for _, v := range vs {
					if !v.Passed {
						b.Fatalf("case %s failed: %s", v.CaseID, v.Error)
					}
				}
				n += len(cases)
			}
			b.ReportMetric(float64(n)/time.Since(t0).Seconds(), "candidates/s")
		})
	}
}
