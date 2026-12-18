//go:build integration

package regression

import (
	"context"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/felicabrera/tamiz/harness"
	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/internal/validate"
)

const harnessDir = "../../harness"

func fetchAll(t *testing.T) map[string]string {
	t.Helper()
	pins, err := harness.Load()
	if err != nil {
		t.Fatal(err)
	}
	rels, _ := pins.CRSReleases()
	dirs := map[string]string{}
	for _, r := range rels {
		d, err := crs.Fetch(context.Background(), nil, filepath.Join(harnessDir, ".cache", "crs"), r.Version, r.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		dirs[r.Version] = d
	}
	return dirs
}

// Every regression file of every pinned release must parse.
func TestParseAllReleases(t *testing.T) {
	for version, dir := range fetchAll(t) {
		ix, err := crs.LoadIndex(dir, version)
		if err != nil {
			t.Fatal(err)
		}
		s := &Suite{Dir: dir}
		var tests, stages int
		skips := map[string]int{}
		for _, id := range ix.IDs() {
			ts, err := s.TestsFor(id)
			if err != nil {
				t.Fatalf("%s: %v", version, err)
			}
			tests += len(ts)
			for _, tt := range ts {
				for _, st := range tt.Stages {
					stages++
					if st.Skip != "" {
						skips[st.Skip]++
					}
				}
			}
		}
		if tests < 1000 {
			t.Errorf("%s: only %d tests", version, tests)
		}
		t.Logf("CRS %s: %d tests, %d stages, skipped %v", version, tests, stages, skips)
	}
}

func TestRegressionStep(t *testing.T) {
	dirs := fetchAll(t)
	suite := &Suite{Dir: dirs["4.25.2"]}
	ix, err := crs.LoadIndex(dirs["4.25.2"], "4.25.2")
	if err != nil {
		t.Fatal(err)
	}
	var engines []engine.Engine
	for _, mk := range []func(engine.DockerOptions) (*engine.Docker, error){engine.NewModSec2, engine.NewModSec3} {
		d, _ := mk(engine.DockerOptions{HarnessDir: harnessDir})
		if o, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", "tamiz-harness-"+string(d.Kind())+"-1").Output(); err == nil && strings.TrimSpace(string(o)) == "true" {
			engines = append(engines, d)
		}
	}
	c, _ := engine.NewCoraza(engine.CorazaOptions{HarnessDir: harnessDir})
	engines = append(engines, c)

	fp := engine.Request{Method: "POST", URI: "/api/comments", Headers: []auditlog.Header{
		{Name: "Host", Value: "shop.example"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
		{Name: "User-Agent", Value: "Mozilla/5.0"}, {Name: "Accept", Value: "*/*"}},
		Body: "comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E"}
	rules := []int{941100, 941110, 941160, 941390}
	narrow := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "r", Exclusions: []ir.Exclusion{{
		RuleIDs: rules, Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS", Key: "comment", KeyMatch: ir.MatchExact},
		Scope: ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/comments"}, Methods: []string{"POST"}}, Justification: "j"}}}
	global := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "r", Exclusions: []ir.Exclusion{{
		RuleIDs: rules, Action: ir.RemoveRule, Justification: "j"}}}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	for _, e := range engines {
		t.Run(string(e.Kind()), func(t *testing.T) {
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			r := &validate.Runner{Engine: e, Index: ix, Regression: suite}
			t0 := time.Now()
			vs, err := r.ValidateBatch(ctx, []validate.Case{
				{ID: "narrow", Target: tg, Document: narrow, Requests: []engine.Request{fp}},
				{ID: "global", Target: tg, Document: global, Requests: []engine.Request{fp}},
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vs {
				rg := v.Steps.Regression
				t.Logf("%s: passed=%v regression=%s %v (%s ms)", v.CaseID, v.Passed, rg.Status, rg.Metrics, strconv.FormatFloat(rg.DurationMS, 'f', 0, 64))
			}
			t.Logf("total %v", time.Since(t0).Round(time.Millisecond))
			if st := vs[0].Steps.Regression.Status; st != validate.StatusPass {
				t.Errorf("narrow: regression %s: %s", st, vs[0].Steps.Regression.Detail)
			}
			if st := vs[1].Steps.Regression.Status; st != validate.StatusFail {
				t.Errorf("global: regression %s, want fail", st)
			}
		})
	}
}
