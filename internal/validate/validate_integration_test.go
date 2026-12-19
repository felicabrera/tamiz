//go:build integration

package validate

import (
	"context"
	"encoding/json"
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
	"github.com/felicabrera/tamiz/schemas"
)

const harnessDir = "../../harness"

func setup(t testing.TB, version string) *crs.Index {
	t.Helper()
	pins, err := harness.Load()
	if err != nil {
		t.Fatal(err)
	}
	rels, _ := pins.CRSReleases()
	for _, r := range rels {
		if r.Version != version {
			continue
		}
		dir, err := crs.Fetch(context.Background(), nil, filepath.Join(harnessDir, ".cache", "crs"), r.Version, r.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		ix, err := crs.LoadIndex(dir, r.Version)
		if err != nil {
			t.Fatal(err)
		}
		return ix
	}
	t.Fatalf("CRS %s is not pinned", version)
	return nil
}

func engines(t testing.TB) []engine.Engine {
	t.Helper()
	var out []engine.Engine
	for _, mk := range []func(engine.DockerOptions) (*engine.Docker, error){engine.NewModSec2, engine.NewModSec3} {
		d, err := mk(engine.DockerOptions{HarnessDir: harnessDir})
		if err != nil {
			t.Fatal(err)
		}
		name := "tamiz-harness-" + string(d.Kind()) + "-1"
		if o, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", name).Output(); err != nil || strings.TrimSpace(string(o)) != "true" {
			t.Logf("%s is not running; skipping it", name)
			continue
		}
		out = append(out, d)
	}
	c, err := engine.NewCoraza(engine.CorazaOptions{HarnessDir: harnessDir})
	if err != nil {
		t.Fatal(err)
	}
	return append(out, c)
}

var fpRequest = engine.Request{Method: "POST", URI: "/api/comments",
	Headers: []auditlog.Header{
		{Name: "Host", Value: "shop.example"},
		{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
		{Name: "User-Agent", Value: "Mozilla/5.0 (tamiz harness)"},
		{Name: "Accept", Value: "text/html"},
	},
	Body: "comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E&id=3"}

var xssRules = []int{941100, 941110, 941160, 941390}

func doc(excl ...ir.Exclusion) *ir.Document {
	for i := range excl {
		excl[i].Justification = "test"
	}
	return &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "test", Exclusions: excl}
}

func TestValidateCandidates(t *testing.T) {
	ix := setup(t, "4.25.2")
	argComment := &ir.Target{Collection: "ARGS", Key: "comment", KeyMatch: ir.MatchExact}
	narrowScope := ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/comments"}, Methods: []string{"POST"}}
	cases := []struct {
		id         string
		doc        *ir.Document
		wantPass   bool
		failedStep string
	}{
		{"narrow", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveTarget, Target: argComment, Scope: narrowScope}), true, ""},
		{"host-scoped", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveTarget, Target: argComment,
			Scope: ir.Scope{Host: "shop.example", Path: narrowScope.Path, Methods: narrowScope.Methods}}), true, ""},
		{"wrong-target", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveTarget,
			Target: &ir.Target{Collection: "ARGS", Key: "id", KeyMatch: ir.MatchExact}, Scope: narrowScope}), false, "false_positive_cleared"},
		{"global-rule-removal", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveRule}), false, "security"},
		{"whole-args-collection", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveTarget,
			Target: &ir.Target{Collection: "ARGS"}, Scope: narrowScope}), true, ""},
		{"other-host", doc(ir.Exclusion{RuleIDs: xssRules, Action: ir.RemoveTarget, Target: argComment,
			Scope: ir.Scope{Host: "admin.example", Path: narrowScope.Path}}), false, "false_positive_cleared"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, e := range engines(t) {
		t.Run(string(e.Kind()), func(t *testing.T) {
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			var batch []Case
			for _, c := range cases {
				batch = append(batch, Case{ID: c.id, Target: tg, Document: c.doc, Requests: []engine.Request{fpRequest}})
			}
			r := &Runner{Engine: e, Index: ix}
			t0 := time.Now()
			vs, err := r.ValidateBatch(ctx, batch)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d candidates in %v", len(vs), time.Since(t0).Round(time.Millisecond))
			for i, v := range vs {
				c := cases[i]
				b, _ := json.Marshal(v)
				if err := schemas.Validate(schemas.Verdict, b); err != nil {
					t.Fatalf("%s: verdict does not match the schema: %v", c.id, err)
				}
				t.Logf("%-20s passed=%-5v minimality=%s load=%s cleared=%s security=%s %v %s", c.id, v.Passed, score(v.Steps.Minimality),
					status(v.Steps.Load), status(v.Steps.FalsePositiveCleared), status(v.Steps.Security), metrics(v.Steps.Security), v.Error)
				if v.Error != "" {
					t.Errorf("%s: error %s", c.id, v.Error)
					continue
				}
				if v.Passed != c.wantPass {
					t.Errorf("%s: passed=%v, want %v\n%s", c.id, v.Passed, c.wantPass, b)
				}
				if c.failedStep != "" {
					var st *Step
					switch c.failedStep {
					case "false_positive_cleared":
						st = v.Steps.FalsePositiveCleared
					case "security":
						st = v.Steps.Security
					}
					if st == nil || st.Status != StatusFail {
						t.Errorf("%s: step %s did not fail: %+v", c.id, c.failedStep, st)
					}
				}
			}
		})
	}
}

func status(s *Step) string {
	if s == nil {
		return "-"
	}
	return s.Status
}

func score(s *Step) string {
	if s == nil || s.Score == nil {
		return "-"
	}
	return strconv.FormatFloat(*s.Score, 'f', 2, 64)
}

func metrics(s *Step) map[string]float64 {
	if s == nil {
		return nil
	}
	return s.Metrics
}

// A false positive that blocks on its own (920273 scores 5 at PL4) must not
// make out-of-scope probes look blocked by the attack. When the security step
// compared blocks, the narrow exclusion failed because a cookie payload that
// no rule detects had been blocked by the false positive alone; it now
// compares detections at the injected location. The neutralization of
// matched values is covered by global-rule-removal in TestValidateCandidates.
func TestSecurityWhenTheFalsePositiveBlocksAlone(t *testing.T) {
	ix := setup(t, "4.31.0")
	req := engine.Request{Method: "GET", URI: "/api/assets/0b6c3f5e-2d4a-4c1e-9f7b-8a1d2e3f4a5b/thumbnail?size=thumbnail&c=JPcJDQKIiI%2BXZ3d4eHd%2Fd4dnd3B4CHg%3D",
		Headers: []auditlog.Header{{Name: "Host", Value: "photos.example"}, {Name: "Accept", Value: "image/webp,*/*"}, {Name: "User-Agent", Value: "Mozilla/5.0 (tamiz harness)"}}}
	narrow := doc(ir.Exclusion{RuleIDs: []int{920273}, Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS", Key: "c", KeyMatch: ir.MatchExact},
		Scope: ir.Scope{Path: &ir.PathScope{Match: ir.MatchRegex, Value: "^/api/assets/[0-9a-f-]{36}/thumbnail$"}, Methods: []string{"GET"}}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, e := range engines(t) {
		t.Run(string(e.Kind()), func(t *testing.T) {
			r := &Runner{Engine: e, Index: ix}
			v, err := r.Validate(ctx, Case{ID: "thumbnail", Target: target.Target{Engine: e.Kind(), CRSVersion: "4.31.0", Paranoia: 4}, Document: narrow, Requests: []engine.Request{req}})
			if err != nil {
				t.Fatal(err)
			}
			if !v.Passed {
				b, _ := json.Marshal(v)
				t.Fatalf("narrow exclusion did not pass: %s", b)
			}
			if m := v.Steps.Security.Metrics; m["out_of_scope_probes"] == 0 {
				t.Fatalf("no out-of-scope probe was checked: %v", m)
			}
		})
	}
}
