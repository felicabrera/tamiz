//go:build integration

package engine

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/felicabrera/tamiz/harness"
	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
)

var updateFixtures = flag.Bool("update-fixtures", false, "copy the harness audit logs into internal/auditlog/testdata")

const harnessDir = "../../harness"

func ensureCRS(t *testing.T) {
	t.Helper()
	pins, err := harness.Load()
	if err != nil {
		t.Fatal(err)
	}
	rels, err := pins.CRSReleases()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rels {
		if _, err := crs.Fetch(context.Background(), nil, filepath.Join(harnessDir, ".cache", "crs"), r.Version, r.SHA256); err != nil {
			t.Fatal(err)
		}
	}
}

func running(container string) bool {
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", container).Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func engines(t *testing.T) []Engine {
	t.Helper()
	var out []Engine
	for _, mk := range []func(DockerOptions) (*Docker, error){NewModSec2, NewModSec3} {
		d, err := mk(DockerOptions{HarnessDir: harnessDir})
		if err != nil {
			t.Fatal(err)
		}
		if !running(d.container) {
			t.Logf("%s is not running; start it with make harness-up", d.container)
			continue
		}
		out = append(out, d)
	}
	c, err := NewCoraza(CorazaOptions{HarnessDir: harnessDir, AuditLog: true})
	if err != nil {
		t.Fatal(err)
	}
	return append(out, c)
}

var (
	xssComment = Request{Method: "POST", URI: "/api/comments",
		Headers: []auditlog.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}, {Name: "User-Agent", Value: "tamiz-harness"}, {Name: "Accept", Value: "*/*"}},
		Body:    "comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E&id=3"}
	sqliOtherParam = Request{Method: "POST", URI: "/api/comments",
		Headers: []auditlog.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}, {Name: "User-Agent", Value: "tamiz-harness"}, {Name: "Accept", Value: "*/*"}},
		Body:    "comment=hello&id=1%27%20union%20select%20password%20from%20users--"}
	benign = Request{Method: "GET", URI: "/search?q=hello+world", Headers: []auditlog.Header{{Name: "User-Agent", Value: "tamiz-harness"}, {Name: "Accept", Value: "*/*"}}}
)

func TestExclusionRoundTrip(t *testing.T) {
	ensureCRS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	for _, e := range engines(t) {
		t.Run(string(e.Kind()), func(t *testing.T) {
			v, err := e.Versions(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("versions %v", v)
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			mustLoad(ctx, t, e, Load{Slot: 0, Target: tg})

			base := send(ctx, t, e, 0, xssComment)
			if !base.Blocked {
				t.Fatalf("baseline: XSS comment not blocked (status %d)", base.Status)
			}
			if base.Event == nil {
				t.Fatal("baseline: no audit event found")
			}
			var ids []int
			for _, m := range base.Event.Matches {
				if m.Target == "ARGS:comment" && !slices.Contains(ids, m.RuleID) {
					ids = append(ids, m.RuleID)
				}
			}
			if len(ids) == 0 {
				t.Fatalf("baseline: no match on ARGS:comment in %+v", base.Event.Matches)
			}
			t.Logf("rules on ARGS:comment: %v", ids)

			doc := &ir.Document{SchemaVersion: ir.SchemaVersion, Decision: ir.FalsePositive, Rationale: "test", Exclusions: []ir.Exclusion{{
				RuleIDs: ids, Action: ir.RemoveTarget,
				Target:        &ir.Target{Collection: "ARGS", Key: "comment", KeyMatch: ir.MatchExact},
				Scope:         ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/comments"}, Methods: []string{"POST"}},
				Justification: "comment field accepts markup",
			}}}
			out, err := render.Render(doc, render.Options{Engine: e.Kind()})
			if err != nil {
				t.Fatal(err)
			}
			mustLoad(ctx, t, e, Load{Slot: 1, Target: tg, BeforeCRS: out.BeforeCRS, AfterCRS: out.AfterCRS})

			if r := send(ctx, t, e, 1, xssComment); r.Blocked {
				t.Errorf("excluded slot still blocks the comment; rules %v", r.RuleIDs())
			}
			if r := send(ctx, t, e, 1, sqliOtherParam); !r.Blocked {
				t.Errorf("excluded slot no longer blocks SQLi in id (status %d)", r.Status)
			}
			if r := send(ctx, t, e, 0, xssComment); !r.Blocked {
				t.Errorf("slot isolation: baseline slot stopped blocking after slot 1 loaded")
			}
			if r := send(ctx, t, e, 0, benign); r.Blocked {
				t.Errorf("benign request blocked; rules %v", r.RuleIDs())
			}
		})
	}
}

func TestBrokenConfigIsReported(t *testing.T) {
	ensureCRS(t)
	ctx := context.Background()
	for _, e := range engines(t) {
		t.Run(string(e.Kind()), func(t *testing.T) {
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			errs, err := e.Load(ctx, []Load{
				{Slot: 2, Target: tg, AfterCRS: "SecRuleUpdateTargetById 942100 \"!ARGS:a\" junk extra\nSecNotADirective On\n"},
				{Slot: 3, Target: tg},
			})
			if err != nil {
				t.Fatal(err)
			}
			if errs[0] == nil {
				t.Error("broken config loaded without error")
			} else {
				t.Logf("slot 2: %v", errs[0])
			}
			if errs[1] != nil {
				t.Errorf("valid slot failed next to a broken one: %v", errs[1])
			}
		})
	}
}

// TestCaptureFixtures writes real audit logs for the parser tests. Run with
// -update-fixtures after an engine or CRS upgrade.
func TestCaptureFixtures(t *testing.T) {
	if !*updateFixtures {
		t.Skip("run with -update-fixtures")
	}
	ensureCRS(t)
	ctx := context.Background()
	dst := "../auditlog/testdata"
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	type capture struct {
		format, name string
	}
	for _, e := range engines(t) {
		caps := []capture{{"JSON", string(e.Kind()) + "-json.log"}}
		if e.Kind() == target.ModSec2 {
			caps = append(caps, capture{"Native", "modsec2-native.log"})
		}
		for i, c := range caps {
			n := 4 + i
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			mustLoad(ctx, t, e, Load{Slot: n, Target: tg, AuditFormat: c.format})
			for _, r := range []Request{benign, xssComment, sqliOtherParam} {
				send(ctx, t, e, n, r)
			}
			src := filepath.Join(harnessDir, "run", string(e.Kind()), "slot-"+string(rune('0'+n)), "audit.log")
			b, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			// Coraza runs on the host and logs host paths; write the
			// container path instead so fixtures do not depend on the machine.
			absCache, _ := filepath.Abs(filepath.Join(harnessDir, ".cache", "crs"))
			b = []byte(strings.ReplaceAll(string(b), absCache, "/tamiz/crs"))
			if err := os.WriteFile(filepath.Join(dst, c.name), b, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Logf("wrote %s (%d bytes)", c.name, len(b))
		}
	}
}

func mustLoad(ctx context.Context, t *testing.T, e Engine, l Load) {
	t.Helper()
	errs, err := e.Load(ctx, []Load{l})
	if err != nil {
		t.Fatal(err)
	}
	if errs[0] != nil {
		t.Fatal(errs[0])
	}
}

func send(ctx context.Context, t *testing.T, e Engine, n int, r Request) *Result {
	t.Helper()
	r.ID = NewID()
	res, err := e.Send(ctx, n, r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Pins the engine behavior behind the regex-key-in-ctl lint: a regex target in
// ctl:ruleRemoveTargetById is rejected by libmodsecurity 3.0.18, accepted
// without effect by ModSecurity 2.9.16 and applied by Coraza 3.8.2. If a pin
// update changes this, the lint in internal/render must change with it.
func TestRegexKeyInCtl(t *testing.T) {
	ensureCRS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ctl := ""
	for i, id := range []int{941100, 941110, 941160, 941390} {
		if i > 0 {
			ctl += ","
		}
		ctl += fmt.Sprintf("ctl:ruleRemoveTargetById=%d;ARGS:/^comm/", id)
	}
	before := `SecRule REQUEST_FILENAME "@streq /api/comments" "id:10000,phase:1,pass,nolog,t:none,` + ctl + `"` + "\n"
	for _, e := range engines(t) {
		t.Run(string(e.Kind()), func(t *testing.T) {
			tg := target.Target{Engine: e.Kind(), CRSVersion: "4.25.2", Paranoia: 1}
			errs, err := e.Load(ctx, []Load{{Slot: 1, Target: tg, BeforeCRS: before}})
			if err != nil {
				t.Fatal(err)
			}
			switch e.Kind() {
			case target.ModSec3:
				if errs[0] == nil {
					t.Fatal("libmodsecurity now loads a regex target in ctl; revisit the regex-key-in-ctl lint")
				}
			case target.ModSec2:
				if errs[0] != nil {
					t.Fatal(errs[0])
				}
				if r := send(ctx, t, e, 1, xssComment); !r.Blocked {
					t.Fatal("ModSecurity 2 now applies a regex target in ctl; revisit the regex-key-in-ctl lint")
				}
			case target.Coraza:
				if errs[0] != nil {
					t.Fatal(errs[0])
				}
				if r := send(ctx, t, e, 1, xssComment); r.Blocked {
					t.Fatalf("Coraza no longer applies a regex target in ctl: rules %v", r.RuleIDs())
				}
			}
		})
	}
}
