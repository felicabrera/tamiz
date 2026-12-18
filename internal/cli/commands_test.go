package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/internal/target"
)

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := ExecuteWithInput(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

const fixtures = "../auditlog/testdata/"

func TestParseText(t *testing.T) {
	code, out, errOut := run(t, "", "parse", "--format", "text", fixtures+"coraza-json.log")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 events, got %q", out)
	}
	if !strings.Contains(lines[1], "POST /api/comments -> 403 [941100 ARGS:comment") {
		t.Fatalf("unexpected summary %q", lines[1])
	}
}

func TestParseJSONFromStdin(t *testing.T) {
	b, err := os.ReadFile(fixtures + "modsec2-native.log")
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, string(b), "parse")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no events")
	}
}

func TestParseBadFormat(t *testing.T) {
	if code, _, _ := run(t, "", "parse", "--format", "yaml", fixtures+"coraza-json.log"); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestRenderNarrow(t *testing.T) {
	code, out, errOut := run(t, "", "render", "-e", "modsec3", "testdata/comment-narrow.json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"# Before CRS", `SecRule REQUEST_FILENAME "@streq /api/comments" "id:10000,`, "ctl:ruleRemoveTargetById=941390;ARGS:comment"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "# After CRS") || errOut != "" {
		t.Errorf("unexpected output %q / %q", out, errOut)
	}
}

func TestRenderGlobalWarns(t *testing.T) {
	b, err := os.ReadFile("testdata/comment-global.json")
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, string(b), "render", "-e", "coraza", "--format", "json", "-")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(errOut, "warning: remove-rule") || !strings.Contains(errOut, "warning: global-scope") {
		t.Errorf("missing warnings in %q", errOut)
	}
	var o map[string]any
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o["after_crs"].(string), "SecRuleRemoveById 941100") {
		t.Errorf("unexpected %v", o)
	}
}

func TestRenderLintError(t *testing.T) {
	doc := `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[{"rule_ids":[941100],"action":"remove_target","target":{"collection":"ARGS","key":"a,b"},"scope":{"path":{"match":"exact","value":"/x"}},"justification":"j"}]}`
	code, out, errOut := run(t, doc, "render", "-e", "modsec2")
	if code != 1 || out != "" || !strings.Contains(errOut, "error: unsafe-key") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errOut)
	}
}

func TestRenderNeedsEngine(t *testing.T) {
	if code, _, _ := run(t, "", "render", "testdata/comment-narrow.json"); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestParseTarget(t *testing.T) {
	tg, err := parseTarget("nginx/crs-4.25.2/pl2")
	if err != nil {
		t.Fatal(err)
	}
	if tg != (target.Target{Engine: target.ModSec3, CRSVersion: "4.25.2", Paranoia: 2}) {
		t.Fatalf("%+v", tg)
	}
	for _, bad := range []string{"coraza", "coraza/4.25.2/pl1", "coraza/crs-4.25.2/pl5", "coraza/crs-4/pl1", "iis/crs-4.25.2/pl1"} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidateRejectsUnknownEvent(t *testing.T) {
	code, _, errOut := run(t, "", "validate", "-t", "coraza/crs-4.25.2/pl1", "-x", "testdata/comment-narrow.json",
		"--harness", "../../harness", "--event", "nope", fixtures+"coraza-json.log")
	if code != 1 || !strings.Contains(errOut, `no audit log entry with transaction id "nope"`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestValidateRejectsUnpinnedCRS(t *testing.T) {
	code, _, errOut := run(t, "", "validate", "-t", "coraza/crs-4.0.0/pl1", "-x", "testdata/comment-narrow.json",
		"--harness", "../../harness", fixtures+"coraza-json.log")
	if code != 1 || !strings.Contains(errOut, "not pinned") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestCRSFetchRejectsUnpinned(t *testing.T) {
	code, _, errOut := run(t, "", "crs", "fetch", "--harness", "../../harness", "4.0.0")
	if code != 1 || !strings.Contains(errOut, "not pinned") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestReplayInputs(t *testing.T) {
	in := `{"transaction_id":"abc","request":{"method":"GET","uri":"/a?x=1"}}

{"id":"syn-1","request":{"method":"POST","uri":"/b","body":"q=1"}}
{"request":{"method":"GET","uri":"/c"}}
`
	got, err := readReplayInputs([]string{"-"}, strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{got[0].ID, got[1].ID, got[2].ID}
	if ids[0] != "abc" || ids[1] != "syn-1" || ids[2] != "-:4" || got[1].Request.Body != "q=1" {
		t.Fatalf("unexpected inputs %+v", got)
	}
	for _, bad := range []string{`{"request":{"uri":"/"}}`, `not json`, ``} {
		if _, err := readReplayInputs([]string{"-"}, strings.NewReader(bad)); err == nil {
			t.Fatalf("input %q: want an error", bad)
		}
	}
}
