//go:build integration

package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The comment XSS false positive from the Coraza fixture: the narrow
// exclusion passes, global removal of the XSS rules fails security and
// regression.
func TestValidateCoraza(t *testing.T) {
	cases := []struct {
		doc  string
		code int
	}{
		{"testdata/comment-narrow.json", 0},
		{"testdata/comment-global.json", 2},
	}
	for _, c := range cases {
		code, out, errOut := run(t, "", "validate", "-t", "coraza/crs-4.25.2/pl1", "-x", c.doc, "--harness", "../../harness",
			"--event", "d1889a52bea5b1878ad425e4", fixtures+"coraza-json.log")
		if code != c.code {
			t.Fatalf("%s: exit %d: %s", c.doc, code, errOut)
		}
		var v struct {
			Passed bool `json:"passed"`
			Steps  map[string]struct {
				Status string `json:"status"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatal(err)
		}
		if v.Passed != (c.code == 0) || !strings.Contains(errOut, "passed=") {
			t.Fatalf("%s: %+v %s", c.doc, v, errOut)
		}
		t.Logf("%s: %s", c.doc, strings.TrimSpace(errOut))
	}
}

// Replaying the fixture's XSS request on plain CRS blocks it with 941100 on
// ARGS:comment, and a benign request passes.
func TestReplayCoraza(t *testing.T) {
	in := `{"id":"fp","request":{"method":"POST","uri":"/api/comments","headers":[{"name":"Host","value":"localhost"},{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E"}}
{"id":"ok","request":{"method":"GET","uri":"/index.html","headers":[{"name":"Host","value":"localhost"},{"name":"Accept","value":"text/html"},{"name":"User-Agent","value":"Mozilla/5.0"}]}}
`
	code, out, errOut := run(t, in, "replay", "-t", "coraza/crs-4.25.2/pl1", "--harness", "../../harness")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 results, got %q", out)
	}
	var fp, ok ReplayResult
	if err := json.Unmarshal([]byte(lines[0]), &fp); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ok); err != nil {
		t.Fatal(err)
	}
	if !fp.Blocked || !slices.Contains(fp.RuleIDs, 941100) {
		t.Fatalf("XSS not blocked: %+v", fp)
	}
	if ok.Blocked || ok.Status != 200 {
		t.Fatalf("benign request blocked: %+v", ok)
	}
}
