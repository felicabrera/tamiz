//go:build integration

package cli

import (
	"encoding/json"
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
