package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

func doc(t *testing.T, js string) *ir.Document {
	t.Helper()
	d, err := ir.Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func wrap(excl string) string {
	return `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[` + excl + `]}`
}

func TestRenderGlobalTarget(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[942200,942100],"action":"remove_target","target":{"collection":"ARGS","key":"comment"},"scope":{},"justification":"j"}`))
	out, err := Render(d, Options{Engine: target.ModSec2})
	if err != nil {
		t.Fatal(err)
	}
	want := "SecRuleUpdateTargetById 942100 \"!ARGS:comment\"\nSecRuleUpdateTargetById 942200 \"!ARGS:comment\"\n"
	if out.AfterCRS != want || out.BeforeCRS != "" {
		t.Fatalf("got before=%q after=%q", out.BeforeCRS, out.AfterCRS)
	}
}

func TestRenderGlobalRule(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[920350],"action":"remove_rule","scope":{},"justification":"j"}`))
	out, err := Render(d, Options{Engine: target.Coraza})
	if err != nil {
		t.Fatal(err)
	}
	if out.AfterCRS != "SecRuleRemoveById 920350\n" {
		t.Fatalf("got %q", out.AfterCRS)
	}
	codes := map[string]bool{}
	for _, l := range out.Lints {
		codes[l.Code] = true
	}
	if !codes["global-scope"] || !codes["remove-rule"] {
		t.Errorf("missing warnings: %+v", out.Lints)
	}
}

func TestRenderScopedChain(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[942100],"action":"remove_target","target":{"collection":"ARGS","key":"q"},
	  "scope":{"path":{"match":"prefix","value":"/search"},"methods":["GET","POST"],"host":"Shop.Example"},"justification":"search box"}`))
	out, err := Render(d, Options{Engine: target.ModSec3, IDBase: 20000, Comments: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `# Tamiz exclusion 1: search box
SecRule REQUEST_FILENAME "@beginsWith /search" "id:20000,phase:1,pass,nolog,t:none,chain"
    SecRule REQUEST_METHOD "@rx ^(?:GET|POST)$" "t:none,chain"
    SecRule REQUEST_HEADERS:Host "@streq shop.example" "t:none,t:lowercase,ctl:ruleRemoveTargetById=942100;ARGS:q"
`
	if out.BeforeCRS != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.BeforeCRS, want)
	}
	if len(out.RuleIDs) != 1 || out.RuleIDs[0] != 20000 {
		t.Errorf("rule ids %v", out.RuleIDs)
	}
}

func TestRenderScopedSingleLink(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[932100,932110],"action":"remove_rule","scope":{"path":{"match":"exact","value":"/api/run"}},"justification":"j"}`))
	out, err := Render(d, Options{Engine: target.ModSec2})
	if err != nil {
		t.Fatal(err)
	}
	want := `SecRule REQUEST_FILENAME "@streq /api/run" "id:10000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=932100,ctl:ruleRemoveById=932110"` + "\n"
	if out.BeforeCRS != want {
		t.Fatalf("got %q", out.BeforeCRS)
	}
}

func TestRenderRegexKey(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[942100],"action":"remove_target","target":{"collection":"ARGS","key":"^json\\.","key_match":"regex"},"scope":{"methods":["POST"]},"justification":"j"}`))
	out, err := Render(d, Options{Engine: target.Coraza})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.BeforeCRS, `ctl:ruleRemoveTargetById=942100;ARGS:/^json\./`) {
		t.Fatalf("got %q", out.BeforeCRS)
	}
}

// libmodsecurity 3 ignores a scoped exclusion of XML without the XPath.
func TestRenderXML(t *testing.T) {
	for _, key := range []string{"", `,"key":"/*"`} {
		d := doc(t, wrap(`{"rule_ids":[942100],"action":"remove_target","target":{"collection":"XML"`+key+`},"scope":{"methods":["POST"]},"justification":"j"}`))
		out, err := Render(d, Options{Engine: target.ModSec3})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.BeforeCRS, `ctl:ruleRemoveTargetById=942100;XML:/*"`) || len(out.Lints) != 0 {
			t.Fatalf("key %q: %q %v", key, out.BeforeCRS, out.Lints)
		}
	}
}

func TestLintBlocksUnsafeKeys(t *testing.T) {
	cases := []string{
		`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"a,b"},"scope":{},"justification":"j"}`,
		`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"/x/"},"scope":{},"justification":"j"}`,
		`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"a/b","key_match":"regex"},"scope":{},"justification":"j"}`,
	}
	for _, c := range cases {
		_, err := Render(doc(t, wrap(c)), Options{Engine: target.ModSec2})
		if !errors.Is(err, ErrLint) {
			t.Errorf("%s: expected ErrLint, got %v", c, err)
		}
	}
}

func TestLintPCREOnlyRegexIsErrorOnCoraza(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"^(?!id)","key_match":"regex"},"scope":{},"justification":"j"}`))
	if _, err := Render(d, Options{Engine: target.Coraza}); !errors.Is(err, ErrLint) {
		t.Fatalf("coraza: expected ErrLint, got %v", err)
	}
	out, err := Render(d, Options{Engine: target.ModSec2})
	if err != nil {
		t.Fatalf("modsec2: lookahead should only warn: %v", err)
	}
	if len(out.Lints) == 0 || out.Lints[0].Code != "pcre-only" {
		t.Errorf("lints %+v", out.Lints)
	}
}

func TestLintRegexKeyInCtl(t *testing.T) {
	scoped := doc(t, wrap(`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"^comm","key_match":"regex"},"scope":{"methods":["POST"]},"justification":"j"}`))
	for _, eng := range []target.Engine{target.ModSec2, target.ModSec3} {
		out, err := Render(scoped, Options{Engine: eng})
		if !errors.Is(err, ErrLint) || !hasLint(out, "regex-key-in-ctl") {
			t.Errorf("%s: expected regex-key-in-ctl, got %v %+v", eng, err, out)
		}
	}
	if _, err := Render(scoped, Options{Engine: target.Coraza}); err != nil {
		t.Errorf("coraza applies regex keys in ctl: %v", err)
	}
	global := doc(t, wrap(`{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"^comm","key_match":"regex"},"scope":{},"justification":"j"}`))
	for _, eng := range target.Engines {
		out, err := Render(global, Options{Engine: eng})
		if err != nil || !strings.Contains(out.AfterCRS, `"!ARGS:/^comm/"`) {
			t.Errorf("%s: global regex key: %v %+v", eng, err, out)
		}
	}
}

func hasLint(o *Output, code string) bool {
	if o == nil {
		return false
	}
	for _, l := range o.Lints {
		if l.Code == code {
			return true
		}
	}
	return false
}

func TestNonFalsePositiveRendersNothing(t *testing.T) {
	d := doc(t, `{"schema_version":"0.1.0","decision":"attack","rationale":"r","exclusions":[]}`)
	out, err := Render(d, Options{Engine: target.ModSec2})
	if err != nil || out.BeforeCRS != "" || out.AfterCRS != "" {
		t.Fatalf("got %+v %v", out, err)
	}
}

func TestUnsafeValuesAreRejected(t *testing.T) {
	cases := map[string]string{
		"macro in exact path":    `{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"exact","value":"/a%{REQUEST_URI}"}},"justification":"j"}`,
		"backslash in prefix":    `{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"prefix","value":"/a\\"}},"justification":"j"}`,
		"quote in regex path":    `{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"regex","value":"^/a\""}},"justification":"j"}`,
		"trailing escape regex":  `{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"regex","value":"^/a\\"}},"justification":"j"}`,
		"backslash in exact key": `{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"a\\"},"scope":{},"justification":"j"}`,
		"trailing escape key":    `{"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key":"a\\","key_match":"regex"},"scope":{"methods":["GET"]},"justification":"j"}`,
	}
	for name, c := range cases {
		if _, err := Render(doc(t, wrap(c)), Options{Engine: target.ModSec2}); !errors.Is(err, ErrLint) {
			t.Errorf("%s: expected ErrLint, got %v", name, err)
		}
	}
}

func TestBroadPathWarns(t *testing.T) {
	for _, c := range []string{
		`{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"regex","value":".*"}},"justification":"j"}`,
		`{"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"prefix","value":"/"}},"justification":"j"}`,
	} {
		out, err := Render(doc(t, wrap(c)), Options{Engine: target.ModSec2})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range out.Lints {
			found = found || l.Code == "broad-path"
		}
		if !found {
			t.Errorf("%s: no broad-path warning in %+v", c, out.Lints)
		}
	}
}

func TestCommentCannotContinue(t *testing.T) {
	d := doc(t, wrap(`{"rule_ids":[1],"action":"remove_rule","scope":{"methods":["GET"]},"justification":"ends in a backslash \\"}`))
	out, err := Render(d, Options{Engine: target.ModSec2, Comments: true})
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(out.BeforeCRS, "\n")
	if strings.HasSuffix(first, "\\") {
		t.Fatalf("comment ends in a backslash: %q", first)
	}
}
