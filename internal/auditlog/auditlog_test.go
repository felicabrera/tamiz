package auditlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/schemas"
)

// The fixtures in testdata were written by the harness engines
// (TestCaptureFixtures in internal/engine) for the same three requests: a
// benign GET, an XSS payload in ARGS:comment and an SQLi payload in ARGS:id.
var fixtures = []struct {
	file, format, engine, version string
}{
	{"modsec2-json.log", FormatModSec2JSON, "modsec2", "2.9.16"},
	{"modsec2-native.log", FormatModSec2Native, "modsec2", "2.9.16"},
	{"modsec3-json.log", FormatModSec3JSON, "modsec3", "3.0.18"},
	{"coraza-json.log", FormatCorazaJSON, "coraza", ""},
}

func load(t *testing.T, name string) []*Event {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	evs, perr, err := ReadAll(f, name)
	if err != nil {
		t.Fatal(err)
	}
	if len(perr) > 0 {
		t.Fatalf("parse errors: %v", perr)
	}
	return evs
}

func byPath(evs []*Event, method, path string) *Event {
	for _, e := range evs {
		if e.Request.Method == method && e.Request.Path == path && e.Request.Header("X-Tamiz-Request") != "" {
			return e
		}
	}
	return nil
}

func TestFixtures(t *testing.T) {
	for _, fx := range fixtures {
		t.Run(fx.file, func(t *testing.T) {
			evs := load(t, fx.file)
			if len(evs) < 3 {
				t.Fatalf("want at least 3 events, got %d", len(evs))
			}
			for _, e := range evs {
				if e.Source.Format != fx.format {
					t.Errorf("format %s, want %s", e.Source.Format, fx.format)
				}
				if e.Engine.Name != fx.engine {
					t.Errorf("engine %+v, want %s", e.Engine, fx.engine)
				}
				if fx.version != "" && e.Engine.Version != fx.version {
					t.Errorf("engine version %q, want %s", e.Engine.Version, fx.version)
				}
				if e.TransactionID == "" {
					t.Error("empty transaction id")
				}
				b, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				if err := schemas.Validate(schemas.Event, b); err != nil {
					t.Fatalf("event does not match the schema: %v\n%s", err, b)
				}
			}

			benign := byPath(evs, "GET", "/search")
			if benign == nil {
				t.Fatal("benign request not found")
			}
			if benign.Request.Query != "q=hello+world" {
				t.Errorf("query %q", benign.Request.Query)
			}
			if benign.Response == nil || benign.Response.Status != 200 {
				t.Errorf("benign response %+v", benign.Response)
			}

			var xss, sqli *Event
			for _, e := range evs {
				if e.Request.Path != "/api/comments" {
					continue
				}
				if strings.Contains(e.Request.Body, "script") {
					xss = e
				} else {
					sqli = e
				}
			}
			if xss == nil || sqli == nil {
				t.Fatal("POST requests not found")
			}
			if xss.CRSVersion != "4.25.2" && fx.engine != "coraza" {
				t.Errorf("crs version %q", xss.CRSVersion)
			}
			if xss.Response == nil || xss.Response.Status != 403 {
				t.Errorf("xss response %+v", xss.Response)
			}
			ids := xss.RuleIDs()
			for _, want := range []int{941100, 941110, 949110} {
				if !slices.Contains(ids, want) {
					t.Errorf("xss: rule %d not in %v", want, ids)
				}
			}
			for _, m := range xss.Matches {
				if m.RuleID == 941110 {
					if m.Target != "ARGS:comment" {
						t.Errorf("941110 target %q", m.Target)
					}
					if m.ParanoiaLevel != 1 {
						t.Errorf("941110 paranoia %d", m.ParanoiaLevel)
					}
					if m.Severity != "CRITICAL" {
						t.Errorf("941110 severity %q", m.Severity)
					}
				}
			}
			found := false
			for _, m := range sqli.Matches {
				found = found || (strings.HasPrefix(m.Target, "ARGS:id") && m.RuleID >= 942000 && m.RuleID < 943000)
			}
			if !found {
				t.Errorf("sqli: no 942xxx match on ARGS:id in %+v", sqli.Matches)
			}
		})
	}
}

func TestParseMessageLine(t *testing.T) {
	m, ok := parseMessageLine(`Warning. Pattern match "a \"b\"" at REQUEST_HEADERS:User-Agent. [file "/crs/x.conf"] [line "10"] [id "913100"] [msg "Found User-Agent"] [data "Matched Data: nikto found within REQUEST_HEADERS:User-Agent: nikto/2.5"] [severity "CRITICAL"] [tag "paranoia-level/1"]`)
	if !ok {
		t.Fatal("not parsed")
	}
	if m.RuleID != 913100 || m.Line != 10 || m.Target != "REQUEST_HEADERS:User-Agent" || m.MatchedValue != "nikto/2.5" || m.ParanoiaLevel != 1 {
		t.Fatalf("%+v", m)
	}
	if _, ok := parseMessageLine("Warning. no id here"); ok {
		t.Fatal("line without id accepted")
	}
}

// ModSecurity 2 words @validateByteRange matches without "at" or a
// "found within" data field (seen with CRS 920273).
func TestByteRangeTarget(t *testing.T) {
	m, ok := parseMessageLine(`Warning. Found 2 byte(s) in ARGS:c outside range: 38,44-46,48-58,61,65-90,95,97-122. [file "/crs/x.conf"] [line "1"] [id "920273"] [data "ARGS:c=a b"] [severity "CRITICAL"]`)
	if !ok || m.Target != "ARGS:c" {
		t.Fatalf("%+v", m)
	}
}

// ModSecurity 2 words negated operators (911100 with !@within) as "Match of
// ... against VAR required".
func TestNegatedOperatorTarget(t *testing.T) {
	m, ok := parseMessageLine(`Warning. Match of "within %{tx.allowed_methods}" against "REQUEST_METHOD" required. [file "/crs/x.conf"] [line "1"] [id "911100"] [data "DELETE"] [severity "CRITICAL"]`)
	if !ok || m.Target != "REQUEST_METHOD" {
		t.Fatalf("%+v", m)
	}
}

func TestTruncatedNativeEntry(t *testing.T) {
	in := "--abc-A--\n[18/Dec/2026:22:37:03 +0000] X 1.2.3.4 1 5.6.7.8 80\n--abc-B--\nGET / HTTP/1.1\n"
	evs, perr, err := ReadAll(strings.NewReader(in), "x")
	if err != nil || len(evs) != 0 || len(perr) != 1 {
		t.Fatalf("evs=%d perr=%v err=%v", len(evs), perr, err)
	}
}

func TestBadJSONLineIsSkipped(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "modsec3-json.log"))
	if err != nil {
		t.Fatal(err)
	}
	in := "{not json\n" + string(b)
	evs, perr, err := ReadAll(strings.NewReader(in), "x")
	if err != nil || len(perr) != 1 || len(evs) == 0 {
		t.Fatalf("evs=%d perr=%v err=%v", len(evs), perr, err)
	}
}
