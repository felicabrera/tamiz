package analyze

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

func testEvent(t *testing.T) *auditlog.Event {
	t.Helper()
	b, err := os.ReadFile("testdata/event.json")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer("LONG_HEADER", strings.Repeat("h\u00e9", 600), "LONG_BODY", strings.Repeat("b\u00f3", 2100), "LONG_VALUE", strings.Repeat("v", 301)).Replace(string(b))
	var e auditlog.Event
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

// The same file is checked by python/tamizbench/tests/test_prompt.py.
func TestPromptMatchesTheSharedFile(t *testing.T) {
	sys, err := SystemPrompt()
	if err != nil {
		t.Fatal(err)
	}
	tg := target.Target{Engine: target.ModSec3, CRSVersion: "4.25.2", Paranoia: 2}
	got := strings.Join([]string{PromptVersion, sys, CasePrompt(testEvent(t), tg, "3.0.18")}, "\n")
	want, err := os.ReadFile("testdata/prompt.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the prompt differs from testdata/prompt.txt:\n%s", got)
	}
}

type fakeModel func(user string) (string, error)

func (f fakeModel) Chat(_ context.Context, _, user string) (string, error) { return f(user) }

func answer(rule, path, host string) string {
	return `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[{"rule_ids":[` + rule +
		`],"action":"remove_target","target":{"collection":"ARGS","key":"json.text"},"scope":{` + path +
		`"methods":["POST"],"host":"` + host + `"},"justification":"j"}]}`
}

func TestAnalyzeChecksTheAnswer(t *testing.T) {
	good := `"path":{"match":"regex","value":"^/api/notes/[0-9]+$"},`
	for _, c := range []struct{ name, answer, status, reason string }{
		{"good", "<think>{}</think>```json\n" + answer("942100", good, "app.example") + "\n```", StatusSuggested, ""},
		{"host with port", answer("942100", good, "app.example:8443"), StatusSuggested, ""},
		{"rule that did not match", answer("941100", good, "app.example"), StatusRejected, "did not match"},
		{"scoring rule", answer("949110", good, "app.example"), StatusRejected, "did not match"},
		{"no path", answer("942100", "", "app.example"), StatusRejected, "no path scope"},
		{"other path", answer("942100", `"path":{"match":"exact","value":"/admin"},`, "app.example"), StatusRejected, "path scope"},
		{"other host", answer("942100", good, "other.example"), StatusRejected, "host scope"},
		{"any path", answer("942100", `"path":{"match":"prefix","value":"/"},`, "app.example"), StatusRejected, "too broad"},
		{"any path, regex", answer("942100", `"path":{"match":"regex","value":".*"},`, "app.example"), StatusRejected, "not anchored"},
		{"open segment", answer("942100", `"path":{"match":"regex","value":"^/api/[^/]+/[0-9]+$"},`, "app.example"), StatusRejected, "is open"},
		{"alternation", answer("942100", `"path":{"match":"regex","value":"^/api/notes/[0-9]+|/x/y/z$"},`, "app.example"), StatusRejected, "segments"},
		{"alternation in the last segment", answer("942100", `"path":{"match":"regex","value":"^/api/notes/[0-9]+|.*$"},`, "app.example"), StatusRejected, "is open"},
		{"group", answer("942100", `"path":{"match":"regex","value":"^/api/notes/(42|.+)$"},`, "app.example"), StatusRejected, "is open"},
		{"negated class", answer("942100", `"path":{"match":"regex","value":"^/api/notes/[^x]+$"},`, "app.example"), StatusRejected, "is open"},
		{"optional", answer("942100", `"path":{"match":"regex","value":"^/api/notes?/[0-9]+$"},`, "app.example"), StatusRejected, "is open"},
		{"cut segment", answer("942100", `"path":{"match":"prefix","value":"/api/no"},`, "app.example"), StatusRejected, "too broad"},
		{"key alternation", strings.Replace(answer("942100", good, "app.example"), `"key":"json.text"`, `"key":"^json\\.text|a.*$","key_match":"regex"`, 1), StatusRejected, "that target"},
		{"digits", answer("942100", `"path":{"match":"regex","value":"^/api/notes/\\d+$"},`, "app.example"), StatusSuggested, ""},
		{"identifier segment", answer("942100", `"path":{"match":"regex","value":"^/api/notes/[^/]+$"},`, "app.example"), StatusSuggested, ""},
		{"short prefix", answer("942100", `"path":{"match":"prefix","value":"/api/"},`, "app.example"), StatusRejected, "too broad"},
		{"prefix", answer("942100", `"path":{"match":"prefix","value":"/api/notes/"},`, "app.example"), StatusSuggested, ""},
		{"whole collection", strings.Replace(answer("942100", good, "app.example"), `,"key":"json.text"`, "", 1), StatusRejected, "that target"},
		{"open key", strings.Replace(answer("942100", good, "app.example"), `"key":"json.text"`, `"key":"^.*$","key_match":"regex"`, 1), StatusRejected, "that target"},
		{"other target", strings.Replace(answer("942100", good, "app.example"), "json.text", "json.other", 1), StatusRejected, "that target"},
		{"whole rule with a target", strings.Replace(answer("942100", good, "app.example"), `"remove_target","target":{"collection":"ARGS","key":"json.text"}`, `"remove_rule"`, 1), StatusRejected, "can be excluded instead"},
		{"whole method rule", strings.Replace(answer("911100", good, "app.example"), `"remove_target","target":{"collection":"ARGS","key":"json.text"}`, `"remove_rule"`, 1), StatusSuggested, ""},
		{"not JSON", "I think it is fine", StatusRejected, "no JSON"},
		{"not the schema", `{"decision":"false_positive"}`, StatusRejected, "invalid answer"},
		{"attack", `{"schema_version":"0.1.0","decision":"attack","rationale":"r","exclusions":[]}`, StatusNoExclusion, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &Analyzer{Model: fakeModel(func(string) (string, error) { return c.answer, nil })}
			s := a.Analyze(t.Context(), NewCluster(testEvent(t)))
			if s.Status != c.status || !strings.Contains(s.Reason, c.reason) {
				t.Fatalf("status %s, reason %q; want %s, %q", s.Status, s.Reason, c.status, c.reason)
			}
			if (s.Rendered != nil) != (c.status == StatusSuggested) {
				t.Errorf("rendered = %v with status %s", s.Rendered, s.Status)
			}
			if s.Target != "modsec3/crs-4.25.2/pl2" {
				t.Errorf("target = %s", s.Target)
			}
		})
	}
}

func TestSameTargetPatterns(t *testing.T) {
	for k, want := range map[string]bool{
		`^json\.items\.[0-9]+\.text$`: true, `^json\.items\.\d+\.text$`: true,
		`^json.items.[0-9]+.text$`: false, `json\.items\.[0-9]+\.text`: false, `^json\..*$`: false,
		`^json\.items\.\D+\.text$`: false, `^\D+$`: false, `^JSON\.items\.[0-9]+\.text$`: true,
	} {
		tg := &ir.Target{Collection: "ARGS", Key: k, KeyMatch: ir.MatchRegex}
		if got := sameTarget(tg, "ARGS_POST", "json.items.12.text"); got != want {
			t.Errorf("%s: %v", k, got)
		}
	}
}

func TestCheckPathIdentifiers(t *testing.T) {
	uuid := "/u/4b8dc809-3b96-4378-a52d-f04f6fb3864c/x"
	for _, c := range []struct {
		re, path string
		want     bool
	}{
		{`^/u/[0-9a-f-]+/x$`, uuid, true},
		{`^/u/[0-9a-f-]{36}/x$`, uuid, true},
		{`^/u/[0-9a-fA-F-]{36}/x$`, uuid, true},
		{`^/u/[^/]+/x$`, uuid, true},
		{`^/s/laptop-[0-9]+$`, "/s/laptop-40", true},
		{`^/s/[a-z0-9-]+$`, "/s/laptop-40", true},
		{`^/s/[a-z0-9-]+$`, "/s/admin", false},
		{`^/api/[^/]+/users$`, "/api/v1/users", false},
		{`^/files/README\.md$`, "/files/README.md", true},
		{`^/files/README.md$`, "/files/README.md", false},
	} {
		err := checkPath(&ir.PathScope{Match: ir.MatchRegex, Value: c.re}, c.path)
		if (err == nil) != c.want {
			t.Errorf("%s on %s: %v", c.re, c.path, err)
		}
	}
}

func TestCheckPathPrefix(t *testing.T) {
	for _, c := range []struct {
		prefix, path string
		want         bool
	}{
		{"/", "/", false}, {"/", "/a", false}, {"/a", "/a", false}, {"/a/", "/a/b", true}, {"/a/", "/a/b/c", false},
	} {
		if err := checkPath(&ir.PathScope{Match: ir.MatchPrefix, Value: c.prefix}, c.path); (err == nil) != c.want {
			t.Errorf("%s on %s: %v", c.prefix, c.path, err)
		}
	}
}

func TestTargetsThatTheLogDoesNotName(t *testing.T) {
	e := testEvent(t)
	path := `"path":{"match":"exact","value":"/api/notes/42"},`
	for i := range e.Matches {
		if e.Matches[i].RuleID == 942100 {
			e.Matches[i].Target = "TX:1"
		}
	}
	a := &Analyzer{Model: fakeModel(func(string) (string, error) { return answer("942100", path, "app.example"), nil })}
	if s := a.Analyze(t.Context(), NewCluster(e)); s.Status != StatusSuggested || len(s.Unverified) != 1 {
		t.Errorf("only a TX variable: %s, %v, %s", s.Status, s.Unverified, s.Reason)
	}
	e.Matches = append(e.Matches, auditlog.Match{RuleID: 942100, Target: "ARGS:other"})
	if s := a.Analyze(t.Context(), NewCluster(e)); s.Status != StatusRejected {
		t.Errorf("a named target that differs: %s", s.Status)
	}
}

func TestGroup(t *testing.T) {
	a, b, other := testEvent(t), testEvent(t), testEvent(t)
	b.TransactionID, b.Request.Path = "tx-2", "/api/notes/77"
	other.Request.Method = "PUT"
	quiet := testEvent(t)
	quiet.Matches = quiet.Matches[:1]
	got := Group([]*auditlog.Event{other, a, b, quiet})
	if len(got) != 2 || got[0].Count != 2 || got[0].Path != "/api/notes/{n}" || got[1].Method != "PUT" {
		t.Fatalf("clusters: %+v", got)
	}
	if !Blocked(a) || Blocked(quiet) {
		t.Error("only a request over the threshold counts as blocked")
	}
}

func TestIsLocal(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1:8080/v1": true, "http://localhost/v1": true, "http://[::1]:1/v1": true,
		"http://10.0.0.5/v1": false, "https://api.example.com/v1": false, "http://127.0.0.1.example.com/v1": false,
		"http://localhost@evil.example/v1": false,
	} {
		if got, err := IsLocal(u); err != nil || got != want {
			t.Errorf("IsLocal(%s) = %v, %v", u, got, err)
		}
	}
	for _, u := range []string{"file:///etc/passwd", "127.0.0.1:8080", ""} {
		if _, err := IsLocal(u); err == nil {
			t.Errorf("IsLocal(%q) accepted", u)
		}
	}
}

func TestClient(t *testing.T) {
	reply := `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["model"] != "m" {
			t.Errorf("body %v, %v", body, err)
		}
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("request %s %v", r.URL.Path, r.Header)
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL + "/v1/", Model: "m", APIKey: "k", MaxTokens: 9, HTTP: srv.Client()}
	if got, err := c.Chat(t.Context(), "s", "u"); err != nil || got != "ok" {
		t.Fatalf("Chat = %q, %v", got, err)
	}
	reply = `{"choices":[{"message":{"content":"{"},"finish_reason":"length"}]}`
	if _, err := c.Chat(t.Context(), "s", "u"); err == nil {
		t.Error("a cut answer was accepted")
	}
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the prompt followed a redirect")
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	r := &Client{URL: redirect.URL, Model: "m", MaxTokens: 9, HTTP: NewHTTPClient(5 * time.Second)}
	if _, err := r.Chat(t.Context(), "s", "u"); err == nil {
		t.Error("a redirect was accepted")
	}
	code = http.StatusInternalServerError
	if _, err := c.Chat(t.Context(), "s", "u"); err == nil {
		t.Error("a server error was accepted")
	}
}

func TestFollowDropsWhenTheModelIsSlow(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	a := &Analyzer{Model: fakeModel(func(string) (string, error) {
		started <- struct{}{}
		<-release
		return "", errors.New("no answer")
	})}
	ev := func(path string) *auditlog.Event {
		e := testEvent(t)
		e.Request.Path = path
		return e
	}
	// /a is being analyzed, /b waits in the queue, /c finds it full.
	steps := []string{"/a", "/a", "/b", "/c"}
	i := 0
	next := func() (*auditlog.Event, error) {
		if i == 1 {
			<-started
		}
		if i == len(steps) {
			close(release)
			return nil, io.EOF
		}
		i++
		return ev(steps[i-1]), nil
	}
	var out int
	st, err := a.Follow(t.Context(), next, Blocked, 1, func(*Suggestion) error { out++; return nil })
	if err != nil || out != 2 || st != (Stats{Events: 4, Known: 1, Dropped: 1, Analyzed: 2}) {
		t.Fatalf("stats %+v, %d results, %v", st, out, err)
	}
}

func TestTailReaderFollowsRotation(t *testing.T) {
	name := filepath.Join(t.TempDir(), "audit.log")
	write := func(flag int, s string) {
		f, err := os.OpenFile(name, flag|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	write(os.O_APPEND, "old\n")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := NewTailReader(ctx, name, true, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	expect := func(want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(r, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v; want %q", buf, err, want)
		}
	}
	write(os.O_APPEND, "one two three\n")
	expect("one two three\n")
	if err := os.Rename(name, name+".1"); err != nil {
		t.Fatal(err)
	}
	write(os.O_APPEND, "rotated\n")
	expect("rotated\n")
	write(os.O_TRUNC, "cut\n")
	expect("cut\n")
	cancel()
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("after cancel: %v", err)
	}
}

func TestAlign(t *testing.T) {
	path := &ir.PathScope{Match: ir.MatchExact, Value: "/a"}
	on := func(key string, ids ...int) ir.Exclusion {
		return ir.Exclusion{RuleIDs: ids, Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS", Key: key}, Scope: ir.Scope{Path: path}}
	}
	var matches []auditlog.Match
	add := func(target string, ids ...int) {
		for _, id := range ids {
			matches = append(matches, auditlog.Match{RuleID: id, Target: target})
		}
	}
	add("ARGS:a", 942100, 942110, 942120)
	add("ARGS:b", 941100)
	add("TX:1", 942130)
	add("ARGS:long", 930100, 930110, 930120, 930130, 931100, 931110, 931120, 931130, 932100)
	c := NewCluster(&auditlog.Event{Matches: matches})
	rules := func(d *ir.Document) (out []string) {
		for _, e := range d.Exclusions {
			key := ""
			if e.Target != nil {
				key = e.Target.Key
			}
			out = append(out, fmt.Sprint(key, e.RuleIDs))
		}
		return out
	}
	whole := ir.Exclusion{RuleIDs: []int{911100}, Action: ir.RemoveRule, Scope: ir.Scope{Path: path}}
	for _, tc := range []struct {
		name    string
		in      []ir.Exclusion
		want    []string
		changed bool
	}{
		{"right already", []ir.Exclusion{on("a", 942110, 942100, 942120)}, []string{"a[942110 942100 942120]"}, false},
		{"missing and misplaced rules", []ir.Exclusion{on("a", 942100, 941100), on("b", 941100, 942110)}, []string{"a[942100 942110 942120]", "b[941100]"}, true},
		{"another field is never added", []ir.Exclusion{on("a", 942100)}, []string{"a[942100 942110 942120]"}, true},
		{"split over two exclusions", []ir.Exclusion{on("a", 942100), on("a", 942110, 942120)}, []string{"a[942100]", "a[942110 942120]"}, false},
		{"rule without a target in the log", []ir.Exclusion{on("a", 942100, 942130)}, []string{"a[942100 942110 942120 942130]"}, true},
		{"rule that did not match stays", []ir.Exclusion{on("a", 942100, 999999)}, []string{"a[942100 942110 942120 999999]"}, true},
		{"no right rule", []ir.Exclusion{on("a", 941100)}, []string{"a[941100]"}, false},
		{"unknown field", []ir.Exclusion{on("zz", 942100)}, []string{"zz[942100]"}, false},
		{"more than eight rules", []ir.Exclusion{whole, on("long", 930100)}, []string{"[911100]", "long[930100 930110 930120 930130 931100 931110 931120 931130]", "long[932100]"}, true},
	} {
		d := &ir.Document{Exclusions: tc.in}
		if got := Align(d, c); got != tc.changed || !slices.Equal(rules(d), tc.want) {
			t.Errorf("%s: changed %v, got %v; want %v, %v", tc.name, got, rules(d), tc.changed, tc.want)
		}
	}
	got := Uncovered(&ir.Document{Exclusions: []ir.Exclusion{on("a", 942100, 942110, 942120)}}, c)
	if want := []string{"ARGS:b", "ARGS:long"}; !slices.Equal(got, want) {
		t.Errorf("Uncovered = %v, want %v", got, want)
	}
}
