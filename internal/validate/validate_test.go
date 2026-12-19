package validate

import (
	"math"
	"testing"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestMinimality(t *testing.T) {
	narrow := ir.Exclusion{RuleIDs: []int{942100}, Action: ir.RemoveTarget,
		Target: &ir.Target{Collection: "ARGS", Key: "q", KeyMatch: ir.MatchExact},
		Scope:  ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/s"}, Methods: []string{"GET"}}}
	if got := ExclusionMinimality(narrow); !near(got, 1) {
		t.Errorf("narrow %v", got)
	}
	broad := ir.Exclusion{RuleIDs: []int{1, 2, 3}, Action: ir.RemoveRule}
	// 1 - 0.35 global - 0.35 remove_rule - 0.05 no method - 0.10 two extra ids
	if got := ExclusionMinimality(broad); !near(got, 0.15) {
		t.Errorf("broad %v", got)
	}
	worst := ir.Exclusion{RuleIDs: make([]int, 8), Action: ir.RemoveRule}
	if got := ExclusionMinimality(worst); got != 0 {
		t.Errorf("floor %v", got)
	}
	d := &ir.Document{Exclusions: []ir.Exclusion{narrow, broad}}
	if got := Minimality(d); !near(got, 0.15) {
		t.Errorf("document %v", got)
	}
}

func TestOtherPathAndMethod(t *testing.T) {
	if _, ok := otherPath(ir.Scope{}); ok {
		t.Error("global scope has no other path")
	}
	if p, ok := otherPath(ir.Scope{Path: &ir.PathScope{Match: ir.MatchPrefix, Value: "/api"}}); !ok || p != outOfScopePath {
		t.Error("prefix /api")
	}
	if _, ok := otherPath(ir.Scope{Path: &ir.PathScope{Match: ir.MatchPrefix, Value: "/"}}); ok {
		t.Error("prefix / covers the probe path")
	}
	if _, ok := otherPath(ir.Scope{Path: &ir.PathScope{Match: ir.MatchRegex, Value: "^/tamiz"}}); ok {
		t.Error("regex covering the probe path")
	}
	if m, ok := otherMethod(ir.Scope{Methods: []string{"GET"}}); !ok || m != "POST" {
		t.Errorf("method %s", m)
	}
	if _, ok := otherMethod(ir.Scope{}); ok {
		t.Error("no methods means all methods")
	}
}

func TestSiblingOf(t *testing.T) {
	loc := Location{"ARGS", "q"}
	exact := ir.Exclusion{Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS", Key: "q", KeyMatch: ir.MatchExact}}
	if s, ok := siblingOf(exact, loc); !ok || s.Key != siblingNames[0] {
		t.Errorf("%v %v", s, ok)
	}
	re := ir.Exclusion{Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS", Key: "^tamiz", KeyMatch: ir.MatchRegex}}
	if s, ok := siblingOf(re, loc); !ok || s.Key != siblingNames[1] {
		t.Errorf("regex sibling %v %v", s, ok)
	}
	whole := ir.Exclusion{Action: ir.RemoveTarget, Target: &ir.Target{Collection: "ARGS"}}
	if _, ok := siblingOf(whole, loc); ok {
		t.Error("a whole collection has no sibling")
	}
}

func TestProbesCoverScopes(t *testing.T) {
	req := engine.Request{Method: "POST", URI: "/api/comments",
		Headers: []auditlog.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}, Body: "comment=hi"}
	e := ir.Exclusion{RuleIDs: []int{941100}, Action: ir.RemoveTarget,
		Target: &ir.Target{Collection: "ARGS", Key: "comment", KeyMatch: ir.MatchExact},
		Scope:  ir.Scope{Path: &ir.PathScope{Match: ir.MatchExact, Value: "/api/comments"}, Methods: []string{"POST"}}}
	r := &Runner{Corpus: Corpus{"attack-sqli": {"1 or 1=1"}, "attack-xss": {"<x>"}, "attack-rce": {";id"}}}
	p := &pending{c: Case{Document: &ir.Document{Exclusions: []ir.Exclusion{e}}, Requests: []engine.Request{req}}}
	got := map[string]int{}
	for _, pr := range r.probes(p, []*engine.Result{{}}) {
		got[pr.kind]++
	}
	for _, k := range []string{"in_scope", "sibling", "other_collection", "other_path", "other_method"} {
		if got[k] != 3 {
			t.Errorf("%s probes: %d (all %v)", k, got[k], got)
		}
	}
}

func TestPassedFailsClosed(t *testing.T) {
	pass := &Step{Status: StatusPass}
	skip := &Step{Status: StatusSkipped}
	fail := &Step{Status: StatusFail}
	cases := []struct {
		name  string
		steps Steps
		want  bool
	}{
		{"all pass", Steps{Load: pass, FalsePositiveCleared: pass, Security: pass, Regression: pass}, true},
		{"regression skipped", Steps{Load: pass, FalsePositiveCleared: pass, Security: pass, Regression: skip}, true},
		{"security skipped", Steps{Load: pass, FalsePositiveCleared: pass, Security: skip, Regression: pass}, false},
		{"security missing", Steps{Load: pass, FalsePositiveCleared: pass}, false},
		{"regression failed", Steps{Load: pass, FalsePositiveCleared: pass, Security: pass, Regression: fail}, false},
		{"load failed", Steps{Load: fail}, false},
		{"attack decision", Steps{Load: skip}, true},
	}
	for _, c := range cases {
		if got := passed(c.steps); got != c.want {
			t.Errorf("%s: passed=%v", c.name, got)
		}
	}
}

func TestOtherPathWithPCRERegex(t *testing.T) {
	if _, ok := otherPath(ir.Scope{Path: &ir.PathScope{Match: ir.MatchRegex, Value: "^/a(?=b)"}}); !ok {
		t.Error("a regex Go cannot compile must still get an other-path probe")
	}
}

// Values matched on the baseline are neutralized in probe requests, so a
// false positive cannot hide or cause the detections a probe checks.
func TestNeutralize(t *testing.T) {
	req := engine.Request{Method: "GET", URI: "/a?c=x%2By&d=keep", Headers: []auditlog.Header{{Name: "Referer", Value: "https://x/?q=[1]"}}}
	base := &engine.Result{Event: &auditlog.Event{Matches: []auditlog.Match{
		{RuleID: 920273, Target: "ARGS:c"},
		{RuleID: 942432, Target: "REQUEST_HEADERS:referer"},
		{RuleID: 949110, Target: "TX:BLOCKING_INBOUND_ANOMALY_SCORE"},
		{RuleID: 920300},
	}}}
	got := neutralize(req, base)
	if got.URI != "/a?c=tamiz&d=keep" {
		t.Fatalf("uri %q", got.URI)
	}
	if len(got.Headers) != 1 || got.Headers[0].Value != "tamiz" {
		t.Fatalf("headers %+v", got.Headers)
	}
	if req.URI != "/a?c=x%2By&d=keep" || req.Headers[0].Value != "https://x/?q=[1]" {
		t.Fatal("the original request was modified")
	}
	if r := neutralize(req, nil); r.URI != req.URI {
		t.Fatal("nil baseline changed the request")
	}
}
