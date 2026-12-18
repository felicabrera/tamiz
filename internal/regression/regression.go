// Package regression runs the OWASP CRS regression tests (the go-ftw YAML
// format of CRS 4 and the ftw format of CRS 3.3) for selected rules on a
// baseline slot and a candidate slot, and reports tests whose outcome
// changed. Comparing against the baseline on the same engine cancels out
// engine-specific test failures, so the per-engine override files of CRS are
// not needed.
package regression

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/validate"
)

// Suite is the regression test tree of one extracted CRS release.
type Suite struct {
	// Dir is the root of the extracted release.
	Dir string
	// MaxTestsPerRule bounds the tests run per rule; zero means no bound.
	MaxTestsPerRule int
}

// Test is one regression test.
type Test struct {
	ID     string
	RuleID int
	Stages []Stage
}

// Stage is one request with its log expectations.
type Stage struct {
	Request  engine.Request
	Expect   []int
	NoExpect []int
	// Skip says why the stage cannot be run, if it cannot.
	Skip string
}

// file formats

type file4 struct {
	RuleID int `yaml:"rule_id"`
	Tests  []struct {
		TestID int `yaml:"test_id"`
		Stages []struct {
			Input  input  `yaml:"input"`
			Output output `yaml:"output"`
		} `yaml:"stages"`
	} `yaml:"tests"`
}

type file3 struct {
	Tests []struct {
		Title  string `yaml:"test_title"`
		Stages []struct {
			Stage struct {
				Input  input  `yaml:"input"`
				Output output `yaml:"output"`
			} `yaml:"stage"`
		} `yaml:"stages"`
	} `yaml:"tests"`
}

type input struct {
	Method              string            `yaml:"method"`
	URI                 string            `yaml:"uri"`
	Version             string            `yaml:"version"`
	Headers             map[string]string `yaml:"headers"`
	Data                yaml.Node         `yaml:"data"`
	EncodedRequest      string            `yaml:"encoded_request"`
	RawRequest          string            `yaml:"raw_request"`
	AutocompleteHeaders *bool             `yaml:"autocomplete_headers"`
	StopMagic           *bool             `yaml:"stop_magic"`
}

type output struct {
	Log *struct {
		ExpectIDs   []int `yaml:"expect_ids"`
		NoExpectIDs []int `yaml:"no_expect_ids"`
	} `yaml:"log"`
	LogContains   string `yaml:"log_contains"`
	NoLogContains string `yaml:"no_log_contains"`
	ExpectError   *bool  `yaml:"expect_error"`
}

var reLogID = regexp.MustCompile(`id "(\d+)"`)

func logIDs(s string) []int {
	var out []int
	for _, m := range reLogID.FindAllStringSubmatch(s, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (in input) stage(out output) Stage {
	st := Stage{}
	switch {
	case in.EncodedRequest != "" || in.RawRequest != "":
		st.Skip = "raw request"
	case in.Version != "" && in.Version != "HTTP/1.1" && in.Version != "HTTP/1.0":
		st.Skip = "HTTP version " + in.Version
	case out.ExpectError != nil && *out.ExpectError:
		st.Skip = "expects a transport error"
	case in.Data.Kind != 0 && in.Data.Kind != yaml.ScalarNode:
		st.Skip = "multi-part data"
	}
	method := in.Method
	if method == "" {
		method = "GET"
	}
	uri := in.URI
	if uri == "" {
		uri = "/"
	}
	if strings.ContainsAny(uri, " \r\n") {
		st.Skip = "URI with whitespace"
	}
	st.Request = engine.Request{Method: method, URI: uri, Version: in.Version, Body: in.Data.Value}
	names := make([]string, 0, len(in.Headers))
	for k := range in.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if strings.ContainsAny(k+in.Headers[k], "\r\n") {
			st.Skip = "header with a line break"
		}
		st.Request.Headers = append(st.Request.Headers, auditlog.Header{Name: k, Value: in.Headers[k]})
	}
	if out.Log != nil {
		st.Expect = out.Log.ExpectIDs
		st.NoExpect = out.Log.NoExpectIDs
	}
	st.Expect = append(st.Expect, logIDs(out.LogContains)...)
	st.NoExpect = append(st.NoExpect, logIDs(out.NoLogContains)...)
	if st.Skip == "" && len(st.Expect) == 0 && len(st.NoExpect) == 0 {
		st.Skip = "no log expectation"
	}
	return st
}

// TestsFor returns the regression tests of one rule.
func (s *Suite) TestsFor(ruleID int) ([]Test, error) {
	matches, err := filepath.Glob(filepath.Join(s.Dir, "tests", "regression", "tests", "*", fmt.Sprintf("%d.yaml", ruleID)))
	if err != nil {
		return nil, err
	}
	var out []Test
	for _, f := range matches {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		ts, err := parse(b, ruleID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, ts...)
	}
	if s.MaxTestsPerRule > 0 && len(out) > s.MaxTestsPerRule {
		out = out[:s.MaxTestsPerRule]
	}
	return out, nil
}

func parse(b []byte, ruleID int) ([]Test, error) {
	var probe struct {
		RuleID int `yaml:"rule_id"`
	}
	if err := yaml.Unmarshal(b, &probe); err != nil {
		return nil, err
	}
	var out []Test
	if probe.RuleID != 0 {
		var f file4
		if err := yaml.Unmarshal(b, &f); err != nil {
			return nil, err
		}
		for _, t := range f.Tests {
			tt := Test{ID: fmt.Sprintf("%d-%d", f.RuleID, t.TestID), RuleID: ruleID}
			for _, st := range t.Stages {
				tt.Stages = append(tt.Stages, st.Input.stage(st.Output))
			}
			out = append(out, tt)
		}
		return out, nil
	}
	var f file3
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	for _, t := range f.Tests {
		tt := Test{ID: t.Title, RuleID: ruleID}
		for _, st := range t.Stages {
			tt.Stages = append(tt.Stages, st.Stage.Input.stage(st.Stage.Output))
		}
		out = append(out, tt)
	}
	return out, nil
}

// satisfied reports whether the matched rules meet a stage's expectations.
func (st Stage) satisfied(matched []int) bool {
	for _, id := range st.Expect {
		if !slices.Contains(matched, id) {
			return false
		}
	}
	for _, id := range st.NoExpect {
		if slices.Contains(matched, id) {
			return false
		}
	}
	return true
}

// Run implements validate.Regression.
func (s *Suite) Run(ctx context.Context, e engine.Engine, baseline, candidate int, ruleIDs []int) *validate.Step {
	t0 := time.Now()
	st := &validate.Step{Status: validate.StatusPass, Metrics: map[string]float64{}}
	var run, applicable, skipped, unobserved, regressions float64
	for _, id := range ruleIDs {
		if err := ctx.Err(); err != nil {
			return &validate.Step{Status: validate.StatusError, Detail: err.Error()}
		}
		tests, err := s.TestsFor(id)
		if err != nil {
			return &validate.Step{Status: validate.StatusError, Detail: err.Error()}
		}
		for _, t := range tests {
			for i, stage := range t.Stages {
				if stage.Skip != "" {
					skipped++
					continue
				}
				run++
				b, err := e.Send(ctx, baseline, stage.Request)
				if err != nil {
					return &validate.Step{Status: validate.StatusError, Detail: fmt.Sprintf("%s: baseline: %v", t.ID, err)}
				}
				if b.Event == nil {
					// The baseline logged nothing (the server answered before
					// the WAF saw the request), so the stage says nothing
					// about the candidate.
					unobserved++
					continue
				}
				if !stage.satisfied(b.RuleIDs()) {
					// The baseline itself does not meet the expectation (engine
					// difference, paranoia level, or a known failing test).
					continue
				}
				applicable++
				c, err := e.Send(ctx, candidate, stage.Request)
				if err != nil {
					return &validate.Step{Status: validate.StatusError, Detail: err.Error()}
				}
				if c.Event == nil {
					return &validate.Step{Status: validate.StatusError, Detail: fmt.Sprintf("%s: the candidate logged no audit entry for a request the baseline logged", t.ID)}
				}
				if !stage.satisfied(c.RuleIDs()) {
					regressions++
					st.Evidence = append(st.Evidence, validate.Evidence{Kind: "regression", Probe: fmt.Sprintf("%s stage %d", t.ID, i+1), Status: c.Status, RuleIDs: c.RuleIDs(),
						Message: fmt.Sprintf("expected ids %v, not expected %v", stage.Expect, stage.NoExpect)})
				}
			}
		}
	}
	st.Metrics["stages_run"] = run
	st.Metrics["stages_applicable"] = applicable
	st.Metrics["stages_skipped"] = skipped
	st.Metrics["stages_unobserved"] = unobserved
	st.Metrics["regressions"] = regressions
	switch {
	case regressions > 0:
		st.Status = validate.StatusFail
		st.Detail = fmt.Sprintf("%d of %d applicable regression stages changed outcome", int(regressions), int(applicable))
	case applicable == 0:
		st.Status = validate.StatusSkipped
		st.Detail = "no regression test of the excluded rules applies on the baseline"
	}
	st.DurationMS = float64(time.Since(t0).Microseconds()) / 1000
	return st
}
