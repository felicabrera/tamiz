package analyze

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/internal/validate"
)

// Statuses of a suggestion.
const (
	// StatusSuggested: a false positive with an exclusion for a person to review.
	StatusSuggested = "suggested"
	// StatusNoExclusion: the model saw an attack or could not decide.
	StatusNoExclusion = "no_exclusion"
	// StatusRejected: the answer failed a check. Its exclusion is not shown as
	// a suggestion.
	StatusRejected = "rejected"
	// StatusError: there is no answer.
	StatusError = "error"
)

// Suggestion is the result for one cluster. Nothing is ever applied.
type Suggestion struct {
	Cluster  *Cluster          `json:"cluster"`
	Target   string            `json:"target"`
	Status   string            `json:"status"`
	Reason   string            `json:"reason,omitempty"`
	Answer   *ir.Document      `json:"answer,omitempty"`
	Rendered *render.Output    `json:"rendered,omitempty"`
	Verdict  *validate.Verdict `json:"verdict,omitempty"`
	// Unverified lists rules whose log entry does not name the target, so the
	// exclusion could not be compared with it.
	Unverified []int `json:"unverified_rules,omitempty"`
}

// Chatter is the model.
type Chatter interface {
	Chat(ctx context.Context, system, user string) (string, error)
}

// Analyzer asks the model about clusters.
type Analyzer struct {
	Model Chatter
	// Target overrides, by field, what the event says about the engine.
	Engine   target.Engine
	CRS      string
	Paranoia int
	IDBase   int
	// Validate runs the harness on a suggestion. Nil skips it.
	Validate func(ctx context.Context, c *Cluster, d *ir.Document) (*validate.Verdict, error)
}

// TargetOf returns the engine, CRS release and paranoia level of an event.
// Audit logs do not record the configured paranoia level: without an override
// it is the highest level among the matched rules, a lower bound.
func (a *Analyzer) TargetOf(e *auditlog.Event) (target.Target, error) {
	t := target.Target{Engine: a.Engine, CRSVersion: a.CRS, Paranoia: a.Paranoia}
	if t.Engine == "" {
		eng, err := target.ParseEngine(e.Engine.Name)
		if err != nil {
			return t, errors.New("the log does not say which engine wrote it: pass --engine")
		}
		t.Engine = eng
	}
	if t.CRSVersion == "" {
		t.CRSVersion = e.CRSVersion
	}
	if t.CRSVersion == "" {
		return t, errors.New("the log does not say which CRS release is loaded: pass --crs-version")
	}
	if t.Paranoia == 0 {
		t.Paranoia = 1
		for _, m := range e.Matches {
			if IsDetection(m.RuleID) {
				t.Paranoia = max(t.Paranoia, m.ParanoiaLevel)
			}
		}
	}
	return t, t.Validate()
}

// Analyze asks the model about one cluster and checks the answer.
func (a *Analyzer) Analyze(ctx context.Context, c *Cluster) *Suggestion {
	s := &Suggestion{Cluster: c, Status: StatusError}
	tg, err := a.TargetOf(c.Event)
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	s.Target = tg.String()
	sys, err := SystemPrompt()
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	text, err := a.Model.Chat(ctx, sys, CasePrompt(c.Event, tg, c.Event.Engine.Version))
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	s.Status = StatusRejected
	raw, err := extractJSON(text)
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	doc, err := ir.Parse(raw)
	if err != nil {
		s.Reason = "invalid answer: " + err.Error()
		return s
	}
	s.Answer = doc
	if doc.Decision != ir.FalsePositive {
		s.Status = StatusNoExclusion
		return s
	}
	if err := Check(doc, c); err != nil {
		s.Reason = err.Error()
		return s
	}
	s.Unverified = Unverified(doc, c)
	out, err := render.Render(doc, render.Options{Engine: tg.Engine, IDBase: a.IDBase, Comments: true})
	if err != nil {
		s.Reason = err.Error()
		if out != nil {
			for _, l := range out.Lints {
				if l.Level == render.LevelError {
					s.Reason += ": " + l.Message
				}
			}
		}
		return s
	}
	if a.Validate != nil {
		v, err := a.Validate(ctx, c, doc)
		if err != nil {
			s.Status, s.Reason = StatusError, "validation: "+err.Error()
			return s
		}
		s.Verdict = v
		if !v.Passed {
			s.Reason = "the exclusion did not pass the harness"
			return s
		}
	}
	s.Status, s.Rendered = StatusSuggested, out
	return s
}

// Check compares an exclusion with the event it is for. The request text in
// the prompt comes from whoever sent it, so the model's answer is not trusted:
// an exclusion may only name rules that matched, on the target they matched,
// and needs a path scope that is literal except where the path has identifiers. A
// whole rule may be removed only when no target of it can be excluded.
func Check(d *ir.Document, c *Cluster) error {
	r := c.Event.Request
	for i, e := range d.Exclusions {
		for _, id := range e.RuleIDs {
			if !slices.Contains(c.RuleIDs, id) {
				return fmt.Errorf("exclusions[%d]: rule %d did not match this request", i, id)
			}
		}
		if e.Scope.Path == nil {
			return fmt.Errorf("exclusions[%d]: no path scope", i)
		}
		if err := checkPath(e.Scope.Path, r.Path); err != nil {
			return fmt.Errorf("exclusions[%d]: %w", i, err)
		}
		for _, id := range e.RuleIDs {
			if err := checkTarget(e, id, c.Event.Matches); err != nil {
				return fmt.Errorf("exclusions[%d]: %w", i, err)
			}
		}
		if len(e.Scope.Methods) > 0 && !slices.Contains(e.Scope.Methods, r.Method) {
			return fmt.Errorf("exclusions[%d]: the method scope does not include %s", i, r.Method)
		}
		host := strings.ToLower(r.Header("host"))
		name, _, _ := strings.Cut(host, ":")
		if h := e.Scope.Host; h != "" && h != host && h != name {
			return fmt.Errorf("exclusions[%d]: the host scope does not match %s", i, host)
		}
	}
	return nil
}

// checkPath accepts the path of the event, a prefix that leaves out only its
// last segment, or an anchored pattern that is literal except in segments that
// hold a number or an identifier.
func checkPath(p *ir.PathScope, path string) error {
	if !pathMatches(p, path) {
		return fmt.Errorf("the path scope does not match %s", path)
	}
	switch p.Match {
	case ir.MatchPrefix:
		rest := strings.TrimPrefix(path, p.Value)
		if p.Value == "/" || strings.Contains(strings.TrimPrefix(rest, "/"), "/") {
			return fmt.Errorf("the path scope %q is too broad", p.Value)
		}
	case ir.MatchRegex:
		re, ok := strings.CutPrefix(p.Value, "^")
		re, ok2 := strings.CutSuffix(re, "$")
		// [^/] holds the separator that splits the segments.
		want, got := strings.Split(strings.ReplaceAll(re, "[^/]", "[^\x00]"), "/"), strings.Split(path, "/")
		if !ok || !ok2 || len(want) != len(got) {
			return fmt.Errorf("the path scope %q is not anchored segment by segment", p.Value)
		}
		for i, w := range want {
			if w == regexp.QuoteMeta(got[i]) || w == got[i] && !strings.ContainsAny(w, `*+?()[]{}|\^$`) {
				continue
			}
			c, err := regexp.Compile("^(?:" + w + ")$")
			if err != nil || !c.MatchString(got[i]) || !strings.ContainsAny(got[i], "0123456789") && !reUUID.MatchString(got[i]) && !reHex.MatchString(got[i]) {
				return fmt.Errorf("the path scope %q is open at %q", p.Value, got[i])
			}
		}
	}
	return nil
}

// checkTarget compares an exclusion with the targets one rule reported. A
// chained rule can report only a variable of its last link (TX:1, MATCHED_VAR),
// which does not say what to exclude; Unverified lists those rules.
func checkTarget(e ir.Exclusion, id int, matches []auditlog.Match) error {
	excludable, reported := false, false
	for _, m := range matches {
		if m.RuleID != id {
			continue
		}
		if opaque(m.Target) {
			continue
		}
		reported = true
		collection, key, _ := strings.Cut(m.Target, ":")
		if excludableCollection(collection) {
			excludable = true
			if e.Action == ir.RemoveTarget && sameTarget(e.Target, collection, key) {
				return nil
			}
		}
	}
	switch {
	case !reported:
		return nil
	case e.Action == ir.RemoveRule && excludable:
		return fmt.Errorf("removes rule %d, but its target can be excluded instead", id)
	case e.Action == ir.RemoveTarget:
		return fmt.Errorf("rule %d did not match on that target", id)
	}
	return nil
}

func opaque(t string) bool {
	return t == "" || strings.HasPrefix(t, "TX:") || strings.HasPrefix(t, "MATCHED_VAR")
}

// Unverified returns the excluded rules that reported no target to compare the
// exclusion with.
func Unverified(d *ir.Document, c *Cluster) []int {
	var out []int
	for _, e := range d.Exclusions {
		for _, id := range e.RuleIDs {
			known := slices.ContainsFunc(c.Event.Matches, func(m auditlog.Match) bool { return m.RuleID == id && !opaque(m.Target) })
			if !known && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

// family folds the variables that hold the same data.
func family(collection string) string {
	switch collection {
	case "ARGS_GET", "ARGS_POST":
		return "ARGS"
	case "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		return "ARGS_NAMES"
	}
	return collection
}

func excludableCollection(c string) bool {
	switch family(c) {
	case "ARGS", "ARGS_NAMES", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "XML", "FILES", "FILES_NAMES":
		return true
	}
	return ir.IsScalar(c)
}

func sameTarget(t *ir.Target, collection, key string) bool {
	if t == nil || family(t.Collection) != family(collection) {
		return false
	}
	if t.Collection == "XML" {
		return true
	}
	if t.KeyIsRegex() {
		k := strings.Trim(t.Key, "/")
		re, err := regexp.Compile("(?i)" + k)
		return err == nil && strings.HasPrefix(k, "^") && strings.HasSuffix(k, "$") &&
			re.MatchString(key) && !re.MatchString("tamizunrelated") && !re.MatchString("7")
	}
	return strings.EqualFold(t.Key, key)
}

func pathMatches(p *ir.PathScope, path string) bool {
	switch p.Match {
	case ir.MatchExact:
		return path == p.Value
	case ir.MatchPrefix:
		return strings.HasPrefix(path, p.Value)
	case ir.MatchRegex:
		re, err := regexp.Compile(p.Value)
		return err == nil && re.MatchString(path)
	}
	return false
}

var reThink = regexp.MustCompile(`(?s)<think>.*?</think>`)

// extractJSON returns the JSON object in an answer, ignoring a reasoning block
// and code fences.
func extractJSON(s string) ([]byte, error) {
	s = reThink.ReplaceAllString(s, "")
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j < i {
		return nil, errors.New("no JSON object in the answer")
	}
	return []byte(s[i : j+1]), nil
}
