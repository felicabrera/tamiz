package render

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

// DefaultIDBase is the first id used for the scoping rules Tamiz writes. CRS
// documents 1-99,999 as reserved for local use; the base is configurable so
// it can follow house conventions.
const DefaultIDBase = 10000

// Options controls rendering.
type Options struct {
	Engine target.Engine
	// IDBase is the id of the first scoping rule; each scoped exclusion gets
	// the next id. Zero means DefaultIDBase.
	IDBase int
	// Comments adds a comment with the justification above each exclusion.
	Comments bool
}

// Output is rendered SecLang. BeforeCRS belongs in a file included before the
// CRS rules (for example REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) and
// AfterCRS in one included after them (RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf).
type Output struct {
	BeforeCRS string `json:"before_crs"`
	AfterCRS  string `json:"after_crs"`
	Lints     []Lint `json:"lints,omitempty"`
	// RuleIDs are the ids of the scoping rules written in BeforeCRS.
	RuleIDs []int `json:"rule_ids,omitempty"`
}

// ErrLint is returned when lints with level error block rendering.
var ErrLint = errors.New("the exclusion has lint errors")

// Render renders an IR document. Documents whose decision is not
// false_positive render to empty output.
//
// Global exclusions are configure-time directives placed after CRS:
// SecRuleUpdateTargetById for a target and SecRuleRemoveById for a rule.
// Scoped exclusions are runtime rules placed before CRS: a phase 1 chain whose
// links test the path, method and host, with the ctl actions in the last link
// so they run only when every condition holds.
func Render(d *ir.Document, opts Options) (*Output, error) {
	if opts.IDBase == 0 {
		opts.IDBase = DefaultIDBase
	}
	out := &Output{Lints: Lints(d, opts.Engine)}
	if HasErrors(out.Lints) {
		return out, ErrLint
	}
	if d.Decision != ir.FalsePositive {
		return out, nil
	}
	var before, after strings.Builder
	next := opts.IDBase
	for i, e := range d.Exclusions {
		w := &after
		if !e.Scope.Global() {
			w = &before
		}
		if opts.Comments {
			fmt.Fprintf(w, "# Tamiz exclusion %d: %s\n", i+1, oneLine(e.Justification))
		}
		var err error
		if e.Scope.Global() {
			err = renderGlobal(w, e)
		} else {
			err = renderScoped(w, e, next)
			out.RuleIDs = append(out.RuleIDs, next)
			next++
		}
		if err != nil {
			return nil, fmt.Errorf("exclusions[%d]: %w", i, err)
		}
	}
	out.BeforeCRS = before.String()
	out.AfterCRS = after.String()
	return out, nil
}

func renderGlobal(w *strings.Builder, e ir.Exclusion) error {
	ids := slices.Clone(e.RuleIDs)
	slices.Sort(ids)
	for _, id := range ids {
		switch e.Action {
		case ir.RemoveTarget:
			t, err := targetString(e.Target)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "SecRuleUpdateTargetById %d \"!%s\"\n", id, t)
		case ir.RemoveRule:
			fmt.Fprintf(w, "SecRuleRemoveById %d\n", id)
		default:
			return fmt.Errorf("unknown action %q", e.Action)
		}
	}
	return nil
}

type link struct{ variable, operator string }

func renderScoped(w *strings.Builder, e ir.Exclusion, id int) error {
	var links []link
	if p := e.Scope.Path; p != nil {
		op, err := pathOperator(p)
		if err != nil {
			return err
		}
		links = append(links, link{"REQUEST_FILENAME", op})
	}
	if m := e.Scope.Methods; len(m) == 1 {
		links = append(links, link{"REQUEST_METHOD", "@streq " + m[0]})
	} else if len(m) > 1 {
		// @within would also match substrings such as "GE"; an anchored
		// alternation does not.
		links = append(links, link{"REQUEST_METHOD", "@rx ^(?:" + strings.Join(m, "|") + ")$"})
	}
	if h := e.Scope.Host; h != "" {
		links = append(links, link{"REQUEST_HEADERS:Host", "@streq " + h})
	}

	ctls, err := ctlActions(e)
	if err != nil {
		return err
	}
	for i, l := range links {
		var acts []string
		if i == 0 {
			acts = append(acts, fmt.Sprintf("id:%d", id), "phase:1", "pass", "nolog")
		}
		acts = append(acts, transform(l.variable))
		if i < len(links)-1 {
			acts = append(acts, "chain")
		} else {
			acts = append(acts, ctls...)
		}
		indent := ""
		if i > 0 {
			indent = "    "
		}
		fmt.Fprintf(w, "%sSecRule %s \"%s\" \"%s\"\n", indent, l.variable, l.operator, strings.Join(acts, ","))
	}
	return nil
}

// transform lowercases the Host header so the comparison is case-insensitive;
// other variables are compared as the engine provides them.
func transform(variable string) string {
	if variable == "REQUEST_HEADERS:Host" {
		return "t:none,t:lowercase"
	}
	return "t:none"
}

// pathOperator builds the operator for a path scope. Lints reject the unsafe
// characters first; the check here keeps Render safe if it is called on a
// document whose lints were not run.
func pathOperator(p *ir.PathScope) (string, error) {
	if strings.ContainsAny(p.Value, "\"\r\n") || strings.Contains(p.Value, "%{") || endsWithEscape(p.Value) ||
		(p.Match != ir.MatchRegex && strings.ContainsAny(p.Value, unsafePathChars)) {
		return "", fmt.Errorf("path %q contains a character that cannot be written safely", p.Value)
	}
	switch p.Match {
	case ir.MatchExact:
		return "@streq " + p.Value, nil
	case ir.MatchPrefix:
		return "@beginsWith " + p.Value, nil
	case ir.MatchRegex:
		return "@rx " + p.Value, nil
	}
	return "", fmt.Errorf("unknown path match %q", p.Match)
}

func ctlActions(e ir.Exclusion) ([]string, error) {
	ids := slices.Clone(e.RuleIDs)
	slices.Sort(ids)
	var out []string
	for _, id := range ids {
		switch e.Action {
		case ir.RemoveTarget:
			t, err := targetString(e.Target)
			if err != nil {
				return nil, err
			}
			out = append(out, fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s", id, t))
		case ir.RemoveRule:
			out = append(out, fmt.Sprintf("ctl:ruleRemoveById=%d", id))
		default:
			return nil, fmt.Errorf("unknown action %q", e.Action)
		}
	}
	return out, nil
}

// targetString writes COLLECTION, COLLECTION:key or COLLECTION:/regex/.
// Regex keys in ctl:ruleRemoveTargetById work only on Coraza; Lints reports
// them as errors for the ModSecurity engines.
func targetString(t *ir.Target) (string, error) {
	if t == nil {
		return "", errors.New("remove_target without a target")
	}
	switch {
	case t.Collection == "XML" && (t.Key == "" || t.Key == ir.XMLAll):
		// Verified in the harness (CRS 4.25.2): XML:/* works on the three
		// engines in both forms; libmodsecurity 3.0.18 accepts XML without a
		// key and does not apply it.
		return "XML:" + ir.XMLAll, nil
	case t.Key == "":
		return t.Collection, nil
	case t.KeyIsRegex():
		return t.Collection + ":/" + t.Key + "/", nil
	default:
		return t.Collection + ":" + t.Key, nil
	}
}

// oneLine makes free text safe for a SecLang comment: one line, printable
// characters only, and no backslash, since a trailing backslash would continue
// the comment onto the next directive.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\\':
			return '/'
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
