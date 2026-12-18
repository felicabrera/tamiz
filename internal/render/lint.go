// Package render turns an exclusion IR document into SecLang for a target
// engine and CRS release (ADR 0004).
package render

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

// Lint levels.
const (
	LevelError   = "error"
	LevelWarning = "warning"
)

// Lint is a finding about an IR document for a given target.
type Lint struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// pcreOnly matches constructs that RE2 (Go regexp, used by Coraza) rejects:
// lookarounds, backreferences, atomic groups and possessive quantifiers.
var pcreOnly = regexp.MustCompile(`\(\?<?[=!]|\\[1-9]|\(\?>|[*+?}]\+`)

// Characters that cannot appear in a target key because they delimit
// variables, actions or ctl arguments in SecLang.
const unsafeKeyChars = ",;|\"' \t\r\n"

// Lints checks an IR document against a target. Errors block rendering.
func Lints(d *ir.Document, eng target.Engine) []Lint {
	var out []Lint
	add := func(level, code, format string, args ...any) {
		out = append(out, Lint{Level: level, Code: code, Message: fmt.Sprintf(format, args...)})
	}
	for i, e := range d.Exclusions {
		p := fmt.Sprintf("exclusions[%d]", i)
		if t := e.Target; t != nil && t.Key != "" {
			if strings.ContainsAny(t.Key, unsafeKeyChars) {
				add(LevelError, "unsafe-key", "%s: key %q contains a character that cannot be written in a SecLang target", p, t.Key)
			}
			if !t.KeyIsRegex() && strings.HasPrefix(t.Key, "/") && strings.HasSuffix(t.Key, "/") {
				add(LevelError, "ambiguous-key", "%s: exact key %q would be read as a regex", p, t.Key)
			}
			if t.KeyIsRegex() {
				out = append(out, regexLints(p+" key", t.Key, eng)...)
				if strings.Contains(t.Key, "/") {
					add(LevelError, "unsafe-key", "%s: regex key %q contains a slash, which ends a SecLang regex target", p, t.Key)
				}
			}
		}
		if ps := e.Scope.Path; ps != nil {
			if ps.Match == ir.MatchRegex {
				out = append(out, regexLints(p+" path", ps.Value, eng)...)
			}
			if strings.ContainsAny(ps.Value, "\r\n") {
				add(LevelError, "unsafe-path", "%s: path contains a line break", p)
			}
		}
		if e.Scope.Global() {
			add(LevelWarning, "global-scope", "%s: applies to every request", p)
		}
		if e.Action == ir.RemoveRule {
			add(LevelWarning, "remove-rule", "%s: disables rules %v entirely", p, e.RuleIDs)
		}
		if t := e.Target; t != nil && t.Key == "" && !ir.IsScalar(t.Collection) {
			add(LevelWarning, "whole-collection", "%s: removes the whole %s collection", p, t.Collection)
		}
	}
	return out
}

func regexLints(what, re string, eng target.Engine) []Lint {
	var out []Lint
	if pcreOnly.MatchString(re) {
		level := LevelWarning
		if eng == target.Coraza {
			level = LevelError
		}
		out = append(out, Lint{Level: level, Code: "pcre-only", Message: fmt.Sprintf("%s regex %q uses a construct RE2 does not support", what, re)})
	} else if _, err := regexp.Compile(re); err != nil {
		level := LevelWarning
		if eng == target.Coraza {
			level = LevelError
		}
		out = append(out, Lint{Level: level, Code: "re2-invalid", Message: fmt.Sprintf("%s regex %q does not compile as RE2: %v", what, re, err)})
	}
	return out
}

// HasErrors reports whether any lint is an error.
func HasErrors(ls []Lint) bool {
	for _, l := range ls {
		if l.Level == LevelError {
			return true
		}
	}
	return false
}
