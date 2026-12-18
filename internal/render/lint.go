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
// variables, actions or ctl arguments in SecLang. A backslash could escape the
// closing quote of the directive. Regex keys may contain backslashes; see
// endsWithEscape.
const unsafeKeyChars = ",;|\"' \t\r\n"

// Characters rejected in exact and prefix path values: quotes and backslashes
// would change the quoting of the operator argument, and % could start a
// macro (%{...}) that the engine expands at runtime.
const unsafePathChars = "\"\\%\r\n"

// endsWithEscape reports whether s ends in an odd number of backslashes, which
// would escape the character that follows it in the rendered directive.
func endsWithEscape(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// broadRegex reports whether a path regex matches the root path or the empty
// string, which makes a scoped exclusion close to global.
func broadRegex(re string) bool {
	c, err := regexp.Compile(re)
	if err != nil {
		return false
	}
	return c.MatchString("") || c.MatchString("/")
}

// Lints checks an IR document against a target. Errors block rendering.
func Lints(d *ir.Document, eng target.Engine) []Lint {
	var out []Lint
	add := func(level, code, format string, args ...any) {
		out = append(out, Lint{Level: level, Code: code, Message: fmt.Sprintf(format, args...)})
	}
	for i, e := range d.Exclusions {
		p := fmt.Sprintf("exclusions[%d]", i)
		if t := e.Target; t != nil && t.Key != "" {
			if strings.ContainsAny(t.Key, unsafeKeyChars) || (!t.KeyIsRegex() && strings.Contains(t.Key, "\\")) {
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
				if endsWithEscape(t.Key) || strings.Contains(t.Key, "%{") {
					add(LevelError, "unsafe-key", "%s: regex key %q ends in a backslash or contains a macro", p, t.Key)
				}
				// Verified in the harness (CRS 4.25.2): in ctl:ruleRemoveTargetById,
				// libmodsecurity 3.0.18 rejects a regex target and ModSecurity
				// 2.9.16 accepts it without effect; Coraza 3.8.2 applies it. The
				// global form (SecRuleUpdateTargetById) works on all three.
				if !e.Scope.Global() && eng != target.Coraza {
					add(LevelError, "regex-key-in-ctl", "%s: %s does not apply a regex key in a scoped exclusion; use exact keys or a global exclusion", p, eng)
				}
			}
		}
		if ps := e.Scope.Path; ps != nil {
			if ps.Match == ir.MatchRegex {
				out = append(out, regexLints(p+" path", ps.Value, eng)...)
				if strings.ContainsAny(ps.Value, "\"\r\n") || strings.Contains(ps.Value, "%{") || endsWithEscape(ps.Value) {
					add(LevelError, "unsafe-path", "%s: path regex %q contains a quote, a line break, a macro or a trailing backslash", p, ps.Value)
				}
				if broadRegex(ps.Value) {
					add(LevelWarning, "broad-path", "%s: path regex %q matches the root path", p, ps.Value)
				}
			} else if strings.ContainsAny(ps.Value, unsafePathChars) {
				add(LevelError, "unsafe-path", "%s: path %q contains a quote, a backslash, a %% sign or a line break", p, ps.Value)
			}
			if ps.Match == ir.MatchPrefix && ps.Value == "/" {
				add(LevelWarning, "broad-path", "%s: prefix / matches every path", p)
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
