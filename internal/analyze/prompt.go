package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/schemas"
)

// PromptVersion names the prompt this package builds. The models are trained
// and benchmarked with the same text, written by
// python/tamizbench/src/tamizbench/prompt.py; testdata/prompt.txt is checked
// against both implementations.
const PromptVersion = "tamizbench-prompt/0.2.0"

// Limits of the prompt, in characters.
const (
	maxValue = 300
	maxField = 1000
	maxBody  = 4000
)

const system = `You are Tamiz, an assistant that tunes web application firewalls running the OWASP Core Rule Set (CRS).

You receive one request that CRS blocked: the HTTP request, the engine and CRS versions, the paranoia level, and the CRS rules it matched.

Decide:
- false_positive: legitimate traffic that CRS blocked by mistake.
- attack: an attack, an exploit attempt or a scan for vulnerable files or endpoints.
- insufficient_evidence: the event does not allow a decision.

For false_positive, propose the narrowest exclusions that let this request through and keep CRS protecting everything else:
- Prefer remove_target: one target (collection and key) of the matched rules.
- Scope each exclusion to the request path and method, and to the host when one is given.
- Use remove_rule, whole collections, regular expressions or global scope only when nothing narrower works.

For attack and insufficient_evidence, return an empty exclusions list.

Answer with one JSON object that follows this JSON Schema, and nothing else:
`

// SystemPrompt returns the instructions followed by the exclusion schema.
func SystemPrompt() (string, error) {
	raw, err := schemas.Raw(schemas.Exclusion)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return "", err
	}
	return system + b.String(), nil
}

// clip shortens s to n characters and says how many were left out.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return fmt.Sprintf("%s[... %d more characters]", string(r[:n]), len(r)-n)
}

func firstRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// quote writes a JSON string in ASCII, as Python's json.dumps does.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func httpText(r auditlog.Request) string {
	proto := r.Protocol
	if proto == "" {
		proto = "HTTP/1.1"
	}
	lines := []string{fmt.Sprintf("%s %s %s", r.Method, clip(r.URI, maxField), proto)}
	for _, h := range r.Headers {
		lines = append(lines, h.Name+": "+clip(h.Value, maxField))
	}
	if r.Body != "" {
		lines = append(lines, "", clip(r.Body, maxBody))
	}
	return strings.Join(lines, "\n")
}

func matchText(m auditlog.Match) string {
	pl := "?"
	if m.ParanoiaLevel > 0 {
		pl = strconv.Itoa(m.ParanoiaLevel)
	}
	s := fmt.Sprintf("- %d [%s, PL%s] %s", m.RuleID, m.Severity, pl, quote(m.Msg))
	if m.Target != "" {
		s += " target " + quote(m.Target)
	}
	value := m.MatchedValue
	if value == "" {
		value = m.Data
	}
	if value != "" {
		s += " value " + quote(firstRunes(value, maxValue))
	}
	return s
}

// fence returns a code fence longer than any run of backticks in the text, so
// that a request cannot close it.
func fence(text string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}

// CasePrompt returns the user message for one event on one target.
func CasePrompt(e *auditlog.Event, tg target.Target, engineVersion string) string {
	status := ""
	if e.Response != nil && e.Response.Status != 0 {
		status = strconv.Itoa(e.Response.Status)
	}
	text := httpText(e.Request)
	mark := fence(text)
	out := []string{
		fmt.Sprintf("Engine: %s %s", tg.Engine, engineVersion),
		fmt.Sprintf("CRS: %s, paranoia level %d", tg.CRSVersion, tg.Paranoia),
		"",
		fmt.Sprintf("Request (blocked with status %s):", status),
		mark + "http",
		text,
		mark,
		"Matched rules:",
	}
	for _, m := range e.Matches {
		if IsDetection(m.RuleID) {
			out = append(out, matchText(m))
		}
	}
	return strings.Join(out, "\n")
}
