// Package auditlog parses ModSecurity 2 (native and JSON), libmodsecurity 3
// (JSON) and Coraza (JSON) audit logs into normalized events that follow
// schemas/event.schema.json.
package auditlog

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SchemaVersion is the event schema version this package writes.
const SchemaVersion = "0.1.0"

// Formats.
const (
	FormatModSec2Native = "modsec2-native"
	FormatModSec2JSON   = "modsec2-json"
	FormatModSec3JSON   = "modsec3-json"
	FormatCorazaJSON    = "coraza-json"
)

// Event is one transaction.
type Event struct {
	SchemaVersion string    `json:"schema_version"`
	Engine        Engine    `json:"engine"`
	CRSVersion    string    `json:"crs_version,omitempty"`
	TransactionID string    `json:"transaction_id"`
	Timestamp     string    `json:"timestamp,omitempty"`
	ClientIP      string    `json:"client_ip,omitempty"`
	Server        string    `json:"server,omitempty"`
	Request       Request   `json:"request"`
	Response      *Response `json:"response,omitempty"`
	Interrupted   bool      `json:"interrupted,omitempty"`
	Matches       []Match   `json:"matches"`
	Source        Source    `json:"source"`
}

// Engine identifies the WAF that wrote the entry.
type Engine struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Connector string `json:"connector,omitempty"`
}

// Request is the logged request.
type Request struct {
	Method        string   `json:"method"`
	URI           string   `json:"uri"`
	Path          string   `json:"path"`
	Query         string   `json:"query,omitempty"`
	Protocol      string   `json:"protocol,omitempty"`
	Headers       []Header `json:"headers,omitempty"`
	Body          string   `json:"body,omitempty"`
	BodyTruncated bool     `json:"body_truncated,omitempty"`
}

// Response is the logged response.
type Response struct {
	Status  int      `json:"status,omitempty"`
	Headers []Header `json:"headers,omitempty"`
}

// Header is one header line.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Match is one rule match.
type Match struct {
	RuleID        int      `json:"rule_id"`
	Message       string   `json:"message,omitempty"`
	Msg           string   `json:"msg,omitempty"`
	Data          string   `json:"data,omitempty"`
	Target        string   `json:"target,omitempty"`
	MatchedValue  string   `json:"matched_value,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	ParanoiaLevel int      `json:"paranoia_level,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	File          string   `json:"file,omitempty"`
	Line          int      `json:"line,omitempty"`
	Version       string   `json:"version,omitempty"`
}

// Source records where the event came from.
type Source struct {
	Format string `json:"format"`
	File   string `json:"file,omitempty"`
	Offset int64  `json:"offset,omitempty"`
}

// Header returns the first value of a request header, case-insensitively.
func (r Request) Header(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// RuleIDs returns the distinct matched rule ids in ascending order.
func (e *Event) RuleIDs() []int {
	seen := map[int]bool{}
	var out []int
	for _, m := range e.Matches {
		if !seen[m.RuleID] {
			seen[m.RuleID] = true
			out = append(out, m.RuleID)
		}
	}
	sort.Ints(out)
	return out
}

func splitURI(r *Request) {
	path, query, _ := strings.Cut(r.URI, "?")
	r.Path, r.Query = path, query
}

func headersFromMap(m map[string]string) []Header {
	out := make([]Header, 0, len(m))
	for k, v := range m {
		out = append(out, Header{Name: k, Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func headersFromMulti(m map[string][]string) []Header {
	var out []Header
	for k, vs := range m {
		for _, v := range vs {
			out = append(out, Header{Name: k, Value: v})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

var (
	reDataWithin = regexp.MustCompile(`found within ((?:[A-Z_]+)(?::[^\s]*?)?): (.*)$`)
	reAgainstVar = regexp.MustCompile("against variable `([^']+)'")
	reAt         = regexp.MustCompile(` at ([A-Z_]+(?::\S*?)?)\.?$`)
	// ModSecurity 2 negated operators: Match of "within ..." against "REQUEST_METHOD" required.
	reAgainstRequired = regexp.MustCompile(`against "([A-Z_]+(?::[^"]*)?)" required`)
	// ModSecurity 2 @validateByteRange: "Found 2 byte(s) in ARGS:c outside range: ...".
	reByteRange = regexp.MustCompile(`byte\(s\) in ([A-Z_]+(?::\S*?)?) outside range`)
	reCRS       = regexp.MustCompile(`OWASP_CRS/(\d+\.\d+\.\d+)`)
	rePL        = regexp.MustCompile(`^paranoia-level/(\d)$`)
)

// finish derives target, matched value and paranoia level when the engine
// did not provide them directly.
func (m *Match) finish(matchText string) {
	if m.Target == "" {
		if sm := reAgainstVar.FindStringSubmatch(matchText); sm != nil {
			m.Target = sm[1]
		} else if sm := reAt.FindStringSubmatch(matchText); sm != nil {
			m.Target = sm[1]
		} else if sm := reByteRange.FindStringSubmatch(matchText); sm != nil {
			m.Target = sm[1]
		} else if sm := reAgainstRequired.FindStringSubmatch(matchText); sm != nil {
			m.Target = sm[1]
		}
	}
	if sm := reDataWithin.FindStringSubmatch(m.Data); sm != nil {
		if m.Target == "" {
			m.Target = sm[1]
		}
		if m.MatchedValue == "" {
			m.MatchedValue = sm[2]
		}
	}
	for _, t := range m.Tags {
		if sm := rePL.FindStringSubmatch(t); sm != nil {
			m.ParanoiaLevel, _ = strconv.Atoi(sm[1])
		}
	}
}

func crsVersion(producers ...string) string {
	for _, p := range producers {
		if sm := reCRS.FindStringSubmatch(p); sm != nil {
			return sm[1]
		}
	}
	return ""
}

// ModSecurity 2 numeric severities, as written by libmodsecurity 3.
var severityNames = []string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}

func severityName(s string) string {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 && n < len(severityNames) {
		return severityNames[n]
	}
	return strings.ToUpper(s)
}
