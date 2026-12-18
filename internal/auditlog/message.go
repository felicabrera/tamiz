package auditlog

import (
	"regexp"
	"strconv"
	"strings"
)

// reField matches the [name "value"] fields of a ModSecurity 2 message line.
var reField = regexp.MustCompile(`\[(\w+) "((?:[^"\\]|\\.)*)"\]`)

// parseMessageLine parses a ModSecurity 2 style message such as
// `Warning. Pattern match "x" at ARGS:q. [file "f"] [line "1"] [id "942100"] ...`.
// It returns false when the line has no rule id.
func parseMessageLine(s string) (Match, bool) {
	var m Match
	head := s
	if i := strings.Index(s, ` [file "`); i >= 0 {
		head = s[:i]
	} else if i := strings.Index(s, ` [id "`); i >= 0 {
		head = s[:i]
	}
	m.Message = strings.TrimSpace(head)
	for _, f := range reField.FindAllStringSubmatch(s, -1) {
		v := unescape(f[2])
		switch f[1] {
		case "file":
			m.File = v
		case "line":
			m.Line, _ = strconv.Atoi(v)
		case "id":
			m.RuleID, _ = strconv.Atoi(v)
		case "msg":
			m.Msg = v
		case "data":
			m.Data = v
		case "severity":
			m.Severity = severityName(v)
		case "ver":
			m.Version = v
		case "tag":
			m.Tags = append(m.Tags, v)
		}
	}
	if m.RuleID == 0 {
		return m, false
	}
	m.finish(m.Message)
	return m, true
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
