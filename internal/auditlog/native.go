package auditlog

import (
	"regexp"
	"strconv"
	"strings"
)

// reBoundary matches a native section header such as --a1b2c3d4-A--.
var reBoundary = regexp.MustCompile(`^--([0-9A-Za-z]+)-([A-Z])--$`)

// parseNative parses one native (Serial) ModSecurity 2 or Coraza entry, given
// its sections keyed by letter.
func parseNative(sections map[byte][]string) *Event {
	ev := &Event{SchemaVersion: SchemaVersion, Engine: Engine{Name: "unknown"}, Matches: []Match{}, Source: Source{Format: FormatModSec2Native}}
	if a := sections['A']; len(a) > 0 {
		// [18/Dec/2026:22:31:41.770988 +0000] UNIQUE_ID 127.0.0.1 54490 127.0.0.1 80
		line := a[0]
		if i := strings.Index(line, "] "); strings.HasPrefix(line, "[") && i > 0 {
			ev.Timestamp = line[1:i]
			f := strings.Fields(line[i+2:])
			if len(f) > 0 {
				ev.TransactionID = f[0]
			}
			if len(f) > 1 {
				ev.ClientIP = f[1]
			}
		}
	}
	if b := sections['B']; len(b) > 0 {
		_ = parseRequestLine(b[0], &ev.Request)
		for _, l := range b[1:] {
			if name, value, ok := strings.Cut(l, ":"); ok && name != "" {
				ev.Request.Headers = append(ev.Request.Headers, Header{Name: name, Value: strings.TrimSpace(value)})
			}
		}
		ev.Server = ev.Request.Header("Host")
	}
	if c, ok := sections['C']; ok {
		ev.Request.Body = strings.TrimRight(strings.Join(c, "\n"), "\n")
	}
	if f := sections['F']; len(f) > 0 {
		ev.Response = &Response{}
		if p := strings.Fields(f[0]); len(p) > 1 {
			ev.Response.Status, _ = strconv.Atoi(p[1])
		}
		for _, l := range f[1:] {
			if name, value, ok := strings.Cut(l, ":"); ok && name != "" {
				ev.Response.Headers = append(ev.Response.Headers, Header{Name: name, Value: strings.TrimSpace(value)})
			}
		}
	}
	var producers []string
	for _, l := range sections['H'] {
		name, value, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		switch name {
		case "Message":
			if m, ok := parseMessageLine(value); ok {
				ev.Matches = append(ev.Matches, m)
			}
		case "Producer":
			producers = append(producers, strings.Split(value, "; ")...)
		case "Action":
			ev.Interrupted = strings.HasPrefix(value, "Intercepted")
		}
	}
	if len(producers) > 0 {
		ev.Engine = engineFromProducers(producers)
		ev.CRSVersion = crsVersion(producers...)
	}
	return ev
}
