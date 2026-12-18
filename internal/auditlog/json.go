package auditlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// libmodsecurity 3 JSON (one object per line).
type m3Entry struct {
	Transaction struct {
		ClientIP      string `json:"client_ip"`
		TimeStamp     string `json:"time_stamp"`
		UniqueID      string `json:"unique_id"`
		IsInterrupted bool   `json:"is_interrupted"`
		Request       struct {
			Method      string            `json:"method"`
			HTTPVersion json.RawMessage   `json:"http_version"`
			Hostname    string            `json:"hostname"`
			URI         string            `json:"uri"`
			Body        string            `json:"body"`
			Headers     map[string]string `json:"headers"`
		} `json:"request"`
		Response struct {
			HTTPCode int               `json:"http_code"`
			Headers  map[string]string `json:"headers"`
		} `json:"response"`
		Producer struct {
			ModSecurity string   `json:"modsecurity"`
			Connector   string   `json:"connector"`
			Components  []string `json:"components"`
		} `json:"producer"`
		Messages []struct {
			Message string `json:"message"`
			Details struct {
				Match      string   `json:"match"`
				RuleID     string   `json:"ruleId"`
				File       string   `json:"file"`
				LineNumber string   `json:"lineNumber"`
				Data       string   `json:"data"`
				Severity   string   `json:"severity"`
				Ver        string   `json:"ver"`
				Tags       []string `json:"tags"`
			} `json:"details"`
		} `json:"messages"`
	} `json:"transaction"`
}

// Coraza JSON (one object per line).
type corazaEntry struct {
	Transaction struct {
		Timestamp     string `json:"timestamp"`
		ID            string `json:"id"`
		ClientIP      string `json:"client_ip"`
		ServerID      string `json:"server_id"`
		IsInterrupted bool   `json:"is_interrupted"`
		Request       *struct {
			Method      string              `json:"method"`
			Protocol    string              `json:"protocol"`
			URI         string              `json:"uri"`
			HTTPVersion string              `json:"http_version"`
			Headers     map[string][]string `json:"headers"`
			Body        string              `json:"body"`
		} `json:"request"`
		Response *struct {
			Status  int                 `json:"status"`
			Headers map[string][]string `json:"headers"`
		} `json:"response"`
		Producer *struct {
			Connector string   `json:"connector"`
			Version   string   `json:"version"`
			Server    string   `json:"server"`
			Rulesets  []string `json:"rulesets"`
		} `json:"producer"`
	} `json:"transaction"`
	Messages []struct {
		Message      string `json:"message"`
		ErrorMessage string `json:"error_message"`
		Data         *struct {
			File     string          `json:"file"`
			Line     int             `json:"line"`
			ID       int             `json:"id"`
			Msg      string          `json:"msg"`
			Data     string          `json:"data"`
			Severity json.RawMessage `json:"severity"`
			Ver      string          `json:"ver"`
			Tags     []string        `json:"tags"`
		} `json:"data"`
	} `json:"messages"`
}

// ModSecurity 2 JSON, also written by Coraza's JSONLegacy format.
type m2Entry struct {
	Transaction struct {
		Time          string `json:"time"`
		TransactionID string `json:"transaction_id"`
		RemoteAddress string `json:"remote_address"`
	} `json:"transaction"`
	Request *struct {
		RequestLine string            `json:"request_line"`
		Headers     map[string]string `json:"headers"`
		Body        []string          `json:"body"`
	} `json:"request"`
	Response *struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
	} `json:"response"`
	AuditData *struct {
		Messages []string `json:"messages"`
		Action   *struct {
			Intercepted bool `json:"intercepted"`
		} `json:"action"`
		Producer []string `json:"producer"`
		Server   string   `json:"server"`
	} `json:"audit_data"`
}

// ParseJSON parses one JSON audit log entry, detecting its format.
func ParseJSON(line []byte) (*Event, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil, err
	}
	_, hasAudit := probe["audit_data"]
	_, hasRequest := probe["request"]
	_, hasMessages := probe["messages"]
	var tx map[string]json.RawMessage
	_ = json.Unmarshal(probe["transaction"], &tx)
	_, hasUniqueID := tx["unique_id"]
	_, hasTxID := tx["transaction_id"]
	switch {
	case hasAudit || hasRequest || hasTxID:
		return parseM2JSON(line)
	case hasUniqueID:
		return parseM3JSON(line)
	case hasMessages || tx["id"] != nil:
		return parseCorazaJSON(line)
	}
	return nil, errors.New("unrecognized JSON audit log entry")
}

func parseM3JSON(line []byte) (*Event, error) {
	var in m3Entry
	if err := json.Unmarshal(line, &in); err != nil {
		return nil, err
	}
	t := in.Transaction
	ev := &Event{
		SchemaVersion: SchemaVersion,
		Engine:        Engine{Name: "modsec3", Version: versionAfter(t.Producer.ModSecurity, "ModSecurity v"), Connector: t.Producer.Connector},
		CRSVersion:    crsVersion(t.Producer.Components...),
		TransactionID: t.UniqueID,
		Timestamp:     t.TimeStamp,
		ClientIP:      t.ClientIP,
		Server:        t.Request.Hostname,
		Interrupted:   t.IsInterrupted,
		Matches:       []Match{},
		Source:        Source{Format: FormatModSec3JSON},
		Request: Request{
			Method:   t.Request.Method,
			URI:      t.Request.URI,
			Protocol: httpVersion(t.Request.HTTPVersion),
			Headers:  headersFromMap(t.Request.Headers),
			Body:     t.Request.Body,
		},
		Response: &Response{Status: t.Response.HTTPCode, Headers: headersFromMap(t.Response.Headers)},
	}
	splitURI(&ev.Request)
	for _, msg := range t.Messages {
		d := msg.Details
		id, err := strconv.Atoi(d.RuleID)
		if err != nil {
			continue
		}
		line, _ := strconv.Atoi(d.LineNumber)
		m := Match{RuleID: id, Message: d.Match, Msg: msg.Message, Data: d.Data, Severity: severityName(d.Severity),
			Tags: d.Tags, File: d.File, Line: line, Version: d.Ver}
		m.finish(d.Match)
		ev.Matches = append(ev.Matches, m)
	}
	return ev, nil
}

func parseCorazaJSON(line []byte) (*Event, error) {
	var in corazaEntry
	if err := json.Unmarshal(line, &in); err != nil {
		return nil, err
	}
	t := in.Transaction
	ev := &Event{
		SchemaVersion: SchemaVersion,
		Engine:        Engine{Name: "coraza"},
		TransactionID: t.ID,
		Timestamp:     t.Timestamp,
		ClientIP:      t.ClientIP,
		Interrupted:   t.IsInterrupted,
		Matches:       []Match{},
		Source:        Source{Format: FormatCorazaJSON},
	}
	if p := t.Producer; p != nil {
		ev.Engine.Version = p.Version
		ev.Engine.Connector = p.Connector
		ev.CRSVersion = crsVersion(p.Rulesets...)
	}
	if r := t.Request; r != nil {
		ev.Request = Request{Method: r.Method, URI: r.URI, Protocol: r.Protocol, Headers: headersFromMulti(r.Headers), Body: r.Body}
		if ev.Request.Protocol == "" && r.HTTPVersion != "" {
			ev.Request.Protocol = "HTTP/" + strings.TrimPrefix(r.HTTPVersion, "HTTP/")
		}
		splitURI(&ev.Request)
		ev.Server = ev.Request.Header("Host")
	}
	if r := t.Response; r != nil {
		ev.Response = &Response{Status: r.Status, Headers: headersFromMulti(r.Headers)}
	}
	if ev.Server == "" {
		ev.Server = t.ServerID
	}
	for _, msg := range in.Messages {
		if msg.Data == nil || msg.Data.ID == 0 {
			// Coraza 3.8.2 leaves data null in its JSON format and writes
			// the match as a ModSecurity style line in error_message.
			text := msg.ErrorMessage
			if _, after, ok := strings.Cut(text, "Coraza: "); ok {
				text = after
			}
			if m, ok := parseMessageLine(text); ok {
				ev.Matches = append(ev.Matches, m)
			}
			continue
		}
		d := msg.Data
		m := Match{RuleID: d.ID, Message: msg.Message, Msg: d.Msg, Data: d.Data, Severity: severityName(rawString(d.Severity)),
			Tags: d.Tags, File: d.File, Line: d.Line, Version: d.Ver}
		text := msg.ErrorMessage
		if i := strings.Index(text, ` [file "`); i >= 0 {
			text = text[:i]
		}
		m.finish(text)
		ev.Matches = append(ev.Matches, m)
	}
	return ev, nil
}

func parseM2JSON(line []byte) (*Event, error) {
	var in m2Entry
	if err := json.Unmarshal(line, &in); err != nil {
		return nil, err
	}
	ev := &Event{
		SchemaVersion: SchemaVersion,
		Engine:        Engine{Name: "unknown"},
		TransactionID: in.Transaction.TransactionID,
		Timestamp:     in.Transaction.Time,
		ClientIP:      in.Transaction.RemoteAddress,
		Matches:       []Match{},
		Source:        Source{Format: FormatModSec2JSON},
	}
	if r := in.Request; r != nil {
		if err := parseRequestLine(r.RequestLine, &ev.Request); err != nil {
			return nil, err
		}
		ev.Request.Headers = headersFromMap(r.Headers)
		ev.Request.Body = strings.Join(r.Body, "")
		ev.Server = ev.Request.Header("Host")
	}
	if r := in.Response; r != nil {
		ev.Response = &Response{Status: r.Status, Headers: headersFromMap(r.Headers)}
	}
	if ad := in.AuditData; ad != nil {
		ev.Engine = engineFromProducers(ad.Producer)
		ev.CRSVersion = crsVersion(ad.Producer...)
		ev.Interrupted = ad.Action != nil && ad.Action.Intercepted
		for _, s := range ad.Messages {
			if m, ok := parseMessageLine(s); ok {
				ev.Matches = append(ev.Matches, m)
			}
		}
	}
	return ev, nil
}

func engineFromProducers(ps []string) Engine {
	for _, p := range ps {
		if v := versionAfter(p, "ModSecurity for Apache/"); v != "" {
			return Engine{Name: "modsec2", Version: v, Connector: "apache"}
		}
		if v := versionAfter(p, "ModSecurity for nginx/"); v != "" {
			return Engine{Name: "modsec2", Version: v, Connector: "nginx"}
		}
		if strings.Contains(strings.ToLower(p), "coraza") {
			return Engine{Name: "coraza", Connector: p}
		}
	}
	return Engine{Name: "unknown"}
}

// versionAfter returns the version that follows prefix in s ("ModSecurity
// v3.0.18 (Linux)" with prefix "ModSecurity v" gives "3.0.18").
func versionAfter(s, prefix string) string {
	i := strings.Index(s, prefix)
	if i < 0 {
		return ""
	}
	v := s[i+len(prefix):]
	if j := strings.IndexAny(v, " ("); j >= 0 {
		v = v[:j]
	}
	return v
}

func parseRequestLine(line string, r *Request) error {
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return fmt.Errorf("bad request line %q", line)
	}
	r.Method, r.URI = parts[0], parts[1]
	if len(parts) > 2 {
		r.Protocol = parts[2]
	}
	splitURI(r)
	return nil
}

func httpVersion(raw json.RawMessage) string {
	s := rawString(raw)
	if s == "" {
		return ""
	}
	return "HTTP/" + strings.TrimPrefix(s, "HTTP/")
}

// rawString reads a JSON string or number as a string.
func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}
