// Package engine drives the WAF engines of the verification harness: the
// ModSecurity 2 and libmodsecurity 3 containers, and Coraza in process.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/slot"
	"github.com/felicabrera/tamiz/internal/target"
)

// Request is one HTTP request sent to a slot. URI is sent as is, without
// normalization, so payloads reach the engine exactly as written.
type Request struct {
	ID      string            `json:"id,omitempty"`
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers []auditlog.Header `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Version is HTTP/1.1 (the default) or HTTP/1.0.
	Version string `json:"version,omitempty"`
}

// protocol returns the request's HTTP version or an error for versions the
// harness does not send.
func (r Request) protocol() (string, error) {
	switch r.Version {
	case "", "HTTP/1.1":
		return "HTTP/1.1", nil
	case "HTTP/1.0":
		return "HTTP/1.0", nil
	}
	return "", fmt.Errorf("unsupported HTTP version %q", r.Version)
}

// Result is what the engine did with a request.
type Result struct {
	Status  int  `json:"status"`
	Blocked bool `json:"blocked"`
	// Event is the audit log entry of the request, with its rule matches. It
	// is nil when the entry could not be found.
	Event *auditlog.Event `json:"event,omitempty"`
}

// RuleIDs returns the matched rule ids, or nil when no event was found.
func (r *Result) RuleIDs() []int {
	if r.Event == nil {
		return nil
	}
	return r.Event.RuleIDs()
}

// Load is the configuration to install in one slot.
type Load struct {
	Slot      int
	Target    target.Target
	BeforeCRS string
	AfterCRS  string
	// AuditFormat is JSON (default) or Native.
	AuditFormat string
}

// Engine is one engine with a fixed number of isolated slots.
type Engine interface {
	Kind() target.Engine
	Slots() int
	// Versions reports the component versions of the engine.
	Versions(ctx context.Context) (map[string]string, error)
	// Load installs configurations. It returns one error per load (nil when
	// that slot loaded); a slot that fails to load is left disabled. The
	// returned error is for failures that affect every slot.
	Load(ctx context.Context, loads []Load) ([]error, error)
	// Send sends a request to a slot.
	Send(ctx context.Context, slot int, req Request) (*Result, error)
	Close() error
}

// DefaultHost is sent when a request has no Host header.
const DefaultHost = "localhost"

// hostOf returns the request's Host header, or DefaultHost.
func hostOf(r Request) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, "Host") && h.Value != "" {
			return h.Value
		}
	}
	return DefaultHost
}

// withoutReserved drops the harness headers from a request under test.
func withoutReserved(hs []auditlog.Header) []auditlog.Header {
	out := make([]auditlog.Header, 0, len(hs)+1)
	for _, h := range hs {
		if !slot.IsReserved(h.Name) {
			out = append(out, h)
		}
	}
	return out
}

// isFraming reports headers that the harness sets itself: bodies are sent as
// plain bytes with their own Content-Length, so a logged Transfer-Encoding or
// Content-Length must not be replayed.
func isFraming(name string) bool {
	return strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") || strings.EqualFold(name, "Connection")
}

// hasBody reports whether a Content-Length is sent.
func hasBody(r Request) bool {
	return r.Body != "" || r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH"
}

// BlockStatus is the status CRS uses to deny a request.
const BlockStatus = 403

// NewID returns a random request or generation id.
func NewID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
