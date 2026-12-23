package validate

import (
	"net/url"
	"strings"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
)

// Location is where a payload is placed in a request.
type Location struct {
	Collection string
	Key        string
}

func (l Location) String() string {
	if l.Key == "" {
		return l.Collection
	}
	return l.Collection + ":" + l.Key
}

// parseLocation reads a matched target such as ARGS:comment.
func parseLocation(s string) Location {
	c, k, _ := strings.Cut(s, ":")
	return Location{Collection: c, Key: k}
}

func clone(r engine.Request) engine.Request {
	r.Headers = append([]auditlog.Header(nil), r.Headers...)
	r.ID = ""
	return r
}

func isForm(r engine.Request) bool {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, "Content-Type") && strings.Contains(strings.ToLower(h.Value), "application/x-www-form-urlencoded") {
			return true
		}
	}
	return false
}

// setPair replaces the value of key in an urlencoded string, or appends the
// pair when the key is absent. The value is encoded; other pairs are kept
// byte for byte.
func setPair(raw, key, value string) string {
	enc := url.QueryEscape(key) + "=" + url.QueryEscape(value)
	if raw == "" {
		return enc
	}
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		k, _, _ := strings.Cut(p, "=")
		if dk, err := url.QueryUnescape(k); err == nil && dk == key {
			parts[i] = enc
			return strings.Join(parts, "&")
		}
	}
	return raw + "&" + enc
}

func hasPair(raw, key string) bool {
	for p := range strings.SplitSeq(raw, "&") {
		k, _, _ := strings.Cut(p, "=")
		if dk, err := url.QueryUnescape(k); err == nil && dk == key && p != "" {
			return true
		}
	}
	return false
}

func setQuery(r *engine.Request, key, value string) {
	path, q, _ := strings.Cut(r.URI, "?")
	r.URI = path + "?" + setPair(q, key, value)
}

func setHeader(r *engine.Request, name, value string) {
	for i, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			r.Headers[i].Value = value
			return
		}
	}
	r.Headers = append(r.Headers, auditlog.Header{Name: name, Value: value})
}

func setCookie(r *engine.Request, name, value string) {
	enc := name + "=" + url.QueryEscape(value)
	for i, h := range r.Headers {
		if strings.EqualFold(h.Name, "Cookie") {
			parts := strings.Split(h.Value, ";")
			for j, p := range parts {
				k, _, _ := strings.Cut(strings.TrimSpace(p), "=")
				if k == name {
					parts[j] = " " + enc
					r.Headers[i].Value = strings.TrimSpace(strings.Join(parts, ";"))
					return
				}
			}
			r.Headers[i].Value = h.Value + "; " + enc
			return
		}
	}
	r.Headers = append(r.Headers, auditlog.Header{Name: "Cookie", Value: enc})
}

// Inject places payload at loc in a copy of r. It reports false when the
// location cannot be written (for example REQUEST_URI).
func Inject(r engine.Request, loc Location, payload string) (engine.Request, bool) {
	out := clone(r)
	if loc.Collection == "XML" {
		if !isXML(r) {
			return out, false
		}
		var ok bool
		out.Body, ok = injectXML(r.Body, payload)
		return out, ok
	}
	if loc.Key == "" {
		return out, false
	}
	_, query, _ := strings.Cut(r.URI, "?")
	switch loc.Collection {
	case "ARGS":
		if !hasPair(query, loc.Key) {
			if b, ok := injectBody(r, loc.Key, payload); ok {
				out.Body = b
				return out, true
			}
		}
		switch {
		case hasPair(query, loc.Key):
			setQuery(&out, loc.Key, payload)
		case isForm(r) && hasPair(r.Body, loc.Key):
			out.Body = setPair(r.Body, loc.Key, payload)
		case isForm(r):
			out.Body = setPair(r.Body, loc.Key, payload)
		default:
			setQuery(&out, loc.Key, payload)
		}
	case "ARGS_GET":
		setQuery(&out, loc.Key, payload)
	case "ARGS_POST":
		if b, ok := injectBody(r, loc.Key, payload); ok {
			out.Body = b
			return out, true
		}
		if !isForm(r) {
			return out, false
		}
		out.Body = setPair(r.Body, loc.Key, payload)
	case "REQUEST_HEADERS":
		if strings.EqualFold(loc.Key, "Host") || strings.EqualFold(loc.Key, "Content-Length") {
			return out, false
		}
		setHeader(&out, loc.Key, payload)
	case "REQUEST_COOKIES":
		setCookie(&out, loc.Key, payload)
	default:
		return out, false
	}
	return out, true
}

// injectBody writes an argument into a JSON or multipart body.
func injectBody(r engine.Request, key, payload string) (string, bool) {
	switch {
	case isJSON(r):
		return injectJSON(r.Body, key, payload)
	case isMultipart(r):
		return injectMultipart(contentType(r), r.Body, key, payload)
	}
	return "", false
}

// WithPath returns a copy of r with another path and the same query.
func WithPath(r engine.Request, path string) engine.Request {
	out := clone(r)
	_, q, hasQ := strings.Cut(r.URI, "?")
	out.URI = path
	if hasQ {
		out.URI += "?" + q
	}
	return out
}

// WithMethod returns a copy of r sent with another method. Moving between
// GET and POST moves urlencoded parameters between the query and the body.
func WithMethod(r engine.Request, method string) engine.Request {
	out := clone(r)
	out.Method = method
	path, q, _ := strings.Cut(r.URI, "?")
	switch {
	case method == "GET" && isForm(r):
		merged := q
		if r.Body != "" {
			if merged != "" {
				merged += "&"
			}
			merged += r.Body
		}
		out.URI, out.Body = path, ""
		if merged != "" {
			out.URI += "?" + merged
		}
		var hs []auditlog.Header
		for _, h := range out.Headers {
			if !strings.EqualFold(h.Name, "Content-Type") {
				hs = append(hs, h)
			}
		}
		out.Headers = hs
	case method == "POST" && r.Method == "GET":
		out.URI, out.Body = path, q
		setHeader(&out, "Content-Type", "application/x-www-form-urlencoded")
	}
	return out
}
