package validate

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"strconv"
	"strings"

	"github.com/felicabrera/tamiz/internal/engine"
)

func contentType(r engine.Request) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			return h.Value
		}
	}
	return ""
}

func mediaType(r engine.Request) string {
	mt, _, _ := strings.Cut(contentType(r), ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

func isJSON(r engine.Request) bool {
	mt := mediaType(r)
	return r.Body != "" && (mt == "application/json" || strings.HasSuffix(mt, "+json"))
}

func isXML(r engine.Request) bool {
	mt := mediaType(r)
	return r.Body != "" && (mt == "application/xml" || mt == "text/xml" || strings.HasSuffix(mt, "+xml"))
}

func isMultipart(r engine.Request) bool {
	return r.Body != "" && mediaType(r) == "multipart/form-data"
}

// jsonNames are the names the engines give one JSON value in ARGS, verified
// in the harness with CRS 4.25.2. For the second element of
// {"items": [..., {"n": v}]}:
//
//	Coraza 3.8.2            json.items.1.n
//	libmodsecurity 3.0.18   json.items.array_1.n
//	ModSecurity 2.9.16      items.items.n
//
// ModSecurity 2 names array elements after the array ("array" at the top
// level), so all elements of an array share one name.
type jsonNames struct{ coraza, modsec3, modsec2 string }

func (n jsonNames) match(key string) bool {
	return strings.EqualFold(key, n.coraza) || strings.EqualFold(key, n.modsec3) || strings.EqualFold(key, n.modsec2)
}

func joinDot(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// setJSON replaces every scalar of v whose name on some engine is key.
func setJSON(v any, n jsonNames, last, key, value string) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		found := false
		for k, c := range t {
			child := jsonNames{joinDot(n.coraza, k), joinDot(n.modsec3, k), joinDot(n.modsec2, k)}
			if nv, ok := setJSON(c, child, k, key, value); ok {
				t[k], found = nv, true
			}
		}
		return t, found
	case []any:
		found := false
		if n.modsec2 == "" {
			n.modsec2, last = "array", "array"
		}
		for i, c := range t {
			idx := strconv.Itoa(i)
			child := jsonNames{joinDot(n.coraza, idx), joinDot(n.modsec3, "array_"+idx), joinDot(n.modsec2, last)}
			if nv, ok := setJSON(c, child, last, key, value); ok {
				t[i], found = nv, true
			}
		}
		return t, found
	}
	if n.match(key) {
		return value, true
	}
	return v, false
}

// injectJSON replaces the value named key in a JSON body. A key that starts
// with "json." and names no value is added as a new top-level member.
func injectJSON(body, key, value string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return "", false
	}
	out, ok := setJSON(doc, jsonNames{coraza: "json", modsec3: "json"}, "", key, value)
	if !ok {
		obj, isObj := out.(map[string]any)
		name, prefixed := strings.CutPrefix(key, "json.")
		if !isObj || !prefixed || strings.Contains(name, ".") {
			return "", false
		}
		obj[name] = value
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return "", false
	}
	return strings.TrimSuffix(b.String(), "\n"), true
}

// injectMultipart replaces the value of a form field (not a file) in a
// multipart body, keeping every other byte.
func injectMultipart(contentType, body, key, value string) (string, bool) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return "", false
	}
	delim := "--" + params["boundary"]
	parts := strings.Split(body, delim)
	for i, p := range parts {
		head, _, ok := strings.Cut(p, "\r\n\r\n")
		if !ok {
			continue
		}
		for _, line := range strings.Split(head, "\r\n") {
			name, v, _ := strings.Cut(line, ":")
			if !strings.EqualFold(strings.TrimSpace(name), "Content-Disposition") {
				continue
			}
			_, dp, err := mime.ParseMediaType(strings.TrimSpace(v))
			if err != nil || dp["name"] != key {
				continue
			}
			if _, file := dp["filename"]; file {
				continue
			}
			parts[i] = head + "\r\n\r\n" + value + "\r\n"
			return strings.Join(parts, delim), true
		}
	}
	return "", false
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// injectXML replaces the text of an XML body: the first non-blank text node
// gets value and the others get a neutral word. The CRS rules read all the
// text at once (XML:/*), so text left in place could still match.
func injectXML(body, value string) (string, bool) {
	var b strings.Builder
	rest, done := body, false
	for rest != "" {
		open := strings.IndexByte(rest, '<')
		text := rest
		if open >= 0 {
			text = rest[:open]
		}
		switch {
		case strings.TrimSpace(text) == "":
			b.WriteString(text)
		case !done:
			b.WriteString(xmlEscaper.Replace(value))
			done = true
		default:
			b.WriteString(neutralValue)
		}
		if open < 0 {
			break
		}
		rest = rest[open:]
		end, n := ">", 1
		for _, d := range [][2]string{{"<!--", "-->"}, {"<![CDATA[", "]]>"}, {"<?", "?>"}} {
			if strings.HasPrefix(rest, d[0]) {
				end, n = d[1], len(d[1])
				break
			}
		}
		i := strings.Index(rest, end)
		if i < 0 {
			return "", false
		}
		if strings.HasPrefix(rest, "<![CDATA[") {
			if !done {
				b.WriteString(xmlEscaper.Replace(value))
				done = true
			} else {
				b.WriteString(neutralValue)
			}
		} else {
			_, _ = io.WriteString(&b, rest[:i+n])
		}
		rest = rest[i+n:]
	}
	return b.String(), done
}
