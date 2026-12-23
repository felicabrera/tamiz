package validate

import (
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
)

func withBody(ct, body string) engine.Request {
	return engine.Request{Method: "POST", URI: "/api/x", Headers: []auditlog.Header{{Name: "Content-Type", Value: ct}}, Body: body}
}

func TestInjectJSONNames(t *testing.T) {
	body := `{"id":12345678901234567890,"items":[{"n":"a"},{"n":"b"}],"note":"hi","tags":["x","y"]}`
	for _, c := range []struct{ key, want string }{
		{"json.note", `"note":"P<"`},
		{"note", `"note":"P<"`},
		{"json.items.1.n", `"items":[{"n":"a"},{"n":"P<"}]`},
		{"json.items.array_1.n", `"items":[{"n":"a"},{"n":"P<"}]`},
		{"items.items.n", `"items":[{"n":"P<"},{"n":"P<"}]`},
		{"json.tags.0", `"tags":["P<","y"]`},
		{"tags.tags", `"tags":["P<","P<"]`},
		{"json.tamizsibling", `"tamizsibling":"P<"`},
	} {
		r, ok := Inject(withBody("application/json; charset=utf-8", body), Location{"ARGS", c.key}, "P<")
		if !ok || !strings.Contains(r.Body, c.want) || r.URI != "/api/x" {
			t.Errorf("%s: ok=%v uri=%s body=%s", c.key, ok, r.URI, r.Body)
		}
		if !strings.Contains(r.Body, "12345678901234567890") {
			t.Errorf("%s: number changed: %s", c.key, r.Body)
		}
	}
	r, ok := Inject(withBody("application/vnd.api+json", `[{"n":"a"}]`), Location{"ARGS", "array.array.n"}, "p")
	if !ok || r.Body != `[{"n":"p"}]` {
		t.Errorf("top-level array: %v %s", ok, r.Body)
	}
	// A name that is not in the body and has no json. prefix is a query argument.
	r, _ = Inject(withBody("application/json", body), Location{"ARGS", "q"}, "p")
	if r.URI != "/api/x?q=p" || r.Body != body {
		t.Errorf("query argument: %+v", r)
	}
}

func TestInjectMultipart(t *testing.T) {
	body := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nold\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nkeep\r\n--b--\r\n"
	req := withBody("multipart/form-data; boundary=b", body)
	r, ok := Inject(req, Location{"ARGS", "note"}, "new")
	if !ok || r.Body != strings.Replace(body, "old", "new", 1) {
		t.Fatalf("%v %q", ok, r.Body)
	}
	if r, _ = Inject(req, Location{"ARGS", "f"}, "new"); r.Body != body {
		t.Fatalf("file part changed: %q", r.Body)
	}
}

func TestInjectXML(t *testing.T) {
	body := `<?xml version="1.0"?><!-- c > --><a x="1"><b>one</b> <c><![CDATA[<two>]]></c><d>three</d></a>`
	r, ok := Inject(withBody("text/xml", body), Location{"XML", "/*"}, "1<2")
	want := `<?xml version="1.0"?><!-- c > --><a x="1"><b>1&lt;2</b> <c>tamiz</c><d>tamiz</d></a>`
	if !ok || r.Body != want {
		t.Fatalf("%v\n%s\n%s", ok, r.Body, want)
	}
	if _, ok := Inject(form, Location{"XML", "/*"}, "x"); ok {
		t.Fatal("a form has no XML location")
	}
}
