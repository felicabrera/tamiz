package validate

import (
	"testing"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
)

var form = engine.Request{Method: "POST", URI: "/api/comments?lang=en",
	Headers: []auditlog.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
	Body:    "comment=hi&id=3"}

func TestInjectArgs(t *testing.T) {
	r, ok := Inject(form, Location{"ARGS", "comment"}, "<x>")
	if !ok || r.Body != "comment=%3Cx%3E&id=3" || r.URI != form.URI {
		t.Fatalf("%+v", r)
	}
	r, _ = Inject(form, Location{"ARGS", "lang"}, "a b")
	if r.URI != "/api/comments?lang=a+b" || r.Body != form.Body {
		t.Fatalf("%+v", r)
	}
	r, _ = Inject(form, Location{"ARGS", "new"}, "v")
	if r.Body != "comment=hi&id=3&new=v" {
		t.Fatalf("%+v", r)
	}
	if form.Body != "comment=hi&id=3" {
		t.Fatal("input was modified")
	}
}

func TestInjectHeadersAndCookies(t *testing.T) {
	r, ok := Inject(form, Location{"REQUEST_COOKIES", "sid"}, "x y")
	if !ok || r.Headers[len(r.Headers)-1].Value != "sid=x+y" {
		t.Fatalf("%+v", r.Headers)
	}
	r, _ = Inject(r, Location{"REQUEST_COOKIES", "pref"}, "1")
	if r.Headers[len(r.Headers)-1].Value != "sid=x+y; pref=1" {
		t.Fatalf("%+v", r.Headers)
	}
	if _, ok := Inject(form, Location{"REQUEST_HEADERS", "Host"}, "x"); ok {
		t.Fatal("Host must not be injected")
	}
	if _, ok := Inject(form, Location{"REQUEST_BODY", ""}, "x"); ok {
		t.Fatal("scalar locations are not injectable")
	}
}

func TestWithMethod(t *testing.T) {
	g := WithMethod(form, "GET")
	if g.URI != "/api/comments?lang=en&comment=hi&id=3" || g.Body != "" {
		t.Fatalf("%+v", g)
	}
	p := WithMethod(engine.Request{Method: "GET", URI: "/s?q=1"}, "POST")
	if p.URI != "/s" || p.Body != "q=1" || !isForm(p) {
		t.Fatalf("%+v", p)
	}
	if WithPath(form, "/other").URI != "/other?lang=en" {
		t.Fatal("WithPath")
	}
}
