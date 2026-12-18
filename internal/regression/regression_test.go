package regression

import (
	"testing"
)

const v4 = `---
meta:
  author: "x"
rule_id: 941100
tests:
  - test_id: 1
    stages:
      - input:
          method: POST
          uri: "/post"
          version: "HTTP/1.0"
          headers:
            Host: localhost
            Content-Type: application/x-www-form-urlencoded
          data: "a=<script>"
        output:
          log:
            expect_ids: [941100]
  - test_id: 2
    stages:
      - input:
          encoded_request: "R0VUIC8gSFRUUC8xLjENCg0K"
        output:
          log:
            no_expect_ids: [941100]
`

const v3 = `---
meta:
  enabled: true
tests:
  - test_title: 941100-1
    stages:
      - stage:
          input:
            uri: '/?x=<script>'
            headers:
              Host: localhost
          output:
            log_contains: id "941100"
  - test_title: 941100-2
    stages:
      - stage:
          input:
            uri: '/'
          output:
            status: [200]
`

func TestParseV4(t *testing.T) {
	ts, err := parse([]byte(v4), 941100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].ID != "941100-1" {
		t.Fatalf("%+v", ts)
	}
	s := ts[0].Stages[0]
	if s.Skip != "" || s.Request.Method != "POST" || s.Request.Body != "a=<script>" || s.Request.Version != "HTTP/1.0" || len(s.Request.Headers) != 2 {
		t.Fatalf("%+v", s)
	}
	if !s.satisfied([]int{941100, 949110}) || s.satisfied([]int{949110}) {
		t.Fatal("expect_ids")
	}
	if ts[1].Stages[0].Skip != "raw request" {
		t.Fatalf("raw request not skipped: %+v", ts[1].Stages[0])
	}
}

func TestParseV3(t *testing.T) {
	ts, err := parse([]byte(v3), 941100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 {
		t.Fatalf("%+v", ts)
	}
	s := ts[0].Stages[0]
	if s.Request.Method != "GET" || len(s.Expect) != 1 || s.Expect[0] != 941100 {
		t.Fatalf("%+v", s)
	}
	if ts[1].Stages[0].Skip != "no log expectation" {
		t.Fatalf("%+v", ts[1].Stages[0])
	}
}
