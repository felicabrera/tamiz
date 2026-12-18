package ir

import (
	"strings"
	"testing"
)

const good = `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
 {"rule_ids":[942100],"action":"remove_target","target":{"collection":"ARGS","key":"comment"},
  "scope":{"path":{"match":"exact","value":"/api/comments"},"methods":["POST"],"host":"App.Example"},"justification":"j"}]}`

func TestParseGood(t *testing.T) {
	d, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	e := d.Exclusions[0]
	if e.Target.KeyMatch != MatchExact {
		t.Errorf("key_match default not applied: %q", e.Target.KeyMatch)
	}
	if e.Scope.Host != "app.example" {
		t.Errorf("host not lowercased: %q", e.Scope.Host)
	}
	if e.Scope.Global() {
		t.Error("scope reported as global")
	}
	b, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatalf("round trip: %v", err)
	}
}

func TestSemanticErrors(t *testing.T) {
	cases := map[string]string{
		"scalar with key": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		 {"rule_ids":[1],"action":"remove_target","target":{"collection":"REQUEST_BODY","key":"x"},"scope":{},"justification":"j"}]}`,
		"regex without key": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		 {"rule_ids":[1],"action":"remove_target","target":{"collection":"ARGS","key_match":"regex"},"scope":{},"justification":"j"}]}`,
		"relative path": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		 {"rule_ids":[1],"action":"remove_rule","scope":{"path":{"match":"prefix","value":"api"}},"justification":"j"}]}`,
		"bad host": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		 {"rule_ids":[1],"action":"remove_rule","scope":{"host":"a b"},"justification":"j"}]}`,
		"duplicate": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		 {"rule_ids":[1,2],"action":"remove_rule","scope":{},"justification":"j"},
		 {"rule_ids":[2,1],"action":"remove_rule","scope":{},"justification":"other"}]}`,
		"schema violation": `{"schema_version":"0.1.0","decision":"maybe","rationale":"r","exclusions":[]}`,
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		} else if testing.Verbose() {
			t.Logf("%s: %v", name, strings.SplitN(err.Error(), "\n", 2)[0])
		}
	}
}
