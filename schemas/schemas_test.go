package schemas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var update = flag.Bool("update", false, "rewrite schemas.lock after bumping schema versions")

type lockEntry struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// TestSchemaLock fails when a schema file changes but its schema_version does
// not. After bumping the version, run: go test ./schemas -update
func TestSchemaLock(t *testing.T) {
	current := map[string]lockEntry{}
	for _, name := range Names() {
		raw, err := Raw(name)
		if err != nil {
			t.Fatal(err)
		}
		v, err := Version(name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		current[name] = lockEntry{Version: v, SHA256: hex.EncodeToString(sum[:])}
	}
	if *update {
		b, _ := json.MarshalIndent(current, "", "  ")
		if err := os.WriteFile("schemas.lock", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile("schemas.lock")
	if err != nil {
		t.Fatalf("read schemas.lock (create it with go test ./schemas -update): %v", err)
	}
	var locked map[string]lockEntry
	if err := json.Unmarshal(b, &locked); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(current))
	for n := range current {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		cur, old := current[n], locked[n]
		switch {
		case old.SHA256 == "":
			t.Errorf("%s is not in schemas.lock; run go test ./schemas -update", n)
		case cur.SHA256 != old.SHA256 && cur.Version == old.Version:
			t.Errorf("%s changed but schema_version is still %s: bump it, then run go test ./schemas -update", n, cur.Version)
		case cur.SHA256 != old.SHA256:
			t.Errorf("%s was bumped to %s; refresh the lock with go test ./schemas -update", n, cur.Version)
		}
	}
}

func TestValidateRejectsUnknownSchema(t *testing.T) {
	if err := Validate("nope.json", []byte(`{}`)); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExclusionSchemaExamples(t *testing.T) {
	c := jsonschema.NewCompiler()
	raw, err := jsonschema.UnmarshalJSON(bytes.NewReader(ExclusionDecoding))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("decoding.json", raw); err != nil {
		t.Fatal(err)
	}
	decoding, err := c.Compile("decoding.json")
	if err != nil {
		t.Fatal(err)
	}
	// The decoding schema must accept and reject the same documents.
	validateDecoding := func(doc string) error {
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		return decoding.Validate(v)
	}
	valid := []string{
		`{"schema_version":"0.1.0","decision":"attack","rationale":"union select in a search box","exclusions":[]}`,
		`{"schema_version":"0.1.0","decision":"false_positive","rationale":"free text","exclusions":[
		  {"rule_ids":[942100],"action":"remove_target","target":{"collection":"ARGS","key":"comment"},
		   "scope":{"path":{"match":"exact","value":"/api/comments"},"methods":["POST"]},"justification":"comment body"}]}`,
		`{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		  {"rule_ids":[920350],"action":"remove_rule","scope":{"host":"intranet.example"},"justification":"j"}]}`,
	}
	for i, doc := range valid {
		if err := Validate(Exclusion, []byte(doc)); err != nil {
			t.Errorf("valid[%d]: %v", i, err)
		}
		if err := validateDecoding(doc); err != nil {
			t.Errorf("valid[%d], decoding schema: %v", i, err)
		}
	}
	invalid := map[string]string{
		"attack with exclusions": `{"schema_version":"0.1.0","decision":"attack","rationale":"r","exclusions":[
		  {"rule_ids":[1],"action":"remove_rule","scope":{},"justification":"j"}]}`,
		"false positive without exclusions": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[]}`,
		"remove_target without target": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		  {"rule_ids":[1],"action":"remove_target","scope":{},"justification":"j"}]}`,
		"remove_rule with target": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		  {"rule_ids":[1],"action":"remove_rule","target":{"collection":"ARGS"},"scope":{},"justification":"j"}]}`,
		"unknown collection": `{"schema_version":"0.1.0","decision":"false_positive","rationale":"r","exclusions":[
		  {"rule_ids":[1],"action":"remove_target","target":{"collection":"TX"},"scope":{},"justification":"j"}]}`,
		"wrong version": `{"schema_version":"9.9.9","decision":"attack","rationale":"r","exclusions":[]}`,
		"extra field":   `{"schema_version":"0.1.0","decision":"attack","rationale":"r","exclusions":[],"sql":"x"}`,
	}
	for name, doc := range invalid {
		if err := Validate(Exclusion, []byte(doc)); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
		if err := validateDecoding(doc); err == nil {
			t.Errorf("%s: expected a validation error from the decoding schema", name)
		}
	}
}

// TestDecodingSchemaIsDerived keeps the parts both schemas share the same.
func TestDecodingSchemaIsDerived(t *testing.T) {
	raw, err := Raw(Exclusion)
	if err != nil {
		t.Fatal(err)
	}
	type doc struct {
		Properties map[string]any            `json:"properties"`
		Defs       map[string]map[string]any `json:"$defs"`
	}
	var full, dec doc
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(ExclusionDecoding, &dec); err != nil {
		t.Fatal(err)
	}
	same := func(name string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s differs: update schemas/decoding/exclusion.json", name)
		}
	}
	for _, d := range []string{"target", "scope"} {
		same(d, full.Defs[d], dec.Defs[d])
	}
	props := func(d doc, name string) map[string]any { return d.Defs[name]["properties"].(map[string]any) }
	for _, variant := range []string{"remove_target", "remove_rule"} {
		for _, k := range []string{"rule_ids", "scope", "justification"} {
			same(variant+"."+k, props(full, "exclusion")[k], props(dec, variant)[k])
		}
	}
	for _, variant := range []string{"tuning", "refusal"} {
		for _, k := range []string{"schema_version", "rationale"} {
			same(variant+"."+k, full.Properties[k], props(dec, variant)[k])
		}
	}
}
