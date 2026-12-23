// Package ir defines the exclusion intermediate representation emitted by the
// model and consumed by the renderer and the harness (ADR 0004).
package ir

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/felicabrera/tamiz/schemas"
)

// SchemaVersion is the IR version this package reads and writes.
const SchemaVersion = "0.1.0"

// Decision is the model's verdict on an event cluster.
type Decision string

// Decisions.
const (
	FalsePositive        Decision = "false_positive"
	Attack               Decision = "attack"
	InsufficientEvidence Decision = "insufficient_evidence"
)

// Action is what an exclusion does to the rules.
type Action string

// Actions.
const (
	RemoveTarget Action = "remove_target"
	RemoveRule   Action = "remove_rule"
)

// Match kinds for keys and paths.
const (
	MatchExact  = "exact"
	MatchPrefix = "prefix"
	MatchRegex  = "regex"
)

// Document is one IR document.
type Document struct {
	SchemaVersion string      `json:"schema_version"`
	Decision      Decision    `json:"decision"`
	Rationale     string      `json:"rationale"`
	Exclusions    []Exclusion `json:"exclusions"`
}

// Exclusion is one exclusion: rules, what to remove and where.
type Exclusion struct {
	RuleIDs       []int   `json:"rule_ids"`
	Action        Action  `json:"action"`
	Target        *Target `json:"target,omitempty"`
	Scope         Scope   `json:"scope"`
	Justification string  `json:"justification"`
}

// Target is the variable removed from the rules.
type Target struct {
	Collection string `json:"collection"`
	Key        string `json:"key,omitempty"`
	KeyMatch   string `json:"key_match,omitempty"`
}

// Scope restricts where an exclusion applies. The zero value is global.
type Scope struct {
	Path    *PathScope `json:"path,omitempty"`
	Methods []string   `json:"methods,omitempty"`
	Host    string     `json:"host,omitempty"`
}

// PathScope matches the request path (without query string).
type PathScope struct {
	Match string `json:"match"`
	Value string `json:"value"`
}

// Global reports whether the scope has no condition.
func (s Scope) Global() bool { return s.Path == nil && len(s.Methods) == 0 && s.Host == "" }

// KeyIsRegex reports whether the target key is a regular expression.
func (t *Target) KeyIsRegex() bool { return t != nil && t.KeyMatch == MatchRegex }

// scalars are variables that hold a single value and accept no key.
var scalars = []string{
	"REQUEST_BODY", "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME",
	"REQUEST_BASENAME", "REQUEST_LINE", "QUERY_STRING",
}

// XMLAll is the XPath CRS rules read from XML bodies: all the text at once.
const XMLAll = "/*"

// WholeCollection reports whether the target names a collection where a
// narrower key could be given. XML is not one: CRS reads XML:/* only, so no
// narrower exclusion exists.
func (t *Target) WholeCollection() bool {
	return t != nil && t.Key == "" && !IsScalar(t.Collection) && t.Collection != "XML"
}

// IsScalar reports whether collection is a single-valued variable.
func IsScalar(collection string) bool { return slices.Contains(scalars, collection) }

var reHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// Parse decodes and validates an IR document: first against the JSON Schema,
// then with the semantic checks the schema cannot express.
func Parse(data []byte) (*Document, error) {
	if err := schemas.Validate(schemas.Exclusion, data); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	var d Document
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	d.normalize()
	if err := d.Check(); err != nil {
		return nil, err
	}
	return &d, nil
}

func (d *Document) normalize() {
	for i := range d.Exclusions {
		e := &d.Exclusions[i]
		if e.Target != nil && e.Target.KeyMatch == "" {
			e.Target.KeyMatch = MatchExact
		}
		e.Scope.Host = strings.ToLower(e.Scope.Host)
	}
}

// Check runs the semantic validation.
func (d *Document) Check() error {
	var errs []error
	seen := map[string]int{}
	for i, e := range d.Exclusions {
		p := fmt.Sprintf("exclusions[%d]", i)
		if t := e.Target; t != nil {
			if IsScalar(t.Collection) && t.Key != "" {
				errs = append(errs, fmt.Errorf("%s: %s takes no key", p, t.Collection))
			}
			if t.KeyMatch == MatchRegex && t.Key == "" {
				errs = append(errs, fmt.Errorf("%s: key_match regex needs a key", p))
			}
		}
		if ps := e.Scope.Path; ps != nil && ps.Match != MatchRegex && !strings.HasPrefix(ps.Value, "/") {
			errs = append(errs, fmt.Errorf("%s: path %q must start with /", p, ps.Value))
		}
		if h := e.Scope.Host; h != "" && !reHost.MatchString(h) {
			errs = append(errs, fmt.Errorf("%s: invalid host %q", p, h))
		}
		key, _ := json.Marshal(struct {
			A Action
			T *Target
			S Scope
			R []int
		}{e.Action, e.Target, e.Scope, sortedCopy(e.RuleIDs)})
		if j, dup := seen[string(key)]; dup {
			errs = append(errs, fmt.Errorf("%s duplicates exclusions[%d]", p, j))
		}
		seen[string(key)] = i
	}
	return errors.Join(errs...)
}

func sortedCopy(in []int) []int {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// Marshal encodes the document with the current schema version.
func (d *Document) Marshal() ([]byte, error) {
	if d.SchemaVersion == "" {
		d.SchemaVersion = SchemaVersion
	}
	return json.MarshalIndent(d, "", "  ")
}
