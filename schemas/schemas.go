// Package schemas embeds the JSON Schemas that form the contract between the
// Go tools and the Python ML pipeline, and compiles them for validation.
package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed *.schema.json
var files embed.FS

// ExclusionDecoding is the exclusion schema in the form sent to model servers
// as a response format. It accepts the same documents as Exclusion; only the
// conditions are written as alternatives, because servers that build a grammar
// ignore if/then and write required keys before optional ones (ADR 0011).
//
//go:embed decoding/exclusion.json
var ExclusionDecoding []byte

// Names of the embedded schemas.
const (
	Exclusion = "exclusion.schema.json"
	Event     = "event.schema.json"
	Verdict   = "verdict.schema.json"
	Case      = "case.schema.json"
	Example   = "example.schema.json"
)

var (
	once     sync.Once
	compiled map[string]*jsonschema.Schema
	errInit  error
)

func load() {
	c := jsonschema.NewCompiler()
	entries, err := files.ReadDir(".")
	if err != nil {
		errInit = err
		return
	}
	urls := map[string]string{}
	for _, e := range entries {
		b, err := files.ReadFile(e.Name())
		if err != nil {
			errInit = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			errInit = fmt.Errorf("%s: %w", e.Name(), err)
			return
		}
		// Register each schema under its $id so that a $ref from one schema to
		// another ("exclusion.schema.json") resolves against the referring
		// schema's $id.
		url := e.Name()
		if m, ok := doc.(map[string]any); ok {
			if id, ok := m["$id"].(string); ok && id != "" {
				url = id
			}
		}
		if err := c.AddResource(url, doc); err != nil {
			errInit = err
			return
		}
		urls[e.Name()] = url
	}
	compiled = map[string]*jsonschema.Schema{}
	for _, e := range entries {
		s, err := c.Compile(urls[e.Name()])
		if err != nil {
			errInit = fmt.Errorf("%s: %w", e.Name(), err)
			return
		}
		compiled[e.Name()] = s
	}
}

// Validate checks a JSON document against the named schema.
func Validate(name string, data []byte) error {
	once.Do(load)
	if errInit != nil {
		return errInit
	}
	s, ok := compiled[name]
	if !ok {
		return fmt.Errorf("unknown schema %q", name)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return s.Validate(doc)
}

// Raw returns the bytes of an embedded schema.
func Raw(name string) ([]byte, error) { return files.ReadFile(name) }

// Version returns the schema_version constant declared by a schema.
func Version(name string) (string, error) {
	b, err := files.ReadFile(name)
	if err != nil {
		return "", err
	}
	var s struct {
		Properties struct {
			SchemaVersion struct {
				Const string `json:"const"`
			} `json:"schema_version"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return "", err
	}
	if s.Properties.SchemaVersion.Const == "" {
		return "", fmt.Errorf("%s declares no schema_version const", name)
	}
	return s.Properties.SchemaVersion.Const, nil
}

// Names returns the file names of all embedded schemas, sorted.
func Names() []string {
	entries, err := files.ReadDir(".")
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
