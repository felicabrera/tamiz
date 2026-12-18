package validate

import (
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
)

// HarnessVersion is the version of the validation procedure. It changes when
// steps, criteria or the probe corpus change, so verdicts from different
// procedures are never compared silently.
const HarnessVersion = "0.1.0"

// VerdictSchemaVersion is the schema_version of verdict documents.
const VerdictSchemaVersion = "0.1.0"

// Step statuses.
const (
	StatusPass    = "pass"
	StatusFail    = "fail"
	StatusSkipped = "skipped"
	StatusError   = "error"
)

// Verdict follows schemas/verdict.schema.json.
type Verdict struct {
	SchemaVersion  string        `json:"schema_version"`
	HarnessVersion string        `json:"harness_version"`
	CaseID         string        `json:"case_id"`
	Target         VerdictTarget `json:"target"`
	Passed         bool          `json:"passed"`
	Decision       ir.Decision   `json:"decision,omitempty"`
	Rendered       *Rendered     `json:"rendered,omitempty"`
	Lints          []render.Lint `json:"lints,omitempty"`
	Steps          Steps         `json:"steps"`
	Error          string        `json:"error,omitempty"`
	DurationMS     float64       `json:"duration_ms"`
}

// VerdictTarget is the target with the exact component versions.
type VerdictTarget struct {
	Engine     target.Engine     `json:"engine"`
	CRSVersion string            `json:"crs_version"`
	Paranoia   int               `json:"paranoia_level"`
	Versions   map[string]string `json:"versions"`
}

// Rendered is the SecLang that was loaded.
type Rendered struct {
	BeforeCRS string `json:"before_crs,omitempty"`
	AfterCRS  string `json:"after_crs,omitempty"`
}

// Steps holds the result of each validation step.
type Steps struct {
	Load                 *Step `json:"load,omitempty"`
	FalsePositiveCleared *Step `json:"false_positive_cleared,omitempty"`
	Security             *Step `json:"security,omitempty"`
	Regression           *Step `json:"regression,omitempty"`
	Minimality           *Step `json:"minimality,omitempty"`
}

// Step is the result of one step.
type Step struct {
	Status     string             `json:"status"`
	Detail     string             `json:"detail,omitempty"`
	DurationMS float64            `json:"duration_ms,omitempty"`
	Score      *float64           `json:"score,omitempty"`
	Metrics    map[string]float64 `json:"metrics,omitempty"`
	Evidence   []Evidence         `json:"evidence,omitempty"`
}

// Evidence is one observation supporting a step result.
type Evidence struct {
	Kind            string `json:"kind"`
	Probe           string `json:"probe,omitempty"`
	Status          int    `json:"status,omitempty"`
	Blocked         *bool  `json:"blocked,omitempty"`
	BaselineBlocked *bool  `json:"baseline_blocked,omitempty"`
	RuleIDs         []int  `json:"rule_ids,omitempty"`
	Message         string `json:"message,omitempty"`
}

func boolp(b bool) *bool { return &b }

// failed reports whether a step blocks a pass.
func (s *Step) failed() bool { return s != nil && (s.Status == StatusFail || s.Status == StatusError) }
