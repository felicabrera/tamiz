package validate

import "github.com/felicabrera/tamiz/internal/ir"

// MinimalityVersion names the weights below (ADR 0006). Version 1 stopped
// counting XML as a whole collection.
const MinimalityVersion = "minimality-v1"

// ExclusionMinimality scores one exclusion in [0, 1]; 1 is the narrowest.
func ExclusionMinimality(e ir.Exclusion) float64 {
	s := 1.0
	if e.Scope.Global() {
		s -= 0.35
	}
	if e.Action == ir.RemoveRule {
		s -= 0.35
	}
	if t := e.Target; t != nil {
		if t.WholeCollection() {
			s -= 0.2
		}
		if t.KeyIsRegex() {
			s -= 0.1
		}
	}
	if p := e.Scope.Path; p != nil {
		switch p.Match {
		case ir.MatchPrefix:
			s -= 0.05
		case ir.MatchRegex:
			s -= 0.1
		}
	}
	if len(e.Scope.Methods) == 0 {
		s -= 0.05
	}
	if n := len(e.RuleIDs); n > 1 {
		s -= 0.05 * float64(n-1)
	}
	if s < 0 {
		return 0
	}
	return s
}

// Minimality scores a document as its broadest exclusion. Documents without
// exclusions score 1.
func Minimality(d *ir.Document) float64 {
	score := 1.0
	for _, e := range d.Exclusions {
		score = min(score, ExclusionMinimality(e))
	}
	return score
}
