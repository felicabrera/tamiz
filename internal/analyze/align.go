package analyze

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/felicabrera/tamiz/internal/ir"
)

// Limits of the exclusion schema.
const (
	maxRuleIDs    = 8
	maxExclusions = 8
)

// Align corrects the rule lists of an answer with the event, and reports
// whether it changed anything. The log says which rules matched on each target,
// so the model does not have to copy that list right: the choice of the targets
// and of the scope is its answer, the rules of a target are a fact.
//
// It never adds a target, and an answer without one right rule for a target it
// names is left as it is. A rule that did not match the request at all stays,
// and Check refuses it.
func Align(d *ir.Document, c *Cluster) bool {
	reported := func(e ir.Exclusion, id int) (here, elsewhere bool) {
		for _, m := range c.Event.Matches {
			if m.RuleID != id || opaque(m.Target) {
				continue
			}
			collection, key := splitTarget(m.Target)
			if sameTarget(e.Target, collection, key) {
				return true, false
			}
			elsewhere = true
		}
		return false, elsewhere
	}
	var out []ir.Exclusion
	done := map[string]int{} // target and scope to the rules' index in ids
	var ids [][]int
	var first []ir.Exclusion
	var right []bool // the answer has at least one rule of the target right
	for _, e := range d.Exclusions {
		if e.Action != ir.RemoveTarget || e.Target == nil {
			out = append(out, e)
			continue
		}
		k := exclusionKey(e)
		i, seen := done[k]
		if !seen {
			i = len(ids)
			done[k] = i
			first, ids = append(first, e), append(ids, nil)
			right = append(right, false)
			for _, id := range c.RuleIDs {
				if here, _ := reported(e, id); here {
					ids[i] = append(ids[i], id)
				}
			}
		}
		for _, id := range e.RuleIDs {
			here, elsewhere := reported(e, id)
			right[i] = right[i] || here
			if !here && !elsewhere && !slices.Contains(ids[i], id) {
				ids[i] = append(ids[i], id)
			}
		}
	}
	if slices.Contains(right, false) {
		return false // the target itself is in doubt: Check explains it
	}
	for i, e := range first {
		slices.Sort(ids[i])
		for chunk := range slices.Chunk(ids[i], maxRuleIDs) {
			e.RuleIDs = chunk
			out = append(out, e)
		}
	}
	if len(out) > maxExclusions || sameRules(d.Exclusions, out) {
		return false
	}
	d.Exclusions = out
	return true
}

func splitTarget(t string) (collection, key string) {
	collection, key, _ = strings.Cut(t, ":")
	return collection, key
}

// exclusionKey is the same for exclusions of one target in one scope.
func exclusionKey(e ir.Exclusion) string {
	b, _ := json.Marshal([]any{e.Target, e.Scope}) // plain data, cannot fail
	return string(b)
}

// sameRules reports whether two lists exclude the same rules on the same
// targets, whatever their order.
func sameRules(a, b []ir.Exclusion) bool {
	flat := func(x []ir.Exclusion) []string {
		var out []string
		for _, e := range x {
			for _, id := range e.RuleIDs {
				out = append(out, fmt.Sprint(e.Action, id, exclusionKey(e)))
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(flat(a), flat(b))
}

// Uncovered lists the targets with matches that no exclusion of the answer
// covers. The request can still be blocked for them.
func Uncovered(d *ir.Document, c *Cluster) []string {
	var out []string
	for _, m := range c.Event.Matches {
		if !IsDetection(m.RuleID) || opaque(m.Target) || slices.Contains(out, m.Target) {
			continue
		}
		collection, key := splitTarget(m.Target)
		covered := slices.ContainsFunc(d.Exclusions, func(e ir.Exclusion) bool {
			return slices.Contains(e.RuleIDs, m.RuleID) && (e.Action == ir.RemoveRule || sameTarget(e.Target, collection, key))
		})
		if !covered {
			out = append(out, m.Target)
		}
	}
	return out
}
