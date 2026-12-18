package validate

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"

	"github.com/felicabrera/tamiz/internal/crs"
)

//go:embed corpus.json
var corpusJSON []byte

// Corpus maps a CRS attack tag (attack-sqli, attack-xss, ...) to payloads.
type Corpus map[string][]string

// DefaultCorpus returns the embedded probe corpus.
func DefaultCorpus() Corpus {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(corpusJSON, &raw); err != nil {
		panic(err)
	}
	c := Corpus{}
	for k, v := range raw {
		if strings.HasPrefix(k, "_") {
			continue
		}
		var ps []string
		if err := json.Unmarshal(v, &ps); err != nil {
			panic(err)
		}
		c[k] = ps
	}
	return c
}

// defaultFamilies are probed when the excluded rules carry no attack tag
// that the corpus knows (for example protocol enforcement rules).
var defaultFamilies = []string{"attack-sqli", "attack-xss", "attack-rce"}

// Families returns the attack tags of the given rules that the corpus has
// payloads for, or the default families when there are none.
func (c Corpus) Families(ix *crs.Index, ruleIDs []int) []string {
	seen := map[string]bool{}
	for _, id := range ruleIDs {
		if ix == nil {
			break
		}
		r, ok := ix.Lookup(id)
		if !ok {
			continue
		}
		for _, t := range r.Tags {
			if _, known := c[t]; known {
				seen[t] = true
			}
		}
	}
	if len(seen) == 0 {
		for _, f := range defaultFamilies {
			seen[f] = true
		}
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
