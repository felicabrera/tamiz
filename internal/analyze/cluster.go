// Package analyze groups audit events into clusters, asks a model about each
// cluster and checks its answer before anything is shown (ADR 0010).
package analyze

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/felicabrera/tamiz/internal/auditlog"
)

var (
	reUUID  = regexp.MustCompile(`^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	reHex   = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reNum   = regexp.MustCompile(`^[0-9]+$`)
	reDate  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	reArray = regexp.MustCompile(`array_[0-9]+`)
)

// IsDetection reports whether a rule is an inbound CRS detection rule.
// Initialization, scoring, outbound and correlation rules are not what an
// inbound exclusion targets.
func IsDetection(id int) bool { return id >= 911000 && id <= 944999 }

// Blocked reports whether CRS blocked the request, or would have blocked it in
// DetectionOnly mode: the engine interrupted it, or the inbound anomaly score
// rule (949110, 949111) matched.
func Blocked(e *auditlog.Event) bool {
	return e.Interrupted || slices.ContainsFunc(e.Matches, func(m auditlog.Match) bool {
		return m.RuleID == 949110 || m.RuleID == 949111
	})
}

// PathShape replaces identifiers in path segments with placeholders.
func PathShape(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		switch {
		case reUUID.MatchString(s):
			segs[i] = "{uuid}"
		case reDate.MatchString(s):
			segs[i] = "{date}"
		case reNum.MatchString(s):
			segs[i] = "{n}"
		case reHex.MatchString(s):
			segs[i] = "{hex}"
		}
	}
	return strings.Join(segs, "/")
}

func targetKey(t string) string {
	c, k, _ := strings.Cut(t, ":")
	if strings.HasPrefix(c, "REQUEST_HEADERS") || strings.HasPrefix(c, "REQUEST_COOKIES") {
		k = strings.ToLower(k)
	}
	switch c {
	case "ARGS_GET", "ARGS_POST":
		c = "ARGS"
	case "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		c = "ARGS_NAMES"
	}
	return c + ":" + reArray.ReplaceAllString(k, "array_{n}")
}

// Cluster is a group of events with the same host, method, path shape and
// detections. The model is asked once per cluster.
type Cluster struct {
	Key            string          `json:"-"`
	Host           string          `json:"host,omitempty"`
	Method         string          `json:"method"`
	Path           string          `json:"path"`
	RuleIDs        []int           `json:"rule_ids"`
	Count          int             `json:"count"`
	TransactionIDs []string        `json:"transaction_ids"`
	Event          *auditlog.Event `json:"-"`
}

// maxTransactionIDs bounds the example ids kept for a cluster.
const maxTransactionIDs = 5

// NewCluster returns the cluster of one event, or nil when the event matched
// no detection rule.
func NewCluster(e *auditlog.Event) *Cluster {
	c := &Cluster{
		Method:         e.Request.Method,
		Path:           PathShape(e.Request.Path),
		Count:          1,
		TransactionIDs: []string{e.TransactionID},
		Event:          e,
	}
	c.Host, _, _ = strings.Cut(strings.ToLower(e.Request.Header("host")), ":")
	var found []string
	for _, m := range e.Matches {
		if IsDetection(m.RuleID) {
			found = append(found, fmt.Sprintf("%d@%s", m.RuleID, targetKey(m.Target)))
			c.RuleIDs = append(c.RuleIDs, m.RuleID)
		}
	}
	if len(found) == 0 {
		return nil
	}
	slices.Sort(found)
	slices.Sort(c.RuleIDs)
	c.RuleIDs = slices.Compact(c.RuleIDs)
	c.Key = strings.Join([]string{c.Host, c.Method, c.Path, strings.Join(slices.Compact(found), ",")}, " ")
	return c
}

func (c *Cluster) add(e *auditlog.Event) {
	c.Count++
	if len(c.TransactionIDs) < maxTransactionIDs {
		c.TransactionIDs = append(c.TransactionIDs, e.TransactionID)
	}
}

// Group clusters events, the largest cluster first.
func Group(events []*auditlog.Event) []*Cluster {
	byKey := map[string]*Cluster{}
	var out []*Cluster
	for _, e := range events {
		c := NewCluster(e)
		if c == nil {
			continue
		}
		if old := byKey[c.Key]; old != nil {
			old.add(e)
			continue
		}
		byKey[c.Key] = c
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b *Cluster) int { return b.Count - a.Count })
	return out
}
