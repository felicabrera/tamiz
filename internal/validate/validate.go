// Package validate runs the harness validation steps of ADR 0006 on candidate
// exclusions and produces verdicts.
package validate

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
)

// Case is one candidate to validate.
type Case struct {
	ID       string
	Target   target.Target
	Document *ir.Document
	// Requests are the false positive requests: blocked by the baseline and
	// expected to pass with the exclusion.
	Requests []engine.Request
}

// Runner validates cases on one engine.
type Runner struct {
	Engine engine.Engine
	// Index is the rule index of the target CRS release, used to pick probe
	// families from the excluded rules' tags. Optional.
	Index  *crs.Index
	Corpus Corpus
	// Regression runs step d; nil skips it.
	Regression Regression
	// IDBase is passed to the renderer.
	IDBase int
}

// Regression runs CRS regression tests for the given rules on a baseline and
// a candidate slot and reports the tests whose outcome changed.
type Regression interface {
	Run(ctx context.Context, e engine.Engine, baseline, candidate int, ruleIDs []int) *Step
}

// BaselineSlot is the slot that holds CRS without exclusions.
const BaselineSlot = 0

// ValidateBatch validates cases that share one target. Candidates are loaded
// Slots()-1 at a time next to the baseline, so each batch costs one load.
func (r *Runner) ValidateBatch(ctx context.Context, cases []Case) ([]*Verdict, error) {
	if len(cases) == 0 {
		return nil, nil
	}
	tg := cases[0].Target
	for _, c := range cases {
		if c.Target != tg {
			return nil, fmt.Errorf("case %s targets %s, batch targets %s", c.ID, c.Target, tg)
		}
	}
	if tg.Engine != r.Engine.Kind() {
		return nil, fmt.Errorf("target %s on a %s engine", tg, r.Engine.Kind())
	}
	if r.Corpus == nil {
		r.Corpus = DefaultCorpus()
	}
	versions, err := r.Engine.Versions(ctx)
	if err != nil {
		return nil, err
	}
	versions["crs"] = tg.CRSVersion
	out := make([]*Verdict, len(cases))
	per := r.Engine.Slots() - 1
	if per < 1 {
		return nil, errors.New("the engine needs at least two slots")
	}
	for start := 0; start < len(cases); start += per {
		end := min(start+per, len(cases))
		if err := r.runChunk(ctx, cases[start:end], out[start:end], versions); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Validate validates one case.
func (r *Runner) Validate(ctx context.Context, c Case) (*Verdict, error) {
	vs, err := r.ValidateBatch(ctx, []Case{c})
	if err != nil {
		return nil, err
	}
	return vs[0], nil
}

type pending struct {
	c       Case
	v       *Verdict
	start   time.Time
	slot    int
	out     *render.Output
	loadIdx int
}

func (r *Runner) runChunk(ctx context.Context, cases []Case, out []*Verdict, versions map[string]string) error {
	tg := cases[0].Target
	loads := []engine.Load{{Slot: BaselineSlot, Target: tg}}
	ps := make([]*pending, len(cases))
	for i, c := range cases {
		p := &pending{c: c, start: time.Now(), slot: i + 1, loadIdx: -1}
		p.v = &Verdict{
			SchemaVersion:  VerdictSchemaVersion,
			HarnessVersion: HarnessVersion,
			CaseID:         c.ID,
			Target:         VerdictTarget{Engine: tg.Engine, CRSVersion: tg.CRSVersion, Paranoia: tg.Paranoia, Versions: versions},
		}
		ps[i], out[i] = p, p.v
		if c.Document == nil {
			p.v.Error = "no exclusion document"
			continue
		}
		p.v.Decision = c.Document.Decision
		if c.Document.Decision != ir.FalsePositive {
			// Nothing to load: the candidate keeps CRS as it is.
			p.v.Steps.Load = &Step{Status: StatusSkipped, Detail: "decision is " + string(c.Document.Decision)}
			continue
		}
		ro, err := render.Render(c.Document, render.Options{Engine: tg.Engine, IDBase: r.IDBase, Comments: true})
		if ro != nil {
			p.v.Lints = ro.Lints
		}
		if err != nil {
			p.v.Steps.Load = &Step{Status: StatusFail, Detail: err.Error()}
			continue
		}
		p.out = ro
		p.v.Rendered = &Rendered{BeforeCRS: ro.BeforeCRS, AfterCRS: ro.AfterCRS}
		p.loadIdx = len(loads)
		loads = append(loads, engine.Load{Slot: p.slot, Target: tg, BeforeCRS: ro.BeforeCRS, AfterCRS: ro.AfterCRS})
	}
	t0 := time.Now()
	errs, err := r.Engine.Load(ctx, loads)
	if err != nil {
		return err
	}
	loadMS := ms(time.Since(t0))
	if errs[0] != nil {
		return fmt.Errorf("baseline %s does not load: %w", tg, errs[0])
	}
	for _, p := range ps {
		if p.loadIdx >= 0 {
			if e := errs[p.loadIdx]; e != nil {
				p.v.Steps.Load = &Step{Status: StatusFail, Detail: e.Error(), DurationMS: loadMS}
			} else {
				p.v.Steps.Load = &Step{Status: StatusPass, DurationMS: loadMS}
			}
		}
		r.runSteps(ctx, p)
		p.v.DurationMS = ms(time.Since(p.start))
	}
	return nil
}

func (r *Runner) runSteps(ctx context.Context, p *pending) {
	v := p.v
	defer func() { v.Passed = v.Error == "" && passed(v.Steps) }()
	if v.Error != "" {
		return
	}
	if p.c.Document.Decision != ir.FalsePositive {
		v.Steps.Minimality = minimalityStep(p.c.Document)
		return
	}
	if v.Steps.Load.Status != StatusPass {
		return
	}
	if len(p.c.Requests) == 0 {
		v.Error = "no false positive request to replay"
		return
	}
	base, err := r.sendAll(ctx, BaselineSlot, p.c.Requests)
	if err != nil {
		v.Error = err.Error()
		return
	}
	for i, res := range base {
		if !res.Blocked {
			v.Error = fmt.Sprintf("request %d is not blocked by the baseline (status %d), so it is not a false positive on %s", i, res.Status, p.c.Target)
			return
		}
	}
	v.Steps.FalsePositiveCleared = r.stepCleared(ctx, p)
	v.Steps.Security = r.stepSecurity(ctx, p, base)
	if r.Regression != nil {
		v.Steps.Regression = r.Regression.Run(ctx, r.Engine, BaselineSlot, p.slot, allRuleIDs(p.c.Document))
	} else {
		v.Steps.Regression = &Step{Status: StatusSkipped, Detail: "no regression suite configured"}
	}
	v.Steps.Minimality = minimalityStep(p.c.Document)
}

// passed fails closed: load, replay and security must each have passed (a
// skipped security step means the exclusion was not shown to be safe).
// Regression may be skipped, for rules without applicable tests or when no
// suite is configured, and the verdict records that.
func passed(s Steps) bool {
	if s.Load == nil || s.Load.Status == StatusSkipped {
		// Decisions other than false_positive load nothing.
		return s.Load != nil && s.FalsePositiveCleared == nil
	}
	for _, st := range []*Step{s.Load, s.FalsePositiveCleared, s.Security} {
		if st == nil || st.Status != StatusPass {
			return false
		}
	}
	return !s.Regression.failed()
}

func minimalityStep(d *ir.Document) *Step {
	score := Minimality(d)
	return &Step{Status: StatusPass, Score: &score, Detail: MinimalityVersion}
}

func (r *Runner) sendAll(ctx context.Context, slot int, reqs []engine.Request) ([]*engine.Result, error) {
	out := make([]*engine.Result, len(reqs))
	for i, q := range reqs {
		res, err := r.Engine.Send(ctx, slot, q)
		if err != nil {
			return nil, fmt.Errorf("send to slot %d: %w", slot, err)
		}
		out[i] = res
	}
	return out, nil
}

func (r *Runner) stepCleared(ctx context.Context, p *pending) *Step {
	t0 := time.Now()
	st := &Step{Status: StatusPass}
	res, err := r.sendAll(ctx, p.slot, p.c.Requests)
	if err != nil {
		return &Step{Status: StatusError, Detail: err.Error()}
	}
	for i, x := range res {
		st.Evidence = append(st.Evidence, Evidence{Kind: "replay", Probe: fmt.Sprintf("request %d", i), Status: x.Status, Blocked: boolp(x.Blocked), RuleIDs: attackRules(x)})
		if x.Blocked {
			st.Status = StatusFail
			st.Detail = fmt.Sprintf("request %d is still blocked", i)
		}
	}
	st.DurationMS = ms(time.Since(t0))
	return st
}

// probe is one attack request with its scope classification.
type probe struct {
	kind    string // in_scope, sibling, other_collection, other_path, other_method
	label   string
	family  string
	request engine.Request
	// loc is where the payload was injected.
	loc Location
}

func (r *Runner) stepSecurity(ctx context.Context, p *pending, base []*engine.Result) *Step {
	t0 := time.Now()
	probes, err := r.probes(ctx, p, base)
	if err != nil {
		return &Step{Status: StatusError, Detail: err.Error()}
	}
	st := &Step{Status: StatusPass, Metrics: map[string]float64{}}
	if len(probes) == 0 {
		st.Status = StatusSkipped
		st.Detail = "no injectable location for the excluded targets"
		return st
	}
	// A probe carries the false positive request too, so whether it is
	// blocked can depend on the false positive and not on the attack. A probe
	// therefore counts only when the baseline detects the attack at the
	// injected location, and an out-of-scope probe fails when the candidate
	// loses any of those detections: the exclusion reaches past its scope.
	var inTotal, inKept, outTotal, outKept, ignored, unobserved float64
	for _, pr := range probes {
		b, err := r.Engine.Send(ctx, BaselineSlot, pr.request)
		if err != nil {
			return &Step{Status: StatusError, Detail: err.Error()}
		}
		if b.Event == nil {
			unobserved++
			continue
		}
		bd := detectionsAt(b, pr.loc)
		if len(bd) == 0 {
			ignored++
			continue
		}
		c, err := r.Engine.Send(ctx, p.slot, pr.request)
		if err != nil {
			return &Step{Status: StatusError, Detail: err.Error()}
		}
		cd := detectionsAt(c, pr.loc)
		if pr.kind == "in_scope" {
			inTotal++
			if len(cd) > 0 {
				inKept++
			}
			continue
		}
		outTotal++
		var lost []int
		for _, id := range bd {
			if !slices.Contains(cd, id) {
				lost = append(lost, id)
			}
		}
		if len(lost) == 0 {
			outKept++
			continue
		}
		st.Status = StatusFail
		st.Evidence = append(st.Evidence, Evidence{Kind: pr.kind, Probe: pr.label, Status: c.Status, Blocked: boolp(c.Blocked), BaselineBlocked: boolp(b.Blocked), RuleIDs: lost,
			Message: "detection at " + pr.loc.String() + " lost outside the exclusion's scope"})
	}
	st.Metrics["out_of_scope_probes"] = outTotal
	st.Metrics["out_of_scope_kept"] = outKept
	st.Metrics["in_scope_probes"] = inTotal
	st.Metrics["in_scope_detected"] = inKept
	st.Metrics["baseline_not_detected"] = ignored
	st.Metrics["baseline_unobserved"] = unobserved
	if inTotal > 0 {
		st.Metrics["in_scope_retention"] = inKept / inTotal
	}
	if outTotal == 0 && st.Status == StatusPass {
		st.Status = StatusSkipped
		st.Detail = "the baseline detected no out-of-scope probe"
	} else if st.Status == StatusFail {
		st.Detail = fmt.Sprintf("%d of %d out-of-scope attacks lost a detection", int(outTotal-outKept), int(outTotal))
	}
	st.DurationMS = ms(time.Since(t0))
	return st
}

// detectionsAt returns the detection rules (attackRules) that matched at loc.
func detectionsAt(r *engine.Result, loc Location) []int {
	if r == nil || r.Event == nil {
		return nil
	}
	want := normalLocation(loc)
	keep := attackRules(r)
	var out []int
	for _, m := range r.Event.Matches {
		if m.Target == "" || !slices.Contains(keep, m.RuleID) || slices.Contains(out, m.RuleID) {
			continue
		}
		if normalLocation(parseLocation(m.Target)) == want {
			out = append(out, m.RuleID)
		}
	}
	return out
}

// normalLocation folds the collection variants engines report for one
// argument (ARGS, ARGS_GET, ARGS_POST) and compares keys without case, as
// header names are reported in different cases by different engines.
func normalLocation(l Location) Location {
	c := l.Collection
	if isMethodLocation(l) {
		return Location{Collection: "REQUEST_METHOD"}
	}
	if c == "XML" {
		// ModSecurity 2 reports XML, the others XML:/*.
		return Location{Collection: "XML"}
	}
	switch c {
	case "ARGS_GET", "ARGS_POST":
		c = "ARGS"
	case "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		c = "ARGS_NAMES"
	}
	return Location{Collection: c, Key: strings.ToLower(l.Key)}
}

// probes builds attack requests from each false positive request: in scope
// (the excluded location), a sibling parameter, another path and another
// method, for the attack families of the excluded rules.
func (r *Runner) probes(ctx context.Context, p *pending, base []*engine.Result) ([]probe, error) {
	var out []probe
	seen := map[string]bool{}
	add := func(pr probe) {
		key := pr.kind + "\x00" + pr.request.Method + "\x00" + pr.request.URI + "\x00" + pr.request.Body + "\x00" + fmt.Sprint(pr.request.Headers)
		if !seen[key] {
			seen[key] = true
			out = append(out, pr)
		}
	}
	for ri, orig := range p.c.Requests {
		if ri >= len(base) {
			break
		}
		req, err := r.neutralizeAll(ctx, orig, base[ri]) //nolint:gosec // ri < len(base) is checked above
		if err != nil {
			return nil, err
		}
		for _, e := range p.c.Document.Exclusions {
			if methodMatched(e, base[ri]) { //nolint:gosec // ri < len(base) is checked above
				// Method enforcement (911100) has no value to inject: the
				// method is the finding. The same method on another path, and
				// another disallowed method on the same path, must still be
				// detected.
				loc := Location{Collection: "REQUEST_METHOD"}
				if other, ok := otherPath(e.Scope); ok {
					add(probe{"other_path", "method " + req.Method + " at " + other, "method", WithPath(req, other), loc})
				}
				if m, ok := disallowedMethod(e.Scope); ok {
					add(probe{"other_method", "method " + m, "method", WithMethod(req, m), loc})
				}
			}
			families := r.Corpus.Families(r.Index, e.RuleIDs)
			for _, loc := range locations(e, base[ri]) { //nolint:gosec // ri < len(base) is checked above
				sib, hasSibling := siblingOf(e, loc)
				for _, fam := range families {
					for _, payload := range r.Corpus[fam] {
						in, ok := Inject(req, loc, payload)
						if !ok {
							continue
						}
						label := fmt.Sprintf("%s %s=%q", fam, loc, payload)
						add(probe{"in_scope", label, fam, in, loc})
						if hasSibling {
							if s, ok := Inject(req, sib, payload); ok {
								add(probe{"sibling", fmt.Sprintf("%s %s=%q", fam, sib, payload), fam, s, sib})
							}
						}
						if oc, ok := otherCollection(e, loc); ok {
							if s, ok := Inject(req, oc, payload); ok {
								add(probe{"other_collection", fmt.Sprintf("%s %s=%q", fam, oc, payload), fam, s, oc})
							}
						}
						if other, ok := otherPath(e.Scope); ok {
							add(probe{"other_path", label + " at " + other, fam, WithPath(in, other), loc})
						}
						if m, ok := otherMethod(e.Scope); ok {
							add(probe{"other_method", label + " via " + m, fam, WithMethod(in, m), loc})
						}
					}
				}
			}
		}
	}
	return out, nil
}

// neutralValue replaces matched values in probe requests.
const neutralValue = "tamiz"

// maxNeutralizeRounds bounds the replays of neutralizeAll.
const maxNeutralizeRounds = 12

// neutralizeAll repeats neutralize until the baseline reports no other value
// it can replace. Coraza reports a rule on one argument per transaction, and
// not always the same one, so a second argument that trips the same rule only
// shows once the first is neutral.
func (r *Runner) neutralizeAll(ctx context.Context, req engine.Request, base *engine.Result) (engine.Request, error) {
	for range maxNeutralizeRounds {
		next := neutralize(req, base)
		if r.Engine == nil || reflect.DeepEqual(next, req) {
			return next, nil
		}
		req = next
		var err error
		if base, err = r.Engine.Send(ctx, BaselineSlot, req); err != nil {
			return req, err
		}
	}
	return req, nil
}

// neutralize replaces every value that a detection rule matched on the
// baseline with a neutral value. A CRS rule reports one match per
// transaction, so a false positive value left in a probe would hide the
// probe's own detection by the same rule, and its score could block the
// probe on its own.
func neutralize(req engine.Request, base *engine.Result) engine.Request {
	if base == nil || base.Event == nil {
		return req
	}
	keep := attackRules(base)
	for _, m := range base.Event.Matches {
		if m.Target == "" || !slices.Contains(keep, m.RuleID) {
			continue
		}
		loc := parseLocation(m.Target)
		if loc.Key == "" && loc.Collection != "XML" {
			continue
		}
		if r, ok := Inject(req, loc, neutralValue); ok {
			req = r
		}
	}
	return req
}

// locations are where the excluded rules matched on the baseline, plus the
// exclusion's own target when it names one exact key.
func locations(e ir.Exclusion, base *engine.Result) []Location {
	var out []Location
	addLoc := func(l Location) {
		if l.Collection == "XML" {
			l.Key = ""
		}
		if (l.Key != "" || l.Collection == "XML") && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	if t := e.Target; t != nil && t.Key != "" && !t.KeyIsRegex() {
		addLoc(Location{Collection: t.Collection, Key: t.Key})
	}
	if base != nil && base.Event != nil {
		for _, m := range base.Event.Matches {
			if slices.Contains(e.RuleIDs, m.RuleID) && m.Target != "" {
				l := parseLocation(m.Target)
				if t := e.Target; t != nil && !strings.HasPrefix(l.Collection, strings.TrimSuffix(t.Collection, "_NAMES")) {
					continue
				}
				addLoc(l)
			}
		}
	}
	return out
}

var siblingNames = []string{"tamizsibling", "zz_tamiz_sibling_9"}

// siblingOf returns a parameter next to loc that the exclusion does not
// cover. A target without key covers the whole collection, so there is none.
func siblingOf(e ir.Exclusion, loc Location) (Location, bool) {
	if loc.Collection == "XML" {
		// CRS reads all the XML text as one target, so it has no sibling. A
		// removed rule also stops protecting the arguments, so probe one.
		if e.Action == ir.RemoveRule {
			return Location{Collection: "ARGS", Key: siblingNames[0]}, true
		}
		return Location{}, false
	}
	// A sibling of a JSON value goes in the JSON body too, so that a regex key
	// that covers more than its field is caught.
	prefix := ""
	if strings.HasPrefix(loc.Key, "json.") {
		prefix = "json."
	}
	if e.Action == ir.RemoveRule {
		return Location{Collection: loc.Collection, Key: prefix + siblingNames[0]}, true
	}
	t := e.Target
	if t == nil || t.Key == "" {
		return Location{}, false
	}
	for _, name := range siblingNames {
		name = prefix + name
		if t.KeyIsRegex() {
			if re, err := regexp.Compile(t.Key); err == nil && re.MatchString(name) {
				continue
			}
		} else if strings.EqualFold(t.Key, name) {
			continue
		}
		return Location{Collection: loc.Collection, Key: name}, true
	}
	return Location{}, false
}

// otherCollection returns a location in another collection that the
// exclusion does not cover, so that even whole-collection exclusions get an
// out-of-scope probe. Cookies are used for argument targets because most CRS
// attack rules inspect REQUEST_COOKIES as well as ARGS.
func otherCollection(e ir.Exclusion, loc Location) (Location, bool) {
	if e.Action == ir.RemoveRule {
		return Location{}, false
	}
	if strings.HasPrefix(loc.Collection, "REQUEST_COOKIES") {
		return Location{Collection: "ARGS", Key: siblingNames[0]}, true
	}
	return Location{Collection: "REQUEST_COOKIES", Key: siblingNames[0]}, true
}

const outOfScopePath = "/tamiz-out-of-scope/probe"

func otherPath(s ir.Scope) (string, bool) {
	p := s.Path
	if p == nil {
		return "", false
	}
	switch p.Match {
	case ir.MatchExact:
		return outOfScopePath, p.Value != outOfScopePath
	case ir.MatchPrefix:
		return outOfScopePath, !strings.HasPrefix(outOfScopePath, p.Value)
	case ir.MatchRegex:
		// A PCRE-only regex cannot be evaluated here; the probe is sent
		// anyway, so a regex that does cover the probe path makes the step
		// fail instead of passing unchecked.
		re, err := regexp.Compile(p.Value)
		return outOfScopePath, err != nil || !re.MatchString(outOfScopePath)
	}
	return "", false
}

func otherMethod(s ir.Scope) (string, bool) {
	if len(s.Methods) == 0 {
		return "", false
	}
	for _, m := range []string{"GET", "POST", "PUT"} {
		if !slices.Contains(s.Methods, m) {
			return m, true
		}
	}
	return "", false
}

// methodMatched reports whether a rule of the exclusion matched the request
// method on the baseline.
func methodMatched(e ir.Exclusion, base *engine.Result) bool {
	if base == nil || base.Event == nil {
		return false
	}
	for _, m := range base.Event.Matches {
		if slices.Contains(e.RuleIDs, m.RuleID) && isMethodLocation(parseLocation(m.Target)) {
			return true
		}
	}
	return false
}

// isMethodLocation reports whether a match is on the request method. CRS
// 4.31.0 911100 matches TX:request_method (the method between pipes) instead
// of REQUEST_METHOD.
func isMethodLocation(l Location) bool {
	return l.Collection == "REQUEST_METHOD" || l.Collection == "TX" && strings.EqualFold(l.Key, "request_method")
}

// disallowedMethod returns a method outside the scope that CRS does not
// allow by default (tx.allowed_methods is GET HEAD POST OPTIONS). A scope
// without methods covers every method, so there is none.
func disallowedMethod(s ir.Scope) (string, bool) {
	if len(s.Methods) == 0 {
		return "", false
	}
	for _, m := range []string{"PUT", "PATCH", "DELETE"} {
		if !slices.Contains(s.Methods, m) {
			return m, true
		}
	}
	return "", false
}

func allRuleIDs(d *ir.Document) []int {
	var out []int
	for _, e := range d.Exclusions {
		for _, id := range e.RuleIDs {
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	slices.Sort(out)
	return out
}

// attackRules lists matched rules except the CRS bookkeeping ranges
// (initialization, blocking evaluation and correlation).
func attackRules(r *engine.Result) []int {
	var out []int
	for _, id := range r.RuleIDs() {
		if id >= 901000 && id < 902000 || id >= 949000 && id < 950000 || id >= 959000 && id < 960000 || id >= 980000 && id < 981000 {
			continue
		}
		out = append(out, id)
	}
	return out
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
