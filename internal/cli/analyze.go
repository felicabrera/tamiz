package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/internal/analyze"
	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/internal/validate"
)

type analyzeOptions struct {
	endpoint, model, keyEnv string
	allowRemote             bool
	maxTokens               int
	requestTimeout          time.Duration
	engine, crsVersion      string
	paranoia                int
	idBase                  int
	all                     bool
	limit                   int
	asJSON                  bool
	validate                bool
	harness                 string
	follow, fromStart       bool
	queue                   int
}

func newAnalyzeCmd(stdin io.Reader) *cobra.Command {
	var o analyzeOptions
	cmd := &cobra.Command{
		Use:   "analyze [audit-log...]",
		Short: "Ask a model about blocked requests and suggest exclusions",
		Long: `Group the blocked requests of an audit log into clusters (same host, method,
path shape and rules), ask a model about each cluster, and print its decision
with the SecLang of the exclusion it suggests. Nothing is ever applied: a
person reviews every suggestion and tries it in DetectionOnly mode first.

The model runs behind an OpenAI-compatible server (llama.cpp llama-server,
mlx-lm, oMLX). Audit logs hold cookies, tokens and personal data, so endpoints
that are not on this machine are refused unless --allow-remote is given.

Every answer is checked before it is shown: it must follow the exclusion
schema, name only rules that matched, have a path scope and match the request.
With --validate it must also pass the harness (see tamiz validate); that needs
--harness and a CRS release pinned there.

With --follow, one log is watched for new entries and results are printed as
they come, until the command is interrupted.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAnalyze(cmd, args, stdin, o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.endpoint, "endpoint", "http://127.0.0.1:8080/v1", "base URL of the model server")
	f.StringVar(&o.model, "model", "tamiz", "model name sent to the server")
	f.StringVar(&o.keyEnv, "api-key-env", "", "environment variable with the API key of the server")
	f.BoolVar(&o.allowRemote, "allow-remote", false, "allow an endpoint on another machine; log contents are sent to it")
	f.IntVar(&o.maxTokens, "max-tokens", 2048, "output token limit per answer")
	f.DurationVar(&o.requestTimeout, "request-timeout", 2*time.Minute, "time limit per answer")
	f.StringVar(&o.engine, "engine", "", "modsec2, modsec3 or coraza (default: from the log)")
	f.StringVar(&o.crsVersion, "crs-version", "", "CRS release (default: from the log)")
	f.IntVar(&o.paranoia, "paranoia-level", 0, "configured paranoia level (default: the highest among the matched rules)")
	f.IntVar(&o.idBase, "id-base", render.DefaultIDBase, "id of the first rule in the rendered exclusions")
	f.BoolVar(&o.all, "all", false, "include requests below the anomaly threshold")
	f.IntVar(&o.limit, "limit", 0, "analyze only the N largest clusters (0: all)")
	f.BoolVar(&o.asJSON, "json", false, "print JSON lines")
	f.BoolVar(&o.validate, "validate", false, "run each suggestion through the harness")
	f.StringVar(&o.harness, "harness", "", "harness directory (default ./harness)")
	f.BoolVarP(&o.follow, "follow", "f", false, "watch one log for new entries")
	f.BoolVar(&o.fromStart, "from-start", false, "with --follow, also read the existing entries")
	f.IntVar(&o.queue, "queue", 256, "with --follow, clusters waiting for the model")
	return cmd
}

func runAnalyze(cmd *cobra.Command, args []string, stdin io.Reader, o analyzeOptions) error {
	local, err := analyze.IsLocal(o.endpoint)
	if err != nil {
		return err
	}
	if !local && !o.allowRemote {
		return fmt.Errorf("%s is not on this machine: pass --allow-remote to send log contents to it", o.endpoint)
	}
	a := &analyze.Analyzer{CRS: o.crsVersion, Paranoia: o.paranoia, IDBase: o.idBase}
	if o.engine != "" {
		if a.Engine, err = target.ParseEngine(o.engine); err != nil {
			return err
		}
	}
	client := &analyze.Client{URL: o.endpoint, Model: o.model, MaxTokens: o.maxTokens, HTTP: analyze.NewHTTPClient(o.requestTimeout)}
	if o.keyEnv != "" {
		if client.APIKey = os.Getenv(o.keyEnv); client.APIKey == "" {
			return fmt.Errorf("the environment variable %s is empty", o.keyEnv)
		}
	}
	a.Model = client
	if o.validate {
		hv := &harnessValidator{analyzer: a, dir: o.harness, runners: map[string]*validate.Runner{}}
		defer hv.close()
		a.Validate = hv.validate
	}
	keep := func(e *auditlog.Event) bool { return o.all || analyze.Blocked(e) }
	emit := func(s *analyze.Suggestion) error {
		if o.asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		}
		_, err := io.WriteString(cmd.OutOrStdout(), suggestionText(s))
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if o.follow {
		if len(args) != 1 || args[0] == "-" {
			return errors.New("--follow needs exactly one log file")
		}
		if o.queue < 1 {
			return errors.New("--queue must be at least 1")
		}
		t, err := analyze.NewTailReader(ctx, args[0], !o.fromStart, 500*time.Millisecond)
		if err != nil {
			return err
		}
		defer func() { _ = t.Close() }()
		r := auditlog.NewReader(t, args[0])
		next := func() (*auditlog.Event, error) {
			e, err := r.Next()
			for _, pe := range r.Errors {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "tamiz: skipped entry:", pe)
			}
			r.Errors = nil
			return e, err
		}
		st, err := a.Follow(ctx, next, keep, o.queue, emit)
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "tamiz: %d events, %d clusters analyzed, %d events of known clusters, %d dropped with a full queue\n", st.Events, st.Analyzed, st.Known, st.Dropped)
		return err
	}

	evs, err := readEvents(args, stdin, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	total := len(evs)
	evs = slices.DeleteFunc(evs, func(e *auditlog.Event) bool { return !keep(e) })
	clusters := analyze.Group(evs)
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "tamiz: %d entries, %d to analyze in %d clusters\n", total, len(evs), len(clusters))
	if o.limit > 0 && len(clusters) > o.limit {
		clusters = clusters[:o.limit]
	}
	failed := 0
	for _, c := range clusters {
		s := a.Analyze(ctx, c)
		if err := emit(s); err != nil {
			return err
		}
		if s.Status == analyze.StatusError {
			failed++
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d clusters could not be analyzed", failed, len(clusters))
	}
	return nil
}

// harnessValidator validates suggestions, with one engine per target.
type harnessValidator struct {
	analyzer *analyze.Analyzer
	dir      string
	runners  map[string]*validate.Runner
	engines  []engine.Engine
}

func (h *harnessValidator) validate(ctx context.Context, c *analyze.Cluster, d *ir.Document) (*validate.Verdict, error) {
	tg, err := h.analyzer.TargetOf(c.Event)
	if err != nil {
		return nil, err
	}
	key := string(tg.Engine) + "/" + tg.CRSVersion
	r := h.runners[key]
	if r == nil {
		dir, err := findHarness(h.dir)
		if err != nil {
			return nil, err
		}
		crsDir, err := ensureCRS(ctx, dir, tg.CRSVersion)
		if err != nil {
			return nil, err
		}
		ix, err := crs.LoadIndex(crsDir, tg.CRSVersion)
		if err != nil {
			return nil, err
		}
		eng, err := newEngine(tg.Engine, dir)
		if err != nil {
			return nil, err
		}
		h.engines = append(h.engines, eng)
		r = &validate.Runner{Engine: eng, Index: ix, IDBase: render.DefaultIDBase}
		h.runners[key] = r
	}
	return r.Validate(ctx, validate.Case{
		ID: c.Event.TransactionID, Target: tg, Document: d,
		Requests: []engine.Request{toEngineRequest(c.Event.Request)},
	})
}

func (h *harnessValidator) close() {
	for _, e := range h.engines {
		_ = e.Close()
	}
}

// printable drops control characters: log contents and model output must not
// drive the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}

func suggestionText(s *analyze.Suggestion) string {
	var b strings.Builder
	c := s.Cluster
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("%s %s%s  (%d requests)", printable(c.Method), printable(c.Host), printable(c.Path), c.Count)
	p("  rules:    %s", strings.Trim(fmt.Sprint(c.RuleIDs), "[]"))
	if s.Target != "" {
		p("  target:   %s", s.Target)
	}
	if s.Answer != nil {
		p("  decision: %s", s.Answer.Decision)
		p("  why:      %s", printable(s.Answer.Rationale))
	}
	p("  status:   %s", s.Status)
	if s.Reason != "" {
		p("  reason:   %s", printable(s.Reason))
	}
	if s.Aligned {
		p("  note:     the rule lists were corrected with the log")
	}
	if len(s.Uncovered) > 0 {
		p("  check:    still matched and not excluded: %s", printable(strings.Join(s.Uncovered, ", ")))
	}
	if len(s.Unverified) > 0 {
		p("  check:    the log does not name the target of rules %s; review them or use --validate", strings.Trim(fmt.Sprint(s.Unverified), "[]"))
	}
	if s.Verdict != nil {
		p("  harness:  %s", printable(summary(s.Verdict)))
	}
	if s.Rendered != nil {
		for _, l := range s.Rendered.Lints {
			p("  %s: %s", l.Level, printable(l.Message))
		}
		for _, part := range []struct{ title, text string }{
			{"before the CRS rules", s.Rendered.BeforeCRS},
			{"after the CRS rules", s.Rendered.AfterCRS},
		} {
			if part.text == "" {
				continue
			}
			p("  suggested, to load %s:", part.title)
			for _, line := range strings.Split(strings.TrimRight(part.text, "\n"), "\n") {
				p("    %s", printable(line))
			}
		}
	}
	return b.String() + "\n"
}
