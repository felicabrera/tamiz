package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/regression"
	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
	"github.com/felicabrera/tamiz/internal/validate"
)

func newValidateCmd(stdin io.Reader) *cobra.Command {
	var (
		targetName   string
		exclusion    string
		events       []string
		requestsFile string
		harnessFlag  string
		noRegression bool
		maxTests     int
		timeout      time.Duration
	)
	cmd := &cobra.Command{
		Use:   "validate --target TARGET --exclusion FILE [--requests FILE | audit-log...]",
		Short: "Validate an exclusion against a real engine and print a verdict",
		Long: `Validate an exclusion document against one engine of the harness. The false
positive requests are the requests of the given audit log entries (all of them,
or those selected with --event), or the requests read with --requests in the
input format of tamiz replay. The verdict (schemas/verdict.schema.json) is
printed on stdout. The exit code is 0 when the candidate passes, 2 when it
does not, and 1 on errors.

TARGET is engine/crs-VERSION/plN, for example coraza/crs-4.25.2/pl1. Coraza
runs in process; modsec2 and modsec3 need the harness containers
(make harness-up). The CRS release must be pinned in harness/versions.env and
is downloaded to the harness cache on first use.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			tg, err := parseTarget(targetName)
			if err != nil {
				return err
			}
			hd, err := findHarness(harnessFlag)
			if err != nil {
				return err
			}
			doc, err := readDocument(exclusion, stdin)
			if err != nil {
				return err
			}
			var (
				reqs []engine.Request
				id   string
			)
			if requestsFile != "" {
				if len(args) > 0 || len(events) > 0 {
					return fmt.Errorf("--requests cannot be combined with audit logs or --event")
				}
				if exclusion == "-" && requestsFile == "-" {
					return fmt.Errorf("standard input cannot hold both the exclusion and the requests")
				}
				in, err := readReplayInputs([]string{requestsFile}, stdin)
				if err != nil {
					return err
				}
				for _, r := range in {
					reqs = append(reqs, toEngineRequest(r.Request))
				}
				id = in[0].ID
			} else {
				if exclusion == "-" && (len(args) == 0 || slices.Contains(args, "-")) {
					return fmt.Errorf("standard input cannot hold both the exclusion and the audit log")
				}
				evs, err := readEvents(args, stdin, cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				if reqs, err = requestsFrom(evs, events, cmd.ErrOrStderr()); err != nil {
					return err
				}
				id = caseID(evs, events)
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			crsDir, err := ensureCRS(ctx, hd, tg.CRSVersion)
			if err != nil {
				return err
			}
			ix, err := crs.LoadIndex(crsDir, tg.CRSVersion)
			if err != nil {
				return err
			}
			eng, err := newEngine(tg.Engine, hd)
			if err != nil {
				return err
			}
			defer func() { _ = eng.Close() }()
			r := &validate.Runner{Engine: eng, Index: ix, IDBase: render.DefaultIDBase}
			if !noRegression {
				r.Regression = &regression.Suite{Dir: crsDir, MaxTestsPerRule: maxTests}
			}
			v, err := r.Validate(ctx, validate.Case{ID: id, Target: tg, Document: doc, Requests: reqs})
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if err := enc.Encode(v); err != nil {
				return err
			}
			if !v.Passed {
				return &exitError{code: 2, msg: summary(v)}
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "tamiz:", summary(v))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&targetName, "target", "t", "", "engine/crs-VERSION/plN (required)")
	f.StringVarP(&exclusion, "exclusion", "x", "", "exclusion document, or - for stdin (required)")
	f.StringSliceVar(&events, "event", nil, "transaction id of an audit log entry to replay (repeatable; default all)")
	f.StringVar(&requestsFile, "requests", "", "JSON lines of requests to replay, as read by tamiz replay, instead of audit logs")
	f.StringVar(&harnessFlag, "harness", "", "harness directory (default ./harness)")
	f.BoolVar(&noRegression, "no-regression", false, "skip the CRS regression tests (step d)")
	f.IntVar(&maxTests, "max-tests-per-rule", 0, "bound the regression tests per rule (0: all)")
	f.DurationVar(&timeout, "timeout", 10*time.Minute, "overall time limit")
	_ = cmd.MarkFlagRequired("target")
	_ = cmd.MarkFlagRequired("exclusion")
	return cmd
}

func newEngine(e target.Engine, harnessDir string) (engine.Engine, error) {
	switch e {
	case target.Coraza:
		return engine.NewCoraza(engine.CorazaOptions{HarnessDir: harnessDir})
	case target.ModSec2:
		return engine.NewModSec2(engine.DockerOptions{HarnessDir: harnessDir})
	case target.ModSec3:
		return engine.NewModSec3(engine.DockerOptions{HarnessDir: harnessDir})
	}
	return nil, fmt.Errorf("unknown engine %q", e)
}

// requestsFrom turns audit log entries into requests to replay.
func requestsFrom(evs []*auditlog.Event, ids []string, stderr io.Writer) ([]engine.Request, error) {
	var out []engine.Request
	found := map[string]bool{}
	for _, e := range evs {
		if len(ids) > 0 && !slices.Contains(ids, e.TransactionID) {
			continue
		}
		found[e.TransactionID] = true
		if e.Request.BodyTruncated {
			_, _ = fmt.Fprintf(stderr, "tamiz: warning: entry %s has a truncated body; the replay may differ\n", e.TransactionID)
		}
		out = append(out, toEngineRequest(e.Request))
	}
	for _, id := range ids {
		if !found[id] {
			return nil, fmt.Errorf("no audit log entry with transaction id %q", id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no audit log entry to replay")
	}
	return out, nil
}

// toEngineRequest converts a logged request into one the harness sends.
func toEngineRequest(r auditlog.Request) engine.Request {
	version := r.Protocol
	if version != "HTTP/1.0" {
		version = ""
	}
	return engine.Request{Method: r.Method, URI: r.URI, Headers: r.Headers, Body: r.Body, Version: version}
}

func caseID(evs []*auditlog.Event, ids []string) string {
	if len(ids) == 1 {
		return ids[0]
	}
	if len(ids) == 0 && len(evs) == 1 {
		return evs[0].TransactionID
	}
	return "cli"
}

func summary(v *validate.Verdict) string {
	s := fmt.Sprintf("%s on %s: passed=%v", v.CaseID, v.Target.Engine, v.Passed)
	for _, st := range []struct {
		name string
		step *validate.Step
	}{{"load", v.Steps.Load}, {"false_positive_cleared", v.Steps.FalsePositiveCleared}, {"security", v.Steps.Security}, {"regression", v.Steps.Regression}} {
		if st.step != nil {
			s += fmt.Sprintf(" %s=%s", st.name, st.step.Status)
		}
	}
	if m := v.Steps.Minimality; m != nil && m.Score != nil {
		s += fmt.Sprintf(" minimality=%.2f", *m.Score)
	}
	if v.Error != "" {
		s += " error=" + v.Error
	}
	return s
}
