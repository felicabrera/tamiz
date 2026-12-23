package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/engine"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/render"
)

// replayInput is one line of replay input: a Tamiz event as printed by
// tamiz parse, or any object with an id and a request.
type replayInput struct {
	ID            string           `json:"id"`
	TransactionID string           `json:"transaction_id"`
	Request       auditlog.Request `json:"request"`
}

// ReplayResult is one line of replay output.
type ReplayResult struct {
	ID      string          `json:"id"`
	Status  int             `json:"status"`
	Blocked bool            `json:"blocked"`
	RuleIDs []int           `json:"rule_ids"`
	Event   *auditlog.Event `json:"event,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func newReplayCmd(stdin io.Reader) *cobra.Command {
	var (
		targetName  string
		harnessFlag string
		exclusion   string
		timeout     time.Duration
	)
	cmd := &cobra.Command{
		Use:   "replay --target TARGET [events.jsonl...]",
		Short: "Send requests to an engine and print what CRS did",
		Long: `Replay requests against one engine of the harness with CRS as released, or
with the exclusion document given with --exclusion loaded, to see what still
matches. The input is JSON lines: Tamiz events as printed by
tamiz parse, or objects with an "id" and a "request" in the same shape. Each
output line has the status, whether CRS blocked the request, the matched rule
ids and the audit event the engine wrote. A request that cannot be sent is
reported in its own line and does not stop the run.

TARGET is engine/crs-VERSION/plN, as for tamiz validate.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			tg, err := parseTarget(targetName)
			if err != nil {
				return err
			}
			hd, err := findHarness(harnessFlag)
			if err != nil {
				return err
			}
			in, err := readReplayInputs(args, stdin)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			if _, err := ensureCRS(ctx, hd, tg.CRSVersion); err != nil {
				return err
			}
			eng, err := newEngine(tg.Engine, hd)
			if err != nil {
				return err
			}
			defer func() { _ = eng.Close() }()
			load := engine.Load{Slot: 0, Target: tg}
			if exclusion != "" {
				b, err := os.ReadFile(exclusion)
				if err != nil {
					return err
				}
				doc, err := ir.Parse(b)
				if err != nil {
					return fmt.Errorf("%s: %w", exclusion, err)
				}
				ro, err := render.Render(doc, render.Options{Engine: tg.Engine, IDBase: render.DefaultIDBase})
				if err != nil {
					if ro != nil {
						for _, l := range ro.Lints {
							_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "tamiz: %s: %s\n", l.Level, l.Message)
						}
					}
					return err
				}
				load.BeforeCRS, load.AfterCRS = ro.BeforeCRS, ro.AfterCRS
			}
			errs, err := eng.Load(ctx, []engine.Load{load})
			if err != nil {
				return err
			}
			if errs[0] != nil {
				return fmt.Errorf("%s does not load: %w", tg, errs[0])
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			failed := 0
			for _, r := range in {
				out := replayOne(ctx, eng, r)
				if out.Error != "" {
					failed++
				}
				if err := enc.Encode(out); err != nil {
					return err
				}
			}
			if failed > 0 {
				return &exitError{code: 2, msg: fmt.Sprintf("%d of %d requests could not be replayed", failed, len(in))}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&targetName, "target", "t", "", "engine/crs-VERSION/plN (required)")
	f.StringVarP(&exclusion, "exclusion", "x", "", "exclusion document to load with CRS (default: plain CRS)")
	f.StringVar(&harnessFlag, "harness", "", "harness directory (default ./harness)")
	f.DurationVar(&timeout, "timeout", 30*time.Minute, "overall time limit")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func replayOne(ctx context.Context, eng engine.Engine, in replayInput) ReplayResult {
	out := ReplayResult{ID: in.ID}
	res, err := eng.Send(ctx, 0, toEngineRequest(in.Request))
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Status, out.Blocked, out.Event = res.Status, res.Blocked, res.Event
	out.RuleIDs = res.RuleIDs()
	if out.RuleIDs == nil {
		out.RuleIDs = []int{}
	}
	return out
}

// readReplayInputs reads JSON lines from files ("-" or none is stdin).
func readReplayInputs(files []string, stdin io.Reader) ([]replayInput, error) {
	if len(files) == 0 {
		files = []string{"-"}
	}
	var out []replayInput
	for _, f := range files {
		var b []byte
		var err error
		if f == "-" {
			b, err = io.ReadAll(stdin)
		} else {
			b, err = os.ReadFile(f)
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
		line := 0
		for sc.Scan() {
			line++
			t := bytes.TrimSpace(sc.Bytes())
			if len(t) == 0 {
				continue
			}
			var r replayInput
			if err := json.Unmarshal(t, &r); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", f, line, err)
			}
			if r.Request.Method == "" || r.Request.URI == "" {
				return nil, fmt.Errorf("%s:%d: request needs a method and a uri", f, line)
			}
			if r.ID == "" {
				r.ID = r.TransactionID
			}
			if r.ID == "" {
				r.ID = f + ":" + strconv.Itoa(line)
			}
			out = append(out, r)
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no request to replay")
	}
	return out, nil
}
