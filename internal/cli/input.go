package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/felicabrera/tamiz/harness"
	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/crs"
	"github.com/felicabrera/tamiz/internal/ir"
	"github.com/felicabrera/tamiz/internal/target"
)

// exitError carries a process exit code other than 1.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// readInput reads a file, or standard input when the name is "-".
func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(name)
}

func readDocument(name string, stdin io.Reader) (*ir.Document, error) {
	b, err := readInput(name, stdin)
	if err != nil {
		return nil, err
	}
	d, err := ir.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

// readEvents reads audit log events from files ("-" is standard input).
// Entries that do not parse are reported on stderr and skipped.
func readEvents(files []string, stdin io.Reader, stderr io.Writer) ([]*auditlog.Event, error) {
	if len(files) == 0 {
		files = []string{"-"}
	}
	var out []*auditlog.Event
	for _, f := range files {
		var r io.Reader
		name := f
		if f == "-" {
			r, name = stdin, "stdin"
		} else {
			fh, err := os.Open(f)
			if err != nil {
				return nil, err
			}
			defer func() { _ = fh.Close() }()
			r = fh
		}
		evs, perrs, err := auditlog.ReadAll(r, name)
		if err != nil {
			return nil, err
		}
		for _, pe := range perrs {
			_, _ = fmt.Fprintln(stderr, "tamiz: skipped entry:", pe)
		}
		out = append(out, evs...)
	}
	return out, nil
}

// parseTarget accepts engine/crs-VERSION/plN, the form Target.String prints.
func parseTarget(s string) (target.Target, error) {
	parts := strings.Split(s, "/")
	if len(parts) != 3 || !strings.HasPrefix(parts[1], "crs-") || !strings.HasPrefix(parts[2], "pl") {
		return target.Target{}, fmt.Errorf("target %q: want engine/crs-VERSION/plN, for example coraza/crs-4.25.2/pl1", s)
	}
	e, err := target.ParseEngine(parts[0])
	if err != nil {
		return target.Target{}, err
	}
	pl, err := strconv.Atoi(strings.TrimPrefix(parts[2], "pl"))
	if err != nil {
		return target.Target{}, fmt.Errorf("target %q: bad paranoia level", s)
	}
	t := target.Target{Engine: e, CRSVersion: strings.TrimPrefix(parts[1], "crs-"), Paranoia: pl}
	return t, t.Validate()
}

// ensureCRS fetches a pinned CRS release into the harness cache.
func ensureCRS(ctx context.Context, harnessDir, version string) (string, error) {
	pins, err := harness.Load()
	if err != nil {
		return "", err
	}
	rels, err := pins.CRSReleases()
	if err != nil {
		return "", err
	}
	var pinned []string
	for _, r := range rels {
		if r.Version == version {
			return crs.Fetch(ctx, nil, filepath.Join(harnessDir, ".cache", "crs"), r.Version, r.SHA256)
		}
		pinned = append(pinned, r.Version)
	}
	return "", fmt.Errorf("CRS %s is not pinned in harness/versions.env (pinned: %s)", version, strings.Join(pinned, ", "))
}

// findHarness returns the harness directory: the flag value, or ./harness.
func findHarness(flag string) (string, error) {
	dir := flag
	if dir == "" {
		dir = "harness"
	}
	if _, err := os.Stat(filepath.Join(dir, "versions.env")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("no harness at %s: run from the repository root or pass --harness", dir)
		}
		return "", err
	}
	return dir, nil
}

func trimNL(b []byte) []byte { return bytes.TrimRight(b, "\n") }
