package analyze

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/felicabrera/tamiz/internal/auditlog"
)

// TailReader reads a file that keeps growing. At the end of the file it waits
// for more data, and it reopens the file when it is rotated or truncated. Read
// returns io.EOF when the context is done.
type TailReader struct {
	ctx  context.Context
	name string
	poll time.Duration
	f    *os.File
	pos  int64
}

// NewTailReader opens a file. With fromEnd, existing content is skipped.
func NewTailReader(ctx context.Context, name string, fromEnd bool, poll time.Duration) (*TailReader, error) {
	f, err := os.Open(name) //nolint:gosec // the operator names the log to read
	if err != nil {
		return nil, err
	}
	t := &TailReader{ctx: ctx, name: name, poll: poll, f: f}
	if fromEnd {
		if t.pos, err = f.Seek(0, io.SeekEnd); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return t, nil
}

func (t *TailReader) Read(p []byte) (int, error) {
	for {
		n, err := t.f.Read(p)
		if n > 0 {
			t.pos += int64(n)
			return n, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if t.reopen() {
			continue
		}
		select {
		case <-t.ctx.Done():
			return 0, io.EOF
		case <-time.After(t.poll):
		}
	}
}

// reopen starts over when the name points at another file or the file shrank.
// While a rotated file has no successor yet, the old one stays open.
func (t *TailReader) reopen() bool {
	now, err := os.Stat(t.name)
	if err != nil {
		return false
	}
	cur, err := t.f.Stat()
	if err != nil {
		return false
	}
	if os.SameFile(now, cur) {
		if now.Size() >= t.pos {
			return false
		}
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			return false
		}
		t.pos = 0
		return true
	}
	f, err := os.Open(t.name) //nolint:gosec // the operator names the log to read
	if err != nil {
		return false
	}
	_ = t.f.Close()
	t.f, t.pos = f, 0
	return true
}

// Close closes the file.
func (t *TailReader) Close() error { return t.f.Close() }

// Stats counts what Follow did.
type Stats struct {
	Events   int // events read
	Known    int // events of a cluster that was already queued or answered
	Dropped  int // events of a new cluster that found the queue full
	Analyzed int
}

// maxKnown bounds the clusters remembered by Follow.
const maxKnown = 50_000

// Follow reads events and analyzes each new cluster once. The queue is
// bounded: when the model is slower than the log, events of new clusters are
// counted and dropped, and the cluster is queued the next time it appears. The
// reader never waits for the model.
func (a *Analyzer) Follow(ctx context.Context, next func() (*auditlog.Event, error), keep func(*auditlog.Event) bool, queue int, emit func(*Suggestion) error) (Stats, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var st Stats
	work := make(chan *Cluster, queue)
	done := make(chan error, 1)
	analyzed := 0
	go func() {
		var err error
		for c := range work {
			if err != nil || ctx.Err() != nil {
				continue
			}
			if err = emit(a.Analyze(ctx, c)); err != nil {
				cancel()
			}
			analyzed++
		}
		done <- err
	}()
	known := map[string]bool{}
	var readErr error
	for ctx.Err() == nil {
		e, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = err
			break
		}
		st.Events++
		if !keep(e) {
			continue
		}
		c := NewCluster(e)
		if c == nil {
			continue
		}
		if known[c.Key] {
			st.Known++
			continue
		}
		select {
		case work <- c:
			if len(known) >= maxKnown {
				clear(known)
			}
			known[c.Key] = true
		default:
			st.Dropped++
		}
	}
	close(work)
	err := <-done
	st.Analyzed = analyzed
	return st, errors.Join(readErr, err)
}
