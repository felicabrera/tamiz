package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	corazaconf "github.com/felicabrera/tamiz/harness/engines/coraza"
	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/slot"
	"github.com/felicabrera/tamiz/internal/target"
)

// Coraza runs Coraza in process. Each slot is an independent WAF instance, so
// loading a configuration needs no reload and requests need no network.
type Coraza struct {
	crsCache string
	runDir   string
	slots    int
	// AuditLog makes each slot write a JSON audit log under the run
	// directory, the same way the container engines do. It is off by default
	// because matches are read from the transaction directly.
	AuditLog bool

	mu   sync.RWMutex
	wafs []coraza.WAF
}

// CorazaOptions configure the in-process engine.
type CorazaOptions struct {
	HarnessDir string
	Slots      int
	AuditLog   bool
}

// NewCoraza returns an in-process Coraza engine that reads CRS from the
// harness cache.
func NewCoraza(o CorazaOptions) (*Coraza, error) {
	if o.HarnessDir == "" {
		return nil, errors.New("harness directory not set")
	}
	if o.Slots <= 0 {
		o.Slots = 8
	}
	hd, err := filepath.Abs(o.HarnessDir)
	if err != nil {
		return nil, err
	}
	return &Coraza{
		crsCache: filepath.Join(hd, ".cache", "crs"),
		runDir:   filepath.Join(hd, "run", "coraza"),
		slots:    o.Slots,
		AuditLog: o.AuditLog,
		wafs:     make([]coraza.WAF, o.Slots),
	}, nil
}

// Kind implements Engine.
func (c *Coraza) Kind() target.Engine { return target.Coraza }

// Slots implements Engine.
func (c *Coraza) Slots() int { return c.slots }

// Close implements Engine.
func (c *Coraza) Close() error { return nil }

// Versions implements Engine. The version is the Coraza module compiled into
// the binary.
func (c *Coraza) Versions(context.Context) (map[string]string, error) {
	v := map[string]string{"coraza": "unknown"}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/corazawaf/coraza/v3" {
				v["coraza"] = strings.TrimPrefix(d.Version, "v")
			}
		}
	}
	return v, nil
}

// Load implements Engine.
func (c *Coraza) Load(_ context.Context, loads []Load) ([]error, error) {
	errs := make([]error, len(loads))
	for i, l := range loads {
		errs[i] = c.load(l)
	}
	return errs, nil
}

func (c *Coraza) load(l Load) error {
	if l.Slot < 0 || l.Slot >= c.slots {
		return fmt.Errorf("slot %d out of range", l.Slot)
	}
	if l.Target.Engine != target.Coraza {
		return fmt.Errorf("target engine %s on the coraza engine", l.Target.Engine)
	}
	spec := slot.Spec{
		Target:      l.Target,
		BaseText:    corazaconf.Recommended,
		CRSDir:      filepath.ToSlash(filepath.Join(c.crsCache, l.Target.CRSVersion)),
		AuditFormat: l.AuditFormat,
		Generation:  NewID(),
		BeforeCRS:   l.BeforeCRS,
		AfterCRS:    l.AfterCRS,
	}
	if c.AuditLog {
		dir := filepath.Join(c.runDir, fmt.Sprintf("slot-%d", l.Slot))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		spec.AuditLog = filepath.ToSlash(filepath.Join(dir, "audit.log"))
		if err := os.WriteFile(spec.AuditLog, nil, 0o644); err != nil {
			return err
		}
	}
	cfg, err := slot.Config(spec)
	if err != nil {
		return err
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(cfg))
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.wafs[l.Slot] = nil
		return fmt.Errorf("load: %w", err)
	}
	c.wafs[l.Slot] = waf
	return nil
}

// Send implements Engine. The request runs through the request phases, then
// a fixed 200 response runs through the response phases, as a backend would.
func (c *Coraza) Send(_ context.Context, n int, req Request) (*Result, error) {
	if n < 0 || n >= c.slots {
		return nil, fmt.Errorf("slot %d out of range", n)
	}
	c.mu.RLock()
	waf := c.wafs[n]
	c.mu.RUnlock()
	if waf == nil {
		return nil, fmt.Errorf("slot %d has no configuration", n)
	}
	if req.ID == "" {
		req.ID = NewID()
	}
	proto, err := req.protocol()
	if err != nil {
		return nil, err
	}
	tx := waf.NewTransactionWithID(req.ID)
	defer func() { _ = tx.Close() }()
	host := hostOf(req)
	tx.ProcessConnection("127.0.0.1", 40000, "127.0.0.1", 80)
	tx.SetServerName(host)
	tx.ProcessURI(req.URI, req.Method, proto)
	tx.AddRequestHeader("Host", host)
	req.Headers = withoutReserved(req.Headers)
	for _, h := range req.Headers {
		if !strings.EqualFold(h.Name, "Host") && !isFraming(h.Name) {
			tx.AddRequestHeader(h.Name, h.Value)
		}
	}
	tx.AddRequestHeader(slot.RequestHeader, req.ID)
	tx.AddRequestHeader("Connection", "close")
	if hasBody(req) {
		tx.AddRequestHeader("Content-Length", fmt.Sprint(len(req.Body)))
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && req.Body != "" {
		if it, _, err = tx.WriteRequestBody([]byte(req.Body)); err != nil {
			return nil, err
		}
	}
	if it == nil {
		if it, err = tx.ProcessRequestBody(); err != nil {
			return nil, err
		}
	}
	status := 200
	if it != nil {
		status = interruptionStatus(it)
	} else {
		if it = tx.ProcessResponseHeaders(200, proto); it == nil {
			it, _ = tx.ProcessResponseBody()
		}
		if it != nil {
			status = interruptionStatus(it)
		}
	}
	tx.ProcessLogging()
	ev := &auditlog.Event{
		SchemaVersion: auditlog.SchemaVersion,
		Engine:        auditlog.Engine{Name: "coraza"},
		TransactionID: req.ID,
		Timestamp:     time.Now().UTC().Format(time.RFC3339Nano),
		ClientIP:      "127.0.0.1",
		Server:        host,
		Request:       auditlog.Request{Method: req.Method, URI: req.URI, Protocol: proto, Headers: req.Headers, Body: req.Body},
		Response:      &auditlog.Response{Status: status},
		Interrupted:   it != nil,
		Matches:       matches(tx.MatchedRules()),
		Source:        auditlog.Source{Format: "coraza-inprocess"},
	}
	ev.Request.Path, ev.Request.Query, _ = strings.Cut(req.URI, "?")
	return &Result{Status: status, Blocked: status == BlockStatus, Event: ev}, nil
}

func interruptionStatus(it *types.Interruption) int {
	if it.Status != 0 {
		return it.Status
	}
	return BlockStatus
}

func matches(mrs []types.MatchedRule) []auditlog.Match {
	out := []auditlog.Match{}
	for _, mr := range mrs {
		r := mr.Rule()
		if r.ID() == 0 {
			continue
		}
		// Skip nolog matches (CRS initialization and paranoia level skips),
		// as Coraza does for audit log part K and ModSecurity does in its
		// logs. The concrete type is internal to Coraza, so the method is
		// reached through an interface.
		if l, ok := mr.(interface{ Log() bool }); ok && !l.Log() {
			continue
		}
		m := auditlog.Match{
			RuleID:   r.ID(),
			Msg:      mr.Message(),
			Data:     mr.Data(),
			Severity: strings.ToUpper(r.Severity().String()),
			Tags:     r.Tags(),
			File:     r.File(),
			Line:     r.Line(),
			Version:  r.Version(),
		}
		for _, md := range mr.MatchedDatas() {
			if md.Variable().Name() == "TX" {
				continue
			}
			m.Target = md.Variable().Name()
			if md.Key() != "" {
				m.Target += ":" + md.Key()
			}
			m.MatchedValue = md.Value()
			break
		}
		for _, t := range m.Tags {
			if lvl, ok := strings.CutPrefix(t, "paranoia-level/"); ok && len(lvl) == 1 {
				m.ParanoiaLevel = int(lvl[0] - '0')
			}
		}
		out = append(out, m)
	}
	return out
}
