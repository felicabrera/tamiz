package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/felicabrera/tamiz/internal/auditlog"
	"github.com/felicabrera/tamiz/internal/slot"
	"github.com/felicabrera/tamiz/internal/target"
)

// Docker drives an engine container started by harness/compose.yaml. The
// container serves one virtual host per slot, each on its own port, and reads
// each slot's rules.conf from the shared run directory. Selecting the slot by
// port leaves the Host header to the request under test.
type Docker struct {
	kind        target.Engine
	container   string
	host        string // host of the published slot ports
	basePort    int    // published port of slot 0; slot i is basePort+i
	hostRun     string // run directory on the host
	engineRun   string // the same directory inside the container
	crsRoot     string // CRS cache inside the container
	baseInclude string
	slots       int

	mu      sync.Mutex
	readers map[int]*slotLog
}

type slotLog struct {
	mu      sync.Mutex
	offset  int64
	pending map[string]*auditlog.Event
}

// DockerOptions configure a Docker engine. Zero values use the compose
// defaults.
type DockerOptions struct {
	HarnessDir string // the harness directory of the repository
	Slots      int
}

// NewModSec2 returns the ModSecurity 2 (Apache) engine of the compose stack.
func NewModSec2(o DockerOptions) (*Docker, error) {
	// base.conf is loaded at server level for ModSecurity 2, because some
	// of its directives are refused inside a VirtualHost.
	return newDocker(target.ModSec2, "tamiz-harness-modsec2-1", 18000, "", o)
}

// NewModSec3 returns the libmodsecurity 3 (nginx) engine of the compose stack.
func NewModSec3(o DockerOptions) (*Docker, error) {
	return newDocker(target.ModSec3, "tamiz-harness-modsec3-1", 18100, "/etc/tamiz/base.conf", o)
}

func newDocker(kind target.Engine, container string, basePort int, base string, o DockerOptions) (*Docker, error) {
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
	return &Docker{
		kind: kind, container: container, host: "127.0.0.1", basePort: basePort,
		hostRun:     filepath.Join(hd, "run", string(kind)),
		engineRun:   "/tamiz/run/" + string(kind),
		crsRoot:     "/tamiz/crs",
		baseInclude: base,
		slots:       o.Slots,
		readers:     map[int]*slotLog{},
	}, nil
}

// Kind implements Engine.
func (d *Docker) Kind() target.Engine { return d.kind }

// Slots implements Engine.
func (d *Docker) Slots() int { return d.slots }

// Close implements Engine.
func (d *Docker) Close() error { return nil }

// Versions implements Engine.
func (d *Docker) Versions(ctx context.Context) (map[string]string, error) {
	out, err := d.exec(ctx, "cat", "/etc/tamiz/engine-version")
	if err != nil {
		return nil, err
	}
	v := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if k, val, ok := strings.Cut(line, "="); ok {
			v[k] = val
		}
	}
	return v, nil
}

func (d *Docker) exec(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", d.container}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker exec %s %s: %w: %s", d.container, strings.Join(args, " "), err, strings.TrimSpace(errb.String()+out.String()))
	}
	return out.String(), nil
}

func (d *Docker) slotDir(host bool, n int) string {
	if host {
		return filepath.Join(d.hostRun, fmt.Sprintf("slot-%d", n))
	}
	return path.Join(d.engineRun, fmt.Sprintf("slot-%d", n))
}

const disabledConfig = "# Slot disabled by the tamiz harness.\nSecRuleEngine Off\n"

// Load implements Engine: write each slot's next config, check them all in
// one docker exec, install the ones that pass, reload once and wait for the
// probe of every loaded slot.
func (d *Docker) Load(ctx context.Context, loads []Load) ([]error, error) {
	errs := make([]error, len(loads))
	gens := make([]string, len(loads))
	var checkPaths []string
	index := map[string]int{}
	for i, l := range loads {
		if l.Slot < 0 || l.Slot >= d.slots {
			errs[i] = fmt.Errorf("slot %d out of range", l.Slot)
			continue
		}
		if l.Target.Engine != d.kind {
			errs[i] = fmt.Errorf("target engine %s on a %s engine", l.Target.Engine, d.kind)
			continue
		}
		gens[i] = NewID()
		cfg, err := slot.Config(slot.Spec{
			Target:      l.Target,
			BaseInclude: d.baseInclude,
			CRSDir:      path.Join(d.crsRoot, l.Target.CRSVersion),
			AuditLog:    path.Join(d.slotDir(false, l.Slot), "audit.log"),
			AuditFormat: l.AuditFormat,
			Generation:  gens[i],
			BeforeCRS:   l.BeforeCRS,
			AfterCRS:    l.AfterCRS,
		})
		if err != nil {
			errs[i] = err
			continue
		}
		dir := d.slotDir(true, l.Slot)
		if err := os.MkdirAll(dir, 0o777); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "rules.next.conf"), []byte(cfg), 0o644); err != nil {
			return nil, err
		}
		p := path.Join(d.slotDir(false, l.Slot), "rules.next.conf")
		checkPaths = append(checkPaths, p)
		index[p] = i
	}
	if len(checkPaths) > 0 {
		// tamiz-check exits 1 when any file fails; the per-file lines say which.
		out, _ := d.exec(ctx, append([]string{"tamiz-check"}, checkPaths...)...)
		seen := map[int]bool{}
		for line := range strings.SplitSeq(out, "\n") {
			p, rest, ok := strings.Cut(line, " ")
			i, known := index[p]
			if !ok || !known {
				continue
			}
			seen[i] = true
			if rest != "ok" {
				errs[i] = fmt.Errorf("load: %s", strings.TrimSpace(strings.TrimPrefix(rest, "error")))
			}
		}
		for p, i := range index {
			if !seen[i] && errs[i] == nil {
				errs[i] = fmt.Errorf("load: no check result for %s: %s", p, strings.TrimSpace(out))
			}
		}
	}
	for i, l := range loads {
		if gens[i] == "" {
			continue
		}
		dir := d.slotDir(true, l.Slot)
		if errs[i] != nil {
			if err := os.WriteFile(filepath.Join(dir, "rules.conf"), []byte(disabledConfig), 0o644); err != nil {
				return nil, err
			}
			continue
		}
		if err := os.Rename(filepath.Join(dir, "rules.next.conf"), filepath.Join(dir, "rules.conf")); err != nil {
			return nil, err
		}
		if err := freshLog(filepath.Join(dir, "audit.log")); err != nil {
			return nil, err
		}
		d.resetLog(l.Slot)
	}
	if _, err := d.exec(ctx, "tamiz-reload"); err != nil {
		return nil, err
	}
	for i, l := range loads {
		if errs[i] != nil || gens[i] == "" {
			continue
		}
		if err := d.waitProbe(ctx, l.Slot, gens[i]); err != nil {
			errs[i] = err
		}
	}
	return errs, nil
}

// freshLog empties an audit log in place. The engines keep the file open
// across reloads (libmodsecurity shares the handle by path), so the file must
// keep its inode: it is truncated, never replaced. The entrypoints create it
// writable by all, because on Linux the host user is not the web server user.
func freshLog(file string) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|oNoFollow, 0o666)
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w (the harness entrypoint makes it writable: restart the harness with make harness-up)", err)
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func (d *Docker) resetLog(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.readers[n] = &slotLog{pending: map[string]*auditlog.Event{}}
}

func (d *Docker) waitProbe(ctx context.Context, n int, gen string) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		status, err := d.roundTrip(ctx, n, Request{Method: "GET", URI: "/", Headers: []auditlog.Header{{Name: slot.ProbeHeader, Value: gen}}})
		if err == nil && status == slot.ProbeStatus {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("slot %d did not load generation %s (last status %d): %w", n, gen, status, errOrTimeout(err))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

var errProbeTimeout = errors.New("probe timed out")

func errOrTimeout(err error) error {
	if err != nil {
		return err
	}
	return errProbeTimeout
}

// Send implements Engine.
func (d *Docker) Send(ctx context.Context, n int, req Request) (*Result, error) {
	if n < 0 || n >= d.slots {
		return nil, fmt.Errorf("slot %d out of range", n)
	}
	if req.ID == "" {
		req.ID = NewID()
	}
	req.Headers = append(withoutReserved(req.Headers), auditlog.Header{Name: slot.RequestHeader, Value: req.ID})
	status, err := d.roundTrip(ctx, n, req)
	if err != nil {
		return nil, err
	}
	res := &Result{Status: status, Blocked: status == BlockStatus}
	res.Event, err = d.findEvent(ctx, n, req.ID)
	return res, err
}

// roundTrip writes the request bytes directly on a new connection, so the
// request line and headers are sent exactly as given.
func (d *Docker) roundTrip(ctx context.Context, n int, req Request) (int, error) {
	if strings.ContainsAny(req.Method+req.URI, "\r\n ") {
		return 0, fmt.Errorf("method or URI contains a space or line break")
	}
	proto, err := req.protocol()
	if err != nil {
		return 0, err
	}
	host := hostOf(req)
	if strings.ContainsAny(host, "\r\n") || strings.ContainsFunc(host, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return 0, fmt.Errorf("host %q contains a control character", host)
	}
	for _, h := range req.Headers {
		if strings.ContainsAny(h.Name+h.Value, "\r\n") {
			return 0, fmt.Errorf("header %q contains a line break", h.Name)
		}
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(d.host, strconv.Itoa(d.basePort+n)))
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\nHost: %s\r\n", req.Method, req.URI, proto, host)
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Host") || isFraming(h.Name) {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	if hasBody(req) {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(req.Body))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(req.Body)
	if _, err := conn.Write(b.Bytes()); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// findEvent reads the slot's audit log from where it stopped until it finds
// the entry carrying the request id. Engines write the entry in the logging
// phase, which can finish after the response, so it polls briefly.
func (d *Docker) findEvent(ctx context.Context, n int, id string) (*auditlog.Event, error) {
	d.mu.Lock()
	sl := d.readers[n]
	if sl == nil {
		sl = &slotLog{pending: map[string]*auditlog.Event{}}
		d.readers[n] = sl
	}
	d.mu.Unlock()
	sl.mu.Lock()
	defer sl.mu.Unlock()
	file := filepath.Join(d.slotDir(true, n), "audit.log")
	deadline := time.Now().Add(3 * time.Second)
	// A denied response reaches the client before the logging phase writes
	// the entry, so the first read often misses. Poll fast, then back off.
	wait := time.Millisecond
	for {
		if ev, ok := sl.pending[id]; ok {
			delete(sl.pending, id)
			return ev, nil
		}
		if err := sl.readMore(file); err != nil {
			return nil, err
		}
		if ev, ok := sl.pending[id]; ok {
			delete(sl.pending, id)
			return ev, nil
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		wait = min(2*wait, 50*time.Millisecond)
	}
}

func (sl *slotLog) readMore(file string) error {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(sl.offset, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	// Only consume complete entries: JSON lines end with a newline and native
	// entries with their Z boundary line.
	end := completePrefix(data)
	if end == 0 {
		return nil
	}
	evs, _, err := auditlog.ReadAll(bytes.NewReader(data[:end]), file)
	if err != nil {
		return err
	}
	for _, ev := range evs {
		if rid := ev.Request.Header(slot.RequestHeader); rid != "" {
			sl.pending[rid] = ev
		}
	}
	sl.offset += int64(end)
	return nil
}

// completePrefix returns the length of the longest prefix of data that holds
// only complete entries.
func completePrefix(data []byte) int {
	end := 0
	inNative := false
	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		if nl < 0 {
			break
		}
		line := bytes.TrimRight(data[pos:pos+nl], "\r")
		pos += nl + 1
		switch {
		case !inNative && len(line) > 0 && line[0] == '{':
			end = pos
		case bytes.HasPrefix(line, []byte("--")) && bytes.HasSuffix(line, []byte("-A--")):
			inNative = true
		case inNative && bytes.HasPrefix(line, []byte("--")) && bytes.HasSuffix(line, []byte("-Z--")):
			inNative = false
			end = pos
		case !inNative:
			end = pos
		}
	}
	return end
}
