package auditlog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// MaxEntryBytes bounds the size of one entry (one JSON line or one native
// entry).
const MaxEntryBytes = 16 << 20

// Reader reads events from a Serial audit log that mixes any of the
// supported formats. It reads incrementally, so it can follow a growing file.
type Reader struct {
	sc     *bufio.Scanner
	file   string
	offset int64
	// Errors collects entries that failed to parse; reading continues.
	Errors []error
}

// NewReader returns a Reader. file is recorded in each event's source.
func NewReader(r io.Reader, file string) *Reader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxEntryBytes)
	return &Reader{sc: sc, file: file}
}

// Next returns the next event, or io.EOF.
func (r *Reader) Next() (*Event, error) {
	var (
		inNative bool
		id       string
		start    int64
		size     int
		sections map[byte][]string
		cur      byte
	)
	for r.sc.Scan() {
		raw := r.sc.Bytes()
		lineStart := r.offset
		r.offset += int64(len(raw)) + 1
		line := string(bytes.TrimRight(raw, "\r"))
		if !inNative {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 {
				continue
			}
			if trimmed[0] == '{' {
				ev, err := ParseJSON(trimmed)
				if err != nil {
					r.Errors = append(r.Errors, fmt.Errorf("offset %d: %w", lineStart, err))
					continue
				}
				ev.Source.File, ev.Source.Offset = r.file, lineStart
				return ev, nil
			}
			if m := reBoundary.FindStringSubmatch(line); m != nil && m[2] == "A" {
				inNative, id, start, cur = true, m[1], lineStart, 'A'
				sections = map[byte][]string{'A': nil}
				size = 0
			}
			continue
		}
		size += len(raw)
		if size > MaxEntryBytes {
			r.Errors = append(r.Errors, fmt.Errorf("offset %d: native entry exceeds %d bytes", start, MaxEntryBytes))
			inNative = false
			continue
		}
		if m := reBoundary.FindStringSubmatch(line); m != nil && m[1] == id {
			cur = m[2][0]
			if cur == 'Z' {
				ev := parseNative(sections)
				ev.Source.File, ev.Source.Offset = r.file, start
				return ev, nil
			}
			sections[cur] = sections[cur][:0:0]
			continue
		}
		if line == "" && cur != 'C' {
			continue
		}
		sections[cur] = append(sections[cur], line)
	}
	if err := r.sc.Err(); err != nil {
		return nil, err
	}
	if inNative {
		r.Errors = append(r.Errors, fmt.Errorf("offset %d: truncated native entry", start))
	}
	return nil, io.EOF
}

// ReadAll reads every event.
func ReadAll(rd io.Reader, file string) ([]*Event, []error, error) {
	r := NewReader(rd, file)
	var out []*Event
	for {
		ev, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out, r.Errors, nil
		}
		if err != nil {
			return out, r.Errors, err
		}
		out = append(out, ev)
	}
}
