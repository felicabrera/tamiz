package crs

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rule is one CRS rule: a SecRule or SecAction and the rules chained to it.
type Rule struct {
	ID       int      `json:"id"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Phase    int      `json:"phase,omitempty"`
	Paranoia int      `json:"paranoia_level,omitempty"`
	Msg      string   `json:"msg,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Text     string   `json:"text"`
}

// Index maps rule ids to rules for one CRS release.
type Index struct {
	Version string
	rules   map[int]*Rule
}

// Lookup returns the rule with the given id.
func (ix *Index) Lookup(id int) (*Rule, bool) {
	r, ok := ix.rules[id]
	return r, ok
}

// IDs returns all rule ids in ascending order.
func (ix *Index) IDs() []int {
	out := make([]int, 0, len(ix.rules))
	for id := range ix.rules {
		out = append(out, id)
	}
	sort.Ints(out)
	return out
}

// Len is the number of indexed rules.
func (ix *Index) Len() int { return len(ix.rules) }

// LoadIndex parses every rules/*.conf file of an extracted release.
func LoadIndex(dir, version string) (*Index, error) {
	files, err := filepath.Glob(filepath.Join(dir, "rules", "*.conf"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no rule files under %s", dir)
	}
	sort.Strings(files)
	ix := &Index{Version: version, rules: map[int]*Rule{}}
	for _, f := range files {
		if err := ix.parseFile(f); err != nil {
			return nil, err
		}
	}
	return ix, nil
}

type directive struct {
	line int
	text string
	args []string
}

func (ix *Index) parseFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	ds, err := readDirectives(f)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	base := filepath.Base(path)
	var cur *Rule
	chained := false
	for _, d := range ds {
		name := d.args[0]
		if name != "SecRule" && name != "SecAction" {
			cur, chained = nil, false
			continue
		}
		actions := lastActions(d.args)
		if chained && cur != nil {
			cur.Text += "\n" + d.text
		} else {
			cur = &Rule{File: base, Line: d.line, Text: d.text}
			if err := fillMeta(cur, actions); err != nil {
				return fmt.Errorf("%s:%d: %w", base, d.line, err)
			}
			if cur.ID != 0 {
				if prev, dup := ix.rules[cur.ID]; dup {
					return fmt.Errorf("%s:%d: duplicate rule id %d (first at %s:%d)", base, d.line, cur.ID, prev.File, prev.Line)
				}
				ix.rules[cur.ID] = cur
			}
		}
		chained = hasAction(actions, "chain")
	}
	return nil
}

// readDirectives joins continuation lines and splits each directive into
// arguments, honoring double quotes and backslash escapes.
func readDirectives(f *os.File) ([]directive, error) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	var out []directive
	var buf strings.Builder
	start, n := 0, 0
	for sc.Scan() {
		n++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			start = n
		}
		if strings.HasSuffix(line, "\\") {
			buf.WriteString(strings.TrimSuffix(line, "\\"))
			buf.WriteString("\n")
			continue
		}
		buf.WriteString(line)
		text := buf.String()
		buf.Reset()
		args := splitArgs(strings.ReplaceAll(text, "\n", " "))
		if len(args) == 0 {
			continue
		}
		out = append(out, directive{line: start, text: rawText(text), args: args})
	}
	return out, sc.Err()
}

// rawText restores the continuation backslashes so the text reads like the
// original file.
func rawText(s string) string {
	lines := strings.Split(s, "\n")
	for i := range len(lines) - 1 {
		lines[i] += "\\"
	}
	return strings.Join(lines, "\n")
}

func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote, inArg := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && inQuote:
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
		case c == '"':
			inQuote = !inQuote
			inArg = true
		case (c == ' ' || c == '\t') && !inQuote:
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteByte(c)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

func lastActions(args []string) string {
	switch {
	case args[0] == "SecAction" && len(args) >= 2:
		return args[1]
	case args[0] == "SecRule" && len(args) >= 4:
		return args[3]
	}
	return ""
}

var (
	reID    = regexp.MustCompile(`(?:^|,)\s*id\s*:\s*'?(\d+)`)
	rePhase = regexp.MustCompile(`(?:^|,)\s*phase\s*:\s*'?(\d)`)
	reMsg   = regexp.MustCompile(`(?:^|,)\s*msg\s*:\s*'((?:[^'\\]|\\.)*)'`)
	reTag   = regexp.MustCompile(`(?:^|,)\s*tag\s*:\s*'((?:[^'\\]|\\.)*)'`)
	rePL    = regexp.MustCompile(`^paranoia-level/(\d)$`)
)

func fillMeta(r *Rule, actions string) error {
	if m := reID.FindStringSubmatch(actions); m != nil {
		id, err := strconv.Atoi(m[1])
		if err != nil {
			return err
		}
		r.ID = id
	}
	if m := rePhase.FindStringSubmatch(actions); m != nil {
		r.Phase, _ = strconv.Atoi(m[1])
	}
	if m := reMsg.FindStringSubmatch(actions); m != nil {
		r.Msg = m[1]
	}
	for _, m := range reTag.FindAllStringSubmatch(actions, -1) {
		r.Tags = append(r.Tags, m[1])
		if pl := rePL.FindStringSubmatch(m[1]); pl != nil {
			r.Paranoia, _ = strconv.Atoi(pl[1])
		}
	}
	return nil
}

func hasAction(actions, name string) bool {
	for a := range strings.SplitSeq(actions, ",") {
		a = strings.TrimSpace(a)
		if a == name || strings.HasPrefix(a, name+":") {
			return true
		}
	}
	return false
}
