package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/internal/auditlog"
)

func TestRoundTripRejectsLineBreaks(t *testing.T) {
	d, err := NewModSec2(DockerOptions{HarnessDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	// Validation runs before dialing, so no engine is needed.
	d.basePort = 1
	for _, r := range []Request{
		{Method: "GET", URI: "/a\r\nX: y"},
		{Method: "GET", URI: "/", Headers: []auditlog.Header{{Name: "Host", Value: "a\r\nX-Injected: 1"}}},
		{Method: "GET", URI: "/", Headers: []auditlog.Header{{Name: "X", Value: "a\nb"}}},
	} {
		_, err := d.roundTrip(context.Background(), 0, r)
		if err == nil || !strings.Contains(err.Error(), "contains") {
			t.Errorf("%+v: expected a validation error, got %v", r, err)
		}
	}
}

func TestCompletePrefix(t *testing.T) {
	in := "{\"a\":1}\n{\"b\":2}\n{\"c\""
	if n := completePrefix([]byte(in)); n != len("{\"a\":1}\n{\"b\":2}\n") {
		t.Fatalf("json prefix %d", n)
	}
	native := "--x-A--\nA\n--x-Z--\n\n--y-A--\npartial\n"
	if n := completePrefix([]byte(native)); n != len("--x-A--\nA\n--x-Z--\n\n") {
		t.Fatalf("native prefix %d", n)
	}
}

func TestIsFraming(t *testing.T) {
	for _, n := range []string{"content-length", "Transfer-Encoding", "CONNECTION"} {
		if !isFraming(n) {
			t.Errorf("%s is framing", n)
		}
	}
	if isFraming("Content-Type") {
		t.Error("Content-Type is not framing")
	}
}

func TestFreshLogTruncatesInPlace(t *testing.T) {
	f := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(f, []byte("old entry\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := freshLog(f); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != 0 || !os.SameFile(before, after) {
		t.Fatalf("size %d, same file %v", after.Size(), os.SameFile(before, after))
	}
}

func TestFreshLogRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.log")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip(err)
	}
	if err := freshLog(link); err == nil {
		t.Fatal("a symlinked audit log must be refused")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("victim truncated: %q", b)
	}
}
