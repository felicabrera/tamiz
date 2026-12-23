package model

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var weights = bytes.Repeat([]byte("tamiz"), 1000)

func file() File {
	sum := sha256.Sum256(weights)
	return File{
		Model: "Tamiz1-2B", Quant: "Q4_K_M", Repo: "o/Tamiz1-2B-GGUF", Revision: "abc",
		Name: "m.gguf", Size: int64(len(weights)), SHA256: hex.EncodeToString(sum[:]),
	}
}

func serve(t *testing.T, body []byte, ranges *[]string) Puller {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/o/Tamiz1-2B-GGUF/resolve/abc/m.gguf" {
			http.NotFound(w, r)
			return
		}
		*ranges = append(*ranges, r.Header.Get("Range"))
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	}))
	t.Cleanup(s.Close)
	return Puller{Client: s.Client(), Hub: s.URL, Dir: t.TempDir()}
}

func TestPull(t *testing.T) {
	var ranges []string
	p := serve(t, weights, &ranges)
	for range 2 { // the second time nothing is downloaded
		path, err := p.Pull(context.Background(), file())
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, weights) {
			t.Fatal("wrong contents")
		}
	}
	if len(ranges) != 1 {
		t.Errorf("%d requests", len(ranges))
	}
}

func TestPullContinues(t *testing.T) {
	var ranges []string
	p := serve(t, weights, &ranges)
	part := file().Path(p.Dir) + ".part"
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, weights[:1234], 0o600); err != nil {
		t.Fatal(err)
	}
	var last int64
	p.Progress = func(done, _ int64) { last = done }
	if _, err := p.Pull(context.Background(), file()); err != nil {
		t.Fatal(err)
	}
	if ranges[0] != "bytes=1234-" || last != int64(len(weights)) {
		t.Errorf("range %q, progress %d", ranges[0], last)
	}
}

func TestPullRefusesOtherContents(t *testing.T) {
	for name, body := range map[string][]byte{
		"changed": bytes.Repeat([]byte("other"), 1000), "short": weights[:10], "long": append(bytes.Clone(weights), 'x'),
	} {
		var ranges []string
		p := serve(t, body, &ranges)
		path, err := p.Pull(context.Background(), file())
		if name == "long" { // cut at the released size, which then matches
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted as %s", name, path)
		}
		if _, err := os.Stat(file().Path(p.Dir)); !os.IsNotExist(err) {
			t.Errorf("%s: the file was kept", name)
		}
	}
}

func TestPullKeepsAChangedFile(t *testing.T) {
	var ranges []string
	p := serve(t, weights, &ranges)
	dst := file().Path(p.Dir)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Pull(context.Background(), file()); err == nil || !strings.Contains(err.Error(), "delete the file") {
		t.Errorf("error %v", err)
	}
}

func TestFind(t *testing.T) {
	q8 := file()
	q8.Quant = "Q8_0"
	files := []File{file(), q8}
	for ref, want := range map[string]string{"": "Q4_K_M", "tamiz1-2b": "Q4_K_M", "Tamiz1-2B:q8_0": "Q8_0", "Tamiz1-9B": "", "Tamiz1-2B:Q2": ""} {
		f, err := Find(files, ref)
		if f.Quant != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v", ref, f.Quant, err)
		}
	}
	if _, err := Find(nil, ""); err == nil {
		t.Error("an empty list has a default")
	}
}

func TestReleasedFilesArePinned(t *testing.T) {
	files, err := Released()
	if err != nil {
		t.Fatal(err)
	}
	commit, sum := regexp.MustCompile(`^[0-9a-f]{40}$`), regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, f := range files {
		if !commit.MatchString(f.Revision) || !sum.MatchString(f.SHA256) || f.Size <= 0 || f.Name != filepath.Base(f.Name) {
			t.Errorf("%s %s is not pinned", f.Model, f.Quant)
		}
	}
}
