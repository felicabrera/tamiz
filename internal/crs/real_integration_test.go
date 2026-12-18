//go:build integration

package crs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/harness"
)

// CacheDir is the CRS cache shared with the harness containers.
func cacheDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs("../../harness/.cache/crs")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFetchAndIndexPinnedReleases(t *testing.T) {
	pins, err := harness.Load()
	if err != nil {
		t.Fatal(err)
	}
	rels, err := pins.CRSReleases()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rels {
		t.Run(r.Version, func(t *testing.T) {
			dir, err := Fetch(context.Background(), nil, cacheDir(t), r.Version, r.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			ix, err := LoadIndex(dir, r.Version)
			if err != nil {
				t.Fatal(err)
			}
			if ix.Len() < 200 {
				t.Fatalf("only %d rules indexed", ix.Len())
			}
			// A rule that exists in every supported release.
			if _, ok := ix.Lookup(942100); !ok {
				t.Error("942100 missing")
			}
			if _, err := os.Stat(filepath.Join(dir, "tests", "regression", "tests")); err != nil {
				t.Errorf("regression tests missing: %v", err)
			}
			// The paranoia variable used by ParanoiaSetup must appear in the
			// release's own setup example.
			setup, err := os.ReadFile(filepath.Join(dir, "crs-setup.conf.example"))
			if err != nil {
				t.Fatal(err)
			}
			line, _ := ParanoiaSetup(r.Version, 1)
			v := line[strings.Index(line, "setvar:")+len("setvar:") : strings.LastIndex(line, "=")]
			if !strings.Contains(string(setup), v+"=") {
				t.Errorf("%s not found in crs-setup.conf.example", v)
			}
			if strings.Contains(string(setup), "\nSecAction \"id:900000") || strings.Contains(string(setup), "\nSecAction \\\n    \"id:900000") {
				t.Error("crs-setup.conf.example defines 900000 itself; the harness override would collide")
			}
			t.Logf("CRS %s: %d rules", r.Version, ix.Len())
		})
	}
}
