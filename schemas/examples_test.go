package schemas

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The documents in examples/ were produced by the Go code (tamiz parse,
// tamiz validate) or written by hand. The Python contract tests validate the
// same files, so both sides agree on the contract.
func TestExamples(t *testing.T) {
	files, err := filepath.Glob("examples/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no examples")
	}
	for _, f := range files {
		name := strings.SplitN(filepath.Base(f), "-", 2)[0] + ".schema.json"
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(name, b); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
