package coraza

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded copy must match the file shipped in the Coraza module that is
// compiled into the binary.
func TestRecommendedMatchesModule(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/corazawaf/coraza/v3").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "coraza.conf-recommended"))
	if err != nil {
		t.Skipf("module source not available: %v", err)
	}
	if string(b) != Recommended {
		t.Fatal("harness/engines/coraza/coraza.conf-recommended differs from the Coraza module; copy it again after a Coraza upgrade")
	}
}
