package harness

import (
	"os"
	"regexp"
	"testing"
)

func TestLoadPins(t *testing.T) {
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"MODSEC2_VERSION", "MODSEC3_VERSION", "CORAZA_VERSION", "NGINX_VERSION", "ALBEDO_IMAGE"} {
		if _, err := p.Get(k); err != nil {
			t.Error(err)
		}
	}
	rel, err := p.CRSReleases()
	if err != nil {
		t.Fatal(err)
	}
	if len(rel) != 3 {
		t.Fatalf("expected 3 CRS releases, got %d", len(rel))
	}
	hex := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, r := range rel {
		if !hex.MatchString(r.SHA256) {
			t.Errorf("CRS %s: bad sha256 %q", r.Version, r.SHA256)
		}
	}
}

// The Coraza version recorded in verdicts must match the module actually
// compiled into the binary.
func TestCorazaPinMatchesGoMod(t *testing.T) {
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := p.Get("CORAZA_VERSION")
	gomod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`github.com/corazawaf/coraza/v3 v(\S+)`)
	m := re.FindSubmatch(gomod)
	if m == nil {
		t.Skip("coraza is not a dependency yet")
	}
	if string(m[1]) != want {
		t.Fatalf("go.mod has coraza %s, versions.env says %s", m[1], want)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse("NOVALUE\n"); err == nil {
		t.Fatal("expected an error")
	}
}
