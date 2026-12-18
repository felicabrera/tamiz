package crs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRules(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "rules", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const sample = `# comment
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" \
    "id:942100,\
    phase:2,\
    block,\
    msg:'SQL Injection Attack Detected via libinjection',\
    tag:'attack-sqli',\
    tag:'paranoia-level/1',\
    chain"
    SecRule ARGS "@detectSQLi" "t:none,setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"

SecMarker "END-REQUEST-942"
SecAction "id:900990,phase:1,pass,t:none,nolog,setvar:tx.crs_setup_version=4250"
`

func TestLoadIndex(t *testing.T) {
	dir := writeRules(t, map[string]string{"REQUEST-942-APPLICATION-ATTACK-SQLI.conf": sample})
	ix, err := LoadIndex(dir, "4.25.2")
	if err != nil {
		t.Fatal(err)
	}
	if ix.Len() != 2 {
		t.Fatalf("want 2 rules, got %d (%v)", ix.Len(), ix.IDs())
	}
	r, ok := ix.Lookup(942100)
	if !ok {
		t.Fatal("942100 not found")
	}
	if r.Phase != 2 || r.Paranoia != 1 || r.Line != 2 {
		t.Errorf("unexpected meta %+v", r)
	}
	if r.Msg != "SQL Injection Attack Detected via libinjection" {
		t.Errorf("msg %q", r.Msg)
	}
	if !strings.Contains(r.Text, "@detectSQLi") {
		t.Errorf("chained rule missing from text:\n%s", r.Text)
	}
	if strings.Contains(r.Text, "SecMarker") {
		t.Errorf("marker leaked into rule text")
	}
}

func TestDuplicateIDs(t *testing.T) {
	dir := writeRules(t, map[string]string{
		"a.conf": `SecAction "id:1,phase:1,pass"` + "\n",
		"b.conf": `SecAction "id:1,phase:1,pass"` + "\n",
	})
	if _, err := LoadIndex(dir, "4.25.2"); err == nil {
		t.Fatal("expected duplicate id error")
	}
}

func TestParanoiaSetup(t *testing.T) {
	got, err := ParanoiaSetup("3.3.10", 2)
	if err != nil || !strings.Contains(got, "tx.paranoia_level=2") {
		t.Fatalf("3.3: %q %v", got, err)
	}
	got, err = ParanoiaSetup("4.31.0", 3)
	if err != nil || !strings.Contains(got, "tx.blocking_paranoia_level=3") {
		t.Fatalf("4.x: %q %v", got, err)
	}
	if _, err := ParanoiaSetup("4.31.0", 5); err == nil {
		t.Fatal("expected range error")
	}
	if _, err := ParanoiaSetup("4.25.2\nInclude /etc/passwd", 1); err == nil {
		t.Fatal("expected invalid version error")
	}
	if _, err := ParanoiaSetup("2.2.9", 1); err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestSplitArgs(t *testing.T) {
	got := splitArgs(`SecRule ARGS "@rx a\"b c" "id:1,msg:'x y'"`)
	want := []string{"SecRule", "ARGS", `@rx a\"b c`, "id:1,msg:'x y'"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
}
