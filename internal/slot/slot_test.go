package slot

import (
	"strings"
	"testing"

	"github.com/felicabrera/tamiz/internal/target"
)

func TestConfigOrder(t *testing.T) {
	cfg, err := Config(Spec{
		Target:      target.Target{Engine: target.ModSec3, CRSVersion: "4.25.2", Paranoia: 2},
		BaseInclude: "/etc/tamiz/base.conf",
		CRSDir:      "/tamiz/crs/4.25.2",
		AuditLog:    "/tamiz/run/modsec3/slot-1/audit.log",
		Generation:  "g-1",
		BeforeCRS:   "SecRule REQUEST_FILENAME \"@streq /a\" \"id:10000,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"\n",
		AfterCRS:    "SecRuleRemoveById 920350\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	order := []string{
		"Include /etc/tamiz/base.conf",
		"SecRuleEngine On",
		"SecAuditLog /tamiz/run/modsec3/slot-1/audit.log",
		`"@streq g-1" "id:99990`,
		"Include /tamiz/crs/4.25.2/crs-setup.conf.example",
		"setvar:tx.blocking_paranoia_level=2",
		"id:10000",
		"Include /tamiz/crs/4.25.2/rules/*.conf",
		"SecRuleRemoveById 920350",
	}
	last := -1
	for _, s := range order {
		i := strings.Index(cfg, s)
		if i < 0 {
			t.Fatalf("missing %q in:\n%s", s, cfg)
		}
		if i < last {
			t.Fatalf("%q is out of order in:\n%s", s, cfg)
		}
		last = i
	}
}

func TestConfigRejectsBadGeneration(t *testing.T) {
	_, err := Config(Spec{
		Target:     target.Target{Engine: target.Coraza, CRSVersion: "4.25.2", Paranoia: 1},
		CRSDir:     "/crs",
		Generation: "a b\nSecRuleEngine Off",
	})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestConfigRejectsBadPaths(t *testing.T) {
	_, err := Config(Spec{
		Target:     target.Target{Engine: target.Coraza, CRSVersion: "4.25.2", Paranoia: 1},
		CRSDir:     "/crs/../../etc",
		Generation: "g",
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !IsReserved("x-tamiz-request") || IsReserved("X-Tamiz") {
		t.Fatal("IsReserved")
	}
}
