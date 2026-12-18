package target

import "testing"

func TestParseEngine(t *testing.T) {
	for in, want := range map[string]Engine{"modsec2": ModSec2, "Apache": ModSec2, "libmodsecurity": ModSec3, "coraza": Coraza} {
		got, err := ParseEngine(in)
		if err != nil || got != want {
			t.Errorf("%s: got %s %v", in, got, err)
		}
	}
	if _, err := ParseEngine("naxsi"); err == nil {
		t.Error("expected an error")
	}
}

func TestTargetValidate(t *testing.T) {
	ok := Target{Engine: Coraza, CRSVersion: "4.25.2", Paranoia: 2}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.String() != "coraza/crs-4.25.2/pl2" {
		t.Errorf("string %s", ok)
	}
	if err := (Target{Engine: Coraza, CRSVersion: "4.25.2", Paranoia: 0}).Validate(); err == nil {
		t.Error("expected paranoia error")
	}
	if err := (Target{Engine: Coraza, CRSVersion: "3.3.10", Paranoia: 1}).Validate(); err == nil {
		t.Error("coraza with CRS 3 must be rejected")
	}
	if err := (Target{Engine: ModSec3, CRSVersion: "3.3.10", Paranoia: 1}).Validate(); err != nil {
		t.Error(err)
	}
}
