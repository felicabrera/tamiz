// Package target names the engines and the engine x CRS targets of the harness.
package target

import (
	"fmt"
	"strings"

	"github.com/felicabrera/tamiz/internal/crs"
)

// Engine is a WAF engine supported by the harness.
type Engine string

// Engines.
const (
	ModSec2 Engine = "modsec2"
	ModSec3 Engine = "modsec3"
	Coraza  Engine = "coraza"
)

// Engines lists every supported engine.
var Engines = []Engine{ModSec2, ModSec3, Coraza}

// ParseEngine accepts the canonical names and a few common aliases.
func ParseEngine(s string) (Engine, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "modsec2", "modsecurity2", "modsecurity-2", "apache":
		return ModSec2, nil
	case "modsec3", "modsecurity3", "libmodsecurity", "libmodsecurity3", "nginx":
		return ModSec3, nil
	case "coraza":
		return Coraza, nil
	}
	return "", fmt.Errorf("unknown engine %q (want modsec2, modsec3 or coraza)", s)
}

// Target is one engine, CRS release and paranoia level.
type Target struct {
	Engine     Engine `json:"engine"`
	CRSVersion string `json:"crs_version"`
	Paranoia   int    `json:"paranoia_level"`
}

// Validate checks the fields of a target.
func (t Target) Validate() error {
	if _, err := ParseEngine(string(t.Engine)); err != nil {
		return err
	}
	major, err := crs.Major(t.CRSVersion)
	if err != nil {
		return err
	}
	if t.Engine == Coraza && major < 4 {
		// Verified in the harness: Coraza 3.8.2 rejects the persistent IP
		// collection that CRS 3.3 uses in REQUEST-910-IP-REPUTATION.conf.
		return fmt.Errorf("coraza does not support CRS %s (CRS 4 or later is required)", t.CRSVersion)
	}
	if t.Paranoia < 1 || t.Paranoia > 4 {
		return fmt.Errorf("paranoia level %d out of range 1..4", t.Paranoia)
	}
	return nil
}

func (t Target) String() string {
	return fmt.Sprintf("%s/crs-%s/pl%d", t.Engine, t.CRSVersion, t.Paranoia)
}
