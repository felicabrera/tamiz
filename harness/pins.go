// Package harness exposes the pinned versions of the verification harness
// (engines, connectors, CRS releases and base images) from versions.env, which
// is embedded so the tamiz binary carries the pins it was built with.
package harness

import (
	"bufio"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed versions.env
var versionsEnv string

// Pins is the parsed content of versions.env.
type Pins map[string]string

// Load parses the embedded versions.env.
func Load() (Pins, error) { return Parse(versionsEnv) }

// Parse reads KEY=VALUE lines, ignoring blank lines and comments.
func Parse(s string) (Pins, error) {
	p := Pins{}
	sc := bufio.NewScanner(strings.NewReader(s))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("versions.env line %d: expected KEY=VALUE", n)
		}
		p[k] = v
	}
	return p, sc.Err()
}

// Get returns the value of key or an error naming the missing key.
func (p Pins) Get(key string) (string, error) {
	v, ok := p[key]
	if !ok || v == "" {
		return "", fmt.Errorf("versions.env: %s is not set", key)
	}
	return v, nil
}

// CRSRelease is one pinned CRS release.
type CRSRelease struct {
	Role    string // v3, lts or latest
	Version string
	SHA256  string
}

// CRSReleases returns the pinned CRS releases in a stable order.
func (p Pins) CRSReleases() ([]CRSRelease, error) {
	var out []CRSRelease
	for _, role := range []string{"V3", "LTS", "LATEST"} {
		v, err := p.Get("CRS_" + role + "_VERSION")
		if err != nil {
			return nil, err
		}
		sum, err := p.Get("CRS_" + role + "_SHA256")
		if err != nil {
			return nil, err
		}
		out = append(out, CRSRelease{Role: strings.ToLower(role), Version: v, SHA256: sum})
	}
	return out, nil
}
