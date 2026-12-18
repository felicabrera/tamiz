// Package coraza embeds Coraza's recommended configuration, copied from the
// Coraza release pinned in versions.env (Apache License 2.0, OWASP Coraza
// contributors), so the in-process engine loads the same base config as a
// Coraza deployment.
package coraza

import _ "embed"

// Recommended is coraza.conf-recommended from the pinned Coraza release.
//
//go:embed coraza.conf-recommended
var Recommended string
