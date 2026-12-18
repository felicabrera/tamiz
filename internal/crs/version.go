package crs

import (
	"fmt"
	"strconv"
	"strings"
)

// Major returns the major version of a CRS release ("4.25.2" gives 4).
func Major(version string) (int, error) {
	head, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(head)
	if err != nil || n < 3 {
		return 0, fmt.Errorf("unsupported CRS version %q", version)
	}
	return n, nil
}

// ParanoiaSetup returns the SecAction that sets the paranoia level, using the
// variable names of the CRS major version. CRS 3.3 uses tx.paranoia_level;
// CRS 4 renamed it to tx.blocking_paranoia_level (verified against the
// crs-setup.conf.example of 3.3.10 and 4.25.2 by TestParanoiaVariableNames).
func ParanoiaSetup(version string, level int) (string, error) {
	if level < 1 || level > 4 {
		return "", fmt.Errorf("paranoia level %d out of range 1..4", level)
	}
	major, err := Major(version)
	if err != nil {
		return "", err
	}
	v := "tx.blocking_paranoia_level"
	if major == 3 {
		v = "tx.paranoia_level"
	}
	return fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:%s=%d"`, v, level), nil
}
