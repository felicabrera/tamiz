// Command tamiz diagnoses WAF false positives and validates exclusions for
// OWASP CRS on ModSecurity 2, libmodsecurity 3 and Coraza.
package main

import (
	"os"

	"github.com/felicabrera/tamiz/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:], os.Stdout, os.Stderr))
}
