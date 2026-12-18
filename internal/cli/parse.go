package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

func newParseCmd(stdin io.Reader) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "parse [audit-log...]",
		Short: "Parse audit log entries into Tamiz events",
		Long: `Parse ModSecurity 2, libmodsecurity 3 or Coraza audit logs (JSON or the
native multipart format, detected per entry) and print one event per line as
JSON, or a short summary with --format text. With no file, or with "-",
standard input is read.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			evs, err := readEvents(args, stdin, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			switch format {
			case "json":
				enc := json.NewEncoder(w)
				for _, e := range evs {
					if err := enc.Encode(e); err != nil {
						return err
					}
				}
			case "text":
				for _, e := range evs {
					status := 0
					if e.Response != nil {
						status = e.Response.Status
					}
					var ms []string
					for _, m := range e.Matches {
						s := fmt.Sprint(m.RuleID)
						if m.Target != "" {
							s += " " + m.Target
						}
						ms = append(ms, s)
					}
					if _, err := fmt.Fprintf(w, "%s %s %s %s -> %d [%s]\n", e.TransactionID, e.Engine.Name, e.Request.Method, e.Request.URI, status, strings.Join(ms, ", ")); err != nil {
						return err
					}
				}
			default:
				return fmt.Errorf("unknown format %q (want json or text)", format)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "output format: json (one event per line) or text")
	return cmd
}
