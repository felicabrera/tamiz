package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/internal/render"
	"github.com/felicabrera/tamiz/internal/target"
)

func newRenderCmd(stdin io.Reader) *cobra.Command {
	var (
		engineName string
		idBase     int
		noComments bool
		format     string
	)
	cmd := &cobra.Command{
		Use:   "render [exclusion.json]",
		Short: "Render an exclusion document to SecLang for one engine",
		Long: `Render a Tamiz exclusion document (schemas/exclusion.schema.json) to SecLang.
Scoped exclusions go in a file included before CRS, global ones in a file
included after it. Lints are printed on stderr; lint errors stop rendering.
With no file, or with "-", standard input is read.

The output is a suggestion: review it before adding it to a WAF that blocks.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := "-"
			if len(args) == 1 {
				name = args[0]
			}
			eng, err := target.ParseEngine(engineName)
			if err != nil {
				return err
			}
			doc, err := readDocument(name, stdin)
			if err != nil {
				return err
			}
			out, rerr := render.Render(doc, render.Options{Engine: eng, IDBase: idBase, Comments: !noComments})
			if out != nil {
				for _, l := range out.Lints {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s: %s\n", l.Level, l.Code, l.Message)
				}
			}
			if rerr != nil {
				if errors.Is(rerr, render.ErrLint) {
					return &exitError{code: 1, msg: rerr.Error()}
				}
				return rerr
			}
			w := cmd.OutOrStdout()
			switch format {
			case "json":
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			case "seclang":
				if out.BeforeCRS == "" && out.AfterCRS == "" {
					_, err := fmt.Fprintf(w, "# decision %q: nothing to render\n", doc.Decision)
					return err
				}
				if out.BeforeCRS != "" {
					if _, err := fmt.Fprintf(w, "# Before CRS (for example REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf)\n%s\n", trimNL([]byte(out.BeforeCRS))); err != nil {
						return err
					}
				}
				if out.AfterCRS != "" {
					if out.BeforeCRS != "" {
						_, _ = fmt.Fprintln(w)
					}
					if _, err := fmt.Fprintf(w, "# After CRS (for example RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf)\n%s\n", trimNL([]byte(out.AfterCRS))); err != nil {
						return err
					}
				}
				return nil
			}
			return fmt.Errorf("unknown format %q (want seclang or json)", format)
		},
	}
	cmd.Flags().StringVarP(&engineName, "engine", "e", "", "target engine: modsec2, modsec3 or coraza (required)")
	cmd.Flags().IntVar(&idBase, "id-base", render.DefaultIDBase, "id of the first scoping rule")
	cmd.Flags().BoolVar(&noComments, "no-comments", false, "omit the justification comments")
	cmd.Flags().StringVar(&format, "format", "seclang", "output format: seclang or json")
	_ = cmd.MarkFlagRequired("engine")
	return cmd
}
