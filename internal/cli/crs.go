package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/harness"
)

func newCRSCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "crs",
		Short: "Manage the CRS releases pinned by the harness",
	}
	var harnessFlag string
	fetch := &cobra.Command{
		Use:   "fetch [VERSION...]",
		Short: "Download pinned CRS releases into the harness cache",
		Long: `Download pinned CRS releases (all of them, or the given versions) into
harness/.cache/crs and verify their SHA-256. The ModSecurity containers mount
this directory read-only, so fetch before make harness-up on a fresh checkout.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			hd, err := findHarness(harnessFlag)
			if err != nil {
				return err
			}
			pins, err := harness.Load()
			if err != nil {
				return err
			}
			rels, err := pins.CRSReleases()
			if err != nil {
				return err
			}
			versions := args
			if len(versions) == 0 {
				for _, r := range rels {
					versions = append(versions, r.Version)
				}
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()
			for _, v := range versions {
				dir, err := ensureCRS(ctx, hd, v)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "CRS %s: %s\n", v, dir); err != nil {
					return err
				}
			}
			return nil
		},
	}
	fetch.Flags().StringVar(&harnessFlag, "harness", "", "harness directory (default ./harness)")
	cmd.AddCommand(fetch)
	return cmd
}
