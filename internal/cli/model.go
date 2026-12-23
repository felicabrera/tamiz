package cli

import (
	"fmt"
	"io"
	"net/http"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/felicabrera/tamiz/internal/model"
)

func newModelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "model",
		Short: "List and download the Tamiz models",
	}
	cmd.AddCommand(newModelListCmd(), newModelPullCmd())
	return cmd
}

func newModelListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the models this version of tamiz can download",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			files, err := model.Released()
			if err != nil {
				return err
			}
			if len(files) == 0 {
				_, err = fmt.Fprintln(cmd.ErrOrStderr(), "no model has been released for this version of tamiz")
				return err
			}
			for _, f := range files {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s:%s\t%.1f GB\t%s\n", f.Model, f.Quant, float64(f.Size)/1e9, f.Repo); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newModelPullCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "pull [model[:quantization]]",
		Short: "Download a model and check its hash",
		Long: `Download the GGUF file of a Tamiz model from Hugging Face and print its path.
Without an argument it takes the default model; see tamiz model list.

The file is pinned to the commit, size and SHA-256 of the release. A download
that was interrupted continues where it stopped.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := model.Released()
			if err != nil {
				return err
			}
			ref := ""
			if len(args) == 1 {
				ref = args[0]
			}
			f, err := model.Find(files, ref)
			if err != nil {
				return err
			}
			if dir == "" {
				if dir, err = model.DefaultDir(); err != nil {
					return err
				}
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			p := model.Puller{Client: http.DefaultClient, Hub: model.Hub, Dir: dir, Progress: percent(cmd.ErrOrStderr(), f)}
			path, err := p.Pull(ctx, f)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Start it with: llama-server -m %q --port 8080\n", path)
			return err
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "directory for the models (default: tamiz/models in the user cache directory)")
	return cmd
}

// percent prints one line for every tenth of the download.
func percent(w io.Writer, f model.File) func(done, total int64) {
	next := int64(0)
	return func(done, total int64) {
		if p := done * 100 / total; p >= next {
			_, _ = fmt.Fprintf(w, "%s %s: %d%% of %.1f GB\n", f.Model, f.Quant, p, float64(total)/1e9)
			next = p - p%10 + 10
		}
	}
}
