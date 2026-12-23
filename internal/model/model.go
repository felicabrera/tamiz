// Package model lists the released Tamiz models and downloads their weights.
// Every file is pinned to a commit of its repository, a size and a SHA-256, so
// a download is either the released file or an error (ADR 0008).
package model

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed models.json
var released []byte

// Hub is the base URL of Hugging Face.
const Hub = "https://huggingface.co"

// File is one downloadable file of a model.
type File struct {
	Model    string `json:"model"`    // Tamiz1-2B
	Quant    string `json:"quant"`    // Q4_K_M
	Repo     string `json:"repo"`     // felicabrera/Tamiz1-2B-GGUF
	Revision string `json:"revision"` // full commit id
	Name     string `json:"file"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// Released returns the files this version of tamiz knows, the default first.
func Released() ([]File, error) {
	var out []File
	if err := json.Unmarshal(released, &out); err != nil {
		return nil, fmt.Errorf("read the list of models: %w", err)
	}
	return out, nil
}

// Find selects a file by model name, or by name and quantization as in
// Tamiz1-2B:Q8_0. Case does not matter. An empty reference is the default.
func Find(files []File, ref string) (File, error) {
	if len(files) == 0 {
		return File{}, errors.New("no model has been released for this version of tamiz")
	}
	if ref == "" {
		return files[0], nil
	}
	name, quant, _ := strings.Cut(ref, ":")
	for _, f := range files {
		if strings.EqualFold(f.Model, name) && (quant == "" || strings.EqualFold(f.Quant, quant)) {
			return f, nil
		}
	}
	return File{}, fmt.Errorf("unknown model %q; see tamiz model list", ref)
}

// DefaultDir is where models are stored when no directory is given.
func DefaultDir() (string, error) {
	c, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(c, "tamiz", "models"), nil
}

// Path is where a file is stored. The revision is part of it, so a new
// release never replaces the file a running server has open.
func (f File) Path(dir string) string {
	return filepath.Join(dir, filepath.Base(f.Repo), f.Revision, f.Name)
}

// Puller downloads files.
type Puller struct {
	Client   *http.Client
	Hub      string
	Dir      string
	Progress func(done, total int64)
}

// Pull downloads a file unless it is already there, and returns its path. An
// interrupted download continues where it stopped. The file gets its final name
// only after its size and hash match.
func (p Puller) Pull(ctx context.Context, f File) (string, error) {
	dst := f.Path(p.Dir)
	if err := verify(dst, f); err == nil {
		return dst, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w; delete the file to download it again", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	part := dst + ".part"
	if err := p.fetch(ctx, f, part); err != nil {
		return "", err
	}
	if err := verify(part, f); err != nil {
		return "", errors.Join(err, os.Remove(part))
	}
	return dst, os.Rename(part, dst)
}

func (p Puller) fetch(ctx context.Context, f File, part string) error {
	out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	have, err := out.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if have >= f.Size {
		return nil // complete, or wrong and removed by the check that follows
	}
	url := fmt.Sprintf("%s/%s/resolve/%s/%s", p.Hub, f.Repo, f.Revision, f.Name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0:
	case resp.StatusCode == http.StatusOK:
		// The server sent the whole file: start over.
		have = 0
		if err := out.Truncate(0); err != nil {
			return err
		}
		if _, err := out.Seek(0, io.SeekStart); err != nil {
			return err
		}
	default:
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	// Never write more than the released size, whatever the server sends.
	body := io.LimitReader(resp.Body, f.Size-have)
	if _, err := io.Copy(out, &counter{r: body, done: have, total: f.Size, report: p.Progress}); err != nil {
		return fmt.Errorf("download %s: %w (run the command again to continue)", f.Name, err)
	}
	return out.Close()
}

type counter struct {
	r           io.Reader
	done, total int64
	report      func(done, total int64)
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.done += int64(n)
	if c.report != nil && n > 0 {
		c.report(c.done, c.total)
	}
	return n, err
}

func verify(path string, f File) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, in)
	if err != nil {
		return err
	}
	if n != f.Size {
		return fmt.Errorf("%s has %d bytes instead of %d", path, n, f.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("%s has SHA-256 %s instead of %s", path, got, f.SHA256)
	}
	return nil
}
