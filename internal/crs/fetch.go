// Package crs downloads pinned OWASP CRS releases and indexes their rules.
package crs

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// ArchiveURL is the tagged source archive of a CRS release. Unlike the
// "minimal" release assets it includes tests/regression.
func ArchiveURL(version string) string {
	return "https://github.com/coreruleset/coreruleset/archive/refs/tags/v" + version + ".tar.gz"
}

const markerFile = ".tamiz-sha256"

// Dir returns the directory of an extracted release inside cacheDir.
func Dir(cacheDir, version string) string { return filepath.Join(cacheDir, version) }

// Fetch makes sure the release is extracted under cacheDir/<version>, verified
// against sha256sum. An existing extraction with the same checksum is reused.
func Fetch(ctx context.Context, client *http.Client, cacheDir, version, sha256sum string) (string, error) {
	dir := Dir(cacheDir, version)
	if b, err := os.ReadFile(filepath.Join(dir, markerFile)); err == nil && strings.TrimSpace(string(b)) == sha256sum {
		return dir, nil
	}
	if client == nil {
		client = http.DefaultClient
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(cacheDir, "crs-*.tar.gz")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	defer func() { _ = tmp.Close() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ArchiveURL(version), nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download CRS %s: HTTP %d", version, resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha256sum {
		return "", fmt.Errorf("CRS %s: sha256 mismatch: got %s, want %s", version, got, sha256sum)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	staging := dir + ".partial"
	_ = os.RemoveAll(staging)
	if err := extract(tmp, staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", fmt.Errorf("extract CRS %s: %w", version, err)
	}
	if err := os.WriteFile(filepath.Join(staging, markerFile), []byte(sha256sum+"\n"), 0o644); err != nil {
		return "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(staging, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// extract unpacks a gzip tar, stripping the top-level directory. Only regular
// files and directories are created, and paths cannot escape dst.
func extract(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	root, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		_, rel, ok := strings.Cut(hdr.Name, "/")
		if !ok || rel == "" {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(rel))
		if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe path %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.CopyN(f, tr, hdr.Size); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}
}
