package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

var cliBinaryName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*-cli-[a-z0-9]+-[a-z0-9]+(?:\.exe)?$`)

// CLIBinaryAPI streams a locally provisioned CLI release only when its digest
// matches the operator-provided sha256.txt manifest.
func CLIBinaryAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		if cfg == nil {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		if cfg.CLI.BinaryDownload.RequireAuth && middleware.GetServerAdminFromContext(r.Context()) == nil && middleware.GetUserFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		filename := chi.URLParam(r, "filename")
		if !cliBinaryName.MatchString(filename) || filepath.Base(filename) != filename || strings.Contains(filename, "..") {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		directory := strings.TrimSpace(cfg.CLI.BinaryDownload.Dir)
		if directory == "" {
			directory = filepath.Join(cfg.DataDir, "cli")
		}
		root, err := os.OpenRoot(directory)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		defer func() { _ = root.Close() }()
		binary, err := root.Open(filename)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		defer func() { _ = binary.Close() }()
		info, err := binary.Stat()
		if err != nil || !info.Mode().IsRegular() {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		version, err := readCLIMetadata(root, "version.txt", "")
		if err != nil || version == "" {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		manifest, err := readCLIMetadata(root, "sha256.txt", filename)
		if err != nil || !validSHA256(manifest) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, binary); err != nil || !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), manifest) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "CLI binary does not exist", nil)
			return
		}
		if _, err := binary.Seek(0, io.SeekStart); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "CLI binary is unavailable", nil)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		w.Header().Set("Content-Length", fmt.Sprint(info.Size()))
		w.Header().Set("X-Checksum-SHA256", strings.ToLower(manifest))
		w.Header().Set("X-CLI-Version", version)
		w.Header().Set("Cache-Control", "public, max-age=300, immutable")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = io.Copy(w, binary)
		}
	}
}

func readCLIMetadata(root *os.Root, name, binaryName string) (string, error) {
	file, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return "", err
	}
	if name == "version.txt" {
		return strings.TrimSpace(string(contents)), nil
	}
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 1 && binaryName == "" && validSHA256(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
		if len(fields) >= 2 && validSHA256(fields[0]) && strings.TrimPrefix(fields[1], "*") == binaryName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", os.ErrNotExist
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
